package validator

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/dokku/nginx-config-validator/paths"

	"github.com/dokku/nginx-config-validator/internal/textescape"
)

// RootFS returns a filesystem for the files under dir, an absolute directory, as os.DirFS does, that also implements
// paths.RegularOpener. Pass RootFS("/") as Input.FS: the check then opens every config file and every file a read
// directive names with OpenRegular. On Linux, OpenRegular opens the file with O_PATH, checks its type on that
// descriptor, and reopens only a regular file, through /proc/self/fd, which must be mounted, so a named pipe or device
// is never opened, even one swapped in while the check runs. On other Unix systems it opens with O_NONBLOCK and
// O_NOCTTY and checks the type after, so a named pipe cannot block the check, but a device's open is still run. On
// Windows it checks the type, opens, and checks again. A dir that is empty or relative gives a filesystem whose every
// operation fails; on Windows, a dir that starts with a separator, such as "/", is taken from the current drive. Its
// symlinks are followed once, here.
func RootFS(dir string) fs.FS {
	if !rooted(dir) {
		return rootFS{err: fmt.Errorf("validator.RootFS needs an absolute directory, got %s", textescape.Quote(dir))}
	}
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	return rootFS{dir: dir, fsys: os.DirFS(dir)}
}

// rooted returns whether a directory is absolute, or on Windows starts with a separator
func rooted(dir string) bool {
	return filepath.IsAbs(dir) || (dir != "" && os.IsPathSeparator(dir[0]))
}

// rootFS is the filesystem RootFS returns; err is set when RootFS was given a directory it cannot use
type rootFS struct {
	dir  string
	fsys fs.FS
	err  error
}

// Open opens a file as os.DirFS does
func (r rootFS) Open(name string) (fs.File, error) {
	if r.err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: r.err}
	}
	return r.fsys.Open(name)
}

// Stat returns a file's info without opening it
func (r rootFS) Stat(name string) (fs.FileInfo, error) {
	if r.err != nil {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: r.err}
	}
	return fs.Stat(r.fsys, name)
}

// ReadDir lists a directory
func (r rootFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if r.err != nil {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: r.err}
	}
	return fs.ReadDir(r.fsys, name)
}

// ReadLink returns a symlink's target
func (r rootFS) ReadLink(name string) (string, error) {
	if r.err != nil {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: r.err}
	}
	return fs.ReadLink(r.fsys, name)
}

// Lstat returns a file's info without following a symlink
func (r rootFS) Lstat(name string) (fs.FileInfo, error) {
	if r.err != nil {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: r.err}
	}
	return fs.Lstat(r.fsys, name)
}

// OpenRegular opens a regular file, and returns an error wrapping paths.ErrNotRegular for anything else. The file it
// returns implements paths.RealPather where the system can tell the path of an open file. Something found at a path
// that is not absolute, such as a pipe or socket a race pointed the open at through /proc/self/fd, is refused without
// a paths.FoundError, as if nothing were there.
func (r rootFS) OpenRegular(name string) (fs.File, error) {
	if r.err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: r.err}
	}
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	f, err := openRegular(filepath.Join(r.dir, filepath.FromSlash(name)))
	var found *foundError
	if errors.As(err, &found) && !filepath.IsAbs(found.real) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: found.err}
	}
	if errors.As(err, &found) {
		real, rerr := rootPath(r.dir, found.real)
		return nil, &fs.PathError{Op: "open", Path: name, Err: &paths.FoundError{RealPath: real, OutsideRoot: rerr != nil, Err: found.err}}
	}
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	return regularFile{File: f, name: path.Base(name), dir: r.dir}, nil
}

// readDirReal lists a directory and returns the path it was listed at, with every symlink followed, as an absolute path
// from the root of the filesystem, or an error wrapping errors.ErrUnsupported where the system cannot tell it. When
// what was found is not a directory, the path is returned with the error, unless that path is not absolute, such as
// for a pipe or socket, which is reported as if nothing were found.
func (r rootFS) readDirReal(name string) ([]fs.DirEntry, string, error) {
	if r.err != nil {
		return nil, "", &fs.PathError{Op: "readdir", Path: name, Err: r.err}
	}
	if !fs.ValidPath(name) {
		return nil, "", &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrInvalid}
	}
	entries, real, err := readDirAt(filepath.Join(r.dir, filepath.FromSlash(name)))
	if real == "" || !filepath.IsAbs(real) {
		if err == nil {
			err = errors.New("no path was found")
		}
		return nil, "", &fs.PathError{Op: "readdir", Path: name, Err: err}
	}
	rooted, rerr := rootPath(r.dir, real)
	if rerr != nil {
		return nil, "", rerr
	}
	if err != nil {
		return nil, rooted, &fs.PathError{Op: "readdir", Path: name, Err: err}
	}
	return entries, rooted, nil
}

// ReportsRealPaths returns whether files opened through OpenRegular tell the paths they were found at
func (r rootFS) ReportsRealPaths() bool {
	return r.err == nil && reportsOpenPaths
}

// regularFile is a file rootFS.OpenRegular opened, named as the caller named it
type regularFile struct {
	*os.File
	name string
	dir  string
}

// Stat returns the file's info, with the name the caller opened it by
func (f regularFile) Stat() (fs.FileInfo, error) {
	info, err := f.File.Stat()
	if err != nil {
		return nil, err
	}
	return namedInfo{FileInfo: info, name: f.name}, nil
}

// RealPath returns the path the file was opened at, with every symlink followed, as an absolute path from the root of
// the filesystem, or paths.ErrOutsideRoot when that path is outside it
func (f regularFile) RealPath() (string, error) {
	real, err := openPath(f.File)
	if err != nil {
		return "", err
	}
	return rootPath(f.dir, real)
}

// rootPath returns a path of the system as an absolute path from the root of a filesystem rooted at dir, or
// paths.ErrOutsideRoot when it is outside dir
func rootPath(dir string, real string) (string, error) {
	rel, err := filepath.Rel(dir, real)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", paths.ErrOutsideRoot
	}
	return path.Join("/", filepath.ToSlash(rel)), nil
}

// foundError is returned by openRegular when it found a file it did not open, with the path of the system it is at
type foundError struct {
	real string
	err  error
}

// Error returns the error of the open
func (e *foundError) Error() string {
	return e.err.Error()
}

// namedInfo is file info with another name
type namedInfo struct {
	fs.FileInfo
	name string
}

// Name returns the name
func (i namedInfo) Name() string {
	return i.name
}

var (
	_ paths.RegularOpener = rootFS{}
	_ paths.RealPather    = regularFile{}

	// errNoOpenPath is returned by openPath where the system cannot tell the path of an open file
	errNoOpenPath = errors.ErrUnsupported
)
