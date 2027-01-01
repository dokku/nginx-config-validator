package validator

import (
	"io/fs"
	"os"
	"path/filepath"

	"github.com/dokku/nginx-config-validator/paths"
)

// RootFS returns a filesystem for the files under dir, as os.DirFS does, that also implements paths.RegularOpener:
// the check opens every config file and every file a read directive names with OpenRegular, which never opens a named
// pipe or device, even one swapped in while the file is opened. On Linux it opens the file with O_PATH, checks its
// type on that descriptor, and reopens only a regular file. Elsewhere it opens with O_NONBLOCK and O_NOCTTY and
// checks the type after, so a named pipe cannot block the check, but a device's open is still run.
func RootFS(dir string) fs.FS {
	return rootFS{dir: dir, fsys: os.DirFS(dir)}
}

// rootFS is the filesystem RootFS returns
type rootFS struct {
	dir  string
	fsys fs.FS
}

// Open opens a file as os.DirFS does
func (r rootFS) Open(name string) (fs.File, error) {
	return r.fsys.Open(name)
}

// Stat returns a file's info without opening it
func (r rootFS) Stat(name string) (fs.FileInfo, error) {
	return fs.Stat(r.fsys, name)
}

// ReadDir lists a directory
func (r rootFS) ReadDir(name string) ([]fs.DirEntry, error) {
	return fs.ReadDir(r.fsys, name)
}

// ReadLink returns a symlink's target
func (r rootFS) ReadLink(name string) (string, error) {
	return fs.ReadLink(r.fsys, name)
}

// Lstat returns a file's info without following a symlink
func (r rootFS) Lstat(name string) (fs.FileInfo, error) {
	return fs.Lstat(r.fsys, name)
}

// OpenRegular opens a regular file, and returns an error wrapping paths.ErrNotRegular for anything else
func (r rootFS) OpenRegular(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	f, err := openRegular(filepath.Join(r.dir, filepath.FromSlash(name)))
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	return f, nil
}

var _ paths.RegularOpener = rootFS{}
