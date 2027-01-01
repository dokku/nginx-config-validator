package lsp

import (
	"bytes"
	"io"
	"io/fs"
	"sync"
	"time"

	"github.com/dokku/nginx-config-validator/paths"
)

// Overlay is a filesystem rooted at / that serves the editor's text for open files and passes everything else to a
// base filesystem. Only the contents of open files change: ReadLink, Lstat and directory listings always come from the
// base filesystem, so symlinks are resolved as they are on disk and a file that was never saved is not matched by an
// include glob.
type Overlay struct {
	base  fs.ReadLinkFS
	mu    sync.RWMutex
	files map[string][]byte
}

// NewOverlay returns an overlay over base with no open files
func NewOverlay(base fs.ReadLinkFS) *Overlay {
	return &Overlay{base: base, files: map[string][]byte{}}
}

// Set serves text for the file at an io/fs path, in place of its contents in the base filesystem
func (o *Overlay) Set(name string, text []byte) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.files[name] = append([]byte(nil), text...)
}

// Delete stops serving the editor's text for the file at an io/fs path
func (o *Overlay) Delete(name string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.files, name)
}

// text returns the editor's text for an io/fs path, if the file is open
func (o *Overlay) text(name string) ([]byte, bool) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	text, ok := o.files[name]
	return text, ok
}

// Open opens a file, serving the editor's text when it is open
func (o *Overlay) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	if text, ok := o.text(name); ok {
		return &memFile{info: memInfo{name: baseName(name), size: int64(len(text))}, reader: bytes.NewReader(text)}, nil
	}
	return o.base.Open(name)
}

// OpenRegular opens a regular file, serving the editor's text when it is open, and opens anything else in the base
// filesystem with paths.OpenRegular, so a named pipe or device is never opened when the base filesystem is
// validator.RootFS
func (o *Overlay) OpenRegular(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	if text, ok := o.text(name); ok {
		return &memFile{info: memInfo{name: baseName(name), size: int64(len(text))}, reader: bytes.NewReader(text)}, nil
	}
	return paths.OpenRegular(o.base, name)
}

// ReportsRealPaths returns whether the base filesystem tells the paths files were found at
func (o *Overlay) ReportsRealPaths() bool {
	reporter, ok := o.base.(paths.RealPathReporter)
	return ok && reporter.ReportsRealPaths()
}

// Stat describes a file, as a regular file of the editor's text's size when it is open
func (o *Overlay) Stat(name string) (fs.FileInfo, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrInvalid}
	}
	if text, ok := o.text(name); ok {
		return memInfo{name: baseName(name), size: int64(len(text))}, nil
	}
	return fs.Stat(o.base, name)
}

// ReadLink returns a symlink's target from the base filesystem
func (o *Overlay) ReadLink(name string) (string, error) {
	return o.base.ReadLink(name)
}

// Lstat describes a file without following a final symlink, from the base filesystem
func (o *Overlay) Lstat(name string) (fs.FileInfo, error) {
	return o.base.Lstat(name)
}

// baseName returns the last element of an io/fs path
func baseName(name string) string {
	for i := len(name) - 1; i >= 0; i-- {
		if name[i] == '/' {
			return name[i+1:]
		}
	}
	return name
}

// memFile is an open file that reads the editor's text
type memFile struct {
	info   memInfo
	reader *bytes.Reader
}

// Stat describes the file
func (f *memFile) Stat() (fs.FileInfo, error) {
	return f.info, nil
}

// Read reads the editor's text
func (f *memFile) Read(p []byte) (int, error) {
	return f.reader.Read(p)
}

// Close does nothing
func (f *memFile) Close() error {
	return nil
}

// memInfo describes an open file as a regular file
type memInfo struct {
	name string
	size int64
}

// Name returns the file's base name
func (i memInfo) Name() string { return i.name }

// Size returns the length of the editor's text
func (i memInfo) Size() int64 { return i.size }

// Mode returns a regular file's mode
func (i memInfo) Mode() fs.FileMode { return 0o644 }

// ModTime returns the zero time
func (i memInfo) ModTime() time.Time { return time.Time{} }

// IsDir returns false
func (i memInfo) IsDir() bool { return false }

// Sys returns nil
func (i memInfo) Sys() any { return nil }

var _ fs.ReadLinkFS = (*Overlay)(nil)
var _ fs.StatFS = (*Overlay)(nil)
var _ paths.RegularOpener = (*Overlay)(nil)
var _ io.Reader = (*memFile)(nil)
