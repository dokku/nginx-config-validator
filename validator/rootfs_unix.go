//go:build unix && !linux

package validator

import (
	"errors"
	"io/fs"
	"os"
	"syscall"

	"github.com/dokku/nginx-config-validator/paths"
)

// openRegular opens a path without blocking on a named pipe or taking a terminal, and closes it again unless it is a
// regular file. A device's open is still run.
func openRegular(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		var pathErr *fs.PathError
		if errors.As(err, &pathErr) {
			return nil, pathErr.Err
		}
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = paths.ErrNotRegular
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// openPath cannot tell the path of an open file on this system
func openPath(f *os.File) (string, error) {
	return "", errNoOpenPath
}

// reportsOpenPaths is whether openPath can tell the path of an open file on this system
const reportsOpenPaths = false

// readDirAt cannot tell the path of a listed directory on this system
func readDirAt(path string) ([]fs.DirEntry, string, error) {
	return nil, "", errNoOpenPath
}
