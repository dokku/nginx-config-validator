//go:build !unix

package validator

import (
	"errors"
	"io/fs"
	"os"

	"github.com/dokku/nginx-config-validator/paths"
)

// openRegular checks that a path is a regular file, then opens it and checks again
func openRegular(path string) (*os.File, error) {
	info, err := os.Stat(path)
	if err == nil && !info.Mode().IsRegular() {
		err = paths.ErrNotRegular
	}
	if err != nil {
		var pathErr *fs.PathError
		if errors.As(err, &pathErr) {
			return nil, pathErr.Err
		}
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		var pathErr *fs.PathError
		if errors.As(err, &pathErr) {
			return nil, pathErr.Err
		}
		return nil, err
	}
	info, err = f.Stat()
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
