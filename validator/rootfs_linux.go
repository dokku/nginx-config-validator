//go:build linux

package validator

import (
	"errors"
	"io/fs"
	"os"
	"strconv"

	"github.com/dokku/nginx-config-validator/paths"
	"golang.org/x/sys/unix"
)

// openRegular opens a path with O_PATH, which neither blocks nor runs a device's open, checks the type of what it
// opened, and reopens only a regular file, through /proc/self/fd so that it is the same file
func openRegular(path string) (*os.File, error) {
	var fd int
	var err error
	for {
		fd, err = unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != unix.EINTR {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, paths.ErrNotRegular
	}
	f, err := os.OpenFile("/proc/self/fd/"+strconv.Itoa(fd), os.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		var pathErr *fs.PathError
		if errors.As(err, &pathErr) {
			return nil, pathErr.Err
		}
		return nil, err
	}
	return f, nil
}
