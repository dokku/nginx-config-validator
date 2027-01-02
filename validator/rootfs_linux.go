//go:build linux

package validator

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strconv"

	"github.com/dokku/nginx-config-validator/paths"
	"golang.org/x/sys/unix"
)

// procFD is where the open file descriptors of the process are listed
var procFD = "/proc/self/fd/"

// openRegular opens a path with O_PATH, which neither blocks nor runs a device's open, checks the type of what it
// opened, and reopens only a regular file, through /proc/self/fd so that it is the same file. For anything else it
// returns a *foundError with the path the file was found at, taken from the same descriptor.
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
		real, err := os.Readlink(procFD + strconv.Itoa(fd))
		if err != nil {
			return nil, fmt.Errorf("unable to tell where it is, which needs /proc to be mounted: %v", err)
		}
		return nil, &foundError{real: real, err: paths.ErrNotRegular}
	}
	f, err := os.OpenFile(procFD+strconv.Itoa(fd), os.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		var pathErr *fs.PathError
		if errors.As(err, &pathErr) {
			err = pathErr.Err
		}
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("unable to reopen it through %s, which needs /proc to be mounted: %v", procFD, err)
		}
		return nil, err
	}
	return f, nil
}

// openPath returns the path an open file is at, from /proc/self/fd
func openPath(f *os.File) (string, error) {
	path, err := os.Readlink(procFD + strconv.Itoa(int(f.Fd())))
	if err != nil {
		return "", fmt.Errorf("unable to tell where %s is, which needs /proc to be mounted: %v", f.Name(), err)
	}
	return path, nil
}

// reportsOpenPaths is whether openPath can tell the path of an open file on this system
const reportsOpenPaths = true

// readDirAt opens a path with O_PATH, which neither blocks nor runs a device's open, reads the path it is at from
// /proc/self/fd, and only then reopens it as a directory and lists it, so the path is known whatever was found. The
// path is returned with the error when what was found is not a directory, and is empty when nothing was found.
func readDirAt(path string) ([]fs.DirEntry, string, error) {
	var fd int
	var err error
	for {
		fd, err = unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != unix.EINTR {
			break
		}
	}
	if err != nil {
		return nil, "", err
	}
	defer unix.Close(fd)
	link := procFD + strconv.Itoa(fd)
	real, err := os.Readlink(link)
	if err != nil {
		return nil, "", fmt.Errorf("unable to tell where it is, which needs /proc to be mounted: %v", err)
	}
	var dir int
	for {
		dir, err = unix.Open(link, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != unix.EINTR {
			break
		}
	}
	if err != nil {
		return nil, real, err
	}
	f := os.NewFile(uintptr(dir), path)
	defer f.Close()
	entries, err := f.ReadDir(-1)
	if err != nil {
		return nil, real, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	return entries, real, nil
}
