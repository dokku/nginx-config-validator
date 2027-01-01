package paths

import "errors"

// ErrOutsideRoot is returned by RealPath when a file was opened at a path outside the root of its filesystem, such as
// through an absolute symlink that points out of it
var ErrOutsideRoot = errors.New("the file was opened outside the root of the filesystem")

// RealPather is implemented by files that can tell the path they were opened at, with every symlink followed, as an
// absolute path from the root of their filesystem. RealPath returns an error wrapping errors.ErrUnsupported where the
// system cannot tell, and ErrOutsideRoot when the path is outside the root.
type RealPather interface {
	RealPath() (string, error)
}

// FoundError is returned by OpenRegular when it found a file but did not open it, such as a file that is not a regular
// file. RealPath is the path the file was found at, with every symlink followed, as RealPather.RealPath returns it, or
// empty when OutsideRoot is set.
type FoundError struct {
	RealPath    string
	OutsideRoot bool
	Err         error
}

// Error returns the error of the open
func (e *FoundError) Error() string {
	return e.Err.Error()
}

// Unwrap returns the error of the open
func (e *FoundError) Unwrap() error {
	return e.Err
}

// RealPathReporter is implemented by filesystems that may tell the paths files were found at, through RealPather and
// FoundError. ReportsRealPaths returns whether this one does.
type RealPathReporter interface {
	ReportsRealPaths() bool
}
