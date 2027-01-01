package paths

import (
	"errors"
	"io/fs"
)

// RegularOpener is implemented by filesystems that open a file only when it is a regular file, without opening
// anything else, even when the file is swapped for a named pipe or device while it is being opened
type RegularOpener interface {
	OpenRegular(name string) (fs.File, error)
}

// ErrNotRegular is the error for a file that is not a regular file
var ErrNotRegular = errors.New("not a regular file")

// OpenRegular opens a regular file through a filesystem. A filesystem that implements RegularOpener never opens
// anything else. Any other filesystem must implement io/fs.StatFS: the file's type is checked before it is opened and
// again after, so a named pipe or device is not opened unless it replaces the regular file between the two.
func OpenRegular(fsys fs.FS, name string) (fs.File, error) {
	if opener, ok := fsys.(RegularOpener); ok {
		return opener.OpenRegular(name)
	}
	statFS, ok := fsys.(fs.StatFS)
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: name, Err: errors.New("the filesystem must implement io/fs.StatFS")}
	}
	info, err := statFS.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, &fs.PathError{Op: "open", Path: name, Err: ErrNotRegular}
	}
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	info, err = f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = &fs.PathError{Op: "open", Path: name, Err: ErrNotRegular}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
