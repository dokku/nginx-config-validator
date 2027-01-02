//go:build linux

package validator

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/dokku/nginx-config-validator/paths"
)

func TestRootFSSaysWhenProcIsMissing(t *testing.T) {
	root := writeFiles(t, map[string]string{"app.conf": "x;\n"})
	saved := procFD
	procFD = filepath.Join(t.TempDir(), "missing") + "/"
	defer func() { procFD = saved }()
	_, err := paths.OpenRegular(RootFS(root), "app.conf")
	if err == nil || !strings.Contains(err.Error(), "/proc to be mounted") {
		t.Errorf("the error should say /proc must be mounted, got %v", err)
	}
}

func TestRootFSSaysWhereANonRegularFileIs(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(root, "pipe"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"pipe", "dir"} {
		link := filepath.Join(root, target+"-link")
		if err := os.Symlink(filepath.Join(root, target), link); err != nil {
			t.Fatal(err)
		}
		_, err := paths.OpenRegular(RootFS(root), target+"-link")
		var found *paths.FoundError
		if !errors.As(err, &found) || !errors.Is(err, paths.ErrNotRegular) {
			t.Fatalf("%s: got %v, want a paths.FoundError for a file that is not regular", target, err)
		}
		if found.RealPath != "/"+target || found.OutsideRoot {
			t.Errorf("%s: the file was found at %q (outside %v), want /%s", target, found.RealPath, found.OutsideRoot, target)
		}
	}
	outside := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(outside, "pipe"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "pipe"), filepath.Join(root, "out")); err != nil {
		t.Fatal(err)
	}
	_, err := paths.OpenRegular(RootFS(root), "out")
	var found *paths.FoundError
	if !errors.As(err, &found) || !found.OutsideRoot || found.RealPath != "" {
		t.Errorf("a file found outside the root should say so without its path, got %v", err)
	}
}

func TestRootFSTellsWhereAListingFoundSomethingElse(t *testing.T) {
	root := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(root, "pipe"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "file"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"pipe", "file"} {
		if err := os.Symlink(filepath.Join(root, target), filepath.Join(root, target+"-link")); err != nil {
			t.Fatal(err)
		}
		_, real, err := RootFS(root).(rootFS).readDirReal(target + "-link")
		if err == nil || real != "/"+target {
			t.Errorf("%s: listing something that is not a directory should fail and tell where it is, got %q %v", target, real, err)
		}
	}
	if _, real, err := RootFS(root).(rootFS).readDirReal("missing"); err == nil || real != "" {
		t.Errorf("listing nothing should fail without a path, got %q %v", real, err)
	}
}

func TestRootFSRefusesADescriptorWithoutAPath(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	root := t.TempDir()
	if err := os.Symlink("/proc/self/fd/"+strconv.Itoa(int(reader.Fd())), filepath.Join(root, "fd")); err != nil {
		t.Fatal(err)
	}
	fsys := RootFS("/")
	name := strings.TrimPrefix(filepath.Join(root, "fd"), "/")

	_, err = paths.OpenRegular(fsys, name)
	var found *paths.FoundError
	if errors.As(err, &found) || errors.Is(err, paths.ErrOutsideRoot) || !errors.Is(err, paths.ErrNotRegular) {
		t.Errorf("opening a pipe through /proc/self/fd should be a plain refusal, got %v", err)
	}

	_, real, err := fsys.(rootFS).readDirReal(name)
	if err == nil || real != "" || errors.Is(err, paths.ErrOutsideRoot) {
		t.Errorf("listing a pipe through /proc/self/fd should fail as if nothing were found, got %q %v", real, err)
	}
}
