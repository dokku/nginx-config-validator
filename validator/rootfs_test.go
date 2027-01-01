package validator

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/paths"
	"github.com/dokku/nginx-config-validator/policy"
)

// plainFS is a filesystem that can open files and read symlinks, but not stat a file without opening it
type plainFS struct {
	fsys fs.FS
}

func (p plainFS) Open(name string) (fs.File, error)      { return p.fsys.Open(name) }
func (p plainFS) ReadLink(name string) (string, error)   { return fs.ReadLink(p.fsys, name) }
func (p plainFS) Lstat(name string) (fs.FileInfo, error) { return fs.Lstat(p.fsys, name) }

func TestCheckNeedsAStatFS(t *testing.T) {
	root := writeFiles(t, map[string]string{"app.conf": "x;\n"})
	if _, err := Check(context.Background(), Input{FS: plainFS{os.DirFS("/")}, Entry: filepath.Join(root, "app.conf")}, &policy.Policy{Version: 1}); err == nil {
		t.Error("a filesystem that cannot stat files without opening them should be refused")
	}
}

func TestRootFSRefusesARelativeDirectory(t *testing.T) {
	root := writeFiles(t, map[string]string{"app.conf": "x;\n"})
	for _, dir := range []string{"", ".", "relative/dir"} {
		fsys := RootFS(dir)
		if _, err := fs.Stat(fsys, "app.conf"); err == nil || !strings.Contains(err.Error(), "absolute directory") {
			t.Errorf("RootFS(%q).Stat should be refused, got %v", dir, err)
		}
		if _, err := paths.OpenRegular(fsys, strings.TrimPrefix(filepath.Join(root, "app.conf"), "/")); err == nil || !strings.Contains(err.Error(), "absolute directory") {
			t.Errorf("RootFS(%q).OpenRegular should be refused, got %v", dir, err)
		}
		if _, err := Check(context.Background(), Input{FS: fsys, Entry: filepath.Join(root, "app.conf"), Context: "http"}, &policy.Policy{Version: 1}); err == nil {
			t.Errorf("a check through RootFS(%q) should fail", dir)
		}
	}
}

func TestRootFSNamesAnOpenedFileAsItWasOpened(t *testing.T) {
	root := writeFiles(t, map[string]string{"real.conf": "x;\n"})
	if err := os.Symlink(filepath.Join(root, "real.conf"), filepath.Join(root, "link.conf")); err != nil {
		t.Skip("symlinks are not available: ", err)
	}
	f, err := paths.OpenRegular(RootFS(root), "link.conf")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if info.Name() != "link.conf" {
		t.Errorf("the file should be named as it was opened, got %q", info.Name())
	}
	if !info.Mode().IsRegular() || info.Size() != 3 {
		t.Errorf("the file's info should be the file's, got %v %d", info.Mode(), info.Size())
	}

	pather, ok := f.(paths.RealPather)
	if !ok {
		t.Fatal("a file RootFS opens should tell its real path")
	}
	real, err := pather.RealPath()
	if runtime.GOOS != "linux" {
		if !errors.Is(err, errors.ErrUnsupported) {
			t.Errorf("only Linux can tell a file's real path, got %q %v", real, err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if real != "/real.conf" {
		t.Errorf("the real path should follow the symlink from the root, got %q", real)
	}
}

func TestGlobFSRefusesDirectories(t *testing.T) {
	root := writeFiles(t, map[string]string{"conf.d/a.conf": "x;\n"})
	rel := strings.TrimPrefix(root, "/")
	for _, fsys := range []fs.FS{os.DirFS("/"), RootFS("/")} {
		g := &globFS{fsys: fsys, seen: new(int), max: 1000}
		if _, err := g.Open(rel + "/conf.d"); err == nil {
			t.Errorf("%T: globFS should not open a directory", fsys)
		}
		if f, err := g.Open(rel + "/conf.d/a.conf"); err != nil {
			t.Errorf("%T: globFS should open a regular file, got %v", fsys, err)
		} else {
			f.Close()
		}
		matches, err := fs.Glob(g, rel+"/conf.d/*.conf")
		if err != nil || len(matches) != 1 {
			t.Errorf("%T: the glob should still match, got %v %v", fsys, matches, err)
		}
	}
}

func TestRootFSTakesTheRoot(t *testing.T) {
	cases := []struct {
		dir  string
		want bool
	}{{"/", true}, {string(filepath.Separator), true}, {"", false}, {".", false}, {"relative/dir", false}}
	for _, tc := range cases {
		if got := rooted(tc.dir); got != tc.want {
			t.Errorf("rooted(%q) = %v, want %v", tc.dir, got, tc.want)
		}
	}
	if _, err := fs.Stat(RootFS("/"), "."); err != nil {
		t.Errorf("RootFS(\"/\") should work on every system, got %v", err)
	}
}
