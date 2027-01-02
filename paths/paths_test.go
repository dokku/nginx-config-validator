package paths

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
)

func newTree(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"srv/app/static", "srv/other", "var/log/nginx"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	links := map[string]string{
		"srv/app/escape":      "../other",
		"srv/app/abs":         filepath.Join(root, "srv/other"),
		"srv/app/dangling":    filepath.Join(root, "srv/other/missing"),
		"srv/app/loop":        "loop",
		"srv/app/static/up":   "..",
		"srv/app/static/deep": "up/escape",
	}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestResolveFollowsSymlinks(t *testing.T) {
	root := newTree(t)
	checker := Checker{FS: os.DirFS("/"), Mode: Resolve}

	cases := map[string]string{
		"srv/app/static/x.html":    "srv/app/static/x.html",
		"srv/app/escape/x":         "srv/other/x",
		"srv/app/abs/x":            "srv/other/x",
		"srv/app/dangling/x":       "srv/other/missing/x",
		"srv/app/static/up/x":      "srv/app/x",
		"srv/app/static/deep/x":    "srv/other/x",
		"srv/app/missing/dir/file": "srv/app/missing/dir/file",
	}
	for in, want := range cases {
		got, err := checker.Resolve(filepath.Join(root, in))
		if err != nil {
			t.Errorf("Resolve(%s): %v", in, err)
			continue
		}
		if got != filepath.Join(root, want) {
			t.Errorf("Resolve(%s) = %s, want %s", in, got, filepath.Join(root, want))
		}
	}

	if _, err := checker.Resolve(filepath.Join(root, "srv/app/loop/x")); err == nil {
		t.Error("expected a symlink loop to fail")
	}
}

func TestResolveMatchesEvalSymlinks(t *testing.T) {
	root := newTree(t)
	checker := Checker{FS: os.DirFS("/"), Mode: Resolve}
	for _, in := range []string{"srv/app/static", "srv/app/escape", "srv/app/abs", "srv/app/static/up", "srv/app/static/deep"} {
		want, err := filepath.EvalSymlinks(filepath.Join(root, in))
		if err != nil {
			t.Fatal(err)
		}
		got, err := checker.Resolve(filepath.Join(root, in))
		if err != nil || got != want {
			t.Errorf("Resolve(%s) = %s, %v; EvalSymlinks gives %s", in, got, err, want)
		}
	}
}

func TestWithin(t *testing.T) {
	root := newTree(t)
	checker := Checker{FS: os.DirFS("/"), Mode: Resolve}
	app := filepath.Join(root, "srv/app")

	cases := []struct {
		path   string
		strict bool
		want   bool
	}{
		{"srv/app/static/x.html", false, true},
		{"srv/app", false, true},
		{"srv/app", true, false},
		{"srv/app/escape/x", false, false},
		{"srv/app/dangling/x", false, false},
		{"srv/appx/file", false, false},
		{"srv/app/static/up/x", false, true},
	}
	for _, tc := range cases {
		got, err := checker.Within(filepath.Join(root, tc.path), []string{app}, tc.strict)
		if err != nil {
			t.Fatalf("Within(%s): %v", tc.path, err)
		}
		if got != tc.want {
			t.Errorf("Within(%s, strict=%v) = %v, want %v", tc.path, tc.strict, got, tc.want)
		}
	}
}

func TestWithinSkipsTheRootDirectory(t *testing.T) {
	root := newTree(t)
	link := filepath.Join(root, "rootlink")
	if err := os.Symlink("/", link); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []Mode{Resolve, Lexical} {
		checker := Checker{FS: os.DirFS("/"), Mode: mode}
		if got, err := checker.Within("/etc/passwd", []string{"/"}, false); err != nil || !got {
			t.Errorf("mode %v: a directory written as / should hold every path, got %v, %v", mode, got, err)
		}
		for _, dirs := range [][]string{{link}, {root + "/rootlink/"}} {
			if mode == Lexical {
				continue
			}
			got, err := checker.Within("/etc/passwd", dirs, false)
			if err != nil || got {
				t.Errorf("mode %v: Within(/etc/passwd, %q) = %v, %v, want false since the directory only resolves to the root directory", mode, dirs, got, err)
			}
		}
		got, err := checker.Within(filepath.Join(root, "srv/app/x"), []string{link, filepath.Join(root, "srv/app")}, false)
		if err != nil || !got {
			t.Errorf("mode %v: a later directory should still be checked, got %v, %v", mode, got, err)
		}
	}
}

func TestLexicalIgnoresSymlinks(t *testing.T) {
	root := newTree(t)
	checker := Checker{FS: os.DirFS("/"), Mode: Lexical}
	got, err := checker.Within(filepath.Join(root, "srv/app/escape/x"), []string{filepath.Join(root, "srv/app")}, false)
	if err != nil || !got {
		t.Errorf("expected a lexical check to count srv/app/escape/x as inside srv/app, got %v, %v", got, err)
	}
}

func TestResolveNeedsReadLinkFS(t *testing.T) {
	checker := Checker{FS: fstest.MapFS{}, Mode: Resolve}
	if _, err := checker.Resolve("/etc/nginx"); err != nil {
		t.Errorf("fstest.MapFS implements ReadLinkFS, got %v", err)
	}

	checker = Checker{FS: noLinks{}, Mode: Resolve}
	if _, err := checker.Resolve("/etc/nginx"); err == nil {
		t.Error("expected an error for a filesystem without ReadLinkFS")
	}

	if _, err := (Checker{FS: noLinks{}, Mode: Lexical}).Resolve("etc/nginx"); err == nil {
		t.Error("expected a relative path to be refused")
	}
}

// noLinks is a filesystem that does not implement ReadLinkFS
type noLinks struct{}

func (noLinks) Open(name string) (fs.File, error) { return nil, fs.ErrNotExist }
