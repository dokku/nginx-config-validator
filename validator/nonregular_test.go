package validator

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dokku/nginx-config-validator/policy"
)

// openOnlyFS is a filesystem that lists a directory only by opening it, as a filesystem without io/fs.ReadDirFS does
type openOnlyFS struct {
	fsys fs.FS
}

func (o openOnlyFS) Open(name string) (fs.File, error) { return o.fsys.Open(name) }
func (o openOnlyFS) Stat(name string) (fs.FileInfo, error) {
	return fs.Stat(o.fsys, name)
}
func (o openOnlyFS) ReadLink(name string) (string, error) {
	return o.fsys.(fs.ReadLinkFS).ReadLink(name)
}
func (o openOnlyFS) Lstat(name string) (fs.FileInfo, error) {
	return o.fsys.(fs.ReadLinkFS).Lstat(name)
}

// checkWithin checks a config and fails the test if the check does not finish in time, so a check that blocks opening
// a file fails rather than hangs
func checkWithin(t *testing.T, e dokkuEnv, fsys fs.FS, config string) (*Report, error) {
	t.Helper()
	entry := filepath.Join(t.TempDir(), "nginx.conf")
	if err := os.WriteFile(entry, []byte(e.expand(config)), 0o644); err != nil {
		t.Fatal(err)
	}
	type result struct {
		report *Report
		err    error
	}
	done := make(chan result, 1)
	go func() {
		in := Input{FS: fsys, Entry: entry, Context: "http", ConfRoot: e.confRoot}
		report, err := Check(context.Background(), in, e.app(true, false))
		done <- result{report, err}
	}()
	select {
	case r := <-done:
		return r.report, r.err
	case <-time.After(20 * time.Second):
		t.Fatalf("the check did not finish\nconfig: %s", e.expand(config))
		return nil, nil
	}
}

func TestNonRegularFilesAreNotOpened(t *testing.T) {
	e := newDokkuEnv(t)
	if err := os.MkdirAll(e.expand("{confd}/pipes"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, fifo := range []string{"{outside}/pipe", "{confd}/fifo", "{confd}/pipes/a.conf"} {
		if err := syscall.Mkfifo(e.expand(fifo), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	for _, fsys := range []fs.FS{os.DirFS("/"), openOnlyFS{os.DirFS("/")}} {
		for name, config := range map[string]string{
			"certificate in a named pipe": "server { ssl_certificate {outside}/pipe; }",
			"certificate in a device":     "server { ssl_certificate /dev/null; }",
		} {
			report, err := checkWithin(t, e, fsys, config)
			if err != nil || report.Allowed || !hasRule(report, "read-path") {
				t.Errorf("%T %s: expected a read-path finding, got %v %s", fsys, name, err, describe(report))
			}
		}

		report, err := checkWithin(t, e, fsys, "server { include {confd}/fifo/*.conf; }")
		if err != nil || !report.Allowed {
			t.Errorf("%T: a glob through a named pipe should match no files: %v %s", fsys, err, describe(report))
		}

		if _, err := checkWithin(t, e, fsys, "server { include {confd}/pipes/*.conf; }"); err == nil || !strings.Contains(err.Error(), "is not a regular file") {
			t.Errorf("%T: a glob matching a named pipe should fail the check as not a regular file, got %v", fsys, err)
		}
	}
}

// plainFS is a filesystem that can only open files
type plainFS struct {
	fsys fs.FS
}

func (p plainFS) Open(name string) (fs.File, error) { return p.fsys.Open(name) }

func TestCheckNeedsAStatFS(t *testing.T) {
	root := writeFiles(t, map[string]string{"app.conf": "x;\n"})
	if _, err := Check(context.Background(), Input{FS: plainFS{os.DirFS("/")}, Entry: filepath.Join(root, "app.conf")}, &policy.Policy{Version: 1}); err == nil {
		t.Error("a filesystem that cannot stat files without opening them should be refused")
	}
}
