package validator

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/dokku/nginx-config-validator/paths"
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

	recorder := &recordingFS{fsys: os.DirFS("/")}
	for _, fsys := range []fs.FS{os.DirFS("/"), openOnlyFS{os.DirFS("/")}, RootFS("/"), recorder} {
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

	for _, name := range recorder.opened() {
		if strings.HasPrefix(name, "dev/") || strings.HasSuffix(name, "/pipe") || strings.HasSuffix(name, "/fifo") || strings.HasSuffix(name, "/pipes/a.conf") {
			t.Errorf("the check opened %s, which is not a regular file", name)
		}
	}
}

// recordingFS records every file it opens
type recordingFS struct {
	fsys  fs.FS
	mu    sync.Mutex
	names []string
}

func (r *recordingFS) Open(name string) (fs.File, error) {
	r.mu.Lock()
	r.names = append(r.names, name)
	r.mu.Unlock()
	return r.fsys.Open(name)
}
func (r *recordingFS) Stat(name string) (fs.FileInfo, error) { return fs.Stat(r.fsys, name) }
func (r *recordingFS) Lstat(name string) (fs.FileInfo, error) {
	return fs.Lstat(r.fsys, name)
}
func (r *recordingFS) ReadLink(name string) (string, error) { return fs.ReadLink(r.fsys, name) }
func (r *recordingFS) ReadDir(name string) ([]fs.DirEntry, error) {
	return fs.ReadDir(r.fsys, name)
}

// opened returns the names opened so far
func (r *recordingFS) opened() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string{}, r.names...)
}

func TestRootFSOpensOnlyRegularFiles(t *testing.T) {
	root := writeFiles(t, map[string]string{"file.conf": "x;\n"})
	if err := syscall.Mkfifo(filepath.Join(root, "pipe"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "file.conf"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	fsys := RootFS("/").(paths.RegularOpener)
	name := strings.TrimPrefix(root, "/")

	for _, regular := range []string{name + "/file.conf", name + "/link"} {
		f, err := fsys.OpenRegular(regular)
		if err != nil {
			t.Fatalf("%s: %v", regular, err)
		}
		data, err := io.ReadAll(f)
		f.Close()
		if err != nil || string(data) != "x;\n" {
			t.Errorf("%s: read %q, %v", regular, data, err)
		}
	}
	for _, other := range []string{name + "/pipe", "dev/null", name} {
		if _, err := fsys.OpenRegular(other); !errors.Is(err, paths.ErrNotRegular) {
			t.Errorf("%s: expected a not regular error, got %v", other, err)
		}
	}
	if _, err := fsys.OpenRegular(name + "/missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing file should not exist, got %v", err)
	}
}

func TestRootFSWhileAFileIsSwapped(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("only Linux opens without running a device's open")
	}
	e := newDokkuEnv(t)
	e.write(t, "{confd}/server.crt", "add_header X 1;\n")
	if err := syscall.Mkfifo(e.expand("{confd}/pipe"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := e.expand("{confd}/link")
	if err := os.Symlink(e.expand("{confd}/server.crt"), link); err != nil {
		t.Fatal(err)
	}

	stop := make(chan struct{})
	swapped := make(chan struct{})
	go func() {
		defer close(swapped)
		targets := []string{e.expand("{confd}/pipe"), "/dev/null", e.expand("{confd}/server.crt")}
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			next := link + ".next"
			os.Remove(next)
			if err := os.Symlink(targets[i%len(targets)], next); err == nil {
				os.Rename(next, link)
			}
		}
	}()
	defer func() {
		close(stop)
		<-swapped
	}()

	config := strings.Repeat("server { ssl_certificate {confd}/link; }\n", 5000)
	if _, err := checkWithin(t, e, RootFS("/"), config); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		if _, err := checkWithin(t, e, RootFS("/"), "include {confd}/link;"); err != nil && !strings.Contains(err.Error(), "is not a regular file") {
			t.Fatalf("unexpected error: %v", err)
		}
	}
}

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
