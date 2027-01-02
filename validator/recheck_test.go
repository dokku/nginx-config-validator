package validator

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/dokku/nginx-config-validator/paths"
	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/rules"
)

// swappedFS opens one file as a filesystem would after it was swapped for a symlink to another path between the include
// filters' check and the read: the file reports that path as its real path
type swappedFS struct {
	fs.FS
	name string
	real string
}

func (s swappedFS) Stat(name string) (fs.FileInfo, error)      { return fs.Stat(s.FS, name) }
func (s swappedFS) ReadDir(name string) ([]fs.DirEntry, error) { return fs.ReadDir(s.FS, name) }
func (s swappedFS) ReadLink(name string) (string, error)       { return fs.ReadLink(s.FS, name) }
func (s swappedFS) Lstat(name string) (fs.FileInfo, error)     { return fs.Lstat(s.FS, name) }
func (s swappedFS) OpenRegular(name string) (fs.File, error) {
	f, err := paths.OpenRegular(s.FS, name)
	if err != nil || name != s.name {
		return f, err
	}
	return realPathFile{File: f, real: s.real}, nil
}

// realPathFile is a file that reports a given real path
type realPathFile struct {
	fs.File
	real string
}

func (r realPathFile) RealPath() (string, error) { return r.real, nil }

func TestIncludeIsCheckedAgainAtTheOpenedPath(t *testing.T) {
	e := newDokkuEnv(t)
	included := e.write(t, "{confd}/extra.conf", "add_header X 1;\n")
	entry := e.write(t, "{base}/check/nginx.conf", "server { include {confd}/extra.conf; }")
	in := func(real string) Input {
		fsys := swappedFS{FS: os.DirFS("/"), name: strings.TrimPrefix(included, "/"), real: real}
		return Input{FS: fsys, Entry: entry, Context: "http", ConfRoot: e.confRoot}
	}

	report, err := Check(context.Background(), in(e.expand("{outside}/evil.conf")), e.app(true, false))
	if err != nil {
		t.Fatal(err)
	}
	if report.Allowed || !hasFinding(report, "include-path", "{outside}/evil.conf", e) {
		t.Fatalf("an include opened outside the include directories was allowed: %s", describe(report))
	}

	report, err = Check(context.Background(), in(filepath.Join(e.confRoot, "other.conf")), e.app(true, false))
	if err != nil {
		t.Fatal(err)
	}
	if !report.Allowed {
		t.Fatalf("an include opened inside the include directories was refused: %s", describe(report))
	}

	p := e.app(true, false)
	p.Paths.Check = string(paths.Lexical)
	report, err = Check(context.Background(), in(e.expand("{outside}/evil.conf")), p)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Allowed {
		t.Fatalf("the lexical path check should not check the opened path: %s", describe(report))
	}
}

// hasFinding returns whether a report has a finding from a rule whose message names a path
func hasFinding(report *Report, rule string, path string, e dokkuEnv) bool {
	for _, f := range report.Findings {
		if f.RuleID == rule && strings.Contains(f.Message, e.expand(path)) {
			return true
		}
	}
	return false
}

// raceFS is a filesystem where opening one path fails with openErr, as when the file is swapped for something else
// between the include filters' check and the open. With swapBack unset the path is a symlink to target from the open
// on; with it set the path is back to the regular file by the time anything looks again.
type raceFS struct {
	fs.FS
	name     string
	target   string
	openErr  error
	swapBack bool
	swapped  *bool
}

func (r raceFS) Stat(name string) (fs.FileInfo, error)      { return fs.Stat(r.FS, name) }
func (r raceFS) ReadDir(name string) ([]fs.DirEntry, error) { return fs.ReadDir(r.FS, name) }
func (r raceFS) ReadLink(name string) (string, error) {
	if name == r.name && *r.swapped {
		return r.target, nil
	}
	return fs.ReadLink(r.FS, name)
}
func (r raceFS) Lstat(name string) (fs.FileInfo, error) {
	if name == r.name && *r.swapped {
		return symlinkInfo{}, nil
	}
	return fs.Lstat(r.FS, name)
}
func (r raceFS) ReportsRealPaths() bool { return true }
func (r raceFS) OpenRegular(name string) (fs.File, error) {
	if name == r.name {
		*r.swapped = !r.swapBack
		return nil, &fs.PathError{Op: "open", Path: name, Err: r.openErr}
	}
	return paths.OpenRegular(r.FS, name)
}

// symlinkInfo describes a symlink
type symlinkInfo struct{}

func (symlinkInfo) Name() string       { return "link" }
func (symlinkInfo) Size() int64        { return 0 }
func (symlinkInfo) Mode() fs.FileMode  { return fs.ModeSymlink | 0o777 }
func (symlinkInfo) ModTime() time.Time { return time.Time{} }
func (symlinkInfo) IsDir() bool        { return false }
func (symlinkInfo) Sys() any           { return nil }

func TestSwappedIncludeTellsNothingAboutTheFile(t *testing.T) {
	e := newDokkuEnv(t)
	big := e.write(t, "{confd}/big.conf", strings.Repeat("add_header X 1;\n", 100))
	entry := e.write(t, "{base}/check/nginx.conf", "server { include {confd}/big.conf; }")
	fsys := swappedFS{FS: os.DirFS("/"), name: strings.TrimPrefix(big, "/"), real: e.expand("{outside}/secret")}
	in := Input{FS: fsys, Entry: entry, Context: "http", ConfRoot: e.confRoot}
	limits := DefaultLimits
	limits.MaxBytes = 500
	report, err := CheckWith(context.Background(), in, e.app(true, false), rules.Catalog(), limits)
	if err != nil {
		t.Fatalf("the size of a file opened outside the include directories was told: %v", err)
	}
	if report.Allowed || !hasFinding(report, "include-path", "{outside}/secret", e) {
		t.Fatalf("an include opened outside the include directories was allowed: %s", describe(report))
	}

	e.write(t, "{confd}/racy.conf", "add_header X 1;\n")
	entry = e.write(t, "{base}/check/nginx.conf", "server { include {confd}/racy.conf; }")
	outside := e.expand("{outside}/pipe")
	notRegular := &paths.FoundError{RealPath: outside, Err: paths.ErrNotRegular}
	for _, swapBack := range []bool{false, true} {
		swapped := false
		fsys := raceFS{FS: os.DirFS("/"), name: strings.TrimPrefix(e.expand("{confd}/racy.conf"), "/"), target: outside, openErr: notRegular, swapBack: swapBack, swapped: &swapped}
		report, err = Check(context.Background(), Input{FS: fsys, Entry: entry, Context: "http", ConfRoot: e.confRoot}, e.app(true, false))
		if err != nil {
			t.Fatalf("swap back %v: the type of a file swapped in outside the include directories was told: %v", swapBack, err)
		}
		if report.Allowed || !hasFinding(report, "include-path", "{outside}/pipe", e) {
			t.Fatalf("swap back %v: an include swapped out of the include directories was allowed: %s", swapBack, describe(report))
		}
	}

	swapped := false
	missing := raceFS{FS: os.DirFS("/"), name: strings.TrimPrefix(e.expand("{confd}/racy.conf"), "/"), target: outside, openErr: fs.ErrNotExist, swapBack: true, swapped: &swapped}
	_, err = Check(context.Background(), Input{FS: missing, Entry: entry, Context: "http", ConfRoot: e.confRoot}, e.app(true, false))
	if err == nil || err.Error() != "unable to read "+e.expand("{confd}/racy.conf") {
		t.Fatalf("a failed include open should not say why, got %v", err)
	}
}

func TestSymlinkedIncludeAtWarnIsReportedOnce(t *testing.T) {
	e := newDokkuEnv(t)
	e.write(t, "{outside}/extra.conf", "add_header X 1;\n")
	e.symlink(t, "{outside}/extra.conf", "{confd}/extra.conf")
	entry := e.write(t, "{base}/check/nginx.conf", "server { include {confd}/extra.conf; }")
	p := e.app(true, false)
	p.Rules["include-path"] = policy.RuleConfig{Action: policy.ActionWarn}
	report, err := Check(context.Background(), Input{FS: RootFS("/"), Entry: entry, Context: "http", ConfRoot: e.confRoot}, p)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, f := range report.Findings {
		if f.RuleID == "include-path" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("got %d include-path findings, want 1: %s", count, describe(report))
	}
}

func TestRootFSUnderASymlinkedDirectory(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(base, "real")
	outside := filepath.Join(base, "outside")
	for _, dir := range []string{filepath.Join(real, "etc"), outside} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(real, "etc", "extra.conf"), []byte("add_header X 1;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "host.conf"), []byte("add_header X 1;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(real, "etc", "nginx.conf"), []byte("server { include /etc/extra.conf; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(real, "etc", "escape.conf"), []byte("server { include /etc/host.conf; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "host.conf"), filepath.Join(real, "etc", "host.conf")); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}

	p := &policy.Policy{Version: 1, Paths: policy.Paths{Include: []string{"/etc"}}}
	lexical := &policy.Policy{Version: 1, Paths: policy.Paths{Include: []string{"/etc"}, Check: string(paths.Lexical)}}
	in := func(entry string) Input {
		return Input{FS: RootFS(link), Entry: entry, Context: "http", ConfRoot: "/etc"}
	}
	for _, pol := range []*policy.Policy{p, lexical} {
		report, err := Check(context.Background(), in("/etc/nginx.conf"), pol)
		if err != nil || !report.Allowed {
			t.Fatalf("a config under a symlinked root failed with %s: %v %s", pol.PathMode(), err, describe(report))
		}
	}
	if _, err := Load(context.Background(), in("/etc/escape.conf"), DefaultLimits); err != nil {
		t.Fatalf("load should not check where files were opened: %v", err)
	}
	if report, err := Check(context.Background(), in("/etc/escape.conf"), lexical); err != nil || !report.Allowed {
		t.Fatalf("the lexical check should not check where files were opened: %v %s", err, describe(report))
	}
	if runtime.GOOS != "linux" {
		return
	}
	escape := &policy.Policy{Version: 1, Paths: policy.Paths{Include: []string{"/etc", outside}}}
	_, err = Check(context.Background(), in("/etc/escape.conf"), escape)
	if err == nil || strings.Contains(err.Error(), base) {
		t.Fatalf("an include opened outside the root should fail without naming host paths, got %v", err)
	}
}

func TestFailedIncludeOpenKeepsItsReason(t *testing.T) {
	e := newDokkuEnv(t)
	e.write(t, "{confd}/racy.conf", "add_header X 1;\n")
	entry := e.write(t, "{base}/check/nginx.conf", "server { include {confd}/racy.conf; }")
	name := strings.TrimPrefix(e.expand("{confd}/racy.conf"), "/")

	swapped := false
	hidden := raceFS{FS: os.DirFS("/"), name: name, openErr: fs.ErrNotExist, swapBack: true, swapped: &swapped}
	_, err := Check(context.Background(), Input{FS: hidden, Entry: entry, Context: "http", ConfRoot: e.confRoot}, e.app(true, false))
	if err == nil || !errors.Is(err, fs.ErrNotExist) || strings.Contains(err.Error(), "not exist") {
		t.Fatalf("a failed include open should keep its reason for errors.Is but not say it, got %v", err)
	}

	told := noRealPathsFS{hidden}
	_, err = Check(context.Background(), Input{FS: told, Entry: entry, Context: "http", ConfRoot: e.confRoot}, e.app(true, false))
	if err == nil || !strings.Contains(err.Error(), "not exist") {
		t.Fatalf("a filesystem that cannot tell where files are found should keep the reason, got %v", err)
	}
}

// noRealPathsFS is a raceFS that cannot tell where files are found, as RootFS on macOS, the BSDs or Windows
type noRealPathsFS struct {
	raceFS
}

func (noRealPathsFS) ReportsRealPaths() bool { return false }

func TestIncludePatternFindingsReadTwiceAreReportedOnce(t *testing.T) {
	e := newDokkuEnv(t)
	e.write(t, "{outside}/extra.conf", "add_header X 1;\n")
	e.symlink(t, "{outside}/extra.conf", "{confd}/extra.conf")
	e.write(t, "{confd}/twice.inc", "include {confd}/extra*.conf;\n")
	configs := map[string]string{
		"two includes on one line": "server { include {confd}/extra*.conf; include {confd}/extra*.conf; }",
		"a file included twice":    "server { include {confd}/twice.inc; include {confd}/twice.inc; }",
	}
	for name, config := range configs {
		entry := e.write(t, "{base}/check/nginx.conf", config)
		p := e.app(true, false)
		p.Rules["include-path"] = policy.RuleConfig{Action: policy.ActionWarn}
		report, err := Check(context.Background(), Input{FS: RootFS("/"), Entry: entry, Context: "http", ConfRoot: e.confRoot}, p)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		seen := map[string]int{}
		for _, f := range report.Findings {
			seen[fmt.Sprintf("%s:%d %s %s", f.File, f.Line, f.RuleID, f.Message)]++
		}
		for finding, count := range seen {
			if count > 1 {
				t.Errorf("%s: %q was reported %d times", name, finding, count)
			}
		}
	}
}
