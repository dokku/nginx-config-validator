package validator

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dokku/nginx-config-validator/paths"
	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/rules"
)

// notRegularFS is a filesystem where files whose name contains a marker are not regular files when they are opened, as
// when a file a glob matched is swapped for something else before it is read
type notRegularFS struct {
	fs.FS
	marker string
}

func (n notRegularFS) Stat(name string) (fs.FileInfo, error)      { return fs.Stat(n.FS, name) }
func (n notRegularFS) ReadDir(name string) ([]fs.DirEntry, error) { return fs.ReadDir(n.FS, name) }
func (n notRegularFS) ReadLink(name string) (string, error)       { return fs.ReadLink(n.FS, name) }
func (n notRegularFS) Lstat(name string) (fs.FileInfo, error)     { return fs.Lstat(n.FS, name) }
func (n notRegularFS) OpenRegular(name string) (fs.File, error) {
	if strings.Contains(name, n.marker) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: paths.ErrNotRegular}
	}
	return paths.OpenRegular(n.FS, name)
}

// includeFindings returns the messages of a report's include-path findings
func includeFindings(report *Report) []string {
	messages := []string{}
	for _, f := range report.Findings {
		if f.RuleID == "include-path" {
			messages = append(messages, f.Message)
		}
	}
	return messages
}

func TestIncludeGlobsNeverNameTheFilesTheyMatch(t *testing.T) {
	e := newDokkuEnv(t)
	e.write(t, "{outside}/private/secret-name.conf", "add_header X 1;\n")
	e.write(t, "{base}/home/other/nginx.conf.d/secret-name.conf", "add_header X 1;\n")
	e.write(t, "{outside}/elsewhere/secret-name.conf", "add_header X 1;\n")
	e.symlink(t, "{outside}/private", "{confd}/link")
	e.symlink(t, "{outside}/elsewhere/secret-name.conf", "{confd}/secret-name-link.conf")

	for pattern, want := range map[string]string{
		"{confd}/link/*":               "include pattern {confd}/link/* lists a directory outside paths.include",
		"{confd}/lin*/*":               "include pattern {confd}/lin*/* lists a directory outside paths.include",
		"{base}/home/*/nginx.conf.d/*": "include pattern {base}/home/*/nginx.conf.d/* lists a directory outside paths.include",
		"{outside}/*/*.conf":           "include pattern {outside}/*/*.conf lists a directory outside paths.include",
		"{confd}/*.conf":               "a file matched by include pattern {confd}/*.conf is outside paths.include",
		"/*/*":                         "include pattern /*/* lists a directory outside paths.include",
	} {
		report, err := e.check(t, e.app(true, false), "http", "server { include "+pattern+"; }")
		if err != nil {
			t.Fatalf("%s: %v", pattern, err)
		}
		messages := includeFindings(report)
		if report.Allowed || len(messages) != 1 || messages[0] != e.expand(want) {
			t.Fatalf("%s: got %q, want the one refusal %q", pattern, messages, e.expand(want))
		}
		if strings.Contains(describe(report), "secret-name") {
			t.Fatalf("%s: the findings name a file the glob matched: %s", pattern, describe(report))
		}
	}
}

func TestIncludeGlobOutcomeDoesNotDependOnOutsideDirectories(t *testing.T) {
	e := newDokkuEnv(t)
	e.write(t, "{base}/home/other/secret.conf", "add_header X 1;\n")
	if err := os.MkdirAll(e.expand("{outside}/empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		e.write(t, "{outside}/full/"+name+".conf", "add_header X 1;\n")
	}
	limits := DefaultLimits
	limits.MaxGlobEntries = 5
	for _, patterns := range [][]string{
		{"{base}/home/other/s*", "{base}/home/other/x*", "{base}/home/missing/s*"},
		{"{outside}/full/*", "{outside}/empty/*", "{outside}/missing/*"},
	} {
		outcomes := []string{}
		for _, pattern := range patterns {
			entry := e.write(t, "{base}/check/nginx.conf", "server { include "+pattern+"; }")
			in := Input{FS: RootFS("/"), Entry: entry, Context: "http", ConfRoot: e.confRoot}
			report, err := CheckWith(context.Background(), in, e.app(true, false), rules.Catalog(), limits)
			if err != nil {
				t.Fatalf("%s: %v", pattern, err)
			}
			if report.Allowed {
				t.Fatalf("%s: an include glob over a directory outside the include directories was allowed", pattern)
			}
			outcomes = append(outcomes, strings.Replace(strings.Join(includeFindings(report), "\n"), e.expand(pattern), "PATTERN", 1))
		}
		for _, outcome := range outcomes[1:] {
			if outcome != outcomes[0] {
				t.Fatalf("the outcome depends on what is outside the include directories: %q", outcomes)
			}
		}
	}
}

func TestIncludeGlobsInWarnOrOffMode(t *testing.T) {
	e := newDokkuEnv(t)
	for _, name := range []string{"a", "b", "c"} {
		e.write(t, "{outside}/private/"+name+".conf", "add_header X 1;\n")
		e.symlink(t, "{outside}/private/"+name+".conf", "{confd}/"+name+".conf")
	}
	for _, pattern := range []string{"{confd}/*.conf", "{outside}/private/*.conf"} {
		p := e.app(true, false)
		p.Rules["include-path"] = policy.RuleConfig{Action: policy.ActionWarn}
		report, err := e.check(t, p, "http", "server { include "+pattern+"; }")
		if err != nil {
			t.Fatal(err)
		}
		if messages := includeFindings(report); len(messages) != 1 {
			t.Fatalf("%s: a glob at warn should report once, got %q", pattern, messages)
		}

		p.Rules["include-path"] = policy.RuleConfig{Action: policy.ActionOff}
		report, err = e.check(t, p, "http", "server { include "+pattern+"; }")
		if err != nil || len(includeFindings(report)) != 0 {
			t.Fatalf("%s: with include-path off every directory may be listed, got %v %s", pattern, err, describe(report))
		}
	}
}

func TestReadErrorsNameAnAllowedFile(t *testing.T) {
	e := newDokkuEnv(t)
	racy := e.write(t, "{confd}/racy.conf", "add_header X 1;\n")
	entry := e.write(t, "{base}/check/nginx.conf", "server { include {confd}/rac*.conf; }")
	in := Input{FS: notRegularFS{FS: os.DirFS("/"), marker: "racy"}, Entry: entry, Context: "http", ConfRoot: e.confRoot}
	_, err := Check(context.Background(), in, e.app(true, false))
	if err == nil || err.Error() != racy+" is not a regular file" {
		t.Fatalf("a failed read of a file inside the include directories should name it, got %v", err)
	}
}

func TestIncludeGlobsAreLimited(t *testing.T) {
	e := newDokkuEnv(t)
	for _, name := range []string{"a", "b", "c", "d", "e", "f"} {
		e.write(t, "{confd}/many/"+name+".conf", "add_header X 1;\n")
	}
	entry := e.write(t, "{base}/check/nginx.conf", "server { include {confd}/many/*.conf; }")
	in := Input{FS: os.DirFS("/"), Entry: entry, Context: "http", ConfRoot: e.confRoot}
	limits := DefaultLimits
	limits.MaxGlobEntries = 5
	if _, err := CheckWith(context.Background(), in, e.app(true, false), rules.Catalog(), limits); err == nil || !strings.Contains(err.Error(), "include globs look at more than 5") {
		t.Fatalf("a glob over more entries than the limit should fail the check, got %v", err)
	}
	if report, err := Check(context.Background(), in, e.app(true, false)); err != nil || !report.Allowed {
		t.Fatalf("a glob within the limit failed: %v %s", err, describe(report))
	}

	for i := 0; i < 20; i++ {
		for j := 0; j < 20; j++ {
			if err := os.MkdirAll(e.expand(fmt.Sprintf("{confd}/tree/%d/%d/x", i, j)), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	entry = e.write(t, "{base}/check/nginx.conf", "server { include {confd}/tree/*/*/*/*; }")
	in.Entry = entry
	limits.MaxGlobEntries = 300
	start := time.Now()
	if _, err := CheckWith(context.Background(), in, e.app(true, false), rules.Catalog(), limits); err == nil || !strings.Contains(err.Error(), "include globs look at more than 300") {
		t.Fatalf("a deep glob should reach the limit, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("a deep glob took %s to reach the limit", elapsed)
	}
}

func TestIncludeGlobsOnAHostWithManyApps(t *testing.T) {
	e := newDokkuEnv(t)
	home := e.expand("{base}/home")
	const apps = 2000
	for i := 0; i < apps; i++ {
		app := filepath.Join(home, fmt.Sprintf("app-%d", i))
		if err := os.MkdirAll(filepath.Join(app, "nginx.conf.d"), 0o755); err != nil {
			t.Fatal(err)
		}
		config := fmt.Sprintf("server { include %s/nginx.conf.d/*.conf; }\n", app)
		if err := os.WriteFile(filepath.Join(app, "nginx.conf"), []byte(config), 0o644); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"a", "b", "c"} {
			if err := os.WriteFile(filepath.Join(app, "nginx.conf.d", name+".conf"), []byte("add_header X 1;\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	entry := e.write(t, "{base}/check/nginx.conf", "include {base}/home/*/nginx.conf;\n")
	p := &policy.Policy{Version: 1, Paths: policy.Paths{Include: []string{home}}}
	limits := DefaultLimits
	limits.MaxFiles = apps*4 + 1
	limits.MaxFindings = apps * 10
	start := time.Now()
	report, err := CheckWith(context.Background(), Input{FS: RootFS("/"), Entry: entry, Context: "http", ConfRoot: e.confRoot}, p, rules.Catalog(), limits)
	if err != nil {
		t.Fatalf("a whole config of %d apps failed: %v", apps, err)
	}
	if len(includeFindings(report)) != 0 {
		t.Fatalf("a whole config of %d apps was refused: %q", apps, includeFindings(report)[:1])
	}
	if elapsed := time.Since(start); elapsed > 60*time.Second {
		t.Fatalf("a whole config of %d apps took %s", apps, elapsed)
	}
}

// swappedDirFS lists one directory as a filesystem would after it was swapped for a symlink to another directory
// between the include filters' check and the listing: the listing reports that directory's path
type swappedDirFS struct {
	fs.FS
	name string
	real string
	err  error
}

func (s swappedDirFS) Stat(name string) (fs.FileInfo, error)      { return fs.Stat(s.FS, name) }
func (s swappedDirFS) ReadDir(name string) ([]fs.DirEntry, error) { return fs.ReadDir(s.FS, name) }
func (s swappedDirFS) ReadLink(name string) (string, error)       { return fs.ReadLink(s.FS, name) }
func (s swappedDirFS) Lstat(name string) (fs.FileInfo, error)     { return fs.Lstat(s.FS, name) }
func (s swappedDirFS) readDirReal(name string) ([]fs.DirEntry, string, error) {
	entries, err := fs.ReadDir(s.FS, name)
	if name == s.name {
		if s.err != nil {
			return nil, s.real, s.err
		}
		return entries, s.real, err
	}
	return entries, "/" + name, err
}

func TestIncludeGlobIsCheckedAgainWhereItListed(t *testing.T) {
	e := newDokkuEnv(t)
	e.write(t, "{confd}/sub/a.conf", "add_header X 1;\n")
	entry := e.write(t, "{base}/check/nginx.conf", "server { include {confd}/sub/*.conf; }")
	fsys := swappedDirFS{FS: os.DirFS("/"), name: strings.TrimPrefix(e.expand("{confd}/sub"), "/"), real: e.expand("{outside}/private")}
	report, err := Check(context.Background(), Input{FS: fsys, Entry: entry, Context: "http", ConfRoot: e.confRoot}, e.app(true, false))
	if err != nil {
		t.Fatal(err)
	}
	want := e.expand("include pattern {confd}/sub/*.conf lists a directory outside paths.include")
	if messages := includeFindings(report); report.Allowed || len(messages) != 1 || messages[0] != want {
		t.Fatalf("a directory listed outside the include directories was allowed: %q", messages)
	}

	for _, swapped := range []error{syscall.ENOTDIR, fs.ErrNotExist} {
		fsys.err = swapped
		report, err = Check(context.Background(), Input{FS: fsys, Entry: entry, Context: "http", ConfRoot: e.confRoot}, e.app(true, false))
		if err != nil {
			t.Fatal(err)
		}
		if messages := includeFindings(report); report.Allowed || len(messages) != 1 || messages[0] != want {
			t.Fatalf("%v: something that is not a directory found outside the include directories was allowed: %q", swapped, messages)
		}
	}
}

func TestIncludeGlobOutsideTheRootFailsTheCheck(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "root")
	for _, dir := range []string{filepath.Join(root, "etc", "nginx"), filepath.Join(base, "etc", "nginx", "d")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(base, "etc", "nginx", "d", "bad.conf"), []byte("autoindex on;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../../etc/nginx/d", filepath.Join(root, "etc", "nginx", "conf.d")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "nginx", "nginx.conf"), []byte("http { include /etc/nginx/conf.d/*.conf; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p := &policy.Policy{Version: 1, Paths: policy.Paths{Include: []string{"/etc/nginx"}}}
	report, err := Check(context.Background(), Input{FS: RootFS(root), Entry: "/etc/nginx/nginx.conf", Context: "main", ConfRoot: "/etc/nginx"}, p)
	if runtime.GOOS != "linux" {
		return
	}
	if err == nil || !strings.Contains(err.Error(), "include pattern /etc/nginx/conf.d/*.conf lists a directory outside the root of the filesystem") || strings.Contains(err.Error(), base) {
		t.Fatalf("an include glob listing a directory outside the root should fail the check without naming host paths, got %v %s", err, describe(report))
	}
}

func TestIncludeGlobMessagesForRelativePatterns(t *testing.T) {
	e := newDokkuEnv(t)
	e.symlink(t, "{outside}", "{conf}/ext")
	report, err := e.check(t, e.app(true, false), "http", "server { include ext/*; }")
	if err != nil {
		t.Fatal(err)
	}
	want := e.expand("include pattern ext/*, read from the conf root {conf}, lists a directory outside paths.include")
	if messages := includeFindings(report); report.Allowed || len(messages) != 1 || messages[0] != want {
		t.Fatalf("got %q, want the one refusal %q", messages, want)
	}
}

func TestIncludeGlobMessagesForRelativePatternMatches(t *testing.T) {
	e := newDokkuEnv(t)
	e.write(t, "{outside}/secret-name.conf", "add_header X 1;\n")
	if err := os.MkdirAll(e.expand("{conf}/d"), 0o755); err != nil {
		t.Fatal(err)
	}
	e.symlink(t, "{outside}/secret-name.conf", "{conf}/d/secret-name.conf")
	report, err := e.check(t, e.app(true, false), "http", "server { include d/*.conf; }")
	if err != nil {
		t.Fatal(err)
	}
	want := e.expand("a file matched by include pattern d/*.conf, read from the conf root {conf}, is outside paths.include")
	if messages := includeFindings(report); report.Allowed || len(messages) != 1 || messages[0] != want {
		t.Fatalf("got %q, want the one refusal %q", messages, want)
	}
}

func TestIncludeGlobOutsideTheRootNamesTheConfRoot(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("only validator.RootFS on Linux tells where a directory was listed")
	}
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "root")
	for _, dir := range []string{filepath.Join(root, "etc", "nginx"), filepath.Join(base, "etc", "nginx", "d")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(base, "etc", "nginx", "d", "bad.conf"), []byte("autoindex on;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../../etc/nginx/d", filepath.Join(root, "etc", "nginx", "conf.d")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "nginx", "nginx.conf"), []byte("http { include conf.d/*.conf; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p := &policy.Policy{Version: 1, Paths: policy.Paths{Include: []string{"/etc/nginx"}}}
	report, err := Check(context.Background(), Input{FS: RootFS(root), Entry: "/etc/nginx/nginx.conf", Context: "main", ConfRoot: "/etc/nginx"}, p)
	if err == nil || !strings.Contains(err.Error(), "include pattern conf.d/*.conf, read from the conf root /etc/nginx, lists a directory outside the root of the filesystem") || strings.Contains(err.Error(), base) {
		t.Fatalf("a relative include glob listing a directory outside the root should name the conf root, got %v %s", err, describe(report))
	}
}

func TestIncludeGlobWithAMiddleWildcardChecksEverySibling(t *testing.T) {
	e := newDokkuEnv(t)
	e.write(t, "{confd}/a/site.conf", "add_header X 1;\n")
	e.write(t, "{outside}/file.conf", "add_header X 1;\n")
	e.symlink(t, "{outside}/file.conf", "{confd}/link")
	report, err := e.check(t, e.app(true, false), "http", "server { include {confd}/*/site.conf; }")
	if err != nil {
		t.Fatal(err)
	}
	want := e.expand("include pattern {confd}/*/site.conf lists a directory outside paths.include")
	if messages := includeFindings(report); report.Allowed || len(messages) != 1 || messages[0] != want {
		t.Fatalf("a sibling symlink to a file outside paths.include should refuse the include: got %q, want %q", messages, want)
	}
}
