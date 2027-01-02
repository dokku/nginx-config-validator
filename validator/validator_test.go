package validator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	nginxconfig "github.com/dokku/nginx-config-parser"
	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/rules"
)

// recordRule records every statement it sees and refuses directives named "refuse_me"
type recordRule struct {
	seen     *[]string
	refuseIn string
}

func (r recordRule) Meta() rules.Meta {
	return rules.Meta{ID: "record", Risk: policy.RiskHigh, DefaultAction: policy.ActionRefuse, Summary: "records statements"}
}

func (r recordRule) Statement(c *rules.Context, n *rules.Node) {
	*r.seen = append(*r.seen, fmt.Sprintf("%s:%s", strings.Join(n.BlockPath(c.Config.Root), "/"), n.Name()))
	if n.Name() == "refuse_me" {
		c.Report(n, "refused")
	}
}

func (r recordRule) Finish(c *rules.Context) {}

func (r recordRule) MayFollow(c *rules.Context, n *rules.Node, file string) bool {
	return r.refuseIn == "" || !strings.Contains(file, r.refuseIn)
}

func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func check(t *testing.T, root string, in Input, rule recordRule, limits Limits) (*Report, error) {
	t.Helper()
	in.FS = os.DirFS("/")
	if in.ConfRoot == "" {
		in.ConfRoot = root
	}
	return CheckWith(context.Background(), in, &policy.Policy{Version: 1}, []rules.Rule{rule}, limits)
}

func TestCheckExpandsIncludes(t *testing.T) {
	root := writeFiles(t, map[string]string{
		"app.conf":         "server {\n  include conf.d/*.conf;\n  location / { refuse_me; }\n}\n",
		"conf.d/a.conf":    "location /a { root /srv; }\n",
		"conf.d/b.conf":    "map $uri $x { include map.d/x.map; }\n",
		"map.d/x.map":      "/a 1;\n",
		"conf.d/.hid.conf": "hidden;\n",
	})

	seen := []string{}
	report, err := check(t, root, Input{Entry: filepath.Join(root, "app.conf"), Context: "http"}, recordRule{seen: &seen}, DefaultLimits)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}

	want := []string{
		"http:server", "http/server:include", "http/server:location", "http/server/location:root",
		"http/server:map", "http/server/map:include", "http/server/map:/a", "http/server:location", "http/server/location:refuse_me",
	}
	if strings.Join(seen, ",") != strings.Join(want, ",") {
		t.Errorf("seen %v\nwant %v", seen, want)
	}
	if report.Allowed || len(report.Findings) != 1 || report.Findings[0].Line != 3 {
		t.Errorf("unexpected report %+v", report)
	}
}

func TestCheckMarksValueBlockEntries(t *testing.T) {
	root := writeFiles(t, map[string]string{"app.conf": "map $uri $x { include m.map; }\n", "m.map": "/a 1;\n"})
	var entry *rules.Node
	rule := inspectRule{fn: func(n *rules.Node) {
		if n.Name() == "/a" {
			entry = n
		}
	}}
	_, err := CheckWith(context.Background(), Input{FS: os.DirFS("/"), Entry: filepath.Join(root, "app.conf"), ConfRoot: root, Context: "http"},
		&policy.Policy{Version: 1}, []rules.Rule{rule}, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if entry == nil || !entry.InValueBlock {
		t.Errorf("map entries from an included file should be marked as value block entries: %+v", entry)
	}
}

type inspectRule struct{ fn func(n *rules.Node) }

func (r inspectRule) Meta() rules.Meta {
	return rules.Meta{ID: "inspect", Risk: policy.RiskLow, DefaultAction: policy.ActionWarn, Summary: "inspects"}
}
func (r inspectRule) Statement(c *rules.Context, n *rules.Node) { r.fn(n) }
func (r inspectRule) Finish(c *rules.Context)                   {}

func TestCheckFollowsOnlyAllowedIncludes(t *testing.T) {
	root := writeFiles(t, map[string]string{"app.conf": "include secret/*.conf;\n", "secret/x.conf": "this is { not valid"})
	seen := []string{}
	if _, err := check(t, root, Input{Entry: filepath.Join(root, "app.conf"), Context: "http"}, recordRule{seen: &seen, refuseIn: "secret"}, DefaultLimits); err != nil {
		t.Fatalf("a refused include must not be read: %v", err)
	}
}

func TestCheckFailures(t *testing.T) {
	root := writeFiles(t, map[string]string{
		"cycle.conf":    "include cycle.conf;\n",
		"broken.conf":   "server {\n",
		"deep.conf":     "include deep1.conf;\n",
		"deep1.conf":    "include deep2.conf;\n",
		"deep2.conf":    "x;\n",
		"big.conf":      strings.Repeat("x;\n", 100),
		"many.conf":     "include many.d/*.conf;\n",
		"many.d/a.conf": "x;\n",
		"many.d/b.conf": "x;\n",
	})
	if err := os.Mkdir(filepath.Join(root, "dir.conf"), 0o755); err != nil {
		t.Fatal(err)
	}
	hasFIFO := mkfifo(t, filepath.Join(root, "pipe.conf"))

	cases := map[string]struct {
		entry  string
		limits Limits
	}{
		"missing":     {"missing.conf", DefaultLimits},
		"cycle":       {"cycle.conf", DefaultLimits},
		"parse error": {"broken.conf", DefaultLimits},
		"directory":   {"dir.conf", DefaultLimits},
		"named pipe":  {"pipe.conf", DefaultLimits},
		"depth":       {"deep.conf", Limits{MaxFiles: 10, MaxBytes: 1 << 20, MaxIncludeDepth: 1}},
		"bytes":       {"big.conf", Limits{MaxFiles: 10, MaxBytes: 100, MaxIncludeDepth: 10}},
		"files":       {"many.conf", Limits{MaxFiles: 2, MaxBytes: 1 << 20, MaxIncludeDepth: 10}},
	}
	if !hasFIFO {
		delete(cases, "named pipe")
	}
	for name, tc := range cases {
		seen := []string{}
		if _, err := check(t, root, Input{Entry: filepath.Join(root, tc.entry), Context: "http"}, recordRule{seen: &seen}, tc.limits); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestCheckRefusesBadInput(t *testing.T) {
	root := writeFiles(t, map[string]string{"app.conf": "x;\n"})
	seen := []string{}
	for name, in := range map[string]Input{
		"relative entry":     {Entry: "app.conf", Context: "http"},
		"unknown context":    {Entry: filepath.Join(root, "app.conf"), Context: "upstream"},
		"relative conf root": {Entry: filepath.Join(root, "app.conf"), Context: "http", ConfRoot: "conf"},
	} {
		if _, err := check(t, root, in, recordRule{seen: &seen}, DefaultLimits); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := CheckWith(ctx, Input{FS: os.DirFS("/"), Entry: filepath.Join(root, "app.conf")}, &policy.Policy{Version: 1}, nil, DefaultLimits); err == nil {
		t.Error("expected a cancelled context to fail the check")
	}
}

// TestCheckReadsLikeNginx checks that configs are read through nginx's read buffer: a 3000 byte parameter and a Lua
// string of 3000 bytes are accepted, as nginx accepts them, and a parameter that fills the 4096 byte buffer is refused
// with nginx's message
func TestCheckReadsLikeNginx(t *testing.T) {
	root := writeFiles(t, map[string]string{
		"long.conf":   "add_header X-Long " + strings.Repeat("a", 3000) + ";\n",
		"lua.conf":    "content_by_lua_block {\n  local s = \"" + strings.Repeat("a", 3000) + "\"\n}\n",
		"buffer.conf": "add_header X-Long " + strings.Repeat("a", 4096) + ";\n",
	})
	for entry, want := range map[string]string{"long.conf": "", "lua.conf": "", "buffer.conf": `too long parameter "aaaaaaaaaa..." started`} {
		seen := []string{}
		_, err := check(t, root, Input{Entry: filepath.Join(root, entry), Context: "location", ConfRoot: root}, recordRule{seen: &seen}, DefaultLimits)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: got %v, want %q", entry, err, want)
		}
	}
}

func TestCheckCaptureContextIsNotChecked(t *testing.T) {
	root := writeFiles(t, map[string]string{"app.conf": "x;\n", "other.conf": "refuse_me;\n"})
	seen := []string{}
	report, err := check(t, root, Input{Entry: filepath.Join(root, "app.conf"), Context: "http", CaptureContext: []string{filepath.Join(root, "other.conf")}}, recordRule{seen: &seen}, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Allowed {
		t.Errorf("capture context statements are not checked: %+v", report)
	}
}

func TestCheckOffRulesDoNotRun(t *testing.T) {
	root := writeFiles(t, map[string]string{"app.conf": "refuse_me;\n"})
	seen := []string{}
	p := &policy.Policy{Version: 1, Rules: map[string]policy.RuleConfig{"record": {Action: policy.ActionOff}}}
	report, err := CheckWith(context.Background(), Input{FS: os.DirFS("/"), Entry: filepath.Join(root, "app.conf"), ConfRoot: root}, p, []rules.Rule{recordRule{seen: &seen}}, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Allowed || len(seen) != 0 {
		t.Errorf("an off rule must not run: %+v %v", report, seen)
	}
}

func TestLoadPolicyRefusesUnknownRules(t *testing.T) {
	if _, err := LoadPolicy(strings.NewReader("version: 1\nrules:\n  no-such-rule: {action: off}\n")); err == nil {
		t.Error("expected an unknown rule to be refused")
	}
}

// cancelRule cancels the check's context on the first statement it sees, and counts the statements it sees after
type cancelRule struct {
	cancel context.CancelFunc
	after  *int
}

func (r cancelRule) Meta() rules.Meta {
	return rules.Meta{ID: "cancel", Risk: policy.RiskLow, DefaultAction: policy.ActionWarn, Summary: "cancels the check"}
}

func (r cancelRule) Statement(c *rules.Context, n *rules.Node) {
	if r.after != nil && *r.after >= 0 {
		*r.after++
		return
	}
	r.cancel()
	*r.after = 0
}

func (r cancelRule) Finish(c *rules.Context) {}

func TestCheckStopsDuringARule(t *testing.T) {
	root := writeFiles(t, map[string]string{"app.conf": strings.Repeat("server_tokens on;\n", 1000)})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	in := Input{FS: os.DirFS("/"), Entry: filepath.Join(root, "app.conf"), Context: "server", ConfRoot: root}
	after := -1
	_, err := CheckWith(ctx, in, &policy.Policy{Version: 1}, []rules.Rule{cancelRule{cancel: cancel, after: &after}}, DefaultLimits)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("CheckWith error = %v, want context.Canceled", err)
	}
	if after >= contextCheckInterval {
		t.Errorf("the rule saw %d statements after the context was cancelled, want fewer than %d", after, contextCheckInterval)
	}
}

// nested returns depth blocks nested in each other around body
func nested(depth int, body string) string {
	return strings.Repeat("location / {\n", depth) + body + strings.Repeat("}\n", depth)
}

func TestCheckLimitsBlockDepth(t *testing.T) {
	limits := DefaultLimits
	limits.MaxBlockDepth = 3
	root := writeFiles(t, map[string]string{
		"ok.conf":           nested(3, "x;\n"),
		"deep.conf":         nested(4, "x;\n"),
		"include.conf":      nested(2, "include include.d/*.conf;\n"),
		"include.d/a.conf":  nested(2, "x;\n"),
		"included.conf":     nested(2, "include included.d/*.conf;\n"),
		"included.d/a.conf": nested(1, "x;\n"),
	})
	for entry, allowed := range map[string]bool{"ok.conf": true, "deep.conf": false, "include.conf": false, "included.conf": true} {
		seen := []string{}
		_, err := check(t, root, Input{Entry: filepath.Join(root, entry), Context: "http", ConfRoot: root}, recordRule{seen: &seen}, limits)
		if allowed && err != nil {
			t.Errorf("%s: %v", entry, err)
		}
		if !allowed && (err == nil || !strings.Contains(err.Error(), "nested more than 3 deep")) {
			t.Errorf("%s: expected a block depth error, got %v", entry, err)
		}
	}
}

func TestCheckDefaultBlockDepth(t *testing.T) {
	root := writeFiles(t, map[string]string{
		"ok.conf":   nested(DefaultLimits.MaxBlockDepth, "x;\n"),
		"deep.conf": nested(DefaultLimits.MaxBlockDepth+1, "x;\n"),
	})
	p := &policy.Policy{Version: 1}
	if _, err := Check(context.Background(), Input{FS: os.DirFS("/"), Entry: filepath.Join(root, "ok.conf"), Context: "server"}, p); err != nil {
		t.Errorf("a config nested %d deep should be checked: %v", DefaultLimits.MaxBlockDepth, err)
	}
	report, err := Check(context.Background(), Input{FS: os.DirFS("/"), Entry: filepath.Join(root, "deep.conf"), Context: "server"}, p)
	if err == nil {
		t.Errorf("a config nested more than %d deep should fail the check: %+v", DefaultLimits.MaxBlockDepth, report)
	}
}

func TestCheckUnsetLimitsUseTheDefaults(t *testing.T) {
	root := writeFiles(t, map[string]string{
		"app.conf":   "location / {\n  include inc.conf;\n}\n",
		"inc.conf":   "x;\n",
		"deep.conf":  nested(DefaultLimits.MaxBlockDepth+1, "x;\n"),
		"deep2.conf": nested(DefaultLimits.MaxBlockDepth, "x;\n"),
	})
	for _, limits := range []Limits{{}, {MaxFiles: 10}, {MaxIncludeDepth: -1, MaxBlockDepth: -1}} {
		for entry, allowed := range map[string]bool{"app.conf": true, "deep2.conf": true, "deep.conf": false} {
			seen := []string{}
			_, err := check(t, root, Input{Entry: filepath.Join(root, entry), Context: "server", ConfRoot: root}, recordRule{seen: &seen}, limits)
			if allowed && err != nil {
				t.Errorf("%+v %s: %v", limits, entry, err)
			}
			if !allowed && err == nil {
				t.Errorf("%+v %s: expected the default block depth to fail the check", limits, entry)
			}
		}
	}
}

func TestCheckBlockDepthAboveTheParserDefault(t *testing.T) {
	limits := DefaultLimits
	limits.MaxBlockDepth = 200
	root := writeFiles(t, map[string]string{
		"ok.conf":   nested(150, "x;\n"),
		"deep.conf": nested(201, "x;\n"),
	})
	for entry, allowed := range map[string]bool{"ok.conf": true, "deep.conf": false} {
		seen := []string{}
		_, err := check(t, root, Input{Entry: filepath.Join(root, entry), Context: "http", ConfRoot: root}, recordRule{seen: &seen}, limits)
		if allowed && err != nil {
			t.Errorf("%s: a block depth within Limits.MaxBlockDepth should be checked: %v", entry, err)
		}
		if !allowed && (err == nil || !strings.Contains(err.Error(), "nested more than 200 deep")) {
			t.Errorf("%s: expected a block depth error, got %v", entry, err)
		}
	}
}

// TestCheckReadsALongOpenLuaStringLikeNginx checks that a Lua string left open past the module's read window is read as
// lua-nginx-module reads it, skipping the unclosed quote and reading the braces after it, so the block ends where
// nginx ends it and the statement after it is read
func TestCheckReadsALongOpenLuaStringLikeNginx(t *testing.T) {
	body := "content_by_lua_block {\n  local s = \"" + strings.Repeat("{}", 1500) + "\n}\nrefuse_me;\n"
	root := writeFiles(t, map[string]string{"app.conf": body})
	seen := []string{}
	report, err := check(t, root, Input{Entry: filepath.Join(root, "app.conf"), Context: "location", ConfRoot: root}, recordRule{seen: &seen}, DefaultLimits)
	if err != nil {
		t.Fatalf("a Lua string left open past the read window should be read as nginx reads it, got %v", err)
	}
	if got := strings.Join(seen, ","); got != "http/server/location:content_by_lua_block,http/server/location:refuse_me" || report.Allowed {
		t.Errorf("the statement after the Lua block should be read and refused, got %s, allowed %v", got, report.Allowed)
	}
}

func TestReportListsFilesAndReadPaths(t *testing.T) {
	root := writeFiles(t, map[string]string{
		"app.conf":   "server {\n  include inc.conf;\n  ssl_certificate tls/a.crt;\n  ssl_certificate_key /nowhere/a.key;\n  auth_basic_user_file $uri;\n}\n",
		"inc.conf":   "ssl_trusted_certificate tls/ca.crt;\n",
		"tls/a.crt":  "crt",
		"tls/ca.crt": "ca",
	})
	p := &policy.Policy{Version: 1, Paths: policy.Paths{Check: "lexical", Read: []string{root + "/tls"}, Include: []string{root}},
		Rules: map[string]policy.RuleConfig{"read-path": {Options: map[string]any{"mode": "paths"}}}}
	report, err := Check(context.Background(), Input{FS: os.DirFS("/"), Entry: filepath.Join(root, "app.conf"), Context: "http", ConfRoot: root}, p)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(report.Files, ","), filepath.Join(root, "app.conf")+","+filepath.Join(root, "inc.conf"); got != want {
		t.Errorf("files %s, want %s", got, want)
	}
	if got, want := strings.Join(report.ReadPaths, ","), root+"/tls/ca.crt,"+root+"/tls/a.crt"; got != want {
		t.Errorf("read paths %s, want %s", got, want)
	}
}

func TestCheckLimitsStatements(t *testing.T) {
	limits := DefaultLimits
	limits.MaxStatements = 5
	root := writeFiles(t, map[string]string{
		"ok.conf":       "a;\nlocation / {\n  b;\n  c;\n}\nd;\n",
		"many.conf":     "a;\nlocation / {\n  b;\n  c;\n}\nd;\ne;\n",
		"include.conf":  "a;\ninclude inc.conf;\n",
		"inc.conf":      "b;\nc;\nd;\ne;\n",
		"fits.conf":     "a;\ninclude fits.d/*.conf;\n",
		"fits.d/a.conf": "b;\nc;\nd;\n",
	})
	for entry, allowed := range map[string]bool{"ok.conf": true, "many.conf": false, "include.conf": false, "fits.conf": true} {
		seen := []string{}
		_, err := check(t, root, Input{Entry: filepath.Join(root, entry), Context: "location", ConfRoot: root}, recordRule{seen: &seen}, limits)
		if allowed && err != nil {
			t.Errorf("%s: %v", entry, err)
		}
		if !allowed && (err == nil || !strings.Contains(err.Error(), "the config has more than 5 statements")) {
			t.Errorf("%s: expected a statement limit error, got %v", entry, err)
		}
	}
}

func TestCheckLimitsTokens(t *testing.T) {
	limits := DefaultLimits
	limits.MaxTokens = 10
	root := writeFiles(t, map[string]string{
		"ok.conf":       "a b;\nlocation / {\n  c d;\n}\n",
		"many.conf":     "a b c d e f;\nlocation / {\n  g h i;\n}\n",
		"comment.conf":  "a;\n# b c d e f g h i j k\n",
		"include.conf":  "a b c;\ninclude inc.conf;\n",
		"inc.conf":      "d e f g h i;\n",
		"fits.conf":     "a;\ninclude fits.d/*.conf;\n",
		"fits.d/a.conf": "b c d;\n",
	})
	for entry, allowed := range map[string]bool{"ok.conf": true, "many.conf": false, "comment.conf": false, "include.conf": false, "fits.conf": true} {
		seen := []string{}
		_, err := check(t, root, Input{Entry: filepath.Join(root, entry), Context: "location", ConfRoot: root}, recordRule{seen: &seen}, limits)
		if allowed && err != nil {
			t.Errorf("%s: %v", entry, err)
		}
		if !allowed && (err == nil || !strings.Contains(err.Error(), "the config may hold more than 10 tokens")) {
			t.Errorf("%s: expected a token limit error, got %v", entry, err)
		}
	}
}

func TestCheckLimitsStatementTokens(t *testing.T) {
	limits := DefaultLimits
	limits.MaxStatementTokens = 4
	root := writeFiles(t, map[string]string{
		"ok.conf":    "a b c d;\nlocation / {\n  e f g h;\n}\n",
		"many.conf":  "a b c d e;\n",
		"block.conf": "location / {\n  a b c d e;\n}\n",
	})
	for entry, allowed := range map[string]bool{"ok.conf": true, "many.conf": false, "block.conf": false} {
		seen := []string{}
		_, err := check(t, root, Input{Entry: filepath.Join(root, entry), Context: "location", ConfRoot: root}, recordRule{seen: &seen}, limits)
		if allowed && err != nil {
			t.Errorf("%s: %v", entry, err)
		}
		if !allowed && (err == nil || !errors.Is(err, nginxconfig.ErrTooManyTokens)) {
			t.Errorf("%s: expected a statement token limit error, got %v", entry, err)
		}
	}
}

// TestCheckStatementLimitStopsTheParser checks that a file is parsed with the statements left after the files before
// it, so the parser stops partway through a file that would pass the limit
func TestCheckStatementLimitStopsTheParser(t *testing.T) {
	limits := DefaultLimits
	limits.MaxStatements = 5
	root := writeFiles(t, map[string]string{
		"include.conf":  "a;\nb;\ninclude inc.conf;\n",
		"inc.conf":      "c;\nd;\ne;\nf;\n",
		"full.conf":     "a;\nb;\nc;\nd;\ninclude full.d/*.conf;\n",
		"full.d/a.conf": "e;\n",
	})
	for _, entry := range []string{"include.conf", "full.conf"} {
		seen := []string{}
		_, err := check(t, root, Input{Entry: filepath.Join(root, entry), Context: "location", ConfRoot: root}, recordRule{seen: &seen}, limits)
		if err == nil || !strings.Contains(err.Error(), "the config has more than 5 statements, reached in "+filepath.Join(root, "inc.conf")) && !strings.Contains(err.Error(), "the config has more than 5 statements, reached in "+filepath.Join(root, "full.d", "a.conf")) {
			t.Errorf("%s: expected the statement limit to stop the included file, got %v", entry, err)
		}
	}
}

// TestCheckStatementLimitAllowsEmptyFilesAtTheLimit checks that a file with no statements, such as an empty or
// comment-only include or capture context file, is read once the statements are used up exactly, and that a file with
// one statement is not
func TestCheckStatementLimitAllowsEmptyFilesAtTheLimit(t *testing.T) {
	limits := DefaultLimits
	limits.MaxStatements = 5
	root := writeFiles(t, map[string]string{
		"empty.conf":       "a;\nb;\nc;\nd;\ninclude empty.d/*.conf;\n",
		"empty.d/a.conf":   "",
		"empty.d/b.conf":   "# a b c;\n\n",
		"one.conf":         "a;\nb;\nc;\nd;\ninclude one.d/*.conf;\n",
		"one.d/a.conf":     "# a b c\n",
		"one.d/b.conf":     "e;\n",
		"capture.conf":     "a;\nb;\nc;\nd;\ne;\n",
		"context.conf":     "# context\n",
		"context-one.conf": "f;\n",
	})
	cases := []struct {
		entry   string
		context []string
		allowed bool
	}{
		{"empty.conf", nil, true},
		{"one.conf", nil, false},
		{"capture.conf", []string{"context.conf"}, true},
		{"capture.conf", []string{"context-one.conf"}, false},
	}
	for _, tc := range cases {
		context := []string{}
		for _, file := range tc.context {
			context = append(context, filepath.Join(root, file))
		}
		seen := []string{}
		_, err := check(t, root, Input{Entry: filepath.Join(root, tc.entry), Context: "location", ConfRoot: root, CaptureContext: context}, recordRule{seen: &seen}, limits)
		if tc.allowed && err != nil {
			t.Errorf("%s %v: %v", tc.entry, tc.context, err)
		}
		if !tc.allowed && (err == nil || !strings.Contains(err.Error(), "the config has more than 5 statements")) {
			t.Errorf("%s %v: expected a statement limit error, got %v", tc.entry, tc.context, err)
		}
	}
}

func TestCheckUnsetStatementLimitUsesTheDefault(t *testing.T) {
	root := writeFiles(t, map[string]string{"many.conf": strings.Repeat("x;\n", DefaultLimits.MaxStatements+1)})
	for _, limits := range []Limits{{MaxTokens: 2 * DefaultLimits.MaxStatements}, {MaxStatements: -1, MaxTokens: 2 * DefaultLimits.MaxStatements}} {
		seen := []string{}
		_, err := check(t, root, Input{Entry: filepath.Join(root, "many.conf"), Context: "location", ConfRoot: root}, recordRule{seen: &seen}, limits)
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("more than %d statements", DefaultLimits.MaxStatements)) {
			t.Errorf("%+v: expected the default statement limit to fail the check, got %v", limits, err)
		}
	}
}

func TestCheckUnsetTokenLimitsUseTheDefaults(t *testing.T) {
	root := writeFiles(t, map[string]string{
		"many.conf": strings.Repeat(strings.Repeat("x ", 99)+"x;\n", DefaultLimits.MaxTokens/100+1),
		"long.conf": strings.Repeat("x ", DefaultLimits.MaxStatementTokens) + "x;\n",
	})
	for _, limits := range []Limits{{}, {MaxTokens: -1, MaxStatementTokens: -1}} {
		seen := []string{}
		_, err := check(t, root, Input{Entry: filepath.Join(root, "many.conf"), Context: "location", ConfRoot: root}, recordRule{seen: &seen}, limits)
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("may hold more than %d tokens", DefaultLimits.MaxTokens)) {
			t.Errorf("%+v: expected the default token limit to fail the check, got %v", limits, err)
		}
		_, err = check(t, root, Input{Entry: filepath.Join(root, "long.conf"), Context: "location", ConfRoot: root}, recordRule{seen: &seen}, limits)
		if err == nil || !errors.Is(err, nginxconfig.ErrTooManyTokens) {
			t.Errorf("%+v: expected the default statement token limit to fail the check, got %v", limits, err)
		}
	}
}

// TestDefaultStatementLimitFitsALargeDokkuHost checks that a whole config of 2000 apps rendered from dokku's default
// template, with HTTPS on, stays well inside the default statement limit
func TestDefaultStatementLimitFitsALargeDokkuHost(t *testing.T) {
	const apps = 2000
	rendered, err := os.ReadFile(filepath.Join("testdata", "dokku-template", "https.conf"))
	if err != nil {
		t.Fatal(err)
	}
	var config strings.Builder
	for i := range apps {
		config.WriteString(strings.ReplaceAll(string(rendered), "app", fmt.Sprintf("app%d", i)))
	}
	const entry = "/etc/nginx/nginx.conf"
	fsys := fstest.MapFS{strings.TrimPrefix(entry, "/"): {Data: []byte(config.String())}}
	loaded, err := Load(context.Background(), Input{FS: fsys, Entry: entry, Context: "http", ConfRoot: "/etc/nginx"}, DefaultLimits)
	if err != nil {
		t.Fatalf("a whole config of %d apps failed to load: %v", apps, err)
	}
	statements := 0
	loaded.Walk(func(*rules.Node) { statements++ })
	tokens := countTokens([]byte(config.String()))
	t.Logf("a whole config of %d apps has %d statements and at most %d tokens", apps, statements, tokens)
	if tokens*2 > DefaultLimits.MaxTokens {
		t.Errorf("a whole config of %d apps may hold %d tokens, more than half of the default limit %d", apps, tokens, DefaultLimits.MaxTokens)
	}
	if statements*4 > DefaultLimits.MaxStatements {
		t.Errorf("a whole config of %d apps has %d statements, more than a quarter of the default limit %d", apps, statements, DefaultLimits.MaxStatements)
	}
	if _, err := Check(context.Background(), Input{FS: fsys, Entry: entry, Context: "http", ConfRoot: "/etc/nginx"}, &policy.Policy{Version: 1}); err != nil {
		t.Errorf("a whole config of %d apps failed the check: %v", apps, err)
	}
}

func TestCheckCapsTheBlockDepthLimit(t *testing.T) {
	limits := DefaultLimits
	limits.MaxBlockDepth = 1 << 30
	root := writeFiles(t, map[string]string{
		"ok.conf":   strings.Repeat("a{", MaxBlockDepthCeiling) + strings.Repeat("}", MaxBlockDepthCeiling),
		"deep.conf": strings.Repeat("a{", MaxBlockDepthCeiling+1) + strings.Repeat("}", MaxBlockDepthCeiling+1),
	})
	for entry, allowed := range map[string]bool{"ok.conf": true, "deep.conf": false} {
		seen := []string{}
		_, err := check(t, root, Input{Entry: filepath.Join(root, entry), Context: "http", ConfRoot: root}, recordRule{seen: &seen}, limits)
		if allowed && err != nil {
			t.Errorf("%s: a block depth at the ceiling should be checked: %v", entry, err)
		}
		if !allowed && (err == nil || !strings.Contains(err.Error(), fmt.Sprintf("nested more than %d deep", MaxBlockDepthCeiling))) {
			t.Errorf("%s: a block depth past the ceiling should fail the check even with a higher limit, got %v", entry, err)
		}
	}
}

func TestCheckCapsTheIncludeDepthLimit(t *testing.T) {
	limits := DefaultLimits
	limits.MaxIncludeDepth = 1 << 30
	limits.MaxFiles = 2 * MaxIncludeDepthCeiling
	files := map[string]string{fmt.Sprintf("f%d.conf", MaxIncludeDepthCeiling+1): "x 1;\n"}
	for i := 0; i <= MaxIncludeDepthCeiling; i++ {
		files[fmt.Sprintf("f%d.conf", i)] = fmt.Sprintf("include f%d.conf;\n", i+1)
	}
	root := writeFiles(t, files)
	for entry, allowed := range map[string]bool{"f1.conf": true, "f0.conf": false} {
		seen := []string{}
		_, err := check(t, root, Input{Entry: filepath.Join(root, entry), Context: "http", ConfRoot: root}, recordRule{seen: &seen}, limits)
		if allowed && err != nil {
			t.Errorf("%s: an include depth at the ceiling should be checked: %v", entry, err)
		}
		if !allowed && (err == nil || !strings.Contains(err.Error(), fmt.Sprintf("includes are nested more than %d deep", MaxIncludeDepthCeiling))) {
			t.Errorf("%s: an include depth past the ceiling should fail the check even with a higher limit, got %v", entry, err)
		}
	}
}
