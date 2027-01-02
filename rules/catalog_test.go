package rules

import (
	"regexp"
	"strings"
	"testing"

	nginxconfig "github.com/dokku/nginx-config-parser"
	"github.com/dokku/nginx-config-validator/policy"
)

var ruleID = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)

func TestEveryRuleDeclaresItsMetadata(t *testing.T) {
	seen := map[string]bool{}
	for _, rule := range Catalog() {
		meta := rule.Meta()
		if !ruleID.MatchString(meta.ID) {
			t.Errorf("rule ID %q must be lowercase words joined by dashes", meta.ID)
		}
		if seen[meta.ID] {
			t.Errorf("rule ID %q is used twice", meta.ID)
		}
		seen[meta.ID] = true
		if meta.Risk.Level() == 0 {
			t.Errorf("%s: unknown risk %q", meta.ID, meta.Risk)
		}
		if !meta.DefaultAction.Valid() {
			t.Errorf("%s: unknown default action %q", meta.ID, meta.DefaultAction)
		}
		if meta.Summary == "" {
			t.Errorf("%s: missing summary", meta.ID)
		}
		for _, option := range meta.Options {
			if option.Name == "" || option.Summary == "" {
				t.Errorf("%s: option without a name or summary", meta.ID)
			}
			if option.Kind == "enum" && len(option.Values) == 0 {
				t.Errorf("%s.%s: enum option without values", meta.ID, option.Name)
			}
		}
	}
}

type testRule struct{ meta Meta }

func (r testRule) Meta() Meta                    { return r.meta }
func (r testRule) Statement(c *Context, n *Node) {}
func (r testRule) Finish(c *Context)             {}

func TestEffectiveAction(t *testing.T) {
	high := Meta{ID: "high-rule", Risk: policy.RiskHigh, DefaultAction: policy.ActionWarn}
	low := Meta{ID: "low-rule", Risk: policy.RiskLow, DefaultAction: policy.ActionWarn}

	p := &policy.Policy{Version: 1}
	if got := EffectiveAction(high, p); got != policy.ActionWarn {
		t.Errorf("default action: got %s", got)
	}

	p.MaxRisk = policy.RiskMedium
	if got := EffectiveAction(high, p); got != policy.ActionRefuse {
		t.Errorf("a warn rule above max_risk refuses, got %s", got)
	}
	if got := EffectiveAction(low, p); got != policy.ActionWarn {
		t.Errorf("a warn rule below max_risk warns, got %s", got)
	}

	p.Rules = map[string]policy.RuleConfig{"high-rule": {Action: policy.ActionOff}}
	if got := EffectiveAction(high, p); got != policy.ActionOff {
		t.Errorf("an off rule stays off above max_risk, got %s", got)
	}
}

func TestValidatePolicy(t *testing.T) {
	catalog := []Rule{testRule{Meta{ID: "serve-path", Risk: policy.RiskHigh, DefaultAction: policy.ActionRefuse, Summary: "s",
		Options: []Option{{Name: "mode", Kind: "enum", Values: []string{"paths", "deny"}, Default: "paths", Summary: "m"}}}}}

	ok := &policy.Policy{Version: 1, Rules: map[string]policy.RuleConfig{"serve-path": {Options: map[string]any{"mode": "deny"}}}}
	if err := ValidatePolicy(ok, catalog); err != nil {
		t.Errorf("valid policy refused: %v", err)
	}

	for name, rules := range map[string]map[string]policy.RuleConfig{
		"unknown rule":   {"nope": {}},
		"unknown option": {"serve-path": {Options: map[string]any{"style": "x"}}},
		"bad value":      {"serve-path": {Options: map[string]any{"mode": "maybe"}}},
	} {
		if err := ValidatePolicy(&policy.Policy{Version: 1, Rules: rules}, catalog); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestBlockPath(t *testing.T) {
	server := &Node{}
	include := &Node{Parent: server}
	location := &Node{Parent: include}
	leaf := &Node{Parent: location}
	server.Statement = statement("server")
	include.Statement = statement("include")
	location.Statement = statement("location")
	leaf.Statement = statement("root")

	got := leaf.BlockPath([]string{"http"})
	want := []string{"http", "server", "location"}
	if len(got) != len(want) {
		t.Fatalf("BlockPath = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("BlockPath = %v, want %v", got, want)
		}
	}
	if leaf.Enclosing("server") != server {
		t.Error("Enclosing should find the server block through the include")
	}
}

func TestNewNodeKeepsItsBlockPath(t *testing.T) {
	server := NewNode(statement("server"), nil, false, false)
	include := NewNode(statement("include"), server, false, false)
	location := NewNode(statement("location"), include, false, false)
	leaf := NewNode(statement("root"), location, false, false)

	include.Parent = nil
	location.Parent = nil
	leaf.Parent = nil

	c := &Context{Config: &Config{Root: []string{"http"}}}
	if got := Parent(c, leaf); got != "location" {
		t.Errorf("Parent = %q, want the location block worked out when the node was made", got)
	}
	if got := strings.Join(leaf.BlockPath([]string{"http"}), "/"); got != "http/server/location" {
		t.Errorf("BlockPath = %q, want the blocks worked out when the node was made", got)
	}
	if got := leaf.Depth(); got != 2 {
		t.Errorf("Depth = %d, want 2", got)
	}
	if got := Parent(c, server); got != "http" {
		t.Errorf("Parent of a top level node = %q, want the input context", got)
	}
}

func statement(name string, args ...string) *nginxconfig.Statement {
	tokens := []nginxconfig.Token{{Raw: name, Value: name}}
	for _, arg := range args {
		tokens = append(tokens, nginxconfig.Token{Raw: arg, Value: arg})
	}
	return &nginxconfig.Statement{Tokens: tokens}
}

func TestValidatePolicyRuntimeDirs(t *testing.T) {
	for name, tc := range map[string]struct {
		dirs []any
		ok   bool
	}{
		"absolute":          {[]any{"/run", "/var/run"}, true},
		"relative":          {[]any{"run"}, false},
		"empty":             {[]any{""}, false},
		"number":            {[]any{1}, false},
		"root":              {[]any{"/run", "/"}, false},
		"root with dots":    {[]any{"/./"}, false},
		"root with slashes": {[]any{"//"}, false},
	} {
		p := &policy.Policy{Version: 1, Rules: map[string]policy.RuleConfig{"serve-path": {Options: map[string]any{"runtime-dirs": tc.dirs}}}}
		if err := ValidatePolicy(p, Catalog()); (err == nil) != tc.ok {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestDropSupersededMatchesStatementsNotLines(t *testing.T) {
	first := NewNode(statement("alias", "/srv/a"), nil, false, false)
	second := NewNode(statement("alias", "/srv/b/"), nil, false, false)
	at := func(id string, n *Node) Finding {
		return Finding{RuleID: id, Action: policy.ActionRefuse, File: "/a.conf", Line: 1, node: n}
	}
	kept := DropSuperseded([]Finding{at("alias-prefix-slash-mismatch", first), at("alias-traversal", second)}, Catalog())
	if len(kept) != 2 {
		t.Errorf("a finding on another statement of the same line was dropped: %+v", kept)
	}
	kept = DropSuperseded([]Finding{at("alias-prefix-slash-mismatch", second), at("alias-traversal", second)}, Catalog())
	if len(kept) != 1 || kept[0].RuleID != "alias-prefix-slash-mismatch" {
		t.Errorf("a superseded finding on the same statement was kept: %+v", kept)
	}
	lines := DropSuperseded([]Finding{
		{RuleID: "alias-prefix-slash-mismatch", Action: policy.ActionRefuse, File: "/a.conf", Line: 1},
		{RuleID: "alias-traversal", Action: policy.ActionRefuse, File: "/a.conf", Line: 1},
	}, Catalog())
	if len(lines) != 1 {
		t.Errorf("findings without a statement should still be matched by file and line: %+v", lines)
	}
}
