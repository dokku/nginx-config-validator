package rules_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/rules"
	"github.com/dokku/nginx-config-validator/validator"
)

// want is one finding a case expects from the rule under test
type want struct {
	action policy.Action
	line   int
}

// ruleCase is one config checked with every rule off but the one under test
type ruleCase struct {
	name string

	// config is the file checked
	config string

	// context is the input context, http when empty
	context string

	// files are other files written next to the config, by name
	files map[string]string

	// setup changes the policy before the check
	setup func(p *policy.Policy)

	// want are the findings of the rule under test, in order
	want []want

	// message, when set, must appear in the first finding's message
	message string
}

// isolated returns a policy with every built-in rule off except one, which keeps its default action
func isolated(id string) *policy.Policy {
	p := &policy.Policy{Version: 1, Paths: policy.Paths{Check: "lexical"}, Rules: map[string]policy.RuleConfig{}}
	for _, rule := range rules.Catalog() {
		if rule.Meta().ID != id {
			p.Rules[rule.Meta().ID] = policy.RuleConfig{Action: policy.ActionOff}
		}
	}
	return p
}

// checkConfig writes a config and its files into a temporary directory and checks it
func checkConfig(t *testing.T, p *policy.Policy, contextName string, config string, files map[string]string) (*validator.Report, string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, contents := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	entry := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(entry, []byte(strings.ReplaceAll(config, "{dir}", dir)), 0o644); err != nil {
		t.Fatal(err)
	}
	if contextName == "" {
		contextName = "http"
	}
	report, err := validator.Check(context.Background(), validator.Input{FS: os.DirFS("/"), Entry: entry, Context: contextName, ConfRoot: dir}, p)
	if err != nil {
		t.Fatalf("check: %v\nconfig:\n%s", err, config)
	}
	return report, dir
}

// runRule checks each case with every rule off but one, and compares that rule's findings
func runRule(t *testing.T, id string, cases []ruleCase) {
	t.Helper()
	if _, ok := rules.Find(id); !ok {
		t.Fatalf("no rule %s", id)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := isolated(id)
			if tc.setup != nil {
				tc.setup(p)
			}
			report, _ := checkConfig(t, p, tc.context, tc.config, tc.files)
			got := []want{}
			messages := []string{}
			for _, f := range report.Findings {
				if f.RuleID == id {
					got = append(got, want{f.Action, f.Line})
					messages = append(messages, f.Message)
				}
			}
			if fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Fatalf("findings %v, want %v\nconfig:\n%s\nmessages: %s", got, tc.want, tc.config, strings.Join(messages, "; "))
			}
			if tc.message != "" && (len(messages) == 0 || !strings.Contains(messages[0], tc.message)) {
				t.Fatalf("message %q does not contain %q", strings.Join(messages, "; "), tc.message)
			}
		})
	}
}

// setAction returns a setup that sets the action of the rule under test
func setAction(id string, action policy.Action) func(p *policy.Policy) {
	return func(p *policy.Policy) {
		p.Rules[id] = policy.RuleConfig{Action: action}
	}
}

var (
	refuse = policy.ActionRefuse
	warn   = policy.ActionWarn
)
