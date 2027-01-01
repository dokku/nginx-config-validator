package rules_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/paths"
	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/rules"
)

func TestHeaderInjectionParsesEachRegexOnce(t *testing.T) {
	parses, restore := rules.CountRegexParses()
	defer restore()
	for _, n := range []int{100, 400} {
		*parses = 0
		var b strings.Builder
		b.WriteString("server {\n")
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "  rewrite ^/r%d/([^/]*)$ /x/$1;\n", i)
		}
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "  add_header X-%d $host;\n  add_header Y-%d $1;\n", i, i)
		}
		b.WriteString("}\n")
		report, _ := checkConfig(t, isolated("header-injection"), "http", b.String(), nil)
		if *parses > n {
			t.Errorf("%d rewrites were parsed %d times", n, *parses)
		}
		headers := 0
		for _, f := range report.Findings {
			if strings.HasPrefix(f.Message, "add_header ") {
				headers++
			}
		}
		if headers != n {
			t.Errorf("each add_header of $1 should be reported, got %d of %d", headers, n)
		}
	}
}

func TestHeaderInjectionNamedCaptures(t *testing.T) {
	runRule(t, "header-injection", []ruleCase{
		{name: "named capture", config: "location ~ ^/(?<rest>[^/]*)$ {\n  add_header X $rest;\n}\n", want: []want{{warn, 2}}},
		{name: "named capture without line feed", config: "location ~ ^/(?<rest>[a-z]+)$ {\n  add_header X $rest;\n}\n"},
		{name: "unparsed regex leaves other variables", config: "location ~ ^/(?=x)(.*)$ {\n  add_header X $host;\n  add_header Y $1;\n}\n", want: []want{{warn, 3}}},
	})
}

func TestAddHeaderRedefinitionMessagesStayShort(t *testing.T) {
	sizes := []int{}
	for _, n := range []int{100, 400} {
		var b strings.Builder
		b.WriteString("server {\n")
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "  add_header X-%d 1;\n", i)
		}
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "  location /l%d {\n    add_header Y 1;\n  }\n", i)
		}
		b.WriteString("}\n")
		report, _ := checkConfig(t, isolated("add-header-redefinition"), "http", b.String(), nil)
		total := 0
		for _, f := range report.Findings {
			total += len(f.Message)
		}
		if len(report.Findings) != n {
			t.Fatalf("each location should be reported, got %d of %d", len(report.Findings), n)
		}
		if want := fmt.Sprintf("drops X-0, X-1, X-2, X-3, X-4 and %d more,", n-5); !strings.Contains(report.Findings[0].Message, want) {
			t.Errorf("message %q should contain %q", report.Findings[0].Message, want)
		}
		sizes = append(sizes, total)
	}
	if sizes[1] > sizes[0]*6 {
		t.Errorf("messages grew from %d to %d bytes for four times the config", sizes[0], sizes[1])
	}
}

func TestWholeConfigRulesStopWhenCancelled(t *testing.T) {
	for _, id := range []string{"add-header-redefinition", "missing-internal", "h2c-smuggling"} {
		rule, _ := rules.Find(id)
		config := &rules.Config{}
		c := rules.NewContext(config, isolated(id), paths.Checker{})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		c.SetContext(ctx)
		c.Use(rule, policy.ActionWarn)
		rule.Finish(c)
		if c.Err() != context.Canceled {
			t.Errorf("%s: Finish should stop with the context's error, got %v", id, c.Err())
		}
	}
}

func TestMissingInternalIndexesEachServerOnce(t *testing.T) {
	visits := []int{}
	for _, n := range []int{100, 400} {
		var b strings.Builder
		b.WriteString("server {\n")
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "  error_page 40%d /e%d.html;\n  location = /e%d.html {\n    internal;\n  }\n", i%10, i, i)
		}
		b.WriteString("}\n")
		before := rules.LocationVisits()
		report, _ := checkConfig(t, isolated("missing-internal"), "http", b.String(), nil)
		if len(report.Findings) != 0 {
			t.Fatalf("internal locations should not be reported: %+v", report.Findings[0])
		}
		visits = append(visits, rules.LocationVisits()-before)
	}
	if visits[1] > visits[0]*6 {
		t.Errorf("indexing visited %d statements, then %d for four times the config", visits[0], visits[1])
	}
}

func TestValueBlocklistLowercasesEachTokenOnce(t *testing.T) {
	calls, restore := rules.CountLowerCalls()
	defer restore()
	words := []any{}
	for i := 0; i < 200; i++ {
		words = append(words, fmt.Sprintf("Word%d", i))
	}
	var b strings.Builder
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&b, "add_header X-%d value%d;\n", i, i)
	}
	p := isolated("value-blocklist")
	p.Rules["value-blocklist"] = policy.RuleConfig{Action: policy.ActionRefuse, Options: map[string]any{"words": words}}
	checkConfig(t, p, "http", b.String(), nil)
	if limit := 2*400 + 200 + 10; *calls > limit {
		t.Errorf("lowercased %d strings for 400 parameters and 200 words, want at most %d", *calls, limit)
	}
}

func TestSupersededFindingKeptWhenStricter(t *testing.T) {
	p := isolated("alias-traversal")
	p.Rules["alias-traversal"] = policy.RuleConfig{Action: policy.ActionRefuse}
	p.Rules["alias-prefix-slash-mismatch"] = policy.RuleConfig{Action: policy.ActionWarn}
	report, _ := checkConfig(t, p, "http", "server {\n  location /a {\n    alias /var/www/x/;\n  }\n}\n", nil)
	if report.Allowed {
		t.Fatalf("a refusing alias-traversal finding must not be dropped for a warning: %+v", report.Findings)
	}
	ids := []string{}
	for _, f := range report.Findings {
		ids = append(ids, f.RuleID)
	}
	if strings.Join(ids, ",") != "alias-prefix-slash-mismatch,alias-traversal" && strings.Join(ids, ",") != "alias-traversal,alias-prefix-slash-mismatch" {
		t.Errorf("both findings should be kept, got %v", ids)
	}
}
