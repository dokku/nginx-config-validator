package custom_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/custom"
	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/validator"
)

// checkConfig writes a config to a temporary directory and checks it as a server fragment against a policy with the
// given custom rules and no built-in rules
func checkConfig(t *testing.T, config string, customRules []policy.CustomRule, maxRisk policy.Risk) (*validator.Report, error) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(root, "app.conf")
	if err := os.WriteFile(entry, []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}
	p := &policy.Policy{Version: 1, MaxRisk: maxRisk, CustomRules: customRules}
	in := validator.Input{FS: os.DirFS("/"), Entry: entry, Context: "server", ConfRoot: root}
	return validator.CheckWith(context.Background(), in, p, nil, validator.DefaultLimits)
}

// rule returns a custom rule on the given directives with the given action and expression
func rule(action policy.Action, expr string, directives ...string) policy.CustomRule {
	return policy.CustomRule{
		ID:         "custom-test",
		Risk:       policy.RiskLow,
		Action:     action,
		Directives: directives,
		Message:    "test message",
		Expr:       expr,
	}
}

func TestCustomRuleFindings(t *testing.T) {
	tests := []struct {
		name    string
		config  string
		rule    policy.CustomRule
		maxRisk policy.Risk
		action  policy.Action
		line    int
		allowed bool
		message string
	}{
		{
			name:    "fires",
			config:  "server_tokens off;\nserver_tokens on;\n",
			rule:    rule(policy.ActionWarn, `args[0] == "on"`, "server_tokens"),
			action:  policy.ActionWarn,
			line:    2,
			allowed: true,
			message: `test message: "server_tokens on" (custom rule custom-test in custom_rules)`,
		},
		{
			name:    "refuses",
			config:  "server_tokens on;\n",
			rule:    rule(policy.ActionRefuse, `args[0] == "on"`, "server_tokens"),
			action:  policy.ActionRefuse,
			line:    1,
			allowed: false,
		},
		{
			name:    "does not fire",
			config:  "server_tokens off;\n",
			rule:    rule(policy.ActionRefuse, `args[0] == "on"`, "server_tokens"),
			allowed: true,
		},
		{
			name:    "only sees its directives",
			config:  "add_header X on;\n",
			rule:    rule(policy.ActionRefuse, `args.exists(a, a == "on")`, "server_tokens"),
			allowed: true,
		},
		{
			name:    "no directives sees every statement",
			config:  "root /srv;\nlocation / {\n  add_header X on;\n}\n",
			rule:    rule(policy.ActionRefuse, `name == "add_header" && block_path == ["http", "server", "location"] && line == 3 && file.endsWith("/app.conf")`),
			action:  policy.ActionRefuse,
			line:    3,
			allowed: false,
		},
		{
			name:    "runtime error is a finding",
			config:  "server_tokens;\n",
			rule:    rule(policy.ActionWarn, `args[0] == "on"`, "server_tokens"),
			action:  policy.ActionWarn,
			line:    1,
			allowed: true,
			message: `test message: the expression failed on "server_tokens": "index out of bounds: 0" (custom rule custom-test in custom_rules)`,
		},
		{
			name:    "max_risk forces refuse",
			config:  "server_tokens on;\n",
			rule:    policy.CustomRule{ID: "custom-test", Risk: policy.RiskHigh, Action: policy.ActionWarn, Directives: []string{"server_tokens"}, Message: "m", Expr: `args[0] == "on"`},
			maxRisk: policy.RiskLow,
			action:  policy.ActionRefuse,
			line:    1,
			allowed: false,
		},
		{
			name:    "off stays off under max_risk",
			config:  "server_tokens on;\n",
			rule:    policy.CustomRule{ID: "custom-test", Risk: policy.RiskHigh, Action: policy.ActionOff, Directives: []string{"server_tokens"}, Message: "m", Expr: `args[0] == "on"`},
			maxRisk: policy.RiskLow,
			allowed: true,
		},
		{
			name:    "value block entries are not statements",
			config:  "location / {\n  types { text/html on; }\n}\n",
			rule:    rule(policy.ActionRefuse, `args.exists(a, a == "on")`),
			allowed: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			report, err := checkConfig(t, test.config, []policy.CustomRule{test.rule}, test.maxRisk)
			if err != nil {
				t.Fatalf("Check: %v", err)
			}
			if report.Allowed != test.allowed {
				t.Errorf("allowed = %v, want %v", report.Allowed, test.allowed)
			}
			if test.action == "" {
				if len(report.Findings) != 0 {
					t.Fatalf("findings = %+v, want none", report.Findings)
				}
				return
			}
			if len(report.Findings) != 1 {
				t.Fatalf("findings = %+v, want one", report.Findings)
			}
			finding := report.Findings[0]
			if finding.RuleID != "custom-test" || finding.Action != test.action || finding.Line != test.line {
				t.Errorf("finding = %s %s line %d, want custom-test %s line %d", finding.RuleID, finding.Action, finding.Line, test.action, test.line)
			}
			if finding.DocsURL != custom.DocsURL {
				t.Errorf("docs url = %q, want %q", finding.DocsURL, custom.DocsURL)
			}
			if test.message != "" && finding.Message != test.message {
				t.Errorf("message = %q, want %q", finding.Message, test.message)
			}
		})
	}
}

func TestCustomRuleCostLimit(t *testing.T) {
	ten := "[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]"
	expr := ten + ".exists(a, " + ten + ".exists(b, " + ten + ".exists(c, " + ten + ".exists(d, " + ten + ".exists(e, a + b + c + d + e < 0)))))"
	report, err := checkConfig(t, "server_tokens on;\n", []policy.CustomRule{rule(policy.ActionWarn, expr, "server_tokens")}, "")
	if err == nil {
		t.Fatalf("Check allowed a rule over its cost limit: %+v", report)
	}
	if !strings.Contains(err.Error(), "went over its cost limit") {
		t.Errorf("error = %v, want the cost limit", err)
	}

	cheap := ten + ".exists(a, a < 0)"
	if _, err := checkConfig(t, "server_tokens on;\n", []policy.CustomRule{rule(policy.ActionWarn, cheap, "server_tokens")}, ""); err != nil {
		t.Errorf("Check failed a rule under its cost limit: %v", err)
	}
}

func TestCompileErrors(t *testing.T) {
	tests := []struct {
		name string
		expr string
		want string
	}{
		{name: "syntax", expr: `args[0] ==`, want: "does not compile"},
		{name: "unknown variable", expr: `directive == "x"`, want: "does not compile"},
		{name: "type", expr: `line == "x"`, want: "does not compile"},
		{name: "not a bool", expr: `args[0]`, want: "must return a bool"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := custom.Compile([]policy.CustomRule{rule(policy.ActionWarn, test.expr)})
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Compile error = %v, want %q", err, test.want)
			}
			if !strings.Contains(err.Error(), "custom_rules[0] custom-test") {
				t.Errorf("error %q does not name the rule", err)
			}

			if _, err := checkConfig(t, "server_tokens on;\n", []policy.CustomRule{rule(policy.ActionWarn, test.expr)}, ""); err == nil {
				t.Errorf("Check ran a policy whose custom rule does not compile")
			}
		})
	}
}

func TestLoadPolicyCompilesCustomRules(t *testing.T) {
	valid := "version: 1\ncustom_rules:\n  - id: custom-no-server-tokens-on\n    risk: low\n    action: warn\n    directives: [server_tokens]\n    message: server_tokens should be off\n    expr: args[0] == \"on\"\n"
	if _, err := validator.LoadPolicy(strings.NewReader(valid)); err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}

	invalid := strings.Replace(valid, "args[0] == \"on\"", "args[0] ==", 1)
	_, err := validator.LoadPolicy(strings.NewReader(invalid))
	if err == nil || !strings.Contains(err.Error(), "does not compile") {
		t.Fatalf("LoadPolicy error = %v, want a compile error", err)
	}
}

func TestConstantRegexCompilesAtLoad(t *testing.T) {
	if _, err := custom.Compile([]policy.CustomRule{rule(policy.ActionWarn, `name.matches("(")`)}); err == nil {
		t.Fatal("Compile accepted a constant regex that does not compile")
	}
}

func TestCheckCostBudget(t *testing.T) {
	saved := custom.CheckCostBudget
	custom.CheckCostBudget = 100
	t.Cleanup(func() { custom.CheckCostBudget = saved })

	config := strings.Repeat("server_tokens on;\n", 200)
	_, err := checkConfig(t, config, []policy.CustomRule{rule(policy.ActionWarn, `args[0] == "on"`, "server_tokens")}, "")
	if err == nil || !strings.Contains(err.Error(), "cost budget") {
		t.Fatalf("Check error = %v, want the cost budget", err)
	}

	if _, err := checkConfig(t, "server_tokens on;\n", []policy.CustomRule{rule(policy.ActionWarn, `args[0] == "on"`, "server_tokens")}, ""); err != nil {
		t.Errorf("Check failed a check under the budget: %v", err)
	}
}

func TestBlockPathOnlyWhenUsed(t *testing.T) {
	built := 0
	t.Cleanup(custom.CountBlockPaths(&built))
	config := "location / {\n  location /a {\n    server_tokens on;\n  }\n}\n"

	if _, err := checkConfig(t, config, []policy.CustomRule{rule(policy.ActionWarn, `name == "x"`)}, ""); err != nil {
		t.Fatal(err)
	}
	if built != 0 {
		t.Errorf("a rule that does not read block_path built it %d times", built)
	}

	if _, err := checkConfig(t, config, []policy.CustomRule{rule(policy.ActionWarn, `"location" in block_path`)}, ""); err != nil {
		t.Fatal(err)
	}
	if built == 0 {
		t.Error("a rule that reads block_path never built it")
	}
}

func TestBlockPathIsCharged(t *testing.T) {
	saved := custom.CheckCostBudget
	custom.CheckCostBudget = 1000
	t.Cleanup(func() { custom.CheckCostBudget = saved })

	config := strings.Repeat("location / {\n", 100) + strings.Repeat("}\n", 100)
	_, err := checkConfig(t, config, []policy.CustomRule{rule(policy.ActionWarn, `size(block_path) == 0`)}, "")
	if err == nil || !strings.Contains(err.Error(), "cost budget") {
		t.Fatalf("Check error = %v, want the cost budget from building deep block paths", err)
	}
}

func TestFreeExpressionsAreCharged(t *testing.T) {
	saved := custom.CheckCostBudget
	custom.CheckCostBudget = 100
	t.Cleanup(func() { custom.CheckCostBudget = saved })

	_, err := checkConfig(t, strings.Repeat("a;\n", 200), []policy.CustomRule{rule(policy.ActionWarn, `false`)}, "")
	if err == nil || !strings.Contains(err.Error(), "cost budget") {
		t.Fatalf("Check error = %v, want the cost budget from an expression that costs nothing", err)
	}
}
