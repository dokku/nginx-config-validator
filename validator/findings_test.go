package validator

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/rules"
)

func TestCheckLimitsFindings(t *testing.T) {
	root := writeFiles(t, map[string]string{
		"many.conf": strings.Repeat("load_module x.so;\n", DefaultLimits.MaxFindings*3),
		"few.conf":  strings.Repeat("load_module x.so;\n", DefaultLimits.MaxFindings),
	})
	p := &policy.Policy{Version: 1}

	report, err := Check(context.Background(), Input{FS: os.DirFS("/"), Entry: filepath.Join(root, "many.conf"), Context: "main"}, p)
	if err != nil {
		t.Fatal(err)
	}
	if report.Allowed {
		t.Error("a check that left findings out should not allow the config")
	}
	if len(report.Findings) != DefaultLimits.MaxFindings+1 {
		t.Fatalf("got %d findings, want %d and one saying how many were left out", len(report.Findings), DefaultLimits.MaxFindings)
	}
	last := report.Findings[len(report.Findings)-1]
	if last.RuleID != FindingLimitID || last.Action != policy.ActionRefuse || !strings.HasPrefix(last.Message, "2000 more findings were left out, 2000 of them refusals, and 1000 were kept,") {
		t.Errorf("the last finding should say how many were left out: %+v", last)
	}

	report, err = Check(context.Background(), Input{FS: os.DirFS("/"), Entry: filepath.Join(root, "few.conf"), Context: "main"}, p)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) != DefaultLimits.MaxFindings {
		t.Errorf("a check at the limit should keep every finding, got %d", len(report.Findings))
	}
	for _, f := range report.Findings {
		if f.RuleID == FindingLimitID {
			t.Errorf("a check at the limit left nothing out: %+v", f)
		}
	}
}

func TestCheckLimitsWarnings(t *testing.T) {
	root := writeFiles(t, map[string]string{"app.conf": "a;\nb;\nc;\n"})
	for _, tc := range []struct {
		max     int
		allowed bool
	}{{3, true}, {2, false}} {
		limits := DefaultLimits
		limits.MaxFindings = tc.max
		in := Input{FS: os.DirFS("/"), Entry: filepath.Join(root, "app.conf"), Context: "http"}
		report, err := CheckWith(context.Background(), in, &policy.Policy{Version: 1}, []rules.Rule{warnRule{}}, limits)
		if err != nil {
			t.Fatal(err)
		}
		if report.Allowed != tc.allowed {
			t.Errorf("with %d findings kept, allowed = %v, want %v: %+v", tc.max, report.Allowed, tc.allowed, report.Findings)
		}
	}
}

// warnRule warns on every statement
type warnRule struct{}

func (r warnRule) Meta() rules.Meta {
	return rules.Meta{ID: "warn-all", Risk: policy.RiskLow, DefaultAction: policy.ActionWarn, Summary: "warns on every statement"}
}
func (r warnRule) Statement(c *rules.Context, n *rules.Node) { c.Report(n, "warned") }
func (r warnRule) Finish(c *rules.Context)                   {}

func TestCheckUnsetFindingLimitUsesTheDefault(t *testing.T) {
	root := writeFiles(t, map[string]string{"app.conf": "a;\n"})
	in := Input{FS: os.DirFS("/"), Entry: filepath.Join(root, "app.conf"), Context: "http"}
	report, err := CheckWith(context.Background(), in, &policy.Policy{Version: 1}, []rules.Rule{warnRule{}}, Limits{MaxFiles: 10, MaxBytes: 100, MaxIncludeDepth: 1})
	if err != nil {
		t.Fatal(err)
	}
	if !report.Allowed || len(report.Findings) != 1 {
		t.Errorf("an unset finding limit should keep the default: %+v", report)
	}
}

func TestCheckLargestByteLimitStillReads(t *testing.T) {
	root := writeFiles(t, map[string]string{"app.conf": "include inc.conf;\nrefuse_me;\n", "inc.conf": "refuse_me;\n"})
	limits := DefaultLimits
	limits.MaxBytes = math.MaxInt64
	seen := []string{}
	report, err := check(t, root, Input{Entry: filepath.Join(root, "app.conf"), Context: "http", ConfRoot: root}, recordRule{seen: &seen}, limits)
	if err != nil {
		t.Fatal(err)
	}
	if report.Allowed || len(report.Findings) != 2 {
		t.Errorf("every file should be read with the largest byte limit: %+v", report)
	}
}

// refuseRule refuses the statement named refuse_me
type refuseRule struct{}

func (r refuseRule) Meta() rules.Meta {
	return rules.Meta{ID: "refuse-one", Risk: policy.RiskHigh, DefaultAction: policy.ActionRefuse, Summary: "refuses refuse_me"}
}
func (r refuseRule) Statement(c *rules.Context, n *rules.Node) {
	if n.Name() == "refuse_me" {
		c.Report(n, "refused")
	}
}
func (r refuseRule) Finish(c *rules.Context) {}

func TestCheckKeepsRefusalsBeforeWarnings(t *testing.T) {
	root := writeFiles(t, map[string]string{"app.conf": "a;\nb;\nc;\nd;\ne;\nrefuse_me;\n", "many.conf": strings.Repeat("refuse_me;\n", 5) + "a;\n"})
	limits := DefaultLimits
	limits.MaxFindings = 6
	in := Input{FS: os.DirFS("/"), Entry: filepath.Join(root, "app.conf"), Context: "http"}
	report, err := CheckWith(context.Background(), in, &policy.Policy{Version: 1}, []rules.Rule{warnRule{}, refuseRule{}}, limits)
	if err != nil {
		t.Fatal(err)
	}
	refused := 0
	for _, f := range report.Findings {
		if f.RuleID == "refuse-one" {
			refused++
		}
	}
	if refused != 1 || len(report.Findings) != 7 || report.FindingsLeftOut != 1 {
		t.Errorf("the refusal should replace a warning: %+v", report)
	}
	if last := report.Findings[len(report.Findings)-1]; last.RuleID != FindingLimitID || !strings.HasPrefix(last.Message, "1 more finding was left out, 0 of them refusals, and 6 were kept,") {
		t.Errorf("the last finding should say one finding was left out: %+v", last)
	}

	in.Entry = filepath.Join(root, "many.conf")
	report, err = CheckWith(context.Background(), in, &policy.Policy{Version: 1}, []rules.Rule{warnRule{}, refuseRule{}}, limits)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, f := range report.Findings {
		counts[f.RuleID]++
	}
	if counts["refuse-one"] != 5 || counts["warn-all"] != 1 || report.FindingsLeftOut != 5 {
		t.Errorf("each refusal should replace a different warning, want 5 refusals and 1 warning: %v %+v", counts, report)
	}
}

func TestCheckUnsetLimitsIgnoreDefaultLimits(t *testing.T) {
	saved := DefaultLimits
	defer func() { DefaultLimits = saved }()
	DefaultLimits = Limits{}

	root := writeFiles(t, map[string]string{"app.conf": "location / {\n  include inc.conf;\n}\n", "inc.conf": "a;\n"})
	in := Input{FS: os.DirFS("/"), Entry: filepath.Join(root, "app.conf"), Context: "server", ConfRoot: root}
	report, err := CheckWith(context.Background(), in, &policy.Policy{Version: 1}, []rules.Rule{warnRule{}}, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if !report.Allowed || len(report.Findings) != 3 {
		t.Errorf("unset limits should not follow a changed DefaultLimits: %+v", report)
	}
}
