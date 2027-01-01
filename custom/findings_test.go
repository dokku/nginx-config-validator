package custom_test

import (
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/validator"
)

func TestCustomRuleFindingsAreLimited(t *testing.T) {
	report, err := checkConfig(t, strings.Repeat("a;\n", validator.DefaultLimits.MaxFindings*5), []policy.CustomRule{rule(policy.ActionWarn, "true")}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) != validator.DefaultLimits.MaxFindings+1 {
		t.Fatalf("got %d findings, want %d and one saying how many were left out", len(report.Findings), validator.DefaultLimits.MaxFindings)
	}
	if report.Allowed {
		t.Error("a check that left warnings out should not allow the config")
	}
	if last := report.Findings[len(report.Findings)-1]; last.RuleID != validator.FindingLimitID {
		t.Errorf("the last finding should say how many were left out: %+v", last)
	}
}
