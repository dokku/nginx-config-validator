package commands

import (
	"testing"

	"github.com/dokku/nginx-config-validator/policy"
)

func TestReportCatalogHasCustomRules(t *testing.T) {
	p := &policy.Policy{Version: 1, CustomRules: []policy.CustomRule{{ID: "custom-x", Risk: policy.RiskLow, Action: policy.ActionWarn, Message: "m", Expr: "true"}}}
	for _, rule := range reportCatalog(p) {
		if rule.Meta().ID == "custom-x" {
			return
		}
	}
	t.Fatal("the report catalog leaves out the policy's custom rules, so SARIF output has no rule entry for them")
}
