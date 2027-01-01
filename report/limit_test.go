package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/validator"
)

var capped = &validator.Report{
	Allowed: false,
	Findings: []validator.Finding{
		{RuleID: "serve-path", Risk: policy.RiskHigh, Action: policy.ActionRefuse, Message: "root /etc is outside paths.serve", File: "/etc/nginx/app.conf", Line: 3},
		{RuleID: validator.FindingLimitID, Risk: policy.RiskHigh, Action: policy.ActionRefuse, Message: "5 more findings were left out", File: "/etc/nginx/app.conf", DocsURL: validator.FindingLimitDocs},
	},
	FindingsLeftOut: 5,
}

func TestTextCountsFindingsLeftOut(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, "text", capped, Options{}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(b.String(), "refused (2 findings, 5 more left out)\n") {
		t.Errorf("the summary should count the findings left out:\n%s", b.String())
	}
}

func TestJSONCountsFindingsLeftOut(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, "json", capped, Options{}); err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		FindingsLeftOut int `json:"findings_left_out"`
	}
	if err := json.Unmarshal(b.Bytes(), &decoded); err != nil || decoded.FindingsLeftOut != 5 {
		t.Errorf("JSON should count the findings left out: %v\n%s", err, b.String())
	}
}

func TestGitHubLeavesOutLineZero(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, "github", capped, Options{}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[1], "::error file=/etc/nginx/app.conf,title=max-findings::") {
		t.Errorf("a finding without a line should have no line property:\n%s", b.String())
	}
}

func TestSARIFListsTheFindingLimit(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, "sarif", capped, Options{}); err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID      string `json:"id"`
						HelpURI string `json:"helpUri"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b.Bytes(), &decoded); err != nil || len(decoded.Runs) != 1 {
		t.Fatalf("unexpected SARIF: %v\n%s", err, b.String())
	}
	for _, rule := range decoded.Runs[0].Tool.Driver.Rules {
		if rule.ID == validator.FindingLimitID && rule.HelpURI == validator.FindingLimitDocs {
			return
		}
	}
	t.Errorf("SARIF should list the finding limit as a rule:\n%s", b.String())
}
