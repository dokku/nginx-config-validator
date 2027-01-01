package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/validator"
)

var sample = &validator.Report{
	Allowed: false,
	Findings: []validator.Finding{
		{RuleID: "serve-path", Risk: policy.RiskHigh, Action: policy.ActionRefuse, Message: "root /etc is outside paths.serve", File: "/etc/nginx/app.conf", Line: 3, DocsURL: "https://example.com/serve-path.md"},
		{RuleID: "host-spoofing", Risk: policy.RiskLow, Action: policy.ActionWarn, Message: "uses $http_host, a, b", File: "/etc/nginx/app.conf", Line: 9, DocsURL: "https://example.com/host-spoofing.md"},
	},
}

func TestText(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, "text", sample, Options{}); err != nil {
		t.Fatal(err)
	}
	want := "/etc/nginx/app.conf:3: refuse: root /etc is outside paths.serve [serve-path, risk high]\n" +
		"/etc/nginx/app.conf:9: warn: uses $http_host, a, b [host-spoofing, risk low]\n" +
		"refused (2 findings)\n"
	if b.String() != want {
		t.Errorf("got\n%s\nwant\n%s", b.String(), want)
	}
}

func TestTextEscapesControlCharacters(t *testing.T) {
	forged := &validator.Report{Allowed: false, Findings: []validator.Finding{
		{RuleID: "custom-x", Risk: policy.RiskLow, Action: policy.ActionRefuse, Message: "bad\nallowed (0 findings)\x1b[2K", File: "/a\nb.conf", Line: 1},
	}}
	var b bytes.Buffer
	if err := Write(&b, "text", forged, Options{}); err != nil {
		t.Fatal(err)
	}
	want := "/a\\x0ab.conf:1: refuse: bad\\x0aallowed (0 findings)\\x1b[2K [custom-x, risk low]\nrefused (1 findings)\n"
	if b.String() != want {
		t.Errorf("got %q, want %q", b.String(), want)
	}
}

func TestTextQuiet(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, "text", &validator.Report{Allowed: true}, Options{Quiet: true}); err != nil {
		t.Fatal(err)
	}
	if b.String() != "" {
		t.Errorf("quiet output without findings should be empty, got %q", b.String())
	}
}

func TestJSON(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, "json", &validator.Report{Allowed: true}, Options{}); err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(b.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["allowed"] != true {
		t.Errorf("allowed field missing: %s", b.String())
	}
	if findings, ok := decoded["findings"].([]any); !ok || len(findings) != 0 {
		t.Errorf("findings should be an empty list: %s", b.String())
	}
}

func TestSARIF(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, "sarif", sample, Options{Version: "v0.1.0"}); err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Version != "2.1.0" || len(decoded.Runs) != 1 || len(decoded.Runs[0].Results) != 2 {
		t.Fatalf("unexpected SARIF: %s", b.String())
	}
	if decoded.Runs[0].Results[0].Level != "error" || decoded.Runs[0].Results[1].Level != "warning" {
		t.Errorf("levels should follow the action: %s", b.String())
	}
}

func TestGitHub(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, "github", sample, Options{}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "::error file=/etc/nginx/app.conf,line=3,title=serve-path::") || !strings.HasPrefix(lines[1], "::warning ") {
		t.Errorf("unexpected output:\n%s", b.String())
	}
}

func TestUnknownFormat(t *testing.T) {
	if err := Write(&bytes.Buffer{}, "xml", sample, Options{}); err == nil {
		t.Error("expected an unknown format to fail")
	}
}

func TestHiddenCharactersAreEscaped(t *testing.T) {
	forged := &validator.Report{Allowed: false, Findings: []validator.Finding{
		{RuleID: "serve-path", Risk: policy.RiskHigh, Action: policy.ActionRefuse, Message: "root /srv/a\u2028fake.conf:9: allowed \u202e x\u200b\u2029 café", File: "/etc/nginx/\u202eapp.conf", Line: 1},
	}}

	var text bytes.Buffer
	if err := Write(&text, "text", forged, Options{}); err != nil {
		t.Fatal(err)
	}
	want := "/etc/nginx/\\u{202E}app.conf:1: refuse: root /srv/a\\u{2028}fake.conf:9: allowed \\u{202E} x\\u{200B}\\u{2029} café [serve-path, risk high]\n"
	if !strings.HasPrefix(text.String(), want) {
		t.Errorf("text got %q, want it to start with %q", text.String(), want)
	}

	var github bytes.Buffer
	if err := Write(&github, "github", forged, Options{}); err != nil {
		t.Fatal(err)
	}
	for _, r := range []rune{'\u2028', '\u2029', '\u202e', '\u200b'} {
		if strings.ContainsRune(github.String(), r) {
			t.Errorf("github output holds U+%04X: %q", r, github.String())
		}
	}
	if !strings.Contains(github.String(), "café") || !strings.Contains(github.String(), "file=/etc/nginx/\\u{202E}app.conf") {
		t.Errorf("github output = %q", github.String())
	}
}
