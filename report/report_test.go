package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/internal/textescape"
	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/rules"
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

func TestTextDoesNotDoubleMessageBackslashes(t *testing.T) {
	r := &validator.Report{Findings: []validator.Finding{
		{RuleID: "x", Risk: policy.RiskLow, Action: policy.ActionWarn, Message: textescape.Message("a\\u{202E}b\u202e"), File: "/a\\u{202E}.conf", Line: 1},
	}}
	var b bytes.Buffer
	if err := Write(&b, "text", r, Options{}); err != nil {
		t.Fatal(err)
	}
	if want := `/a\\u{202E}.conf:1: warn: a\\u{202E}b\u{202E} [x, risk low]` + "\n"; !strings.HasPrefix(b.String(), want) {
		t.Errorf("got %q, want it to start with %q", b.String(), want)
	}
	b.Reset()
	if err := Write(&b, "github", r, Options{}); err != nil {
		t.Fatal(err)
	}
	if want := `::warning file=/a\\u{202E}.conf,line=1,title=x::a\\u{202E}b\u{202E} ()`; !strings.HasPrefix(b.String(), want) {
		t.Errorf("got %q, want it to start with %q", b.String(), want)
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

func TestEscapeTextClasses(t *testing.T) {
	escaped := map[string][]rune{
		"C0, DEL and C1":    {0x00, 0x1b, 0x7f, 0x85, 0x9f},
		"line separators":   {0x2028, 0x2029},
		"bidi controls":     {0x061c, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069},
		"default ignorable": {0x00ad, 0x034f, 0x115f, 0x1160, 0x17b4, 0x180e, 0x200b, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x3164, 0xffa0, 0xfeff, 0xe0000, 0xe0001, 0xe0041, 0xe007f},
		"private use":       {0xe000, 0xf8ff, 0xf0000, 0x10fffd},
		"noncharacters":     {0xfdd0, 0xfffe, 0xffff, 0x1fffe},
		"unassigned":        {0x0378, 0x2fffd},
		"braille blank":     {0x2800},
	}
	for class, runes := range escaped {
		for _, r := range runes {
			got := escapeText(string(r))
			want := fmt.Sprintf(`\u{%04X}`, r)
			if r < 0xa0 {
				want = fmt.Sprintf(`\x%02x`, r)
			}
			if got != want {
				t.Errorf("%s: U+%04X printed as %q, want %q", class, r, got, want)
			}
		}
	}

	intact := map[string]string{
		"ZWJ family emoji":   "\U0001F468\u200D\U0001F469\u200D\U0001F467",
		"Persian ZWNJ word":  "\u0645\u06CC\u200C\u062E\u0648\u0627\u0647\u0645",
		"variation selector": "\u2764\uFE0F \u8FBB\U000E0100",
		"letters and marks":  "cafe\u0301 café Ωμέγα 日本語",
		"look-alike spaces":  "a\u00a0b\u3000c",
	}
	for name, s := range intact {
		if got := escapeText(s); got != s {
			t.Errorf("%s: printed as %q, want it intact", name, got)
		}
	}
}

func TestGitHubFileKeepsNonASCIIName(t *testing.T) {
	r := &validator.Report{Allowed: false, Findings: []validator.Finding{
		{RuleID: "serve-path", Risk: policy.RiskHigh, Action: policy.ActionRefuse, Message: "m", File: "/etc/nginx/café, 日本:1.conf", Line: 2},
	}}
	var b bytes.Buffer
	if err := Write(&b, "github", r, Options{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "file=/etc/nginx/café%2C 日本%3A1.conf,line=2,") {
		t.Errorf("github output = %q, want the file name with only , and : encoded", b.String())
	}
}

// sarifOutput is the part of a SARIF log the tests read
type sarifOutput struct {
	Runs []struct {
		Tool struct {
			Driver struct {
				Rules []struct {
					ID                   string         `json:"id"`
					HelpURI              string         `json:"helpUri"`
					DefaultConfiguration map[string]any `json:"defaultConfiguration"`
					Properties           map[string]any `json:"properties"`
				} `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		OriginalURIBaseIDs map[string]map[string]string `json:"originalUriBaseIds"`
		Results            []struct {
			RuleID    string `json:"ruleId"`
			RuleIndex *int   `json:"ruleIndex"`
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation map[string]string `json:"artifactLocation"`
					Region           map[string]int    `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
		} `json:"results"`
	} `json:"runs"`
}

func writeSARIFFor(t *testing.T, r *validator.Report, opts Options) sarifOutput {
	t.Helper()
	var b bytes.Buffer
	if err := Write(&b, "sarif", r, opts); err != nil {
		t.Fatal(err)
	}
	var decoded sarifOutput
	if err := json.Unmarshal(b.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Runs) != 1 {
		t.Fatalf("expected one run: %s", b.String())
	}
	return decoded
}

func TestSARIFRules(t *testing.T) {
	catalog := rules.Catalog()
	out := writeSARIFFor(t, sample, Options{Catalog: catalog})
	run := out.Runs[0]
	if len(run.Tool.Driver.Rules) != len(catalog)+1 {
		t.Fatalf("expected every rule in the driver, got %d", len(run.Tool.Driver.Rules))
	}
	for i, result := range run.Results {
		if result.RuleIndex == nil || run.Tool.Driver.Rules[*result.RuleIndex].ID != result.RuleID {
			t.Errorf("result %d: ruleIndex does not point at %s", i, result.RuleID)
		}
	}
	byID := map[string]int{}
	for i, rule := range run.Tool.Driver.Rules {
		byID[rule.ID] = i
	}
	serve := run.Tool.Driver.Rules[byID["serve-path"]]
	if serve.Properties["security-severity"] != "8.0" || serve.DefaultConfiguration["level"] != "error" {
		t.Errorf("serve-path: unexpected rule entry %+v", serve)
	}
	tags, _ := serve.Properties["tags"].([]any)
	if len(tags) != 2 || tags[0] != "security" || tags[1] != "external/cwe/cwe-22" {
		t.Errorf("serve-path: unexpected tags %v", tags)
	}
	host := run.Tool.Driver.Rules[byID["host-spoofing"]]
	if host.DefaultConfiguration["level"] != "warning" || host.Properties["security-severity"] != "2.0" {
		t.Errorf("host-spoofing: unexpected rule entry %+v", host)
	}
	charset := run.Tool.Driver.Rules[byID["location-path-charset"]]
	if charset.DefaultConfiguration["enabled"] != false || charset.DefaultConfiguration["level"] != "none" {
		t.Errorf("a rule that is off by default should be disabled: %+v", charset)
	}
}

func TestSARIFLocations(t *testing.T) {
	r := &validator.Report{Findings: []validator.Finding{
		{RuleID: "serve-path", Action: policy.ActionRefuse, File: "/repo/conf/my app.conf", Line: 3},
		{RuleID: "serve-path", Action: policy.ActionRefuse, File: "/etc/nginx/nginx.conf", Line: 0},
	}}

	absolute := writeSARIFFor(t, r, Options{}).Runs[0]
	if got := absolute.Results[0].Locations[0].PhysicalLocation.ArtifactLocation; got["uri"] != "file:///repo/conf/my%20app.conf" || got["uriBaseId"] != "" {
		t.Errorf("without a base dir the uri should be absolute: %v", got)
	}
	if absolute.Results[1].Locations[0].PhysicalLocation.Region != nil {
		t.Error("a finding without a line should have no region")
	}

	relative := writeSARIFFor(t, r, Options{BaseDir: "/repo"}).Runs[0]
	if got := relative.Results[0].Locations[0].PhysicalLocation.ArtifactLocation; got["uri"] != "conf/my%20app.conf" || got["uriBaseId"] != "%SRCROOT%" {
		t.Errorf("a file under the base dir should be relative: %v", got)
	}
	if got := relative.OriginalURIBaseIDs["%SRCROOT%"]["uri"]; got != "file:///repo/" {
		t.Errorf("the base id should name the base dir, got %q", got)
	}
	if got := relative.Results[1].Locations[0].PhysicalLocation.ArtifactLocation; got["uri"] != "file:///etc/nginx/nginx.conf" {
		t.Errorf("a file outside the base dir should stay absolute: %v", got)
	}
}
