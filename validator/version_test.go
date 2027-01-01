package validator

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/data"
	"github.com/dokku/nginx-config-validator/directives"
	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/rules"
)

// fixtureTables reads the data tables in testdata/versiondata, which tests use in place of the bundled ones
func fixtureTables(t *testing.T) *data.Tables {
	t.Helper()
	read := func(name string) []byte {
		content, err := os.ReadFile(filepath.Join("testdata", "versiondata", name))
		if err != nil {
			t.Fatal(err)
		}
		return content
	}
	tables, err := data.Parse(read("deprecations.json"), read("distros.json"), read("cves.json"))
	if err != nil {
		t.Fatal(err)
	}
	return tables
}

// versionFinding is an expected finding of a version-aware rule
type versionFinding struct {
	rule string
	line int
}

// checkVersions checks a config with the version-aware rules over the fixture tables and returns the report. only
// limits the check to one rule; empty runs all three.
func checkVersions(t *testing.T, only string, config string, nginx policy.Nginx, maxRisk policy.Risk) (*Report, string) {
	t.Helper()
	catalog := []rules.Rule{}
	for _, rule := range rules.VersionRules(fixtureTables(t)) {
		if only == "" || rule.Meta().ID == only {
			catalog = append(catalog, rule)
		}
	}
	root := writeFiles(t, map[string]string{"nginx.conf": config})
	entry := filepath.Join(root, "nginx.conf")
	p := &policy.Policy{Version: 1, Nginx: nginx, MaxRisk: maxRisk}
	report, err := CheckWith(context.Background(), Input{FS: os.DirFS("/"), Entry: entry, Context: "main", ConfRoot: root}, p, catalog, DefaultLimits)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	return report, entry
}

// assertFindings compares a report's findings with the expected rule IDs and lines, and checks every finding warns
func assertFindings(t *testing.T, name string, report *Report, want []versionFinding) {
	t.Helper()
	if len(report.Findings) != len(want) {
		t.Errorf("%s: got %d findings, want %d: %+v", name, len(report.Findings), len(want), report.Findings)
		return
	}
	for i, finding := range report.Findings {
		if finding.RuleID != want[i].rule || finding.Line != want[i].line {
			t.Errorf("%s: finding %d is %s at line %d, want %s at line %d: %s", name, i, finding.RuleID, finding.Line, want[i].rule, want[i].line, finding.Message)
		}
		if finding.Action != policy.ActionWarn {
			t.Errorf("%s: finding %d has action %s, want warn", name, i, finding.Action)
		}
	}
	if !report.Allowed {
		t.Errorf("%s: warn findings must leave the config allowed", name)
	}
}

func TestDeprecatedDirective(t *testing.T) {
	listen := "events {}\nhttp {\n  server {\n    listen 443 ssl http2;\n  }\n}\n"
	cases := []struct {
		name   string
		config string
		nginx  policy.Nginx
		want   []versionFinding
	}{
		{name: "http2 parameter from 1.18.0 to latest", config: listen, nginx: policy.Nginx{Min: "1.18.0", Max: "latest"}, want: []versionFinding{{"deprecated-directive", 4}}},
		{name: "http2 parameter from 1.26.0 to latest", config: listen, nginx: policy.Nginx{Min: "1.26.0", Max: "latest"}, want: []versionFinding{{"deprecated-directive", 4}}},
		{name: "http2 parameter up to 1.24.0", config: listen, nginx: policy.Nginx{Min: "1.18.0", Max: "1.24.0"}},
		{name: "http2 parameter with no nginx section", config: listen},
		{name: "http2 parameter with only nginx.min", config: listen, nginx: policy.Nginx{Min: "1.18.0"}, want: []versionFinding{{"deprecated-directive", 4}}},
		{name: "http2 parameter on a distro with nginx 1.18.0", config: listen, nginx: policy.Nginx{Distro: "ubuntu-22.04"}},
		{name: "http2 parameter on a distro with nginx 1.26.3", config: listen, nginx: policy.Nginx{Distro: "debian-13"}, want: []versionFinding{{"deprecated-directive", 4}}},
		{name: "deprecated directive", config: "events {}\nhttp {\n  http2_idle_timeout 3m;\n}\n", nginx: policy.Nginx{Max: "1.20.0"}, want: []versionFinding{{"deprecated-directive", 3}}},
		{name: "deprecated directive before its deprecation", config: "events {}\nhttp {\n  http2_idle_timeout 3m;\n}\n", nginx: policy.Nginx{Max: "1.19.6"}},
		{name: "removed parameter", config: "events {}\nhttp {\n  aio sendfile;\n}\n", nginx: policy.Nginx{Max: "1.22.0"}, want: []versionFinding{{"deprecated-directive", 3}}},
		{name: "deprecated parameter before its removal", config: "events {}\nhttp {\n  aio sendfile;\n}\n", nginx: policy.Nginx{Max: "1.20.0"}, want: []versionFinding{{"deprecated-directive", 3}}},
		{name: "directive removed in the directive tables", config: "events {}\nhttp {\n  server {\n    ssl on;\n  }\n}\n", nginx: policy.Nginx{Max: "latest"}, want: []versionFinding{{"deprecated-directive", 4}}},
		{name: "directive deprecated before its removal", config: "events {}\nhttp {\n  server {\n    ssl on;\n  }\n}\n", nginx: policy.Nginx{Max: "1.24.0"}, want: []versionFinding{{"deprecated-directive", 4}}},
		{name: "current directive", config: "events {}\nhttp {\n  server {\n    listen 443 ssl;\n    http2 on;\n  }\n}\n", nginx: policy.Nginx{Max: "latest"}},
	}
	for _, tc := range cases {
		report, _ := checkVersions(t, "deprecated-directive", tc.config, tc.nginx, "")
		assertFindings(t, tc.name, report, tc.want)
	}
}

func TestDeprecatedDirectiveMessages(t *testing.T) {
	cases := []struct {
		name   string
		config string
		nginx  policy.Nginx
		want   string
	}{
		{
			name:   "deprecated parameter",
			config: "events {}\nhttp {\n  server {\n    listen 443 ssl http2;\n  }\n}\n",
			nginx:  policy.Nginx{Max: "1.26.0"},
			want:   "the http2 parameter of the listen directive (\"http2\") is deprecated since nginx 1.25.1, and nginx.max is 1.26.0; use the http2 directive instead",
		},
		{
			name:   "removed parameter",
			config: "events {}\nhttp {\n  aio sendfile;\n}\n",
			nginx:  policy.Nginx{Max: "1.22.0"},
			want:   "the sendfile parameter of the aio directive (\"sendfile\") was removed in nginx 1.21.5, and nginx.max is 1.22.0",
		},
		{
			name:   "removed directive",
			config: "events {}\nhttp {\n  server {\n    ssl on;\n  }\n}\n",
			nginx:  policy.Nginx{Max: "1.26.0"},
			want:   "the ssl directive was removed in nginx 1.25.1, and nginx.max is 1.26.0",
		},
		{
			name:   "deprecated directive on a distro",
			config: "events {}\nhttp {\n  server {\n    listen 443 ssl http2;\n  }\n}\n",
			nginx:  policy.Nginx{Distro: "debian-13"},
			want:   "the http2 parameter of the listen directive (\"http2\") is deprecated since nginx 1.25.1, and nginx.distro debian-13 ships nginx 1.26.3; use the http2 directive instead",
		},
	}
	for _, tc := range cases {
		report, _ := checkVersions(t, "deprecated-directive", tc.config, tc.nginx, "")
		if len(report.Findings) != 1 {
			t.Errorf("%s: got %d findings, want 1: %+v", tc.name, len(report.Findings), report.Findings)
			continue
		}
		if report.Findings[0].Message != tc.want {
			t.Errorf("%s: message\n  got  %s\n  want %s", tc.name, report.Findings[0].Message, tc.want)
		}
	}
}

func TestModuleUnavailable(t *testing.T) {
	lua := "events {}\nhttp {\n  server {\n    location / {\n      content_by_lua_block {\n        ngx.say(\"hi\")\n      }\n    }\n  }\n}\n"
	streamProxy := "events {}\nstream {\n  server {\n    listen 12345;\n    proxy_pass 127.0.0.1:5432;\n  }\n}\n"
	httpProxy := "events {}\nhttp {\n  server {\n    location / {\n      proxy_pass http://127.0.0.1:5000;\n    }\n  }\n}\n"
	cases := []struct {
		name   string
		config string
		nginx  policy.Nginx
		want   []versionFinding
	}{
		{name: "lua on a distro without lua", config: lua, nginx: policy.Nginx{Distro: "ubuntu-22.04"}, want: []versionFinding{{"module-unavailable", 5}}},
		{name: "lua on a distro with lua", config: lua, nginx: policy.Nginx{Distro: "debian-13"}},
		{name: "lua without a distro", config: lua, nginx: policy.Nginx{Min: "1.18.0"}},
		{name: "stream proxy on a distro without it", config: streamProxy, nginx: policy.Nginx{Distro: "debian-13"}, want: []versionFinding{{"module-unavailable", 5}}},
		{name: "stream proxy on a distro with it", config: streamProxy, nginx: policy.Nginx{Distro: "ubuntu-22.04"}},
		{name: "http proxy on a distro without the stream proxy", config: httpProxy, nginx: policy.Nginx{Distro: "debian-13"}},
	}
	for _, tc := range cases {
		report, _ := checkVersions(t, "module-unavailable", tc.config, tc.nginx, "")
		assertFindings(t, tc.name, report, tc.want)
	}

	report, _ := checkVersions(t, "module-unavailable", lua, policy.Nginx{Distro: "ubuntu-22.04"}, "")
	want := "the content_by_lua_block directive comes from the lua module, which the nginx packages of nginx.distro ubuntu-22.04 do not include"
	if len(report.Findings) == 1 && report.Findings[0].Message != want {
		t.Errorf("message\n  got  %s\n  want %s", report.Findings[0].Message, want)
	}
}

func TestNginxVersionCVE(t *testing.T) {
	config := "events {}\nhttp {\n}\n"
	cases := []struct {
		name  string
		nginx policy.Nginx
		want  []string
	}{
		{name: "every release", nginx: policy.Nginx{Min: "1.18.0", Max: "latest"}, want: []string{"CVE-2099-0001", "CVE-2099-0002"}},
		{name: "no nginx section"},
		{name: "only nginx.max", nginx: policy.Nginx{Max: "latest"}, want: []string{"CVE-2099-0001", "CVE-2099-0002"}},
		{name: "fixed on its branch", nginx: policy.Nginx{Min: "1.24.1", Max: "1.24.9"}},
		{name: "before the fix on its branch", nginx: policy.Nginx{Min: "1.24.0", Max: "1.24.0"}, want: []string{"CVE-2099-0001"}},
		{name: "stable branch before its fix", nginx: policy.Nginx{Min: "1.30.5", Max: "1.30.5"}, want: []string{"CVE-2099-0002"}},
		{name: "stable branch with its fix", nginx: policy.Nginx{Min: "1.30.9", Max: "1.30.9"}},
		{name: "a range that only touches a vulnerable release at its top", nginx: policy.Nginx{Min: "1.19.0", Max: "1.20.0"}, want: []string{"CVE-2099-0001"}},
		{name: "after every fix", nginx: policy.Nginx{Min: "1.31.11", Max: "latest"}},
		{name: "a distro", nginx: policy.Nginx{Distro: "debian-13"}},
	}
	for _, tc := range cases {
		report, entry := checkVersions(t, "nginx-version-cve", config, tc.nginx, "")
		if len(report.Findings) != len(tc.want) {
			t.Errorf("%s: got %d findings, want %d: %+v", tc.name, len(report.Findings), len(tc.want), report.Findings)
			continue
		}
		for i, finding := range report.Findings {
			if finding.RuleID != "nginx-version-cve" || finding.File != entry || finding.Line != 0 || finding.Action != policy.ActionWarn {
				t.Errorf("%s: unexpected finding %+v", tc.name, finding)
			}
			if !strings.Contains(finding.Message, tc.want[i]) {
				t.Errorf("%s: finding %d does not name %s: %s", tc.name, i, tc.want[i], finding.Message)
			}
		}
	}

	messages := []struct {
		name  string
		nginx policy.Nginx
		want  []string
	}{
		{
			name:  "nginx.min affected, with a fix on its branch",
			nginx: policy.Nginx{Min: "1.24.0", Max: "1.26.0"},
			want:  []string{"CVE-2099-0001 (Overflow in a test module, severity medium) affects nginx 1.24.0, which is between nginx.min 1.24.0 and nginx.max 1.26.0; the fix for its branch is in 1.24.1, so raise nginx.min to 1.24.1"},
		},
		{
			name:  "nginx.min affected, with a fix on its branch above nginx.max",
			nginx: policy.Nginx{Min: "1.24.0", Max: "1.24.0"},
			want:  []string{"CVE-2099-0001 (Overflow in a test module, severity medium) affects nginx 1.24.0, which is between nginx.min 1.24.0 and nginx.max 1.24.0; the fix for its branch is in 1.24.1, above nginx.max 1.24.0, so raise nginx.min and nginx.max to at least 1.24.1"},
		},
		{
			name:  "nginx.min affected, with no fix on its branch and the fix above nginx.max",
			nginx: policy.Nginx{Min: "1.22.0", Max: "1.22.0"},
			want:  []string{"CVE-2099-0001 (Overflow in a test module, severity medium) affects nginx 1.22.0, which is between nginx.min 1.22.0 and nginx.max 1.22.0; its branch has no fix, and it is fixed in 1.25.3, above nginx.max 1.22.0, so raise nginx.min and nginx.max to at least 1.25.3"},
		},
		{
			name:  "nginx.min affected, with no fix on its branch",
			nginx: policy.Nginx{Min: "1.22.0", Max: "1.26.0"},
			want:  []string{"CVE-2099-0001 (Overflow in a test module, severity medium) affects nginx 1.22.0, which is between nginx.min 1.22.0 and nginx.max 1.26.0; its branch has no fix, and it is fixed in 1.25.3, so raise nginx.min to 1.25.3"},
		},
		{
			name:  "a fixed stable nginx.min and the default nginx.max",
			nginx: policy.Nginx{Min: "1.30.9"},
			want:  []string{"CVE-2099-0002 (Use-after-free in a test module) affects nginx 1.31.0, which is between nginx.min 1.30.9 and nginx.max " + directives.LatestVersion() + "; nginx.min 1.30.9 is not affected, so lower nginx.max below 1.31.0"},
		},
	}
	for _, tc := range messages {
		report, _ := checkVersions(t, "nginx-version-cve", config, tc.nginx, "")
		if len(report.Findings) != len(tc.want) {
			t.Errorf("%s: got %d findings, want %d: %+v", tc.name, len(report.Findings), len(tc.want), report.Findings)
			continue
		}
		for i, finding := range report.Findings {
			if finding.Message != tc.want[i] {
				t.Errorf("%s: message\n  got  %s\n  want %s", tc.name, finding.Message, tc.want[i])
			}
		}
	}
}

func TestVersionRulesStayWarnUnderTheLowestCeiling(t *testing.T) {
	config := "events {}\nhttp {\n  server {\n    listen 443 ssl http2;\n    location / {\n      content_by_lua_block {\n        ngx.say(\"hi\")\n      }\n    }\n  }\n}\n"
	report, _ := checkVersions(t, "", config, policy.Nginx{Min: "1.18.0", Max: "latest"}, policy.RiskLow)
	assertFindings(t, "deprecation and CVEs", report, []versionFinding{{"nginx-version-cve", 0}, {"nginx-version-cve", 0}, {"deprecated-directive", 4}})

	report, _ = checkVersions(t, "", config, policy.Nginx{Distro: "ubuntu-22.04"}, policy.RiskLow)
	assertFindings(t, "module", report, []versionFinding{{"module-unavailable", 6}})
}
