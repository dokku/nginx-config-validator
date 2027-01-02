package rules

import (
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/data"
	"github.com/dokku/nginx-config-validator/directives"
	"github.com/dokku/nginx-config-validator/paths"
	"github.com/dokku/nginx-config-validator/policy"
)

func TestRemovedIn(t *testing.T) {
	cases := []struct {
		name    string
		maximum string
		removed string
	}{
		{"ssl", directives.LatestVersion(), "1.25.1"},
		{"ssl", "1.25.0", ""},
		{"spdy_chunk_size", "1.20.0", "1.19.7"},
		{"http2_idle_timeout", directives.LatestVersion(), ""},
		{"proxy_ssl_certificate", directives.LatestVersion(), ""},
		{"no_such_directive", directives.LatestVersion(), ""},
		{"ssl", "1.16.0", ""},
	}
	for _, tc := range cases {
		removed, ok := removedIn(tc.name, tc.maximum)
		if removed != tc.removed || ok != (tc.removed != "") {
			t.Errorf("removedIn(%s, %s) = %q, %t, want %q", tc.name, tc.maximum, removed, ok, tc.removed)
		}
	}
}

func TestAffected(t *testing.T) {
	cve := data.CVE{ID: "CVE-2099-1", Vulnerable: []string{"1.20.0-1.25.2", "1.0.7-1.0.15"}, NotVulnerable: []string{"1.25.3+", "1.24.1+"}}
	cases := map[string]bool{
		"1.19.9": false,
		"1.20.0": true,
		"1.24.0": true,
		"1.24.1": false,
		"1.24.5": false,
		"1.25.2": true,
		"1.25.3": false,
		"1.0.10": true,
		"1.0.16": false,
	}
	for release, want := range cases {
		if got := Affected(cve, release); got != want {
			t.Errorf("Affected(%s) = %t, want %t", release, got, want)
		}
	}

	unfixed := data.CVE{ID: "CVE-2099-2", Vulnerable: []string{"1.25.3"}}
	if !Affected(unfixed, "1.25.3") || Affected(unfixed, "1.25.4") {
		t.Error("a single release range with no fix")
	}
}

func TestNginxRange(t *testing.T) {
	tables, err := data.Parse([]byte("[]"), []byte(`[{"name": "ubuntu-22.04", "nginx_min": "1.18.0", "nginx_max": "1.18.1"}]`), []byte("[]"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		nginx    policy.Nginx
		min, max string
	}{
		{policy.Nginx{}, directives.NginxVersions()[0], directives.LatestVersion()},
		{policy.Nginx{Min: "1.24.0", Max: "latest"}, "1.24.0", directives.LatestVersion()},
		{policy.Nginx{Min: "1.24.0", Max: "1.26.0"}, "1.24.0", "1.26.0"},
		{policy.Nginx{Min: "99.0.0"}, "99.0.0", "99.0.0"},
		{policy.Nginx{Min: "99.0.0", Max: "latest"}, "99.0.0", "99.0.0"},
		{policy.Nginx{Distro: "ubuntu-22.04"}, "1.18.0", "1.18.1"},
	}
	for _, tc := range cases {
		minimum, maximum := NginxRange(&policy.Policy{Version: 1, Nginx: tc.nginx}, tables)
		if minimum != tc.min || maximum != tc.max {
			t.Errorf("NginxRange(%+v) = %s, %s, want %s, %s", tc.nginx, minimum, maximum, tc.min, tc.max)
		}
	}
}

func TestVersionRulesAreLowRiskWarnings(t *testing.T) {
	for _, rule := range VersionRules(data.Bundled()) {
		meta := rule.Meta()
		if meta.Risk != policy.RiskLow || meta.DefaultAction != policy.ActionWarn {
			t.Errorf("%s: risk %s and action %s, want low and warn", meta.ID, meta.Risk, meta.DefaultAction)
		}
		if _, ok := Find(meta.ID); !ok {
			t.Errorf("%s is not in the catalog", meta.ID)
		}
	}
}

func TestAnalysisTakesNginxMinFromTheDistro(t *testing.T) {
	tables, err := data.Parse([]byte("[]"), []byte(`[{"name": "ubuntu-26.04", "nginx_min": "1.29.4", "nginx_max": "1.29.4"}]`), []byte("[]"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		nginx policy.Nginx
		query bool
	}{
		{policy.Nginx{Distro: "ubuntu-26.04"}, false},
		{policy.Nginx{Min: "1.28.0"}, true},
	} {
		c := NewContext(&Config{Loaded: true}, &policy.Policy{Version: 1, Nginx: tc.nginx}, paths.Checker{})
		c.SetTables(tables)
		if got := c.Analysis().Variable("host").Query; got != tc.query {
			t.Errorf("%+v: $host may hold ? = %t, want %t", tc.nginx, got, tc.query)
		}
	}
}

func TestVersionStateIsComputedOncePerCheck(t *testing.T) {
	c := NewContext(&Config{Loaded: true}, &policy.Policy{Version: 1, Nginx: policy.Nginx{Min: "1.0.0"}}, paths.Checker{})
	first := versionsFor(c, nil)
	if versionsFor(c, nil) != first {
		t.Error("the version state is recomputed within a check")
	}
	if removed, ok := first.removedIn("ssl"); !ok || removed != "1.25.1" || first.removed["ssl"] != "1.25.1" {
		t.Errorf("removedIn(ssl) = %q, %t, and is not cached", removed, ok)
	}
}

func TestCVEAdviceAboveTheMaximum(t *testing.T) {
	cve := data.CVE{ID: "CVE-2099-1", NotVulnerable: []string{"99.0.1+"}, Vulnerable: []string{"1.0.0-99.0.0"}}
	latest := directives.LatestVersion()
	got := cveAdvice(cve, "1.24.0", "1.24.0", latest, false)
	want := "its branch has no fix, and it is fixed in 99.0.1, so raise nginx.min to at least 99.0.1"
	if got != want {
		t.Errorf("nginx.max unset:\n  got  %s\n  want %s", got, want)
	}
	got = cveAdvice(cve, "1.24.0", "1.24.0", "1.26.0", true)
	want = "its branch has no fix, and it is fixed in 99.0.1, above nginx.max 1.26.0, so raise nginx.min and nginx.max to at least 99.0.1"
	if got != want {
		t.Errorf("nginx.max set:\n  got  %s\n  want %s", got, want)
	}
}

func TestVersionRangeWithADistroTheTablesLack(t *testing.T) {
	tables, err := data.Parse([]byte("[]"), []byte("[]"), []byte("[]"))
	if err != nil {
		t.Fatal(err)
	}
	c := NewContext(&Config{Loaded: true}, &policy.Policy{Version: 1, Nginx: policy.Nginx{Distro: "ubuntu-26.04"}}, paths.Checker{})
	c.SetTables(tables)
	if got := versionRange(c); strings.Contains(got, "packages it") || !strings.Contains(got, "do not list nginx.distro ubuntu-26.04") {
		t.Errorf("the range should say the tables lack the distro, got %q", got)
	}
}
