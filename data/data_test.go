package data

import (
	"regexp"
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/directives"
)

var sourcePattern = regexp.MustCompile(`^(https://nginx\.org/en/CHANGES|https://github\.com/nginx/nginx/commit/[0-9a-f]{40})$`)

// version parses a release or fails the test
func version(t *testing.T, what string, value string) []int {
	t.Helper()
	v, err := directives.ParseVersion(value)
	if err != nil {
		t.Errorf("%s: %v", what, err)
	}
	return v
}

func TestBundledDeprecations(t *testing.T) {
	tables := Bundled()
	if len(tables.Deprecations) == 0 {
		t.Fatal("no deprecations")
	}
	seen := map[string]bool{}
	for _, d := range tables.Deprecations {
		key := d.Directive + " " + d.Parameter
		if seen[key] {
			t.Errorf("%s is listed twice", key)
		}
		seen[key] = true
		if len(directives.Lookup(d.Directive)) == 0 {
			t.Errorf("%s is not in the directive tables", d.Directive)
		}
		since := version(t, key, d.DeprecatedSince)
		if d.RemovedSince != "" {
			removed := version(t, key, d.RemovedSince)
			if directives.CompareVersions(removed, since) <= 0 {
				t.Errorf("%s: removed in %s, not after its deprecation in %s", key, d.RemovedSince, d.DeprecatedSince)
			}
		}
		if !sourcePattern.MatchString(d.Source) {
			t.Errorf("%s: source %q must be nginx's CHANGES file or an nginx commit", key, d.Source)
		}
	}
}

func TestBundledDistros(t *testing.T) {
	tables := Bundled()
	want := []string{"debian-12", "debian-13", "ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04"}
	if got := tables.DistroNames(); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("distros are %v, want %v", got, want)
	}

	known := map[string]bool{}
	for _, d := range directives.All() {
		known[d.Module] = true
	}
	for _, d := range tables.Distros {
		minimum := version(t, d.Name, d.NginxMin)
		maximum := version(t, d.Name, d.NginxMax)
		if directives.CompareVersions(minimum, maximum) > 0 {
			t.Errorf("%s: nginx_min %s is above nginx_max %s", d.Name, d.NginxMin, d.NginxMax)
		}
		for _, module := range d.Modules {
			if !known[module] {
				t.Errorf("%s: %s is not a directive table module", d.Name, module)
			}
		}
		for _, module := range []string{"nginx", "event", "http", "http_core", "http_ssl", "http_proxy"} {
			if !d.HasModule(module) {
				t.Errorf("%s: missing the %s module, which every nginx package has", d.Name, module)
			}
		}
	}

	jammy, _ := tables.Distro("ubuntu-22.04")
	if jammy.HasModule("lua") {
		t.Error("ubuntu-22.04 has no lua package in main or universe")
	}
}

func TestBundledCVEs(t *testing.T) {
	tables := Bundled()
	if len(tables.CVEs) == 0 {
		t.Fatal("no CVEs")
	}
	seen := map[string]bool{}
	for _, cve := range tables.CVEs {
		if seen[cve.ID] {
			t.Errorf("%s is listed twice", cve.ID)
		}
		seen[cve.ID] = true
		if cve.Title == "" || len(cve.Vulnerable) == 0 {
			t.Errorf("%s: missing a title or vulnerable releases", cve.ID)
		}
		for _, r := range cve.Vulnerable {
			for _, v := range strings.Split(r, "-") {
				version(t, cve.ID, v)
			}
		}
		for _, fixed := range cve.NotVulnerable {
			if !strings.HasSuffix(fixed, "+") {
				t.Errorf("%s: not vulnerable entry %q must end in +", cve.ID, fixed)
			}
			version(t, cve.ID, strings.TrimSuffix(fixed, "+"))
		}
	}
}

func TestParseSortsModules(t *testing.T) {
	tables, err := Parse([]byte("[]"), []byte(`[{"name": "x", "modules": ["lua", "http_core"]}]`), []byte("[]"))
	if err != nil {
		t.Fatal(err)
	}
	d, ok := tables.Distro("x")
	if !ok || !d.HasModule("lua") || !d.HasModule("http_core") || d.HasModule("njs") {
		t.Errorf("modules not looked up: %+v", d)
	}
	if _, err := Parse([]byte("{"), []byte("[]"), []byte("[]")); err == nil {
		t.Error("expected an error for invalid JSON")
	}
}
