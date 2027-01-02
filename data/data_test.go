package data

import (
	"regexp"
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/directives"
)

var cvePattern = regexp.MustCompile(`^CVE-\d{4}-\d+$`)

var imagePattern = regexp.MustCompile(`^[a-z]+:[0-9.]+@sha256:[0-9a-f]{64}$`)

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
		if strings.Contains(d.Replacement, ";") || strings.HasPrefix(d.Replacement, "nothing") {
			t.Errorf("%s: replacement %q must name something to use instead", key, d.Replacement)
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

	dynamic := map[string][]string{
		"ubuntu-22.04": {"mail", "stream", "stream_geoip", "http_geoip", "http_perl", "http_image_filter", "http_xslt_filter", "echo", "headers_more"},
		"ubuntu-24.04": {"mail", "stream", "stream_geoip", "http_geoip", "http_perl", "echo", "headers_more", "lua", "njs", "memc", "set_misc", "srcache"},
		"ubuntu-26.04": {"mail", "stream", "stream_geoip", "http_geoip", "http_perl", "echo", "headers_more", "lua", "njs", "memc", "set_misc", "srcache", "http_v3"},
		"debian-12":    {"mail", "stream", "stream_geoip", "http_geoip", "http_perl", "echo", "headers_more", "lua", "njs", "memc", "set_misc", "srcache"},
		"debian-13":    {"mail", "stream", "stream_geoip", "http_geoip", "http_perl", "echo", "headers_more", "lua", "njs", "memc", "set_misc", "srcache", "http_v3"},
	}
	for name, modules := range dynamic {
		d, _ := tables.Distro(name)
		for _, module := range modules {
			if !d.HasModule(module) {
				t.Errorf("%s: missing the %s module, which its packages had when the table was first built", name, module)
			}
		}
	}
}

// distroMinimums are the highest nginx_min each distro may have. The captures analysis reads a distro's nginx_min, so
// a rebuilt table must not raise it; raising it takes a hand edit here.
var distroMinimums = map[string]string{
	"ubuntu-22.04": "1.18.0",
	"ubuntu-24.04": "1.24.0",
	"ubuntu-26.04": "1.28.3",
	"debian-12":    "1.22.1",
	"debian-13":    "1.26.3",
}

func TestDistroMinimumsDoNotRise(t *testing.T) {
	for _, d := range Bundled().Distros {
		ceiling, ok := distroMinimums[d.Name]
		if !ok {
			t.Errorf("%s: add its nginx_min to distroMinimums", d.Name)
			continue
		}
		if directives.CompareVersions(version(t, d.Name, d.NginxMin), version(t, d.Name, ceiling)) > 0 {
			t.Errorf("%s: nginx_min %s is above %s; raising it takes a hand edit of distroMinimums", d.Name, d.NginxMin, ceiling)
		}
		if !imagePattern.MatchString(d.Image) {
			t.Errorf("%s: image %q must be pinned by digest", d.Name, d.Image)
		}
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
		if !cvePattern.MatchString(cve.ID) {
			t.Errorf("%q is not a CVE ID", cve.ID)
		}
		if cve.Title == "" || len(cve.Vulnerable) == 0 {
			t.Errorf("%s: missing a title or vulnerable releases", cve.ID)
		}
		if HasControl(cve.Title) || strings.Join(strings.Fields(cve.Title), " ") != cve.Title {
			t.Errorf("%s: the title %q must be one line of plain text", cve.ID, cve.Title)
		}
		if cve.Severity != "" && !KnownSeverity(cve.Severity) {
			t.Errorf("%s: unknown severity %q", cve.ID, cve.Severity)
		}
		if cve.Advisory != "" && (!strings.HasPrefix(cve.Advisory, "https://") || HasControl(cve.Advisory) || strings.ContainsAny(cve.Advisory, " \t")) {
			t.Errorf("%s: the advisory link %q must be https", cve.ID, cve.Advisory)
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

func TestHasControl(t *testing.T) {
	for text, want := range map[string]bool{
		"Buffer overflow in the ngx_http_mp4_module": false,
		"Überlauf":  false,
		"a\x1b[31m": true,
		"a\u0085":   true,
		"a\u202eb":  true,
		"a\u200bb":  true,
		"a\u2028b":  true,
		"a\u2029b":  true,
		"a\ufeffb":  true,
	} {
		if got := HasControl(text); got != want {
			t.Errorf("HasControl(%q) = %t, want %t", text, got, want)
		}
	}
}

func TestBundledTLSDefaults(t *testing.T) {
	defaults := TLSDefaults()
	if len(defaults) == 0 {
		t.Fatal("no tls defaults")
	}
	known := map[string]int{"SSLv2": 0, "SSLv3": 1, "TLSv1": 2, "TLSv1.1": 3, "TLSv1.2": 4, "TLSv1.3": 5}
	var previous []int
	for _, d := range defaults {
		since := version(t, d.Since, d.Since)
		if previous != nil && directives.CompareVersions(since, previous) <= 0 {
			t.Errorf("%s is not after the entry before it", d.Since)
		}
		previous = since
		last := -1
		for _, protocol := range d.Protocols {
			rank, ok := known[protocol]
			if !ok || rank <= last {
				t.Errorf("%s: protocols %v must be known names, oldest first", d.Since, d.Protocols)
			}
			last = rank
		}
		if !sourcePattern.MatchString(d.Source) {
			t.Errorf("%s: source %q must be nginx's CHANGES file or an nginx commit", d.Since, d.Source)
		}
	}
	if oldest := directives.NginxVersions()[0]; directives.CompareVersions(version(t, oldest, oldest), version(t, defaults[0].Since, defaults[0].Since)) < 0 {
		t.Errorf("the oldest release in the directive tables, %s, is before the first tls default, %s", oldest, defaults[0].Since)
	}
}
