package simulate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/dokku/nginx-config-validator/rules"
	"github.com/dokku/nginx-config-validator/validator"
)

// tableRow is one request of the simulate table, with what simulate must answer. The same table is sent to real
// nginx by TestTableAgainstNginx.
type tableRow struct {
	name    string
	request Request

	// server and location are the lines of the expected blocks in testdata/nginx.conf; location 0 means none
	server   int
	location int

	// path is the expected $request_filename; empty means it is not compared
	path string

	// status is the expected status when nginx answers before content: 400, 301 or 404
	status int

	// redirect is the expected Location of a 301
	redirect string

	// redirects marks rows where nginx makes an internal redirect that simulate does not follow, so nginx reports
	// another location; they are not compared against nginx
	redirects bool

	// cannot marks rows simulate must refuse to answer
	cannot bool
}

// table is the simulate table
var table = []tableRow{
	{name: "root location", request: Request{Host: "a.test", URI: "/"}, server: 3, location: 7, path: "/srv/a/"},
	{name: "dot dot segment", request: Request{Host: "a.test", URI: "/x/../y"}, server: 3, location: 7, path: "/srv/a/y"},
	{name: "encoded dot dot segment", request: Request{Host: "a.test", URI: "/a/%2e%2e/static/f"}, server: 3, location: 11, path: "/srv/a/static/f"},
	{name: "climbing above root", request: Request{Host: "a.test", URI: "/%2e%2e/etc/passwd"}, status: 400},
	{name: "climbing above root with dots", request: Request{Host: "a.test", URI: "/a/../../b"}, status: 400},
	{name: "bad escape", request: Request{Host: "a.test", URI: "/a%zz"}, status: 400},
	{name: "encoded newline before regex end", request: Request{Host: "a.test", URI: "/admin%0A"}, server: 3, location: 15, path: "/srv/a/admin\n"},
	{name: "regex end", request: Request{Host: "a.test", URI: "/admin"}, server: 3, location: 15, path: "/srv/a/admin"},
	{name: "regex end does not match more", request: Request{Host: "a.test", URI: "/admin/x"}, server: 3, location: 7, path: "/srv/a/admin/x"},
	{name: "exact", request: Request{Host: "a.test", URI: "/exact"}, server: 3, location: 9, path: "/srv/a/exact"},
	{name: "exact needs the whole uri", request: Request{Host: "a.test", URI: "/exact/"}, server: 3, location: 7, path: "/srv/a/exact/"},
	{name: "noregex prefix beats regex", request: Request{Host: "a.test", URI: "/noregex/a.php"}, server: 3, location: 13, path: "/srv/a/noregex/a.php"},
	{name: "regex beats prefix", request: Request{Host: "a.test", URI: "/static/a.php"}, server: 3, location: 17, path: "/srv/a/static/a.php"},
	{name: "query string is not matched", request: Request{Host: "a.test", URI: "/static/a?x.php"}, server: 3, location: 11, path: "/srv/a/static/a"},
	{name: "nested prefix", request: Request{Host: "a.test", URI: "/nested/deep/x"}, server: 3, location: 20, path: "/srv/a/nested/deep/x"},
	{name: "nested regex", request: Request{Host: "a.test", URI: "/nested/rex"}, server: 3, location: 22, path: "/srv/a/nested/rex"},
	{name: "outer regex after nested miss", request: Request{Host: "a.test", URI: "/nested/a.php"}, server: 3, location: 17, path: "/srv/a/nested/a.php"},
	{name: "prefix kept after nested miss", request: Request{Host: "a.test", URI: "/nested/other"}, server: 3, location: 19, path: "/srv/a/nested/other"},
	{name: "regex with nested regex", request: Request{Host: "a.test", URI: "/rx/inner"}, server: 3, location: 26, path: "/srv/a/rx/inner"},
	{name: "regex without nested match", request: Request{Host: "a.test", URI: "/rx/other"}, server: 3, location: 25, path: "/srv/a/rx/other"},
	{name: "alias in regex location", request: Request{Host: "a.test", URI: "/al/abc"}, server: 3, location: 29, path: "/srv/alias/abc"},
	{name: "alias in prefix location", request: Request{Host: "a.test", URI: "/pre/f.txt"}, server: 3, location: 32, path: "/srv/prefix/f.txt"},
	{name: "automatic redirect", request: Request{Host: "a.test", URI: "/api"}, server: 3, location: 35, status: 301, redirect: "/api/"},
	{name: "automatic redirect keeps args", request: Request{Host: "a.test", URI: "/api?a=1"}, server: 3, location: 35, status: 301, redirect: "/api/?a=1"},
	{name: "proxied", request: Request{Host: "a.test", URI: "/api/x"}, server: 3, location: 35},
	{name: "try_files", request: Request{Host: "a.test", URI: "/tf/x"}, server: 3, location: 38, redirects: true},
	{name: "caseless regex", request: Request{Host: "a.test", URI: "/case/x"}, server: 3, location: 41, path: "/srv/a/case/x"},
	{name: "merged slashes", request: Request{Host: "a.test", URI: "//static//f"}, server: 3, location: 11, path: "/srv/a/static/f"},
	{name: "default server for an unknown host", request: Request{Host: "unknown.test", URI: "/f"}, server: 3, location: 7, path: "/srv/a/f"},
	{name: "default server without a host", request: Request{URI: "/f"}, server: 3, location: 7, path: "/srv/a/f"},
	{name: "host is lowercased and loses a trailing dot and port", request: Request{Host: "B.TEST.:18080", URI: "/f"}, server: 44, location: 48, path: "/srv/b/f"},
	{name: "invalid host", request: Request{Host: "a..test", URI: "/f"}, status: 400},
	{name: "star wildcard", request: Request{Host: "x.wild.test", URI: "/f"}, server: 44, location: 48, path: "/srv/b/f"},
	{name: "star wildcard needs a subdomain", request: Request{Host: "wild.test", URI: "/f"}, server: 3, location: 7, path: "/srv/a/f"},
	{name: "dot wildcard matches the base name", request: Request{Host: "dot.test", URI: "/f"}, server: 44, location: 48, path: "/srv/b/f"},
	{name: "dot wildcard matches subdomains", request: Request{Host: "a.b.dot.test", URI: "/f"}, server: 44, location: 48, path: "/srv/b/f"},
	{name: "one name on the first port", request: Request{Host: "b.test", Port: 18080, URI: "/f"}, server: 44, location: 48, path: "/srv/b/f"},
	{name: "one name on the second port", request: Request{Host: "b.test", Port: 18443, URI: "/f"}, server: 51, location: 55, path: "/srv/b443/f"},
	{name: "merge_slashes off", request: Request{Host: "m.test", Port: 18081, URI: "//x//y"}, server: 58, location: 64, path: "/srv/m//x//y"},
	{name: "merge_slashes off single slashes", request: Request{Host: "m.test", Port: 18081, URI: "/x/y"}, server: 58, location: 62, path: "/srv/m/x/y"},
	{name: "exact before a non-portable regex", request: Request{Port: 18082, URI: "/ok"}, server: 67, location: 70, path: "/srv/r/ok"},
	{name: "non-portable regex", request: Request{Port: 18082, URI: "/z"}, cannot: true},
}

// loadFixture loads testdata/nginx.conf
func loadFixture(t *testing.T) *rules.Config {
	t.Helper()
	path, err := filepath.Abs(filepath.Join("testdata", "nginx.conf"))
	if err != nil {
		t.Fatal(err)
	}
	config, err := validator.Load(context.Background(), validator.Input{FS: os.DirFS("/"), Entry: path, ConfRoot: filepath.Dir(path)}, validator.DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	return config
}

// rowRequest fills a row's defaults: port 18080 and address 127.0.0.1
func rowRequest(row tableRow) Request {
	request := row.request
	if request.Port == 0 {
		request.Port = 18080
	}
	if request.Address == "" {
		request.Address = "127.0.0.1"
	}
	return request
}

func TestTable(t *testing.T) {
	config := loadFixture(t)
	for _, row := range table {
		t.Run(row.name, func(t *testing.T) {
			result, err := Simulate(config, rowRequest(row), "")
			var cannot *CannotSimulateError
			if row.cannot {
				if !errors.As(err, &cannot) {
					t.Fatalf("Simulate = %+v, %v, want cannot simulate", result, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Simulate: %v", err)
			}
			if result.Status != row.status {
				t.Errorf("status = %d, want %d", result.Status, row.status)
			}
			if row.status == 400 {
				return
			}
			if result.Server == nil || result.Server.Line != row.server {
				t.Errorf("server = %+v, want line %d", result.Server, row.server)
			}
			gotLocation := 0
			if result.Location != nil {
				gotLocation = result.Location.Line
			}
			if gotLocation != row.location {
				t.Errorf("location = %+v, want line %d", result.Location, row.location)
			}
			if row.path != "" && result.Path != row.path {
				t.Errorf("path = %q, want %q", result.Path, row.path)
			}
			if result.Redirect != row.redirect {
				t.Errorf("redirect = %q, want %q", result.Redirect, row.redirect)
			}
		})
	}
}

func TestResultDetails(t *testing.T) {
	config := loadFixture(t)

	result, err := Simulate(config, Request{Host: "a.test", Address: "127.0.0.1", Port: 18080, URI: "/tf/x?q=1"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if result.TryFiles != "/srv/a/tf/x" || result.Args != "q=1" {
		t.Errorf("try_files = %q, args = %q", result.TryFiles, result.Args)
	}

	result, err = Simulate(config, Request{Host: "a.test", Address: "127.0.0.1", Port: 18080, URI: "/api/x"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if result.Upstream != "proxy_pass http://127.0.0.1:9" {
		t.Errorf("upstream = %q", result.Upstream)
	}

	if _, err := Simulate(config, Request{Address: "127.0.0.1", Port: 9999, URI: "/"}, ""); err == nil {
		t.Error("Simulate answered for a port no server listens on")
	}
}

func TestParseComplexURI(t *testing.T) {
	tests := []struct {
		raw, uri, args string
		merge          bool
		bad            bool
	}{
		{raw: "/a/./b", uri: "/a/b", merge: true},
		{raw: "/a/b/..", uri: "/a/", merge: true},
		{raw: "/a/b/.", uri: "/a/b/", merge: true},
		{raw: "/a%2fb", uri: "/a/b", merge: true},
		{raw: "/a%3fb?c", uri: "/a?b", args: "c", merge: true},
		{raw: "/a%2523", uri: "/a%23", merge: true},
		{raw: "/a//b", uri: "/a/b", merge: true},
		{raw: "/a//b", uri: "/a//b"},
		{raw: "/a#frag", uri: "/a", merge: true},
		{raw: "/a/..?x", uri: "/", args: "x", merge: true},
		{raw: "/a%00", bad: true, merge: true},
		{raw: "/..", bad: true, merge: true},
		{raw: "/a%2", bad: true, merge: true},
	}
	for _, test := range tests {
		uri, args, err := parseComplexURI(test.raw, test.merge)
		if test.bad {
			if !errors.Is(err, errBadRequest) {
				t.Errorf("%q: err = %v, want bad request", test.raw, err)
			}
			continue
		}
		if err != nil || uri != test.uri || args != test.args {
			t.Errorf("%q: got %q %q %v, want %q %q", test.raw, uri, args, err, test.uri, test.args)
		}
	}
}

func TestValidateHost(t *testing.T) {
	tests := map[string]string{
		"Example.COM":       "example.com",
		"example.com.":      "example.com",
		"example.com:8080":  "example.com",
		"[::1]:80":          "[::1]",
		"a..b":              "",
		"a/b":               "",
		".":                 "",
		"example.com:99999": "",
	}
	for in, want := range tests {
		got, ok := validateHost(in)
		if want == "" {
			if ok {
				t.Errorf("%q: got %q, want invalid", in, got)
			}
			continue
		}
		if !ok || got != want {
			t.Errorf("%q: got %q %v, want %q", in, got, ok, want)
		}
	}
}
