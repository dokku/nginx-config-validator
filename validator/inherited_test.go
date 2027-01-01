package validator

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/rules"
)

// inheritedCase is a config checked in the http block and the line of the inherited-http-directive finding it should
// get, or 0 for none
type inheritedCase struct {
	name   string
	config string
	line   int
}

// inheritedCases are configs with an inherited directive on line 2, and the http-level declarations an app's file needs
var inheritedCases = []inheritedCase{
	{name: "deny", config: "# app\ndeny all;\n", line: 2},
	{name: "allow", config: "# app\nallow 10.0.0.0/8;\n", line: 2},
	{name: "auth_basic", config: "# app\nauth_basic \"closed\";\n", line: 2},
	{name: "resolver", config: "# app\nresolver 127.0.0.11 valid=10s;\n", line: 2},
	{name: "add_header", config: "# app\nadd_header X-Frame-Options DENY;\n", line: 2},
	{name: "access_log", config: "# app\naccess_log {log}/app.log;\n", line: 2},
	{name: "proxy_set_header", config: "# app\nproxy_set_header Host example.com;\n", line: 2},
	{name: "client_max_body_size", config: "# app\nclient_max_body_size 1g;\n", line: 2},
	{name: "ssl_session_cache", config: "# app\nssl_session_cache shared:app:1m;\n", line: 2},
	{name: "limit_req", config: "limit_req_zone $binary_remote_addr zone=app:1m rate=1r/s;\nlimit_req zone=app;\n", line: 2},
	{name: "types block", config: "# app\ntypes { text/html html; }\n", line: 2},
	{name: "quoted directive", config: "# app\n\"deny\" all;\n", line: 2},
	{name: "directive outside the tables", config: "# app\nsubs_filter foo bar;\n", line: 2},
	{name: "block outside the tables", config: "# app\nauth_pam_block {\n  x 1;\n}\n", line: 2},
	{name: "auth_pam outside the tables", config: "# app\nauth_pam \"closed\";\n", line: 2},
	{name: "geoip2_proxy outside the tables", config: "# app\ngeoip2_proxy 10.0.0.0/8;\n", line: 2},
	{name: "geoip2_proxy_recursive outside the tables", config: "# app\ngeoip2_proxy_recursive on;\n", line: 2},
	{name: "inherited directive in a server", config: "server {\n  deny all;\n  auth_basic \"closed\";\n  resolver 127.0.0.11;\n}\n"},
	{name: "inherited directive in a location", config: "server {\n  location / { deny all; }\n}\n"},
	{name: "upstream", config: "upstream app-5000 {\n  keepalive 16;\n  server 127.0.0.1:5000;\n}\n"},
	{name: "geoip2, http only outside the tables", config: "geoip2 {outside}/server.crt {\n  $geo_country default=US country iso_code;\n}\n"},
	{name: "map", config: "map $http_upgrade $connection_upgrade {\n  default upgrade;\n  '' close;\n}\n"},
	{name: "geo", config: "geo $internal {\n  default 0;\n  10.0.0.0/8 1;\n}\n"},
	{name: "split_clients", config: "split_clients $remote_addr $variant {\n  50% a;\n  * b;\n}\n"},
	{name: "limit zones", config: "limit_req_zone $binary_remote_addr zone=app-req:1m rate=1r/s;\nlimit_conn_zone $binary_remote_addr zone=app-conn:1m;\n"},
	{name: "cache path", config: "proxy_cache_path {cache}/app keys_zone=app-cache:1m;\n"},
	{name: "log_format", config: "log_format app '$remote_addr $request';\n"},
	{name: "hash sizes", config: "map_hash_bucket_size 128;\nvariables_hash_max_size 2048;\n"},
	{name: "server block", config: "server {\n  listen 80;\n  server_name app.example.com;\n  location / { proxy_pass http://app-5000; }\n}\n"},
}

func TestInheritedHTTPDirective(t *testing.T) {
	e := newDokkuEnv(t)
	for _, c := range inheritedCases {
		t.Run(c.name, func(t *testing.T) {
			report, err := e.check(t, e.app(true, false), "http", c.config)
			if err != nil {
				t.Fatalf("Check: %v", err)
			}
			lines := []int{}
			for _, f := range report.Findings {
				if f.RuleID != "inherited-http-directive" {
					continue
				}
				if f.Action != policy.ActionRefuse {
					t.Errorf("action = %s, want refuse", f.Action)
				}
				lines = append(lines, f.Line)
			}
			switch {
			case c.line == 0 && len(lines) != 0:
				t.Fatalf("expected no inherited-http-directive finding, got %s", describe(report))
			case c.line != 0 && (len(lines) != 1 || lines[0] != c.line):
				t.Fatalf("expected one inherited-http-directive finding on line %d, got lines %v: %s", c.line, lines, describe(report))
			}
		})
	}
}

func TestInheritedHTTPDirectiveAllowsHTTPDeclarations(t *testing.T) {
	e := confCommandEnv(t)
	for _, c := range inheritedCases {
		if c.line != 0 {
			continue
		}
		t.Run(c.name, func(t *testing.T) {
			report, err := e.check(t, e.app(true, false), "http", c.config)
			if err != nil || !report.Allowed {
				t.Fatalf("expected the config to be allowed: %v %s", err, describe(report))
			}
		})
	}
}

func TestInheritedHTTPDirectiveThroughInclude(t *testing.T) {
	e := newDokkuEnv(t)
	e.write(t, "{confd}/deny.conf", "# app\ndeny all;\n")

	report, err := e.check(t, e.app(true, false), "http", "include {confd}/deny.conf;\n")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range report.Findings {
		if f.RuleID == "inherited-http-directive" {
			found = true
			if f.File != filepath.Join(e.confD, "deny.conf") || f.Line != 2 {
				t.Errorf("finding at %s:%d, want the included file's line 2", f.File, f.Line)
			}
		}
	}
	if !found {
		t.Fatalf("expected a directive from a file included at the top level to be refused: %s", describe(report))
	}

	report, err = e.check(t, e.app(true, false), "http", "server {\n  include {confd}/deny.conf;\n}\n")
	if err != nil || !report.Allowed {
		t.Fatalf("expected a directive from a file included in a server block to be allowed: %v %s", err, describe(report))
	}
}

func TestInheritedHTTPDirectiveOpenRestyInclude(t *testing.T) {
	e := newDokkuEnv(t)
	for _, c := range []struct {
		context string
		refused bool
	}{
		{context: "http", refused: true},
		{context: "server"},
		{context: "location"},
	} {
		report, err := e.check(t, include(true, false), c.context, "deny all;\n")
		if err != nil {
			t.Fatalf("%s: %v", c.context, err)
		}
		if hasRule(report, "inherited-http-directive") != c.refused {
			t.Errorf("%s: refused = %v, want %v: %s", c.context, !c.refused, c.refused, describe(report))
		}
	}
}

func TestInheritedHTTPDirectiveIsOffByDefault(t *testing.T) {
	root := writeFiles(t, map[string]string{"app.conf": "deny all;\n"})
	in := Input{FS: os.DirFS("/"), Entry: filepath.Join(root, "app.conf"), Context: "http", ConfRoot: root}
	report, err := CheckWith(context.Background(), in, &policy.Policy{Version: 1}, rules.Catalog(), DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(report, "inherited-http-directive") {
		t.Fatalf("expected the rule to be off without a policy setting it: %s", describe(report))
	}
}

func TestInheritedHTTPDirectiveOnlyAtTheHTTPLevel(t *testing.T) {
	e := newDokkuEnv(t)
	report, err := e.check(t, e.app(true, false), "main", "http {\n  deny all;\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(report, "inherited-http-directive") {
		t.Fatalf("expected a file checked as the main config not to be refused: %s", describe(report))
	}
}

func TestInheritedHTTPDirectiveMessage(t *testing.T) {
	e := newDokkuEnv(t)
	report, err := e.check(t, e.app(true, false), "http", "deny all;\n")
	if err != nil {
		t.Fatal(err)
	}
	want := `"deny all" is set at the top level of the http block, where every server block that does not set it inherits it; move it into a server block`
	for _, f := range report.Findings {
		if f.RuleID == "inherited-http-directive" {
			if f.Message != want {
				t.Errorf("message = %q, want %q", f.Message, want)
			}
			return
		}
	}
	t.Fatalf("expected an inherited-http-directive finding: %s", describe(report))
}
