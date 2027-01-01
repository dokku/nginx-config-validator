package validator

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/policy"
)

// sharedVariableCase is a config, the block it is checked in, and the line of the shared-variable-definition finding
// it should get with and without a prefix, or 0 for none
type sharedVariableCase struct {
	name     string
	context  string
	config   string
	prefixed int
	bare     int
}

// sharedVariableCases define variables on line 2, checked with the prefix app_ and with no prefix
var sharedVariableCases = []sharedVariableCase{
	{name: "map to a header variable", context: "http", config: "# app\nmap $remote_addr $http_upgrade { default websocket; }\n", prefixed: 2, bare: 2},
	{name: "map to a header variable in another case", context: "http", config: "# app\nmap $remote_addr $HTTP_Host { default x; }\n", prefixed: 2, bare: 2},
	{name: "map to an exact built-in", context: "http", config: "# app\nmap $remote_addr $host { default x; }\n", prefixed: 2, bare: 2},
	{name: "map to a changeable built-in", context: "http", config: "# app\nmap $remote_addr $args { default x; }\n", prefixed: 2, bare: 2},
	{name: "map to an argument variable", context: "http", config: "# app\nmap $remote_addr $arg_p { default x; }\n", prefixed: 2, bare: 2},
	{name: "map to a cookie variable", context: "http", config: "# app\nmap $remote_addr $cookie_s { default x; }\n", prefixed: 2, bare: 2},
	{name: "map to an upstream header variable", context: "http", config: "# app\nmap $remote_addr $upstream_http_x { default x; }\n", prefixed: 2, bare: 2},
	{name: "map to a sent header variable", context: "http", config: "# app\nmap $remote_addr $sent_http_x { default x; }\n", prefixed: 2, bare: 2},
	{name: "map to a braced built-in", context: "http", config: "# app\nmap $remote_addr ${http_upgrade} { default x; }\n", prefixed: 2, bare: 2},
	{name: "map to another name", context: "http", config: "# app\nmap $http_upgrade $connection_upgrade { default upgrade; }\n", prefixed: 2},
	{name: "map to the prefix", context: "http", config: "# app\nmap $http_upgrade $app_connection_upgrade { default upgrade; }\n"},
	{name: "map to the prefix in another case", context: "http", config: "# app\nmap $http_upgrade $APP_upgrade { default upgrade; }\n"},
	{name: "geo with a source", context: "http", config: "# app\ngeo $remote_addr $http_x_real_ip { default 1; }\n", prefixed: 2, bare: 2},
	{name: "geo without a source", context: "http", config: "# app\ngeo $http_x_real_ip { default 1; }\n", prefixed: 2, bare: 2},
	{name: "geo to another name", context: "http", config: "# app\ngeo $remote_addr $office { default 0; }\n", prefixed: 2},
	{name: "geo to the prefix", context: "http", config: "# app\ngeo $app_office { default 0; }\n"},
	{name: "split_clients", context: "http", config: "# app\nsplit_clients $remote_addr $http_upgrade { * x; }\n", prefixed: 2, bare: 2},
	{name: "split_clients to another name", context: "http", config: "# app\nsplit_clients $remote_addr $variant { * a; }\n", prefixed: 2},
	{name: "split_clients to the prefix", context: "http", config: "# app\nsplit_clients $remote_addr $app_variant { * a; }\n"},
	{name: "json_set", context: "http", config: "# app\njson_set $http_host $request_body a;\n", prefixed: 2, bare: 2},
	{name: "json_set to another name", context: "http", config: "# app\njson_set $user $request_body a;\n", prefixed: 2},
	{name: "perl_set", context: "http", config: "# app\nperl_set $http_host main::f;\n", prefixed: 2, bare: 2},
	{name: "js_set", context: "http", config: "# app\njs_set $http_host main.f;\n", prefixed: 2, bare: 2},
	{name: "js_set in a location", context: "http", config: "server {\n  location / { js_set $http_host main.f; }\n}\n", prefixed: 2, bare: 2},
	{name: "js_set to another name", context: "http", config: "# app\njs_set $user main.f;\n", prefixed: 2},
	{name: "js_var", context: "http", config: "# app\njs_var $http_host x;\n", prefixed: 2, bare: 2},
	{name: "js_var in a server", context: "server", config: "# app\njs_var $user;\n", prefixed: 2},
	{name: "geoip2 entry", context: "http", config: "geoip2 {outside}/server.crt {\n  $http_upgrade default=x country iso_code;\n}\n", prefixed: 2, bare: 2},
	{name: "geoip2 entry to another name", context: "http", config: "geoip2 {outside}/server.crt {\n  $geo_country default=US country iso_code;\n}\n", prefixed: 2},
	{name: "geoip2 entry to the prefix", context: "http", config: "geoip2 {outside}/server.crt {\n  $app_country default=US country iso_code;\n}\n"},
	{name: "set is per request", context: "http", config: "server {\n  set $http_upgrade x;\n}\n"},
	{name: "auth_request_set in a location", context: "http", config: "server {\n  location /x { auth_request /s; auth_request_set $http_upgrade v; }\n}\n", prefixed: 2, bare: 2},
	{name: "auth_request_set in another case", context: "http", config: "server {\n  location /x { auth_request /s; auth_request_set $HTTP_Connection v; }\n}\n", prefixed: 2, bare: 2},
	{name: "auth_request_set to an argument variable", context: "http", config: "server {\n  location /x { auth_request /s; auth_request_set $arg_p v; }\n}\n", prefixed: 2, bare: 2},
	{name: "auth_request_set to another name", context: "http", config: "server {\n  location /x { auth_request /s; auth_request_set $user $upstream_http_x_user; }\n}\n"},
	{name: "auth_request_set to the prefix", context: "http", config: "server {\n  location /x { auth_request /s; auth_request_set $app_user $upstream_http_x_user; }\n}\n"},
	{name: "map to invalid_referer", context: "http", config: "# app\nmap $remote_addr $invalid_referer { default 0; }\n", prefixed: 2, bare: 2},
	{name: "map to uid_got", context: "http", config: "# app\nmap $remote_addr $uid_got { default 0; }\n", prefixed: 2, bare: 2},
	{name: "named capture in a location", context: "http", config: "server {\n  location ~ ^/(?<http_upgrade>[a-z]+)$ { return 204; }\n}\n", prefixed: 2, bare: 2},
	{name: "quoted named capture in a location", context: "http", config: "server {\n  location ~ \"^/(?'cookie_s'[a-z]+)$\" { return 204; }\n}\n", prefixed: 2, bare: 2},
	{name: "python named capture in a server name", context: "http", config: "server {\n  server_name ~^(?P<host>.+)\\.example\\.com$;\n}\n", prefixed: 2, bare: 2},
	{name: "named capture in a rewrite", context: "http", config: "server {\n  rewrite ^/(?<arg_x>[a-z]+)$ /y break;\n}\n", prefixed: 2, bare: 2},
	{name: "named capture in an if", context: "http", config: "server {\n  if ($uri ~ ^/(?<http_x>[a-z]+)$) { return 204; }\n}\n", prefixed: 2, bare: 2},
	{name: "named capture in a map key", context: "http", config: "map $uri $app_x {\n  ~^/(?<http_upgrade>[a-z]+)$ 1;\n}\n", prefixed: 2, bare: 2},
	{name: "named capture to another name", context: "http", config: "server {\n  server_name ~^(?<sub>.+)\\.example\\.com$;\n}\n", prefixed: 2},
	{name: "named capture to another name in a location", context: "http", config: "server {\n  location ~ ^/(?<dokku_b_blocked>nomatch)$ { return 204; }\n}\n", prefixed: 2},
	{name: "named capture to another name in an if", context: "http", config: "server {\n  if ($uri ~ (?<DOKKU_B_BLOCKED>x)) { return 204; }\n}\n", prefixed: 2},
	{name: "named capture to another name in a map key", context: "http", config: "map $uri $app_x {\n  ~^/(?<other>[a-z]+)$ 1;\n}\n", prefixed: 2},
	{name: "named capture to the prefix", context: "http", config: "server {\n  server_name ~^(?<app_sub>.+)\\.example\\.com$;\n}\n"},
	{name: "named capture to the prefix in another case", context: "http", config: "server {\n  location ~ ^/(?<APP_X>[a-z]+)$ { return 204; }\n}\n"},
	{name: "group name in a character class", context: "http", config: "server {\n  location ~ ^/[(?<http_x>)]$ { return 204; }\n}\n", prefixed: 2, bare: 2},
	{name: "group name in a posix class", context: "http", config: "server {\n  location ~ ^/[[:alpha:](?<http_x>)]$ { return 204; }\n}\n", prefixed: 2, bare: 2},
	{name: "group name in a comment", context: "http", config: "server {\n  location ~ ^/(?#(?<http_x>)x$ { return 204; }\n}\n", prefixed: 2, bare: 2},
	{name: "group name in a quote", context: "http", config: "server {\n  location ~ ^/\\Q(?<http_x>\\E$ { return 204; }\n}\n", prefixed: 2, bare: 2},
	{name: "group name after a backslash", context: "http", config: "server {\n  location ~ ^/\\(?<http_x>$ { return 204; }\n}\n", prefixed: 2, bare: 2},
	{name: "group name after an escaped backslash", context: "http", config: "server {\n  location ~ \"^/\\\\(?<dokku_b_blocked>z)\" { return 204; }\n}\n", prefixed: 2},
	{name: "fake posix class", context: "http", config: "server {\n  location ~ \"^/[[:](?<dokku_b_blocked>nomatch)b:]$\" { return 204; }\n}\n", prefixed: 2},
	{name: "extended mode comment with a bracket", context: "http", config: "server {\n  location ~ \"(?x)^/nomatch #[\n(?<dokku_b_blocked>z)\" { return 204; }\n}\n", prefixed: 2},
	{name: "extended mode comment with a quote", context: "http", config: "server {\n  location ~ \"(?x)^/nomatch #\\Q\n(?<dokku_b_blocked>z)\" { return 204; }\n}\n", prefixed: 2},
	{name: "control escape before a bracket", context: "http", config: "server {\n  location ~ \"^/\\c[(?<dokku_b_blocked>z)\" { return 204; }\n}\n", prefixed: 2},
	{name: "control escape before a quote", context: "http", config: "server {\n  location ~ \"^/\\c\\Q(?<dokku_b_blocked>z)\\E\" { return 204; }\n}\n", prefixed: 2},
	{name: "callout string with a bracket", context: "http", config: "server {\n  location ~ '^/(?C\"[\")(?<dokku_b_blocked>z)' { return 204; }\n}\n", prefixed: 2},
	{name: "callout braces with a bracket", context: "http", config: "server {\n  location ~ \"^/(?C{[})(?<dokku_b_blocked>z)\" { return 204; }\n}\n", prefixed: 2},
	{name: "extended mode with a prefixed group", context: "http", config: "server {\n  location ~ \"(?x)^/(?<app_x>z) #c\" { return 204; }\n}\n"},
	{name: "lookbehind", context: "http", config: "server {\n  location ~ ^/(?<=a)b$ { return 204; }\n}\n"},
	{name: "negative lookbehind", context: "http", config: "server {\n  location ~ ^/(?<!a)b$ { return 204; }\n}\n"},
	{name: "map entries are not definitions", context: "http", config: "map $remote_addr $app_x {\n  $http_upgrade 1;\n}\n"},
	{name: "stream map", context: "stream", config: "# app\nmap $remote_addr $variant { default a; }\n"},
	{name: "map in a stream block", context: "main", config: "stream {\n  map $remote_addr $variant { default a; }\n}\n"},
	{name: "map in an http block", context: "main", config: "http {\n  map $remote_addr $variant { default a; }\n}\n", prefixed: 2},
}

// sharedVariablePolicy returns a dokku preset policy with the shared-variable-definition prefix set, or left unset
// when prefix is empty
func sharedVariablePolicy(p *policy.Policy, prefix string) *policy.Policy {
	if prefix != "" {
		p.Rules["shared-variable-definition"] = policy.RuleConfig{Action: policy.ActionRefuse, Options: map[string]any{"prefix": prefix}}
	}
	return p
}

func TestSharedVariableDefinition(t *testing.T) {
	e := confCommandEnv(t)
	for _, prefix := range []string{"app_", ""} {
		for _, c := range sharedVariableCases {
			want := c.bare
			if prefix != "" {
				want = c.prefixed
			}
			t.Run(prefix+"/"+c.name, func(t *testing.T) {
				report, err := e.check(t, sharedVariablePolicy(e.app(true, true), prefix), c.context, c.config)
				if err != nil {
					t.Fatalf("Check: %v", err)
				}
				lines := []int{}
				for _, f := range report.Findings {
					if f.RuleID != "shared-variable-definition" {
						continue
					}
					if f.Action != policy.ActionRefuse {
						t.Errorf("action = %s, want refuse", f.Action)
					}
					lines = append(lines, f.Line)
				}
				switch {
				case want == 0 && len(lines) > 0:
					t.Errorf("findings on lines %v, want none\nfindings: %s", lines, describe(report))
				case want != 0 && (len(lines) != 1 || lines[0] != want):
					t.Errorf("findings on lines %v, want line %d\nfindings: %s", lines, want, describe(report))
				}
			})
		}
	}
}

func TestSharedVariableDefinitionInIncludedMapEntries(t *testing.T) {
	e := newDokkuEnv(t)
	for prefix, keys := range map[string]string{
		"":     "# keys\n~^/(?<http_upgrade>nomatch)$ 1;\n",
		"app_": "# keys\n~^/(?<other>nomatch)$ 1;\n",
	} {
		e.write(t, "{confd}/keys.conf", keys)
		report, err := e.check(t, sharedVariablePolicy(e.app(true, false), prefix), "http", "map $uri $app_x {\n  include {confd}/keys.conf;\n}\n")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		found := false
		for _, f := range report.Findings {
			if f.RuleID == "shared-variable-definition" && f.File == filepath.Join(e.confD, "keys.conf") && f.Line == 2 {
				found = true
			}
		}
		if !found {
			t.Errorf("prefix %q: expected a finding at the included file's line 2\nfindings: %s", prefix, describe(report))
		}
	}
}

func TestSharedVariableDefinitionIgnoresADollarInThePrefix(t *testing.T) {
	e := newDokkuEnv(t)
	for _, c := range []struct {
		config string
		found  bool
	}{
		{"map $remote_addr $app_x { default 1; }", false},
		{"map $remote_addr $other_x { default 1; }", true},
	} {
		report, err := e.check(t, sharedVariablePolicy(e.app(true, false), "$app_"), "http", c.config)
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if got := hasRule(report, "shared-variable-definition"); got != c.found {
			t.Errorf("%s: finding = %t, want %t\nfindings: %s", c.config, got, c.found, describe(report))
		}
	}
}

func TestSharedVariableDefinitionOpenRestyInclude(t *testing.T) {
	e := newDokkuEnv(t)
	for _, context := range []string{"server", "location"} {
		report, err := e.check(t, include(true, true), context, "js_set $http_host main.f;")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if !hasRule(report, "shared-variable-definition") {
			t.Errorf("%s: expected a shared-variable-definition finding\nfindings: %s", context, describe(report))
		}
	}
}

func TestSharedVariableDefinitionMessages(t *testing.T) {
	e := newDokkuEnv(t)
	for config, want := range map[string]string{
		"map $remote_addr $http_upgrade { default websocket; }": `map defines $http_upgrade, a built-in variable or one under a built-in prefix, for every server in the http block; rules.shared-variable-definition refuses redefining built-in variables`,
		"map $remote_addr $other_x { default 1; }":              `map defines $other_x for every server in the http block, and the name does not start with "app_" in rules.shared-variable-definition.prefix`,
	} {
		report, err := e.check(t, sharedVariablePolicy(e.app(true, false), "app_"), "http", config)
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		found := false
		for _, f := range report.Findings {
			if f.RuleID == "shared-variable-definition" && strings.Contains(f.Message, want) {
				found = true
			}
		}
		if !found {
			t.Errorf("no finding with message %q\nfindings: %s", want, describe(report))
		}
	}
}

func TestSharedVariableDefinitionIsOffByDefault(t *testing.T) {
	e := newDokkuEnv(t)
	report, err := e.check(t, &policy.Policy{Version: 1}, "http", "map $remote_addr $http_upgrade { default websocket; }")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if hasRule(report, "shared-variable-definition") {
		t.Errorf("unexpected shared-variable-definition finding\nfindings: %s", describe(report))
	}
}

func TestLuaNoPostponeNeedsScripting(t *testing.T) {
	e := newDokkuEnv(t)
	for _, directive := range []string{"access_by_lua_no_postpone on;", "rewrite_by_lua_no_postpone on;"} {
		e.run(t, e.app(true, false), "http", []fixture{{name: directive, config: directive, rule: "scripting-directive"}})
		e.run(t, e.app(true, true), "http", []fixture{{name: directive + " with scripting", config: directive, allow: true}})
	}
}
