package rules_test

import (
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/policy"
)

func TestLocationPathCharset(t *testing.T) {
	on := setAction("location-path-charset", refuse)
	runRule(t, "location-path-charset", []ruleCase{
		{name: "off by default", config: "server {\n  location \"/a b\" { }\n}\n"},
		{name: "plain prefix", config: "server {\n  location /ok/path-1.2_x { }\n}\n", setup: on},
		{name: "space", config: "server {\n  location \"/a b\" { }\n}\n", setup: on, want: []want{{refuse, 2}}, message: `location "/a b"`},
		{name: "encoded dot in an exact location", config: "server {\n  location = /a%2e { }\n}\n", setup: on, want: []want{{refuse, 2}}},
		{name: "star after ^~", config: "server {\n  location ^~ /a*b { }\n}\n", setup: on, want: []want{{refuse, 2}}},
		{name: "relative", config: "server {\n  location relative { }\n}\n", setup: on, want: []want{{refuse, 2}}},
		{name: "regex left to other rules", config: "server {\n  location ~ ^/(x y)$ { }\n}\n", setup: on},
		{name: "named location", config: "server {\n  location @fallback { }\n}\n", setup: on},
		{name: "warn", config: "server {\n  location /a+b { }\n}\n", setup: setAction("location-path-charset", warn), want: []want{{warn, 2}}},
	})
}

func TestControlCharacterInValue(t *testing.T) {
	on := setAction("control-character-in-value", refuse)
	runRule(t, "control-character-in-value", []ruleCase{
		{name: "off by default", config: "add_header X \"a\\r\\nB: c\";\n"},
		{name: "escaped line break", config: "server {\n  add_header X \"a\\r\\nB: c\";\n}\n", setup: on, want: []want{{refuse, 2}}, message: "add_header parameter"},
		{name: "quoted string over two lines", config: "log_format main 'a\n  b';\n", setup: on, want: []want{{refuse, 1}}},
		{name: "map value", config: "map $uri $x {\n  default \"a\\nb\";\n}\n", setup: on, want: []want{{refuse, 2}}},
		{name: "tab is allowed", config: "add_header X \"a\\tb\";\n", setup: on},
		{name: "plain value", config: "add_header X \"a b\";\n", setup: on},
	})
}

func TestValueBlocklist(t *testing.T) {
	words := func(list ...any) func(p *policy.Policy) {
		return func(p *policy.Policy) {
			p.Rules["value-blocklist"] = policy.RuleConfig{Action: policy.ActionRefuse, Options: map[string]any{"words": list}}
		}
	}
	runRule(t, "value-blocklist", []ruleCase{
		{name: "off by default", config: "add_header X foo_by_lua;\n"},
		{name: "word in any case", config: "server {\n  add_header X \"foo_BY_LUA\";\n}\n", setup: words("lua_package", "_by_lua"), want: []want{{refuse, 2}}, message: `"_by_lua"`},
		{name: "word in the raw text", config: "add_header X 'a';\n", setup: words("'"), want: []want{{refuse, 1}}},
		{name: "map entry key", config: "map $uri $x {\n  ~load_module 1;\n}\n", setup: words("load_module"), want: []want{{refuse, 2}}},
		{name: "directive names are not parameters", config: "add_header X 1;\n", setup: words("add_header")},
		{name: "no words", config: "add_header X foo_by_lua;\n", setup: words()},
	})
}

func TestFragmentContext(t *testing.T) {
	runRule(t, "fragment-context", []ruleCase{
		{name: "server in http", config: "server {\n  listen 80;\n}\n"},
		{name: "listen in http", config: "listen 80;\n", want: []want{{refuse, 1}}, message: "not allowed in the http block"},
		{name: "proxy_pass in a location fragment", config: "proxy_pass http://a;\n", context: "location"},
		{name: "server_name in a location fragment", config: "proxy_pass http://a;\nserver_name x;\n", context: "location", want: []want{{refuse, 2}}},
		{name: "server_name in a nested location", config: "server {\n  location / {\n    server_name x;\n  }\n}\n", want: []want{{refuse, 3}}},
		{name: "proxy_pass in an if", config: "server {\n  location / {\n    if ($x) {\n      proxy_pass http://a;\n    }\n  }\n}\n"},
		{name: "location in an if", config: "server {\n  location / {\n    if ($x) {\n      location /y { }\n    }\n  }\n}\n", want: []want{{refuse, 4}}, message: "location.if"},
		{name: "stream proxy", config: "proxy_pass 127.0.0.1:1;\n", context: "stream.server"},
		{name: "root in a stream server", config: "root /x;\n", context: "stream.server", want: []want{{refuse, 1}}},
		{name: "unknown block contents are left alone", config: "server {\n  my_block {\n    server_name x;\n  }\n}\n"},
		{name: "full config", config: "events { }\nhttp {\n  server { }\n}\n", context: "main"},
		{name: "server at main", config: "server { }\n", context: "main", want: []want{{refuse, 1}}},
		{name: "included file", config: "server {\n  include {dir}/inc.conf;\n}\n", files: map[string]string{"inc.conf": "\nupstream x { }\n"}, want: []want{{refuse, 2}}},
		{name: "warn", config: "listen 80;\n", setup: setAction("fragment-context", warn), want: []want{{warn, 1}}},
	})
}

func TestUnknownDirective(t *testing.T) {
	runRule(t, "unknown-directive", []ruleCase{
		{name: "unknown", config: "server {\n  foo_bar 1;\n}\n", want: []want{{warn, 2}}, message: "foo_bar"},
		{name: "known", config: "server {\n  listen 80;\n}\n"},
		{name: "newer than nginx.max", config: "server {\n  http2 on;\n}\n", setup: func(p *policy.Policy) { p.Nginx.Max = "1.24.0" }, want: []want{{warn, 2}}},
		{name: "in range", config: "server {\n  http2 on;\n}\n", setup: func(p *policy.Policy) { p.Nginx.Min = "1.18.0"; p.Nginx.Max = "latest" }},
		{name: "module not listed", config: "server {\n  location / {\n    content_by_lua_block { ngx.say(1) }\n  }\n}\n", setup: func(p *policy.Policy) { p.Nginx.Modules = []string{"njs"} }, want: []want{{warn, 3}}},
		{name: "module listed", config: "server {\n  location / {\n    content_by_lua_block { ngx.say(1) }\n  }\n}\n", setup: func(p *policy.Policy) { p.Nginx.Modules = []string{"lua"} }},
		{name: "nginx modules need no listing", config: "server {\n  gzip on;\n}\n", setup: func(p *policy.Policy) { p.Nginx.Modules = []string{"lua"} }},
		{name: "contents of an unknown block", config: "server {\n  my_block {\n    also_unknown 1;\n  }\n}\n", want: []want{{warn, 2}}},
		{name: "map entries", config: "map $uri $x {\n  default 1;\n}\n"},
		{name: "refuse", config: "foo_bar 1;\n", setup: setAction("unknown-directive", refuse), want: []want{{refuse, 1}}},
		{name: "newer than the distro's nginx", config: "server {\n  http2 on;\n}\n", setup: func(p *policy.Policy) { p.Nginx.Distro = "ubuntu-22.04" }, want: []want{{warn, 2}}, message: "nginx.distro ubuntu-22.04"},
		{name: "advice with nginx.distro", config: "server {\n  http2 on;\n}\n", setup: func(p *policy.Policy) { p.Nginx.Distro = "ubuntu-22.04" }, want: []want{{warn, 2}}, message: "set nginx.distro to a release whose nginx has it, remove nginx.distro"},
		{name: "zone advice with nginx.distro", config: "server {\n  http2 on;\n}\n", setup: func(p *policy.Policy) { p.Nginx.Distro = "ubuntu-22.04"; p.Limits = &policy.Limits{ZonesTotal: "1m"} }, want: []want{{refuse, 2}}, message: "limits.zones_total; set nginx.distro to a release whose nginx has it"},
		{name: "advice without nginx.distro", config: "server {\n  foo_bar 1;\n}\n", want: []want{{warn, 2}}, message: "add its module to nginx.modules, widen nginx.min and nginx.max"},
		{name: "in the distro's nginx", config: "server {\n  http2 on;\n}\n", setup: func(p *policy.Policy) { p.Nginx.Distro = "ubuntu-26.04" }},
		{name: "module the distro lacks", config: "server {\n  location / {\n    content_by_lua_block { ngx.say(1) }\n  }\n}\n", setup: func(p *policy.Policy) { p.Nginx.Distro = "ubuntu-22.04" }},
		{name: "module the distro packages", config: "server {\n  location / {\n    content_by_lua_block { ngx.say(1) }\n  }\n}\n", setup: func(p *policy.Policy) { p.Nginx.Distro = "ubuntu-24.04" }},
	})
}

func TestModuleNotAllowed(t *testing.T) {
	deny := func(modules ...string) func(p *policy.Policy) {
		return func(p *policy.Policy) { p.Deny.Modules = modules }
	}
	runRule(t, "module-not-allowed", []ruleCase{
		{name: "perl", config: "perl_set $x 'sub { 1 }';\n", setup: deny("perl"), want: []want{{refuse, 1}}, message: "http_perl"},
		{name: "lua", config: "server {\n  location / {\n    content_by_lua_block { ngx.say(1) }\n  }\n}\n", setup: deny("lua"), want: []want{{refuse, 3}}},
		{name: "stream lua", config: "content_by_lua_block { ngx.say(1) }\n", context: "stream.server", setup: deny("lua"), want: []want{{refuse, 1}}, message: "stream_lua"},
		{name: "njs", config: "server {\n  location / {\n    js_content main.handler;\n  }\n}\n", setup: deny("perl", "njs"), want: []want{{refuse, 3}}},
		{name: "other modules", config: "server {\n  gzip on;\n}\n", setup: deny("perl", "lua", "njs")},
		{name: "nothing denied", config: "perl_set $x 'sub { 1 }';\n"},
		{name: "denied directive", config: "server {\n  autoindex on;\n}\n", setup: func(p *policy.Policy) { p.Deny.Directives = []string{"autoindex"} }, want: []want{{refuse, 2}}, message: "deny.directives"},
	})
}

func TestModuleTheDistroLacksIsReportedOnce(t *testing.T) {
	p := isolated("unknown-directive")
	p.Rules["module-unavailable"] = policy.RuleConfig{Action: policy.ActionWarn}
	p.Nginx.Distro = "ubuntu-22.04"
	report, _ := checkConfig(t, p, "http", "server {\n  location / {\n    content_by_lua_block { ngx.say(1) }\n  }\n}\n", nil)
	got := []string{}
	for _, f := range report.Findings {
		got = append(got, f.RuleID)
	}
	if len(got) != 1 || got[0] != "module-unavailable" {
		t.Errorf("a module the distro lacks should be reported once, by module-unavailable, got %v", got)
	}
}

func TestFindingMessagesEscapeInvisibleCharacters(t *testing.T) {
	for name, tc := range map[string]struct{ directive, shown string }{
		"zero width joiner":     {"x\u200dy", "x\\u{200D}y"},
		"zero width non-joiner": {"x\u200cy", "x\\u{200C}y"},
		"variation selector":    {"x\ufe0fy", "x\\u{FE0F}y"},
		"bidi mark":             {"x\u200ey", "x\\u{200E}y"},
	} {
		report, _ := checkConfig(t, isolated("unknown-directive"), "http", tc.directive+" 1;\n", nil)
		if len(report.Findings) != 1 {
			t.Fatalf("%s: got %d findings, want 1", name, len(report.Findings))
		}
		message := report.Findings[0].Message
		if !strings.Contains(message, "the "+tc.shown+" directive") || strings.Contains(message, tc.directive) {
			t.Errorf("%s: message %q should show the directive as %s", name, message, tc.shown)
		}
	}
}
