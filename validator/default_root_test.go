package validator

import (
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/presets"
)

func TestDefaultRootIsCheckedLikeRootHTML(t *testing.T) {
	e := newDokkuEnv(t)
	const server = "the server sets no root and has no location / or return for the requests no location takes, so nginx serves their files from its default root html, a relative path, which is not allowed"
	cases := []struct {
		name    string
		context string
		config  string
		message string
	}{
		{name: "a server without locations", config: "events { } http { server { listen 80; } }", message: server},
		{name: "a server without a location /", config: "events { } http { server { location /api { proxy_pass http://127.0.0.1:5000; } } }", message: server},
		{name: "a location without a handler", config: "events { } http { server { location / { } } }", message: "location / has no root or alias set for it, so nginx serves its files from its default root html, a relative path, which is not allowed"},
		{name: "a named location without a handler", config: "events { } http { server { location / { return 404; } location @x { } } }", message: "location @x has no root or alias set for it"},
		{name: "try_files before a handler", config: "events { } http { server { location / { try_files $uri @app; proxy_pass http://127.0.0.1:5000; } } }", message: "location / has no root or alias set for it"},
		{name: "a root variable in a value", config: "events { } http { server { location / { fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name; fastcgi_pass 127.0.0.1:9000; } } }", message: "it starts with $document_root, which holds nginx's default root html here, a relative path, since no root or alias is set for it"},
		{name: "a root in an if block is not the location's", config: "events { } http { server { location / { if ($x) { root {serve}/a; } } } }", message: "location / has no root or alias set for it"},
		{name: "a server with a location / that passes requests on", config: "events { } http { server { listen 80; location / { proxy_pass http://127.0.0.1:5000; } } }"},
		{name: "a server that returns", config: "events { } http { server { listen 80; return 404; location /a { return 200; } } }"},
		{name: "a root at the http level", config: "events { } http { root {serve}/a; server { location /a { } } }"},
		{name: "a root at the server level", config: "events { } http { server { root {serve}/a; location /a { } } }"},
		{name: "an alias", config: "events { } http { server { location / { return 404; } location /a/ { alias {serve}/a/; } } }"},
		{name: "a root from an included file", config: "events { } http { server { include {conf}/root.conf; location /a { } } }"},
		{name: "a root variable under a root", config: "events { } http { server { location / { root {serve}/a; fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name; fastcgi_pass 127.0.0.1:9000; } } }"},
		{name: "lua content", config: "events { } http { server { location / { content_by_lua_block { ngx.say(1) } } } }"},
		{name: "stream servers have no root", config: "events { } stream { server { listen 1234; proxy_pass 127.0.0.1:5000; } }"},
		{name: "rewrite break before return", config: "events { } http { server { location / { rewrite ^ /x break; return 404; } } }", message: "location / has no root or alias set for it"},
		{name: "break before return", config: "events { } http { server { location / { break; return 404; } } }", message: "location / has no root or alias set for it"},
		{name: "if with break before return", config: "events { } http { server { location / { if ($uri) { break; } return 404; } } }", message: "location / has no root or alias set for it"},
		{name: "server break before return", config: "events { } http { server { break; return 404; } }", message: server},
		{name: "server rewrite last before return", config: "events { } http { server { rewrite ^/(.*)$ $1 last; return 404; } }", message: server},
		{name: "included break before return", config: "events { } http { server { location / { include {conf}/break.conf; return 404; } } }", message: "location / has no root or alias set for it"},
		{name: "break after return", config: "events { } http { server { location / { return 404; break; } } }"},
		{name: "location rewrite last before return", config: "events { } http { server { location / { rewrite ^/a$ /b last; return 404; } } }"},
		{name: "break before a proxy", config: "events { } http { server { location / { break; proxy_pass http://127.0.0.1:5000; } } }"},
		{name: "a root variable at the http level inherited by a location without a root", config: "events { } http { fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name; server { location / { fastcgi_pass 127.0.0.1:9000; } } }", message: "it starts with $document_root, which holds nginx's default root html here"},
		{name: "a root variable at the http level where every server and location has a root", config: "events { } http { fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name; server { root {serve}/a; location / { fastcgi_pass 127.0.0.1:9000; } } }"},
		{name: "a redirect server with rewrite", config: "events { } http { server { listen 80; rewrite ^ https://example.com$request_uri permanent; } }"},
		{name: "a redirect server with a rewrite to a url", config: "events { } http { server { listen 80; rewrite ^(.*) https://example.com$1; } }"},
		{name: "a rewrite that redirects some requests", config: "events { } http { server { listen 80; rewrite ^/a$ https://example.com/ permanent; } }", message: server},
		{name: "server try_files next to location /", config: "events { } http { server { try_files $uri =404; location / { proxy_pass http://127.0.0.1:5000; } } }"},
		{name: "a catch-all regex location", config: "events { } http { server { location ~ . { proxy_pass http://127.0.0.1:5000; } } }"},
		{name: "a regex location that not every uri matches", config: "events { } http { server { location ~ ^/ { proxy_pass http://127.0.0.1:5000; } } }", message: server},
		{name: "return with limit_except, which does not copy it", config: "events { } http { server { location / { return 200 RET; limit_except POST { allow all; } } } }", message: "location / has no root or alias set for it"},
		{name: "empty_gif with limit_except, which does not copy it", config: "events { } http { server { location / { empty_gif; limit_except POST { allow all; } } } }", message: "location / has no root or alias set for it"},
		{name: "stub_status with limit_except, which does not copy it", config: "events { } http { server { location / { stub_status; limit_except POST { allow all; } } } }", message: "location / has no root or alias set for it"},
		{name: "memcached_pass with limit_except, which does not copy it", config: "events { } http { server { location / { memcached_pass 127.0.0.1:11211; limit_except POST { allow all; } } } }", message: "location / has no root or alias set for it"},
		{name: "content_by_lua_block with limit_except, which does not copy it", config: "events { } http { server { location / { content_by_lua_block { ngx.say(1) } limit_except POST { allow all; } } } }", message: "location / has no root or alias set for it"},
		{name: "echo with limit_except, which does not copy it", config: "events { } http { server { location / { echo hi; limit_except POST { allow all; } } } }", message: "location / has no root or alias set for it"},
		{name: "js_content with limit_except, which does not copy it", config: "events { } http { server { location / { js_content app.handle; limit_except POST { allow all; } } } }", message: "location / has no root or alias set for it"},
		{name: "perl with limit_except, which does not copy it", config: "events { } http { server { location / { perl app::handler; limit_except POST { allow all; } } } }", message: "location / has no root or alias set for it"},
		{name: "memc_pass with limit_except, which does not copy it", config: "events { } http { server { location / { memc_pass 127.0.0.1:11211; limit_except POST { allow all; } } } }", message: "location / has no root or alias set for it"},
		{name: "redis2_pass with limit_except, which does not copy it", config: "events { } http { server { location / { redis2_pass 127.0.0.1:6379; limit_except POST { allow all; } } } }", message: "location / has no root or alias set for it"},
		{name: "proxy_pass with limit_except, which copies it", config: "events { } http { server { location / { proxy_pass http://127.0.0.1:5000; limit_except POST { allow all; } } } }"},
		{name: "fastcgi_pass with limit_except, which copies it", config: "events { } http { server { location / { fastcgi_pass 127.0.0.1:9000; limit_except POST { allow all; } } } }"},
		{name: "uwsgi_pass with limit_except, which copies it", config: "events { } http { server { location / { uwsgi_pass 127.0.0.1:9000; limit_except POST { allow all; } } } }"},
		{name: "scgi_pass with limit_except, which copies it", config: "events { } http { server { location / { scgi_pass 127.0.0.1:9000; limit_except POST { allow all; } } } }"},
		{name: "grpc_pass with limit_except, which copies it", config: "events { } http { server { location / { grpc_pass grpc://127.0.0.1:9000; limit_except POST { allow all; } } } }"},
		{name: "a limit_except block with its own handler", config: "events { } http { server { location / { return 200; limit_except POST { proxy_pass http://127.0.0.1:5000; } } } }"},
		{name: "a limit_except block from an included file", config: "events { } http { server { location / { return 200; include {conf}/limit.conf; } } }", message: "location / has no root or alias set for it"},
		{name: "a location that denies all under an inherited satisfy any", config: "events { } http { server { satisfy any; location /x/ { deny all; auth_request /ok; } location = /ok { internal; return 204; } location / { return 404; } } }", message: "location /x/ has no root or alias set for it"},
		{name: "a location that denies all, which an ssi subrequest skips", config: "events { } http { server { location /x/ { deny all; } location /s/ { ssi on; root {serve}/a; } location / { return 404; } } }", message: "location /x/ has no root or alias set for it"},
		{name: "a location that denies all under a satisfy any from http", config: "events { } http { satisfy any; server { location / { return 404; } location /x/ { deny all; auth_basic x; auth_basic_user_file {conf}/htpasswd; } } }", message: "location /x/ has no root or alias set for it"},
		{name: "a server that denies all under a satisfy any from http", config: "events { } http { satisfy any; server { listen 80; deny all; auth_basic x; auth_basic_user_file {conf}/htpasswd; } }", message: server},
		{name: "a server that denies all", config: "events { } http { server { listen 80; deny all; } }", message: server},
		{name: "a regex location anchored with $", config: "events { } http { server { location ~ ^.*$ { return 404; } } }", message: server},
		{name: "a regex location with a group anchored with $", config: "events { } http { server { location ~* ^(.*)$ { return 404; } } }", message: server},
		{name: "a regex location ending in .*$, which a uri with %0A escapes", config: "events { } http { server { location ~ .*$ { return 404; } } }", message: server},
		{name: "a case-insensitive regex location anchored with $", config: "events { } http { server { location ~* ^.*$ { return 404; } } }", message: server},
		{name: "a redirect with a group anchored with $", config: "events { } http { server { listen 80; rewrite ^(.*)$ https://example.com$1 permanent; } }", message: server},
		{name: "a redirect anchored with $", config: "events { } http { server { listen 80; rewrite ^.*$ https://example.com/ permanent; } }", message: server},
		{name: "a catch-all regex location with a group", config: "events { } http { server { location ~ ^(.*) { return 404; } } }"},
		{name: "an http fragment inherits the root of the config around it", context: "http", config: "server { listen 80; location /a { } }"},
		{name: "a server fragment inherits the root of the config around it", context: "server", config: "location /a { }"},
	}
	e.write(t, "{conf}/root.conf", "root {serve}/a;\n")
	e.write(t, "{conf}/limit.conf", "limit_except POST { allow all; }\n")
	e.write(t, "{conf}/break.conf", "break;\n")
	p := e.app(true, true)
	p.Rules["unsafe-path-variable"] = policy.RuleConfig{Action: policy.ActionOff}
	for _, tc := range cases {
		contextName := tc.context
		if contextName == "" {
			contextName = "main"
		}
		report, err := e.check(t, p, contextName, tc.config)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		messages := []string{}
		for _, f := range report.Findings {
			if f.RuleID == "serve-path" {
				messages = append(messages, f.Message)
			}
		}
		if tc.message == "" {
			if len(messages) > 0 {
				t.Errorf("%s: want no serve-path finding, got %q", tc.name, messages)
			}
			continue
		}
		if len(messages) != 1 || !strings.Contains(messages[0], tc.message) {
			t.Errorf("%s: want one serve-path finding with %q, got %q", tc.name, tc.message, messages)
		}
	}
}

func TestDefaultRootInDenyMode(t *testing.T) {
	e := newDokkuEnv(t)
	p := e.app(true, false)
	p.Rules["serve-path"] = policy.RuleConfig{Action: policy.ActionRefuse, Options: map[string]any{"mode": "deny"}}
	report, err := e.check(t, p, "main", "events { } http { server { location / { } } }")
	if err != nil {
		t.Fatal(err)
	}
	if report.Allowed || !strings.Contains(describe(report), "location / has no root or alias set for it, so nginx serves its files from its default root html, which is not allowed") {
		t.Errorf("the default root should be refused in deny mode: %s", describe(report))
	}
}

func TestDefaultRootInFragmentsWithoutAnOuterRoot(t *testing.T) {
	e := newDokkuEnv(t)
	cases := []struct {
		name    string
		context string
		config  string
		message string
	}{
		{name: "a server with an index location", context: "http", config: "server { listen 80; location / { index index.html; } }", message: "location / has no root or alias set for it"},
		{name: "a server without locations", context: "http", config: "server { listen 80; }", message: "the server sets no root"},
		{name: "an autoindex location in a server fragment", context: "server", config: "location /static/ { autoindex on; }", message: "location /static/ has no root or alias set for it"},
		{name: "a root variable at the top of an http fragment", context: "http", config: "fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name; server { location / { fastcgi_pass 127.0.0.1:9000; } }", message: "holds nginx's default root html here"},
		{name: "a proxied server", context: "http", config: "server { listen 80; location / { proxy_pass http://127.0.0.1:5000; } }"},
		{name: "a server with a root", context: "http", config: "server { listen 80; root {serve}/a; location / { } }"},
		{name: "a server fragment's own block is not judged", context: "server", config: "index index.html;"},
		{name: "a root at the top of a server fragment", context: "server", config: "root {serve}/a; location /a/ { }"},
		{name: "a root at the top of an http fragment", context: "http", config: "root {serve}/a; server { listen 80; location /a/ { } }"},
		{name: "a root variable before a root at the top of a location fragment", context: "location", config: "fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name; root {serve}/a;"},
	}
	for _, outer := range []string{"", "none"} {
		p := e.app(true, true)
		p.Rules["unsafe-path-variable"] = policy.RuleConfig{Action: policy.ActionOff}
		if outer != "" {
			config := p.Rules["serve-path"]
			options := map[string]any{"outer-root": outer}
			for k, v := range config.Options {
				options[k] = v
			}
			config.Options = options
			p.Rules["serve-path"] = config
		}
		for _, tc := range cases {
			report, err := e.check(t, p, tc.context, tc.config)
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			messages := []string{}
			for _, f := range report.Findings {
				if f.RuleID == "serve-path" {
					messages = append(messages, f.Message)
				}
			}
			want := tc.message
			if outer == "" {
				want = ""
			}
			if want == "" {
				if len(messages) > 0 {
					t.Errorf("outer-root %q, %s: want no serve-path finding, got %q", outer, tc.name, messages)
				}
				continue
			}
			if len(messages) != 1 || !strings.Contains(messages[0], want) {
				t.Errorf("outer-root %q, %s: want one serve-path finding with %q, got %q", outer, tc.name, want, messages)
			}
		}
	}
}

func TestServeDirThatIsTheRootDirectoryAllowsNothing(t *testing.T) {
	e := newDokkuEnv(t)
	e.symlink(t, "/", "{base}/mountlink")
	p := presets.DokkuApp{ConfRoot: e.confRoot, IncludeDirs: []string{e.confRoot}, LogDir: e.logDir, ServeDirs: []string{e.expand("{base}/mountlink")}}.Policy()
	report, err := e.check(t, p, "http", "server { location / { return 404; } location /x/ { root /etc; } }")
	if err != nil {
		t.Fatal(err)
	}
	if report.Allowed || !strings.Contains(describe(report), "root path /etc is not allowed") {
		t.Errorf("a serve directory that is a symlink to / allowed root /etc: %s", describe(report))
	}
}
