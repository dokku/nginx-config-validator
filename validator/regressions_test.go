package validator

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/presets"
	"github.com/dokku/nginx-config-validator/rules"
)

func TestPathRegressions(t *testing.T) {
	e := newDokkuEnv(t)
	cases := []fixture{
		{name: "cache path that looks like a parameter", config: "proxy_cache_path levels=/../../opt/victim keys_zone=b:1m; server { }", rule: "cache-path"},
		{name: "fastcgi cache path that looks like a parameter", config: "fastcgi_cache_path levels= keys_zone=a:1m; server { }", rule: "cache-path"},
		{name: "error page to a variable named like scheme", config: "server { root {serve}; set $schemex /../../etc/passwd; location / { error_page 404 $schemex; } }", rule: "unsafe-path-variable"},
		{name: "try files to a variable named like scheme", config: "server { root {serve}; set $schemex /../../etc/passwd; location / { try_files /x $schemex; } }", rule: "unsafe-path-variable"},
		{name: "try files to an http target", config: "server { root {mount}/x; location / { try_files /x http://../../../etc/passwd; } }", rule: "dot-segment-in-path"},
		{name: "root glued after an empty path info", config: "server { location / { root {mount}$fastcgi_path_info-other; } }", rule: "serve-path"},
		{name: "alias glued after an empty path info", config: "server { location /x/ { alias {mount}$fastcgi_path_info-other/; } }", rule: "serve-path"},
		{name: "try files starting with path info", config: "server { root {serve}; location ~ ^/x/([a-z0-9-]+)/([a-z0-9-]+)$ { try_files $fastcgi_path_info$1/$2 =404; } }", rule: "dot-segment-in-path"},
		{name: "document root glued after an empty path info", config: "server { root {mount}; location / { fastcgi_param PATH_TRANSLATED $document_root$fastcgi_path_info-x; } }", rule: "unsafe-path-variable"},
		{name: "dots glued after an empty path info", config: "server { location / { root {mount}/.$fastcgi_path_info./x; } }", rule: "dot-segment-in-path"},
		{name: "proxy to a header", config: "server { location / { proxy_pass http://$http_x_up; } }", rule: "unix-socket-upstream"},
		{name: "proxy to a set socket", config: `server { location / { set $u "unix:/var/run/docker.sock:"; proxy_pass http://$u; } }`, rule: "unix-socket-upstream"},
		{name: "proxy to a set socket in braces", config: `server { location / { set $u "unix:/var/run/docker.sock:"; proxy_pass http://${u}; } }`, rule: "unix-socket-upstream"},
		{name: "proxy to a set host with an if", config: `server { location / { if ($arg_a) { set $u $http_x; } set $u "app:5000"; proxy_pass http://$u; } }`, rule: "unix-socket-upstream"},
		{name: "proxy to a set host with a return", config: `server { location / { return 200; set $u "app:5000"; proxy_pass http://$u; } }`, rule: "unix-socket-upstream"},
		{name: "proxy to a host set twice", config: `server { location / { set $u "app:5000"; set $u $http_x; proxy_pass http://$u; } }`, rule: "unix-socket-upstream"},
		{name: "proxy to a host set two ways", config: `server { location / { set $u "app:5000"; set $u "other:5000"; proxy_pass http://$u; } }`, rule: "unix-socket-upstream"},
		{name: "proxy to a host a set_misc directive writes", config: `server { location / { set $u "app:5000"; set_unescape_uri $u $arg_u; proxy_pass http://$u; } }`, rule: "unix-socket-upstream"},
		{name: "proxy to a host set by the server", config: `server { set $u "app:5000"; location / { proxy_pass http://$u; } }`, rule: "unix-socket-upstream"},
		{name: "proxy to a set host with an include", config: `server { location / { include {conf}/empty-*.conf; set $u "app:5000"; proxy_pass http://$u; } }`, rule: "unix-socket-upstream"},
		{name: "proxy to a set host and another variable", config: `server { location / { set $u "un"; proxy_pass http://$u$http_x; } }`, rule: "unix-socket-upstream"},
		{name: "proxy to a host that can grow into unix", config: "server { location / { proxy_pass http://un$http_x; } }", rule: "unix-socket-upstream"},
		{name: "proxy with a scheme finished by a variable", config: "server { location / { proxy_pass http:$http_x; } }", rule: "unix-socket-upstream"},
		{name: "proxy with a scheme started by a literal", config: "server { location / { proxy_pass h$http_x; } }", rule: "unix-socket-upstream"},
		{name: "grpc with a scheme finished by a variable", config: "server { location / { grpc_pass grpc:$http_x; } }", rule: "unix-socket-upstream"},
		{name: "uwsgi with a scheme finished by a variable", config: "server { location / { uwsgi_pass suwsgi:/$http_x; } }", rule: "unix-socket-upstream"},
		{name: "script name after an empty first group", config: "server { root {mount}; location / { fastcgi_split_path_info ^(.*)(/.*)\\z; try_files $fastcgi_script_name =404; } }", rule: "dot-segment-in-path"},
		{name: "fastcgi to a header", config: "server { location / { fastcgi_pass $http_x_up; } }", rule: "unix-socket-upstream"},
		{name: "proxy with a variable scheme", config: "server { location / { proxy_pass $http_x://a; } }", rule: "unix-socket-upstream"},
		{name: "certificate under the document root", config: "server { root {mount}; ssl_certificate $document_root/x.crt; }", rule: "read-path"},
		{name: "password file under the document root", config: "server { root {mount}; auth_basic_user_file $document_root/.htpasswd; }", rule: "read-path"},
		{name: "log under the document root", config: "server { root {mount}; access_log $document_root/a.log; }", rule: "log-path"},
		{name: "unknown js directive", config: "server { location / { js_include x.js; } }", rule: "scripting-directive"},
		{name: "unknown lua directive", config: "server { location / { foo_by_lua_x x; } }", rule: "scripting-directive"},
		{name: "unknown perl directive", config: "perl_xyz x; server { }", rule: "startup-code-directive"},

		{name: "resolver on a unix socket", config: "resolver unix:/dev/log; server { }", rule: "unix-socket-upstream"},
		{name: "resolver on a unix socket after an address", config: "resolver 127.0.0.1 UNIX:/dev/log valid=10s; server { }", rule: "unix-socket-upstream"},

		{name: "resolver on an address", config: "resolver 127.0.0.11 valid=30s ipv6=off; server { }", allow: true},
		{name: "error page redirect with scheme", config: "server { error_page 404 $scheme://$host/404; }", allow: true},
		{name: "error page redirect", config: "server { error_page 404 https://example.com/404; }", allow: true},
		{name: "proxy with a literal host and a variable path", config: "server { location / { proxy_pass http://127.0.0.1:5000$request_uri; } }", allow: true},
		{name: "fastcgi to a named host with a variable port", config: "server { location / { set $p 9000; fastcgi_pass localhost:$p; } }", allow: true},
		{name: "proxy to a literal host with a variable port", config: "server { location / { set $p 5000; proxy_pass http://app:$p; } }", allow: true},
		{name: "try files with the script name", config: "server { root {mount}; location / { try_files $fastcgi_script_name =404; } }", allow: true},
		{name: "try files with the script name after a split", config: "server { root {mount}; location / { fastcgi_split_path_info ^(.+\\.php)(/.+)\\z; try_files $fastcgi_script_name =404; } }", allow: true},
		{name: "script name under a literal root", config: "server { location / { fastcgi_param SCRIPT_FILENAME {mount}$fastcgi_script_name; } }", allow: true},
		{name: "fastcgi with a variable port", config: "server { location / { set $p 9000; fastcgi_pass 127.0.0.1:$p; } }", allow: true},
		{name: "document root then path info", config: "server { root {mount}; location / { fastcgi_split_path_info ^(.+\\.php)(/.+)\\z; fastcgi_param PATH_TRANSLATED $document_root$fastcgi_path_info; } }", allow: true},
		{name: "path info under a directory", config: "server { location / { root {mount}/$fastcgi_path_info; } }", allow: true},
		{name: "class with a dot", config: "server { location ~ ^/s/([a-z]+[.]php)$ { alias {mount}/$1; } }", allow: true},
		{name: "proxy to a host the location sets", config: `server { location / { resolver 127.0.0.11 valid=10s ipv6=off; set $dokku_upstream "app.web.1:5000"; proxy_pass http://$dokku_upstream; } }`, allow: true},
		{name: "proxy to a host the location sets in braces", config: `server { location / { set $Up "app:5000"; proxy_pass http://${up}/x; } }`, allow: true},
		{name: "proxy to a host the location sets twice alike", config: `server { location / { set $u "app:5000"; set $u "app:5000"; proxy_pass http://$u; } }`, allow: true},
	}
	e.run(t, e.app(true, false), "http", cases)

	e.run(t, include(true, false), "http", []fixture{
		{name: "try files to a variable named like scheme", config: "set $schemex /../../etc/passwd; location /t { try_files /x $schemex; }", rule: "unsafe-path-variable"},
		{name: "proxy to a header", config: "location / { proxy_pass http://$http_x_up; }", rule: "unix-socket-upstream"},
	})
}

func TestReadPathModePaths(t *testing.T) {
	e := newDokkuEnv(t)
	p := e.app(true, false)
	p.Rules["read-path"] = policy.RuleConfig{Action: policy.ActionRefuse, Options: map[string]any{"mode": "paths"}}
	p.Paths.Read = []string{e.confRoot}
	e.run(t, p, "http", []fixture{
		{name: "password file named by the uri", config: "server { auth_basic_user_file $uri; }", rule: "read-path"},
		{name: "password file outside", config: "server { auth_basic_user_file {outside}/x; }", rule: "read-path"},
		{name: "password file under the conf root", config: "server { auth_basic_user_file {conf}/htpasswd; }", allow: true},
		{name: "relative password file", config: "server { auth_basic_user_file htpasswd; }", allow: true},
	})
}

func TestUnixSocketsAllowed(t *testing.T) {
	e := newDokkuEnv(t)
	p := e.app(false, false)
	p.Allow.UnixSockets = true
	e.run(t, p, "http", []fixture{
		{name: "fastcgi to a unix socket", config: "server { location / { fastcgi_pass unix:/run/php/php-fpm.sock; } }", allow: true},
	})
}

func TestCaptureContextIsNotChecked(t *testing.T) {
	e := newDokkuEnv(t)
	e.write(t, "{outside}/evil.conf", "location ~ ^/(.*)$ { }")
	report, err := e.check(t, e.app(true, false), "http", "server { }", "include {outside}/evil.conf;")
	if err != nil {
		t.Fatalf("a capture context file failed the check: %v", err)
	}
	if !report.Allowed {
		t.Fatalf("a capture context file was checked: %s", describe(report))
	}

	report, err = e.check(t, e.app(true, false), "http", "server { location ~ ^/a/([a-z]+)$ { root {mount}/$1; } }", "include {outside}/evil.conf;")
	if err != nil || report.Allowed {
		t.Fatalf("a regex in a file a capture context file includes was missed: %v %s", err, describe(report))
	}

	if _, err := e.check(t, e.app(true, false), "http", "server { }", "include /nonexistent.conf;"); err == nil {
		t.Fatal("an unreadable include in a capture context file was skipped, so its regexes would be missed")
	}
}

// analysisDuringLoad is a rule that reads the analysis while files are still loading
type analysisDuringLoad struct{}

func (analysisDuringLoad) Meta() rules.Meta {
	return rules.Meta{ID: "analysis-during-load", Risk: policy.RiskLow, DefaultAction: policy.ActionRefuse, Summary: "test"}
}
func (analysisDuringLoad) Statement(c *rules.Context, n *rules.Node) {}
func (analysisDuringLoad) Finish(c *rules.Context)                   {}
func (analysisDuringLoad) MayFollow(c *rules.Context, n *rules.Node, file string) bool {
	c.Analysis()
	return true
}

func TestAnalysisIsCompleteAfterLoading(t *testing.T) {
	e := newDokkuEnv(t)
	dir := t.TempDir()
	inc := filepath.Join(dir, "inc.conf")
	if err := os.WriteFile(inc, []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(dir, "nginx.conf")
	config := e.expand("include " + inc + "; server { root {mount}; location / { fastcgi_split_path_info ^(.+\\.php)(/.+)$; fastcgi_param PATH_TRANSLATED $document_root$fastcgi_path_info; } }")
	if err := os.WriteFile(entry, []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}
	p := e.app(true, false)
	p.Paths.Include = append(p.Paths.Include, dir)
	catalog := append(rules.Catalog(), analysisDuringLoad{})
	in := Input{FS: os.DirFS("/"), Entry: entry, Context: "http", ConfRoot: e.confRoot}
	report, err := CheckWith(context.Background(), in, p, catalog, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if report.Allowed {
		t.Fatalf("an analysis built while loading was kept: %s", describe(report))
	}
}

func TestCapturesInFragments(t *testing.T) {
	e := newDokkuEnv(t)
	config := "server { location ~ ^/a/([a-z]+)$ { root {mount}/$1; } }"

	p := e.app(true, false)
	p.Allow.FragmentCaptures = false
	report, err := e.check(t, p, "http", config)
	if err != nil || report.Allowed || !hasRule(report, "unsafe-regex-capture") {
		t.Fatalf("a capture in a fragment was allowed without allow.fragment_captures: %v %s", err, describe(report))
	}

	defaults := presets.DokkuOpenRestyInclude{AllowVariablePaths: true}.Policy()
	report, err = e.check(t, defaults, "http", "location ~ ^/a/([a-z]+)$ { rewrite ^ /b/$1 break; }")
	if err != nil || report.Allowed || !hasRule(report, "unsafe-regex-capture") {
		t.Fatalf("the include preset allowed a capture in a fragment by default: %v %s", err, describe(report))
	}

	report, err = e.check(t, p, "main", "events { } http { "+config+" }")
	if err != nil || !report.Allowed {
		t.Fatalf("a safe capture in a full config was refused: %v %s", err, describe(report))
	}

	included := e.write(t, "{conf}/whole-http.conf", "http { "+config+" }")
	report, err = e.check(t, p, "main", "events { } include "+included+";")
	if err != nil || !report.Allowed {
		t.Fatalf("a safe capture in a full config with an included http block was refused: %v %s", err, describe(report))
	}

	for _, declared := range []string{"main", ""} {
		report, err = e.check(t, p, declared, config)
		if err != nil || report.Allowed || !hasRule(report, "unsafe-regex-capture") {
			t.Fatalf("a fragment declared %q was given the full-config analysis: %v %s", declared, err, describe(report))
		}
		report, err = e.check(t, p, declared, "events { } "+config)
		if err != nil || report.Allowed || !hasRule(report, "unsafe-regex-capture") {
			t.Fatalf("a fragment with a main-level block declared %q was given the full-config analysis: %v %s", declared, err, describe(report))
		}
	}

	p.Allow.FragmentCaptures = true
	report, err = e.check(t, p, "http", config)
	if err != nil || !report.Allowed {
		t.Fatalf("a safe capture was refused with allow.fragment_captures: %v %s", err, describe(report))
	}
}
