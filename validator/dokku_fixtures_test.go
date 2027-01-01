package validator

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/presets"
)

// The fixtures in this file come from dokku's Go tests at commit 3a7bfdf5d (PR #9546): plugins/nginx-vhosts/app_config_test.go,
// plugins/openresty-vhosts/includes_test.go and plugins/common/nginx_captures_test.go, with the outcome dokku expects,
// plus the bypasses found while reviewing that PR. Where the validator is stricter or looser than dokku on purpose, the
// case says so.

// dokkuEnv is a set of directories laid out like a dokku host
type dokkuEnv struct {
	base, confRoot, confD, logDir, cacheDir, serveDir, mountDir, outside string
}

// newDokkuEnv creates the directories of a dokku host under a temporary directory
func newDokkuEnv(t *testing.T) dokkuEnv {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e := dokkuEnv{
		base:     base,
		confRoot: filepath.Join(base, "etc-nginx"),
		confD:    filepath.Join(base, "home", "app", "nginx.conf.d"),
		logDir:   filepath.Join(base, "log"),
		cacheDir: filepath.Join(base, "cache"),
		serveDir: filepath.Join(base, "lib", "data", "nginx-vhosts", "dokku-errors"),
		mountDir: filepath.Join(base, "lib", "data", "storage", "app-static"),
		outside:  filepath.Join(base, "outside"),
	}
	for _, dir := range []string{e.confRoot, e.confD, e.logDir, e.cacheDir, e.serveDir, e.mountDir, e.outside} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

// expand replaces the directory placeholders in a config
func (e dokkuEnv) expand(config string) string {
	return strings.NewReplacer(
		"{base}", e.base, "{conf}", e.confRoot, "{confd}", e.confD, "{log}", e.logDir, "{cache}", e.cacheDir,
		"{serve}", e.serveDir, "{mount}", e.mountDir, "{outside}", e.outside,
	).Replace(config)
}

// write writes a file under the environment and returns its path
func (e dokkuEnv) write(t *testing.T, path string, contents string) string {
	t.Helper()
	path = e.expand(path)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(e.expand(contents)), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// symlink creates a symlink under the environment
func (e dokkuEnv) symlink(t *testing.T, target string, link string) {
	t.Helper()
	if err := os.Symlink(e.expand(target), e.expand(link)); err != nil {
		t.Fatal(err)
	}
}

// app returns the dokku-app policy. The fixtures check the per-regex capture analysis, so it keeps captures usable in
// fragments; TestCapturesInFragments checks the preset's default.
func (e dokkuEnv) app(variablePaths bool, scripting bool) *policy.Policy {
	return presets.DokkuApp{
		ConfRoot:              e.confRoot,
		IncludeDirs:           []string{e.confRoot, e.confD},
		LogDir:                e.logDir,
		CacheDirs:             []string{e.cacheDir},
		ServeDirs:             []string{e.serveDir, e.mountDir},
		AllowScripting:        scripting,
		AllowVariablePaths:    variablePaths,
		AllowFragmentCaptures: true,
	}.Policy()
}

// shared returns the dokku-app policy with the names, addresses and ports it shares with other apps filled in
func (e dokkuEnv) shared(sockets presets.Sockets) *policy.Policy {
	return presets.DokkuApp{
		ConfRoot:    e.confRoot,
		IncludeDirs: []string{e.confRoot, e.confD},
		LogDir:      e.logDir,
		CacheDirs:   []string{e.cacheDir},
		ServeDirs:   []string{e.serveDir, e.mountDir},
		Sockets:     sockets,
	}.Policy()
}

// dokkuSockets are the sockets dokku passes for the rendered templates: the app's domain, the https port and the
// grpc port
var dokkuSockets = presets.Sockets{
	RestrictServerNames: true,
	ServerNames:         []string{"app.example.com"},
	RestrictListen:      true,
	TLSPorts:            []int{443},
	H2CPorts:            []int{50051},
}

// include returns the dokku-openresty-include policy, keeping captures usable in fragments as app does
func include(variablePaths bool, scripting bool) *policy.Policy {
	return presets.DokkuOpenRestyInclude{AllowScripting: scripting, AllowVariablePaths: variablePaths, AllowFragmentCaptures: true}.Policy()
}

// check writes a config and checks it; context files are written next to it and passed as capture context
func (e dokkuEnv) check(t *testing.T, p *policy.Policy, contextName string, config string, captureContext ...string) (*Report, error) {
	t.Helper()
	dir, err := os.MkdirTemp(e.base, "check")
	if err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(entry, []byte(e.expand(config)), 0o644); err != nil {
		t.Fatal(err)
	}
	files := []string{}
	for i, contents := range captureContext {
		file := filepath.Join(dir, "context-"+string(rune('a'+i))+".conf")
		if err := os.WriteFile(file, []byte(e.expand(contents)), 0o644); err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
	}
	in := Input{FS: os.DirFS("/"), Entry: entry, Context: contextName, ConfRoot: e.confRoot, CaptureContext: files}
	return Check(context.Background(), in, p)
}

// fixture is one config and its expected outcome
type fixture struct {
	name   string
	config string
	allow  bool
	// rule, when set, is a rule that must report the config
	rule string
}

// run checks every fixture against a policy
func (e dokkuEnv) run(t *testing.T, p *policy.Policy, contextName string, fixtures []fixture) {
	t.Helper()
	if name := duplicateName(fixtures); name != "" {
		t.Fatalf("fixture name %q is used more than once", name)
	}
	for _, f := range fixtures {
		t.Run(f.name, func(t *testing.T) {
			report, err := e.check(t, p, contextName, f.config)
			allowed := err == nil && report.Allowed
			if allowed != f.allow {
				t.Fatalf("allowed = %v, want %v\nconfig: %s\nerror: %v\nfindings: %s", allowed, f.allow, e.expand(f.config), err, describe(report))
			}
			if f.rule != "" && !hasRule(report, f.rule) {
				t.Fatalf("expected a %s finding\nconfig: %s\nerror: %v\nfindings: %s", f.rule, e.expand(f.config), err, describe(report))
			}
		})
	}
}

// duplicateName returns a fixture name used more than once, or an empty string
func duplicateName(fixtures []fixture) string {
	seen := map[string]bool{}
	for _, f := range fixtures {
		if seen[f.name] {
			return f.name
		}
		seen[f.name] = true
	}
	return ""
}

// describe formats a report's findings
func describe(report *Report) string {
	if report == nil {
		return "none"
	}
	lines := []string{}
	for _, f := range report.Findings {
		lines = append(lines, f.RuleID+" ("+string(f.Action)+"): "+f.Message)
	}
	return strings.Join(lines, "; ")
}

// hasRule returns whether a report has a finding from a rule
func hasRule(report *Report, id string) bool {
	if report == nil {
		return false
	}
	for _, f := range report.Findings {
		if f.RuleID == id {
			return true
		}
	}
	return false
}

// dokkuTemplates are dokku's default template rendered for one app: in resolver mode, and with listener addresses, a
// route upstream and a grpc server
var dokkuTemplates = []string{"testdata/dokku-default.conf", "testdata/dokku-default-routes.conf"}

func TestDokkuDefaultTemplate(t *testing.T) {
	e := newDokkuEnv(t)
	e.write(t, "{base}/home/app/tls/server.crt", "crt")
	e.write(t, "{base}/home/app/tls/server.key", "key")
	e.write(t, "{confd}/extra.conf", "add_header X-Extra 1;\n")
	for _, fixture := range dokkuTemplates {
		template, err := os.ReadFile(fixture)
		if err != nil {
			t.Fatal(err)
		}
		config := strings.ReplaceAll(string(template), "/fixture", "{base}")
		for _, variablePaths := range []bool{false, true} {
			report, err := e.check(t, e.app(variablePaths, false), "http", config)
			if err != nil || !report.Allowed {
				t.Fatalf("expected %s to pass with variable_paths %v: %v %s", fixture, variablePaths, err, describe(report))
			}
		}
		report, err := e.check(t, e.shared(dokkuSockets), "http", config)
		if err != nil || !report.Allowed {
			t.Fatalf("expected %s to pass with its domain and ports: %v %s", fixture, err, describe(report))
		}

		bound := strings.NewReplacer("listen      [::]:", "listen      [fd00::1]:", "listen      80", "listen      10.0.0.1:80", "listen      443", "listen      10.0.0.1:443", "listen      50051", "listen      10.0.0.1:50051").Replace(config)
		sockets := dokkuSockets
		sockets.ListenAddresses = []string{"10.0.0.1", "fd00::1"}
		report, err = e.check(t, e.shared(sockets), "http", bound)
		if err != nil || !report.Allowed || !strings.Contains(bound, "[fd00::1]:443 ssl") {
			t.Fatalf("expected %s to pass with its bind addresses: %v %s", fixture, err, describe(report))
		}

		sockets = dokkuSockets
		sockets.ServerNames = nil
		nameless := regexp.MustCompile(`(?m)^\s*server_name [^;]*;\s*$`).ReplaceAllString(config, "")
		report, err = e.check(t, e.shared(sockets), "http", nameless)
		if err != nil || !report.Allowed || strings.Contains(nameless, "server_name") {
			t.Fatalf("expected %s without domains to pass with no server names: %v %s", fixture, err, describe(report))
		}
	}
}

func TestDokkuAppAllowed(t *testing.T) {
	e := newDokkuEnv(t)
	e.write(t, "{conf}/mime.types", "types { text/html html; }\n")
	e.write(t, "{confd}/a.conf", "add_header X-A 1;\n")
	e.write(t, "{outside}/server.crt", "crt")

	e.run(t, e.app(true, false), "http", []fixture{
		{name: "include from conf root", config: "server { include {conf}/mime.types; }", allow: true},
		{name: "relative include", config: "server { include mime.types; }", allow: true},
		{name: "glob include", config: "server { include {confd}/*.conf; }", allow: true},
		{name: "glob include without matches", config: "server { include {confd}/*.missing; }", allow: true},
		{name: "readable certificate", config: "server { ssl_certificate {outside}/server.crt; }", allow: true},
		{name: "inline certificate", config: "server { ssl_certificate data:abc; }", allow: true},
		{name: "log in log dir", config: "server { access_log {log}/app.log combined; }", allow: true},
		{name: "log with variable in log dir", config: "server { access_log {log}/$host.log; }", allow: true},
		{name: "log off", config: "server { access_log off; error_log /dev/null; }", allow: true},
		{name: "log to syslog", config: "server { error_log syslog:server=unix:/dev/log; }", allow: true},
		{name: "cache in cache dir", config: "proxy_cache_path {cache}/app levels=1:2 keys_zone=app:10m;", allow: true},
		{name: "temp in cache dir", config: "server { client_body_temp_path {cache}/body 1 2; }", allow: true},
		// dokku does not check auth_basic_user_file; the validator checks that the caller can read it, so the case uses
		// a readable file instead of /etc/shadow, which root can read but CI cannot
		{name: "auth basic file", config: "server { auth_basic_user_file {outside}/server.crt; }", allow: true},
		{name: "root in serve dir", config: "server { location / { root {serve}; } }", allow: true},
		{name: "alias in mount dir", config: "server { location /static/ { alias {mount}/; autoindex on; } }", allow: true},
		{name: "root with host variable", config: "server { root {mount}/$host; }", allow: true},
		{name: "alias with uri capture", config: "server { location ~ ^/s/([a-z0-9_-]+)$ { alias {mount}/$1; } }", allow: true},
		{name: "alias with file name capture", config: `server { location ~* ^/i/([a-z0-9_-]+\.(?:png|jpg))$ { alias {mount}/$1; } }`, allow: true},
		{name: "alias with two captures", config: "server { location ~ ^/s/([a-z]+)/([0-9]+)$ { alias {mount}/$1/$2; } }", allow: true},
		{name: "store in mount dir", config: "server { location / { proxy_store {mount}/$uri; proxy_pass http://127.0.0.1:5000; } }", allow: true},
		{name: "store on", config: "server { location / { proxy_store on; } }", allow: true},
		{name: "rewrite with uri", config: "server { rewrite ^/old/([a-z0-9_-]+)$ /new/$1 last; rewrite ^ /$uri break; }", allow: true},
		{name: "redirect with any capture", config: "server { rewrite ^/old(.*)$ /new$1 permanent; }", allow: true},
		{name: "try files", config: "server { try_files $uri $uri/ /index.html =404; }", allow: true},
		{name: "error page", config: "server { error_page 404 /404.html; error_page 500 =200 @fallback; }", allow: true},
		{name: "proxy to loopback", config: "upstream app { server 127.0.0.1:5000; } server { location / { proxy_pass http://app; } }", allow: true},
		{name: "if capture from host", config: `server { if ($host ~ ^([a-z0-9-]+)\.example\.com$) { set $x 1; } root {mount}/$1; }`, allow: true},
		{name: "if regex without capture use", config: "server { if ($http_user_agent ~* bot) { return 403; } }", allow: true},
		{name: "map body", config: "map $host $x { default /etc/shadow; access_log /tmp/x; }", allow: true},
		{name: "location with absolute uri arg", config: "server { location /etc/shadow { return 301 /etc/shadow; } }", allow: true},
		{name: "query string after a uri", config: "server { rewrite ^/a$ /b?x=1 break; add_before_body /header.html; return 302 /next?a=../b; }", allow: true},
		{name: "proxy redirect to a uri", config: "server { location / { proxy_pass http://127.0.0.1:5000; proxy_redirect /old/ /new/; } }", allow: true},
		{name: "alias with a variable and slash", config: "server { location /x/ { alias {mount}/$host/; } }", allow: true},
		{name: "alias with matching slashes", config: "server { location /static/ { alias {mount}/static/; } }", allow: true},
		{name: "alias of a file without slashes", config: "server { location /favicon.ico { alias {mount}/favicon.ico; } }", allow: true},
		{name: "exact location alias", config: "server { location = /robots.txt { alias {mount}/robots.txt; } }", allow: true},
		// dokku refuses this through its catch-all for arguments starting with /; the validator reads it as a redirect
		// sent to the client, which names no path on the host
		{name: "return with dots", config: "server { return 302 /../x; }", allow: true},
	})
}

func TestDokkuAppRefused(t *testing.T) {
	e := newDokkuEnv(t)
	evil := e.write(t, "{outside}/evil.conf", "add_header X 1;\n")
	e.write(t, "{confd}/nested.conf", "access_log /etc/cron.d/x;\n")
	e.symlink(t, evil, "{conf}/link.conf")
	e.symlink(t, "{outside}", "{cache}/linked")

	e.run(t, e.app(true, false), "http", []fixture{
		{name: "include outside allowed dirs", config: "server { include {outside}/evil.conf; }", rule: "include-path"},
		{name: "include traversing out", config: "server { include {conf}/../outside/evil.conf; }"},
		{name: "relative include traversing", config: "server { include ../outside/evil.conf; }"},
		{name: "include symlink out", config: "server { include {conf}/link.conf; }", rule: "include-path"},
		{name: "glob include outside", config: "server { include {outside}/*.conf; }", rule: "include-path"},
		{name: "missing include", config: "server { include {conf}/missing.conf; }"},
		{name: "nested include contents", config: "server { include {confd}/*.conf; }", rule: "log-path"},
		{name: "include in map body", config: "map $host $x { include {outside}/evil.conf; }", rule: "include-path"},
		{name: "unreadable certificate key", config: "server { ssl_certificate_key {outside}/missing.key; }", rule: "read-path"},
		{name: "engine certificate key", config: "server { ssl_certificate_key engine:pkcs11:id; }", rule: "read-path"},
		{name: "unreadable js import", config: "js_import main from {outside}/missing.js;", rule: "read-path"},
		// dokku skips certificate paths with variables; $ssl_server_name holds the raw SNI, which can hold / and ..
		{name: "certificate with variable", config: "server { ssl_certificate /etc/$ssl_server_name.crt; }", rule: "unsafe-path-variable"},
		{name: "log outside log dir", config: "server { access_log /etc/cron.d/x; }", rule: "log-path"},
		{name: "error log outside log dir", config: "error_log /etc/cron.d/x warn;", rule: "log-path"},
		{name: "log traversing out", config: "server { access_log {log}/../outside/x.log; }", rule: "log-path"},
		{name: "relative log", config: "server { access_log logs/x.log; }", rule: "log-path"},
		{name: "variable log outside log dir", config: "server { access_log /etc/$host; }", rule: "log-path"},
		{name: "log with request variable", config: "server { access_log {log}/$arg_p; }", rule: "unsafe-path-variable"},
		{name: "log dir itself", config: "server { error_log {log}; }", rule: "log-path"},
		{name: "cache outside cache dir", config: "proxy_cache_path /etc/sudoers.d keys_zone=x:1m;", rule: "cache-path"},
		{name: "cache dir itself", config: "proxy_cache_path {cache} keys_zone=x:1m;", rule: "cache-path"},
		{name: "cache through symlink", config: "proxy_cache_path {cache}/linked/x keys_zone=x:1m;", rule: "cache-path"},
		{name: "temp outside cache dir", config: "server { proxy_temp_path /root; }", rule: "cache-path"},
		{name: "relative cache", config: "proxy_cache_path cache keys_zone=x:1m;", rule: "cache-path"},
		{name: "perl module", config: "perl_modules /tmp;", rule: "startup-code-directive"},
		{name: "perl require", config: "perl_require x.pm;", rule: "startup-code-directive"},
		{name: "init lua block", config: `init_by_lua_block { os.execute("id") }`, rule: "startup-code-directive"},
		{name: "init lua file", config: "init_by_lua_file /tmp/x.lua;", rule: "startup-code-directive"},
		{name: "load module", config: "load_module /tmp/x.so;", rule: "startup-code-directive"},
		{name: "unterminated block", config: "server {"},
		{name: "rejected directive in location", config: "server { location / { access_log /etc/x; } }", rule: "log-path"},
		{name: "log path outside log dir", config: "server { access_log /srv/logs/app-access.log; }", rule: "log-path"},
		{name: "root outside serve dirs", config: "server { root /etc; }", rule: "serve-path"},
		{name: "alias of log dir", config: "server { location /l/ { alias {log}/; autoindex on; } }", rule: "serve-path"},
		{name: "alias outside serve dirs", config: "server { location / { alias /root/; } }", rule: "serve-path"},
		{name: "relative root", config: "server { root html; }", rule: "serve-path"},
		{name: "root traversing out", config: "server { root {serve}/../../../../outside; }", rule: "dot-segment-in-path"},
		{name: "root with dot segment", config: "server { root {serve}/./x; }", rule: "dot-segment-in-path"},
		{name: "root with request variable", config: "server { root {mount}/$arg_p; }", rule: "unsafe-path-variable"},
		{name: "root with only variable", config: "server { root $document_root; }", rule: "serve-path"},
		{name: "alias with request variable", config: "server { location / { alias {mount}/$request_uri; } }", rule: "unsafe-path-variable"},
		{name: "store outside serve dirs", config: "server { location / { proxy_store /etc/$uri; } }", rule: "serve-path"},
		{name: "rewrite with request variable", config: "server { rewrite ^ /$arg_p break; root {serve}; }", rule: "unsafe-path-variable"},
		{name: "try files with request variable", config: "server { try_files /$arg_p =404; }", rule: "unsafe-path-variable"},
		{name: "error page with request variable", config: "server { error_page 404 /$arg_p; }", rule: "unsafe-path-variable"},
		{name: "capture from request variable", config: "server { if ($args ~ p=(.*)) { set $x 1; } root {mount}/$1; }", rule: "unsafe-regex-capture"},
		{name: "worker lua", config: `server { location / { content_by_lua_block { local t = { a = "}" } ngx.say(t.a) } } }`, rule: "scripting-directive"},
		{name: "worker lua file", config: "server { location / { content_by_lua_file /root/app.lua; } }", rule: "scripting-directive"},
		{name: "njs handler", config: "server { location / { js_content main.handler; } }", rule: "scripting-directive"},
		{name: "proxy to unix socket", config: "server { location / { proxy_pass http://unix:/var/run/docker.sock:/; } }", rule: "unix-socket-upstream"},
		{name: "fastcgi to unix socket", config: "server { location / { fastcgi_pass unix:/run/php/php-fpm.sock; } }", rule: "unix-socket-upstream"},
		{name: "upstream unix socket", config: "upstream app { server unix:/var/run/docker.sock; }", rule: "unix-socket-upstream"},
		{name: "log after a dollar brace", config: "server { default_type ${;error_log /etc/cron.d/x; }", rule: "log-path"},
		{name: "log after a brace in a word", config: "server { default_type a}; access_log /etc/cron.d/x; }", rule: "log-path"},
		{name: "capture with spaced parens", config: "server { if ( $args ~ p=(.*) ) { set $x 1; } root {mount}/$1; }", rule: "unsafe-regex-capture"},
		{name: "scripting directive quoted", config: `server { location / { "content_by_lua_block" { ngx.say(1) } } }`, rule: "scripting-directive"},
		{name: "glob include with a class", config: "server { include {confd}/[a].conf; }"},
		{name: "log path with a nul byte", config: "server { error_log \"/etc/cron.d/x\x00/../../../{log}/a\"; }"},
		{name: "access log with a nul byte", config: "server { access_log /etc/cron.d/x\x00/../../../{log}/a; }"},
		{name: "cache path with a nul byte", config: "proxy_cache_path \"/etc/x\x00/../../{cache}/a\" keys_zone=a:1m;"},
		{name: "try files with parent segments", config: "server { try_files /../../../../../../../../etc/passwd =404; }", rule: "dot-segment-in-path"},
		{name: "rewrite with parent segments", config: "server { rewrite ^ /../../../../../../../etc/passwd break; }", rule: "dot-segment-in-path"},
		{name: "error page with parent segments", config: "server { error_page 404 /../../../../../../etc/passwd; }", rule: "dot-segment-in-path"},
		{name: "try files with encoded segments", config: "server { try_files /%2E%2e/etc/passwd =404; }", rule: "dot-segment-in-path"},
		{name: "capture that rebuilds parents", config: "server { location ~ ^/(..)x/(..)x/(.*)$ { alias {mount}/$1/$2/$3; } }", rule: "unsafe-regex-capture"},
		{name: "capture from mid segment", config: "server { location ~ ^/s(.*)$ { alias {mount}/$1; } }", rule: "unsafe-regex-capture"},
		{name: "if capture that rebuilds parents", config: "server { if ($uri ~ ^/(..)x/(..)x/(.*)$) { set $a 1; } root {mount}/$1/$2/$3; }", rule: "unsafe-regex-capture"},
		{name: "capture that can hold slashes", config: "server { location ~ ^/s/(.*)$ { alias {mount}/$1; } }", rule: "unsafe-regex-capture"},
		{name: "capture that can be dots", config: "server { location ~ ^/s/([a-z.]+)$ { alias {mount}/$1; } }", rule: "unsafe-regex-capture"},
		{name: "capture from host can be a dot", config: "server { if ($host ~ ^(.+)$) { set $x 1; } root {mount}/$1$1; }", rule: "unsafe-regex-capture"},
		{name: "whole match capture", config: "server { location ~ ^/s/[a-z]+$ { alias {mount}/$0; } }", rule: "unsafe-regex-capture"},
		{name: "whole match of a safe regex", config: "server { location ~ [a-z]+$ { alias {mount}/$0; } }", rule: "unsafe-regex-capture"},
		{name: "capture with no regex", config: "server { location /s/ { alias {mount}/$1; } }", rule: "unsafe-regex-capture"},
		{name: "capture also set unsafely", config: "server { location ~ ^/a/([a-z]+)$ { alias {mount}/$1; } location ~ ^/b/(.*)$ { return 200; } }", rule: "unsafe-regex-capture"},
		{name: "capture next to a literal dot", config: "server { location ~ ^/s/([a-z]*)$ { alias {mount}/.$1; } }", rule: "dot-segment-in-path"},
		{name: "regex go cannot read", config: "server { location ~ ^/s/(?=a)([a-z]+)$ { alias {mount}/$1; } }", rule: "unsafe-regex-capture"},
		{name: "named capture", config: "server { location ~ ^/s/(?<p>[a-z]+)$ { alias {mount}/$1; } }", rule: "unsafe-regex-capture"},
		{name: "try files with a slash capture", config: "server { location ~ ^/(.*)$ { try_files /$1 =404; } }", rule: "unsafe-regex-capture"},
		{name: "rewrite with a slash capture", config: "server { rewrite ^/old/(.*)$ /new/$1 last; }", rule: "unsafe-regex-capture"},
		{name: "dots next to uri in alias", config: "server { location / { alias {mount}/..$uri; } }", rule: "dot-segment-in-path"},
		{name: "dots next to uri in rewrite", config: "server { rewrite ^ /..$uri break; }", rule: "dot-segment-in-path"},
		{name: "dots next to uri in try files", config: "server { try_files /..$uri =404; }", rule: "dot-segment-in-path"},
		{name: "dots next to host in root", config: "server { root {mount}/..$host; }", rule: "dot-segment-in-path"},
		{name: "dots next to host in log", config: "server { access_log {log}/..$host; }", rule: "dot-segment-in-path"},
		{name: "server name in root", config: "server { server_name /..; root {mount}/$server_name; }", rule: "unsafe-path-variable"},
		{name: "map regex overwrites captures", config: "map $arg_p $m { ~^(.*)$ 1; } server { location ~ ^/([a-z]+)$ { set $d $m; alias {mount}/$1; } }", rule: "unsafe-regex-capture"},
		{name: "caseless map regex", config: "map $arg_p $m { ~*^(.*)$ 1; } server { location ~ ^/([a-z]+)$ { set $d $m; alias {mount}/$1; } }", rule: "unsafe-regex-capture"},
		{name: "negated if sets captures", config: `server { if ($arg_p !~ "^(.*)$") { set $x 1; } location ~ ^/([a-z]+)$ { alias {mount}/$1; } }`, rule: "unsafe-regex-capture"},
		{name: "negated if on uri sets captures", config: "server { if ($uri !~ ^/a/(.*)$) { set $x 1; } location ~ ^/([a-z]+)$ { alias {mount}/$1; } }", rule: "unsafe-regex-capture"},
		{name: "word boundary inside a group", config: `server { location ~ ^/a(\b\.\.)/ { alias {mount}/$1; } }`, rule: "unsafe-regex-capture"},
		{name: "backreference past nine", config: `server { location ~ ^/a(()()()()()()()()()(\.)\11)/ { alias {mount}/$1; } }`, rule: "unsafe-regex-capture"},
		{name: "brace quantifier with no minimum", config: `server { location ~ "^/a(\.{,2})/" { alias {mount}/$1; } }`, rule: "unsafe-regex-capture"},
		{name: "spaced brace quantifier", config: `server { location ~ "^/a(\.{ 2 })/" { alias {mount}/$1; } }`, rule: "unsafe-regex-capture"},
		{name: "second server name regex", config: `server { server_name ~^(ok)(ok)$ ~^x(\.)y(\.)z$; root {mount}/$1$2/; }`, rule: "unsafe-regex-capture"},
		{name: "alias slash with bare prefix", config: "server { location /x { alias {mount}/; } }", rule: "alias-prefix-slash-mismatch"},
		{name: "alias bare with slash prefix", config: "server { location /x/ { alias {mount}; } }", rule: "alias-prefix-slash-mismatch"},
		{name: "alias of serve dir without slash", config: "server { location /x { alias {mount}; } }", rule: "serve-path"},
		{name: "include with a nul byte", config: "server { include \"{outside}/evil.conf\x00*\"; }"},
		{name: "add before body with dots", config: "server { root {mount}; location / { add_before_body /../../../../etc/passwd; } }", rule: "dot-segment-in-path"},
		{name: "add after body with dots", config: "server { location / { add_after_body /a/%2e%2e/b; } }", rule: "dot-segment-in-path"},
		{name: "auth request with dots", config: "server { location / { auth_request /../x; } }", rule: "dot-segment-in-path"},
		{name: "mirror with dots", config: "server { location / { mirror /../x; } }", rule: "dot-segment-in-path"},
		{name: "query hides dot segment", config: "server { rewrite ^ /..? break; }", rule: "dot-segment-in-path"},
		{name: "query hides dots next to uri", config: "server { rewrite ^ $uri/..? break; }", rule: "dot-segment-in-path"},
		{name: "server name with a slash", config: "server { server_name /..; root {mount}; }", rule: "server-name-form"},
		{name: "server name slash in log path", config: "server { server_name /../../evil/host; access_log {log}/$host; }", rule: "unsafe-path-variable"},
		{name: "proxy redirect sets captures", config: "server { location ~ ^/([a-z]+)$ { proxy_pass http://127.0.0.1:5000; proxy_redirect ~^(.*)$ /$1; alias {mount}/$1; } }", rule: "unsafe-regex-capture"},
		{name: "proxy cookie path sets captures", config: "server { location ~ ^/s/([a-z]+)$ { alias {mount}/$1; } location /p { proxy_pass http://127.0.0.1:5000; proxy_cookie_path ~^/(.*)$ /; } }", rule: "unsafe-regex-capture"},
		{name: "captures in log after redirect", config: "server { location ~ ^/([a-z]+)$ { proxy_pass http://127.0.0.1:5000; proxy_redirect ~^(.*)$ /$1; access_log {log}/$1.log; } }", rule: "unsafe-regex-capture"},
		{name: "alias ends in an empty variable", config: "server { location /x { alias {mount}/$host; } }", rule: "alias-prefix-slash-mismatch"},
		{name: "alias ends in an empty capture", config: `server { if ($uri ~ "^/y([a-z]*)$") { set $z 1; } location /x { alias {mount}/$1; } }`, rule: "alias-prefix-slash-mismatch"},
	})
}

func TestDokkuAppIncludeCycle(t *testing.T) {
	e := newDokkuEnv(t)
	e.write(t, "{confd}/a.conf", "include {confd}/b.conf;\n")
	e.write(t, "{confd}/b.conf", "include {confd}/a.conf;\n")
	// dokku reads each included file once and allows the cycle; nginx itself never finishes reading it, so the
	// validator refuses it
	if _, err := e.check(t, e.app(true, false), "http", "include {confd}/a.conf;"); err == nil {
		t.Fatal("expected an include cycle to be refused")
	}
}

func TestDokkuAppFindingsDoNotHoldFileContents(t *testing.T) {
	e := newDokkuEnv(t)
	e.write(t, "{outside}/value.conf", "protectedvalue:abc\n")
	report, err := e.check(t, e.app(true, false), "http", "server { include {outside}/value.conf; }")
	if err != nil || report.Allowed {
		t.Fatalf("expected the include to be refused: %v %s", err, describe(report))
	}
	if strings.Contains(describe(report), "protectedvalue") {
		t.Fatalf("findings hold file contents: %s", describe(report))
	}
}

func TestDokkuAppAllowScripting(t *testing.T) {
	e := newDokkuEnv(t)
	e.run(t, e.app(false, true), "http", []fixture{
		{name: "worker lua", config: "server { location / { content_by_lua_block { ngx.say(1) } } }", allow: true},
		{name: "worker lua file", config: "server { location / { access_by_lua_file /etc/nginx/app.lua; } }", allow: true},
		{name: "njs handler", config: "server { location / { js_content main.handler; } }", allow: true},
		{name: "init lua block", config: "init_by_lua_block { ngx.say(1) }", rule: "startup-code-directive"},
	})
}

func TestDokkuAppServePathSymlink(t *testing.T) {
	e := newDokkuEnv(t)
	e.symlink(t, "{log}", "{mount}/linked")
	e.run(t, e.app(true, false), "http", []fixture{
		{name: "alias through a symlink out", config: "server { location / { alias {mount}/linked/; } }", rule: "serve-path"},
	})
}

func TestDokkuAppVariablePathsNeedTheSetting(t *testing.T) {
	e := newDokkuEnv(t)
	e.run(t, e.app(false, false), "http", []fixture{
		{name: "static root", config: "server { location / { root {serve}; } }", allow: true},
		{name: "static error page", config: "server { error_page 404 /404.html; location = /404.html { root {serve}; internal; } }", allow: true},
		{name: "static try files", config: "server { try_files /index.html =404; }", allow: true},
		{name: "static alias", config: "server { location /static/ { alias {mount}/static/; } }", allow: true},
		{name: "log with host", config: "server { access_log {log}/$host.log; }", allow: true},
		{name: "redirect with uri", config: "server { rewrite ^/old(.*)$ /new$1 permanent; return 301 https://$host$request_uri; }", allow: true},
		{name: "proxy with request", config: "server { location / { proxy_pass http://127.0.0.1:5000$request_uri; } }", allow: true},
		{name: "root with host", config: "server { root {mount}/$host; }", rule: "variable-in-path"},
		{name: "try files with uri", config: "server { try_files $uri $uri/ /index.html; }", rule: "variable-in-path"},
		{name: "alias with safe capture", config: "server { location ~ ^/s/([a-z]+)$ { alias {mount}/$1; } }", rule: "variable-in-path"},
		{name: "rewrite with uri", config: "server { rewrite ^ /x$uri break; }", rule: "variable-in-path"},
		{name: "error page with variable", config: "server { error_page 404 /$host.html; }", rule: "variable-in-path"},
	})
}

func TestDokkuOpenRestyInclude(t *testing.T) {
	e := newDokkuEnv(t)
	e.run(t, include(true, false), "http", []fixture{
		{name: "location block", config: "location /health { return 200; }", allow: true},
		{name: "proxy to loopback", config: "location /api { proxy_pass http://127.0.0.1:5000; }", allow: true},
		{name: "rewrite with uri", config: "rewrite ^/old/([a-z0-9_-]+)$ /new/$1 last;", allow: true},
		{name: "rewrite with a slash capture", config: "rewrite ^/old(.*)$ /new$1 last;", rule: "unsafe-regex-capture"},
		{name: "capture that rebuilds parents", config: "location ~ ^/(..)x/(..)x/(.*)$ { try_files /$1/$2/$3 =404; }", rule: "unsafe-regex-capture"},
		{name: "capture with no regex", config: "try_files /$1 =404;", rule: "unsafe-regex-capture"},
		{name: "worker lua", config: `location /lua { content_by_lua_block { ngx.say("ok") } }`, rule: "scripting-directive"},
		{name: "worker lua file", config: "access_by_lua_file /etc/x.lua;", rule: "scripting-directive"},
		{name: "njs handler", config: "js_content main.handler;", rule: "scripting-directive"},
		{name: "root", config: "root /etc/resty-auto-ssl;", rule: "serve-path"},
		{name: "alias", config: "location /x/ { alias /etc/resty-auto-ssl/; }", rule: "serve-path"},
		{name: "autoindex", config: "autoindex on;", rule: "autoindex-not-allowed"},
		{name: "include", config: "include /etc/nginx/mime.types;", rule: "include-not-allowed"},
		{name: "store path", config: "proxy_store /tmp/$uri;", rule: "serve-path"},
		{name: "store on", config: "proxy_store on;", rule: "serve-path"},
		{name: "fastcgi store on in a location", config: "location / { fastcgi_store on; }", rule: "serve-path"},
		{name: "certificate", config: "ssl_certificate_key /etc/resty-auto-ssl/storage/key.pem;", rule: "read-path"},
		{name: "cache path", config: "proxy_cache_path /etc/resty-auto-ssl keys_zone=x:1m;", rule: "cache-path"},
		{name: "log outside log dir", config: "access_log /etc/resty-auto-ssl/x.log;", rule: "log-path"},
		{name: "log traversing out", config: "access_log /var/log/nginx/../../etc/x.log;", rule: "log-path"},
		{name: "log with request variable", config: "access_log /var/log/nginx/$arg_p;", rule: "unsafe-path-variable"},
		{name: "proxy to unix socket", config: "location /d/ { proxy_pass http://unix:/var/run/docker.sock:/; }", rule: "unix-socket-upstream"},
		{name: "upstream unix socket", config: "upstream d { server unix:/var/run/docker.sock; }", rule: "unix-socket-upstream"},
		{name: "rewrite with request variable", config: "rewrite ^ /$arg_p break;", rule: "unsafe-path-variable"},
		{name: "try files with request variable", config: "try_files /$arg_p =404;", rule: "unsafe-path-variable"},
		{name: "capture from request variable", config: "if ($args ~ p=(.*)) { rewrite ^ /$1 break; }", rule: "unsafe-regex-capture"},
		{name: "init lua", config: `init_by_lua_block { os.execute("id") }`, rule: "startup-code-directive"},
		{name: "init lua file", config: "init_by_lua_file /tmp/x.lua;", rule: "startup-code-directive"},
		{name: "nested perl", config: "server { perl_require x.pm; }", rule: "startup-code-directive"},
		{name: "load module", config: "load_module modules/x.so;", rule: "startup-code-directive"},
		{name: "ssl engine", config: "ssl_engine x;", rule: "startup-code-directive"},
		{name: "unbalanced", config: "location / {"},
		{name: "log after a dollar brace", config: "default_type ${;error_log /etc/resty-auto-ssl/x.log;", rule: "log-path"},
		{name: "capture with spaced parens", config: "if ( $args ~ p=(.*) ) { rewrite ^ /$1 break; }", rule: "unsafe-regex-capture"},
		{name: "try files with parent segments", config: "try_files /../../../etc/passwd =404;", rule: "dot-segment-in-path"},
		{name: "rewrite with parent segments", config: "rewrite ^ /../../etc/passwd break;", rule: "dot-segment-in-path"},
		{name: "dots next to uri", config: "try_files /..$uri =404;", rule: "dot-segment-in-path"},
		{name: "add before body with dots", config: "location / { add_before_body /../../../../etc/passwd; }", rule: "dot-segment-in-path"},
		{name: "query hides dot segment", config: "rewrite ^ /..? break;", rule: "dot-segment-in-path"},
		{name: "server name with a slash", config: "server_name /..;", rule: "server-name-form"},
		{name: "proxy redirect sets captures", config: "location ~ ^/([a-z]+)$ { proxy_redirect ~^(.*)$ /$1; try_files /$1 =404; }", rule: "unsafe-regex-capture"},
		{name: "query string after a uri", config: "rewrite ^/a$ /b?x=1 break;", allow: true},
		{name: "rewrite chain with dots", config: "rewrite ^ /..$uri; rewrite ^ /..$uri;", rule: "dot-segment-in-path"},
		{name: "negated if sets captures", config: `if ($arg_p !~ "^(.*)$") { set $x 1; } location ~ ^/([a-z]+)$ { try_files /$1 =404; }`, rule: "unsafe-regex-capture"},
		{name: "map regex overwrites captures", config: "map $arg_p $m { ~^(.*)$ 1; }", allow: true},
		{name: "log path with a nul byte", config: "access_log /var/log/nginx/x\x00.log;"},
	})
	e.run(t, include(true, false), "server", []fixture{
		{name: "header", config: "add_header X-Test 1;", allow: true},
		{name: "log in log dir", config: "access_log /var/log/nginx/app-extra.log; error_log stderr;", allow: true},
		{name: "log with host variable", config: "access_log /var/log/nginx/$host.log;", allow: true},
		{name: "store off", config: "proxy_store off;", allow: true},
	})
}

func TestDokkuOpenRestyIncludeAllowScripting(t *testing.T) {
	e := newDokkuEnv(t)
	e.run(t, include(true, true), "http", []fixture{
		{name: "worker lua and njs", config: `location /lua { content_by_lua_block { ngx.say("ok") } } js_content main.handler;`, allow: true},
		{name: "init lua", config: "init_by_lua_block { ngx.say(1) }", rule: "startup-code-directive"},
	})
}

func TestDokkuOpenRestyIncludeCaptureContext(t *testing.T) {
	e := newDokkuEnv(t)
	user := "location ~ ^/s/([a-z]+)$ { try_files /$1 =404; }"

	report, err := e.check(t, include(true, false), "http", user)
	if err != nil || !report.Allowed {
		t.Fatalf("expected a safe capture to pass on its own: %v %s", err, describe(report))
	}
	for name, setter := range map[string]string{
		"if":  "if ($uri ~ ^/(.*)$) { set $x 1; }",
		"map": "map $arg_p $m { ~^(.*)$ 1; }",
	} {
		report, err := e.check(t, include(true, false), "http", user, setter)
		if err != nil || report.Allowed || !hasRule(report, "unsafe-regex-capture") {
			t.Errorf("expected a capture that another include file's %s sets unsafely to be refused: %v %s", name, err, describe(report))
		}
		if strings.Contains(describe(report), "context-") {
			t.Errorf("findings from capture context files should not be reported: %s", describe(report))
		}
	}

	report, err = e.check(t, include(false, false), "http", user)
	if err != nil || report.Allowed || !hasRule(report, "variable-in-path") {
		t.Fatalf("expected a capture to need allow.variable_paths: %v %s", err, describe(report))
	}
}

func TestReviewRegressions(t *testing.T) {
	e := newDokkuEnv(t)
	e.write(t, "{mount}/x.txt", "x")
	e.run(t, e.app(true, false), "http", []fixture{
		{name: "dot server name with host in a serve path", config: "server { server_name ...; root {mount}/$host; }", rule: "unsafe-path-variable"},
		{name: "dot server name with host in a log path", config: "server { server_name ...; access_log {log}/$host; }", rule: "unsafe-path-variable"},
		{name: "dot server name", config: "server { server_name ...; }", rule: "server-name-form"},
		{name: "regex server name with a slash and host", config: "server { server_name ~/..; access_log {log}/$host; }", rule: "unsafe-path-variable"},
		{name: "try files hiding dots after a ?", config: "server { try_files /a?/../.. =404; }", rule: "dot-segment-in-path"},
		{name: "add before body hiding dots after a ?", config: "server { location / { add_before_body /?/../..; } }", rule: "dot-segment-in-path"},
		{name: "root hiding dots after a ?", config: "server { root {serve}/?/../..$uri; }", rule: "dot-segment-in-path"},
		{name: "host glued to the log dir", config: "server { access_log {log}$host/x; }", rule: "log-path"},
		{name: "echo location with dots", config: "server { location / { echo_location /x/../../; } }", rule: "dot-segment-in-path"},
		{name: "password file with a request variable", config: "server { auth_basic_user_file /etc/$http_x; }", rule: "read-path"},
		{name: "file test with dots", config: "server { if (-f /../x) { return 403; } }", rule: "dot-segment-in-path"},
		{name: "fastcgi script with dots", config: "server { location / { fastcgi_param SCRIPT_FILENAME /../x; } }", rule: "dot-segment-in-path"},
		{name: "fastcgi script of another app", config: "server { location / { fastcgi_param SCRIPT_FILENAME /home/dokku/otherapp/secret.php; } }", rule: "serve-path"},
		{name: "file test of another app", config: "server { if (-f /home/dokku/otherapp/.env) { return 403; } }", rule: "serve-path"},
		{name: "alias with host glued to the root", config: "server { location /x/ { alias {mount}$host/x/; } }", rule: "serve-path"},
		{name: "index with dots", config: "server { index ../x; }", rule: "dot-segment-in-path"},
		{name: "fastcgi split with dots in group 1", config: `server { root {mount}; location / { fastcgi_split_path_info ^(.+\.\.)x(/.*)\z; fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name; } }`, rule: "unsafe-path-variable"},
		{name: "fastcgi split with dots in group 2", config: `server { root {mount}; location / { fastcgi_split_path_info ^(.+\.php)(/\.\.)x\z; fastcgi_param PATH_TRANSLATED $document_root$fastcgi_path_info; } }`, rule: "unsafe-path-variable"},
		{name: "fastcgi index of dots", config: "server { fastcgi_index ..; }", rule: "dot-segment-in-path"},
		{name: "fastcgi split ending in $", config: `server { root {mount}; location / { fastcgi_split_path_info ^(.+\.php)(/.+)$; fastcgi_param PATH_TRANSLATED $document_root$fastcgi_path_info; } }`, rule: "unsafe-path-variable"},
		{name: "dots next to an empty capture", config: "server { location ~ ^/a/([a-z]*)$ { root {mount}/..$1; } }", rule: "dot-segment-in-path"},
		{name: "dots next to an empty host", config: `server { server_name ""; root {mount}/..$host; }`, rule: "dot-segment-in-path"},
		{name: "fastcgi split without a slash", config: `server { root {mount}; location / { fastcgi_split_path_info ^(.+\.php)(.*)\z; fastcgi_param PATH_TRANSLATED $document_root$fastcgi_path_info; } }`, rule: "unsafe-path-variable"},
		{name: "fastcgi split after a prefix", config: `server { root {mount}; location / { fastcgi_split_path_info ^/app(.+\.php)(/.*)\z; fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name; } }`, rule: "unsafe-path-variable"},
		{name: "rewrite leaving the uri relative", config: "server { rewrite ^/([a-z]+)$ $1 break; try_files /static$uri =404; }", rule: "dot-segment-in-path"},
		{name: "certificate named by sni", config: "server { ssl_certificate /certs/$ssl_server_name.pem; }", rule: "unsafe-path-variable"},
		{name: "try files fallback with uri before its query", config: "server { try_files $uri $uri.html; }", rule: "unsafe-path-variable"},
		{name: "error page with uri before its query", config: "server { error_page 404 /x$uri; }", rule: "unsafe-path-variable"},
		{name: "error page with a capture that can hold ?", config: "server { location ~ ^/a/([a-z?]+)$ { error_page 404 /b/$1; } }", rule: "unsafe-regex-capture"},
		{name: "error page with host before its query", config: "server { error_page 404 /e/$host; }", rule: "unsafe-path-variable"},
		{name: "root that holds the root", config: "server { location / { alias $document_root/x/; } }", rule: "serve-path"},
		{name: "document root glued to a sibling", config: "server { root {mount}; location / { fastcgi_param SCRIPT_FILENAME ${document_root}x; } }", rule: "unsafe-path-variable"},
		{name: "include whose pattern nginx reads differently", config: "server { include {confd}/a?.conf; }"},

		{name: "return text with dots", config: `server { return 200 "../"; }`, allow: true},
		{name: "header with dots", config: "server { add_header X-Path /a/../b; }", allow: true},
		{name: "redirect to a host", config: "server { return 302 http://localhost/; }", allow: true},
		{name: "log per host", config: "server { access_log {log}/app/$host.log; }", allow: true},
		{name: "try files under a static dir", config: "server { location / { root {mount}; try_files /static$uri =404; } }", allow: true},
		{name: "index names", config: "server { index index.html index.htm; }", allow: true},
		{name: "fastcgi split ending in \\z", config: `server { location / { root {mount}; fastcgi_split_path_info ^(.+\.php)(/.+)\z; fastcgi_param PATH_TRANSLATED $document_root$fastcgi_path_info; } }`, allow: true},
		{name: "fastcgi script under the root", config: "server { location / { root {mount}; fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name; } }", allow: true},
		{name: "try files fallback with a query", config: "server { try_files $uri $uri/ /index.php?$query_string; }", allow: true},
	})

	p := e.app(true, false)
	p.Nginx.Min = "1.29.4"
	e.run(t, p, "http", []fixture{
		{name: "error page with host from 1.29.4", config: "server { error_page 404 /e/$host; }", allow: true},
	})
}

// TestURIWithoutLeadingSlash checks paths nginx appends the uri to where the uri need not start with /. A backend can
// answer with X-Accel-Redirect: -other/secret, and nginx then serves root /srv/app as /srv/app-other/secret, a file
// next to the app's directory.
func TestURIWithoutLeadingSlash(t *testing.T) {
	e := newDokkuEnv(t)
	e.write(t, "{mount}-other/secret", "secret")
	e.run(t, e.app(true, false), "http", []fixture{
		{name: "root at the server level beside a backend", config: "server { root {mount}; location / { proxy_pass http://127.0.0.1:5000; } }", rule: "serve-path"},
		{name: "root with a trailing slash at the server level", config: "server { root {mount}/; }", rule: "serve-path"},
		{name: "root at the http level", config: "root {mount}; server { location / { proxy_pass http://127.0.0.1:5000; } }", rule: "serve-path"},
		{name: "root in a regex location", config: `server { location ~ \.css$ { root {mount}; } }`, rule: "serve-path"},
		{name: "root in a named location", config: "server { location @static { root {mount}; } }", rule: "serve-path"},
		{name: "root in an if at the server level", config: "server { if ($request_method = GET) { root {mount}; } }", rule: "serve-path"},
		{name: "alias in a regex location with try_files", config: "server { location ~ ^/s/ { alias {mount}; try_files $uri =404; } }", rule: "serve-path"},
		{name: "alias in a regex location without try_files", config: "server { location ~ ^/s/ { alias {mount}; } }", rule: "serve-path"},
		{name: "alias in a regex location with a nested try_files", config: `server { location ~ \.css$ { alias {mount}; location ~ \.css$ { try_files $uri =404; } } }`, rule: "serve-path"},
		{name: "alias in a regex location with a nested prefix location", config: "server { location ~ -o { alias {mount}; location -o { try_files $uri =404; } } }", rule: "serve-path"},
		{name: "alias in a named location", config: "server { location @static { alias {mount}; } }", rule: "serve-path"},
		{name: "alias in an exact location", config: "server { location = /t { alias {mount}; try_files $uri-other/secret =404; } }", rule: "serve-path"},
		{name: "alias in a one-argument exact location", config: "server { location =/t { alias {mount}; } }", rule: "serve-path"},
		{name: "store under the document root of an alias", config: `server { location ~ \.dat$ { alias {mount}; proxy_store $document_root$uri; } }`, rule: "serve-path"},
		{name: "file test under the document root of an alias", config: "server { location ~ -o { alias {mount}; if (-f $document_root$uri) { return 403; } } }", rule: "serve-path"},
		{name: "script under the document root of an alias", config: `server { location ~ \.php$ { alias {mount}; fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name; } }`, rule: "serve-path"},
		{name: "script under the real path root of an alias", config: `server { location ~ \.php$ { alias {mount}; fastcgi_param SCRIPT_FILENAME $realpath_root$fastcgi_script_name; } }`, rule: "serve-path"},
		{name: "script name glued to the mount in a regex location", config: `server { location ~ \.php$ { fastcgi_param SCRIPT_FILENAME {mount}$fastcgi_script_name; } }`, rule: "serve-path"},
		{name: "dot before the script name in a regex location", config: `server { location ~ \.php$ { fastcgi_param SCRIPT_FILENAME {mount}/.$fastcgi_script_name; } }`, rule: "dot-segment-in-path"},

		{name: "root below the mount at the server level", config: "server { root {mount}/public; location / { proxy_pass http://127.0.0.1:5000; } }", allow: true},
		{name: "root in a prefix location", config: "server { location /static/ { root {mount}; } }", allow: true},
		{name: "root in an exact location", config: "server { location = /app.css { root {mount}; } }", allow: true},
		{name: "root in a regex location inside a prefix location", config: `server { location /static/ { location ~ \.css$ { root {mount}; } } }`, allow: true},
		{name: "alias to a file in a regex location", config: `server { location ~ ^/s/app\.css$ { alias {mount}/app.css; } }`, allow: true},
		{name: "alias with a trailing slash in a regex location with try_files", config: "server { location ~ ^/s/ { alias {mount}/; try_files $uri =404; } }", allow: true},
		{name: "alias with a trailing slash in an exact location", config: "server { location = /t { alias {mount}/; try_files $uri-other/secret =404; } }", allow: true},
		{name: "alias to a file in an exact location", config: "server { location = /app.css { alias {mount}/app.css; } }", allow: true},
		{name: "alias in a regex location inside a prefix location", config: `server { location /s/ { location ~ \.css$ { alias {mount}; try_files $uri =404; } } }`, allow: true},
		{name: "store under the document root of an alias with a trailing slash", config: `server { location ~ \.dat$ { alias {mount}/; proxy_store $document_root$uri; } }`, allow: true},
		{name: "script under the document root of an alias with a trailing slash", config: `server { location ~ \.php$ { alias {mount}/; fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name; } }`, allow: true},
		{name: "root with two trailing slashes at the server level", config: "server { root {mount}//; }", allow: true},
		{name: "root in a one-argument exact location", config: "server { location =/app.css { root {mount}; } }", allow: true},
		{name: "root in a one-argument prefix location", config: "server { location ^~/static/ { root {mount}; } }", allow: true},
		{name: "script name glued to the mount in a prefix location", config: "server { location / { fastcgi_param SCRIPT_FILENAME {mount}$fastcgi_script_name; } }", allow: true},
		{name: "script name after the mount in a regex location", config: `server { location ~ \.php$ { fastcgi_param SCRIPT_FILENAME {mount}/$fastcgi_script_name; } }`, allow: true},
	})
}

// TestLiteralDotBeforeURIMessage checks that a literal .. before a uri variable is reported as a literal segment, not
// as one its variables make
func TestLiteralDotBeforeURIMessage(t *testing.T) {
	e := newDokkuEnv(t)
	for _, config := range []string{"server { try_files /..$uri =404; }", "server { rewrite ^ /..$uri; }"} {
		report, err := e.check(t, e.app(true, false), "http", config)
		if err != nil {
			t.Fatal(err)
		}
		found := describe(report)
		if !strings.Contains(found, "may not use the . or .. segment ..") || strings.Contains(found, "empty or short") {
			t.Errorf("%s: findings = %s, want the literal segment ..", config, found)
		}
	}
}

// TestSharedSockets checks the listen parameters, addresses and server names that reach the servers of other configs
// nginx loads into the same http block: socket options apply to every server on an address and port, a server on one
// address takes every request to it, and a server that names another app's domain can take its requests
func TestSharedSockets(t *testing.T) {
	e := newDokkuEnv(t)
	sockets := presets.Sockets{
		RestrictServerNames: true,
		ServerNames:         []string{"app.example.com", "*.app.example.com", "App2.Example.com"},
		RestrictListen:      true,
		ListenAddresses:     []string{"10.0.0.1", "fd00::1"},
		TLSPorts:            []int{443, 8443},
		H2CPorts:            []int{50051},
	}
	e.run(t, e.shared(sockets), "http", []fixture{
		{name: "proxy protocol on a shared port", config: "server { listen 80 proxy_protocol; server_name app.example.com; }", rule: "listen-socket-option"},
		{name: "backlog", config: "server { listen 80 backlog=10; }", rule: "listen-socket-option"},
		{name: "reuseport", config: "server { listen [::]:80 reuseport; }", rule: "listen-socket-option"},
		{name: "bind", config: "server { listen 10.0.0.1:80 bind; }", rule: "listen-socket-option"},
		{name: "ipv6only", config: "server { listen [::]:80 ipv6only=on; }", rule: "listen-socket-option"},
		{name: "so_keepalive", config: "server { listen 80 so_keepalive=on; }", rule: "listen-socket-option"},
		{name: "deferred", config: "server { listen 80 deferred; }", rule: "listen-socket-option"},
		{name: "ssl on a plain port", config: "server { listen 80 ssl; }", rule: "listen-socket-option"},
		{name: "ssl on an address without a port", config: "server { listen 10.0.0.1 ssl; }", rule: "listen-socket-option"},
		{name: "ssl on an ipv6 address without a port", config: "server { listen [fd00::1] ssl; }", rule: "listen-socket-option"},
		{name: "http2 on a plain port", config: "server { listen 80 http2; }", rule: "listen-socket-option"},
		{name: "ssl directive", config: "server { ssl on; }", rule: "listen-socket-option"},
		{name: "ssl directive at the http level", config: "ssl on;", rule: "listen-socket-option"},
		{name: "default server", config: "server { listen 80 default_server; }", rule: "listen-socket-option"},
		{name: "old default parameter", config: "server { listen 80 default; }", rule: "listen-socket-option"},
		{name: "unlisted ipv4 address", config: "server { listen 127.0.0.1:80; }", rule: "listen-socket-option"},
		{name: "unlisted ipv6 address", config: "server { listen [::1]:80; }", rule: "listen-socket-option"},
		{name: "unlisted address without a port", config: "server { listen 127.0.0.1; }", rule: "listen-socket-option"},
		{name: "host name address", config: "server { listen localhost:80; }", rule: "listen-socket-option"},
		{name: "unix socket", config: "server { listen unix:/tmp/app.sock; }", rule: "listen-socket-option"},
		{name: "another app's domain", config: "server { listen 80; server_name victim.test; }", rule: "server-name-not-allowed"},
		{name: "another app's domain beside its own", config: "server { server_name app.example.com victim.test; }", rule: "server-name-not-allowed"},
		{name: "wildcard not listed", config: "server { server_name *.example.com; }", rule: "server-name-not-allowed"},
		{name: "name under an allowed wildcard", config: "server { server_name other.app.example.com; }", rule: "server-name-not-allowed"},
		{name: "dot wildcard of an allowed name", config: "server { server_name .app.example.com; }", rule: "server-name-not-allowed"},
		{name: "regex name", config: `server { server_name ~^app\.example\.com$; }`, rule: "server-name-not-allowed"},
		{name: "catch-all name", config: "server { server_name _; }", rule: "server-name-not-allowed"},
		{name: "empty name", config: `server { server_name ""; }`, rule: "server-name-not-allowed"},
		{name: "hostname variable", config: "server { server_name $hostname; }", rule: "server-name-not-allowed"},

		{name: "ssl on a TLS port", config: "server { listen 443 ssl; listen [::]:443 ssl; server_name app.example.com; }", allow: true},
		{name: "ssl and http2 on a listed address and TLS port", config: "server { listen 10.0.0.1:8443 ssl http2; }", allow: true},
		{name: "http2 on an h2c port", config: "server { listen 50051 http2; listen [::]:50051 http2; }", allow: true},
		{name: "quic", config: "server { listen 443 quic; listen [::]:443 quic; }", allow: true},
		{name: "ssl directive off", config: "server { ssl off; }", allow: true},
		{name: "wildcard addresses", config: "server { listen *:80; listen 80; listen [::]:80; listen 0.0.0.0:80; }", allow: true},
		{name: "listed addresses", config: "server { listen 10.0.0.1:80; listen [fd00::1]:80; listen [FD00:0::1]:443 ssl; }", allow: true},
		{name: "allowed names in another case", config: "server { server_name APP.example.com app2.example.com; }", allow: true},
		{name: "allowed wildcard", config: "server { server_name *.app.example.com; }", allow: true},
	})

	ports := presets.Sockets{RestrictListen: true, ListenAddresses: []string{"10.0.0.1"}, ListenPorts: []int{80, 443}, TLSPorts: []int{443}, AllowDefaultServer: true}
	e.run(t, e.shared(ports), "http", []fixture{
		{name: "port outside the list", config: "server { listen 8080; }", rule: "listen-socket-option"},
		{name: "ipv6 wildcard on a port outside the list", config: "server { listen [::]:8080; }", rule: "listen-socket-option"},
		{name: "listed address on a port outside the list", config: "server { listen 10.0.0.1:8080; }", rule: "listen-socket-option"},
		{name: "listed ports", config: "server { listen 80; listen [::]:443 ssl; listen 10.0.0.1:443 ssl; }", allow: true},
		{name: "default server when allowed", config: "server { listen 80 default_server; }", allow: true},
	})
}

// TestSharedSocketsUnrestricted checks what stays refused when the caller does not restrict names and listens, and
// that restricting names to an empty list allows none
func TestSharedSocketsUnrestricted(t *testing.T) {
	e := newDokkuEnv(t)
	e.run(t, e.shared(presets.Sockets{}), "http", []fixture{
		{name: "ssl on any port", config: "server { listen 80 ssl; listen 8080 http2; }", allow: true},
		{name: "any address", config: "server { listen 127.0.0.1:80; }", allow: true},
		{name: "any server name", config: "server { server_name victim.test _ ~x; }", allow: true},
		{name: "proxy protocol", config: "server { listen 80 proxy_protocol; }", rule: "listen-socket-option"},
		{name: "default server", config: "server { listen 80 default_server; }", rule: "listen-socket-option"},
		{name: "unix socket", config: "server { listen unix:/tmp/app.sock; }", rule: "listen-socket-option"},
		{name: "host name address", config: "server { listen localhost:80; }", rule: "listen-socket-option"},
		{name: "ssl directive", config: "server { ssl on; }", rule: "listen-socket-option"},
	})
	e.run(t, e.shared(presets.Sockets{RestrictServerNames: true}), "http", []fixture{
		{name: "a server name without domains", config: "server { server_name victim.test; }", rule: "server-name-not-allowed"},
		{name: "no server name without domains", config: "server { listen 80; }", allow: true},
	})
	e.run(t, include(false, false), "server", []fixture{
		{name: "proxy protocol in an include", config: "listen 80 proxy_protocol;", rule: "listen-socket-option"},
	})
	restricted := presets.DokkuOpenRestyInclude{Sockets: presets.Sockets{RestrictServerNames: true, ServerNames: []string{"app.example.com"}, RestrictListen: true, TLSPorts: []int{443}}}
	e.run(t, restricted.Policy(), "server", []fixture{
		{name: "another app's domain in an include", config: "server_name victim.test;", rule: "server-name-not-allowed"},
		{name: "ssl on a plain port in an include", config: "listen 80 ssl;", rule: "listen-socket-option"},
		{name: "an address in an include", config: "listen 127.0.0.1:80;", rule: "listen-socket-option"},
		{name: "own domain and TLS port in an include", config: "server_name app.example.com; listen 443 ssl;", allow: true},
	})
}
