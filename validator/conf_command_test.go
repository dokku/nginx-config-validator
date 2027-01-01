package validator

import "testing"

// confCommandEnv returns a dokku environment with a readable certificate and preload object outside the allowed
// directories
func confCommandEnv(t *testing.T) dokkuEnv {
	t.Helper()
	e := newDokkuEnv(t)
	e.write(t, "{outside}/server.crt", "crt")
	e.write(t, "{outside}/data.json", "{}")
	return e
}

func TestDokkuAppConfCommandsAndNjsDirectives(t *testing.T) {
	e := confCommandEnv(t)
	njs := []fixture{
		{name: "njs engine", config: "server { js_engine qjs; }"},
		{name: "njs variable", config: "server { js_var $x 1; }"},
		{name: "njs fetch ciphers", config: "server { js_fetch_ciphers HIGH; }"},
		{name: "njs fetch proxy", config: "server { js_fetch_proxy http://127.0.0.1:3128; }"},
		{name: "njs fetch trusted certificate", config: "server { js_fetch_trusted_certificate {outside}/server.crt; }"},
		{name: "njs preload object", config: "server { js_preload_object data from {outside}/data.json; }"},
		{name: "njs shared dict zone", config: "js_shared_dict_zone zone=a:1m;"},
		{name: "njs fetch conf command", config: "server { js_fetch_conf_command Options PrioritizeChaCha; }"},
		{name: "njs fetch conf command with a file", config: "server { js_fetch_conf_command Certificate {outside}/server.crt; }"},
	}

	off := []fixture{
		{name: "lua ssl conf command", config: "server { lua_ssl_conf_command Options PrioritizeChaCha; }", allow: true},
		{name: "lua ssl conf command with a readable file", config: "server { lua_ssl_conf_command Certificate {outside}/server.crt; }", allow: true},
		{name: "lua ssl conf command with a missing file", config: "server { lua_ssl_conf_command Certificate {outside}/missing.pem; }", rule: "read-path"},
	}
	for _, f := range njs {
		f.rule = "scripting-directive"
		off = append(off, f)
	}
	e.run(t, e.app(true, false), "http", off)

	on := []fixture{
		{name: "lua ssl conf command with a missing file", config: "server { lua_ssl_conf_command Certificate {outside}/missing.pem; }", rule: "read-path"},
		{name: "njs fetch conf command with a missing file", config: "server { js_fetch_conf_command Certificate {outside}/missing.pem; }", rule: "read-path"},
		{name: "njs fetch conf command with a missing ca file", config: "server { js_fetch_conf_command ChainCAFile {outside}/missing.pem; }", rule: "read-path"},
		{name: "njs preload object from a missing file", config: "server { js_preload_object data from {outside}/missing.json; }", rule: "read-path"},
	}
	for _, f := range njs {
		f.allow = true
		on = append(on, f)
	}
	e.run(t, e.app(true, true), "http", on)
}

func TestDokkuOpenRestyIncludeConfCommandsAndNjsDirectives(t *testing.T) {
	e := confCommandEnv(t)
	for _, scripting := range []bool{false, true} {
		fixtures := []fixture{
			{name: "lua ssl conf command", config: "lua_ssl_conf_command Options PrioritizeChaCha;", allow: true},
			{name: "lua ssl conf command with a file", config: "lua_ssl_conf_command Certificate {outside}/server.crt;", rule: "read-path"},
			{name: "lua ssl conf command with a key", config: "lua_ssl_conf_command PrivateKey {outside}/server.crt;", rule: "read-path"},
			{name: "njs fetch conf command with a file", config: "js_fetch_conf_command Certificate {outside}/server.crt;", rule: "read-path"},
			{name: "njs fetch trusted certificate", config: "js_fetch_trusted_certificate {outside}/server.crt;", rule: "read-path"},
			{name: "njs preload object", config: "js_preload_object data from {outside}/data.json;", rule: "read-path"},
		}
		if !scripting {
			fixtures = append(fixtures,
				fixture{name: "njs fetch conf command", config: "js_fetch_conf_command Options PrioritizeChaCha;", rule: "scripting-directive"},
				fixture{name: "njs variable", config: "js_var $x 1;", rule: "scripting-directive"},
				fixture{name: "njs fetch ciphers", config: "js_fetch_ciphers HIGH;", rule: "scripting-directive"},
				fixture{name: "njs fetch proxy", config: "js_fetch_proxy http://127.0.0.1:3128;", rule: "scripting-directive"},
				fixture{name: "njs engine", config: "js_engine qjs;", rule: "scripting-directive"},
			)
		} else {
			fixtures = append(fixtures,
				fixture{name: "njs fetch conf command", config: "js_fetch_conf_command Options PrioritizeChaCha;", allow: true},
				fixture{name: "njs variable", config: "js_var $x 1;", allow: true},
				fixture{name: "njs fetch ciphers", config: "js_fetch_ciphers HIGH;", allow: true},
				fixture{name: "njs engine", config: "js_engine qjs;", allow: true},
			)
		}
		e.run(t, include(true, scripting), "server", fixtures)
	}
}

// njsTuning are njs directives the tables take from njs's generic slot handlers, with values they accept
var njsTuning = []string{
	"js_fetch_timeout 60s;", "js_fetch_verify on;", "js_fetch_verify_depth 1;", "js_fetch_protocols TLSv1.2;",
	"js_fetch_buffer_size 16k;", "js_fetch_max_response_buffer_size 1m;", "js_fetch_keepalive 0;",
	"js_fetch_keepalive_requests 100;", "js_fetch_keepalive_time 1h;", "js_fetch_keepalive_timeout 60s;",
	"js_context_reuse 128;", "js_context_reuse_max_size 4m;",
}

func TestDokkuNjsTuningNeedsScripting(t *testing.T) {
	e := confCommandEnv(t)
	for _, scripting := range []bool{false, true} {
		app := []fixture{}
		fragment := []fixture{}
		for _, directive := range njsTuning {
			f := fixture{name: directive, allow: scripting}
			if !scripting {
				f.rule = "scripting-directive"
			}
			f.config = "server { " + directive + " }"
			app = append(app, f)
			f.config = directive
			fragment = append(fragment, f)
		}
		e.run(t, e.app(true, scripting), "http", app)
		e.run(t, include(true, scripting), "server", fragment)
	}
}

func TestDokkuConfCommandNamesIgnoreCase(t *testing.T) {
	e := confCommandEnv(t)
	for _, directive := range []string{"ssl_conf_command", "lua_ssl_conf_command", "js_fetch_conf_command"} {
		e.run(t, e.app(true, true), "http", []fixture{
			{name: directive + " Options", config: "server { " + directive + " Options PrioritizeChaCha; }", allow: true},
			{name: directive + " options", config: "server { " + directive + " options PrioritizeChaCha; }", allow: true},
			{name: directive + " OPTIONS", config: "server { " + directive + " OPTIONS PrioritizeChaCha; }", allow: true},
			{name: directive + " Certificate", config: "server { " + directive + " Certificate {outside}/missing.pem; }", rule: "read-path"},
			{name: directive + " certificate", config: "server { " + directive + " certificate {outside}/missing.pem; }", rule: "read-path"},
		})
	}
}
