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
		{name: "njs engine", config: "js_engine qjs;"},
		{name: "njs variable", config: "js_var $x 1;"},
		{name: "njs fetch ciphers", config: "server { js_fetch_ciphers HIGH; }"},
		{name: "njs fetch proxy", config: "server { js_fetch_proxy http://127.0.0.1:3128; }"},
		{name: "njs fetch trusted certificate", config: "server { js_fetch_trusted_certificate {outside}/server.crt; }"},
		{name: "njs preload object", config: "js_preload_object data from {outside}/data.json;"},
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
		{name: "njs preload object from a missing file", config: "js_preload_object data from {outside}/missing.json;", rule: "read-path"},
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
		e.run(t, include(true, scripting), "http", fixtures)
	}
}
