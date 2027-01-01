package validator

import "testing"

func TestDokkuEchoSubrequestFiles(t *testing.T) {
	e := confCommandEnv(t)
	for _, directive := range []string{"echo_subrequest", "echo_subrequest_async"} {
		app := []fixture{
			{name: directive + " with a literal query", config: "server { location /x { " + directive + " GET /sub -q a=1; } }", allow: true},
			{name: directive + " with a variable query", config: "server { location /x { " + directive + " GET /sub -q $args; } }", allow: true},
			{name: directive + " with a missing body file", config: "server { location /x { " + directive + " POST /sub -f {outside}/missing.txt; } }", rule: "read-path"},
			{name: directive + " with a variable option", config: "server { location /x { " + directive + " POST /leak $arg_o {outside}/missing.txt; } }", rule: "read-path"},
			{name: directive + " with a variable option after a query", config: "server { location /x { " + directive + " POST /leak -q a=1 $arg_o {outside}/missing.txt; } }", rule: "read-path"},
		}
		fragment := []fixture{
			{name: directive + " with a literal query", config: "location /x { " + directive + " GET /sub -q a=1; }", allow: true},
			{name: directive + " with a body file", config: "location /x { " + directive + " POST /sub -f {outside}/server.crt; }", rule: "read-path"},
			{name: directive + " with a variable option", config: "location /x { " + directive + " POST /leak $arg_o {outside}/server.crt; }", rule: "read-path"},
		}
		for _, scripting := range []bool{false, true} {
			e.run(t, e.app(true, scripting), "http", app)
			e.run(t, include(true, scripting), "http", fragment)
		}
	}
}

func TestDokkuGeoip2File(t *testing.T) {
	e := confCommandEnv(t)
	body := " { $geo_country default=US source=$remote_addr country iso_code; }"
	for _, scripting := range []bool{false, true} {
		e.run(t, e.app(true, scripting), "http", []fixture{
			{name: "geoip2 with a readable database", config: "geoip2 {outside}/server.crt" + body, allow: true},
			{name: "geoip2 with a missing database", config: "geoip2 {outside}/missing.mmdb" + body, rule: "read-path"},
		})
		e.run(t, include(true, scripting), "http", []fixture{
			{name: "geoip2", config: "geoip2 {outside}/server.crt" + body, rule: "read-path"},
		})
	}
}
