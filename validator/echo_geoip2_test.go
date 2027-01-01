package validator

import (
	"strings"
	"testing"
)

// echoFixtures returns echo_subrequest fixtures for a directive; file names the file the policy refuses to let it read,
// and wrap puts a statement where the preset expects it
func echoFixtures(directive string, file string, wrap func(string) string) []fixture {
	refused := []string{
		"POST /sub -f " + file,
		"POST /leak $arg_o " + file,
		"POST /leak -q a=1 $arg_o " + file,
		"-- /x -b $arg_o " + file,
		"-z /x -b $arg_o " + file,
		"-a -b -c GET /x $arg_o " + file,
		"-a -- GET /x -f " + file,
		"$arg_m /x -f " + file,
		"$args $args $args " + file,
		"GET /x -b $a $b " + file,
		"GET /x -q a=1 -f " + file,
	}
	allowed := []string{
		"GET /sub -q a=1",
		"GET /sub -q $args",
		"GET /sub -b $arg_b",
		"GET /sub $arg_o",
		"-- GET /sub -q a=1",
	}
	fixtures := []fixture{}
	for _, args := range refused {
		fixtures = append(fixtures, fixture{name: directive + " " + args, config: wrap(directive + " " + args + ";"), rule: "read-path"})
	}
	for _, args := range allowed {
		fixtures = append(fixtures, fixture{name: directive + " " + args, config: wrap(directive + " " + args + ";"), allow: true})
	}
	return fixtures
}

func TestDokkuEchoSubrequestFiles(t *testing.T) {
	e := confCommandEnv(t)
	inServer := func(s string) string { return "server { location /x { " + s + " } }" }
	inLocation := func(s string) string { return "location /x { " + s + " }" }
	for _, directive := range []string{"echo_subrequest", "echo_subrequest_async"} {
		for _, scripting := range []bool{false, true} {
			e.run(t, e.app(true, scripting), "http", echoFixtures(directive, "{outside}/missing.txt", inServer))
			e.run(t, include(true, scripting), "http", echoFixtures(directive, "{outside}/server.crt", inLocation))
		}
	}
}

func TestDokkuEchoUriAfterOptions(t *testing.T) {
	e := confCommandEnv(t)
	fixtures := []fixture{}
	for _, directive := range []string{"echo_location", "echo_location_async", "echo_exec", "echo_subrequest GET", "echo_subrequest_async GET"} {
		for _, options := range []string{"", "-- ", "-z ", "-a -b ", "-a -- "} {
			config := "location /x { " + directive + " " + options + "/../../etc/passwd; }"
			if strings.HasPrefix(directive, "echo_subrequest") {
				config = "location /x { " + strings.Replace(directive, " GET", " "+options+"GET", 1) + " /../../etc/passwd; }"
			}
			fixtures = append(fixtures, fixture{name: directive + " " + options + "with dots", config: config, rule: "dot-segment-in-path"})
		}
	}
	fixtures = append(fixtures,
		fixture{name: "echo_location after options", config: "location /x { echo_location -- /sub a=1; }", allow: true},
		fixture{name: "echo_exec to a named location after options", config: "location /x { echo_exec -z @named; }", allow: true},
	)
	for _, scripting := range []bool{false, true} {
		e.run(t, include(true, scripting), "http", fixtures)
	}
}

func TestDokkuGeoip2File(t *testing.T) {
	e := confCommandEnv(t)
	body := " { auto_reload 5m; $geo_country default=US source=$remote_addr country iso_code; }"
	for _, scripting := range []bool{false, true} {
		e.run(t, e.app(true, scripting), "http", []fixture{
			{name: "geoip2 with a readable database", config: "geoip2 {outside}/server.crt" + body, allow: true},
			{name: "geoip2 with a missing database", config: "geoip2 {outside}/missing.mmdb" + body, rule: "read-path"},
			{name: "geoip2 with a directive", config: "geoip2 {outside}/server.crt { access_log /etc/cron.d/x; }", rule: "log-path"},
			{name: "geoip2 with a block", config: "geoip2 {outside}/server.crt { $x { access_log /etc/cron.d/x; } }", rule: "log-path"},
		})
		e.run(t, include(true, scripting), "http", []fixture{
			{name: "geoip2", config: "geoip2 {outside}/server.crt" + body, rule: "read-path"},
		})
	}
}
