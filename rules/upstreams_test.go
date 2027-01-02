package rules_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/directives"
	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/rules"
)

// upstreams returns a setup that gives the policy an upstreams section
func upstreams(u policy.Upstreams) func(p *policy.Policy) {
	return func(p *policy.Policy) {
		p.Upstreams = &u
	}
}

func TestUpstreamDestinationAddresses(t *testing.T) {
	location := func(directive string) string {
		return "server {\n  location / {\n    " + directive + "\n  }\n}\n"
	}
	none := upstreams(policy.Upstreams{})
	runRule(t, "upstream-destination", []ruleCase{
		{name: "no upstreams section", config: location("proxy_pass http://127.0.0.1:5000;")},
		{name: "loopback", config: location("proxy_pass http://127.0.0.1:5000;"), setup: none, want: []want{{refuse, 3}}, message: "proxy_pass http://127.0.0.1:5000 connects to 127.0.0.1, a loopback address; add a CIDR holding it to upstreams.allow"},
		{name: "private", config: location("proxy_pass http://10.1.2.3;"), setup: none, want: []want{{refuse, 3}}, message: "a private address"},
		{name: "private 172", config: location("proxy_pass http://172.31.0.1;"), setup: none, want: []want{{refuse, 3}}},
		{name: "outside 172.16/12", config: location("proxy_pass http://172.32.0.1;"), setup: none},
		{name: "private 192.168", config: location("proxy_pass http://192.168.1.1:80/x;"), setup: none, want: []want{{refuse, 3}}},
		{name: "metadata", config: location("proxy_pass http://169.254.169.254/latest/;"), setup: none, want: []want{{refuse, 3}}, message: "metadata"},
		{name: "carrier-grade NAT", config: location("proxy_pass http://100.64.0.1;"), setup: none, want: []want{{refuse, 3}}},
		{name: "this network", config: location("proxy_pass http://0:80;"), setup: none, want: []want{{refuse, 3}}, message: "nginx reads 0 as 0.0.0.0"},
		{name: "public", config: location("proxy_pass https://203.0.113.5;"), setup: none},
		{name: "short form", config: location("proxy_pass http://127.1;"), setup: none, want: []want{{refuse, 3}}, message: "nginx reads 127.1 as 127.0.0.1"},
		{name: "decimal form", config: location("proxy_pass http://2130706433;"), setup: none, want: []want{{refuse, 3}}},
		{name: "hex form", config: location("proxy_pass http://0x7f.0.0.1;"), setup: none, want: []want{{refuse, 3}}},
		{name: "whole hex", config: location("proxy_pass http://0x0a000001;"), setup: none, want: []want{{refuse, 3}}, message: "as 10.0.0.1"},
		{name: "octal above 255 as decimal", config: location("proxy_pass http://0300.0250.0.1;"), setup: none, want: []want{{refuse, 3}}, message: "as 192.168.0.1"},
		{name: "leading zeros stay decimal", config: location("proxy_pass http://0177.0.0.1;"), setup: none},
		{name: "empty part", config: location("proxy_pass http://127.0..1;"), setup: none, want: []want{{refuse, 3}}},
		{name: "ipv6 loopback", config: location("proxy_pass http://[::1]:8080;"), setup: none, want: []want{{refuse, 3}}},
		{name: "ipv6 unspecified", config: location("proxy_pass http://[::]:8080;"), setup: none, want: []want{{refuse, 3}}},
		{name: "ipv6 unique local", config: location("grpc_pass grpc://[fd00::1]:50051;"), setup: none, want: []want{{refuse, 3}}},
		{name: "ipv6 link-local", config: location("proxy_pass http://[fe80::1];"), setup: none, want: []want{{refuse, 3}}},
		{name: "ipv4-mapped loopback", config: location("proxy_pass http://[::ffff:127.0.0.1];"), setup: none, want: []want{{refuse, 3}}, message: "as 127.0.0.1"},
		{name: "ipv4-mapped hex", config: location("proxy_pass http://[::ffff:a00:1];"), setup: none, want: []want{{refuse, 3}}, message: "as 10.0.0.1"},
		{name: "ipv4-mapped unspecified", config: location("proxy_pass http://[::ffff:0.0.0.0];"), setup: none, want: []want{{refuse, 3}}},
		{name: "ipv6 with a zone", config: location("proxy_pass http://[fe80::1%eth0];"), setup: none, want: []want{{refuse, 3}}},
		{name: "public ipv6", config: location("proxy_pass http://[2001:db8::1];"), setup: none},
		{name: "allowed by CIDR", config: location("proxy_pass http://172.17.0.5:5000;"), setup: upstreams(policy.Upstreams{Allow: []string{"172.17.0.0/16"}})},
		{name: "mapped allowed by an IPv4 CIDR", config: location("proxy_pass http://[::ffff:172.17.0.5];"), setup: upstreams(policy.Upstreams{Allow: []string{"172.17.0.0/16"}})},
		{name: "allowed by a mapped CIDR", config: location("proxy_pass http://172.17.0.5;"), setup: upstreams(policy.Upstreams{Allow: []string{"::ffff:172.17.0.0/112"}})},
		{name: "outside the CIDR", config: location("proxy_pass http://172.18.0.5;"), setup: upstreams(policy.Upstreams{Allow: []string{"172.17.0.0/16"}}), want: []want{{refuse, 3}}},
		{name: "fastcgi", config: location("fastcgi_pass 127.0.0.1:9000;"), setup: none, want: []want{{refuse, 3}}},
		{name: "uwsgi", config: location("uwsgi_pass suwsgi://10.0.0.1:3031;"), setup: none, want: []want{{refuse, 3}}},
		{name: "scgi", config: location("scgi_pass 10.0.0.1:4000;"), setup: none, want: []want{{refuse, 3}}},
		{name: "memcached", config: location("memcached_pass 127.0.0.1:11211;"), setup: none, want: []want{{refuse, 3}}},
		{name: "unix socket", config: location("proxy_pass http://unix:/run/app.sock;"), setup: none},
		{name: "warn", config: location("proxy_pass http://127.0.0.1;"), setup: func(p *policy.Policy) {
			p.Upstreams = &policy.Upstreams{}
			p.Rules["upstream-destination"] = policy.RuleConfig{Action: policy.ActionWarn}
		}, want: []want{{warn, 3}}},
	})
}

func TestUpstreamDestinationHostNames(t *testing.T) {
	location := func(directive string) string {
		return "server {\n  location / {\n    " + directive + "\n  }\n}\n"
	}
	none := upstreams(policy.Upstreams{})
	runRule(t, "upstream-destination", []ruleCase{
		{name: "not listed", config: location("proxy_pass http://api.example.com;"), setup: none, want: []want{{refuse, 3}}, message: "connects to the host name api.example.com, which is not in upstreams.hostname_list; add it there"},
		{name: "listed", config: location("proxy_pass http://api.example.com:8080/v1;"), setup: upstreams(policy.Upstreams{HostnameList: []string{"API.example.com."}})},
		{name: "listed mode", config: location("proxy_pass http://api.example.com;"), setup: upstreams(policy.Upstreams{Hostnames: "list", HostnameList: []string{"api.example.com"}})},
		{name: "allow", config: location("proxy_pass http://api.example.com;"), setup: upstreams(policy.Upstreams{Hostnames: "allow"})},
		{name: "deny", config: location("proxy_pass http://api.example.com;"), setup: upstreams(policy.Upstreams{Hostnames: "deny", HostnameList: []string{"api.example.com"}}), want: []want{{refuse, 3}}, message: "upstreams.hostnames is deny"},
		{name: "localhost", config: location("proxy_pass http://localhost:8080;"), setup: upstreams(policy.Upstreams{Hostnames: "allow"}), want: []want{{refuse, 3}}, message: "names this machine"},
		{name: "localhost listed", config: location("proxy_pass http://LOCALHOST.;"), setup: upstreams(policy.Upstreams{HostnameList: []string{"localhost"}}), want: []want{{refuse, 3}}},
		{name: "localhost subdomain", config: location("proxy_pass http://app.localhost;"), setup: upstreams(policy.Upstreams{Hostnames: "allow"}), want: []want{{refuse, 3}}},
		{name: "name ending in localhost", config: location("proxy_pass http://mylocalhost;"), setup: upstreams(policy.Upstreams{Hostnames: "allow"})},
		{name: "trailing dot is a name", config: location("proxy_pass http://127.0.0.1.;"), setup: none, want: []want{{refuse, 3}}, message: "host name 127.0.0.1."},
		{name: "upstream defined elsewhere", config: location("proxy_pass http://otherapp-5000;"), setup: none, want: []want{{refuse, 3}}, message: "otherapp-5000"},
		{name: "upstream defined here", config: "upstream app-5000 {\n  server 203.0.113.5:5000;\n}\n" + location("proxy_pass http://App-5000/x;"), setup: none},
		{name: "upstream defined after", config: location("proxy_pass http://app-5000;") + "upstream app-5000 {\n  server 203.0.113.5:5000;\n}\n", setup: none},
		{name: "upstream defined in an include", config: "include {dir}/upstreams.conf;\n" + location("proxy_pass http://app-5000;"), files: map[string]string{"upstreams.conf": "upstream app-5000 {\n  server 203.0.113.5:5000;\n}\n"}, setup: none},
		{name: "upstream servers are checked", config: "upstream app-5000 {\n  server 10.0.0.2:5000 weight=2 max_fails=3;\n  server 203.0.113.5:5000 backup;\n}\n" + location("proxy_pass http://app-5000;"), setup: none, want: []want{{refuse, 2}}, message: "server 10.0.0.2:5000 connects to 10.0.0.2"},
		{name: "upstream server host name", config: "upstream app-5000 {\n  server backend.internal resolve;\n}\n", setup: none, want: []want{{refuse, 2}}},
		{name: "upstream name with a port is a host name", config: "upstream app-5000 {\n  server 203.0.113.5:5000;\n}\n" + location("proxy_pass http://app-5000:80;"), setup: none, want: []want{{refuse, 6}}},
		{name: "numeric upstream name", config: "upstream 10.0.0.1 {\n  server 203.0.113.5:5000;\n}\n" + location("proxy_pass http://10.0.0.1;"), setup: none},
		{name: "numeric upstream name with a port", config: "upstream 10.0.0.1 {\n  server 203.0.113.5:5000;\n}\n" + location("proxy_pass http://10.0.0.1:80;"), setup: none, want: []want{{refuse, 6}}},
		{name: "server block is not an upstream server", config: "server {\n  listen 80;\n}\n", setup: none},
		{name: "responder", config: "server {\n  ssl_stapling_responder http://ocsp.internal/;\n  ssl_ocsp_responder http://10.0.0.9;\n}\n", setup: none, want: []want{{refuse, 2}, {refuse, 3}}},
		{name: "responder does not name an upstream", config: "upstream ocsp {\n  server 203.0.113.5;\n}\nserver {\n  ssl_ocsp_responder http://ocsp;\n}\n", setup: none, want: []want{{refuse, 5}}},
		{name: "js_fetch_proxy userinfo", config: "server {\n  js_fetch_proxy http://user:pass@10.0.0.1:3128;\n}\n", setup: none, want: []want{{refuse, 2}}},
		{name: "auth_http", config: "mail {\n  auth_http http://127.0.0.1:9000/auth;\n}\n", context: "main", setup: none, want: []want{{refuse, 2}}},
	})
}

func TestUpstreamDestinationStream(t *testing.T) {
	none := upstreams(policy.Upstreams{})
	runRule(t, "upstream-destination", []ruleCase{
		{name: "stream proxy_pass", config: "server {\n  listen 12345;\n  proxy_pass 10.0.0.1:5432;\n}\n", context: "stream", setup: none, want: []want{{refuse, 3}}},
		{name: "stream upstream", config: "upstream db {\n  server 10.0.0.1:5432;\n}\nserver {\n  listen 12345;\n  proxy_pass db;\n}\n", context: "stream", setup: none, want: []want{{refuse, 2}}},
		{name: "stream upstream block is not an http upstream", config: "stream {\n  upstream db {\n    server 203.0.113.5:5432;\n  }\n}\nhttp {\n  server {\n    location / {\n      proxy_pass http://db;\n    }\n  }\n}\n", context: "main", setup: none, want: []want{{refuse, 9}}},
		{name: "http upstream in main", config: "http {\n  upstream db {\n    server 203.0.113.5:5432;\n  }\n  server {\n    location / {\n      proxy_pass http://db;\n    }\n  }\n}\n", context: "main", setup: none},
	})
}

func TestUpstreamDestinationVariables(t *testing.T) {
	location := func(directive string) string {
		return "server {\n  location / {\n    " + directive + "\n  }\n}\n"
	}
	none := upstreams(policy.Upstreams{Hostnames: "allow"})
	runRule(t, "upstream-destination", []ruleCase{
		{name: "host variable", config: location("proxy_pass http://$host;"), setup: none, want: []want{{refuse, 3}}, message: "takes its host from the $host variable"},
		{name: "whole target", config: location("proxy_pass $target;"), setup: none, want: []want{{refuse, 3}}},
		{name: "glued to the host", config: location("proxy_pass http://app$suffix;"), setup: none, want: []want{{refuse, 3}}},
		{name: "variable in the port", config: location("proxy_pass http://203.0.113.5:$port;"), setup: none},
		{name: "variable in the path", config: location("proxy_pass http://203.0.113.5/$arg_x;"), setup: none},
		{name: "variable port keeps the host checked", config: location("proxy_pass http://10.0.0.1:$port;"), setup: none, want: []want{{refuse, 3}}},
		{name: "internal location", config: "location /x {\n  internal;\n  proxy_pass http://$arg_h;\n}\n", setup: none, want: []want{{refuse, 3}}},
		{name: "tunnel_pass without a target", config: location("tunnel_pass;"), setup: none, want: []want{{refuse, 3}}, message: "$host:$request_port"},
		{name: "tunnel_pass with a target", config: location("tunnel_pass 203.0.113.5:443;"), setup: none},
	})
}

func TestUpstreamDestinationUriVariables(t *testing.T) {
	location := func(directive string) string {
		return "server {\n  location / {\n    " + directive + "\n  }\n}\n"
	}
	local := "upstream backend {\n  server 203.0.113.5;\n}\n"
	for _, mode := range []string{"list", "allow"} {
		setup := upstreams(policy.Upstreams{Hostnames: mode})
		runRule(t, "upstream-destination", []ruleCase{
			{name: mode + " address then request_uri", config: location("proxy_pass http://127.0.0.1$request_uri;"), setup: setup, want: []want{{refuse, 3}}, message: "has the $request_uri variable directly after the host 127.0.0.1, so its value can continue the host and where nginx connects is only known at run time; put a literal / after the host"},
			{name: mode + " rewritten uri continues the host", config: "server {\n  location / {\n    rewrite ^ 4.169.254 break;\n    proxy_pass http://169.25$uri;\n  }\n}\n", setup: setup, want: []want{{refuse, 4}}},
			{name: mode + " mapped args continue the host", config: "map $host $args {\n  default \"4.169.254\";\n}\nserver {\n  location / {\n    proxy_pass http://169.25$is_args$args;\n  }\n}\n", setup: setup, want: []want{{refuse, 6}}, message: "has the $is_args variable directly after the host"},
			{name: mode + " localhost then args", config: location("proxy_pass http://localhost$is_args$args;"), setup: setup, want: []want{{refuse, 3}}},
			{name: mode + " is_args then more", config: location("proxy_pass http://203.0.113.5$is_args$uri;"), setup: setup, want: []want{{refuse, 3}}, message: "$is_args"},
			{name: mode + " local upstream then request_uri", config: local + location("proxy_pass http://backend$request_uri;"), setup: setup, want: []want{{refuse, 6}}},
			{name: mode + " local upstream then args", config: local + location("proxy_pass http://backend$is_args$args;"), setup: setup, want: []want{{refuse, 6}}},
			{name: mode + " local upstream, slash, then args", config: local + location("proxy_pass http://backend/$is_args$args;"), setup: setup},
			{name: mode + " bracketed then args", config: location("proxy_pass http://[2001:db8::1]$is_args$args;"), setup: setup, want: []want{{refuse, 3}}},
			{name: mode + " public address then a path", config: location("proxy_pass https://203.0.113.5/api$request_uri;"), setup: setup},
		})
	}
}

func TestUpstreamDestinationSchemes(t *testing.T) {
	location := func(directive string) string {
		return "server {\n  location / {\n    " + directive + "\n  }\n}\n"
	}
	allow := upstreams(policy.Upstreams{Hostnames: "allow"})
	runRule(t, "upstream-destination", []ruleCase{
		{name: "variable scheme", config: location("proxy_pass $http_x://203.0.113.5;"), setup: allow, want: []want{{refuse, 3}}, message: "$http_x"},
		{name: "variable inside the scheme", config: location("proxy_pass http$x://203.0.113.5;"), setup: allow, want: []want{{refuse, 3}}},
		{name: "variable scheme with unix sockets allowed", config: location("proxy_pass $http_x://203.0.113.5;"), setup: func(p *policy.Policy) {
			p.Upstreams = &policy.Upstreams{Hostnames: "allow"}
			p.Allow.UnixSockets = true
		}, want: []want{{refuse, 3}}},
		{name: ":// in the uri", config: "mail {\n  auth_http 127.0.0.1:9000/auth?u=http://203.0.113.5;\n}\n", context: "main", setup: allow, want: []want{{refuse, 2}}, message: "connects to 127.0.0.1"},
		{name: "scheme and colon without slashes", config: location("proxy_pass http:$t;"), setup: allow, want: []want{{refuse, 3}}, message: "takes its scheme from the $t variable"},
		{name: "scheme and one slash", config: location("proxy_pass http:/$http_x_t;"), setup: allow, want: []want{{refuse, 3}}},
		{name: "schemeless port variable", config: location("fastcgi_pass 203.0.113.5:$fpm_port;"), setup: allow, want: []want{{refuse, 3}}, message: "has the $fpm_port variable in its port after the host 203.0.113.5, and without a literal scheme:// nginx parses the whole filled-in value at run time, so the port, and where nginx connects, is only known then; write the port out"},
		{name: "port variable after a host name", config: location("fastcgi_pass php-fpm:$p;"), setup: allow, want: []want{{refuse, 3}}, message: "has the $p variable in its port after the host php-fpm"},
		{name: "port variable after a dotted host name", config: location("fastcgi_pass app.internal:$p;"), setup: allow, want: []want{{refuse, 3}}, message: "has the $p variable in its port after the host app.internal"},
		{name: "port variable in an upstream server", config: "upstream u {\n  server backend:$p;\n}\n", setup: allow, want: []want{{refuse, 2}}, message: "has the $p variable in its port after the host backend"},
		{name: "scheme variable in proxy_pass", config: location("proxy_pass http:$t;"), setup: allow, want: []want{{refuse, 3}}, message: "takes its scheme from the $t variable"},
		{name: "schemeless host variable", config: location("fastcgi_pass $fpm_host:9000;"), setup: allow, want: []want{{refuse, 3}}, message: "takes its host from the $fpm_host variable"},
		{name: "schemeless variable after a host", config: location("fastcgi_pass 203.0.113$fpm;"), setup: allow, want: []want{{refuse, 3}}, message: "can supply the scheme or the host"},
		{name: "port variable after a scheme", config: location("proxy_pass http://203.0.113.5:$port;"), setup: allow},
		{name: "js_fetch_proxy variable after userinfo", config: "server {\n  js_fetch_proxy http://u:p@$http_x;\n}\n", setup: allow, want: []want{{refuse, 2}}, message: "$http_x"},
	})
}

func TestUpstreamDestinationASCIINames(t *testing.T) {
	location := func(directive string) string {
		return "server {\n  location / {\n    " + directive + "\n  }\n}\n"
	}
	none := upstreams(policy.Upstreams{})
	runRule(t, "upstream-destination", []ruleCase{
		{name: "dotted capital I", config: "upstream metadata.google.\u0130nternal {\n  server 203.0.113.5;\n}\n" + location("proxy_pass http://metadata.google.internal;"), setup: none, want: []want{{refuse, 1}, {refuse, 6}}, message: "outside ASCII"},
		{name: "kelvin sign", config: "upstream \u212aube {\n  server 203.0.113.5;\n}\n" + location("proxy_pass http://kube;"), setup: none, want: []want{{refuse, 1}, {refuse, 6}}},
		{name: "ascii case folds", config: "upstream KUBE {\n  server 203.0.113.5;\n}\n" + location("proxy_pass http://kube;"), setup: none},
		{name: "non-ascii host", config: location("proxy_pass http://\u212aube;"), setup: upstreams(policy.Upstreams{Hostnames: "allow"}), want: []want{{refuse, 3}}},
		{name: "upper case localhost", config: location("proxy_pass http://LOCALHOST;"), setup: upstreams(policy.Upstreams{Hostnames: "allow"}), want: []want{{refuse, 3}}, message: "names this machine"},
		{name: "hostname_list folds ASCII only", config: location("proxy_pass http://kube;"), setup: upstreams(policy.Upstreams{HostnameList: []string{"\u212aUBE"}}), want: []want{{refuse, 3}}},
	})
}

func TestUpstreamDestinationOCSP(t *testing.T) {
	none := upstreams(policy.Upstreams{})
	runRule(t, "upstream-destination", []ruleCase{
		{name: "stapling without a responder", config: "server {\n  ssl_stapling on;\n}\n", setup: none, want: []want{{refuse, 2}}, message: "ssl_stapling on without ssl_stapling_responder makes nginx fetch OCSP responses from the url in the certificate"},
		{name: "stapling with a responder", config: "server {\n  ssl_stapling on;\n  ssl_stapling_responder http://203.0.113.5/;\n}\n", setup: none},
		{name: "responder at the top level", config: "ssl_stapling_responder http://203.0.113.5/;\nserver {\n  ssl_stapling on;\n}\n", setup: none},
		{name: "stapling off", config: "server {\n  ssl_stapling off;\n}\n", setup: none},
		{name: "ocsp leaf", config: "server {\n  ssl_ocsp leaf;\n}\n", setup: none, want: []want{{refuse, 2}}, message: "ssl_ocsp_responder"},
		{name: "ocsp on with a responder", config: "server {\n  ssl_ocsp on;\n  ssl_ocsp_responder http://203.0.113.5;\n}\n", setup: none},
		{name: "the other responder does not count", config: "server {\n  ssl_ocsp on;\n  ssl_stapling_responder http://203.0.113.5;\n}\n", setup: none, want: []want{{refuse, 2}}},
		{name: "empty stapling responder", config: "server {\n  ssl_stapling on;\n  ssl_stapling_responder \"\";\n}\n", setup: none, want: []want{{refuse, 3}}, message: "ssl_stapling_responder is empty"},
		{name: "empty ocsp responder", config: "server {\n  ssl_ocsp on;\n  ssl_ocsp_responder '';\n}\n", setup: none, want: []want{{refuse, 3}}},
		{name: "empty responder overrides the parent", config: "ssl_stapling_responder http://203.0.113.5/;\nserver {\n  ssl_stapling on;\n  ssl_stapling_responder \"\";\n}\n", setup: none, want: []want{{refuse, 4}}, message: "ssl_stapling_responder is empty"},
		{name: "empty responder alone", config: "server {\n  ssl_stapling_responder \"\";\n}\n", setup: none, want: []want{{refuse, 2}}, message: "ssl_stapling_responder is empty"},
		{name: "stapling file", config: "server {\n  ssl_stapling on;\n  ssl_stapling_file /etc/nginx/ocsp.der;\n}\n", setup: none},
		{name: "stapling file in http", config: "ssl_stapling_file /etc/nginx/ocsp.der;\nserver {\n  ssl_stapling on;\n}\n", setup: none},
		{name: "empty stapling file", config: "server {\n  ssl_stapling on;\n  ssl_stapling_file \"\";\n}\n", setup: none, want: []want{{refuse, 3}}, message: "ssl_stapling_file is empty, so nginx does not use it"},
		{name: "empty stapling file overrides the parent", config: "ssl_stapling_file /etc/nginx/ocsp.der;\nserver {\n  ssl_stapling on;\n  ssl_stapling_file '';\n}\n", setup: none, want: []want{{refuse, 4}}, message: "ssl_stapling_file is empty"},
		{name: "stapling responder without arguments", config: "server {\n  ssl_stapling on;\n  ssl_stapling_responder;\n}\n", setup: none, want: []want{{refuse, 3}}, message: "ssl_stapling_responder is empty"},
		{name: "stapling file without arguments", config: "server {\n  ssl_stapling on;\n  ssl_stapling_file;\n}\n", setup: none, want: []want{{refuse, 3}}, message: "ssl_stapling_file is empty"},
		{name: "ocsp responder without arguments", config: "server {\n  ssl_ocsp on;\n  ssl_ocsp_responder;\n}\n", setup: none, want: []want{{refuse, 3}}, message: "ssl_ocsp_responder is empty"},
		{name: "empty ocsp responder with leaf", config: "server {\n  ssl_ocsp leaf;\n  ssl_ocsp_responder \"\";\n}\n", setup: none, want: []want{{refuse, 3}}, message: "ssl_ocsp_responder is empty"},
		{name: "empty stapling file alone", config: "server {\n  ssl_stapling_file \"\";\n}\n", setup: none, want: []want{{refuse, 2}}, message: "ssl_stapling_file is empty, so nginx does not use it"},
		{name: "stapling file does not cover ssl_ocsp", config: "server {\n  ssl_ocsp on;\n  ssl_stapling_file /etc/nginx/ocsp.der;\n}\n", setup: none, want: []want{{refuse, 2}}},
		{name: "no upstreams section", config: "server {\n  ssl_stapling on;\n}\n"},
	})
}

func TestUpstreamDestinationSubscribesToEveryUpstreamDirective(t *testing.T) {
	rule, _ := rules.Find("upstream-destination")
	subscribed := map[string]bool{}
	for _, name := range rule.Meta().Subscribes {
		subscribed[name] = true
	}
	leftOut := map[string]string{"pass": "ngx_stream_pass_module hands the connection to one of nginx's own listening sockets"}
	for _, name := range directives.Names() {
		if directives.Categorized(name, "upstream") && !subscribed[name] && leftOut[name] == "" {
			t.Errorf("%s is tagged upstream but upstream-destination does not check it", name)
		}
	}
}

func TestUpstreamDestinationIndexesUpstreamsOnce(t *testing.T) {
	visits, restore := rules.CountVisits("upstream-destination.index")
	defer restore()
	counts := []int{}
	for _, n := range []int{100, 400} {
		*visits = 0
		var b strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "upstream app-%d {\n  server 203.0.113.5:%d;\n}\n", i, 1000+i)
		}
		b.WriteString("server {\n")
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "  location /l%d {\n    proxy_pass http://app-%d;\n    proxy_pass http://name-%d;\n  }\n", i, i, i)
		}
		b.WriteString("}\n")
		p := isolated("upstream-destination")
		p.Upstreams = &policy.Upstreams{}
		report, _ := checkConfig(t, p, "http", b.String(), nil)
		if len(report.Findings) != n {
			t.Fatalf("each name that is not an upstream block should be reported, got %d of %d", len(report.Findings), n)
		}
		counts = append(counts, *visits)
	}
	if counts[1] > counts[0]*5 {
		t.Errorf("indexing visited %d statements, then %d for four times the config", counts[0], counts[1])
	}
}

func TestResolverNotAllowed(t *testing.T) {
	set := func(resolvers ...string) func(p *policy.Policy) {
		return upstreams(policy.Upstreams{Resolvers: resolvers})
	}
	runRule(t, "resolver-not-allowed", []ruleCase{
		{name: "no upstreams section", config: "resolver 8.8.8.8;\n"},
		{name: "empty list", config: "resolver 127.0.0.53;\n", setup: set(), want: []want{{refuse, 1}}, message: "resolver 127.0.0.53 uses the address 127.0.0.53, which is not in upstreams.resolvers; add it there"},
		{name: "listed", config: "resolver 127.0.0.53 valid=30s ipv6=off;\n", setup: set("127.0.0.53")},
		{name: "listed with a port", config: "resolver 127.0.0.53:5353;\n", setup: set("127.0.0.53")},
		{name: "one of two", config: "resolver 127.0.0.53 10.0.0.2;\n", setup: set("127.0.0.53"), want: []want{{refuse, 1}}, message: "10.0.0.2"},
		{name: "short form", config: "resolver 127.53;\n", setup: set("127.0.0.53")},
		{name: "short form not listed", config: "resolver 0x0a000002;\n", setup: set("127.0.0.53"), want: []want{{refuse, 1}}, message: "uses the address 10.0.0.2"},
		{name: "ipv6", config: "resolver [::1]:53;\n", setup: set("::1")},
		{name: "ipv4-mapped", config: "resolver [::ffff:127.0.0.53];\n", setup: set("127.0.0.53")},
		{name: "CIDR", config: "resolver 10.0.0.2 [2001:db8::53];\n", setup: set("0.0.0.0/0", "::/0")},
		{name: "host name", config: "resolver dns.example.com;\n", setup: set("0.0.0.0/0", "::/0"), want: []want{{refuse, 1}}, message: "names a host name"},
		{name: "bad ipv6", config: "resolver [fe80::1%eth0];\n", setup: set("::/0"), want: []want{{refuse, 1}}},
		{name: "ipv6 without brackets", config: "resolver ::1;\n", setup: set("::1"), want: []want{{refuse, 1}}, message: "without [ and ]"},
		{name: "openresty local", config: "resolver local=on;\n", setup: set("0.0.0.0/0"), want: []want{{refuse, 1}}, message: "resolv.conf"},
		{name: "openresty local off", config: "resolver 127.0.0.53 local=off;\n", setup: set("127.0.0.53")},
		{name: "unix socket", config: "resolver unix:/run/dns.sock;\n", setup: set()},
		{name: "in a server", config: "server {\n  resolver 10.0.0.2;\n}\n", setup: set(), want: []want{{refuse, 2}}},
		{name: "in an upstream", config: "upstream u {\n  zone u 64k;\n  resolver 10.0.0.2;\n  server app.example.com resolve;\n}\n", setup: set(), want: []want{{refuse, 3}}},
	})
}
