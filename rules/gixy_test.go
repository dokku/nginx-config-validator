package rules_test

import (
	"testing"

	"github.com/dokku/nginx-config-validator/policy"
)

func TestAliasTraversal(t *testing.T) {
	runRule(t, "alias-traversal", []ruleCase{
		{name: "prefix without slash", config: "server {\n  location /i {\n    alias /data/w3/images/;\n  }\n}\n", want: []want{{warn, 3}}, message: "/i../"},
		{name: "both with slash", config: "server {\n  location /i/ {\n    alias /data/;\n  }\n}\n"},
		{name: "neither with slash", config: "server {\n  location /i {\n    alias /data;\n  }\n}\n"},
		{name: "^~ prefix", config: "server {\n  location ^~ /i {\n    alias /data/;\n  }\n}\n", want: []want{{warn, 3}}},
		{name: "regex location", config: "server {\n  location ~ ^/i(.*)$ {\n    alias /data/$1;\n  }\n}\n"},
		{name: "refuse", config: "server {\n  location /i {\n    alias /data/;\n  }\n}\n", setup: setAction("alias-traversal", refuse), want: []want{{refuse, 3}}},
	})
}

func TestAliasTraversalGivesWayToSlashMismatch(t *testing.T) {
	p := isolated("alias-traversal")
	p.Rules["alias-prefix-slash-mismatch"] = policy.RuleConfig{Action: policy.ActionRefuse}
	report, _ := checkConfig(t, p, "http", "server {\n  location /i {\n    alias /data/;\n  }\n}\n", nil)
	if len(report.Findings) != 1 || report.Findings[0].RuleID != "alias-prefix-slash-mismatch" {
		t.Fatalf("only the alias-prefix-slash-mismatch finding should be reported, got %+v", report.Findings)
	}
}

func TestProxyPassVariableHost(t *testing.T) {
	location := func(directive string) string {
		return "server {\n  location / {\n    " + directive + "\n  }\n}\n"
	}
	runRule(t, "proxy-pass-variable-host", []ruleCase{
		{name: "host variable", config: location("proxy_pass http://$host;"), want: []want{{warn, 3}}, message: "$host"},
		{name: "host variable with a path", config: location("proxy_pass http://$backend/x;"), want: []want{{warn, 3}}},
		{name: "whole url", config: location("proxy_pass $target;"), want: []want{{warn, 3}}},
		{name: "fastcgi", config: location("fastcgi_pass $fpm;"), want: []want{{warn, 3}}},
		{name: "grpc", config: location("grpc_pass grpc://$h;"), want: []want{{warn, 3}}},
		{name: "unix socket path", config: location("proxy_pass http://unix:$sock:/;"), want: []want{{warn, 3}}},
		{name: "host glued to a variable", config: location("proxy_pass http://app$suffix;"), want: []want{{warn, 3}}},
		{name: "port variable", config: location("proxy_pass http://127.0.0.1:$port;")},
		{name: "ipv6 port variable", config: location("proxy_pass http://[::1]:$port;")},
		{name: "request uri after the host", config: location("proxy_pass http://app$request_uri;")},
		{name: "variable in the path", config: location("proxy_pass http://app/$arg_x;")},
		{name: "variable scheme only", config: location("proxy_pass $scheme://app;")},
		{name: "literal", config: location("proxy_pass http://app;")},
		{name: "args after the host", config: "location / {\n  proxy_pass http://backend$is_args$args;\n}\n"},
		{name: "query after the host", config: "location / {\n  proxy_pass http://backend?x=$arg_x;\n}\n"},
		{name: "args joined to the host", config: "location / {\n  proxy_pass http://backend$args;\n}\n", want: []want{{warn, 2}}},
		{name: "internal location", config: "location ~ /proxy/(.*)/(.*)/(.*)$ {\n  internal;\n  proxy_pass $1://$2/$3;\n}\n"},
	})
}

func TestProxyPassVariableScheme(t *testing.T) {
	location := func(directive string) string {
		return "server {\n  location / {\n    " + directive + "\n  }\n}\n"
	}
	runRule(t, "proxy-pass-variable-scheme", []ruleCase{
		{name: "scheme variable", config: location("proxy_pass $scheme://app;"), want: []want{{warn, 3}}},
		{name: "part of the scheme", config: location("proxy_pass h$x://app;"), want: []want{{warn, 3}}},
		{name: "host variable", config: location("proxy_pass http://$host;")},
		{name: "literal", config: location("proxy_pass https://app;")},
		{name: "internal location", config: "location ~ /proxy/(.*)/(.*)/(.*)$ {\n  internal;\n  proxy_pass $1://$2/$3;\n}\n"},
	})
}

func TestHeaderInjection(t *testing.T) {
	runRule(t, "header-injection", []ruleCase{
		{name: "uri in a header", config: "server {\n  location / {\n    add_header X-Uri $uri;\n  }\n}\n", want: []want{{warn, 3}}, message: "$uri"},
		{name: "document uri in a redirect", config: "server {\n  location / {\n    return 302 https://example.com$document_uri;\n  }\n}\n", want: []want{{warn, 3}}},
		{name: "uri in a proxied header", config: "server {\n  location / {\n    proxy_set_header X-Uri $uri;\n  }\n}\n", want: []want{{warn, 3}}},
		{name: "capture that can hold a line feed", config: "server {\n  location ~ ^/r/([^/]+)$ {\n    return 302 https://example.com/$1;\n  }\n}\n", want: []want{{warn, 3}}},
		{name: "dot capture", config: "server {\n  location ~ ^/r/(.+)$ {\n    return 302 https://example.com/$1;\n  }\n}\n"},
		{name: "class capture", config: "server {\n  location ~ ^/r/([a-z]+)$ {\n    proxy_set_header X-Name $1;\n  }\n}\n"},
		{name: "rewrite capture", config: "server {\n  location / {\n    rewrite ^/a/([^/]*) /b;\n    add_header X $1;\n  }\n}\n", want: []want{{warn, 4}}},
		{name: "capture of the raw request uri", config: "server {\n  location / {\n    if ($request_uri ~ ^/([^/]*)) {\n      return 302 /$1;\n    }\n  }\n}\n"},
		{name: "capture of the uri in an if", config: "server {\n  location / {\n    if ($uri ~ ^/([^/]*)) {\n      return 302 /$1;\n    }\n  }\n}\n", want: []want{{warn, 4}}},
		{name: "named capture", config: "server {\n  location ~ ^/n/(?<name>[^/]+)$ {\n    add_header X $name;\n  }\n}\n", want: []want{{warn, 3}}},
		{name: "raw request uri", config: "server {\n  location / {\n    add_header X $request_uri;\n  }\n}\n"},
		{name: "response body", config: "server {\n  location / {\n    return 200 $uri;\n  }\n}\n"},
		{name: "header name", config: "server {\n  location / {\n    add_header $uri 1;\n  }\n}\n"},
		{name: "quoted if regex", config: "server {\n  location / {\n    if ($uri ~ \"^/([^/]*)$\") {\n      return 302 /$1;\n    }\n  }\n}\n", want: []want{{warn, 4}}},
		{name: "spaced if", config: "server {\n  location / {\n    if ( $uri ~ ^/([^/]*)$ ) {\n      return 302 /$1;\n    }\n  }\n}\n", want: []want{{warn, 4}}},
		{name: "rewrite replacement", config: "server {\n  location / {\n    rewrite ^/a/([^/]*)$ https://example.com/$1 redirect;\n  }\n}\n", want: []want{{warn, 3}}},
		{name: "proxy_pass target", config: "server {\n  location / {\n    proxy_pass http://127.0.0.1:5000$uri;\n  }\n}\n", want: []want{{warn, 3}}},
		{name: "carriage return only", config: "server {\n  location ~ ^/r/(.+)$ {\n    add_header X $1;\n  }\n}\n"},
	})
}

func TestHostSpoofing(t *testing.T) {
	runRule(t, "host-spoofing", []ruleCase{
		{name: "proxied host header", config: "server {\n  location / {\n    proxy_set_header Host $http_host;\n  }\n}\n", want: []want{{warn, 3}}, message: "$http_host"},
		{name: "lowercase header name", config: "server {\n  proxy_set_header host $http_host;\n}\n", want: []want{{warn, 2}}},
		{name: "checked host", config: "server {\n  proxy_set_header Host $host;\n}\n"},
		{name: "other header", config: "server {\n  proxy_set_header X-Host $http_host;\n}\n"},
		{name: "return redirect", config: "server {\n  return 301 https://$http_host$request_uri;\n}\n", want: []want{{warn, 2}}},
		{name: "rewrite redirect", config: "server {\n  rewrite ^ https://$http_host/x permanent;\n}\n", want: []want{{warn, 2}}},
		{name: "error page redirect", config: "server {\n  error_page 404 https://$http_host/404;\n}\n", want: []want{{warn, 2}}},
		{name: "internal rewrite", config: "server {\n  rewrite ^ /x/$http_host last;\n}\n"},
	})
}

func TestAddHeaderRedefinition(t *testing.T) {
	runRule(t, "add-header-redefinition", []ruleCase{
		{name: "top level dropped", config: "add_header X-A 1;\nserver {\n  add_header X-B 2;\n}\n", want: []want{{warn, 3}}, message: "drops X-A"},
		{name: "same header redefined", config: "server {\n  add_header X-A 1;\n  location / {\n    add_header X-A 2;\n  }\n}\n"},
		{name: "add_header without arguments", config: "server {\n  add_header X-A a;\n  location / {\n    add_header;\n  }\n}\n"},
		{name: "add_header without arguments before one with them", config: "server {\n  add_header X-A a;\n  location / {\n    add_header;\n    add_header X-B b;\n  }\n}\n", want: []want{{warn, 5}}, message: "add_header X-B in this location block drops X-A"},
		{name: "several dropped", config: "server {\n  add_header X-A 1;\n  add_header X-C 1;\n  location / {\n    add_header X-B 1;\n  }\n}\n", want: []want{{warn, 5}}, message: "drops X-A, X-C"},
		{name: "inherited through a block", config: "server {\n  add_header X-A 1;\n  location / {\n    location /n {\n      add_header X-B 1;\n    }\n  }\n}\n", want: []want{{warn, 5}}},
		{name: "merge", config: "server {\n  add_header X-A 1;\n  location / {\n    add_header_inherit merge;\n    add_header X-B 1;\n  }\n}\n"},
		{name: "merge set above", config: "add_header_inherit merge;\nserver {\n  add_header X-A 1;\n  location / {\n    add_header X-B 1;\n  }\n}\n"},
		{name: "inherit off", config: "server {\n  add_header X-A 1;\n  location / {\n    add_header_inherit off;\n    add_header X-B 1;\n  }\n}\n"},
		{name: "if block", config: "server {\n  location / {\n    add_header X-A 1;\n    if ($x) {\n      add_header X-B 1;\n    }\n  }\n}\n", want: []want{{warn, 5}}},
		{name: "header from an included file", config: "server {\n  include {dir}/headers.conf;\n  location / {\n    add_header X-B 1;\n  }\n}\n", files: map[string]string{"headers.conf": "add_header X-A 1;\n"}, want: []want{{warn, 4}}},
		{name: "nothing above", config: "server {\n  location / {\n    add_header X-B 1;\n  }\n}\n"},
		{name: "inherit off without headers", config: "server {\n  add_header X-A 1;\n  location / {\n    add_header_inherit off;\n    location /n {\n      add_header_inherit on;\n      add_header X-B 1;\n    }\n  }\n}\n"},
	})
}

func TestUnanchoredRegex(t *testing.T) {
	runRule(t, "unanchored-regex", []ruleCase{
		{name: "no anchor", config: "server {\n  location ~ \\.php {\n  }\n}\n", want: []want{{warn, 2}}, message: `\.php`},
		{name: "end anchor", config: "server {\n  location ~ \\.php$ {\n  }\n}\n"},
		{name: "start anchor", config: "server {\n  location ~* ^/x {\n  }\n}\n"},
		{name: "escaped dollar", config: "server {\n  location ~ \\.php\\$ {\n  }\n}\n", want: []want{{warn, 2}}},
		{name: "end of text", config: "server {\n  location ~ \\.php\\z {\n  }\n}\n"},
		{name: "attached marker", config: "server {\n  location ~\\.php {\n  }\n}\n", want: []want{{warn, 2}}},
		{name: "referer", config: "server {\n  valid_referers none ~\\.example\\.com;\n}\n", want: []want{{warn, 2}}},
		{name: "anchored referer", config: "server {\n  valid_referers ~^www\\.example\\.com$;\n}\n"},
		{name: "prefix location", config: "server {\n  location /x {\n  }\n}\n"},
		{name: "anchored alternatives", config: "location ~ (^/a|^/b) {\n}\n"},
		{name: "alternatives anchored at the end", config: "location ~ (\\.php|\\.cgi)$ {\n}\n"},
		{name: "one alternative unanchored", config: "location ~ (^/a|/b) {\n}\n", want: []want{{warn, 1}}},
	})
}

func TestRegexRedos(t *testing.T) {
	runRule(t, "regex-redos", []ruleCase{
		{name: "nested plus", config: "server {\n  location ~ ^/(a+)+$ {\n  }\n}\n", want: []want{{warn, 2}}},
		{name: "repeated group with a repeat", config: "server {\n  location ~ ^/(\\w+\\s?)*$ {\n  }\n}\n", want: []want{{warn, 2}}},
		{name: "bounded repeat inside a star", config: "server {\n  location ~ \"^/(a{2,})*$\" {\n  }\n}\n", want: []want{{warn, 2}}},
		{name: "if regex", config: "server {\n  if ($http_x ~ ^(x+x+)+y) {\n    return 403;\n  }\n}\n", want: []want{{warn, 2}}},
		{name: "plain class", config: "server {\n  location ~ ^/[a-z]+$ {\n  }\n}\n"},
		{name: "repeat of fixed text", config: "server {\n  location ~ ^/(ab)+$ {\n  }\n}\n"},
		{name: "regex Go cannot parse", config: "server {\n  location ~ ^/(?=a+)+$ {\n  }\n}\n"},
		{name: "delimited repeat", config: "location ~ ^/(\\w+/)*foo$ {\n}\n"},
		{name: "fixed repeats", config: "location ~ \"(a{2}){3}\" {\n}\n"},
		{name: "undelimited repeat", config: "location ~ ^/(\\w+\\w)*foo$ {\n}\n", want: []want{{warn, 1}}},
		{name: "varying inner bound", config: "location ~ \"^(a{2,5})+$\" {\n}\n", want: []want{{warn, 1}}},
	})
}

func TestMissingInternal(t *testing.T) {
	runRule(t, "missing-internal", []ruleCase{
		{name: "error page location without internal", config: "server {\n  error_page 404 /404.html;\n  location /404.html {\n    root /x;\n  }\n}\n", want: []want{{warn, 3}}, message: "/404.html"},
		{name: "internal", config: "server {\n  error_page 404 /404.html;\n  location /404.html {\n    root /x;\n    internal;\n  }\n}\n"},
		{name: "exact location", config: "server {\n  error_page 500 /50x.html;\n  location = /50x.html {\n  }\n}\n", want: []want{{warn, 3}}},
		{name: "two error pages for one location", config: "server {\n  error_page 404 /e.html;\n  error_page 500 /e.html;\n  location /e.html {\n  }\n}\n", want: []want{{warn, 4}}},
		{name: "named location", config: "server {\n  error_page 404 @e;\n  location @e {\n  }\n}\n"},
		{name: "redirect", config: "server {\n  error_page 404 https://example.com/e;\n  location /e {\n  }\n}\n"},
		{name: "no location", config: "server {\n  error_page 404 /404.html;\n}\n"},
		{name: "other server", config: "server {\n  error_page 404 /e.html;\n}\nserver {\n  location /e.html {\n  }\n}\n"},
	})
}

func TestH2cSmuggling(t *testing.T) {
	runRule(t, "h2c-smuggling", []ruleCase{
		{name: "client connection", config: "server {\n  location / {\n    proxy_set_header Upgrade $http_upgrade;\n    proxy_set_header Connection $http_connection;\n  }\n}\n", want: []want{{warn, 3}}, message: "$http_connection"},
		{name: "literal connection", config: "server {\n  location / {\n    proxy_set_header Upgrade $http_upgrade;\n    proxy_set_header Connection upgrade;\n  }\n}\n"},
		{name: "mapped connection", config: "server {\n  location / {\n    proxy_set_header Upgrade $http_upgrade;\n    proxy_set_header Connection $connection_upgrade;\n  }\n}\n"},
		{name: "different levels", config: "server {\n  proxy_set_header Upgrade $http_upgrade;\n  location / {\n    proxy_set_header Connection $http_connection;\n  }\n}\n"},
		{name: "refuse", config: "proxy_set_header Upgrade $http_upgrade;\nproxy_set_header Connection $http_connection;\n", setup: setAction("h2c-smuggling", refuse), want: []want{{refuse, 1}}},
	})
}
