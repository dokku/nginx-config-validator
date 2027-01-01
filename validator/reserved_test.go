package validator

import (
	"os"
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/presets"
)

// reservedCase is a config, the block it is checked in, and the line of the reserved-name finding it should get, or 0
// for none
type reservedCase struct {
	name    string
	context string
	config  string
	line    int
}

// reservedCases are the declarations of upstream and zone names, each on line 2, with and without the prefix
var reservedCases = []reservedCase{
	{name: "http upstream", context: "http", config: "# app\nupstream dokku_other_5000 { server 127.0.0.1:5000; }\n", line: 2},
	{name: "http upstream in another case", context: "http", config: "# app\nupstream DOKKU_other_5000 { server 127.0.0.1:5000; }\n", line: 2},
	{name: "quoted http upstream", context: "http", config: "# app\nupstream \"dokku_other_5000\" { server 127.0.0.1:5000; }\n", line: 2},
	{name: "http upstream without the prefix", context: "http", config: "# app\nupstream app-5000 { server 127.0.0.1:5000; }\n"},
	{name: "http upstream with the prefix later", context: "http", config: "# app\nupstream app_dokku_5000 { server 127.0.0.1:5000; }\n"},
	{name: "http upstream zone", context: "http", config: "upstream app-5000 {\n  zone dokku_other_5000 64k;\n  server 127.0.0.1:5000;\n}\n", line: 2},
	{name: "http upstream zone without a size", context: "http", config: "upstream app-5000 {\n  zone dokku_other_5000;\n  server 127.0.0.1:5000;\n}\n", line: 2},
	{name: "http upstream zone in another case", context: "http", config: "upstream app-5000 {\n  zone DOKKU_other_5000 64k;\n  server 127.0.0.1:5000;\n}\n"},
	{name: "http upstream zone without the prefix", context: "http", config: "upstream app-5000 {\n  zone app-5000 64k;\n  server 127.0.0.1:5000;\n}\n"},
	{name: "sticky learn zone", context: "http", config: "upstream app-5000 {\n  sticky learn create=$upstream_cookie_s lookup=$cookie_s zone=dokku_other:1m;\n  server 127.0.0.1:5000;\n}\n", line: 2},
	{name: "sticky learn zone without the prefix", context: "http", config: "upstream app-5000 {\n  sticky learn create=$upstream_cookie_s lookup=$cookie_s zone=app:1m;\n  server 127.0.0.1:5000;\n}\n"},
	{name: "limit_req_zone", context: "http", config: "# app\nlimit_req_zone $binary_remote_addr zone=dokku_other:1m rate=1r/s;\n", line: 2},
	{name: "limit_req_zone without the prefix", context: "http", config: "# app\nlimit_req_zone $binary_remote_addr zone=app:1m rate=1r/s;\n"},
	{name: "limit_req_zone key that looks like a zone", context: "http", config: "# app\nlimit_req_zone zone=dokku_other:1m zone=app:1m rate=1r/s;\n"},
	{name: "http limit_conn_zone", context: "http", config: "# app\nlimit_conn_zone $binary_remote_addr zone=dokku_other:1m;\n", line: 2},
	{name: "http limit_conn_zone without the prefix", context: "http", config: "# app\nlimit_conn_zone $binary_remote_addr zone=app:1m;\n"},
	{name: "proxy_cache_path", context: "http", config: "# app\nproxy_cache_path {cache}/p keys_zone=dokku_other:1m;\n", line: 2},
	{name: "fastcgi_cache_path", context: "http", config: "# app\nfastcgi_cache_path {cache}/f levels=1:2 keys_zone=dokku_other:1m;\n", line: 2},
	{name: "uwsgi_cache_path", context: "http", config: "# app\nuwsgi_cache_path {cache}/u keys_zone=dokku_other:1m;\n", line: 2},
	{name: "scgi_cache_path", context: "http", config: "# app\nscgi_cache_path {cache}/s keys_zone=dokku_other:1m;\n", line: 2},
	{name: "proxy_cache_path without the prefix", context: "http", config: "# app\nproxy_cache_path {cache}/p keys_zone=app:1m;\n"},
	{name: "http ssl_session_cache", context: "http", config: "# app\nssl_session_cache builtin:1000 shared:dokku_other:1m;\n", line: 2},
	{name: "http ssl_session_cache in a server", context: "http", config: "server {\n  ssl_session_cache shared:dokku_other:1m;\n}\n", line: 2},
	{name: "http ssl_session_cache without the prefix", context: "http", config: "# app\nssl_session_cache shared:app:1m;\n"},
	{name: "http ssl_ocsp_cache", context: "http", config: "# app\nssl_ocsp_cache shared:dokku_other:1m;\n", line: 2},
	{name: "http ssl_ocsp_cache without the prefix", context: "http", config: "# app\nssl_ocsp_cache shared:app:1m;\n"},
	{name: "http lua_shared_dict", context: "http", config: "# app\nlua_shared_dict dokku_other 1m;\n", line: 2},
	{name: "http lua_shared_dict without the prefix", context: "http", config: "# app\nlua_shared_dict app 1m;\n"},
	{name: "http js_shared_dict_zone", context: "http", config: "# app\njs_shared_dict_zone zone=dokku_other:1m;\n", line: 2},
	{name: "http js_shared_dict_zone without the prefix", context: "http", config: "# app\njs_shared_dict_zone zone=app:1m;\n"},
	{name: "variable name", context: "http", config: "# app\nlua_shared_dict $dokku 1m;\n"},
	{name: "variable after the prefix", context: "http", config: "# app\nlua_shared_dict dokku_$x 1m;\n", line: 2},
	{name: "escaped underscore", context: "http", config: "# app\nlua_shared_dict dokku\\_other 1m;\n"},
	{name: "stream upstream", context: "stream", config: "# app\nupstream dokku_other_5000 { server 127.0.0.1:5000; }\n", line: 2},
	{name: "stream upstream without the prefix", context: "stream", config: "# app\nupstream app-5000 { server 127.0.0.1:5000; }\n"},
	{name: "stream upstream zone", context: "stream", config: "upstream app-5000 {\n  zone dokku_other_5000 64k;\n  server 127.0.0.1:5000;\n}\n", line: 2},
	{name: "stream upstream zone without the prefix", context: "stream", config: "upstream app-5000 {\n  zone app-5000 64k;\n  server 127.0.0.1:5000;\n}\n"},
	{name: "stream limit_conn_zone", context: "stream", config: "# app\nlimit_conn_zone $binary_remote_addr zone=dokku_other:1m;\n", line: 2},
	{name: "stream limit_conn_zone without the prefix", context: "stream", config: "# app\nlimit_conn_zone $binary_remote_addr zone=app:1m;\n"},
	{name: "stream ssl_session_cache", context: "stream", config: "# app\nssl_session_cache shared:dokku_other:1m;\n", line: 2},
	{name: "stream ssl_session_cache without the prefix", context: "stream", config: "# app\nssl_session_cache shared:app:1m;\n"},
	{name: "stream ssl_ocsp_cache", context: "stream", config: "# app\nssl_ocsp_cache shared:dokku_other:1m;\n", line: 2},
	{name: "stream lua_shared_dict", context: "stream", config: "# app\nlua_shared_dict dokku_other 1m;\n", line: 2},
	{name: "stream js_shared_dict_zone", context: "stream", config: "# app\njs_shared_dict_zone zone=dokku_other:1m;\n", line: 2},
	{name: "stream js_shared_dict_zone without the prefix", context: "stream", config: "# app\njs_shared_dict_zone zone=app:1m;\n"},
	{name: "mail ssl_session_cache", context: "main", config: "mail {\n  ssl_session_cache shared:dokku_other:1m;\n}\n", line: 2},
	{name: "mail ssl_session_cache without the prefix", context: "main", config: "mail {\n  ssl_session_cache shared:app:1m;\n}\n"},
}

// reservedAllowed are the reserved names the app may refer to in the tests
var reservedAllowed = []string{"dokku_app_5000", "dokku_app_req", "dokku_app_conn", "dokku_app_cache"}

// reservedReferenceCases are the references to upstream and zone names, each on line 2, with and without the prefix,
// and with names in reservedAllowed
var reservedReferenceCases = []reservedCase{
	{name: "proxy_pass", context: "http", config: "location / {\n  proxy_pass http://dokku_other_5000;\n}\n", line: 2},
	{name: "proxy_pass with a uri", context: "http", config: "location / {\n  proxy_pass http://dokku_other_5000/api/;\n}\n", line: 2},
	{name: "proxy_pass with https, a port and another case", context: "http", config: "location / {\n  proxy_pass https://DOKKU_other_5000:8443;\n}\n", line: 2},
	{name: "proxy_pass to an allowed name", context: "http", config: "location / {\n  proxy_pass http://dokku_app_5000;\n}\n"},
	{name: "proxy_pass to an allowed name in another case", context: "http", config: "location / {\n  proxy_pass http://DOKKU_APP_5000/;\n}\n"},
	{name: "proxy_pass to a longer name than an allowed one", context: "http", config: "location / {\n  proxy_pass http://dokku_app_50000;\n}\n", line: 2},
	{name: "proxy_pass with a variable after the prefix", context: "http", config: "location / {\n  proxy_pass http://dokku_$arg_app;\n}\n", line: 2},
	{name: "proxy_pass with a variable inside the prefix", context: "http", config: "location / {\n  proxy_pass http://dok$arg_app;\n}\n", line: 2},
	{name: "proxy_pass with a variable scheme", context: "http", config: "location / {\n  proxy_pass $scheme://dokku_other_5000;\n}\n", line: 2},
	{name: "proxy_pass with a variable for the scheme", context: "http", config: "location / {\n  proxy_pass http$arg_x;\n}\n", line: 2},
	{name: "proxy_pass with a variable after the first letter of the scheme", context: "http", config: "location / {\n  proxy_pass h$arg_x;\n}\n", line: 2},
	{name: "proxy_pass with a variable after one slash", context: "http", config: "location / {\n  proxy_pass http:/$arg_x;\n}\n", line: 2},
	{name: "proxy_pass with a variable after the colon", context: "http", config: "location / {\n  proxy_pass http:$arg_x;\n}\n", line: 2},
	{name: "proxy_pass with a variable inside the scheme", context: "http", config: "location / {\n  proxy_pass http$arg_s://dokku_other_5000;\n}\n", line: 2},
	{name: "grpc_pass with a variable after the colon", context: "http", config: "location / {\n  grpc_pass grpc:$arg_x;\n}\n", line: 2},
	{name: "uwsgi_pass with a variable after one slash", context: "http", config: "location / {\n  uwsgi_pass uwsgi:/$arg_x;\n}\n", line: 2},
	{name: "proxy_pass to an allowed name with a query", context: "http", config: "location / {\n  proxy_pass http://dokku_app_5000?x=1;\n}\n"},
	{name: "proxy_pass to a name with a query", context: "http", config: "location / {\n  proxy_pass http://dokku_other_5000?x=1;\n}\n", line: 2},
	{name: "proxy_pass to an allowed name with a variable uri", context: "http", config: "location / {\n  proxy_pass http://dokku_app_5000/$uri;\n}\n"},
	{name: "proxy_pass to an allowed name then $uri", context: "http", config: "location / {\n  proxy_pass http://dokku_app_5000$uri;\n}\n", line: 2},
	{name: "proxy_pass to a name then $uri", context: "http", config: "location / {\n  proxy_pass http://dokku_other_5000$uri;\n}\n", line: 2},
	{name: "proxy_pass to an allowed name then $request_uri", context: "http", config: "location / {\n  proxy_pass http://dokku_app_5000$request_uri;\n}\n", line: 2},
	{name: "proxy_pass with a variable after another name", context: "http", config: "location / {\n  proxy_pass http://app_$arg_app;\n}\n"},
	{name: "proxy_pass with a variable after the host", context: "http", config: "location / {\n  proxy_pass http://127.0.0.1:5000$request_uri;\n}\n"},
	{name: "proxy_pass without the prefix", context: "http", config: "location / {\n  proxy_pass http://app_5000;\n}\n"},
	{name: "proxy_pass to a unix socket", context: "http", config: "location / {\n  proxy_pass http://unix:/tmp/dokku_other.sock;\n}\n"},
	{name: "grpc_pass", context: "http", config: "location / {\n  grpc_pass grpc://dokku_other_5000;\n}\n", line: 2},
	{name: "grpc_pass without a scheme", context: "http", config: "location / {\n  grpc_pass dokku_other_5000;\n}\n", line: 2},
	{name: "grpc_pass to an allowed name", context: "http", config: "location / {\n  grpc_pass grpcs://dokku_app_5000;\n}\n"},
	{name: "fastcgi_pass", context: "http", config: "location / {\n  fastcgi_pass dokku_other_5000;\n}\n", line: 2},
	{name: "fastcgi_pass with a port", context: "http", config: "location / {\n  fastcgi_pass dokku_other_5000:9000;\n}\n", line: 2},
	{name: "fastcgi_pass without the prefix", context: "http", config: "location / {\n  fastcgi_pass 127.0.0.1:9000;\n}\n"},
	{name: "uwsgi_pass", context: "http", config: "location / {\n  uwsgi_pass uwsgi://dokku_other_5000;\n}\n", line: 2},
	{name: "uwsgi_pass without a scheme", context: "http", config: "location / {\n  uwsgi_pass dokku_other_5000;\n}\n", line: 2},
	{name: "scgi_pass", context: "http", config: "location / {\n  scgi_pass dokku_other_5000;\n}\n", line: 2},
	{name: "memcached_pass", context: "http", config: "location / {\n  memcached_pass dokku_other_5000;\n}\n", line: 2},
	{name: "memc_pass", context: "http", config: "location / {\n  memc_pass dokku_other_5000;\n}\n", line: 2},
	{name: "redis_pass", context: "http", config: "location / {\n  set $redis_key $uri;\n  redis_pass dokku_other_5000;\n}\n", line: 3},
	{name: "redis_pass to an allowed name", context: "http", config: "location / {\n  set $redis_key $uri;\n  redis_pass dokku_app_5000;\n}\n"},
	{name: "redis_pass without the prefix", context: "http", config: "location / {\n  set $redis_key $uri;\n  redis_pass 127.0.0.1:6379;\n}\n"},
	{name: "redis2_pass", context: "http", config: "location / {\n  redis2_pass dokku_other_5000:6379;\n}\n", line: 2},
	{name: "tunnel_pass", context: "http", config: "server {\n  tunnel_pass dokku_other_5000:443;\n}\n", line: 2},
	{name: "tunnel_pass to the request host", context: "http", config: "server {\n  tunnel_pass;\n}\n", line: 2},
	{name: "tunnel_pass to an allowed name", context: "http", config: "server {\n  tunnel_pass dokku_app_5000:443;\n}\n"},
	{name: "stream proxy_pass", context: "stream", config: "server {\n  proxy_pass dokku_other_5000;\n}\n", line: 2},
	{name: "stream proxy_pass to an allowed name", context: "stream", config: "server {\n  proxy_pass dokku_app_5000;\n}\n"},
	{name: "stream proxy_pass with a variable", context: "stream", config: "server {\n  proxy_pass $ssl_preread_server_name;\n}\n", line: 2},
	{name: "stream proxy_pass without the prefix", context: "stream", config: "server {\n  proxy_pass 127.0.0.1:5000;\n}\n"},
	{name: "limit_req", context: "http", config: "location / {\n  limit_req zone=dokku_other burst=5;\n}\n", line: 2},
	{name: "limit_req to a zone name in allowed", context: "http", config: "location / {\n  limit_req zone=dokku_app_req burst=5;\n}\n", line: 2},
	{name: "limit_req to an allowed upstream name", context: "http", config: "location / {\n  limit_req zone=dokku_app_5000;\n}\n", line: 2},
	{name: "limit_req to a zone name in another case", context: "http", config: "location / {\n  limit_req zone=DOKKU_app_req;\n}\n"},
	{name: "limit_req to a zone with a variable", context: "http", config: "location / {\n  limit_req zone=dokku_$x;\n}\n", line: 2},
	{name: "limit_req without the prefix", context: "http", config: "location / {\n  limit_req zone=app burst=5;\n}\n"},
	{name: "http limit_conn", context: "http", config: "location / {\n  limit_conn dokku_other 10;\n}\n", line: 2},
	{name: "http limit_conn to a zone name in allowed", context: "http", config: "location / {\n  limit_conn dokku_app_conn 10;\n}\n", line: 2},
	{name: "http limit_conn to a variable", context: "http", config: "location / {\n  limit_conn $dokku 10;\n}\n"},
	{name: "stream limit_conn", context: "stream", config: "server {\n  limit_conn dokku_other 10;\n}\n", line: 2},
	{name: "stream limit_conn to a zone name in allowed", context: "stream", config: "server {\n  limit_conn dokku_app_conn 10;\n}\n", line: 2},
	{name: "proxy_cache", context: "http", config: "location / {\n  proxy_cache dokku_other;\n}\n", line: 2},
	{name: "fastcgi_cache", context: "http", config: "location / {\n  fastcgi_cache dokku_other;\n}\n", line: 2},
	{name: "uwsgi_cache", context: "http", config: "location / {\n  uwsgi_cache dokku_other;\n}\n", line: 2},
	{name: "scgi_cache", context: "http", config: "location / {\n  scgi_cache dokku_other;\n}\n", line: 2},
	{name: "proxy_cache to a zone name in allowed", context: "http", config: "location / {\n  proxy_cache dokku_app_cache;\n}\n", line: 2},
	{name: "proxy_cache to an allowed upstream name", context: "http", config: "location / {\n  proxy_cache dokku_app_5000;\n}\n", line: 2},
	{name: "proxy_cache to a zone name in another case", context: "http", config: "location / {\n  proxy_cache DOKKU_app_cache;\n}\n"},
	{name: "proxy_cache from a variable", context: "http", config: "location / {\n  proxy_cache $arg_cache;\n}\n", line: 2},
	{name: "proxy_cache from a variable after another name", context: "http", config: "location / {\n  proxy_cache app_$arg_cache;\n}\n"},
	{name: "proxy_cache off", context: "http", config: "location / {\n  proxy_cache off;\n}\n"},
	{name: "upstream declared with an allowed name", context: "http", config: "# app\nupstream dokku_app_5000 { server 127.0.0.1:5000; }\n"},
	{name: "upstream declared with an allowed name in another case", context: "http", config: "# app\nupstream DOKKU_APP_5000 { server 127.0.0.1:5000; }\n"},
	{name: "upstream declared with a name that is not allowed", context: "http", config: "# app\nupstream dokku_app_50000 { server 127.0.0.1:5000; }\n", line: 2},
	{name: "upstream and zone declared with an allowed name", context: "http", config: "upstream dokku_app_5000 {\n  zone dokku_app_5000 64k;\n  server 127.0.0.1:5000;\n}\n"},
	{name: "zone declared with an allowed name in an upstream named in another case", context: "http", config: "upstream DOKKU_app_5000 {\n  zone dokku_app_5000 64k;\n  server 127.0.0.1:5000;\n}\n"},
	{name: "zone declared with an allowed name in an upstream without the prefix", context: "http", config: "upstream app_5000 {\n  zone dokku_app_5000 64k;\n  server 127.0.0.1:5000;\n}\n", line: 2},
	{name: "zone declared with another allowed name in an allowed upstream", context: "http", config: "upstream dokku_app_5000 {\n  zone dokku_app_req 64k;\n  server 127.0.0.1:5000;\n}\n", line: 2},
	{name: "zone declared with a reserved name in an allowed upstream", context: "http", config: "upstream dokku_app_5000 {\n  zone dokku_other_5000 64k;\n  server 127.0.0.1:5000;\n}\n", line: 2},
	{name: "limit_req_zone declared with an allowed name", context: "http", config: "# app\nlimit_req_zone $binary_remote_addr zone=dokku_app_req:1m rate=1r/s;\n", line: 2},
	{name: "limit_req_zone declared with an allowed upstream name", context: "http", config: "# app\nlimit_req_zone $binary_remote_addr zone=dokku_app_5000:1m rate=1r/s;\n", line: 2},
	{name: "limit_conn_zone declared with an allowed upstream name", context: "http", config: "# app\nlimit_conn_zone $binary_remote_addr zone=dokku_app_5000:1m;\n", line: 2},
	{name: "cache declared with an allowed name", context: "http", config: "# app\nproxy_cache_path {cache}/p keys_zone=dokku_app_cache:1m;\n", line: 2},
	{name: "cache declared with an allowed upstream name", context: "http", config: "# app\nproxy_cache_path {cache}/p keys_zone=dokku_app_5000:1m;\n", line: 2},
	{name: "ssl_session_cache declared with an allowed upstream name", context: "http", config: "# app\nssl_session_cache shared:dokku_app_5000:1m;\n", line: 2},
	{name: "lua_shared_dict declared with an allowed upstream name", context: "http", config: "# app\nlua_shared_dict dokku_app_5000 1m;\n", line: 2},
	{name: "js_shared_dict_zone declared with an allowed upstream name", context: "http", config: "# app\njs_shared_dict_zone zone=dokku_app_5000:1m;\n", line: 2},
	{name: "zone declared with an allowed name in another case", context: "http", config: "upstream dokku_APP_5000 {\n  zone dokku_APP_5000 64k;\n  server 127.0.0.1:5000;\n}\n", line: 2},
	{name: "zone declared with an allowed name outside an upstream", context: "http", config: "# app\nzone dokku_app_5000 64k;\n", line: 2},
	{name: "stream upstream declared with an allowed name", context: "stream", config: "# app\nupstream dokku_app_5000 { server 127.0.0.1:5000; }\n"},
}

// reservedPolicies are both dokku presets with the dokku_ prefix reserved
func reservedPolicies(e dokkuEnv) map[string]*policy.Policy {
	return map[string]*policy.Policy{
		"dokku-app": presets.DokkuApp{
			ConfRoot:         e.confRoot,
			IncludeDirs:      []string{e.confRoot, e.confD},
			LogDir:           e.logDir,
			CacheDirs:        []string{e.cacheDir},
			ServeDirs:        []string{e.serveDir, e.mountDir},
			AllowScripting:   true,
			ReservedPrefixes: []string{"dokku_"},
			ReservedAllowed:  reservedAllowed,
		}.Policy(),
		"dokku-openresty-include": presets.DokkuOpenRestyInclude{AllowScripting: true, ReservedPrefixes: []string{"dokku_"}, ReservedAllowed: reservedAllowed}.Policy(),
	}
}

func TestReservedName(t *testing.T) {
	e := newDokkuEnv(t)
	for preset, p := range reservedPolicies(e) {
		for _, c := range append(append([]reservedCase{}, reservedCases...), reservedReferenceCases...) {
			t.Run(preset+"/"+c.name, func(t *testing.T) {
				report, err := e.check(t, p, c.context, c.config)
				if err != nil {
					t.Fatalf("Check: %v", err)
				}
				lines := []int{}
				for _, f := range report.Findings {
					if f.RuleID != "reserved-name" {
						continue
					}
					if f.Action != policy.ActionRefuse {
						t.Errorf("action = %s, want refuse", f.Action)
					}
					lines = append(lines, f.Line)
				}
				switch {
				case c.line == 0 && len(lines) != 0:
					t.Fatalf("expected no reserved-name finding, got %s", describe(report))
				case c.line != 0 && (len(lines) != 1 || lines[0] != c.line):
					t.Fatalf("expected one reserved-name finding on line %d, got lines %v: %s", c.line, lines, describe(report))
				}
			})
		}
	}
}

func TestReservedNameAllowsOtherNames(t *testing.T) {
	e := newDokkuEnv(t)
	p := reservedPolicies(e)["dokku-app"]
	config := `upstream app-5000 { zone app-5000 64k; server 127.0.0.1:5000; }
limit_req_zone $binary_remote_addr zone=app-req:1m rate=1r/s;
limit_conn_zone $binary_remote_addr zone=app-conn:1m;
proxy_cache_path {cache}/p keys_zone=app-cache:1m;
lua_shared_dict app-dict 1m;
server {
  ssl_session_cache shared:app-ssl:1m;
  location / { proxy_pass http://app-5000; limit_req zone=app-req; limit_conn app-conn 1; proxy_cache app-cache; }
  location /self { proxy_pass http://dokku_app_5000; }
  location /grpc { grpc_pass grpc://dokku_app_5000; }
}
`
	report, err := e.check(t, p, "http", config)
	if err != nil || !report.Allowed {
		t.Fatalf("expected names without the prefix, and references to allowed names, to be allowed: %v %s", err, describe(report))
	}
}

func TestReservedNameNeedsPrefixes(t *testing.T) {
	e := newDokkuEnv(t)
	config := "upstream dokku_other_5000 { zone dokku_other_5000 64k; server 127.0.0.1:5000; }\n"
	for name, p := range map[string]*policy.Policy{
		"dokku-app":               e.app(true, false),
		"dokku-openresty-include": include(true, false),
	} {
		report, err := e.check(t, p, "http", config)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if hasRule(report, "reserved-name") {
			t.Errorf("%s: expected no reserved-name finding without reserved prefixes: %s", name, describe(report))
		}
	}
}

func TestReservedNameMessage(t *testing.T) {
	e := newDokkuEnv(t)
	report, err := e.check(t, reservedPolicies(e)["dokku-openresty-include"], "http", "upstream dokku_a_5000 { server 127.0.0.1:5000; }\n")
	if err != nil {
		t.Fatal(err)
	}
	want := `upstream declares the upstream name "dokku_a_5000", which starts with the reserved prefix "dokku_" in rules.reserved-name.prefixes`
	for _, f := range report.Findings {
		if f.RuleID == "reserved-name" {
			if f.Message != want {
				t.Errorf("message = %q, want %q", f.Message, want)
			}
			return
		}
	}
	t.Fatalf("expected a reserved-name finding: %s", describe(report))
}

func TestReservedNameReferenceMessage(t *testing.T) {
	e := newDokkuEnv(t)
	report, err := e.check(t, reservedPolicies(e)["dokku-app"], "http", "location / { proxy_pass http://dokku_b_5000; }\n")
	if err != nil {
		t.Fatal(err)
	}
	want := `proxy_pass refers to the upstream name "dokku_b_5000", which starts with the reserved prefix "dokku_" in rules.reserved-name.prefixes and is not in rules.reserved-name.allowed`
	for _, f := range report.Findings {
		if f.RuleID == "reserved-name" {
			if f.Message != want {
				t.Errorf("message = %q, want %q", f.Message, want)
			}
			return
		}
	}
	t.Fatalf("expected a reserved-name finding: %s", describe(report))
}

func TestReservedNameDokkuDefaultTemplate(t *testing.T) {
	e := newDokkuEnv(t)
	template, err := os.ReadFile("testdata/dokku-default.conf")
	if err != nil {
		t.Fatal(err)
	}
	e.write(t, "{base}/home/app/tls/server.crt", "crt")
	e.write(t, "{base}/home/app/tls/server.key", "key")
	config := strings.ReplaceAll(string(template), "/fixture", "{base}")
	p := presets.DokkuApp{
		ConfRoot:         e.confRoot,
		IncludeDirs:      []string{e.confRoot, e.confD},
		LogDir:           e.logDir,
		CacheDirs:        []string{e.cacheDir},
		ServeDirs:        []string{e.serveDir, e.mountDir},
		ReservedPrefixes: []string{"dokku_"},
		ReservedAllowed:  []string{"dokku_app_5000"},
	}.Policy()
	report, err := e.check(t, p, "http", config)
	if err != nil || !report.Allowed {
		t.Fatalf("expected the default template to pass with its names allowed: %v %s", err, describe(report))
	}

	p.Rules["reserved-name"].Options["allowed"] = []any{"dokku_other_5000"}
	report, err = e.check(t, p, "http", config)
	if err != nil {
		t.Fatal(err)
	}
	lines := []int{}
	for _, f := range report.Findings {
		if f.RuleID == "reserved-name" {
			lines = append(lines, f.Line)
		}
	}
	if len(lines) != 3 {
		t.Fatalf("expected the proxy_pass, upstream and zone of the default template to be refused when its names are not allowed, got %s", describe(report))
	}
}

func TestReservedNameDokkuRoutesTemplate(t *testing.T) {
	e := newDokkuEnv(t)
	template, err := os.ReadFile("testdata/dokku-default-routes.conf")
	if err != nil {
		t.Fatal(err)
	}
	e.write(t, "{base}/home/app/tls/server.crt", "crt")
	e.write(t, "{base}/home/app/tls/server.key", "key")
	config := strings.ReplaceAll(string(template), "/fixture", "{base}")
	p := presets.DokkuApp{
		ConfRoot:         e.confRoot,
		IncludeDirs:      []string{e.confRoot, e.confD},
		LogDir:           e.logDir,
		CacheDirs:        []string{e.cacheDir},
		ServeDirs:        []string{e.serveDir, e.mountDir},
		ReservedPrefixes: []string{"dokku_"},
		ReservedAllowed:  []string{"dokku_app_5000", "dokku_app_web_5000"},
	}.Policy()
	report, err := e.check(t, p, "http", config)
	if err != nil || !report.Allowed {
		t.Fatalf("expected the template with a route and a grpc server to pass with its names allowed: %v %s", err, describe(report))
	}

	p.Rules["reserved-name"].Options["allowed"] = []any{"dokku_app_5000"}
	report, err = e.check(t, p, "http", config)
	if err != nil {
		t.Fatal(err)
	}
	lines := []int{}
	for _, f := range report.Findings {
		if f.RuleID == "reserved-name" {
			lines = append(lines, f.Line)
		}
	}
	if len(lines) != 2 {
		t.Fatalf("expected the route's proxy_pass and upstream to be refused when the route name is not allowed, got %s", describe(report))
	}
}

func TestRedisPassUnixSocket(t *testing.T) {
	e := newDokkuEnv(t)
	for name, p := range map[string]*policy.Policy{
		"dokku-app":               e.app(true, false),
		"dokku-openresty-include": include(true, false),
	} {
		report, err := e.check(t, p, "http", "server { location / { set $redis_key $uri; redis_pass unix:/var/run/docker.sock; } }\n")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !hasRule(report, "unix-socket-upstream") {
			t.Errorf("%s: expected redis_pass to a unix socket to be refused: %s", name, describe(report))
		}
		report, err = e.check(t, p, "http", "server { location / { set $redis_key $uri; redis_pass 127.0.0.1:6379; } }\n")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if hasRule(report, "unix-socket-upstream") {
			t.Errorf("%s: expected redis_pass to an address to pass unix-socket-upstream: %s", name, describe(report))
		}
	}
}
