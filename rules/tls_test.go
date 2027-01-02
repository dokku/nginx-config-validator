package rules_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/rules"
)

// withTLS returns a setup that gives the policy a tls section
func withTLS(tls policy.TLS) func(p *policy.Policy) {
	return func(p *policy.Policy) {
		p.TLS = &tls
	}
}

// withTLSAndNginx returns a setup that gives the policy a tls section and an nginx.min
func withTLSAndNginx(tls policy.TLS, minimum string) func(p *policy.Policy) {
	return func(p *policy.Policy) {
		p.TLS = &tls
		p.Nginx.Min = minimum
	}
}

func TestTLSFloorProtocols(t *testing.T) {
	floor := withTLS(policy.TLS{})
	runRule(t, "tls-floor", []ruleCase{
		{name: "no tls section", config: "ssl_protocols TLSv1 TLSv1.2;\n"},
		{name: "old protocols", config: "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n", setup: floor, want: []want{{refuse, 1}}, message: "ssl_protocols TLSv1 TLSv1.1 TLSv1.2 enables TLSv1, TLSv1.1, below tls.min TLSv1.2; remove them or lower tls.min"},
		{name: "modern", config: "ssl_protocols TLSv1.2 TLSv1.3;\n", setup: floor},
		{name: "sslv3", config: "server {\n  ssl_protocols SSLv3 TLSv1.3;\n}\n", setup: floor, want: []want{{refuse, 2}}},
		{name: "proxy side", config: "server {\n  location / {\n    proxy_ssl_protocols TLSv1.1 TLSv1.2;\n  }\n}\n", setup: floor, want: []want{{refuse, 3}}},
		{name: "grpc and uwsgi", config: "grpc_ssl_protocols TLSv1;\nuwsgi_ssl_protocols TLSv1.1;\n", setup: floor, want: []want{{refuse, 1}, {refuse, 2}}},
		{name: "higher floor", config: "ssl_protocols TLSv1.2 TLSv1.3;\n", setup: withTLS(policy.TLS{Min: "TLSv1.3"}), want: []want{{refuse, 1}}, message: "below tls.min TLSv1.3"},
		{name: "lower floor", config: "ssl_protocols TLSv1.1 TLSv1.2;\n", setup: withTLS(policy.TLS{Min: "TLSv1.1"})},
		{name: "stream", config: "server {\n  listen 12345 ssl;\n  ssl_protocols TLSv1 TLSv1.2;\n}\n", context: "stream", setup: floor, want: []want{{refuse, 3}}},
		{name: "names without case", config: "ssl_protocols tlsv1 TLSv1.2;\n", setup: floor, want: []want{{refuse, 1}}, message: "enables tlsv1,"},
		{name: "sslv3 lower case", config: "proxy_ssl_protocols sslv3;\n", setup: floor, want: []want{{refuse, 1}}},
		{name: "floor written in lower case", config: "ssl_protocols TLSv1.2;\n", setup: withTLS(policy.TLS{Min: "tlsv1.3"}), want: []want{{refuse, 1}}},
	})
}

func TestTLSFloorConfCommands(t *testing.T) {
	floor := withTLS(policy.TLS{})
	runRule(t, "tls-floor", []ruleCase{
		{name: "no tls section", config: "ssl_conf_command Protocol TLSv1;\n"},
		{name: "protocol", config: "ssl_conf_command Protocol TLSv1;\n", setup: floor, want: []want{{refuse, 1}}, message: "ssl_conf_command Protocol sets the OpenSSL Protocol command"},
		{name: "min protocol lower case", config: "proxy_ssl_conf_command minprotocol TLSv1;\n", setup: floor, want: []want{{refuse, 1}}},
		{name: "max protocol", config: "grpc_ssl_conf_command MaxProtocol TLSv1.1;\n", setup: floor, want: []want{{refuse, 1}}},
		{name: "cipher string", config: "uwsgi_ssl_conf_command CipherString NULL-SHA256;\n", setup: floor, want: []want{{refuse, 1}}},
		{name: "ciphersuites", config: "ssl_conf_command Ciphersuites TLS_SHA256_SHA256;\n", setup: floor, want: []want{{refuse, 1}}},
		{name: "other command", config: "ssl_conf_command Options PrioritizeChaCha;\n", setup: floor},
	})
}

func TestTLSFloorCiphers(t *testing.T) {
	floor := withTLS(policy.TLS{})
	runRule(t, "tls-floor", []ruleCase{
		{name: "nginx default", config: "ssl_ciphers HIGH:!aNULL:!MD5;\n", setup: floor},
		{name: "rc4", config: "ssl_ciphers HIGH:RC4;\n", setup: floor, want: []want{{refuse, 1}}, message: "enables RC4; exclude them with !"},
		{name: "des name part", config: "ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:DES-CBC-SHA;\n", setup: floor, want: []want{{refuse, 1}}, message: "enables DES;"},
		{name: "3des name part", config: "ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA;\n", setup: floor, want: []want{{refuse, 1}}, message: "enables 3DES;"},
		{name: "des kill leaves 3des", config: "ssl_ciphers HIGH:DES-CBC3-SHA:!DES;\n", setup: floor, want: []want{{refuse, 1}}, message: "3DES"},
		{name: "3des killed", config: "ssl_ciphers HIGH:DES-CBC3-SHA:!3DES;\n", setup: floor},
		{name: "3des keyword", config: "ssl_ciphers HIGH:3DES;\n", setup: floor, want: []want{{refuse, 1}}},
		{name: "iana name", config: "ssl_ciphers TLS_RSA_WITH_3DES_EDE_CBC_SHA;\n", setup: floor, want: []want{{refuse, 1}}, message: "3DES"},
		{name: "iana null", config: "ssl_ciphers TLS_RSA_WITH_NULL_SHA256;\n", setup: floor, want: []want{{refuse, 1}}, message: "NULL"},
		{name: "kill matched with case", config: "ssl_ciphers HIGH:NULL:!null;\n", setup: floor, want: []want{{refuse, 1}}, message: "NULL"},
		{name: "rc4 kill with case", config: "ssl_ciphers RC4-SHA:!rc4;\n", setup: floor, want: []want{{refuse, 1}}},
		{name: "anonymous", config: "ssl_ciphers ADH-AES128-SHA:AECDH-AES128-SHA:aNULL+anon;\n", setup: floor, want: []want{{refuse, 1}}, message: "ADH, AECDH, aNULL, anon"},
		{name: "all", config: "ssl_ciphers ALL:!aNULL;\n", setup: floor, want: []want{{refuse, 1}}, message: "ALL"},
		{name: "complement of default", config: "ssl_ciphers HIGH:COMPLEMENTOFDEFAULT;\n", setup: floor, want: []want{{refuse, 1}}},
		{name: "seclevel 0", config: "ssl_ciphers HIGH:@SECLEVEL=0;\n", setup: floor, want: []want{{refuse, 1}}, message: "sets @SECLEVEL=0, which can let OpenSSL use ciphers and keys below its default security level; remove it or use @SECLEVEL=1 or higher"},
		{name: "seclevel 2", config: "ssl_ciphers HIGH:@SECLEVEL=2;\n", setup: floor},
		{name: "seclevel 0 attached", config: "ssl_ciphers HIGH@SECLEVEL=0;\n", setup: floor, want: []want{{refuse, 1}}, message: "@SECLEVEL=0"},
		{name: "seclevel 0 after a kill", config: "ssl_ciphers HIGH:!MD5@SECLEVEL=0;\n", setup: floor, want: []want{{refuse, 1}}},
		{name: "seclevel 0 after a removal", config: "ssl_ciphers HIGH:-MD5@SECLEVEL=0;\n", setup: floor, want: []want{{refuse, 1}}},
		{name: "seclevel 0 after a move", config: "ssl_ciphers HIGH:+AES@SECLEVEL=0;\n", setup: floor, want: []want{{refuse, 1}}},
		{name: "seclevel 0 after a name", config: "ssl_ciphers AES@SECLEVEL=0;\n", setup: floor, want: []want{{refuse, 1}}},
		{name: "seclevel with two digits", config: "ssl_ciphers HIGH:@SECLEVEL=05;\n", setup: floor, want: []want{{refuse, 1}}, message: "@SECLEVEL=05"},
		{name: "seclevel in lower case", config: "ssl_ciphers HIGH:@seclevel=0;\n", setup: floor, want: []want{{refuse, 1}}},
		{name: "unknown command", config: "ssl_ciphers HIGH:@FOO;\n", setup: floor, want: []want{{refuse, 1}}},
		{name: "seclevel 2 attached", config: "ssl_ciphers HIGH:!MD5@SECLEVEL=2;\n", setup: floor},
		{name: "weak name and seclevel attached", config: "ssl_ciphers RC4@SECLEVEL=0;\n", setup: floor, want: []want{{refuse, 1}, {refuse, 1}}},
		{name: "lowercase strength", config: "ssl_ciphers HIGH:@strength;\n", setup: floor, want: []want{{refuse, 1}}, message: "sets @strength, which is not an OpenSSL command tls-floor allows; remove it or write @STRENGTH or @SECLEVEL=1 to @SECLEVEL=5 exactly so"},
		{name: "seclevel and another command", config: "ssl_ciphers HIGH:@SECLEVEL=0:@FOO;\n", setup: floor, want: []want{{refuse, 1}, {refuse, 1}}},
		{name: "anon is not an alias", config: "ssl_ciphers HIGH:TLS_DH_anon_WITH_AES_128_CBC_SHA:!anon;\n", setup: floor, want: []want{{refuse, 1}}, message: "enables anon"},
		{name: "anull kill covers anonymous", config: "ssl_ciphers HIGH:ADH-AES256-SHA:AECDH-AES128-SHA:!aNULL;\n", setup: floor},
		{name: "enull kill covers null", config: "ssl_ciphers HIGH:NULL-SHA256:!eNULL;\n", setup: floor},
		{name: "strength sort", config: "ssl_ciphers HIGH:@STRENGTH;\n", setup: floor},
		{name: "letters inside a name", config: "ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:AESGCM;\n", setup: floor},
		{name: "null", config: "proxy_ssl_ciphers eNULL;\n", setup: floor, want: []want{{refuse, 1}}},
		{name: "anull lower case", config: "grpc_ssl_ciphers anull;\n", setup: floor, want: []want{{refuse, 1}}},
		{name: "export", config: "uwsgi_ssl_ciphers EXP-RC4-MD5;\n", setup: floor, want: []want{{refuse, 1}}, message: "EXP, RC4, MD5"},
		{name: "complement", config: "ssl_ciphers ALL:COMPLEMENTOFALL;\n", setup: floor, want: []want{{refuse, 1}}, message: "ALL, COMPLEMENTOFALL"},
		{name: "removed with minus", config: "ssl_ciphers HIGH:-RC4:-MD5;\n", setup: floor},
		{name: "moved with plus", config: "ssl_ciphers HIGH:+RC4;\n", setup: floor},
		{name: "killed later", config: "ssl_ciphers RC4-SHA:HIGH:!RC4;\n", setup: floor},
		{name: "combined with plus", config: "ssl_ciphers RSA+RC4;\n", setup: floor, want: []want{{refuse, 1}}},
		{name: "space separated", config: "ssl_ciphers \"HIGH MD5\";\n", setup: floor, want: []want{{refuse, 1}}},
		{name: "comma separated", config: "ssl_ciphers HIGH,aNULL;\n", setup: floor, want: []want{{refuse, 1}}},
	})
}

func TestTLSFloorDefaults(t *testing.T) {
	tls := policy.TLS{}
	httpServer := func(body string) string {
		return "http {\n  server {\n" + body + "  }\n}\n"
	}
	runRule(t, "tls-floor", []ruleCase{
		{name: "main, old nginx", config: httpServer("    listen 443 ssl;\n"), context: "main", setup: withTLSAndNginx(tls, "1.24.0"), want: []want{{refuse, 3}}, message: "nginx 1.24.0 then enables its default TLSv1 TLSv1.1 TLSv1.2 TLSv1.3, which holds TLSv1, TLSv1.1 below tls.min TLSv1.2; set ssl_protocols or raise nginx.min to 1.27.3"},
		{name: "main, default nginx.min", config: httpServer("    listen 443 ssl;\n"), context: "main", setup: withTLS(tls), want: []want{{refuse, 3}}},
		{name: "main, new nginx", config: httpServer("    listen 443 ssl;\n"), context: "main", setup: withTLSAndNginx(tls, "1.27.3")},
		{name: "main, floor above new default", config: httpServer("    listen 443 ssl;\n"), context: "main", setup: withTLSAndNginx(policy.TLS{Min: "TLSv1.3"}, "1.31.0"), want: []want{{refuse, 3}}, message: "raise nginx.min to a release whose default meets it"},
		{name: "main, set in the server", config: httpServer("    listen 443 ssl;\n    ssl_protocols TLSv1.2;\n"), context: "main", setup: withTLSAndNginx(tls, "1.18.0")},
		{name: "main, set in http", config: "http {\n  ssl_protocols TLSv1.2 TLSv1.3;\n  server {\n    listen 443 ssl;\n  }\n}\n", context: "main", setup: withTLSAndNginx(tls, "1.18.0")},
		{name: "main, set in an include", config: "http {\n  include {dir}/ssl.conf;\n  server {\n    listen 443 ssl;\n  }\n}\n", files: map[string]string{"ssl.conf": "ssl_protocols TLSv1.3;\n"}, context: "main", setup: withTLSAndNginx(tls, "1.18.0")},
		{name: "main, once per server", config: httpServer("    listen 443 ssl;\n    listen [::]:443 ssl;\n"), context: "main", setup: withTLSAndNginx(tls, "1.18.0"), want: []want{{refuse, 3}}},
		{name: "main, plain listen", config: httpServer("    listen 80;\n"), context: "main", setup: withTLSAndNginx(tls, "1.18.0")},
		{name: "main, ssl on", config: httpServer("    listen 443;\n    ssl on;\n"), context: "main", setup: withTLSAndNginx(tls, "1.18.0"), want: []want{{refuse, 4}}},
		{name: "main, https upstream", config: httpServer("    location / {\n      proxy_pass https://203.0.113.5;\n    }\n"), context: "main", setup: withTLSAndNginx(tls, "1.18.0"), want: []want{{refuse, 4}}, message: "without proxy_ssl_protocols in effect"},
		{name: "main, https upstream with protocols", config: httpServer("    proxy_ssl_protocols TLSv1.2;\n    location / {\n      proxy_pass https://203.0.113.5;\n    }\n"), context: "main", setup: withTLSAndNginx(tls, "1.18.0")},
		{name: "main, http upstream", config: httpServer("    location / {\n      proxy_pass http://203.0.113.5;\n    }\n"), context: "main", setup: withTLSAndNginx(tls, "1.18.0")},
		{name: "main, grpcs upstream", config: httpServer("    location / {\n      grpc_pass grpcs://203.0.113.5:443;\n    }\n"), context: "main", setup: withTLSAndNginx(tls, "1.18.0"), want: []want{{refuse, 4}}, message: "grpc_ssl_protocols"},
		{name: "main, suwsgi upstream", config: httpServer("    location / {\n      uwsgi_pass suwsgi://203.0.113.5:3031;\n    }\n"), context: "main", setup: withTLSAndNginx(tls, "1.18.0"), want: []want{{refuse, 4}}},
		{name: "main, stream proxy_ssl", config: "stream {\n  server {\n    listen 12345;\n    proxy_pass 203.0.113.5:443;\n    proxy_ssl on;\n  }\n}\n", context: "main", setup: withTLSAndNginx(tls, "1.18.0"), want: []want{{refuse, 5}}},
		{name: "fragment, unset not checked", config: "server {\n  listen 443 ssl;\n}\n", setup: withTLSAndNginx(tls, "1.18.0")},
		{name: "fragment, old parent protocols", config: "server {\n  listen 443 ssl;\n}\n", setup: withTLS(policy.TLS{ParentProtocols: []string{"TLSv1", "TLSv1.2"}}), want: []want{{refuse, 2}}, message: "inherits TLSv1 TLSv1.2 from tls.parent_protocols"},
		{name: "fragment, parent protocols in lower case", config: "server {\n  listen 443 ssl;\n}\n", setup: withTLS(policy.TLS{ParentProtocols: []string{"tlsv1", "tlsv1.2"}}), want: []want{{refuse, 2}}},
		{name: "fragment, modern parent protocols", config: "server {\n  listen 443 ssl;\n}\n", setup: withTLS(policy.TLS{ParentProtocols: []string{"TLSv1.2", "TLSv1.3"}})},
		{name: "fragment, set in the fragment", config: "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n}\n", setup: withTLS(policy.TLS{ParentProtocols: []string{"TLSv1"}})},
		{name: "fragment, parent protocols only for the server side", config: "location / {\n  proxy_pass https://203.0.113.5;\n}\n", context: "server", setup: withTLS(policy.TLS{ParentProtocols: []string{"TLSv1"}})},
		{name: "main, shares an ssl address and port", config: "http {\n  server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.2;\n  }\n  server {\n    listen *:443;\n  }\n}\n", context: "main", setup: withTLSAndNginx(tls, "1.18.0"), want: []want{{refuse, 7}}, message: "another listen on the same address and port uses ssl"},
		{name: "main, ipv6 wildcard is another socket", config: "http {\n  server {\n    listen 8443 ssl;\n    ssl_protocols TLSv1.2;\n  }\n  server {\n    listen [::]:8443;\n  }\n}\n", context: "main", setup: withTLSAndNginx(tls, "1.18.0")},
		{name: "main, ipv6 wildcard shared", config: "http {\n  server {\n    listen [::]:8443 ssl;\n    ssl_protocols TLSv1.2;\n  }\n  server {\n    listen [::]:8443;\n  }\n}\n", context: "main", setup: withTLSAndNginx(tls, "1.18.0"), want: []want{{refuse, 7}}},
		{name: "main, ipv4 wildcard forms shared", config: "http {\n  server {\n    listen 0.0.0.0:8443 ssl;\n    ssl_protocols TLSv1.2;\n  }\n  server {\n    listen 8443;\n  }\n}\n", context: "main", setup: withTLSAndNginx(tls, "1.18.0"), want: []want{{refuse, 7}}},
		{name: "main, unix sockets by path", config: "http {\n  server {\n    listen unix:/tmp/b ssl;\n    ssl_protocols TLSv1.2;\n  }\n  server {\n    listen unix:/tmp/a;\n  }\n}\n", context: "main", setup: withTLSAndNginx(tls, "1.18.0")},
		{name: "main, unix socket shared", config: "http {\n  server {\n    listen unix:/tmp/b ssl;\n    ssl_protocols TLSv1.2;\n  }\n  server {\n    listen unix:/tmp/b;\n  }\n}\n", context: "main", setup: withTLSAndNginx(tls, "1.18.0"), want: []want{{refuse, 7}}},
		{name: "main, other port", config: "http {\n  server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.2;\n  }\n  server {\n    listen 80;\n  }\n}\n", context: "main", setup: withTLSAndNginx(tls, "1.18.0")},
		{name: "main, stream port is another socket", config: "http {\n  server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.2;\n  }\n}\nstream {\n  server {\n    listen 443;\n    proxy_pass 203.0.113.5:443;\n  }\n}\n", context: "main", setup: withTLSAndNginx(tls, "1.18.0")},
		{name: "main, http ssl on, protocols in the server", config: "http {\n  ssl on;\n  server {\n    listen 443;\n    ssl_protocols TLSv1.2;\n  }\n}\n", context: "main", setup: withTLSAndNginx(tls, "1.18.0")},
		{name: "main, http ssl on, off in the server", config: "http {\n  ssl on;\n  server {\n    listen 443;\n    ssl off;\n  }\n}\n", context: "main", setup: withTLSAndNginx(tls, "1.18.0")},
		{name: "main, http ssl on", config: "http {\n  ssl on;\n  server {\n    listen 443;\n  }\n}\n", context: "main", setup: withTLSAndNginx(tls, "1.18.0"), want: []want{{refuse, 3}}, message: "(it inherits ssl on)"},
		{name: "main, stream proxy_ssl per server", config: "stream {\n  proxy_ssl on;\n  server {\n    listen 1;\n    proxy_pass 203.0.113.5:443;\n    proxy_ssl_protocols TLSv1.2;\n  }\n  server {\n    listen 2;\n    proxy_pass 203.0.113.5:443;\n    proxy_ssl off;\n  }\n  server {\n    listen 3;\n    proxy_pass 203.0.113.5:443;\n  }\n}\n", context: "main", setup: withTLSAndNginx(tls, "1.18.0"), want: []want{{refuse, 13}}},
		{name: "main, mail starttls", config: "mail {\n  server {\n    listen 143;\n    protocol imap;\n    starttls on;\n  }\n  server {\n    listen 110;\n    protocol pop3;\n    starttls only;\n  }\n  server {\n    listen 25;\n    protocol smtp;\n    starttls off;\n  }\n}\n", context: "main", setup: withTLSAndNginx(tls, "1.18.0"), want: []want{{refuse, 5}, {refuse, 10}}},
		{name: "declared main but a fragment", config: "server {\n  listen 443 ssl;\n}\n", context: "main", setup: withTLSAndNginx(tls, "1.18.0")},
	})
}

func TestTLSFloorUpstreamVerify(t *testing.T) {
	verify := withTLS(policy.TLS{RequireUpstreamVerify: true, ParentProtocols: []string{"TLSv1.2"}})
	location := func(body string) string {
		return "server {\n  location / {\n" + body + "  }\n}\n"
	}
	runRule(t, "tls-floor", []ruleCase{
		{name: "not required", config: location("    proxy_pass https://203.0.113.5;\n"), setup: withTLS(policy.TLS{})},
		{name: "missing", config: location("    proxy_pass https://203.0.113.5;\n"), setup: verify, want: []want{{refuse, 3}}, message: "connects over TLS without proxy_ssl_verify on, so nginx does not check the upstream's certificate; set proxy_ssl_verify on, or set tls.require_upstream_verify to false"},
		{name: "on in the location", config: location("    proxy_ssl_verify on;\n    proxy_pass https://203.0.113.5;\n"), setup: verify},
		{name: "on in the server", config: "server {\n  proxy_ssl_verify on;\n  location / {\n    proxy_pass HTTPS://203.0.113.5;\n  }\n}\n", setup: verify},
		{name: "off in the location overrides the server", config: "server {\n  proxy_ssl_verify on;\n  location / {\n    proxy_ssl_verify off;\n    proxy_pass https://203.0.113.5;\n  }\n}\n", setup: verify, want: []want{{refuse, 5}}},
		{name: "on at the top level", config: "proxy_ssl_verify on;\n" + location("    proxy_pass https://203.0.113.5;\n"), setup: verify},
		{name: "in an if block", config: "server {\n  location / {\n    proxy_ssl_verify on;\n    if ($arg_x) {\n      proxy_pass https://203.0.113.5;\n    }\n  }\n}\n", setup: verify},
		{name: "plain http", config: location("    proxy_pass http://203.0.113.5;\n"), setup: verify},
		{name: "variable scheme is left to proxy-pass-variable-scheme", config: location("    proxy_pass $scheme://203.0.113.5;\n"), setup: verify},
		{name: "grpcs", config: location("    grpc_pass grpcs://203.0.113.5:443;\n"), setup: verify, want: []want{{refuse, 3}}, message: "grpc_ssl_verify"},
		{name: "grpcs verified", config: location("    grpc_ssl_verify on;\n    grpc_pass grpcs://203.0.113.5:443;\n"), setup: verify},
		{name: "suwsgi", config: location("    uwsgi_pass suwsgi://203.0.113.5:3031;\n"), setup: verify, want: []want{{refuse, 3}}},
		{name: "stream proxy_ssl", config: "server {\n  listen 12345;\n  proxy_pass 203.0.113.5:443;\n  proxy_ssl on;\n}\n", context: "stream", setup: verify, want: []want{{refuse, 4}}},
		{name: "stream block proxy_ssl, verified in the server", config: "proxy_ssl on;\nserver {\n  listen 12345;\n  proxy_pass 203.0.113.5:443;\n  proxy_ssl_verify on;\n}\n", context: "stream", setup: verify},
		{name: "stream block proxy_ssl, off in the server", config: "proxy_ssl on;\nserver {\n  listen 12345;\n  proxy_pass 203.0.113.5:443;\n  proxy_ssl off;\n}\n", context: "stream", setup: verify},
		{name: "stream block proxy_ssl, unverified server", config: "proxy_ssl on;\nserver {\n  listen 12345;\n  proxy_pass 203.0.113.5:443;\n}\n", context: "stream", setup: verify, want: []want{{refuse, 2}}, message: "(it inherits proxy_ssl on)"},
		{name: "stream verified", config: "server {\n  listen 12345;\n  proxy_pass 203.0.113.5:443;\n  proxy_ssl on;\n  proxy_ssl_verify on;\n}\n", context: "stream", setup: verify},
	})
}

func TestTLSFloorGathersEachBlockOnce(t *testing.T) {
	visits, restore := rules.CountVisits("tls-floor.settings")
	defer restore()
	counts := []int{}
	for _, n := range []int{100, 400} {
		*visits = 0
		var b strings.Builder
		b.WriteString("server {\n")
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "  add_header X-%d 1;\n", i)
		}
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "  location /l%d {\n    proxy_pass https://203.0.113.5;\n  }\n", i)
		}
		b.WriteString("}\n")
		p := isolated("tls-floor")
		p.TLS = &policy.TLS{RequireUpstreamVerify: true}
		report, _ := checkConfig(t, p, "http", b.String(), nil)
		if len(report.Findings) != n {
			t.Fatalf("each location should be reported, got %d of %d", len(report.Findings), n)
		}
		counts = append(counts, *visits)
	}
	if counts[1] > counts[0]*5 {
		t.Errorf("gathering settings visited %d statements, then %d for four times the config", counts[0], counts[1])
	}
}

func TestTLSFloorGathersSocketsOnce(t *testing.T) {
	visits, restore := rules.CountVisits("tls-floor.sockets")
	defer restore()
	counts := []int{}
	for _, n := range []int{100, 400} {
		*visits = 0
		var b strings.Builder
		b.WriteString("http {\n  ssl on;\n")
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "  server {\n    listen %d;\n    ssl_protocols TLSv1.2;\n  }\n", 1000+i)
		}
		b.WriteString("}\n")
		p := isolated("tls-floor")
		p.TLS = &policy.TLS{}
		p.Nginx.Min = "1.18.0"
		report, _ := checkConfig(t, p, "main", b.String(), nil)
		if len(report.Findings) != 0 {
			t.Fatalf("no server should be reported, got %+v", report.Findings)
		}
		counts = append(counts, *visits)
	}
	if counts[1] > counts[0]*5 {
		t.Errorf("gathering ssl sockets visited %d statements, then %d for four times the config", counts[0], counts[1])
	}
}
