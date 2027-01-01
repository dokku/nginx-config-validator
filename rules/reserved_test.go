package rules

import (
	"strings"
	"testing"
)

func TestHasNamePrefix(t *testing.T) {
	for _, c := range []struct {
		name, prefix string
		fold, want   bool
	}{
		{"dokku_a", "dokku_", false, true},
		{"DOKKU_a", "dokku_", false, false},
		{"DOKKU_a", "dokku_", true, true},
		{"dokku", "dokku_", true, false},
		{"app_dokku_a", "dokku_", false, false},
		{"\xc4\xb0okku_a", "iokku_", true, false},
	} {
		if got := hasNamePrefix(c.name, c.prefix, c.fold); got != c.want {
			t.Errorf("hasNamePrefix(%q, %q, %v) = %v, want %v", c.name, c.prefix, c.fold, got, c.want)
		}
	}
}

func TestReservedNameArgs(t *testing.T) {
	for _, c := range []struct {
		args []string
		want []string
	}{
		{[]string{"upstream", "dokku_a"}, []string{"upstream dokku_a"}},
		{[]string{"ssl_session_cache", "builtin:1000", "shared:a:1m", "shared:b:1m"}, []string{"zone a", "zone b"}},
		{[]string{"ssl_session_cache", "off"}, nil},
		{[]string{"ssl_ocsp_cache", "shared:a:1m"}, []string{"zone a"}},
		{[]string{"limit_req_zone", "zone=k:1m", "zone=a:1m", "rate=1r/s"}, []string{"zone a"}},
		{[]string{"proxy_cache_path", "/c", "levels=1:2", "keys_zone=a:1m"}, []string{"zone a"}},
		{[]string{"sticky", "cookie", "zone=a:1m"}, nil},
		{[]string{"sticky", "learn", "zone=a:1m"}, []string{"zone a"}},
		{[]string{"js_shared_dict_zone", "zone=a"}, []string{"zone a"}},
		{[]string{"lua_shared_dict", "a", "1m"}, []string{"zone a"}},
		{[]string{"zone", "a"}, []string{"zone a"}},
		{[]string{"proxy_pass", "http://a:80/x"}, []string{"upstream a reference"}},
		{[]string{"proxy_pass", "http://unix:/a.sock"}, nil},
		{[]string{"proxy_pass", "http://UNIX:/a.sock"}, nil},
		{[]string{"proxy_pass", "http://a$x"}, []string{"upstream a reference variable"}},
		{[]string{"proxy_pass", "http://a/$uri"}, []string{"upstream a reference"}},
		{[]string{"proxy_pass", "http://a?x=$arg_x"}, []string{"upstream a reference"}},
		{[]string{"proxy_pass", "http://a$uri"}, []string{"upstream a reference variable"}},
		{[]string{"proxy_pass", "http://127.0.0.1:5000$request_uri"}, []string{"upstream 127.0.0.1 reference"}},
		{[]string{"proxy_pass", "http$x"}, []string{"upstream  reference variable"}},
		{[]string{"proxy_pass", "h$x"}, []string{"upstream  reference variable"}},
		{[]string{"proxy_pass", "http:/$x"}, []string{"upstream  reference variable"}},
		{[]string{"proxy_pass", "HTTP:$x"}, []string{"upstream  reference variable"}},
		{[]string{"proxy_pass", "http$s://a"}, []string{"upstream  reference variable"}},
		{[]string{"grpc_pass", "grpc:$x"}, []string{"upstream  reference variable"}},
		{[]string{"uwsgi_pass", "uwsgi:/$x"}, []string{"upstream  reference variable"}},
		{[]string{"proxy_pass", "a$x"}, []string{"upstream a reference variable"}},
		{[]string{"uwsgi_pass", "suwsgi://a"}, []string{"upstream a reference"}},
		{[]string{"redis_pass", "a"}, []string{"upstream a reference"}},
		{[]string{"tunnel_pass"}, []string{"upstream  reference variable"}},
		{[]string{"limit_req", "zone=a", "burst=5"}, []string{"zone a reference"}},
		{[]string{"limit_conn", "a", "1"}, []string{"zone a reference"}},
		{[]string{"proxy_cache", "off"}, nil},
		{[]string{"proxy_cache", "a$x"}, []string{"zone a reference variable"}},
	} {
		n := &Node{Statement: statement(c.args[0], c.args[1:]...)}
		got := []string{}
		for _, name := range reservedNameArgs(n) {
			text := name.kind + " " + name.value
			if name.reference {
				text += " reference"
			}
			if name.variable {
				text += " variable"
			}
			got = append(got, text)
		}
		if c.want == nil {
			c.want = []string{}
		}
		if strings.Join(got, ", ") != strings.Join(c.want, ", ") || len(got) != len(c.want) {
			t.Errorf("%v: got %q, want %q", c.args, got, c.want)
		}
	}
}

func TestMayStartWith(t *testing.T) {
	for _, c := range []struct {
		literal, prefix string
		fold, want      bool
	}{
		{"", "dokku_", false, true},
		{"dok", "dokku_", false, true},
		{"DOK", "dokku_", true, true},
		{"DOK", "dokku_", false, false},
		{"dokku_a", "dokku_", false, true},
		{"app_", "dokku_", false, false},
	} {
		if got := mayStartWith(c.literal, c.prefix, c.fold); got != c.want {
			t.Errorf("mayStartWith(%q, %q, %v) = %v, want %v", c.literal, c.prefix, c.fold, got, c.want)
		}
	}
}
