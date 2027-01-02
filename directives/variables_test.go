package directives

import "testing"

func TestFixedVariable(t *testing.T) {
	cases := []struct {
		name    string
		stream  bool
		min     string
		builtin bool
	}{
		{"host", false, "", true},
		{"HOST", false, "", true},
		{"uri", false, "", true},
		{"document_root", false, "", true},
		{"args", false, "", false},
		{"limit_rate", false, "", false},
		{"http_x_forwarded_for", false, "", true},
		{"http_x_custom", false, "", false},
		{"http_", false, "", false},
		{"evil", false, "", false},
		{"connection_time", false, "", false},
		{"connection_time", false, "1.19.10", true},
		{"is_request_port", false, "1.29.2", false},
		{"is_request_port", false, "1.29.3", true},
		{"proxy_internal_connection", false, "1.29.4", false},
		{"proxy_internal_connection", false, "1.99.0", false},
		{"host", false, "1.99.0", true},
		{"ssl_preread_server_name", true, "", true},
		{"ssl_preread_server_name", false, "", false},
		{"request_uri", true, "", false},
		{"host", false, "not-a-version", false},
	}
	for _, c := range cases {
		if got := FixedVariable(c.name, c.stream, c.min); got != c.builtin {
			t.Errorf("FixedVariable(%q, %t, %q) = %t, want %t", c.name, c.stream, c.min, got, c.builtin)
		}
	}
}

func TestBuiltinName(t *testing.T) {
	cases := []struct {
		name    string
		stream  bool
		builtin bool
	}{
		{"host", false, true},
		{"HOST", false, true},
		{"args", false, true},
		{"limit_rate", false, true},
		{"connection_time", false, true},
		{"http_upgrade", false, true},
		{"HTTP_Upgrade", false, true},
		{"http_", false, true},
		{"arg_p", false, true},
		{"cookie_s", false, true},
		{"sent_http_x", false, true},
		{"upstream_http_x", false, true},
		{"upstream_cookie_x", false, true},
		{"sent_trailer_x", false, true},
		{"proxy_protocol_tlv_x", false, true},
		{"app_upgrade", false, false},
		{"connection_upgrade", false, false},
		{"http", false, false},
		{"ssl_preread_server_name", false, false},
		{"ssl_preread_server_name", true, true},
		{"request_uri", true, false},
		{"invalid_referer", false, true},
		{"uid_reset", false, true},
		{"uid_got", false, true},
		{"uid_set", false, true},
		{"secure_link", false, true},
		{"secure_link_expires", false, true},
		{"gzip_ratio", false, true},
		{"slice_range", false, true},
	}
	for _, c := range cases {
		if got := BuiltinName(c.name, c.stream); got != c.builtin {
			t.Errorf("BuiltinName(%q, %t) = %t, want %t", c.name, c.stream, got, c.builtin)
		}
	}
}
