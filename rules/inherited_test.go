package rules

import "testing"

func TestMayBeInherited(t *testing.T) {
	for name, want := range map[string]bool{
		"deny":                 true,
		"auth_basic":           true,
		"resolver":             true,
		"add_header":           true,
		"ssl_session_cache":    true,
		"types":                true,
		"server":               false,
		"upstream":             false,
		"map":                  false,
		"geo":                  false,
		"split_clients":        false,
		"limit_req_zone":       false,
		"limit_conn_zone":      false,
		"proxy_cache_path":     false,
		"log_format":           false,
		"lua_shared_dict":      false,
		"js_shared_dict_zone":  false,
		"map_hash_bucket_size": false,
		"include":              false,
		"return":               false,
		"location":             false,
		"geoip2":               false,
		"subs_filter":          true,
		"auth_pam":             true,
	} {
		if got := mayBeInherited(name); got != want {
			t.Errorf("mayBeInherited(%q) = %v, want %v", name, got, want)
		}
	}
}
