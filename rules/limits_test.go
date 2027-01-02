package rules_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/paths"
	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/presets"
	"github.com/dokku/nginx-config-validator/rules"
)

// withLimits returns a setup that sets the policy's limits section
func withLimits(limits policy.Limits) func(p *policy.Policy) {
	return func(p *policy.Policy) {
		p.Limits = &limits
	}
}

func TestZoneSize(t *testing.T) {
	perDirective := withLimits(policy.Limits{Zones: map[string]string{
		"proxy_cache_path": "64m", "limit_req_zone": "16m", "limit_conn_zone": "16m", "ssl_session_cache": "32m",
		"ssl_ocsp_cache": "1m", "zone": "1m", "lua_shared_dict": "8m", "js_shared_dict_zone": "1m", "sticky": "1m",
	}})
	total := withLimits(policy.Limits{ZonesTotal: "20m"})
	runRule(t, "zone-size", []ruleCase{
		{name: "no limits section", config: "limit_req_zone $binary_remote_addr zone=one:1g rate=1r/s;\n"},
		{name: "limits without zone limits", config: "limit_req_zone $binary_remote_addr zone=one:1g rate=1r/s;\n", setup: withLimits(policy.Limits{Sizes: map[string]string{"max_size": "1g"}})},
		{name: "within the limit", config: "limit_req_zone $binary_remote_addr zone=one:16m rate=1r/s;\n", setup: perDirective},
		{name: "limit_req_zone above the limit", config: "limit_req_zone $binary_remote_addr zone=one:17m rate=1r/s;\n", setup: perDirective, want: []want{{refuse, 1}},
			message: "limit_req_zone zone=one:17m declares the zone one of 17m, above limits.zones.limit_req_zone 16m; raise limits.zones.limit_req_zone to allow it"},
		{name: "keys_zone above the limit", config: "proxy_cache_path /var/cache/nginx/app keys_zone=app:65m max_size=1g;\n", setup: perDirective, want: []want{{refuse, 1}}},
		{name: "ssl_session_cache shared above the limit", config: "server {\n  ssl_session_cache builtin:1000 shared:SSL:33m;\n}\n", setup: perDirective, want: []want{{refuse, 2}}},
		{name: "ssl_session_cache without a shared zone", config: "server {\n  ssl_session_cache builtin:100000;\n  ssl_session_cache off;\n}\n", setup: perDirective},
		{name: "ssl_ocsp_cache above the limit", config: "server {\n  ssl_ocsp_cache shared:OCSP:2m;\n}\n", setup: perDirective, want: []want{{refuse, 2}}},
		{name: "upstream zone above the limit", config: "upstream app {\n  zone app 2m;\n  server 127.0.0.1:5000;\n}\n", setup: perDirective, want: []want{{refuse, 2}}},
		{name: "upstream zone without a size", config: "upstream app {\n  zone app;\n  server 127.0.0.1:5000;\n}\n", setup: perDirective},
		{name: "stream upstream zone above the limit", context: "stream", config: "upstream app {\n  zone app 2m;\n  server 127.0.0.1:5000;\n}\n", setup: perDirective, want: []want{{refuse, 2}}},
		{name: "stream limit_conn_zone above the limit", context: "stream", config: "limit_conn_zone $binary_remote_addr zone=addr:17m;\n", setup: perDirective, want: []want{{refuse, 1}}},
		{name: "lua_shared_dict above the limit", config: "lua_shared_dict cache 9m;\n", setup: perDirective, want: []want{{refuse, 1}}},
		{name: "js_shared_dict_zone above the limit", config: "js_shared_dict_zone zone=kv:2m timeout=60s;\n", setup: perDirective, want: []want{{refuse, 1}}},
		{name: "sticky learn above the limit", config: "upstream app {\n  server 127.0.0.1:5000;\n  sticky learn create=$upstream_cookie_s lookup=$cookie_s zone=s:2m;\n}\n", setup: perDirective, want: []want{{refuse, 3}}},
		{name: "a variable in a zone size", config: "lua_shared_dict cache $size;\n", setup: perDirective, want: []want{{refuse, 1}}, message: "uses a variable"},
		{name: "an unreadable size no limit applies to", config: "limit_req_zone $binary_remote_addr zone=one rate=1r/s;\n", setup: withLimits(policy.Limits{Zones: map[string]string{"lua_shared_dict": "8m"}})},
		{name: "an unreadable zone size", config: "limit_req_zone $binary_remote_addr zone=one rate=1r/s;\n", setup: perDirective, want: []want{{refuse, 1}}, message: "cannot read"},
		{name: "a variable with only zones_total set", config: "lua_shared_dict cache $size;\n", setup: total, want: []want{{refuse, 1}}, message: "limits.zones_total"},
		{name: "two zones that each fit but exceed zones_total", config: "limit_req_zone $binary_remote_addr zone=one:10m rate=1r/s;\nlimit_conn_zone $binary_remote_addr zone=two:11m;\n", setup: total, want: []want{{refuse, 2}},
			message: "limit_conn_zone declares the zone two, which brings the shared memory the config declares to 21m, above limits.zones_total 20m; raise limits.zones_total to allow it"},
		{name: "ssl_session_cache in two servers counted once", config: "server {\n  ssl_session_cache shared:SSL:10m;\n}\nserver {\n  ssl_session_cache shared:SSL:10m;\n}\n", setup: total},
		{name: "a zone repeated counts its largest size", config: "server {\n  ssl_session_cache shared:SSL:15m;\n}\nserver {\n  ssl_session_cache shared:SSL:10m;\n}\nlua_shared_dict x 6m;\n", setup: total, want: []want{{refuse, 7}}},
		{name: "one name in two directives counts twice", config: "limit_req_zone $binary_remote_addr zone=one:10m rate=1r/s;\nlimit_conn_zone $binary_remote_addr zone=one:11m;\n", setup: total, want: []want{{refuse, 2}}},
		{name: "upstream zone, ssl_ocsp_cache and lua_shared_dict counted toward zones_total", config: "upstream app {\n  zone app 7m;\n  server 127.0.0.1:5000;\n}\nserver {\n  ssl_ocsp_cache shared:OCSP:7m;\n}\nlua_shared_dict cache 7m;\n", setup: total, want: []want{{refuse, 8}}},
		{name: "stream limit_conn_zone counted toward zones_total", context: "stream", config: "limit_conn_zone $binary_remote_addr zone=addr:21m;\n", setup: total, want: []want{{refuse, 1}}},
		{name: "exactly zones_total", config: "limit_req_zone $binary_remote_addr zone=one:10m rate=1r/s;\nlimit_conn_zone $binary_remote_addr zone=two:10m;\n", setup: total},
		{name: "map entries are not zones", config: "map $uri $x {\n  lua_shared_dict 1g;\n}\n", setup: perDirective},
		{name: "warn action", config: "lua_shared_dict cache 9m;\n", setup: func(p *policy.Policy) { perDirective(p); setAction("zone-size", warn)(p) }, want: []want{{warn, 1}}},
	})
}

func TestZoneSizeTotalDoesNotOverflow(t *testing.T) {
	runRule(t, "zone-size", []ruleCase{
		{name: "sizes past int64", config: "lua_shared_dict a 5000000000g;\nlua_shared_dict b 5000000000g;\n", setup: withLimits(policy.Limits{ZonesTotal: "8000000000g"}), want: []want{{refuse, 2}}},
	})
}

func TestZonesTotalForcesUnknownDirective(t *testing.T) {
	config := "some_module_zone name 1g;\n"
	p := isolated("zone-size")
	p.Limits = &policy.Limits{ZonesTotal: "128m"}
	report, _ := checkConfig(t, p, "http", config, nil)
	if report.Allowed || len(report.Findings) != 1 || report.Findings[0].RuleID != "unknown-directive" || report.Findings[0].Action != refuse {
		t.Fatalf("an unknown directive should be refused by unknown-directive when limits.zones_total is set, even when it is off: %+v", report.Findings)
	}
	if !strings.Contains(report.Findings[0].Message, "limits.zones_total") {
		t.Errorf("the message should say why the directive is refused: %q", report.Findings[0].Message)
	}
	p.Limits = &policy.Limits{Zones: map[string]string{"lua_shared_dict": "1m"}}
	report, _ = checkConfig(t, p, "http", config, nil)
	if !report.Allowed {
		t.Errorf("without limits.zones_total, unknown-directive stays off: %+v", report.Findings)
	}
}

func TestSizeLimit(t *testing.T) {
	sizes := withLimits(policy.Limits{Sizes: map[string]string{
		"client_max_body_size": "100m", "proxy_buffer_size": "16k", "proxy_buffers": "4m", "proxy_busy_buffers_size": "32k",
		"large_client_header_buffers": "64k", "max_size": "1g",
	}})
	cacheTotal := withLimits(policy.Limits{CacheMaxSizeTotal: "2g"})
	runRule(t, "size-limit", []ruleCase{
		{name: "no limits section", config: "client_max_body_size 0;\nproxy_cache_path /var/cache/nginx/a keys_zone=a:1m;\n"},
		{name: "within the limits", config: "client_max_body_size 100m;\nproxy_buffer_size 16k;\nproxy_buffers 8 512k;\nproxy_busy_buffers_size 32k;\nlarge_client_header_buffers 4 16k;\nproxy_cache_path /var/cache/nginx/a keys_zone=a:1m max_size=1g;\n", setup: sizes},
		{name: "client_max_body_size above the limit", config: "client_max_body_size 101m;\n", setup: sizes, want: []want{{refuse, 1}},
			message: "client_max_body_size 101m is 101m, above limits.sizes.client_max_body_size 100m; raise limits.sizes.client_max_body_size to allow it"},
		{name: "client_max_body_size 0 with a limit", config: "client_max_body_size 0;\n", setup: sizes, want: []want{{refuse, 1}}, message: "turns off nginx's limit on request bodies"},
		{name: "client_max_body_size 0 without a limit for it", config: "client_max_body_size 0;\n", setup: withLimits(policy.Limits{Sizes: map[string]string{"proxy_buffers": "4m"}})},
		{name: "proxy_buffers count times size", config: "proxy_buffers 9 512k;\n", setup: sizes, want: []want{{refuse, 1}}, message: "proxy_buffers 9 512k is 4608k"},
		{name: "large_client_header_buffers count times size", config: "server {\n  large_client_header_buffers 5 16k;\n}\n", setup: sizes, want: []want{{refuse, 2}}},
		{name: "proxy_buffer_size above the limit", config: "server {\n  location / {\n    proxy_buffer_size 32k;\n  }\n}\n", setup: sizes, want: []want{{refuse, 3}}},
		{name: "proxy_busy_buffers_size above the limit", config: "proxy_busy_buffers_size 64k;\n", setup: sizes, want: []want{{refuse, 1}}},
		{name: "a variable in a capped value", config: "client_max_body_size $size;\n", setup: sizes, want: []want{{refuse, 1}}, message: "uses a variable, which cannot be checked against limits.sizes.client_max_body_size"},
		{name: "a variable in a buffer count", config: "proxy_buffers $n 4k;\n", setup: sizes, want: []want{{refuse, 1}}, message: "uses a variable"},
		{name: "an unreadable buffer count", config: "proxy_buffers 4k 4k;\n", setup: sizes, want: []want{{refuse, 1}}, message: "number of buffers"},
		{name: "a buffer count past int64", config: "proxy_buffers 99999999999999999999 4k;\n", setup: sizes, want: []want{{refuse, 1}}, message: "is more than can be counted, above limits.sizes.proxy_buffers 4m"},
		{name: "cache path without max_size under a limit", config: "proxy_cache_path /var/cache/nginx/a keys_zone=a:1m;\n", setup: sizes, want: []want{{refuse, 1}},
			message: "proxy_cache_path /var/cache/nginx/a has no max_size=, so nginx lets the cache grow without limit; add a max_size= that limits.sizes.max_size allows"},
		{name: "cache path max_size above the limit", config: "fastcgi_cache_path /var/cache/nginx/a keys_zone=a:1m max_size=2g;\n", setup: sizes, want: []want{{refuse, 1}}, message: "has max_size=2g, above limits.sizes.max_size 1g"},
		{name: "a variable in max_size", config: "uwsgi_cache_path /var/cache/nginx/a keys_zone=a:1m max_size=$m;\n", setup: sizes, want: []want{{refuse, 1}}, message: "uses a variable"},
		{name: "cache path without max_size under a total", config: "scgi_cache_path /var/cache/nginx/a keys_zone=a:1m;\n", setup: cacheTotal, want: []want{{refuse, 1}}, message: "limits.cache_max_size_total"},
		{name: "caches that each fit but exceed the total", config: "proxy_cache_path /var/cache/nginx/a keys_zone=a:1m max_size=1g;\nproxy_cache_path /var/cache/nginx/b keys_zone=b:1m max_size=1g;\nproxy_cache_path /var/cache/nginx/c keys_zone=c:1m max_size=1g;\n", setup: cacheTotal, want: []want{{refuse, 3}},
			message: "proxy_cache_path /var/cache/nginx/c brings the max_size= of the config's caches to 3g, above limits.cache_max_size_total 2g; raise limits.cache_max_size_total to allow it"},
		{name: "caches within the total", config: "proxy_cache_path /var/cache/nginx/a keys_zone=a:1m max_size=1g;\nproxy_cache_path /var/cache/nginx/b keys_zone=b:1m max_size=1g;\n", setup: cacheTotal},
		{name: "warn action", config: "client_max_body_size 1g;\n", setup: func(p *policy.Policy) { sizes(p); setAction("size-limit", warn)(p) }, want: []want{{warn, 1}}},
	})
}

func TestSizeLimitCoversEverySizeDirective(t *testing.T) {
	sizes := withLimits(policy.Limits{Sizes: map[string]string{
		"uwsgi_buffers": "4m", "fastcgi_buffer_size": "16k", "scgi_busy_buffers_size": "32k", "grpc_buffer_size": "16k",
		"proxy_buffer_size": "16k", "client_body_buffer_size": "1m", "proxy_buffers": "4m",
	}})
	runRule(t, "size-limit", []ruleCase{
		{name: "uwsgi_buffers", config: "uwsgi_buffers 1024 1m;\n", setup: sizes, want: []want{{refuse, 1}}, message: "uwsgi_buffers 1024 1m is 1g, above limits.sizes.uwsgi_buffers 4m"},
		{name: "fastcgi_buffer_size", config: "fastcgi_buffer_size 1m;\n", setup: sizes, want: []want{{refuse, 1}}},
		{name: "scgi_busy_buffers_size", config: "scgi_busy_buffers_size 1m;\n", setup: sizes, want: []want{{refuse, 1}}},
		{name: "grpc_buffer_size", config: "server {\n  location / {\n    grpc_buffer_size 1m;\n  }\n}\n", setup: sizes, want: []want{{refuse, 3}}},
		{name: "stream proxy_buffer_size", context: "stream", config: "server {\n  proxy_buffer_size 1m;\n}\n", setup: sizes, want: []want{{refuse, 2}}},
		{name: "client_body_buffer_size", config: "client_body_buffer_size 2m;\n", setup: sizes, want: []want{{refuse, 1}}},
		{name: "a proxy_buffers limit does not cap uwsgi_buffers", config: "uwsgi_buffers 1 1m;\nfastcgi_buffers 1024 1m;\n", setup: sizes},
	})
}

func TestTimeoutRangeReadsTimesAsNginxDoes(t *testing.T) {
	timeouts := withLimits(policy.Limits{Timeouts: map[string]policy.TimeRange{
		"proxy_read_timeout": {Min: "1s", Max: "1h30m"}, "ssl_session_timeout": {Max: "1d"}, "proxy_timeout": {Max: "10m"},
		"fastcgi_read_timeout": {Max: "1m"}, "keepalive_timeout": {Max: "75s"},
	}})
	runRule(t, "timeout-range", []ruleCase{
		{name: "combined units", config: "proxy_read_timeout 1h30m;\nproxy_read_timeout 30m30s;\nproxy_read_timeout 90s30ms;\n", setup: timeouts},
		{name: "a combined time above the max", config: "proxy_read_timeout 1h30m1s;\n", setup: timeouts, want: []want{{refuse, 1}}, message: "above limits.timeouts.proxy_read_timeout.max 1h30m"},
		{name: "weeks past a duration", config: "proxy_read_timeout 20000w;\n", setup: timeouts, want: []want{{refuse, 1}}, message: "is above"},
		{name: "y is not a time in milliseconds", config: "proxy_read_timeout 1y;\n", setup: timeouts, want: []want{{refuse, 1}}, message: "is not a time"},
		{name: "a directive kept in seconds", config: "ssl_session_timeout 2d;\nssl_session_timeout 1d;\n", setup: timeouts, want: []want{{refuse, 1}}},
		{name: "ms is not a time in seconds", config: "ssl_session_timeout 500ms;\n", setup: timeouts, want: []want{{refuse, 1}}, message: "is not a time"},
		{name: "stream proxy_timeout", context: "stream", config: "server {\n  proxy_timeout 1h;\n}\n", setup: timeouts, want: []want{{refuse, 2}}},
		{name: "fastcgi_read_timeout", config: "fastcgi_read_timeout 2m;\n", setup: timeouts, want: []want{{refuse, 1}}},
		{name: "keepalive_timeout in upstream is a different setting", config: "upstream app {\n  server 127.0.0.1:5000;\n  keepalive_timeout 1h;\n}\n", setup: timeouts},
	})
}

func TestLimitsRefuseZeroThatMayMeanNoLimit(t *testing.T) {
	limits := withLimits(policy.Limits{
		Sizes: map[string]string{"srcache_store_max_size": "1m", "sendfile_max_chunk": "2m", "proxy_max_temp_file_size": "1g", "client_body_buffer_size": "1m",
			"postpone_output": "1k", "read_ahead": "1k", "send_lowat": "1k", "proxy_send_lowat": "1k", "fastcgi_send_lowat": "1k", "tunnel_send_lowat": "1k", "lua_socket_send_lowat": "1k"},
		Timeouts: map[string]policy.TimeRange{
			"proxy_next_upstream_timeout": {Max: "1m"}, "lua_socket_keepalive_timeout": {Max: "1m"}, "keepalive_timeout": {Max: "75s"},
			"send_timeout": {Min: "0", Max: "1m"}, "fastcgi_next_upstream_timeout": {Min: "1s"},
			"auth_delay": {Max: "1s"}, "keepalive_min_timeout": {Max: "10s"}, "smtp_greeting_delay": {Max: "1s"},
		},
	})
	for _, id := range []string{"size-limit", "timeout-range"} {
		runRule(t, id, []ruleCase{
			{name: "srcache_store_max_size 0", config: "srcache_store_max_size 0;\n", setup: limits, want: wantFor(id, "size-limit", 1)},
			{name: "sendfile_max_chunk 0k", config: "sendfile_max_chunk 0k;\n", setup: limits, want: wantFor(id, "size-limit", 1)},
			{name: "client_body_buffer_size 0", config: "client_body_buffer_size 0;\n", setup: limits, want: wantFor(id, "size-limit", 1)},
			{name: "proxy_max_temp_file_size 0 turns temp files off", config: "proxy_max_temp_file_size 0;\n", setup: limits},
			{name: "proxy_next_upstream_timeout 0", config: "proxy_next_upstream_timeout 0;\n", setup: limits, want: wantFor(id, "timeout-range", 1)},
			{name: "lua_socket_keepalive_timeout 0s", config: "lua_socket_keepalive_timeout 0s;\n", setup: limits, want: wantFor(id, "timeout-range", 1)},
			{name: "send_timeout 0 with a max", config: "send_timeout 0ms;\n", setup: limits, want: wantFor(id, "timeout-range", 1), message: messageFor(id, "timeout-range", "send_timeout 0ms may mean no limit, as 0 does for many nginx directives")},
			{name: "keepalive_timeout 0 turns keep-alive off", config: "keepalive_timeout 0;\n", setup: limits},
			{name: "a zero below a min is reported once", config: "fastcgi_next_upstream_timeout 0;\n", setup: limits, want: wantFor(id, "timeout-range", 1)},
			{name: "0 turns postpone_output, read_ahead and the low water marks off", config: "postpone_output 0;\nread_ahead 0;\nsend_lowat 0;\nproxy_send_lowat 0;\nfastcgi_send_lowat 0;\nlua_socket_send_lowat 0;\nserver {\n  location / {\n    tunnel_send_lowat 0;\n  }\n}\n", setup: limits},
			{name: "0 is the default of no delay", config: "auth_delay 0;\nkeepalive_min_timeout 0s;\n", setup: limits},
			{name: "smtp_greeting_delay 0", context: "main", config: "mail {\n  server {\n    smtp_greeting_delay 0;\n  }\n}\n", setup: limits},
		})
	}
}

// messageFor returns a message when the rule under test is the one that reports it
func messageFor(id string, reporter string, message string) string {
	if id != reporter {
		return ""
	}
	return message
}

// wantFor returns a refusal at a line when the rule under test is the one that reports it
func wantFor(id string, reporter string, line int) []want {
	if id != reporter {
		return nil
	}
	return []want{{refuse, line}}
}

func TestTimeoutRange(t *testing.T) {
	timeouts := withLimits(policy.Limits{Timeouts: map[string]policy.TimeRange{
		"proxy_read_timeout": {Min: "1s", Max: "1h"}, "client_header_timeout": {Min: "5s"}, "keepalive_timeout": {Max: "75s"},
		"proxy_send_timeout": {Max: "1m"}, "proxy_connect_timeout": {Max: "75s"}, "client_body_timeout": {Min: "1s", Max: "2m"},
		"send_timeout": {Min: "1s"}, "lingering_timeout": {Max: "30s"},
	}})
	runRule(t, "timeout-range", []ruleCase{
		{name: "no limits section", config: "client_header_timeout 1ms;\n"},
		{name: "within the range", config: "proxy_read_timeout 60s;\nclient_header_timeout 60;\nkeepalive_timeout 75s 60s;\nproxy_send_timeout \"30s 500ms\";\n", setup: timeouts},
		{name: "below the minimum", config: "client_header_timeout 1ms;\n", setup: timeouts, want: []want{{refuse, 1}},
			message: "client_header_timeout 1ms is below limits.timeouts.client_header_timeout.min 5s; lower limits.timeouts.client_header_timeout.min to allow it"},
		{name: "above the maximum", config: "server {\n  location / {\n    proxy_read_timeout 2h;\n  }\n}\n", setup: timeouts, want: []want{{refuse, 3}},
			message: "proxy_read_timeout 2h is above limits.timeouts.proxy_read_timeout.max 1h; raise limits.timeouts.proxy_read_timeout.max to allow it"},
		{name: "a compound time above the maximum", config: "proxy_send_timeout \"1m 1s\";\n", setup: timeouts, want: []want{{refuse, 1}}},
		{name: "keepalive_timeout checks its first time", config: "keepalive_timeout 76s 10s;\n", setup: timeouts, want: []want{{refuse, 1}}},
		{name: "each directive", config: "proxy_connect_timeout 76s;\nclient_body_timeout 0;\nsend_timeout 500ms;\nlingering_timeout 31s;\n", setup: timeouts, want: []want{{refuse, 1}, {refuse, 2}, {refuse, 3}, {refuse, 4}}},
		{name: "a variable in a capped value", config: "proxy_read_timeout $t;\n", setup: timeouts, want: []want{{refuse, 1}}, message: "uses a variable, which cannot be checked against limits.timeouts.proxy_read_timeout"},
		{name: "an unreadable time", config: "proxy_read_timeout soon;\n", setup: timeouts, want: []want{{refuse, 1}}, message: "is not a time"},
		{name: "a directive without a range", config: "proxy_read_timeout 1ms;\n", setup: withLimits(policy.Limits{Timeouts: map[string]policy.TimeRange{"send_timeout": {Min: "1s"}}})},
		{name: "stream proxy_connect_timeout", context: "stream", config: "server {\n  proxy_connect_timeout 2m;\n}\n", setup: timeouts, want: []want{{refuse, 2}}},
	})
}

func TestLimitRulesLeaveOtherStatementsAlone(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 1000; i++ {
		fmt.Fprintf(&b, "add_header X-%d 1;\n", i)
	}
	b.WriteString("lua_shared_dict cache 1m;\nclient_max_body_size 1m;\nproxy_read_timeout 1s;\n")
	limits := policy.Limits{Zones: map[string]string{"lua_shared_dict": "8m"}, ZonesTotal: "1g", Sizes: map[string]string{"client_max_body_size": "8m"}, Timeouts: map[string]policy.TimeRange{"proxy_read_timeout": {Max: "1m"}}}
	for _, id := range []string{"zone-size", "size-limit", "timeout-range"} {
		visits, restore := rules.CountVisits(id + ".statement")
		p := isolated(id)
		p.Limits = &limits
		checkConfig(t, p, "http", b.String(), nil)
		restore()
		if *visits != 1 {
			t.Errorf("%s looked at %d statements of a config with one statement it checks", id, *visits)
		}
	}
}

func TestLimitRulesBoundTheirWork(t *testing.T) {
	limits := policy.Limits{ZonesTotal: "1g", CacheMaxSizeTotal: "1024g"}
	for _, tc := range []struct {
		id     string
		config func(i int) string
		kinds  []string
	}{
		{"zone-size", func(i int) string {
			return fmt.Sprintf("server {\n  ssl_session_cache shared:SSL:1m;\n}\nlimit_req_zone $binary_remote_addr zone=z%d:1k rate=1r/s;\n", i)
		}, []string{"zone-size.zone", "zone-size.total"}},
		{"size-limit", func(i int) string {
			return fmt.Sprintf("proxy_cache_path /var/cache/nginx/c%d keys_zone=c%d:1m max_size=1m;\n", i, i)
		}, []string{"size-limit.total"}},
	} {
		counts := map[string][]int{}
		for _, n := range []int{100, 400} {
			var b strings.Builder
			for i := 0; i < n; i++ {
				b.WriteString(tc.config(i))
			}
			restores := []func(){}
			visits := map[string]*int{}
			for _, kind := range tc.kinds {
				count, restore := rules.CountVisits(kind)
				visits[kind] = count
				restores = append(restores, restore)
			}
			p := isolated(tc.id)
			p.Limits = &limits
			report, _ := checkConfig(t, p, "http", b.String(), nil)
			for _, restore := range restores {
				restore()
			}
			if len(report.Findings) != 0 {
				t.Fatalf("%s: %d declarations within the limits should not be reported: %+v", tc.id, n, report.Findings[0])
			}
			for kind, count := range visits {
				counts[kind] = append(counts[kind], *count)
				if *count > 2*n {
					t.Errorf("%s: %d declarations did %d units of %s", tc.id, n, *count, kind)
				}
			}
		}
		for kind, c := range counts {
			if c[1] > c[0]*5 {
				t.Errorf("%s: %s went from %d to %d for four times the config", tc.id, kind, c[0], c[1])
			}
		}
	}
}

func TestLimitRulesStopWhenCancelled(t *testing.T) {
	for _, id := range []string{"zone-size", "size-limit", "timeout-range"} {
		rule, _ := rules.Find(id)
		p := isolated(id)
		p.Limits = &policy.Limits{ZonesTotal: "1m", CacheMaxSizeTotal: "1m"}
		c := rules.NewContext(&rules.Config{}, p, paths.Checker{})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		c.SetContext(ctx)
		c.Use(rule, policy.ActionRefuse)
		rule.Finish(c)
		if c.Err() != context.Canceled {
			t.Errorf("%s: Finish should stop with the context's error, got %v", id, c.Err())
		}
	}
}

func TestLimitRulesOffInThePresetsWithoutLimits(t *testing.T) {
	config := "client_max_body_size 0;\nclient_header_timeout 1ms;\nlua_shared_dict cache 1g;\nproxy_cache_path /var/cache/nginx/a keys_zone=a:1g;\n"
	for name, p := range map[string]*policy.Policy{
		"standard":                presets.Standard(),
		"strict":                  presets.Strict(),
		"dokku-app":               presets.DokkuApp{CacheDirs: []string{"/var/cache/nginx"}}.Policy(),
		"dokku-openresty-include": presets.DokkuOpenRestyInclude{}.Policy(),
	} {
		p.Paths.Check = "lexical"
		report, _ := checkConfig(t, p, "http", config, nil)
		for _, f := range report.Findings {
			if f.RuleID == "zone-size" || f.RuleID == "size-limit" || f.RuleID == "timeout-range" {
				t.Errorf("%s: %s should find nothing without a limits section: %s", name, f.RuleID, f.Message)
			}
		}
	}
	for _, p := range []*policy.Policy{presets.DokkuApp{}.Policy(), presets.DokkuOpenRestyInclude{}.Policy()} {
		for _, id := range []string{"zone-size", "size-limit", "timeout-range"} {
			if p.Rules[id].Action != policy.ActionOff {
				t.Errorf("the dokku presets should keep %s off, got %q", id, p.Rules[id].Action)
			}
		}
	}
}
