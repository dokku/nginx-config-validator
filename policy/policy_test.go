package policy

import (
	"strings"
	"testing"
)

const fullPolicy = `version: 1
nginx:
  min: 1.18.0
  max: latest
  modules: [core, http_ssl, http_v2, lua]
max_risk: high
paths:
  check: resolve
  serve: [/var/lib/dokku/data/nginx-vhosts/dokku-errors]
  read: []
  log: [/var/log/nginx]
  cache: []
  include: [/etc/nginx]
allow:
  scripting: false
  variable_paths: false
  unix_sockets: false
deny:
  modules: [perl]
  directives: []
domains:
  allow: [app.example.com, "*.app.example.com"]
  allow_regex: false
  allow_catch_all: false
listen:
  ports: [80, 443]
  addresses: []
  allow_params: [ssl, http2, quic]
  tls_ports: [443]
  h2c_ports: [50051]
names:
  prefix: app-
limits:
  zones: {proxy_cache_path: 64m, limit_req_zone: 16m, limit_conn_zone: 16m, ssl_session_cache: 32m}
  zones_total: 128m
  sizes: {client_max_body_size: 100m, proxy_buffers: 4m, max_size: 1g}
  cache_max_size_total: 2g
  timeouts: {proxy_read_timeout: {min: 1s, max: 1h}}
upstreams:
  allow: []
  hostnames: list
  hostname_list: [api.example.com]
  resolvers: []
tls:
  min: TLSv1.2
  require_upstream_verify: true
  parent_protocols: []
rules:
  read-path: {mode: caller-readable}
  location-path-charset: {action: off}
  value-blocklist: {action: off, words: []}
custom_rules:
  - id: custom-no-server-tokens-on
    risk: low
    action: warn
    directives: [server_tokens]
    message: server_tokens should be off
    expr: args[0] == "on"
`

func TestLoadThePlanExample(t *testing.T) {
	p, err := Load(strings.NewReader(fullPolicy))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if p.Rules["read-path"].Options["mode"] != "caller-readable" {
		t.Errorf("rule options not read: %#v", p.Rules["read-path"])
	}
	if p.Rules["location-path-charset"].Action != ActionOff {
		t.Errorf("rule action not read: %#v", p.Rules["location-path-charset"])
	}
	if p.Limits.Timeouts["proxy_read_timeout"].Max != "1h" {
		t.Errorf("timeouts not read: %#v", p.Limits.Timeouts)
	}
}

func TestLimitsKeysFollowTheDirectiveTables(t *testing.T) {
	input := `version: 1
limits:
  sizes: {uwsgi_buffers: 1m, grpc_buffer_size: 16k, fastcgi_busy_buffers_size: 32k, client_body_buffer_size: 1m, max_size: 1g}
  timeouts:
    proxy_timeout: {max: 10m}
    uwsgi_read_timeout: {min: 1s, max: 1h30m}
    ssl_session_timeout: {max: 1y}
    keepalive_timeout: {min: 30m30s, max: 90s30ms}
`
	_, err := Load(strings.NewReader(input))
	if err == nil || !strings.Contains(err.Error(), "keepalive_timeout.min 30m30s may not be above its max 90s30ms") {
		t.Fatalf("expected only the keepalive_timeout range to be refused, got %v", err)
	}
	if strings.Count(err.Error(), "\n  ") != 1 {
		t.Errorf("expected one error, got %v", err)
	}
}

func TestLoadResolverCIDRs(t *testing.T) {
	p, err := Load(strings.NewReader("version: 1\nupstreams:\n  resolvers: [127.0.0.53, 0.0.0.0/0, \"::/0\"]\n"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(p.Upstreams.Resolvers) != 3 {
		t.Errorf("resolvers not read: %#v", p.Upstreams)
	}
}

func TestLoadJSON(t *testing.T) {
	p, err := Load(strings.NewReader(`{"version": 1, "paths": {"serve": ["/srv"]}, "rules": {"serve-path": {"mode": "paths"}}}`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(p.Paths.Serve) != 1 || p.Rules["serve-path"].Options["mode"] != "paths" {
		t.Errorf("JSON not read: %#v", p)
	}
}

func TestLoadRefusesInvalidPolicies(t *testing.T) {
	cases := map[string]string{
		"empty":                  "",
		"wrong version":          "version: 2\n",
		"unknown key":            "version: 1\nunknown: true\n",
		"unknown nested key":     "version: 1\npaths:\n  serve_dirs: [/srv]\n",
		"relative directory":     "version: 1\npaths:\n  serve: [srv]\n",
		"root serve directory":   "version: 1\npaths:\n  serve: [/]\n",
		"root log directory":     "version: 1\npaths:\n  log: [/var/log/nginx, //]\n",
		"root read directory":    "version: 1\npaths:\n  read: [/.]\n",
		"root cache directory":   "version: 1\npaths:\n  cache: [/tmp/..]\n",
		"root include directory": "version: 1\npaths:\n  include: [///]\n",
		"bad max_risk":           "version: 1\nmax_risk: severe\n",
		"bad size":               "version: 1\nlimits:\n  zones_total: 12q\n",
		"bad time":               "version: 1\nlimits:\n  timeouts: {proxy_read_timeout: {max: soon}}\n",
		"unknown zone key":       "version: 1\nlimits:\n  zones: {proxy_cache: 10m}\n",
		"unknown size key":       "version: 1\nlimits:\n  sizes: {limit_rate: 1m}\n",
		"unknown timeout key":    "version: 1\nlimits:\n  timeouts: {proxy_pass: {max: 1m}}\n",
		"timeout min above max":  "version: 1\nlimits:\n  timeouts: {send_timeout: {min: 1m, max: 30s}}\n",
		"distro with versions":   "version: 1\nnginx:\n  distro: ubuntu-22.04\n  min: 1.18.0\n",
		"distro with modules":    "version: 1\nnginx:\n  distro: debian-12\n  modules: [lua]\n",
		"unknown distro":         "version: 1\nnginx:\n  distro: ubuntu-20.04\n",
		"min above max":          "version: 1\nnginx:\n  min: 1.26.0\n  max: 1.24.0\n",
		"bad version":            "version: 1\nnginx:\n  min: one\n",
		"unparseable min":        "version: 1\nnginx:\n  min: 1.99999999999999999999.0\n  max: 1.24.0\n",
		"unparseable max":        "version: 1\nnginx:\n  max: 1.99999999999999999999.0\n",
		"bad action":             "version: 1\nrules:\n  serve-path: {action: block}\n",
		"bad CIDR":               "version: 1\nupstreams:\n  allow: [10.0.0.0]\n",
		"bad hostnames mode":     "version: 1\nupstreams:\n  hostnames: some\n",
		"resolver host name":     "version: 1\nupstreams:\n  resolvers: [dns.example.com]\n",
		"bad tls":                "version: 1\ntls:\n  min: TLSv2\n",
		"bad port":               "version: 1\nlisten:\n  ports: [0]\n",
		"bad tls port":           "version: 1\nlisten:\n  tls_ports: [65536]\n",
		"bad h2c port":           "version: 1\nlisten:\n  h2c_ports: [0]\n",
		"custom rule id":         "version: 1\ncustom_rules:\n  - {id: mine, risk: low, action: warn, message: m, expr: 'true'}\n",
		"two documents":          "version: 1\n---\nversion: 1\n",
		"custom rule no expr":    "version: 1\ncustom_rules:\n  - {id: custom-x, risk: low, action: warn, message: m}\n",
		"custom rule no message": "version: 1\ncustom_rules:\n  - {id: custom-x, risk: low, action: warn, expr: 'true'}\n",
		"custom rule duplicate":  "version: 1\ncustom_rules:\n  - {id: custom-x, risk: low, action: warn, message: m, expr: 'true'}\n  - {id: custom-x, risk: low, action: warn, message: m, expr: 'true'}\n",
	}
	for name, input := range cases {
		if _, err := Load(strings.NewReader(input)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestLoadComparesNginxVersionsByNumber(t *testing.T) {
	for _, input := range []string{
		"version: 1\nnginx:\n  min: 1.9.0\n  max: 1.10.0\n",
		"version: 1\nnginx:\n  min: 1.24.0\n  max: 1.24.0\n",
		"version: 1\nnginx:\n  min: 1.31.0\n  max: latest\n",
		"version: 1\nnginx:\n  min: 99.0.0\n  max: 99.0.1\n",
		"version: 1\nnginx:\n  min: 99.0.0\n",
		"version: 1\nnginx:\n  min: 99.0.0\n  max: latest\n",
	} {
		if _, err := Load(strings.NewReader(input)); err != nil {
			t.Errorf("%q: %v", input, err)
		}
	}
}

func TestLoadAcceptsEveryDistro(t *testing.T) {
	for _, name := range []string{"ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04", "debian-12", "debian-13"} {
		if _, err := Load(strings.NewReader("version: 1\nnginx:\n  distro: " + name + "\n")); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestRiskLevel(t *testing.T) {
	if !(RiskLow.Level() < RiskMedium.Level() && RiskMedium.Level() < RiskHigh.Level() && RiskHigh.Level() < RiskCritical.Level()) {
		t.Error("risk levels out of order")
	}
	if Risk("severe").Level() != 0 {
		t.Error("unknown risk should be level 0")
	}
}
