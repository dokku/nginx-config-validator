package validator

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/directives"
	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/presets"
	"github.com/dokku/nginx-config-validator/rules"
)

// everyRulePolicies are policies that turn on every rule and every policy section, so each rule's code runs
func everyRulePolicies(serve string) map[string]*policy.Policy {
	all := func(p *policy.Policy) *policy.Policy {
		for _, rule := range rules.Catalog() {
			config := p.Rules[rule.Meta().ID]
			config.Action = policy.ActionRefuse
			p.Rules[rule.Meta().ID] = config
		}
		p.MaxRisk = policy.RiskLow
		p.Limits = &policy.Limits{
			Zones:             map[string]string{"limit_req_zone": "1m", "proxy_cache_path": "1m"},
			ZonesTotal:        "10m",
			Sizes:             map[string]string{"proxy_buffer_size": "16k", "max_size": "1g", "client_max_body_size": "1m"},
			CacheMaxSizeTotal: "2g",
			Timeouts:          map[string]policy.TimeRange{"proxy_read_timeout": {Min: "1s", Max: "1m"}, "keepalive_timeout": {Max: "75s"}},
		}
		p.Listen = &policy.Listen{Ports: []int{80, 443}, Addresses: []string{"127.0.0.1"}, TLSPorts: []int{443}, H2CPorts: []int{50051}}
		p.Names = &policy.Names{Prefix: "app_"}
		p.Domains = &policy.Domains{Allow: []string{"example.com"}}
		p.Upstreams = &policy.Upstreams{Hostnames: "list", HostnameList: []string{"app.internal"}, Allow: []string{"10.0.0.0/8"}, Resolvers: []string{"127.0.0.53"}}
		p.TLS = &policy.TLS{Min: "TLSv1.2", RequireUpstreamVerify: true}
		p.Rules["reserved-name"] = policy.RuleConfig{Action: policy.ActionRefuse, Options: map[string]any{"prefixes": []any{"dokku_"}, "allowed": []any{"dokku_app"}}}
		return p
	}
	deny := all(presets.Strict())
	deny.Nginx = policy.Nginx{Min: "1.18.0", Max: "latest"}
	deny.Rules["serve-path"] = policy.RuleConfig{Action: policy.ActionRefuse, Options: map[string]any{"mode": "deny"}}
	deny.Rules["read-path"] = policy.RuleConfig{Action: policy.ActionRefuse, Options: map[string]any{"mode": "deny"}}
	distro := all(presets.Standard())
	distro.Nginx = policy.Nginx{Distro: "ubuntu-24.04"}
	app := presets.DokkuApp{ServeDirs: []string{serve}, LogDir: serve, VariablePrefix: "app_", ReservedPrefixes: []string{"dokku_"}, ReservedAllowed: []string{"dokku_app"},
		Sockets: presets.Sockets{RestrictServerNames: true, ServerNames: []string{"app.example.com"}, RestrictListen: true, TLSPorts: []int{443}, H2CPorts: []int{50051}}}.Policy()
	return map[string]*policy.Policy{"deny": deny, "distro": distro, "dokku-app": all(app)}
}

// sweepConfigs are configs that put statements, and blocks of the same names, in every kind of block, for each input
// context
func sweepConfigs(statements []string) map[string]string {
	parts := []string{}
	for _, statement := range statements {
		parts = append(parts, statement, strings.TrimSuffix(statement, ";")+" { add_header X-C c; }")
	}
	s := strings.Join(parts, " ")
	location := "location / { add_header X-B b; proxy_set_header Upgrade $http_upgrade; " + s + " if ($x) { " + s + " } limit_except GET { " + s + " } location /n/ { " + s + " } }" +
		" location ~ ^/(a)$ { " + s + " } location @n { " + s + " }"
	server := "listen 80; server_name app.example.com; add_header X-A a; " + s + " " + location
	http := s + " add_header X-H h; upstream u { server 127.0.0.1:80; " + s + " } map $a $b { default 1; } server { " + server + " }"
	return map[string]string{
		"main":   s + " events { " + s + " } http { " + http + " } stream { " + s + " server { listen 1; " + s + " } upstream su { server 127.0.0.1:1; " + s + " } } mail { " + s + " server { " + s + " } }",
		"http":   http,
		"server": server,
	}
}

// sweepNames returns the directives the rules and simulate name in their source, or match by a suffix they look for,
// which are the ones whose arguments their own code reads rather than through Args. include is left out, since the
// loader reads it before any rule
func sweepNames(t *testing.T) []string {
	t.Helper()
	named := map[string]bool{}
	literal := regexp.MustCompile(`"([a-z][a-z0-9_]*)"`)
	for _, pattern := range []string{"../rules/*.go", "../simulate/*.go", "../custom/*.go"} {
		files, err := filepath.Glob(pattern)
		if err != nil || len(files) == 0 {
			t.Fatalf("no sources at %s: %v", pattern, err)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			source, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			for _, match := range literal.FindAllStringSubmatch(string(source), -1) {
				named[match[1]] = true
			}
		}
	}
	names := []string{}
	for _, name := range directives.Names() {
		suffixed := false
		for _, suffix := range []string{"_pass", "_param", "_store", "_path", "_bind", "_header", "_headers", "_verify", "_protocols", "_ciphers", "_zone"} {
			suffixed = suffixed || strings.HasSuffix(name, suffix)
		}
		if (named[name] || suffixed) && name != "include" {
			names = append(names, name)
		}
	}
	return names
}

// sweepArgs are the arguments each directive is tried with: none, one of a few values rules look at, and two
var sweepArgs = []string{"", "x", "host", "on", "x y"}

func TestRulesHandleStatementsWithFewArguments(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(dir, "nginx.conf")
	policies := everyRulePolicies(dir)
	names := sweepNames(t)
	for _, args := range sweepArgs {
		statements := []string{}
		for _, name := range names {
			statements = append(statements, strings.TrimSpace(name+" "+args)+";")
		}
		for contextName, config := range sweepConfigs(statements) {
			if err := os.WriteFile(entry, []byte(config), 0o644); err != nil {
				t.Fatal(err)
			}
			for policyName, p := range policies {
				func() {
					defer func() {
						if r := recover(); r != nil {
							t.Errorf("statements with arguments %q in the %s context under %s panicked: %v\n%s", args, contextName, policyName, r, debug.Stack())
						}
					}()
					in := Input{FS: RootFS("/"), Entry: entry, Context: contextName, ConfRoot: dir}
					if _, err := Check(context.Background(), in, p); err != nil {
						t.Errorf("statements with arguments %q in the %s context under %s: %v", args, contextName, policyName, err)
					}
				}()
			}
		}
	}
}
