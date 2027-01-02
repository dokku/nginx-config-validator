package presets

import (
	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/rules"
)

// DokkuPorted are the rules ported from dokku's own checks. The dokku presets turn every other rule off, so a rule
// added to the catalog stays off there until it is ported on purpose.
var DokkuPorted = []string{
	"startup-code-directive",
	"scripting-directive",
	"include-arguments",
	"include-path",
	"include-not-allowed",
	"autoindex-not-allowed",
	"serve-path",
	"read-path",
	"log-path",
	"cache-path",
	"variable-in-path",
	"unsafe-path-variable",
	"dot-segment-in-path",
	"unsafe-regex-capture",
	"alias-prefix-slash-mismatch",
	"server-name-form",
	"unix-socket-upstream",
	"reserved-name",
	"inherited-http-directive",
	"listen-socket-option",
	"server-name-not-allowed",
	"shared-variable-definition",
}

// turnOffNotPorted sets every catalog rule that is not in DokkuPorted, and that the policy does not set itself, to off
func turnOffNotPorted(p *policy.Policy) {
	ported := map[string]bool{}
	for _, id := range DokkuPorted {
		ported[id] = true
	}
	for _, rule := range rules.Catalog() {
		id := rule.Meta().ID
		if _, set := p.Rules[id]; !ported[id] && !set {
			p.Rules[id] = policy.RuleConfig{Action: policy.ActionOff}
		}
	}
}

// Names are the presets the CLI offers
var Names = []string{"standard", "strict"}

// Named returns a preset the CLI offers by name
func Named(name string) (*policy.Policy, bool) {
	switch name {
	case "standard":
		return Standard(), true
	case "strict":
		return Strict(), true
	}
	return nil, false
}

// refuse returns a rule setting that refuses, with options
func refuse(options map[string]any) policy.RuleConfig {
	return policy.RuleConfig{Action: policy.ActionRefuse, Options: options}
}

// Standard returns the standard policy: the path and directive rules with the usual nginx directories, the
// controller rules that keep a config to the directive tables, and the gixy-style rules as warnings. tls-floor is off,
// since the stock nginx.conf of Debian 12 and Ubuntu 22.04 still enables TLSv1 and TLSv1.1
func Standard() *policy.Policy {
	p := &policy.Policy{
		Version: 1,
		MaxRisk: policy.RiskHigh,
		Paths: policy.Paths{
			Check:   "resolve",
			Serve:   []string{"/usr/share/nginx", "/var/www"},
			Read:    []string{"/etc/nginx", "/etc/ssl", "/etc/letsencrypt"},
			Log:     []string{"/var/log/nginx", "/run", "/var/run"},
			Cache:   []string{"/var/cache/nginx", "/var/lib/nginx"},
			Include: []string{"/etc/nginx", "/usr/share/nginx/modules"},
		},
		Allow: policy.Allow{VariablePaths: true},
		Deny:  policy.Deny{Modules: []string{"perl"}},
		Rules: map[string]policy.RuleConfig{
			"startup-code-directive":      refuse(nil),
			"scripting-directive":         refuse(nil),
			"include-arguments":           refuse(nil),
			"include-path":                refuse(nil),
			"include-not-allowed":         {Action: policy.ActionOff},
			"autoindex-not-allowed":       {Action: policy.ActionOff},
			"serve-path":                  refuse(map[string]any{"mode": "paths", "runtime-files": "log"}),
			"read-path":                   refuse(map[string]any{"mode": "paths"}),
			"log-path":                    refuse(map[string]any{"captures": "allow"}),
			"cache-path":                  refuse(map[string]any{"mode": "paths"}),
			"variable-in-path":            refuse(nil),
			"unsafe-path-variable":        refuse(nil),
			"dot-segment-in-path":         refuse(nil),
			"unsafe-regex-capture":        refuse(nil),
			"alias-prefix-slash-mismatch": refuse(nil),
			"server-name-form":            refuse(nil),
			"unix-socket-upstream":        refuse(nil),
			"location-path-charset":       {Action: policy.ActionOff},
			"control-character-in-value":  {Action: policy.ActionOff},
			"value-blocklist":             {Action: policy.ActionOff},
			"fragment-context":            refuse(nil),
			"unknown-directive":           {Action: policy.ActionWarn},
			"module-not-allowed":          refuse(nil),
			"upstream-destination":        {Action: policy.ActionOff},
			"resolver-not-allowed":        {Action: policy.ActionOff},
			"tls-floor":                   {Action: policy.ActionOff},
		},
	}
	for _, id := range rules.GixyRules {
		p.Rules[id] = policy.RuleConfig{Action: policy.ActionWarn}
	}
	return p
}

// Strict returns the strict policy: the standard policy with autoindex, captures in log paths, location paths
// outside a plain charset, control characters and unknown directives refused, upstreams limited to public addresses,
// the config's own upstream blocks and listed host names, no resolver until one is listed, TLS below TLSv1.2, weak
// ciphers and TLS upstreams without certificate checks refused, Lua and njs denied, and max_risk low, so the
// gixy-style rules above low risk refuse
func Strict() *policy.Policy {
	p := Standard()
	p.MaxRisk = policy.RiskLow
	p.Deny.Modules = []string{"perl", "lua", "njs"}
	p.Rules["autoindex-not-allowed"] = refuse(nil)
	p.Rules["log-path"] = refuse(map[string]any{"captures": "deny"})
	p.Rules["location-path-charset"] = refuse(nil)
	p.Rules["control-character-in-value"] = refuse(nil)
	p.Rules["unknown-directive"] = refuse(nil)
	p.Upstreams = &policy.Upstreams{Hostnames: "list"}
	p.Rules["upstream-destination"] = refuse(nil)
	p.Rules["resolver-not-allowed"] = refuse(nil)
	p.TLS = &policy.TLS{Min: "TLSv1.2", RequireUpstreamVerify: true}
	p.Rules["tls-floor"] = refuse(nil)
	return p
}
