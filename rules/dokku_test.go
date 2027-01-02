package rules_test

import (
	"testing"

	"github.com/dokku/nginx-config-validator/policy"
)

func TestListenUnixSocketPrefixWithoutCase(t *testing.T) {
	on := setAction("listen-socket-option", refuse)
	runRule(t, "listen-socket-option", []ruleCase{
		{name: "upper case", config: "server {\n  listen UNIX:/tmp/app.sock;\n}\n", setup: on, want: []want{{refuse, 2}}, message: "may not use a unix socket"},
		{name: "mixed case", config: "server {\n  listen Unix:/tmp/app.sock;\n}\n", setup: on, want: []want{{refuse, 2}}, message: "may not use a unix socket"},
		{name: "upper case allowed", config: "server {\n  listen UNIX:/tmp/app.sock;\n}\n", setup: func(p *policy.Policy) { on(p); p.Allow.UnixSockets = true }},
	})
}

func TestServePathStoreToggles(t *testing.T) {
	deny := func(p *policy.Policy) {
		p.Rules["serve-path"] = policy.RuleConfig{Action: policy.ActionRefuse, Options: map[string]any{"mode": "deny"}}
	}
	runRule(t, "serve-path", []ruleCase{
		{name: "proxy_store on", config: "location / {\n  proxy_store on;\n}\n", setup: deny, want: []want{{refuse, 2}}, message: "saves responses under the root"},
		{name: "uwsgi_store on", config: "location / {\n  uwsgi_store on;\n}\n", setup: deny, want: []want{{refuse, 2}}},
		{name: "srcache_store with an on argument", config: "location / {\n  srcache_store on /store;\n}\n", setup: deny},
	})
}
