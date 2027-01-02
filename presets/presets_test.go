package presets

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/rules"
	"go.yaml.in/yaml/v3"
)

func TestPresetsAreValid(t *testing.T) {
	presets := map[string]*policy.Policy{
		"dokku-app": DokkuApp{
			ConfRoot:    "/etc/nginx",
			IncludeDirs: []string{"/etc/nginx", "/home/dokku/app/nginx.conf.d"},
			LogDir:      "/var/log/nginx",
			CacheDirs:   []string{"/var/cache/nginx"},
			ServeDirs:   []string{"/var/lib/dokku/data/nginx-vhosts/dokku-errors"},
		}.Policy(),
		"dokku-openresty-include": DokkuOpenRestyInclude{}.Policy(),
	}
	for name, p := range presets {
		if err := p.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if err := rules.ValidatePolicy(p, rules.Catalog()); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDokkuAppCopiesItsDirectories(t *testing.T) {
	app := DokkuApp{ServeDirs: []string{"/srv/a"}}
	p := app.Policy()
	p.Paths.Serve[0] = "/srv/b"
	if app.ServeDirs[0] != "/srv/a" {
		t.Error("the policy shares its serve directories with the preset")
	}
	if len(p.Paths.Log) != 0 {
		t.Errorf("an empty log dir should leave paths.log empty, got %v", p.Paths.Log)
	}
}

func TestDokkuPresetsKeepRulesNotPortedOff(t *testing.T) {
	ported := map[string]bool{}
	for _, id := range DokkuPorted {
		if _, ok := rules.Find(id); !ok {
			t.Errorf("DokkuPorted names %s, which is not in the catalog", id)
		}
		ported[id] = true
	}
	for name, p := range map[string]*policy.Policy{
		"dokku-app":               DokkuApp{LogDir: "/var/log/nginx"}.Policy(),
		"dokku-openresty-include": DokkuOpenRestyInclude{}.Policy(),
	} {
		for _, rule := range rules.Catalog() {
			if ported[rule.Meta().ID] {
				continue
			}
			if got := rules.EffectiveAction(rule.Meta(), p); got != policy.ActionOff {
				t.Errorf("%s: %s is %s, want off, since it is not ported from dokku", name, rule.Meta().ID, got)
			}
		}
	}
}

func TestStandardAndStrict(t *testing.T) {
	for _, name := range Names {
		p, ok := Named(name)
		if !ok {
			t.Fatalf("no preset %s", name)
		}
		if err := p.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if err := rules.ValidatePolicy(p, rules.Catalog()); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, ok := Named("dokku-app"); ok {
		t.Error("the dokku presets need runtime directories and are not offered by name")
	}

	cases := []struct {
		preset *policy.Policy
		rule   string
		want   policy.Action
	}{
		{Standard(), "fragment-context", policy.ActionRefuse},
		{Standard(), "unknown-directive", policy.ActionWarn},
		{Standard(), "location-path-charset", policy.ActionOff},
		{Standard(), "control-character-in-value", policy.ActionOff},
		{Standard(), "value-blocklist", policy.ActionOff},
		{Standard(), "autoindex-not-allowed", policy.ActionOff},
		{Standard(), "header-injection", policy.ActionWarn},
		{Standard(), "host-spoofing", policy.ActionWarn},
		{Strict(), "unknown-directive", policy.ActionRefuse},
		{Strict(), "location-path-charset", policy.ActionRefuse},
		{Strict(), "control-character-in-value", policy.ActionRefuse},
		{Strict(), "autoindex-not-allowed", policy.ActionRefuse},
		{Strict(), "header-injection", policy.ActionRefuse},
		{Strict(), "h2c-smuggling", policy.ActionRefuse},
		{Strict(), "host-spoofing", policy.ActionWarn},
		{Strict(), "regex-redos", policy.ActionWarn},
		{Strict(), "include-not-allowed", policy.ActionOff},
		{Standard(), "upstream-destination", policy.ActionOff},
		{Standard(), "resolver-not-allowed", policy.ActionOff},
		{Strict(), "upstream-destination", policy.ActionRefuse},
		{Strict(), "resolver-not-allowed", policy.ActionRefuse},
		{Standard(), "tls-floor", policy.ActionOff},
		{Strict(), "tls-floor", policy.ActionRefuse},
	}
	for _, tc := range cases {
		rule, ok := rules.Find(tc.rule)
		if !ok {
			t.Fatalf("no rule %s", tc.rule)
		}
		if got := rules.EffectiveAction(rule.Meta(), tc.preset); got != tc.want {
			t.Errorf("%s under max_risk %s: got %s, want %s", tc.rule, tc.preset.MaxRisk, got, tc.want)
		}
	}
	if got := Strict().Deny.Modules; len(got) != 3 {
		t.Errorf("strict should deny perl, lua and njs, got %v", got)
	}
	if got := Standard().Deny.Modules; len(got) != 1 || got[0] != "perl" {
		t.Errorf("standard should deny perl, got %v", got)
	}
	if tls := Standard().TLS; tls != nil {
		t.Errorf("standard should leave the tls section out, got %+v", tls)
	}
	if tls := Strict().TLS; tls == nil || tls.Min != "TLSv1.2" || !tls.RequireUpstreamVerify {
		t.Errorf("strict should set a TLSv1.2 floor and require upstream verification, got %+v", tls)
	}
}

func TestPresetsRoundTripThroughYAML(t *testing.T) {
	for _, name := range Names {
		p, _ := Named(name)
		data, err := yaml.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		loaded, err := policy.Load(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, data)
		}
		if !reflect.DeepEqual(normalize(t, loaded), normalize(t, p)) {
			t.Errorf("%s does not survive YAML:\n%s", name, data)
		}
		if loaded.Rules["read-path"].Options["mode"] != "paths" || loaded.Rules["log-path"].Options["captures"] == nil {
			t.Errorf("%s loses rule options in YAML:\n%s", name, data)
		}
	}
}

// normalize returns a policy as plain data, so nil and empty option maps compare equal
func normalize(t *testing.T, p *policy.Policy) any {
	t.Helper()
	data, err := yaml.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := yaml.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}
