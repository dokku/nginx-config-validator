package presets

import (
	"testing"

	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/rules"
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

func TestDokkuPresetsTurnOffTheVersionRules(t *testing.T) {
	presets := map[string]*policy.Policy{
		"dokku-app":               DokkuApp{}.Policy(),
		"dokku-openresty-include": DokkuOpenRestyInclude{}.Policy(),
	}
	for name, p := range presets {
		for _, id := range []string{"deprecated-directive", "module-unavailable", "nginx-version-cve"} {
			rule, ok := rules.Find(id)
			if !ok {
				t.Fatalf("%s is not in the catalog", id)
			}
			if got := rules.EffectiveAction(rule.Meta(), p); got != policy.ActionOff {
				t.Errorf("%s: %s is %s, want off", name, id, got)
			}
		}
	}
}
