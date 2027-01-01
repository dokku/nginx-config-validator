package presets

import (
	"reflect"
	"testing"

	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/rules"
)

func TestReservedPrefixesAreOptIn(t *testing.T) {
	for name, p := range map[string]*policy.Policy{
		"dokku-app":               DokkuApp{}.Policy(),
		"dokku-openresty-include": DokkuOpenRestyInclude{}.Policy(),
	} {
		if _, ok := p.Rules["reserved-name"]; ok {
			t.Errorf("%s: reserved-name is set without reserved prefixes", name)
		}
	}
	for name, p := range map[string]*policy.Policy{
		"dokku-app":               DokkuApp{ReservedAllowed: []string{"dokku_app_5000"}}.Policy(),
		"dokku-openresty-include": DokkuOpenRestyInclude{ReservedAllowed: []string{"dokku_app_5000"}}.Policy(),
	} {
		if _, ok := p.Rules["reserved-name"]; ok {
			t.Errorf("%s: reserved-name is set with allowed names but without reserved prefixes", name)
		}
	}

	prefixes := []string{"dokku_"}
	allowed := []string{"dokku_app_5000"}
	for name, p := range map[string]*policy.Policy{
		"dokku-app":               DokkuApp{ReservedPrefixes: prefixes, ReservedAllowed: allowed}.Policy(),
		"dokku-openresty-include": DokkuOpenRestyInclude{ReservedPrefixes: prefixes, ReservedAllowed: allowed}.Policy(),
	} {
		config, ok := p.Rules["reserved-name"]
		if !ok {
			t.Fatalf("%s: reserved-name is not set", name)
		}
		if config.Action != policy.ActionRefuse {
			t.Errorf("%s: action = %s, want refuse", name, config.Action)
		}
		if got := config.Options["prefixes"]; !reflect.DeepEqual(got, []any{"dokku_"}) {
			t.Errorf("%s: prefixes = %v", name, got)
		}
		if got := config.Options["allowed"]; !reflect.DeepEqual(got, []any{"dokku_app_5000"}) {
			t.Errorf("%s: allowed = %v", name, got)
		}
		if err := rules.ValidatePolicy(p, rules.Catalog()); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
