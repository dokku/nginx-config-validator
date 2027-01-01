package presets

import (
	"testing"

	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/rules"
)

func TestSharedVariableDefinitionIsOn(t *testing.T) {
	for name, p := range map[string]*policy.Policy{
		"dokku-app":               DokkuApp{}.Policy(),
		"dokku-openresty-include": DokkuOpenRestyInclude{}.Policy(),
	} {
		config, ok := p.Rules["shared-variable-definition"]
		if !ok || config.Action != policy.ActionRefuse {
			t.Errorf("%s: shared-variable-definition = %+v, want refuse", name, config)
		}
		if _, ok := config.Options["prefix"]; ok {
			t.Errorf("%s: prefix is set without VariablePrefix", name)
		}
	}
	for name, p := range map[string]*policy.Policy{
		"dokku-app":               DokkuApp{VariablePrefix: "dokku_app_"}.Policy(),
		"dokku-openresty-include": DokkuOpenRestyInclude{VariablePrefix: "dokku_app_"}.Policy(),
	} {
		config := p.Rules["shared-variable-definition"]
		if config.Action != policy.ActionRefuse {
			t.Errorf("%s: action = %s, want refuse", name, config.Action)
		}
		if got := config.Options["prefix"]; got != "dokku_app_" {
			t.Errorf("%s: prefix = %v", name, got)
		}
		if err := rules.ValidatePolicy(p, rules.Catalog()); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
