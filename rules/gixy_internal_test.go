package rules

import (
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/directives"
)

func TestPassDirectivesListEveryPassEntry(t *testing.T) {
	listed := map[string]bool{}
	for _, name := range passDirectives {
		listed[name] = true
	}
	for _, name := range directives.HandEntries() {
		if strings.HasSuffix(name, "_pass") && !listed[name] {
			for _, kind := range directives.ArgKinds(name, "", []string{"http://x"}) {
				if kind == directives.KindUpstreamURL {
					t.Errorf("%s takes an upstream url but is not in passDirectives", name)
				}
			}
		}
	}
}
