package rules

import (
	"slices"
	"strings"

	"github.com/dokku/nginx-config-validator/directives"
	"github.com/dokku/nginx-config-validator/policy"
)

func init() {
	register(inheritedHTTPDirective)
}

// inheritedHTTPDirective refuses directives at the top level of a file checked in the http block that server and
// location blocks inherit, or may inherit, since every server in the same http block that does not set them gets them
var inheritedHTTPDirective = rule{
	meta: Meta{
		ID:            "inherited-http-directive",
		Risk:          policy.RiskHigh,
		DefaultAction: policy.ActionOff,
		Summary:       "Directives at the top level of an http block file that every server block inherits",
	},
	statement: func(c *Context, n *Node) {
		if !Checked(n) || !mayBeInherited(n.Name()) {
			return
		}
		root := c.Config.Root
		if len(root) != 1 || root[0] != "http" || n.Depth() != 0 {
			return
		}
		statement := strings.Join(append([]string{n.Name()}, n.Args()...), " ")
		if len(directives.Lookup(n.Name())) == 0 {
			c.Report(n, "%s is set at the top level of the http block and is not in the directive tables, so it may be inherited by every server block that does not set it; move it into a server block", quoted(statement))
			return
		}
		c.Report(n, "%s is set at the top level of the http block, where every server block that does not set it inherits it; move it into a server block", quoted(statement))
	},
}

// topLevelBlocks are the directives the rule always allows at the top level of the http block
var topLevelBlocks = map[string]bool{"server": true, "upstream": true, "include": true}

// mayBeInherited returns whether a directive at the top level of the http block may be inherited by server blocks: a
// directive the tables list as inherited, or any directive outside the tables, whose contexts are not known, other
// than server, upstream, include and the ones argkinds.yaml marks as http main only, such as geoip2
func mayBeInherited(name string) bool {
	if topLevelBlocks[name] {
		return false
	}
	if len(directives.Lookup(name)) == 0 {
		return !directives.HTTPMainOnly(name)
	}
	return inheritedIntoServers(name)
}

// inheritedIntoServers returns whether a directive is in the tables as an http directive that may be set in the http
// block and also in server or location blocks, so the value set in the http block is inherited by them
func inheritedIntoServers(name string) bool {
	for _, definition := range directives.Lookup(name) {
		if !slices.Contains(definition.Flags, "NGX_HTTP_MAIN_CONF") {
			continue
		}
		if slices.Contains(definition.Flags, "NGX_HTTP_SRV_CONF") || slices.Contains(definition.Flags, "NGX_HTTP_LOC_CONF") {
			return true
		}
	}
	return false
}
