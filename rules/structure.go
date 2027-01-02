package rules

import (
	"strings"

	nginxconfig "github.com/dokku/nginx-config-parser"
	"github.com/dokku/nginx-config-validator/data"
	"github.com/dokku/nginx-config-validator/directives"
	"github.com/dokku/nginx-config-validator/policy"
)

// BlockContext returns the block a node sits in, named as the directive tables name blocks: main, events, http,
// server, location, server.if, location.if, limit_except, upstream, stream, stream.server, stream.upstream, mail or
// mail.server. ok is false when the node sits inside a block that is not one of these, such as a block from a module
// outside the tables, since the tables then cannot say what may appear in it. Each block's context is worked out once
// per check from the context of the block enclosing it, so a deeply nested config costs time in proportion to its
// statements rather than to their depth.
func BlockContext(c *Context, n *Node) (string, bool) {
	inside := c.insideBlock(n.enclosingBlock())
	return inside.name, inside.ok
}

// blockInside is what a check knows of the inside of a block: its table name, when ok, and the name of the outermost
// block of the path to it
type blockInside struct {
	name  string
	ok    bool
	outer string
}

// blockContextsKey is where a check keeps the blockInside of each block in Context.Data
const blockContextsKey = "block-contexts"

// insideBlock returns the blockInside of a block, or of the top level for nil, working out and keeping those of the
// enclosing blocks that are not known yet
func (c *Context) insideBlock(block *Node) blockInside {
	known, _ := c.Data[blockContextsKey].(map[*Node]blockInside)
	if known == nil {
		known = map[*Node]blockInside{}
		c.Data[blockContextsKey] = known
	}
	chain := []*Node{}
	var inside blockInside
	for {
		if block == nil {
			inside.name, inside.ok = blockContext(c.Config.Root)
			if len(c.Config.Root) > 0 {
				inside.outer = c.Config.Root[0]
			}
			break
		}
		if k, ok := known[block]; ok {
			inside = k
			break
		}
		chain = append(chain, block)
		block = block.enclosingBlock()
	}
	for i := len(chain) - 1; i >= 0; i-- {
		countVisit("block-context")
		name := chain[i].Name()
		if inside.outer == "" {
			inside.outer = name
		}
		if inside.ok {
			inside.name = nextBlockContext(inside.name, name)
			inside.ok = inside.name != ""
		}
		known[chain[i]] = inside
	}
	return inside
}

// blockContext returns the table name of the innermost block of a block path
func blockContext(path []string) (string, bool) {
	current := "main"
	for _, name := range path {
		current = nextBlockContext(current, name)
		if current == "" {
			return "", false
		}
	}
	return current, true
}

// nextBlockContext returns the table name of a block with a name inside a block with a table name, or "" when the
// tables do not have such a block
func nextBlockContext(current string, name string) string {
	switch name {
	case "events", "http", "stream", "mail":
		if current == "main" {
			return name
		}
	case "server":
		switch current {
		case "http":
			return "server"
		case "stream", "mail":
			return current + ".server"
		}
	case "location":
		if current == "server" || current == "location" {
			return "location"
		}
	case "if":
		if current == "server" || current == "location" {
			return current + ".if"
		}
	case "limit_except":
		if current == "location" {
			return "limit_except"
		}
	case "upstream":
		switch current {
		case "http":
			return "upstream"
		case "stream":
			return "stream.upstream"
		}
	}
	return ""
}

// allowedIn returns whether a definition may appear in a block named as BlockContext names it. NGX_ANY_CONF
// definitions list a plain if, which stands for both kinds of if block.
func allowedIn(d directives.Definition, block string) bool {
	for _, allowed := range d.Blocks() {
		if allowed == block || (allowed == "if" && strings.HasSuffix(block, ".if")) {
			return true
		}
	}
	return false
}

// policyVersions returns the nginx releases in the tables between the oldest and newest release the policy covers,
// as NginxRange works them out from nginx.min and nginx.max or from nginx.distro. When no release in the tables falls
// in the range, it returns the newest release, so a range newer than the tables reads as the newest tables.
func policyVersions(p *policy.Policy, tables *data.Tables) []string {
	countVisit("policy-versions")
	minimum, maximum := NginxRange(p, tables)
	minVersion, err := directives.ParseVersion(minimum)
	if err != nil {
		minVersion, _ = directives.ParseVersion(directives.NginxVersions()[0])
	}
	maxVersion, err := directives.ParseVersion(maximum)
	if err != nil {
		maxVersion, _ = directives.ParseVersion(directives.LatestVersion())
	}
	versions := []string{}
	for _, version := range directives.NginxVersions() {
		v, _ := directives.ParseVersion(version)
		if directives.CompareVersions(v, minVersion) >= 0 && directives.CompareVersions(v, maxVersion) <= 0 {
			versions = append(versions, version)
		}
	}
	if len(versions) == 0 {
		versions = append(versions, directives.LatestVersion())
	}
	return versions
}

// checkVersions returns policyVersions for the check, worked out once per check
func checkVersions(c *Context) []string {
	versions, ok := c.Data["policy-versions"].([]string)
	if !ok {
		versions = policyVersions(c.Policy, c.Tables())
		c.Data["policy-versions"] = versions
	}
	return versions
}

// thirdParty returns whether a definition comes from a module outside nginx's own source, whose tables are read from
// one commit rather than per nginx release
func thirdParty(d directives.Definition) bool {
	return d.Ranges == nil
}

// Definitions returns the definitions of a directive that exist for the policy: those in some nginx release the
// policy covers, and, when nginx.modules names the modules, only those third-party definitions whose module is among
// them. Modules are not filtered by nginx.distro, since module-unavailable reports every module a distro does not
// package, nginx's own and third-party alike.
func Definitions(c *Context, name string) []directives.Definition {
	versions := checkVersions(c)
	modules := c.Policy.Nginx.Modules
	found := []directives.Definition{}
	for _, d := range directives.Lookup(name) {
		if thirdParty(d) && modules != nil && !listsModule(modules, d.Module) {
			continue
		}
		for _, version := range versions {
			if d.InVersion(version) {
				found = append(found, d)
				break
			}
		}
	}
	return found
}

// listsModule returns whether a module list names a module. A listed name matches the module itself and the
// http_, stream_ and mail_ forms of it, so perl matches http_perl and lua matches stream_lua.
func listsModule(list []string, module string) bool {
	for _, name := range list {
		switch module {
		case name, "http_" + name, "stream_" + name, "mail_" + name:
			return true
		}
	}
	return false
}

// DirectChildren returns the statements directly inside a block, with the statements of included files in place of
// their include directive, since nginx reads them as if they were written there
func DirectChildren(nodes []*Node) []*Node {
	children := []*Node{}
	for _, n := range nodes {
		if n.Name() == "include" && !n.IsBlock {
			children = append(children, DirectChildren(n.Children)...)
			continue
		}
		children = append(children, n)
	}
	return children
}

// Levels calls fn for the top level of the config and for every block in it, with the statements directly inside
// each. The top level is passed with a nil block.
func (c *Config) Levels(fn func(block *Node, children []*Node)) {
	fn(nil, DirectChildren(c.Nodes))
	c.Walk(func(n *Node) {
		if n.IsBlock && !n.IsLuaBlock && !n.InValueBlock && !n.CaptureContextOnly && !nginxconfig.IsValueBlock(n.Name()) {
			fn(n, DirectChildren(n.Children))
		}
	})
}

// enclosingKey is where a check keeps, for each block name, the nearest block of that name enclosing each block
const enclosingKey = "enclosing-blocks"

// enclosing returns the nearest block named name that encloses a node, as Node.Enclosing does. The answer for each
// block is worked out once per check, so statements in deeply nested blocks do not each walk up to the top level
func (c *Context) enclosing(n *Node, name string) *Node {
	return c.enclosingFrom(n.enclosingBlock(), name)
}

// enclosingFrom returns the nearest block named name that is a block itself or encloses it, or nil
func (c *Context) enclosingFrom(block *Node, name string) *Node {
	all, _ := c.Data[enclosingKey].(map[string]map[*Node]*Node)
	if all == nil {
		all = map[string]map[*Node]*Node{}
		c.Data[enclosingKey] = all
	}
	known := all[name]
	if known == nil {
		known = map[*Node]*Node{}
		all[name] = known
	}
	var found *Node
	chain := []*Node{}
	for b := block; b != nil; b = b.enclosingBlock() {
		if f, ok := known[b]; ok {
			found = f
			break
		}
		countVisit("enclosing")
		if b.Name() == name {
			found = b
			known[b] = b
			break
		}
		chain = append(chain, b)
	}
	for _, b := range chain {
		known[b] = found
	}
	return found
}
