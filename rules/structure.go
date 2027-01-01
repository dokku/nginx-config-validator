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
// outside the tables, since the tables then cannot say what may appear in it.
func BlockContext(c *Context, n *Node) (string, bool) {
	return blockContext(n.BlockPath(c.Config.Root))
}

// blockContext returns the table name of the innermost block of a block path
func blockContext(path []string) (string, bool) {
	current := "main"
	for _, name := range path {
		next := ""
		switch name {
		case "events", "http", "stream", "mail":
			if current == "main" {
				next = name
			}
		case "server":
			switch current {
			case "http":
				next = "server"
			case "stream", "mail":
				next = current + ".server"
			}
		case "location":
			if current == "server" || current == "location" {
				next = "location"
			}
		case "if":
			if current == "server" || current == "location" {
				next = current + ".if"
			}
		case "limit_except":
			if current == "location" {
				next = "limit_except"
			}
		case "upstream":
			switch current {
			case "http":
				next = "upstream"
			case "stream":
				next = "stream.upstream"
			}
		}
		if next == "" {
			return "", false
		}
		current = next
	}
	return current, true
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

// thirdPartyModules returns the third-party modules a policy makes available: nginx.modules, or the modules of
// nginx.distro's packages. It returns nil when neither is set, which leaves every module available.
func thirdPartyModules(p *policy.Policy, tables *data.Tables) []string {
	if p.Nginx.Distro != "" {
		if d, ok := tables.Distro(p.Nginx.Distro); ok {
			return append([]string{}, d.Modules...)
		}
	}
	return p.Nginx.Modules
}

// thirdParty returns whether a definition comes from a module outside nginx's own source, whose tables are read from
// one commit rather than per nginx release
func thirdParty(d directives.Definition) bool {
	return d.Ranges == nil
}

// Definitions returns the definitions of a directive that exist for the policy: those in some nginx release the
// policy covers, and, when nginx.modules or nginx.distro names the modules, only those third-party definitions whose
// module is among them. nginx's own modules are judged by version alone, since module-unavailable reports the ones a
// distro does not package.
func Definitions(c *Context, name string) []directives.Definition {
	versions, ok := c.Data["policy-versions"].([]string)
	if !ok {
		versions = policyVersions(c.Policy, c.Tables())
		c.Data["policy-versions"] = versions
	}
	modules := thirdPartyModules(c.Policy, c.Tables())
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
