package rules

import (
	"strings"

	"github.com/dokku/nginx-config-validator/policy"
)

func init() {
	register(reservedName)
}

// reservedName refuses upstream and shared memory zone names that start with a reserved prefix, whether a statement
// declares them or refers to them
var reservedName = rule{
	meta: Meta{
		ID:            "reserved-name",
		Risk:          policy.RiskHigh,
		DefaultAction: policy.ActionRefuse,
		Summary:       "Upstream and shared memory zone names a config declares or refers to do not start with a reserved prefix",
		Subscribes: []string{
			"upstream", "zone", "sticky",
			"limit_req_zone", "limit_conn_zone",
			"proxy_cache_path", "fastcgi_cache_path", "uwsgi_cache_path", "scgi_cache_path",
			"ssl_session_cache", "ssl_ocsp_cache",
			"lua_shared_dict", "js_shared_dict_zone",
			"proxy_pass", "grpc_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "memcached_pass", "tunnel_pass",
			"memc_pass", "redis2_pass", "redis_pass",
			"limit_req", "limit_conn",
			"proxy_cache", "fastcgi_cache", "uwsgi_cache", "scgi_cache",
		},
		Options: []Option{
			{
				Name:    "prefixes",
				Kind:    "list",
				Summary: "Name prefixes reserved for the caller; with none set the rule finds nothing",
			},
			{
				Name:    "allowed",
				Kind:    "list",
				Summary: "Reserved upstream names the config may refer to, and declare as an upstream block with a zone of the same name",
			},
		},
	},
	statement: func(c *Context, n *Node) {
		if !Checked(n) {
			return
		}
		prefixes := nonEmptyOption(c, "prefixes")
		if len(prefixes) == 0 {
			return
		}
		allowed := nonEmptyOption(c, "allowed")
		for _, name := range reservedNameArgs(n) {
			fold := name.kind == "upstream"
		check:
			for _, prefix := range prefixes {
				switch {
				case name.variable:
					if mayStartWith(name.value, prefix, fold) {
						c.Report(n, "%s refers to a %s name from variables, starting %s, which can start with the reserved prefix %s in rules.reserved-name.prefixes", n.Name(), name.kind, quoted(name.value), quoted(prefix))
					}
				case !hasNamePrefix(name.value, prefix, fold):
					continue
				case !name.reference && allowedDeclaration(c, n, name, allowed):
					continue
				case !name.reference:
					c.Report(n, "%s declares the %s name %s, which starts with the reserved prefix %s in rules.reserved-name.prefixes", n.Name(), name.kind, quoted(name.value), quoted(prefix))
				case name.kind != "upstream":
					c.Report(n, "%s refers to the %s name %s, which starts with the reserved prefix %s in rules.reserved-name.prefixes", n.Name(), name.kind, quoted(name.value), quoted(prefix))
				case !containsName(allowed, name.value, fold):
					c.Report(n, "%s refers to the %s name %s, which starts with the reserved prefix %s in rules.reserved-name.prefixes and is not in rules.reserved-name.allowed", n.Name(), name.kind, quoted(name.value), quoted(prefix))
				default:
					continue
				}
				break check
			}
		}
	},
}

// namedArg is a name a statement declares or refers to
type namedArg struct {
	// kind is "upstream" or "zone"
	kind string

	// value is the name, or the literal text before its first variable when variable is set
	value string

	// reference is set when the statement uses the name rather than declares it
	reference bool

	// variable is set when nginx builds the name from variables at run time
	variable bool
}

// nonEmptyOption returns the non-empty values of a list option of the rule
func nonEmptyOption(c *Context, option string) []string {
	values := []string{}
	for _, value := range c.ListOption(option) {
		if value != "" {
			values = append(values, value)
		}
	}
	return values
}

// allowedDeclaration returns whether a declaration uses an allowed name the way the caller's own config does: an
// upstream block named with an allowed name, compared like nginx compares upstream names, or a zone directive in such
// a block with the same allowed name, byte for byte
func allowedDeclaration(c *Context, n *Node, name namedArg, allowed []string) bool {
	switch n.Name() {
	case "upstream":
		return containsName(allowed, name.value, true)
	case "zone":
		block := c.enclosing(n, "upstream")
		if block == nil || len(block.Args()) == 0 || !containsName(allowed, name.value, false) {
			return false
		}
		return containsName([]string{name.value}, block.Args()[0], true)
	}
	return false
}

// reservedNameArgs returns the upstream and shared memory zone names a statement declares or refers to, read the way
// nginx reads them. Only *_pass targets and the *_cache names expand variables; every other name is literal text.
func reservedNameArgs(n *Node) []namedArg {
	args := n.Args()
	if n.Name() == "tunnel_pass" && len(args) == 0 {
		return passTarget("$host:$request_port")
	}
	if len(args) == 0 {
		return nil
	}
	switch n.Name() {
	case "upstream":
		return []namedArg{{kind: "upstream", value: args[0]}}
	case "zone", "lua_shared_dict":
		return []namedArg{{kind: "zone", value: args[0]}}
	case "limit_req_zone", "limit_conn_zone":
		return zoneOptions(args[1:], "zone=")
	case "proxy_cache_path", "fastcgi_cache_path", "uwsgi_cache_path", "scgi_cache_path":
		return zoneOptions(args[1:], "keys_zone=")
	case "sticky":
		if args[0] != "learn" {
			return nil
		}
		return zoneOptions(args[1:], "zone=")
	case "js_shared_dict_zone":
		return zoneOptions(args, "zone=")
	case "ssl_session_cache":
		return zoneOptions(args, "shared:")
	case "ssl_ocsp_cache":
		return zoneOptions(args[:1], "shared:")
	case "proxy_pass", "grpc_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "memcached_pass", "tunnel_pass",
		"memc_pass", "redis2_pass", "redis_pass":
		return passTarget(args[0])
	case "limit_req":
		names := []namedArg{}
		for _, arg := range args {
			if value, ok := strings.CutPrefix(arg, "zone="); ok {
				names = append(names, namedArg{kind: "zone", value: value, reference: true})
			}
		}
		return names
	case "limit_conn":
		return []namedArg{{kind: "zone", value: args[0], reference: true}}
	case "proxy_cache", "fastcgi_cache", "uwsgi_cache", "scgi_cache":
		if args[0] == "off" {
			return nil
		}
		value, variable := literalStart(args[0])
		return []namedArg{{kind: "zone", value: value, reference: true, variable: variable}}
	}
	return nil
}

// zoneOptions returns the zone names of the arguments that start with an option such as zone=, each name ending at
// the first colon, as nginx splits NAME:size
func zoneOptions(args []string, option string) []namedArg {
	names := []namedArg{}
	for _, arg := range args {
		if !strings.HasPrefix(arg, option) {
			continue
		}
		name, _, _ := strings.Cut(arg[len(option):], ":")
		names = append(names, namedArg{kind: "zone", value: name})
	}
	return names
}

// passTarget returns the upstream name a *_pass target refers to: its host, after any scheme and before any port, uri
// or query written in the config. A unix socket names no upstream. When a variable comes before the end of the host,
// the name is the literal text of the host before it, or empty when the variable can still be part of a scheme, since
// nginx strips the scheme after filling in the variables. A variable never ends the host, since its value can start
// with any text, even $uri after an X-Accel-Redirect.
func passTarget(target string) []namedArg {
	literal, variable := literalStart(target)
	if _, host, ok := strings.Cut(literal, "://"); ok {
		literal = host
	} else if variable && mayBeScheme(literal) {
		return []namedArg{{kind: "upstream", value: "", reference: true, variable: true}}
	}
	if strings.HasPrefix(strings.ToLower(literal), "unix:") {
		return nil
	}
	if end := strings.IndexAny(literal, ":/?"); end >= 0 {
		literal, variable = literal[:end], false
	}
	return []namedArg{{kind: "upstream", value: literal, reference: true, variable: variable}}
}

// mayBeScheme returns whether literal text followed by a variable can still become one of the schemes nginx strips
// from an evaluated upstream url
func mayBeScheme(literal string) bool {
	literal = strings.ToLower(literal)
	for _, scheme := range upstreamSchemes {
		if strings.HasPrefix(scheme, literal) {
			return true
		}
	}
	return false
}

// literalStart returns the text before the first variable of a value, and whether the value has a variable
func literalStart(value string) (string, bool) {
	if i := strings.IndexByte(value, '$'); i >= 0 {
		return value[:i], true
	}
	return value, false
}

// mayStartWith returns whether a name that starts with the given literal text can start with a prefix, once the
// variables after the text are filled in
func mayStartWith(literal, prefix string, fold bool) bool {
	if len(literal) >= len(prefix) {
		return hasNamePrefix(literal, prefix, fold)
	}
	return hasNamePrefix(prefix, literal, fold)
}

// containsName returns whether a list holds a name, byte for byte, or ignoring ASCII case when fold is set
func containsName(names []string, name string, fold bool) bool {
	for _, candidate := range names {
		if len(candidate) == len(name) && hasNamePrefix(name, candidate, fold) {
			return true
		}
	}
	return false
}

// hasNamePrefix returns whether a name starts with a prefix, byte for byte, or ignoring ASCII case when fold is set,
// as nginx compares upstream names
func hasNamePrefix(name, prefix string, fold bool) bool {
	if len(name) < len(prefix) {
		return false
	}
	if !fold {
		return name[:len(prefix)] == prefix
	}
	return asciiLower(name[:len(prefix)]) == asciiLower(prefix)
}

// asciiLower lowercases the ASCII letters of a string and leaves every other byte as it is, like nginx's ngx_tolower
func asciiLower(s string) string {
	b := []byte(s)
	for i, ch := range b {
		if ch >= 'A' && ch <= 'Z' {
			b[i] = ch + ('a' - 'A')
		}
	}
	return string(b)
}
