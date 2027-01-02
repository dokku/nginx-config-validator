package rules

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/dokku/nginx-config-validator/directives"
	"github.com/dokku/nginx-config-validator/policy"
)

func init() {
	register(sharedVariableDefinition)
}

// sharedVariableDefinition applies one rule to every variable name a config registers for the whole http block, as a
// directive's target or as a named group of a regex, including entries of files included into value blocks: the name
// is not a built-in variable, and starts with the caller's prefix when one is set
var sharedVariableDefinition = rule{
	meta: Meta{
		ID:            "shared-variable-definition",
		Risk:          policy.RiskHigh,
		DefaultAction: policy.ActionOff,
		Summary:       "Variables registered for the whole http block are not built-in variables and start with the caller's prefix",
		Options: []Option{
			{
				Name:    "prefix",
				Kind:    "string",
				Summary: "The prefix every variable the config registers for the whole http block must start with; empty checks only built-in variables",
			},
		},
	},
	statement: func(c *Context, n *Node) {
		if n.CaptureContextOnly || inStream(c, n) {
			return
		}
		for _, regex := range sharedRegexes(c, n) {
			for _, name := range groupNames(regex) {
				checkSharedName(c, n, fmt.Sprintf("the regex %s names the capture", quoted(regex)), name, false)
			}
		}
		if n.InValueBlock && !isGeoip2Entry(n) {
			return
		}
		if target, ok := sharedVariableTarget(n); ok {
			checkSharedName(c, n, definingDirective(n)+" defines", variableName(target), builtinOnlyTargets[n.Name()])
		}
	},
}

// checkSharedName reports a variable name registered for the whole http block that is a built-in variable, or that
// does not start with the prefix when one is set and builtinOnly is not. subject says what registers it, such as "map
// defines".
func checkSharedName(c *Context, n *Node, subject string, name string, builtinOnly bool) {
	if directives.BuiltinName(name, false) {
		c.Report(n, "%s $%s, a built-in variable or one under a built-in prefix, for every server in the http block; rules.shared-variable-definition refuses redefining built-in variables", subject, name)
		return
	}
	if builtinOnly {
		return
	}
	prefix := strings.TrimPrefix(c.Option("prefix"), "$")
	if prefix != "" && !strings.HasPrefix(strings.ToLower(name), strings.ToLower(prefix)) {
		c.Report(n, "%s $%s for every server in the http block, and the name does not start with %s in rules.shared-variable-definition.prefix", subject, name, quoted(prefix))
	}
}

// sharedVariableTargets are the http directives in the tables that define a variable's value for every server in the
// http block, and the position of the variable among their arguments; -1 is the last argument. map, geo,
// split_clients, json_set and perl_set may only be set in the http block, and js_set and js_var give the variable one
// handler for the whole http block wherever they are set. auth_request_set is listed in builtinOnlyTargets too. set and
// the set_* directives built on the ndk register the name so that other definitions still win, and are not listed.
var sharedVariableTargets = map[string]int{
	"map":              1,
	"geo":              -1,
	"split_clients":    1,
	"json_set":         0,
	"perl_set":         0,
	"js_set":           0,
	"js_var":           0,
	"auth_request_set": 0,
}

// builtinOnlyTargets are the directives in sharedVariableTargets whose target is checked only against the built-in
// variables. auth_request_set only sets its variable in requests to its own block, but registers the name for the
// whole http block in a way that takes over a built-in variable of that name, or under a built-in prefix; another
// file's map of the same name still wins.
var builtinOnlyTargets = map[string]bool{"auth_request_set": true}

// sharedRegexes returns a statement's regexes, whose named groups nginx registers as variables for the whole http block:
// arguments nginx reads as regexes, and the regex keys of map entries, including entries of files included into a map
// block
func sharedRegexes(c *Context, n *Node) []string {
	regexes := []string{}
	switch {
	case n.InValueBlock:
		if block := n.enclosingBlock(); block != nil && block.Name() == "map" && strings.HasPrefix(n.Name(), "~") {
			regexes = append(regexes, n.Name())
		}
	case !isGeoip2Entry(n):
		for _, arg := range Args(c, n) {
			if arg.Kind == directives.KindRegexCaptures || arg.Kind == directives.KindRegex {
				regexes = append(regexes, arg.Value)
			}
		}
	}
	return regexes
}

// groupName matches text that starts a named group: (?<name>, (?'name' or (?P<name>
var groupName = regexp.MustCompile(`\(\?(?:P?<([A-Za-z_][A-Za-z0-9_]*)>|'([A-Za-z_][A-Za-z0-9_]*)')`)

// groupNames returns the name of every text in a regex that starts a named group, written (?<name>, (?'name' or
// (?P<name>, wherever it is. Text inside a character class, a comment, a \Q...\E quote or after a backslash is not
// skipped, since PCRE has enough ways to make such text part of the pattern that reading them is left to nginx.
func groupNames(regex string) []string {
	names := []string{}
	for _, match := range groupName.FindAllStringSubmatch(regex, -1) {
		names = append(names, match[1]+match[2])
	}
	return names
}

// variableName returns the name of a variable argument without its $ and braces
func variableName(target string) string {
	return strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(target, "$"), "{"), "}")
}

// sharedVariableTarget returns the variable a statement defines for the whole http block: the target argument of a
// directive in sharedVariableTargets, or the name of a geoip2 entry, whose module is outside the tables
func sharedVariableTarget(n *Node) (string, bool) {
	if isGeoip2Entry(n) {
		return n.Name(), strings.HasPrefix(n.Name(), "$")
	}
	position, ok := sharedVariableTargets[n.Name()]
	args := n.Args()
	if !ok || len(args) == 0 {
		return "", false
	}
	if position < 0 {
		position = len(args) - 1
	}
	if position >= len(args) {
		return "", false
	}
	return args[position], true
}

// definingDirective names the directive that defines a variable: the statement itself, or geoip2 for one of its
// entries
func definingDirective(n *Node) string {
	if isGeoip2Entry(n) {
		return "geoip2"
	}
	return n.Name()
}

// inStream returns whether a statement is in a stream block, whose variables are separate from the http block's
func inStream(c *Context, n *Node) bool {
	root := c.Config.Root
	if len(root) > 0 && root[0] == "stream" {
		return true
	}
	return c.enclosing(n, "stream") != nil
}
