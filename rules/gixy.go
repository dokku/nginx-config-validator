package rules

import (
	"fmt"
	"regexp/syntax"
	"strconv"
	"strings"

	"github.com/dokku/nginx-config-validator/analysis"
	"github.com/dokku/nginx-config-validator/directives"
	"github.com/dokku/nginx-config-validator/policy"
)

func init() {
	register(
		aliasTraversal,
		proxyPassVariableHost,
		proxyPassVariableScheme,
		headerInjection,
		hostSpoofing,
		addHeaderRedefinition,
		unanchoredRegex,
		regexRedos,
		missingInternal,
		h2cSmuggling,
	)
}

// GixyRules are the IDs of the rules that report config mistakes in the style of gixy, rather than policy violations
var GixyRules = []string{
	"alias-traversal",
	"proxy-pass-variable-host",
	"proxy-pass-variable-scheme",
	"header-injection",
	"host-spoofing",
	"add-header-redefinition",
	"unanchored-regex",
	"regex-redos",
	"missing-internal",
	"h2c-smuggling",
}

// wholeRule is a rule that looks at the whole config once every file has been read
type wholeRule struct {
	meta   Meta
	finish func(c *Context)
}

// Meta returns the rule's metadata
func (r wholeRule) Meta() Meta {
	return r.meta
}

// Statement does nothing, since the rule looks at the whole config in Finish
func (r wholeRule) Statement(c *Context, n *Node) {}

// Finish checks the whole config
func (r wholeRule) Finish(c *Context) {
	r.finish(c)
}

// allowIt names the policy setting that allows what a rule reports
func allowIt(id string) string {
	return "set rules." + id + ".action to off to allow it"
}

var aliasTraversal = rule{
	meta: Meta{
		ID:            "alias-traversal",
		Risk:          policy.RiskMedium,
		DefaultAction: policy.ActionWarn,
		Summary:       "A prefix location without a trailing / whose alias ends in /, so a request for /prefix../ reaches the alias's parent",
		CWE:           "CWE-22",
		Subscribes:    []string{"alias"},
		SupersededBy:  []string{"alias-prefix-slash-mismatch"},
	},
	statement: func(c *Context, n *Node) {
		if !Checked(n) || len(n.Args()) == 0 {
			return
		}
		prefix, ok := locationPrefix(c, n)
		if !ok || strings.HasSuffix(prefix, "/") {
			return
		}
		if strings.HasSuffix(withoutVariables(analysis.Parse(n.Args()[0])), "/") {
			c.Report(n, "alias %s ends in / but its location prefix %s does not, so %s../ reaches the alias's parent directory; %s", n.Args()[0], prefix, prefix, allowIt("alias-traversal"))
		}
	},
}

// pathVariables are variables that always start with /, so in an upstream url they start its path, not its host
var pathVariables = map[string]bool{"uri": true, "document_uri": true, "request_uri": true}

// upstreamTarget is an upstream url split into its scheme and the rest
type upstreamTarget struct {
	// scheme is the text before ://, empty when there is none
	scheme string

	// hasScheme is set when the value holds ://
	hasScheme bool

	// rest is the text after ://, or the whole value
	rest string
}

// parseUpstream splits an upstream url at its first ://
func parseUpstream(value string) upstreamTarget {
	if scheme, rest, ok := strings.Cut(value, "://"); ok {
		return upstreamTarget{scheme: scheme, hasScheme: true, rest: rest}
	}
	return upstreamTarget{rest: value}
}

// hostVariable returns the first variable in the host part of an upstream url, or "". The host part runs to the first
// literal / or ?, to a variable that always starts with /, or to $is_args, which is ? or empty with empty $args. A variable after the port's : is in the port, not the host,
// except in a unix: socket path, which is all host.
func (t upstreamTarget) hostVariable() string {
	authority := ""
	for _, part := range analysis.Parse(t.rest) {
		if !part.IsVar() {
			if i := strings.IndexAny(part.Text, "/?"); i >= 0 {
				return ""
			}
			authority += part.Text
			continue
		}
		if pathVariables[part.Var] || part.Var == "is_args" {
			return ""
		}
		if !strings.HasPrefix(strings.ToLower(authority), "unix:") && inPort(authority) {
			continue
		}
		return part.Var
	}
	return ""
}

// inPort returns whether text written after the host has reached the port: a : after a non-empty host, or after the
// closing ] of an IPv6 address
func inPort(authority string) bool {
	if strings.HasPrefix(authority, "[") {
		end := strings.IndexByte(authority, ']')
		return end >= 0 && strings.HasPrefix(authority[end+1:], ":")
	}
	i := strings.IndexByte(authority, ':')
	return i > 0
}

// passTargets returns the upstream url arguments of a *_pass directive
func passTargets(c *Context, n *Node) []Arg {
	if !Checked(n) || !strings.HasSuffix(n.Name(), "_pass") {
		return nil
	}
	targets := []Arg{}
	for _, arg := range Args(c, n) {
		if arg.Kind == directives.KindUpstreamURL {
			targets = append(targets, arg)
		}
	}
	return targets
}

// passDirectives are the directives whose target nginx connects to, as passTargets reads them
var passDirectives = []string{"proxy_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "grpc_pass", "memcached_pass",
	"tunnel_pass", "memc_pass", "redis_pass", "redis2_pass"}

// countVisit is called once per unit of work whose count the cost tests bound. It does nothing outside tests.
var countVisit = func(what string) {}

// internalLocation returns whether a location holds internal directly, so clients cannot reach it, working it out
// once per location per check
func internalLocation(c *Context, location *Node) bool {
	cache, ok := c.Data["internal-locations"].(map[*Node]bool)
	if !ok {
		cache = map[*Node]bool{}
		c.Data["internal-locations"] = cache
	}
	if internal, ok := cache[location]; ok {
		return internal
	}
	countVisit("internal")
	internal := len(directNamed(DirectChildren(location.Children), "internal")) > 0
	cache[location] = internal
	return internal
}

// inInternalLocation returns whether the nearest enclosing location of a node is internal
func inInternalLocation(c *Context, n *Node) bool {
	location := c.enclosing(n, "location")
	return location != nil && internalLocation(c, location)
}

var proxyPassVariableHost = rule{
	meta: Meta{
		ID:            "proxy-pass-variable-host",
		Risk:          policy.RiskMedium,
		DefaultAction: policy.ActionWarn,
		Summary:       "A variable in the host part of a *_pass target, which lets the variable's value choose where nginx connects",
		CWE:           "CWE-918",
		Subscribes:    passDirectives,
	},
	statement: func(c *Context, n *Node) {
		targets := passTargets(c, n)
		if len(targets) == 0 || inInternalLocation(c, n) {
			return
		}
		for _, arg := range targets {
			if name := parseUpstream(arg.Value).hostVariable(); name != "" {
				c.Report(n, "%s %s takes its host from the $%s variable, so the variable's value chooses where nginx connects; %s", n.Name(), arg.Value, name, allowIt("proxy-pass-variable-host"))
			}
		}
	},
}

var proxyPassVariableScheme = rule{
	meta: Meta{
		ID:            "proxy-pass-variable-scheme",
		Risk:          policy.RiskMedium,
		DefaultAction: policy.ActionWarn,
		Summary:       "A variable in the scheme of a *_pass target, which lets the variable's value choose the protocol nginx speaks",
		CWE:           "CWE-918",
		Subscribes:    passDirectives,
	},
	statement: func(c *Context, n *Node) {
		targets := passTargets(c, n)
		if len(targets) == 0 || inInternalLocation(c, n) {
			return
		}
		for _, arg := range targets {
			target := parseUpstream(arg.Value)
			if target.hasScheme && strings.Contains(target.scheme, "$") {
				c.Report(n, "%s %s takes its scheme from a variable, so the variable's value chooses the protocol nginx speaks; %s", n.Name(), arg.Value, allowIt("proxy-pass-variable-scheme"))
			}
		}
	},
}

// headerValues returns the arguments of a statement whose values nginx sends in a response header, a request header
// or an upstream request line: the value of add_header and proxy_set_header, redirect targets of return, which become
// the Location header, rewrite replacements, which become the Location header or the uri passed upstream, and *_pass
// targets
func headerValues(c *Context, n *Node) []Arg {
	if !Checked(n) {
		return nil
	}
	values := []Arg{}
	for _, arg := range Args(c, n) {
		switch {
		case n.Name() == "return" && arg.Kind == directives.KindRedirectURL:
			values = append(values, arg)
		case (n.Name() == "add_header" || n.Name() == "proxy_set_header" || n.Name() == "rewrite") && arg.Index == 1:
			values = append(values, arg)
		case strings.HasSuffix(n.Name(), "_pass") && arg.Kind == directives.KindUpstreamURL:
			values = append(values, arg)
		}
	}
	return values
}

// decodedURIVariables are variables that hold the request uri after nginx decodes it, so %0A in the request becomes a
// line feed in them
var decodedURIVariables = map[string]bool{"uri": true, "document_uri": true}

var headerInjection = rule{
	meta: Meta{
		ID:            "header-injection",
		Risk:          policy.RiskMedium,
		DefaultAction: policy.ActionWarn,
		Summary:       "Header values, redirect targets, rewrite replacements and upstream targets built from the decoded request uri, or from regex captures of it that can hold a line feed",
		CWE:           "CWE-113",
		Subscribes:    append([]string{"add_header", "proxy_set_header", "return", "rewrite"}, passDirectives...),
	},
	statement: func(c *Context, n *Node) {
		for _, arg := range headerValues(c, n) {
			for _, name := range analysis.Variables(arg.Parts) {
				switch {
				case decodedURIVariables[name]:
					c.Report(n, "%s %s uses $%s, which holds the decoded request uri, so %%0A in a request puts a line feed in the header or upstream request; %s", n.Name(), strings.Join(n.Args(), " "), name, allowIt("header-injection"))
					return
				case captureCanHoldLineFeed(c, n, name):
					c.Report(n, "%s %s uses $%s, a capture of the decoded request uri that can hold a line feed, so %%0A in a request puts it in the header or upstream request; %s", n.Name(), strings.Join(n.Args(), " "), name, allowIt("header-injection"))
					return
				}
			}
		}
	},
}

// uriRegex is a regex nginx matches against the decoded request uri
type uriRegex struct {
	pattern  string
	caseless bool
}

// captureScope is what the regexes nginx matches against the decoded request uri set at one block: the captures,
// by number and by name, that can hold a line feed. Scopes chain to the enclosing block's.
type captureScope struct {
	parent *captureScope

	// lineFeed are the capture variables, as numbers and names, that can hold a line feed
	lineFeed map[string]bool

	// unparsed is set when a regex Go cannot parse sets captures here, which are then assumed to hold a line feed
	unparsed bool
}

// parseRegex parses a regex for header-injection; tests count its calls
var parseRegex = syntax.Parse

// captureScopeOf returns the capture scope of a block, or of the top level for nil, computing each block's own
// regexes once per check: a regex location, an if block that matches $uri or $document_uri, and rewrite regexes
// directly inside the block
func captureScopeOf(c *Context, block *Node) *captureScope {
	scopes, ok := c.Data["header-injection.scopes"].(map[*Node]*captureScope)
	if !ok {
		scopes = map[*Node]*captureScope{}
		c.Data["header-injection.scopes"] = scopes
	}
	if scope, ok := scopes[block]; ok {
		return scope
	}
	scope := &captureScope{lineFeed: map[string]bool{}}
	regexes := []uriRegex{}
	children := c.Config.Nodes
	if block != nil {
		scope.parent = captureScopeOf(c, enclosingBlock(block))
		children = block.Children
		switch block.Name() {
		case "location":
			if pattern, caseless, ok := locationRegex(block.Args()); ok {
				regexes = append(regexes, uriRegex{pattern, caseless})
			}
		case "if":
			if pattern, caseless, ok := uriCondition(ArgValues(block)); ok {
				regexes = append(regexes, uriRegex{pattern, caseless})
			}
		}
	}
	for _, child := range DirectChildren(children) {
		if child.Name() == "rewrite" && len(child.Args()) > 0 && Checked(child) {
			regexes = append(regexes, uriRegex{pattern: child.Args()[0]})
		}
	}
	for _, regex := range regexes {
		flags := syntax.Perl
		if regex.caseless {
			flags |= syntax.FoldCase
		}
		parsed, err := parseRegex(regex.pattern, flags)
		if err != nil {
			scope.unparsed = true
			continue
		}
		lineFeedCaptures(parsed, scope.lineFeed)
	}
	scopes[block] = scope
	return scope
}

// ArgValues returns a node's argument values as rules read them
func ArgValues(n *Node) []string {
	return directives.ArgValues(n.Name(), n.Args())
}

// locationRegex returns the regex of a regex location
func locationRegex(args []string) (string, bool, bool) {
	switch {
	case len(args) == 2 && args[0] == "~":
		return args[1], false, true
	case len(args) == 2 && args[0] == "~*":
		return args[1], true, true
	case len(args) == 1 && strings.HasPrefix(args[0], "~*"):
		return args[0][2:], true, true
	case len(args) == 1 && strings.HasPrefix(args[0], "~"):
		return args[0][1:], false, true
	}
	return "", false, false
}

// uriCondition returns the regex of an if condition that matches $uri or $document_uri. Empty values, left by a
// parenthesis written apart from the condition, are skipped.
func uriCondition(values []string) (string, bool, bool) {
	condition := []string{}
	for _, value := range values {
		if value != "" {
			condition = append(condition, value)
		}
	}
	values = condition
	if len(values) != 3 {
		return "", false, false
	}
	subject := strings.TrimPrefix(strings.TrimSuffix(strings.TrimPrefix(values[0], "${"), "}"), "$")
	if !decodedURIVariables[subject] {
		return "", false, false
	}
	switch values[1] {
	case "~":
		return values[2], false, true
	case "~*":
		return values[2], true, true
	}
	return "", false, false
}

// captureCanHoldLineFeed returns whether a variable is a capture that some regex matched against the decoded request
// uri in scope of a node sets to a value that can hold a line feed. A numbered capture of a regex Go cannot parse is
// assumed to be able to.
func captureCanHoldLineFeed(c *Context, n *Node, name string) bool {
	_, numbered := analysis.CaptureGroup(name)
	for scope := captureScopeOf(c, enclosingBlock(n)); scope != nil; scope = scope.parent {
		if scope.lineFeed[name] || (numbered && scope.unparsed) {
			return true
		}
	}
	return false
}

// lineFeedCaptures records the captures of a parsed regex that can match a string holding a line feed, by number and
// by name, and returns whether the node can. It looks at each node once.
func lineFeedCaptures(node *syntax.Regexp, lineFeed map[string]bool) bool {
	countVisit("header-injection.node")
	switch node.Op {
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL, syntax.OpLiteral, syntax.OpCharClass:
		return matchesRune(node, '\n')
	}
	can := false
	for _, sub := range node.Sub {
		if lineFeedCaptures(sub, lineFeed) {
			can = true
		}
	}
	if can && node.Op == syntax.OpCapture {
		lineFeed[strconv.Itoa(node.Cap)] = true
		if node.Name != "" {
			lineFeed[node.Name] = true
		}
	}
	return can
}

// matchesRune returns whether a parsed regex can match a string that holds a rune
func matchesRune(node *syntax.Regexp, r rune) bool {
	switch node.Op {
	case syntax.OpAnyChar:
		return true
	case syntax.OpAnyCharNotNL:
		return r != '\n'
	case syntax.OpLiteral:
		for _, literal := range node.Rune {
			if literal == r {
				return true
			}
		}
		return false
	case syntax.OpCharClass:
		for i := 0; i+1 < len(node.Rune); i += 2 {
			if node.Rune[i] <= r && r <= node.Rune[i+1] {
				return true
			}
		}
		return false
	}
	for _, sub := range node.Sub {
		if matchesRune(sub, r) {
			return true
		}
	}
	return false
}

var hostSpoofing = rule{
	meta: Meta{
		ID:            "host-spoofing",
		Risk:          policy.RiskLow,
		DefaultAction: policy.ActionWarn,
		Summary:       "$http_host, the Host header as the client sent it, in proxy_set_header Host or in a redirect target",
		Subscribes:    []string{"proxy_set_header", "return", "rewrite", "error_page"},
	},
	statement: func(c *Context, n *Node) {
		if !Checked(n) {
			return
		}
		for _, arg := range Args(c, n) {
			header := n.Name() == "proxy_set_header" && arg.Index == 1 && strings.EqualFold(n.Args()[0], "host")
			if !header && arg.Kind != directives.KindRedirectURL {
				continue
			}
			for _, name := range analysis.Variables(arg.Parts) {
				if name == "http_host" {
					c.Report(n, "%s %s uses $http_host, the Host header as the client sent it, which may name any host; use $host, which nginx checks, or %s", n.Name(), strings.Join(n.Args(), " "), allowIt("host-spoofing"))
					return
				}
			}
		}
	},
}

// directNamed returns the statements among a block's direct children with a name, skipping ones that are not checked
func directNamed(children []*Node, name string) []*Node {
	found := []*Node{}
	for _, child := range children {
		if child.Name() == name && Checked(child) {
			found = append(found, child)
		}
	}
	return found
}

// enclosingBlock returns the nearest enclosing block of a node, skipping include directives, or nil at the top level
func enclosingBlock(n *Node) *Node {
	for p := n.Parent; p != nil; p = p.Parent {
		if p.Name() != "include" {
			return p
		}
	}
	return nil
}

// headerSet is the add_header headers in effect at a block: its own, after those of the enclosing set it merges
type headerSet struct {
	// parent is the enclosing set this one merges, or nil
	parent *headerSet

	// own are the header names this set adds, lowercased, in the order set, without those of parent
	own []string

	// display are the names of own as written, by lowercased name
	display map[string]string

	// count is the number of headers in effect
	count int
}

// has returns whether a lowercased header name is in effect
func (h *headerSet) has(name string) bool {
	for set := h; set != nil; set = set.parent {
		if _, ok := set.display[name]; ok {
			return true
		}
	}
	return false
}

// each calls fn with every header in effect, lowercased and as written, in the order set, until fn returns false
func (h *headerSet) each(fn func(name string, written string) bool) bool {
	if h == nil {
		return true
	}
	if !h.parent.each(fn) {
		return false
	}
	for _, name := range h.own {
		if !fn(name, h.display[name]) {
			return false
		}
	}
	return true
}

// newHeaderSet returns the headers of add_header statements after those of a set it merges, which may be nil
func newHeaderSet(parent *headerSet, statements []*Node) *headerSet {
	set := &headerSet{parent: parent, display: map[string]string{}}
	if parent != nil {
		set.count = parent.count
	}
	for _, statement := range statements {
		if len(statement.Args()) == 0 {
			continue
		}
		name := strings.ToLower(statement.Args()[0])
		if _, ok := set.display[name]; ok || parent.has(name) {
			continue
		}
		set.own = append(set.own, name)
		set.display[name] = statement.Args()[0]
		set.count++
	}
	return set
}

// headerLevel is the headers in effect at one level of the config and the add_header_inherit mode in effect there
type headerLevel struct {
	headers *headerSet
	inherit string
}

// droppedHeadersShown is how many dropped header names a finding of add-header-redefinition names
const droppedHeadersShown = 5

var addHeaderRedefinition = wholeRule{
	meta: Meta{
		ID:            "add-header-redefinition",
		Risk:          policy.RiskLow,
		DefaultAction: policy.ActionWarn,
		Summary:       "An add_header in a nested block that drops headers the enclosing block adds, since nginx inherits add_header only into blocks that set none",
		CWE:           "CWE-693",
		Subscribes:    []string{},
	},
	finish: func(c *Context) {
		levels := map[*Node]headerLevel{}
		c.Config.Levels(func(block *Node, children []*Node) {
			if c.Stopped() {
				return
			}
			parent := headerLevel{inherit: "on"}
			if block != nil {
				parent = levelOf(levels, enclosingBlock(block))
			}
			level := parent
			for _, setting := range directNamed(children, "add_header_inherit") {
				if len(setting.Args()) > 0 {
					level.inherit = setting.Args()[0]
				}
			}
			own := withArgs(directNamed(children, "add_header"))
			if len(own) == 0 {
				if block != nil && level.inherit == "off" {
					level.headers = nil
				}
				levels[block] = level
				return
			}
			if block != nil && level.inherit == "merge" {
				level.headers = newHeaderSet(parent.headers, own)
			} else {
				level.headers = newHeaderSet(nil, own)
			}
			levels[block] = level
			if block == nil || level.inherit != "on" || parent.headers == nil {
				return
			}
			kept := 0
			for _, name := range level.headers.own {
				if parent.headers.has(name) {
					kept++
				}
			}
			count := parent.headers.count - kept
			if count == 0 {
				return
			}
			shown := []string{}
			parent.headers.each(func(name string, written string) bool {
				if _, ok := level.headers.display[name]; !ok {
					shown = append(shown, written)
				}
				return len(shown) < droppedHeadersShown
			})
			dropped := strings.Join(shown, ", ")
			if count > len(shown) {
				dropped = fmt.Sprintf("%s and %d more", dropped, count-len(shown))
			}
			c.Report(own[0], "add_header %s in this %s block drops %s, which the enclosing block adds, since nginx inherits add_header only into blocks that set none; repeat them here, use add_header_inherit merge on nginx 1.29.3 or later, or %s",
				own[0].Args()[0], block.Name(), dropped, allowIt("add-header-redefinition"))
		})
	},
}

// withArgs returns the statements that have arguments. nginx refuses a statement without the arguments its directive
// needs, but the rules run before nginx does, so they skip such a statement rather than read arguments it lacks
func withArgs(statements []*Node) []*Node {
	kept := make([]*Node, 0, len(statements))
	for _, statement := range statements {
		if len(statement.Args()) > 0 {
			kept = append(kept, statement)
		}
	}
	return kept
}

// levelOf returns the headers in effect at a block, or at the nearest enclosing block that has them
func levelOf(levels map[*Node]headerLevel, block *Node) headerLevel {
	for {
		if level, ok := levels[block]; ok {
			return level
		}
		if block == nil {
			return headerLevel{inherit: "on"}
		}
		block = enclosingBlock(block)
	}
}

// regexArgs returns the regexes of a location, if or valid_referers statement, without their ~ or ~* marker
func regexArgs(c *Context, n *Node) []uriRegex {
	if !Checked(n) {
		return nil
	}
	switch n.Name() {
	case "location":
		if pattern, caseless, ok := locationRegex(n.Args()); ok {
			return []uriRegex{{pattern, caseless}}
		}
	case "if":
		regexes := []uriRegex{}
		values := ArgValues(n)
		for _, arg := range Args(c, n) {
			if arg.Kind == directives.KindRegexCaptures {
				caseless := arg.Index > 0 && strings.HasSuffix(values[arg.Index-1], "*")
				regexes = append(regexes, uriRegex{arg.Value, caseless})
			}
		}
		return regexes
	case "valid_referers":
		regexes := []uriRegex{}
		for _, arg := range n.Args() {
			if strings.HasPrefix(arg, "~") {
				regexes = append(regexes, uriRegex{strings.TrimPrefix(strings.TrimPrefix(arg, "~"), "*"), true})
			}
		}
		return regexes
	}
	return nil
}

var unanchoredRegex = rule{
	meta: Meta{
		ID:            "unanchored-regex",
		Risk:          policy.RiskLow,
		DefaultAction: policy.ActionWarn,
		Summary:       "A location or valid_referers regex with neither ^ at its start nor $ at its end, which matches anywhere in the text",
		CWE:           "CWE-625",
		Subscribes:    []string{"location", "valid_referers"},
	},
	statement: func(c *Context, n *Node) {
		for _, regex := range regexArgs(c, n) {
			if !anchored(regex.pattern) && !anchoredParsed(regex.pattern) {
				c.Report(n, "%s regex %s has neither ^ at its start nor $ at its end, so it matches anywhere in the text; %s", n.Name(), quoteValue(regex.pattern), allowIt("unanchored-regex"))
			}
		}
	},
}

// anchored returns whether a regex starts with ^ or \A, or ends with an unescaped $, \z or \Z
func anchored(pattern string) bool {
	if strings.HasPrefix(pattern, "^") || strings.HasPrefix(pattern, `\A`) {
		return true
	}
	if strings.HasSuffix(pattern, `\z`) || strings.HasSuffix(pattern, `\Z`) {
		return escapes(pattern[:len(pattern)-2])%2 == 0
	}
	if strings.HasSuffix(pattern, "$") {
		return escapes(pattern[:len(pattern)-1])%2 == 0
	}
	return false
}

// anchoredParsed returns whether every alternative of a regex starts with ^ or \A, or every one ends with $, \z or
// \Z, as in (^/a|^/b)
func anchoredParsed(pattern string) bool {
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return false
	}
	return anchoredAt(parsed, true) || anchoredAt(parsed, false)
}

// anchoredAt returns whether a parsed regex is anchored at its start, or at its end when start is false
func anchoredAt(node *syntax.Regexp, start bool) bool {
	switch node.Op {
	case syntax.OpBeginLine, syntax.OpBeginText:
		return start
	case syntax.OpEndLine, syntax.OpEndText:
		return !start
	case syntax.OpCapture:
		return anchoredAt(node.Sub[0], start)
	case syntax.OpConcat:
		if len(node.Sub) == 0 {
			return false
		}
		if start {
			return anchoredAt(node.Sub[0], start)
		}
		return anchoredAt(node.Sub[len(node.Sub)-1], start)
	case syntax.OpAlternate:
		for _, sub := range node.Sub {
			if !anchoredAt(sub, start) {
				return false
			}
		}
		return len(node.Sub) > 0
	}
	return false
}

// escapes returns how many backslashes end a text
func escapes(text string) int {
	count := 0
	for i := len(text) - 1; i >= 0 && text[i] == '\\'; i-- {
		count++
	}
	return count
}

var regexRedos = rule{
	meta: Meta{
		ID:            "regex-redos",
		Risk:          policy.RiskLow,
		DefaultAction: policy.ActionWarn,
		Summary:       "A location or if regex with a repeated group that holds another repeat, which can take exponential time on some inputs",
		CWE:           "CWE-1333",
		Subscribes:    []string{"location", "if"},
	},
	statement: func(c *Context, n *Node) {
		for _, regex := range regexArgs(c, n) {
			if c.Stopped() {
				return
			}
			parsed, err := syntax.Parse(regex.pattern, syntax.Perl)
			if err != nil {
				continue
			}
			if nestedRepeat(parsed, false, &redosWalk{left: redosBudget}) {
				c.Report(n, "%s regex %s repeats a group that holds another repeat, which can take exponential time on some requests; %s", n.Name(), quoteValue(regex.pattern), allowIt("regex-redos"))
			}
		}
	},
}

// repeats returns whether a regex node repeats its contents more than once
func repeats(node *syntax.Regexp) bool {
	switch node.Op {
	case syntax.OpStar, syntax.OpPlus:
		return true
	case syntax.OpRepeat:
		return node.Max == -1 || node.Max > 1
	}
	return false
}

// variableRepeat returns whether a repeat can match its contents a varying number of times, so a text can be split
// between it and an enclosing repeat in more than one way. a{2} cannot.
func variableRepeat(node *syntax.Regexp) bool {
	return repeats(node) && !(node.Op == syntax.OpRepeat && node.Min == node.Max)
}

// redosBudget is how many regex nodes regex-redos looks at per regex to tell whether a repeat is delimited. Past it,
// a repeat counts as not delimited, so the regex is judged as if each pass of the repeat could be split more than one
// way.
const redosBudget = 4096

// redosWalk is the budget left for one regex
type redosWalk struct {
	left int
}

// spend takes one node from the budget, and returns false when there is none left
func (w *redosWalk) spend() bool {
	countVisit("regex-redos.node")
	if w.left <= 0 {
		return false
	}
	w.left--
	return true
}

// nestedRepeat returns whether a regex holds a varying repeat inside another repeat, unless each pass of the outer
// repeat ends in a literal the inner repeats cannot match, as in (\w+/)*, which splits a text only one way
func nestedRepeat(node *syntax.Regexp, inside bool, w *redosWalk) bool {
	if inside && variableRepeat(node) {
		return true
	}
	if repeats(node) {
		inside = !w.delimited(node.Sub[0])
	}
	for _, sub := range node.Sub {
		if nestedRepeat(sub, inside, w) {
			return true
		}
	}
	return false
}

// delimited returns whether a repeated body ends in a literal whose first rune no repeat before it can match
func (w *redosWalk) delimited(body *syntax.Regexp) bool {
	for body.Op == syntax.OpCapture {
		body = body.Sub[0]
	}
	if body.Op != syntax.OpConcat || len(body.Sub) < 2 {
		return false
	}
	last := body.Sub[len(body.Sub)-1]
	if last.Op != syntax.OpLiteral || len(last.Rune) == 0 {
		return false
	}
	for _, sub := range body.Sub[:len(body.Sub)-1] {
		if !w.clear(sub, last.Rune[0]) {
			return false
		}
	}
	return true
}

// clear returns whether no repeat in a regex node can match a rune. It returns false when the budget runs out.
func (w *redosWalk) clear(node *syntax.Regexp, r rune) bool {
	if !w.spend() {
		return false
	}
	if repeats(node) && w.matches(node.Sub[0], r) {
		return false
	}
	for _, sub := range node.Sub {
		if !w.clear(sub, r) {
			return false
		}
	}
	return true
}

// matches returns whether a regex node can match a string that holds a rune, as matchesRune does. It returns true
// when the budget runs out.
func (w *redosWalk) matches(node *syntax.Regexp, r rune) bool {
	if !w.spend() {
		return true
	}
	switch node.Op {
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL, syntax.OpLiteral, syntax.OpCharClass:
		return matchesRune(node, r)
	}
	for _, sub := range node.Sub {
		if w.matches(sub, r) {
			return true
		}
	}
	return false
}

var missingInternal = wholeRule{
	meta: Meta{
		ID:            "missing-internal",
		Risk:          policy.RiskLow,
		DefaultAction: policy.ActionWarn,
		Summary:       "A location that serves an error_page target without internal, so clients can request the error page directly",
		Subscribes:    []string{},
	},
	finish: func(c *Context) {
		if c.Stopped() {
			return
		}
		handled := map[*Node]map[string]bool{}
		c.Config.Walk(func(n *Node) {
			if n.Name() != "error_page" || !Checked(n) || c.Stopped() {
				return
			}
			args := Args(c, n)
			if len(args) < 2 {
				return
			}
			target := args[len(args)-1]
			if target.Kind != directives.KindURISplit || len(analysis.Variables(target.Parts)) > 0 {
				return
			}
			path, _, _ := strings.Cut(target.Value, "?")
			server := c.enclosing(n, "server")
			if handled[server] == nil {
				handled[server] = map[string]bool{}
			}
			if handled[server][path] {
				return
			}
			handled[server][path] = true
			for _, location := range locationsFor(c, server)[path] {
				if c.Stopped() {
					return
				}
				countVisit("missing-internal.location")
				if internalLocation(c, location) {
					continue
				}
				c.Report(location, "location %s serves the error_page target %s from %s:%d but is not internal, so clients can request it directly; add internal or %s",
					strings.Join(location.Args(), " "), path, n.File, n.Line, allowIt("missing-internal"))
			}
		})
	},
}

// locationsFor returns the prefix and exact locations of a server, or of the top level outside servers for nil, by
// path, indexing each once per check
func locationsFor(c *Context, server *Node) map[string][]*Node {
	indexes, ok := c.Data["missing-internal.locations"].(map[*Node]map[string][]*Node)
	if !ok {
		indexes = map[*Node]map[string][]*Node{}
		c.Data["missing-internal.locations"] = indexes
	}
	if index, ok := indexes[server]; ok {
		return index
	}
	index := map[string][]*Node{}
	var walk func(nodes []*Node)
	walk = func(nodes []*Node) {
		for _, n := range nodes {
			countVisit("missing-internal.index")
			if n.Name() == "location" && Checked(n) {
				args := n.Args()
				switch {
				case len(args) == 1:
					index[args[0]] = append(index[args[0]], n)
				case len(args) == 2 && (args[0] == "=" || args[0] == "^~"):
					index[args[1]] = append(index[args[1]], n)
				}
			}
			if n.Name() == "server" && n.IsBlock {
				continue
			}
			walk(n.Children)
		}
	}
	if server != nil {
		walk(server.Children)
	} else {
		walk(c.Config.Nodes)
	}
	indexes[server] = index
	return index
}

var h2cSmuggling = wholeRule{
	meta: Meta{
		ID:            "h2c-smuggling",
		Risk:          policy.RiskMedium,
		DefaultAction: policy.ActionWarn,
		Summary:       "proxy_set_header Upgrade $http_upgrade with a Connection header the client controls, which lets a client upgrade the upstream connection to h2c past nginx",
		CWE:           "CWE-444",
		Subscribes:    []string{},
	},
	finish: func(c *Context) {
		c.Config.Levels(func(block *Node, children []*Node) {
			if c.Stopped() {
				return
			}
			var upgrade *Node
			connection := ""
			for _, header := range directNamed(children, "proxy_set_header") {
				args := header.Args()
				if len(args) < 2 {
					continue
				}
				variables := analysis.Variables(analysis.Parse(args[1]))
				switch strings.ToLower(args[0]) {
				case "upgrade":
					for _, name := range variables {
						if name == "http_upgrade" && upgrade == nil {
							upgrade = header
						}
					}
				case "connection":
					for _, name := range variables {
						if strings.HasPrefix(name, "http_") {
							connection = args[1]
						}
					}
				}
			}
			if upgrade != nil && connection != "" {
				c.Report(upgrade, "proxy_set_header Upgrade %s with Connection %s forwards the client's own Upgrade and Connection headers, so a client can upgrade the upstream connection to h2c past nginx; %s",
					upgrade.Args()[1], connection, fmt.Sprintf("forward only websocket upgrades, with Upgrade and Connection set from maps over $http_upgrade that pass websocket and nothing else, or %s", allowIt("h2c-smuggling")))
			}
		})
	},
}
