package rules

import (
	"strings"

	"github.com/dokku/nginx-config-validator/analysis"
	"github.com/dokku/nginx-config-validator/directives"
	"github.com/dokku/nginx-config-validator/paths"
	"github.com/dokku/nginx-config-validator/policy"
)

// Arg is one argument of a statement, with what nginx does with it
type Arg struct {
	// Index is the argument's position
	Index int

	// Value is the argument as rules read it; for if, without the condition's parentheses
	Value string

	// Kind is what nginx does with the argument
	Kind directives.Kind

	// Parts are the value's literal text and variables
	Parts []analysis.Part
}

// pathKinds are the kinds whose values name a file or a request uri
var pathKinds = map[directives.Kind]bool{
	directives.KindFilePath:  true,
	directives.KindLogPath:   true,
	directives.KindURI:       true,
	directives.KindURISplit:  true,
	directives.KindURIArgs:   true,
	directives.KindIndexName: true,
}

// uriKinds are the kinds whose values are request uris
var uriKinds = map[directives.Kind]bool{
	directives.KindURI:      true,
	directives.KindURISplit: true,
	directives.KindURIArgs:  true,
}

// Parent returns the name of the block a node sits in, or the input context's innermost block at the top level
func Parent(c *Context, n *Node) string {
	if block := n.enclosingBlock(); block != nil {
		return block.Name()
	}
	root := c.Config.Root
	if len(root) == 0 {
		return ""
	}
	return root[len(root)-1]
}

// Args returns a node's arguments with their kinds
func Args(c *Context, n *Node) []Arg {
	values := n.Args()
	if n.Name() == "if" {
		values = directives.ArgValues(n.Name(), values)
	}
	kinds := directives.ArgKinds(n.Name(), Parent(c, n), n.Args())
	args := make([]Arg, 0, len(values))
	for i, value := range values {
		kind := directives.KindURI
		if i < len(kinds) {
			kind = kinds[i]
		}
		args = append(args, Arg{Index: i, Value: value, Kind: kind, Parts: analysis.Parse(value)})
	}
	return args
}

// PathPart returns the parts of a path argument that name the path: for uris nginx splits at a ?, the parts before the
// first ? written in the config
func (a Arg) PathPart() []analysis.Part {
	if a.Kind == directives.KindURISplit || a.Kind == directives.KindURIArgs {
		before, _, _ := analysis.SplitQuery(a.Parts)
		return before
	}
	return a.Parts
}

// Checked returns whether a node's directive is checked as a directive: entries of value blocks are not, nor the
// entries of a geoip2 block
func Checked(n *Node) bool {
	if isGeoip2Entry(n) {
		return false
	}
	return !n.InValueBlock && !n.CaptureContextOnly
}

// isGeoip2Entry returns whether a node is an entry of a geoip2 block: a variable name then lookup options, or
// auto_reload, without a block of its own (ngx_http_geoip2_module.c: ngx_http_geoip2_parse_config)
func isGeoip2Entry(n *Node) bool {
	if n.Parent == nil || n.Parent.Name() != "geoip2" || n.IsBlock {
		return false
	}
	return strings.HasPrefix(n.Name(), "$") || n.Name() == "auto_reload"
}

// Analysis returns what the variables of the config can hold, worked out from every statement, capture context
// included. It is computed once per check, and only kept once every file has been read, so an include filter that
// calls it while files are loading never fixes a partial result. It stops with the check and is then kept as it is, so
// no rule works it out again: every capture is unsafe, but what it says of $host, $fastcgi_script_name and
// $fastcgi_path_info only reflects the statements read before it stopped. A stopped check returns its error instead of
// a report, so no finding or absence of one from such an analysis reaches the caller.
func (c *Context) Analysis() *analysis.Analysis {
	if a, ok := c.Data["analysis"].(*analysis.Analysis); ok {
		return a
	}
	nginxMin := c.Policy.Nginx.Min
	if c.Policy.Nginx.Distro != "" {
		nginxMin, _ = NginxRange(c.Policy, c.Tables())
	}
	a := analysis.New(nginxMin)
	if !wholeConfig(c) && !c.Policy.Allow.FragmentCaptures {
		a.Unseen("the check sees only a fragment, and a map in another config nginx loads into the same block can set the captures inside its requests; set allow.fragment_captures only when every such config is trusted")
	}
	stopped := false
	c.Config.WalkAll(func(n *Node) {
		if stopped || c.Stopped() {
			stopped = true
			return
		}
		a.Statement(n.Name(), Parent(c, n), n.Args(), n.InValueBlock)
	})
	if stopped {
		a.Unseen("the check stopped before every regex was read")
	}
	if c.Config.Loaded || stopped {
		c.Data["analysis"] = a
	}
	return a
}

// wholeConfig returns whether the check sees a whole nginx config: one declared main whose top-level statements,
// included files' included, are all ones nginx allows at main level. Anything else is treated as a fragment, whatever
// context it was declared with, since nginx refuses a server or location at main level.
func wholeConfig(c *Context) bool {
	if whole, ok := c.Data["whole-config"].(bool); ok {
		return whole
	}
	whole := len(c.Config.Root) == 0 && wholeConfigNodes(c)
	c.Data["whole-config"] = whole
	return whole
}

// wholeConfigNodes returns whether the top-level statements of a check, included files' included, are all ones nginx
// allows at main level
func wholeConfigNodes(c *Context) bool {
	whole := true
	var check func(nodes []*Node)
	check = func(nodes []*Node) {
		for _, n := range nodes {
			if n.Name() == "include" {
				check(n.Children)
				continue
			}
			if !allowedInMain(n.Name()) {
				whole = false
			}
		}
	}
	check(c.Config.Nodes)
	return whole
}

// allowedInMain returns whether some definition of a directive may appear at main level
func allowedInMain(name string) bool {
	for _, d := range directives.Lookup(name) {
		for _, block := range d.Blocks() {
			if block == "main" {
				return true
			}
		}
	}
	return false
}

// containment says whether a path value stays inside a set of directories
type containment struct {
	// dirs are the allowed directories
	dirs []string

	// strict refuses the directory itself for a value without variables
	strict bool

	// checker resolves paths; zero means the context's checker
	checker *paths.Checker

	// root allows values starting with a root-valued variable, which serve-path contains
	root bool

	// node is the statement the value belongs to, which decides whether the uri starts with /
	node *Node
}

// Contained returns whether a path value stays inside one of the directories once its variables are filled in, and
// if not, why. A value starting with a root-valued variable is contained, since serve-path contains every root and
// alias. Otherwise the literal directory before the first variable must be inside a directory, every variable must be
// segment-valued or hold a whole uri, and no segment may be or become . or ..
func (c *Context) contained(parts []analysis.Part, rule containment) (bool, string) {
	a := c.AnalysisAt(rule.node)
	if dots := a.DotSegments(parts); len(dots) > 0 {
		return false, "it has the dot segment " + dots[0]
	}
	if problems := a.StructureProblems(parts); len(problems) > 0 {
		return false, problems[0]
	}
	for _, name := range analysis.Variables(parts) {
		if v := a.Variable(name); v.Class == analysis.ClassUnsafe {
			return false, "the $" + name + " variable can leave the directory"
		}
	}

	anchor := a.Anchor(parts)
	switch {
	case anchor.Problem != "":
		return false, anchor.Problem
	case anchor.Root && rule.root && usesDefaultRoot(c, rule.node):
		return false, "it starts with $" + parts[0].Var + ", which holds nginx's default root html here, a relative path, since no root or alias is set for it"
	case anchor.Root && rule.root:
		return true, ""
	case anchor.Root:
		return false, "it starts with a variable that holds the root, which is not in an allowed directory"
	case !strings.HasPrefix(anchor.Dir, "/"):
		return false, "it is not an absolute path"
	}

	checker := c.Paths
	if rule.checker != nil {
		checker = *rule.checker
	}
	ok, err := checker.Within(anchor.Dir, rule.dirs, rule.strict && anchor.Whole)
	if err != nil {
		return false, err.Error()
	}
	if !ok {
		return false, "it is not in an allowed directory"
	}
	return true, ""
}

// AnalysisAt returns the analysis for values of a statement: one where uri variables start with / when the statement
// sits in a prefix or exact location whose name starts with /, and the plain analysis elsewhere
func (c *Context) AnalysisAt(n *Node) *analysis.Analysis {
	if n != nil && slashLocation(c, n) {
		return c.Analysis().WithSlashURI()
	}
	return c.Analysis()
}

// slashLocation returns whether a statement sits, at any depth, in a prefix or exact location whose name starts
// with /. Only uris starting with / reach it, since nginx searches the locations nested in a prefix location only
// when the prefix matched. Elsewhere, such as at the server level or in a regex or named location, an internal
// redirect can bring a uri that does not start with /.
//
// The answer for each location is worked out once per check.
func slashLocation(c *Context, n *Node) bool {
	known, _ := c.Data["slash-locations"].(map[*Node]bool)
	if known == nil {
		known = map[*Node]bool{}
		c.Data["slash-locations"] = known
	}
	found := false
	chain := []*Node{}
	for location := c.enclosing(n, "location"); location != nil; location = c.enclosingFrom(location.enclosingBlock(), "location") {
		if k, ok := known[location]; ok {
			found = k
			break
		}
		countVisit("slash-location")
		if slashName(location.Args()) {
			found = true
			known[location] = true
			break
		}
		chain = append(chain, location)
	}
	for _, location := range chain {
		known[location] = found
	}
	return found
}

// slashName returns whether location arguments name a prefix or exact location starting with /
func slashName(args []string) bool {
	switch {
	case len(args) == 1:
		return strings.HasPrefix(args[0], "/") || strings.HasPrefix(args[0], "=/") || strings.HasPrefix(args[0], "^~/")
	case len(args) == 2 && (args[0] == "=" || args[0] == "^~"):
		return strings.HasPrefix(args[1], "/")
	}
	return false
}

// lexical returns a checker that compares paths as text, for paths opened in another filesystem
func (c *Context) lexical() *paths.Checker {
	return &paths.Checker{FS: c.Paths.FS, Mode: paths.Lexical}
}

// absolute returns a path value with a relative path joined to the conf root, and false when it is relative and
// there is no conf root
func (c *Context) absolute(parts []analysis.Part) ([]analysis.Part, bool) {
	if len(parts) > 0 && !parts[0].IsVar() && strings.HasPrefix(parts[0].Text, "/") {
		return parts, true
	}
	if len(parts) > 0 && parts[0].IsVar() {
		switch c.Analysis().Variable(parts[0].Var).Class {
		case analysis.ClassRoot, analysis.ClassURI:
			return parts, true
		}
	}
	if c.Config.ConfRoot == "" {
		return parts, false
	}
	root := strings.TrimSuffix(c.Config.ConfRoot, "/") + "/"
	if len(parts) > 0 && !parts[0].IsVar() {
		joined := append([]analysis.Part{{Text: root + parts[0].Text}}, parts[1:]...)
		return joined, true
	}
	return append([]analysis.Part{{Text: root}}, parts...), true
}

// readable returns whether the caller can open a regular file through the check's filesystem. Anything else, such as
// a named pipe or a device, is not readable and is never opened, since opening one can block or act on the device.
func (c *Context) readable(path string) bool {
	name := strings.TrimPrefix(path, "/")
	if name == "" {
		name = "."
	}
	f, err := paths.OpenRegular(c.Paths.FS, name)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

// refuses returns whether the current rule's findings refuse the config
func (c *Context) refuses() bool {
	return c.action == policy.ActionRefuse
}

// rule is a rule built from its metadata and a statement function
type rule struct {
	meta      Meta
	statement func(c *Context, n *Node)
}

// Meta returns the rule's metadata
func (r rule) Meta() Meta {
	return r.meta
}

// Statement checks one statement
func (r rule) Statement(c *Context, n *Node) {
	if r.statement != nil {
		r.statement(c, n)
	}
}

// Finish does nothing for rules that only look at statements
func (r rule) Finish(c *Context) {}

// includeRule is a rule that also decides whether included files are read
type includeRule struct {
	rule
	mayFollow func(c *Context, n *Node, file string) bool
	mayList   func(c *Context, n *Node, dir string) bool
}

// MayFollow returns whether the files of an include directive may be read
func (r includeRule) MayFollow(c *Context, n *Node, file string) bool {
	return r.mayFollow(c, n, file)
}

// MayList returns whether an include glob pattern may list a directory, or true when the rule does not decide it
func (r includeRule) MayList(c *Context, n *Node, dir string) bool {
	if r.mayList == nil {
		return true
	}
	return r.mayList(c, n, dir)
}
