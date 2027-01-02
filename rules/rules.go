// Package rules holds the rule interface, the config tree rules see, and the rule catalog.
package rules

import (
	"context"
	"fmt"
	"sort"
	"strings"

	nginxconfig "github.com/dokku/nginx-config-parser"
	"github.com/dokku/nginx-config-validator/internal/textescape"
	"github.com/dokku/nginx-config-validator/paths"
	"github.com/dokku/nginx-config-validator/policy"
)

// DocsBaseURL is where each rule's docs page lives, as DocsBaseURL + ID
const DocsBaseURL = "https://github.com/dokku/nginx-config-validator/blob/main/docs/rules/"

// Option describes one rule option
type Option struct {
	// Name is the option key under rules.<id> in the policy
	Name string `json:"name"`

	// Values are the allowed values; empty means any value of Kind
	Values []string `json:"values,omitempty"`

	// Default is the value used when the policy does not set the option
	Default string `json:"default,omitempty"`

	// Kind is "enum", "string" or "list"
	Kind string `json:"kind"`

	// Absolute is set for a list whose entries must be absolute paths other than the root directory, like the paths.*
	// entries
	Absolute bool `json:"absolute,omitempty"`

	// Summary describes the option
	Summary string `json:"summary"`
}

// Meta is what every rule declares about itself
type Meta struct {
	ID            string
	Risk          policy.Risk
	DefaultAction policy.Action
	Summary       string
	// Subscribes are the directive names the rule wants to see; nil means every statement
	Subscribes []string
	CWE        string
	Options    []Option
	// Docs is the docs page when it is not DocsBaseURL + ID, as for custom rules
	Docs string
	// SupersededBy are rules whose finding on the same statement replaces this rule's finding
	SupersededBy []string
}

// DocsURL returns the rule's docs page
func (m Meta) DocsURL() string {
	if m.Docs != "" {
		return m.Docs
	}
	return DocsBaseURL + m.ID + ".md"
}

// Rule checks a config. Statement is called for each statement the rule subscribes to, in file order, then Finish once.
type Rule interface {
	Meta() Meta
	Statement(c *Context, n *Node)
	Finish(c *Context)
}

// IncludeFilter is implemented by rules that decide whether the files of an include directive may be read
type IncludeFilter interface {
	MayFollow(c *Context, n *Node, file string) bool
}

// IncludeDirFilter is implemented by include filters that also decide whether an include glob pattern may list a
// directory while it is expanded. dir is the directory's absolute path. Refusing one refuses the include, whatever it
// would match.
type IncludeDirFilter interface {
	MayList(c *Context, n *Node, dir string) bool
}

// Finding is one rule violation
type Finding struct {
	RuleID  string        `json:"rule_id"`
	Risk    policy.Risk   `json:"risk"`
	Action  policy.Action `json:"action"`
	Message string        `json:"message"`
	File    string        `json:"file"`
	Line    int           `json:"line"`
	DocsURL string        `json:"docs_url"`

	// node is the statement the finding is about, when it was reported at one. Two statements can share a file and
	// line, so findings are matched by their statement when they have one
	node *Node
}

// place identifies where a finding is: its statement, or its file and line when it has none
type place struct {
	node *Node
	file string
	line int
}

// placeOf returns where a finding reported at a node, or at a file and line, is
func placeOf(n *Node, file string, line int) place {
	if n != nil {
		return place{node: n}
	}
	return place{file: file, line: line}
}

// Node is a statement in the config tree, with included files expanded under their include directive
type Node struct {
	*nginxconfig.Statement

	// Parent is the enclosing block or include directive, nil at the top level
	Parent *Node

	// Children are the statements of a block, or of the files an include directive read
	Children []*Node

	// IncludedFiles are the files an include directive read, in order
	IncludedFiles []string

	// InValueBlock is true for entries of map, geo, types, split_clients and charset_map blocks
	InValueBlock bool

	// CaptureContextOnly is true for statements from capture context files, which are not checked
	CaptureContextOnly bool

	// linked is set by NewNode, which fills in block and depth
	linked bool

	// block is the nearest enclosing block, skipping include directives, or nil at the top level
	block *Node

	// depth is how many blocks enclose the node
	depth int

	// args points to the statement's argument values, read once by NewNode, or is nil when it has none. It is a pointer
	// so a node stays in the same allocation size class as one without it
	args *[]string
}

// NewNode returns a node for a statement under a parent, nil at the top level, with its enclosing block and depth
// worked out once. Parent and Depth then read them without walking up the tree, and BlockPath walks only the
// enclosing blocks, skipping include directives, to build a new slice.
func NewNode(statement *nginxconfig.Statement, parent *Node, inValueBlock bool, captureContextOnly bool) *Node {
	n := &Node{Statement: statement, Parent: parent, InValueBlock: inValueBlock, CaptureContextOnly: captureContextOnly}
	n.block = blockFrom(parent)
	if n.block != nil {
		n.depth = n.block.Depth() + 1
	}
	if len(statement.Tokens) > 1 {
		args := statement.Args()
		n.args = &args
	}
	n.linked = true
	return n
}

// Args returns the statement's argument values. A node from NewNode returns the same slice on every call, so callers
// must not change its elements; one that needs to copies it first, as directives.ArgValues does. The slice's capacity
// is its length, so appending to it makes a new one.
func (n *Node) Args() []string {
	if !n.linked {
		return n.Statement.Args()
	}
	if n.args == nil {
		return []string{}
	}
	args := *n.args
	return args[:len(args):len(args)]
}

// blockFrom returns the nearest block at or above a node, skipping include directives, or nil
func blockFrom(p *Node) *Node {
	for ; p != nil; p = p.Parent {
		if p.Name() != "include" {
			return p
		}
		if p.linked {
			return p.block
		}
	}
	return nil
}

// enclosingBlock returns the nearest enclosing block, skipping include directives, or nil at the top level
func (n *Node) enclosingBlock() *Node {
	if n.linked {
		return n.block
	}
	return blockFrom(n.Parent)
}

// Depth returns how many blocks enclose the node; include directives are not blocks and do not count
func (n *Node) Depth() int {
	if n.linked {
		return n.depth
	}
	depth := 0
	for p := n.enclosingBlock(); p != nil; p = p.enclosingBlock() {
		depth++
	}
	return depth
}

// BlockPath returns the names of the blocks enclosing the node, outermost first, starting with the input context.
// include directives are not blocks and do not appear.
func (n *Node) BlockPath(root []string) []string {
	names := []string{}
	for p := n.enclosingBlock(); p != nil; p = p.enclosingBlock() {
		names = append(names, p.Name())
	}
	path := append([]string{}, root...)
	for i := len(names) - 1; i >= 0; i-- {
		path = append(path, names[i])
	}
	return path
}

// Enclosing returns the nearest enclosing block with the given name, or nil
func (n *Node) Enclosing(name string) *Node {
	for p := n.Parent; p != nil; p = p.Parent {
		if p.Name() == name {
			return p
		}
	}
	return nil
}

// Config is the expanded config a check sees
type Config struct {
	// Nodes are the top-level statements of the entry file
	Nodes []*Node

	// CaptureContext are the top-level statements of the capture context files
	CaptureContext []*Node

	// Files are every file read, in the order read
	Files []string

	// Entry is the entry file
	Entry string

	// Root is the block path of the entry file's top level, from Input.Context
	Root []string

	// ConfRoot is the directory relative paths resolve against
	ConfRoot string

	// Loaded is set once every file has been read, so whole-config analysis is complete
	Loaded bool
}

// Walk calls fn for every node in file order, including included files, depth first. It skips capture context nodes.
func (c *Config) Walk(fn func(n *Node)) {
	var walk func(nodes []*Node)
	walk = func(nodes []*Node) {
		for _, n := range nodes {
			fn(n)
			walk(n.Children)
		}
	}
	walk(c.Nodes)
}

// WalkAll is Walk that also visits capture context nodes
func (c *Config) WalkAll(fn func(n *Node)) {
	c.Walk(fn)
	var walk func(nodes []*Node)
	walk = func(nodes []*Node) {
		for _, n := range nodes {
			fn(n)
			walk(n.Children)
		}
	}
	walk(c.CaptureContext)
}

// Context is what a rule sees during a check
type Context struct {
	Config *Config
	Policy *policy.Policy
	Paths  paths.Checker

	// Data is shared state rules compute once, keyed by name
	Data map[string]any

	// maxFindings is how many findings are kept once limited is set; dropped counts the findings left out, and
	// replaceable are the indexes of kept findings that do not refuse, which a refusal replaces once the limit is reached
	maxFindings int
	limited     bool
	dropped     int
	// droppedRefusals counts the refusals left out, once every kept finding refuses
	droppedRefusals int
	replaceable     []int

	rule      Rule
	action    policy.Action
	findings  []Finding
	err       error
	ctx       context.Context
	readPaths []string
	// includePattern is the include glob pattern an include filter decides about, and once holds the findings reported
	// for one, so each is reported once per include directive
	includePattern string
	once           map[onceKey]bool
}

// quoted returns a value between double quotes for a finding message, leaving its escaping to the message
func quoted(s string) string {
	return textescape.Quote(s)
}

// NewContext returns a context for one check
func NewContext(config *Config, p *policy.Policy, checker paths.Checker) *Context {
	return &Context{Config: config, Policy: p, Paths: checker, Data: map[string]any{}}
}

// SetIncludePattern sets the include glob pattern include filters decide about, or clears it when empty. While it is
// set, a rule reports one finding per include directive and pattern, however many files or directories it looks at.
func (c *Context) SetIncludePattern(pattern string) {
	c.includePattern = pattern
}

// IncludePattern returns the include glob pattern include filters decide about, or empty when the file was named
// directly
func (c *Context) IncludePattern() string {
	return c.includePattern
}

// Use sets the rule and action findings are reported for
func (c *Context) Use(rule Rule, action policy.Action) {
	c.rule = rule
	c.action = action
}

// onceKey identifies a finding of a rule about an include pattern, reported once per include directive. The directive
// is known by its file and line, so one read twice, such as from a file included twice, is reported once, as are two
// directives with the same pattern on one line, whose findings would be the same
type onceKey struct {
	rule    string
	file    string
	line    int
	pattern string
}

// Report records a finding for the current rule at a node
func (c *Context) Report(n *Node, format string, args ...any) {
	file, line := c.Config.Entry, 0
	if n != nil {
		file, line = n.File, n.Line
	}
	c.report(n, file, line, format, args...)
}

// ReportAt records a finding for the current rule at a file and line. Characters that print as nothing or change how
// text prints, such as joiners, variation selectors, bidi controls and control characters, are escaped in the message
// (textescape.Message), so a value holding them does not look like one without them
func (c *Context) ReportAt(file string, line int, format string, args ...any) {
	c.report(nil, file, line, format, args...)
}

// report records a finding for the current rule at a file and line, and at the node there when there is one
func (c *Context) report(n *Node, file string, line int, format string, args ...any) {
	message := textescape.Message(fmt.Sprintf(format, args...))
	if c.includePattern != "" {
		key := onceKey{rule: c.rule.Meta().ID, file: file, line: line, pattern: c.includePattern}
		if c.once == nil {
			c.once = map[onceKey]bool{}
		}
		if c.once[key] {
			return
		}
		c.once[key] = true
	}
	refuses := c.action == policy.ActionRefuse
	full := c.limited && len(c.findings) >= c.maxFindings
	if full && (!refuses || len(c.replaceable) == 0) {
		c.dropped++
		if refuses {
			c.droppedRefusals++
		}
		return
	}
	meta := c.rule.Meta()
	finding := Finding{
		RuleID:  meta.ID,
		Risk:    meta.Risk,
		Action:  c.action,
		Message: message,
		File:    file,
		Line:    line,
		DocsURL: meta.DocsURL(),
		node:    n,
	}
	if full {
		c.dropped++
		last := len(c.replaceable) - 1
		c.findings[c.replaceable[last]] = finding
		c.replaceable = c.replaceable[:last]
		return
	}
	if !refuses {
		c.replaceable = append(c.replaceable, len(c.findings))
	}
	c.findings = append(c.findings, finding)
}

// Fail stops the check with an error, which callers treat as not allowed. The first error is kept.
func (c *Context) Fail(err error) {
	if c.err == nil {
		c.err = err
	}
}

// SetContext sets the context whose cancellation Stopped reports
func (c *Context) SetContext(ctx context.Context) {
	c.ctx = ctx
}

// Stopped returns whether the check should stop: a rule failed it, or its context is done, which fails it. Rules
// that do work in Finish call it as they go.
func (c *Context) Stopped() bool {
	if c.err == nil && c.ctx != nil {
		if err := c.ctx.Err(); err != nil {
			c.Fail(err)
		}
	}
	return c.err != nil
}

// Err returns the error a rule stopped the check with, or nil
func (c *Context) Err() error {
	return c.err
}

// Option returns a rule option from the policy, or the option's default
func (c *Context) Option(name string) string {
	meta := c.rule.Meta()
	if config, ok := c.Policy.Rules[meta.ID]; ok {
		if value, ok := config.Options[name]; ok {
			return fmt.Sprint(value)
		}
	}
	for _, option := range meta.Options {
		if option.Name == name {
			return option.Default
		}
	}
	return ""
}

// ListOption returns a list rule option from the policy, or nil
func (c *Context) ListOption(name string) []string {
	config, ok := c.Policy.Rules[c.rule.Meta().ID]
	if !ok {
		return nil
	}
	values, ok := config.Options[name].([]any)
	if !ok {
		return nil
	}
	list := make([]string, 0, len(values))
	for _, value := range values {
		list = append(list, fmt.Sprint(value))
	}
	return list
}

// allowRead records a file without variables that read-path allowed
func (c *Context) allowRead(path string) {
	for _, seen := range c.readPaths {
		if seen == path {
			return
		}
	}
	c.readPaths = append(c.readPaths, path)
}

// ReadPaths returns the files without variables that read-path allowed, in the order found
func (c *Context) ReadPaths() []string {
	return append([]string{}, c.readPaths...)
}

// Findings returns the findings recorded so far, sorted by file, line and rule
func (c *Context) Findings() []Finding {
	findings := append([]Finding{}, c.findings...)
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.RuleID < b.RuleID
	})
	return findings
}

// FindingCount returns how many findings were reported so far, kept or left out
func (c *Context) FindingCount() int {
	return len(c.findings) + c.dropped
}

// LimitFindings sets how many findings the check keeps. Once that many are kept, a refusal replaces the latest kept
// finding that does not refuse, and every other finding is counted, not kept, so refusals are kept before warnings.
func (c *Context) LimitFindings(max int) {
	c.maxFindings = max
	c.limited = true
}

// DroppedFindings returns how many findings were left out because the check reached its limit
func (c *Context) DroppedFindings() int {
	return c.dropped
}

// DroppedRefusals returns how many of the findings left out were refusals
func (c *Context) DroppedRefusals() int {
	return c.droppedRefusals
}

// actionRank orders actions by strictness
var actionRank = map[policy.Action]int{policy.ActionOff: 0, policy.ActionWarn: 1, policy.ActionRefuse: 2}

// DropSuperseded removes findings of rules that declare SupersededBy when a rule they name reported the same statement,
// or the same file and line for findings without one, with an action at least as strict
func DropSuperseded(findings []Finding, catalog []Rule) []Finding {
	superseded := map[string][]string{}
	for _, rule := range catalog {
		if meta := rule.Meta(); len(meta.SupersededBy) > 0 {
			superseded[meta.ID] = meta.SupersededBy
		}
	}
	if len(superseded) == 0 {
		return findings
	}
	type ruleAt struct {
		where place
		rule  string
	}
	at := map[ruleAt]int{}
	for _, f := range findings {
		key := ruleAt{placeOf(f.node, f.File, f.Line), f.RuleID}
		if rank, ok := at[key]; !ok || actionRank[f.Action] > rank {
			at[key] = actionRank[f.Action]
		}
	}
	kept := []Finding{}
	for _, f := range findings {
		drop := false
		for _, id := range superseded[f.RuleID] {
			if rank, ok := at[ruleAt{placeOf(f.node, f.File, f.Line), id}]; ok && rank >= actionRank[f.Action] {
				drop = true
			}
		}
		if !drop {
			kept = append(kept, f)
		}
	}
	return kept
}

// EffectiveAction returns a rule's action under a policy: the policy's setting or the rule's default, forced to
// refuse when the rule's risk is above the policy's max_risk, unless it is off. unknown-directive is forced to refuse,
// even when off, whenever limits.zones_total is set, since a directive outside the tables can declare shared memory
// that zone-size cannot count.
func EffectiveAction(meta Meta, p *policy.Policy) policy.Action {
	if meta.ID == unknownDirective.meta.ID && p.Limits != nil && p.Limits.ZonesTotal != "" {
		return policy.ActionRefuse
	}
	action := meta.DefaultAction
	if config, ok := p.Rules[meta.ID]; ok && config.Action != "" {
		action = config.Action
	}
	if action == policy.ActionOff {
		return action
	}
	if p.MaxRisk != "" && meta.Risk.Level() > p.MaxRisk.Level() {
		return policy.ActionRefuse
	}
	return action
}

// ValidatePolicy checks the policy's rule settings against a catalog: known rule IDs, options and option values
func ValidatePolicy(p *policy.Policy, catalog []Rule) error {
	byID := map[string]Meta{}
	for _, rule := range catalog {
		byID[rule.Meta().ID] = rule.Meta()
	}

	errs := []string{}
	ids := make([]string, 0, len(p.Rules))
	for id := range p.Rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		meta, ok := byID[id]
		if !ok {
			errs = append(errs, fmt.Sprintf("rules.%s is not a known rule", id))
			continue
		}
		for name, value := range p.Rules[id].Options {
			option, ok := findOption(meta, name)
			if !ok {
				errs = append(errs, fmt.Sprintf("rules.%s.%s is not an option of the rule", id, name))
				continue
			}
			if err := checkOptionValue(option, value); err != nil {
				errs = append(errs, fmt.Sprintf("rules.%s.%s: %v", id, name, err))
			}
		}
	}

	if len(errs) > 0 {
		return invalidPolicy(errs)
	}
	return nil
}

// findOption returns a rule's option by name
func findOption(meta Meta, name string) (Option, bool) {
	for _, option := range meta.Options {
		if option.Name == name {
			return option, true
		}
	}
	return Option{}, false
}

// checkOptionValue checks a policy value against an option's kind and allowed values
func checkOptionValue(option Option, value any) error {
	switch option.Kind {
	case "list":
		list, ok := value.([]any)
		if !ok {
			return fmt.Errorf("must be a list")
		}
		if option.Absolute {
			for _, entry := range list {
				if s, ok := entry.(string); !ok || !strings.HasPrefix(s, "/") {
					return fmt.Errorf("entries must be absolute paths, got %v", entry)
				} else if policy.RootDir(s) {
					return fmt.Errorf("entries may not be the root directory, which would allow files anywhere, got %s", textescape.Quote(s))
				}
			}
		}
		return nil
	case "enum":
		s, ok := value.(string)
		if !ok {
			return fmt.Errorf("must be one of %s", strings.Join(option.Values, ", "))
		}
		for _, allowed := range option.Values {
			if s == allowed {
				return nil
			}
		}
		return fmt.Errorf("must be one of %s, got %s", strings.Join(option.Values, ", "), textescape.Quote(s))
	default:
		if _, ok := value.(string); !ok {
			return fmt.Errorf("must be a string")
		}
		return nil
	}
}

// invalidPolicy returns an error listing a policy's problems, one per line
func invalidPolicy(problems []string) error {
	lines := textescape.Lines{"invalid policy:"}
	for _, problem := range problems {
		lines = append(lines, "  "+problem)
	}
	return lines
}
