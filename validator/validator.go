// Package validator checks an nginx config, or a fragment of one, against a policy.
package validator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"strings"

	nginxconfig "github.com/dokku/nginx-config-parser"
	"github.com/dokku/nginx-config-validator/custom"
	"github.com/dokku/nginx-config-validator/paths"
	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/rules"
)

// Limits bound how much a check reads. A field that is zero or less uses its default, the value DefaultLimits starts
// with, whatever DefaultLimits holds now, so a caller that sets only some fields keeps the defaults for the rest.
// MaxFindings is how many findings a report keeps.
type Limits struct {
	MaxFindings     int
	MaxFiles        int
	MaxBytes        int64
	MaxIncludeDepth int
	MaxBlockDepth   int
}

// withDefaults returns the limits with every field that is zero or less set to its default
func (l Limits) withDefaults() Limits {
	if l.MaxFiles <= 0 {
		l.MaxFiles = defaultMaxFiles
	}
	if l.MaxBytes <= 0 {
		l.MaxBytes = defaultMaxBytes
	}
	if l.MaxIncludeDepth <= 0 {
		l.MaxIncludeDepth = defaultMaxIncludeDepth
	}
	if l.MaxBlockDepth <= 0 {
		l.MaxBlockDepth = defaultMaxBlockDepth
	}
	return l
}

// contextCheckInterval is how many statements a rule sees between checks of the context, so a cancelled or timed out
// check stops during a rule rather than after it
const contextCheckInterval = 256

// DefaultLimits are the limits Check uses
var DefaultLimits = Limits{
	MaxFiles:        defaultMaxFiles,
	MaxBytes:        defaultMaxBytes,
	MaxIncludeDepth: defaultMaxIncludeDepth,
	MaxBlockDepth:   defaultMaxBlockDepth,
	MaxFindings:     defaultMaxFindings,
}

// Contexts are the values Input.Context accepts
var Contexts = []string{"main", "http", "server", "location", "stream", "stream.server"}

// default* are the limits a Limits field that is zero or less uses, whatever DefaultLimits holds
const (
	defaultMaxFiles        = 1000
	defaultMaxBytes        = 16 << 20
	defaultMaxIncludeDepth = 10
	defaultMaxBlockDepth   = 64
	defaultMaxFindings     = 1000
)

// FindingLimitID is the rule ID of the last finding of a report that reached Limits.MaxFindings
const FindingLimitID = "max-findings"

// FindingLimitDocs describes the finding limit
const FindingLimitDocs = "https://github.com/dokku/nginx-config-validator#reports"

// Input is what to check
type Input struct {
	// FS is the filesystem, rooted at /; usually os.DirFS("/")
	FS fs.FS

	// Entry is the absolute path of the config or fragment
	Entry string

	// Context is "main" for a full config, or the parent block of a fragment
	Context string

	// ConfRoot is the absolute directory relative include and read paths resolve against
	ConfRoot string

	// CaptureContext are other files whose regexes set captures for this one, without being checked themselves
	CaptureContext []string
}

// Finding is one rule violation
type Finding = rules.Finding

// Report is the result of a check
type Report struct {
	// Allowed is true when no finding has the action refuse
	Allowed bool `json:"allowed"`

	// Findings are sorted by file and line, except that when the check reached Limits.MaxFindings, the last finding
	// has the rule ID FindingLimitID and says how many findings were left out
	Findings []Finding `json:"findings"`

	// FindingsLeftOut is how many findings the check left out because it reached Limits.MaxFindings
	FindingsLeftOut int `json:"findings_left_out,omitempty"`
}

// LoadPolicy reads a policy and validates it, including its rule settings against the built-in rules, and compiles
// its custom rules
func LoadPolicy(r io.Reader) (*policy.Policy, error) {
	p, err := policy.Load(r)
	if err != nil {
		return nil, err
	}
	if err := rules.ValidatePolicy(p, rules.Catalog()); err != nil {
		return nil, err
	}
	if _, err := custom.Compile(p.CustomRules); err != nil {
		return nil, err
	}
	return p, nil
}

// Check checks a config against a policy with the built-in rules. An error means the check could not finish, and
// callers must treat it as not allowed.
func Check(ctx context.Context, in Input, p *policy.Policy) (*Report, error) {
	return CheckWith(ctx, in, p, rules.Catalog(), DefaultLimits)
}

// CheckWith is Check with a given set of rules and limits. The policy's custom rules run after the given rules.
func CheckWith(ctx context.Context, in Input, p *policy.Policy, catalog []rules.Rule, limits Limits) (*Report, error) {
	if p == nil {
		return nil, errors.New("no policy")
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if err := rules.ValidatePolicy(p, catalog); err != nil {
		return nil, err
	}
	customRules, err := custom.Compile(p.CustomRules)
	if err != nil {
		return nil, err
	}
	if err := validateInput(in); err != nil {
		return nil, err
	}

	checker := paths.Checker{FS: in.FS, Mode: paths.Mode(p.PathMode())}
	if checker.Mode == paths.Resolve {
		if _, ok := in.FS.(fs.ReadLinkFS); !ok {
			return nil, errors.New("paths.check resolve needs a filesystem that implements io/fs.ReadLinkFS")
		}
	}

	active := []rules.Rule{}
	actions := map[string]policy.Action{}
	for _, rule := range append(append([]rules.Rule{}, catalog...), customRules...) {
		action := rules.EffectiveAction(rule.Meta(), p)
		if action == policy.ActionOff {
			continue
		}
		active = append(active, rule)
		actions[rule.Meta().ID] = action
	}

	config := &rules.Config{Entry: in.Entry, Root: rootBlocks(in.Context), ConfRoot: in.ConfRoot}
	c := rules.NewContext(config, p, checker)
	maxFindings := limits.MaxFindings
	if maxFindings <= 0 {
		maxFindings = defaultMaxFindings
	}
	c.LimitFindings(maxFindings)

	follow := func(n *rules.Node, file string) bool {
		for _, rule := range active {
			if filter, ok := rule.(rules.IncludeFilter); ok {
				c.Use(rule, actions[rule.Meta().ID])
				if !filter.MayFollow(c, n, file) {
					return false
				}
			}
		}
		return true
	}

	if err := loadConfig(ctx, in, limits, follow, config); err != nil {
		return nil, err
	}

	for _, rule := range active {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c.Use(rule, actions[rule.Meta().ID])
		subscribed := subscriptions(rule.Meta())
		seen := 0
		config.Walk(func(n *rules.Node) {
			if c.Err() != nil {
				return
			}
			seen++
			if seen%contextCheckInterval == 0 {
				if err := ctx.Err(); err != nil {
					c.Fail(err)
					return
				}
			}
			if subscribed == nil || subscribed[n.Name()] {
				rule.Statement(c, n)
			}
		})
		if c.Err() == nil {
			rule.Finish(c)
		}
		if err := c.Err(); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}

	findings := c.Findings()
	report := &Report{Allowed: true, Findings: findings}
	for _, finding := range findings {
		if finding.Action == policy.ActionRefuse {
			report.Allowed = false
		}
	}
	if dropped := c.DroppedFindings(); dropped > 0 {
		report.Allowed = false
		report.FindingsLeftOut = dropped
		report.Findings = append(report.Findings, Finding{
			RuleID:  FindingLimitID,
			Risk:    policy.RiskHigh,
			Action:  policy.ActionRefuse,
			Message: leftOutMessage(dropped, c.DroppedRefusals(), maxFindings),
			File:    in.Entry,
			DocsURL: FindingLimitDocs,
		})
	}
	return report, nil
}

// Load reads a config and every file it includes, within the limits, without checking it against a policy. Every
// include is followed. It is for tools run by the person who owns the config, such as the CLI's parse and dump, not
// for configs from untrusted authors, whose includes the policy's include rules decide.
func Load(ctx context.Context, in Input, limits Limits) (*rules.Config, error) {
	if err := validateInput(in); err != nil {
		return nil, err
	}
	config := &rules.Config{Entry: in.Entry, Root: rootBlocks(in.Context), ConfRoot: in.ConfRoot}
	follow := func(n *rules.Node, file string) bool {
		return true
	}
	if err := loadConfig(ctx, in, limits, follow, config); err != nil {
		return nil, err
	}
	return config, nil
}

// loadConfig reads the entry file and the capture context files into config, following the includes follow allows
func loadConfig(ctx context.Context, in Input, limits Limits, follow func(n *rules.Node, file string) bool, config *rules.Config) error {
	l := &loader{ctx: ctx, fsys: in.FS, confRoot: in.ConfRoot, limits: limits, follow: follow}
	nodes, err := l.load(in.Entry, nil, false, 0, map[string]bool{})
	if err != nil {
		return err
	}
	config.Nodes = nodes
	for _, file := range in.CaptureContext {
		nodes, err := l.load(file, nil, true, 0, map[string]bool{})
		if err != nil {
			return err
		}
		config.CaptureContext = append(config.CaptureContext, nodes...)
	}
	config.Files = l.files
	config.Loaded = true
	return nil
}

// subscriptions returns a set of the directive names a rule subscribes to, or nil for every statement
func subscriptions(meta rules.Meta) map[string]bool {
	if meta.Subscribes == nil {
		return nil
	}
	set := map[string]bool{}
	for _, name := range meta.Subscribes {
		set[name] = true
	}
	return set
}

// leftOutMessage says how many findings a check left out, how many refusals among them, and how many it kept
func leftOutMessage(dropped int, refusals int, kept int) string {
	findings := fmt.Sprintf("%d more findings were", dropped)
	if dropped == 1 {
		findings = "1 more finding was"
	}
	refused := fmt.Sprintf("%d of them refusals", refusals)
	if refusals == 1 {
		refused = "1 of them a refusal"
	}
	return fmt.Sprintf("%s left out, %s, and %d were kept, so the config is not allowed; refusals are kept before warnings", findings, refused, kept)
}

// validateInput checks the input's fields
func validateInput(in Input) error {
	if in.FS == nil {
		return errors.New("no filesystem")
	}
	if _, ok := in.FS.(fs.StatFS); !ok {
		return errors.New("the filesystem must implement io/fs.StatFS, so that files are checked before they are opened")
	}
	if !strings.HasPrefix(in.Entry, "/") {
		return fmt.Errorf("the entry file %q must be an absolute path", in.Entry)
	}
	if in.ConfRoot != "" && !strings.HasPrefix(in.ConfRoot, "/") {
		return fmt.Errorf("the conf root %q must be an absolute path", in.ConfRoot)
	}
	for _, file := range in.CaptureContext {
		if !strings.HasPrefix(file, "/") {
			return fmt.Errorf("the capture context file %q must be an absolute path", file)
		}
	}
	for _, context := range Contexts {
		if in.Context == context || in.Context == "" {
			return nil
		}
	}
	return fmt.Errorf("unknown context %q, expected one of %s", in.Context, strings.Join(Contexts, ", "))
}

// rootBlocks returns the block path of a fragment's top level
func rootBlocks(context string) []string {
	switch context {
	case "", "main":
		return []string{}
	case "server":
		return []string{"http", "server"}
	case "location":
		return []string{"http", "server", "location"}
	case "stream.server":
		return []string{"stream", "server"}
	default:
		return []string{context}
	}
}

// loader reads config files through the filesystem within the limits and expands includes
type loader struct {
	ctx      context.Context
	fsys     fs.FS
	confRoot string
	limits   Limits
	follow   func(n *rules.Node, file string) bool
	files    []string
	bytes    int64
}

// load reads and parses one file and expands its includes. stack holds the files being read, to find cycles. Unset
// limits take their defaults here, where every read starts.
func (l *loader) load(file string, parent *rules.Node, captureOnly bool, depth int, stack map[string]bool) ([]*rules.Node, error) {
	l.limits = l.limits.withDefaults()
	if err := l.ctx.Err(); err != nil {
		return nil, err
	}
	if stack[file] {
		return nil, fmt.Errorf("include cycle at %s", file)
	}

	data, err := l.read(file)
	if err != nil {
		return nil, err
	}

	statements, err := nginxconfig.Parse(data, file)
	if err != nil {
		return nil, err
	}

	stack[file] = true
	defer delete(stack, file)

	inValue := parent != nil && parent.InValueBlock
	return l.nodes(statements, parent, inValue, captureOnly, depth, stack)
}

// nodes builds the tree for parsed statements, expanding includes
func (l *loader) nodes(statements []*nginxconfig.Statement, parent *rules.Node, inValue bool, captureOnly bool, depth int, stack map[string]bool) ([]*rules.Node, error) {
	nodes := make([]*rules.Node, 0, len(statements))
	for _, statement := range statements {
		n := rules.NewNode(statement, parent, inValue, captureOnly)
		nodes = append(nodes, n)

		if statement.IsBlock {
			if n.Depth()+1 > l.limits.MaxBlockDepth {
				return nil, fmt.Errorf("blocks are nested more than %d deep at %s:%d", l.limits.MaxBlockDepth, statement.File, statement.Line)
			}
			childInValue := inValue || nginxconfig.IsValueBlock(statement.Name())
			children, err := l.nodes(statement.Block, n, childInValue, captureOnly, depth, stack)
			if err != nil {
				return nil, err
			}
			n.Children = children
			continue
		}

		if statement.Name() != "include" || len(statement.Args()) != 1 {
			continue
		}

		files, err := nginxconfig.IncludeFilesFS(globFS{l.fsys}, statement.Args()[0], l.confRoot)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", statement.File, statement.Line, err)
		}
		for _, file := range files {
			// capture context files are read, never checked, so include filters do not report on them, but every file
			// they include is read so that none of its regexes is missed
			if !captureOnly && !l.follow(n, file) {
				continue
			}
			if depth+1 > l.limits.MaxIncludeDepth {
				return nil, fmt.Errorf("includes are nested more than %d deep at %s:%d", l.limits.MaxIncludeDepth, statement.File, statement.Line)
			}
			children, err := l.load(file, n, captureOnly, depth+1, stack)
			if err != nil {
				return nil, err
			}
			n.IncludedFiles = append(n.IncludedFiles, file)
			n.Children = append(n.Children, children...)
		}
	}
	return nodes, nil
}

// read returns a regular file's contents within the file and byte limits
func (l *loader) read(file string) ([]byte, error) {
	if len(l.files) >= l.limits.MaxFiles {
		return nil, fmt.Errorf("the config reads more than %d files", l.limits.MaxFiles)
	}

	fsPath, err := nginxconfig.FSPath(file)
	if err != nil {
		return nil, err
	}
	info, err := statFile(l.fsys, fsPath)
	if err != nil {
		return nil, readError(file, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", file)
	}
	remaining := l.limits.MaxBytes - l.bytes
	if info.Size() > remaining {
		return nil, fmt.Errorf("the config is larger than %d bytes", l.limits.MaxBytes)
	}

	f, err := l.fsys.Open(fsPath)
	if err != nil {
		return nil, readError(file, err)
	}
	defer f.Close()
	readLimit := remaining
	if readLimit < math.MaxInt64 {
		readLimit++
	}
	data, err := io.ReadAll(io.LimitReader(f, readLimit))
	if err != nil {
		return nil, readError(file, err)
	}
	if int64(len(data)) > remaining {
		return nil, fmt.Errorf("the config is larger than %d bytes", l.limits.MaxBytes)
	}

	l.bytes += int64(len(data))
	l.files = append(l.files, file)
	return data, nil
}

// readError names the nginx path of a file that could not be read, without the filesystem's own path for it
func readError(file string, err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return fmt.Errorf("unable to read %s: %w", file, pathErr.Err)
	}
	return fmt.Errorf("unable to read %s: %w", file, err)
}

// globFS is the filesystem include globs are expanded through. It lists only directories and opens only regular files
// and directories, so a named pipe or a device in an include pattern is never opened: opening one can block or act on
// the device.
type globFS struct {
	fsys fs.FS
}

// Open opens a regular file or a directory
func (g globFS) Open(name string) (fs.File, error) {
	info, err := statFile(g.fsys, name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() && !info.IsDir() {
		return nil, &fs.PathError{Op: "open", Path: name, Err: errNotRegular}
	}
	return g.fsys.Open(name)
}

// Stat returns a file's info without opening it
func (g globFS) Stat(name string) (fs.FileInfo, error) {
	return statFile(g.fsys, name)
}

// ReadDir lists a directory
func (g globFS) ReadDir(name string) ([]fs.DirEntry, error) {
	info, err := statFile(g.fsys, name)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: errNotDirectory}
	}
	return fs.ReadDir(g.fsys, name)
}

// statFile returns a file's info through the filesystem's Stat, without opening the file
func statFile(fsys fs.FS, name string) (fs.FileInfo, error) {
	statFS, ok := fsys.(fs.StatFS)
	if !ok {
		return nil, errors.New("the filesystem must implement io/fs.StatFS")
	}
	return statFS.Stat(name)
}

var (
	errNotRegular   = errors.New("not a regular file or directory")
	errNotDirectory = errors.New("not a directory")
)
