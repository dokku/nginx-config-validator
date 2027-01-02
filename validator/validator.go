// Package validator checks an nginx config, or a fragment of one, against a policy.
package validator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"path"
	"strings"

	nginxconfig "github.com/dokku/nginx-config-parser"
	"github.com/dokku/nginx-config-validator/custom"
	"github.com/dokku/nginx-config-validator/paths"
	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/rules"

	"github.com/dokku/nginx-config-validator/internal/textescape"
)

// Limits bound how much a check reads. A field that is zero or less uses its default, the value DefaultLimits starts
// with, whatever DefaultLimits holds now, so a caller that sets only some fields keeps the defaults for the rest.
// MaxFindings is how many findings a report keeps.
type Limits struct {
	MaxFindings int
	MaxFiles    int
	MaxBytes    int64
	// MaxIncludeDepth is how deep includes may nest. A value above MaxIncludeDepthCeiling uses MaxIncludeDepthCeiling,
	// since the loader and the rules walk included files recursively
	MaxIncludeDepth int
	// MaxBlockDepth is how deep blocks may nest, counted from the fragment's top level and through included files. The
	// parser is given the same limit for each file, so it never refuses a depth this allows. A value above
	// MaxBlockDepthCeiling uses MaxBlockDepthCeiling, since the parser and the rules walk blocks recursively
	MaxBlockDepth int
	// MaxGlobEntries is how many directory entries and files the include globs of a check may look at in total
	MaxGlobEntries int
	// MaxStatements is how many statements a check may read in total, counting block directives, the statements in
	// their blocks and the statements of included files. Each file is parsed with what is left, so the parser stops
	// partway through a file that would pass it
	MaxStatements int
	// MaxTokens is how many tokens a check may read in total, across every file. Each file's tokens are counted before
	// it is parsed, as an upper bound that also counts the words of comments and Lua block bodies, so a check over it
	// stops before the parser builds them. The memory a check takes grows with its tokens and statements: up to about
	// 300 bytes a token when each statement holds one token, where the cost of each statement dominates
	MaxTokens int
	// MaxStatementTokens is how many tokens one statement may hold, its directive name included. The parser stops as
	// soon as a statement passes it
	MaxStatementTokens int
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
	if l.MaxIncludeDepth > MaxIncludeDepthCeiling {
		l.MaxIncludeDepth = MaxIncludeDepthCeiling
	}
	if l.MaxBlockDepth <= 0 {
		l.MaxBlockDepth = defaultMaxBlockDepth
	}
	if l.MaxBlockDepth > MaxBlockDepthCeiling {
		l.MaxBlockDepth = MaxBlockDepthCeiling
	}
	if l.MaxGlobEntries <= 0 {
		l.MaxGlobEntries = defaultMaxGlobEntries
	}
	if l.MaxStatements <= 0 {
		l.MaxStatements = defaultMaxStatements
	}
	if l.MaxTokens <= 0 {
		l.MaxTokens = defaultMaxTokens
	}
	if l.MaxStatementTokens <= 0 {
		l.MaxStatementTokens = defaultMaxStatementTokens
	}
	return l
}

// MaxBlockDepthCeiling is the highest Limits.MaxBlockDepth a check uses. The parser and the rules walk blocks
// recursively, and a much deeper config could grow the stack past what the Go runtime allows, which stops the process
const MaxBlockDepthCeiling = 10000

// MaxIncludeDepthCeiling is the highest Limits.MaxIncludeDepth a check uses. The loader and the rules walk the tree
// recursively through includes as well as blocks, so together with MaxBlockDepthCeiling it bounds how deep that goes
const MaxIncludeDepthCeiling = 1000

// contextCheckInterval is how many statements a rule sees between checks of the context, so a cancelled or timed out
// check stops during a rule rather than after it
const contextCheckInterval = 256

// DefaultLimits are the limits Check uses
var DefaultLimits = Limits{
	MaxFiles:           defaultMaxFiles,
	MaxBytes:           defaultMaxBytes,
	MaxIncludeDepth:    defaultMaxIncludeDepth,
	MaxBlockDepth:      defaultMaxBlockDepth,
	MaxFindings:        defaultMaxFindings,
	MaxGlobEntries:     defaultMaxGlobEntries,
	MaxStatements:      defaultMaxStatements,
	MaxTokens:          defaultMaxTokens,
	MaxStatementTokens: defaultMaxStatementTokens,
}

// Contexts are the values Input.Context accepts
var Contexts = []string{"main", "http", "server", "location", "stream", "stream.server"}

// default* are the limits a Limits field that is zero or less uses, whatever DefaultLimits holds
const (
	defaultMaxFiles           = 1000
	defaultMaxBytes           = 16 << 20
	defaultMaxIncludeDepth    = 10
	defaultMaxBlockDepth      = 64
	defaultMaxFindings        = 1000
	defaultMaxGlobEntries     = 100000
	defaultMaxStatements      = 1000000
	defaultMaxTokens          = 1000000
	defaultMaxStatementTokens = 10000
)

// FindingLimitID is the rule ID of the last finding of a report that reached Limits.MaxFindings
const FindingLimitID = "max-findings"

// FindingLimitDocs describes the finding limit
const FindingLimitDocs = "https://github.com/dokku/nginx-config-validator#reports"

// Input is what to check
type Input struct {
	// FS is the filesystem, rooted at /; usually RootFS("/"), which never opens a named pipe or device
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

	// Files are every config file the check read, in the order read
	Files []string `json:"-"`

	// ReadPaths are the absolute files without variables that read-path allowed, such as certificates
	ReadPaths []string `json:"-"`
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
	c.SetContext(ctx)

	filters := includeFilters{c: c}
	for _, rule := range active {
		if _, ok := rule.(rules.IncludeFilter); ok {
			filters.rules = append(filters.rules, rule)
			filters.actions = append(filters.actions, actions[rule.Meta().ID])
		}
	}
	l := &loader{follow: filters.follow, list: filters.list, recheck: checker.Mode == paths.Resolve}
	if err := l.run(ctx, in, limits, config); err != nil {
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

	findings := rules.DropSuperseded(c.Findings(), catalog)
	report := &Report{Allowed: true, Findings: findings, Files: append([]string{}, config.Files...), ReadPaths: c.ReadPaths()}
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
	l := &loader{
		follow: func(n *rules.Node, file string, pattern string) (bool, bool) { return true, false },
	}
	if err := l.run(ctx, in, limits, config); err != nil {
		return nil, err
	}
	return config, nil
}

// includeFilters asks the rules that decide which included files are read
type includeFilters struct {
	c       *rules.Context
	rules   []rules.Rule
	actions []policy.Action
}

// follow returns whether an included file may be read, and whether a rule reported a finding about it. pattern is the
// include glob pattern that matched the file, or empty.
func (f includeFilters) follow(n *rules.Node, file string, pattern string) (bool, bool) {
	f.c.SetIncludePattern(pattern)
	defer f.c.SetIncludePattern("")
	before := f.c.FindingCount()
	for i, rule := range f.rules {
		f.c.Use(rule, f.actions[i])
		if !rule.(rules.IncludeFilter).MayFollow(f.c, n, file) {
			return false, true
		}
	}
	return true, f.c.FindingCount() != before
}

// list returns whether an include glob pattern may list a directory while it is expanded
func (f includeFilters) list(n *rules.Node, dir string, pattern string) bool {
	f.c.SetIncludePattern(pattern)
	defer f.c.SetIncludePattern("")
	for i, rule := range f.rules {
		if filter, ok := rule.(rules.IncludeDirFilter); ok {
			f.c.Use(rule, f.actions[i])
			if !filter.MayList(f.c, n, dir) {
				return false
			}
		}
	}
	return true
}

// run reads the entry file and the capture context files into config, following the includes follow allows
func (l *loader) run(ctx context.Context, in Input, limits Limits, config *rules.Config) error {
	l.ctx, l.fsys, l.confRoot, l.limits = ctx, in.FS, in.ConfRoot, limits
	nodes, err := l.load(in.Entry, in.Entry, nil, false, false, 0, map[string]bool{})
	if err != nil {
		return err
	}
	config.Nodes = nodes
	for _, file := range in.CaptureContext {
		nodes, err := l.load(file, file, nil, true, false, 0, map[string]bool{})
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
		return fmt.Errorf("the entry file %s must be an absolute path", textescape.Quote(in.Entry))
	}
	if in.ConfRoot != "" && !strings.HasPrefix(in.ConfRoot, "/") {
		return fmt.Errorf("the conf root %s must be an absolute path", textescape.Quote(in.ConfRoot))
	}
	for _, file := range in.CaptureContext {
		if !strings.HasPrefix(file, "/") {
			return fmt.Errorf("the capture context file %s must be an absolute path", textescape.Quote(file))
		}
	}
	for _, context := range Contexts {
		if in.Context == context || in.Context == "" {
			return nil
		}
	}
	return fmt.Errorf("unknown context %s, expected one of %s", textescape.Quote(in.Context), strings.Join(Contexts, ", "))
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
	// follow returns whether an included file may be read, and whether a finding was reported about it; findings
	// name a file an include glob matched by the pattern
	follow func(n *rules.Node, file string, pattern string) (bool, bool)
	// list returns whether an include glob pattern may list a directory, or is nil when every directory may be listed
	list  func(n *rules.Node, dir string, pattern string) bool
	files []string
	// recheck asks follow again about the path an included file was opened at, when the filesystem can tell it, so a
	// file swapped between the include filters' check and the read is caught
	recheck bool
	bytes   int64
	// globEntries counts the directory entries and files the include globs looked at
	globEntries int
	// statements counts the statements read so far
	statements int
	// tokens counts the tokens the files read so far may hold, as countTokens bounds them
	tokens int
}

// load reads and parses one file and expands its includes. stack holds the files being read, to find cycles. Unset
// limits take their defaults here, where every read starts.
func (l *loader) load(file string, pattern string, parent *rules.Node, captureOnly bool, reported bool, depth int, stack map[string]bool) ([]*rules.Node, error) {
	l.limits = l.limits.withDefaults()
	if err := l.ctx.Err(); err != nil {
		return nil, err
	}
	if stack[file] {
		return nil, fmt.Errorf("include cycle at %s", file)
	}

	var recheck func(real string) bool
	if l.recheck && parent != nil && !captureOnly && !reported {
		recheck = func(real string) bool {
			ok, _ := l.follow(parent, real, pattern)
			return ok
		}
	}
	data, skip, err := l.read(file, recheck)
	if err != nil || skip {
		return nil, err
	}

	l.tokens += countTokens(data)
	if l.tokens > l.limits.MaxTokens {
		return nil, fmt.Errorf("the config may hold more than %d tokens, reached in %s", l.limits.MaxTokens, file)
	}
	remaining := max(l.limits.MaxStatements-l.statements, 1)
	options := nginxconfig.ParseOptions{MaxDepth: l.limits.MaxBlockDepth, MaxStatements: remaining, MaxStatementTokens: l.limits.MaxStatementTokens, ReadBufferSize: nginxconfig.NginxReadBufferSize}
	statements, err := nginxconfig.ParseWithOptions(data, file, options)
	if errors.Is(err, nginxconfig.ErrTooManyStatements) || err == nil && l.statements+len(statements) > l.limits.MaxStatements {
		return nil, fmt.Errorf("the config has more than %d statements, reached in %s", l.limits.MaxStatements, file)
	}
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
		l.statements++
		if l.statements > l.limits.MaxStatements {
			return nil, fmt.Errorf("the config has more than %d statements at %s:%d", l.limits.MaxStatements, statement.File, statement.Line)
		}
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

		arg := statement.Args()[0]
		pattern := ""
		if strings.Contains(arg, "*") {
			pattern = arg
		}
		glob := &globFS{fsys: l.fsys, seen: &l.globEntries, max: l.limits.MaxGlobEntries}
		if l.list != nil && !captureOnly {
			glob.list = func(dir string) bool { return l.list(n, dir, pattern) }
		}
		files, err := nginxconfig.IncludeFilesFS(glob, arg, l.confRoot)
		if glob.outside {
			return nil, fmt.Errorf("%s:%d: include pattern %s lists a directory outside the root of the filesystem", statement.File, statement.Line, rules.IncludePatternText(arg, l.confRoot))
		}
		if glob.refused {
			continue
		}
		if glob.full {
			return nil, fmt.Errorf("include globs look at more than %d files and directory entries at %s:%d", l.limits.MaxGlobEntries, statement.File, statement.Line)
		}
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", statement.File, statement.Line, err)
		}
		for _, file := range files {
			// capture context files are read, never checked, so include filters do not report on them, but every file
			// they include is read so that none of its regexes is missed
			reported := false
			if !captureOnly {
				ok, r := l.follow(n, file, pattern)
				if !ok {
					// the first refused match refuses the glob, so how many files it matched is not told
					if pattern != "" {
						break
					}
					continue
				}
				reported = r
			}
			if depth+1 > l.limits.MaxIncludeDepth {
				return nil, fmt.Errorf("includes are nested more than %d deep at %s:%d", l.limits.MaxIncludeDepth, statement.File, statement.Line)
			}
			children, err := l.load(file, pattern, n, captureOnly, reported, depth+1, stack)
			if err != nil {
				return nil, err
			}
			n.IncludedFiles = append(n.IncludedFiles, file)
			n.Children = append(n.Children, children...)
		}
	}
	return nodes, nil
}

// read returns a regular file's contents within the file and byte limits. When recheck is set, the file is an include
// the include filters allowed, and when the filesystem can tell the path the file was opened at and it differs from
// the path the filters checked, recheck decides again, right after the open and before anything about the file is
// reported, so a symlink swapped in after the check can neither be read nor have its size or type told. When the open
// finds a file it does not open, recheck decides about the path it was found at, for the same reason, and when the
// open finds nothing on a filesystem that tells where files are found, such as RootFS on Linux, the error does not say
// why, though errors.Is still can. skip is true when recheck refused the file.
func (l *loader) read(file string, recheck func(real string) bool) (data []byte, skip bool, err error) {
	if len(l.files) >= l.limits.MaxFiles {
		return nil, false, fmt.Errorf("the config reads more than %d files", l.limits.MaxFiles)
	}

	fsPath, err := nginxconfig.FSPath(file)
	if err != nil {
		return nil, false, err
	}
	f, err := paths.OpenRegular(l.fsys, fsPath)
	if err != nil && recheck != nil {
		var found *paths.FoundError
		switch {
		case !errors.As(err, &found) && reportsRealPaths(l.fsys):
			return nil, false, &hiddenError{message: fmt.Sprintf("unable to read %s", file), err: err}
		case found == nil:
		case found.OutsideRoot:
			return nil, false, fmt.Errorf("%s was opened outside the root of the filesystem", file)
		case found.RealPath != file && !recheck(found.RealPath):
			return nil, true, nil
		}
	}
	if errors.Is(err, paths.ErrNotRegular) {
		return nil, false, fmt.Errorf("%s is not a regular file", file)
	}
	if err != nil {
		return nil, false, readError(file, err)
	}
	defer f.Close()
	if recheck != nil {
		if pather, ok := f.(paths.RealPather); ok {
			real, err := pather.RealPath()
			switch {
			case errors.Is(err, errors.ErrUnsupported):
			case errors.Is(err, paths.ErrOutsideRoot):
				return nil, false, fmt.Errorf("%s was opened outside the root of the filesystem", file)
			case err != nil:
				return nil, false, readError(file, err)
			case real != file && !recheck(real):
				return nil, true, nil
			}
		}
	}
	info, err := f.Stat()
	if err != nil {
		return nil, false, readError(file, err)
	}
	remaining := l.limits.MaxBytes - l.bytes
	if info.Size() > remaining {
		return nil, false, fmt.Errorf("the config is larger than %d bytes", l.limits.MaxBytes)
	}
	readLimit := remaining
	if readLimit < math.MaxInt64 {
		readLimit++
	}
	data, err = io.ReadAll(io.LimitReader(f, readLimit))
	if err != nil {
		return nil, false, readError(file, err)
	}
	if int64(len(data)) > remaining {
		return nil, false, fmt.Errorf("the config is larger than %d bytes", l.limits.MaxBytes)
	}

	l.bytes += int64(len(data))
	l.files = append(l.files, file)
	return data, false, nil
}

// reportsRealPaths returns whether a filesystem tells the paths files were found at, so that a failed include open
// that found nothing is told apart from one that found a file somewhere else
func reportsRealPaths(fsys fs.FS) bool {
	reporter, ok := fsys.(paths.RealPathReporter)
	return ok && reporter.ReportsRealPaths()
}

// hiddenError is an error whose message does not say why, so that it tells nothing about a path an include was
// swapped to, while the reason stays available to errors.Is and errors.As
type hiddenError struct {
	message string
	err     error
}

// Error returns the message
func (e *hiddenError) Error() string {
	return e.message
}

// Unwrap returns the reason
func (e *hiddenError) Unwrap() error {
	return e.err
}

// readError names the nginx path of a file that could not be read, without the filesystem's own path for it
func readError(file string, err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return fmt.Errorf("unable to read %s: %w", file, pathErr.Err)
	}
	return fmt.Errorf("unable to read %s: %w", file, err)
}

// globFS is the filesystem include globs are expanded through. It lists only directories and opens only regular files,
// so a named pipe or a device in an include pattern is never opened: opening one can block or act on the device. When
// list is set, it asks list about every directory before listing it, and once list refuses one, it sets refused and
// lists nothing more, so whether a glob is refused never depends on what is in a directory it may not list. It counts
// every file it looks at and every directory entry it lists in seen, and once that passes max it lists and finds
// nothing more and sets full. fs.Glob drops the errors of ReadDir, so refused and full are how these are told.
type globFS struct {
	fsys    fs.FS
	list    func(dir string) bool
	refused bool
	// outside is set once a directory was listed outside the root of the filesystem, which fails the check
	outside bool
	seen    *int
	max     int
	full    bool
}

// stopped returns an error once the glob was refused or reached its limit
func (g *globFS) stopped() error {
	if g.refused || g.outside {
		return errGlobRefused
	}
	if g.full {
		return errGlobLimit
	}
	return nil
}

// count charges n looked-at files or entries, and returns an error once the limit is passed
func (g *globFS) count(n int) error {
	*g.seen += n
	if *g.seen > g.max {
		g.full = true
		return errGlobLimit
	}
	return nil
}

// allowed asks list whether a directory, as an io/fs path, may be listed, and stops the glob when it may not
func (g *globFS) allowed(name string) bool {
	if g.list == nil {
		return true
	}
	if !g.list(path.Join("/", name)) {
		g.refused = true
		return false
	}
	return true
}

// Open opens a regular file through paths.OpenRegular, and refuses anything else, directories included. fs.Glob lists
// directories with ReadDir and does not call it.
func (g *globFS) Open(name string) (fs.File, error) {
	if err := g.stopped(); err != nil {
		return nil, err
	}
	if err := g.count(1); err != nil {
		return nil, err
	}
	return paths.OpenRegular(g.fsys, name)
}

// Stat returns a file's info without opening it
func (g *globFS) Stat(name string) (fs.FileInfo, error) {
	if err := g.stopped(); err != nil {
		return nil, err
	}
	if err := g.count(1); err != nil {
		return nil, err
	}
	return statFile(g.fsys, name)
}

// ReadDir lists a directory, once list allows it. Where the filesystem tells the path a directory was listed at, list
// is asked about that path too, so a symlink swapped in after the first answer is not listed either.
func (g *globFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if err := g.stopped(); err != nil {
		return nil, err
	}
	if !g.allowed(name) {
		return nil, errGlobRefused
	}
	if err := g.count(1); err != nil {
		return nil, err
	}
	var entries []fs.DirEntry
	lister, ok := g.fsys.(realDirLister)
	if ok && g.list != nil {
		list, real, err := lister.readDirReal(name)
		switch {
		case errors.Is(err, paths.ErrOutsideRoot):
			g.outside = true
			return nil, errGlobRefused
		case errors.Is(err, errors.ErrUnsupported):
			ok = false
		case real != "" && real != path.Join("/", name) && !g.allowed(strings.TrimPrefix(real, "/")):
			return nil, errGlobRefused
		case err != nil:
			return nil, err
		default:
			entries = list
		}
	}
	if !ok || g.list == nil {
		info, err := statFile(g.fsys, name)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return nil, &fs.PathError{Op: "readdir", Path: name, Err: errNotDirectory}
		}
		entries, err = fs.ReadDir(g.fsys, name)
		if err != nil {
			return nil, err
		}
	}
	if err := g.count(len(entries)); err != nil {
		return nil, err
	}
	return entries, nil
}

// realDirLister is implemented by filesystems that list a directory and tell the path it was listed at, with every
// symlink followed, as an absolute path from the root of the filesystem. The path is returned with the error when what
// was found is not a directory, and is empty when nothing was found.
type realDirLister interface {
	readDirReal(name string) ([]fs.DirEntry, string, error)
}

// statFile returns a file's info through the filesystem's Stat, without opening the file
func statFile(fsys fs.FS, name string) (fs.FileInfo, error) {
	statFS, ok := fsys.(fs.StatFS)
	if !ok {
		return nil, errors.New("the filesystem must implement io/fs.StatFS")
	}
	return statFS.Stat(name)
}

var errNotDirectory = errors.New("not a directory")

// errGlobRefused is returned by globFS once an include glob may not list a directory
var errGlobRefused = errors.New("the include glob may not list a directory")

// errGlobLimit is returned by globFS once the include globs looked at more than Limits.MaxGlobEntries entries
var errGlobLimit = errors.New("the include globs looked at too many files")
