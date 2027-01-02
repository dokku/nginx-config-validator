package rules

import (
	"regexp"
	"strings"

	"github.com/dokku/nginx-config-validator/analysis"
	"github.com/dokku/nginx-config-validator/directives"
	"github.com/dokku/nginx-config-validator/policy"
)

// modeOption is the mode option of the path rules
func modeOption(values []string, summary string) Option {
	return Option{Name: "mode", Kind: "enum", Values: values, Default: values[0], Summary: summary}
}

func init() {
	register(
		startupCodeDirective,
		scriptingDirective,
		includeArguments,
		includePath,
		includeNotAllowed,
		autoindexNotAllowed,
		servePath,
		readPath,
		logPath,
		cachePath,
		variableInPath,
		unsafePathVariable,
		dotSegmentInPath,
		unsafeRegexCapture,
		aliasPrefixSlashMismatch,
		serverNameForm,
		unixSocketUpstream,
	)
}

var startupCodeDirective = rule{
	meta: Meta{
		ID:            "startup-code-directive",
		Risk:          policy.RiskCritical,
		DefaultAction: policy.ActionRefuse,
		Summary:       "Directives that load code or modules into the nginx master process",
		CWE:           "CWE-94",
	},
	statement: func(c *Context, n *Node) {
		if Checked(n) && isStartupCode(n.Name()) {
			c.Report(n, "the %s directive loads code into the nginx master process", n.Name())
		}
	},
}

var scriptingDirective = rule{
	meta: Meta{
		ID:            "scripting-directive",
		Risk:          policy.RiskHigh,
		DefaultAction: policy.ActionRefuse,
		Summary:       "Lua and njs directives and Lua blocks, unless allow.scripting is set",
		CWE:           "CWE-94",
	},
	statement: func(c *Context, n *Node) {
		if c.Policy.Allow.Scripting || !Checked(n) {
			return
		}
		if n.IsLuaBlock || isScripting(n.Name()) {
			c.Report(n, "the %s directive runs code in nginx worker processes, which needs allow.scripting", n.Name())
		}
	},
}

// isStartupCode returns whether a directive loads code into the master process: a directive tagged startup-code, or a
// directive outside the tables named like one, as dokku matched them
func isStartupCode(name string) bool {
	if directives.Categorized(name, "startup-code") {
		return true
	}
	return len(directives.Lookup(name)) == 0 && (strings.HasPrefix(name, "perl") || strings.HasPrefix(name, "init_by_lua"))
}

// isScripting returns whether a directive runs Lua or njs code or tunes how it runs: a directive tagged scripting, or
// any directive named like an njs or Lua directive, as dokku matched them, such as access_by_lua_no_postpone
func isScripting(name string) bool {
	return directives.Categorized(name, "scripting") || strings.HasPrefix(name, "js_") || strings.Contains(name, "_by_lua")
}

var includeArguments = rule{
	meta: Meta{
		ID:            "include-arguments",
		Risk:          policy.RiskHigh,
		DefaultAction: policy.ActionRefuse,
		Summary:       "include takes exactly one path",
		Subscribes:    []string{"include"},
	},
	statement: func(c *Context, n *Node) {
		if len(n.Args()) != 1 {
			c.Report(n, "include takes a single path")
		}
	},
}

var includePath = includeRule{
	rule: rule{meta: Meta{
		ID:            "include-path",
		Risk:          policy.RiskHigh,
		DefaultAction: policy.ActionRefuse,
		Summary:       "Included files are inside paths.include",
		CWE:           "CWE-22",
	}},
	mayFollow: func(c *Context, n *Node, file string) bool {
		ok, err := c.Paths.Within(file, c.Policy.Paths.Include, false)
		pattern := includePatternText(c)
		switch {
		case err != nil && pattern != "":
			c.Report(n, "a file matched by include pattern %s cannot be checked", pattern)
		case err != nil:
			c.Report(n, "include path %s cannot be checked: %v", file, err)
		case !ok && pattern != "":
			c.Report(n, "a file matched by include pattern %s is outside paths.include", pattern)
		case !ok:
			c.Report(n, "include path %s is outside paths.include", file)
		default:
			return true
		}
		return !c.refuses()
	},
	mayList: func(c *Context, n *Node, dir string) bool {
		ok, err := c.Paths.Within(dir, c.Policy.Paths.Include, false)
		switch {
		case err != nil:
			c.Report(n, "include pattern %s lists a directory that cannot be checked", includePatternText(c))
		case !ok:
			c.Report(n, "include pattern %s lists a directory outside paths.include", includePatternText(c))
		default:
			return true
		}
		return !c.refuses()
	},
}

// includePatternText returns the include glob pattern being expanded for findings, saying for a relative pattern that
// it is read from the conf root, or "" when no glob is being expanded
func includePatternText(c *Context) string {
	pattern := c.IncludePattern()
	if pattern == "" || strings.HasPrefix(pattern, "/") {
		return pattern
	}
	if c.Config.ConfRoot == "" {
		return pattern + ", which is relative,"
	}
	return pattern + ", read from the conf root " + c.Config.ConfRoot + ","
}

var includeNotAllowed = includeRule{
	rule: rule{
		meta: Meta{
			ID:            "include-not-allowed",
			Risk:          policy.RiskHigh,
			DefaultAction: policy.ActionOff,
			Summary:       "include is refused outright, also inside value blocks",
			Subscribes:    []string{"include"},
		},
		statement: func(c *Context, n *Node) {
			if !n.CaptureContextOnly {
				c.Report(n, "the include directive is not allowed")
			}
		},
	},
	mayFollow: func(c *Context, n *Node, file string) bool {
		return !c.refuses()
	},
}

var autoindexNotAllowed = rule{
	meta: Meta{
		ID:            "autoindex-not-allowed",
		Risk:          policy.RiskMedium,
		DefaultAction: policy.ActionOff,
		Summary:       "autoindex is refused outright",
		Subscribes:    []string{"autoindex"},
		CWE:           "CWE-548",
	},
	statement: func(c *Context, n *Node) {
		if Checked(n) {
			c.Report(n, "the autoindex directive is not allowed")
		}
	},
}

// otherPathCategories are the categories whose file paths other rules check, or that scripting-directive allows as
// a whole
var otherPathCategories = []string{"read-file", "log-path", "cache-path", "include", "scripting", "startup-code"}

var servePath = rule{
	meta: Meta{
		ID:            "serve-path",
		Risk:          policy.RiskHigh,
		DefaultAction: policy.ActionRefuse,
		Summary:       "root, alias, *_store and other files opened while handling requests are inside paths.serve",
		CWE:           "CWE-22",
		Options: []Option{modeOption([]string{"paths", "deny"}, "paths contains values in paths.serve; deny allows only off"),
			{Name: "runtime-files", Kind: "enum", Values: []string{"serve", "log"}, Default: "serve",
				Summary: "log contains the pid and lock_file files nginx writes at startup strictly inside paths.log in paths mode, instead of in paths.serve"},
			{Name: "runtime-dirs", Kind: "list", Absolute: true,
				Summary: "absolute directories the pid and lock_file files nginx writes at startup must be strictly inside in paths mode; when set, used instead of runtime-files"}},
	},
	statement: func(c *Context, n *Node) {
		if !Checked(n) {
			return
		}
		for _, category := range otherPathCategories {
			if directives.Categorized(n.Name(), category) {
				return
			}
		}
		for _, arg := range Args(c, n) {
			if c.Option("mode") == "deny" && directives.Categorized(n.Name(), "store-toggle") && arg.Value == "on" {
				c.Report(n, "%s on is not allowed, since it saves responses under the root", n.Name())
				continue
			}
			if arg.Kind != directives.KindFilePath || arg.Value == "off" {
				continue
			}
			if c.Option("mode") == "deny" {
				c.Report(n, "%s %s is not allowed", n.Name(), arg.Value)
				continue
			}
			if (n.Name() == "root" || n.Name() == "alias") && len(arg.Parts) > 0 && arg.Parts[0].IsVar() &&
				c.Analysis().Variable(arg.Parts[0].Var).Class == analysis.ClassRoot {
				c.Report(n, "%s %s may not start with a variable that holds the root itself", n.Name(), arg.Value)
				continue
			}
			if dirs := runtimeDirs(c); dirs != nil && directives.Categorized(n.Name(), "runtime-file") {
				if ok, why := c.contained(arg.Parts, containment{dirs: dirs, strict: true, node: n}); !ok {
					c.Report(n, "%s path %s is not allowed: %s", n.Name(), arg.Value, why)
				}
				continue
			}
			limit := containment{dirs: c.Policy.Paths.Serve, root: true, node: n}
			if strings.HasSuffix(n.Name(), "_param") {
				limit.checker = c.lexical()
			}
			if ok, why := c.contained(arg.Parts, limit); !ok {
				c.Report(n, "%s path %s is not allowed: %s", n.Name(), arg.Value, why)
				continue
			}
			if n.Name() == "alias" {
				checkAliasParent(c, n, arg)
			}
			if n.Name() == "root" && !slashLocation(c, n) {
				checkRootAppend(c, n, arg)
			}
		}
	},
}

// checkRootAppend checks a root that requests with any uri can reach. nginx drops a trailing / from root and
// appends the uri as text, and an internal redirect, such as one a backend asks for with X-Accel-Redirect, can set a
// uri that does not start with /, so root /srv/app can name /srv/app-other. The directory holding the root's last
// segment must be allowed. nginx drops only one /, so root /srv/app// stays in /srv/app.
func checkRootAppend(c *Context, n *Node, arg Arg) {
	parts := append([]analysis.Part{}, arg.Parts...)
	if last := len(parts) - 1; last >= 0 && !parts[last].IsVar() {
		trimmed := strings.TrimSuffix(parts[last].Text, "/")
		if trimmed == "" && last > 0 {
			parts = parts[:last]
		} else if trimmed != "" {
			parts[last] = analysis.Part{Text: trimmed}
		}
	}
	parts = append(parts, analysis.Part{Var: "uri"})
	if ok, why := c.contained(parts, containment{dirs: c.Policy.Paths.Serve, root: true}); !ok {
		c.Report(n, "root %s must have its parent in an allowed directory here, since nginx appends a uri that need not start with /, which can name a sibling of the root: %s", arg.Value, why)
	}
}

// checkAliasParent checks that an alias without a trailing / has its parent in paths.serve wherever nginx can append
// text to it that does not start with /: in a prefix location, since the prefix also matches longer names; in an
// exact location, since try_files removes the location name from a value and appends the rest; and in any location
// outside a prefix or exact location starting with /, where try_files, also one in a nested location, appends a uri
// that need not start with /
func checkAliasParent(c *Context, n *Node, arg Arg) {
	if _, ok := locationPrefix(c, n); !ok && !exactLocation(c, n) && slashLocation(c, n) {
		return
	}
	static := withoutVariables(arg.Parts)
	if strings.HasSuffix(static, "/") {
		return
	}
	parent := static[:strings.LastIndexByte(static, '/')+1]
	if ok, _ := c.contained([]analysis.Part{{Text: parent}}, containment{dirs: c.Policy.Paths.Serve}); !ok {
		c.Report(n, "alias %s without a trailing / must have its parent in an allowed directory, since nginx can append text to it that does not start with /", arg.Value)
	}
}

// exactLocation returns whether a statement sits directly in an exact location
func exactLocation(c *Context, n *Node) bool {
	location := c.enclosing(n, "location")
	if location == nil {
		return false
	}
	args := location.Args()
	return len(args) == 2 && args[0] == "=" || len(args) == 1 && strings.HasPrefix(args[0], "=")
}

// withoutVariables returns a value with every variable empty
func withoutVariables(parts []analysis.Part) string {
	b := strings.Builder{}
	for _, part := range parts {
		b.WriteString(part.Text)
	}
	return b.String()
}

// locationPrefix returns the prefix of the location a node sits in, when it is a prefix location
func locationPrefix(c *Context, n *Node) (string, bool) {
	location := c.enclosing(n, "location")
	if location == nil {
		return "", false
	}
	args := location.Args()
	switch {
	case len(args) == 1 && !strings.HasPrefix(args[0], "~") && !strings.HasPrefix(args[0], "=") && !strings.HasPrefix(args[0], "@"):
		return args[0], true
	case len(args) == 2 && args[0] == "^~":
		return args[1], true
	}
	return "", false
}

var readPath = rule{
	meta: Meta{
		ID:            "read-path",
		Risk:          policy.RiskHigh,
		DefaultAction: policy.ActionRefuse,
		Summary:       "Files nginx reads at startup or per request, such as certificates and password files",
		CWE:           "CWE-22",
		Options: []Option{modeOption([]string{"caller-readable", "deny", "paths"},
			"caller-readable needs the caller to be able to open the file; deny refuses every read directive; paths contains values in paths.read")},
	},
	statement: func(c *Context, n *Node) {
		if !Checked(n) || !directives.Categorized(n.Name(), "read-file") {
			return
		}
		mode := c.Option("mode")
		for _, arg := range Args(c, n) {
			switch {
			case mode == "deny" && (arg.Kind == directives.KindFilePath || arg.Kind == directives.KindCertData || arg.Kind == directives.KindEngineKey):
				c.Report(n, "the %s directive is not allowed", n.Name())
				return
			case arg.Kind == directives.KindEngineKey:
				c.Report(n, "%s does not allow engine keys", n.Name())
			case arg.Kind == directives.KindFilePath:
				checkReadArg(c, n, arg, mode)
			}
		}
	},
}

// checkReadArg checks one file a read directive opens
func checkReadArg(c *Context, n *Node, arg Arg, mode string) {
	parts, ok := c.absolute(arg.Parts)
	if !ok {
		c.Report(n, "%s path %s is relative and there is no conf root", n.Name(), arg.Value)
		return
	}
	if mode == "caller-readable" && len(analysis.Variables(parts)) == 0 {
		path := withoutVariables(parts)
		if ok, why := c.contained(parts, containment{dirs: []string{"/"}, node: n}); !ok {
			c.Report(n, "%s path %s is not allowed: %s", n.Name(), arg.Value, why)
		} else if !c.readable(path) {
			c.Report(n, "%s path %s is not readable", n.Name(), arg.Value)
		} else {
			c.allowRead(path)
		}
		return
	}
	if ok, why := c.contained(parts, containment{dirs: c.Policy.Paths.Read, node: n}); !ok {
		c.Report(n, "%s path %s is not allowed: %s", n.Name(), arg.Value, why)
	} else if len(analysis.Variables(parts)) == 0 {
		c.allowRead(withoutVariables(parts))
	}
}

// runtimeDirs returns the directories serve-path keeps the pid and lock_file files in: the runtime-dirs option, or
// paths.log when runtime-files is log, or nil to judge them against paths.serve
func runtimeDirs(c *Context) []string {
	if dirs := c.ListOption("runtime-dirs"); len(dirs) > 0 {
		return dirs
	}
	if c.Option("runtime-files") == "log" {
		return c.Policy.Paths.Log
	}
	return nil
}

// specialLogFiles are log files outside the log directory that are always allowed
var specialLogFiles = map[string]bool{"/dev/null": true, "/dev/stdout": true, "/dev/stderr": true}

var logPath = rule{
	meta: Meta{
		ID:            "log-path",
		Risk:          policy.RiskHigh,
		DefaultAction: policy.ActionRefuse,
		Summary:       "access_log and error_log files are inside paths.log",
		CWE:           "CWE-22",
		Options: []Option{{Name: "captures", Kind: "enum", Values: []string{"allow", "deny"}, Default: "allow",
			Summary: "deny refuses regex captures in log paths"}},
	},
	statement: func(c *Context, n *Node) {
		if !Checked(n) {
			return
		}
		for _, arg := range Args(c, n) {
			if arg.Kind != directives.KindLogPath || specialLogFiles[arg.Value] {
				continue
			}
			if c.Option("captures") == "deny" {
				for _, name := range analysis.Variables(arg.Parts) {
					if _, capture := analysis.CaptureGroup(name); capture {
						c.Report(n, "%s path %s may not use the regex capture $%s", n.Name(), arg.Value, name)
					}
				}
			}
			if ok, why := c.contained(arg.Parts, containment{dirs: c.Policy.Paths.Log, strict: true, node: n}); !ok {
				c.Report(n, "%s path %s is not allowed: %s", n.Name(), arg.Value, why)
			}
		}
	},
}

var cachePath = rule{
	meta: Meta{
		ID:            "cache-path",
		Risk:          policy.RiskHigh,
		DefaultAction: policy.ActionRefuse,
		Summary:       "Cache and temp directories are inside paths.cache",
		CWE:           "CWE-22",
		Options:       []Option{modeOption([]string{"paths", "deny"}, "paths contains values in paths.cache; deny refuses every cache directive")},
	},
	statement: func(c *Context, n *Node) {
		if !Checked(n) || !directives.Categorized(n.Name(), "cache-path") {
			return
		}
		if c.Option("mode") == "deny" {
			c.Report(n, "the %s directive is not allowed", n.Name())
			return
		}
		for _, arg := range Args(c, n) {
			if arg.Kind != directives.KindFilePath {
				continue
			}
			if len(analysis.Variables(arg.Parts)) > 0 {
				c.Report(n, "%s path %s may not use variables", n.Name(), arg.Value)
				continue
			}
			if ok, why := c.contained(arg.Parts, containment{dirs: c.Policy.Paths.Cache, strict: true, node: n}); !ok {
				c.Report(n, "%s path %s is not allowed: %s", n.Name(), arg.Value, why)
			}
		}
	},
}

// variablePathKinds are the kinds variable-in-path checks: every path kind but log paths
var variablePathKinds = map[directives.Kind]bool{
	directives.KindFilePath:  true,
	directives.KindURI:       true,
	directives.KindURISplit:  true,
	directives.KindURIArgs:   true,
	directives.KindIndexName: true,
}

var variableInPath = rule{
	meta: Meta{
		ID:            "variable-in-path",
		Risk:          policy.RiskHigh,
		DefaultAction: policy.ActionRefuse,
		Summary:       "Variables in file paths and uris, unless allow.variable_paths is set",
		CWE:           "CWE-22",
	},
	statement: func(c *Context, n *Node) {
		if c.Policy.Allow.VariablePaths || !Checked(n) {
			return
		}
		for _, arg := range Args(c, n) {
			if !variablePathKinds[arg.Kind] {
				continue
			}
			if names := analysis.Variables(arg.PathPart()); len(names) > 0 {
				c.Report(n, "%s %s may not use variables or regex captures unless allow.variable_paths is set", n.Name(), arg.Value)
			}
		}
	},
}

var unsafePathVariable = rule{
	meta: Meta{
		ID:            "unsafe-path-variable",
		Risk:          policy.RiskHigh,
		DefaultAction: policy.ActionRefuse,
		Summary:       "Variables in paths that can hold /, . or .. where the path does not expect them",
		CWE:           "CWE-22",
	},
	statement: func(c *Context, n *Node) {
		if !Checked(n) {
			return
		}
		a := c.Analysis()
		for _, arg := range Args(c, n) {
			if !pathKinds[arg.Kind] {
				continue
			}
			parts := arg.PathPart()
			for _, name := range analysis.Variables(parts) {
				v := a.Variable(name)
				if v.Capture {
					continue
				}
				switch {
				case v.Class == analysis.ClassUnsafe:
					c.Report(n, "%s %s may not use the $%s variable: %s", n.Name(), arg.Value, name, v.Reason)
				case v.Class == analysis.ClassRoot && arg.Kind != directives.KindFilePath:
					c.Report(n, "%s %s may not use the $%s variable, which holds a file path", n.Name(), arg.Value, name)
				case arg.Kind == directives.KindIndexName && v.Class != analysis.ClassSegment:
					c.Report(n, "%s %s may not use the $%s variable, since an index is a single file name", n.Name(), arg.Value, name)
				case arg.Kind == directives.KindURISplit && v.Query:
					c.Report(n, "%s %s may not use the $%s variable before its query string, since it can hold a ?, which moves where nginx splits off the query string", n.Name(), arg.Value, name)
				}
			}
			for _, problem := range a.StructureProblems(parts) {
				c.Report(n, "%s %s: %s", n.Name(), arg.Value, problem)
			}
		}
	},
}

var unsafeRegexCapture = rule{
	meta: Meta{
		ID:            "unsafe-regex-capture",
		Risk:          policy.RiskHigh,
		DefaultAction: policy.ActionRefuse,
		Summary:       "Regex captures in paths, unless the check sees a whole config, or allow.fragment_captures is set, and every regex that sets them captures within one safe segment",
		CWE:           "CWE-22",
	},
	statement: func(c *Context, n *Node) {
		if !Checked(n) {
			return
		}
		a := c.Analysis()
		for _, arg := range Args(c, n) {
			if !pathKinds[arg.Kind] {
				continue
			}
			for _, name := range analysis.Variables(arg.PathPart()) {
				v := a.Variable(name)
				switch {
				case !v.Capture:
				case v.Class == analysis.ClassUnsafe:
					c.Report(n, "%s %s may not use $%s: %s", n.Name(), arg.Value, name, v.Reason)
				case arg.Kind == directives.KindURISplit && v.Query:
					c.Report(n, "%s %s may not use $%s before its query string, since it can hold a ?, which moves where nginx splits off the query string", n.Name(), arg.Value, name)
				}
			}
		}
	},
}

var dotSegmentInPath = rule{
	meta: Meta{
		ID:            "dot-segment-in-path",
		Risk:          policy.RiskHigh,
		DefaultAction: policy.ActionRefuse,
		Summary:       ". or .. segments, also as %2e, in file paths and uris, and uris that do not start with /",
		CWE:           "CWE-22",
	},
	statement: func(c *Context, n *Node) {
		if !Checked(n) {
			return
		}
		a := c.AnalysisAt(n)
		classified := directives.Classified(n.Name())
		for _, arg := range Args(c, n) {
			if !pathKinds[arg.Kind] {
				continue
			}
			parts := arg.PathPart()
			if arg.Kind == directives.KindIndexName && !strings.HasPrefix(arg.Value, "/") {
				if strings.Contains(withoutVariables(parts), "/") {
					c.Report(n, "%s %s must be a single file name or start with /", n.Name(), arg.Value)
					continue
				}
				parts = append([]analysis.Part{{Text: "/"}}, parts...)
			}
			if dots := a.DotSegments(parts); len(dots) > 0 {
				if strings.Contains(dots[0], "$") {
					c.Report(n, "%s %s may not use the segment %s, which becomes . or .. when its variables are empty or short", n.Name(), arg.Value, dots[0])
				} else {
					c.Report(n, "%s %s may not use the . or .. segment %s", n.Name(), arg.Value, dots[0])
				}
				continue
			}
			if uriKinds[arg.Kind] && classified && !a.KeepsURIStart(parts) {
				c.Report(n, "%s %s must start with / or $uri, so the request uri stays absolute", n.Name(), arg.Value)
			}
		}
	},
}

var aliasPrefixSlashMismatch = rule{
	meta: Meta{
		ID:            "alias-prefix-slash-mismatch",
		Risk:          policy.RiskHigh,
		DefaultAction: policy.ActionRefuse,
		Summary:       "An alias and its prefix location both end in / or neither does",
		CWE:           "CWE-22",
		Subscribes:    []string{"alias"},
	},
	statement: func(c *Context, n *Node) {
		if !Checked(n) || len(n.Args()) == 0 {
			return
		}
		prefix, ok := locationPrefix(c, n)
		if !ok {
			return
		}
		static := withoutVariables(analysis.Parse(n.Args()[0]))
		if strings.HasSuffix(prefix, "/") != strings.HasSuffix(static, "/") {
			c.Report(n, "alias %s must end in a / exactly when its location prefix %s does, also when its variables are empty", n.Args()[0], prefix)
		}
	},
}

// hostLabel matches one label of a server name
var hostLabel = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// serverNameProblem returns why a server_name value is not a valid form, or ""
func serverNameProblem(value string) string {
	if strings.HasPrefix(value, "~") {
		if strings.Contains(value, "/") {
			return "a regex server name may not contain a /"
		}
		return ""
	}
	switch value {
	case "", "_", "$hostname":
		return ""
	}
	name := value
	switch {
	case strings.HasPrefix(name, "*."):
		name = name[2:]
	case strings.HasPrefix(name, "."):
		name = name[1:]
	case strings.HasSuffix(name, ".*"):
		name = name[:len(name)-2]
	}
	if strings.HasPrefix(name, "[") && strings.HasSuffix(name, "]") {
		if regexp.MustCompile(`^\[[0-9A-Fa-f:.]+\]$`).MatchString(name) {
			return ""
		}
		return "it is not a valid IPv6 address"
	}
	for _, label := range strings.Split(name, ".") {
		if !hostLabel.MatchString(label) {
			return "it must be a host name, _, \"\", *.name, .name or name.*, with no empty, . or .. labels"
		}
	}
	return ""
}

var serverNameForm = rule{
	meta: Meta{
		ID:            "server-name-form",
		Risk:          policy.RiskHigh,
		DefaultAction: policy.ActionRefuse,
		Summary:       "server_name values are host names or regexes without /, since $host holds them for requests without a Host header",
		Subscribes:    []string{"server_name"},
	},
	statement: func(c *Context, n *Node) {
		if !Checked(n) {
			return
		}
		for _, value := range n.Args() {
			if problem := serverNameProblem(value); problem != "" {
				c.Report(n, "server_name %q is not allowed: %s", value, problem)
			}
		}
	},
}

var unixSocketUpstream = rule{
	meta: Meta{
		ID:            "unix-socket-upstream",
		Risk:          policy.RiskHigh,
		DefaultAction: policy.ActionRefuse,
		Summary:       "Upstreams and resolvers on unix sockets, unless allow.unix_sockets is set",
	},
	statement: func(c *Context, n *Node) {
		if c.Policy.Allow.UnixSockets || !Checked(n) {
			return
		}
		addresses := n.Name() == "server" && Parent(c, n) == "upstream" || n.Name() == "resolver"
		for _, arg := range Args(c, n) {
			if arg.Kind != directives.KindUpstreamURL && !(addresses && arg.Kind == directives.KindAddress) {
				continue
			}
			if strings.Contains(strings.ToLower(arg.Value), "unix:") {
				c.Report(n, "%s %s may not use a unix socket", n.Name(), arg.Value)
				continue
			}
			if arg.Kind == directives.KindUpstreamURL && variableHost(arg.Value) {
				c.Report(n, "%s %s may not use a variable in its scheme or host, since it can name a unix socket at run time", n.Name(), arg.Value)
			}
		}
	},
}

// variableHost returns whether an upstream url with variables can evaluate to a host starting with unix:. nginx fills
// in the variables first, then strips a scheme and accepts a unix: host (ngx_http_proxy_eval, ngx_parse_url), so only
// the literal text before the first variable can settle it: either it holds a whole :// followed by host text that
// cannot grow into unix:, or it holds no :// and could not grow into a scheme or into unix: either.
func variableHost(value string) bool {
	literal, _, hasVariable := strings.Cut(value, "$")
	if !hasVariable {
		return false
	}
	literal = strings.ToLower(literal)
	if _, host, ok := strings.Cut(literal, "://"); ok {
		return strings.HasPrefix("unix:", host)
	}
	for _, scheme := range upstreamSchemes {
		if strings.HasPrefix(scheme, literal) {
			return true
		}
	}
	return strings.HasPrefix("unix:", literal)
}

// upstreamSchemes are the schemes nginx strips from an evaluated upstream url before it parses the host
// (ngx_http_proxy_eval, ngx_http_grpc_eval, ngx_http_uwsgi_eval)
var upstreamSchemes = []string{"http://", "https://", "grpc://", "grpcs://", "uwsgi://", "suwsgi://"}
