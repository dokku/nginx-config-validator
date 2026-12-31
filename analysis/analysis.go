package analysis

import (
	"fmt"
	"strings"

	"github.com/dokku/nginx-config-validator/directives"
)

// Class is how a variable may be used in a path
type Class int

// Variable classes
const (
	// ClassUnsafe variables may hold /, . or .. where a path does not expect them, and are refused in paths
	ClassUnsafe Class = iota

	// ClassSegment variables never hold /, . or ..: $host and safe captures
	ClassSegment

	// ClassRoot variables hold the effective root or alias: $document_root and $realpath_root
	ClassRoot

	// ClassURI variables hold the normalized request uri, which starts with / and has no dot segments: $uri,
	// $document_uri, and $fastcgi_script_name and $fastcgi_path_info unless a fastcgi_split_path_info can break them
	ClassURI
)

// hostQueryFixed is the first nginx version whose host validation refuses ? (commit 511abb19e)
const hostQueryFixed = "1.29.4"

// Variable is what a variable can hold
type Variable struct {
	// Name is the variable name
	Name string

	// Class is how the variable may be used in a path
	Class Class

	// Capture is set for numbered regex captures
	Capture bool

	// Empty is set for uri variables that can also be empty: $fastcgi_path_info is empty when no split matched, and
	// $fastcgi_script_name when a split's first group can match nothing. Without a split, or when it does not match,
	// $fastcgi_script_name is $uri (ngx_http_fastcgi_module.c: ngx_http_fastcgi_split)
	Empty bool

	// Query is set when the variable can hold a ?, which moves where nginx splits a uri evaluated at run time
	Query bool

	// Reason says why the variable is unsafe
	Reason string
}

// Analysis holds what the variables of one config can hold, worked out from every statement in it
type Analysis struct {
	nginxMin string

	groups     map[int]Group
	unreadable string

	// foreign says which variable the config reads that a map in another config may define, which makes every
	// capture unsafe
	foreign string

	hostProblem string
	hostQuery   bool

	fastcgiProblem string

	// scriptNameEmpty is set when a fastcgi_split_path_info regex can set $fastcgi_script_name to an empty first group
	scriptNameEmpty bool
}

// New returns an empty analysis for a config that runs on nginx nginxMin or later; empty means the oldest supported
// version
func New(nginxMin string) *Analysis {
	return &Analysis{nginxMin: nginxMin, groups: map[int]Group{}}
}

// Statement records what one statement adds: the captures its regexes set, its server names and its
// fastcgi_split_path_info regex. parent is the enclosing block's name and inValueBlock is set for map, geo and other
// value block entries, whose map keys can be regexes.
func (a *Analysis) Statement(name string, parent string, args []string, inValueBlock bool) {
	if inValueBlock {
		if parent == "map" {
			if pattern, caseless, ok := tildeRegex(name, ""); ok {
				a.AddRegex(pattern, caseless)
			}
		}
		return
	}

	values := directives.ArgValues(name, args)
	kinds := directives.ArgKinds(name, parent, args)
	for i, kind := range kinds {
		if kind != directives.KindRegexCaptures || i >= len(values) {
			continue
		}
		previous := ""
		if i > 0 {
			previous = values[i-1]
		}
		pattern, caseless, _ := tildeRegex(values[i], previous)
		switch name {
		case "rewrite":
			pattern, caseless = values[i], false
		case "server_name":
			caseless = true
		}
		a.AddRegex(pattern, caseless)
	}

	switch name {
	case "server_name":
		for _, value := range values {
			a.AddServerName(value)
		}
	case "fastcgi_split_path_info":
		if len(values) > 0 {
			a.AddFastcgiSplit(values[0])
		}
	}
}

// Reads records the variables one statement reads. Reading a variable that is not one of nginx's fixed built-in
// variables makes every capture unsafe: map and set register their variables as changeable, so a map in any config
// nginx loads may define it or take it over, and evaluating that map sets $1 to $9 from its own regex, which this
// config never sees. Regex arguments are skipped, since their $ is an anchor. stream is set for statements in a stream
// block, which have their own built-in variables.
func (a *Analysis) Reads(name string, parent string, args []string, inValueBlock bool, stream bool) {
	if a.foreign != "" {
		return
	}
	values := args
	var kinds []directives.Kind
	if !inValueBlock {
		values = directives.ArgValues(name, args)
		kinds = directives.ArgKinds(name, parent, args)
	}
	declared := -1
	if !inValueBlock {
		declared = declaredArg(name, len(values))
	}
	for i, value := range values {
		if i == declared {
			continue
		}
		if i < len(kinds) && (kinds[i] == directives.KindRegexCaptures || kinds[i] == directives.KindRegex) {
			continue
		}
		for _, variable := range Variables(Parse(value)) {
			if _, ok := CaptureGroup(variable); ok {
				continue
			}
			if !directives.FixedVariable(variable, stream, a.nginxMin) {
				a.foreign = fmt.Sprintf("the config reads $%s, which a map in any config nginx loads may define, and evaluating that map sets the captures from a regex this check never sees", variable)
				return
			}
		}
	}
}

// declaredArg returns the position of the argument that names the variable a directive defines, which it writes
// rather than reads, or -1. Directives missing here only make Reads stricter.
func declaredArg(name string, count int) int {
	switch {
	case name == "map" || name == "split_clients":
		return 1
	case name == "geo":
		return count - 1
	case name == "set" || strings.HasPrefix(name, "set_") || name == "auth_request_set" || name == "js_set" || name == "perl_set":
		return 0
	}
	return -1
}

// tildeRegex returns the pattern of a regex argument: after a separate ~, ~*, !~ or !~* operator the whole value, else
// the value without a leading ~ or ~*. ok is false when the value is not written as a regex.
func tildeRegex(value string, previous string) (string, bool, bool) {
	switch previous {
	case "~", "!~":
		return value, false, true
	case "~*", "!~*":
		return value, true, true
	}
	if strings.HasPrefix(value, "~*") {
		return value[2:], true, true
	}
	if strings.HasPrefix(value, "~") {
		return value[1:], false, true
	}
	return value, false, false
}

// AddRegex records the groups a regex sets. nginx sets captures from whichever regex matched last, so a group is
// safe only when every regex that sets it keeps it safe.
func (a *Analysis) AddRegex(pattern string, caseless bool) {
	groups, ok := RegexGroups(pattern, caseless)
	if !ok {
		if a.unreadable == "" {
			a.unreadable = fmt.Sprintf("the regex %q cannot be parsed, so its groups cannot be counted", pattern)
		}
		return
	}
	for number, group := range groups {
		existing, seen := a.groups[number]
		if !seen || existing.Safe {
			merged := group
			merged.Query = group.Query || existing.Query
			a.groups[number] = merged
			continue
		}
		existing.Query = existing.Query || group.Query
		a.groups[number] = existing
	}
}

// AddServerName records a server_name value, which $host holds for requests without a Host header. A name holding a /,
// or that is . or .. once a leading . is removed, makes $host unsafe. A regex name is held as its source text, ~ included.
func (a *Analysis) AddServerName(value string) {
	if strings.Contains(value, "?") {
		a.hostQuery = true
	}
	if a.hostProblem != "" {
		return
	}
	name := value
	if !strings.HasPrefix(name, "~") {
		name = strings.TrimPrefix(name, ".")
	}
	switch {
	case strings.Contains(value, "/"):
		a.hostProblem = fmt.Sprintf("the server name %q holds a /, and $host holds the server name for requests without a Host header", value)
	case name == "." || name == "..":
		a.hostProblem = fmt.Sprintf("the server name %q is a dot segment, and $host holds the server name for requests without a Host header", value)
	}
}

// AddFastcgiSplit records a fastcgi_split_path_info regex
func (a *Analysis) AddFastcgiSplit(pattern string) {
	if a.fastcgiProblem != "" {
		return
	}
	if problem := FastcgiSplitProblem(pattern); problem != "" {
		a.fastcgiProblem = fmt.Sprintf("the fastcgi_split_path_info regex %q %s", pattern, problem)
		return
	}
	if FastcgiScriptNameCanBeEmpty(pattern) {
		a.scriptNameEmpty = true
	}
}

// Variable returns what a variable can hold in this config
func (a *Analysis) Variable(name string) Variable {
	if group, ok := CaptureGroup(name); ok {
		return a.capture(name, group)
	}

	switch name {
	case "host":
		if a.hostProblem != "" {
			return Variable{Name: name, Reason: a.hostProblem}
		}
		return Variable{Name: name, Class: ClassSegment, Query: a.hostQuery || !a.hostRefusesQuery()}
	case "uri", "document_uri":
		return Variable{Name: name, Class: ClassURI, Query: true}
	case "fastcgi_script_name", "fastcgi_path_info":
		if a.fastcgiProblem != "" {
			return Variable{Name: name, Reason: a.fastcgiProblem}
		}
		return Variable{Name: name, Class: ClassURI, Query: true, Empty: name == "fastcgi_path_info" || a.scriptNameEmpty}
	case "document_root", "realpath_root":
		return Variable{Name: name, Class: ClassRoot}
	}
	return Variable{Name: name, Reason: "only $host, $uri, $document_uri, $document_root, $realpath_root, $fastcgi_script_name, $fastcgi_path_info and safe regex captures may be used in paths"}
}

// hostRefusesQuery returns whether every nginx version the config runs on refuses ? in the Host header
func (a *Analysis) hostRefusesQuery() bool {
	minimum, err := directives.ParseVersion(a.nginxMin)
	if err != nil {
		return false
	}
	fixed, _ := directives.ParseVersion(hostQueryFixed)
	return directives.CompareVersions(minimum, fixed) >= 0
}

// capture returns what a numbered capture can hold
func (a *Analysis) capture(name string, number int) Variable {
	v := Variable{Name: name, Capture: true, Query: true}
	switch {
	case number == 0:
		v.Reason = "$0 holds the whole match"
	case a.unreadable != "":
		v.Reason = a.unreadable
	case a.foreign != "":
		v.Reason = a.foreign
	default:
		group, ok := a.groups[number]
		switch {
		case !ok:
			v.Reason = fmt.Sprintf("no regex in the config sets $%d", number)
		case !group.Safe:
			v.Reason = group.Reason
		default:
			v.Class = ClassSegment
			v.Query = group.Query
		}
	}
	return v
}
