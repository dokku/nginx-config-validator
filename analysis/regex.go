package analysis

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"strings"
)

// braceQuantifier matches a {n}, {n,} or {n,m} quantifier at the start of the text, which Go and PCRE read the same way
var braceQuantifier = regexp.MustCompile(`^\{[0-9]+(,[0-9]*)?\}`)

// Group is what one numbered capture group of a regex can hold
type Group struct {
	// Safe is set when the group can match neither a / nor exactly . or ..
	Safe bool

	// Query is set when the group can match a ?
	Query bool

	// Reason says why the group is not safe
	Reason string
}

// RegexGroups returns what each numbered group of a regex can hold. ok is false when Go cannot parse the regex, in
// which case its groups cannot be counted. A regex outside the allowlisted syntax, which Go and PCRE read the same
// way, has every group marked not safe.
func RegexGroups(pattern string, caseless bool) (groups map[int]Group, ok bool) {
	parsed, err := parseRegex(pattern, caseless)
	if err != nil {
		return nil, false
	}

	groups = map[int]Group{}
	syntaxProblem := allowlistProblem(pattern, parsed, false)
	walkRegex(parsed, func(node *syntax.Regexp) {
		if node.Op != syntax.OpCapture {
			return
		}
		query := canMatchRune(node.Sub[0], '?')
		if syntaxProblem != "" {
			groups[node.Cap] = Group{Query: query, Reason: fmt.Sprintf("the regex %q %s", pattern, syntaxProblem)}
			return
		}
		if reason := segmentProblem(node.Sub[0]); reason != "" {
			groups[node.Cap] = Group{Query: query, Reason: fmt.Sprintf("group %d of the regex %q %s", node.Cap, pattern, reason)}
			return
		}
		groups[node.Cap] = Group{Safe: true, Query: query}
	})
	return groups, true
}

// parseRegex parses a regex with Go's Perl syntax
func parseRegex(pattern string, caseless bool) (*syntax.Regexp, error) {
	flags := syntax.Perl
	if caseless {
		flags |= syntax.FoldCase
	}
	return syntax.Parse(pattern, flags)
}

// allowlistProblem returns why a regex is outside the syntax Go and PCRE read the same way, or "". The allowlist is
// literals, escaped punctuation, character classes with literal members and ranges, unnamed and (?:...) groups,
// alternation, *, +, ?, {n}, {n,} and {n,m}, ^ and $. fastcgi also allows . and \z, for fastcgi_split_path_info.
func allowlistProblem(pattern string, parsed *syntax.Regexp, fastcgi bool) string {
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		switch {
		case c >= 0x80:
			return "uses a byte outside ASCII"
		case c == '\\':
			if i+1 >= len(pattern) {
				return "ends in a backslash"
			}
			next := pattern[i+1]
			if fastcgi && next == 'z' {
				i++
				continue
			}
			if isLetterOrDigit(next) {
				return fmt.Sprintf("uses the escape \\%c", next)
			}
			i++
		case c == '{':
			if !braceQuantifier.MatchString(pattern[i:]) {
				return "uses a brace that is not a {n}, {n,} or {n,m} quantifier"
			}
		case c == '(':
			if i+1 < len(pattern) && pattern[i+1] == '?' && !strings.HasPrefix(pattern[i:], "(?:") {
				return "uses a group other than (...) and (?:...)"
			}
		case c == '[':
			if i+1 < len(pattern) && (pattern[i+1] == ':' || pattern[i+1] == '=' || pattern[i+1] == '.') &&
				strings.Contains(pattern[i+2:], string(pattern[i+1])+"]") {
				return "uses a POSIX character class"
			}
		}
	}

	problem := ""
	walkRegex(parsed, func(node *syntax.Regexp) {
		if problem != "" {
			return
		}
		switch node.Op {
		case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
			if !fastcgi {
				problem = "uses ., which also matches /"
			}
		case syntax.OpBeginLine, syntax.OpEndLine, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
			problem = "uses an assertion other than ^ and $"
		case syntax.OpCapture:
			if node.Name != "" {
				problem = "uses a named group"
			}
		}
	})
	return problem
}

// isLetterOrDigit returns whether a byte is an ASCII letter or digit
func isLetterOrDigit(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

// segmentProblem returns why a group's regex can match a / or exactly . or .., or ""
func segmentProblem(node *syntax.Regexp) string {
	if canMatchRune(node, '/') {
		return "can capture a /"
	}
	if hasAssertion(node) {
		return "holds an anchor, so it cannot be judged on its own"
	}
	matcher, err := regexp.Compile(`^(?:` + node.String() + `)$`)
	if err != nil {
		return "cannot be judged"
	}
	if matcher.MatchString(".") || matcher.MatchString("..") {
		return "can capture . or .."
	}
	return ""
}

// canMatchRune returns whether a regex can match a string that holds a given rune
func canMatchRune(node *syntax.Regexp, r rune) bool {
	switch node.Op {
	case syntax.OpAnyChar:
		return true
	case syntax.OpAnyCharNotNL:
		return r != '\n'
	case syntax.OpLiteral:
		for _, literal := range node.Rune {
			if literal == r || (node.Flags&syntax.FoldCase != 0 && strings.EqualFold(string(literal), string(r))) {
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
		if canMatchRune(sub, r) {
			return true
		}
	}
	return false
}

// hasAssertion returns whether a regex holds an anchor or word boundary
func hasAssertion(node *syntax.Regexp) bool {
	switch node.Op {
	case syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return true
	}
	for _, sub := range node.Sub {
		if hasAssertion(sub) {
			return true
		}
	}
	return false
}

// walkRegex calls a function on a parsed regex and every node below it
func walkRegex(node *syntax.Regexp, visit func(*syntax.Regexp)) {
	visit(node)
	for _, sub := range node.Sub {
		walkRegex(sub, visit)
	}
}

// FastcgiSplitProblem returns why a fastcgi_split_path_info regex may let $fastcgi_script_name or $fastcgi_path_info
// hold something other than whole segments of the normalized uri, or "". The regex must be ^(A)(/B)\z: exactly two
// groups, the first starting right after ^, the second starting with a literal / right where the first ends and
// running to \z. A closing $ is refused, since PCRE's $ also matches before a final newline, which nginx decodes from
// %0A into the uri (ngx_http_fastcgi_module.c: ngx_http_fastcgi_split).
func FastcgiSplitProblem(pattern string) string {
	if !strings.HasSuffix(pattern, `\z`) || strings.HasSuffix(pattern, `\\z`) {
		return "must end in \\z, since $ also matches before a final newline"
	}
	parsed, err := parseRegex(pattern, false)
	if err != nil {
		return "cannot be parsed"
	}
	if problem := allowlistProblem(pattern, parsed, true); problem != "" {
		return problem
	}
	if parsed.Op != syntax.OpConcat || len(parsed.Sub) != 4 {
		return "must be ^(...)(/...)\\z"
	}
	begin, first, second, end := parsed.Sub[0], parsed.Sub[1], parsed.Sub[2], parsed.Sub[3]
	if begin.Op != syntax.OpBeginText || end.Op != syntax.OpEndText {
		return "must start with ^ and end with \\z"
	}
	if first.Op != syntax.OpCapture || first.Cap != 1 || second.Op != syntax.OpCapture || second.Cap != 2 {
		return "must hold exactly two groups, one after the other"
	}
	captures := 0
	walkRegex(parsed, func(node *syntax.Regexp) {
		if node.Op == syntax.OpCapture {
			captures++
		}
	})
	if captures != 2 {
		return "must hold exactly two groups"
	}
	if !startsWithSlash(second.Sub[0]) {
		return "must start its second group with a literal /"
	}
	return ""
}

// FastcgiScriptNameCanBeEmpty returns whether the first group of a fastcgi_split_path_info regex that passed
// FastcgiSplitProblem can match the empty string
func FastcgiScriptNameCanBeEmpty(pattern string) bool {
	parsed, err := parseRegex(pattern, false)
	if err != nil || parsed.Op != syntax.OpConcat || len(parsed.Sub) != 4 {
		return true
	}
	group, err := regexp.Compile("^(?:" + parsed.Sub[1].Sub[0].String() + ")$")
	if err != nil {
		return true
	}
	return group.MatchString("")
}

// startsWithSlash returns whether every match of a regex starts with a literal /
func startsWithSlash(node *syntax.Regexp) bool {
	switch node.Op {
	case syntax.OpLiteral:
		return len(node.Rune) > 0 && node.Rune[0] == '/'
	case syntax.OpConcat:
		return len(node.Sub) > 0 && startsWithSlash(node.Sub[0])
	case syntax.OpCapture:
		return startsWithSlash(node.Sub[0])
	}
	return false
}
