package analysis

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"strings"
	"sync"

	"github.com/dokku/nginx-config-validator/internal/textescape"
)

// braceQuantifier matches a {n}, {n,} or {n,m} quantifier at the start of the text, which Go and PCRE read the same way
var braceQuantifier = regexp.MustCompile(`^\{[0-9]+(,[0-9]*)?\}`)

// Group is what one numbered capture group of a regex can hold
type Group struct {
	// Safe is set when the group can match neither a / nor exactly . or ..
	Safe bool

	// Query is set when the group can match a ?
	Query bool

	// quoted is the regex the group belongs to, quoted once for every group of the regex, so a regex is kept once
	// however many groups it has, and the reason that quotes it is only built when asked for
	quoted string

	// number is the group's number in the regex
	number int

	// problem says why the group is not safe, and whole is set when the problem is with the whole regex
	problem string
	whole   bool

	// reason holds the reason once it is built, shared by every copy of the group, so a regex is quoted at most once
	// per group however often a capture is looked up
	reason *groupReason
}

// groupReason is the reason of a group that is not safe, built on first use
type groupReason struct {
	once sync.Once
	text string
}

// Reason says why the group is not safe, quoting its regex, or "" when it is safe. It is built once per group
func (g Group) Reason() string {
	if g.Safe {
		return ""
	}
	if g.reason == nil {
		return g.buildReason()
	}
	g.reason.once.Do(func() { g.reason.text = g.buildReason() })
	return g.reason.text
}

// buildReason quotes the group's regex in the reason it is not safe
func (g Group) buildReason() string {
	if g.whole {
		return fmt.Sprintf("the regex %s %s", g.quoted, g.problem)
	}
	return fmt.Sprintf("group %d of the regex %s %s", g.number, g.quoted, g.problem)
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
	quoted := textescape.Quote(pattern)
	regexFacts(parsed, func(node *syntax.Regexp, group facts) {
		query := group.query
		if syntaxProblem != "" {
			groups[node.Cap] = Group{Query: query, quoted: quoted, number: node.Cap, problem: syntaxProblem, whole: true, reason: &groupReason{}}
			return
		}
		if reason := group.segmentProblem(); reason != "" {
			groups[node.Cap] = Group{Query: query, quoted: quoted, number: node.Cap, problem: reason, reason: &groupReason{}}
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

// facts is what one regex node can match, worked out from the nodes below it in one pass, so judging every group of
// a regex takes time linear in its size
type facts struct {
	// slash and query are set when the node can match a text holding a / or a ?
	slash bool
	query bool

	// assertion is set when the node holds an anchor or word boundary
	assertion bool

	// dots is the set of positions in the text ".." the node can reach from each position, one bit per position: it
	// matches "." exactly when it reaches position 1 from 0, ".." when it reaches 2, and the empty text when it
	// reaches 0
	dots dotMoves
}

// dotMoves maps each position 0, 1 and 2 in the text ".." to the set of positions reachable from it, as bits
type dotMoves [3]uint8

// identityMoves reaches only the position it starts from
var identityMoves = dotMoves{1, 2, 4}

// apply returns the positions reachable from a set of positions
func (m dotMoves) apply(set uint8) uint8 {
	reached := uint8(0)
	for i := 0; i < 3; i++ {
		if set&(1<<i) != 0 {
			reached |= m[i]
		}
	}
	return reached
}

// then returns the moves of matching m and then next
func (m dotMoves) then(next dotMoves) dotMoves {
	return dotMoves{next.apply(m[0]), next.apply(m[1]), next.apply(m[2])}
}

// or returns the moves of matching either m or other
func (m dotMoves) or(other dotMoves) dotMoves {
	return dotMoves{m[0] | other[0], m[1] | other[1], m[2] | other[2]}
}

// star returns the moves of matching m any number of times, none included
func (m dotMoves) star() dotMoves {
	closure := identityMoves
	for i := 0; i < 3; i++ {
		closure = closure.or(closure.then(m))
	}
	return closure
}

// repeat returns the moves of matching m at least min and at most max times, max -1 meaning no limit
func (m dotMoves) repeat(min int, max int) dotMoves {
	result := identityMoves
	for i := 0; i < min && result != (dotMoves{}); i++ {
		result = result.then(m)
	}
	if max == -1 {
		return result.then(m.star())
	}
	step := result
	for i := min; i < max && step != (dotMoves{}); i++ {
		step = step.then(m)
		if result.or(step) == result {
			break
		}
		result = result.or(step)
	}
	return result
}

// stepMoves returns the moves of a node that matches one character, when that character can be a .
func stepMoves(dot bool) dotMoves {
	if !dot {
		return dotMoves{}
	}
	return dotMoves{2, 4, 0}
}

// regexFacts works out the facts of a regex node and every node below it, calling capture with the facts of each
// capture group's contents
func regexFacts(node *syntax.Regexp, capture func(*syntax.Regexp, facts)) facts {
	switch node.Op {
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return facts{slash: true, query: true, dots: stepMoves(true)}
	case syntax.OpLiteral:
		f := facts{slash: literalHolds(node, '/'), query: literalHolds(node, '?'), dots: identityMoves}
		for _, r := range node.Rune {
			f.dots = f.dots.then(stepMoves(r == '.'))
		}
		return f
	case syntax.OpCharClass:
		return facts{slash: classHolds(node, '/'), query: classHolds(node, '?'), dots: stepMoves(classHolds(node, '.'))}
	case syntax.OpEmptyMatch:
		return facts{dots: identityMoves}
	case syntax.OpNoMatch:
		return facts{}
	case syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return facts{assertion: true, dots: identityMoves}
	}

	subs := make([]facts, len(node.Sub))
	f := facts{}
	for i, sub := range node.Sub {
		subs[i] = regexFacts(sub, capture)
		f.slash = f.slash || subs[i].slash
		f.query = f.query || subs[i].query
		f.assertion = f.assertion || subs[i].assertion
	}
	switch node.Op {
	case syntax.OpCapture:
		capture(node, subs[0])
		f.dots = subs[0].dots
	case syntax.OpConcat:
		f.dots = identityMoves
		for _, sub := range subs {
			f.dots = f.dots.then(sub.dots)
		}
	case syntax.OpAlternate:
		for _, sub := range subs {
			f.dots = f.dots.or(sub.dots)
		}
	case syntax.OpQuest:
		f.dots = identityMoves.or(subs[0].dots)
	case syntax.OpStar:
		f.dots = subs[0].dots.star()
	case syntax.OpPlus:
		f.dots = subs[0].dots.then(subs[0].dots.star())
	case syntax.OpRepeat:
		f.dots = subs[0].dots.repeat(node.Min, node.Max)
	}
	return f
}

// segmentProblem returns why a group whose contents have these facts can match a / or exactly . or .., or ""
func (f facts) segmentProblem() string {
	if f.slash {
		return "can capture a /"
	}
	if f.assertion {
		return "holds an anchor, so it cannot be judged on its own"
	}
	if f.dots[0]&(2|4) != 0 {
		return "can capture . or .."
	}
	return ""
}

// literalHolds returns whether a literal node holds a rune
func literalHolds(node *syntax.Regexp, r rune) bool {
	for _, literal := range node.Rune {
		if literal == r || (node.Flags&syntax.FoldCase != 0 && strings.EqualFold(string(literal), string(r))) {
			return true
		}
	}
	return false
}

// classHolds returns whether a character class node holds a rune
func classHolds(node *syntax.Regexp, r rune) bool {
	for i := 0; i+1 < len(node.Rune); i += 2 {
		if node.Rune[i] <= r && r <= node.Rune[i+1] {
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
	return regexFacts(parsed.Sub[1].Sub[0], func(*syntax.Regexp, facts) {}).dots[0]&1 != 0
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
