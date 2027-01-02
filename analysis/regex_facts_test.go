package analysis

import (
	"regexp"
	"regexp/syntax"
	"testing"
)

// TestRegexFactsMatchCompiledGroups compares what the one-pass facts say each group can match with a compiled Go
// regex of the group's contents
func TestRegexFactsMatchCompiledGroups(t *testing.T) {
	patterns := []string{
		`^/([a-z]+)$`, `^/([^/]*)$`, `^/([.])$`, `^/(\.\.)$`, `^/(\.?)$`, `^/(\.*)$`, `^/(\.+)$`, `^/(\.{2})$`,
		`^/(\.{3})$`, `^/(\.{0,1})$`, `^/(\.{2,5})$`, `^/(\.{3,})$`, `^/(a|\.)$`, `^/(a|\.\.)$`, `^/((?:\.a)*)$`,
		`^/((?:\.|a)+)$`, `^/([^a-z/]{1,2})$`, `^/((\.)(\.))$`, `^/(x?\.x?)$`, `^/([.a]{2}b?)$`, `^/(\.{1000})$`,
		`^/([a-z/]+)$`, `^/(a?)$`, `^/((?:(?:\.)?){2})$`, `^/((?:\.\.|a)*b)$`, `^/(\.(?:x|))$`, `^/([?a])$`,
	}
	for _, pattern := range patterns {
		for _, caseless := range []bool{false, true} {
			parsed, err := parseRegex(pattern, caseless)
			if err != nil {
				t.Fatalf("%s: %v", pattern, err)
			}
			regexFacts(parsed, func(node *syntax.Regexp, f facts) {
				matcher := regexp.MustCompile(`^(?:` + node.Sub[0].String() + `)$`)
				for text, bit := range map[string]uint8{"": 1, ".": 2, "..": 4} {
					if got, want := f.dots[0]&bit != 0, matcher.MatchString(text); got != want {
						t.Errorf("%s group %d matching %q: facts say %v, compiled says %v", pattern, node.Cap, text, got, want)
					}
				}
				if got, want := f.slash, referenceHolds(node.Sub[0], '/'); got != want {
					t.Errorf("%s group %d slash: facts say %v, reference says %v", pattern, node.Cap, got, want)
				}
				if got, want := f.query, referenceHolds(node.Sub[0], '?'); got != want {
					t.Errorf("%s group %d query: facts say %v, reference says %v", pattern, node.Cap, got, want)
				}
			})
		}
	}
}

// referenceHolds returns whether a regex node holds a part that can match a rune, one node at a time
func referenceHolds(node *syntax.Regexp, r rune) bool {
	switch node.Op {
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return true
	case syntax.OpLiteral:
		return literalHolds(node, r)
	case syntax.OpCharClass:
		return classHolds(node, r)
	}
	for _, sub := range node.Sub {
		if referenceHolds(sub, r) {
			return true
		}
	}
	return false
}
