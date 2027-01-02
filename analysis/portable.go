package analysis

import (
	"fmt"
	"regexp"
	"regexp/syntax"

	"github.com/dokku/nginx-config-validator/internal/textescape"
)

// PortableRegex compiles a PCRE regex as nginx uses it into a Go regex that matches the same strings and sets the
// same numbered captures, or returns why it cannot. Only the syntax the captures analysis allowlists is accepted,
// plus . and \z, which Go and PCRE read the same way, and no part that can match the empty string may be repeated
// more than once, since Go and PCRE end such loops differently, as in (a|)* or (a*)+. PCRE's $, which also matches before a final newline since nginx
// does not set PCRE2_DOLLAR_ENDONLY, becomes (?:\n?\z). nginx matches bytes, not UTF-8, so the subject must be passed
// through Latin1 first, which maps each byte to one rune.
func PortableRegex(pattern string, caseless bool) (*regexp.Regexp, string) {
	parsed, err := parseRegex(pattern, caseless)
	if err != nil {
		return nil, fmt.Sprintf("the regex %s cannot be parsed", textescape.Quote(pattern))
	}
	if problem := allowlistProblem(pattern, parsed, true); problem != "" {
		return nil, fmt.Sprintf("the regex %s %s", textescape.Quote(pattern), problem)
	}

	if emptyRepeat(parsed) {
		return nil, fmt.Sprintf("the regex %s repeats a part that can match the empty string, where Go and PCRE set captures differently", textescape.Quote(pattern))
	}

	parsed = pcreDollar(parsed)
	compiled, err := regexp.Compile(parsed.String())
	if err != nil {
		return nil, fmt.Sprintf("the regex %s cannot be compiled", textescape.Quote(pattern))
	}
	return compiled, ""
}

// emptyRepeat returns whether a regex repeats, more than once, a part that can match the empty string
func emptyRepeat(node *syntax.Regexp) bool {
	switch node.Op {
	case syntax.OpStar, syntax.OpPlus:
		if matchesEmpty(node.Sub[0]) {
			return true
		}
	case syntax.OpRepeat:
		if (node.Max == -1 || node.Max > 1) && matchesEmpty(node.Sub[0]) {
			return true
		}
	}
	for _, sub := range node.Sub {
		if emptyRepeat(sub) {
			return true
		}
	}
	return false
}

// matchesEmpty returns whether a regex can match the empty string
func matchesEmpty(node *syntax.Regexp) bool {
	switch node.Op {
	case syntax.OpLiteral:
		return len(node.Rune) == 0
	case syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL, syntax.OpNoMatch:
		return false
	case syntax.OpCapture, syntax.OpPlus:
		return matchesEmpty(node.Sub[0])
	case syntax.OpRepeat:
		return node.Min == 0 || matchesEmpty(node.Sub[0])
	case syntax.OpConcat:
		for _, sub := range node.Sub {
			if !matchesEmpty(sub) {
				return false
			}
		}
		return true
	case syntax.OpAlternate:
		for _, sub := range node.Sub {
			if matchesEmpty(sub) {
				return true
			}
		}
		return false
	}
	return true
}

// pcreDollar replaces every $ in a parsed regex with (?:\n?\z), which is what PCRE's $ matches
func pcreDollar(node *syntax.Regexp) *syntax.Regexp {
	if node.Op == syntax.OpEndText && node.Flags&syntax.WasDollar != 0 {
		newline := &syntax.Regexp{Op: syntax.OpLiteral, Rune: []rune{'\n'}}
		optional := &syntax.Regexp{Op: syntax.OpQuest, Sub: []*syntax.Regexp{newline}}
		end := &syntax.Regexp{Op: syntax.OpEndText}
		return &syntax.Regexp{Op: syntax.OpConcat, Sub: []*syntax.Regexp{optional, end}}
	}
	for i, sub := range node.Sub {
		node.Sub[i] = pcreDollar(sub)
	}
	return node
}

// Latin1 returns a string with each byte of s as one rune, so a Go regex matches it byte by byte as PCRE does
// without UTF mode
func Latin1(s string) string {
	runes := make([]rune, len(s))
	for i := 0; i < len(s); i++ {
		runes[i] = rune(s[i])
	}
	return string(runes)
}

// FromLatin1 reverses Latin1
func FromLatin1(s string) string {
	b := make([]byte, 0, len(s))
	for _, r := range s {
		b = append(b, byte(r))
	}
	return string(b)
}
