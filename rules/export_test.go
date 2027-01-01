package rules

import (
	"regexp/syntax"
	"strings"
)

// CountLowerCalls makes value-blocklist count the strings it lowercases, and returns the count and a restore func
func CountLowerCalls() (*int, func()) {
	count := 0
	toLower = func(s string) string {
		count++
		return strings.ToLower(s)
	}
	return &count, func() { toLower = strings.ToLower }
}

// CountRegexParses makes header-injection count the regexes it parses, and returns the count and a restore func
func CountRegexParses() (*int, func()) {
	count := 0
	parseRegex = func(s string, flags syntax.Flags) (*syntax.Regexp, error) {
		count++
		return syntax.Parse(s, flags)
	}
	return &count, func() { parseRegex = syntax.Parse }
}

// CountVisits makes the rules count each unit of work of a kind, such as "internal", and returns the count and a
// restore func
func CountVisits(what string) (*int, func()) {
	count := 0
	previous := countVisit
	countVisit = func(kind string) {
		if kind == what {
			count++
		}
		previous(kind)
	}
	return &count, func() { countVisit = previous }
}

// RedosBudget is how many regex nodes regex-redos looks at per regex
const RedosBudget = redosBudget
