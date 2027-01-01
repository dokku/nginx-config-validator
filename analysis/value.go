// Package analysis works out what the variables in an nginx config can hold and judges path values built from them.
package analysis

import (
	"strconv"
	"strings"
)

// Part is a piece of an argument value: literal text or a variable reference
type Part struct {
	// Text is the literal text, empty for a variable
	Text string

	// Var is the variable name without $ or braces, empty for literal text
	Var string
}

// IsVar returns whether the part is a variable reference
func (p Part) IsVar() bool {
	return p.Var != ""
}

// String returns the part as written in the config
func (p Part) String() string {
	if p.IsVar() {
		return "$" + p.Var
	}
	return p.Text
}

// Parse splits a value into literal text and variables the way nginx's script compiler reads it
// (ngx_http_script.c: ngx_http_script_compile): $1 to $9 are one digit, ${name} is braced, and a name is made of
// letters, digits and underscores. A $ that does not start a variable is kept as text.
func Parse(value string) []Part {
	parts := []Part{}
	literal := strings.Builder{}
	flush := func() {
		if literal.Len() > 0 {
			parts = append(parts, Part{Text: literal.String()})
			literal.Reset()
		}
	}

	for i := 0; i < len(value); i++ {
		if value[i] != '$' || i+1 >= len(value) {
			literal.WriteByte(value[i])
			continue
		}

		next := value[i+1]
		if next >= '1' && next <= '9' {
			flush()
			parts = append(parts, Part{Var: string(next)})
			i++
			continue
		}

		if next == '{' {
			end := i + 2
			for end < len(value) && isNameByte(value[end]) {
				end++
			}
			if end < len(value) && value[end] == '}' && end > i+2 {
				flush()
				parts = append(parts, Part{Var: value[i+2 : end]})
				i = end
				continue
			}
			literal.WriteByte(value[i])
			continue
		}

		end := i + 1
		for end < len(value) && isNameByte(value[end]) {
			end++
		}
		if end == i+1 {
			literal.WriteByte(value[i])
			continue
		}
		flush()
		parts = append(parts, Part{Var: value[i+1 : end]})
		i = end - 1
	}
	flush()
	return parts
}

// isNameByte returns whether a byte may appear in a variable name
func isNameByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_'
}

// Variables returns the variable names in parts, in order
func Variables(parts []Part) []string {
	names := []string{}
	for _, part := range parts {
		if part.IsVar() {
			names = append(names, part.Var)
		}
	}
	return names
}

// CaptureGroup returns the group number of a capture variable such as $1, and false for other variables
func CaptureGroup(name string) (int, bool) {
	if name == "" {
		return 0, false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < '0' || name[i] > '9' {
			return 0, false
		}
	}
	group, err := strconv.Atoi(name)
	if err != nil {
		return 0, false
	}
	return group, true
}

// SplitQuery returns the parts before the first ? written in literal text, the parts after it, and whether there
// was one
func SplitQuery(parts []Part) ([]Part, []Part, bool) {
	for i, part := range parts {
		if part.IsVar() {
			continue
		}
		index := strings.IndexByte(part.Text, '?')
		if index < 0 {
			continue
		}
		before := append([]Part{}, parts[:i]...)
		if index > 0 {
			before = append(before, Part{Text: part.Text[:index]})
		}
		after := []Part{}
		if index+1 < len(part.Text) {
			after = append(after, Part{Text: part.Text[index+1:]})
		}
		after = append(after, parts[i+1:]...)
		return before, after, true
	}
	return parts, nil, false
}

// Join returns parts as written in the config
func Join(parts []Part) string {
	b := strings.Builder{}
	for _, part := range parts {
		b.WriteString(part.String())
	}
	return b.String()
}

// KeepsURIStart returns whether a uri value starts with a literal / or with a uri variable, which passes the current
// uri on with the start it already has, rather than making a new uri that does not start with /
func (a *Analysis) KeepsURIStart(parts []Part) bool {
	if len(parts) == 0 {
		return false
	}
	if parts[0].IsVar() {
		v := a.Variable(parts[0].Var)
		return v.Class == ClassURI && !v.Empty
	}
	return strings.HasPrefix(parts[0].Text, "/")
}

// segmentValue is what a path segment can be: one of "", "." or "..", or other for any longer or different text
type segmentValue string

// otherSegment stands for any segment text that is not "", "." or ".."
const otherSegment segmentValue = "\x00other"

// uriDot stands for a . segment at the start or end of a uri variable's value. It is harmless on its own, since it
// only names the same directory, but it becomes .. next to a literal .
const uriDot segmentValue = "\x00uridot"

// concatSegment joins two segment values
func concatSegment(a, b segmentValue) segmentValue {
	switch {
	case a == uriDot && b == "", a == "" && b == uriDot:
		return uriDot
	case a == uriDot && b == ".", a == "." && b == uriDot:
		return ".."
	case a == uriDot || b == uriDot:
		return otherSegment
	}
	if a == otherSegment || b == otherSegment {
		return otherSegment
	}
	joined := a + b
	if joined == "" || joined == "." || joined == ".." {
		return joined
	}
	return otherSegment
}

// literalSegment returns the segment value of literal text, reading %2e as a dot
func literalSegment(text string) segmentValue {
	decoded := strings.ReplaceAll(strings.ToLower(text), "%2e", ".")
	if decoded == "" || decoded == "." || decoded == ".." {
		return segmentValue(decoded)
	}
	return otherSegment
}

// segmentState is the set of values the segment being read can have, and its text so far
type segmentState struct {
	values map[segmentValue]bool
	text   strings.Builder
}

// newSegment returns a segment that is empty so far
func newSegment() *segmentState {
	return &segmentState{values: map[segmentValue]bool{"": true}}
}

// add appends a piece that can have any of the given values
func (s *segmentState) add(text string, values ...segmentValue) {
	next := map[segmentValue]bool{}
	for current := range s.values {
		for _, value := range values {
			next[concatSegment(current, value)] = true
		}
	}
	s.values = next
	s.text.WriteString(text)
}

// dot returns whether the segment can be . or ..
func (s *segmentState) dot() bool {
	return s.values["."] || s.values[".."]
}

// DotSegments returns the segments of a path value that are, or can become, . or .. once its variables are filled in,
// reading %2e as a dot. Segment-valued variables can be empty; a variable that holds a whole path starts a new segment
// and can end in an empty one. Variables that are not safe are treated as never forming a dot segment, since other
// checks refuse them.
func (a *Analysis) DotSegments(parts []Part) []string {
	found := []string{}
	current := newSegment()
	closeSegment := func() {
		if current.dot() {
			found = append(found, current.text.String())
		}
		current = newSegment()
	}

	for _, part := range parts {
		if !part.IsVar() {
			pieces := strings.Split(part.Text, "/")
			for i, piece := range pieces {
				if i > 0 {
					closeSegment()
				}
				current.add(piece, literalSegment(piece))
			}
			continue
		}

		v := a.Variable(part.Var)
		switch v.Class {
		case ClassSegment:
			current.add(part.String(), "", otherSegment)
		case ClassURI:
			if a.slashURI && !v.Empty {
				closeSegment()
				current.add(part.String(), "", otherSegment)
				continue
			}
			a.addURI(current, part, v.Empty, &found)
		case ClassRoot:
			closeSegment()
			current.add(part.String(), "", otherSegment)
		default:
			current.add(part.String(), otherSegment)
		}
	}
	closeSegment()
	return found
}

// addURI adds a uri variable to the segment being read. The uri need not start with /, so its first segment joins
// the one before it, and it can start or end in a . segment, which is harmless alone but forms .. with a literal .
// beside it. When the uri holds a /, the joined segment closes and a new one starts with what the uri ends in.
func (a *Analysis) addURI(current *segmentState, part Part, empty bool, found *[]string) {
	first := []segmentValue{uriDot, otherSegment, ""}
	joined := newSegment()
	joined.values = map[segmentValue]bool{}
	for value := range current.values {
		for _, start := range first {
			joined.values[concatSegment(value, start)] = true
		}
	}
	if joined.dot() {
		*found = append(*found, current.text.String()+part.String())
		delete(joined.values, ".")
		delete(joined.values, "..")
	}
	if empty {
		for value := range current.values {
			joined.values[value] = true
		}
	}
	joined.values[""] = true
	joined.values[uriDot] = true
	joined.values[otherSegment] = true
	current.values = joined.values
	current.text.WriteString(part.String())
}

// Anchor is where a path value starts, which decides the directory it is contained by
type Anchor struct {
	// Dir is the literal directory the value lies in or below; empty when Root is set or there is a problem
	Dir string

	// Root is set when the value starts with a root-valued variable
	Root bool

	// Whole is set when the value has no variables, so Dir is the whole path
	Whole bool

	// Problem says why no directory could be found
	Problem string
}

// Anchor returns the directory a path value is contained by: the whole value when it has no variables, the literal
// text before a uri variable when it ends in /, or the complete literal segments before any other variable. A uri
// variable after text that does not end in / can extend the last segment, as in /srv/app$uri naming /srv/app-other.
func (a *Analysis) Anchor(parts []Part) Anchor {
	if len(parts) == 0 {
		return Anchor{Problem: "the value is empty"}
	}
	if parts[0].IsVar() {
		if a.Variable(parts[0].Var).Class == ClassRoot {
			return Anchor{Root: true}
		}
		return Anchor{Problem: "the value starts with the variable " + parts[0].String()}
	}

	prefix := parts[0].Text
	if len(parts) == 1 {
		return Anchor{Dir: prefix, Whole: true}
	}

	next := a.Variable(parts[1].Var)
	switch {
	case next.Class == ClassURI && !next.Empty && (a.slashURI || strings.HasSuffix(prefix, "/")):
		return Anchor{Dir: prefix}
	case next.Class == ClassURI && strings.HasSuffix(prefix, "/") && (len(parts) == 2 || !parts[2].IsVar() && strings.HasPrefix(parts[2].Text, "/")):
		return Anchor{Dir: prefix}
	}
	switch next.Class {
	case ClassRoot:
		return Anchor{Problem: "the variable " + parts[1].String() + " is not at the start of the value"}
	}
	index := strings.LastIndexByte(prefix, '/')
	if index < 0 {
		return Anchor{Problem: "the value does not start with a directory"}
	}
	return Anchor{Dir: prefix[:index+1]}
}

// StructureProblems returns the ways a path value misuses variables that hold whole paths: a root-valued variable
// that is not at the start or is not followed by a / or a uri variable, and more than one uri variable
func (a *Analysis) StructureProblems(parts []Part) []string {
	problems := []string{}
	uris := 0
	for i, part := range parts {
		if !part.IsVar() {
			continue
		}
		switch a.Variable(part.Var).Class {
		case ClassRoot:
			if i > 0 {
				problems = append(problems, part.String()+" may only start the value")
				continue
			}
			if i+1 < len(parts) {
				next := parts[i+1]
				nextClass := ClassURI
				if next.IsVar() {
					nextClass = a.Variable(next.Var).Class
				}
				if next.IsVar() && nextClass != ClassURI && nextClass != ClassUnsafe || !next.IsVar() && !strings.HasPrefix(next.Text, "/") {
					problems = append(problems, part.String()+" must be followed by a / or a uri variable, or a sibling of the root can be named")
				} else if next.IsVar() && nextClass == ClassURI && a.Variable(next.Var).Empty && i+2 < len(parts) &&
					(parts[i+2].IsVar() || !strings.HasPrefix(parts[i+2].Text, "/")) {
					problems = append(problems, next.String()+" can be empty, so after "+part.String()+" it must end the value or be followed by a /, or a sibling of the root can be named")
				}
			}
		case ClassURI:
			uris++
			if uris == 2 {
				problems = append(problems, "a value may hold only one variable that holds a whole uri")
			}
		}
	}
	return problems
}
