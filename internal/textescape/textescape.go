// Package textescape escapes the characters that change or hide how text prints, for values from a config or policy
// that end up in findings and output.
package textescape

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// Escape escapes every character escaped returns true for, except those in keep: a control character below U+00A0 as
// \xNN, and any other as \u{NNNN}. A backslash becomes \\, unless keep holds it, so a value holding the text \u{202E}
// does not print like one holding U+202E
func Escape(s string, escaped func(rune) bool, keep string) string {
	return escape(s, escaped, keep, true)
}

// Again escapes text that Escape or Message already escaped, such as a finding message, once more with another set
// of characters, leaving its backslashes as they are so they are not doubled
func Again(s string, escaped func(rune) bool, keep string) string {
	return escape(s, escaped, keep, false)
}

// escape escapes s, and its backslashes when backslashes is set
func escape(s string, escaped func(rune) bool, keep string, backslashes bool) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\\' && backslashes && !strings.ContainsRune(keep, r):
			b.WriteString(`\\`)
		case strings.ContainsRune(keep, r) || !escaped(r):
			b.WriteRune(r)
		case r < 0xa0:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			fmt.Fprintf(&b, `\u{%04X}`, r)
		}
	}
	return b.String()
}

// Quote returns a value between double quotes for a message or error, with each double quote in it doubled, so the
// value cannot end its own quotes: "a"" b" is the value a" b. Nothing else is escaped here, since the message or error
// is escaped as a whole (Message or ErrorText), and escaping the value as well would double its backslashes
func Quote(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

// Text escapes the characters Hidden returns true for, and backslashes, for text printed outside findings, such as an
// error that names a file
func Text(s string) string {
	return Escape(s, Hidden, "")
}

// Multiline is an error whose text is made of lines that are printed on their own, such as a list of problems or a
// program's output. Its Error text is its lines joined with line feeds
type Multiline interface {
	error
	Lines() []string
}

// Lines is a Multiline error holding its lines
type Lines []string

// Error returns the lines joined with line feeds
func (l Lines) Error() string {
	return strings.Join(l, "\n")
}

// Lines returns the lines
func (l Lines) Lines() []string {
	return l
}

// Escaped is an error whose text is already escaped as Message does, so ErrorText leaves it as it is
type Escaped struct {
	Text string
	Err  error
}

// Error returns the escaped text
func (e *Escaped) Error() string {
	return e.Text
}

// Unwrap returns the error underneath
func (e *Escaped) Unwrap() error {
	return e.Err
}

// EscapeError returns an error whose text is err's escaped as Message does, wrapping err, or err itself when its
// text already is
func EscapeError(err error) error {
	var escaped *Escaped
	if errors.As(err, &escaped) && err.Error() == escaped.Text {
		return err
	}
	return &Escaped{Text: ErrorText(err), Err: err}
}

// ErrorText returns an error's text escaped as Message does, line feeds included. When the error is or wraps a
// Multiline error whose text ends it, each of that error's lines is escaped on its own, so the line feeds the
// validator put between them stay and any inside a line are escaped. Only the validator's own errors are Multiline,
// and each of their lines after the first starts with text the validator wrote, so untrusted text cannot start one
func ErrorText(err error) string {
	full := err.Error()
	var escaped *Escaped
	if errors.As(err, &escaped) && strings.HasSuffix(full, escaped.Text) {
		return Message(strings.TrimSuffix(full, escaped.Text)) + escaped.Text
	}
	var multiline Multiline
	if !errors.As(err, &multiline) || !strings.HasSuffix(full, multiline.Error()) {
		return Message(full)
	}
	lines := multiline.Lines()
	texts := make([]string, len(lines))
	for i, line := range lines {
		texts[i] = Message(line)
	}
	return Message(strings.TrimSuffix(full, multiline.Error())) + strings.Join(texts, "\n")
}

// Message escapes the characters Invisible returns true for, and backslashes, as finding messages hold them
func Message(s string) string {
	return Escape(s, Invisible, "")
}

// Invisible returns whether a character is escaped in finding messages: every Hidden character, and also U+200C, U+200D
// and the variation selectors U+FE00 to U+FE0F and U+E0100 to U+E01EF, which print as nothing on their own, so a value
// holding them would look the same as one without them
func Invisible(r rune) bool {
	return joinerOrSelector(r) || Hidden(r)
}

// Hidden returns whether a character is escaped in output: C0 and C1 controls and DEL; U+2028 and U+2029; Bidi_Control
// characters; Default_Ignorable_Code_Point characters, such as U+00AD, U+034F, U+115F, U+1160, U+17B4, U+180E, U+200B,
// U+2060 to U+2064, U+3164, U+FFA0, U+FEFF and the tag characters U+E0000 to U+E007F; private use characters;
// noncharacters and unassigned code points; and U+2800 braille blank. U+200C, U+200D and the variation selectors
// U+FE00 to U+FE0F and U+E0100 to U+E01EF are not escaped, since real text such as a file name needs them, and neither
// are letters, combining marks, emoji or spaces such as U+00A0 and U+3000. Unassigned means unassigned in the Unicode
// version of Go's unicode package.
func Hidden(r rune) bool {
	switch {
	case joinerOrSelector(r):
		return false
	case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
		return true
	case r == 0x2028 || r == 0x2029 || r == 0x2800:
		return true
	case unicode.Is(unicode.Bidi_Control, r), defaultIgnorable(r), unicode.Is(unicode.Co, r):
		return true
	}
	return !unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Z, unicode.Cc, unicode.Cf, unicode.Co, unicode.Cs)
}

// joinerOrSelector returns whether a character is U+200C, U+200D or one of the variation selectors U+FE00 to U+FE0F and
// U+E0100 to U+E01EF
func joinerOrSelector(r rune) bool {
	return r == 0x200c || r == 0x200d || (r >= 0xfe00 && r <= 0xfe0f) || (r >= 0xe0100 && r <= 0xe01ef)
}

// defaultIgnorable returns whether a character has Unicode's derived Default_Ignorable_Code_Point property:
// Other_Default_Ignorable_Code_Point, format characters and variation selectors, less white space, U+FFF9 to U+FFFB,
// U+13430 to U+1343F and prepended concatenation marks
func defaultIgnorable(r rune) bool {
	if unicode.Is(unicode.White_Space, r) || (r >= 0xfff9 && r <= 0xfffb) || (r >= 0x13430 && r <= 0x1343f) || unicode.Is(unicode.Prepended_Concatenation_Mark, r) {
		return false
	}
	return unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Variation_Selector, r)
}
