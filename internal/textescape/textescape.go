// Package textescape escapes the characters that change or hide how text prints, for values from a config or policy
// that end up in findings and output.
package textescape

import (
	"fmt"
	"strings"
	"unicode"
)

// Escape escapes every character escaped returns true for, except those in keep: a control character below U+00A0 as
// \xNN, and any other as \u{NNNN}
func Escape(s string, escaped func(rune) bool, keep string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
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

// Message escapes the characters Invisible returns true for, as finding messages hold them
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
