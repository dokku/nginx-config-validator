package textescape

import "testing"

func TestMessageEscapesInvisibleCharacters(t *testing.T) {
	for in, want := range map[string]string{
		"a\u200db":                "a\\u{200D}b",
		"a\u200cb":                "a\\u{200C}b",
		"a\ufe0fb":                "a\\u{FE0F}b",
		"a\ufe00b":                "a\\u{FE00}b",
		"a\U000E0100b":            "a\\u{E0100}b",
		"a\u180bb":                "a\\u{180B}b",
		"a\u200eb\u202e":          "a\\u{200E}b\\u{202E}",
		"a\u200bb\u2060":          "a\\u{200B}b\\u{2060}",
		"a\nb\x1b":                "a\\x0ab\\x1b",
		"café Ωμέγα 日本語 a\u00a0b": "café Ωμέγα 日本語 a\u00a0b",
		`a\u{202E}b`:              `a\\u{202E}b`,
		`a\\b`:                    `a\\\\b`,
	} {
		if got := Message(in); got != want {
			t.Errorf("Message(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHiddenKeepsJoinersAndSelectors(t *testing.T) {
	for _, r := range []rune{0x200c, 0x200d, 0xfe00, 0xfe0f, 0xe0100, 0xe01ef} {
		if Hidden(r) {
			t.Errorf("Hidden(U+%04X) = true, want false", r)
		}
		if !Invisible(r) {
			t.Errorf("Invisible(U+%04X) = false, want true", r)
		}
	}
	for _, r := range []rune{0x00, 0x7f, 0x85, 0x200b, 0x200e, 0x2028, 0x202e, 0x2800, 0xe000, 0xfeff} {
		if !Hidden(r) || !Invisible(r) {
			t.Errorf("U+%04X should be escaped by both Hidden and Invisible", r)
		}
	}
	for _, r := range []rune{'a', 'é', 'Ω', '日', 0x00a0, 0x3000, 0x0301, 0x1f600} {
		if Hidden(r) || Invisible(r) {
			t.Errorf("U+%04X should be escaped by neither Hidden nor Invisible", r)
		}
	}
}

func TestTextEscapesBackslashesOnce(t *testing.T) {
	in := "x\\u{202E}\u202e\n"
	text := Text(in)
	if want := `x\\u{202E}\u{202E}\x0a`; text != want {
		t.Errorf("Text(%q) = %q, want %q", in, text, want)
	}
	if again := Again(text, Hidden, ""); again != text {
		t.Errorf("Again changed escaped text %q to %q", text, again)
	}
	if kept := Escape(`a\b`, Hidden, `\`); kept != `a\b` {
		t.Errorf("a backslash in keep should be left alone, got %q", kept)
	}
}

func TestQuoteDoublesQuotes(t *testing.T) {
	for in, want := range map[string]string{
		`x" is fine; y`: `"x"" is fine; y"`,
		`a\b`:           `"a\b"`,
		``:              `""`,
	} {
		if got := Quote(in); got != want {
			t.Errorf("Quote(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEscapedErrorsAreNotEscapedAgain(t *testing.T) {
	err := EscapeError(Lines{"a\u202e\\u{202E}\u200d"})
	if got, want := err.Error(), `a\u{202E}\\u{202E}\u{200D}`; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := ErrorText(err); got != err.Error() {
		t.Errorf("an escaped error was escaped again: %q", got)
	}
	if got := EscapeError(err); got != err {
		t.Errorf("an escaped error was wrapped again: %q", got)
	}
}
