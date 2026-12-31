package units

import (
	"testing"
	"time"
)

func TestParseSize(t *testing.T) {
	cases := map[string]int64{"512": 512, "16k": 16 << 10, "16K": 16 << 10, "64m": 64 << 20, "1g": 1 << 30, "0": 0}
	for in, want := range cases {
		got, err := ParseSize(in)
		if err != nil || got != want {
			t.Errorf("ParseSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}

	for _, in := range []string{"", "k", "1.5m", "-1", "1t", "1 m", "99999999999999999999g"} {
		if _, err := ParseSize(in); err == nil {
			t.Errorf("expected ParseSize(%q) to fail", in)
		}
	}
}

func TestParseTime(t *testing.T) {
	cases := map[string]time.Duration{
		"30":     30 * time.Second,
		"500ms":  500 * time.Millisecond,
		"5m":     5 * time.Minute,
		"1h 30m": 90 * time.Minute,
		"2d":     48 * time.Hour,
		"1w":     7 * 24 * time.Hour,
		"1M":     30 * 24 * time.Hour,
		"1y":     365 * 24 * time.Hour,
	}
	for in, want := range cases {
		got, err := ParseTime(in)
		if err != nil || got != want {
			t.Errorf("ParseTime(%q) = %v, %v; want %v", in, got, err, want)
		}
	}

	for _, in := range []string{"", "s", "1.5s", "-1s", "1x", "99999999999y"} {
		if _, err := ParseTime(in); err == nil {
			t.Errorf("expected ParseTime(%q) to fail", in)
		}
	}
}
