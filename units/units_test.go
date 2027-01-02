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
		"30":      30 * time.Second,
		"500ms":   500 * time.Millisecond,
		"5m":      5 * time.Minute,
		"1h 30m":  90 * time.Minute,
		"2d":      48 * time.Hour,
		"1w":      7 * 24 * time.Hour,
		"1M":      30 * 24 * time.Hour,
		"1y":      365 * 24 * time.Hour,
		"1h30m":   90 * time.Minute,
		"30m30s":  30*time.Minute + 30*time.Second,
		"90s30ms": 90*time.Second + 30*time.Millisecond,
		"1d 2h":   26 * time.Hour,
	}
	for in, want := range cases {
		got, err := ParseTime(in)
		if err != nil || got != want {
			t.Errorf("ParseTime(%q) = %v, %v; want %v", in, got, err, want)
		}
	}

	for _, in := range []string{"", "s", "1.5s", "-1s", "1x", "99999999999y", "30s1m", "1h1h", "5ms1s", "20000w", "5s 1s"} {
		if _, err := ParseTime(in); err == nil {
			t.Errorf("expected ParseTime(%q) to fail", in)
		}
	}
}

func TestParseNginxTimeModes(t *testing.T) {
	for _, tc := range []struct {
		parse func(string) (int64, error)
		in    string
		want  int64
		ok    bool
	}{
		{ParseMsec, "1h30m", 5400000, true},
		{ParseMsec, "90s30ms", 90030, true},
		{ParseMsec, "60", 60000, true},
		{ParseMsec, "20000w", 20000 * 7 * 24 * 3600 * 1000, true},
		{ParseMsec, "1y", 0, false},
		{ParseMsec, "1M", 0, false},
		{ParseMsec, "30s 5", 35000, true},
		{ParseSec, "1y", 365 * 24 * 3600, true},
		{ParseSec, "1M1w", (30 + 7) * 24 * 3600, true},
		{ParseSec, "500ms", 0, false},
		{ParseSec, "99999999999999999999", 0, false},
		{ParseMillis, "1y", 365 * 24 * 3600 * 1000, true},
		{ParseMillis, "1h 30m 500ms", 5400500, true},
		{ParseMillis, "9223372036854776s", 0, false},
	} {
		got, err := tc.parse(tc.in)
		if tc.ok && (err != nil || got != tc.want) {
			t.Errorf("%q = %d, %v; want %d", tc.in, got, err, tc.want)
		}
		if !tc.ok && err == nil {
			t.Errorf("%q = %d; want an error", tc.in, got)
		}
	}
}
