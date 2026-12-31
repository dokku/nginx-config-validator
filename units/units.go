// Package units parses nginx size and time values the way nginx's ngx_parse_offset and ngx_parse_time read them.
package units

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// ParseSize returns the number of bytes in an nginx size such as 512, 16k, 64m or 1g. Suffixes are case-insensitive.
func ParseSize(value string) (int64, error) {
	if value == "" {
		return 0, fmt.Errorf("empty size")
	}

	multiplier := int64(1)
	number := value
	switch value[len(value)-1] {
	case 'k', 'K':
		multiplier = 1 << 10
		number = value[:len(value)-1]
	case 'm', 'M':
		multiplier = 1 << 20
		number = value[:len(value)-1]
	case 'g', 'G':
		multiplier = 1 << 30
		number = value[:len(value)-1]
	}

	n, err := parseDigits(number)
	if err != nil {
		return 0, fmt.Errorf("invalid size %q", value)
	}
	if n > math.MaxInt64/multiplier {
		return 0, fmt.Errorf("size %q is too large", value)
	}
	return n * multiplier, nil
}

// timeUnits are nginx's time suffixes, longest first so ms is read before m
var timeUnits = []struct {
	suffix   string
	duration time.Duration
}{
	{"ms", time.Millisecond},
	{"y", 365 * 24 * time.Hour},
	{"M", 30 * 24 * time.Hour},
	{"w", 7 * 24 * time.Hour},
	{"d", 24 * time.Hour},
	{"h", time.Hour},
	{"m", time.Minute},
	{"s", time.Second},
}

// ParseTime returns an nginx time such as 30, 500ms, 1h or "1h 30m". A number without a suffix is seconds.
func ParseTime(value string) (time.Duration, error) {
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return 0, fmt.Errorf("empty time")
	}

	var total time.Duration
	for _, field := range fields {
		unit := time.Second
		number := field
		for _, candidate := range timeUnits {
			if strings.HasSuffix(field, candidate.suffix) {
				unit = candidate.duration
				number = strings.TrimSuffix(field, candidate.suffix)
				break
			}
		}

		n, err := parseDigits(number)
		if err != nil {
			return 0, fmt.Errorf("invalid time %q", value)
		}
		if n > int64(math.MaxInt64/unit) || total > math.MaxInt64-time.Duration(n)*unit {
			return 0, fmt.Errorf("time %q is too large", value)
		}
		total += time.Duration(n) * unit
	}
	return total, nil
}

// parseDigits parses a non-empty run of ASCII digits
func parseDigits(value string) (int64, error) {
	if value == "" {
		return 0, fmt.Errorf("no digits")
	}
	for _, ch := range value {
		if ch < '0' || ch > '9' {
			return 0, fmt.Errorf("not a number")
		}
	}
	return strconv.ParseInt(value, 10, 64)
}
