// Package units parses nginx size and time values the way nginx's ngx_parse_offset and ngx_parse_time read them.
package units

import (
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/dokku/nginx-config-validator/internal/textescape"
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
		return 0, fmt.Errorf("invalid size %s", textescape.Quote(value))
	}
	if n > math.MaxInt64/multiplier {
		return 0, fmt.Errorf("size %s is too large", textescape.Quote(value))
	}
	return n * multiplier, nil
}

// ParseTime returns an nginx time such as 30, 500ms, 1h, 1h30m or "1h 30m" as a duration. A number without a suffix is
// seconds. It reads every unit nginx knows, y and M included, in the order nginx requires, and fails for a time too
// large for a time.Duration.
func ParseTime(value string) (time.Duration, error) {
	ms, err := ParseMillis(value)
	if err != nil {
		return 0, err
	}
	if ms > int64(math.MaxInt64/time.Millisecond) {
		return 0, fmt.Errorf("time %s is too large", textescape.Quote(value))
	}
	return time.Duration(ms) * time.Millisecond, nil
}

// ParseMillis returns an nginx time in milliseconds, reading every unit from y to ms, so it accepts any time that
// ParseMsec or ParseSec accepts. It is for limits that apply to both kinds of directive
func ParseMillis(value string) (int64, error) {
	return parseTime(value, false, true)
}

// ParseMsec returns a time in milliseconds the way nginx's ngx_parse_time reads it for a directive kept in
// milliseconds, such as ngx_conf_set_msec_slot: y and M are refused
func ParseMsec(value string) (int64, error) {
	return parseTime(value, false, false)
}

// ParseSec returns a time in seconds the way nginx's ngx_parse_time reads it for a directive kept in seconds, such
// as ngx_conf_set_sec_slot: ms is refused
func ParseSec(value string) (int64, error) {
	return parseTime(value, true, true)
}

// time steps of ngx_parse_time, in the order units must appear
const (
	stepStart = iota
	stepYear
	stepMonth
	stepWeek
	stepDay
	stepHour
	stepMin
	stepSec
	stepMsec
	stepLast
)

// parseTime is nginx's ngx_parse_time (src/core/ngx_parse.c) on a 64-bit build: each unit may appear once, larger
// units first, and a space ends a unitless number. isSec returns seconds and refuses ms; otherwise it returns
// milliseconds, and refuses y and M unless long is set
func parseTime(value string, isSec bool, long bool) (int64, error) {
	invalid := fmt.Errorf("invalid time %s", textescape.Quote(value))
	tooLarge := fmt.Errorf("time %s is too large", textescape.Quote(value))
	const maxInt = int64(math.MaxInt64)
	cutoff, cutlim := maxInt/10, maxInt%10
	var total, number int64
	valid := false
	step := stepMonth
	if isSec || long {
		step = stepStart
	}
	for i := 0; i < len(value); {
		ch := value[i]
		i++
		if ch >= '0' && ch <= '9' {
			if number >= cutoff && (number > cutoff || int64(ch-'0') > cutlim) {
				return 0, tooLarge
			}
			number = number*10 + int64(ch-'0')
			valid = true
			continue
		}
		var next int
		var scale int64
		switch ch {
		case 'y':
			next, scale = stepYear, 60*60*24*365
			if step > stepStart {
				return 0, invalid
			}
		case 'M':
			next, scale = stepMonth, 60*60*24*30
		case 'w':
			next, scale = stepWeek, 60*60*24*7
		case 'd':
			next, scale = stepDay, 60*60*24
		case 'h':
			next, scale = stepHour, 60*60
		case 'm':
			if i < len(value) && value[i] == 's' {
				if isSec {
					return 0, invalid
				}
				i++
				next, scale = stepMsec, 1
			} else {
				next, scale = stepMin, 60
			}
		case 's':
			next, scale = stepSec, 1
		case ' ':
			if step >= stepSec {
				return 0, invalid
			}
			next, scale = stepLast, 1
		default:
			return 0, invalid
		}
		if ch != 'y' && ch != ' ' && step >= next {
			return 0, invalid
		}
		step = next
		limit := maxInt / scale
		if step != stepMsec && !isSec {
			scale *= 1000
			limit = maxInt / scale
		}
		if number > limit {
			return 0, tooLarge
		}
		number *= scale
		if total > maxInt-number {
			return 0, tooLarge
		}
		total += number
		number = 0
		for i < len(value) && value[i] == ' ' {
			i++
		}
	}
	if !valid {
		return 0, invalid
	}
	if !isSec {
		if number > maxInt/1000 {
			return 0, tooLarge
		}
		number *= 1000
	}
	if total > maxInt-number {
		return 0, tooLarge
	}
	return total + number, nil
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
