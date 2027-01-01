package simulate

import (
	"errors"
	"strings"
)

// errBadRequest is returned for a request nginx answers with 400 Bad Request
var errBadRequest = errors.New("nginx answers 400 Bad Request")

// usual is nginx's table of bytes that need no special handling in a uri (ngx_http_parse.c: usual[])
var usual = [8]uint32{
	0x00000000,
	0x7fff37d6,
	0xffffffff,
	0x7fffffff,
	0xffffffff,
	0xffffffff,
	0xffffffff,
	0xffffffff,
}

// isUsual returns whether a byte is in nginx's usual table
func isUsual(ch byte) bool {
	return usual[ch>>5]&(1<<(ch&0x1f)) != 0
}

// uri parser states, as in ngx_http_parse_complex_uri
const (
	swUsual = iota
	swSlash
	swDot
	swDotDot
	swQuoted
	swQuotedSecond
)

// checkRequestTarget refuses what nginx's request line parser refuses in a uri (ngx_http_parse_request_line), or
// what cannot be sent in a request line at all
func checkRequestTarget(raw string) error {
	if !strings.HasPrefix(raw, "/") {
		return errors.New("the uri must start with /")
	}
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if ch == ' ' {
			return errors.New("the uri cannot hold a space, which ends it in the request line")
		}
		if ch < 0x20 || ch == 0x7f {
			return errBadRequest
		}
	}
	return nil
}

// parseComplexURI normalizes a request target as ngx_http_parse_complex_uri does: it decodes percent escapes,
// resolves . and .. segments, merges slashes unless mergeSlashes is false, and splits off the arguments. A uri that
// climbs above / or holds a bad escape returns errBadRequest.
func parseComplexURI(raw string, mergeSlashes bool) (uri string, args string, err error) {
	if err := checkRequestTarget(raw); err != nil {
		return "", "", err
	}

	in := raw + " "
	uriEnd := len(raw)
	u := make([]byte, 0, len(raw))
	state, quotedState := swUsual, swUsual
	var decoded byte

	p := 0
	ch := in[p]
	p++

	argsStart := -1

	climb := func() bool {
		i := len(u) - 4
		for {
			if i < 0 {
				return false
			}
			if u[i] == '/' {
				u = u[:i+1]
				return true
			}
			i--
		}
	}

loop:
	for p <= uriEnd {
		switch state {
		case swUsual:
			if isUsual(ch) {
				u = append(u, ch)
				ch = in[p]
				p++
				continue
			}
			switch ch {
			case '/':
				state = swSlash
				u = append(u, ch)
			case '%':
				quotedState = state
				state = swQuoted
			case '?':
				argsStart = p
				break loop
			case '#':
				return string(u), "", nil
			default:
				u = append(u, ch)
			}
			ch = in[p]
			p++

		case swSlash:
			if isUsual(ch) {
				state = swUsual
				u = append(u, ch)
				ch = in[p]
				p++
				continue
			}
			switch ch {
			case '/':
				if !mergeSlashes {
					u = append(u, ch)
				}
			case '.':
				state = swDot
				u = append(u, ch)
			case '%':
				quotedState = state
				state = swQuoted
			case '?':
				argsStart = p
				break loop
			case '#':
				return string(u), "", nil
			default:
				state = swUsual
				u = append(u, ch)
			}
			ch = in[p]
			p++

		case swDot:
			if isUsual(ch) {
				state = swUsual
				u = append(u, ch)
				ch = in[p]
				p++
				continue
			}
			switch ch {
			case '/':
				state = swSlash
				u = u[:len(u)-1]
			case '.':
				state = swDotDot
				u = append(u, ch)
			case '%':
				quotedState = state
				state = swQuoted
			case '?':
				u = u[:len(u)-1]
				argsStart = p
				break loop
			case '#':
				u = u[:len(u)-1]
				return string(u), "", nil
			default:
				state = swUsual
				u = append(u, ch)
			}
			ch = in[p]
			p++

		case swDotDot:
			if isUsual(ch) {
				state = swUsual
				u = append(u, ch)
				ch = in[p]
				p++
				continue
			}
			switch ch {
			case '/', '?', '#':
				if !climb() {
					return "", "", errBadRequest
				}
				if ch == '?' {
					argsStart = p
					break loop
				}
				if ch == '#' {
					return string(u), "", nil
				}
				state = swSlash
			case '%':
				quotedState = state
				state = swQuoted
			default:
				state = swUsual
				u = append(u, ch)
			}
			ch = in[p]
			p++

		case swQuoted:
			if ch >= '0' && ch <= '9' {
				decoded = ch - '0'
				state = swQuotedSecond
				ch = in[p]
				p++
				continue
			}
			c := ch | 0x20
			if c >= 'a' && c <= 'f' {
				decoded = c - 'a' + 10
				state = swQuotedSecond
				ch = in[p]
				p++
				continue
			}
			return "", "", errBadRequest

		case swQuotedSecond:
			if ch >= '0' && ch <= '9' {
				ch = (decoded << 4) + (ch - '0')
				if ch == '%' || ch == '#' {
					state = swUsual
					u = append(u, ch)
					ch = in[p]
					p++
					continue
				} else if ch == 0 {
					return "", "", errBadRequest
				}
				state = quotedState
				continue
			}
			c := ch | 0x20
			if c >= 'a' && c <= 'f' {
				ch = (decoded << 4) + (c - 'a') + 10
				if ch == '?' {
					state = swUsual
					u = append(u, ch)
					ch = in[p]
					p++
					continue
				}
				state = quotedState
				continue
			}
			return "", "", errBadRequest
		}
	}

	if argsStart >= 0 {
		args = raw[argsStart:]
		if i := strings.IndexByte(args, '#'); i >= 0 {
			args = args[:i]
		}
		return string(u), args, nil
	}

	switch state {
	case swQuoted, swQuotedSecond:
		return "", "", errBadRequest
	case swDot:
		u = u[:len(u)-1]
	case swDotDot:
		if !climb() {
			return "", "", errBadRequest
		}
	}
	return string(u), "", nil
}
