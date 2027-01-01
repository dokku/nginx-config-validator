package simulate

import "strings"

// host parser states, as in ngx_http_validate_host
const (
	swHostStart = iota
	swHost
	swHostIPLiteral
	swHostEnd
	swPort
)

// validateHost checks and normalizes a Host header as ngx_http_validate_host does: it drops the port and one trailing
// dot and lowercases the name. ok is false for a host nginx answers with 400 Bad Request.
func validateHost(host string) (string, bool) {
	dotPos := len(host)
	hostLen := len(host)
	port := 0
	state := swHostStart

	isSubDelim := func(ch byte) bool {
		return strings.IndexByte("!$&'()*+,;=", ch) >= 0
	}

	for i := 0; i < len(host); i++ {
		ch := host[i]
		switch state {
		case swHostStart, swHost:
			if state == swHostStart {
				if ch == '[' {
					state = swHostIPLiteral
					continue
				}
				state = swHost
			}
			switch {
			case ch >= 'A' && ch <= 'Z', ch >= 'a' && ch <= 'z', ch >= '0' && ch <= '9':
			case ch == ':':
				hostLen = i
				state = swPort
			case ch == '-':
			case ch == '.':
				if dotPos == i-1 {
					return "", false
				}
				dotPos = i
			case ch == '_', ch == '~':
			case isSubDelim(ch):
			case ch == '%':
			default:
				return "", false
			}

		case swHostIPLiteral:
			switch {
			case ch >= 'A' && ch <= 'Z', ch >= 'a' && ch <= 'z', ch >= '0' && ch <= '9':
			case ch == ':':
			case ch == ']':
				hostLen = i + 1
				state = swHostEnd
			case ch == '-':
			case ch == '.':
				if dotPos == i-1 {
					return "", false
				}
				dotPos = i
			case ch == '_', ch == '~':
			case isSubDelim(ch):
			default:
				return "", false
			}

		case swHostEnd:
			if ch == ':' {
				state = swPort
				continue
			}
			return "", false

		case swPort:
			if ch >= '0' && ch <= '9' {
				if port >= 6553 && (port > 6553 || ch-'0' > 5) {
					return "", false
				}
				port = port*10 + int(ch-'0')
				continue
			}
			return "", false
		}
	}

	if state == swHostIPLiteral {
		return "", false
	}
	if dotPos == hostLen-1 {
		hostLen--
	}
	if hostLen == 0 {
		return "", false
	}
	return strings.ToLower(host[:hostLen]), true
}
