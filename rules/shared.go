package rules

import (
	"slices"
	"strconv"
	"strings"

	"github.com/dokku/nginx-config-validator/policy"
)

func init() {
	register(listenSocketOption, serverNameNotAllowed)
}

// socketOptions are the listen parameters nginx applies to the listening socket, which every server on the same
// address and port shares: the options that set lsopt.set in ngx_http_core_listen, and proxy_protocol, which
// ngx_http_add_addresses turns on for the address when any server asks for it
var socketOptions = map[string]bool{
	"bind":           true,
	"setfib":         true,
	"fastopen":       true,
	"backlog":        true,
	"rcvbuf":         true,
	"sndbuf":         true,
	"accept_filter":  true,
	"deferred":       true,
	"ipv6only":       true,
	"reuseport":      true,
	"multipath":      true,
	"so_keepalive":   true,
	"proxy_protocol": true,
}

var listenSocketOption = rule{
	meta: Meta{
		ID:            "listen-socket-option",
		Risk:          policy.RiskHigh,
		DefaultAction: policy.ActionOff,
		Summary:       "listen parameters that apply to every server on the same address and port, and ssl outside listen.tls_ports",
		Subscribes:    []string{"listen"},
	},
	statement: func(c *Context, n *Node) {
		args := n.Args()
		if !Checked(n) || len(args) == 0 || strings.HasPrefix(args[0], "unix:") {
			return
		}
		var tlsPorts []int
		if c.Policy.Listen != nil {
			tlsPorts = c.Policy.Listen.TLSPorts
		}
		for _, param := range args[1:] {
			name, _, _ := strings.Cut(param, "=")
			switch {
			case socketOptions[name]:
				c.Report(n, "listen %s may not use %s, which applies to every server listening on the same address and port", args[0], param)
			case name == "ssl" && len(tlsPorts) > 0 && !slices.Contains(tlsPorts, listenPort(args[0])):
				c.Report(n, "listen %s may not use ssl, since its port is not in listen.tls_ports and ssl applies to every server listening on the same address and port", args[0])
			}
		}
	},
}

// listenPort returns the port of a listen address as nginx reads it: a lone number is a port, and an address
// without a port listens on 80
func listenPort(address string) int {
	if port, err := strconv.Atoi(address); err == nil {
		return port
	}
	rest := address
	if strings.HasPrefix(address, "[") {
		end := strings.Index(address, "]")
		if end < 0 {
			return 0
		}
		rest = address[end+1:]
		if rest != "" && !strings.HasPrefix(rest, ":") {
			return 0
		}
	}
	index := strings.LastIndex(rest, ":")
	if index < 0 {
		return 80
	}
	port, err := strconv.Atoi(rest[index+1:])
	if err != nil {
		return 0
	}
	return port
}

var serverNameNotAllowed = rule{
	meta: Meta{
		ID:            "server-name-not-allowed",
		Risk:          policy.RiskHigh,
		DefaultAction: policy.ActionRefuse,
		Summary:       "server_name values are entries of domains.allow; without entries the rule finds nothing",
		Subscribes:    []string{"server_name"},
	},
	statement: func(c *Context, n *Node) {
		domains := c.Policy.Domains
		if !Checked(n) || domains == nil || len(domains.Allow) == 0 {
			return
		}
		for _, value := range n.Args() {
			if serverNameAllowed(value, domains) {
				continue
			}
			c.Report(n, "server_name %q is not in domains.allow, and a server that names another server's domain can take its requests", value)
		}
	},
}

// serverNameAllowed returns whether a server_name value equals an entry of domains.allow, comparing host names
// without case as nginx does, or is a regex or catch-all name the policy allows as a kind
func serverNameAllowed(value string, domains *policy.Domains) bool {
	switch {
	case strings.HasPrefix(value, "~"):
		return domains.AllowRegex || slices.Contains(domains.Allow, value)
	case value == "" || value == "_" || strings.Contains(value, "$"):
		return domains.AllowCatchAll || slices.Contains(domains.Allow, value)
	}
	for _, entry := range domains.Allow {
		if !strings.HasPrefix(entry, "~") && strings.EqualFold(entry, value) {
			return true
		}
	}
	return false
}
