package rules

import (
	"net/netip"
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
		Summary:       "listen parameters and addresses that reach the servers of other configs on the same address and port",
		Subscribes:    []string{"listen", "ssl"},
		Options:       []Option{{Name: "default_server", Kind: "enum", Values: []string{"deny", "allow"}, Default: "deny", Summary: "allow lets listen use default_server"}},
	},
	statement: func(c *Context, n *Node) {
		args := n.Args()
		if !Checked(n) || len(args) == 0 {
			return
		}
		if n.Name() == "ssl" {
			if strings.EqualFold(args[0], "on") {
				c.Report(n, "ssl on is not allowed, since it turns TLS on for every server on its addresses when its server is their default; use listen ... ssl")
			}
			return
		}
		if strings.HasPrefix(strings.ToLower(args[0]), "unix:") {
			if !c.Policy.Allow.UnixSockets {
				c.Report(n, "listen %s may not use a unix socket", args[0])
			}
			return
		}
		checkListenAddress(c, n, args[0])
		restrict := c.Policy.Listen
		port := listenPort(args[0])
		for _, param := range args[1:] {
			name, _, _ := strings.Cut(param, "=")
			switch {
			case socketOptions[name]:
				c.Report(n, "listen %s may not use %s, which applies to every server listening on the same address and port", args[0], param)
			case (name == "default_server" || name == "default") && c.Option("default_server") != "allow":
				c.Report(n, "listen %s may not use %s, which takes the requests for every host no other server on the address and port names", args[0], param)
			case name == "ssl" && restrict != nil && !slices.Contains(restrict.TLSPorts, port):
				c.Report(n, "listen %s may not use ssl, since its port is not in listen.tls_ports and ssl applies to every server listening on the same address and port", args[0])
			case name == "http2" && restrict != nil && !slices.Contains(restrict.TLSPorts, port) && !slices.Contains(restrict.H2CPorts, port):
				c.Report(n, "listen %s may not use http2, since its port is not in listen.tls_ports or listen.h2c_ports and before nginx 1.25.1 http2 makes a plain port accept only HTTP/2 for every server listening on it", args[0])
			}
		}
	},
}

// checkListenAddress checks the address and port of a listen. Under a listen section, the port must be in
// listen.ports when it is set, and an explicit address must be in listen.addresses: a server listening on one address
// is the only server nginx looks at for connections to it, so it would take the requests for every other config's
// hosts there. Without a listen section only host names are refused.
func checkListenAddress(c *Context, n *Node, address string) {
	restrict := c.Policy.Listen
	host, explicit := listenHost(address)
	if !explicit {
		if restrict != nil && len(restrict.Ports) > 0 && !slices.Contains(restrict.Ports, listenPort(address)) {
			c.Report(n, "listen %s may not use a port outside listen.ports", address)
		}
		return
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		c.Report(n, "listen %s may not use a host name, which nginx resolves when it loads the config", address)
		return
	}
	if restrict == nil {
		return
	}
	allowed := false
	for _, entry := range restrict.Addresses {
		if want, err := netip.ParseAddr(entry); err == nil && want == ip {
			allowed = true
		}
	}
	if !allowed {
		c.Report(n, "listen %s may not use the address %s, which is not in listen.addresses: a server on one address takes every request to it from the servers on the wildcard address", address, host)
	}
	if len(restrict.Ports) > 0 && !slices.Contains(restrict.Ports, listenPort(address)) {
		c.Report(n, "listen %s may not use a port outside listen.ports", address)
	}
}

// listenHost returns the address part of a listen address without brackets, and false when the listen has no
// explicit address: a lone port, *:port, or a wildcard address such as [::] or 0.0.0.0
func listenHost(address string) (string, bool) {
	if _, err := strconv.Atoi(address); err == nil {
		return "", false
	}
	host := address
	if strings.HasPrefix(address, "[") {
		end := strings.Index(address, "]")
		if end < 0 {
			return address, true
		}
		host = address[1:end]
	} else if index := strings.LastIndex(address, ":"); index >= 0 {
		host = address[:index]
	}
	if host == "*" {
		return "", false
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.IsUnspecified() {
		return "", false
	}
	return host, true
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
		Summary:       "server_name values are entries of domains.allow; without a domains section the rule finds nothing",
		Subscribes:    []string{"server_name"},
	},
	statement: func(c *Context, n *Node) {
		domains := c.Policy.Domains
		if !Checked(n) || domains == nil {
			return
		}
		for _, value := range n.Args() {
			if serverNameAllowed(value, domains) {
				continue
			}
			c.Report(n, "server_name %s is not in domains.allow, and a server that names another server's domain can take its requests", quoted(value))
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
