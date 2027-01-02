package rules

import (
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/dokku/nginx-config-validator/analysis"
	"github.com/dokku/nginx-config-validator/policy"
)

func init() {
	register(upstreamDestination, resolverNotAllowed)
}

// destinationDirectives are the directives whose argument names a host nginx connects to. The *_pass directives may
// also name an upstream block; ssl_ocsp_responder, ssl_stapling_responder, auth_http, js_fetch_proxy and upstream
// server entries always name an address or a host name.
var destinationDirectives = append(append([]string{}, passDirectives...), "server", "ssl_ocsp_responder",
	"ssl_stapling_responder", "auth_http", "js_fetch_proxy")

// internalRange is a range of addresses upstream-destination refuses unless upstreams.allow holds the address
type internalRange struct {
	prefix netip.Prefix
	what   string
}

// internalRanges are the ranges upstream-destination refuses by default: this network, loopback, private, shared
// (carrier-grade NAT) and link-local addresses, which name this machine or its internal networks
var internalRanges = []internalRange{
	{netip.MustParsePrefix("0.0.0.0/8"), "an address in 0.0.0.0/8, which Linux connects to this machine"},
	{netip.MustParsePrefix("127.0.0.0/8"), "a loopback address"},
	{netip.MustParsePrefix("10.0.0.0/8"), "a private address"},
	{netip.MustParsePrefix("172.16.0.0/12"), "a private address"},
	{netip.MustParsePrefix("192.168.0.0/16"), "a private address"},
	{netip.MustParsePrefix("100.64.0.0/10"), "a shared (carrier-grade NAT) address"},
	{netip.MustParsePrefix("169.254.0.0/16"), "a link-local address, the range of cloud metadata services"},
	{netip.MustParsePrefix("::/128"), "the unspecified address, which Linux connects to this machine"},
	{netip.MustParsePrefix("::1/128"), "a loopback address"},
	{netip.MustParsePrefix("fc00::/7"), "a unique local address"},
	{netip.MustParsePrefix("fe80::/10"), "a link-local address"},
}

var upstreamDestination = rule{
	meta: Meta{
		ID:            "upstream-destination",
		Risk:          policy.RiskHigh,
		DefaultAction: policy.ActionRefuse,
		Summary:       "Hosts nginx connects to that are internal addresses outside upstreams.allow, or host names the policy does not allow; without an upstreams section the rule finds nothing",
		CWE:           "CWE-918",
		Subscribes:    slices.Concat(destinationDirectives, []string{"upstream", "ssl_stapling", "ssl_ocsp", "ssl_stapling_file"}),
	},
	statement: func(c *Context, n *Node) {
		if c.Policy.Upstreams == nil || !Checked(n) {
			return
		}
		name, args := n.Name(), n.Args()
		switch {
		case name == "upstream":
			if len(args) > 0 && !isASCII(args[0]) {
				c.Report(n, "upstream %s holds characters outside ASCII, which nginx compares byte by byte without folding their case; use an ASCII name or %s", quoteValue(args[0]), allowIt("upstream-destination"))
			}
		case name == "server":
			if Parent(c, n) != "upstream" || len(args) == 0 {
				return
			}
			checkDestination(c, n, args[0], false)
		case name == "ssl_stapling" || name == "ssl_ocsp":
			checkResponderSet(c, n)
		case name == "ssl_stapling_file":
			if len(args) == 0 || args[0] == "" {
				c.Report(n, "ssl_stapling_file is empty, so nginx does not use it and fetches OCSP responses from the url in the certificate, which can name any host; name a file, or %s", allowIt("upstream-destination"))
			}
		case name == "tunnel_pass" && len(args) == 0:
			c.Report(n, "tunnel_pass without a target connects to the $host:$request_port of each request, so the client chooses where nginx connects; %s", allowIt("upstream-destination"))
		case strings.HasSuffix(name, "_pass"):
			for _, arg := range passTargets(c, n) {
				checkDestination(c, n, arg.Value, true)
			}
		default:
			switch {
			case len(args) > 0:
				checkDestination(c, n, args[0], false)
			case strings.HasSuffix(name, "_responder"):
				checkDestination(c, n, "", false)
			}
		}
	},
}

// responders are the responder directive of each directive that fetches OCSP responses
var responders = map[string]string{"ssl_stapling": "ssl_stapling_responder", "ssl_ocsp": "ssl_ocsp_responder"}

// checkResponderSet reports ssl_stapling on, or ssl_ocsp on or leaf, without a non-empty responder directive in
// effect. nginx then fetches OCSP responses from the url in the certificate's Authority Information Access extension,
// which whoever supplies the certificate chooses, so it can name any host. A non-empty ssl_stapling_file in effect is enough
// for ssl_stapling, since nginx then never fetches. An empty responder or ssl_stapling_file in effect is reported where
// it is written, so it is not reported again here. In a fragment the setting must be in the fragment, since the check
// cannot see its parent blocks.
func checkResponderSet(c *Context, n *Node) {
	args := n.Args()
	if len(args) == 0 || strings.EqualFold(args[0], "off") {
		return
	}
	responder := responders[n.Name()]
	if _, ok := settingFor(c, n, responder); ok {
		return
	}
	if n.Name() == "ssl_stapling" {
		if _, ok := settingFor(c, n, "ssl_stapling_file"); ok {
			return
		}
	}
	c.Report(n, "%s %s without %s makes nginx fetch OCSP responses from the url in the certificate, which can name any host; set %s to a url the policy allows, or %s", n.Name(), args[0], responder, responder, allowIt("upstream-destination"))
}

// ocspSettings are the directives checkResponderSet looks up
var ocspSettings = []string{"ssl_stapling_responder", "ssl_ocsp_responder", "ssl_stapling_file"}

// settingFor returns the first argument of the nearest setting of a directive for a node, directly in its block, in
// an enclosing block or at the top level, as nginx merges a child's setting over its parent's even when empty. The
// settings in effect at each block are worked out once per check, from its own and those of the block enclosing it.
func settingFor(c *Context, n *Node, directive string) (string, bool) {
	value, ok := effectiveSettings(c, n.enclosingBlock())[directive]
	return value, ok
}

// effectiveSettings returns the OCSP settings in effect at a block, nil standing for the top level: its own, over
// those in effect at the block enclosing it
func effectiveSettings(c *Context, block *Node) map[string]string {
	known, ok := c.Data["upstream-destination.responders"].(map[*Node]map[string]string)
	if !ok {
		known = map[*Node]map[string]string{}
		c.Data["upstream-destination.responders"] = known
	}
	chain := []*Node{}
	var inherited map[string]string
	for b := block; ; b = b.enclosingBlock() {
		if settings, ok := known[b]; ok {
			inherited = settings
			break
		}
		chain = append(chain, b)
		if b == nil {
			break
		}
	}
	for i := len(chain) - 1; i >= 0; i-- {
		b := chain[i]
		children := c.Config.Nodes
		if b != nil {
			children = b.Children
		}
		settings := inherited
		copied := false
		for _, child := range DirectChildren(children) {
			countVisit("upstream-destination.responders")
			if Checked(child) && slices.Contains(ocspSettings, child.Name()) {
				if !copied {
					settings = maps.Clone(inherited)
					if settings == nil {
						settings = map[string]string{}
					}
					copied = true
				}
				value := ""
				if len(child.Args()) > 0 {
					value = child.Args()[0]
				}
				settings[child.Name()] = value
			}
		}
		known[b] = settings
		inherited = settings
	}
	return inherited
}

// checkDestination checks one target. upstreamName is set for *_pass targets, which name an upstream block when
// their host, with no port, is the name of one, even a name that looks like an address (ngx_http_upstream_add).
func checkDestination(c *Context, n *Node, value string, upstreamName bool) {
	target := parseDestination(value, n.Name() == "js_fetch_proxy")
	switch {
	case target.unix:
		return
	case target.variable != "" && target.inPort && (target.noScheme || schemelessTargets[n.Name()]):
		c.Report(n, "%s %s has the $%s variable in its port after the host %s, and without a literal scheme:// nginx parses the whole filled-in value at run time, so the port, and where nginx connects, is only known then; write the port out, or %s", n.Name(), quoteValue(value), target.variable, quoteValue(target.host), allowIt("upstream-destination"))
		return
	case target.variable != "" && target.inScheme:
		c.Report(n, "%s %s takes its scheme from the $%s variable, whose value can also supply the host, so where nginx connects is only known at run time; write the scheme out, or %s", n.Name(), quoteValue(value), target.variable, allowIt("upstream-destination"))
		return
	case target.variable != "" && target.noScheme:
		c.Report(n, "%s %s has the $%s variable before its first / or ?, and without a literal scheme:// its value can supply the scheme or the host, so where nginx connects is only known at run time; write the address out, or %s", n.Name(), quoteValue(value), target.variable, allowIt("upstream-destination"))
		return
	case target.variable != "" && target.host != "":
		c.Report(n, "%s %s has the $%s variable directly after the host %s, so its value can continue the host and where nginx connects is only known at run time; put a literal / after the host, or %s", n.Name(), quoteValue(value), target.variable, quoteValue(target.host), allowIt("upstream-destination"))
		return
	case target.variable != "":
		c.Report(n, "%s %s takes its host from the $%s variable, so where nginx connects is only known at run time; %s", n.Name(), quoteValue(value), target.variable, allowIt("upstream-destination"))
		return
	case target.host == "" && strings.HasSuffix(n.Name(), "_responder"):
		c.Report(n, "%s is empty, so nginx fetches OCSP responses from the url in the certificate, which can name any host; set it to a url the policy allows, or %s", n.Name(), allowIt("upstream-destination"))
		return
	case target.host == "":
		return
	case !isASCII(target.host):
		c.Report(n, "%s %s names the host %s, which holds characters outside ASCII; use its ASCII form or %s", n.Name(), quoteValue(value), quoteValue(target.host), allowIt("upstream-destination"))
		return
	}
	if upstreamName && !target.port && !target.bracketed && definedUpstream(c, n, target.host) {
		return
	}
	if target.bracketed {
		addr, err := netip.ParseAddr(target.host)
		if err != nil || addr.Zone() != "" {
			c.Report(n, "%s %s does not hold an IPv6 address nginx accepts between [ and ]; %s", n.Name(), quoteValue(value), allowIt("upstream-destination"))
			return
		}
		checkAddress(c, n, value, addr.Unmap(), target.host)
		return
	}
	if addr, ok := nginxIPv4(target.host); ok {
		checkAddress(c, n, value, addr, target.host)
		return
	}
	checkHostname(c, n, value, target.host)
}

// checkAddress reports an address in an internal range that upstreams.allow does not hold
func checkAddress(c *Context, n *Node, value string, addr netip.Addr, written string) {
	if inPrefixes(addr, c.Policy.Upstreams.Allow) {
		return
	}
	for _, r := range internalRanges {
		if !r.prefix.Contains(addr) {
			continue
		}
		read := ""
		if written != addr.String() {
			read = " (nginx reads " + quoteValue(written) + " as " + addr.String() + ")"
		}
		c.Report(n, "%s %s connects to %s%s, %s; add a CIDR holding it to upstreams.allow to allow it", n.Name(), quoteValue(value), addr, read, r.what)
		return
	}
}

// checkHostname reports a host name that is always local, or that upstreams.hostnames and upstreams.hostname_list do
// not allow. Names are compared folding only ASCII letters, as nginx and DNS do.
func checkHostname(c *Context, n *Node, value string, host string) {
	name := strings.TrimSuffix(asciiLower(host), ".")
	if name == "localhost" || strings.HasSuffix(name, ".localhost") {
		c.Report(n, "%s %s connects to %s, which names this machine; use an address upstreams.allow holds, or %s", n.Name(), quoteValue(value), host, allowIt("upstream-destination"))
		return
	}
	upstreams := c.Policy.Upstreams
	switch upstreams.Hostnames {
	case "allow":
		return
	case "deny":
		c.Report(n, "%s %s connects to the host name %s, and upstreams.hostnames is deny; set upstreams.hostnames to list and add the name to upstreams.hostname_list to allow it", n.Name(), quoteValue(value), host)
		return
	}
	for _, entry := range upstreams.HostnameList {
		if strings.TrimSuffix(asciiLower(entry), ".") == name {
			return
		}
	}
	c.Report(n, "%s %s connects to the host name %s, which is not in upstreams.hostname_list; add it there to allow it", n.Name(), quoteValue(value), host)
}

// isASCII returns whether text holds only ASCII bytes
func isASCII(text string) bool {
	for i := 0; i < len(text); i++ {
		if text[i] >= 0x80 {
			return false
		}
	}
	return true
}

// inPrefixes returns whether any of the entries, each a CIDR or a single address, holds an address, comparing IPv4
// addresses in their IPv4-mapped IPv6 form too
func inPrefixes(addr netip.Addr, prefixes []string) bool {
	for _, entry := range prefixes {
		prefix, err := netip.ParsePrefix(entry)
		if err != nil {
			if single, err := netip.ParseAddr(entry); err == nil {
				prefix = netip.PrefixFrom(single, single.BitLen())
			} else {
				continue
			}
		}
		if prefix.Contains(addr) || (addr.Is4() && prefix.Contains(netip.AddrFrom16(addr.As16()))) {
			return true
		}
	}
	return false
}

// destination is the host part of a target
type destination struct {
	// host is the host as written, without the brackets of an IPv6 address
	host string

	// bracketed is set for a host written between [ and ]
	bracketed bool

	// port is set when a port follows the host
	port bool

	// variable names the variable that decides the host or the scheme, when one does
	variable string

	// inScheme is set when the variable comes where a scheme would be
	inScheme bool

	// noScheme is set when the variable comes before the first / or ? of a value without a literal scheme://
	noScheme bool

	// inPort is set with noScheme when the variable follows a literal host and :, in the place of the port
	inPort bool

	// unix is set for a unix: target, which unix-socket-upstream checks
	unix bool
}

// schemeToken matches a url scheme
var schemeToken = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*$`)

// schemePrefix matches a value that starts with a scheme name and :
var schemePrefix = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)

// parseDestination returns the host part of a target, following one rule. The host is only the literal text after a
// leading literal scheme:// (a scheme name with no variable), or from the start of the value when there is none, up
// to the first literal /, ? or :, or between a literal [ and ]. A variable before the end of the host, or directly
// after it, decides the host, since its value can continue the host or, through a : or // of its own, replace it:
// after rewrite ^ 4.169.254 break, http://169.25$uri connects to 169.254.169.254, and a map can give $args a value
// that http://169.25$is_args$args glues onto the host. A variable that follows the host is reported with the host
// read so far. Without a literal scheme://, a variable before the first literal / or ? decides the host, since nginx
// strips a scheme after filling in variables, and a value that starts with a scheme name and : decides it through any
// variable, as in http:$t or http:/$t. userinfo drops a user:password@ before the host, which js_fetch_proxy accepts;
// a variable before the @ decides the host too.
func parseDestination(value string, userinfo bool) destination {
	rest, scheme := value, false
	if i := strings.Index(value, "://"); i >= 0 && schemeToken.MatchString(value[:i]) {
		rest, scheme = value[i+3:], true
	}
	if len(rest) >= 5 && strings.EqualFold(rest[:5], "unix:") {
		return destination{unix: true}
	}
	if !scheme {
		if name := firstVariable(value); name != "" && schemePrefix.MatchString(value) {
			target := destination{variable: name, inScheme: true}
			target.host, target.bracketed, target.inPort = portForm(value)
			return target
		}
		if name := variableBefore(value, "/?"); name != "" {
			target := destination{variable: name, inScheme: strings.Contains(value, "://"), noScheme: !strings.Contains(value, "://") && !strings.HasPrefix(value, "$")}
			if target.noScheme {
				target.host, target.bracketed, target.inPort = portForm(value)
			}
			return target
		}
	}
	if userinfo {
		authority := rest
		if end := strings.IndexAny(rest, "/?"); end >= 0 {
			authority = rest[:end]
		}
		if at := strings.LastIndexByte(authority, '@'); at >= 0 {
			if name := firstVariable(rest[:at]); name != "" {
				return destination{variable: name}
			}
			rest = rest[at+1:]
		}
	}
	parts := analysis.Parse(rest)
	if strings.HasPrefix(rest, "[") {
		text := parts[0].Text
		end := strings.IndexByte(text, ']')
		switch {
		case end < 0 && len(parts) > 1:
			return destination{variable: parts[1].Var}
		case end < 0:
			return destination{host: text[1:], bracketed: true}
		case end == len(text)-1 && len(parts) > 1:
			return destination{host: text[1:end], bracketed: true, variable: parts[1].Var}
		}
		return destination{host: text[1:end], bracketed: true, port: strings.HasPrefix(text[end+1:], ":")}
	}
	host := ""
	for _, part := range parts {
		if part.IsVar() {
			return destination{host: host, variable: part.Var}
		}
		if end := strings.IndexAny(part.Text, ":/?"); end >= 0 {
			return destination{host: host + part.Text[:end], port: part.Text[end] == ':'}
		}
		host += part.Text
	}
	return destination{host: host}
}

// portForm returns the host of a value written as a literal host, a : and then a variable, where the port goes, as in
// backend:$port or [::1]:$port
func portForm(value string) (host string, bracketed bool, ok bool) {
	parts := analysis.Parse(value)
	if len(parts) < 2 || parts[0].IsVar() || !parts[1].IsVar() {
		return "", false, false
	}
	host, ok = strings.CutSuffix(parts[0].Text, ":")
	switch {
	case ok && strings.HasPrefix(host, "[") && strings.IndexByte(host, ']') == len(host)-1:
		return host[1 : len(host)-1], true, true
	case ok && host != "" && !strings.ContainsAny(host, ":[]/?"):
		return host, false, true
	}
	return "", false, false
}

// schemelessTargets are the directives whose target is a host and port with no scheme, so in backend:$port the
// variable is in the port rather than after a scheme
var schemelessTargets = map[string]bool{"fastcgi_pass": true, "scgi_pass": true, "memcached_pass": true, "memc_pass": true, "redis_pass": true, "redis2_pass": true, "tunnel_pass": true, "server": true}

// variableBefore returns the first variable in a value before the first literal byte of stop, or ""
func variableBefore(value string, stop string) string {
	for _, part := range analysis.Parse(value) {
		if part.IsVar() {
			return part.Var
		}
		if strings.ContainsAny(part.Text, stop) {
			return ""
		}
	}
	return ""
}

// firstVariable returns the name of the first variable in text, or ""
func firstVariable(text string) string {
	for _, part := range analysis.Parse(text) {
		if part.IsVar() {
			return part.Var
		}
	}
	return ""
}

// nginxIPv4 returns the IPv4 address nginx connects to for a host written without brackets, and whether the host is
// one. nginx first reads four dotted decimal parts, where a part may be empty and is then 0, and leading zeros keep a
// part decimal (ngx_inet_addr). Only when that fails does it hand the host to getaddrinfo, whose numeric parsing in
// glibc and musl (inet_aton) also accepts one to four parts, each decimal, octal after a leading 0 or hex after 0x,
// with the last part filling the remaining bytes. So 0177.0.0.1 is 177.0.0.1, but 0300.0.0.1 is 192.0.0.1, and
// 127.1, 2130706433 and 0x7f.1 are all 127.0.0.1.
func nginxIPv4(host string) (netip.Addr, bool) {
	if addr, ok := ngxInetAddr(host); ok {
		return addr, true
	}
	return inetAton(host)
}

// ngxInetAddr reads a host as ngx_inet_addr does
func ngxInetAddr(text string) (netip.Addr, bool) {
	var addr uint32
	octet, dots := uint32(0), 0
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c >= '0' && c <= '9':
			octet = octet*10 + uint32(c-'0')
			if octet > 255 {
				return netip.Addr{}, false
			}
		case c == '.':
			addr = addr<<8 + octet
			octet = 0
			dots++
		default:
			return netip.Addr{}, false
		}
	}
	if dots != 3 {
		return netip.Addr{}, false
	}
	addr = addr<<8 + octet
	return netip.AddrFrom4([4]byte{byte(addr >> 24), byte(addr >> 16), byte(addr >> 8), byte(addr)}), true
}

// inetAton reads a host as inet_aton does. Older glibc stopped at whitespace and ignored what followed, so the text
// before the first whitespace is read.
func inetAton(text string) (netip.Addr, bool) {
	if end := strings.IndexAny(text, " \t\n\v\f\r"); end >= 0 {
		text = text[:end]
	}
	parts := strings.Split(text, ".")
	if len(parts) > 4 {
		return netip.Addr{}, false
	}
	var addr uint64
	for i, part := range parts {
		value, ok := atonPart(part)
		if !ok {
			return netip.Addr{}, false
		}
		if i < len(parts)-1 {
			if value > 0xff {
				return netip.Addr{}, false
			}
			addr = addr<<8 | value
			continue
		}
		bits := uint(8 * (5 - len(parts)))
		if value >= 1<<bits {
			return netip.Addr{}, false
		}
		addr = addr<<bits | value
	}
	return netip.AddrFrom4([4]byte{byte(addr >> 24), byte(addr >> 16), byte(addr >> 8), byte(addr)}), true
}

// atonPart reads one part of an inet_aton address: hex after 0x, where glibc reads 0x alone as 0, octal after a
// leading 0, and decimal otherwise
func atonPart(part string) (uint64, bool) {
	if part == "" {
		return 0, false
	}
	base, digits := uint64(10), part
	switch {
	case len(part) >= 2 && part[0] == '0' && (part[1] == 'x' || part[1] == 'X'):
		base, digits = 16, part[2:]
	case len(part) >= 2 && part[0] == '0':
		base, digits = 8, part[1:]
	}
	var value uint64
	for i := 0; i < len(digits); i++ {
		digit, ok := digitValue(digits[i])
		if !ok || digit >= base {
			return 0, false
		}
		value = value*base + digit
		if value > 0xffffffff {
			return 0, false
		}
	}
	return value, true
}

// digitValue returns the value of a hex digit
func digitValue(c byte) (uint64, bool) {
	switch {
	case c >= '0' && c <= '9':
		return uint64(c - '0'), true
	case c >= 'a' && c <= 'f':
		return uint64(c-'a') + 10, true
	case c >= 'A' && c <= 'F':
		return uint64(c-'A') + 10, true
	}
	return 0, false
}

// definedUpstream returns whether the checked config, with its includes, defines an upstream block named host in the
// same module (http or stream) as a node, comparing names folding only ASCII letters, as nginx does. The names are
// gathered once per check.
func definedUpstream(c *Context, n *Node, host string) bool {
	names, ok := c.Data["upstream-destination.upstreams"].(map[string]bool)
	if !ok {
		names = map[string]bool{}
		c.Config.Walk(func(u *Node) {
			countVisit("upstream-destination.index")
			if u.Name() == "upstream" && u.IsBlock && len(u.Args()) > 0 && !u.CaptureContextOnly {
				names[streamFamily(c, u)+asciiLower(u.Args()[0])] = true
			}
		})
		c.Data["upstream-destination.upstreams"] = names
	}
	return names[streamFamily(c, n)+asciiLower(host)]
}

// streamFamily returns "stream\x00" for a node inside a stream block, or in a fragment checked as part of one, and
// "http\x00" otherwise
func streamFamily(c *Context, n *Node) string {
	if slices.Contains(c.Config.Root, "stream") {
		return "stream\x00"
	}
	for p := n.enclosingBlock(); p != nil; p = p.enclosingBlock() {
		if p.Name() == "stream" {
			return "stream\x00"
		}
	}
	return "http\x00"
}

var resolverNotAllowed = rule{
	meta: Meta{
		ID:            "resolver-not-allowed",
		Risk:          policy.RiskHigh,
		DefaultAction: policy.ActionRefuse,
		Summary:       "resolver addresses that are not in upstreams.resolvers; without an upstreams section the rule finds nothing",
		CWE:           "CWE-923",
		Subscribes:    []string{"resolver"},
	},
	statement: func(c *Context, n *Node) {
		if c.Policy.Upstreams == nil || !Checked(n) {
			return
		}
		for _, value := range n.Args() {
			if strings.HasPrefix(value, "valid=") || strings.HasPrefix(value, "ipv4=") || strings.HasPrefix(value, "ipv6=") || value == "local=off" {
				continue
			}
			if strings.HasPrefix(value, "local=") {
				c.Report(n, "resolver %s uses the name servers of the machine's resolv.conf, which upstreams.resolvers cannot list; list resolver addresses instead, or set rules.resolver-not-allowed.action to off to allow it", quoteValue(value))
				continue
			}
			if addr, err := netip.ParseAddr(value); err == nil && addr.Is6() {
				c.Report(n, "resolver %s is an IPv6 address without [ and ], which nginx does not accept; write it as [%s] and list it in upstreams.resolvers", quoteValue(value), value)
				continue
			}
			target := parseDestination(value, false)
			if target.unix || (target.host == "" && target.variable == "") {
				continue
			}
			var addr netip.Addr
			switch {
			case target.bracketed:
				parsed, err := netip.ParseAddr(target.host)
				if err != nil || parsed.Zone() != "" {
					c.Report(n, "resolver %s does not hold an IPv6 address nginx accepts between [ and ]; list resolver addresses in upstreams.resolvers", quoteValue(value))
					continue
				}
				addr = parsed.Unmap()
			default:
				parsed, ok := nginxIPv4(target.host)
				if !ok {
					c.Report(n, "resolver %s names a host name, which nginx resolves when it loads the config; list resolver addresses in upstreams.resolvers and use one of them", quoteValue(value))
					continue
				}
				addr = parsed
			}
			if !inPrefixes(addr, c.Policy.Upstreams.Resolvers) {
				c.Report(n, "resolver %s uses the address %s, which is not in upstreams.resolvers; add it there to allow it", quoteValue(value), addr)
			}
		}
	},
}
