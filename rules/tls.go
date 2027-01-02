package rules

import (
	"maps"
	"strconv"
	"strings"

	"slices"

	"github.com/dokku/nginx-config-validator/data"
	"github.com/dokku/nginx-config-validator/directives"
	"github.com/dokku/nginx-config-validator/policy"
)

func init() {
	register(tlsFloor)
}

// protocolDirectives are the directives that set TLS protocols: the server side, then the upstream sides
var protocolDirectives = []string{"ssl_protocols", "proxy_ssl_protocols", "grpc_ssl_protocols", "uwsgi_ssl_protocols"}

// cipherDirectives are the directives that set OpenSSL cipher lists
var cipherDirectives = []string{"ssl_ciphers", "proxy_ssl_ciphers", "grpc_ssl_ciphers", "uwsgi_ssl_ciphers"}

// confCommandDirectives are the directives that pass commands to OpenSSL's SSL_CONF_cmd
var confCommandDirectives = []string{"ssl_conf_command", "proxy_ssl_conf_command", "grpc_ssl_conf_command", "uwsgi_ssl_conf_command"}

// tlsConfCommands are the OpenSSL configuration commands, lowercased, that can turn protocols or ciphers back on
var tlsConfCommands = map[string]bool{"protocol": true, "minprotocol": true, "maxprotocol": true, "cipherstring": true, "ciphersuites": true}

// verifyDirectives are the directives that turn on upstream certificate checks
var verifyDirectives = []string{"proxy_ssl_verify", "grpc_ssl_verify", "uwsgi_ssl_verify"}

// switchDirectives are the directives that turn TLS on for a whole server: ssl and, in mail, starttls for the server
// side, and proxy_ssl in stream for the upstream side
var switchDirectives = []string{"ssl", "starttls", "proxy_ssl"}

// secureSchemes are the schemes of *_pass targets that connect over TLS, by directive, with the prefix of the
// directives that configure that side
var secureSchemes = map[string]struct{ scheme, prefix string }{
	"proxy_pass": {"https", "proxy"},
	"grpc_pass":  {"grpcs", "grpc"},
	"uwsgi_pass": {"suwsgi", "uwsgi"},
}

// weakCipherWords are the OpenSSL cipher list keywords and cipher name parts tls-floor refuses, lowercased, with the
// name they are reported as: ciphers without encryption or authentication, anonymous key exchange, export-grade
// ciphers, RC4, DES and 3DES, MD5, and the ALL, COMPLEMENTOFALL and COMPLEMENTOFDEFAULT groups, which hold some of them
var weakCipherWords = map[string]string{
	"null": "NULL", "enull": "eNULL", "anull": "aNULL", "adh": "ADH", "aecdh": "AECDH", "anon": "anon",
	"export": "EXPORT", "exp": "EXP", "rc4": "RC4", "des": "DES", "3des": "3DES", "md5": "MD5", "all": "ALL",
	"complementofall": "COMPLEMENTOFALL", "complementofdefault": "COMPLEMENTOFDEFAULT",
}

var tlsFloor = rule{
	meta: Meta{
		ID:            "tls-floor",
		Risk:          policy.RiskMedium,
		DefaultAction: policy.ActionRefuse,
		Summary:       "TLS protocols below tls.min, set or left to nginx's default, weak ciphers, OpenSSL commands that change them, and, with tls.require_upstream_verify, TLS upstreams without certificate checks; without a tls section the rule finds nothing",
		CWE:           "CWE-326",
		Subscribes: slices.Concat(protocolDirectives, cipherDirectives, confCommandDirectives, switchDirectives,
			[]string{"listen", "server", "proxy_pass", "grpc_pass", "uwsgi_pass"}),
	},
	statement: func(c *Context, n *Node) {
		if c.Policy.TLS == nil || !Checked(n) {
			return
		}
		name, args := n.Name(), n.Args()
		switch {
		case slices.Contains(protocolDirectives, name):
			if low := belowFloor(c, args); len(low) > 0 {
				c.Report(n, "%s %s enables %s, below tls.min %s; remove %s or lower tls.min to allow it", name, strings.Join(args, " "), strings.Join(low, ", "), tlsMin(c), pronoun(low))
			}
		case slices.Contains(cipherDirectives, name):
			for _, arg := range args {
				if weak := weakCiphers(arg); len(weak) > 0 {
					c.Report(n, "%s %s enables %s; exclude them with !, or set rules.tls-floor.action to off to allow it", name, quoteValue(arg), strings.Join(weak, ", "))
				}
				levels, others := badCipherCommands(arg)
				if len(levels) > 0 {
					c.Report(n, "%s %s sets %s, which can let OpenSSL use ciphers and keys below its default security level; remove it or use @SECLEVEL=1 or higher, or set rules.tls-floor.action to off to allow it", name, quoteValue(arg), strings.Join(levels, ", "))
				}
				if len(others) > 0 {
					c.Report(n, "%s %s sets %s, which is not an OpenSSL command tls-floor allows; remove it or write @STRENGTH or @SECLEVEL=1 to @SECLEVEL=5 exactly so, or set rules.tls-floor.action to off to allow it", name, quoteValue(arg), strings.Join(others, ", "))
				}
			}
		case slices.Contains(confCommandDirectives, name):
			if len(args) > 0 && tlsConfCommands[strings.ToLower(args[0])] {
				c.Report(n, "%s %s sets the OpenSSL %s command, which can turn back on protocols and ciphers tls-floor refuses; use the nginx directives instead, or set rules.tls-floor.action to off to allow it", name, args[0], args[0])
			}
		case name == "listen":
			if len(args) > 1 && slices.Contains(args[1:], "ssl") {
				checkDefaultProtocols(c, n, n.enclosingBlock(), "ssl_protocols", "")
			} else if len(args) > 0 && sharesTLSSocket(c, n, args[0]) {
				checkDefaultProtocols(c, n, n.enclosingBlock(), "ssl_protocols", " (another listen on the same address and port uses ssl, which nginx then turns on for every server there)")
			}
		case name == "server":
			checkInheritedSwitches(c, n)
		case slices.Contains(switchDirectives, name):
			if serverLevel(c, n) && switchOn(n) {
				checkSwitch(c, n, n.enclosingBlock())
			}
		default:
			side := secureSchemes[name]
			for _, arg := range passTargets(c, n) {
				scheme, _, ok := strings.Cut(arg.Value, "://")
				if ok && strings.EqualFold(scheme, side.scheme) {
					checkDefaultProtocols(c, n, n.enclosingBlock(), side.prefix+"_ssl_protocols", "")
					checkUpstreamVerify(c, n, n.enclosingBlock(), side.prefix+"_ssl_verify")
				}
			}
		}
	},
}

// switchOn returns whether ssl, proxy_ssl or starttls turns TLS on: on, or for starttls also only
func switchOn(n *Node) bool {
	args := n.Args()
	return len(args) > 0 && (strings.EqualFold(args[0], "on") || (n.Name() == "starttls" && strings.EqualFold(args[0], "only")))
}

// serverLevel returns whether a node sits directly in a server block, or at the top level of a fragment checked in
// one
func serverLevel(c *Context, n *Node) bool {
	if block := n.enclosingBlock(); block != nil {
		return block.Name() == "server"
	}
	return Parent(c, n) == "server"
}

// checkSwitch checks a server whose ssl, starttls or proxy_ssl is on, looking settings up from start
func checkSwitch(c *Context, n *Node, start *Node) {
	if n.Name() == "proxy_ssl" {
		checkDefaultProtocols(c, n, start, "proxy_ssl_protocols", "")
		checkUpstreamVerify(c, n, start, "proxy_ssl_verify")
		return
	}
	checkDefaultProtocols(c, n, start, "ssl_protocols", "")
}

// checkInheritedSwitches checks a server that inherits ssl, starttls or proxy_ssl from an enclosing block. The server
// is judged with its own effective settings, so one that turns the switch off or sets its own protocols is not
// reported. A switch set in the server itself is checked where it is written.
func checkInheritedSwitches(c *Context, server *Node) {
	if !server.IsBlock || Parent(c, server) == "upstream" {
		return
	}
	for _, name := range switchDirectives {
		setting := settingFrom(c, server, name)
		if setting == nil || setting.enclosingBlock() == server || !switchOn(setting) {
			continue
		}
		if setting.Name() == "proxy_ssl" {
			checkDefaultProtocols(c, server, server, "proxy_ssl_protocols", " (it inherits "+setting.Name()+" "+setting.Args()[0]+")")
			checkUpstreamVerifyAt(c, server, server, "proxy_ssl_verify", setting.Name()+" "+setting.Args()[0])
			continue
		}
		checkDefaultProtocols(c, server, server, "ssl_protocols", " (it inherits "+setting.Name()+" "+setting.Args()[0]+")")
	}
}

// sharesTLSSocket returns whether another listen in the same module uses ssl on the same address and port as a
// listen without it. nginx turns ssl on for the address and port when any listen on it asks for it. The addresses
// with ssl are gathered once per check.
func sharesTLSSocket(c *Context, n *Node, address string) bool {
	sockets, ok := c.Data["tls-floor.ssl-sockets"].(map[string]bool)
	if !ok {
		sockets = map[string]bool{}
		c.Config.Walk(func(l *Node) {
			countVisit("tls-floor.sockets")
			args := l.Args()
			if l.Name() == "listen" && Checked(l) && len(args) > 1 && slices.Contains(args[1:], "ssl") {
				sockets[socketKey(c, l, args[0])] = true
			}
		})
		c.Data["tls-floor.ssl-sockets"] = sockets
	}
	return sockets[socketKey(c, n, address)]
}

// socketKey names the module and socket a listen uses: the innermost stream or mail block, else the fragment's
// context, then the path of a unix socket, or the address family, address and port, since nginx keeps [::] and the
// IPv4 wildcard apart
func socketKey(c *Context, n *Node, address string) string {
	module := "http"
	for _, name := range c.Config.Root {
		if name == "stream" || name == "mail" {
			module = name
		}
	}
	stream, mail := c.enclosing(n, "stream"), c.enclosing(n, "mail")
	switch {
	case stream != nil && (mail == nil || stream.Depth() > mail.Depth()):
		module = "stream"
	case mail != nil:
		module = "mail"
	}
	if path, ok := strings.CutPrefix(address, "unix:"); ok {
		return module + "\x00unix\x00" + path
	}
	host, _ := listenHost(address)
	switch {
	case host != "":
	case strings.HasPrefix(address, "["):
		host = "::"
	default:
		host = "*"
	}
	return module + "\x00" + host + "\x00" + strconv.Itoa(listenPort(address))
}

// tlsMin returns the policy's tls.min, TLSv1.2 when unset
func tlsMin(c *Context) string {
	if c.Policy.TLS.Min == "" {
		return "TLSv1.2"
	}
	return c.Policy.TLS.Min
}

// protocolRank returns the position of a protocol name in policy.TLSProtocols, compared without case as nginx does
// (ngx_conf_set_bitmask_slot), or -1
func protocolRank(name string) int {
	for i, protocol := range policy.TLSProtocols {
		if strings.EqualFold(protocol, name) {
			return i
		}
	}
	return -1
}

// belowFloor returns the protocols of a list that are older than tls.min, in the order given
func belowFloor(c *Context, protocols []string) []string {
	floor := protocolRank(tlsMin(c))
	low := []string{}
	for _, protocol := range protocols {
		if rank := protocolRank(protocol); rank >= 0 && rank < floor {
			low = append(low, protocol)
		}
	}
	return low
}

// pronoun returns "it" or "them" for a list
func pronoun(list []string) string {
	if len(list) == 1 {
		return "it"
	}
	return "them"
}

// statementText returns a statement as written, quoted for a message
func statementText(n *Node) string {
	text := n.Name()
	if !n.IsBlock {
		text = strings.Join(append([]string{n.Name()}, n.Args()...), " ")
	}
	return quoteValue(text)
}

// checkDefaultProtocols reports a TLS side whose protocol directive is not set in effect from start, the block
// settings are looked up from, when the protocols nginx then uses hold one below tls.min. In a whole config they are
// nginx's default for nginx.min. A fragment cannot see what its parent blocks set, so there only ssl_protocols is
// checked, against tls.parent_protocols when the policy sets it. Each block is reported once per directive.
func checkDefaultProtocols(c *Context, n *Node, start *Node, directive string, note string) {
	if settingFrom(c, start, directive) != nil {
		return
	}
	key := "tls-floor.reported." + directive
	reported, _ := c.Data[key].(map[*Node]bool)
	if reported == nil {
		reported = map[*Node]bool{}
		c.Data[key] = reported
	}
	if start != nil && reported[start] {
		return
	}
	var protocols []string
	var source, fix string
	switch {
	case wholeConfig(c):
		minimum, _ := NginxRange(c.Policy, c.Tables())
		protocols = defaultProtocols(minimum)
		source = "nginx " + minimum + " then enables its default " + strings.Join(protocols, " ")
		fix = "set " + directive + " or raise nginx.min to " + floorRelease(c)
	case directive == "ssl_protocols" && len(c.Policy.TLS.ParentProtocols) > 0:
		protocols = c.Policy.TLS.ParentProtocols
		source = "it then inherits " + strings.Join(protocols, " ") + " from tls.parent_protocols"
		fix = "set " + directive + " here"
	default:
		return
	}
	low := belowFloor(c, protocols)
	if len(low) == 0 {
		return
	}
	if start != nil {
		reported[start] = true
	}
	c.Report(n, "%s turns TLS on%s without %s in effect, and %s, which holds %s below tls.min %s; %s", statementText(n), note, directive, source, strings.Join(low, ", "), tlsMin(c), fix)
}

// defaultProtocols returns the protocols nginx enables by default in a release
func defaultProtocols(release string) []string {
	defaults := data.TLSDefaults()
	chosen := defaults[0].Protocols
	version, err := directives.ParseVersion(release)
	if err != nil {
		return chosen
	}
	for _, d := range defaults {
		since, err := directives.ParseVersion(d.Since)
		if err == nil && directives.CompareVersions(since, version) <= 0 {
			chosen = d.Protocols
		}
	}
	return chosen
}

// floorRelease returns the first nginx release whose default protocols are all at or above tls.min, or "a release
// whose default meets it" when none is
func floorRelease(c *Context) string {
	for _, d := range data.TLSDefaults() {
		if len(belowFloor(c, d.Protocols)) == 0 {
			return d.Since
		}
	}
	return "a release whose default meets it"
}

// checkUpstreamVerify reports a TLS upstream without the verify directive on in effect from start, when the policy
// sets tls.require_upstream_verify. In a fragment the directive must be set in the fragment, since the check cannot
// see the parent blocks.
func checkUpstreamVerify(c *Context, n *Node, start *Node, directive string) {
	checkUpstreamVerifyAt(c, n, start, directive, "")
}

// checkUpstreamVerifyAt is checkUpstreamVerify for a server that inherits the switch named by inherited
func checkUpstreamVerifyAt(c *Context, n *Node, start *Node, directive string, inherited string) {
	if !c.Policy.TLS.RequireUpstreamVerify {
		return
	}
	if setting := settingFrom(c, start, directive); setting != nil && len(setting.Args()) > 0 && strings.EqualFold(setting.Args()[0], "on") {
		return
	}
	note := ""
	if inherited != "" {
		note = " (it inherits " + inherited + ")"
	}
	c.Report(n, "%s connects over TLS%s without %s on, so nginx does not check the upstream's certificate; set %s on, or set tls.require_upstream_verify to false to allow it", statementText(n), note, directive, directive)
}

// settingsTracked are the directives settingFrom looks up
var settingsTracked = slices.Concat(protocolDirectives, verifyDirectives, switchDirectives)

// settingFrom returns the statement that sets a directive for the statements directly in a block: the last one
// directly in it, else in the enclosing blocks, else at the top level, or nil. start nil is the top level. The
// settings in effect at each block are worked out once per check, from those of the block enclosing it, so a deep
// block does not walk up to the top level on every lookup.
func settingFrom(c *Context, start *Node, directive string) *Node {
	return effectiveTLSSettings(c, start)[directive]
}

// effectiveTLSSettings returns the settingsTracked statements in effect at a block, nil standing for the top level:
// its own, over those in effect at the block enclosing it
func effectiveTLSSettings(c *Context, block *Node) map[string]*Node {
	known, ok := c.Data["tls-floor.settings"].(map[*Node]map[string]*Node)
	if !ok {
		known = map[*Node]map[string]*Node{}
		c.Data["tls-floor.settings"] = known
	}
	chain := []*Node{}
	var inherited map[string]*Node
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
			countVisit("tls-floor.settings")
			if Checked(child) && slices.Contains(settingsTracked, child.Name()) {
				if !copied {
					settings = maps.Clone(inherited)
					if settings == nil {
						settings = map[string]*Node{}
					}
					copied = true
				}
				settings[child.Name()] = child
			}
		}
		known[b] = settings
		inherited = settings
	}
	return inherited
}

// cipherElements splits an OpenSSL cipher list the way OpenSSL reads it (ssl_cipher_process_rulestr): on :, spaces,
// commas and semicolons, and at every @ after an element's first character, since OpenSSL ends a cipher name at the
// first character that cannot be part of one and starts a command at an @. It returns the cipher elements and the
// commands, each command without its @.
func cipherElements(list string) ([]string, []string) {
	elements, commands := []string{}, []string{}
	for _, field := range strings.FieldsFunc(list, func(r rune) bool { return r == ':' || r == ' ' || r == ',' || r == ';' }) {
		pieces := strings.Split(field, "@")
		if pieces[0] != "" {
			elements = append(elements, pieces[0])
		}
		commands = append(commands, pieces[1:]...)
	}
	return elements, commands
}

// badCipherCommands returns the commands of a cipher list tls-floor refuses, each with its @: every command but
// STRENGTH and SECLEVEL=1 to SECLEVEL=5 written exactly so, since OpenSSL releases differ in how they read anything
// else after SECLEVEL=, and SECLEVEL=0 lets OpenSSL use every cipher it was built with. levels are the SECLEVEL=
// commands and others the rest.
func badCipherCommands(list string) (levels []string, others []string) {
	_, commands := cipherElements(list)
	for _, command := range commands {
		if command == "STRENGTH" {
			continue
		}
		level, ok := strings.CutPrefix(command, "SECLEVEL=")
		if ok && len(level) == 1 && level[0] >= '1' && level[0] <= '5' {
			continue
		}
		if ok {
			levels = append(levels, "@"+command)
		} else {
			others = append(others, "@"+command)
		}
	}
	return levels, others
}

// notAliases are the weak names that are only parts of cipher names, not OpenSSL aliases, so a ! before them removes
// nothing
var notAliases = map[string]bool{"anon": true}

// killCovers are the names a name after ! also removes, since OpenSSL's alias for it holds their ciphers
var killCovers = map[string][]string{
	"aNULL": {"ADH", "AECDH", "anon"},
	"eNULL": {"NULL"},
	"NULL":  {"eNULL"},
}

// weakCiphers returns the weak names an OpenSSL cipher list enables, in the order found. The list is split as
// cipherElements does; an element is split on + (ciphers matching every part) and each part on - and _, as in
// DES-CBC3-SHA and TLS_RSA_WITH_3DES_EDE_CBC_SHA. A DES part of a name that also holds CBC3, EDE or 3DES is 3DES.
// Elements starting with ! or - remove ciphers, and + moves them, so none of them enables anything. A name after ! can
// never be enabled again, wherever it appears, and !aNULL also removes ADH, AECDH and anon; OpenSSL matches those
// names with case, so !rc4 removes nothing, and anon is no alias, so !anon removes nothing either. Enabling names are
// matched without case, which only refuses more.
func weakCiphers(list string) []string {
	elements, _ := cipherElements(list)
	killed := map[string]bool{}
	for _, element := range elements {
		if name, ok := strings.CutPrefix(element, "!"); ok && !notAliases[name] {
			killed[name] = true
			for _, covered := range killCovers[name] {
				killed[covered] = true
			}
		}
	}
	found := []string{}
	add := func(name string) {
		if !slices.Contains(found, name) {
			found = append(found, name)
		}
	}
	for _, element := range elements {
		if strings.ContainsAny(element[:1], "!-+") {
			continue
		}
		for _, part := range strings.Split(element, "+") {
			if killed[part] {
				continue
			}
			words := strings.FieldsFunc(part, func(r rune) bool { return r == '-' || r == '_' })
			triple := false
			for _, word := range words {
				switch strings.ToLower(word) {
				case "cbc3", "ede", "3des":
					triple = true
				}
			}
			for _, word := range words {
				name, ok := weakCipherWords[strings.ToLower(word)]
				if !ok {
					continue
				}
				if name == "DES" && triple {
					name = "3DES"
				}
				if !killed[name] {
					add(name)
				}
			}
		}
	}
	return found
}
