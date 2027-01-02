package simulate

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/dokku/nginx-config-validator/analysis"
	"github.com/dokku/nginx-config-validator/rules"

	"github.com/dokku/nginx-config-validator/internal/textescape"
)

// upstreamDirectives are the directives that hand a request to an upstream, and set auto_redirect on a location whose
// name ends in /
var upstreamDirectives = map[string]bool{
	"proxy_pass":     true,
	"fastcgi_pass":   true,
	"uwsgi_pass":     true,
	"scgi_pass":      true,
	"memcached_pass": true,
	"grpc_pass":      true,
	"redis_pass":     true,
	"memc_pass":      true,
	"redis2_pass":    true,
}

// notFollowedDirectives are the directives simulate reports but does not follow
var notFollowedDirectives = map[string]bool{
	"rewrite":    true,
	"return":     true,
	"if":         true,
	"error_page": true,
	"index":      true,
}

// location is a location block, or the server's own configuration at the top of its location levels, with the
// settings simulate needs
type location struct {
	node *rules.Node

	name      string
	exact     bool
	noregex   bool
	named     bool
	predicate bool
	regex     *regexp.Regexp
	isRegex   bool
	regexErr  string

	parent *location

	root     string
	rootNode *rules.Node
	alias    bool
	// aliasLen is how much of the uri an alias replaces: the location's name length, or -1 in a regex location, where
	// the alias is the whole path
	aliasLen int

	tryFiles     []string
	upstream     string
	internal     bool
	autoRedirect bool
	notFollowed  []string

	static     *treeNode
	regexes    []*location
	predicates []*location
}

// serverName is one server_name value
type serverName struct {
	name     string
	regex    *regexp.Regexp
	isRegex  bool
	regexErr string
}

// server is a server block
type server struct {
	node         *rules.Node
	names        []serverName
	mergeSlashes bool
	conf         *location
	named        map[string]*location
	hostname     bool
}

// listenAddr is one address:port that servers listen on (ngx_http_conf_addr_t)
type listenAddr struct {
	addr          netip.Addr
	port          int
	wildcard      bool
	servers       []*server
	defaultServer *server
	hasDefault    bool
}

// model is what simulate needs from a config: the servers and the addresses they listen on
type model struct {
	servers []*server
	addrs   []*listenAddr
	prefix  string

	// notFollowed are the http block's error_page and index statements
	notFollowed []string
}

// newModel builds the model of a loaded config. Its top level is the main context, the inside of an http block, or
// the inside of one server block.
func newModel(config *rules.Config, prefix string) (*model, error) {
	m := &model{prefix: prefix}

	var httpNodes []*rules.Node
	switch strings.Join(config.Root, ".") {
	case "":
		for _, n := range flatten(config.Nodes) {
			if n.Name() == "http" && n.IsBlock {
				httpNodes = append(httpNodes, flatten(n.Children)...)
			}
		}
	case "http":
		httpNodes = flatten(config.Nodes)
	case "http.server":
		httpConf := &location{}
		srv, err := m.newServer(nil, flatten(config.Nodes), httpConf, true)
		if err != nil {
			return nil, err
		}
		m.servers = append(m.servers, srv)
		return m, nil
	default:
		return nil, fmt.Errorf("simulate takes a full config or an http or server fragment, not a %s fragment", strings.Join(config.Root, "."))
	}

	httpConf := &location{}
	mergeSlashes := true
	for _, n := range httpNodes {
		switch n.Name() {
		case "root":
			if len(n.Args()) == 1 {
				httpConf.root = n.Args()[0]
				httpConf.rootNode = n
			}
		case "merge_slashes":
			if len(n.Args()) == 1 {
				mergeSlashes = n.Args()[0] == "on"
			}
		case "error_page", "index":
			m.notFollowed = append(m.notFollowed, fmt.Sprintf("%s at %s:%d", statementText(n), n.File, n.Line))
		}
	}

	for _, n := range httpNodes {
		if n.Name() != "server" || !n.IsBlock {
			continue
		}
		srv, err := m.newServer(n, flatten(n.Children), httpConf, mergeSlashes)
		if err != nil {
			return nil, err
		}
		m.servers = append(m.servers, srv)
	}
	return m, nil
}

// flatten returns statements with the statements of included files in place of each include directive
func flatten(nodes []*rules.Node) []*rules.Node {
	out := []*rules.Node{}
	for _, n := range nodes {
		if n.Name() == "include" && !n.IsBlock {
			out = append(out, flatten(n.Children)...)
			continue
		}
		out = append(out, n)
	}
	return out
}

// newServer builds a server from its statements and adds its listen addresses, in config order, as nginx does when
// it parses the block (ngx_http_core_server, ngx_http_add_listen)
func (m *model) newServer(node *rules.Node, statements []*rules.Node, httpConf *location, mergeSlashes bool) (*server, error) {
	srv := &server{node: node, mergeSlashes: mergeSlashes, named: map[string]*location{}}
	srv.conf = &location{node: node, parent: httpConf}

	type listen struct {
		addr          netip.Addr
		port          int
		defaultServer bool
	}
	listens := []listen{}
	sawListen := false

	for _, n := range statements {
		args := n.Args()
		switch n.Name() {
		case "server_name":
			for _, value := range args {
				srv.names = append(srv.names, newServerName(value))
				if strings.EqualFold(value, "$hostname") {
					srv.hostname = true
				}
			}
		case "merge_slashes":
			if len(args) == 1 {
				srv.mergeSlashes = args[0] == "on"
			}
		case "listen":
			if len(args) == 0 {
				continue
			}
			sawListen = true
			addr, port, ok, err := parseListen(args[0])
			if err != nil {
				return nil, fmt.Errorf("%s line %d: %w", textescape.Quote(n.File), n.Line, err)
			}
			if !ok {
				continue
			}
			l := listen{addr: addr, port: port}
			for _, param := range args[1:] {
				if param == "default_server" || param == "default" {
					l.defaultServer = true
				}
			}
			listens = append(listens, l)
		}
	}
	if len(srv.names) == 0 {
		srv.names = []serverName{{name: ""}}
	}
	if !sawListen {
		listens = append(listens, listen{addr: netip.IPv4Unspecified(), port: 80})
	}

	if err := m.fillLocation(srv, srv.conf, statements); err != nil {
		return nil, err
	}

	for _, l := range listens {
		m.addListen(srv, l.addr, l.port, l.defaultServer)
	}
	return srv, nil
}

// addListen adds a server to an address:port, the first server added being its default unless one is marked
// default_server (ngx_http_add_addresses)
func (m *model) addListen(srv *server, addr netip.Addr, port int, defaultServer bool) {
	for _, a := range m.addrs {
		if a.addr == addr && a.port == port {
			a.servers = append(a.servers, srv)
			if defaultServer && !a.hasDefault {
				a.defaultServer = srv
				a.hasDefault = true
			}
			return
		}
	}
	m.addrs = append(m.addrs, &listenAddr{
		addr:          addr,
		port:          port,
		wildcard:      addr.IsUnspecified(),
		servers:       []*server{srv},
		defaultServer: srv,
		hasDefault:    defaultServer,
	})
}

// parseListen reads the address of a listen directive. ok is false for a unix socket, which simulate ignores.
func parseListen(value string) (addr netip.Addr, port int, ok bool, err error) {
	if strings.HasPrefix(strings.ToLower(value), "unix:") {
		return netip.Addr{}, 0, false, nil
	}

	if p, err := strconv.Atoi(value); err == nil {
		return netip.IPv4Unspecified(), p, true, nil
	}

	host, portText := value, "80"
	if strings.HasPrefix(value, "[") {
		end := strings.Index(value, "]")
		if end < 0 {
			return netip.Addr{}, 0, false, fmt.Errorf("cannot simulate listen %s", textescape.Quote(value))
		}
		host = value[1:end]
		rest := value[end+1:]
		if strings.HasPrefix(rest, ":") {
			portText = rest[1:]
		} else if rest != "" {
			return netip.Addr{}, 0, false, fmt.Errorf("cannot simulate listen %s", textescape.Quote(value))
		}
	} else if i := strings.LastIndex(value, ":"); i >= 0 {
		host, portText = value[:i], value[i+1:]
	}

	p, err := strconv.Atoi(portText)
	if err != nil || p < 1 || p > 65535 {
		return netip.Addr{}, 0, false, fmt.Errorf("cannot simulate listen %s", textescape.Quote(value))
	}
	if host == "*" {
		return netip.IPv4Unspecified(), p, true, nil
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, 0, false, fmt.Errorf("cannot simulate listen %s: only IP addresses are supported, not host names", textescape.Quote(value))
	}
	return a.Unmap(), p, true, nil
}

// newServerName reads a server_name value. A regex is caseless when it holds an upper case letter, and other names
// are lowercased (ngx_http_core_server_name).
func newServerName(value string) serverName {
	if !strings.HasPrefix(value, "~") {
		return serverName{name: strings.ToLower(value)}
	}
	pattern := value[1:]
	caseless := strings.ContainsAny(pattern, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	re, problem := analysis.PortableRegex(pattern, caseless)
	return serverName{name: value, regex: re, isRegex: true, regexErr: problem}
}

// newLocation reads a location block's modifier and name (ngx_http_core_location)
func (m *model) newLocation(srv *server, n *rules.Node, parent *location) (*location, error) {
	args := n.Args()
	loc := &location{node: n, parent: parent}

	var modifier, name string
	switch len(args) {
	case 2:
		modifier, name = args[0], args[1]
		switch modifier {
		case "=", "^~", "~", "~*":
		default:
			return nil, fmt.Errorf("%s line %d: invalid location modifier %s", textescape.Quote(n.File), n.Line, textescape.Quote(modifier))
		}
	case 1:
		name = args[0]
		switch {
		case strings.HasPrefix(name, "="):
			modifier, name = "=", name[1:]
		case strings.HasPrefix(name, "^~"):
			modifier, name = "^~", name[2:]
		case strings.HasPrefix(name, "~*"):
			modifier, name = "~*", name[2:]
		case strings.HasPrefix(name, "~"):
			modifier, name = "~", name[1:]
		}
	default:
		return nil, fmt.Errorf("%s line %d: location takes one or two arguments", textescape.Quote(n.File), n.Line)
	}

	loc.name = name
	switch modifier {
	case "=":
		loc.exact = true
	case "^~":
		loc.noregex = true
	case "~", "~*":
		loc.isRegex = true
		loc.regex, loc.regexErr = analysis.PortableRegex(name, modifier == "~*")
	default:
		if strings.HasPrefix(name, "$") {
			loc.predicate = true
		} else if strings.HasPrefix(name, "@") {
			loc.named = true
		}
	}

	if err := m.fillLocation(srv, loc, flatten(n.Children)); err != nil {
		return nil, err
	}
	return loc, nil
}

// fillLocation reads the settings and nested locations of a location, or of a server's own configuration, and
// builds its location tree
func (m *model) fillLocation(srv *server, loc *location, statements []*rules.Node) error {
	statics := []*location{}
	for _, n := range statements {
		args := n.Args()
		switch {
		case n.Name() == "location" && n.IsBlock:
			nested, err := m.newLocation(srv, n, loc)
			if err != nil {
				return err
			}
			switch {
			case nested.isRegex:
				loc.regexes = append(loc.regexes, nested)
			case nested.predicate:
				loc.predicates = append(loc.predicates, nested)
			case nested.named:
				srv.named[nested.name] = nested
			default:
				statics = append(statics, nested)
			}
		case (n.Name() == "root" || n.Name() == "alias") && len(args) == 1:
			loc.root = args[0]
			loc.rootNode = n
			loc.alias = n.Name() == "alias"
			loc.aliasLen = 0
			if loc.alias {
				loc.aliasLen = len(loc.name)
				if loc.isRegex || loc.predicate {
					loc.aliasLen = -1
				}
			}
			if !loc.alias && len(loc.root) > 0 && strings.HasSuffix(loc.root, "/") {
				loc.root = strings.TrimSuffix(loc.root, "/")
			}
		case n.Name() == "try_files" && len(args) >= 2:
			loc.tryFiles = args
		case upstreamDirectives[n.Name()] && len(args) >= 1:
			loc.upstream = n.Name() + " " + strings.Join(args, " ")
			if loc.node != nil && loc.node.Name() == "location" && strings.HasSuffix(loc.name, "/") {
				loc.autoRedirect = true
			}
		case n.Name() == "internal":
			loc.internal = true
		case notFollowedDirectives[n.Name()]:
			loc.notFollowed = append(loc.notFollowed, fmt.Sprintf("%s at %s:%d", statementText(n), n.File, n.Line))
		}
	}
	loc.static = buildStaticTree(statics)
	return nil
}

// statementText returns a statement as written, without its block
func statementText(n *rules.Node) string {
	raw := make([]string, 0, len(n.Tokens))
	for _, token := range n.Tokens {
		raw = append(raw, token.Raw)
	}
	return strings.Join(raw, " ")
}
