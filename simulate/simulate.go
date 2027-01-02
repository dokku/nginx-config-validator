// Package simulate works out which server and location nginx picks for a request, and the file it would serve or the
// upstream it would proxy to. It follows nginx's own code for each step, as read from the nginx 1.31.11 source:
// ngx_http_parse_complex_uri for the uri, ngx_http_validate_host and ngx_http_find_virtual_server for the server, and
// ngx_http_core_find_location for the location. It is a tool for people; the checks never rely on it.
package simulate

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/dokku/nginx-config-validator/analysis"
	"github.com/dokku/nginx-config-validator/internal/textescape"
	"github.com/dokku/nginx-config-validator/rules"
)

// DefaultPrefix is the nginx prefix relative root and alias paths resolve against, as in the official nginx image
const DefaultPrefix = "/etc/nginx/"

// Request is the request to simulate
type Request struct {
	// Host is the Host header; empty means an HTTP/1.0 request without one
	Host string

	// Method is the request method, GET by default
	Method string

	// Scheme is http or https, http by default
	Scheme string

	// Address is the local address the request arrives on, 0.0.0.0 by default
	Address string

	// Port is the local port, 80 for http and 443 for https by default
	Port int

	// URI is the request target as sent in the request line, starting with /
	URI string
}

// Block names a server or location block
type Block struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Text string `json:"text"`
}

// Result is what nginx does with the request
type Result struct {
	// Status is set when nginx answers before any content handler runs: 400 for a bad request, 301 for the
	// automatic redirect to a location with a trailing slash, 404 for an internal location
	Status int `json:"status,omitempty"`

	// URI is the normalized uri locations are matched against
	URI string `json:"uri,omitempty"`

	// Args are the request arguments
	Args string `json:"args,omitempty"`

	// Host is the normalized Host header
	Host string `json:"host,omitempty"`

	// Server is the server block that handles the request
	Server *Block `json:"server,omitempty"`

	// ServerMatch says how the server was picked: exact, wildcard, regex or default
	ServerMatch string `json:"server_match,omitempty"`

	// Location is the location block that handles the request, nil when no location matched
	Location *Block `json:"location,omitempty"`

	// Redirect is the Location header of a 301 automatic redirect
	Redirect string `json:"redirect,omitempty"`

	// Path is $request_filename: the root or alias path for the uri
	Path string `json:"path,omitempty"`

	// TryFiles is the file path of the first try_files candidate
	TryFiles string `json:"try_files,omitempty"`

	// Upstream is the location's proxy_pass or other *_pass directive
	Upstream string `json:"upstream,omitempty"`

	// NotFollowed lists the rewrite, return and if statements on the way, which simulate does not follow
	NotFollowed []string `json:"not_followed,omitempty"`

	// Unfilled are the variables simulate could not fill in Path or TryFiles
	Unfilled []string `json:"unfilled,omitempty"`
}

// CannotSimulateError is returned when the config uses something simulate cannot follow the same way as nginx,
// such as a regex Go and PCRE may read differently
type CannotSimulateError struct {
	Reason string
}

// Error returns the reason
func (e *CannotSimulateError) Error() string {
	return "cannot simulate: " + e.Reason
}

// state is one simulation
type state struct {
	ctx      context.Context
	model    *model
	request  Request
	result   *Result
	captures []string
	server   *server

	// loc is the location that handles the request, or the server's own level when none matched, once it is known
	loc *location

	// inRoot is set while the root or alias is filled in, so a root that refers to itself is not filled again
	inRoot bool
}

// MaxRequestLine is the longest request line, with its CRLF, that nginx accepts with the default
// large_client_header_buffers of 4 8k. A longer one gets a 414.
const MaxRequestLine = 8192

// Simulate is SimulateContext without a context
func Simulate(config *rules.Config, request Request, prefix string) (*Result, error) {
	return SimulateContext(context.Background(), config, request, prefix)
}

// SimulateContext works out what nginx does with a request to a loaded config. prefix is the nginx prefix relative
// paths resolve against; empty means DefaultPrefix. A *CannotSimulateError means the answer would be a guess. It
// stops with the context's error when ctx is done. The text of its errors is escaped as finding messages are
// (textescape.Escaped), since it quotes config text and file names; errors.As and errors.Is still see the error
// underneath.
func SimulateContext(ctx context.Context, config *rules.Config, request Request, prefix string) (*Result, error) {
	result, err := simulateContext(ctx, config, request, prefix)
	if err != nil {
		return nil, textescape.EscapeError(err)
	}
	return result, nil
}

// simulateContext is SimulateContext with errors as they were made
func simulateContext(ctx context.Context, config *rules.Config, request Request, prefix string) (*Result, error) {
	if prefix == "" {
		prefix = DefaultPrefix
	}
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	m, err := newModel(config, prefix)
	if err != nil {
		return nil, err
	}

	if request.Method == "" {
		request.Method = "GET"
	}
	if request.Scheme == "" {
		request.Scheme = "http"
	}
	if request.Scheme != "http" && request.Scheme != "https" {
		return nil, fmt.Errorf("unknown scheme %s, expected http or https", textescape.Quote(request.Scheme))
	}
	if request.Address == "" {
		request.Address = "0.0.0.0"
	}
	if request.Port == 0 {
		request.Port = 80
		if request.Scheme == "https" {
			request.Port = 443
		}
	}
	if request.Port < 1 || request.Port > 65535 {
		return nil, fmt.Errorf("the port %d is not between 1 and 65535", request.Port)
	}
	address, err := netip.ParseAddr(request.Address)
	if err != nil {
		return nil, fmt.Errorf("the address %s is not an IP address", textescape.Quote(request.Address))
	}
	address = address.Unmap()

	if len(request.Method)+1+len(request.URI)+len(" HTTP/1.1\r\n") > MaxRequestLine {
		return &Result{Status: 414}, nil
	}

	s := &state{ctx: ctx, model: m, request: request, result: &Result{}}
	return s.run(address)
}

// run simulates the request
func (s *state) run(address netip.Addr) (*Result, error) {
	addr := s.model.findAddr(address, s.request.Port)
	if addr == nil {
		return nil, fmt.Errorf("no server listens on %s", netip.AddrPortFrom(address, uint16(s.request.Port)))
	}

	uri, args, err := parseComplexURI(s.request.URI, addr.defaultServer.mergeSlashes)
	if errors.Is(err, errBadRequest) {
		s.result.Status = 400
		return s.result, nil
	}
	if err != nil {
		return nil, err
	}
	s.result.URI, s.result.Args = uri, args

	host := ""
	if s.request.Host != "" {
		var ok bool
		host, ok = validateHost(s.request.Host)
		if !ok {
			s.result.Status = 400
			return s.result, nil
		}
	}
	s.result.Host = host

	srv, match, err := s.findVirtualServer(addr, host)
	if err != nil {
		return nil, err
	}
	s.server = srv
	s.result.ServerMatch = match
	s.result.Server = blockOf(srv.node)
	s.result.NotFollowed = append(s.result.NotFollowed, s.model.notFollowed...)
	s.result.NotFollowed = append(s.result.NotFollowed, srv.conf.notFollowed...)

	rc, loc, err := s.findLocation(srv.conf)
	if err != nil {
		return nil, err
	}
	if loc == nil {
		loc = srv.conf
	} else {
		s.result.Location = blockOf(loc.node)
		s.result.NotFollowed = append(s.result.NotFollowed, loc.notFollowed...)
	}

	if loc.internal {
		s.result.Status = 404
		return s.result, nil
	}
	if rc == rcDone {
		s.result.Status = 301
		s.result.Redirect = escapeURI(loc.name)
		if args != "" {
			s.result.Redirect += "?" + args
		}
		return s.result, nil
	}

	s.loc = loc
	s.result.Path = s.requestFilename(loc)
	if len(loc.tryFiles) > 0 {
		s.result.TryFiles = s.tryFilesPath(loc, loc.tryFiles[0])
		switch fallback := loc.tryFiles[len(loc.tryFiles)-1]; {
		case strings.HasPrefix(fallback, "@"):
			s.result.NotFollowed = append(s.result.NotFollowed, "try_files fallback to the named location "+fallback)
		case strings.HasPrefix(fallback, "="):
			s.result.NotFollowed = append(s.result.NotFollowed, "try_files fallback to the status "+strings.TrimPrefix(fallback, "="))
		default:
			s.result.NotFollowed = append(s.result.NotFollowed, "try_files fallback to the uri "+fallback)
		}
	} else if loc.upstream == "" && strings.HasSuffix(s.result.URI, "/") {
		s.result.NotFollowed = append(s.result.NotFollowed, "the internal redirect to an index file for a uri ending in /")
	}
	s.result.Upstream = loc.upstream
	return s.result, nil
}

// findAddr returns the address:port entry a connection to address and port lands on: the entry for that address,
// or else the wildcard entry for the port (ngx_http_init_connection)
func (m *model) findAddr(address netip.Addr, port int) *listenAddr {
	var wildcard *listenAddr
	for _, a := range m.addrs {
		if a.port != port || a.addr.Is4() != address.Is4() {
			continue
		}
		if a.wildcard {
			wildcard = a
			continue
		}
		if a.addr == address {
			return a
		}
	}
	return wildcard
}

// regexName is a regex server_name with its server
type regexName struct {
	server *server
	name   serverName
}

// wildcardEntry is a server_name starting with * or ., and whether it also matches the name without a subdomain
type wildcardEntry struct {
	server *server
	base   bool
}

// findVirtualServer picks the server for a host among the servers of an address:port, as ngx_http_find_virtual_server
// does: exact names, then wildcards starting with * or ., then wildcards ending in *, then regexes in config order,
// then the default server. A name that clashes with an earlier one is ignored, as ngx_hash_add_key does.
func (s *state) findVirtualServer(addr *listenAddr, host string) (*server, string, error) {
	exactKeys := map[string]bool{}
	exact := map[string]*server{}
	head := map[string]wildcardEntry{}
	tail := map[string]*server{}
	regexes := []regexName{}

	for _, srv := range addr.servers {
		for _, sn := range srv.names {
			name := sn.name
			switch {
			case sn.isRegex:
				regexes = append(regexes, regexName{server: srv, name: sn})
			case strings.HasPrefix(name, ".") && len(name) > 1:
				base := name[1:]
				if exactKeys[base] {
					continue
				}
				exactKeys[base] = true
				if _, ok := head[base]; ok {
					continue
				}
				head[base] = wildcardEntry{server: srv, base: true}
			case strings.HasPrefix(name, "*.") && len(name) > 2:
				if _, ok := head[name[2:]]; ok {
					continue
				}
				head[name[2:]] = wildcardEntry{server: srv}
			case strings.HasSuffix(name, ".*") && len(name) > 2:
				if _, ok := tail[name[:len(name)-2]]; ok {
					continue
				}
				tail[name[:len(name)-2]] = srv
			default:
				if exactKeys[name] {
					continue
				}
				exactKeys[name] = true
				exact[name] = srv
			}
		}
	}

	if srv, ok := exact[host]; ok {
		return srv, "exact", nil
	}
	if host != "" {
		for _, srv := range addr.servers {
			if srv.hostname {
				return nil, "", &CannotSimulateError{Reason: "a server_name uses $hostname, the machine's host name"}
			}
		}

		var best *server
		bestLen := -1
		for suffix, entry := range head {
			if (host == suffix && entry.base) || strings.HasSuffix(host, "."+suffix) {
				if len(suffix) > bestLen {
					best, bestLen = entry.server, len(suffix)
				}
			}
		}
		if best != nil {
			return best, "wildcard", nil
		}

		bestLen = -1
		for prefix, srv := range tail {
			if strings.HasPrefix(host, prefix+".") && len(host) > len(prefix)+1 && len(prefix) > bestLen {
				best, bestLen = srv, len(prefix)
			}
		}
		if best != nil {
			return best, "wildcard", nil
		}

		for _, entry := range regexes {
			if err := s.ctx.Err(); err != nil {
				return nil, "", err
			}
			if entry.name.regex == nil {
				return nil, "", &CannotSimulateError{Reason: fmt.Sprintf("server_name %s: %s", textescape.Quote(entry.name.name), entry.name.regexErr)}
			}
			if match := entry.name.regex.FindStringSubmatch(analysis.Latin1(host)); match != nil {
				s.setCaptures(match)
				return entry.server, "regex", nil
			}
		}
	}
	return addr.defaultServer, "default", nil
}

// findLocation searches the locations of a level for the uri as ngx_http_core_find_location does: the static tree
// first, nested locations of an inclusive match next, then the regex locations in order unless the prefix match has
// ^~
func (s *state) findLocation(level *location) (int, *location, error) {
	noregex := false
	rc, matched := findStaticLocation(level.static, s.result.URI)

	if rc == rcAgain {
		noregex = matched.noregex
		nestedRC, nested, err := s.findLocation(matched)
		if err != nil {
			return 0, nil, err
		}
		rc = nestedRC
		if nested != nil {
			matched = nested
		}
	}

	if rc == rcOK || rc == rcDone {
		return rc, matched, nil
	}

	if !noregex {
		for _, loc := range level.regexes {
			if err := s.ctx.Err(); err != nil {
				return 0, nil, err
			}
			if loc.regex == nil {
				return 0, nil, &CannotSimulateError{Reason: fmt.Sprintf("location at %s line %d: %s", textescape.Quote(loc.node.File), loc.node.Line, loc.regexErr)}
			}
			match := loc.regex.FindStringSubmatch(analysis.Latin1(s.result.URI))
			if match == nil {
				continue
			}
			s.setCaptures(match)
			_, nested, err := s.findLocation(loc)
			if err != nil {
				return 0, nil, err
			}
			if nested != nil {
				return rcOK, nested, nil
			}
			return rcOK, loc, nil
		}

		if len(level.predicates) > 0 {
			loc := level.predicates[0]
			return 0, nil, &CannotSimulateError{Reason: fmt.Sprintf("location %s at %s line %d depends on a variable's value", textescape.Quote(loc.name), textescape.Quote(loc.node.File), loc.node.Line)}
		}
	}
	return rc, matched, nil
}

// setCaptures records the captures of the last successful regex match, which $1 to $9 read
func (s *state) setCaptures(match []string) {
	s.captures = make([]string, len(match))
	for i, m := range match {
		s.captures[i] = analysis.FromLatin1(m)
	}
}

// effectiveRoot returns the location level that sets the root or alias a location uses, which nginx copies down
// from the enclosing levels (ngx_http_core_merge_loc_conf), or nil when none sets one
func effectiveRoot(loc *location) *location {
	for l := loc; l != nil; l = l.parent {
		if l.rootNode != nil {
			return l
		}
	}
	return nil
}

// rootPart returns the root or alias path a location uses, with variables filled and relative paths resolved
// against the prefix, and how much of the uri the alias replaces (-1 for a regex location's alias). Without a root or
// alias at any level, it is html under the prefix, nginx's compiled-in default root
func (s *state) rootPart(loc *location) (string, int) {
	from := effectiveRoot(loc)
	if from == nil {
		return s.model.prefix + "html", 0
	}
	value := from.root
	if strings.Contains(value, "$") {
		s.inRoot = true
		value = s.fill(value)
		s.inRoot = false
	}
	if !strings.HasPrefix(value, "/") {
		value = s.model.prefix + value
	}
	return value, from.aliasLen
}

// requestFilename returns $request_filename for a location (ngx_http_map_uri_to_path with no reserved space)
func (s *state) requestFilename(loc *location) string {
	root, alias := s.rootPart(loc)
	uri := s.result.URI
	if alias == -1 {
		return root
	}
	if alias > len(uri) {
		s.result.Unfilled = append(s.result.Unfilled, "the uri is shorter than the aliased location name")
		return ""
	}
	return root + uri[alias:]
}

// tryFilesPath returns the file path of a try_files candidate (ngx_http_try_files_handler)
func (s *state) tryFilesPath(loc *location, candidate string) string {
	root, alias := s.rootPart(loc)
	name := s.fill(candidate)
	uri := s.result.URI
	if alias > 0 && strings.Contains(candidate, "$") && len(name) >= alias && len(uri) >= alias && name[:alias] == uri[:alias] {
		name = name[alias:]
	}
	return root + name
}

// fill returns a value with the variables simulate knows filled in, and records the others
func (s *state) fill(value string) string {
	var b strings.Builder
	for _, part := range analysis.Parse(value) {
		if !part.IsVar() {
			b.WriteString(part.Text)
			continue
		}
		v, ok := s.variable(part.Var)
		if !ok {
			s.result.Unfilled = append(s.result.Unfilled, "$"+part.Var)
			b.WriteString(part.String())
			continue
		}
		b.WriteString(v)
	}
	return b.String()
}

// variable returns the value of a variable simulate knows
func (s *state) variable(name string) (string, bool) {
	if group, ok := analysis.CaptureGroup(name); ok {
		if group < len(s.captures) {
			return s.captures[group], true
		}
		return "", true
	}
	switch name {
	case "document_root", "request_filename":
		if s.loc == nil || s.inRoot {
			return "", false
		}
		if name == "request_filename" {
			return s.requestFilename(s.loc), true
		}
		root, _ := s.rootPart(s.loc)
		return root, true
	case "uri", "document_uri":
		return s.result.URI, true
	case "args", "query_string":
		return s.result.Args, true
	case "is_args":
		if s.result.Args != "" {
			return "?", true
		}
		return "", true
	case "request_uri":
		return s.request.URI, true
	case "scheme":
		return s.request.Scheme, true
	case "request_method":
		return s.request.Method, true
	case "server_port":
		return strconv.Itoa(s.request.Port), true
	case "host":
		if s.result.Host != "" {
			return s.result.Host, true
		}
		if s.server != nil && len(s.server.names) > 0 {
			return strings.TrimPrefix(s.server.names[0].name, "."), true
		}
		return "", true
	}
	return "", false
}

// blockOf names a block, or nil for none
func blockOf(n *rules.Node) *Block {
	if n == nil {
		return nil
	}
	return &Block{File: n.File, Line: n.Line, Text: statementText(n)}
}

// escapeURI escapes a location name for a Location header as ngx_escape_uri does with NGX_ESCAPE_URI
func escapeURI(name string) string {
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		ch := name[i]
		if ch <= ' ' || ch >= 0x7f || ch == '"' || ch == '#' || ch == '%' || ch == '?' {
			fmt.Fprintf(&b, "%%%02X", ch)
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}
