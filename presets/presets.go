// Package presets builds complete policies for common callers.
package presets

import (
	"github.com/dokku/nginx-config-validator/policy"
)

// DokkuApp holds the directories and settings dokku computes for one app's nginx.conf
type DokkuApp struct {
	// ConfRoot is nginx's conf directory, which relative read and include paths resolve against
	ConfRoot string

	// IncludeDirs are the directories included files may come from
	IncludeDirs []string

	// LogDir is the directory log files may be written to
	LogDir string

	// CacheDirs are the directories cache and temp paths may be created in
	CacheDirs []string

	// ServeDirs are the directories files may be served from or stored in: error pages, the app's data
	// directory and its storage mounts
	ServeDirs []string

	// AllowScripting allows Lua and njs directives
	AllowScripting bool

	// AllowVariablePaths allows variables and regex captures in file paths and uris
	AllowVariablePaths bool

	// AllowFragmentCaptures keeps safe regex captures usable in paths. Set it only when every other config nginx loads
	// into the same http block is trusted, since their maps can set the captures.
	AllowFragmentCaptures bool

	// ReservedPrefixes are upstream and shared memory zone name prefixes the config may not declare or refer to, such as
	// the prefix of the names dokku gives its own upstreams and zones. Empty leaves the reserved-name rule without
	// prefixes.
	ReservedPrefixes []string

	// ReservedAllowed are the upstream names dokku renders for this app. The config may refer to them, and declare each
	// as an upstream block with a zone of the same name, but not as any other zone
	ReservedAllowed []string

	// VariablePrefix is the prefix every variable the config defines for the whole http block, with map, geo and the
	// like, must start with. It must be unique to the app and not a prefix of another app's. Empty leaves those
	// variables unchecked, though built-in variables are still refused.
	VariablePrefix string

	// Sockets are the names, addresses and ports the config shares with the other apps' configs
	Sockets
}

// Policy returns the dokku-app policy: an app's nginx.conf, checked against the host's filesystem
func (d DokkuApp) Policy() *policy.Policy {
	logs := []string{}
	if d.LogDir != "" {
		logs = append(logs, d.LogDir)
	}
	p := &policy.Policy{
		Version: 1,
		Paths: policy.Paths{
			Check:   "resolve",
			Serve:   append([]string{}, d.ServeDirs...),
			Log:     logs,
			Cache:   append([]string{}, d.CacheDirs...),
			Include: append([]string{}, d.IncludeDirs...),
		},
		Allow: policy.Allow{Scripting: d.AllowScripting, VariablePaths: d.AllowVariablePaths, FragmentCaptures: d.AllowFragmentCaptures},
		Rules: map[string]policy.RuleConfig{
			"include-not-allowed":      {Action: policy.ActionOff},
			"autoindex-not-allowed":    {Action: policy.ActionOff},
			"serve-path":               {Action: policy.ActionRefuse, Options: map[string]any{"mode": "paths"}},
			"read-path":                {Action: policy.ActionRefuse, Options: map[string]any{"mode": "caller-readable"}},
			"log-path":                 {Action: policy.ActionRefuse, Options: map[string]any{"captures": "allow"}},
			"cache-path":               {Action: policy.ActionRefuse, Options: map[string]any{"mode": "paths"}},
			"deprecated-directive":     {Action: policy.ActionOff},
			"module-unavailable":       {Action: policy.ActionOff},
			"nginx-version-cve":        {Action: policy.ActionOff},
			"inherited-http-directive": {Action: policy.ActionRefuse},
			"listen-socket-option":     {Action: policy.ActionRefuse},
		},
	}
	turnOffNotPorted(p)
	reserve(p, d.ReservedPrefixes, d.ReservedAllowed)
	d.Sockets.apply(p)
	shareVariables(p, d.VariablePrefix)
	return p
}

// OpenRestyLogDir is the directory inside the OpenResty container that include files may write logs to
const OpenRestyLogDir = "/var/log/nginx"

// DokkuOpenRestyInclude holds the settings dokku computes for an app's OpenResty include files
type DokkuOpenRestyInclude struct {
	// AllowScripting allows Lua and njs directives
	AllowScripting bool

	// AllowVariablePaths allows variables and regex captures in uris
	AllowVariablePaths bool

	// AllowFragmentCaptures keeps safe regex captures usable in paths. Set it only when every other config nginx loads
	// into the same http block is trusted, since their maps can set the captures.
	AllowFragmentCaptures bool

	// ReservedPrefixes are upstream and shared memory zone name prefixes the config may not declare or refer to, such as
	// the prefix of the names dokku gives its own upstreams and zones. Empty leaves the reserved-name rule without
	// prefixes.
	ReservedPrefixes []string

	// ReservedAllowed are the upstream names dokku renders for this app. The config may refer to them, and declare each
	// as an upstream block with a zone of the same name, but not as any other zone
	ReservedAllowed []string

	// VariablePrefix is the prefix every variable the config defines for the whole http block, with map, geo and the
	// like, must start with. It must be unique to the app and not a prefix of another app's. Empty leaves those
	// variables unchecked, though built-in variables are still refused.
	VariablePrefix string

	// Sockets are the names, addresses and ports the config shares with the other apps' configs
	Sockets
}

// Policy returns the dokku-openresty-include policy: an include file for the OpenResty proxy, whose paths exist
// inside the proxy's container, so they are compared as text
func (d DokkuOpenRestyInclude) Policy() *policy.Policy {
	p := &policy.Policy{
		Version: 1,
		Paths: policy.Paths{
			Check: "lexical",
			Log:   []string{OpenRestyLogDir},
		},
		Allow: policy.Allow{Scripting: d.AllowScripting, VariablePaths: d.AllowVariablePaths, FragmentCaptures: d.AllowFragmentCaptures},
		Rules: map[string]policy.RuleConfig{
			"include-arguments":           {Action: policy.ActionOff},
			"include-path":                {Action: policy.ActionOff},
			"include-not-allowed":         {Action: policy.ActionRefuse},
			"autoindex-not-allowed":       {Action: policy.ActionRefuse},
			"serve-path":                  {Action: policy.ActionRefuse, Options: map[string]any{"mode": "deny"}},
			"read-path":                   {Action: policy.ActionRefuse, Options: map[string]any{"mode": "deny"}},
			"log-path":                    {Action: policy.ActionRefuse, Options: map[string]any{"captures": "deny"}},
			"cache-path":                  {Action: policy.ActionRefuse, Options: map[string]any{"mode": "deny"}},
			"alias-prefix-slash-mismatch": {Action: policy.ActionOff},
			"deprecated-directive":        {Action: policy.ActionOff},
			"module-unavailable":          {Action: policy.ActionOff},
			"nginx-version-cve":           {Action: policy.ActionOff},
			"inherited-http-directive":    {Action: policy.ActionRefuse},
			"listen-socket-option":        {Action: policy.ActionRefuse},
		},
	}
	turnOffNotPorted(p)
	reserve(p, d.ReservedPrefixes, d.ReservedAllowed)
	d.Sockets.apply(p)
	shareVariables(p, d.VariablePrefix)
	return p
}

// Sockets holds what dokku knows about the names, addresses and ports every app's config shares, since nginx loads
// them all into one http block
type Sockets struct {
	// RestrictServerNames limits server_name to ServerNames, so an app with no names may use none
	RestrictServerNames bool

	// ServerNames are the server_name values the config may use: the app's domains, its redirect sources, and the
	// global domain when the app's own domains are disabled
	ServerNames []string

	// RestrictListen limits listen to ListenAddresses, ListenPorts, TLSPorts and H2CPorts
	RestrictListen bool

	// ListenAddresses are the addresses listen may name, such as dokku's bind addresses. With none, listen may only
	// use the wildcard addresses. The wildcard addresses are allowed either way, since a server on them cannot take
	// connections to an address another server names, so an app can still listen on every address for its own servers
	// when the operator set a bind address
	ListenAddresses []string

	// ListenPorts are the ports listen may use. With none, any port
	ListenPorts []int

	// TLSPorts are the ports every app uses only for TLS, such as the https and grpcs ports, the only ports listen may
	// use ssl on
	TLSPorts []int

	// H2CPorts are the plain ports every app uses only for HTTP/2, such as the grpc ports, where listen may also use
	// http2
	H2CPorts []int

	// AllowDefaultServer lets listen use default_server
	AllowDefaultServer bool
}

// apply fills in the domains and listen sections of a policy and the default_server option of listen-socket-option
func (s Sockets) apply(p *policy.Policy) {
	if s.RestrictServerNames {
		p.Domains = &policy.Domains{Allow: append([]string{}, s.ServerNames...)}
	}
	if s.RestrictListen {
		p.Listen = &policy.Listen{
			Addresses: append([]string{}, s.ListenAddresses...),
			Ports:     append([]int{}, s.ListenPorts...),
			TLSPorts:  append([]int{}, s.TLSPorts...),
			H2CPorts:  append([]int{}, s.H2CPorts...),
		}
	}
	if s.AllowDefaultServer {
		rule := p.Rules["listen-socket-option"]
		rule.Options = map[string]any{"default_server": "allow"}
		p.Rules["listen-socket-option"] = rule
	}
}

// reserve turns on the reserved-name rule with the given prefixes and allowed names, and leaves the policy as it is
// when there are no prefixes
func reserve(p *policy.Policy, prefixes []string, allowed []string) {
	if len(prefixes) == 0 {
		return
	}
	options := map[string]any{"prefixes": anyList(prefixes)}
	if len(allowed) > 0 {
		options["allowed"] = anyList(allowed)
	}
	p.Rules["reserved-name"] = policy.RuleConfig{Action: policy.ActionRefuse, Options: options}
}

// shareVariables turns on the shared-variable-definition rule, which refuses built-in variables as targets, and sets
// its prefix when there is one
func shareVariables(p *policy.Policy, prefix string) {
	config := policy.RuleConfig{Action: policy.ActionRefuse}
	if prefix != "" {
		config.Options = map[string]any{"prefix": prefix}
	}
	p.Rules["shared-variable-definition"] = config
}

// anyList copies a list of strings into the form policy options hold
func anyList(values []string) []any {
	list := make([]any, 0, len(values))
	for _, value := range values {
		list = append(list, value)
	}
	return list
}
