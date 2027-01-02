// Package policy holds the policy a config is checked against: its schema, loading and validation.
package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path"
	"slices"
	"strings"

	"github.com/dokku/nginx-config-validator/data"
	"github.com/dokku/nginx-config-validator/directives"
	"github.com/dokku/nginx-config-validator/internal/textescape"
	"github.com/dokku/nginx-config-validator/units"
	"go.yaml.in/yaml/v3"
)

// Risk is how much a rule's violation matters
type Risk string

// Risk levels, lowest first
const (
	RiskLow      Risk = "low"
	RiskMedium   Risk = "medium"
	RiskHigh     Risk = "high"
	RiskCritical Risk = "critical"
)

// Level returns the order of a risk, 1 for low through 4 for critical, and 0 when it is not a known risk
func (r Risk) Level() int {
	switch r {
	case RiskLow:
		return 1
	case RiskMedium:
		return 2
	case RiskHigh:
		return 3
	case RiskCritical:
		return 4
	}
	return 0
}

// Action is what a finding does to the result
type Action string

// Actions
const (
	ActionRefuse Action = "refuse"
	ActionWarn   Action = "warn"
	ActionOff    Action = "off"
)

// Valid returns whether the action is known
func (a Action) Valid() bool {
	return a == ActionRefuse || a == ActionWarn || a == ActionOff
}

// Policy is what a config is checked against
type Policy struct {
	Version     int                   `yaml:"version" json:"version"`
	Nginx       Nginx                 `yaml:"nginx,omitempty" json:"nginx"`
	MaxRisk     Risk                  `yaml:"max_risk,omitempty" json:"max_risk,omitempty"`
	Paths       Paths                 `yaml:"paths,omitempty" json:"paths"`
	Allow       Allow                 `yaml:"allow,omitempty" json:"allow"`
	Deny        Deny                  `yaml:"deny,omitempty" json:"deny"`
	Domains     *Domains              `yaml:"domains,omitempty" json:"domains,omitempty"`
	Listen      *Listen               `yaml:"listen,omitempty" json:"listen,omitempty"`
	Names       *Names                `yaml:"names,omitempty" json:"names,omitempty"`
	Limits      *Limits               `yaml:"limits,omitempty" json:"limits,omitempty"`
	Upstreams   *Upstreams            `yaml:"upstreams,omitempty" json:"upstreams,omitempty"`
	TLS         *TLS                  `yaml:"tls,omitempty" json:"tls,omitempty"`
	Rules       map[string]RuleConfig `yaml:"rules,omitempty" json:"rules,omitempty"`
	CustomRules []CustomRule          `yaml:"custom_rules,omitempty" json:"custom_rules,omitempty"`
}

// Nginx describes the nginx install the config is for
type Nginx struct {
	Min     string   `yaml:"min,omitempty" json:"min,omitempty"`
	Max     string   `yaml:"max,omitempty" json:"max,omitempty"`
	Distro  string   `yaml:"distro,omitempty" json:"distro,omitempty"`
	Modules []string `yaml:"modules,omitempty" json:"modules,omitempty"`
}

// Paths are the directories files may be served from, read from, logged to, cached in and included from
type Paths struct {
	Check   string   `yaml:"check,omitempty" json:"check,omitempty"`
	Serve   []string `yaml:"serve,omitempty" json:"serve,omitempty"`
	Read    []string `yaml:"read,omitempty" json:"read,omitempty"`
	Log     []string `yaml:"log,omitempty" json:"log,omitempty"`
	Cache   []string `yaml:"cache,omitempty" json:"cache,omitempty"`
	Include []string `yaml:"include,omitempty" json:"include,omitempty"`
}

// Allow turns on things that are refused by default
type Allow struct {
	Scripting     bool `yaml:"scripting,omitempty" json:"scripting,omitempty"`
	VariablePaths bool `yaml:"variable_paths,omitempty" json:"variable_paths,omitempty"`
	UnixSockets   bool `yaml:"unix_sockets,omitempty" json:"unix_sockets,omitempty"`

	// FragmentCaptures keeps regex captures usable in paths when a fragment is checked. Without it they are unsafe,
	// since maps in configs the check never sees can set them. Set it only when every other config nginx loads into
	// the same block is trusted. Capture context is not enough on its own, since it is a snapshot: another config can
	// change after this one was checked.
	FragmentCaptures bool `yaml:"fragment_captures,omitempty" json:"fragment_captures,omitempty"`
}

// Deny refuses modules and directives outright
type Deny struct {
	Modules    []string `yaml:"modules,omitempty" json:"modules,omitempty"`
	Directives []string `yaml:"directives,omitempty" json:"directives,omitempty"`
}

// Domains are the server names a config may use
type Domains struct {
	Allow         []string `yaml:"allow,omitempty" json:"allow,omitempty"`
	AllowRegex    bool     `yaml:"allow_regex,omitempty" json:"allow_regex,omitempty"`
	AllowCatchAll bool     `yaml:"allow_catch_all,omitempty" json:"allow_catch_all,omitempty"`
}

// Listen are the addresses, ports and parameters a config may listen with
type Listen struct {
	Ports       []int    `yaml:"ports,omitempty" json:"ports,omitempty"`
	Addresses   []string `yaml:"addresses,omitempty" json:"addresses,omitempty"`
	AllowParams []string `yaml:"allow_params,omitempty" json:"allow_params,omitempty"`

	// TLSPorts are the ports every config nginx loads uses only for TLS. listen-socket-option refuses ssl on other
	// ports, since ssl applies to every server on the same address and port
	TLSPorts []int `yaml:"tls_ports,omitempty" json:"tls_ports,omitempty"`

	// H2CPorts are the plain ports every config nginx loads uses only for HTTP/2, such as gRPC ports.
	// listen-socket-option refuses the http2 parameter on ports outside them and TLSPorts, since before nginx 1.25.1
	// it makes the port accept only HTTP/2 for every server on it
	H2CPorts []int `yaml:"h2c_ports,omitempty" json:"h2c_ports,omitempty"`
}

// Names is the prefix for names shared across configs
type Names struct {
	Prefix string `yaml:"prefix,omitempty" json:"prefix,omitempty"`
}

// Limits cap shared memory, sizes and timeouts
type Limits struct {
	Zones             map[string]string    `yaml:"zones,omitempty" json:"zones,omitempty"`
	ZonesTotal        string               `yaml:"zones_total,omitempty" json:"zones_total,omitempty"`
	Sizes             map[string]string    `yaml:"sizes,omitempty" json:"sizes,omitempty"`
	CacheMaxSizeTotal string               `yaml:"cache_max_size_total,omitempty" json:"cache_max_size_total,omitempty"`
	Timeouts          map[string]TimeRange `yaml:"timeouts,omitempty" json:"timeouts,omitempty"`
}

// ZoneDirectives are the keys limits.zones accepts: the directives that declare shared memory zones with a size
var ZoneDirectives = []string{
	"proxy_cache_path",
	"fastcgi_cache_path",
	"scgi_cache_path",
	"uwsgi_cache_path",
	"limit_req_zone",
	"limit_conn_zone",
	"ssl_session_cache",
	"ssl_ocsp_cache",
	"zone",
	"sticky",
	"lua_shared_dict",
	"js_shared_dict_zone",
}

// SizeHandlers are the C functions that read a directive as one size ("size"), or as a number of buffers and the size
// of each ("bufs"). limits.sizes accepts every directive in the directive tables that one of them reads, and max_size,
// the max_size= parameter of every *_cache_path directive
var SizeHandlers = map[string]string{
	"ngx_conf_set_size_slot": "size",
	"ngx_conf_set_off_slot":  "size",
	"ngx_conf_set_bufs_slot": "bufs",
}

// TimeHandlers are the C functions that read a directive's first argument as a time kept in milliseconds ("msec") or
// seconds ("sec"). limits.timeouts accepts every directive in the directive tables that one of them reads
var TimeHandlers = map[string]string{
	"ngx_conf_set_msec_slot":  "msec",
	"ngx_conf_set_sec_slot":   "sec",
	"ngx_http_core_keepalive": "msec",
}

// RootDir returns whether an absolute directory is the root directory once cleaned, such as / or //, which as a
// paths entry would allow files anywhere
func RootDir(dir string) bool {
	return path.Clean(dir) == "/"
}

// IsSizeKey returns whether limits.sizes accepts a key
func IsSizeKey(name string) bool {
	return name == "max_size" || readBy(name, SizeHandlers)
}

// IsTimeoutKey returns whether limits.timeouts accepts a key
func IsTimeoutKey(name string) bool {
	return readBy(name, TimeHandlers)
}

// readBy returns whether any definition of a directive in the directive tables is read by one of the handlers
func readBy(name string, handlers map[string]string) bool {
	for _, d := range directives.Lookup(name) {
		if _, ok := handlers[d.Handler]; ok {
			return true
		}
	}
	return false
}

// TimeRange is an inclusive range of nginx times; an empty bound is open
type TimeRange struct {
	Min string `yaml:"min,omitempty" json:"min,omitempty"`
	Max string `yaml:"max,omitempty" json:"max,omitempty"`
}

// Upstreams are the destinations a config may proxy to
type Upstreams struct {
	Allow        []string `yaml:"allow,omitempty" json:"allow,omitempty"`
	Hostnames    string   `yaml:"hostnames,omitempty" json:"hostnames,omitempty"`
	HostnameList []string `yaml:"hostname_list,omitempty" json:"hostname_list,omitempty"`
	Resolvers    []string `yaml:"resolvers,omitempty" json:"resolvers,omitempty"`
}

// TLS sets the protocol floor
type TLS struct {
	Min                   string   `yaml:"min,omitempty" json:"min,omitempty"`
	RequireUpstreamVerify bool     `yaml:"require_upstream_verify,omitempty" json:"require_upstream_verify,omitempty"`
	ParentProtocols       []string `yaml:"parent_protocols,omitempty" json:"parent_protocols,omitempty"`
}

// RuleConfig sets a rule's action and options
type RuleConfig struct {
	Action  Action         `yaml:"action,omitempty" json:"action,omitempty"`
	Options map[string]any `yaml:",inline" json:"-"`
}

// CustomRule is a rule written in CEL
type CustomRule struct {
	ID         string   `yaml:"id" json:"id"`
	Risk       Risk     `yaml:"risk" json:"risk"`
	Action     Action   `yaml:"action" json:"action"`
	Directives []string `yaml:"directives" json:"directives"`
	Message    string   `yaml:"message" json:"message"`
	Expr       string   `yaml:"expr" json:"expr"`
}

// Load reads a policy from YAML or JSON and validates its schema. Unknown keys are errors.
func Load(r io.Reader) (*Policy, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("unable to read the policy: %w", err)
	}

	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)

	var p Policy
	if err := decoder.Decode(&p); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the policy is empty")
		}
		var typeErr *yaml.TypeError
		if errors.As(err, &typeErr) {
			return nil, invalidPolicy(typeErr.Errors)
		}
		return nil, fmt.Errorf("invalid policy: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("the policy must be a single document")
	}

	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// Validate checks the policy's own schema: versions, directories, sizes, times, addresses and enums.
// Rule IDs and options are checked against the rule catalog by the validator.
func (p *Policy) Validate() error {
	errs := []string{}
	add := func(format string, args ...any) {
		errs = append(errs, fmt.Sprintf(format, args...))
	}

	if p.Version != 1 {
		add("version must be 1, got %d", p.Version)
	}

	if p.MaxRisk != "" && p.MaxRisk.Level() == 0 {
		add("max_risk must be low, medium, high or critical, got %s", textescape.Quote(string(p.MaxRisk)))
	}

	if p.Nginx.Distro != "" && (p.Nginx.Min != "" || p.Nginx.Max != "" || len(p.Nginx.Modules) > 0) {
		add("nginx.distro may not be set together with nginx.min, nginx.max or nginx.modules")
	}
	if p.Nginx.Distro != "" {
		if _, ok := data.Bundled().Distro(p.Nginx.Distro); !ok {
			add("nginx.distro must be one of %s, got %s", strings.Join(data.Bundled().DistroNames(), ", "), textescape.Quote(p.Nginx.Distro))
		}
	}
	for _, field := range []struct{ name, value string }{{"nginx.min", p.Nginx.Min}, {"nginx.max", p.Nginx.Max}} {
		if field.value == "" || field.value == "latest" {
			continue
		}
		if _, err := directives.ParseVersion(field.value); !isVersion(field.value) || err != nil {
			add("%s must be a version such as 1.24.0 or latest, got %s", field.name, textescape.Quote(field.value))
		}
	}
	if p.Nginx.Min == "latest" {
		add("nginx.min may not be latest")
	}
	if isVersion(p.Nginx.Min) && isVersion(p.Nginx.Max) {
		minimum, errMin := directives.ParseVersion(p.Nginx.Min)
		maximum, errMax := directives.ParseVersion(p.Nginx.Max)
		if errMin == nil && errMax == nil && directives.CompareVersions(minimum, maximum) > 0 {
			add("nginx.min %s may not be above nginx.max %s", p.Nginx.Min, p.Nginx.Max)
		}
	}

	switch p.Paths.Check {
	case "", "resolve", "lexical":
	default:
		add("paths.check must be resolve or lexical, got %s", textescape.Quote(p.Paths.Check))
	}
	for _, group := range []struct {
		name string
		dirs []string
	}{{"serve", p.Paths.Serve}, {"read", p.Paths.Read}, {"log", p.Paths.Log}, {"cache", p.Paths.Cache}, {"include", p.Paths.Include}} {
		for _, dir := range group.dirs {
			switch {
			case !strings.HasPrefix(dir, "/"):
				add("paths.%s entries must be absolute, got %s", group.name, textescape.Quote(dir))
			case RootDir(dir):
				add("paths.%s entries may not be the root directory, which would allow files anywhere, got %s", group.name, textescape.Quote(dir))
			}
		}
	}

	if p.Limits != nil {
		for name, size := range p.Limits.Zones {
			if !slices.Contains(ZoneDirectives, name) {
				add("limits.zones.%s is not a directive zone-size knows; expected one of %s", name, strings.Join(ZoneDirectives, ", "))
			}
			if _, err := units.ParseSize(size); err != nil {
				add("limits.zones.%s: %v", name, err)
			}
		}
		for name, size := range p.Limits.Sizes {
			if !IsSizeKey(name) {
				add("limits.sizes.%s is not max_size or a directive the directive tables read as a size or as buffers", name)
			}
			if _, err := units.ParseSize(size); err != nil {
				add("limits.sizes.%s: %v", name, err)
			}
		}
		for _, field := range []struct{ name, value string }{{"limits.zones_total", p.Limits.ZonesTotal}, {"limits.cache_max_size_total", p.Limits.CacheMaxSizeTotal}} {
			if field.value != "" {
				if _, err := units.ParseSize(field.value); err != nil {
					add("%s: %v", field.name, err)
				}
			}
		}
		for name, r := range p.Limits.Timeouts {
			if !IsTimeoutKey(name) {
				add("limits.timeouts.%s is not a directive the directive tables read as a time", name)
			}
			minimum, errMin := units.ParseMillis(r.Min)
			maximum, errMax := units.ParseMillis(r.Max)
			if r.Min != "" && errMin != nil {
				add("limits.timeouts.%s.min: %v", name, errMin)
			}
			if r.Max != "" && errMax != nil {
				add("limits.timeouts.%s.max: %v", name, errMax)
			}
			if r.Min != "" && r.Max != "" && errMin == nil && errMax == nil && minimum > maximum {
				add("limits.timeouts.%s.min %s may not be above its max %s", name, r.Min, r.Max)
			}
		}
	}

	if p.Listen != nil {
		for _, port := range p.Listen.Ports {
			if port < 1 || port > 65535 {
				add("listen.ports entries must be between 1 and 65535, got %d", port)
			}
		}
		for _, port := range p.Listen.TLSPorts {
			if port < 1 || port > 65535 {
				add("listen.tls_ports entries must be between 1 and 65535, got %d", port)
			}
		}
		for _, port := range p.Listen.H2CPorts {
			if port < 1 || port > 65535 {
				add("listen.h2c_ports entries must be between 1 and 65535, got %d", port)
			}
		}
		for _, address := range p.Listen.Addresses {
			if _, err := netip.ParseAddr(address); err != nil {
				add("listen.addresses entries must be IP addresses, got %s", textescape.Quote(address))
			}
		}
	}

	if p.Upstreams != nil {
		for _, prefix := range p.Upstreams.Allow {
			if _, err := netip.ParsePrefix(prefix); err != nil {
				add("upstreams.allow entries must be CIDRs, got %s", textescape.Quote(prefix))
			}
		}
		switch p.Upstreams.Hostnames {
		case "", "allow", "deny", "list":
		default:
			add("upstreams.hostnames must be allow, deny or list, got %s", textescape.Quote(p.Upstreams.Hostnames))
		}
		for _, resolver := range p.Upstreams.Resolvers {
			_, errAddr := netip.ParseAddr(resolver)
			_, errPrefix := netip.ParsePrefix(resolver)
			if errAddr != nil && errPrefix != nil {
				add("upstreams.resolvers entries must be IP addresses or CIDRs, got %s", textescape.Quote(resolver))
			}
		}
	}

	if p.TLS != nil {
		if p.TLS.Min != "" && !isTLSProtocol(p.TLS.Min) {
			add("tls.min must be one of SSLv3, TLSv1, TLSv1.1, TLSv1.2, TLSv1.3, got %s", textescape.Quote(p.TLS.Min))
		}
		for _, protocol := range p.TLS.ParentProtocols {
			if !isTLSProtocol(protocol) {
				add("tls.parent_protocols entries must be one of SSLv3, TLSv1, TLSv1.1, TLSv1.2, TLSv1.3, got %s", textescape.Quote(protocol))
			}
		}
	}

	for id, config := range p.Rules {
		if config.Action != "" && !config.Action.Valid() {
			add("rules.%s.action must be refuse, warn or off, got %s", id, textescape.Quote(string(config.Action)))
		}
	}

	seen := map[string]bool{}
	for i, rule := range p.CustomRules {
		if !strings.HasPrefix(rule.ID, "custom-") {
			add("custom_rules[%d].id must start with custom-, got %s", i, textescape.Quote(rule.ID))
		}
		if seen[rule.ID] {
			add("custom_rules[%d].id %s is used twice", i, textescape.Quote(rule.ID))
		}
		seen[rule.ID] = true
		if rule.Risk.Level() == 0 {
			add("custom_rules[%d].risk must be low, medium, high or critical, got %s", i, textescape.Quote(string(rule.Risk)))
		}
		if !rule.Action.Valid() {
			add("custom_rules[%d].action must be refuse, warn or off, got %s", i, textescape.Quote(string(rule.Action)))
		}
		if rule.Expr == "" {
			add("custom_rules[%d].expr is required", i)
		}
		if rule.Message == "" {
			add("custom_rules[%d].message is required", i)
		}
	}

	if len(errs) > 0 {
		return invalidPolicy(errs)
	}
	return nil
}

// PathMode returns the path check mode, resolve by default
func (p *Policy) PathMode() string {
	if p.Paths.Check == "" {
		return "resolve"
	}
	return p.Paths.Check
}

// isVersion returns whether a value is a dotted version of digits
func isVersion(value string) bool {
	parts := strings.Split(value, ".")
	if len(parts) < 2 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		for _, ch := range part {
			if ch < '0' || ch > '9' {
				return false
			}
		}
	}
	return true
}

// TLSProtocols are the protocol names nginx accepts, oldest first
var TLSProtocols = []string{"SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}

// isTLSProtocol returns whether a value is a protocol name tls.min may use, compared without case as nginx does
func isTLSProtocol(value string) bool {
	for _, protocol := range TLSProtocols[1:] {
		if strings.EqualFold(value, protocol) {
			return true
		}
	}
	return false
}

// invalidPolicy returns an error listing a policy's problems, one per line
func invalidPolicy(problems []string) error {
	lines := textescape.Lines{"invalid policy:"}
	for _, problem := range problems {
		lines = append(lines, "  "+problem)
	}
	return lines
}
