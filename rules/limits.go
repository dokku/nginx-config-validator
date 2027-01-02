package rules

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/dokku/nginx-config-validator/directives"
	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/units"
)

func init() {
	register(zoneSize, sizeLimit, timeoutRange)
}

// limitRule is a rule that looks at the statements it subscribes to, then once at what it recorded from them
type limitRule struct {
	meta      Meta
	statement func(c *Context, n *Node)
	finish    func(c *Context)
}

// Meta returns the rule's metadata
func (r limitRule) Meta() Meta {
	return r.meta
}

// Statement checks one statement
func (r limitRule) Statement(c *Context, n *Node) {
	countVisit(r.meta.ID + ".statement")
	r.statement(c, n)
}

// Finish checks the totals recorded from the statements
func (r limitRule) Finish(c *Context) {
	if c.Stopped() || r.finish == nil {
		return
	}
	r.finish(c)
}

// cachePathDirectives are the directives that declare a cache, with a keys_zone= zone and a max_size= parameter
var cachePathDirectives = []string{"proxy_cache_path", "fastcgi_cache_path", "scgi_cache_path", "uwsgi_cache_path"}

// realZero are the directives where 0 is a real value nginx documents: it turns the setting off, or is its default, with
// less use of memory, disk or connections than any other value, so a 0 there is allowed under a cap. They are the
// *_max_temp_file_size directives, where 0 turns temporary files off; keepalive_timeout, where it turns keep-alive
// connections off; postpone_output, read_ahead, send_lowat and the *_send_lowat directives, where it turns the setting
// off; and auth_delay, keepalive_min_timeout and smtp_greeting_delay, where it is the default of no delay. Every other
// directive may read 0 as no limit, as sendfile_max_chunk, srcache_store_max_size, the *_limit_rate and the
// *_next_upstream_timeout directives do, so a 0 is refused under a cap: a directive missing from this list fails closed
var realZero = map[string]bool{
	"proxy_max_temp_file_size":   true,
	"fastcgi_max_temp_file_size": true,
	"uwsgi_max_temp_file_size":   true,
	"scgi_max_temp_file_size":    true,
	"keepalive_timeout":          true,
	"postpone_output":            true,
	"read_ahead":                 true,
	"send_lowat":                 true,
	"proxy_send_lowat":           true,
	"fastcgi_send_lowat":         true,
	"tunnel_send_lowat":          true,
	"lua_socket_send_lowat":      true,
	"auth_delay":                 true,
	"keepalive_min_timeout":      true,
	"smtp_greeting_delay":        true,
}

// slotKinds maps a directive name and the block it is in to how nginx reads it, from the handlers of its definitions
type slotKinds map[string]map[string]string

// sizeKinds and timeKinds are the directives limits.sizes and limits.timeouts can cap, by block, with the kind of
// value policy.SizeHandlers and policy.TimeHandlers give their handler
var sizeKinds, timeKinds = buildSlotKinds(policy.SizeHandlers), buildSlotKinds(policy.TimeHandlers)

// buildSlotKinds indexes the directive tables by name and block for the definitions one of the handlers reads
func buildSlotKinds(handlers map[string]string) slotKinds {
	kinds := slotKinds{}
	for _, d := range directives.All() {
		kind, ok := handlers[d.Handler]
		if !ok {
			continue
		}
		if kinds[d.Name] == nil {
			kinds[d.Name] = map[string]string{}
		}
		for _, block := range d.Blocks() {
			kinds[d.Name][block] = kind
		}
	}
	return kinds
}

// slotNames returns the directive names of a slot index, sorted
func slotNames(kinds slotKinds) []string {
	names := make([]string, 0, len(kinds))
	for name := range kinds {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// slotKind returns how nginx reads a statement where it is, or empty when the index has no definition for its block.
// Statements in upstream blocks are not capped: keepalive_timeout there is the idle timeout of upstream connections,
// a different setting from the keepalive_timeout of http, server and location
func slotKind(c *Context, n *Node, kinds slotKinds) string {
	block, ok := BlockContext(c, n)
	if !ok || block == "upstream" || block == "stream.upstream" {
		return ""
	}
	return kinds[n.Name()][block]
}

// zoneDecl is one shared memory zone a directive declares
type zoneDecl struct {
	// name is the zone's name
	name string
	// size is the zone's size as written
	size string
	// param is the argument or arguments that declare it, for messages
	param string
}

// zonesOf returns the shared memory zones a statement declares with a size, as the directive's handler in nginx or
// the module reads them. A zone named without a size, such as zone NAME in an upstream, declares no memory of its own
func zonesOf(c *Context, n *Node) []zoneDecl {
	args := n.Args()
	zones := []zoneDecl{}
	prefixed := func(from int, prefix string) {
		for _, arg := range args[min(from, len(args)):] {
			if rest, ok := strings.CutPrefix(arg, prefix); ok {
				name, size, _ := strings.Cut(rest, ":")
				zones = append(zones, zoneDecl{name: name, size: size, param: arg})
			}
		}
	}
	switch n.Name() {
	case "proxy_cache_path", "fastcgi_cache_path", "scgi_cache_path", "uwsgi_cache_path":
		prefixed(1, "keys_zone=")
	case "limit_req_zone", "limit_conn_zone", "js_shared_dict_zone":
		prefixed(0, "zone=")
	case "sticky":
		if len(args) > 0 && args[0] == "learn" {
			prefixed(1, "zone=")
		}
	case "ssl_session_cache", "ssl_ocsp_cache":
		prefixed(0, "shared:")
	case "zone":
		if Parent(c, n) == "upstream" && len(args) == 2 {
			zones = append(zones, zoneDecl{name: args[0], size: args[1], param: args[0] + " " + args[1]})
		}
	case "lua_shared_dict":
		if len(args) == 2 {
			zones = append(zones, zoneDecl{name: args[0], size: args[1], param: args[0] + " " + args[1]})
		}
	}
	return zones
}

// zoneTotals are the zones a check has seen, each counted once by directive and name with its largest size
type zoneTotals struct {
	order []string
	sizes map[string]int64
	nodes map[string]*Node
	names map[string]string
}

var zoneSize = limitRule{
	meta: Meta{
		ID:            "zone-size",
		Risk:          policy.RiskMedium,
		DefaultAction: policy.ActionRefuse,
		Summary:       "Shared memory zones larger than limits.zones allows for their directive, or more in total than limits.zones_total; without those limits the rule finds nothing",
		Subscribes:    append([]string{}, policy.ZoneDirectives...),
	},
	statement: func(c *Context, n *Node) {
		limits := c.Policy.Limits
		if !Checked(n) || limits == nil || (len(limits.Zones) == 0 && limits.ZonesTotal == "") {
			return
		}
		directive := n.Name()
		limitText, limited := limits.Zones[directive]
		limit, _ := units.ParseSize(limitText)
		if !limited && limits.ZonesTotal == "" {
			return
		}
		for _, zone := range zonesOf(c, n) {
			countVisit("zone-size.zone")
			setting := "limits.zones_total"
			if limited {
				setting = "limits.zones." + directive
			}
			size, ok := readSize(c, n, directive+" "+zone.param, zone.size, setting)
			if !ok {
				continue
			}
			if limited && size > limit {
				c.Report(n, "%s %s declares the zone %s of %s, above limits.zones.%s %s; raise limits.zones.%s to allow it", directive, zone.param, zone.name, zone.size, directive, limitText, directive)
			}
			if limits.ZonesTotal != "" {
				recordZone(c, n, directive, zone.name, size)
			}
		}
	},
	finish: func(c *Context) {
		limits := c.Policy.Limits
		totals, ok := c.Data["zone-size.zones"].(*zoneTotals)
		if limits == nil || limits.ZonesTotal == "" || !ok {
			return
		}
		limit, _ := units.ParseSize(limits.ZonesTotal)
		var sum int64
		for i, key := range totals.order {
			countVisit("zone-size.total")
			if i%contextCheckEvery == 0 && c.Stopped() {
				return
			}
			sum = addSize(sum, totals.sizes[key])
			if sum > limit {
				n := totals.nodes[key]
				c.Report(n, "%s declares the zone %s, which brings the shared memory the config declares to %s, above limits.zones_total %s; raise limits.zones_total to allow it", n.Name(), totals.names[key], formatSize(sum), limits.ZonesTotal)
				return
			}
		}
	},
}

// contextCheckEvery is how many recorded entries a rule's Finish looks at between checks of c.Stopped
const contextCheckEvery = 256

// recordZone counts a zone toward limits.zones_total once per directive and name, keeping its largest size
func recordZone(c *Context, n *Node, directive string, name string, size int64) {
	totals, ok := c.Data["zone-size.zones"].(*zoneTotals)
	if !ok {
		totals = &zoneTotals{sizes: map[string]int64{}, nodes: map[string]*Node{}, names: map[string]string{}}
		c.Data["zone-size.zones"] = totals
	}
	key := directive + "\x00" + name
	previous, seen := totals.sizes[key]
	if !seen {
		totals.order = append(totals.order, key)
		totals.names[key] = name
	}
	if !seen || size > previous {
		totals.sizes[key] = size
		totals.nodes[key] = n
	}
}

// cacheSize is one cache's max_size=, counted toward limits.cache_max_size_total
type cacheSize struct {
	n    *Node
	size int64
}

var sizeLimit = limitRule{
	meta: Meta{
		ID:            "size-limit",
		Risk:          policy.RiskMedium,
		DefaultAction: policy.ActionRefuse,
		Summary:       "Body, buffer and cache sizes above limits.sizes, and caches above limits.cache_max_size_total in total; without those limits the rule finds nothing",
		Subscribes:    append(slotNames(sizeKinds), cachePathDirectives...),
	},
	statement: func(c *Context, n *Node) {
		limits := c.Policy.Limits
		args := n.Args()
		if !Checked(n) || limits == nil || len(args) == 0 {
			return
		}
		directive := n.Name()
		if strings.HasSuffix(directive, "_cache_path") {
			checkCacheMaxSize(c, n)
			return
		}
		limitText, ok := limits.Sizes[directive]
		if !ok {
			return
		}
		kind := slotKind(c, n, sizeKinds)
		if kind == "" {
			return
		}
		limit, _ := units.ParseSize(limitText)
		setting := "limits.sizes." + directive
		value := directive + " " + strings.Join(args, " ")
		var size int64
		switch kind {
		case "bufs":
			if len(args) != 2 {
				return
			}
			count, ok := readCount(c, n, value, args[0], setting)
			if !ok {
				return
			}
			each, ok := readSize(c, n, value, args[1], setting)
			if !ok {
				return
			}
			size = mulSize(count, each)
		default:
			size, ok = readSize(c, n, value, args[0], setting)
			if !ok {
				return
			}
		}
		if directive == "client_max_body_size" && size == 0 {
			c.Report(n, "%s turns off nginx's limit on request bodies, and limits.sizes.client_max_body_size is %s; set a size up to it, or raise limits.sizes.client_max_body_size and set that size", value, limitText)
			return
		}
		if size == 0 && !realZero[directive] {
			c.Report(n, "%s may mean no limit, as 0 does for many nginx directives, so it cannot be checked against %s %s; set a size up to it, or remove %s to allow it", value, setting, limitText, setting)
			return
		}
		if size > limit {
			c.Report(n, "%s is %s, above %s %s; raise %s to allow it", value, formatSize(size), setting, limitText, setting)
		}
	},
	finish: func(c *Context) {
		limits := c.Policy.Limits
		caches, ok := c.Data["size-limit.caches"].([]cacheSize)
		if limits == nil || limits.CacheMaxSizeTotal == "" || !ok {
			return
		}
		limit, _ := units.ParseSize(limits.CacheMaxSizeTotal)
		var sum int64
		for i, cache := range caches {
			countVisit("size-limit.total")
			if i%contextCheckEvery == 0 && c.Stopped() {
				return
			}
			sum = addSize(sum, cache.size)
			if sum > limit {
				c.Report(cache.n, "%s %s brings the max_size= of the config's caches to %s, above limits.cache_max_size_total %s; raise limits.cache_max_size_total to allow it", cache.n.Name(), cache.n.Args()[0], formatSize(sum), limits.CacheMaxSizeTotal)
				return
			}
		}
	},
}

// checkCacheMaxSize checks the max_size= parameter of a *_cache_path directive against limits.sizes.max_size, and
// records it for limits.cache_max_size_total. Without max_size= nginx lets the cache grow without limit, so a cache
// without it is refused when either limit is set
func checkCacheMaxSize(c *Context, n *Node) {
	limits := c.Policy.Limits
	limitText, limited := limits.Sizes["max_size"]
	if !limited && limits.CacheMaxSizeTotal == "" {
		return
	}
	setting := "limits.cache_max_size_total"
	if limited {
		setting = "limits.sizes.max_size"
	}
	path := n.Args()[0]
	param := ""
	for _, arg := range n.Args()[1:] {
		if strings.HasPrefix(arg, "max_size=") {
			param = arg
		}
	}
	if param == "" {
		c.Report(n, "%s %s has no max_size=, so nginx lets the cache grow without limit; add a max_size= that %s allows", n.Name(), path, setting)
		return
	}
	size, ok := readSize(c, n, n.Name()+" "+path+" "+param, strings.TrimPrefix(param, "max_size="), setting)
	if !ok {
		return
	}
	if limited {
		limit, _ := units.ParseSize(limitText)
		if size > limit {
			c.Report(n, "%s %s has %s, above limits.sizes.max_size %s; raise limits.sizes.max_size to allow it", n.Name(), path, param, limitText)
		}
	}
	if limits.CacheMaxSizeTotal != "" {
		caches, _ := c.Data["size-limit.caches"].([]cacheSize)
		c.Data["size-limit.caches"] = append(caches, cacheSize{n: n, size: size})
	}
}

var timeoutRange = limitRule{
	meta: Meta{
		ID:            "timeout-range",
		Risk:          policy.RiskLow,
		DefaultAction: policy.ActionRefuse,
		Summary:       "Timeouts outside the range limits.timeouts sets for their directive; without it the rule finds nothing",
		Subscribes:    slotNames(timeKinds),
	},
	statement: func(c *Context, n *Node) {
		limits := c.Policy.Limits
		args := n.Args()
		if !Checked(n) || limits == nil || len(args) == 0 {
			return
		}
		directive := n.Name()
		bounds, ok := limits.Timeouts[directive]
		if !ok {
			return
		}
		kind := slotKind(c, n, timeKinds)
		if kind == "" {
			return
		}
		setting := "limits.timeouts." + directive
		value := directive + " " + args[0]
		if strings.Contains(args[0], "$") {
			c.Report(n, "%s uses a variable, which cannot be checked against %s; use a fixed time, or remove %s to allow it", value, setting, setting)
			return
		}
		var timeout int64
		var err error
		if kind == "sec" {
			timeout, err = units.ParseSec(args[0])
			timeout = mulSize(timeout, 1000)
		} else {
			timeout, err = units.ParseMsec(args[0])
		}
		if err != nil {
			c.Report(n, "%s is not a time the rule can read, so it cannot be checked against %s; use a time such as 60s, or remove %s to allow it", value, setting, setting)
			return
		}
		if bounds.Max != "" && timeout == 0 && !realZero[directive] {
			c.Report(n, "%s may mean no limit, as 0 does for many nginx directives, so it cannot be checked against %s.max %s; set a time up to it, or remove %s.max to allow it", value, setting, bounds.Max, setting)
			return
		}
		if bounds.Min != "" {
			if minimum, err := units.ParseMillis(bounds.Min); err == nil && timeout < minimum {
				c.Report(n, "%s is below %s.min %s; lower %s.min to allow it", value, setting, bounds.Min, setting)
			}
		}
		if bounds.Max != "" {
			if maximum, err := units.ParseMillis(bounds.Max); err == nil && timeout > maximum {
				c.Report(n, "%s is above %s.max %s; raise %s.max to allow it", value, setting, bounds.Max, setting)
			}
		}
	},
}

// readSize reads a size a limit applies to, reporting a variable or a value it cannot read, since neither can be
// checked against the limit
func readSize(c *Context, n *Node, value string, size string, setting string) (int64, bool) {
	if strings.Contains(size, "$") {
		c.Report(n, "%s uses a variable, which cannot be checked against %s; use a fixed size, or remove %s to allow it", value, setting, setting)
		return 0, false
	}
	parsed, err := units.ParseSize(size)
	if err != nil {
		c.Report(n, "%s has a size the rule cannot read, so it cannot be checked against %s; use a size such as 10m, or remove %s to allow it", value, setting, setting)
		return 0, false
	}
	return parsed, true
}

// readCount reads the number of buffers a limit applies to, as nginx's ngx_atoi reads it
func readCount(c *Context, n *Node, value string, count string, setting string) (int64, bool) {
	if strings.Contains(count, "$") {
		c.Report(n, "%s uses a variable, which cannot be checked against %s; use a fixed number, or remove %s to allow it", value, setting, setting)
		return 0, false
	}
	if count == "" || strings.Trim(count, "0123456789") != "" {
		c.Report(n, "%s has a number of buffers the rule cannot read, so it cannot be checked against %s; use a number such as 8, or remove %s to allow it", value, setting, setting)
		return 0, false
	}
	parsed, err := units.ParseSize(count)
	if err != nil {
		parsed = math.MaxInt64
	}
	return parsed, true
}

// addSize adds two sizes, stopping at the largest int64 instead of overflowing
func addSize(a int64, b int64) int64 {
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

// mulSize multiplies two sizes, stopping at the largest int64 instead of overflowing
func mulSize(a int64, b int64) int64 {
	if a != 0 && b > math.MaxInt64/a {
		return math.MaxInt64
	}
	return a * b
}

// formatSize writes a size in the largest nginx unit that divides it, or says it is too large to count when it
// reached the largest int64
func formatSize(size int64) string {
	if size == math.MaxInt64 {
		return "more than can be counted"
	}
	for _, unit := range []struct {
		suffix string
		bytes  int64
	}{{"g", 1 << 30}, {"m", 1 << 20}, {"k", 1 << 10}} {
		if size >= unit.bytes && size%unit.bytes == 0 {
			return fmt.Sprintf("%d%s", size/unit.bytes, unit.suffix)
		}
	}
	return fmt.Sprintf("%d", size)
}
