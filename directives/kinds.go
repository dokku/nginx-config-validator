package directives

import (
	"bytes"
	_ "embed"
	"fmt"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Kind is what nginx does with an argument
type Kind string

// Argument kinds
const (
	// KindFilePath is a file or directory nginx opens
	KindFilePath Kind = "file-path"

	// KindLogPath is an access_log or error_log file
	KindLogPath Kind = "log-path"

	// KindLogTarget is a log target that is not a file: off, stderr, syslog: or memory:
	KindLogTarget Kind = "log-target"

	// KindCertData is a data: certificate or key value
	KindCertData Kind = "cert-data"

	// KindEngineKey is an engine: key value
	KindEngineKey Kind = "engine-key"

	// KindURISplit is a request uri nginx splits at the first ? of the evaluated value, so a ? from a variable moves
	// the split: try_files last arguments and error_page targets (ngx_http_split_args)
	KindURISplit Kind = "uri-split"

	// KindURIArgs is a request uri nginx splits at the first ? written in the config: rewrite replacements
	// (ngx_http_script_compile)
	KindURIArgs Kind = "uri-args"

	// KindIndexName is an index file name, or a uri starting with /
	KindIndexName Kind = "index-name"

	// KindURI is a request uri nginx does not split
	KindURI Kind = "uri"

	// KindNamedLocation is an @name location
	KindNamedLocation Kind = "named-location"

	// KindLocationPrefix is a prefix or exact location match
	KindLocationPrefix Kind = "location-prefix"

	// KindRegexCaptures is a regex that sets $1-$9
	KindRegexCaptures Kind = "regex-captures"

	// KindRegex is a regex that sets no captures
	KindRegex Kind = "regex"

	// KindHostName is a server name
	KindHostName Kind = "host-name"

	// KindAddress is a listen or connect address
	KindAddress Kind = "address"

	// KindSize is an nginx size
	KindSize Kind = "size"

	// KindTime is an nginx time
	KindTime Kind = "time"

	// KindRedirectURL is a URL sent to the client
	KindRedirectURL Kind = "redirect-url"

	// KindUpstreamURL is a connection nginx makes
	KindUpstreamURL Kind = "upstream-url"

	// KindLiteral is text nginx does not use as a path, uri or address
	KindLiteral Kind = "literal"

	// KindOpaque is code or other text no rule reads, such as a Lua block
	KindOpaque Kind = "opaque"
)

// Kinds are every argument kind
var Kinds = []Kind{
	KindFilePath, KindLogPath, KindLogTarget, KindCertData, KindEngineKey, KindURISplit, KindURIArgs, KindIndexName, KindURI,
	KindNamedLocation, KindLocationPrefix, KindRegexCaptures, KindRegex, KindHostName, KindAddress, KindSize, KindTime,
	KindRedirectURL, KindUpstreamURL, KindLiteral, KindOpaque,
}

// Categories are the hand-written tags rules subscribe to
var Categories = []string{
	"serve-path", "log-path", "cache-path", "read-file", "upstream", "scripting", "startup-code", "include", "store-toggle",
	"runtime-file",
}

// KindEntry is a directive's entry in data/argkinds.yaml
type KindEntry struct {
	// Args are the kinds of the positional arguments, in order
	Args []Kind `yaml:"args,omitempty"`

	// Rest is the kind of positional arguments past Args
	Rest Kind `yaml:"rest,omitempty"`

	// Params are the kinds of name=value arguments, by name
	Params map[string]Kind `yaml:"params,omitempty"`

	// Pick names a picker that chooses kinds from the argument values
	Pick string `yaml:"pick,omitempty"`

	// Category are the entry's tags
	Category []string `yaml:"category,omitempty"`

	// ByParent overrides the entry when the directive sits directly in the named block
	ByParent map[string]*KindEntry `yaml:"by_parent,omitempty"`

	// Source names the C source that reads the directive, as file:function
	Source string `yaml:"source"`

	// OutsideTables marks a directive from a module the tables are not generated from, which rules still check
	OutsideTables bool `yaml:"outside_tables,omitempty"`

	// HTTPMainOnly marks a directive outside the tables that its module only accepts at the top level of the http
	// block, so nothing inherits it
	HTTPMainOnly bool `yaml:"http_main_only,omitempty"`
}

// HTTPMainOnly returns whether argkinds.yaml marks a directive outside the tables as one its module only accepts at the
// top level of the http block
func HTTPMainOnly(name string) bool {
	entry, ok := kindEntries[name]
	return ok && entry.OutsideTables && entry.HTTPMainOnly
}

//go:embed argkinds.yaml
var argkindsYAML []byte

var kindEntries = func() map[string]*KindEntry {
	entries, err := parseKindEntries(argkindsYAML)
	if err != nil {
		panic(err)
	}
	return entries
}()

// parseKindEntries reads and validates argkinds.yaml
func parseKindEntries(data []byte) (map[string]*KindEntry, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	entries := map[string]*KindEntry{}
	if err := decoder.Decode(&entries); err != nil {
		return nil, fmt.Errorf("argkinds.yaml: %w", err)
	}
	for name, entry := range entries {
		if err := entry.validate(name); err != nil {
			return nil, err
		}
	}
	return entries, nil
}

// validate checks an entry's kinds, picker and categories
func (e *KindEntry) validate(name string) error {
	if e == nil {
		return fmt.Errorf("argkinds.yaml: %s has an empty entry", name)
	}
	known := map[Kind]bool{}
	for _, kind := range Kinds {
		known[kind] = true
	}
	check := func(kind Kind) error {
		if kind != "" && !known[kind] {
			return fmt.Errorf("argkinds.yaml: %s uses unknown kind %q", name, kind)
		}
		return nil
	}
	for _, kind := range e.Args {
		if err := check(kind); err != nil {
			return err
		}
	}
	if err := check(e.Rest); err != nil {
		return err
	}
	for _, kind := range e.Params {
		if err := check(kind); err != nil {
			return err
		}
	}
	if e.Pick != "" {
		if _, ok := pickers[e.Pick]; !ok {
			return fmt.Errorf("argkinds.yaml: %s uses unknown picker %q", name, e.Pick)
		}
	}
	for _, category := range e.Category {
		found := false
		for _, c := range Categories {
			found = found || c == category
		}
		if !found {
			return fmt.Errorf("argkinds.yaml: %s uses unknown category %q", name, category)
		}
	}
	for parent, override := range e.ByParent {
		if override.Source == "" {
			override.Source = e.Source
		}
		if err := override.validate(name + " in " + parent); err != nil {
			return err
		}
	}
	if e.Source == "" {
		return fmt.Errorf("argkinds.yaml: %s has no source", name)
	}
	return nil
}

// slotKinds are the kinds of directives read by nginx's generic slot handlers, which never take variables or paths
var slotKinds = map[string][]Kind{
	"ngx_conf_set_flag_slot":    {KindLiteral},
	"ngx_conf_set_num_slot":     {KindLiteral},
	"ngx_conf_set_enum_slot":    {KindLiteral},
	"ngx_conf_set_bitmask_slot": {KindLiteral},
	"ngx_conf_set_access_slot":  {KindLiteral},
	"ngx_conf_set_size_slot":    {KindSize},
	"ngx_conf_set_off_slot":     {KindSize},
	"ngx_conf_set_msec_slot":    {KindTime},
	"ngx_conf_set_sec_slot":     {KindTime},
	"ngx_conf_set_bufs_slot":    {KindLiteral, KindSize},
}

// Classified returns whether a directive name has kinds: a hand entry, or only definitions read by slot handlers
func Classified(name string) bool {
	if _, ok := kindEntries[name]; ok {
		return true
	}
	return slotOnly(name)
}

// slotOnly returns whether every definition of a name is read by a slot handler
func slotOnly(name string) bool {
	defs := Lookup(name)
	if len(defs) == 0 {
		return false
	}
	for _, d := range defs {
		if _, ok := slotKinds[d.Handler]; !ok {
			return false
		}
	}
	return true
}

// Unclassified returns the directive names in the tables that have no kinds, sorted
func Unclassified() []string {
	names := []string{}
	for _, name := range Names() {
		if !Classified(name) {
			names = append(names, name)
		}
	}
	return names
}

// Categorized returns whether a directive has a category tag
func Categorized(name string, category string) bool {
	entry, ok := kindEntries[name]
	if !ok {
		return false
	}
	for _, c := range entry.Category {
		if c == category {
			return true
		}
	}
	return false
}

// ArgKinds returns the kind of each argument of a directive in a block. A directive without kinds, from a module
// outside the tables, gets KindURI for every argument, so it is checked as strictly as a uri.
func ArgKinds(name string, parent string, args []string) []Kind {
	entry, ok := kindEntries[name]
	if !ok {
		if slotOnly(name) {
			return slotArgKinds(name, args)
		}
		return repeat(KindURI, len(args))
	}
	if override, ok := entry.ByParent[parent]; ok {
		entry = override
	}
	if entry.Pick != "" {
		return pickers[entry.Pick](args, entry)
	}
	return entry.positional(args)
}

// positional returns kinds from an entry's Args, Rest and Params. A position of Args whose kind is not literal keeps
// that kind even when its value looks like a name=value parameter, since nginx reads it positionally: the first
// argument of proxy_cache_path is the path, whatever it holds.
func (e *KindEntry) positional(args []string) []Kind {
	kinds := make([]Kind, len(args))
	position := 0
	for i, arg := range args {
		fixed := position < len(e.Args) && e.Args[position] != KindLiteral
		if name, _, ok := strings.Cut(arg, "="); ok && e.Params != nil && !fixed {
			if kind, ok := e.Params[name]; ok {
				kinds[i] = kind
				continue
			}
		}
		switch {
		case position < len(e.Args):
			kinds[i] = e.Args[position]
		case e.Rest != "":
			kinds[i] = e.Rest
		default:
			kinds[i] = KindURI
		}
		position++
	}
	return kinds
}

// slotArgKinds returns kinds for a directive read by a slot handler
func slotArgKinds(name string, args []string) []Kind {
	slot := slotKinds[Lookup(name)[0].Handler]
	kinds := make([]Kind, len(args))
	for i := range args {
		if i < len(slot) {
			kinds[i] = slot[i]
		} else {
			kinds[i] = slot[len(slot)-1]
		}
	}
	return kinds
}

// repeat returns n copies of a kind
func repeat(kind Kind, n int) []Kind {
	kinds := make([]Kind, n)
	for i := range kinds {
		kinds[i] = kind
	}
	return kinds
}

// HandEntries returns the names with hand entries, sorted
func HandEntries() []string {
	names := make([]string, 0, len(kindEntries))
	for name := range kindEntries {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
