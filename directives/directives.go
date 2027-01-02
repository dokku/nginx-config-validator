// Package directives holds the nginx directive tables, generated from the ngx_command_t arrays in nginx and
// module source code by internal/generate.
package directives

//go:generate bash ../internal/generate/generate.sh

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/dokku/nginx-config-validator/internal/textescape"
)

// Definition is one ngx_command_t entry: a directive as one module defines it
type Definition struct {
	// Name is the directive name
	Name string

	// Module is the defining module, such as core, http_core, http_ssl, lua or njs
	Module string

	// Flags are the NGX_*_CONF and NGX_CONF_* flags of the entry
	Flags []string

	// Handler is the C function that reads the directive, such as ngx_conf_set_size_slot
	Handler string

	// Ranges are the nginx versions that define it, oldest first, or nil for third-party modules,
	// whose tables are read from one commit
	Ranges []VersionRange
}

// VersionRange is an inclusive range of nginx releases; an empty To means the latest release read
type VersionRange struct {
	From string
	To   string
}

// blockFlags maps the NGX_*_CONF flags to the blocks a directive may appear in
var blockFlags = map[string][]string{
	"NGX_MAIN_CONF":         {"main"},
	"NGX_DIRECT_CONF":       {},
	"NGX_ANY_CONF":          {"main", "events", "http", "server", "location", "upstream", "if", "limit_except", "stream", "stream.server", "stream.upstream", "mail", "mail.server"},
	"NGX_EVENT_CONF":        {"events"},
	"NGX_HTTP_MAIN_CONF":    {"http"},
	"NGX_HTTP_SRV_CONF":     {"server"},
	"NGX_HTTP_LOC_CONF":     {"location"},
	"NGX_HTTP_UPS_CONF":     {"upstream"},
	"NGX_HTTP_SIF_CONF":     {"server.if"},
	"NGX_HTTP_LIF_CONF":     {"location.if"},
	"NGX_HTTP_LMT_CONF":     {"limit_except"},
	"NGX_STREAM_MAIN_CONF":  {"stream"},
	"NGX_STREAM_SRV_CONF":   {"stream.server"},
	"NGX_STREAM_UPS_CONF":   {"stream.upstream"},
	"NGX_MAIL_MAIN_CONF":    {"mail"},
	"NGX_MAIL_SRV_CONF":     {"mail.server"},
	"NGX_HTTP_LOC_CONF_ANY": {"location"},
}

// Blocks returns the blocks a definition may appear in
func (d Definition) Blocks() []string {
	seen := map[string]bool{}
	blocks := []string{}
	for _, flag := range d.Flags {
		for _, block := range blockFlags[flag] {
			if !seen[block] {
				seen[block] = true
				blocks = append(blocks, block)
			}
		}
	}
	sort.Strings(blocks)
	return blocks
}

// IsBlock returns whether the directive takes a block
func (d Definition) IsBlock() bool {
	for _, flag := range d.Flags {
		if flag == "NGX_CONF_BLOCK" {
			return true
		}
	}
	return false
}

// InVersion returns whether the definition exists in an nginx version. Third-party definitions exist in every version.
func (d Definition) InVersion(version string) bool {
	if d.Ranges == nil {
		return true
	}
	v, err := ParseVersion(version)
	if err != nil {
		return false
	}
	for _, r := range d.Ranges {
		from, _ := ParseVersion(r.From)
		if CompareVersions(v, from) < 0 {
			continue
		}
		if r.To == "" {
			return true
		}
		to, _ := ParseVersion(r.To)
		if CompareVersions(v, to) <= 0 {
			return true
		}
	}
	return false
}

var byName = func() map[string][]Definition {
	m := map[string][]Definition{}
	for _, d := range definitions {
		m[d.Name] = append(m[d.Name], d)
	}
	return m
}()

// Lookup returns every definition of a directive name
func Lookup(name string) []Definition {
	return byName[name]
}

// Names returns every directive name in the tables, sorted
func Names() []string {
	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// All returns every definition in the tables
func All() []Definition {
	return append([]Definition{}, definitions...)
}

// NginxVersions returns the nginx releases the tables were read from, oldest first
func NginxVersions() []string {
	return append([]string{}, nginxVersions...)
}

// LatestVersion returns the newest nginx release the tables were read from
func LatestVersion() string {
	return nginxVersions[len(nginxVersions)-1]
}

// ModuleSources returns the third-party modules the tables were read from, with their commits
func ModuleSources() []string {
	return append([]string{}, moduleSources...)
}

// ParseVersion parses a dotted version such as 1.24.0
func ParseVersion(value string) ([]int, error) {
	parts := strings.Split(value, ".")
	version := make([]int, len(parts))
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("invalid version %s", textescape.Quote(value))
		}
		version[i] = n
	}
	return version, nil
}

// CompareVersions returns -1, 0 or 1 as a is older than, the same as, or newer than b
func CompareVersions(a []int, b []int) int {
	for i := 0; i < len(a) || i < len(b); i++ {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}
