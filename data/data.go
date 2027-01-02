// Package data holds the bundled tables the version-aware rules use: nginx deprecations, the nginx packages of
// Linux distributions, and nginx security advisories, and nginx's default TLS protocols per release for tls-floor.
// deprecations.json and tls-defaults.json are kept by hand. distros.json and cves.json are rebuilt by scheduled CI
// jobs.
package data

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"
	"unicode"
)

//go:embed deprecations.json
var deprecationsJSON []byte

//go:embed distros.json
var distrosJSON []byte

//go:embed cves.json
var cvesJSON []byte

//go:embed tls-defaults.json
var tlsDefaultsJSON []byte

// Deprecation is a directive, or a parameter of one, that nginx deprecated
type Deprecation struct {
	// Directive is the directive name
	Directive string `json:"directive"`

	// Parameter is the deprecated parameter, empty when the whole directive is deprecated. It matches an argument
	// equal to it or starting with it followed by "="
	Parameter string `json:"parameter,omitempty"`

	// DeprecatedSince is the first nginx release that deprecated it
	DeprecatedSince string `json:"deprecated_since"`

	// RemovedSince is the first nginx release that no longer accepts it, when known. Removed directives also come
	// from the directive tables
	RemovedSince string `json:"removed_since,omitempty"`

	// Replacement says what to use instead
	Replacement string `json:"replacement,omitempty"`

	// Source links to the nginx changelog entry, or the nginx commit when the changelog does not say
	Source string `json:"source"`
}

// Distro is one Linux distribution release and the nginx it packages in its own archives
type Distro struct {
	// Name is the policy's nginx.distro value, such as ubuntu-22.04
	Name string `json:"name"`

	// Image is the container image the table was read from, pinned by digest
	Image string `json:"image"`

	// Archives are the archive components counted
	Archives []string `json:"archives"`

	// NginxMin and NginxMax are the oldest and newest nginx releases the archives hold
	NginxMin string `json:"nginx_min"`
	NginxMax string `json:"nginx_max"`

	// Packages are the nginx packages read
	Packages []string `json:"packages"`

	// Modules are the directive table modules the packages build in or load, sorted
	Modules []string `json:"modules"`
}

// HasModule returns whether the distro packages a module
func (d Distro) HasModule(module string) bool {
	i := sort.SearchStrings(d.Modules, module)
	return i < len(d.Modules) && d.Modules[i] == module
}

// CVE is one nginx security advisory
type CVE struct {
	// ID is the CVE ID; advisories without one are left out of the table
	ID string `json:"id"`

	// Title is the advisory's title on nginx.org
	Title string `json:"title"`

	// Severity is nginx.org's severity, when the advisory gives one: major, medium or low
	Severity string `json:"severity,omitempty"`

	// Advisory links to the advisory, always over https
	Advisory string `json:"advisory,omitempty"`

	// Vulnerable are the affected releases, each a range such as 1.1.3-1.23.1 or a single release
	Vulnerable []string `json:"vulnerable"`

	// NotVulnerable are the fixed releases, each such as 1.31.11+, meaning that release and later ones of its branch;
	// the newest also covers every later release
	NotVulnerable []string `json:"not_vulnerable,omitempty"`
}

// KnownSeverity returns whether a value is one of the severities nginx.org uses
func KnownSeverity(value string) bool {
	return value == "major" || value == "medium" || value == "low"
}

// HasControl returns whether text holds a control character, a Unicode format character such as U+202E, or a line or
// paragraph separator, any of which could change how a finding prints
func HasControl(text string) bool {
	for _, r := range text {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Cf, r) {
			return true
		}
	}
	return false
}

// Tables are the data tables the version-aware rules read
type Tables struct {
	Deprecations []Deprecation
	Distros      []Distro
	CVEs         []CVE
}

// Distro returns a distro by name
func (t *Tables) Distro(name string) (Distro, bool) {
	for _, d := range t.Distros {
		if d.Name == name {
			return d, true
		}
	}
	return Distro{}, false
}

// DistroNames returns the names of the distros, sorted
func (t *Tables) DistroNames() []string {
	names := make([]string, 0, len(t.Distros))
	for _, d := range t.Distros {
		names = append(names, d.Name)
	}
	sort.Strings(names)
	return names
}

// Parse reads tables from the JSON of deprecations.json, distros.json and cves.json
func Parse(deprecations []byte, distros []byte, cves []byte) (*Tables, error) {
	t := &Tables{}
	if err := json.Unmarshal(deprecations, &t.Deprecations); err != nil {
		return nil, fmt.Errorf("deprecations: %w", err)
	}
	if err := json.Unmarshal(distros, &t.Distros); err != nil {
		return nil, fmt.Errorf("distros: %w", err)
	}
	if err := json.Unmarshal(cves, &t.CVEs); err != nil {
		return nil, fmt.Errorf("cves: %w", err)
	}
	for i := range t.Distros {
		sort.Strings(t.Distros[i].Modules)
	}
	return t, nil
}

var bundled = func() *Tables {
	t, err := Parse(deprecationsJSON, distrosJSON, cvesJSON)
	if err != nil {
		panic(fmt.Sprintf("the bundled data tables do not parse: %v", err))
	}
	return t
}()

// Bundled returns the tables built into the package
func Bundled() *Tables {
	return bundled
}

// TLSDefault is the protocols nginx enables when ssl_protocols, proxy_ssl_protocols, grpc_ssl_protocols or
// uwsgi_ssl_protocols is not set, from one release until the next entry's
type TLSDefault struct {
	// Since is the first release with these defaults
	Since string `json:"since"`

	// Protocols are the protocol names, oldest first
	Protocols []string `json:"protocols"`

	// Source links to the nginx commit that set them
	Source string `json:"source"`
}

// ParseTLSDefaults reads the JSON of tls-defaults.json
func ParseTLSDefaults(data []byte) ([]TLSDefault, error) {
	var defaults []TLSDefault
	if err := json.Unmarshal(data, &defaults); err != nil {
		return nil, fmt.Errorf("tls defaults: %w", err)
	}
	return defaults, nil
}

var bundledTLSDefaults = func() []TLSDefault {
	defaults, err := ParseTLSDefaults(tlsDefaultsJSON)
	if err != nil {
		panic(fmt.Sprintf("the bundled tls defaults do not parse: %v", err))
	}
	return defaults
}()

// TLSDefaults returns nginx's default protocols per release, oldest release first
func TLSDefaults() []TLSDefault {
	return append([]TLSDefault{}, bundledTLSDefaults...)
}
