package directives

import "strings"

// BuiltinVariable is one ngx_http_variable_t or ngx_stream_variable_t entry: a variable nginx itself defines
type BuiltinVariable struct {
	// Name is the variable name, or the prefix for a prefix variable such as http_
	Name string

	// Module is the defining module, such as http_variables or http_upstream
	Module string

	// Stream is set for stream variables, and unset for http variables
	Stream bool

	// Prefix is set for variables that stand for every name starting with Name
	Prefix bool

	// Changeable is set for variables that set and map may take over
	Changeable bool

	// Ranges are the nginx versions that define it, oldest first
	Ranges []VersionRange
}

// fixedVariables holds the exact, non-changeable built-in variables by subsystem and name
var fixedVariables = func() map[bool]map[string][]BuiltinVariable {
	m := map[bool]map[string][]BuiltinVariable{false: {}, true: {}}
	for _, v := range builtinVariables {
		if v.Prefix || v.Changeable {
			continue
		}
		m[v.Stream][v.Name] = append(m[v.Stream][v.Name], v)
	}
	return m
}()

// FixedVariable returns whether nginx defines a variable under exactly this name, not as a prefix, and does not let
// set or map take it over, in every release from minVersion to the latest read; empty means every release, and a
// minVersion newer than every release read means the latest. Names
// are compared without case, as nginx does. Every other variable may be defined, or taken over, by a map in any
// config nginx loads.
func FixedVariable(name string, stream bool, minVersion string) bool {
	entries := fixedVariables[stream][strings.ToLower(name)]
	if len(entries) == 0 {
		return false
	}
	min, err := ParseVersion(minVersion)
	if minVersion != "" && err != nil {
		return false
	}
	versions := []string{}
	for _, version := range NginxVersions() {
		if minVersion != "" {
			v, _ := ParseVersion(version)
			if CompareVersions(v, min) < 0 {
				continue
			}
		}
		versions = append(versions, version)
	}
	if len(versions) == 0 {
		all := NginxVersions()
		versions = all[len(all)-1:]
	}
	for _, version := range versions {
		found := false
		for _, entry := range entries {
			if (Definition{Ranges: entry.Ranges}).InVersion(version) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// BuiltinName returns whether nginx defines a variable under this name in any release read, either exactly, changeable
// or not, or as a prefix variable such as http_ that stands for every name starting with it. Names are compared
// without case, as nginx does.
func BuiltinName(name string, stream bool) bool {
	lower := strings.ToLower(name)
	for _, v := range builtinVariables {
		if v.Stream != stream {
			continue
		}
		if v.Prefix && strings.HasPrefix(lower, v.Name) || !v.Prefix && lower == v.Name {
			return true
		}
	}
	return false
}
