// Command generate writes the directive tables from the ngx_command_t arrays in nginx and module source code, and
// the built-in variable table from the ngx_http_variable_t and ngx_stream_variable_t arrays in nginx.
//
// It reads nginx from a git clone, every release tag from -since on, and each module from a git clone at its
// checked-out commit:
//
//	go run ./internal/generate -nginx /src/nginx -module lua=/src/lua-nginx-module -out directives/table.gen.go
package main

import (
	"bytes"
	"flag"
	"fmt"
	"go/format"
	"os"
	"os/exec"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// moduleFlags collects repeated -module name=dir flags
type moduleFlags []string

func (m *moduleFlags) String() string     { return strings.Join(*m, ",") }
func (m *moduleFlags) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	nginxDir := flag.String("nginx", "", "git clone of nginx")
	since := flag.String("since", "1.18.0", "oldest nginx release to read")
	out := flag.String("out", "directives/table.gen.go", "file to write")
	variablesOut := flag.String("variables-out", "directives/variables.gen.go", "variable table to write")
	var modules moduleFlags
	flag.Var(&modules, "module", "name=dir of a third-party module's git clone, repeatable")
	flag.Parse()

	if *nginxDir == "" {
		fmt.Fprintln(os.Stderr, "-nginx is required")
		os.Exit(2)
	}

	table, variables, versions, err := readNginx(*nginxDir, *since)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	sources := []string{}
	for _, spec := range modules {
		name, dir, ok := strings.Cut(spec, "=")
		if !ok {
			fmt.Fprintf(os.Stderr, "invalid -module %q\n", spec)
			os.Exit(2)
		}
		commit, err := readModule(table, name, dir)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		sources = append(sources, fmt.Sprintf("%s at %s", name, commit))
	}

	code, err := render(table, versions, sources)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out, code, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	code, err = renderVariables(variables, versions)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(*variablesOut, code, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// variable is one ngx_http_variable_t or ngx_stream_variable_t entry
type variable struct {
	Name       string
	Module     string
	Stream     bool
	Prefix     bool
	Changeable bool
}

// key identifies a variable across versions
func (v variable) key() string {
	return fmt.Sprintf("%s\x00%s\x00%t\x00%t\x00%t", v.Name, v.Module, v.Stream, v.Prefix, v.Changeable)
}

// variableEntry is a variable with the nginx versions that have it
type variableEntry struct {
	variable
	versions []string
}

// definition is one ngx_command_t entry
type definition struct {
	Name    string
	Module  string
	Flags   []string
	Handler string
}

// key identifies a definition across versions
func (d definition) key() string {
	return d.Name + "\x00" + d.Module + "\x00" + strings.Join(d.Flags, "|") + "\x00" + d.Handler
}

// entry is a definition with the nginx versions that have it; versions is nil for third-party modules
type entry struct {
	definition
	versions []string
}

// readNginx reads every release tag from since on and returns the definitions and variables with the versions that
// have each
func readNginx(dir string, since string) (map[string]*entry, map[string]*variableEntry, []string, error) {
	output, err := git(dir, "tag", "--list", "release-*")
	if err != nil {
		return nil, nil, nil, err
	}

	minimum, err := parseVersion(since)
	if err != nil {
		return nil, nil, nil, err
	}

	tags := []string{}
	for _, tag := range strings.Fields(output) {
		version, err := parseVersion(strings.TrimPrefix(tag, "release-"))
		if err != nil || compareVersions(version, minimum) < 0 {
			continue
		}
		tags = append(tags, tag)
	}
	sort.Slice(tags, func(i, j int) bool {
		a, _ := parseVersion(strings.TrimPrefix(tags[i], "release-"))
		b, _ := parseVersion(strings.TrimPrefix(tags[j], "release-"))
		return compareVersions(a, b) < 0
	})
	if len(tags) == 0 {
		return nil, nil, nil, fmt.Errorf("no release tags from %s on in %s", since, dir)
	}

	table := map[string]*entry{}
	variables := map[string]*variableEntry{}
	versions := []string{}
	for _, tag := range tags {
		version := strings.TrimPrefix(tag, "release-")
		versions = append(versions, version)

		files, err := git(dir, "ls-tree", "-r", "--name-only", tag, "src")
		if err != nil {
			return nil, nil, nil, err
		}
		for _, file := range strings.Fields(files) {
			if !strings.HasSuffix(file, ".c") {
				continue
			}
			source, err := git(dir, "show", tag+":"+file)
			if err != nil {
				return nil, nil, nil, err
			}
			for _, v := range append(parseVariables(source, moduleName(file)), parseAddedVariables(source, moduleName(file))...) {
				existing, ok := variables[v.key()]
				if !ok {
					existing = &variableEntry{variable: v}
					variables[v.key()] = existing
				}
				if len(existing.versions) == 0 || existing.versions[len(existing.versions)-1] != version {
					existing.versions = append(existing.versions, version)
				}
			}
			for _, def := range parseCommands(source, moduleName(file)) {
				existing, ok := table[def.key()]
				if !ok {
					existing = &entry{definition: def}
					table[def.key()] = existing
				}
				if len(existing.versions) == 0 || existing.versions[len(existing.versions)-1] != version {
					existing.versions = append(existing.versions, version)
				}
			}
		}
	}
	return table, variables, versions, nil
}

// readModule reads a third-party module at its checked-out commit and returns the commit. Sources in test
// directories are skipped
func readModule(table map[string]*entry, name string, dir string) (string, error) {
	commit, err := git(dir, "rev-parse", "HEAD")
	if err != nil {
		return "", err
	}
	files, err := git(dir, "ls-files", "*.c")
	if err != nil {
		return "", err
	}
	for _, file := range strings.Fields(files) {
		if testSource(file) {
			continue
		}
		source, err := os.ReadFile(path.Join(dir, file))
		if err != nil {
			return "", err
		}
		for _, def := range parseCommands(string(source), name) {
			if _, ok := table[def.key()]; !ok {
				table[def.key()] = &entry{definition: def}
			}
		}
	}
	return strings.TrimSpace(commit), nil
}

// testSource returns whether a module source file sits in a test directory, t, test or tests at any depth, such as
// lua-nginx-module's t/data, whose C sources build test-only modules that no build of the module has
func testSource(file string) bool {
	for _, dir := range strings.Split(path.Dir(file), "/") {
		if dir == "t" || dir == "test" || dir == "tests" {
			return true
		}
	}
	return false
}

// moduleName returns the module name for an nginx source file, such as http_ssl for src/http/modules/ngx_http_ssl_module.c
func moduleName(file string) string {
	base := strings.TrimSuffix(path.Base(file), ".c")
	base = strings.TrimPrefix(base, "ngx_")
	base = strings.TrimSuffix(base, "_module")
	return base
}

var (
	commandsArray  = regexp.MustCompile(`ngx_command_t\s+\w+\s*\[\s*\]\s*=\s*\{`)
	variablesArray = regexp.MustCompile(`ngx_(http|stream)_variable_t\s+\w+\s*\[\s*\]\s*=\s*\{`)
	stringName     = regexp.MustCompile(`^ngx_string\(\s*"([^"]+)"\s*\)$`)
	comments       = regexp.MustCompile(`(?s)/\*.*?\*/|//[^\n]*`)
	preprocessor   = regexp.MustCompile(`(?m)^\s*#.*$`)
	namedString    = regexp.MustCompile(`static\s+ngx_str_t\s+(\w+)\s*=\s*ngx_string\(\s*"([^"]+)"\s*\)`)
	addVariable    = regexp.MustCompile(`ngx_(http|stream)_add_variable\(\s*cf\s*,\s*&(\w+)\s*,([^;]*)\)\s*;`)
)

// parseCommands returns the entries of every ngx_command_t array in a C source file
func parseCommands(source string, module string) []definition {
	source = comments.ReplaceAllString(source, "")
	source = preprocessor.ReplaceAllString(source, "")

	definitions := []definition{}
	for _, loc := range commandsArray.FindAllStringIndex(source, -1) {
		body, ok := balanced(source[loc[1]-1:])
		if !ok {
			continue
		}
		for _, item := range topLevelBlocks(body) {
			fields := splitTopLevel(item, ',')
			if len(fields) < 3 {
				continue
			}
			match := stringName.FindStringSubmatch(strings.TrimSpace(fields[0]))
			if match == nil {
				continue
			}
			flags := []string{}
			for _, flag := range strings.Split(fields[1], "|") {
				if flag = strings.TrimSpace(flag); flag != "" {
					flags = append(flags, flag)
				}
			}
			definitions = append(definitions, definition{
				Name:    match[1],
				Module:  module,
				Flags:   flags,
				Handler: strings.TrimSpace(fields[2]),
			})
		}
	}
	return definitions
}

// parseVariables returns the entries of every ngx_http_variable_t and ngx_stream_variable_t array in a C source file
func parseVariables(source string, module string) []variable {
	source = comments.ReplaceAllString(source, "")
	source = preprocessor.ReplaceAllString(source, "")

	variables := []variable{}
	for _, match := range variablesArray.FindAllStringSubmatchIndex(source, -1) {
		stream := source[match[2]:match[3]] == "stream"
		body, ok := balanced(source[match[1]-1:])
		if !ok {
			continue
		}
		for _, item := range topLevelBlocks(body) {
			fields := splitTopLevel(item, ',')
			if len(fields) < 5 {
				continue
			}
			name := stringName.FindStringSubmatch(strings.TrimSpace(fields[0]))
			if name == nil {
				continue
			}
			variables = append(variables, variable{
				Name:       name[1],
				Module:     module,
				Stream:     stream,
				Prefix:     strings.Contains(fields[4], "_VAR_PREFIX"),
				Changeable: strings.Contains(fields[4], "_VAR_CHANGEABLE"),
			})
		}
	}
	return variables
}

// parseAddedVariables returns the variables a C source file registers one at a time, by passing a static ngx_str_t
// holding a literal name to ngx_http_add_variable or ngx_stream_add_variable, as the referer, userid, secure_link,
// gzip and slice modules do
func parseAddedVariables(source string, module string) []variable {
	source = comments.ReplaceAllString(source, "")
	source = preprocessor.ReplaceAllString(source, "")

	names := map[string]string{}
	for _, match := range namedString.FindAllStringSubmatch(source, -1) {
		names[match[1]] = match[2]
	}
	variables := []variable{}
	for _, match := range addVariable.FindAllStringSubmatch(source, -1) {
		name, ok := names[match[2]]
		if !ok {
			continue
		}
		variables = append(variables, variable{
			Name:       name,
			Module:     module,
			Stream:     match[1] == "stream",
			Prefix:     strings.Contains(match[3], "_VAR_PREFIX"),
			Changeable: strings.Contains(match[3], "_VAR_CHANGEABLE"),
		})
	}
	return variables
}

// renderVariables writes the Go source of the variable table
func renderVariables(variables map[string]*variableEntry, versions []string) ([]byte, error) {
	entries := make([]*variableEntry, 0, len(variables))
	for _, v := range variables {
		entries = append(entries, v)
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Name != entries[j].Name {
			return entries[i].Name < entries[j].Name
		}
		return entries[i].key() < entries[j].key()
	})

	var b bytes.Buffer
	b.WriteString("// Code generated by internal/generate. DO NOT EDIT.\n\n")
	b.WriteString("package directives\n\n")
	b.WriteString("var builtinVariables = []BuiltinVariable{\n")
	for _, e := range entries {
		fmt.Fprintf(&b, "\t{Name: %q, Module: %q, Stream: %t, Prefix: %t, Changeable: %t, Ranges: %s},\n",
			e.Name, e.Module, e.Stream, e.Prefix, e.Changeable, ranges(e.versions, versions))
	}
	b.WriteString("}\n")
	return format.Source(b.Bytes())
}

// balanced returns the text inside the brace block that starts the string
func balanced(text string) (string, bool) {
	depth := 0
	for i, ch := range text {
		switch ch {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return text[1:i], true
			}
		}
	}
	return "", false
}

// topLevelBlocks returns the contents of each brace block at the top level of the text
func topLevelBlocks(text string) []string {
	blocks := []string{}
	depth := 0
	start := 0
	for i, ch := range text {
		switch ch {
		case '{':
			if depth == 0 {
				start = i + 1
			}
			depth++
		case '}':
			depth--
			if depth == 0 {
				blocks = append(blocks, text[start:i])
			}
		}
	}
	return blocks
}

// splitTopLevel splits text on a separator outside parentheses and braces
func splitTopLevel(text string, sep rune) []string {
	parts := []string{}
	depth := 0
	start := 0
	for i, ch := range text {
		switch ch {
		case '(', '{':
			depth++
		case ')', '}':
			depth--
		case sep:
			if depth == 0 {
				parts = append(parts, text[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, text[start:])
}

// git runs a git command in a directory and returns its output
func git(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, stderr.String())
	}
	return string(output), nil
}

// parseVersion parses a dotted version
func parseVersion(value string) ([]int, error) {
	parts := strings.Split(value, ".")
	version := make([]int, len(parts))
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("invalid version %q", value)
		}
		version[i] = n
	}
	return version, nil
}

// compareVersions compares two dotted versions
func compareVersions(a []int, b []int) int {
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

// render writes the Go source of the table
func render(table map[string]*entry, versions []string, sources []string) ([]byte, error) {
	entries := make([]*entry, 0, len(table))
	for _, e := range table {
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Name != entries[j].Name {
			return entries[i].Name < entries[j].Name
		}
		return entries[i].key() < entries[j].key()
	})

	var b bytes.Buffer
	b.WriteString("// Code generated by internal/generate. DO NOT EDIT.\n\n")
	b.WriteString("package directives\n\n")
	fmt.Fprintf(&b, "// nginxVersions are the nginx releases the table was read from, oldest first\n")
	fmt.Fprintf(&b, "var nginxVersions = %#v\n\n", versions)
	fmt.Fprintf(&b, "// moduleSources are the third-party modules the table was read from\n")
	fmt.Fprintf(&b, "var moduleSources = %#v\n\n", sources)
	b.WriteString("var definitions = []Definition{\n")
	for _, e := range entries {
		fmt.Fprintf(&b, "\t{Name: %q, Module: %q, Flags: %#v, Handler: %q, Ranges: %s},\n",
			e.Name, e.Module, e.Flags, e.Handler, ranges(e.versions, versions))
	}
	b.WriteString("}\n")
	return format.Source(b.Bytes())
}

// ranges returns the version ranges of a definition as Go source; nil for third-party modules
func ranges(present []string, all []string) string {
	if present == nil {
		return "nil"
	}
	have := map[string]bool{}
	for _, v := range present {
		have[v] = true
	}

	parts := []string{}
	start := ""
	for i, v := range all {
		if have[v] && start == "" {
			start = v
		}
		if start != "" && (!have[v] || i == len(all)-1) {
			end := v
			if !have[v] {
				end = all[i-1]
			}
			if have[v] && i == len(all)-1 {
				end = ""
			}
			parts = append(parts, fmt.Sprintf("{From: %q, To: %q}", start, end))
			start = ""
		}
	}
	return "[]VersionRange{" + strings.Join(parts, ", ") + "}"
}
