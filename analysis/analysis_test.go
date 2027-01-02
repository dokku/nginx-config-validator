package analysis

import (
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	cases := []struct {
		value string
		want  []Part
	}{
		{"/srv/app", []Part{{Text: "/srv/app"}}},
		{"/srv$uri", []Part{{Text: "/srv"}, {Var: "uri"}}},
		{"$document_root$fastcgi_script_name", []Part{{Var: "document_root"}, {Var: "fastcgi_script_name"}}},
		{"/a/$12", []Part{{Text: "/a/"}, {Var: "1"}, {Text: "2"}}},
		{"/a/${host}x", []Part{{Text: "/a/"}, {Var: "host"}, {Text: "x"}}},
		{"/a/$0x", []Part{{Text: "/a/"}, {Var: "0x"}}},
		{"/a/$", []Part{{Text: "/a/$"}}},
		{"/a/$/b", []Part{{Text: "/a/$/b"}}},
		{"/a/${/b", []Part{{Text: "/a/${/b"}}},
		{"", []Part{}},
		{"$", []Part{{Text: "$"}}},
		{"$$", []Part{{Text: "$$"}}},
		{"a$b$", []Part{{Text: "a"}, {Var: "b"}, {Text: "$"}}},
	}
	for _, c := range cases {
		if got := Parse(c.value); !reflect.DeepEqual(got, c.want) {
			t.Errorf("Parse(%q) = %#v, want %#v", c.value, got, c.want)
		}
	}
}

// TestParseLiteralAllocatesOnce checks that a value without variables is read without copying its text
func TestParseLiteralAllocatesOnce(t *testing.T) {
	value := strings.Repeat("a.example.com", 100)
	if allocs := testing.AllocsPerRun(100, func() { Parse(value) }); allocs > 1 {
		t.Errorf("Parse of a literal made %.0f allocations, want 1", allocs)
	}
}

func TestSplitQuery(t *testing.T) {
	before, after, found := SplitQuery(Parse("/a$uri?x=$args"))
	if !found || Join(before) != "/a$uri" || Join(after) != "x=$args" {
		t.Errorf("SplitQuery = %q, %q, %v", Join(before), Join(after), found)
	}
	before, _, found = SplitQuery(Parse("/a$uri"))
	if found || Join(before) != "/a$uri" {
		t.Errorf("SplitQuery without ? = %q, %v", Join(before), found)
	}
}

func TestRegexGroups(t *testing.T) {
	cases := []struct {
		pattern string
		group   int
		safe    bool
		query   bool
	}{
		{`^/a/([a-z0-9_-]+)$`, 1, true, false},
		{`^/a/([a-z]*)$`, 1, true, false},
		{`^/a/(.*)$`, 1, false, true},
		{`^/a/([^/]+)$`, 1, false, true},
		{`^/a/([.]+)$`, 1, false, false},
		{`^/a/([a-z?]+)$`, 1, true, true},
		{`^/a/([a-z]+)/(.+)$`, 2, false, true},
		{`^/a/([a-z]+)/(.+)$`, 1, false, false},
		{`^/a/([a-z]+)/([^/]+)$`, 1, true, false},
		{`^/a/([a-z]+){,2}$`, 1, false, false},
		{`^/a/(\w+)$`, 1, false, false},
		{`^/a/([a-z]+)(?i)$`, 1, false, false},
		{`^/a/([a-z]+)\b$`, 1, false, false},
		{`^/a/([[:alpha:]]+)$`, 1, false, false},
		{`^/a/([a-z]+[.]php)$`, 1, true, false},
		{`^/a/([a-z]+[:=]x)$`, 1, true, false},
		{`^/a/([.]+)$`, 1, false, false},
		{`^/a/([a-z]+$)`, 1, false, false},
		{`^/(?:x|y)/([a-z]+)\.php$`, 1, true, false},
		{`^/é/([a-z]+)$`, 1, false, false},
	}
	for _, c := range cases {
		groups, ok := RegexGroups(c.pattern, false)
		if !ok {
			t.Errorf("RegexGroups(%q) could not parse", c.pattern)
			continue
		}
		group := groups[c.group]
		if group.Safe != c.safe || group.Query != c.query {
			t.Errorf("RegexGroups(%q)[%d] = %+v, want safe %v query %v", c.pattern, c.group, group, c.safe, c.query)
		}
		if !group.Safe && group.Reason() == "" {
			t.Errorf("RegexGroups(%q)[%d] has no reason", c.pattern, c.group)
		}
	}

	if _, ok := RegexGroups(`^/a/(x)\1$`, false); ok {
		t.Error("a backreference should not parse")
	}
	if groups, ok := RegexGroups(`^/a/(?P<name>[a-z]+)$`, false); !ok || groups[1].Safe {
		t.Errorf("a named group should be unsafe: %+v", groups)
	}
}

func TestFastcgiSplitProblem(t *testing.T) {
	cases := []struct {
		pattern string
		ok      bool
	}{
		{`^(.+\.php)(/.+)\z`, true},
		{`^(.+\.php)(/.*)\z`, true},
		{`^(.+\.php)(/.+)$`, false},
		{`^(.+\.php)(.*)\z`, false},
		{`^(.+\.php)(.*)$`, false},
		{`^/app(.+\.php)(/.*)\z`, false},
		{`^(.+\.\.)x(/.*)\z`, false},
		{`^(.+\.php)(/\.\.)x\z`, false},
		{`^(.+\.php)(/.+)(x)\z`, false},
		{`^((.+)\.php)(/.+)\z`, false},
		{`^(.+\.php)(/.+)\\z`, false},
		{`^(.+\.php)(?:/.+)\z`, false},
	}
	for _, c := range cases {
		problem := FastcgiSplitProblem(c.pattern)
		if (problem == "") != c.ok {
			t.Errorf("FastcgiSplitProblem(%q) = %q, want ok %v", c.pattern, problem, c.ok)
		}
	}
}

func TestVariables(t *testing.T) {
	a := New("1.24.0")
	a.Statement("location", "server", []string{"~", `^/a/([a-z]+)/([^/]+)$`}, false)
	a.Statement("server_name", "server", []string{"example.com", ".example.org"}, false)

	if v := a.Variable("1"); v.Class != ClassSegment || !v.Capture || v.Query {
		t.Errorf("$1 = %+v", v)
	}
	if v := a.Variable("2"); v.Class != ClassUnsafe || v.Reason == "" {
		t.Errorf("$2 = %+v", v)
	}
	if v := a.Variable("3"); v.Class != ClassUnsafe {
		t.Errorf("$3 = %+v", v)
	}
	if v := a.Variable("0"); v.Class != ClassUnsafe {
		t.Errorf("$0 = %+v", v)
	}
	if v := a.Variable("host"); v.Class != ClassSegment || !v.Query {
		t.Errorf("$host before 1.29.4 = %+v", v)
	}
	if v := New("1.29.4").Variable("host"); v.Class != ClassSegment || v.Query {
		t.Errorf("$host from 1.29.4 = %+v", v)
	}
	if v := a.Variable("uri"); v.Class != ClassURI || !v.Query {
		t.Errorf("$uri = %+v", v)
	}
	if v := a.Variable("document_root"); v.Class != ClassRoot {
		t.Errorf("$document_root = %+v", v)
	}
	for _, name := range []string{"request_filename", "ssl_server_name", "server_name", "http_x", "args"} {
		if v := a.Variable(name); v.Class != ClassUnsafe {
			t.Errorf("$%s = %+v", name, v)
		}
	}

	a.Statement("rewrite", "server", []string{`^/b/(.+)$`, "/c/$1", "last"}, false)
	if v := a.Variable("1"); v.Class != ClassUnsafe {
		t.Errorf("$1 after an unsafe rewrite = %+v", v)
	}
}

func TestCaptureSources(t *testing.T) {
	cases := []struct {
		name         string
		parent       string
		args         []string
		inValueBlock bool
	}{
		{"~^/(.*)$", "map", []string{"$x"}, true},
		{"if", "location", []string{"($http_x", "!~", "^(.*)$)"}, false},
		{"location", "server", []string{"~*^/(.*)$"}, false},
		{"server_name", "server", []string{"~^(.*)\\.example\\.com$"}, false},
		{"proxy_redirect", "location", []string{"~^/(.*)$", "/$1"}, false},
		{"rewrite", "server", []string{"~(.*)", "/x"}, false},
	}
	for _, c := range cases {
		a := New("")
		a.Statement("location", "server", []string{"~", "^/([a-z]+)$"}, false)
		a.Statement(c.name, c.parent, c.args, c.inValueBlock)
		if v := a.Variable("1"); v.Class != ClassUnsafe {
			t.Errorf("%s %v should make $1 unsafe: %+v", c.name, c.args, v)
		}
	}

	a := New("")
	a.Statement("~^/(.*)$", "geo", []string{"$x"}, true)
	a.Statement("location", "server", []string{"~", "^/([a-z]+)$"}, false)
	if v := a.Variable("1"); v.Class != ClassSegment {
		t.Errorf("a geo entry should not set captures: %+v", v)
	}

	a = New("")
	a.Statement("location", "server", []string{"~", "^/(x)\\1$"}, false)
	a.Statement("location", "server", []string{"~", "^/([a-z]+)$"}, false)
	if v := a.Variable("1"); v.Class != ClassUnsafe {
		t.Errorf("an unreadable regex should make every capture unsafe: %+v", v)
	}
}

func TestHostFromServerNames(t *testing.T) {
	for _, name := range []string{"...", "..", "a/b", "~/.."} {
		a := New("1.30.0")
		a.Statement("server_name", "server", []string{"example.com", name}, false)
		if v := a.Variable("host"); v.Class != ClassUnsafe {
			t.Errorf("server_name %q should make $host unsafe: %+v", name, v)
		}
	}
	a := New("1.30.0")
	a.Statement("server_name", "server", []string{"a?b"}, false)
	if v := a.Variable("host"); !v.Query {
		t.Errorf("server_name with ? should let $host hold ?: %+v", v)
	}
}

func TestFastcgiVariables(t *testing.T) {
	a := New("")
	if v := a.Variable("fastcgi_script_name"); v.Class != ClassURI {
		t.Errorf("$fastcgi_script_name without a split = %+v", v)
	}
	a.Statement("fastcgi_split_path_info", "location", []string{`^(.+\.php)(/.+)\z`}, false)
	if v := a.Variable("fastcgi_path_info"); v.Class != ClassURI {
		t.Errorf("$fastcgi_path_info with a safe split = %+v", v)
	}
	a.Statement("fastcgi_split_path_info", "location", []string{`^(.+\.php)(/.+)$`}, false)
	if v := a.Variable("fastcgi_path_info"); v.Class != ClassUnsafe {
		t.Errorf("$fastcgi_path_info with a $ split = %+v", v)
	}
	if v := a.Variable("1"); v.Class != ClassUnsafe || v.Reason != "no regex in the config sets $1" {
		t.Errorf("fastcgi_split_path_info should not set $1: %+v", v)
	}
}

func TestDotSegments(t *testing.T) {
	a := New("")
	a.Statement("location", "server", []string{"~", "^/a/([a-z]*)$"}, false)
	cases := []struct {
		value string
		want  []string
	}{
		{"/srv/app/index.html", []string{}},
		{"/srv/app/../x", []string{".."}},
		{"/srv/app/./x", []string{"."}},
		{"/srv/app/%2E%2e/x", []string{"%2E%2e"}},
		{"/srv/app/..$1", []string{"..$1"}},
		{"/srv/app/.$1", []string{".$1"}},
		{"/srv/app/x$1", []string{}},
		{"/srv/app/$1$1", []string{}},
		{"/srv/app$uri", []string{}},
		{"/srv/app$uri..", []string{"$uri.."}},
		{"/srv/app$uri.html", []string{}},
		{"/srv/app/$uri", []string{}},
		{"/srv/app/.$uri", []string{"."}},
		{"/srv/app/..$uri", []string{".."}},
		{"/srv/app/x.$uri", []string{}},
		{"/srv/app/$uri.", []string{"$uri."}},
		{"$document_root/..", []string{".."}},
		{"$document_root..", []string{"$document_root.."}},
		{"/srv/app/..$host", []string{"..$host"}},
		{"/srv/app/..$2", []string{}},
		{"/srv/app/..$http_x", []string{}},
		{"..", []string{".."}},
	}
	for _, c := range cases {
		if got := a.DotSegments(Parse(c.value)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("DotSegments(%q) = %q, want %q", c.value, got, c.want)
		}
	}
}

func TestAnchor(t *testing.T) {
	a := New("")
	cases := []struct {
		value string
		want  Anchor
	}{
		{"/srv/app/x", Anchor{Dir: "/srv/app/x", Whole: true}},
		{"/srv/app$uri", Anchor{Dir: "/srv/"}},
		{"/srv/app/$uri", Anchor{Dir: "/srv/app/"}},
		{"/var/log/nginx/$host.log", Anchor{Dir: "/var/log/nginx/"}},
		{"/var/log/nginx$host/x", Anchor{Dir: "/var/log/"}},
		{"$document_root$fastcgi_script_name", Anchor{Root: true}},
	}
	for _, c := range cases {
		if got := a.Anchor(Parse(c.value)); got != c.want {
			t.Errorf("Anchor(%q) = %+v, want %+v", c.value, got, c.want)
		}
	}
	for _, value := range []string{"$host/x", "/a$document_root", "x$host", ""} {
		if got := a.Anchor(Parse(value)); got.Problem == "" {
			t.Errorf("Anchor(%q) = %+v, want a problem", value, got)
		}
	}
	if got := a.WithSlashURI().Anchor(Parse("/srv/app$uri")); got != (Anchor{Dir: "/srv/app"}) {
		t.Errorf("WithSlashURI().Anchor(/srv/app$uri) = %+v, want /srv/app", got)
	}
}

func TestStructureProblems(t *testing.T) {
	a := New("")
	for _, value := range []string{"$document_root$fastcgi_script_name", "$document_root/x", "/srv$uri", "$document_root"} {
		if got := a.StructureProblems(Parse(value)); len(got) != 0 {
			t.Errorf("StructureProblems(%q) = %q, want none", value, got)
		}
	}
	for _, value := range []string{"${document_root}x", "/a$document_root", "$uri$uri", "$document_root$host"} {
		if got := a.StructureProblems(Parse(value)); len(got) == 0 {
			t.Errorf("StructureProblems(%q) found nothing", value)
		}
	}
}

func TestKeepsURIStart(t *testing.T) {
	a := New("")
	for value, want := range map[string]bool{"/a": true, "$uri": true, "$1": false, "a": false, "$document_root/x": false, "": false} {
		if got := a.KeepsURIStart(Parse(value)); got != want {
			t.Errorf("KeepsURIStart(%q) = %v, want %v", value, got, want)
		}
	}
}

func TestPortableRegexRefusesEmptyRepeats(t *testing.T) {
	refused := []string{`^/(a|)*x$`, `^/(a*)+x$`, `^/(a*)*x$`, `^/(?:a?){2,}x$`, `^/(a?){1,3}x$`, `^/(|a)+$`}
	for _, pattern := range refused {
		if _, problem := PortableRegex(pattern, false); !strings.Contains(problem, "empty string") {
			t.Errorf("%s: problem = %q, want the empty repeat refused", pattern, problem)
		}
	}
	allowed := []string{`^/(a)*x$`, `^/(a+)+x$`, `^/(ab?)*$`, `^/(a?)x$`, `^/(a*){1}x$`, `^/a*$`}
	for _, pattern := range allowed {
		if _, problem := PortableRegex(pattern, false); problem != "" {
			t.Errorf("%s: problem = %q, want it portable", pattern, problem)
		}
	}
}

func TestRegexGroupsKeepTheRegexOnce(t *testing.T) {
	long := strings.Repeat("b", 50000)
	for name, pattern := range map[string]string{
		"outside the allowlist": strings.Repeat("(a)", 2000) + "." + long,
		"unsafe groups":         strings.Repeat("([a/])", 2000) + long,
	} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		groups, ok := RegexGroups(pattern, false)
		runtime.ReadMemStats(&after)
		if !ok || len(groups) != 2000 {
			t.Fatalf("%s: got %d groups, ok %v", name, len(groups), ok)
		}
		if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 32<<20 {
			t.Errorf("%s: RegexGroups allocated %d bytes for a %d byte regex with 2000 groups", name, allocated, len(pattern))
		}
		if reason := groups[2000].Reason(); !strings.Contains(reason, long) {
			t.Errorf("%s: the reason should quote the regex, got %d bytes", name, len(reason))
		}
	}
}

// TestCaptureReasonsAreBuiltOnce checks that looking up a capture of a long regex many times quotes the regex once,
// rather than once per lookup. The regex is as long as a parameter nginx reads, so the test does not depend on the
// parser's own limit
func TestCaptureReasonsAreBuiltOnce(t *testing.T) {
	const lookups = 100000
	pattern := "^/([a/])" + strings.Repeat("x", 4095-len("^/([a/])b$")) + "b$"
	a := New("")
	a.AddRegex(pattern, false)
	first := a.Variable("1")
	if first.Class == ClassSegment || !strings.Contains(first.Reason, pattern) {
		t.Fatalf("$1 should be unsafe with a reason quoting the regex, got %+v", first.Class)
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for i := 0; i < lookups; i++ {
		if v := a.Variable("1"); v.Reason != first.Reason {
			t.Fatal("the reason changed between lookups")
		}
	}
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 16<<20 {
		t.Errorf("%d lookups of $1 allocated %d bytes for a %d byte regex", lookups, allocated, len(pattern))
	}
}
