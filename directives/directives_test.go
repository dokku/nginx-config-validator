package directives

import "testing"

func TestTableHasCoreDirectives(t *testing.T) {
	for _, name := range []string{"root", "alias", "location", "server", "if", "include", "map", "proxy_pass", "content_by_lua_block", "js_import", "echo_location", "more_set_headers"} {
		if len(Lookup(name)) == 0 {
			t.Errorf("expected %s in the tables", name)
		}
	}
}

func TestVersionRanges(t *testing.T) {
	http2 := findModule(t, "http2", "http_v2")
	if http2.InVersion("1.24.0") || !http2.InVersion("1.25.1") || !http2.InVersion(LatestVersion()) {
		t.Errorf("http2 directive ranges wrong: %#v", http2.Ranges)
	}

	lua := findModule(t, "content_by_lua_block", "lua")
	if !lua.InVersion("1.18.0") {
		t.Error("third-party directives exist in every version")
	}

	if NginxVersions()[0] != "1.18.0" {
		t.Errorf("tables should start at 1.18.0, got %s", NginxVersions()[0])
	}
}

func TestBlocks(t *testing.T) {
	root := findModule(t, "root", "http_core")
	got := root.Blocks()
	want := []string{"http", "location", "location.if", "server"}
	if len(got) != len(want) {
		t.Fatalf("root blocks = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("root blocks = %v, want %v", got, want)
		}
	}
	if !findModule(t, "location", "http_core").IsBlock() {
		t.Error("location takes a block")
	}
}

func TestCompareVersions(t *testing.T) {
	a, _ := ParseVersion("1.9.10")
	b, _ := ParseVersion("1.10.0")
	if CompareVersions(a, b) != -1 || CompareVersions(b, a) != 1 || CompareVersions(a, a) != 0 {
		t.Error("CompareVersions orders numerically")
	}
	if _, err := ParseVersion("1.x"); err == nil {
		t.Error("expected an invalid version to fail")
	}
}

func findModule(t *testing.T, name string, module string) Definition {
	t.Helper()
	for _, d := range Lookup(name) {
		if d.Module == module {
			return d
		}
	}
	t.Fatalf("no %s definition from %s", name, module)
	return Definition{}
}
