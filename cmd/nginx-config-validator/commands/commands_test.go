package commands

import (
	"context"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/docs"
	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/rules"
	"github.com/dokku/nginx-config-validator/simulate"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// testdataDir returns the absolute, symlink-free path of the testdata directory
func testdataDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs("testdata")
	if err != nil {
		t.Fatal(err)
	}
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

// golden compares output with a golden file, after replacing the testdata directory with TESTDATA
func golden(t *testing.T, name string, got string) {
	t.Helper()
	got = strings.ReplaceAll(got, testdataDir(t), "TESTDATA")
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("output differs from %s:\n--- got\n%s\n--- want\n%s", path, got, want)
	}
}

func TestParseOutput(t *testing.T) {
	config, err := loadConfig(context.Background(), filepath.Join(testdataDir(t), "tree", "nginx.conf"), "", "")
	if err != nil {
		t.Fatal(err)
	}
	out, err := renderParse(config)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "parse.golden.json", string(out)+"\n")
}

func TestDumpOutput(t *testing.T) {
	config, err := loadConfig(context.Background(), filepath.Join(testdataDir(t), "tree", "nginx.conf"), "", "")
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "dump.golden", renderDump(config))
}

func TestLoadConfRoot(t *testing.T) {
	dir := testdataDir(t)
	config, err := loadConfig(context.Background(), filepath.Join(dir, "tree", "nginx.conf"), filepath.Join(dir, "tree", "conf.d"), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(config.Files) != 1 {
		t.Fatalf("files = %v, want only the entry, since conf.d/*.conf matches nothing under the conf root", config.Files)
	}
}

func TestExplainOutput(t *testing.T) {
	for _, id := range []string{"read-path", "autoindex-not-allowed"} {
		rule, ok := rules.Find(id)
		if !ok {
			t.Fatalf("no rule %s", id)
		}
		page, err := fs.ReadFile(docs.Rules, "rules/"+id+".md")
		if err != nil {
			t.Fatal(err)
		}
		golden(t, "explain-"+id+".golden", renderExplain(rule.Meta(), string(page)))
	}
}

func TestEveryRuleExplainsWithExamples(t *testing.T) {
	for _, rule := range rules.Catalog() {
		id := rule.Meta().ID
		page, err := fs.ReadFile(docs.Rules, "rules/"+id+".md")
		if err != nil {
			t.Errorf("%s: no docs page: %v", id, err)
			continue
		}
		examples := docsExamples(string(page))
		flagged := strings.Contains(examples, "  Refused")
		if rule.Meta().DefaultAction == policy.ActionWarn {
			flagged = flagged || strings.Contains(examples, "  Warned")
		}
		if !flagged || !strings.Contains(examples, "  Allowed") {
			t.Errorf("%s: the docs page needs a refused (or, for a warn rule, warned) and an allowed example under ## Examples", id)
		}
	}
}

func TestDumpCommentsCannotAddStatements(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"nginx.conf":                    "http {\n    include conf.d/*.conf;\n    include \"other\nlisten 8082;\n.conf\";\n}\n",
		"conf.d/a\nlisten 8081;\n.conf": "server_tokens off;\n",
		"other\nlisten 8082;\n.conf":    "server_tokens on;\n",
	}
	for name, content := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	config, err := loadConfig(context.Background(), filepath.Join(root, "nginx.conf"), "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(config.Files) != 3 {
		t.Fatalf("files = %q, want the entry and both includes", config.Files)
	}
	out := renderDump(config)
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "listen") {
			t.Errorf("dump printed a statement from a file name or an include argument:\n%s", out)
		}
	}
}

func TestExplainStripsBackticks(t *testing.T) {
	for _, rule := range rules.Catalog() {
		page, err := fs.ReadFile(docs.Rules, "rules/"+rule.Meta().ID+".md")
		if err != nil {
			t.Fatal(err)
		}
		examples := docsExamples(string(page))
		for _, line := range strings.Split(examples, "\n") {
			if strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "    ") && strings.Contains(line, "`") {
				t.Errorf("%s: the example label %q holds markdown backticks", rule.Meta().ID, line)
			}
		}
	}
}

func TestSimulateOutput(t *testing.T) {
	config, err := loadConfig(context.Background(), filepath.Join(testdataDir(t), "tree", "nginx.conf"), "", "")
	if err != nil {
		t.Fatal(err)
	}
	result, err := simulate.Simulate(config, simulate.Request{Host: "app.example.com", URI: "/a/../b%2fc?x=1"}, "")
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "simulate.golden", renderSimulate(result))
}
