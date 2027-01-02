package validator

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/rules"
)

var update = flag.Bool("update", false, "rewrite the golden files of TestDokkuTemplateGolden")

// gixyOnly returns a policy with the gixy-style rules forced on and every other rule off
func gixyOnly() *policy.Policy {
	p := &policy.Policy{Version: 1, Paths: policy.Paths{Check: "lexical"}, Rules: map[string]policy.RuleConfig{}}
	for _, rule := range rules.Catalog() {
		p.Rules[rule.Meta().ID] = policy.RuleConfig{Action: policy.ActionOff}
	}
	for _, id := range rules.GixyRules {
		p.Rules[id] = policy.RuleConfig{Action: policy.ActionWarn}
	}
	return p
}

// TestDokkuTemplateGolden checks dokku's default nginx template, rendered by testdata/dokku-template/render.sh, with
// the gixy-style rules forced on, and compares the findings with the reviewed golden files next to each render.
// testdata/dokku-template/refresh.sh copies a newer template and rewrites the golden files for review.
func TestDokkuTemplateGolden(t *testing.T) {
	const entry = "/home/dokku/app/nginx.conf"
	for _, name := range []string{"http", "https"} {
		t.Run(name, func(t *testing.T) {
			rendered, err := os.ReadFile(filepath.Join("testdata", "dokku-template", name+".conf"))
			if err != nil {
				t.Fatal(err)
			}
			fsys := fstest.MapFS{strings.TrimPrefix(entry, "/"): {Data: rendered}}
			report, err := Check(context.Background(), Input{FS: fsys, Entry: entry, Context: "http", ConfRoot: "/etc/nginx"}, gixyOnly())
			if err != nil {
				t.Fatal(err)
			}
			lines := []string{}
			for _, f := range report.Findings {
				lines = append(lines, fmt.Sprintf("%d: %s %s: %s", f.Line, f.RuleID, f.Action, f.Message))
			}
			got := strings.Join(lines, "\n") + "\n"

			golden := filepath.Join("testdata", "dokku-template", name+".golden")
			if *update {
				if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Errorf("findings for the %s render changed; review them and run testdata/dokku-template/refresh.sh or go test -run TestDokkuTemplateGolden -update\ngot:\n%s\nwant:\n%s", name, got, want)
			}
		})
	}
}

// TestRefreshRefusesADirtyCheckout runs a copy of refresh.sh against a dokku checkout whose template has uncommitted
// changes, which it must refuse before copying anything, since COMMIT would not name what it copied
func TestRefreshRefusesADirtyCheckout(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	script, err := os.ReadFile(filepath.Join("testdata", "dokku-template", "refresh.sh"))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	copyDir := filepath.Join(root, "repo", "validator", "testdata", "dokku-template")
	if err := os.MkdirAll(copyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(copyDir, "refresh.sh"), script, 0o755); err != nil {
		t.Fatal(err)
	}
	checkout := filepath.Join(root, "dokku")
	template := filepath.Join(checkout, "plugins", "nginx-vhosts", "templates", "nginx.conf.sigil")
	if err := os.MkdirAll(filepath.Dir(template), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(template, []byte("server {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"init", "-q"},
		{"add", "."},
		{"-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "template"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = checkout
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	if err := os.WriteFile(template, []byte("server { listen 1; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("bash", filepath.Join(copyDir, "refresh.sh"), checkout).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "uncommitted changes") {
		t.Errorf("refresh.sh should refuse a dirty checkout, got %v: %s", err, out)
	}
	for _, name := range []string{"COMMIT", "nginx.conf.sigil"} {
		if _, err := os.Stat(filepath.Join(copyDir, name)); !os.IsNotExist(err) {
			t.Errorf("refresh.sh wrote %s before refusing: %v", name, err)
		}
	}
}
