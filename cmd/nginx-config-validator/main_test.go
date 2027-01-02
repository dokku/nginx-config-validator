package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/presets"
	"github.com/dokku/nginx-config-validator/validator"
)

func writeFile(t *testing.T, dir string, name string, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestExitCodes(t *testing.T) {
	dir := t.TempDir()
	policy := writeFile(t, dir, "policy.yml", "version: 1\n")
	badPolicy := writeFile(t, dir, "bad.yml", "version: 2\n")
	unknownRule := writeFile(t, dir, "unknown.yml", "version: 1\nrules:\n  no-such-rule: {action: off}\n")
	config := writeFile(t, dir, "app.conf", "server {\n  listen 80;\n}\n")
	broken := writeFile(t, dir, "broken.conf", "server {\n")
	tooMany := writeFile(t, dir, "many.conf", strings.Repeat("x;\n", validator.DefaultLimits.MaxStatements+1))
	injected := writeFile(t, dir, "injected.conf", "server {\n  location / {\n    add_header X-Uri $uri;\n  }\n}\n")

	cases := map[string]struct {
		args []string
		want int
	}{
		"allowed":            {[]string{"check", "--policy", policy, "--context", "http", config}, 0},
		"allowed as json":    {[]string{"check", "--policy", policy, "--context", "http", "--format", "json", config}, 0},
		"allowed as sarif":   {[]string{"check", "--policy", policy, "--context", "http", "--format", "sarif", config}, 0},
		"allowed as github":  {[]string{"check", "--policy", policy, "--context", "http", "--format", "github", config}, 0},
		"quiet":              {[]string{"check", "--quiet", "--policy", policy, "--context", "http", config}, 0},
		"invalid policy":     {[]string{"check", "--policy", badPolicy, config}, 3},
		"unknown rule":       {[]string{"check", "--policy", unknownRule, config}, 3},
		"missing policy":     {[]string{"check", "--policy", filepath.Join(dir, "none.yml"), config}, 3},
		"check parse error":  {[]string{"check", "--policy", policy, broken}, 3},
		"statement limit":    {[]string{"check", "--policy", policy, "--context", "location", tooMany}, 3},
		"dump statements":    {[]string{"dump", tooMany}, 3},
		"missing file":       {[]string{"check", "--policy", policy, filepath.Join(dir, "none.conf")}, 3},
		"unknown context":    {[]string{"check", "--policy", policy, "--context", "upstream", config}, 3},
		"no policy flag":     {[]string{"check", config}, 2},
		"standard preset":    {[]string{"check", "--preset", "standard", "--context", "http", config}, 0},
		"strict preset":      {[]string{"check", "--preset", "strict", "--context", "http", config}, 0},
		"standard warns":     {[]string{"check", "--preset", "standard", "--context", "http", injected}, 0},
		"strict refuses":     {[]string{"check", "--preset", "strict", "--context", "http", injected}, 1},
		"policy and preset":  {[]string{"check", "--policy", policy, "--preset", "standard", config}, 2},
		"unknown preset":     {[]string{"check", "--preset", "dokku-app", config}, 2},
		"show standard":      {[]string{"presets", "show", "standard"}, 0},
		"show strict":        {[]string{"presets", "show", "strict"}, 0},
		"show unknown":       {[]string{"presets", "show", "lax"}, 2},
		"show nothing":       {[]string{"presets", "show"}, 2},
		"unknown format":     {[]string{"check", "--policy", policy, "--format", "xml", config}, 2},
		"no file":            {[]string{"check", "--policy", policy}, 2},
		"parse":              {[]string{"parse", config}, 0},
		"parse conf root":    {[]string{"parse", "--conf-root", dir, config}, 0},
		"parse error":        {[]string{"parse", broken}, 3},
		"parse no file":      {[]string{"parse"}, 2},
		"dump":               {[]string{"dump", config}, 0},
		"dump missing file":  {[]string{"dump", filepath.Join(dir, "none.conf")}, 3},
		"dump no file":       {[]string{"dump"}, 2},
		"explain":            {[]string{"explain", "serve-path"}, 0},
		"explain unknown":    {[]string{"explain", "no-such-rule"}, 2},
		"explain no rule":    {[]string{"explain"}, 2},
		"simulate":           {[]string{"simulate", "--host", "a.test", "--context", "http", "/x/../y", config}, 0},
		"simulate as json":   {[]string{"simulate", "--format", "json", "--context", "http", "/", config}, 0},
		"simulate bad uri":   {[]string{"simulate", "--context", "http", "/%2e%2e/x", config}, 0},
		"simulate no server": {[]string{"simulate", "--context", "http", "--port", "81", "/", config}, 3},
		"simulate parse err": {[]string{"simulate", "/", broken}, 3},
		"simulate bad ctx":   {[]string{"simulate", "--context", "location", "/", config}, 2},
		"simulate no file":   {[]string{"simulate", "/"}, 2},
		"simulate no slash":  {[]string{"simulate", "--context", "http", "x", config}, 2},
		"simulate absolute":  {[]string{"simulate", "--context", "http", "http://a.test/", config}, 2},
		"simulate space":     {[]string{"simulate", "--context", "http", "/a b", config}, 2},
		"simulate bad addr":  {[]string{"simulate", "--context", "http", "--address", "a.test", "/", config}, 2},
		"simulate big port":  {[]string{"simulate", "--context", "http", "--port", "65616", "/", config}, 2},
		"simulate neg port":  {[]string{"simulate", "--context", "http", "--port", "-1", "/", config}, 2},
		"lsp no input":       {[]string{"lsp", "--policy", policy}, 0},
		"lsp invalid policy": {[]string{"lsp", "--policy", badPolicy}, 3},
		"lsp no policy flag": {[]string{"lsp"}, 2},
		"lsp bad context":    {[]string{"lsp", "--policy", policy, "--context", "upstream"}, 2},
		"rules":              {[]string{"rules"}, 0},
		"rules as json":      {[]string{"rules", "--format", "json"}, 0},
		"rules unknown form": {[]string{"rules", "--format", "sarif"}, 2},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if got := Run(tc.args); got != tc.want {
				t.Errorf("Run(%v) = %d, want %d", tc.args, got, tc.want)
			}
		})
	}
}

func TestPresetsShowPrintsAPolicy(t *testing.T) {
	for _, name := range presets.Names {
		out := captureStdout(t, func() {
			if code := Run([]string{"presets", "show", name}); code != 0 {
				t.Fatalf("presets show %s exited %d", name, code)
			}
		})
		p, err := validator.LoadPolicy(strings.NewReader(out))
		if err != nil {
			t.Fatalf("presets show %s printed an invalid policy: %v\n%s", name, err, out)
		}
		want, _ := presets.Named(name)
		if p.MaxRisk != want.MaxRisk || len(p.Rules) != len(want.Rules) {
			t.Errorf("presets show %s printed a different policy:\n%s", name, out)
		}
	}
}

// captureStdout returns what a function writes to standard output
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() {
		data, _ := io.ReadAll(r)
		done <- string(data)
	}()
	defer func() { os.Stdout = stdout }()
	fn()
	w.Close()
	return <-done
}
