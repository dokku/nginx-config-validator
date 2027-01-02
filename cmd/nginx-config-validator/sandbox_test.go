package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dokku/nginx-config-validator/cmd/nginx-config-validator/commands"
)

// useFakeDocker points --sandbox-test at a docker stand-in that logs its calls and exits with a code for run
func useFakeDocker(t *testing.T, code string) string {
	return useFakeDockerSaying(t, code, "nginx: [emerg] fake refusal")
}

// useFakeDockerSaying points --sandbox-test at a docker stand-in that logs its calls, prints build paths for nginx -V,
// prints a line and exits with a code for other runs, and has no image, so each check pulls it
func useFakeDockerSaying(t *testing.T, code string, line string) string {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls.log")
	if err := os.WriteFile(filepath.Join(dir, "line"), []byte(line+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\necho \"$*\" >> " + log + "\nif [ \"$1\" = run ]; then\n  for a in \"$@\"; do [ \"$a\" = -V ] && echo 'configure arguments: --prefix=/etc/nginx' && exit 0; done\n  cat " + filepath.Join(dir, "line") + "\n  exit " + code + "\nfi\n[ \"$1\" = image ] && exit 1\nexit 0\n"
	docker := filepath.Join(dir, "docker")
	if err := os.WriteFile(docker, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	saved := commands.DockerBinary
	commands.DockerBinary = docker
	t.Cleanup(func() { commands.DockerBinary = saved })
	return log
}

func TestSandboxFlags(t *testing.T) {
	dir := t.TempDir()
	policy := writeFile(t, dir, "policy.yml", "version: 1\n")
	config := writeFile(t, dir, "app.conf", "server {\n  listen 80;\n}\n")
	for name, tc := range map[string]struct {
		args []string
		want int
	}{
		"image without sandbox":   {[]string{"check", "--policy", policy, "--context", "http", "--image", "nginx:mainline", config}, 2},
		"network without sandbox": {[]string{"check", "--policy", policy, "--context", "http", "--network", "none", config}, 2},
		"unknown network":         {[]string{"check", "--policy", policy, "--context", "http", "--sandbox-test", "--network", "host", config}, 2},
		"image like a flag":       {[]string{"check", "--policy", policy, "--context", "http", "--sandbox-test", "--image=--privileged", config}, 2},
	} {
		t.Run(name, func(t *testing.T) {
			if got := Run(tc.args); got != tc.want {
				t.Errorf("Run(%v) = %d, want %d", tc.args, got, tc.want)
			}
		})
	}
}

func TestSandboxImageSkipsTheDistroBuild(t *testing.T) {
	dir := t.TempDir()
	policy := writeFile(t, dir, "policy.yml", "version: 1\nnginx:\n  distro: ubuntu-22.04\n")
	config := writeFile(t, dir, "app.conf", "server {\n  listen 80;\n}\n")

	log := useFakeDocker(t, "0")
	if got := Run([]string{"check", "--policy", policy, "--context", "http", "--sandbox-test", "--image", "example/nginx:1", config}); got != 0 {
		t.Errorf("--image should pass, got %d", got)
	}
	calls, _ := os.ReadFile(log)
	if strings.Contains(string(calls), "build ") || !strings.Contains(string(calls), "pull --quiet -- example/nginx:1") {
		t.Errorf("--image should be pulled without building an image for nginx.distro:\n%s", calls)
	}

	log = useFakeDocker(t, "0")
	if got := Run([]string{"check", "--policy", policy, "--context", "http", "--sandbox-test", config}); got != 0 {
		t.Errorf("the distro image should be built and used, got %d", got)
	}
	calls, _ = os.ReadFile(log)
	if !strings.Contains(string(calls), "build --quiet --tag nginx-config-validator/ubuntu-22.04:") {
		t.Errorf("without --image the distro image should be built:\n%s", calls)
	}
}

func TestSandboxNeverRunsOnARefusedConfig(t *testing.T) {
	log := useFakeDocker(t, "0")
	dir := t.TempDir()
	policy := writeFile(t, dir, "policy.yml", "version: 1\n")
	config := writeFile(t, dir, "app.conf", "server {\n  listen 80;\n  root /etc;\n}\n")
	if got := Run([]string{"check", "--policy", policy, "--context", "http", "--sandbox-test", config}); got != 1 {
		t.Fatalf("a refused config should exit 1, got %d", got)
	}
	if _, err := os.Stat(log); !os.IsNotExist(err) {
		t.Error("docker should not be called for a refused config")
	}
}

func TestSandboxOutcomes(t *testing.T) {
	dir := t.TempDir()
	policy := writeFile(t, dir, "policy.yml", "version: 1\n")
	config := writeFile(t, dir, "app.conf", "server {\n  listen 80;\n}\n")

	log := useFakeDocker(t, "0")
	if got := Run([]string{"check", "--policy", policy, "--context", "http", "--sandbox-test", "--network", "none", config}); got != 0 {
		t.Fatalf("nginx -t passing should exit 0, got %d", got)
	}
	logged, _ := os.ReadFile(log)
	if !strings.Contains(string(logged), "run --rm --read-only --network none") || !strings.Contains(string(logged), "rm --force nginx-config-validator-") {
		t.Errorf("unexpected docker calls:\n%s", logged)
	}

	useFakeDocker(t, "1")
	out := captureStdout(t, func() {
		if got := Run([]string{"check", "--policy", policy, "--context", "http", "--sandbox-test", "--format", "json", config}); got != 1 {
			t.Errorf("nginx -t failing should exit 1, got %d", got)
		}
	})
	var report struct {
		Allowed  bool `json:"allowed"`
		Findings []struct {
			RuleID  string `json:"rule_id"`
			Message string `json:"message"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if report.Allowed || len(report.Findings) != 1 || report.Findings[0].RuleID != "sandbox-test" || !strings.Contains(report.Findings[0].Message, "fake refusal") {
		t.Errorf("nginx's refusal should be a sandbox-test finding: %s", out)
	}

	useFakeDockerSaying(t, "1", "nginx: [emerg] open() \"/x/nginx.pid\" failed (30: Read-only file system)")
	if got := Run([]string{"check", "--policy", policy, "--context", "http", "--sandbox-test", config}); got != 3 {
		t.Errorf("a write to the read-only root should exit 3, got %d", got)
	}

	useFakeDockerSaying(t, "1", "nginx: [emerg] cannot load certificate key \"/k.key\": BIO_new_file() failed (SSL: error:8000000D:system library::Permission denied)")
	out = captureStdout(t, func() {
		Run([]string{"check", "--policy", policy, "--context", "http", "--sandbox-test", "--format", "json", config})
	})
	if explained := strings.Contains(out, "runs as uid 65534"); explained != (os.Getuid() == 0) {
		t.Errorf("a permission error should be explained only when the check runs as root: %s", out)
	}

	useFakeDocker(t, "125")
	if got := Run([]string{"check", "--policy", policy, "--context", "http", "--sandbox-test", config}); got != 3 {
		t.Errorf("a docker error should exit 3, got %d", got)
	}
}

func TestSandboxFindingsEscapeInvisibleCharacters(t *testing.T) {
	dir := t.TempDir()
	policy := writeFile(t, dir, "policy.yml", "version: 1\n")
	config := writeFile(t, dir, "app.conf", "server {\n  listen 80;\n}\n")
	useFakeDockerSaying(t, "1", "nginx: [emerg] unknown directive \"x\u200dy\ufe0f\"")
	out := captureStdout(t, func() {
		Run([]string{"check", "--policy", policy, "--context", "http", "--sandbox-test", "--format", "json", config})
	})
	var report struct {
		Findings []struct {
			Message string `json:"message"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if len(report.Findings) != 1 || !strings.Contains(report.Findings[0].Message, `"x\u{200D}y\u{FE0F}"`) {
		t.Errorf("nginx's output should have its invisible characters escaped: %s", out)
	}
}

// TestSandboxWithDocker runs nginx -t in real containers. It needs docker and pulls nginx:mainline, so it only runs
// when NGINX_CONFIG_VALIDATOR_SANDBOX_TESTS is set.
func TestSandboxWithDocker(t *testing.T) {
	if os.Getenv("NGINX_CONFIG_VALIDATOR_SANDBOX_TESTS") == "" {
		t.Skip("set NGINX_CONFIG_VALIDATOR_SANDBOX_TESTS to run nginx -t in docker")
	}
	dir := t.TempDir()
	writeCertificate(t, dir)
	if err := os.MkdirAll(filepath.Join(dir, "inc"), 0o755); err != nil {
		t.Fatal(err)
	}
	paths := writeFile(t, dir, "paths.yml", "version: 1\npaths:\n  check: lexical\n  read: ["+dir+"]\n  include: ["+dir+"]\n  log: [/var/log/nginx, /var/log/app]\nrules:\n  read-path: {mode: paths}\n")
	refuses := writeFile(t, dir, "refuses.yml", "version: 1\npaths:\n  check: lexical\n")

	tls := writeFile(t, dir, "tls.conf", "events {}\nhttp {\n  server {\n    listen 80;\n    listen 443 ssl;\n    ssl_certificate "+dir+"/server.crt;\n    ssl_certificate_key "+dir+"/server.key;\n    return 200;\n  }\n}\n")
	invalid := writeFile(t, dir, "invalid.conf", "server {\n  listen 80;\n  location / { return 200; }\n  location / { return 200; }\n}\n")
	refused := writeFile(t, dir, "refused.conf", "server {\n  listen 80;\n  root /etc;\n}\n")
	fragment := writeFile(t, dir, "fragment.conf", "include inc/headers.conf;\nreturn 200;\n")
	writeFile(t, dir, "inc/headers.conf", "add_header X-Fragment 1;\n")
	listens := writeFile(t, dir, "listens.conf", "listen 127.0.0.1:8080;\nreturn 200;\n")
	serve := filepath.Join(dir, "www")
	if err := os.MkdirAll(filepath.Join(serve, "conf"), 0o755); err != nil {
		t.Fatal(err)
	}
	served := writeFile(t, serve, "conf/app.conf", "server {\n  listen 80;\n  location / {\n    root "+serve+";\n  }\n}\n")
	servePolicy := writeFile(t, dir, "serve.yml", "version: 1\npaths:\n  check: lexical\n  serve: ["+serve+"]\n")
	standard := writeFile(t, dir, "standard.conf", "server {\n  listen 80;\n  access_log /var/log/nginx/app-access.log;\n  error_log /var/log/nginx/app-error.log;\n}\n")
	runLog := writeFile(t, dir, "run-log.conf", "server {\n  listen 80;\n  access_log /var/log/nginx/app-access.log;\n  error_log /var/run/app-error.log;\n}\n")
	longParameter := writeFile(t, dir, "long-parameter.conf", "server {\n  listen 80;\n  add_header X-Long "+strings.Repeat("a", 3000)+";\n}\n")
	fullBuffer := writeFile(t, dir, "full-buffer.conf", "server {\n  listen 80;\n  add_header X-Long "+strings.Repeat("a", 4096)+";\n}\n")
	scripting := writeFile(t, dir, "scripting.yml", "version: 1\nallow:\n  scripting: true\n")
	luaString := writeFile(t, dir, "lua-string.conf", "server {\n  listen 80;\n  location / {\n    content_by_lua_block {\n      local s = \""+strings.Repeat("a", 3000)+"\"\n      ngx.say(#s)\n    }\n  }\n}\n")
	logs := writeFile(t, dir, "logs.conf", "server {\n  listen 80;\n  access_log /var/log/nginx/app-access.log;\n  error_log /var/log/app/app-error.log;\n}\n")

	cases := map[string]struct {
		args []string
		want int
	}{
		"listen 80 and a certificate":       {[]string{"check", "--policy", paths, "--sandbox-test", tls}, 0},
		"nginx refuses":                     {[]string{"check", "--policy", paths, "--context", "http", "--sandbox-test", invalid}, 1},
		"policy refuses":                    {[]string{"check", "--policy", refuses, "--context", "http", "--sandbox-test", refused}, 1},
		"missing image":                     {[]string{"check", "--policy", paths, "--context", "http", "--sandbox-test", "--image", "nginx-config-validator/missing:none", logs}, 3},
		"location fragment with includes":   {[]string{"check", "--policy", paths, "--context", "location", "--conf-root", dir, "--sandbox-test", "--network", "none", fragment}, 0},
		"log directories are writable":      {[]string{"check", "--policy", paths, "--context", "http", "--sandbox-test", logs}, 0},
		"standard preset":                   {[]string{"check", "--preset", "standard", "--context", "http", "--sandbox-test", "--network", "none", standard}, 0},
		"standard preset refuses run logs":  {[]string{"check", "--preset", "standard", "--context", "http", "--sandbox-test", "--network", "none", runLog}, 1},
		"a parameter nginx reads":           {[]string{"check", "--policy", paths, "--context", "http", "--sandbox-test", "--network", "none", longParameter}, 0},
		"a parameter that fills the buffer": {[]string{"check", "--policy", paths, "--context", "http", "--sandbox-test", "--network", "none", fullBuffer}, 3},
		"a long lua string":                 {[]string{"check", "--policy", scripting, "--context", "http", "--sandbox-test", "--network", "none", "--image", "openresty/openresty:alpine", luaString}, 0},
		"openresty":                         {[]string{"check", "--policy", paths, "--context", "http", "--sandbox-test", "--image", "openresty/openresty:alpine", logs}, 0},
		"fragment that listens":             {[]string{"check", "--policy", paths, "--context", "server", "--sandbox-test", listens}, 0},
		"conf root in a serve directory":    {[]string{"check", "--policy", servePolicy, "--context", "http", "--sandbox-test", served}, 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if got := Run(tc.args); got != tc.want {
				t.Errorf("Run(%v) = %d, want %d", tc.args, got, tc.want)
			}
		})
	}

	out := captureStdout(t, func() {
		Run([]string{"check", "--policy", paths, "--context", "http", "--sandbox-test", "--format", "json", invalid})
	})
	var report struct {
		Findings []struct {
			Message string `json:"message"`
			File    string `json:"file"`
			Line    int    `json:"line"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if len(report.Findings) != 1 || report.Findings[0].File != invalid || report.Findings[0].Line != 4 || strings.Contains(report.Findings[0].Message, ".nginx-config-validator-") {
		t.Errorf("nginx's error should be one finding at %s:4 without the wrapper's path: %s", invalid, out)
	}
}

// TestSandboxCreatesNothingOnTheHost checks that read paths that do not exist are not created by docker as bind
// sources, and that paths with a colon or a comma are mounted. It needs docker, so it only runs when
// NGINX_CONFIG_VALIDATOR_SANDBOX_TESTS is set.
func TestSandboxCreatesNothingOnTheHost(t *testing.T) {
	if os.Getenv("NGINX_CONFIG_VALIDATOR_SANDBOX_TESTS") == "" {
		t.Skip("set NGINX_CONFIG_VALIDATOR_SANDBOX_TESTS to run nginx -t in docker")
	}
	base := t.TempDir()
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a:b", "c,d"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(base, name)
			if err := os.MkdirAll(filepath.Join(dir, "conf.d"), 0o755); err != nil {
				t.Fatal(err)
			}
			writeCertificate(t, dir)
			policy := writeFile(t, dir, "policy.yml", "version: 1\npaths:\n  check: lexical\n  read: [\""+dir+"\"]\nrules:\n  read-path: {mode: paths}\n")
			good := writeFile(t, dir, "good.conf", "server {\n  listen 443 ssl;\n  ssl_certificate \""+dir+"/server.crt\";\n  ssl_certificate_key \""+dir+"/server.key\";\n}\n")
			if got := Run([]string{"check", "--policy", policy, "--context", "http", "--sandbox-test", "--network", "none", good}); got != 0 {
				t.Errorf("a config under %s should pass nginx -t, got %d", dir, got)
			}

			missing := filepath.Join(dir, "conf.d", "x.conf")
			nested := filepath.Join(dir, "new", "deeper", "evil.conf")
			bad := writeFile(t, dir, "bad.conf", "server {\n  listen 443 ssl;\n  ssl_certificate \""+missing+"\";\n  ssl_certificate_key \""+nested+"\";\n}\n")
			if got := Run([]string{"check", "--policy", policy, "--context", "http", "--sandbox-test", "--network", "none", bad}); got != 1 {
				t.Errorf("nginx -t should refuse missing certificates, got %d", got)
			}
			for _, p := range []string{missing, filepath.Join(dir, "new")} {
				if _, err := os.Lstat(p); !os.IsNotExist(err) {
					t.Errorf("%s was created on the host: %v", p, err)
				}
			}
		})
	}
}

// writeCertificate writes a self-signed certificate and its key, readable by the container's user
func writeCertificate(t *testing.T, dir string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "app.example.com"},
		DNSNames:     []string{"app.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, "server.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	writeFile(t, dir, "server.key", string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})))
}

func TestCouldNotCheckErrorsAreEscaped(t *testing.T) {
	dir := t.TempDir()
	policy := writeFile(t, dir, "policy.yml", "version: 1\n")
	config := writeFile(t, dir, "app.conf", "server {\n  listen 80;\n}\n")
	useFakeDockerSaying(t, "125", "oops\u202e\x1b[31m\\u{202E}")
	stderr := captureStderr(t, func() {
		if got := Run([]string{"check", "--policy", policy, "--context", "http", "--sandbox-test", config}); got != 3 {
			t.Errorf("a docker error should exit 3, got %d", got)
		}
	})
	if !strings.Contains(stderr, `oops\u{202E}\x1b[31m\\u{202E}`) || strings.ContainsAny(stderr, "\u202e\x1b") {
		t.Errorf("docker's output should be escaped on stderr: %q", stderr)
	}

	missing := filepath.Join(dir, "p\u202e\x1b[31m\nfake.conf:1: allowed.yml")
	stderr = captureStderr(t, func() {
		if got := Run([]string{"check", "--policy", missing, "--context", "http", config}); got != 3 {
			t.Errorf("a missing policy should exit 3, got %d", got)
		}
	})
	if strings.ContainsAny(stderr, "\u202e\x1b") || strings.Count(stderr, "\n") > 1 || !strings.Contains(stderr, `p\u{202E}\x1b[31m\x0afake.conf:1: allowed.yml`) {
		t.Errorf("the policy file name should be escaped on stderr: %q", stderr)
	}
}

func TestParseErrorsAreEscaped(t *testing.T) {
	dir := t.TempDir()
	policy := writeFile(t, dir, "policy.yml", "version: 1\npaths:\n  include: ["+dir+"]\n")
	writeFile(t, dir, "inc\u202e\x1b[31m\nfake.conf:1: allowed.conf", "listen 80\n")
	config := writeFile(t, dir, "app.conf", "include "+dir+"/inc*.conf;\n")
	stderr := captureStderr(t, func() {
		if got := Run([]string{"check", "--policy", policy, "--context", "server", config}); got != 3 {
			t.Errorf("a parse error should exit 3, got %d", got)
		}
	})
	if strings.ContainsAny(stderr, "\u202e\x1b") || strings.Count(stderr, "\n") > 1 || !strings.Contains(stderr, `inc\u{202E}\x1b[31m\x0afake.conf:1: allowed.conf`) {
		t.Errorf("the parse error should be escaped on stderr: %q", stderr)
	}
}

func TestTooLongParameterErrorsAreEscaped(t *testing.T) {
	dir := t.TempDir()
	policy := writeFile(t, dir, "policy.yml", "version: 1\n")
	config := writeFile(t, dir, "app.conf", "listen \x1b[31m\\\nok\u202e"+strings.Repeat("a", 5000)+";\n")
	stderr := captureStderr(t, func() {
		if got := Run([]string{"check", "--policy", policy, "--context", "server", config}); got != 3 {
			t.Errorf("a too long parameter should exit 3, got %d", got)
		}
	})
	if strings.ContainsAny(stderr, "\u202e\x1b") || strings.Count(stderr, "\n") > 1 || !strings.Contains(stderr, `too long parameter "\x1b[31m\\\x0aok`) {
		t.Errorf("the parse error should be escaped on stderr: %q", stderr)
	}
}

func TestQuotedValuesAreEscapedOnce(t *testing.T) {
	dir := t.TempDir()
	policy := writeFile(t, dir, "policy.yml", "version: 1\ndomains:\n  allow: [example.com]\n")
	config := writeFile(t, dir, "app.conf", "server {\n  listen 80;\n  server_name a\u200db.example.com;\n  location ~ \\.(php|phtml) {\n    return 404;\n  }\n}\n")
	wants := []string{`server_name "a\u{200D}b.example.com" is not in domains.allow`, `location regex "\\.(php|phtml)" has neither`}
	stdout := captureStdout(t, func() {
		Run([]string{"check", "--policy", policy, "--context", "http", config})
	})
	for _, want := range wants {
		if !strings.Contains(stdout, want) {
			t.Errorf("the text output should hold %s: %q", want, stdout)
		}
	}
	stdout = captureStdout(t, func() {
		Run([]string{"check", "--policy", policy, "--context", "http", "--format", "json", config})
	})
	var report struct {
		Findings []struct {
			Message string `json:"message"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("%v: %q", err, stdout)
	}
	for _, want := range wants {
		found := false
		for _, f := range report.Findings {
			found = found || strings.Contains(f.Message, want)
		}
		if !found {
			t.Errorf("a JSON message should hold %s: %+v", want, report.Findings)
		}
	}
}

func TestMultilineErrorsKeepTheirLines(t *testing.T) {
	dir := t.TempDir()
	policy := writeFile(t, dir, "policy.yml", "version: 1\nrules:\n  nope1:\n    action: warn\n  \"nope\\u202e2\\nfake\":\n    action: warn\n")
	config := writeFile(t, dir, "app.conf", "server {\n  listen 80;\n}\n")
	stderr := captureStderr(t, func() {
		if got := Run([]string{"check", "--policy", policy, "--context", "http", config}); got != 3 {
			t.Errorf("an invalid policy should exit 3, got %d", got)
		}
	})
	if !strings.Contains(stderr, "invalid policy:\n  rules.nope1 is not a known rule\n") || !strings.Contains(stderr, `  rules.nope\u{202E}2\x0afake is not a known rule`) || strings.Contains(stderr, "\u202e") {
		t.Errorf("each problem should be on its own escaped line: %q", stderr)
	}

}

func TestSandboxOutputCannotStartALine(t *testing.T) {
	dir := t.TempDir()
	policy := writeFile(t, dir, "policy.yml", "version: 1\n")
	config := writeFile(t, dir, "app.conf", "server {\n  listen 80;\n}\n")
	forged := "nginx: [emerg] open() \"/x\napp.conf:2: refuse: forged [serve-path, risk high]\nallowed (0 findings)\" failed (30: Read-only file system)"
	for _, code := range []string{"1", "125"} {
		useFakeDockerSaying(t, code, forged)
		stderr := captureStderr(t, func() {
			if got := Run([]string{"check", "--policy", policy, "--context", "http", "--sandbox-test", config}); got != 3 {
				t.Errorf("exit %s: want 3, got %d", code, got)
			}
		})
		if strings.Count(strings.TrimRight(stderr, "\n"), "\n") > 0 || !strings.Contains(stderr, `/x\x0aapp.conf:2: refuse: forged [serve-path, risk high]\x0aallowed (0 findings)`) {
			t.Errorf("exit %s: docker's output should stay on one escaped line: %q", code, stderr)
		}
	}
}

func TestQuotedValuesCannotEndTheirQuotes(t *testing.T) {
	dir := t.TempDir()
	policy := writeFile(t, dir, "policy.yml", "version: 1\ndomains:\n  allow: [example.com]\n")
	config := writeFile(t, dir, "app.conf", "server {\n  listen 80;\n  server_name \"x\\\" is fine; y\";\n}\n")
	stdout := captureStdout(t, func() {
		Run([]string{"check", "--policy", policy, "--context", "http", config})
	})
	if !strings.Contains(stdout, `server_name "x"" is fine; y" is not in domains.allow`) {
		t.Errorf("a quote in a value should be doubled: %q", stdout)
	}
}

func TestSandboxErrorsAreOneFinding(t *testing.T) {
	dir := t.TempDir()
	policy := writeFile(t, dir, "policy.yml", "version: 1\n")
	config := writeFile(t, dir, "app.conf", "server {\n  listen 80;\n}\n")
	useFakeDockerSaying(t, "1", "nginx: [emerg] unknown directive \"a\nnginx: [emerg] fake in /etc/shadow:9\" in "+config+":2\nnginx: configuration file "+config+" test failed")
	stdout := captureStdout(t, func() {
		if got := Run([]string{"check", "--policy", policy, "--context", "http", "--sandbox-test", config}); got != 1 {
			t.Errorf("want exit 1, got %d", got)
		}
	})
	if strings.Count(stdout, "sandbox-test") != 1 || !strings.Contains(stdout, config+`:2: refuse: nginx -t refused the config: unknown directive "a\x0afake in /etc/shadow:9"`) {
		t.Errorf("nginx's errors should be one finding with the line feed escaped: %q", stdout)
	}
}
