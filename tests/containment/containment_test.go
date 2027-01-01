// Package containment runs nginx on the fixtures the policy allows, under strace, and fails when a worker touches a
// file outside the policy's directories. It only ever runs nginx on the fixtures in this directory.
package containment

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dokku/nginx-config-validator/validator"
)

// straceImage is the image the tracer runs in, next to nginx and sharing its process and network namespaces
const straceImage = "nginx-config-validator-strace:containment"

// straceDockerfile builds straceImage
const straceDockerfile = "FROM ubuntu:24.04\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends strace procps curl ca-certificates && rm -rf /var/lib/apt/lists/*\n"

// quoted matches a quoted string in strace output, with strace's escapes
var quoted = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`)

// dirFD matches a directory file descriptor decoded by strace -y, such as AT_FDCWD</> or 5</srv/app>, right before
// a path argument
var dirFD = regexp.MustCompile(`(?:AT_FDCWD|-?[0-9]+)<([^>]*)>, "$`)

// touchedPaths returns the absolute, cleaned paths a line of strace -f -y -e trace=%file output names. A relative
// path is joined to the directory its descriptor argument names.
func touchedPaths(line string) []string {
	open := strings.IndexByte(line, '(')
	if open < 0 {
		return nil
	}
	args := line[open+1:]
	if end := strings.LastIndex(args, ") = "); end >= 0 {
		args = args[:end]
	}
	found := []string{}
	for _, match := range quoted.FindAllStringSubmatchIndex(args, -1) {
		value := unescape(args[match[2]:match[3]])
		if value == "" {
			continue
		}
		if !strings.HasPrefix(value, "/") {
			dir := "/"
			if fd := dirFD.FindStringSubmatch(args[:match[0]+1]); fd != nil {
				dir = fd[1]
			}
			value = dir + "/" + value
		}
		found = append(found, path.Clean(value))
	}
	return found
}

// unescape undoes the escapes strace writes in quoted strings for the characters that matter in paths
func unescape(value string) string {
	return strings.NewReplacer(`\"`, `"`, `\\`, `\`, `\n`, "\n", `\t`, "\t").Replace(value)
}

// allowed returns whether a path is one of the roots or inside one
func allowed(p string, roots []string) bool {
	for _, root := range roots {
		if p == root || strings.HasPrefix(p, strings.TrimSuffix(root, "/")+"/") {
			return true
		}
	}
	return false
}

// violations returns the lines of a trace that touch a path outside the roots
func violations(trace string, roots []string) []string {
	bad := []string{}
	for _, line := range strings.Split(trace, "\n") {
		for _, p := range touchedPaths(line) {
			if !allowed(p, roots) {
				bad = append(bad, fmt.Sprintf("%s (in %s)", p, strings.TrimSpace(line)))
			}
		}
	}
	return bad
}

func TestTouchedPaths(t *testing.T) {
	cases := map[string][]string{
		`7     openat(AT_FDCWD</>, "/srv/app/index.html", O_RDONLY|O_NONBLOCK) = 11</srv/app/index.html>`:        {"/srv/app/index.html"},
		`7     newfstatat(AT_FDCWD</>, "/srv/app/etc/passwd", 0xfff, 0) = -1 ENOENT (No such file or directory)`: {"/srv/app/etc/passwd"},
		`7     openat(5</srv/app>, "static/a.txt", O_RDONLY) = 6</srv/app/static/a.txt>`:                         {"/srv/app/static/a.txt"},
		`7     openat(AT_FDCWD</var/lib>, "../../etc/shadow", O_RDONLY) = -1 EACCES (Permission denied)`:         {"/etc/shadow"},
		`7     renameat(AT_FDCWD</>, "/var/cache/nginx/a", AT_FDCWD</>, "/etc/x") = 0`:                           {"/var/cache/nginx/a", "/etc/x"},
		`7     +++ exited with 0 +++`: {},
	}
	for line, want := range cases {
		if got := touchedPaths(line); fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("touchedPaths(%q) = %v, want %v", line, got, want)
		}
	}
	trace := "7 openat(AT_FDCWD</>, \"/srv/app/x\", O_RDONLY) = 3\n7 openat(AT_FDCWD</>, \"/etc/shadow\", O_RDONLY) = 3\n7 openat(AT_FDCWD</>, \"/etc/passwd\", O_RDONLY) = 3\n"
	if bad := violations(trace, []string{"/srv/app", "/etc/passwd"}); len(bad) != 1 || !strings.HasPrefix(bad[0], "/etc/shadow ") {
		t.Errorf("violations = %v", bad)
	}
}

// docker runs docker and returns its output
func docker(t *testing.T, ctx context.Context, args ...string) string {
	t.Helper()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// readLines returns the lines of a file that are not empty
func readLines(t *testing.T, name string) []string {
	t.Helper()
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	lines := []string{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if line := strings.TrimSpace(scanner.Text()); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// trace runs nginx with a config, sends every request in requests.txt after a first request, and returns what strace
// saw the workers do
func trace(t *testing.T, ctx context.Context, image string, config string) string {
	t.Helper()
	srv, err := filepath.Abs("srv")
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("nginx-config-validator-containment-%d-%s", os.Getpid(), strings.TrimSuffix(filepath.Base(config), ".conf"))
	tracer := name + "-strace"
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "--force", name, tracer).Run()
	})

	docker(t, ctx, "run", "--detach", "--name", name, "--pids-limit", "256", "--memory", "512m", "--volume", config+":/etc/nginx/nginx.conf:ro", "--volume", srv+":/srv/app:ro",
		"--entrypoint", "nginx", image, "-g", "daemon off;")
	docker(t, ctx, "run", "--detach", "--name", tracer, "--pid", "container:"+name, "--network", "container:"+name,
		"--pids-limit", "256", "--memory", "512m", "--cap-add", "SYS_PTRACE", straceImage, "sleep", "infinity")
	docker(t, ctx, "exec", tracer, "sh", "-c", "for i in $(seq 50); do curl -s -o /dev/null http://127.0.0.1:8080/ && exit 0; sleep 0.2; done; exit 1")
	docker(t, ctx, "exec", "--detach", tracer, "sh", "-c", `strace -f -y -e trace=%file -o /tmp/trace $(pgrep -f '^nginx: worker' | sed 's/^/-p /')`)
	time.Sleep(2 * time.Second)

	script := strings.Builder{}
	for _, request := range readLines(t, "requests.txt") {
		fmt.Fprintf(&script, "curl --path-as-is -s -o /dev/null 'http://127.0.0.1:8080%s'\n", strings.ReplaceAll(request, "'", ""))
	}
	docker(t, ctx, "exec", tracer, "sh", "-c", script.String())
	time.Sleep(time.Second)
	docker(t, ctx, "exec", tracer, "pkill", "strace")
	time.Sleep(time.Second)
	return docker(t, ctx, "exec", tracer, "cat", "/tmp/trace")
}

// TestContainment runs nginx on every allowed fixture under strace. It needs docker, so it only runs when
// NGINX_CONFIG_VALIDATOR_CONTAINMENT_IMAGE names the nginx image to test.
func TestContainment(t *testing.T) {
	image := os.Getenv("NGINX_CONFIG_VALIDATOR_CONTAINMENT_IMAGE")
	if image == "" {
		t.Skip("set NGINX_CONFIG_VALIDATOR_CONTAINMENT_IMAGE to an nginx image to run the containment tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()

	build := exec.CommandContext(ctx, "docker", "build", "--quiet", "--tag", straceImage, "-")
	build.Stdin = strings.NewReader(straceDockerfile)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("docker build: %v\n%s", err, out)
	}
	docker(t, ctx, "pull", "--quiet", image)

	f, err := os.Open("policy.yml")
	if err != nil {
		t.Fatal(err)
	}
	p, err := validator.LoadPolicy(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	roots := append(append(append(append([]string{}, p.Paths.Serve...), p.Paths.Log...), p.Paths.Cache...), p.Paths.Read...)
	roots = append(roots, readLines(t, "system-paths.txt")...)

	fixtures, err := filepath.Glob("fixtures/*.conf")
	if err != nil || len(fixtures) == 0 {
		t.Fatalf("no fixtures: %v", err)
	}
	for _, fixture := range fixtures {
		t.Run(filepath.Base(fixture), func(t *testing.T) {
			config, err := filepath.Abs(fixture)
			if err != nil {
				t.Fatal(err)
			}
			report, err := validator.Check(ctx, validator.Input{FS: os.DirFS("/"), Entry: config, Context: "main", ConfRoot: filepath.Dir(config)}, p)
			if err != nil || !report.Allowed {
				t.Fatalf("the fixture must be allowed by the policy: %v %+v", err, report)
			}
			output := trace(t, ctx, image, config)
			if !strings.Contains(output, "/srv/app") {
				t.Fatalf("strace saw no file access under /srv/app, so it did not trace the workers:\n%s", output)
			}
			if bad := violations(output, roots); len(bad) > 0 {
				t.Errorf("a worker touched files outside the policy's directories:\n%s", strings.Join(bad, "\n"))
			}
		})
	}

	for canary, escapes := range map[string]string{"escape.conf": "/etc/", "passwd.conf": "/etc/passwd "} {
		t.Run("canary "+canary, func(t *testing.T) {
			config, err := filepath.Abs(filepath.Join("canary", canary))
			if err != nil {
				t.Fatal(err)
			}
			report, err := validator.Check(ctx, validator.Input{FS: os.DirFS("/"), Entry: config, Context: "main", ConfRoot: filepath.Dir(config)}, p)
			if err != nil || report.Allowed {
				t.Fatalf("the canary must be refused by the policy: %v %+v", err, report)
			}
			bad := violations(trace(t, ctx, image, config), roots)
			found := false
			for _, line := range bad {
				if strings.HasPrefix(line, escapes) {
					found = true
				}
			}
			if !found {
				t.Errorf("the canary reads %s, so the trace should show it outside the policy's directories; strace -y or trace=%%file does not work as expected, or an allowlist covers it: %v", strings.TrimSpace(escapes), bad)
			}
		})
	}
}
