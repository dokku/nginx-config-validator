// Package sandbox runs nginx -t on a config in a throwaway, hardened container. Only the CLI uses it, after the
// static checks allow the config.
package sandbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dokku/nginx-config-validator/internal/textescape"
)

// RunTimeout is how long nginx -t may run, pull excluded, before its container is killed
var RunTimeout = 120 * time.Second

// PrepareTimeout is how long pulling or building the image may take
var PrepareTimeout = 10 * time.Minute

// NobodyID is the uid and gid the container runs as when the caller is root. nginx started as root without
// capabilities fails to chown its temp directories, and running it as root would undo --cap-drop ALL's intent.
const NobodyID = 65534

// Networks are the values Options.Network accepts
var Networks = []string{"bridge", "none"}

// tmpfsDirs are the directories nginx writes to at startup, which get an empty tmpfs in the read-only container
var tmpfsDirs = []string{"/tmp", "/run", "/var/log/nginx", "/var/lib/nginx", "/var/cache/nginx"}

// Options describe what to test
type Options struct {
	// Docker is the docker binary, docker on PATH when empty
	Docker string

	// Image is the nginx image; see DefaultImage
	Image string

	// Network is bridge or none
	Network string

	// Entry is the absolute path of the config or fragment
	Entry string

	// Context is main, or the parent block of a fragment
	Context string

	// ConfRoot is the directory relative includes resolve against; the wrapper config is mounted there
	ConfRoot string

	// Files are the config files the static check read, mounted read-only at their own paths
	Files []string

	// ReadPaths are files without variables that read-path allowed, mounted read-only at their own paths
	ReadPaths []string

	// ServeDirs are mounted read-only at their own paths
	ServeDirs []string

	// WriteDirs are the policy's log and cache directories, which get a tmpfs
	WriteDirs []string

	// UID and GID are the caller's ids; root runs as NobodyID
	UID int
	GID int

	// IPv6 adds the IPv6 nonlocal bind sysctl; set it when /proc/sys/net/ipv6 exists on the host
	IPv6 bool

	// ImageDirs are directories the image's nginx writes to at startup, such as its pid, log and temp directories,
	// which get a tmpfs; see BuildDirs
	ImageDirs []string
}

// Label is the label every sandbox container carries, to find leftovers
const Label = "com.dokku.nginx-config-validator.sandbox"

// CleanupTimeout is how long removing the container may take after a run
var CleanupTimeout = 30 * time.Second

// Result is the outcome of nginx -t
type Result struct {
	// Passed is set when nginx -t exited 0
	Passed bool

	// Output is what nginx printed
	Output string

	// Wrapper is the path of the wrapper config in the container
	Wrapper string
}

// Message is one error nginx -t printed
type Message struct {
	// Text is the error without nginx's prefix and location
	Text string

	// File and Line are where nginx located the error; File is the entry and Line 0 when it did not
	File string
	Line int
}

// messagePattern matches an error of nginx, such as nginx: [emerg] unknown directive "x" in /etc/a.conf:3, which can
// span lines when it echoes config text holding a line feed. The text is matched greedily, so the location is taken
// from the last " in /file:N", which is the one nginx adds
var messagePattern = regexp.MustCompile(`(?s)^nginx: \[(emerg|alert|crit|error|warn)\] (?:(.*) in (/.*):([0-9]+)|(.*))$`)

// Messages returns the error nginx -t printed as one message, with the wrapper config's path replaced by the entry's.
// nginx -t stops at its first error, but it echoes config text in its messages as written, so a line feed in the
// config can split an error over lines and make some of them look like errors of their own. A line that does not
// start with nginx: [ belongs to the error before it. The message holds the errors from the first one that is not a
// warning to the end, joined with line feeds, which the finding escapes as \x0a, and leaves warnings out, since
// nginx -t passes a config it only warns about. It is placed where the last error says, warning or not, since nginx
// ends the real error with its location on the last line before its closing line. Output with no error is returned
// as one message, made of the lines that are not warnings, or of the warnings when there is nothing else.
func (r *Result) Messages(entry string) []Message {
	lines := strings.Split(strings.TrimRight(r.Output, "\n"), "\n")
	for len(lines) > 0 && closingLine(strings.TrimSpace(lines[len(lines)-1])) {
		lines = lines[:len(lines)-1]
	}
	errs := []string{}
	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		switch {
		case strings.HasPrefix(line, "nginx: ["):
			errs = append(errs, line)
		case len(errs) > 0:
			errs[len(errs)-1] += "\n" + line
		}
	}
	first := -1
	for i, text := range errs {
		if match := messagePattern.FindStringSubmatch(text); match != nil && match[1] != "warn" {
			first = i
			break
		}
	}
	if first >= 0 {
		texts := []string{}
		message := Message{File: entry}
		for _, text := range errs[first:] {
			match := messagePattern.FindStringSubmatch(text)
			if match == nil {
				texts = append(texts, text)
				continue
			}
			message.File, message.Line = entry, 0
			text := match[2]
			if match[3] == "" {
				text = match[5]
			}
			if match[1] != "warn" {
				texts = append(texts, text)
			}
			if match[3] != "" && match[3] != r.Wrapper {
				message.File = match[3]
				message.Line, _ = strconv.Atoi(match[4])
			}
		}
		message.Text = strings.Join(texts, "\n")
		if r.Wrapper != "" {
			message.Text = strings.ReplaceAll(message.Text, r.Wrapper, "the wrapper config")
		}
		return []Message{message}
	}
	other := []string{}
	warnings := []string{}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if match := messagePattern.FindStringSubmatch(line); match != nil {
			warnings = append(warnings, line)
			continue
		}
		other = append(other, line)
	}
	if len(other) == 0 {
		other = warnings
	}
	return []Message{{Text: strings.Join(other, "; "), File: entry}}
}

// closingPattern matches a line nginx -t ends its output with, saying whether the config passed. It must match the
// whole line, since config text can make nginx print a line that starts the same way and ends with its location
var closingPattern = regexp.MustCompile(`^nginx: (the )?configuration file .* (syntax is ok|test is successful|test failed)$`)

// closingLine returns whether a line is one nginx -t ends its output with
func closingLine(line string) bool {
	return closingPattern.MatchString(line)
}

// CouldNotRun is an error that means nginx -t did not get to judge the config: docker is missing, the image could
// not be pulled or built, docker failed, or the run timed out
type CouldNotRun struct {
	Message string
	// Output is what docker or nginx printed, when the error holds it
	Output string
	Err    error
}

// Error returns the message, then the output and the cause when there are any. The output is not split into lines:
// nginx echoes config text in it as written, so a line feed there may come from the config
func (e *CouldNotRun) Error() string {
	text := e.Message
	if e.Output != "" {
		text += ": " + e.Output
	}
	if e.Err != nil {
		text += ": " + e.Err.Error()
	}
	return text
}

// Unwrap returns the cause
func (e *CouldNotRun) Unwrap() error {
	return e.Err
}

// distroPattern matches the nginx.distro values the sandbox can build an image for, such as ubuntu-22.04
var distroPattern = regexp.MustCompile(`^(ubuntu|debian)-([0-9][0-9.]*)$`)

// DefaultImage returns the image for a policy's nginx settings: nginx:<max>, or nginx:mainline for latest or unset
func DefaultImage(nginxMax string) string {
	if nginxMax == "" || nginxMax == "latest" {
		return "nginx:mainline"
	}
	return "nginx:" + nginxMax
}

// DistroDockerfile returns the Dockerfile of an image with a distro's own nginx package, and the tag it is built as
func DistroDockerfile(distro string) (string, string, error) {
	match := distroPattern.FindStringSubmatch(distro)
	if match == nil {
		return "", "", fmt.Errorf("no sandbox image for nginx.distro %s, pass --image", textescape.Quote(distro))
	}
	dockerfile := fmt.Sprintf("FROM %s:%s\nRUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nginx && rm -rf /var/lib/apt/lists/*\n", match[1], match[2])
	sum := sha256.Sum256([]byte(dockerfile))
	return dockerfile, fmt.Sprintf("nginx-config-validator/%s:%s", distro, hex.EncodeToString(sum[:])[:16]), nil
}

// Wrapper returns the config nginx -t is pointed at: an include of the entry, inside the blocks down to its context
func Wrapper(contextName string, entry string) (string, error) {
	include := fmt.Sprintf("include %s;", quote(entry))
	listen := "listen unix:/tmp/.nginx-config-validator.sock;"
	switch contextName {
	case "", "main":
		return include + "\n", nil
	case "http":
		return fmt.Sprintf("events {}\nhttp {\n  %s\n}\n", include), nil
	case "server":
		return fmt.Sprintf("events {}\nhttp {\n  server {\n    %s\n  }\n}\n", include), nil
	case "location":
		return fmt.Sprintf("events {}\nhttp {\n  server {\n    location / {\n      %s\n    }\n  }\n}\n", include), nil
	case "stream":
		return fmt.Sprintf("events {}\nstream {\n  %s\n}\n", include), nil
	case "stream.server":
		return fmt.Sprintf("events {}\nstream {\n  server {\n    %s\n    %s\n  }\n}\n", listen, include), nil
	}
	return "", fmt.Errorf("unknown context %s", textescape.Quote(contextName))
}

// quote returns a path as an nginx string
func quote(path string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(path) + `"`
}

// ContainerName returns a container name for this process: nginx-config-validator-<pid>-<random>
func ContainerName() string {
	buf := make([]byte, 4)
	_, _ = rand.Read(buf)
	return fmt.Sprintf("nginx-config-validator-%d-%s", os.Getpid(), hex.EncodeToString(buf))
}

// ids returns the uid and gid the container runs as
func (o Options) ids() (int, int) {
	if o.UID == 0 {
		return NobodyID, NobodyID
	}
	return o.UID, o.GID
}

// Args returns the docker arguments that run nginx -t on a wrapper config mounted at wrapperPath in the container.
// Serve directories that are not existing directories, and files that are not existing regular files, are left out:
// docker would otherwise create a missing bind source on the host as a root-owned directory. It fails on a path with
// a control character, which a mount specification cannot carry.
func (o Options) Args(name string, wrapperHost string, wrapperPath string) ([]string, error) {
	if err := CheckImage(o.Image); err != nil {
		return nil, err
	}
	uid, gid := o.ids()
	args := []string{
		"run", "--rm", "--read-only",
		"--network", o.Network,
		"--name", name,
		"--label", Label,
		"--user", fmt.Sprintf("%d:%d", uid, gid),
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--pids-limit", "64",
		"--memory", "1g",
		"--sysctl", "net.ipv4.ip_unprivileged_port_start=0",
		"--sysctl", "net.ipv4.ip_nonlocal_bind=1",
	}
	if o.IPv6 {
		args = append(args, "--sysctl", "net.ipv6.ip_nonlocal_bind=1")
	}

	writeDirs := []string{}
	for _, dir := range append(append([]string{}, o.WriteDirs...), o.ImageDirs...) {
		writeDirs = append(writeDirs, runAlias(filepath.Clean(dir)))
	}
	tmpfs := unique(append(append([]string{}, tmpfsDirs...), writeDirs...))
	for _, dir := range tmpfs {
		spec, err := mountSpec("type=tmpfs", "target="+dir, "tmpfs-mode=1777", "tmpfs-size=16m")
		if err != nil {
			return nil, err
		}
		args = append(args, "--mount", spec)
	}

	mounted := map[string]bool{}
	var dirs []string
	for _, dir := range unique(o.ServeDirs) {
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			continue
		}
		if confDir := filepath.Dir(wrapperPath); confDir == dir || under(confDir, []string{dir}) {
			continue
		}
		spec, err := bindSpec(dir, dir)
		if err != nil {
			return nil, err
		}
		dirs = append(dirs, dir)
		args = append(args, "--mount", spec)
		mounted[dir] = true
	}
	for _, file := range unique(append(append([]string{}, o.Files...), o.ReadPaths...)) {
		if mounted[file] || under(file, dirs) || file == wrapperPath {
			continue
		}
		if info, err := os.Stat(file); err != nil || !info.Mode().IsRegular() {
			continue
		}
		spec, err := bindSpec(file, file)
		if err != nil {
			return nil, err
		}
		args = append(args, "--mount", spec)
		mounted[file] = true
	}
	spec, err := bindSpec(wrapperHost, wrapperPath)
	if err != nil {
		return nil, err
	}
	args = append(args, "--mount", spec)
	return append(args, "--entrypoint", "nginx", "--", o.Image, "-t", "-c", wrapperPath), nil
}

// bindSpec returns the --mount value that binds a host path read-only at a container path
func bindSpec(source string, target string) (string, error) {
	return mountSpec("type=bind", "source="+source, "target="+target, "readonly")
}

// mountSpec joins --mount fields, which docker reads as one CSV record: a field with a comma or a double quote is
// quoted, and a field with a control character is refused
func mountSpec(fields ...string) (string, error) {
	quoted := make([]string, len(fields))
	for i, field := range fields {
		for _, r := range field {
			if r < 0x20 || r == 0x7f {
				return "", &CouldNotRun{Message: fmt.Sprintf("unable to mount %s: it holds a control character", textescape.Quote(field))}
			}
		}
		if strings.ContainsAny(field, `,"`) {
			field = `"` + strings.ReplaceAll(field, `"`, `""`) + `"`
		}
		quoted[i] = field
	}
	return strings.Join(quoted, ","), nil
}

// CheckImage returns an error for an image name docker would read as a flag
func CheckImage(image string) error {
	if image == "" || strings.HasPrefix(image, "-") {
		return &CouldNotRun{Message: fmt.Sprintf("invalid image %s", textescape.Quote(image))}
	}
	return nil
}

// BuildDirs returns the directories the image's nginx writes to at startup, from the paths it was built with: those
// of its pid, lock and log files, and its temp directories. Directories under the default tmpfs directories are left
// out, and /var/run is taken as /run.
func (o Options) BuildDirs(ctx context.Context) ([]string, error) {
	if err := CheckImage(o.Image); err != nil {
		return nil, err
	}
	docker, err := exec.LookPath(o.docker())
	if err != nil {
		return nil, &CouldNotRun{Message: "docker is not installed", Err: err}
	}
	ctx, cancel := context.WithTimeout(ctx, RunTimeout)
	defer cancel()
	name := ContainerName()
	defer o.remove(docker, name)
	uid, gid := o.ids()
	out, err := exec.CommandContext(ctx, docker, "run", "--rm", "--read-only", "--network", "none", "--name", name,
		"--label", Label, "--user", fmt.Sprintf("%d:%d", uid, gid), "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "--pids-limit", "64", "--memory", "256m",
		"--entrypoint", "nginx", "--", o.Image, "-V").CombinedOutput()
	if err != nil {
		return nil, &CouldNotRun{Message: "unable to read the build paths of " + o.Image, Output: strings.TrimSpace(string(out)), Err: err}
	}
	return buildDirs(string(out)), nil
}

// buildPathFlags are the configure flags of files nginx writes at startup, and whether they name a directory
var buildPathFlags = map[string]bool{
	"--pid-path": false, "--lock-path": false, "--error-log-path": false, "--http-log-path": false,
	"--http-client-body-temp-path": true, "--http-proxy-temp-path": true, "--http-fastcgi-temp-path": true,
	"--http-uwsgi-temp-path": true, "--http-scgi-temp-path": true,
}

// buildPathDefaults are nginx's defaults for the paths of buildPathFlags, relative to its prefix
var buildPathDefaults = map[string]string{
	"--pid-path": "logs/nginx.pid", "--lock-path": "logs/nginx.lock", "--error-log-path": "logs/error.log",
	"--http-log-path": "logs/access.log", "--http-client-body-temp-path": "client_body_temp",
	"--http-proxy-temp-path": "proxy_temp", "--http-fastcgi-temp-path": "fastcgi_temp",
	"--http-uwsgi-temp-path": "uwsgi_temp", "--http-scgi-temp-path": "scgi_temp",
}

// buildDirs returns the directories of nginx -V output that nginx writes to at startup
func buildDirs(output string) []string {
	values := map[string]string{}
	for _, field := range strings.Fields(output) {
		if flag, value, ok := strings.Cut(field, "="); ok {
			values[flag] = value
		}
	}
	prefix := values["--prefix"]
	if prefix == "" {
		prefix = "/usr/local/nginx"
	}
	dirs := []string{}
	for flag, isDir := range buildPathFlags {
		value, ok := values[flag]
		if !ok {
			value = buildPathDefaults[flag]
		}
		if !strings.HasPrefix(value, "/") {
			value = filepath.Join(prefix, value)
		}
		if !isDir {
			value = filepath.Dir(value)
		}
		value = runAlias(filepath.Clean(value))
		if value == "/" || contains(tmpfsDirs, value) || under(value, tmpfsDirs) {
			continue
		}
		dirs = append(dirs, value)
	}
	return unique(dirs)
}

// runAlias returns a directory under /var/run as the same directory under /run, since /var/run is a symlink to /run
// in the images and a tmpfs cannot be mounted over a symlink
func runAlias(dir string) string {
	if dir == "/var/run" || strings.HasPrefix(dir, "/var/run/") {
		return "/run" + strings.TrimPrefix(dir, "/var/run")
	}
	return dir
}

// contains returns whether a list holds a value
func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

// remove removes a container, within CleanupTimeout
func (o Options) remove(docker string, name string) {
	ctx, cancel := context.WithTimeout(context.Background(), CleanupTimeout)
	defer cancel()
	_ = exec.CommandContext(ctx, docker, "rm", "--force", name).Run()
}

// unique returns paths cleaned, without duplicates, sorted
func unique(paths []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, p := range paths {
		if p == "" {
			continue
		}
		p = filepath.Clean(p)
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// under returns whether a path is inside one of the directories
func under(path string, dirs []string) bool {
	for _, dir := range dirs {
		if strings.HasPrefix(path, strings.TrimSuffix(dir, "/")+"/") {
			return true
		}
	}
	return false
}

// docker returns the docker binary
func (o Options) docker() string {
	if o.Docker == "" {
		return "docker"
	}
	return o.Docker
}

// Prepare makes sure the image exists: it pulls a missing image, and builds the image for a distro
func (o Options) Prepare(ctx context.Context, distro string) error {
	docker, err := exec.LookPath(o.docker())
	if err != nil {
		return &CouldNotRun{Message: "docker is not installed", Err: err}
	}
	if err := CheckImage(o.Image); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, PrepareTimeout)
	defer cancel()

	if exec.CommandContext(ctx, docker, "image", "inspect", "--", o.Image).Run() == nil {
		return nil
	}
	if ctx.Err() != nil {
		return &CouldNotRun{Message: "unable to inspect the image " + o.Image, Err: ctx.Err()}
	}

	if distro != "" {
		dockerfile, tag, err := DistroDockerfile(distro)
		if err != nil {
			return &CouldNotRun{Message: err.Error()}
		}
		if tag == o.Image {
			cmd := exec.CommandContext(ctx, docker, "build", "--quiet", "--tag", tag, "-")
			cmd.Stdin = strings.NewReader(dockerfile)
			if out, err := cmd.CombinedOutput(); err != nil {
				return &CouldNotRun{Message: "unable to build the image " + tag, Output: strings.TrimSpace(string(out)), Err: err}
			}
			return nil
		}
	}

	if out, err := exec.CommandContext(ctx, docker, "pull", "--quiet", "--", o.Image).CombinedOutput(); err != nil {
		return &CouldNotRun{Message: "unable to pull the image " + o.Image, Output: strings.TrimSpace(string(out)), Err: err}
	}
	return nil
}

// Run runs nginx -t in a container and removes the container afterwards, also when the context is cancelled or the
// run times out
func (o Options) Run(ctx context.Context) (*Result, error) {
	docker, err := exec.LookPath(o.docker())
	if err != nil {
		return nil, &CouldNotRun{Message: "docker is not installed", Err: err}
	}
	if o.Network != "bridge" && o.Network != "none" {
		return nil, &CouldNotRun{Message: fmt.Sprintf("unknown network %s, expected bridge or none", textescape.Quote(o.Network))}
	}

	wrapper, err := Wrapper(o.Context, o.Entry)
	if err != nil {
		return nil, &CouldNotRun{Message: err.Error()}
	}
	dir, err := os.MkdirTemp("", "nginx-config-validator-")
	if err != nil {
		return nil, &CouldNotRun{Message: "unable to write the wrapper config", Err: err}
	}
	defer os.RemoveAll(dir)
	wrapperHost := filepath.Join(dir, "wrapper.conf")
	if err := os.WriteFile(wrapperHost, []byte(wrapper), 0o644); err != nil {
		return nil, &CouldNotRun{Message: "unable to write the wrapper config", Err: err}
	}
	confRoot := o.ConfRoot
	if confRoot == "" {
		confRoot = filepath.Dir(o.Entry)
	}
	name := ContainerName()
	wrapperPath := filepath.Join(confRoot, "."+name+".conf")

	runCtx, cancel := context.WithTimeout(ctx, RunTimeout)
	defer cancel()
	defer o.remove(docker, name)

	args, err := o.Args(name, wrapperHost, wrapperPath)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	cmd := exec.CommandContext(runCtx, docker, args...)
	cmd.Stdout = &out
	cmd.Stderr = &out
	cmd.WaitDelay = time.Second
	err = cmd.Run()
	output := strings.TrimSpace(out.String())

	if runCtx.Err() != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, ctx.Err()
		}
		return nil, &CouldNotRun{Message: fmt.Sprintf("nginx -t did not finish within %s", RunTimeout)}
	}
	if err == nil {
		return &Result{Passed: true, Output: output, Wrapper: wrapperPath}, nil
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return nil, &CouldNotRun{Message: "unable to run docker", Err: err}
	}
	switch code := exit.ExitCode(); {
	case code == 124 || code == 137 || code >= 125 || code < 0:
		return nil, &CouldNotRun{Message: fmt.Sprintf("docker exited %d", code), Output: output}
	}
	if strings.Contains(output, "Read-only file system") {
		return nil, &CouldNotRun{Message: "nginx -t tried to write outside the sandbox's writable directories", Output: output}
	}
	return &Result{Passed: false, Output: output, Wrapper: wrapperPath}, nil
}
