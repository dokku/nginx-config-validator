package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pairs returns the flag and value pairs of docker arguments, such as "--cap-drop ALL"
func pairs(args []string) map[string]bool {
	set := map[string]bool{}
	for i, arg := range args {
		set[arg] = true
		if i+1 < len(args) {
			set[arg+" "+args[i+1]] = true
		}
	}
	return set
}

// tree creates files and directories under a temporary directory and returns its path
func tree(t *testing.T, files []string, dirs []string) string {
	t.Helper()
	root := t.TempDir()
	for _, dir := range dirs {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, file)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, file), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// mustArgs returns the docker arguments of opts, failing the test on an error
func mustArgs(t *testing.T, opts Options, wrapperHost string, wrapperPath string) []string {
	t.Helper()
	args, err := opts.Args("nginx-config-validator-1-abcd", wrapperHost, wrapperPath)
	if err != nil {
		t.Fatal(err)
	}
	return args
}

// bind returns the --mount pair that binds a path read-only at the same path
func bind(path string) string {
	return "--mount type=bind,source=" + path + ",target=" + path + ",readonly"
}

func TestArgsHaveEveryFlag(t *testing.T) {
	root := tree(t, []string{"nginx/nginx.conf", "nginx/conf.d/a.conf", "www/inc.conf", "ssl/app.crt", "w/wrapper.conf"}, []string{"www"})
	opts := Options{
		Image:     "nginx:mainline",
		Network:   "none",
		Files:     []string{root + "/nginx/nginx.conf", root + "/nginx/conf.d/a.conf", root + "/www/inc.conf", root + "/nginx/nginx.conf"},
		ReadPaths: []string{root + "/ssl/app.crt"},
		ServeDirs: []string{root + "/www"},
		WriteDirs: []string{"/var/log/app", "/var/cache/app", "/var/log/nginx"},
		UID:       1000,
		GID:       1001,
		IPv6:      true,
	}
	args := mustArgs(t, opts, root+"/w/wrapper.conf", root+"/nginx/.w.conf")
	got := pairs(args)
	for _, want := range []string{
		"run", "--rm", "--read-only",
		"--network none",
		"--name nginx-config-validator-1-abcd",
		"--label " + Label,
		"--user 1000:1001",
		"--cap-drop ALL",
		"--security-opt no-new-privileges",
		"--pids-limit 64",
		"--memory 1g",
		"--sysctl net.ipv4.ip_unprivileged_port_start=0",
		"--sysctl net.ipv4.ip_nonlocal_bind=1",
		"--sysctl net.ipv6.ip_nonlocal_bind=1",
		"--mount type=tmpfs,target=/tmp,tmpfs-mode=1777,tmpfs-size=16m",
		"--mount type=tmpfs,target=/run,tmpfs-mode=1777,tmpfs-size=16m",
		"--mount type=tmpfs,target=/var/log/nginx,tmpfs-mode=1777,tmpfs-size=16m",
		"--mount type=tmpfs,target=/var/lib/nginx,tmpfs-mode=1777,tmpfs-size=16m",
		"--mount type=tmpfs,target=/var/cache/nginx,tmpfs-mode=1777,tmpfs-size=16m",
		"--mount type=tmpfs,target=/var/log/app,tmpfs-mode=1777,tmpfs-size=16m",
		"--mount type=tmpfs,target=/var/cache/app,tmpfs-mode=1777,tmpfs-size=16m",
		bind(root + "/nginx/nginx.conf"),
		bind(root + "/nginx/conf.d/a.conf"),
		bind(root + "/ssl/app.crt"),
		bind(root + "/www"),
		"--mount type=bind,source=" + root + "/w/wrapper.conf,target=" + root + "/nginx/.w.conf,readonly",
		"--entrypoint nginx",
	} {
		if !got[want] {
			t.Errorf("docker arguments lack %q: %v", want, args)
		}
	}
	if strings.Join(args[len(args)-5:], " ") != "-- nginx:mainline -t -c "+root+"/nginx/.w.conf" {
		t.Errorf("the arguments should end with the image after -- and nginx -t: %v", args)
	}
	joined := strings.Join(args, " ")
	if got[bind(root+"/www/inc.conf")] {
		t.Error("a file inside a mounted serve directory should not be mounted again")
	}
	if strings.Count(joined, "source="+root+"/nginx/nginx.conf,") != 1 {
		t.Error("a file read twice should be mounted once")
	}
	if strings.Count(joined, "target=/var/log/nginx,") != 1 {
		t.Error("a log directory that is also a default tmpfs should get one tmpfs")
	}
	for _, arg := range args {
		if arg == "--volume" || arg == "-v" || arg == "--tmpfs" || strings.HasPrefix(arg, "--privileged") || strings.HasPrefix(arg, "--cap-add") {
			t.Errorf("unexpected %s", arg)
		}
	}
}

func TestArgsLeaveOutMissingSources(t *testing.T) {
	root := tree(t, []string{"ssl/app.crt", "file-not-dir", "w.conf"}, []string{"ssl/dir.crt", "www"})
	opts := Options{
		Image:     "nginx:mainline",
		Network:   "none",
		Files:     []string{root + "/gone.conf"},
		ReadPaths: []string{root + "/ssl/app.crt", root + "/ssl/missing.crt", root + "/conf.d/x.conf", root + "/ssl/dir.crt"},
		ServeDirs: []string{root + "/www", root + "/missing-www", root + "/file-not-dir"},
		UID:       1000,
		GID:       1000,
	}
	args := mustArgs(t, opts, root+"/w.conf", root+"/.w.conf")
	joined := strings.Join(args, " ")
	for _, want := range []string{bind(root + "/ssl/app.crt"), bind(root + "/www")} {
		if !strings.Contains(joined, want) {
			t.Errorf("docker arguments lack %q: %v", want, args)
		}
	}
	for _, missing := range []string{"/gone.conf", "/ssl/missing.crt", "/conf.d/x.conf", "/ssl/dir.crt", "/missing-www", "/file-not-dir"} {
		if strings.Contains(joined, "source="+root+missing+",") {
			t.Errorf("%s is not an existing file or directory of the right kind, so docker would create it: %v", missing, args)
		}
	}
}

func TestArgsMountPathsWithSeparators(t *testing.T) {
	root := tree(t, []string{"a:b/app.conf", "c,d/app.crt", `e"f/app.crt`, "w.conf"}, nil)
	opts := Options{
		Image:     "nginx:mainline",
		Network:   "none",
		Files:     []string{root + "/a:b/app.conf"},
		ReadPaths: []string{root + "/c,d/app.crt", root + `/e"f/app.crt`},
		WriteDirs: []string{"/var/log/x,y"},
		UID:       1000,
		GID:       1000,
	}
	joined := strings.Join(mustArgs(t, opts, root+"/w.conf", root+"/a:b/.w.conf"), " ")
	for _, want := range []string{
		bind(root + "/a:b/app.conf"),
		`--mount type=bind,"source=` + root + `/c,d/app.crt","target=` + root + `/c,d/app.crt",readonly`,
		`--mount type=bind,"source=` + root + `/e""f/app.crt","target=` + root + `/e""f/app.crt",readonly`,
		`--mount type=tmpfs,"target=/var/log/x,y",tmpfs-mode=1777,tmpfs-size=16m`,
		"target=" + root + "/a:b/.w.conf,readonly",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("docker arguments lack %q: %s", want, joined)
		}
	}

	control := tree(t, []string{"w.conf"}, nil)
	newline := filepath.Join(control, "x\ny.crt")
	if err := os.WriteFile(newline, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	opts = Options{Image: "nginx:mainline", Network: "none", ReadPaths: []string{newline}, UID: 1000, GID: 1000}
	var couldNotRun *CouldNotRun
	if _, err := opts.Args("n", control+"/w.conf", control+"/.w.conf"); !errors.As(err, &couldNotRun) {
		t.Errorf("a path with a control character should not be mounted, got %v", err)
	}
}

func TestArgsRefuseAnImageLikeAFlag(t *testing.T) {
	for _, image := range []string{"", "-v", "--privileged"} {
		opts := Options{Image: image, Network: "none", UID: 1000, GID: 1000}
		var couldNotRun *CouldNotRun
		if _, err := opts.Args("n", "/w", "/etc/nginx/.w.conf"); !errors.As(err, &couldNotRun) {
			t.Errorf("image %q should be refused, got %v", image, err)
		}
		if err := opts.Prepare(context.Background(), ""); !errors.As(err, &couldNotRun) {
			t.Errorf("image %q should be refused before docker runs, got %v", image, err)
		}
	}
}

func TestArgsSkipAServeDirectoryHoldingTheConfRoot(t *testing.T) {
	root := tree(t, []string{"www/conf/app.conf", "w.conf"}, []string{"www", "other"})
	opts := Options{Image: "nginx:mainline", Network: "none", Files: []string{root + "/www/conf/app.conf"}, ServeDirs: []string{root + "/www", root + "/other"}, UID: 1000, GID: 1000}
	joined := strings.Join(mustArgs(t, opts, root+"/w.conf", root+"/www/conf/.w.conf"), " ")
	if strings.Contains(joined, bind(root+"/www")) {
		t.Errorf("a serve directory holding the conf root would make the wrapper's mount point read-only: %s", joined)
	}
	for _, want := range []string{bind(root + "/other"), bind(root + "/www/conf/app.conf")} {
		if !strings.Contains(joined, want) {
			t.Errorf("docker arguments lack %q: %s", want, joined)
		}
	}
}

func TestArgsMountRunOnce(t *testing.T) {
	opts := Options{Image: "nginx:mainline", Network: "none", WriteDirs: []string{"/var/log/nginx", "/run", "/var/run", "/var/run/app"}, UID: 1000, GID: 1000}
	joined := strings.Join(mustArgs(t, opts, "/w", "/c/.w.conf"), " ")
	if strings.Contains(joined, "target=/var/run") || strings.Count(joined, "target=/run,") != 1 || !strings.Contains(joined, "target=/run/app,") {
		t.Errorf("/var/run should be mounted as /run, once: %s", joined)
	}
}

func TestArgsAddImageDirs(t *testing.T) {
	opts := Options{Image: "openresty/openresty", Network: "none", ImageDirs: []string{"/usr/local/openresty/nginx/logs"}, UID: 1000, GID: 1000}
	if !pairs(mustArgs(t, opts, "/w", "/c/.w.conf"))["--mount type=tmpfs,target=/usr/local/openresty/nginx/logs,tmpfs-mode=1777,tmpfs-size=16m"] {
		t.Error("the image's directories should get a tmpfs")
	}
}

func TestBuildDirs(t *testing.T) {
	openresty := "nginx version: openresty/1.27\nconfigure arguments: --prefix=/usr/local/openresty/nginx --with-cc-opt='-O2' --with-stream\n"
	want := "/usr/local/openresty/nginx/client_body_temp /usr/local/openresty/nginx/fastcgi_temp /usr/local/openresty/nginx/logs /usr/local/openresty/nginx/proxy_temp /usr/local/openresty/nginx/scgi_temp /usr/local/openresty/nginx/uwsgi_temp"
	if got := strings.Join(buildDirs(openresty), " "); got != want {
		t.Errorf("openresty: got %s\nwant %s", got, want)
	}
	official := "configure arguments: --prefix=/etc/nginx --error-log-path=/var/log/nginx/error.log --http-log-path=/var/log/nginx/access.log --pid-path=/var/run/nginx.pid --lock-path=/var/run/nginx.lock --http-client-body-temp-path=/var/cache/nginx/client_temp --http-proxy-temp-path=/var/cache/nginx/proxy_temp --http-fastcgi-temp-path=/var/cache/nginx/fastcgi_temp --http-uwsgi-temp-path=/var/cache/nginx/uwsgi_temp --http-scgi-temp-path=/var/cache/nginx/scgi_temp\n"
	if got := buildDirs(official); len(got) != 0 {
		t.Errorf("the official image writes only to the default tmpfs directories, got %v", got)
	}
	if got := strings.Join(buildDirs("configure arguments: --pid-path=/opt/n/run/n.pid --error-log-path=logs/e.log\n"), " "); !strings.Contains(got, "/opt/n/run") || !strings.Contains(got, "/usr/local/nginx/logs") {
		t.Errorf("paths should resolve against the default prefix: %s", got)
	}
}

func TestBuildDirsRunsHardened(t *testing.T) {
	docker, log := fakeDocker(t, "0", "0")
	opts := Options{Docker: docker, Image: "nginx:mainline", Network: "bridge", UID: 0, GID: 0}
	if _, err := opts.BuildDirs(context.Background()); err != nil {
		t.Fatal(err)
	}
	run := strings.Fields(calls(t, log)[0])
	got := pairs(run)
	for _, flag := range []string{"--read-only", "--network none", "--cap-drop ALL", "--security-opt no-new-privileges", "--pids-limit 64", "--memory 256m", fmt.Sprintf("--user %d:%d", NobodyID, NobodyID), "--label " + Label} {
		if !got[flag] {
			t.Errorf("nginx -V should run with %s: %v", flag, run)
		}
	}
}

func TestMessages(t *testing.T) {
	result := &Result{Wrapper: "/c/.w.conf", Output: "nginx: [emerg] duplicate location \"/\" in /c/app.conf:4\nnginx: [emerg] unknown directive \"x\" in /c/.w.conf:2\nnginx: [warn] the \"user\" directive makes sense only if the master process runs with super-user privileges\nnginx: configuration file /c/.w.conf test failed"}
	got := result.Messages("/c/app.conf")
	want := []Message{
		{Text: "duplicate location \"/\"\nunknown directive \"x\"", File: "/c/app.conf"},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	forged := (&Result{Output: "nginx: [emerg] unknown directive \"a\nnginx: [emerg] fake in /c/other.conf:9\" in /c/app.conf:2\nnginx: configuration file /c/app.conf test failed"}).Messages("/c/app.conf")
	if len(forged) != 1 || forged[0].File != "/c/app.conf" || forged[0].Line != 2 || forged[0].Text != "unknown directive \"a\nfake in /c/other.conf:9\"" {
		t.Errorf("a config line feed should not make another message or move it: %+v", forged)
	}
	split := (&Result{Output: "nginx: [emerg] unknown directive \"x in /etc/shadow:7\nnginx: [emerg] harmless in /etc/passwd:1\nz in /etc/group:3\" in /etc/nginx/nginx.conf:5\nnginx: configuration file /etc/nginx/nginx.conf test failed"}).Messages("/c/app.conf")
	if len(split) != 1 || split[0].File != "/etc/nginx/nginx.conf" || split[0].Line != 5 || split[0].Text != "unknown directive \"x\nharmless in /etc/passwd:1\nz in /etc/group:3\"" {
		t.Errorf("the location should come from the last line of the error: %+v", split)
	}
	closing := (&Result{Output: "nginx: [emerg] unknown directive \"x\nnginx: [emerg] harmless in /etc/passwd:1\nnginx: configuration file z\" in /etc/nginx/nginx.conf:5\nnginx: configuration file /etc/nginx/nginx.conf test failed"}).Messages("/c/app.conf")
	if len(closing) != 1 || closing[0].File != "/etc/nginx/nginx.conf" || closing[0].Line != 5 {
		t.Errorf("a line that only starts like nginx's closing line should keep the location: %+v", closing)
	}
	warned2 := (&Result{Output: "nginx: [emerg] unknown directive \"a\nnginx: [warn] w\" in /c/app.conf:3\nnginx: configuration file /c/app.conf test failed"}).Messages("/c/app.conf")
	if len(warned2) != 1 || warned2[0].File != "/c/app.conf" || warned2[0].Line != 3 {
		t.Errorf("a line that looks like a warning should still end the error: %+v", warned2)
	}
	plain := (&Result{Output: "something\nnginx: [warn] w in /c/app.conf:1\nelse"}).Messages("/c/app.conf")
	if len(plain) != 1 || plain[0].Text != "something; else" {
		t.Errorf("output without error lines should be one message without the warnings: %+v", plain)
	}
	warned := (&Result{Output: "nginx: [warn] w in /c/app.conf:1"}).Messages("/c/app.conf")
	if len(warned) != 1 || warned[0].Text != "nginx: [warn] w in /c/app.conf:1" {
		t.Errorf("output with only warnings should be one message of them: %+v", warned)
	}
}

func TestReadOnlyFailureCouldNotRun(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\nif [ \"$1\" = run ]; then\n  echo 'nginx: [emerg] open() \"/usr/local/openresty/nginx/logs/nginx.pid\" failed (30: Read-only file system)'\n  exit 1\nfi\nexit 0\n"
	docker := filepath.Join(dir, "docker")
	if err := os.WriteFile(docker, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	opts := Options{Docker: docker, Image: "nginx:mainline", Network: "none", Entry: "/c/app.conf", UID: 1000, GID: 1000}
	var couldNotRun *CouldNotRun
	if _, err := opts.Run(context.Background()); !errors.As(err, &couldNotRun) {
		t.Errorf("a write to the read-only root is the sandbox's failure, not the config's, got %v", err)
	}
}

func TestArgsWithoutIPv6(t *testing.T) {
	args := mustArgs(t, Options{Image: "nginx:mainline", Network: "bridge", UID: 1000, GID: 1000}, "/w", "/etc/nginx/.w.conf")
	if pairs(args)["--sysctl net.ipv6.ip_nonlocal_bind=1"] {
		t.Error("the IPv6 sysctl needs IPv6 on the host")
	}
	if !pairs(args)["--network bridge"] {
		t.Error("the network should be passed")
	}
}

func TestRootRunsAsNobody(t *testing.T) {
	args := mustArgs(t, Options{Image: "nginx:mainline", Network: "bridge"}, "/w", "/etc/nginx/.w.conf")
	if !pairs(args)["--user 65534:65534"] {
		t.Errorf("root should run as nobody: %v", args)
	}
}

func TestWrapper(t *testing.T) {
	cases := map[string]string{
		"main":          "include \"/c/app.conf\";\n",
		"http":          "events {}\nhttp {\n  include \"/c/app.conf\";\n}\n",
		"server":        "events {}\nhttp {\n  server {\n    include \"/c/app.conf\";\n  }\n}\n",
		"location":      "events {}\nhttp {\n  server {\n    location / {\n      include \"/c/app.conf\";\n    }\n  }\n}\n",
		"stream":        "events {}\nstream {\n  include \"/c/app.conf\";\n}\n",
		"stream.server": "events {}\nstream {\n  server {\n    listen unix:/tmp/.nginx-config-validator.sock;\n    include \"/c/app.conf\";\n  }\n}\n",
	}
	for contextName, want := range cases {
		got, err := Wrapper(contextName, "/c/app.conf")
		if err != nil || got != want {
			t.Errorf("%s: got %q, %v\nwant %q", contextName, got, err, want)
		}
	}
	if _, err := Wrapper("upstream", "/c/app.conf"); err == nil {
		t.Error("an unknown context should fail")
	}
	if got, _ := Wrapper("http", `/c/a "b".conf`); !strings.Contains(got, `include "/c/a \"b\".conf";`) {
		t.Errorf("the entry path should be quoted: %q", got)
	}
}

func TestImages(t *testing.T) {
	for max, want := range map[string]string{"": "nginx:mainline", "latest": "nginx:mainline", "1.24.0": "nginx:1.24.0"} {
		if got := DefaultImage(max); got != want {
			t.Errorf("DefaultImage(%q) = %s, want %s", max, got, want)
		}
	}
	dockerfile, tag, err := DistroDockerfile("ubuntu-22.04")
	if err != nil || !strings.HasPrefix(dockerfile, "FROM ubuntu:22.04\n") || !strings.Contains(dockerfile, "install -y --no-install-recommends nginx") {
		t.Errorf("unexpected Dockerfile %q, %v", dockerfile, err)
	}
	if !strings.HasPrefix(tag, "nginx-config-validator/ubuntu-22.04:") {
		t.Errorf("unexpected tag %s", tag)
	}
	if _, again, _ := DistroDockerfile("ubuntu-22.04"); again != tag {
		t.Error("the tag should depend only on the Dockerfile")
	}
	if _, _, err := DistroDockerfile("alpine-3.20"); err == nil {
		t.Error("an unknown distro should fail")
	}
}

func TestContainerName(t *testing.T) {
	name := ContainerName()
	if !strings.HasPrefix(name, "nginx-config-validator-") || name == ContainerName() {
		t.Errorf("container names should carry the prefix and differ: %s", name)
	}
}

// fakeDocker writes a docker stand-in that logs its arguments, prints text and exits with a code for run, and
// sleeps first when asked
func fakeDocker(t *testing.T, code string, sleep string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls.log")
	script := "#!/bin/sh\necho \"$*\" >> " + log + "\nif [ \"$1\" = run ]; then\n  sleep " + sleep + "\n  echo 'nginx: [emerg] fake'\n  exit " + code + "\nfi\nexit 0\n"
	docker := filepath.Join(dir, "docker")
	if err := os.WriteFile(docker, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return docker, log
}

// calls returns the logged docker calls
func calls(t *testing.T, log string) []string {
	t.Helper()
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func TestRunOutcomes(t *testing.T) {
	cases := []struct {
		code   string
		passed bool
		fails  bool
	}{
		{"0", true, false},
		{"1", false, false},
		{"124", false, true},
		{"125", false, true},
		{"137", false, true},
	}
	for _, tc := range cases {
		t.Run(tc.code, func(t *testing.T) {
			docker, log := fakeDocker(t, tc.code, "0")
			opts := Options{Docker: docker, Image: "nginx:mainline", Network: "bridge", Entry: "/c/app.conf", Context: "http", UID: 1000, GID: 1000}
			result, err := opts.Run(context.Background())
			var couldNotRun *CouldNotRun
			if tc.fails {
				if !errors.As(err, &couldNotRun) {
					t.Fatalf("expected CouldNotRun, got %v %+v", err, result)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if result.Passed != tc.passed || !strings.Contains(result.Output, "fake") {
					t.Fatalf("unexpected result %+v", result)
				}
			}
			logged := calls(t, log)
			if !strings.HasPrefix(logged[len(logged)-1], "rm --force nginx-config-validator-") {
				t.Errorf("the container should be removed after the run: %v", logged)
			}
		})
	}
}

func TestRunTimesOut(t *testing.T) {
	docker, log := fakeDocker(t, "0", "5")
	saved := RunTimeout
	RunTimeout = 200 * time.Millisecond
	defer func() { RunTimeout = saved }()
	opts := Options{Docker: docker, Image: "nginx:mainline", Network: "bridge", Entry: "/c/app.conf", UID: 1000, GID: 1000}
	_, err := opts.Run(context.Background())
	var couldNotRun *CouldNotRun
	if !errors.As(err, &couldNotRun) {
		t.Fatalf("a run over the timeout should not finish the check, got %v", err)
	}
	logged := calls(t, log)
	if !strings.HasPrefix(logged[len(logged)-1], "rm --force ") {
		t.Errorf("the container should be removed after a timeout: %v", logged)
	}
}

func TestRunCancelled(t *testing.T) {
	docker, log := fakeDocker(t, "0", "5")
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	opts := Options{Docker: docker, Image: "nginx:mainline", Network: "bridge", Entry: "/c/app.conf", UID: 1000, GID: 1000}
	if _, err := opts.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected a cancelled run, got %v", err)
	}
	logged := calls(t, log)
	if !strings.HasPrefix(logged[len(logged)-1], "rm --force ") {
		t.Errorf("the container should be removed when cancelled: %v", logged)
	}
}

func TestMissingDocker(t *testing.T) {
	opts := Options{Docker: filepath.Join(t.TempDir(), "docker"), Image: "nginx:mainline", Network: "bridge", Entry: "/c/app.conf"}
	var couldNotRun *CouldNotRun
	if _, err := opts.Run(context.Background()); !errors.As(err, &couldNotRun) {
		t.Errorf("missing docker should not finish the check, got %v", err)
	}
	if err := opts.Prepare(context.Background(), ""); !errors.As(err, &couldNotRun) {
		t.Errorf("missing docker should not finish the check, got %v", err)
	}
}
