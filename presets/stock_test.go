package presets_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/presets"
	"github.com/dokku/nginx-config-validator/validator"
)

func TestStandardAndStrictAllowStockConfigs(t *testing.T) {
	for _, distro := range []string{"ubuntu", "official", "rhel"} {
		for _, name := range []string{"standard", "strict"} {
			t.Run(distro+" "+name, func(t *testing.T) {
				p, _ := presets.Named(name)
				in := validator.Input{FS: os.DirFS(filepath.Join("testdata", "stock", distro)), Entry: "/etc/nginx/nginx.conf", Context: "main", ConfRoot: "/etc/nginx"}
				report, err := validator.Check(context.Background(), in, p)
				if err != nil {
					t.Fatal(err)
				}
				if !report.Allowed {
					t.Errorf("the stock %s nginx.conf should be allowed: %+v", distro, report.Findings)
				}
			})
		}
	}
}

func TestStrictRefusesOldStockTLSProtocols(t *testing.T) {
	for _, distro := range []string{"debian-12", "ubuntu-22.04"} {
		for _, tc := range []struct {
			name    string
			allowed bool
		}{{"standard", true}, {"strict", false}} {
			t.Run(distro+" "+tc.name, func(t *testing.T) {
				p, _ := presets.Named(tc.name)
				in := validator.Input{FS: os.DirFS(filepath.Join("testdata", "stock", distro)), Entry: "/etc/nginx/nginx.conf", Context: "main", ConfRoot: "/etc/nginx"}
				report, err := validator.Check(context.Background(), in, p)
				if err != nil {
					t.Fatal(err)
				}
				if report.Allowed != tc.allowed {
					t.Fatalf("allowed = %t, want %t: %+v", report.Allowed, tc.allowed, report.Findings)
				}
				for _, f := range report.Findings {
					if f.Action == policy.ActionRefuse && f.RuleID != "tls-floor" {
						t.Errorf("only tls-floor should refuse, got %+v", f)
					}
				}
			})
		}
	}
}

func TestRuntimeFilesInThePresets(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	serve, logs := filepath.Join(dir, "serve"), filepath.Join(dir, "logs")
	for _, d := range []string{serve, logs} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	app := presets.DokkuApp{ServeDirs: []string{serve}, LogDir: logs}.Policy()
	include := presets.DokkuOpenRestyInclude{}.Policy()
	for _, tc := range []struct {
		name    string
		preset  *policy.Policy
		context string
		config  string
		allowed bool
	}{
		{"dokku-app pid with a variable in the log dir", app, "http", "pid " + logs + "/$host;\n", false},
		{"dokku-app pid in the log dir", app, "http", "pid " + logs + "/nginx.pid;\n", false},
		{"dokku-app pid in a serve dir", app, "http", "pid " + serve + "/nginx.pid;\n", true},
		{"dokku-openresty-include pid", include, "server", "pid /var/log/nginx/nginx.pid;\n", false},
		{"standard pid in /run", presets.Standard(), "main", "pid /run/nginx.pid;\n", true},
		{"standard lock_file in /var/run", presets.Standard(), "main", "lock_file /var/run/nginx.lock;\n", true},
		{"standard pid outside the log dirs", presets.Standard(), "main", "pid /usr/share/nginx/nginx.pid;\n", false},
		{"standard pid with a variable", presets.Standard(), "main", "pid /run/$hostname.pid;\n", false},
		{"standard pid in the log dir", presets.Standard(), "main", "pid /var/log/nginx/nginx.pid;\n", false},
		{"standard access_log in /run", presets.Standard(), "http", "access_log /run/access.log;\n", false},
		{"standard error_log in /var/run", presets.Standard(), "main", "error_log /var/run/error.log;\n", false},
		{"standard access_log in the log dir", presets.Standard(), "http", "access_log /var/log/nginx/access.log;\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry := filepath.Join(t.TempDir(), "nginx.conf")
			if err := os.WriteFile(entry, []byte(tc.config), 0o644); err != nil {
				t.Fatal(err)
			}
			report, err := validator.Check(context.Background(), validator.Input{FS: os.DirFS("/"), Entry: entry, Context: tc.context, ConfRoot: filepath.Dir(entry)}, tc.preset)
			if err != nil {
				t.Fatal(err)
			}
			if report.Allowed != tc.allowed {
				t.Errorf("allowed = %t, want %t: %+v", report.Allowed, tc.allowed, report.Findings)
			}
		})
	}
}

func TestStrictChecksUpstreamsAndResolvers(t *testing.T) {
	for _, tc := range []struct {
		name    string
		config  string
		allowed bool
	}{
		{"public address", "server {\n  location / {\n    proxy_pass http://203.0.113.5;\n  }\n}\n", true},
		{"loopback", "server {\n  location / {\n    proxy_pass http://127.0.0.1:8080;\n  }\n}\n", false},
		{"upstream defined here", "upstream app {\n  server 203.0.113.5;\n}\nserver {\n  location / {\n    proxy_pass http://app;\n  }\n}\n", true},
		{"unlisted host name", "server {\n  location / {\n    proxy_pass http://api.example.com;\n  }\n}\n", false},
		{"resolver", "resolver 1.1.1.1;\n", false},
		{"https public address with certificate checks", "server {\n  location / {\n    proxy_pass https://203.0.113.5;\n    proxy_ssl_verify on;\n    proxy_ssl_trusted_certificate {dir}/ca.crt;\n  }\n}\n", true},
		{"https public address without certificate checks", "server {\n  location / {\n    proxy_pass https://203.0.113.5;\n  }\n}\n", false},
	} {
		for _, name := range []string{"standard", "strict"} {
			t.Run(name+" "+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				p, _ := presets.Named(name)
				p.Paths.Read = []string{dir}
				want := tc.allowed || name == "standard"
				entry := filepath.Join(dir, "nginx.conf")
				if err := os.WriteFile(filepath.Join(dir, "ca.crt"), []byte("ca\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(entry, []byte(strings.ReplaceAll(tc.config, "{dir}", dir)), 0o644); err != nil {
					t.Fatal(err)
				}
				report, err := validator.Check(context.Background(), validator.Input{FS: os.DirFS("/"), Entry: entry, Context: "http", ConfRoot: filepath.Dir(entry)}, p)
				if err != nil {
					t.Fatal(err)
				}
				if report.Allowed != want {
					t.Errorf("allowed = %t, want %t: %+v", report.Allowed, want, report.Findings)
				}
			})
		}
	}
}

func TestRedisPassWithAVariable(t *testing.T) {
	for name, message := range map[string]string{"standard": "unix-socket-upstream", "strict": "takes its host from the $backend variable, so where nginx connects is only known at run time"} {
		p, _ := presets.Named(name)
		dir := t.TempDir()
		entry := filepath.Join(dir, "nginx.conf")
		config := "server {\n  location / {\n    set $redis_key $uri;\n    redis_pass $backend;\n  }\n}\n"
		if err := os.WriteFile(entry, []byte(config), 0o644); err != nil {
			t.Fatal(err)
		}
		report, err := validator.Check(context.Background(), validator.Input{FS: os.DirFS("/"), Entry: entry, Context: "http", ConfRoot: dir}, p)
		if err != nil {
			t.Fatal(err)
		}
		if report.Allowed || !strings.Contains(fmt.Sprintf("%+v", report.Findings), message) {
			t.Errorf("%s: want redis_pass with a variable refused with %q, got %+v", name, message, report.Findings)
		}
	}
}
