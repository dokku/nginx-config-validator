package main

import (
	"strings"
	"testing"
)

func TestReadDistro(t *testing.T) {
	output := `version 1.18.0-6ubuntu14.25
version 1.18.0-6ubuntu14
package libnginx-mod-stream 1.18.0-6ubuntu14.25
package nginx-core 1.18.0-6ubuntu14.25
symbol nginx-core ngx_core_module
symbol nginx-core ngx_http_ssl_module
symbol nginx-core ngx_max_module
symbol nginx-core ngx_event_core_module
symbol libnginx-mod-stream ngx_stream_proxy_module
symbol libnginx-mod-http-lua ngx_http_lua_module
`
	known := map[string]bool{"nginx": true, "http_ssl": true, "event": true, "stream_proxy": true, "lua": true}
	d, err := readDistro("ubuntu-22.04", "ubuntu:22.04", strings.NewReader(output), known)
	if err != nil {
		t.Fatal(err)
	}
	if d.NginxMin != "1.18.0" || d.NginxMax != "1.18.0" {
		t.Errorf("versions %s to %s, want 1.18.0", d.NginxMin, d.NginxMax)
	}
	if got := strings.Join(d.Modules, " "); got != "event http_ssl lua nginx stream_proxy" {
		t.Errorf("modules %q", got)
	}
	if got := strings.Join(d.Archives, " "); got != "main universe" {
		t.Errorf("archives %q", got)
	}
	if got := strings.Join(d.Packages, " "); got != "libnginx-mod-stream nginx-core" {
		t.Errorf("packages %q", got)
	}
}

func TestReadDistroNeedsAnNginxPackage(t *testing.T) {
	if _, err := readDistro("debian-12", "debian:12", strings.NewReader("package libnginx-mod-stream 1.22.1-9\n"), map[string]bool{}); err == nil {
		t.Error("expected an error")
	}
}

func TestUpstreamVersion(t *testing.T) {
	for input, want := range map[string]string{
		"1.18.0-6ubuntu14.25":  "1.18.0",
		"1:0.10.26-2":          "0.10.26",
		"1.22.1-9+deb12u12":    "1.22.1",
		"1.26.3":               "1.26.3",
		"1:1.3.6+dfsg-4build1": "1.3.6+dfsg",
	} {
		if got := upstreamVersion(input); got != want {
			t.Errorf("upstreamVersion(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestSymbolModulesAreTableModules(t *testing.T) {
	known := tableModules()
	for symbol, module := range symbolModules {
		if !known[module] {
			t.Errorf("%s maps to %s, which is not a directive table module", symbol, module)
		}
	}
}

func TestReadDistroRefusesUnknownSymbols(t *testing.T) {
	output := "version 1.18.0-6\nsymbol libnginx-mod-new ngx_http_brand_new_module\n"
	if _, err := readDistro("ubuntu-22.04", "ubuntu:22.04", strings.NewReader(output), map[string]bool{}); err == nil {
		t.Error("expected an error for a symbol that maps to no table module")
	}
	output = "version 1.18.0-6\nsymbol libnginx-mod-rtmp ngx_rtmp_live_module\nsymbol nginx-core ngx_max_module\n"
	if _, err := readDistro("ubuntu-22.04", "ubuntu:22.04", strings.NewReader(output), map[string]bool{}); err != nil {
		t.Errorf("ignored symbols: %v", err)
	}
}
