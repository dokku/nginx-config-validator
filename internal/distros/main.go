// Command distros writes data/distros.json from the output of inspect.sh run in each distro's container.
//
//	go run ./internal/distros -out data/distros.json ubuntu-22.04=ubuntu:22.04=/tmp/ubuntu-22.04.txt ...
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/dokku/nginx-config-validator/data"
	"github.com/dokku/nginx-config-validator/directives"
)

// symbolModules maps the module symbols whose names do not follow their source file names to directive table modules
var symbolModules = map[string]string{
	"ngx_core_module":                     "nginx",
	"ngx_conf_module":                     "conf_file",
	"ngx_errlog_module":                   "log",
	"ngx_event_core_module":               "event",
	"ngx_events_module":                   "event",
	"ngx_openssl_module":                  "event_openssl",
	"ngx_openssl_cache_module":            "event_openssl_cache",
	"ngx_quic_bpf_module":                 "event_quic_bpf",
	"ngx_http_lua_module":                 "lua",
	"ngx_stream_lua_module":               "stream_lua",
	"ngx_http_js_module":                  "njs",
	"ngx_stream_js_module":                "njs",
	"ngx_http_echo_module":                "echo",
	"ngx_http_headers_more_filter_module": "headers_more",
	"ngx_http_set_misc_module":            "set_misc",
	"ngx_http_srcache_filter_module":      "srcache",
	"ngx_http_memc_module":                "memc",
	"ngx_http_redis2_module":              "redis2",
	"ngx_http_rds_json_filter_module":     "rds_json",
	"ngx_http_rds_csv_filter_module":      "rds_csv",
	"ngx_http_encrypted_session_module":   "encrypted_session",
	"ngx_http_form_input_module":          "form_input",
	"ngx_http_xss_filter_module":          "xss",
	"ngx_http_array_var_module":           "array_var",
	"ngx_http_redis_module":               "redis",
	"ngx_coolkit_module":                  "coolkit",
}

// ignoredSymbols are symbols ending in _module that are not directive table modules: nginx's own arrays and counters,
// filter modules without directives, and third-party modules outside the directive tables. Any other symbol that maps
// to no table module fails the run, so a new module is never dropped unnoticed.
var ignoredSymbols = map[string]bool{
	"ngx_add_module":                      true,
	"ngx_max_module":                      true,
	"ngx_http_max_module":                 true,
	"ngx_mail_max_module":                 true,
	"ngx_stream_max_module":               true,
	"ngx_http_header_count_module":        true,
	"ngx_http_chunked_filter_module":      true,
	"ngx_http_header_filter_module":       true,
	"ngx_http_not_modified_filter_module": true,
	"ngx_http_postpone_filter_module":     true,
	"ngx_http_range_body_filter_module":   true,
	"ngx_http_range_header_filter_module": true,
	"ngx_http_static_module":              true,
	"ngx_http_v2_filter_module":           true,
	"ngx_http_v3_filter_module":           true,
	"ngx_http_write_filter_module":        true,
	"ngx_stream_write_filter_module":      true,
	"ngx_quic_module":                     true,
	"ngx_js_fetch_module":                 true,
	"ngx_js_http_module":                  true,
	"ngx_js_ngx_module":                   true,
	"ngx_js_shared_dict_module":           true,
	"ngx_js_stream_module":                true,
	"ndk_http_module":                     true,
	"ngx_http_auth_pam_module":            true,
	"ngx_http_auth_spnego_module":         true,
	"ngx_http_brotli_filter_module":       true,
	"ngx_http_brotli_static_module":       true,
	"ngx_http_cache_purge_module":         true,
	"ngx_http_dav_ext_module":             true,
	"ngx_http_fancyindex_module":          true,
	"ngx_http_geoip2_module":              true,
	"ngx_stream_geoip2_module":            true,
	"ngx_http_modsecurity_module":         true,
	"ngx_http_push_stream_module":         true,
	"ngx_http_subs_filter_module":         true,
	"ngx_http_uploadprogress_module":      true,
	"ngx_http_upstream_fair_module":       true,
	"ngx_nchan_module":                    true,
}

// ignoredPrefixes are symbol prefixes of third-party modules outside the directive tables
var ignoredPrefixes = []string{"ngx_rtmp_"}

func main() {
	out := flag.String("out", "data/distros.json", "the file to write")
	flag.Parse()

	distros := []data.Distro{}
	for _, spec := range flag.Args() {
		parts := strings.SplitN(spec, "=", 3)
		if len(parts) != 3 {
			fmt.Fprintf(os.Stderr, "invalid distro %q, expected name=image=file\n", spec)
			os.Exit(2)
		}
		f, err := os.Open(parts[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		d, err := readDistro(parts[0], parts[1], f, tableModules())
		f.Close()
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", parts[0], err)
			os.Exit(1)
		}
		distros = append(distros, d)
	}
	sort.Slice(distros, func(i, j int) bool { return distros[i].Name < distros[j].Name })

	encoded, err := json.MarshalIndent(distros, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out, append(encoded, '\n'), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// tableModules returns every module in the directive tables
func tableModules() map[string]bool {
	modules := map[string]bool{}
	for _, d := range directives.All() {
		modules[d.Module] = true
	}
	return modules
}

// archives returns the archive components counted for a distro
func archives(name string) []string {
	if strings.HasPrefix(name, "ubuntu-") {
		return []string{"main", "universe"}
	}
	return []string{"main"}
}

// readDistro reads inspect.sh's output: "version V", "package NAME VERSION" and "symbol PACKAGE SYMBOL" lines
func readDistro(name string, image string, r io.Reader, known map[string]bool) (data.Distro, error) {
	d := data.Distro{Name: name, Image: image, Archives: archives(name), Packages: []string{}, Modules: []string{}}
	modules := map[string]bool{}
	var versions [][]int
	var versionNames []string

	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "version":
			upstream := upstreamVersion(fields[1])
			v, err := directives.ParseVersion(upstream)
			if err != nil {
				return d, fmt.Errorf("nginx package version %q: %w", fields[1], err)
			}
			versions = append(versions, v)
			versionNames = append(versionNames, upstream)
		case "package":
			d.Packages = append(d.Packages, fields[1])
		case "symbol":
			if len(fields) < 3 {
				continue
			}
			module, ok := symbolModule(fields[2], known)
			switch {
			case ok:
				modules[module] = true
			case !ignored(fields[2]):
				return d, fmt.Errorf("the %s symbol of %s is not a directive table module; map it in symbolModules or list it in ignoredSymbols", fields[2], fields[1])
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return d, err
	}
	if len(versions) == 0 {
		return d, fmt.Errorf("no nginx package")
	}

	minimum, maximum := 0, 0
	for i := range versions {
		if directives.CompareVersions(versions[i], versions[minimum]) < 0 {
			minimum = i
		}
		if directives.CompareVersions(versions[i], versions[maximum]) > 0 {
			maximum = i
		}
	}
	d.NginxMin, d.NginxMax = versionNames[minimum], versionNames[maximum]

	for module := range modules {
		d.Modules = append(d.Modules, module)
	}
	sort.Strings(d.Modules)
	sort.Strings(d.Packages)
	return d, nil
}

// ignored returns whether a symbol is known not to be a directive table module
func ignored(symbol string) bool {
	if ignoredSymbols[symbol] {
		return true
	}
	for _, prefix := range ignoredPrefixes {
		if strings.HasPrefix(symbol, prefix) {
			return true
		}
	}
	return false
}

// upstreamVersion returns the upstream part of a Debian package version: 1:1.18.0-6ubuntu14 gives 1.18.0
func upstreamVersion(version string) string {
	if i := strings.Index(version, ":"); i >= 0 {
		version = version[i+1:]
	}
	if i := strings.LastIndex(version, "-"); i >= 0 {
		version = version[:i]
	}
	return version
}

// symbolModule returns the directive table module of a module symbol, such as http_ssl for ngx_http_ssl_module
func symbolModule(symbol string, known map[string]bool) (string, bool) {
	if module, ok := symbolModules[symbol]; ok {
		return module, known[module]
	}
	module := strings.TrimSuffix(strings.TrimPrefix(symbol, "ngx_"), "_module")
	return module, known[module]
}
