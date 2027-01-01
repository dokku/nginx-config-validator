package directives

import (
	"reflect"
	"testing"
)

func TestEveryDirectiveIsClassified(t *testing.T) {
	if missing := Unclassified(); len(missing) > 0 {
		t.Errorf("%d directives have no argument kinds in argkinds.yaml: %v", len(missing), missing)
	}
}

func TestHandEntriesAreInTheTables(t *testing.T) {
	for _, name := range HandEntries() {
		outside := kindEntries[name].OutsideTables
		if !outside && len(Lookup(name)) == 0 {
			t.Errorf("argkinds.yaml has %s, which is not in the tables", name)
		}
		if outside && len(Lookup(name)) > 0 {
			t.Errorf("argkinds.yaml marks %s as outside the tables, but the tables have it", name)
		}
		if kindEntries[name].HTTPMainOnly && !outside {
			t.Errorf("argkinds.yaml marks %s as http main only, which only applies to directives outside the tables", name)
		}
	}
}

func TestArgKinds(t *testing.T) {
	cases := []struct {
		name   string
		parent string
		args   []string
		want   []Kind
	}{
		{"root", "location", []string{"/srv"}, []Kind{KindFilePath}},
		{"server_name", "server", []string{"a.example.com", "~^(?<sub>[a-z]+)\\.example\\.com$"}, []Kind{KindHostName, KindRegexCaptures}},
		{"client_max_body_size", "http", []string{"10m"}, []Kind{KindSize}},
		{"proxy_read_timeout", "http", []string{"60s"}, []Kind{KindTime}},
		{"no_such_directive", "http", []string{"a", "b"}, []Kind{KindURI, KindURI}},
		{"if", "location", []string{"(-f", "$request_filename)"}, []Kind{KindLiteral, KindFilePath}},
		{"if", "location", []string{"($uri", "~", "^/(.*)$)"}, []Kind{KindLiteral, KindLiteral, KindRegexCaptures}},
		{"if", "location", []string{"($host", "=", "a)"}, []Kind{KindLiteral, KindLiteral, KindLiteral}},
		{"return", "server", []string{"301", "/x"}, []Kind{KindLiteral, KindRedirectURL}},
		{"return", "server", []string{"200", "/x"}, []Kind{KindLiteral, KindLiteral}},
		{"return", "server", []string{"https://a"}, []Kind{KindRedirectURL}},
		{"return", "server", []string{"444"}, []Kind{KindLiteral}},
		{"rewrite", "server", []string{"^/(.*)$", "/a/$1", "last"}, []Kind{KindRegexCaptures, KindURIArgs, KindLiteral}},
		{"rewrite", "server", []string{"^/(.*)$", "/a/$1", "permanent"}, []Kind{KindRegexCaptures, KindRedirectURL, KindLiteral}},
		{"error_page", "server", []string{"404", "=200", "/e.html"}, []Kind{KindLiteral, KindLiteral, KindURISplit}},
		{"error_page", "server", []string{"500", "@fallback"}, []Kind{KindLiteral, KindNamedLocation}},
		{"try_files", "location", []string{"$uri", "/index.html", "=404"}, []Kind{KindURI, KindURI, KindLiteral}},
		{"location", "server", []string{"~", "^/a"}, []Kind{KindLiteral, KindRegexCaptures}},
		{"location", "server", []string{"/a/"}, []Kind{KindLocationPrefix}},
		{"location", "server", []string{"@x"}, []Kind{KindNamedLocation}},
		{"fastcgi_param", "location", []string{"SCRIPT_FILENAME", "$document_root$fastcgi_script_name"}, []Kind{KindLiteral, KindFilePath}},
		{"fastcgi_param", "location", []string{"QUERY_STRING", "$query_string"}, []Kind{KindLiteral, KindLiteral}},
		{"ssl_certificate", "server", []string{"data:abc"}, []Kind{KindCertData}},
		{"ssl_certificate_key", "server", []string{"engine:x:y"}, []Kind{KindEngineKey}},
		{"access_log", "server", []string{"/var/log/a.log", "combined", "buffer=32k"}, []Kind{KindLogPath, KindLiteral, KindSize}},
		{"access_log", "server", []string{"syslog:server=1.2.3.4"}, []Kind{KindLogTarget}},
		{"error_log", "server", []string{"stderr", "warn"}, []Kind{KindLogTarget, KindLiteral}},
		{"auth_request", "location", []string{"off"}, []Kind{KindLiteral}},
		{"auth_request", "location", []string{"/auth"}, []Kind{KindURI}},
		{"post_action", "location", []string{"@x"}, []Kind{KindNamedLocation}},
		{"post_action", "location", []string{"/x"}, []Kind{KindURI}},
		{"echo_subrequest", "location", []string{"GET", "/sub", "-q", "a=1", "-f", "/tmp/body"}, []Kind{KindLiteral, KindURISplit, KindLiteral, KindLiteral, KindLiteral, KindFilePath}},
		{"valid_referers", "server", []string{"none", "*.example.com", "~\\.example\\."}, []Kind{KindLiteral, KindLiteral, KindRegex}},
		{"js_import", "http", []string{"main", "from", "/js/main.js"}, []Kind{KindLiteral, KindLiteral, KindFilePath}},
		{"js_import", "http", []string{"/js/main.js"}, []Kind{KindFilePath}},
		{"proxy_redirect", "location", []string{"~^http://a(/.*)$", "/b$1"}, []Kind{KindRegexCaptures, KindRedirectURL}},
		{"proxy_redirect", "location", []string{"default"}, []Kind{KindLiteral}},
		{"proxy_cookie_path", "location", []string{"/one/", "/"}, []Kind{KindLiteral, KindLiteral}},
		{"ssl_conf_command", "server", []string{"Options", "PrioritizeChaCha"}, []Kind{KindLiteral, KindLiteral}},
		{"ssl_conf_command", "server", []string{"ChainCAFile", "/etc/ca.pem"}, []Kind{KindLiteral, KindFilePath}},
		{"proxy_store", "location", []string{"on"}, []Kind{KindLiteral}},
		{"proxy_store", "location", []string{"/data$uri"}, []Kind{KindFilePath}},
		{"proxy_cache_valid", "location", []string{"200", "302", "10m"}, []Kind{KindLiteral, KindLiteral, KindTime}},
		{"server", "upstream", []string{"10.0.0.1:80", "weight=2"}, []Kind{KindAddress, KindLiteral}},
	}
	for _, tc := range cases {
		if got := ArgKinds(tc.name, tc.parent, tc.args); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("ArgKinds(%s %v) = %v, want %v", tc.name, tc.args, got, tc.want)
		}
	}
}

func TestArgValuesStripsIfParentheses(t *testing.T) {
	got := ArgValues("if", []string{"($uri", "~", "^/a$)"})
	want := []string{"$uri", "~", "^/a$"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ArgValues = %v, want %v", got, want)
	}
}

func TestParseKindEntriesRefusesBadEntries(t *testing.T) {
	for name, input := range map[string]string{
		"unknown kind":     "root: {args: [path], source: x}\n",
		"unknown picker":   "root: {pick: nope, source: x}\n",
		"unknown category": "root: {category: [nope], source: x}\n",
		"no source":        "root: {args: [file-path]}\n",
		"unknown key":      "root: {argz: [file-path], source: x}\n",
	} {
		if _, err := parseKindEntries([]byte(input)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}
