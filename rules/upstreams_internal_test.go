package rules

import (
	"strings"
	"testing"
)

func TestNginxIPv4ReadsHostsAsNginxDoes(t *testing.T) {
	for host, want := range map[string]string{
		"127.0.0.1":               "127.0.0.1",
		"127.1":                   "127.0.0.1",
		"127.0.1":                 "127.0.0.1",
		"1.2.3":                   "1.2.0.3",
		"2130706433":              "127.0.0.1",
		"0177.0.0.1":              "177.0.0.1",
		"0127.0.0.1":              "127.0.0.1",
		"00000000000000127.0.0.1": "127.0.0.1",
		"127.000.000.001":         "127.0.0.1",
		"0300.0.0.1":              "192.0.0.1",
		"0x7f.0.0.1":              "127.0.0.1",
		"0X7F.0.0.1":              "127.0.0.1",
		"0x7f000001":              "127.0.0.1",
		"0x7f.1":                  "127.0.0.1",
		"017700000001":            "127.0.0.1",
		"127.0..1":                "127.0.0.1",
		".0.0.1":                  "0.0.0.1",
		"10.0.0.":                 "10.0.0.0",
		"0":                       "0.0.0.0",
		"0x":                      "0.0.0.0",
		"255.255.255.255":         "255.255.255.255",
		"127.0.0.1 x":             "127.0.0.1",
		"169.254.43518":           "169.254.169.254",
	} {
		addr, ok := nginxIPv4(host)
		if !ok || addr.String() != want {
			t.Errorf("nginxIPv4(%q) = %v, %t, want %s", host, addr, ok, want)
		}
	}
	for _, host := range []string{"", "127.0.0.1.", "127.0.0.256", "0x100.0.0.1", "1.2.3.4.5", "08.0.0.1.1", "09", "localhost", "a.b.c.d", "4294967296", "1.16777216", " 127.0.0.1"} {
		if addr, ok := nginxIPv4(host); ok {
			t.Errorf("nginxIPv4(%q) = %v, want a host name", host, addr)
		}
	}
}

func TestParseDestination(t *testing.T) {
	for value, want := range map[string]destination{
		"http://10.0.0.1:8080/x":        {host: "10.0.0.1", port: true},
		"http://backend":                {host: "backend"},
		"http://backend/x":              {host: "backend"},
		"http://backend?x":              {host: "backend"},
		"10.0.0.1:9000":                 {host: "10.0.0.1", port: true},
		"grpcs://[::1]:50051":           {host: "::1", bracketed: true, port: true},
		"[fe80::1]":                     {host: "fe80::1", bracketed: true},
		"http://user:pass@10.0.0.1:3":   {host: "user", port: true},
		"http://127.0.0.1$request_uri":  {host: "127.0.0.1", variable: "request_uri"},
		"http://169.25$uri":             {host: "169.25", variable: "uri"},
		"http://localhost$is_args$args": {host: "localhost", variable: "is_args"},
		"http://localhost$is_args$uri":  {host: "localhost", variable: "is_args"},
		"http://backend$document_uri":   {host: "backend", variable: "document_uri"},
		"http://backend/$request_uri":   {host: "backend"},
		"http://app$suffix":             {host: "app", variable: "suffix"},
		"http://$host":                  {variable: "host"},
		"$target":                       {variable: "target"},
		"$http_x://203.0.113.5":         {variable: "http_x", inScheme: true},
		"http$x://203.0.113.5":          {variable: "x", inScheme: true},
		"http:$t":                       {host: "http", variable: "t", inScheme: true, inPort: true},
		"http:/$t":                      {variable: "t", inScheme: true},
		"backend:9000":                  {host: "backend", port: true},
		"127.0.0.1:$port":               {host: "127.0.0.1", variable: "port", noScheme: true, inPort: true},
		"[::1]:$port":                   {host: "::1", bracketed: true, variable: "port", noScheme: true, inPort: true},
		"a]:$port":                      {variable: "port", noScheme: true},
		":$port":                        {variable: "port", noScheme: true},
		"backend/$is_args$args":         {host: "backend"},
		"http://backend/$is_args$args":  {host: "backend"},
		"":                              {},
		"http://10.0.0.1:$port":         {host: "10.0.0.1", port: true},
		"http://[::1]$request_uri":      {host: "::1", bracketed: true, variable: "request_uri"},
		"http://[::1]$is_args$args":     {host: "::1", bracketed: true, variable: "is_args"},
		"http://[::$x]":                 {variable: "x"},
		"127.0.0.1:9000/auth?u=http://203.0.113.5": {host: "127.0.0.1", port: true},
		"http://unix:/run/x.sock":                  {unix: true},
		"http://UNIX:/run/x.sock":                  {unix: true},
	} {
		if got := parseDestination(value, false); got != want {
			t.Errorf("parseDestination(%q) = %+v, want %+v", value, got, want)
		}
	}
	for value, want := range map[string]destination{
		"http://user:pass@10.0.0.1:3128": {host: "10.0.0.1", port: true},
		"http://u:p@$http_x":             {variable: "http_x"},
		"http://$u:p@10.0.0.1":           {variable: "u"},
	} {
		if got := parseDestination(value, true); got != want {
			t.Errorf("parseDestination(%q) with userinfo = %+v, want %+v", value, got, want)
		}
	}
}

func TestASCIIFolding(t *testing.T) {
	if asciiLower("MeTa\u0130") != "meta\u0130" || asciiLower("\u212a") != "\u212a" {
		t.Error("asciiLower must fold only ASCII letters")
	}
	if isASCII("metadata.google.\u0130nternal") || !isASCII("metadata.google.internal") {
		t.Error("isASCII is wrong")
	}
}

func TestSocketKeyUsesTheInnermostModuleBlock(t *testing.T) {
	for _, tc := range []struct {
		outer, inner string
		root         []string
	}{
		{outer: "stream", inner: "mail"},
		{outer: "mail", inner: "stream"},
		{outer: "http", inner: "stream", root: []string{"mail"}},
	} {
		outer := NewNode(statement(tc.outer), nil, false, false)
		inner := NewNode(statement(tc.inner), outer, false, false)
		server := NewNode(statement("server"), inner, false, false)
		listen := NewNode(statement("listen", "443", "ssl"), server, false, false)
		c := &Context{Config: &Config{Root: tc.root}, Data: map[string]any{}}
		if got := socketKey(c, listen, "443"); !strings.HasPrefix(got, tc.inner+"\x00") {
			t.Errorf("%s in %s: got key %q, want it keyed by %s", tc.inner, tc.outer, got, tc.inner)
		}
	}
}
