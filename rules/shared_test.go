package rules

import "testing"

func TestListenPort(t *testing.T) {
	cases := map[string]int{
		"80":             80,
		"8443":           8443,
		"*:443":          443,
		"127.0.0.1:8080": 8080,
		"127.0.0.1":      80,
		"localhost":      80,
		"[::]:443":       443,
		"[::1]":          80,
		"[::1]x":         0,
		"[::1":           0,
		"host:x":         0,
	}
	for address, want := range cases {
		if got := listenPort(address); got != want {
			t.Errorf("listenPort(%q) = %d, want %d", address, got, want)
		}
	}
}

func TestListenHost(t *testing.T) {
	cases := map[string]struct {
		host     string
		explicit bool
	}{
		"80":             {"", false},
		"*:80":           {"", false},
		"[::]:80":        {"", false},
		"0.0.0.0:80":     {"", false},
		"127.0.0.1:80":   {"127.0.0.1", true},
		"127.0.0.1":      {"127.0.0.1", true},
		"[::1]:443":      {"::1", true},
		"[::1]":          {"::1", true},
		"localhost":      {"localhost", true},
		"localhost:8080": {"localhost", true},
		"[::1":           {"[::1", true},
	}
	for address, want := range cases {
		host, explicit := listenHost(address)
		if host != want.host || explicit != want.explicit {
			t.Errorf("listenHost(%q) = %q, %v, want %q, %v", address, host, explicit, want.host, want.explicit)
		}
	}
}
