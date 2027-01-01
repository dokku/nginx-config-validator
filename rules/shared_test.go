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
