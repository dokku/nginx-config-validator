//go:build unix

package validator

import (
	"syscall"
	"testing"
)

// mkfifo makes a named pipe at path, and returns whether the system has them
func mkfifo(t *testing.T, path string) bool {
	t.Helper()
	if err := syscall.Mkfifo(path, 0o644); err != nil {
		t.Fatal(err)
	}
	return true
}
