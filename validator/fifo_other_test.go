//go:build !unix

package validator

import "testing"

// mkfifo does nothing where the system has no named pipes, and returns false
func mkfifo(t *testing.T, path string) bool {
	return false
}
