package commands

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/mitchellh/cli"
)

// frame returns a JSON-RPC message with LSP framing
func frame(body string) string {
	return fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(body), body)
}

func TestLSPCommandExitsWhileStdinIsOpen(t *testing.T) {
	policy := filepath.Join(t.TempDir(), "policy.yml")
	if err := os.WriteFile(policy, []byte("version: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		messages []string
		code     int
	}{
		"shutdown then exit": {[]string{
			`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
			`{"jsonrpc":"2.0","id":2,"method":"shutdown"}`,
			`{"jsonrpc":"2.0","method":"exit"}`,
		}, 0},
		"exit without shutdown": {[]string{
			`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
			`{"jsonrpc":"2.0","method":"exit"}`,
		}, 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			stdin, input := io.Pipe()
			defer input.Close()
			c := &LSPCommand{Meta: *command.NewMeta(context.Background(), "nginx-config-validator", "test"), stdin: stdin, stdout: io.Discard}
			c.Meta.Ui = cli.NewMockUi()
			done := make(chan int, 1)
			go func() { done <- c.Run([]string{"--policy", policy}) }()
			go func() {
				for _, message := range tc.messages {
					if _, err := io.WriteString(input, frame(message)); err != nil {
						return
					}
				}
			}()
			select {
			case code := <-done:
				if code != tc.code {
					t.Errorf("exit code = %d, want %d", code, tc.code)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("lsp did not exit after exit while stdin stayed open")
			}
		})
	}
}
