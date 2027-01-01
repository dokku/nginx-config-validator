package lsp

import (
	"context"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dokku/nginx-config-validator/validator"
	"go.lsp.dev/jsonrpc2"
	"go.lsp.dev/protocol"
	"go.lsp.dev/uri"
)

// client is the editor end of a test connection
type client struct {
	conn        jsonrpc2.Conn
	diagnostics chan *protocol.PublishDiagnosticsParams
}

// startServer starts a server with a policy read from text, and returns the editor end of its connection
func startServer(t *testing.T, policyText string, options Options) *client {
	t.Helper()
	p, err := validator.LoadPolicy(strings.NewReader(policyText))
	if err != nil {
		t.Fatal(err)
	}
	options.Policy = p
	serverEnd, clientEnd := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, serverEnd, NewOverlay(os.DirFS("/").(fs.ReadLinkFS)), options)
	}()

	c := &client{diagnostics: make(chan *protocol.PublishDiagnosticsParams, 16)}
	c.conn = jsonrpc2.NewConn(jsonrpc2.NewStream(clientEnd))
	c.conn.Go(ctx, func(ctx context.Context, req *jsonrpc2.Request) (any, error) {
		if req.Method() == protocol.MethodTextDocumentPublishDiagnostics {
			var params protocol.PublishDiagnosticsParams
			if err := jsonrpc2.DefaultCodec.Unmarshal(req.Params(), &params); err != nil {
				return nil, err
			}
			c.diagnostics <- &params
		}
		return nil, nil
	})
	t.Cleanup(func() {
		cancel()
		_ = c.conn.Close()
		<-done
	})

	var result protocol.InitializeResult
	if _, err := c.conn.Call(ctx, protocol.MethodInitialize, &protocol.InitializeParams{}, &result); err != nil {
		t.Fatal(err)
	}
	if result.ServerInfo.Name != Source {
		t.Fatalf("server name = %q", result.ServerInfo.Name)
	}
	return c
}

// next returns the next diagnostics published for a file
func (c *client) next(t *testing.T, file string) []protocol.Diagnostic {
	t.Helper()
	want := uri.File(file)
	timeout := time.After(10 * time.Second)
	for {
		select {
		case params := <-c.diagnostics:
			if params.URI == want {
				return params.Diagnostics
			}
		case <-timeout:
			t.Fatalf("no diagnostics for %s", file)
		}
	}
}

// codes returns the rule IDs of diagnostics
func codes(diagnostics []protocol.Diagnostic) []string {
	out := []string{}
	for _, d := range diagnostics {
		if code, ok := d.Code.(protocol.String); ok {
			out = append(out, string(code))
		} else {
			out = append(out, "")
		}
	}
	return out
}

// writeFile writes a file and returns its path
func writeFile(t *testing.T, file string, text string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestUnsavedBufferInResolveMode(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	allowed := filepath.Join(dir, "allowed")
	if err := os.MkdirAll(allowed, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc", filepath.Join(allowed, "link")); err != nil {
		t.Fatal(err)
	}
	file := writeFile(t, filepath.Join(dir, "app.conf"), "root "+allowed+";\n")

	for _, mode := range []string{"resolve", "lexical"} {
		t.Run(mode, func(t *testing.T) {
			c := startServer(t, "version: 1\npaths:\n  check: "+mode+"\n  serve: ["+allowed+"]\n", Options{Context: "server"})
			ctx := context.Background()
			doc := uri.File(file)

			if err := c.conn.Notify(ctx, protocol.MethodTextDocumentDidOpen, &protocol.DidOpenTextDocumentParams{
				TextDocument: protocol.TextDocumentItem{URI: doc, LanguageID: "nginx", Version: 1, Text: "root " + allowed + ";\n"},
			}); err != nil {
				t.Fatal(err)
			}
			if got := c.next(t, file); len(got) != 0 {
				t.Fatalf("the saved text has diagnostics: %v", codes(got))
			}

			unsaved := "# unsaved\nroot " + filepath.Join(allowed, "link") + ";\n"
			if err := c.conn.Notify(ctx, protocol.MethodTextDocumentDidChange, &protocol.DidChangeTextDocumentParams{
				TextDocument:   protocol.VersionedTextDocumentIdentifier{TextDocumentIdentifier: protocol.TextDocumentIdentifier{URI: doc}, Version: 2},
				ContentChanges: []protocol.TextDocumentContentChangeEvent{&protocol.TextDocumentContentChangeWholeDocument{Text: unsaved}},
			}); err != nil {
				t.Fatal(err)
			}
			got := c.next(t, file)
			if mode == "lexical" {
				if len(got) != 0 {
					t.Fatalf("lexical mode reported %v on a path under paths.serve", codes(got))
				}
				return
			}
			if len(got) != 1 || codes(got)[0] != "serve-path" {
				t.Fatalf("diagnostics = %v, want serve-path from the unsaved text", codes(got))
			}
			d := got[0]
			if d.Range.Start.Line != 1 || d.Range.End.Line != 1 || d.Range.End.Character != uint32(len(strings.Split(unsaved, "\n")[1])) {
				t.Errorf("range = %+v, want all of line 2", d.Range)
			}
			if d.Severity != protocol.DiagnosticSeverityError {
				t.Errorf("severity = %v, want error for a refuse finding", d.Severity)
			}
			if !strings.HasSuffix(string(d.CodeDescription.Href), "/serve-path.md") {
				t.Errorf("code description = %q", d.CodeDescription.Href)
			}
			disk, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(disk), "link") {
				t.Fatal("the test wrote the unsaved text to disk")
			}

			if err := c.conn.Notify(ctx, protocol.MethodTextDocumentDidClose, &protocol.DidCloseTextDocumentParams{
				TextDocument: protocol.TextDocumentIdentifier{URI: doc},
			}); err != nil {
				t.Fatal(err)
			}
			if got := c.next(t, file); len(got) != 0 {
				t.Errorf("closing the file left diagnostics: %v", codes(got))
			}
		})
	}
}

func TestIncludedFileFindingsAndErrors(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	included := writeFile(t, filepath.Join(dir, "conf.d", "inc.conf"), "\nroot /etc;\n")
	file := writeFile(t, filepath.Join(dir, "app.conf"), "include conf.d/*.conf;\n")
	c := startServer(t, "version: 1\npaths:\n  include: ["+filepath.Join(dir, "conf.d")+"]\n  serve: [/srv]\n", Options{Context: "server"})
	ctx := context.Background()
	doc := uri.File(file)

	if err := c.conn.Notify(ctx, protocol.MethodTextDocumentDidOpen, &protocol.DidOpenTextDocumentParams{
		TextDocument: protocol.TextDocumentItem{URI: doc, Version: 1, Text: "include conf.d/*.conf;\n"},
	}); err != nil {
		t.Fatal(err)
	}
	if got := c.next(t, file); len(got) != 0 {
		t.Fatalf("the document has diagnostics: %v", codes(got))
	}
	got := c.next(t, included)
	if len(got) != 1 || codes(got)[0] != "serve-path" || got[0].Range.Start.Line != 1 {
		t.Fatalf("included file diagnostics = %v, want serve-path on line 2", codes(got))
	}

	if err := c.conn.Notify(ctx, protocol.MethodTextDocumentDidChange, &protocol.DidChangeTextDocumentParams{
		TextDocument:   protocol.VersionedTextDocumentIdentifier{TextDocumentIdentifier: protocol.TextDocumentIdentifier{URI: doc}, Version: 2},
		ContentChanges: []protocol.TextDocumentContentChangeEvent{&protocol.TextDocumentContentChangeWholeDocument{Text: "\n\nlisten 80\n"}},
	}); err != nil {
		t.Fatal(err)
	}
	got = c.next(t, file)
	if len(got) != 1 || codes(got)[0] != "" || got[0].Severity != protocol.DiagnosticSeverityError {
		t.Fatalf("a parse error gave %v", codes(got))
	}
	if got := c.next(t, included); len(got) != 0 {
		t.Errorf("the included file kept its diagnostics after the include was removed: %v", codes(got))
	}
}

func TestErrorLocation(t *testing.T) {
	cases := map[string]struct {
		message string
		file    string
		line    int
	}{
		"names a line":  {"/etc/nginx/a.conf:12: unexpected end of file", "/etc/nginx/a.conf", 12},
		"names no line": {"the config reads more than 10 files", "/entry.conf", 1},
	}
	for name, tc := range cases {
		file, line := errorLocation(tc.message, "/entry.conf")
		if file != tc.file || line != tc.line {
			t.Errorf("%s: got %s:%d, want %s:%d", name, file, line, tc.file, tc.line)
		}
	}
}
