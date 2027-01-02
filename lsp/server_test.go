package lsp

import (
	"context"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
	logs        chan string
	done        chan error
	held        map[uri.URI][]*protocol.PublishDiagnosticsParams
}

// startServer starts a server with a policy read from text, and returns the editor end of its connection
func startServer(t *testing.T, policyText string, options Options) *client {
	t.Helper()
	return startServerOn(t, policyText, options, os.DirFS("/").(fs.ReadLinkFS))
}

// startServerOn starts a server like startServer, reading files that are not open from base
func startServerOn(t *testing.T, policyText string, options Options, base fs.ReadLinkFS) *client {
	t.Helper()
	p, err := validator.LoadPolicy(strings.NewReader(policyText))
	if err != nil {
		t.Fatal(err)
	}
	options.Policy = p
	serverEnd, clientEnd := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	c := &client{
		diagnostics: make(chan *protocol.PublishDiagnosticsParams, 64),
		logs:        make(chan string, 64),
		done:        make(chan error, 1),
		held:        map[uri.URI][]*protocol.PublishDiagnosticsParams{},
	}
	go func() {
		c.done <- Serve(ctx, serverEnd, NewOverlay(base), options)
	}()

	c.conn = jsonrpc2.NewConn(jsonrpc2.NewStream(clientEnd))
	c.conn.Go(ctx, func(ctx context.Context, req *jsonrpc2.Request) (any, error) {
		switch req.Method() {
		case protocol.MethodTextDocumentPublishDiagnostics:
			var params protocol.PublishDiagnosticsParams
			if err := jsonrpc2.DefaultCodec.Unmarshal(req.Params(), &params); err != nil {
				return nil, err
			}
			c.diagnostics <- &params
		case protocol.MethodWindowLogMessage:
			var params protocol.LogMessageParams
			if err := jsonrpc2.DefaultCodec.Unmarshal(req.Params(), &params); err != nil {
				return nil, err
			}
			c.logs <- params.Message
		}
		return nil, nil
	})
	t.Cleanup(func() {
		cancel()
		_ = c.conn.Close()
		select {
		case <-c.done:
		case <-time.After(10 * time.Second):
			t.Error("the server did not stop")
		}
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

// open sends didOpen for a file with text
func (c *client) open(t *testing.T, file string, version int32, text string) {
	t.Helper()
	if err := c.conn.Notify(context.Background(), protocol.MethodTextDocumentDidOpen, &protocol.DidOpenTextDocumentParams{
		TextDocument: protocol.TextDocumentItem{URI: uri.File(file), LanguageID: "nginx", Version: version, Text: text},
	}); err != nil {
		t.Fatal(err)
	}
}

// change sends didChange for a file with its whole new text
func (c *client) change(t *testing.T, file string, version int32, text string) {
	t.Helper()
	if err := c.conn.Notify(context.Background(), protocol.MethodTextDocumentDidChange, &protocol.DidChangeTextDocumentParams{
		TextDocument:   protocol.VersionedTextDocumentIdentifier{TextDocumentIdentifier: protocol.TextDocumentIdentifier{URI: uri.File(file)}, Version: version},
		ContentChanges: []protocol.TextDocumentContentChangeEvent{&protocol.TextDocumentContentChangeWholeDocument{Text: text}},
	}); err != nil {
		t.Fatal(err)
	}
}

// closeFile sends didClose for a file
func (c *client) closeFile(t *testing.T, file string) {
	t.Helper()
	if err := c.conn.Notify(context.Background(), protocol.MethodTextDocumentDidClose, &protocol.DidCloseTextDocumentParams{
		TextDocument: protocol.TextDocumentIdentifier{URI: uri.File(file)},
	}); err != nil {
		t.Fatal(err)
	}
}

// answers fails the test unless the server still answers a request
func (c *client) answers(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := c.conn.Call(ctx, "nginx-config-validator/none", nil, nil); err == nil || !strings.Contains(err.Error(), "method not found") {
		t.Fatalf("the server did not answer a request: %v", err)
	}
}

// next returns the next diagnostics published for a file, keeping those published for other files for later calls
func (c *client) next(t *testing.T, file string) []protocol.Diagnostic {
	t.Helper()
	return c.nextParams(t, file).Diagnostics
}

// nextParams returns the next publish for a file, keeping those for other files for later calls
func (c *client) nextParams(t *testing.T, file string) *protocol.PublishDiagnosticsParams {
	t.Helper()
	want := uri.File(file)
	if held := c.held[want]; len(held) > 0 {
		c.held[want] = held[1:]
		return held[0]
	}
	timeout := time.After(10 * time.Second)
	for {
		select {
		case params := <-c.diagnostics:
			if params.URI == want {
				return params
			}
			c.held[params.URI] = append(c.held[params.URI], params)
		case <-timeout:
			t.Fatalf("no diagnostics for %s", file)
		}
	}
}

// ownCheck returns the diagnostics of the next publish for a document that comes from its own check of a version,
// skipping publishes from other documents' checks
func (c *client) ownCheck(t *testing.T, file string, version int32) []protocol.Diagnostic {
	t.Helper()
	for {
		params := c.nextParams(t, file)
		if v, ok := params.Version.Get(); ok && v == version {
			return params.Diagnostics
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
	site := filepath.Join(allowed, "site")
	file := writeFile(t, filepath.Join(dir, "app.conf"), "root "+site+";\n")

	for _, mode := range []string{"resolve", "lexical"} {
		t.Run(mode, func(t *testing.T) {
			c := startServer(t, "version: 1\npaths:\n  check: "+mode+"\n  serve: ["+allowed+"]\n", Options{Context: "server"})
			c.open(t, file, 1, "root "+site+";\n")
			if got := c.next(t, file); len(got) != 0 {
				t.Fatalf("the saved text has diagnostics: %v", codes(got))
			}

			unsaved := "# unsaved\nroot " + filepath.Join(allowed, "link") + ";\n"
			c.change(t, file, 2, unsaved)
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

			c.closeFile(t, file)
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
	c.open(t, file, 1, "include conf.d/*.conf;\n")
	if got := c.next(t, file); len(got) != 0 {
		t.Fatalf("the document has diagnostics: %v", codes(got))
	}
	got := c.next(t, included)
	if len(got) != 1 || codes(got)[0] != "serve-path" || got[0].Range.Start.Line != 1 {
		t.Fatalf("included file diagnostics = %v, want serve-path on line 2", codes(got))
	}

	c.change(t, file, 2, "\n\nlisten 80\n")
	got = c.next(t, file)
	if len(got) != 1 || codes(got)[0] != "" || got[0].Severity != protocol.DiagnosticSeverityError {
		t.Fatalf("a parse error gave %v", codes(got))
	}
	if got[0].Range.Start.Line != 3 {
		t.Errorf("the parse error is on line %d, want line 4, where the file ends: %v", got[0].Range.Start.Line+1, got[0].Message)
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
		"colon in path": {"/etc/nginx/a:b.conf:4: unexpected end of file", "/etc/nginx/a:b.conf", 4},
		"nested":        {"includes are nested more than 10 deep at /etc/nginx/a.conf:7", "/etc/nginx/a.conf", 7},
		"cycle":         {"include cycle at /etc/nginx/a.conf", "/etc/nginx/a.conf", 1},
	}
	for name, tc := range cases {
		file, line := errorLocation(tc.message, "/entry.conf")
		if file != tc.file || line != tc.line {
			t.Errorf("%s: got %s:%d, want %s:%d", name, file, line, tc.file, tc.line)
		}
	}
}

// tempDir returns a temporary directory with symlinks resolved
func tempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestInvalidUTF8KeepsServerRunning(t *testing.T) {
	dir := tempDir(t)
	writeFile(t, filepath.Join(dir, "conf.d", "a.conf"), "root /var/www/\xff\xfe;\n")
	file := writeFile(t, filepath.Join(dir, "app.conf"), "include conf.d/*.conf;\n")
	c := startServer(t, "version: 1\npaths:\n  include: ["+filepath.Join(dir, "conf.d")+"]\n  serve: [/srv]\n", Options{Context: "server"})

	c.open(t, file, 1, "include conf.d/*.conf;\n")
	got := c.next(t, filepath.Join(dir, "conf.d", "a.conf"))
	if len(got) != 1 || !strings.Contains(fmt.Sprint(got[0].Message), "\uFFFD") {
		t.Fatalf("diagnostics = %v, want one with the invalid bytes replaced", got)
	}
	c.answers(t)
}

func TestBadNotificationsKeepServerRunning(t *testing.T) {
	c := startServer(t, "version: 1\n", Options{})
	ctx := context.Background()
	if err := c.conn.Notify(ctx, protocol.MethodTextDocumentDidOpen, jsonrpc2.RawMessage(`{"textDocument":42}`)); err != nil {
		t.Fatal(err)
	}
	if err := c.conn.Notify(ctx, protocol.MethodTextDocumentDidChange, nil); err != nil {
		t.Fatal(err)
	}
	c.answers(t)
	select {
	case message := <-c.logs:
		if !strings.Contains(message, protocol.MethodTextDocumentDidOpen) {
			t.Errorf("log message = %q", message)
		}
	case <-time.After(5 * time.Second):
		t.Error("the bad notification was not logged")
	}
}

func TestLargeFileChecksInLinearTime(t *testing.T) {
	dir := tempDir(t)
	text := strings.Repeat("root /x;\n", 3000)
	file := writeFile(t, filepath.Join(dir, "app.conf"), text)
	c := startServer(t, "version: 1\npaths:\n  serve: [/srv]\n", Options{Context: "server"})

	before := lineSplits.Load()
	c.open(t, file, 1, text)
	got := c.next(t, file)
	if splits := lineSplits.Load() - before; splits != 1 {
		t.Errorf("the document was split into lines %d times in one check, want once", splits)
	}
	if len(got) != MaxDiagnostics+1 {
		t.Fatalf("got %d diagnostics, want %d and a last one for the rest", len(got), MaxDiagnostics+1)
	}
	if code := codes(got)[MaxDiagnostics]; code != validator.FindingLimitID {
		t.Errorf("last diagnostic code = %q, want %s", code, validator.FindingLimitID)
	}
	if last := fmt.Sprint(got[MaxDiagnostics].Message); !strings.HasPrefix(last, "2000 more findings were left out") {
		t.Errorf("last diagnostic = %q, want the validator's count of findings left out", last)
	}
}

func TestCollectDiagnostics(t *testing.T) {
	first := []protocol.Diagnostic{}
	second := []protocol.Diagnostic{}
	for i := 0; i < 700; i++ {
		first = append(first, diagnostic(i+1, 1, protocol.DiagnosticSeverityError, "serve-path", "", "a"))
		second = append(second, diagnostic(i+1, 1, protocol.DiagnosticSeverityError, "serve-path", "", "b"))
	}
	second = append(second, first[0], diagnostic(1, 1, protocol.DiagnosticSeverityError, validator.FindingLimitID, "", "left out"))
	kept, limits, left := collectDiagnostics([][]protocol.Diagnostic{first, second})
	if len(kept) != MaxDiagnostics || left != 400 {
		t.Errorf("kept %d and left out %d, want %d and 400", len(kept), left, MaxDiagnostics)
	}
	if len(limits) != 1 || codes(limits)[0] != validator.FindingLimitID {
		t.Errorf("limits = %v, want the finding limit kept apart", codes(limits))
	}
}

func TestShutdownAndExit(t *testing.T) {
	cases := map[string]struct {
		shutdown bool
		want     error
	}{
		"shutdown then exit":    {true, nil},
		"exit without shutdown": {false, ErrExitWithoutShutdown},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := startServer(t, "version: 1\n", Options{})
			ctx := context.Background()
			if tc.shutdown {
				if _, err := c.conn.Call(ctx, protocol.MethodShutdown, nil, nil); err != nil {
					t.Fatal(err)
				}
			}
			if err := c.conn.Notify(ctx, protocol.MethodExit, nil); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-c.done:
				if err != tc.want {
					t.Errorf("Serve returned %v, want %v", err, tc.want)
				}
				c.done <- err
			case <-time.After(5 * time.Second):
				t.Fatal("Serve did not return after exit while the stream stayed open")
			}
		})
	}
}

// blockingFS is a filesystem whose reads under a prefix block until release is closed, as a hung filesystem read does
type blockingFS struct {
	fs.ReadLinkFS
	prefix  string
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

// wait blocks a read of a name under the prefix until release is closed
func (b *blockingFS) wait(name string) {
	if strings.HasPrefix(name, b.prefix) {
		b.once.Do(func() { close(b.entered) })
		<-b.release
	}
}

// Open opens a file, blocking under the prefix
func (b *blockingFS) Open(name string) (fs.File, error) {
	b.wait(name)
	return b.ReadLinkFS.Open(name)
}

// ReadLink reads a symlink, blocking under the prefix
func (b *blockingFS) ReadLink(name string) (string, error) {
	b.wait(name)
	return b.ReadLinkFS.ReadLink(name)
}

// Lstat describes a file without following a symlink, blocking under the prefix
func (b *blockingFS) Lstat(name string) (fs.FileInfo, error) {
	b.wait(name)
	return b.ReadLinkFS.Lstat(name)
}

func TestExitWhileACheckIsStuck(t *testing.T) {
	dir := tempDir(t)
	blocked := filepath.Join(dir, "blocked")
	writeFile(t, filepath.Join(blocked, "a.conf"), "add_header X-A 1;\n")
	base := &blockingFS{
		ReadLinkFS: os.DirFS("/").(fs.ReadLinkFS),
		prefix:     strings.TrimPrefix(blocked, "/"),
		entered:    make(chan struct{}),
		release:    make(chan struct{}),
	}
	t.Cleanup(func() { close(base.release) })
	c := startServerOn(t, "version: 1\npaths:\n  include: ["+blocked+"]\n", Options{Context: "server"}, base)

	file := filepath.Join(dir, "main.conf")
	c.open(t, file, 1, "include "+blocked+"/*.conf;\n")
	select {
	case <-base.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the check did not read the blocked directory")
	}

	ctx := context.Background()
	if _, err := c.conn.Call(ctx, protocol.MethodShutdown, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.conn.Notify(ctx, protocol.MethodExit, nil); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-c.done:
		if err != nil {
			t.Errorf("Serve returned %v, want nil", err)
		}
		c.done <- err
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return while a check was stuck in a read")
	}
}

func TestSharedIncludedFile(t *testing.T) {
	dir := tempDir(t)
	included := writeFile(t, filepath.Join(dir, "conf.d", "inc.conf"), "root /etc;\n")
	file := writeFile(t, filepath.Join(dir, "main.conf"), "include conf.d/*.conf;\n")
	c := startServer(t, "version: 1\npaths:\n  include: ["+filepath.Join(dir, "conf.d")+"]\n  serve: [/srv]\n", Options{Context: "server"})

	c.open(t, file, 1, "include conf.d/*.conf;\n")
	c.next(t, file)
	if got := c.next(t, included); len(got) != 1 {
		t.Fatalf("included file diagnostics = %v", codes(got))
	}
	c.open(t, included, 1, "root /etc;\n")
	if got := c.ownCheck(t, included, 1); len(got) != 1 {
		t.Fatalf("the same finding from two documents gave %v", codes(got))
	}
	c.closeFile(t, file)
	if got := c.next(t, included); len(got) != 1 || codes(got)[0] != "serve-path" {
		t.Fatalf("closing the including file left the included file with %v, want its own serve-path", codes(got))
	}
}

func TestPartialChangeFallsBackToDisk(t *testing.T) {
	dir := tempDir(t)
	file := writeFile(t, filepath.Join(dir, "app.conf"), "root /srv/app;\n")
	c := startServer(t, "version: 1\npaths:\n  serve: [/srv]\n", Options{Context: "server"})

	c.open(t, file, 1, "root /etc;\n")
	if got := c.next(t, file); len(got) != 1 {
		t.Fatalf("the open text gave %v", codes(got))
	}
	if err := c.conn.Notify(context.Background(), protocol.MethodTextDocumentDidChange, &protocol.DidChangeTextDocumentParams{
		TextDocument:   protocol.VersionedTextDocumentIdentifier{TextDocumentIdentifier: protocol.TextDocumentIdentifier{URI: uri.File(file)}, Version: 2},
		ContentChanges: []protocol.TextDocumentContentChangeEvent{&protocol.TextDocumentContentChangePartial{Text: "x"}},
	}); err != nil {
		t.Fatal(err)
	}
	if got := c.next(t, file); len(got) != 0 {
		t.Fatalf("after a partial change the old text still gave %v, want the file on disk checked", codes(got))
	}
	select {
	case message := <-c.logs:
		if !strings.Contains(message, "checked as saved on disk") {
			t.Errorf("log message = %q", message)
		}
	case <-time.After(5 * time.Second):
		t.Error("the partial change was not logged")
	}
}

func TestStaleChecksAreDropped(t *testing.T) {
	dir := tempDir(t)
	file := writeFile(t, filepath.Join(dir, "app.conf"), "root /srv/app;\n")
	started := make(chan int32, 8)
	release := make(chan struct{})
	beforeCheck = func(doc uri.URI, version int32) {
		started <- version
		if version == 1 {
			<-release
		}
	}
	finished := make(chan int32, 8)
	afterCheck = func(doc uri.URI, version int32) { finished <- version }
	t.Cleanup(func() { beforeCheck, afterCheck = nil, nil })
	c := startServer(t, "version: 1\npaths:\n  serve: [/srv]\n", Options{Context: "server"})

	c.open(t, file, 1, "root /etc;\n")
	if v := <-started; v != 1 {
		t.Fatalf("first check was of version %d", v)
	}
	c.change(t, file, 2, "root /etc/a;\n")
	c.change(t, file, 3, "root /etc/b;\n")
	c.change(t, file, 4, "root /srv/ok;\nroot /etc/c;\n")
	c.answers(t)
	close(release)

	got := c.next(t, file)
	if len(got) != 1 || got[0].Range.Start.Line != 1 {
		t.Fatalf("first published diagnostics = %v, want the finding on line 2 of version 4", got)
	}
	if v := <-started; v != 4 {
		t.Errorf("second check was of version %d, want the pending changes coalesced into version 4", v)
	}
	for v := range finished {
		if v == 4 {
			break
		}
	}
	c.answers(t)
	publishes := len(c.held[uri.File(file)]) + 1
	for len(c.diagnostics) > 0 {
		if params := <-c.diagnostics; params.URI == uri.File(file) {
			publishes++
		}
	}
	if publishes != 1 {
		t.Errorf("got %d publishes, want only the result of version 4", publishes)
	}
	select {
	case v := <-started:
		t.Errorf("an extra check of version %d ran", v)
	default:
	}
}

func TestFixingAnIncludedFileClearsItsFindings(t *testing.T) {
	dir := tempDir(t)
	included := writeFile(t, filepath.Join(dir, "conf.d", "inc.conf"), "root /etc;\n")
	file := writeFile(t, filepath.Join(dir, "main.conf"), "include conf.d/*.conf;\n")
	c := startServer(t, "version: 1\npaths:\n  include: ["+filepath.Join(dir, "conf.d")+"]\n  serve: [/srv]\n", Options{Context: "server"})

	c.open(t, included, 1, "root /etc;\n")
	if got := c.ownCheck(t, included, 1); len(got) != 1 {
		t.Fatalf("inc.conf v1 gave %v", codes(got))
	}
	c.open(t, file, 1, "include conf.d/*.conf;\n")
	c.ownCheck(t, file, 1)
	if params := c.nextParams(t, included); len(params.Diagnostics) != 1 {
		t.Fatalf("main.conf's check gave inc.conf %v", codes(params.Diagnostics))
	} else if v, ok := params.Version.Get(); ok {
		t.Errorf("main.conf's check published inc.conf with version %d, want none", v)
	}

	c.change(t, included, 2, "\n\nroot /srv/app;\n")
	deadline := time.After(10 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatal("inc.conf kept a finding from a check of its old text")
		default:
		}
		params := c.nextParams(t, included)
		for _, d := range params.Diagnostics {
			if d.Range.Start.Line == 0 {
				if v, ok := params.Version.Get(); ok && v == 2 {
					t.Fatalf("inc.conf v2 was published with a finding on line 1 from its old text")
				}
			}
		}
		if len(params.Diagnostics) == 0 {
			return
		}
	}
}

func TestUnopenedDocuments(t *testing.T) {
	dir := tempDir(t)
	included := writeFile(t, filepath.Join(dir, "conf.d", "inc.conf"), "root /srv/app;\n")
	file := writeFile(t, filepath.Join(dir, "main.conf"), "include conf.d/*.conf;\n")
	c := startServer(t, "version: 1\npaths:\n  include: ["+filepath.Join(dir, "conf.d")+"]\n  serve: [/srv]\n", Options{Context: "server"})

	c.change(t, included, 2, "root /etc;\n")
	text := "root /etc;\n"
	if err := c.conn.Notify(context.Background(), protocol.MethodTextDocumentDidSave, &protocol.DidSaveTextDocumentParams{
		TextDocument: protocol.TextDocumentIdentifier{URI: uri.File(included)},
		Text:         &text,
	}); err != nil {
		t.Fatal(err)
	}
	if got := c.next(t, included); len(got) != 0 {
		t.Fatalf("saving an unopened file gave %v, want the file on disk checked", codes(got))
	}

	c.open(t, file, 1, "include conf.d/*.conf;\n")
	if got := c.ownCheck(t, file, 1); len(got) != 0 {
		t.Fatalf("main.conf gave %v", codes(got))
	}
	c.answers(t)
	for len(c.diagnostics) > 0 {
		params := <-c.diagnostics
		c.held[params.URI] = append(c.held[params.URI], params)
	}
	for _, params := range c.held[uri.File(included)] {
		if len(params.Diagnostics) != 0 {
			t.Fatalf("main.conf's check read text sent for an unopened file: %v", codes(params.Diagnostics))
		}
	}
}

func TestClosePublishesAfterAnOlderPublish(t *testing.T) {
	dir := tempDir(t)
	file := writeFile(t, filepath.Join(dir, "app.conf"), "root /srv/app;\n")
	held := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	beforeNotify = func(target uri.URI, checked uri.URI) {
		if checked == uri.File(file) {
			once.Do(func() {
				close(held)
				<-release
			})
		}
	}
	t.Cleanup(func() { beforeNotify = nil })
	c := startServer(t, "version: 1\npaths:\n  serve: [/srv]\n", Options{Context: "server"})

	c.open(t, file, 1, "root /etc;\n")
	<-held
	c.closeFile(t, file)
	time.AfterFunc(300*time.Millisecond, func() { close(release) })

	last := c.next(t, file)
	for {
		select {
		case params := <-c.diagnostics:
			if params.URI == uri.File(file) {
				last = params.Diagnostics
			}
			continue
		case <-time.After(time.Second):
		}
		break
	}
	if len(last) != 0 {
		t.Fatalf("the last publish after close was %v, want it empty", codes(last))
	}
}

func TestErrorDiagnosticsAreEscaped(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "inc\u202e\\u{202E}.conf"), "listen 80\n")
	file := writeFile(t, filepath.Join(dir, "app.conf"), "listen 80;\n")
	c := startServer(t, "version: 1\npaths:\n  include: ["+dir+"]\n", Options{Context: "server"})
	c.open(t, file, 1, "include inc*.conf;\n")
	var message string
	for _, d := range c.next(t, file) {
		if d.Severity == protocol.DiagnosticSeverityError {
			message = fmt.Sprint(d.Message)
		}
	}
	for _, d := range c.next(t, filepath.Join(dir, "inc\u202e\\u{202E}.conf")) {
		if d.Severity == protocol.DiagnosticSeverityError {
			message = fmt.Sprint(d.Message)
		}
	}
	if !strings.Contains(message, `inc\u{202E}\\u{202E}.conf`) || strings.ContainsRune(message, 0x202e) {
		t.Errorf("the error diagnostic should escape the file name: %q", message)
	}
}

func TestLogMessagesAreEscaped(t *testing.T) {
	c := startServer(t, "version: 1\n", Options{})
	change := `{"textDocument":{"uri":"file:///tmp/a%E2%80%AE%0Afake//x.conf","version":2},"contentChanges":[{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":0}},"text":"x"}]}`
	if err := c.conn.Notify(context.Background(), protocol.MethodTextDocumentDidChange, jsonrpc2.RawMessage(change)); err != nil {
		t.Fatal(err)
	}
	escaped := false
	for !escaped {
		select {
		case message := <-c.logs:
			if strings.ContainsAny(message, "\u202e\n") {
				t.Fatalf("log message %q holds a raw control or bidi character", message)
			}
			escaped = strings.Contains(message, `a\u{202E}\x0afake`)
		case <-time.After(5 * time.Second):
			t.Fatal("the check error naming the decoded path was not logged")
		}
	}
}
