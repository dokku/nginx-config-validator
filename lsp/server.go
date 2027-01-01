// Package lsp is a language server that checks nginx config files against a policy as they are edited
package lsp

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode/utf16"

	nginxconfig "github.com/dokku/nginx-config-parser"
	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/validator"
	"go.lsp.dev/jsonrpc2"
	"go.lsp.dev/protocol"
	"go.lsp.dev/uri"
)

// Source is the source named on every diagnostic
const Source = "nginx-config-validator"

// Options configure how the server checks each open file
type Options struct {
	// Policy is the policy files are checked against
	Policy *policy.Policy

	// Context is the block each file's top level sits in, as in check --context
	Context string

	// ConfRoot is the directory relative paths resolve against. Empty means each file's directory.
	ConfRoot string

	// Version is the version reported to the client
	Version string
}

// Server answers one client
type Server struct {
	options   Options
	overlay   *Overlay
	conn      jsonrpc2.Conn
	mu        sync.Mutex
	texts     map[uri.URI]string
	published map[uri.URI][]uri.URI
}

// Serve runs a server over a stream, usually stdin and stdout, until the client sends exit or closes the stream. The
// overlay serves the open files and reads everything else, including includes, from its base filesystem.
func Serve(ctx context.Context, stream io.ReadWriteCloser, overlay *Overlay, options Options) error {
	s := &Server{options: options, overlay: overlay, texts: map[uri.URI]string{}, published: map[uri.URI][]uri.URI{}}
	s.conn = jsonrpc2.NewConn(jsonrpc2.NewStream(stream))
	s.conn.Go(ctx, s.handle)
	select {
	case <-s.conn.Done():
	case <-ctx.Done():
		_ = s.conn.Close()
	}
	return s.conn.Err()
}

// handle answers one request or notification
func (s *Server) handle(ctx context.Context, req *jsonrpc2.Request) (any, error) {
	switch req.Method() {
	case protocol.MethodInitialize:
		return s.initialize(), nil
	case protocol.MethodInitialized:
		return nil, nil
	case protocol.MethodShutdown:
		return nil, nil
	case protocol.MethodExit:
		go func() { _ = s.conn.Close() }()
		return nil, nil
	case protocol.MethodTextDocumentDidOpen:
		var params protocol.DidOpenTextDocumentParams
		if err := jsonrpc2.DefaultCodec.Unmarshal(req.Params(), &params); err != nil {
			return nil, invalidParams(err)
		}
		return nil, s.update(ctx, params.TextDocument.URI, &params.TextDocument.Text)
	case protocol.MethodTextDocumentDidChange:
		var params protocol.DidChangeTextDocumentParams
		if err := jsonrpc2.DefaultCodec.Unmarshal(req.Params(), &params); err != nil {
			return nil, invalidParams(err)
		}
		var text *string
		for _, change := range params.ContentChanges {
			if whole, ok := change.(*protocol.TextDocumentContentChangeWholeDocument); ok {
				text = &whole.Text
			}
		}
		if text == nil {
			return nil, nil
		}
		return nil, s.update(ctx, params.TextDocument.URI, text)
	case protocol.MethodTextDocumentDidSave:
		var params protocol.DidSaveTextDocumentParams
		if err := jsonrpc2.DefaultCodec.Unmarshal(req.Params(), &params); err != nil {
			return nil, invalidParams(err)
		}
		return nil, s.update(ctx, params.TextDocument.URI, params.Text)
	case protocol.MethodTextDocumentDidClose:
		var params protocol.DidCloseTextDocumentParams
		if err := jsonrpc2.DefaultCodec.Unmarshal(req.Params(), &params); err != nil {
			return nil, invalidParams(err)
		}
		return nil, s.close(ctx, params.TextDocument.URI)
	}
	if req.IsCall() {
		return nil, jsonrpc2.NewError(jsonrpc2.MethodNotFound, fmt.Sprintf("method not found: %s", req.Method()))
	}
	return nil, nil
}

// invalidParams returns the error for params that do not decode
func invalidParams(err error) error {
	return jsonrpc2.NewError(jsonrpc2.InvalidParams, err.Error())
}

// initialize returns the server's capabilities: whole-document sync, with open, close and save notifications
func (s *Server) initialize() *protocol.InitializeResult {
	openClose := true
	change := protocol.TextDocumentSyncKindFull
	info := protocol.ServerInfo{Name: Source}
	if s.options.Version != "" {
		info.Version = protocol.NewOptional(s.options.Version)
	}
	return &protocol.InitializeResult{
		Capabilities: protocol.ServerCapabilities{
			TextDocumentSync: &protocol.TextDocumentSyncOptions{
				OpenClose: &openClose,
				Change:    &change,
				Save:      protocol.Boolean(true),
			},
		},
		ServerInfo: info,
	}
}

// update stores a document's text, when given, and checks it
func (s *Server) update(ctx context.Context, doc uri.URI, text *string) error {
	if !doc.IsFile() {
		return nil
	}
	file := doc.FsPath()
	name, err := nginxconfig.FSPath(file)
	if err != nil {
		return s.publishError(ctx, doc, file, err)
	}
	s.mu.Lock()
	if text != nil {
		s.texts[doc] = *text
		s.overlay.Set(name, []byte(*text))
	}
	s.mu.Unlock()
	return s.check(ctx, doc, file)
}

// close stops serving a document's text and clears the diagnostics its check published
func (s *Server) close(ctx context.Context, doc uri.URI) error {
	if !doc.IsFile() {
		return nil
	}
	if name, err := nginxconfig.FSPath(doc.FsPath()); err == nil {
		s.overlay.Delete(name)
	}
	s.mu.Lock()
	delete(s.texts, doc)
	previous := s.published[doc]
	delete(s.published, doc)
	s.mu.Unlock()
	for _, target := range previous {
		if err := s.notify(ctx, target, []protocol.Diagnostic{}); err != nil {
			return err
		}
	}
	return nil
}

// check checks a document and publishes its findings, each on the file it is in
func (s *Server) check(ctx context.Context, doc uri.URI, file string) error {
	confRoot := s.options.ConfRoot
	if confRoot == "" {
		confRoot = filepath.Dir(file)
	}
	contextName := s.options.Context
	if contextName == "" {
		contextName = "main"
	}
	report, err := validator.Check(ctx, validator.Input{FS: s.overlay, Entry: file, Context: contextName, ConfRoot: confRoot}, s.options.Policy)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return s.publishError(ctx, doc, file, err)
	}

	byFile := map[string][]protocol.Diagnostic{file: {}}
	order := []string{file}
	for _, f := range report.Findings {
		if _, ok := byFile[f.File]; !ok {
			order = append(order, f.File)
		}
		severity := protocol.DiagnosticSeverityWarning
		if f.Action == policy.ActionRefuse {
			severity = protocol.DiagnosticSeverityError
		}
		byFile[f.File] = append(byFile[f.File], s.diagnostic(f.Line, f.File, severity, f.RuleID, f.DocsURL, f.Message))
	}
	return s.publishAll(ctx, doc, byFile, order)
}

// publishError publishes an error that stopped a check, on the file and line it names, or on the document's first line
func (s *Server) publishError(ctx context.Context, doc uri.URI, file string, err error) error {
	target, line := errorLocation(err.Error(), file)
	byFile := map[string][]protocol.Diagnostic{file: {}}
	byFile[target] = []protocol.Diagnostic{s.diagnostic(line, target, protocol.DiagnosticSeverityError, "", "", err.Error())}
	order := []string{file}
	if target != file {
		order = append(order, target)
	}
	return s.publishAll(ctx, doc, byFile, order)
}

// publishAll publishes a document's check: diagnostics for each file in order, and empty diagnostics for the files
// the document's previous check published to and this one does not
func (s *Server) publishAll(ctx context.Context, doc uri.URI, byFile map[string][]protocol.Diagnostic, order []string) error {
	targets := make([]uri.URI, 0, len(order))
	current := map[uri.URI]bool{}
	for _, file := range order {
		target := uri.File(file)
		targets = append(targets, target)
		current[target] = true
	}
	s.mu.Lock()
	previous := s.published[doc]
	s.published[doc] = targets
	s.mu.Unlock()

	for i, file := range order {
		if err := s.notify(ctx, targets[i], byFile[file]); err != nil {
			return err
		}
	}
	for _, target := range previous {
		if !current[target] {
			if err := s.notify(ctx, target, []protocol.Diagnostic{}); err != nil {
				return err
			}
		}
	}
	return nil
}

// notify sends one publishDiagnostics notification
func (s *Server) notify(ctx context.Context, target uri.URI, diagnostics []protocol.Diagnostic) error {
	if diagnostics == nil {
		diagnostics = []protocol.Diagnostic{}
	}
	return s.conn.Notify(ctx, protocol.MethodTextDocumentPublishDiagnostics, &protocol.PublishDiagnosticsParams{URI: target, Diagnostics: diagnostics})
}

// diagnostic builds a diagnostic that covers a whole 1-based line of a file, or the first line when line is 0
func (s *Server) diagnostic(line int, file string, severity protocol.DiagnosticSeverity, ruleID string, docsURL string, message string) protocol.Diagnostic {
	if line < 1 {
		line = 1
	}
	d := protocol.Diagnostic{
		Range: protocol.Range{
			Start: protocol.Position{Line: uint32(line - 1)},
			End:   protocol.Position{Line: uint32(line - 1), Character: s.lineLength(file, line)},
		},
		Severity: severity,
		Source:   protocol.NewOptional(Source),
		Message:  protocol.String(message),
	}
	if ruleID != "" {
		d.Code = protocol.String(ruleID)
	}
	if docsURL != "" {
		if href, err := uri.Parse(docsURL); err == nil {
			d.CodeDescription = protocol.CodeDescription{Href: href}
		}
	}
	return d
}

// lineLength returns the length in UTF-16 code units of a 1-based line of an open document, or 0 when the file is
// not open, in which case the client shows the diagnostic at the start of the line
func (s *Server) lineLength(file string, line int) uint32 {
	if file == "" {
		return 0
	}
	s.mu.Lock()
	text, ok := s.texts[uri.File(file)]
	s.mu.Unlock()
	if !ok {
		return 0
	}
	lines := strings.Split(text, "\n")
	if line > len(lines) {
		return 0
	}
	return uint32(len(utf16.Encode([]rune(strings.TrimSuffix(lines[line-1], "\r")))))
}

// errorLocationPattern matches the file and line an error message starts with
var errorLocationPattern = regexp.MustCompile(`^(/[^:\n]*):(\d+): `)

// errorLocation returns the file and 1-based line an error names at its start, or the entry file's first line
func errorLocation(message string, entry string) (string, int) {
	m := errorLocationPattern.FindStringSubmatch(message)
	if m == nil {
		return entry, 1
	}
	line, err := strconv.Atoi(m[2])
	if err != nil {
		return entry, 1
	}
	return m[1], line
}
