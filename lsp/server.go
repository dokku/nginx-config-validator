// Package lsp is a language server that checks nginx config files against a policy as they are edited
package lsp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"

	nginxconfig "github.com/dokku/nginx-config-parser"
	"github.com/dokku/nginx-config-validator/internal/textescape"
	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/validator"
	"go.lsp.dev/jsonrpc2"
	"go.lsp.dev/protocol"
	"go.lsp.dev/uri"
)

// Source is the source named on every diagnostic
const Source = "nginx-config-validator"

// MaxDiagnostics is the most diagnostics published for one file. A last diagnostic says how many more were left out.
const MaxDiagnostics = 1000

// ErrExitWithoutShutdown is returned by Serve when the client sent exit without a shutdown request first
var ErrExitWithoutShutdown = errors.New("the client sent exit without shutdown")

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

// document is an open document: its version, and its text unless changes could not be applied, in which case its
// checks read the file from disk
type document struct {
	version int32
	text    *string
}

// Server answers one client. Handlers only record each document's latest text; a worker checks documents one at a
// time, cancels a check when its document changes, and drops results for versions that are no longer current.
type Server struct {
	options Options
	overlay *Overlay
	conn    jsonrpc2.Conn

	pubMu sync.Mutex

	mu        sync.Mutex
	docs      map[uri.URI]*document
	transient map[uri.URI]bool
	reads     map[uri.URI]map[string]bool
	gen       map[string]uint64
	dirty     map[uri.URI]map[uri.URI]bool
	findings  map[uri.URI]map[uri.URI][]protocol.Diagnostic
	pending   []uri.URI
	queued    map[uri.URI]bool
	running   uri.URI
	cancel    context.CancelFunc
	wake      chan struct{}
	stopped   bool
	shutdown  bool
	exited    bool

	beforeCheck, afterCheck func(doc uri.URI, version int32)
	beforeNotify            func(target uri.URI, checked uri.URI)
}

// workerStopTimeout is how long Serve waits for a running check after the connection ends. A check can be stuck in a
// slow or hung filesystem read that cancelling does not stop, so Serve returns without it rather than keep the process
// from exiting.
var workerStopTimeout = time.Second

// Serve runs a server over a stream, usually stdin and stdout, until the client sends exit, the stream ends or ctx
// is done. overlay serves the open files and reads everything else, including includes, from its base filesystem. It
// returns ErrExitWithoutShutdown when the client sent exit without shutdown. A check still running then is cancelled,
// and Serve waits for it at most workerStopTimeout.
func Serve(ctx context.Context, stream io.ReadWriteCloser, overlay *Overlay, options Options) error {
	s := &Server{
		options:   options,
		overlay:   overlay,
		docs:      map[uri.URI]*document{},
		transient: map[uri.URI]bool{},
		reads:     map[uri.URI]map[string]bool{},
		gen:       map[string]uint64{},
		dirty:     map[uri.URI]map[uri.URI]bool{},
		findings:  map[uri.URI]map[uri.URI][]protocol.Diagnostic{},
		queued:    map[uri.URI]bool{},
		wake:      make(chan struct{}, 1),

		beforeCheck:  beforeCheck,
		afterCheck:   afterCheck,
		beforeNotify: beforeNotify,
	}
	s.conn = jsonrpc2.NewConn(jsonrpc2.NewStream(stream))
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		s.work(ctx)
	}()
	s.conn.Go(ctx, s.handle)
	select {
	case <-s.conn.Done():
	case <-ctx.Done():
		_ = s.conn.Close()
	}
	s.stop()
	select {
	case <-workerDone:
	case <-time.After(workerStopTimeout):
	}

	s.mu.Lock()
	exited, shutdown := s.exited, s.shutdown
	s.mu.Unlock()
	if exited && !shutdown {
		return ErrExitWithoutShutdown
	}
	if exited {
		return nil
	}
	return s.conn.Err()
}

// handle answers one request or notification. jsonrpc2 ends the connection when a notification's handler fails, so a
// failed notification is reported to the client with window/logMessage and dropped instead.
func (s *Server) handle(ctx context.Context, req *jsonrpc2.Request) (any, error) {
	result, err := s.dispatch(ctx, req)
	if err != nil && !req.IsCall() {
		s.logMessage(ctx, protocol.MessageTypeError, textescape.ErrorText(fmt.Errorf("%s: %w", req.Method(), err)))
		return nil, nil
	}
	return result, err
}

// logMessage sends a message to the client's log. A message that cannot be sent is dropped. The message must already
// be escaped (textescape.Message or textescape.ErrorText), since it can hold document uris and error text.
func (s *Server) logMessage(ctx context.Context, kind protocol.MessageType, message string) {
	_ = s.conn.Notify(ctx, protocol.MethodWindowLogMessage, &protocol.LogMessageParams{
		Type:    kind,
		Message: strings.ToValidUTF8(message, "\uFFFD"),
	})
}

// dispatch answers one request or notification by its method
func (s *Server) dispatch(ctx context.Context, req *jsonrpc2.Request) (any, error) {
	switch req.Method() {
	case protocol.MethodInitialize:
		return s.initialize(), nil
	case protocol.MethodInitialized:
		return nil, nil
	case protocol.MethodShutdown:
		s.mu.Lock()
		s.shutdown = true
		s.mu.Unlock()
		s.stop()
		return nil, nil
	case protocol.MethodExit:
		s.mu.Lock()
		s.exited = true
		s.mu.Unlock()
		s.stop()
		go func() { _ = s.conn.Close() }()
		return nil, nil
	case protocol.MethodTextDocumentDidOpen:
		var params protocol.DidOpenTextDocumentParams
		if err := jsonrpc2.DefaultCodec.Unmarshal(req.Params(), &params); err != nil {
			return nil, invalidParams(err)
		}
		text := params.TextDocument.Text
		return nil, s.update(params.TextDocument.URI, &params.TextDocument.Version, &text, false, updateOpen)
	case protocol.MethodTextDocumentDidChange:
		var params protocol.DidChangeTextDocumentParams
		if err := jsonrpc2.DefaultCodec.Unmarshal(req.Params(), &params); err != nil {
			return nil, invalidParams(err)
		}
		var text *string
		partial := false
		for _, change := range params.ContentChanges {
			switch c := change.(type) {
			case *protocol.TextDocumentContentChangeWholeDocument:
				whole := c.Text
				text = &whole
				partial = false
			case *protocol.TextDocumentContentChangePartial:
				partial = true
			}
		}
		if partial {
			s.logMessage(ctx, protocol.MessageTypeWarning, textescape.Message(fmt.Sprintf("%s: a change to part of the document cannot be applied, so it is checked as saved on disk", params.TextDocument.URI)))
		}
		return nil, s.update(params.TextDocument.URI, &params.TextDocument.Version, text, partial, updateChange)
	case protocol.MethodTextDocumentDidSave:
		var params protocol.DidSaveTextDocumentParams
		if err := jsonrpc2.DefaultCodec.Unmarshal(req.Params(), &params); err != nil {
			return nil, invalidParams(err)
		}
		return nil, s.update(params.TextDocument.URI, nil, params.Text, false, updateSave)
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

// updateKind says which notification an update comes from
type updateKind int

const (
	// updateOpen is didOpen, which starts serving a document
	updateOpen updateKind = iota

	// updateChange is didChange, which only applies to open documents
	updateChange

	// updateSave is didSave, which checks a document that is not open from disk, without opening it
	updateSave
)

// update records a document's version and text, when given, and queues a check of it. With fromDisk, the document's
// text is dropped and its checks read the file from disk. A change to a document that is not open is refused, and a
// save of one queues a check of the file on disk without opening it.
func (s *Server) update(doc uri.URI, version *int32, text *string, fromDisk bool, kind updateKind) error {
	if !doc.IsFile() {
		return nil
	}
	name, err := nginxconfig.FSPath(doc.FsPath())
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.docs[doc]
	if d == nil {
		switch kind {
		case updateChange:
			return fmt.Errorf("%s is not open", doc)
		case updateSave:
			s.transient[doc] = true
			s.invalidateLocked(name)
			s.enqueueLocked(doc)
			return nil
		}
		d = &document{}
		s.docs[doc] = d
	}
	if version != nil {
		d.version = *version
	}
	switch {
	case fromDisk:
		d.text = nil
		s.overlay.Delete(name)
	case text != nil:
		d.text = text
		s.overlay.Set(name, []byte(*text))
	}
	s.invalidateLocked(name)
	s.enqueueLocked(doc)
	return nil
}

// invalidateLocked applies the rule that a file's diagnostics only come from checks that read its current text: when
// a file changes, every document whose latest check read it loses its findings, which are published again after its
// next check, and is queued to be checked again. The caller holds s.mu.
func (s *Server) invalidateLocked(name string) {
	s.gen[name]++
	for doc, read := range s.reads {
		if !read[name] {
			continue
		}
		for target, byDoc := range s.findings {
			if _, ok := byDoc[doc]; ok {
				delete(byDoc, doc)
				s.markDirtyLocked(doc, target)
			}
		}
		if s.docs[doc] == nil {
			s.transient[doc] = true
		}
		s.enqueueLocked(doc)
	}
}

// markDirtyLocked records that a document's findings were removed from a target, so its next publish covers the
// target. The caller holds s.mu.
func (s *Server) markDirtyLocked(doc uri.URI, target uri.URI) {
	if s.dirty[doc] == nil {
		s.dirty[doc] = map[uri.URI]bool{}
	}
	s.dirty[doc][target] = true
}

// enqueueLocked queues a check of a document, cancelling its running check. The caller holds s.mu.
func (s *Server) enqueueLocked(doc uri.URI) {
	if s.stopped {
		return
	}
	if s.running == doc && s.cancel != nil {
		s.cancel()
	}
	if !s.queued[doc] {
		s.queued[doc] = true
		s.pending = append(s.pending, doc)
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// close stops serving a document's text, drops its queued check and republishes the files its checks published to
// without its findings
func (s *Server) close(ctx context.Context, doc uri.URI) error {
	if !doc.IsFile() {
		return nil
	}
	name, nameErr := nginxconfig.FSPath(doc.FsPath())
	s.mu.Lock()
	if _, open := s.docs[doc]; !open {
		s.mu.Unlock()
		return nil
	}
	delete(s.docs, doc)
	delete(s.reads, doc)
	delete(s.transient, doc)
	if nameErr == nil {
		s.overlay.Delete(name)
		s.invalidateLocked(name)
	}
	if s.running == doc && s.cancel != nil {
		s.cancel()
	}
	if s.queued[doc] {
		delete(s.queued, doc)
		for i, queued := range s.pending {
			if queued == doc {
				s.pending = append(s.pending[:i], s.pending[i+1:]...)
				break
			}
		}
	}
	targets := []uri.URI{}
	for target := range s.dirty[doc] {
		targets = append(targets, target)
	}
	delete(s.dirty, doc)
	for target, byDoc := range s.findings {
		if _, ok := byDoc[doc]; ok {
			delete(byDoc, doc)
			targets = append(targets, target)
		}
	}
	s.mu.Unlock()
	return s.republish(ctx, targets, newLineLengths(s.texts()), "", 0, false)
}

// stop stops the worker: it takes no more checks and cancels the running one
func (s *Server) stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopped = true
	s.pending = nil
	s.queued = map[uri.URI]bool{}
	if s.cancel != nil {
		s.cancel()
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// beforeCheck and afterCheck are called by the worker around each check, and beforeNotify before each publish while
// publishes are serialised, for tests. Serve copies them when it starts, so a worker that outlives its Serve only
// calls the hooks of its own test.
var (
	beforeCheck, afterCheck func(doc uri.URI, version int32)
	beforeNotify            func(target uri.URI, checked uri.URI)
)

// work checks queued documents one at a time until the server stops
func (s *Server) work(ctx context.Context) {
	for {
		s.mu.Lock()
		for len(s.pending) == 0 && !s.stopped {
			s.mu.Unlock()
			select {
			case <-s.wake:
			case <-ctx.Done():
				return
			}
			s.mu.Lock()
		}
		if s.stopped {
			s.mu.Unlock()
			return
		}
		doc := s.pending[0]
		s.pending = s.pending[1:]
		delete(s.queued, doc)
		d := s.docs[doc]
		transient := d == nil && s.transient[doc]
		delete(s.transient, doc)
		if d == nil && !transient {
			s.mu.Unlock()
			continue
		}
		var version int32
		if d != nil {
			version = d.version
		}
		gens := make(map[string]uint64, len(s.gen))
		for name, gen := range s.gen {
			gens[name] = gen
		}
		checkCtx, cancel := context.WithCancel(ctx)
		s.running, s.cancel = doc, cancel
		s.mu.Unlock()

		if s.beforeCheck != nil {
			s.beforeCheck(doc, version)
		}
		s.checkSafely(checkCtx, doc, version, transient, gens)
		if s.afterCheck != nil {
			s.afterCheck(doc, version)
		}

		cancel()
		s.mu.Lock()
		s.running, s.cancel = "", nil
		s.mu.Unlock()
	}
}

// checkSafely checks a document, logging a panic instead of ending the process
func (s *Server) checkSafely(ctx context.Context, doc uri.URI, version int32, transient bool, gens map[string]uint64) {
	defer func() {
		if r := recover(); r != nil {
			s.logMessage(context.Background(), protocol.MessageTypeError, textescape.Message(fmt.Sprintf("%s: the check failed: %v", doc, r)))
		}
	}()
	if err := s.check(ctx, doc, version, transient, gens); err != nil {
		s.logMessage(context.Background(), protocol.MessageTypeError, textescape.ErrorText(fmt.Errorf("%s: %w", doc, err)))
	}
}

// check checks a document and publishes its findings, each on the file it is in. The result is dropped when the check
// was cancelled, the document changed while it ran, or any file it read changed since it started, in which case the
// document is queued again.
func (s *Server) check(ctx context.Context, doc uri.URI, version int32, transient bool, gens map[string]uint64) error {
	file := doc.FsPath()
	confRoot := s.options.ConfRoot
	if confRoot == "" {
		confRoot = filepath.Dir(file)
	}
	contextName := s.options.Context
	if contextName == "" {
		contextName = "main"
	}
	fsys := &recordingFS{Overlay: s.overlay, read: map[string]bool{}}
	report, err := validator.Check(ctx, validator.Input{FS: fsys, Entry: file, Context: contextName, ConfRoot: confRoot}, s.options.Policy)
	if ctx.Err() != nil {
		return nil
	}
	if name, nameErr := nginxconfig.FSPath(file); nameErr == nil {
		fsys.read[name] = true
	}

	lengths := newLineLengths(s.texts())
	byFile := map[string][]protocol.Diagnostic{file: {}}
	if err != nil {
		target, line := errorLocation(err.Error(), file)
		byFile[target] = append(byFile[target], diagnostic(line, lengths.get(target, line), protocol.DiagnosticSeverityError, "", "", textescape.ErrorText(err)))
	} else {
		for _, f := range report.Findings {
			severity := protocol.DiagnosticSeverityWarning
			if f.Action == policy.ActionRefuse {
				severity = protocol.DiagnosticSeverityError
			}
			byFile[f.File] = append(byFile[f.File], diagnostic(f.Line, lengths.get(f.File, f.Line), severity, f.RuleID, f.DocsURL, f.Message))
		}
	}

	s.mu.Lock()
	d := s.docs[doc]
	if s.stopped || s.queued[doc] || (!transient && (d == nil || d.version != version)) || (transient && d != nil) {
		s.mu.Unlock()
		return nil
	}
	for name := range fsys.read {
		if s.gen[name] != gens[name] {
			if d == nil {
				s.transient[doc] = true
			}
			s.enqueueLocked(doc)
			s.mu.Unlock()
			return nil
		}
	}
	s.reads[doc] = fsys.read
	targets := []uri.URI{}
	current := map[uri.URI]bool{}
	for f, diagnostics := range byFile {
		target := uri.File(f)
		current[target] = true
		targets = append(targets, target)
		if s.findings[target] == nil {
			s.findings[target] = map[uri.URI][]protocol.Diagnostic{}
		}
		s.findings[target][doc] = diagnostics
	}
	for target, byDoc := range s.findings {
		if _, ok := byDoc[doc]; ok && !current[target] {
			delete(byDoc, doc)
			targets = append(targets, target)
		}
	}
	for target := range s.dirty[doc] {
		if !current[target] {
			targets = append(targets, target)
		}
	}
	delete(s.dirty, doc)
	s.mu.Unlock()
	return s.republish(ctx, targets, lengths, doc, version, !transient)
}

// texts returns a snapshot of the open documents' texts
func (s *Server) texts() map[uri.URI]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	texts := make(map[uri.URI]string, len(s.docs))
	for doc, d := range s.docs {
		if d.text != nil {
			texts[doc] = *d.text
		}
	}
	return texts
}

// republish publishes, for each target file, the findings every document's latest check put on it, at most
// MaxDiagnostics of them, plus the finding of each check that reached the validator's finding limit, which says how
// many findings that check left out. Publishes are serialised from reading the findings through sending them, so an older set
// cannot arrive after a newer one, and a republish that started finishes every target even when its check is then
// cancelled. Only the checked document's own diagnostics carry a version, the one its check read.
func (s *Server) republish(ctx context.Context, targets []uri.URI, lengths *lineLengths, checked uri.URI, version int32, hasVersion bool) error {
	s.pubMu.Lock()
	defer s.pubMu.Unlock()
	ctx = context.WithoutCancel(ctx)
	sort.Slice(targets, func(i, j int) bool { return targets[i] < targets[j] })
	var first error
	for _, target := range targets {
		s.mu.Lock()
		docs := make([]uri.URI, 0, len(s.findings[target]))
		for doc := range s.findings[target] {
			docs = append(docs, doc)
		}
		sort.Slice(docs, func(i, j int) bool { return docs[i] < docs[j] })
		lists := make([][]protocol.Diagnostic, 0, len(docs))
		for _, doc := range docs {
			lists = append(lists, s.findings[target][doc])
		}
		diagnostics, limits, left := collectDiagnostics(lists)
		if len(s.findings[target]) == 0 {
			delete(s.findings, target)
		}
		s.mu.Unlock()

		params := &protocol.PublishDiagnosticsParams{URI: target}
		if hasVersion && target == checked {
			params.Version = protocol.NewOptional(version)
		}
		if left > 0 {
			diagnostics = append(diagnostics, diagnostic(1, lengths.get(target.FsPath(), 1), protocol.DiagnosticSeverityWarning, "", "", fmt.Sprintf("%d more findings in this file are not shown", left)))
		}
		diagnostics = append(diagnostics, limits...)
		params.Diagnostics = diagnostics
		if s.beforeNotify != nil {
			s.beforeNotify(target, checked)
		}
		if err := s.conn.Notify(ctx, protocol.MethodTextDocumentPublishDiagnostics, params); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// recordingFS is the overlay for one check, recording the io/fs paths the check opens
type recordingFS struct {
	*Overlay
	read map[string]bool
}

// Open opens a file and records its path
func (f *recordingFS) Open(name string) (fs.File, error) {
	f.read[name] = true
	return f.Overlay.Open(name)
}

// OpenRegular opens a regular file and records its path
func (f *recordingFS) OpenRegular(name string) (fs.File, error) {
	f.read[name] = true
	return f.Overlay.OpenRegular(name)
}

// Stat describes a file and records its path
func (f *recordingFS) Stat(name string) (fs.FileInfo, error) {
	f.read[name] = true
	return f.Overlay.Stat(name)
}

// collectDiagnostics merges the diagnostics several checks put on one file, dropping repeats. It keeps at most
// MaxDiagnostics of them and says how many more it left out, and returns the findings of checks that reached the
// validator's finding limit apart, so they are always published.
func collectDiagnostics(lists [][]protocol.Diagnostic) (kept []protocol.Diagnostic, limits []protocol.Diagnostic, left int) {
	kept = []protocol.Diagnostic{}
	seen := map[string]bool{}
	for _, list := range lists {
		for _, d := range list {
			key := fmt.Sprintf("%d\x00%v\x00%v", d.Range.Start.Line, d.Code, d.Message)
			if seen[key] {
				continue
			}
			seen[key] = true
			if isFindingLimit(d) {
				limits = append(limits, d)
				continue
			}
			if len(kept) >= MaxDiagnostics {
				left++
				continue
			}
			kept = append(kept, d)
		}
	}
	return kept, limits, left
}

// isFindingLimit returns whether a diagnostic is the validator's finding for a check that reached its finding limit
func isFindingLimit(d protocol.Diagnostic) bool {
	code, ok := d.Code.(protocol.String)
	return ok && string(code) == validator.FindingLimitID
}

// diagnostic builds a diagnostic that covers a 1-based line of a file, or the first line when line is 0, up to the
// line's length in UTF-16 code units. Strings are made valid UTF-8, since the client connection refuses anything else.
func diagnostic(line int, length uint32, severity protocol.DiagnosticSeverity, ruleID string, docsURL string, message string) protocol.Diagnostic {
	if line < 1 {
		line = 1
	}
	d := protocol.Diagnostic{
		Range: protocol.Range{
			Start: protocol.Position{Line: uint32(line - 1)},
			End:   protocol.Position{Line: uint32(line - 1), Character: length},
		},
		Severity: severity,
		Source:   protocol.NewOptional(Source),
		Message:  protocol.String(strings.ToValidUTF8(message, "\uFFFD")),
	}
	if ruleID != "" {
		d.Code = protocol.String(strings.ToValidUTF8(ruleID, "\uFFFD"))
	}
	if docsURL != "" {
		if href, err := uri.Parse(docsURL); err == nil {
			d.CodeDescription = protocol.CodeDescription{Href: href}
		}
	}
	return d
}

// lineLengths are the line lengths of open documents, each computed once
type lineLengths struct {
	texts map[uri.URI]string
	files map[string][]uint32
}

// newLineLengths returns line lengths for a snapshot of the open documents' texts
func newLineLengths(texts map[uri.URI]string) *lineLengths {
	return &lineLengths{texts: texts, files: map[string][]uint32{}}
}

// lineSplits counts how many times a document's text is split into lines, for tests
var lineSplits atomic.Int64

// get returns the length in UTF-16 code units of a 1-based line of an open document, or 0 when the file is not open,
// in which case the client shows the diagnostic at the start of the line
func (l *lineLengths) get(file string, line int) uint32 {
	lengths, ok := l.files[file]
	if !ok {
		if text, open := l.texts[uri.File(file)]; open {
			lineSplits.Add(1)
			for _, part := range strings.Split(text, "\n") {
				lengths = append(lengths, uint32(len(utf16.Encode([]rune(strings.TrimSuffix(part, "\r"))))))
			}
		}
		l.files[file] = lengths
	}
	if line < 1 || line > len(lengths) {
		return 0
	}
	return lengths[line-1]
}

// errorLocationPatterns match the file and line an error names: at its start as "FILE:LINE: ", at its end as
// "at FILE:LINE", or at its end as "at FILE" for the file's first line
var errorLocationPatterns = []*regexp.Regexp{
	regexp.MustCompile(`^(/.*?):(\d+): `),
	regexp.MustCompile(` at (/.*):(\d+)$`),
	regexp.MustCompile(` at (/.*)()$`),
}

// errorLocation returns the file and 1-based line an error names, or the entry file's first line
func errorLocation(message string, entry string) (string, int) {
	for _, pattern := range errorLocationPatterns {
		m := pattern.FindStringSubmatch(message)
		if m == nil {
			continue
		}
		if m[2] == "" {
			return m[1], 1
		}
		line, err := strconv.Atoi(m[2])
		if err != nil {
			return entry, 1
		}
		return m[1], line
	}
	return entry, 1
}
