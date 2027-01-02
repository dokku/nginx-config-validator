package rules_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	nginxconfig "github.com/dokku/nginx-config-parser"
	"github.com/dokku/nginx-config-validator/analysis"
	"github.com/dokku/nginx-config-validator/paths"
	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/presets"
	"github.com/dokku/nginx-config-validator/rules"
	"github.com/dokku/nginx-config-validator/validator"
)

func TestHeaderInjectionParsesEachRegexOnce(t *testing.T) {
	parses, restore := rules.CountRegexParses()
	defer restore()
	for _, n := range []int{100, 400} {
		*parses = 0
		var b strings.Builder
		b.WriteString("server {\n")
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "  rewrite ^/r%d/([^/]*)$ /x/$1;\n", i)
		}
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "  add_header X-%d $host;\n  add_header Y-%d $1;\n", i, i)
		}
		b.WriteString("}\n")
		report, _ := checkConfig(t, isolated("header-injection"), "http", b.String(), nil)
		if *parses > n {
			t.Errorf("%d rewrites were parsed %d times", n, *parses)
		}
		headers := 0
		for _, f := range report.Findings {
			if strings.HasPrefix(f.Message, "add_header ") {
				headers++
			}
		}
		if headers != n {
			t.Errorf("each add_header of $1 should be reported, got %d of %d", headers, n)
		}
	}
}

func TestHeaderInjectionNamedCaptures(t *testing.T) {
	runRule(t, "header-injection", []ruleCase{
		{name: "named capture", config: "location ~ ^/(?<rest>[^/]*)$ {\n  add_header X $rest;\n}\n", want: []want{{warn, 2}}},
		{name: "named capture without line feed", config: "location ~ ^/(?<rest>[a-z]+)$ {\n  add_header X $rest;\n}\n"},
		{name: "unparsed regex leaves other variables", config: "location ~ ^/(?=x)(.*)$ {\n  add_header X $host;\n  add_header Y $1;\n}\n", want: []want{{warn, 3}}},
	})
}

func TestAddHeaderRedefinitionMessagesStayShort(t *testing.T) {
	sizes := []int{}
	for _, n := range []int{100, 400} {
		var b strings.Builder
		b.WriteString("server {\n")
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "  add_header X-%d 1;\n", i)
		}
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "  location /l%d {\n    add_header Y 1;\n  }\n", i)
		}
		b.WriteString("}\n")
		report, _ := checkConfig(t, isolated("add-header-redefinition"), "http", b.String(), nil)
		total := 0
		for _, f := range report.Findings {
			total += len(f.Message)
		}
		if len(report.Findings) != n {
			t.Fatalf("each location should be reported, got %d of %d", len(report.Findings), n)
		}
		if want := fmt.Sprintf("drops X-0, X-1, X-2, X-3, X-4 and %d more,", n-5); !strings.Contains(report.Findings[0].Message, want) {
			t.Errorf("message %q should contain %q", report.Findings[0].Message, want)
		}
		sizes = append(sizes, total)
	}
	if sizes[1] > sizes[0]*6 {
		t.Errorf("messages grew from %d to %d bytes for four times the config", sizes[0], sizes[1])
	}
}

func TestWholeConfigRulesStopWhenCancelled(t *testing.T) {
	for _, id := range []string{"add-header-redefinition", "missing-internal", "h2c-smuggling"} {
		rule, _ := rules.Find(id)
		config := &rules.Config{}
		c := rules.NewContext(config, isolated(id), paths.Checker{})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		c.SetContext(ctx)
		c.Use(rule, policy.ActionWarn)
		rule.Finish(c)
		if c.Err() != context.Canceled {
			t.Errorf("%s: Finish should stop with the context's error, got %v", id, c.Err())
		}
	}
}

func TestMissingInternalIndexesEachServerOnce(t *testing.T) {
	visits, restore := rules.CountVisits("missing-internal.index")
	defer restore()
	counts := []int{}
	for _, n := range []int{100, 400} {
		*visits = 0
		var b strings.Builder
		b.WriteString("server {\n")
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "  error_page 40%d /e%d.html;\n  location = /e%d.html {\n    internal;\n  }\n", i%10, i, i)
		}
		b.WriteString("}\n")
		report, _ := checkConfig(t, isolated("missing-internal"), "http", b.String(), nil)
		if len(report.Findings) != 0 {
			t.Fatalf("internal locations should not be reported: %+v", report.Findings[0])
		}
		counts = append(counts, *visits)
	}
	if counts[1] > counts[0]*6 {
		t.Errorf("indexing visited %d statements, then %d for four times the config", counts[0], counts[1])
	}
}

func TestMissingInternalLooksAtEachPathOnce(t *testing.T) {
	visits, restore := rules.CountVisits("missing-internal.location")
	defer restore()
	internal, restoreInternal := rules.CountVisits("internal")
	defer restoreInternal()
	n := 200
	var b strings.Builder
	b.WriteString("server {\n")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "  error_page 40%d /e.html;\n  location = /e.html {\n    internal;\n  }\n", i%10)
	}
	b.WriteString("}\n")
	checkConfig(t, isolated("missing-internal"), "http", b.String(), nil)
	if *visits > n || *internal > n {
		t.Errorf("%d error_pages of one path looked at %d locations and %d internal checks", n, *visits, *internal)
	}
}

func TestProxyPassRulesCheckEachLocationOnce(t *testing.T) {
	for _, id := range []string{"proxy-pass-variable-host", "proxy-pass-variable-scheme"} {
		internal, restore := rules.CountVisits("internal")
		n := 500
		var b strings.Builder
		b.WriteString("server {\n  location / {\n")
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "    add_header X-%d 1;\n", i)
		}
		for i := 0; i < 5; i++ {
			b.WriteString("    proxy_pass $scheme://$host;\n")
		}
		b.WriteString("  }\n}\n")
		report, _ := checkConfig(t, isolated(id), "http", b.String(), nil)
		restore()
		if *internal != 1 {
			t.Errorf("%s: one location was checked for internal %d times", id, *internal)
		}
		if len(report.Findings) != 5 {
			t.Errorf("%s: each proxy_pass should be reported, got %d", id, len(report.Findings))
		}
	}
}

func TestRegexRedosBoundsEachRegex(t *testing.T) {
	nodes, restore := rules.CountVisits("regex-redos.node")
	defer restore()
	regexes, depth := 20, 250
	pattern := "c"
	for k := 0; k < depth; k++ {
		pattern = fmt.Sprintf("(?:%s%c)*", pattern, rune(0x4e00+k))
	}
	var b strings.Builder
	b.WriteString("server {\n")
	for i := 0; i < regexes; i++ {
		fmt.Fprintf(&b, "  location ~ ^/%d%s$ { }\n", i, pattern)
	}
	b.WriteString("}\n")
	report, _ := checkConfig(t, isolated("regex-redos"), "http", b.String(), nil)
	if limit := regexes * (rules.RedosBudget + 4*depth); *nodes > limit {
		t.Errorf("%d regexes %d levels deep looked at %d nodes, over %d", regexes, depth, *nodes, limit)
	}
	if len(report.Findings) != regexes {
		t.Errorf("a regex past the budget should be reported, got %d of %d", len(report.Findings), regexes)
	}
	runRule(t, "regex-redos", []ruleCase{
		{name: "delimited within the budget", config: "location ~ ^(?:(?:(?:[a-z]+/)*[0-9]+-)*x;)*$ { }\n"},
	})
}

func TestHeaderInjectionLooksAtEachRegexNodeOnce(t *testing.T) {
	nodes, restore := rules.CountVisits("header-injection.node")
	defer restore()
	depth := 200
	pattern := strings.Repeat("(", depth) + "[^/]" + strings.Repeat(")", depth)
	report, _ := checkConfig(t, isolated("header-injection"), "http", fmt.Sprintf("location ~ ^/%s$ {\n  add_header X $%d;\n}\n", pattern, depth), nil)
	if *nodes > 4*depth {
		t.Errorf("a regex %d captures deep looked at %d nodes", depth, *nodes)
	}
	if len(report.Findings) != 1 {
		t.Errorf("the innermost capture can hold a line feed and should be reported, got %d", len(report.Findings))
	}
}

func TestChecksRunConcurrently(t *testing.T) {
	dir := t.TempDir()
	var b strings.Builder
	b.WriteString("server {\n  error_page 404 /e.html;\n  location = /e.html { }\n  location / {\n    proxy_pass http://$host;\n  }\n}\n")
	entry := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(entry, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	p := presets.Standard()
	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = validator.Check(context.Background(), validator.Input{FS: os.DirFS("/"), Entry: entry, Context: "http", ConfRoot: dir}, p)
		}(i)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestValueBlocklistLowercasesEachTokenOnce(t *testing.T) {
	calls, restore := rules.CountLowerCalls()
	defer restore()
	words := []any{}
	for i := 0; i < 200; i++ {
		words = append(words, fmt.Sprintf("Word%d", i))
	}
	var b strings.Builder
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&b, "add_header X-%d value%d;\n", i, i)
	}
	p := isolated("value-blocklist")
	p.Rules["value-blocklist"] = policy.RuleConfig{Action: policy.ActionRefuse, Options: map[string]any{"words": words}}
	checkConfig(t, p, "http", b.String(), nil)
	if limit := 2*400 + 200 + 10; *calls > limit {
		t.Errorf("lowercased %d strings for 400 parameters and 200 words, want at most %d", *calls, limit)
	}
}

func TestSupersededFindingKeptWhenStricter(t *testing.T) {
	p := isolated("alias-traversal")
	p.Rules["alias-traversal"] = policy.RuleConfig{Action: policy.ActionRefuse}
	p.Rules["alias-prefix-slash-mismatch"] = policy.RuleConfig{Action: policy.ActionWarn}
	report, _ := checkConfig(t, p, "http", "server {\n  location /a {\n    alias /var/www/x/;\n  }\n}\n", nil)
	if report.Allowed {
		t.Fatalf("a refusing alias-traversal finding must not be dropped for a warning: %+v", report.Findings)
	}
	ids := []string{}
	for _, f := range report.Findings {
		ids = append(ids, f.RuleID)
	}
	if strings.Join(ids, ",") != "alias-prefix-slash-mismatch,alias-traversal" && strings.Join(ids, ",") != "alias-traversal,alias-prefix-slash-mismatch" {
		t.Errorf("both findings should be kept, got %v", ids)
	}
}

// TestCaptureAnalysisCostStaysLinear checks that the capture analysis costs time linear in the config: rewrites scales
// the number of regexes, and nested and wide scale the size of each regex, its nesting and its number of groups, so a
// cost quadratic in either shows as more than 4 times the time at 4 times the size
func TestCaptureAnalysisCostStaysLinear(t *testing.T) {
	rewrites := func(n int) string {
		var b strings.Builder
		b.WriteString("server {\n")
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "  rewrite ^/r%d/([a-z]+)/([^/]*)$ /x/$1/$2;\n", i)
		}
		b.WriteString("  location /a {\n    root /srv/$1;\n  }\n}\n")
		return b.String()
	}
	nested := func(n int) string {
		var b strings.Builder
		b.WriteString("server {\n  location /a {\n")
		for i := 0; i < 100; i++ {
			fmt.Fprintf(&b, "    if ($uri ~ ^/%s[^/]x%s$) { return 404; }\n", strings.Repeat("(", n), strings.Repeat(")", n))
		}
		b.WriteString("    root /srv/$1;\n  }\n}\n")
		return b.String()
	}
	wide := func(n int) string {
		var b strings.Builder
		b.WriteString("server {\n")
		for i := 0; i < 100; i++ {
			fmt.Fprintf(&b, "  rewrite ^/%d/%s$ /x/$1/$9;\n", i, strings.Repeat("([^/]*)/", n))
		}
		b.WriteString("  location /a {\n    root /srv/$1;\n  }\n}\n")
		return b.String()
	}
	sizes := map[string]int{"rewrites": 1250, "nested": 75, "wide": 127}
	configs := map[string]func(int) string{"rewrites": rewrites, "nested": nested, "wide": wide}
	for _, id := range []string{"unsafe-path-variable", "dot-segment-in-path", "unsafe-regex-capture"} {
		for name, config := range configs {
			timed := func(n int) time.Duration {
				text := config(n)
				best := time.Duration(0)
				for i := 0; i < 2; i++ {
					start := time.Now()
					checkConfig(t, isolated(id), "http", text, nil)
					if elapsed := time.Since(start); best == 0 || elapsed < best {
						best = elapsed
					}
				}
				return best
			}
			small, large := timed(sizes[name]), timed(4*sizes[name])
			if large > 8*small+100*time.Millisecond {
				t.Errorf("%s: %s took %v at 4 times the size, against %v, which grows faster than linearly", id, name, large, small)
			}
		}
	}
}

func TestCaptureAnalysisStopsWhenCancelled(t *testing.T) {
	config := &rules.Config{Loaded: true}
	for i := 0; i < 10; i++ {
		config.Nodes = append(config.Nodes, &rules.Node{Statement: &nginxconfig.Statement{Tokens: []nginxconfig.Token{{Value: "rewrite"}, {Value: "^/([a-z]+)$"}, {Value: "/x/$1"}}}})
	}
	p := isolated("unsafe-regex-capture")
	p.Allow.FragmentCaptures = true
	c := rules.NewContext(config, p, paths.Checker{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.SetContext(ctx)
	v := c.Analysis().Variable("1")
	if v.Class != analysis.ClassUnsafe || !strings.Contains(v.Reason, "stopped") {
		t.Errorf("a stopped analysis should leave $1 unsafe, got %+v", v)
	}
	if c.Err() != context.Canceled {
		t.Errorf("the analysis should stop with the context's error, got %v", c.Err())
	}
}

func TestPolicyVersionsWorkedOutOncePerCheck(t *testing.T) {
	visits, restore := rules.CountVisits("policy-versions")
	defer restore()
	descriptions, restoreDescriptions := rules.CountVisits("version-range")
	defer restoreDescriptions()
	var b strings.Builder
	b.WriteString("server {\n")
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&b, "  unknown_%d 1;\n  add_header X-%d 1;\n", i, i)
	}
	b.WriteString("}\n")
	report, _ := checkConfig(t, isolated("unknown-directive"), "http", b.String(), nil)
	if len(report.Findings) != 200 {
		t.Fatalf("each unknown directive should be reported, got %d", len(report.Findings))
	}
	if *visits != 1 {
		t.Errorf("the policy's nginx versions were worked out %d times in one check, want once", *visits)
	}
	if *descriptions != 1 {
		t.Errorf("the policy's nginx versions were described %d times in one check, want once", *descriptions)
	}
}

// TestNodeArgsAreReadOnce checks that a node shares one slice of its arguments with every caller, and that appending
// to it makes a new slice rather than writing past its end
func TestNodeArgsAreReadOnce(t *testing.T) {
	statement := &nginxconfig.Statement{Tokens: []nginxconfig.Token{{Value: "server_name"}, {Value: "a"}, {Value: "b"}}}
	n := rules.NewNode(statement, nil, false, false)
	if allocs := testing.AllocsPerRun(100, func() { n.Args() }); allocs != 0 {
		t.Errorf("Args made %.0f allocations, want 0", allocs)
	}
	args := n.Args()
	if len(args) != 2 || args[0] != "a" || args[1] != "b" || cap(args) != len(args) {
		t.Fatalf("Args = %q with capacity %d", args, cap(args))
	}
	_ = append(args, "c")
	if got := n.Args(); len(got) != 2 || got[1] != "b" {
		t.Errorf("appending to Args changed the node's arguments: %q", got)
	}
}

// TestNodeStaysInItsSizeClass checks that a node fits the 96 byte allocation size class, so caching its arguments does
// not raise the memory every statement of a check takes
func TestNodeStaysInItsSizeClass(t *testing.T) {
	if size := unsafe.Sizeof(rules.Node{}); size > 96 {
		t.Errorf("a node takes %d bytes, more than the 96 byte size class", size)
	}
	n := rules.NewNode(&nginxconfig.Statement{Tokens: []nginxconfig.Token{{Value: "a"}}}, nil, false, false)
	if args := n.Args(); args == nil || len(args) != 0 {
		t.Errorf("a statement without arguments has Args %#v, want an empty slice", args)
	}
}

func TestBlockContextWorkedOutOncePerBlock(t *testing.T) {
	visits, restore := rules.CountVisits("block-context")
	defer restore()
	const depth = 3000
	var b strings.Builder
	b.WriteString("server {\n")
	for i := 0; i < depth; i++ {
		b.WriteString("location /a {\nadd_header X 1;\n")
	}
	b.WriteString(strings.Repeat("}\n", depth))
	b.WriteString("}\n")
	p := isolated("fragment-context")
	p.Rules["unknown-directive"] = policy.RuleConfig{Action: policy.ActionWarn}
	p.Rules["module-unavailable"] = policy.RuleConfig{Action: policy.ActionWarn}
	p.Nginx.Distro = "ubuntu-24.04"
	limits := validator.DefaultLimits
	limits.MaxBlockDepth = depth + 10
	start := time.Now()
	report := checkConfigWith(t, p, "http", b.String(), limits)
	if len(report.Findings) != 0 {
		t.Fatalf("got findings: %+v", report.Findings[0])
	}
	if *visits != depth+1 {
		t.Errorf("block contexts were worked out %d times for %d blocks, want once each", *visits, depth+1)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("a config nested %d deep took %v", depth, elapsed)
	}
}

// checkConfigWith writes a config into a temporary directory and checks it with limits
func checkConfigWith(t *testing.T, p *policy.Policy, contextName string, config string, limits validator.Limits) *validator.Report {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(entry, []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}
	report, err := validator.CheckWith(context.Background(), validator.Input{FS: os.DirFS("/"), Entry: entry, Context: contextName, ConfRoot: dir}, p, rules.Catalog(), limits)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	return report
}

// deepConfig returns a server with depth locations, nested inside each other or side by side, each holding
// statements that look up enclosing blocks, the locations that decide which uris reach them and the OCSP settings in
// effect
func deepConfig(depth int, nested bool) string {
	var b strings.Builder
	b.WriteString("server {\nlisten 80;\n")
	for i := 0; i < depth; i++ {
		b.WriteString("location ~ ^/a {\nif ($x) { alias /srv/a/; }\nroot /srv/a;\nssl_stapling on;\nzone z 1m;\nset $y $uri;\nproxy_pass http://$host;\n")
		if !nested {
			b.WriteString("}\n")
		}
	}
	if nested {
		b.WriteString(strings.Repeat("}\n", depth))
	}
	b.WriteString("}\n")
	return b.String()
}

// TestDeepBlocksAreWalkedOnce checks that statements in deeply nested blocks do not each walk up to the top level, so
// a check's cost grows with the number of blocks rather than its square: the lookups are counted, and the same
// locations nested inside each other must not take much longer than side by side. Under the race detector the
// config is smaller and only the lookups are counted, since timing there is slow and noisy
func TestDeepBlocksAreWalkedOnce(t *testing.T) {
	depth := 4000
	if raceEnabled {
		depth = 1000
	}
	counters := map[string]*int{}
	for _, what := range []string{"enclosing", "slash-location", "upstream-destination.responders"} {
		visits, restore := rules.CountVisits(what)
		defer restore()
		counters[what] = visits
	}
	p, _ := presets.Named("strict")
	for _, rule := range rules.Catalog() {
		config := p.Rules[rule.Meta().ID]
		config.Action = policy.ActionWarn
		p.Rules[rule.Meta().ID] = config
	}
	limits := validator.DefaultLimits
	limits.MaxBlockDepth = 2*depth + 10
	limits.MaxFindings = 1 << 30
	timed := func(nested bool) time.Duration {
		best := time.Duration(0)
		for i := 0; i < 2; i++ {
			start := time.Now()
			checkConfigWith(t, p, "http", deepConfig(depth, nested), limits)
			if elapsed := time.Since(start); best == 0 || elapsed < best {
				best = elapsed
			}
		}
		return best
	}
	flat := timed(false)
	for _, visits := range counters {
		*visits = 0
	}
	nested := timed(true)
	t.Logf("flat %v, nested %v", flat, nested)
	if !raceEnabled && nested > 2*flat+200*time.Millisecond {
		t.Errorf("%d nested locations took %v, against %v side by side", depth, nested, flat)
	}
	for what, visits := range counters {
		if *visits > 3*4*(2*depth+1) {
			t.Errorf("%s was worked out %d times, want a few times per block", what, *visits)
		}
	}
}

// TestDeepTLSBlocksAreWalkedOnce checks that tls-floor and the upstream rules look up the settings and the block a
// statement is in without walking up to the top level from every deeply nested location. Under the race detector the
// config is smaller and only the lookups are counted, as in TestDeepBlocksAreWalkedOnce
func TestDeepTLSBlocksAreWalkedOnce(t *testing.T) {
	depth := 8000
	if raceEnabled {
		depth = 1000
	}
	visits, restore := rules.CountVisits("tls-floor.settings")
	defer restore()
	p, _ := presets.Named("strict")
	for _, rule := range rules.Catalog() {
		config := p.Rules[rule.Meta().ID]
		config.Action = policy.ActionWarn
		p.Rules[rule.Meta().ID] = config
	}
	p.TLS = &policy.TLS{RequireUpstreamVerify: true}
	limits := validator.DefaultLimits
	limits.MaxBlockDepth = 2*depth + 10
	limits.MaxFindings = 1 << 30
	config := func(nested bool) string {
		var b strings.Builder
		b.WriteString("server {\nlisten 443 ssl;\n")
		for i := 0; i < depth; i++ {
			b.WriteString("location /a {\nproxy_ssl_verify on;\ngrpc_pass grpcs://app.internal;\nresolver 127.0.0.1;\n")
			if !nested {
				b.WriteString("}\n")
			}
		}
		if nested {
			b.WriteString(strings.Repeat("}\n", depth))
		}
		b.WriteString("}\n")
		return b.String()
	}
	timed := func(nested bool) time.Duration {
		best := time.Duration(0)
		for i := 0; i < 2; i++ {
			start := time.Now()
			checkConfigWith(t, p, "http", config(nested), limits)
			if elapsed := time.Since(start); best == 0 || elapsed < best {
				best = elapsed
			}
		}
		return best
	}
	flat := timed(false)
	*visits = 0
	nested := timed(true)
	t.Logf("flat %v, nested %v", flat, nested)
	if !raceEnabled && nested > 2*flat+200*time.Millisecond {
		t.Errorf("%d nested locations took %v, against %v side by side", depth, nested, flat)
	}
	if *visits > 2*4*(depth+2) {
		t.Errorf("the tls settings were gathered %d times, want a few times per block", *visits)
	}
}
