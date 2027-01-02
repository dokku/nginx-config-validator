package validator

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/presets"
	"github.com/dokku/nginx-config-validator/rules"
)

// TestCheckReadsLongStatementsWithoutCopyingTheirArguments checks that the rules share one copy of each statement's
// arguments, so a check of 99 statements of 10000 tokens allocates a small multiple of the config's size rather than
// a copy of every argument for each rule that reads them
func TestCheckReadsLongStatementsWithoutCopyingTheirArguments(t *testing.T) {
	cases := map[string]struct {
		statement string
		limit     uint64
	}{
		"server_name":       {"server_name" + strings.Repeat(" a.example.com", 9999), 1300},
		"unknown directive": {"x" + strings.Repeat(" a", 9999), 1900},
	}
	for name, tc := range cases {
		config := "server {\n" + strings.Repeat("  "+tc.statement+";\n", 99) + "}\n"
		const entry = "/etc/nginx/app.conf"
		fsys := fstest.MapFS{strings.TrimPrefix(entry, "/"): {Data: []byte(config)}}
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		if _, err := Check(context.Background(), Input{FS: fsys, Entry: entry, Context: "http", ConfRoot: "/etc/nginx"}, &policy.Policy{Version: 1}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		runtime.ReadMemStats(&after)
		allocated := (after.TotalAlloc - before.TotalAlloc) >> 20
		t.Logf("%s: a check of %d MiB allocated %d MiB", name, len(config)>>20, allocated)
		if allocated > tc.limit {
			t.Errorf("%s: a check of %d MiB allocated %d MiB, more than %d MiB", name, len(config)>>20, allocated, tc.limit)
		}
	}
}

// argsSnapshot copies every statement's arguments before the catalog runs
type argsSnapshot struct {
	args map[*rules.Node][]string
}

func (s argsSnapshot) Meta() rules.Meta {
	return rules.Meta{ID: "args-snapshot", Risk: policy.RiskLow, DefaultAction: policy.ActionWarn, Summary: "copies arguments"}
}

func (s argsSnapshot) Statement(c *rules.Context, n *rules.Node) {
	s.args[n] = slices.Clone(n.Args())
}

func (s argsSnapshot) Finish(c *rules.Context) {}

// argsCompare reports every statement whose arguments differ from the snapshot or from the parsed tokens, after every
// rule of the catalog has read them
type argsCompare struct {
	t    *testing.T
	name string
	args map[*rules.Node][]string
}

func (s argsCompare) Meta() rules.Meta {
	return rules.Meta{ID: "args-compare", Risk: policy.RiskLow, DefaultAction: policy.ActionWarn, Summary: "compares arguments"}
}

func (s argsCompare) Statement(c *rules.Context, n *rules.Node) {
	s.compare(n, "")
}

// Finish compares every statement again, capture context included, once every other rule has finished
func (s argsCompare) Finish(c *rules.Context) {
	c.Config.WalkAll(func(n *rules.Node) { s.compare(n, " after every rule finished") })
}

func (s argsCompare) compare(n *rules.Node, when string) {
	tokens := []string{}
	for _, token := range n.Tokens[1:] {
		tokens = append(tokens, token.Value)
	}
	if snapshot, ok := s.args[n]; ok && !slices.Equal(n.Args(), snapshot) || !slices.Equal(n.Args(), tokens) {
		s.t.Errorf("%s: a rule changed the arguments of %s at line %d%s: %q, parsed as %q", s.name, n.Name(), n.Line, when, n.Args(), tokens)
	}
}

// TestRulesLeaveStatementArgumentsUnchanged checks that no rule of the catalog changes the argument slice a node shares
// with every rule, on dokku's rendered template and on a config that uses many directives, under each preset
func TestRulesLeaveStatementArgumentsUnchanged(t *testing.T) {
	inputs := map[string]string{
		"many directives": `
client_max_body_size 1m;
map $uri $mapped { default 0; ~^/(?<name>[a-z]+)$ $name; }
server {
  listen 80 default_server;
  server_name a.example.com *.example.com ~^(?<sub>.+)\.example\.org$;
  root /srv/app/;
  index index.html index.php;
  set $x "$host$request_uri";
  if ($request_uri ~ "^/(a|b)/(.*)$") { return 301 https://$host/$2; }
  if ($http_x ~* "y") { set $y 1; }
  rewrite ^/old/(.*)$ /new/$1 last;
  rewrite "^/q/(?<rest>.*)$" /r/$rest?x=1 break;
  add_header X-A "$uri" always;
  add_header Content-Security-Policy "default-src 'self'";
  location / { try_files $uri $uri/ /index.php?$args; }
  location ~ \.php$ { fastcgi_pass unix:/run/php.sock; fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name; include fastcgi_params; }
  location ~* ^/files/(.+)$ { alias /srv/files/$1; }
  location /static/ { alias /srv/static/; expires 1d; }
  location = /up { proxy_pass http://127.0.0.1:5000/$is_args$args; proxy_set_header Host $host; proxy_cache_valid 200 1m; }
  location /ws { proxy_pass http://backend; proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; }
  location @named { return 200 "$1 $name"; }
  error_page 404 /404.html;
  access_log /var/log/nginx/app.log combined buffer=32k if=$x;
  client_max_body_size 10m;
  ssl_protocols TLSv1.2 TLSv1.3;
  limit_req zone=one burst=5;
  sub_filter "a" "b";
}
upstream backend { server 127.0.0.1:5000 weight=2; keepalive 8; }
`,
	}
	for _, file := range []string{"http.conf", "https.conf"} {
		data, err := os.ReadFile(filepath.Join("testdata", "dokku-template", file))
		if err != nil {
			t.Fatal(err)
		}
		inputs["dokku "+file] = string(data)
	}
	policies := map[string]*policy.Policy{"empty": {Version: 1}}
	for _, name := range presets.Names {
		p, _ := presets.Named(name)
		policies[name] = p
	}
	every, _ := presets.Named("standard")
	for _, rule := range rules.Catalog() {
		config := every.Rules[rule.Meta().ID]
		config.Action = policy.ActionWarn
		every.Rules[rule.Meta().ID] = config
	}
	every.Rules["value-blocklist"] = policy.RuleConfig{Action: policy.ActionWarn, Options: map[string]any{"words": []any{"_by_lua", "example"}}}
	policies["every rule at warn"] = every
	for name, p := range policies {
		if err := p.Validate(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for input, config := range inputs {
		for name, p := range policies {
			const entry = "/etc/nginx/app.conf"
			fsys := fstest.MapFS{strings.TrimPrefix(entry, "/"): {Data: []byte(config)}, "etc/nginx/fastcgi_params": {Data: []byte("fastcgi_param QUERY_STRING $query_string;\n")}}
			args := map[*rules.Node][]string{}
			catalog := append([]rules.Rule{argsSnapshot{args: args}}, rules.Catalog()...)
			catalog = append(catalog, argsCompare{t: t, name: input + " under " + name, args: args})
			if _, err := CheckWith(context.Background(), Input{FS: fsys, Entry: entry, Context: "http", ConfRoot: "/etc/nginx"}, p, catalog, DefaultLimits); err != nil {
				t.Fatalf("%s under %s: %v", input, name, err)
			}
			if len(args) < 10 {
				t.Fatalf("%s under %s: only %d statements were read", input, name, len(args))
			}
		}
	}
}
