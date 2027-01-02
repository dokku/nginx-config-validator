# nginx-config-validator

Checks an nginx config, or a fragment of one, against a policy, as a Go SDK and a CLI.

It decides whether a config is allowed by the policy. It does not decide whether nginx accepts the config, and the SDK never runs nginx. The CLI can run `nginx -t` in a throwaway container when asked, after the policy allows the config. Configs are parsed with [nginx-config-parser](https://github.com/dokku/nginx-config-parser) in its read buffer mode, which reads each file through a copy of nginx's 4096 byte read buffer, refilled where nginx and lua-nginx-module refill theirs, so a config is read, accepted and refused as nginx reads it. A parameter or comment that fills the buffer is refused with nginx's `too long parameter` message. After a Lua block in which the module skips bytes that match no Lua token, the module does not count their newlines, so line numbers follow nginx's count and can be lower than the real line. The lines of findings, of SARIF, GitHub and LSP output, and the lines custom rules see then match what nginx reports, not the line in the file.

This is early work. It has the path, include and directive rules dokku uses for app configs, rules that keep a config to the directive tables, as ingress-nginx and other controllers do, checks for config mistakes in the style of gixy, and [presets](docs/presets.md): `standard` and `strict`, and two for dokku. It also has rules that warn about deprecated directives, modules a distro does not package and nginx security advisories, for the nginx releases the policy names. The rules that keep configs apart from each other are not written yet.

## Install

```shell
go install github.com/dokku/nginx-config-validator/cmd/nginx-config-validator@latest
```

## CLI

```shell
nginx-config-validator check (--policy policy.yml | --preset standard|strict) [--context BLOCK] [--conf-root DIR] [--capture-context FILE]... [--format text|json|sarif|github] [--sandbox-test [--image IMAGE] [--network bridge|none]] FILE
nginx-config-validator rules [--format text|json]
nginx-config-validator explain RULE_ID
nginx-config-validator parse [--conf-root DIR] FILE
nginx-config-validator dump [--conf-root DIR] FILE
nginx-config-validator simulate [--host HOST] [--port PORT] [--format text|json] URI FILE
nginx-config-validator lsp --policy policy.yml [--context BLOCK] [--conf-root DIR]
nginx-config-validator presets show standard|strict
```

`check` reads the file and every file it includes, then checks them against the policy.

- `--policy` names a policy file, and `--preset` a built-in policy instead. One of them is required.
- `--context` is the block the file's top level sits in: `main` for a full config (the default), or `http`, `server`, `location`, `stream` or `stream.server` for a fragment.
- `--conf-root` is the directory relative paths resolve against, as nginx's prefix conf directory. It defaults to the file's directory.
- `--capture-context` names other files whose regexes set captures for this one. They are read but not checked. In a fragment, captures are only usable in paths when the policy sets `allow.fragment_captures`.
- `--format` is `text`, `json`, `sarif` (SARIF 2.1.0, with file paths under the current directory written relative to it, for code scanning uploads) or `github` (GitHub Actions workflow commands).
- `--sandbox-test` runs `nginx -t` in a throwaway, hardened docker container once the policy allows the config, with `--image` and `--network` to choose the image and network: see [sandbox-test](docs/sandbox-test.md).
- `--quiet` hides everything but findings and errors.

`explain` prints a rule's summary, risk, default action, options, a refused and an allowed example, and the rule's action and option keys in the policy. Some rules also read other policy keys, such as `allow.scripting` or `paths.serve`; the rule's docs page names them.

`parse` prints the file's statements as JSON, with each statement's name, arguments, file and line, the statements of its block, and for an `include` the files it read and their statements. `dump` prints the file as config text with includes expanded in place, like `nginx -T` without running nginx: each `include` that read files is kept as a comment, an `include` that matched no files is printed as it is, and each part read from a file starts with a `# file:line` comment, with the path quoted when it holds a control character. Statements are printed byte for byte, like `cat` and `nginx -T`, so control characters in the config reach the terminal. Neither prints the body of a Lua block, which the parser skips. Both take no policy, so they follow every include the caller can read, within the same file, byte, depth, statement and token limits as `check`. They are tools for the person who owns the config, not for checking configs from someone else.

`simulate` shows which `server` and `location` nginx picks for a request, following nginx's own code, and the file path it would serve or the upstream it would proxy to: see [simulate](docs/simulate.md).

`lsp` runs a language server over stdin and stdout that checks files as they are edited: see [language server](docs/lsp.md).
`presets show` prints a preset as a policy file, to start your own from.

Exit codes:

| Code | Meaning |
|---|---|
| 0 | Allowed |
| 1 | Refused by the policy or by `nginx -t` under `--sandbox-test`, or an unexpected error |
| 2 | Invalid flags or arguments |
| 3 | The check could not finish: an invalid policy, an unreadable file, a parse error or a file, byte, depth, statement, token or include glob limit reached, or `--sandbox-test` could not run `nginx -t` |

Every code other than 0 means the config is not allowed. To tell a refusal from an unexpected error, use `--format json`, whose output has an `allowed` field and is only printed when the check finished.

## Reports

A report keeps at most 1000 findings, `Limits.MaxFindings` in the SDK. When a check finds more, refusals are kept before warnings, the rest are counted but left out, and the config is not allowed. The last finding then has the rule ID `max-findings` and says how many findings and how many refusals were left out, after the other findings, which are sorted by file and line. JSON output adds a `findings_left_out` count, and `check` exits 1, as for any refusal.

A finding's message escapes the characters that print as nothing or change how the rest of the line prints, in every format: control characters as `\xNN`, and line and paragraph separators, bidi controls, zero-width characters, joiners, variation selectors and other default-ignorable, private use and unassigned code points as `\u{NNNN}`. A value holding them then reads differently from one without them. Text and `github` output also escape these characters in file names, rule IDs and other fields, except joiners and variation selectors, which real file names can need. A backslash is written as `\\` in all of them, so a value holding the text `\u{202E}` does not read like one holding the character. A value shown between double quotes has each double quote in it doubled, so `server_name "a"" b"` names the value `a" b`. The errors printed when a check cannot finish or `simulate` cannot follow a config, which can name files and hold config text and nginx's output, and the language server's error diagnostics are escaped as finding messages are, with line feeds from the config or nginx's output written as `\x0a`.

## SDK

```go
p, err := validator.LoadPolicy(policyFile)
if err != nil {
    return err
}

report, err := validator.Check(ctx, validator.Input{
    FS:       validator.RootFS("/"),
    Entry:    "/etc/nginx/conf.d/app.conf",
    Context:  "http",
    ConfRoot: "/etc/nginx",
}, p)
if err != nil {
    // the check could not finish: treat the config as not allowed
    return err
}
if !report.Allowed {
    // report.Findings lists why
}
```

An error from `Check` means the check could not finish, and callers must treat it as not allowed.

## File access

Files are read only through the given `fs.FS`, using absolute nginx paths from its root. Include globs are expanded with the parser's `IncludeFilesFS`, so they follow nginx's rules.

- Only regular files are read. A directory, named pipe or device is an error, whether an include or glob names it or a directive such as `ssl_certificate` reads it.
- The filesystem must implement `io/fs.StatFS`, as `os.DirFS` and `validator.RootFS` do. `embed.FS` and the result of `fs.Sub` do not, and are refused with an error.
- With `validator.RootFS`, a named pipe or device is never opened, even when it replaces a regular file while the check runs. On Linux, files are opened with `O_PATH`, their type is checked on that descriptor, and only a regular file is reopened, through `/proc/self/fd`, which must be mounted. On other Unix systems, files are opened with `O_NONBLOCK` and `O_NOCTTY`, so a named pipe cannot block the check, but a device's open is still run. On Windows, a file's type is checked before it is opened and again after. `validator.RootFS` needs an absolute directory, or on Windows one that starts with a separator, such as `/`, which is taken from the current drive; with any other, every check through it fails. Symlinks in the directory itself are followed once, when `validator.RootFS` is called.
- With `validator.RootFS` on Linux and the default `resolve` path check, an included file is checked again at the path it was opened at, with every symlink followed, right after it is opened, so a symlink swapped in after the include was checked still cannot pull in a file outside `paths.include`, or have its size or type told. When such an include cannot be opened, the check is decided by where the file was found, and when nothing was found, the error message does not say why, though `errors.Is` can still tell, for example, `fs.ErrNotExist`. An included file opened outside the directory given to `validator.RootFS`, such as through an absolute symlink, makes the check fail. Elsewhere, and for paths that read directives name, a symlink swapped in after the check is still followed.
- With any other filesystem, such as `os.DirFS`, a file's type is checked before it is opened and again after. A file that someone swaps for a named pipe or device between the two is still opened, which can block the check in a way no context deadline interrupts, or run the device's open. Use `validator.RootFS` when someone else can change the files a config names.
- Includes may nest 10 deep, `Limits.MaxIncludeDepth` in the SDK, and a cycle is an error. A `Limits.MaxIncludeDepth` above 1000 (`validator.MaxIncludeDepthCeiling`) uses 1000, since the loader and the rules walk included files recursively.
- A check reads at most 1000 files and 16 MiB in total.
- Include globs may look at 100000 files and directory entries in total, `Limits.MaxGlobEntries` in the SDK. More is an error.
- A check reads at most 1000000 statements in total, `Limits.MaxStatements` in the SDK, counting each block directive, each statement in a block and each statement of an included file. More is an error. The parser is given what is left for each file, so it stops partway through a file that would pass the limit. A whole config of 2000 apps rendered from dokku's default template has about 150000.
- A check reads at most 1000000 tokens in total, `Limits.MaxTokens` in the SDK, where a token is a directive name or argument. Each file's tokens are counted before it is parsed, and the count also takes in the words of comments and Lua blocks, so it can be above what the parser reads, but never below. More is an error, and the file is not parsed. A check's memory grows with its tokens and statements, and a check at the limit takes up to about 300 MiB. A whole config of 2000 apps rendered from dokku's default template counts about 440000. A very large `geo` or `map` file, around 500000 entries or 10 MB, needs a higher `Limits.MaxTokens`.
- One statement may hold at most 10000 tokens, its directive name included, `Limits.MaxStatementTokens` in the SDK. More is an error.
- Blocks may nest 64 deep, `Limits.MaxBlockDepth` in the SDK, counted from the fragment's top level and continuing through included files, so an include inside two blocks adds to those two. Deeper nesting is an error. The parser is given the same limit for each file, so it refuses a file nested too deep before reading into it, and a higher `Limits.MaxBlockDepth` is not cut short by the parser's own default of 128. A `Limits.MaxBlockDepth` above 10000 (`validator.MaxBlockDepthCeiling`) uses 10000, since the parser and the rules walk blocks recursively.

With `paths.check: resolve`, the default, symlinks are followed through the filesystem, which must implement `io/fs.ReadLinkFS`. `os.DirFS` and `validator.RootFS` do. Link targets are read from the root of the filesystem, which matches nginx only when the filesystem is rooted at `/`. With `paths.check: lexical`, paths are compared as cleaned text, for configs whose files live inside another filesystem, such as a container.

## Policy

A policy is a YAML or JSON file with `version: 1`. Unknown keys are errors, and every directory must be absolute. A `paths` entry may not be the root directory, such as `/` or `//`, which would allow files anywhere, and an entry that resolves to it, such as a symlink to `/`, allows nothing. Entries are resolved when the check runs, so an entry that later becomes a symlink, or a directory under it that does, widens what nginx serves without the check seeing it.

```yaml
version: 1
max_risk: high
paths:
  check: resolve
  serve: [/var/www]
  log: [/var/log/nginx]
  include: [/etc/nginx]
rules:
  autoindex-not-allowed:
    action: warn
```

The `nginx` section names the nginx releases the config is for, which the version-aware rules read:

```yaml
nginx:
  min: 1.24.0
  max: latest
```

An unset `nginx.min` is the oldest release in the directive tables. An unset `nginx.max`, or `latest`, is the newest release in the tables, or `nginx.min` when that is newer, so a policy can name a release the tables do not list yet. `nginx.min` may not be above an explicit `nginx.max`.

`nginx.distro`, one of `ubuntu-22.04`, `ubuntu-24.04`, `ubuntu-26.04`, `debian-12` and `debian-13`, sets the releases and modules from that distro's packages instead, and may not be set together with `nginx.min`, `nginx.max` or `nginx.modules`.

Each rule has a default action of `refuse`, `warn` or `off`, which `rules.<id>.action` changes. The gixy-style checks warn by default, so they are reported without refusing the config. `max_risk` makes every rule above that risk refuse, unless it is `off`. `nginx-config-validator rules --format json` lists the rules with their options.

A rule's options go next to its action:

```yaml
rules:
  read-path:
    mode: paths
  log-path:
    captures: deny
```

`fragment-context` and `unknown-directive` read the directive tables for the releases and modules the `nginx` section names, with `nginx.modules`, when set, listing which third-party modules such as `lua` or `njs` are available. `deny.modules` and `deny.directives` list modules and directives `module-not-allowed` refuses.

The `limits` section caps shared memory zones, body, buffer and cache sizes, and timeouts, which [zone-size](docs/rules/zone-size.md), [size-limit](docs/rules/size-limit.md) and [timeout-range](docs/rules/timeout-range.md) check. Each key is a directive name: `limits.sizes` and `limits.timeouts` accept any directive the directive tables read as a size or a time, and a directive without an entry is not checked. Unknown keys are errors. Without a `limits` section, the default in every preset, the three rules find nothing.

```yaml
limits:
  zones: {proxy_cache_path: 64m, limit_req_zone: 16m, limit_conn_zone: 16m, ssl_session_cache: 32m}
  zones_total: 128m
  sizes: {client_max_body_size: 100m, proxy_buffers: 4m, max_size: 1g}
  cache_max_size_total: 2g
  timeouts: {proxy_read_timeout: {min: 1s, max: 1h}}
```

Policy authors can add their own rules in CEL under `custom_rules`, each with an expression that sees one statement at a time: see [custom rules](docs/custom-rules.md).

```yaml
custom_rules:
  - id: custom-no-server-tokens-on
    risk: low
    action: warn
    directives: [server_tokens]
    message: server_tokens should be off
    expr: args[0] == "on"
```

## Rules

The rules are listed in [the docs](docs/README.md), each with its own page. They read every argument by what nginx does with it, a file path, a request uri, a regex that sets captures and so on, rather than by how it looks, and they judge variables in paths by what each can hold, worked out from nginx's source and the rest of the config: see [variables in paths](docs/variables.md).

Entries of `map`, `geo`, `types`, `split_clients` and `charset_map` blocks are not checked as directives, except by the include rules, but `map` regexes still set captures.

## Directive tables

`directives/table.gen.go` lists every directive defined in nginx from 1.18.0 to the latest release, and in the third-party modules OpenResty bundles, at the versions or forks it bundles, such as OpenResty's own `ngx_http_redis` at v0.41, plus njs. It is generated from the `ngx_command_t` arrays in their C source, leaving out the test directories of the modules, following the approach of [nginx-go-crossplane](https://github.com/nginxinc/nginx-go-crossplane). Each entry has its module, the blocks it is allowed in, its argument flags, the C function that reads it, and the nginx versions that define it.

`directives/variables.gen.go` lists the variables nginx itself defines in the same releases, from the `ngx_http_variable_t` and `ngx_stream_variable_t` arrays and from the names modules pass one at a time to `ngx_http_add_variable` or `ngx_stream_add_variable`, such as `$gzip_ratio`, with whether each is a prefix such as `$http_` and whether `set` and `map` may take it over. Variables of the third-party modules are not in it. [shared-variable-definition](docs/rules/shared-variable-definition.md) uses it.

To regenerate both:

```shell
go generate ./directives
```

Each argument's kind is kept by hand in `directives/argkinds.yaml`, with the C function that reads it. Directives read only by nginx's generic setters, such as `ngx_conf_set_flag_slot`, get their kinds from the table. A test fails when a directive in the tables has no kind. A few directives from modules the tables are not generated from, such as `geoip2`, have entries marked `outside_tables`, so the rules still check the files they read. Such an entry can also be marked `http_main_only` when its module only accepts it at the top level of the `http` block, which `inherited-http-directive` allows.

## Data tables

The version-aware rules read the tables in `data`:

- `data/deprecations.json`, kept by hand: deprecated directives and parameters, each with the nginx release that deprecated it, the release that removed it when known, and a link to nginx's CHANGES file or the nginx commit.
- `data/distros.json`: the nginx releases and modules each distro packages in its own archives, read from distro images pinned by digest in `internal/distros/distros.sh`. A daily CI job rebuilds it and opens a pull request naming the changed distros and fields. A rebuilt table may not raise a distro's `nginx_min`, which a test holds; raising it is a hand edit. To rebuild it by hand, with docker:

  ```shell
  bash internal/distros/distros.sh
  ```

- `data/cves.json`: the advisories on [nginx.org's security advisories page](https://nginx.org/en/security_advisories.html). A daily CI job rebuilds it and opens a pull request naming the advisories added, removed and changed. To rebuild it by hand:

  ```shell
  curl -sL https://nginx.org/en/security_advisories.html | go run ./internal/cves -out data/cves.json
  ```

  The rebuild prints the advisories it adds, removes and changes. It fails when the page yields fewer advisories than the committed table, and names the ones removed. If nginx.org withdrew or merged an advisory, check the page and run it again with `-allow-fewer`.

Both jobs run the Go checks before opening a pull request. Pull requests opened by GitHub Actions do not start the CI workflow, so maintainers close and reopen a data pull request to run CI on it.

## What it does not cover

- Whether nginx accepts the config, unless `--sandbox-test` is used.
- What a config does at runtime.
- Directives from modules outside the tables, whose arguments are all checked as request uris.

## License

MIT
