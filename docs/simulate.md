# Simulate

```shell
nginx-config-validator simulate [--context main|http|server] [--conf-root DIR] [--prefix DIR] [--host HOST] [--method GET] [--scheme http|https] [--address 0.0.0.0] [--port PORT] [--format text|json] URI FILE
```

`simulate` shows which `server` and `location` nginx picks for a request, and the file path it would serve or the upstream it would proxy to. It is a tool for people reading a config. `check` never relies on it.

It follows nginx's own code for each step, read from the nginx 1.31.11 source:

- The uri is normalized as `ngx_http_parse_complex_uri` does: percent escapes are decoded, `.` and `..` segments are resolved, and slashes are merged unless `merge_slashes off` is set. nginx reads `merge_slashes` from the default server of the address and port, since it parses the uri before it picks a server by name. A uri that climbs above `/`, or holds a bad escape or `%00`, gets a 400.
- The Host header is checked and normalized as `ngx_http_validate_host` does: lowercased, with the port and one trailing dot removed. An empty `--host` sends an HTTP/1.0 request without one.
- The servers are those listening on the request's address and port, or on the wildcard address for the port when none listens on that address. A server without `listen` listens on `*:80`. The server is picked as `ngx_http_find_virtual_server` does: an exact name, then the longest wildcard starting with `*.` or `.`, then a wildcard ending in `.*`, then the regex names in config order, then the default server: the one marked `default_server`, or else the first. A name that repeats an earlier one is ignored, as nginx does.
- The location is picked as `ngx_http_core_find_location` does, with the static location tree built as `ngx_http_init_static_location_trees` builds it: an exact `=` match ends the search; otherwise the longest prefix is found and its nested locations are searched first; `^~` on that prefix, or a nested match, ends the search; otherwise the regex locations at that level are tried in order, and a matching regex location's nested locations are searched too. A request for a prefix location's name without its trailing `/` gets a 301 when that location passes to an upstream with `proxy_pass`, `fastcgi_pass`, `uwsgi_pass`, `scgi_pass`, `memcached_pass`, `grpc_pass`, `redis_pass`, `memc_pass` or `redis2_pass`. An `internal` location gets a 404.
- The path is `$request_filename`: `root` followed by the uri; `alias` in a prefix location in place of the location name; `alias` in a regex location as the whole path, with captures filled in. Relative paths resolve against `--prefix`, `/etc/nginx/` by default as in the official nginx image. A location with no `root` or `alias` at any level uses `html`, nginx's compiled-in default root, under `--prefix`, and so do `$document_root` and `$request_filename`, which simulate fills in. The first `try_files` candidate is shown with its variables filled in. Variables simulate does not know are listed as not filled.

Internal redirects are reported but not followed: `rewrite`, `return`, `if`, `error_page` and `index` statements in the http block, the server and the location picked, a `try_files` fallback to a uri, a status or a named location, and the redirect to an index file for a uri ending in `/` when no upstream or `try_files` handles it. Regexes are matched byte by byte, as nginx does, and PCRE's `$`, which also matches before a final newline, is matched that way too. A regex outside the syntax Go and PCRE read the same way, as listed in [unsafe-regex-capture](rules/unsafe-regex-capture.md) plus `.` and `\z`, makes the result "cannot simulate" when simulate reaches it, rather than a guess. So does a regex that repeats a part that can match the empty string, such as `(a|)*` or `(a*)+`, since Go and PCRE set its captures differently. So do a `server_name $hostname`, a `listen` on a host name and a location that depends on a variable's value. A server that only listens on unix sockets is not reachable by address and port.

## Older nginx versions

Answers follow nginx 1.31.11. Older versions differ in these known ways:

- nginx 1.18 and 1.24 accept some Host headers that 1.31 refuses with a 400, such as `a.test:abc`, `a@test`, `[::1`, `a.test:99999`, `a\b` and `a.test:80.`, and send them to the default server.
- With `root /;`, the path for a request such as `/rt/f` differs: nginx 1.18 and 1.24 give `/rt/f`.
- nginx 1.18 sends the `Location` of a 301 for a missing trailing slash without escaping it.
- Before 1.31, `location $var` is a prefix location for the literal text `$var`, not a location that depends on a variable.

## Arguments

The uri must start with `/` and hold no space or control character, `--address` must be an IP address and `--port` must be between 1 and 65535. Anything else is an invalid argument. A request line longer than 8192 bytes, with its CRLF, gets a 414, as with nginx's default `large_client_header_buffers 4 8k`.

Exit codes are 0 for an answer, including a 400, 301, 404 or 414 from nginx, 2 for invalid flags or arguments, and 3 when the config cannot be read or simulate cannot answer.

## Checked against nginx

The table of requests in `simulate/simulate_test.go` is also sent to real nginx by a CI job, for nginx 1.18.0, 1.24.0 and the latest mainline. Each server and location of the fixture gets `add_header` lines that report its line number and `$request_filename`, and the test fails when nginx reports a different server, location or path than simulate. Rows where nginx makes an internal redirect that simulate does not follow, such as a `try_files` fallback, are not compared. To run it locally:

```shell
SIMULATE_NGINX_IMAGE=nginx:mainline go test -run TestTableAgainstNginx ./simulate/
```

It needs docker with host networking, and nginx listens on ports 18080 to 18443 of the host.
