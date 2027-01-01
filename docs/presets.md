# Presets

Presets are complete policies built in Go, for callers whose directories are only known at run time. They are in the `presets` package.

## dokku-app

`presets.DokkuApp{...}.Policy()` checks an app's `nginx.conf`, rendered from its template, against the host's filesystem. Pass `Context: "http"`, since the file's top level is `server` blocks that dokku includes into nginx's `http` block.

| Field | Used for |
|---|---|
| `ConfRoot` | The conf root relative paths resolve against. Pass it as `Input.ConfRoot` too |
| `IncludeDirs` | `paths.include` |
| `LogDir` | `paths.log` |
| `CacheDirs` | `paths.cache` |
| `ServeDirs` | `paths.serve`: the error pages, the app's data directory and its storage mounts |
| `AllowScripting`, `AllowVariablePaths` | `allow.scripting` and `allow.variable_paths` |
| `AllowFragmentCaptures` | `allow.fragment_captures`: set it only when every other config nginx loads into the http block is trusted |
| `ReservedPrefixes` | `rules.reserved-name.prefixes`: upstream and shared memory zone name prefixes the file may not declare or refer to. When it is empty, `reserved-name` is left as it is and finds nothing |
| `ReservedAllowed` | `rules.reserved-name.allowed`: the upstream names rendered for the app. The file may refer to them, and declare each as an upstream block with a zone of the same name |
| `ServerNames` | `domains.allow`: the app's domains, the only `server_name` values the file may use. When it is empty, `server-name-not-allowed` finds nothing |
| `TLSPorts` | `listen.tls_ports`: the ports every app uses only for TLS, the only ports `listen` may use `ssl` on. When it is empty, `listen-socket-option` does not check `ssl` |

Paths are resolved through symlinks. `serve-path` and `cache-path` use `mode: paths`, `read-path` uses `mode: caller-readable`, `include-not-allowed`, `autoindex-not-allowed` and the version-aware rules (`deprecated-directive`, `module-unavailable` and `nginx-version-cve`) are off, `inherited-http-directive` refuses directives at the top level of the file that every other app's servers would inherit, and `listen-socket-option` refuses `listen` parameters that apply to every server on the same address and port, such as `proxy_protocol`, `backlog=` and `reuseport`.

## dokku-openresty-include

`presets.DokkuOpenRestyInclude{...}.Policy()` checks an include file for the OpenResty proxy. Pass `Context: "server"` or `"location"`, the blocks dokku places include files in, and, when `AllowFragmentCaptures` is set, pass the app's other include files for the same block as `CaptureContext`, since their regexes set captures for this one. It has `AllowScripting`, `AllowVariablePaths`, `AllowFragmentCaptures`, `ReservedPrefixes`, `ReservedAllowed`, `ServerNames` and `TLSPorts` like `dokku-app`, and refuses the same `listen` parameters, and captures are refused in paths unless `AllowFragmentCaptures` is set.

Paths exist inside the proxy's container, so they are compared as text. Logs may only go to `/var/log/nginx`, and captures may not be used in log paths. `include` and `autoindex` are refused. `serve-path`, `read-path` and `cache-path` use `mode: deny`, so `root`, `alias`, `*_store` with any value but `off`, certificates, cache paths and the file paths `serve-path` checks are refused, and `include-arguments`, `include-path`, `alias-prefix-slash-mismatch` and the version-aware rules are off. `inherited-http-directive` is on, though it only finds something in a file checked with `Context: "http"`.

## Differences from dokku's own checks

These presets replace the checks in dokku's `nginx-vhosts` and `openresty-vhosts` plugins, as reviewed in dokku pull request 9546. They refuse some configs those checks allowed:

- Arguments of directives from modules outside the directive tables are checked as uris.
- Every variable outside the classes in [variables in paths](variables.md) is refused in any file path, including `if (-f $request_filename)`, `fastcgi_param SCRIPT_FILENAME $request_filename` and `ssl_certificate` paths with `$ssl_server_name`.
- `auth_basic_user_file` is checked by `read-path`.
- The `SCRIPT_FILENAME` and `PATH_TRANSLATED` values of `fastcgi_param`, `uwsgi_param` and `scgi_param`, and `if (-f ...)` targets, are checked by `serve-path`. In `dokku-app` they must lie in a serve directory, compared as text, and need `allow.variable_paths` to use variables, so `/var/www/html$fastcgi_script_name`, a path inside a php-fpm container, is refused. In `dokku-openresty-include` they are refused.
- `try_files` fallbacks and `error_page` targets may not hold `$uri`, or a capture or `$host` that can hold `?`, before their query string.
- A `fastcgi_split_path_info` regex must end in `\z` for the fastcgi variables to be used in paths, and text glued right after them must start with `/`.
- A `*_pass` target may not start its host with a variable, as in `proxy_pass http://$backend`, since nginx would accept a `unix:` address from it.
- `.` outside a regex's groups makes its captures unsafe.
- Regex captures are refused in paths, since maps in other apps' configs can set them, unless `AllowFragmentCaptures` is set.
- `resolver` addresses on unix sockets are refused.
- An include cycle is refused.
- `listen` parameters that apply to every server on the same address and port are refused: `proxy_protocol`, `bind`, `backlog=`, `rcvbuf=`, `sndbuf=`, `deferred`, `reuseport`, `fastopen=`, `so_keepalive=`, `ipv6only=`, `accept_filter=`, `setfib=` and `multipath`. With `TLSPorts` set, so is `ssl` on any other port. See [listen-socket-option](rules/listen-socket-option.md).
- With `ServerNames` set, a `server_name` that is not one of them is refused, since nginx gives a name two servers share to the one it loaded first. See [server-name-not-allowed](rules/server-name-not-allowed.md).
- A `root` that requests with a uri not starting with `/` can reach, at the server level or in a regex or named location, must have its parent in a serve directory, so `root` naming a storage mount itself is refused there. The same goes for an `alias` without a trailing `/` in an exact, regex or named location outside a prefix location starting with `/`. See [serve-path](rules/serve-path.md).
- In `dokku-app`, directives at the top level of the file that server and location blocks inherit, such as `deny`, `auth_basic` and `resolver`, and directives outside the directive tables other than `server`, `upstream`, `include` and the http-only `geoip2`, are refused, since every other app's servers in the same `http` block would inherit them.

They allow some configs those checks refused:

- A redirect target such as `return 302 /../x`, which names no file on the host.
- Directives from modules outside the directive tables, such as `geoip2`, whose files dokku checked as reads. Their arguments are checked as uris instead, so a plain absolute file name passes.
