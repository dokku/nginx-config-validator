# Presets

Presets are complete policies built in Go. They are in the `presets` package. `standard` and `strict` are also offered by the CLI with `--preset`; the dokku presets take directories only known at run time, so they are only in the SDK.

## standard

`presets.Standard()`, or `--preset standard` in the CLI. It checks paths against the usual nginx directories, resolved through symlinks:

| Setting | Directories |
|---|---|
| `paths.serve` | `/usr/share/nginx`, `/var/www` |
| `paths.read` | `/etc/nginx`, `/etc/ssl`, `/etc/letsencrypt` |
| `paths.log` | `/var/log/nginx` |
| `paths.cache` | `/var/cache/nginx`, `/var/lib/nginx` |
| `paths.include` | `/etc/nginx`, `/usr/share/nginx/modules` |

The path and directive rules refuse, with `serve-path`, `read-path` and `cache-path` in `mode: paths` and `log-path` with `captures: allow`. `include-not-allowed` and `autoindex-not-allowed` are off. `fragment-context` and `module-not-allowed` refuse, with `deny.modules: [perl]`. `unknown-directive` and the gixy-style rules warn. `location-path-charset`, `control-character-in-value` and `value-blocklist` are off. `upstream-destination` and `resolver-not-allowed` are off, since proxying to a local port is the most common setup. `tls-floor` is off and there is no `tls` section, since the stock `nginx.conf` of Debian 12 and Ubuntu 22.04 ships `ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;`. `max_risk` is `high`. `allow.variable_paths` is set, so `try_files $uri $uri/ =404` is judged by `unsafe-path-variable` rather than refused. The stock `nginx.conf` files of Debian and Ubuntu, including Debian 12 and Ubuntu 22.04, the nginx image and RHEL are allowed; `serve-path` sets `runtime-dirs` to `/run` and `/var/run`, so `pid` and `lock_file` must be strictly inside one of them, while log files stay in `/var/log/nginx`. On stock Ubuntu with `libnginx-mod-*` packages installed, `include /etc/nginx/modules-enabled/*.conf;` is refused by `include-path`, since those files are symlinks into `/usr/share/nginx/modules-available`, which is not in `paths.include`. A `load_module` in an included file that `include-path` allows is refused by `startup-code-directive`. The preset has no `limits` section, so `zone-size`, `size-limit` and `timeout-range` find nothing until a policy file adds one.

To change any of it, start a policy file from the preset and pass it with `--policy`:

```shell
nginx-config-validator presets show standard > policy.yml
```

## strict

`presets.Strict()`, or `--preset strict` in the CLI. It is `standard` with these changes:

- `autoindex-not-allowed`, `location-path-charset`, `control-character-in-value` and `unknown-directive` refuse.
- `log-path` uses `captures: deny`.
- `deny.modules` is `[perl, lua, njs]`.
- `upstream-destination` and `resolver-not-allowed` refuse, with `upstreams.hostnames: list` and empty `upstreams.allow`, `upstreams.hostname_list` and `upstreams.resolvers`. So are refused, until the policy lists them: upstreams in `0.0.0.0/8`, loopback, private, shared (`100.64.0.0/10`) and link-local ranges, host names other than the config's own upstream blocks, a variable scheme such as `$scheme://` or any variable that can continue the host, OCSP stapling without a responder, and any `resolver`.
- `tls-floor` refuses with `tls.min: TLSv1.2` and `tls.require_upstream_verify` set. A protocol below TLSv1.2, set or left to the default of the oldest nginx release the directive tables cover, is refused, and so are weak ciphers, OpenSSL commands that change protocols or ciphers, and TLS upstreams without their `*_ssl_verify on`. The stock `nginx.conf` of Debian 12 and Ubuntu 22.04, which enables TLSv1 and TLSv1.1, is refused.
- `max_risk` is `low`, so every rule above low risk refuses, including the medium-risk gixy-style rules. The low-risk gixy-style rules still warn.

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
| `VariablePrefix` | `rules.shared-variable-definition.prefix`: the prefix every variable the file defines for the whole `http` block must start with. It must be unique to the app and not a prefix of another app's. When it is empty, those variables are not checked, and built-in variables are still refused. A leading `$` is ignored |
| `Sockets` | The names, addresses and ports every app shares, since nginx loads all of their files into one `http` block. See below |

Paths are resolved through symlinks. `serve-path` and `cache-path` use `mode: paths`, `read-path` uses `mode: caller-readable`, `include-not-allowed`, `autoindex-not-allowed`, the version-aware rules (`deprecated-directive`, `module-unavailable` and `nginx-version-cve`) and the resource rules (`zone-size`, `size-limit` and `timeout-range`) are off. `inherited-http-directive` refuses directives at the top level of the file that every other app's servers would inherit, `shared-variable-definition` refuses variables defined for the whole `http` block that are built-in or, with `VariablePrefix` set, do not start with it, and `listen-socket-option` refuses `listen` parameters that apply to every server on the same address and port, such as `proxy_protocol`, `backlog=` and `reuseport`.

### Sockets

`presets.Sockets` holds what both dokku presets need to keep one app's file from reaching other apps' servers. `listen-socket-option` always refuses `listen` parameters that apply to every server on the same address and port, `default_server` unless `AllowDefaultServer` is set, `ssl on`, unix sockets and host name addresses.

| Field | Used for |
|---|---|
| `RestrictServerNames` | Turns on `server-name-not-allowed` with `domains.allow` set to `ServerNames`. Without it, `server_name` is not checked |
| `ServerNames` | The `server_name` values the file may use. It must hold every name dokku renders for the app: its domains, its redirect sources, and the global domain when the app's own domains are disabled. With `RestrictServerNames` and no names, the file may use no `server_name`, as dokku renders none for an app without domains |
| `RestrictListen` | Adds a `listen` section made of the four lists below. Without it, addresses, ports, `ssl` and `http2` are not checked |
| `ListenAddresses` | `listen.addresses`: the addresses `listen` may name, such as dokku's bind addresses. With none, only the wildcard addresses. The wildcard addresses are allowed either way, since a server on them cannot take connections to an address another server names. So even with a bind address set by the operator, an app's config can listen on every address for its own servers |
| `ListenPorts` | `listen.ports`: the ports `listen` may use. With none, any port |
| `TLSPorts` | `listen.tls_ports`: the ports every app uses only for TLS, the only ports `listen` may use `ssl` on. It must hold every https and grpcs port |
| `H2CPorts` | `listen.h2c_ports`: the plain ports every app uses only for HTTP/2, where `listen` may also use `http2`, such as the grpc ports dokku renders `listen PORT http2;` for |
| `AllowDefaultServer` | Lets `listen` use `default_server` |

The rules ported from dokku are the only ones on in the dokku presets. Every other rule is off in both, since dokku's own checks have nothing like them and turning them on would refuse configs dokku accepts: the controller rules (`location-path-charset`, `control-character-in-value`, `value-blocklist`, `fragment-context`, `unknown-directive`, `module-not-allowed`), `upstream-destination` and `resolver-not-allowed`, since dokku's own template proxies to container addresses in private ranges, `tls-floor` and the gixy-style rules. `presets.DokkuPorted` lists the ported rules; any rule added to the catalog later is off in the dokku presets until it is ported or the preset sets it.

## dokku-openresty-include

`presets.DokkuOpenRestyInclude{...}.Policy()` checks an include file for the OpenResty proxy. Pass `Context: "server"` or `"location"`, the blocks dokku places include files in, and, when `AllowFragmentCaptures` is set, pass the app's other include files for the same block as `CaptureContext`, since their regexes set captures for this one. It has `AllowScripting`, `AllowVariablePaths`, `AllowFragmentCaptures`, `ReservedPrefixes`, `ReservedAllowed`, `VariablePrefix` and `Sockets` like `dokku-app`, and refuses the same `listen` parameters, and captures are refused in paths unless `AllowFragmentCaptures` is set.

Paths exist inside the proxy's container, so they are compared as text. Logs may only go to `/var/log/nginx`, and captures may not be used in log paths. `include` and `autoindex` are refused. `serve-path`, `read-path` and `cache-path` use `mode: deny`, so `root`, `alias`, `proxy_store`, `fastcgi_store`, `scgi_store` and `uwsgi_store` with any value but `off`, certificates, cache paths and the file paths `serve-path` checks are refused, and `include-arguments`, `include-path`, `alias-prefix-slash-mismatch`, the version-aware rules and the resource rules are off. `inherited-http-directive` is on, though it only finds something in a file checked with `Context: "http"`.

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
- `listen` parameters that apply to every server on the same address and port are refused: `proxy_protocol`, `bind`, `backlog=`, `rcvbuf=`, `sndbuf=`, `deferred`, `reuseport`, `fastopen=`, `so_keepalive=`, `ipv6only=`, `accept_filter=`, `setfib=` and `multipath`, and so are `default_server`, `ssl on`, `listen` on a unix socket and a host name as the listen address. With `Sockets.RestrictListen`, so are addresses, ports and the `ssl` and `http2` parameters outside the lists it holds. See [listen-socket-option](rules/listen-socket-option.md).
- With `Sockets.RestrictServerNames`, a `server_name` outside `Sockets.ServerNames` is refused, since nginx gives a name two servers share to the one it loaded first. See [server-name-not-allowed](rules/server-name-not-allowed.md).
- `map`, `geo`, `split_clients`, `json_set`, `perl_set`, `js_set`, `js_var` and `geoip2` entries may not define a built-in variable such as `$http_upgrade` or `$host`, and, with `VariablePrefix` set, a variable whose name does not start with it. Named regex groups follow the same rule, including group text inside a character class, a comment or a `\Q...\E` quote, and `auth_request_set` may not use the name of a built-in variable. See [shared-variable-definition](rules/shared-variable-definition.md).
- A `root` that requests with a uri not starting with `/` can reach, at the server level or in a regex or named location, must have its parent in a serve directory, so `root` naming a storage mount itself is refused there. The same goes for an `alias` without a trailing `/` in an exact, regex or named location outside a prefix location starting with `/`. See [serve-path](rules/serve-path.md).
- In `dokku-app`, directives at the top level of the file that server and location blocks inherit, such as `deny`, `auth_basic` and `resolver`, and directives outside the directive tables other than `server`, `upstream`, `include` and the http-only `geoip2`, are refused, since every other app's servers in the same `http` block would inherit them.

They allow some configs those checks refused:

- A redirect target such as `return 302 /../x`, which names no file on the host.
- Directives from modules outside the directive tables, such as `geoip2`, whose files dokku checked as reads. Their arguments are checked as uris instead, so a plain absolute file name passes.
