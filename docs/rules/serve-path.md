# serve-path

Checks files nginx opens while handling requests: `root`, `alias` and the `*_store` paths, plus every other file path that no other path rule covers, such as `if (-f ...)` tests and the `SCRIPT_FILENAME` and `PATH_TRANSLATED` values of `fastcgi_param`, `uwsgi_param` and `scgi_param`.

In `paths` mode a value must stay inside `paths.serve` (the directory itself counts) once its variables are filled in: see [variables in paths](../variables.md). The `*_param` values are opened by the backend, often in another container, so they are always compared as text. An alias without a trailing `/` must have its parent inside `paths.serve` wherever nginx can append text to it that does not start with `/`: in a prefix location, since the prefix also matches longer names; in an exact location, since `try_files` removes the location name from a value and appends the rest, as in `location = /t { alias /srv/app; try_files $uri-other/x =404; }`; and in a regex, named or other location outside a prefix or exact location starting with `/`, where a `try_files` in it or in a nested location appends a uri that need not start with `/`. An alias naming a file, such as `alias /srv/app/app.css`, has its parent inside and passes.

nginx drops a trailing `/` from `root` and appends the uri to it as text, and an internal redirect, such as one a backend asks for with `X-Accel-Redirect`, can set a uri that does not start with `/`. With `root /srv/app` at the server level, `X-Accel-Redirect: -other/secret` serves `/srv/app-other/secret`. So a `root` at the http or server level, or in a regex, named or `if` location outside a prefix or exact location starting with `/`, must have its parent inside `paths.serve`. Use a directory below an allowed one, or set the `root` in a prefix or exact location whose name starts with `/`, which only such uris reach. nginx drops only one trailing `/`, so `root /srv/app//` passes.

`root` and `alias` may not start with `$document_root` or `$realpath_root`, which hold the root itself. Relative paths are refused.

A server or location without a `root` or `alias` uses nginx's compiled-in default root, `html` under the prefix, which is judged as an explicit `root html` would be: refused, as a relative path. This applies to a whole config, and to a fragment when the `outer-root` option is `none`. A location with no `root` or `alias` set for it, at its own level or above, is refused when it serves files: when it has `try_files`, or none of the directives that give it a handler serving no file, the `*_pass` directives, `return`, `content_by_lua*`, `js_content`, `perl`, `empty_gif`, `stub_status` and the `echo` module's content directives. A location with `limit_except` serves files for the methods it limits, whose requests use the `limit_except` block's settings, unless its handler is one nginx copies into that block, `proxy_pass`, `fastcgi_pass`, `uwsgi_pass`, `scgi_pass`, `grpc_pass` or `tunnel_pass`, or the block sets a handler itself: a `return` or any other handler in the location does not apply to those requests. A server with no `root` is refused unless the requests no location takes are all handled: by a `location /`, `location ^~ /` or a regex location that matches every uri, one of `.`, `^`, `.*`, `^.*`, `(.*)` and `^(.*)` after `~` or `~*`, by a `return`, or by a `rewrite` with one of those regexes that redirects every request, such as `rewrite ^ https://example.com$request_uri permanent;`. A regex anchored with `$`, such as `^(.*)$`, does not count, since without multiline mode it does not match a uri holding a decoded line feed, such as `/a%0Ab`. Access directives such as `deny all` do not count either, since nginx skips them for subrequests, such as an SSI `include virtual` or `ngx.location.capture`, and a `satisfy any` inherited from an enclosing block can let a request through on another check. An exemption only counts when it holds for every request nginx can route to the block, subrequests and inherited settings included. A server-level `try_files` only applies to requests no location takes, so it does not change this. A `return`, or a redirecting `rewrite`, only counts when nothing before it at the same level, included files' statements included, can stop the rewrite directives: `break`, a `rewrite` with the `break` flag, at the server level also one with the `last` flag, or an `if` holding one of those. nginx then skips the `return` and serves the request from the root, as in `location / { rewrite ^ /x break; return 404; }`. In a location, `rewrite ... last` moves the request to the location its new uri picks, which is judged on its own. A value starting with `$document_root` or `$realpath_root` is refused where no `root` or `alias` is set for it, and at the `http` level when a server or location in that block has none, since they inherit the value.

A known gap: a `location /` only takes uris starting with `/`. An internal redirect to a uri without one, such as `X-Accel-Redirect: x` from a proxied backend or a server-level `rewrite ^/(.*)$ $1 last;`, is served from the server's root, so in a server without a `root` from `<prefix>html` followed by the uri. nginx refuses `..` in it, so only files under names starting with `<prefix>html` can be reached. The rule does not refuse every server without a `root` that proxies, which would refuse most configs.

In a fragment the root comes from the config around it, even for one checked as the inside of an `http` block, so the default root is only judged there with `outer-root` set to `none`, which says the blocks around the fragment set no root. A `root` at the top of a fragment counts for everything in it. In `server` and `location` fragments the enclosing block itself is never judged, so a `server` fragment holding only `index index.html;` is not refused, even with `none`. The `standard`, `strict` and dokku presets leave it at `unknown`, since they check fragments whose surrounding config may set a root.

| Risk | Default action |
|---|---|
| high | refuse |

## Options

| Option | Values | Default | Meaning |
|---|---|---|---|
| `mode` | paths, deny | `paths` | `paths` contains values in `paths.serve`; `deny` allows only `off`, also for `proxy_store`, `fastcgi_store`, `scgi_store` and `uwsgi_store`, whose `on` saves responses under the root |
| `runtime-files` | serve, log | `serve` | `log` judges the `pid` and `lock_file` files nginx writes at startup like log files in `paths` mode: strictly inside `paths.log`, instead of in `paths.serve` |
| `runtime-dirs` | a list of absolute directories other than `/`, refused by policy validation otherwise | none | in `paths` mode, `pid` and `lock_file` must be strictly inside one of them, instead of in `paths.serve` or `paths.log`; when set, `runtime-files` is not used |
| `outer-root` | unknown, none | `unknown` | `none` says the blocks around a checked fragment set no root, so servers and locations in `http`, `server` and `location` fragments are judged for nginx's default root as in a whole config |

## Examples

Refused, with `paths.serve` set to `/srv/app`:

```nginx
root /etc;
http { server { location /files/ { } } }
server { root /srv/app; }
location ~ \.css$ { root /srv/app; }
location ~ ^/s/ { alias /srv/app; }
location /x/ { alias /srv/app$host/x/; }
if (-f /home/otherapp/.env) { return 403; }
```

Allowed:

```nginx
server { root /srv/app/public; }
location / { root /srv/app; }
location /static/ { alias /srv/app/static/; }
fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
```
