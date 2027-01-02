# serve-path

Checks files nginx opens while handling requests: `root`, `alias` and the `*_store` paths, plus every other file path that no other path rule covers, such as `if (-f ...)` tests and the `SCRIPT_FILENAME` and `PATH_TRANSLATED` values of `fastcgi_param`, `uwsgi_param` and `scgi_param`.

In `paths` mode a value must stay inside `paths.serve` (the directory itself counts) once its variables are filled in: see [variables in paths](../variables.md). The `*_param` values are opened by the backend, often in another container, so they are always compared as text. An alias without a trailing `/` must have its parent inside `paths.serve` wherever nginx can append text to it that does not start with `/`: in a prefix location, since the prefix also matches longer names; in an exact location, since `try_files` removes the location name from a value and appends the rest, as in `location = /t { alias /srv/app; try_files $uri-other/x =404; }`; and in a regex, named or other location outside a prefix or exact location starting with `/`, where a `try_files` in it or in a nested location appends a uri that need not start with `/`. An alias naming a file, such as `alias /srv/app/app.css`, has its parent inside and passes.

nginx drops a trailing `/` from `root` and appends the uri to it as text, and an internal redirect, such as one a backend asks for with `X-Accel-Redirect`, can set a uri that does not start with `/`. With `root /srv/app` at the server level, `X-Accel-Redirect: -other/secret` serves `/srv/app-other/secret`. So a `root` at the http or server level, or in a regex, named or `if` location outside a prefix or exact location starting with `/`, must have its parent inside `paths.serve`. Use a directory below an allowed one, or set the `root` in a prefix or exact location whose name starts with `/`, which only such uris reach. nginx drops only one trailing `/`, so `root /srv/app//` passes.

`root` and `alias` may not start with `$document_root` or `$realpath_root`, which hold the root itself. Relative paths are refused.

| Risk | Default action |
|---|---|
| high | refuse |

## Options

| Option | Values | Default | Meaning |
|---|---|---|---|
| `mode` | paths, deny | `paths` | `paths` contains values in `paths.serve`; `deny` allows only `off`, also for `proxy_store`, `fastcgi_store`, `scgi_store` and `uwsgi_store`, whose `on` saves responses under the root |
| `runtime-files` | serve, log | `serve` | `log` judges the `pid` and `lock_file` files nginx writes at startup like log files in `paths` mode: strictly inside `paths.log`, instead of in `paths.serve` |
| `runtime-dirs` | a list of absolute directories, refused by policy validation otherwise | none | in `paths` mode, `pid` and `lock_file` must be strictly inside one of them, instead of in `paths.serve` or `paths.log`; when set, `runtime-files` is not used |

## Examples

Refused, with `paths.serve` set to `/srv/app`:

```nginx
root /etc;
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
