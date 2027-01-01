# serve-path

Checks files nginx opens while handling requests: `root`, `alias` and the `*_store` paths, plus every other file path that no other path rule covers, such as `if (-f ...)` tests and the `SCRIPT_FILENAME` and `PATH_TRANSLATED` values of `fastcgi_param`, `uwsgi_param` and `scgi_param`.

In `paths` mode a value must stay inside `paths.serve` (the directory itself counts) once its variables are filled in: see [variables in paths](../variables.md). The `*_param` values are opened by the backend, often in another container, so they are always compared as text. An alias without a trailing `/` in a prefix location must have its parent inside `paths.serve`, since the prefix also matches longer names, and so must one in a regex location that a `try_files` applies to, since `try_files` appends the uri there.

nginx drops a trailing `/` from `root` and appends the uri to it as text, and an internal redirect, such as one a backend asks for with `X-Accel-Redirect`, can set a uri that does not start with `/`. With `root /srv/app` at the server level, `X-Accel-Redirect: -other/secret` serves `/srv/app-other/secret`. So a `root` at the http or server level, or in a regex, named or `if` location outside a prefix location, must have its parent inside `paths.serve`: use a directory below an allowed one, or set the `root` in a prefix or exact location whose name starts with `/`, which only such uris reach. `root` and `alias` may not start with `$document_root` or `$realpath_root`, which hold the root itself. Relative paths are refused.

| Risk | Default action |
|---|---|
| high | refuse |

## Options

| Option | Values | Default | Meaning |
|---|---|---|---|
| `mode` | paths, deny | `paths` | `paths` contains values in `paths.serve`; `deny` allows only `off` |

## Examples

Refused, with `paths.serve` set to `/srv/app`:

```nginx
root /etc;
server { root /srv/app; }
location ~ \.css$ { root /srv/app; }
location ~ ^/s/ { alias /srv/app; try_files $uri =404; }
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
