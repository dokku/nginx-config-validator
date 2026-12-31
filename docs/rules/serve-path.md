# serve-path

Checks files nginx opens while handling requests: `root`, `alias` and the `*_store` paths, plus every other file path that no other path rule covers, such as `if (-f ...)` tests and the `SCRIPT_FILENAME` and `PATH_TRANSLATED` values of `fastcgi_param`, `uwsgi_param` and `scgi_param`.

In `paths` mode a value must stay inside `paths.serve` (the directory itself counts) once its variables are filled in: see [variables in paths](../variables.md). The `*_param` values are opened by the backend, often in another container, so they are always compared as text. An alias without a trailing `/` in a prefix location must have its parent inside `paths.serve`, since the prefix also matches longer names. `root` and `alias` may not start with `$document_root` or `$realpath_root`, which hold the root itself. Relative paths are refused.

| Risk | Default action |
|---|---|
| high | refuse |

## Options

| Option | Values | Default | Meaning |
|---|---|---|---|
| `mode` | paths, deny | `paths` | `paths` contains values in `paths.serve`; `deny` allows only `off` |

## Examples

Refused:

```nginx
root /etc;
location /x/ { alias /srv/app$host/x/; }
if (-f /home/otherapp/.env) { return 403; }
```

Allowed:

```nginx
root /srv/app;
location /static/ { alias /srv/app/static/; }
fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
```
