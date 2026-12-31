# cache-path

Checks the `*_cache_path` and `*_temp_path` directories, which nginx creates. A directory must lie strictly inside `paths.cache` and may not use variables. The first argument of a `*_cache_path` is the directory even when it looks like a parameter, such as `levels=/x`.

| Risk | Default action |
|---|---|
| high | refuse |

## Options

| Option | Values | Default | Meaning |
|---|---|---|---|
| `mode` | paths, deny | `paths` | `paths` contains values in `paths.cache`; `deny` refuses every cache directive |

## Examples

Refused:

```nginx
proxy_cache_path /etc/sudoers.d keys_zone=x:1m;
```

Allowed:

```nginx
proxy_cache_path /var/cache/nginx/app keys_zone=app:10m;
```
