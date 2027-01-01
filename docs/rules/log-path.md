# log-path

Checks `access_log` and `error_log` files, and the `pid` and `lock_file` files nginx writes at startup. A file must lie strictly inside `paths.log`, not be the directory itself. `off`, `stderr`, `syslog:`, `memory:`, `/dev/null`, `/dev/stdout` and `/dev/stderr` are always allowed.

Variables are allowed whatever `allow.variable_paths` says, but the literal directory before the first variable must be inside `paths.log`, and every variable must be safe: see [variables in paths](../variables.md).

| Risk | Default action |
|---|---|
| high | refuse |

## Options

| Option | Values | Default | Meaning |
|---|---|---|---|
| `captures` | allow, deny | `allow` | `deny` refuses regex captures in log paths |

## Examples

Refused:

```nginx
access_log /etc/cron.d/x;
access_log /var/log/nginx$host/x;
```

Allowed:

```nginx
access_log /var/log/nginx/app/$host.log;
error_log stderr;
```
