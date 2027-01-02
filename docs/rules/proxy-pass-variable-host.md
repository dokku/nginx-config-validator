# proxy-pass-variable-host

Reports a variable in the host part of a `*_pass` target, such as `proxy_pass http://$host`, since the variable's value then chooses where nginx connects. The host part runs to the first `/` or `?`, to `$uri`, `$document_uri` or `$request_uri`, or to `$is_args`, so `proxy_pass http://backend$is_args$args` is not reported. A `*_pass` in an `internal` location is not reported, since clients cannot reach it directly, as in gixy's SSRF check. A variable after the port's `:` is not reported, except in a `unix:` socket path. The rule does not follow `set`, so a variable the config sets to a fixed value, as in `set $upstream "app-5000"; proxy_pass http://$upstream;`, is still reported; name the upstream in the target instead, or set `rules.proxy-pass-variable-host.action` to `off`. It is one of the gixy-style checks, which report config mistakes rather than policy violations: they warn by default, and refuse only when the policy says so or their risk is above `max_risk`. The dokku presets turn it off.

| Risk | Default action |
|---|---|
| medium | warn |

## Examples

Warned:

```nginx
proxy_pass http://$http_x_backend;
proxy_pass $target;
fastcgi_pass $fpm;
```

Allowed:

```nginx
proxy_pass http://127.0.0.1:$port;
proxy_pass http://app$request_uri;
```
