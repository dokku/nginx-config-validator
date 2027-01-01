# host-spoofing

Reports `$http_host`, the Host header as the client sent it, in `proxy_set_header Host` or in a redirect target of `return`, `rewrite` or `error_page`. Use `$host`, which nginx checks and falls back to the server name for. It is one of the gixy-style checks, which report config mistakes rather than policy violations: they warn by default, and refuse only when the policy says so or their risk is above `max_risk`. The dokku presets turn it off.

| Risk | Default action |
|---|---|
| low | warn |

## Examples

Warned:

```nginx
proxy_set_header Host $http_host;
return 301 https://$http_host$request_uri;
```

Allowed:

```nginx
proxy_set_header Host $host;
return 301 https://$host$request_uri;
```
