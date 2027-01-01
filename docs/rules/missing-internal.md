# missing-internal

Reports a location in the same server whose prefix or exact path is the target of an `error_page`, when it has no `internal`, since clients can then request the error page directly. Each location is reported once. Named locations, redirect targets and targets with variables are not checked. An `error_page` at `http` level is inherited by every server, but only locations outside servers are checked for it, so its targets are not matched against the servers' locations. semgrep's rule of a similar name is about `proxy_pass` with variables in a location that is not internal; this rule is not. It is one of the gixy-style checks, which report config mistakes rather than policy violations: they warn by default, and refuse only when the policy says so or their risk is above `max_risk`. The dokku presets turn it off.

| Risk | Default action |
|---|---|
| low | warn |

## Examples

Warned:

```nginx
error_page 404 /404.html;
location /404.html { root /srv/errors; }
```

Allowed:

```nginx
error_page 404 /404.html;
location /404.html { root /srv/errors; internal; }
```
