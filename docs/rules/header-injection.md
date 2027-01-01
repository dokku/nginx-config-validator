# header-injection

Reports `add_header` and `proxy_set_header` values, `return` redirect targets, `rewrite` replacements and `*_pass` targets that use `$uri` or `$document_uri`, which hold the decoded request uri, so `%0A` in a request becomes a line feed in the header or in the request line nginx sends upstream. Regex captures are reported when a regex nginx matches against the decoded uri sets them and the captured group can hold a line feed: an enclosing regex location, a `rewrite` in an enclosing block, or an enclosing `if` on `$uri` or `$document_uri`. `.` does not match a line feed, so `(.+)` is not reported, while `([^/]+)` is. The numbered captures of a regex Go cannot parse count as ones that can. It only looks for a line feed (`%0A`), not a carriage return (`%0D`), which `.` matches, so `(.+)` stays unreported. It is one of the gixy-style checks, which report config mistakes rather than policy violations: they warn by default, and refuse only when the policy says so or their risk is above `max_risk`. The dokku presets turn it off.

| Risk | Default action |
|---|---|
| medium | warn |

## Examples

Warned:

```nginx
location / { add_header X-Uri $uri; }
location ~ ^/r/([^/]+)$ { return 302 https://example.com/$1; }
```

Allowed:

```nginx
location / { add_header X-Uri $request_uri; }
location ~ ^/r/(.+)$ { return 302 https://example.com/$1; }
```
