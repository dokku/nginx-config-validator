# unsafe-regex-capture

Refuses regex captures in paths unless every regex in the config that sets that capture keeps it inside one segment that is never `.` or `..`. nginx sets captures from whichever regex matched last, so all of them must agree. Regexes from `location`, `if`, `rewrite`, `server_name`, `map` keys, `proxy_redirect` and `proxy_cookie_*` count, across every included file and the capture context.

Only regex syntax that Go and PCRE read the same way is judged: literals, escaped punctuation, character classes with literal members and ranges, `(...)` and `(?:...)` groups, alternation, `*`, `+`, `?`, `{n}`, `{n,}`, `{n,m}`, `^` and `$`. A regex with anything else, `.` included, makes its captures unsafe, and a regex Go cannot parse makes every capture unsafe. `$0` is never safe.

| Risk | Default action |
|---|---|
| high | refuse |

## Examples

Refused:

```nginx
location ~ ^/s/(.*)$ { alias /srv/app/$1; }
location ~ ^/s/([a-z.]+)$ { alias /srv/app/$1; }
```

Allowed:

```nginx
location ~ ^/s/([a-z0-9_-]+)$ { alias /srv/app/$1; }
```
