# unsafe-regex-capture

Refuses regex captures in paths unless every regex in the config that sets that capture keeps it inside one segment that is never `.` or `..`. nginx sets captures from whichever regex matched last, so all of them must agree. Regexes from `location`, `if`, `rewrite`, `server_name`, `map` keys, `proxy_redirect` and `proxy_cookie_*` count, across every included file and the capture context.

When the check sees only a fragment, any context other than `main`, every capture is unsafe unless the policy sets `allow.fragment_captures`. Evaluating a `map` sets the captures from its own regex, and a map in another config nginx loads into the same block can run inside this config's requests without this config naming it: through a `limit_req` zone, `log_format` or `upstream` it shares, through a variable it reads, or through `limit_req`, `auth_basic`, `proxy_set_header`, `access_log` and other directives that config sets at `http` level and every server inherits. Set `allow.fragment_captures` only when every other config nginx loads into the same block is trusted, or passed as capture context so its regexes count.

Only regex syntax that Go and PCRE read the same way is judged: literals, escaped punctuation, character classes with literal members and ranges, `(...)` and `(?:...)` groups, alternation, `*`, `+`, `?`, `{n}`, `{n,}`, `{n,m}`, `^` and `$`. A regex with anything else, `.` included, makes its captures unsafe, and a regex Go cannot parse makes every capture unsafe. `$0` is never safe.

| Risk | Default action |
|---|---|
| high | refuse |

## Examples

Refused:

```nginx
location ~ ^/s/(.*)$ { alias /srv/app/$1; }
location ~ ^/s/([a-z.]+)$ { alias /srv/app/$1; }
location ~ ^/s/([a-z]+)$ { alias /srv/app/$1; }  # in a fragment, without allow.fragment_captures
```

Allowed in a full config, or in a fragment with `allow.fragment_captures`:

```nginx
location ~ ^/s/([a-z0-9_-]+)$ { alias /srv/app/$1; }
```
