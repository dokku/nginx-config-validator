# unsafe-regex-capture

Refuses regex captures in paths unless every regex in the config that sets that capture keeps it inside one segment that is never `.` or `..`. nginx sets captures from whichever regex matched last, so all of them must agree. Regexes from `location`, `if`, `rewrite`, `server_name`, `map` keys, `proxy_redirect` and `proxy_cookie_*` count, across every included file and the capture context.

`map` blocks are shared by every config nginx loads, and evaluating a map sets the captures from its own regex. So a config that reads any variable other than one of nginx's fixed built-in variables has no safe captures: a map in another config may define that variable, or take over one this config defines with `set` or `map`, since nginx lets them replace each other. Header, argument and cookie variables such as `$http_x_custom` count as not fixed, since a map may define those names too, and so do built-in variables `set` may change, such as `$args`. The variable a `set`, `map`, `geo` or `split_clients` defines is not counted as read. The built-in variables are the ones the nginx releases from `nginx.min` on all define, with no optional module left out of the build, so a variable of a module missing from the build counts as fixed although a map could define it.

Only regex syntax that Go and PCRE read the same way is judged: literals, escaped punctuation, character classes with literal members and ranges, `(...)` and `(?:...)` groups, alternation, `*`, `+`, `?`, `{n}`, `{n,}`, `{n,m}`, `^` and `$`. A regex with anything else, `.` included, makes its captures unsafe, and a regex Go cannot parse makes every capture unsafe. `$0` is never safe.

| Risk | Default action |
|---|---|
| high | refuse |

## Examples

Refused:

```nginx
location ~ ^/s/(.*)$ { alias /srv/app/$1; }
location ~ ^/s/([a-z.]+)$ { alias /srv/app/$1; }
location ~ ^/s/([a-z]+)$ { set $t $http_x_custom; alias /srv/app/$1; }
```

Allowed:

```nginx
location ~ ^/s/([a-z0-9_-]+)$ { alias /srv/app/$1; }
```
