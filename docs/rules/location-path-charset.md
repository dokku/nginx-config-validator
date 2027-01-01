# location-path-charset

Refuses prefix and exact `location` paths that do not match `^/[A-Za-z0-9._/-]*$`, following ingress-nginx's path type check. Regex locations are left to `unsafe-regex-capture`, and named locations are not checked. The `strict` preset turns it on.

| Risk | Default action |
|---|---|
| medium | off |

## Examples

Refused:

```nginx
location "/a b" { }
location = /a%2e { }
location ^~ /a*b { }
```

Allowed:

```nginx
location /static/v1.2_x-y/ { }
location = /favicon.ico { }
location ~ ^/(a|b)$ { }
```
