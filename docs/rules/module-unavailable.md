# module-unavailable

Warns about directives from modules that the distro set in `nginx.distro` does not package. It does nothing when `nginx.distro` is not set.

The distro table, `data/distros.json`, covers `ubuntu-22.04`, `ubuntu-24.04`, `ubuntu-26.04`, `debian-12` and `debian-13`. It counts only the distro's own archives: Ubuntu main and universe, and Debian main. A module counts when any nginx package there builds it in or ships it as a dynamic module. A daily CI job rebuilds the table from each distro's container.

A directive defined by several modules, such as `proxy_pass` in `http_proxy` and `stream_proxy`, is judged by the definitions for the block it is in: `http`, `stream`, `mail` or the main level. Directives outside the directive tables are left to other rules.

`nginx.distro` also sets `nginx.min` and `nginx.max` to the releases the distro packages, so it may not be set together with `nginx.min`, `nginx.max` or `nginx.modules`.

| Risk | Default action |
|---|---|
| low | warn |

The risk is always `low`, so a `max_risk` ceiling never makes it refuse.

## Examples

Warned with `nginx.distro: ubuntu-22.04`, which has no Lua module:

```nginx
location / {
    content_by_lua_block { ngx.say("hi") }
}
```

Allowed with `nginx.distro: debian-13`:

```nginx
location / {
    content_by_lua_block { ngx.say("hi") }
}
```
