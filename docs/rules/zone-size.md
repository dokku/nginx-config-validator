# zone-size

Refuses shared memory zones larger than the policy allows. nginx allocates every zone when it loads the config and keeps it for every worker, so one config's zones take memory from every other config nginx loads.

A zone is the size in:

- `keys_zone=NAME:SIZE` of `proxy_cache_path`, `fastcgi_cache_path`, `scgi_cache_path` and `uwsgi_cache_path`
- `zone=NAME:SIZE` of `limit_req_zone` and `limit_conn_zone`, in `http` and `stream`
- each `shared:NAME:SIZE` parameter of `ssl_session_cache`, in `http`, `stream` and `mail`, and of `ssl_ocsp_cache`. Its other parameters, `off`, `none` and `builtin[:N]`, are not zones
- `zone NAME SIZE` inside `upstream`, in `http` and `stream`. `zone NAME` without a size declares no memory of its own
- `zone=NAME:SIZE` of `sticky learn`
- `lua_shared_dict NAME SIZE`
- `js_shared_dict_zone zone=NAME:SIZE`

This list was checked against the calls to `ngx_shared_memory_add` in nginx's source and in the third-party modules the directive tables are generated from.

Each zone's size must not exceed `limits.zones.<directive>`, keyed by the directive name, such as `limits.zones.limit_req_zone` or `limits.zones.zone`. The sum over the config's zones must not exceed `limits.zones_total`. A zone is counted once per directive and name with its largest size, so `ssl_session_cache shared:SSL:10m` repeated in several servers counts once. The total is reported at the zone that takes it over the limit.

A size with a variable, or one the rule cannot read, is refused when a limit applies to it, since it cannot be checked.

A directive outside the directive tables could declare a zone the rule does not know, so whenever `limits.zones_total` is set, [unknown-directive](unknown-directive.md) refuses, even when its action is `off`.

Without `limits.zones` and `limits.zones_total`, the default, the rule finds nothing. The presets set neither.

```yaml
limits:
  zones: {proxy_cache_path: 64m, limit_req_zone: 16m, limit_conn_zone: 16m, ssl_session_cache: 32m}
  zones_total: 128m
```

| Risk | Default action |
|---|---|
| medium | refuse |

## Examples

Refused, with the limits above:

```nginx
limit_req_zone $binary_remote_addr zone=one:32m rate=1r/s;
proxy_cache_path /var/cache/nginx/app keys_zone=app:100m;
lua_shared_dict cache $size;
```

Allowed, with the limits above:

```nginx
limit_req_zone $binary_remote_addr zone=one:10m rate=1r/s;
server {
    ssl_session_cache shared:SSL:10m;
}
server {
    ssl_session_cache shared:SSL:10m;
}
```
