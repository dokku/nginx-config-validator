# size-limit

Refuses sizes larger than `limits.sizes` allows for their directive, and caches larger in total than `limits.cache_max_size_total`. Only directives with an entry in `limits.sizes` are capped: a buffer set by a directive without one, or left at nginx's default, is not checked, so list every directive that should be bounded. A limit on `proxy_buffers` does not cap `fastcgi_buffers`, `uwsgi_buffers` or `scgi_buffers`.

A key of `limits.sizes` may be any directive in the directive tables that nginx reads with `ngx_conf_set_size_slot`, `ngx_conf_set_off_slot` or `ngx_conf_set_bufs_slot`, in whatever block it is in except `upstream`, whose directives are not checked. That covers, among others, `client_max_body_size`, `client_body_buffer_size`, `large_client_header_buffers` and the `*_buffer_size`, `*_buffers` and `*_busy_buffers_size` directives of the proxy, FastCGI, uwsgi and SCGI modules, `grpc_buffer_size`, and `proxy_buffer_size` in `stream`. Another key is a policy error.

- A directive read as buffers, such as `proxy_buffers 8 4k` or `large_client_header_buffers 4 8k`, is capped at the number of buffers times their size.
- `client_max_body_size 0` turns off nginx's limit on request bodies, so it is refused when a limit is set. Many other directives also read `0` as no limit, such as `sendfile_max_chunk`, `srcache_store_max_size` and the `*_limit_rate` directives, so `0` is refused for every capped directive except those where it is a real value: `proxy_max_temp_file_size`, `fastcgi_max_temp_file_size`, `uwsgi_max_temp_file_size` and `scgi_max_temp_file_size`, where it turns temporary files off, and `postpone_output`, `read_ahead`, `send_lowat`, `proxy_send_lowat`, `fastcgi_send_lowat`, `tunnel_send_lowat` and `lua_socket_send_lowat`, where it turns the setting off.
- The `max_size=` parameter of `proxy_cache_path`, `fastcgi_cache_path`, `scgi_cache_path` and `uwsgi_cache_path` must not exceed `limits.sizes.max_size`, and the sum of `max_size=` over the config must not exceed `limits.cache_max_size_total`. When either is set, a cache path without `max_size=` is refused, since nginx then lets the cache grow without limit. The total is reported at the cache that takes it over the limit.

A size or number with a variable, or one the rule cannot read, is refused when a limit applies to it, since it cannot be checked.

Without `limits.sizes` and `limits.cache_max_size_total`, the default, the rule finds nothing. The presets set neither.

```yaml
limits:
  sizes: {client_max_body_size: 100m, proxy_buffers: 4m, uwsgi_buffers: 4m, max_size: 1g}
  cache_max_size_total: 2g
```

| Risk | Default action |
|---|---|
| medium | refuse |

## Examples

Refused, with the limits above:

```nginx
client_max_body_size 0;
client_max_body_size 1g;
proxy_buffers 16 512k;
uwsgi_buffers 1024 1m;
proxy_cache_path /var/cache/nginx/app keys_zone=app:10m;
proxy_cache_path /var/cache/nginx/big keys_zone=big:10m max_size=10g;
```

Allowed, with the limits above:

```nginx
client_max_body_size 100m;
proxy_buffers 8 512k;
proxy_cache_path /var/cache/nginx/app keys_zone=app:10m max_size=1g;
```
