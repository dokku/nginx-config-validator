# timeout-range

Refuses timeouts outside the range the policy sets for their directive. A very long timeout lets slow clients or upstreams hold connections, and a very short one drops requests that would have finished.

Each timeout must be within `limits.timeouts.<directive>`, whose `min` and `max` are inclusive and either may be left out. A key may be any directive in the directive tables that nginx reads with `ngx_conf_set_msec_slot` or `ngx_conf_set_sec_slot`, and `keepalive_timeout`; another key is a policy error. That covers, among others, the `*_read_timeout`, `*_send_timeout` and `*_connect_timeout` directives of the proxy, FastCGI, uwsgi, SCGI, gRPC and memcached modules, `client_body_timeout`, `client_header_timeout`, `send_timeout`, `lingering_timeout`, `resolver_timeout`, and `proxy_timeout` in `stream`. Only directives with an entry are checked.

Only the first time of `keepalive_timeout` is checked; its second sets the `Keep-Alive` response header. Directives inside `upstream` blocks are not checked, including `keepalive_timeout` and `keepalive_time`, which there apply to connections to the upstream servers, different settings from `keepalive_timeout` and `keepalive_time` in `http`, `server` and `location`.

Many directives read `0` as no limit, such as `lua_socket_keepalive_timeout` and the `*_next_upstream_timeout` directives, so under a `max`, `0` is refused for every directive except those where it is a real value: `keepalive_timeout`, where it turns keep-alive connections off, and `auth_delay`, `keepalive_min_timeout` and `smtp_greeting_delay`, where it is the default of no delay.

Times are read as nginx reads them: `60` is 60 seconds, units may be combined from largest to smallest, as in `1h30m` or `"1m 30s"`, and `y` and `M` are refused for directives kept in milliseconds, as `ms` is for directives kept in seconds, such as `ssl_session_timeout`. Policy bounds accept every unit.

A time with a variable, or one the rule cannot read, is refused when a range applies to it, since it cannot be checked.

Without `limits.timeouts`, the default, the rule finds nothing. A directive with no entry in it is not checked. The presets do not set it.

```yaml
limits:
  timeouts:
    proxy_read_timeout: {min: 1s, max: 1h}
    client_header_timeout: {min: 5s, max: 60s}
```

| Risk | Default action |
|---|---|
| low | refuse |

## Examples

Refused, with the limits above:

```nginx
proxy_read_timeout 2h;
client_header_timeout 1ms;
proxy_read_timeout $timeout;
```

Allowed, with the limits above:

```nginx
proxy_read_timeout 60s;
client_header_timeout 60;
```
