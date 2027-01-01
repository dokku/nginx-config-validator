# inherited-http-directive

Refuses directives at the top level of a file checked in the `http` block, with `Context: "http"`, that server and location blocks inherit. A file that is included into a shared `http` block, as dokku includes each app's `nginx.conf`, shares that block with every other file included there. nginx passes a directive set in the `http` block down to every `server` and `location` block in it that does not set its own, so `deny all;`, `auth_basic` or `resolver` at the top level of one app's file applies to every other app's servers too.

A directive is refused when the directive tables list it as an http directive that may be set in the `http` block and also in `server` or `location` blocks, or when it is not in the tables at all, since its contexts are not known and a module directive such as `subs_filter` or `auth_pam` is inherited the same way as `deny`. `server`, `upstream` and `include` are allowed, and so are directives outside the tables that `argkinds.yaml` marks with `http_main_only`, since their module only accepts them at the top level of the `http` block: `geoip2`. `geoip2_proxy` and `geoip2_proxy_recursive` are outside the tables and not marked, and are refused, since each is one setting for every `geoip2` lookup in the `http` block. Other directives that may only be set in the `http` block are allowed too, subject to the other rules: `map`, `geo`, `split_clients`, `limit_req_zone`, `limit_conn_zone`, the `*_cache_path` directives, `log_format`, `lua_shared_dict`, `js_shared_dict_zone` and the hash size settings. They are not inherited, but some of them still act on every server in the block: `map`, `geo`, `split_clients` and other directives that define a variable make that variable global to the `http` block, which [shared-variable-definition](shared-variable-definition.md) checks. Directives in a file included at the top level are checked the same way, and directives inside `server` blocks, and entries of `map`, `geo` and other value blocks, are not checked. A file checked in any other block is not checked, including one checked as the main config with its own `http` block.

The rule is off by default. The dokku presets turn it on.

| Risk | Default action |
|---|---|
| high | off |

## Examples

Refused, checked with `Context: "http"`:

```nginx
deny all;
auth_basic "closed";
resolver 127.0.0.11 valid=10s;
add_header X-Frame-Options DENY;
ssl_session_cache shared:app:1m;
subs_filter foo bar;
```

Allowed, checked with `Context: "http"`:

```nginx
upstream app-5000 { server 127.0.0.1:5000; }
map $http_upgrade $connection_upgrade { default upgrade; '' close; }
limit_req_zone $binary_remote_addr zone=app:1m rate=1r/s;
log_format app '$remote_addr $request';
server {
  server_name app.example.com;
  deny all;
  auth_basic "closed";
  resolver 127.0.0.11 valid=10s;
}
```
