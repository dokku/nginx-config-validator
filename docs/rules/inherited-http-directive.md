# inherited-http-directive

A directive is refused when the directive tables list it as an http directive that may be set in the `http` block and also in `server` or `location` blocks, or when it is not in the tables at all, since its contexts are not known and a module directive such as `subs_filter` or `auth_pam` is inherited the same way as `deny`. `server`, `upstream` and `include` are allowed, and so are directives outside the tables that `argkinds.yaml` marks with `http_main_only`, since their module only accepts them at the top level of the `http` block: `geoip2`. Other directives that may only be set in the `http` block are allowed too, subject to the other rules: `map`, `geo`, `split_clients`, `limit_req_zone`, `limit_conn_zone`, the `*_cache_path` directives, `log_format`, `lua_shared_dict`, `js_shared_dict_zone` and the hash size settings. They are not inherited, but some of them still act on every server in the block: `map`, `geo`, `split_clients` and other directives that define a variable make that variable global to the `http` block, which `shared-variable-definition` checks. Directives in a file included at the top level are checked the same way, and directives inside `server` blocks, and entries of `map`, `geo` and other value blocks, are not checked. A file checked in any other block is not checked, including one checked as the main config with its own `http` block.

A directive is refused when the directive tables list it as an http directive that may be set in the `http` block and also in `server` or `location` blocks. Directives that may only be set in the `http` block are allowed, since nothing inherits them: `server`, `upstream`, `map`, `geo`, `split_clients`, `limit_req_zone`, `limit_conn_zone`, the `*_cache_path` directives, `log_format`, `lua_shared_dict`, `js_shared_dict_zone` and the hash size settings, subject to the other rules. Directives in a file included at the top level are checked the same way, and directives inside `server` blocks, and entries of `map`, `geo` and other value blocks, are not checked. Directives outside the tables are not known to be inherited and are allowed. A file checked in any other block is not checked, including one checked as the main config with its own `http` block.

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
