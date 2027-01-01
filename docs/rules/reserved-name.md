# reserved-name

Refuses upstream and shared memory zone names that start with a prefix in the rule's `prefixes` option, both where a config declares them and where it refers to them, so a config cannot declare or use a name its caller keeps for its own upstreams and zones. The `allowed` option holds the caller's own upstream names, such as the ones its template renders for this config. A config may refer to them, declare an `upstream` block named with one, and declare a `zone` with the same name inside that block. Any other declaration of an allowed name, such as a `limit_req_zone`, a cache, a shared session cache, a shared dict, or an upstream `zone` in a block with another name, is still refused, and `allowed` does not apply to references to zones. With no prefixes set, the default, the rule finds nothing.

nginx keeps one list of shared memory zones for all of its config, whatever directive or block declares them, and fails to load a config that declares a zone name twice for different uses. It also keeps one list of upstream names in `http` and another in `stream`, and fails on an `upstream` block whose name is already taken. A reference reaches the upstream or zone of that name wherever it was declared, including in another file loaded into the same block.

The rule checks these declarations:

| Directive | Blocks | Name |
|---|---|---|
| `upstream` | `http`, `stream` | the block's name |
| `zone` | `upstream` in `http` and `stream` | `zone NAME [size]` |
| `sticky learn` | `upstream` in `http` | `zone=NAME:size` |
| `limit_req_zone` | `http` | `zone=NAME:size` |
| `limit_conn_zone` | `http`, `stream` | `zone=NAME:size` |
| `proxy_cache_path`, `fastcgi_cache_path`, `uwsgi_cache_path`, `scgi_cache_path` | `http` | `keys_zone=NAME:size` |
| `ssl_session_cache` | `http`, `stream`, `mail` | each `shared:NAME:size` |
| `ssl_ocsp_cache` | `http`, `stream` | `shared:NAME:size` |
| `lua_shared_dict` | `http`, `stream` | `lua_shared_dict NAME size` |
| `js_shared_dict_zone` | `http`, `stream` | `zone=NAME:size` |

And these references:

| Directive | Blocks | Name |
|---|---|---|
| `proxy_pass` | `http`, `stream` | the target's host |
| `grpc_pass`, `fastcgi_pass`, `uwsgi_pass`, `scgi_pass`, `memcached_pass`, `tunnel_pass`, `memc_pass`, `redis2_pass` | `http` | the target's host |
| `redis_pass` | `http` | the target's host |
| `limit_req` | `http` | `zone=NAME` |
| `limit_conn` | `http`, `stream` | `limit_conn NAME number` |
| `proxy_cache`, `fastcgi_cache`, `uwsgi_cache`, `scgi_cache` | `http` | the zone name |

A target's host is the text after any scheme such as `http://` and before any port, uri or query. A `unix:` target names no upstream. `tunnel_pass` with no target goes to `$host:$request_port`. `redis_pass` comes from the redis module that OpenResty bundles, which is not in the directive tables; the rule checks it by name.

Names are compared the way nginx compares them: zone names byte for byte, and upstream names ignoring the case of ASCII letters, so `DOKKU_app` matches the prefix `dokku_` in an `upstream` name or a `proxy_pass` host but not in a zone name. The same goes for `allowed`, whose entries match whole upstream names. A declared name ends at its first `:`. The key of `limit_req_zone` and `limit_conn_zone` and the path of a cache is not a name, even when it looks like `zone=...`.

nginx builds `*_pass` targets and the `*_cache` zone names from variables at run time, strips any scheme, and then looks up the upstream or zone of that name. So a target or cache name with a variable is refused when the literal text before the variable could be the start of a reserved name, or, for a target, when the variable can still be part of the scheme: `proxy_pass http://dokku_$app`, `proxy_pass http://$backend`, `proxy_pass http$x`, `proxy_pass http:/$x` and `proxy_cache $cache` are refused, and `proxy_pass http://app_$app` and `proxy_pass http://127.0.0.1:5000$request_uri` are allowed. `allowed` does not apply to them. Only a literal `:`, `/` or `?` ends the host, never a variable, since a variable can start with any text: even `$uri` can be set by an `X-Accel-Redirect` from the backend to a value without a leading `/`. So `proxy_pass http://dokku_app_5000$uri` and `proxy_pass http://dokku_app_5000$request_uri` are refused even when `dokku_app_5000` is allowed. `proxy_pass http://dokku_app_5000;` passes the request uri through unchanged, and `proxy_pass http://dokku_app_5000/$uri;` is allowed. [unix-socket-upstream](unix-socket-upstream.md) refuses a target whose scheme or host can be changed by a variable, for another reason, so `proxy_pass http://$backend` and `proxy_pass http$x` get a finding from both rules. It allows `proxy_pass http://dokku_$app`, which gets a finding from this rule only. nginx expands no variables in any other name here, so `$name` is checked as the text it is. Empty prefixes and allowed names are ignored.

Lua and njs code is not checked: with `allow.scripting` set, code can use any shared dict through `ngx.shared.NAME` and change any upstream through the `ngx.upstream` functions such as `set_peer_down`. [scripting-directive](scripting-directive.md) refuses that code unless `allow.scripting` is set.

| Risk | Default action |
|---|---|
| high | refuse |

## Options

| Option | Values | Default | Meaning |
|---|---|---|---|
| `prefixes` | list of strings | none | Name prefixes reserved for the caller |
| `allowed` | list of strings | none | Upstream names with a reserved prefix that the config may refer to, and declare as an upstream block with a zone of the same name |

```yaml
rules:
  reserved-name:
    prefixes: ["dokku_"]
    allowed: ["dokku_app_5000"]
```

## Examples

Refused, with `prefixes: ["dokku_"]` and `allowed: ["dokku_app_5000"]`:

```nginx
upstream dokku_other_5000 { server 127.0.0.1:5000; }
upstream app_5000 { zone dokku_other_5000 64k; server 127.0.0.1:5000; }
upstream app_5000 { zone dokku_app_5000 64k; server 127.0.0.1:5000; }
limit_req_zone $binary_remote_addr zone=dokku_app_5000:1m rate=1r/s;
limit_req_zone $binary_remote_addr zone=dokku_other:1m rate=1r/s;
ssl_session_cache shared:dokku_other:1m;
lua_shared_dict dokku_other 1m;
proxy_pass http://dokku_other_5000;
proxy_pass http://dokku_$arg_app;
proxy_pass http://dokku_app_5000$uri;
proxy_pass http$arg_scheme;
limit_req zone=dokku_other;
limit_req zone=dokku_app_5000;
proxy_cache dokku_other;
```

Allowed, with `prefixes: ["dokku_"]` and `allowed: ["dokku_app_5000"]`:

```nginx
upstream app_5000 { zone app_5000 64k; server 127.0.0.1:5000; }
upstream dokku_app_5000 { zone dokku_app_5000 64k; server 127.0.0.1:5000; }
limit_req_zone $binary_remote_addr zone=app:1m rate=1r/s;
proxy_cache_path /var/cache/nginx/app keys_zone=app:1m;
proxy_pass http://dokku_app_5000;
proxy_pass http://app_5000;
proxy_cache app;
```
