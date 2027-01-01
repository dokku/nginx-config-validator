# scripting-directive

Refuses Lua and njs directives and Lua blocks, which run code in nginx worker processes, unless the policy sets `allow.scripting`. Every directive whose name starts with `js_` is refused, including the ones that only configure njs, such as `js_var`, `js_engine` and the `js_fetch_*` directives. Every directive whose name holds `_by_lua` is refused too, whether or not it is in the [directive tables](../../README.md#directive-tables), including the ones that only configure when Lua runs, such as `access_by_lua_no_postpone` and `rewrite_by_lua_no_postpone`. The `lua_ssl_*` directives that only configure TLS are not refused, and the files they read are checked by `read-path`.

Worker code can read any file the worker can, so the Lua file and package path directives are not checked by `read-path` or `serve-path`; allowing scripting allows those reads. `js_import`, `js_path`, `js_preload_object`, `js_fetch_trusted_certificate` and the files named by `js_fetch_conf_command` are still checked by `read-path`, so a policy whose `read-path` uses `mode: deny` refuses them even with `allow.scripting`.

| Risk | Default action |
|---|---|
| high | refuse |

## Examples

Refused:

```nginx
location / { content_by_lua_block { ngx.say(1) } }
location / { js_content main.handler; }
access_by_lua_no_postpone on;
```

Allowed with `allow.scripting`:

```nginx
location / { content_by_lua_block { ngx.say(1) } }
```
