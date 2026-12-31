# scripting-directive

Refuses Lua and njs directives and Lua blocks, which run code in nginx worker processes, unless the policy sets `allow.scripting`. Directives outside the [directive tables](../../README.md#directive-tables) are refused too when their name starts with `js_` or holds `_by_lua`.

Worker code can read any file the worker can, so the Lua file and package path directives are not checked by `read-path` or `serve-path`; allowing scripting allows those reads. `js_import` and `js_path` are still checked by `read-path`, so a policy whose `read-path` uses `mode: deny` refuses them even with `allow.scripting`.

| Risk | Default action |
|---|---|
| high | refuse |

## Examples

Refused:

```nginx
location / { content_by_lua_block { ngx.say(1) } }
location / { js_content main.handler; }
```

Allowed with `allow.scripting`:

```nginx
location / { content_by_lua_block { ngx.say(1) } }
```
