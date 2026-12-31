# scripting-directive

Refuses Lua and njs directives and Lua blocks, which run code in nginx worker processes, unless the policy sets `allow.scripting`.

Worker code can read any file the worker can, so file paths in scripting directives are not checked by `read-path` or `serve-path`; allowing scripting allows those reads.

| Risk | Default action |
|---|---|
| high | refuse |

## Examples

Refused:

```nginx
location / { content_by_lua_block { ngx.say(1) } }
location / { js_content main.handler; }
```
