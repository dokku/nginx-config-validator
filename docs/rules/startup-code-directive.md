# startup-code-directive

Refuses directives that load code or modules into the nginx master process, which usually runs as root: `load_module`, `ssl_engine`, `env`, the `perl` directives, `init_by_lua*` and the njs native module loaders.

Directives outside the [directive tables](../../README.md#directive-tables) are refused too when their name starts with `perl` or `init_by_lua`. Nothing in a config checked by this rule can be allowed to run code before nginx drops privileges. `allow.scripting` does not change this rule.

| Risk | Default action |
|---|---|
| critical | refuse |

## Examples

Refused:

```nginx
load_module /tmp/x.so;
init_by_lua_block { os.execute("id") }
```

Allowed:

```nginx
worker_processes auto;
```
