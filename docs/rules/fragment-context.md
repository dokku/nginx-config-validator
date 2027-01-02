# fragment-context

Refuses a directive in a block the directive tables do not allow it in. A fragment's top level is checked against the block given as its context, so `server_name` in a `location` fragment is refused, and every nested block is checked the same way. Directives that are not in the tables for the policy's nginx versions are left to `unknown-directive`, and the contents of a block the tables do not know, such as one from a module outside the tables, are not checked. The dokku presets turn it off.

| Risk | Default action |
|---|---|
| high | refuse |

## Examples

Refused:

```nginx
# checked with context location
server_name example.com;
location / { if ($x) { location /y { } } }
```

Allowed:

```nginx
# checked with context location
proxy_pass http://127.0.0.1:5000;
if ($x) { return 403; }
```
