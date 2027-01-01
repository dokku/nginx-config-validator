# include-not-allowed

Refuses every `include`, also inside `map` and other value blocks, and does not read the included files. The `dokku-openresty-include` preset turns it on.

| Risk | Default action |
|---|---|
| high | off |

## Examples

Refused:

```nginx
include /etc/nginx/mime.types;
```

Allowed:

```nginx
types { text/html html; }
```
