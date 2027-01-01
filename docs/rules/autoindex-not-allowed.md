# autoindex-not-allowed

Refuses every `autoindex` directive. The `dokku-openresty-include` preset turns it on.

| Risk | Default action |
|---|---|
| medium | off |

## Examples

Refused:

```nginx
autoindex on;
```

Allowed:

```nginx
location / { index index.html; }
```
