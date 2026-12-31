# include-arguments

Refuses an `include` that does not have exactly one argument.

| Risk | Default action |
|---|---|
| high | refuse |

## Examples

Refused:

```nginx
include a.conf b.conf;
```

Allowed:

```nginx
include conf.d/*.conf;
```
