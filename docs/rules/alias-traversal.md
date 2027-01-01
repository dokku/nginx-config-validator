# alias-traversal

Reports an `alias` that ends in `/` inside a prefix location that does not, since a request for `/prefix../` then maps to the alias's parent directory. It is one of the gixy-style checks, which report config mistakes rather than policy violations: they warn by default, and refuse only when the policy says so or their risk is above `max_risk`. The dokku presets turn it off. When `alias-prefix-slash-mismatch` reports the same statement with an action at least as strict, only that finding is kept.

| Risk | Default action |
|---|---|
| medium | warn |

## Examples

Warned:

```nginx
location /i { alias /data/w3/images/; }
```

Allowed:

```nginx
location /i/ { alias /data/w3/images/; }
```
