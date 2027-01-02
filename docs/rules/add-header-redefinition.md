# add-header-redefinition

Reports an `add_header` in a block whose enclosing block adds headers it does not repeat. nginx inherits `add_header` only into blocks that set none, so the enclosing block's headers, often security headers, are dropped there. Headers from included files count as written in the block that includes them. A finding names the first five dropped headers and counts the rest. An `add_header` without arguments, which nginx refuses, is skipped. Blocks with `add_header_inherit merge` or `off` in effect, from nginx 1.29.3, are not reported. It is one of the gixy-style checks, which report config mistakes rather than policy violations: they warn by default, and refuse only when the policy says so or their risk is above `max_risk`. The dokku presets turn it off.

| Risk | Default action |
|---|---|
| low | warn |

## Examples

Warned:

```nginx
server {
  add_header X-Frame-Options DENY;
  location / { add_header X-Extra 1; }
}
```

Allowed:

```nginx
server {
  add_header X-Frame-Options DENY;
  location / {
    add_header X-Frame-Options DENY;
    add_header X-Extra 1;
  }
}
```
