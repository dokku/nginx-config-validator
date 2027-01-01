# proxy-pass-variable-scheme

Reports a variable in the scheme of a `*_pass` target, the text before `://`, since the variable's value then chooses the protocol nginx speaks to the upstream. A `*_pass` in an `internal` location is not reported, since clients cannot reach it directly. It is one of the gixy-style checks, which report config mistakes rather than policy violations: they warn by default, and refuse only when the policy says so or their risk is above `max_risk`. The dokku presets turn it off.

| Risk | Default action |
|---|---|
| medium | warn |

## Examples

Warned:

```nginx
proxy_pass $scheme://app;
```

Allowed:

```nginx
proxy_pass https://app;
```
