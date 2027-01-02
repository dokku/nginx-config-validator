# regex-redos

Reports a location or `if` regex that repeats a group holding another repeat, such as `(a+)+`, which a backtracking engine like PCRE can take exponential time on for some inputs. The outer repeat is `*`, `+` or `{n,m}` with no upper bound or one above 1, and the inner one can repeat a varying number of times, so `(a{2}){3}` is not reported. A repeated group that ends in a literal the inner repeats cannot match, such as `(\w+/)*`, splits a text only one way and is not reported. Other regexes that split a text only one way may still be reported. Regexes Go cannot parse are not checked. It is one of the gixy-style checks, which report config mistakes rather than policy violations: they warn by default, and refuse only when the policy says so or their risk is above `max_risk`. The dokku presets turn it off.

| Risk | Default action |
|---|---|
| low | warn |

## Examples

Warned:

```nginx
location ~ ^/(a+)+$ { }
if ($http_x ~ ^(\w+\s?)*$) { return 403; }
```

Allowed:

```nginx
location ~ ^/[a-z]+$ { }
location ~ ^/(ab)+$ { }
```
