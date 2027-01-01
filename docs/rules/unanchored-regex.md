# unanchored-regex

Reports a regex location or `valid_referers` regex with neither `^` or `\A` at its start nor an unescaped `$`, `\z` or `\Z` at its end, since it then matches anywhere in the uri or referer: `location ~ \.php` also matches `/x.php.jpg`. A regex whose alternatives are each anchored at the same end, such as `(^/a|^/b)`, is not reported. It is one of the gixy-style checks, which report config mistakes rather than policy violations: they warn by default, and refuse only when the policy says so or their risk is above `max_risk`. The dokku presets turn it off.

| Risk | Default action |
|---|---|
| low | warn |

## Examples

Warned:

```nginx
location ~ \.php { }
valid_referers ~\.example\.com;
```

Allowed:

```nginx
location ~ \.php$ { }
valid_referers ~^www\.example\.com$;
```
