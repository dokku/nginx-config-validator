# deprecated-directive

Warns about directives and parameters nginx deprecated at or below `nginx.max`, so a deprecation from before `nginx.min` is reported too, and about directives nginx removed at or below `nginx.max`.

Deprecations come from `data/deprecations.json`, kept by hand from nginx's CHANGES file, with the release that deprecated each and, when known, the release that removed it. A parameter entry matches an argument equal to the parameter or starting with it followed by `=`. Removed directives come from the directive tables: a directive defined in some release at or below `nginx.max` but not in `nginx.max` itself.

The release comes from `nginx.max`, or from the distro's packages when `nginx.distro` is set. `latest` is the newest release in the directive tables, and so is an unset `nginx.max` when `nginx.min` is set. A policy that sets none of `nginx.min`, `nginx.max` and `nginx.distro` leaves the rule off. Findings name the replacement when nginx gives one.

| Risk | Default action |
|---|---|
| low | warn |

The risk is always `low`, so a `max_risk` ceiling never makes it refuse.

## Examples

Warned with `nginx.max: latest`:

```nginx
listen 443 ssl http2;
ssl on;
http2_push_preload on;
```

Allowed:

```nginx
listen 443 ssl;
http2 on;
```
