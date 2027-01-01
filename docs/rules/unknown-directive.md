# unknown-directive

Reports a directive that is in no directive table for the policy's nginx versions and modules: no definition exists in any release between `nginx.min` and `nginx.max`, or it comes from a third-party module that `nginx.modules`, when set, does not list. With `nginx.distro`, the releases are the distro's nginx package and the third-party modules are those its packages provide. nginx's own modules are judged by version only; `module-unavailable` reports the ones a distro does not package. Entries of value blocks are not directives, and the contents of an unknown block are not reported again. The `strict` preset refuses, and the dokku presets turn it off.

| Risk | Default action |
|---|---|
| medium | warn |

## Examples

Refused:

```nginx
# with nginx.max 1.24.0
http2 on;
foo_bar 1;
```

Allowed:

```nginx
# with nginx.min 1.18.0 and nginx.max latest
http2 on;
```
