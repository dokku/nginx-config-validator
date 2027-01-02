# unknown-directive

Reports a directive that is in no directive table for the policy's nginx versions and modules: no definition exists in any release between `nginx.min` and `nginx.max`, or it comes from a third-party module that `nginx.modules`, when set, does not list. With `nginx.distro`, the releases are the distro's nginx package, and modules are not filtered: `module-unavailable` reports a directive from a module the distro does not package, nginx's own or third-party. Entries of value blocks are not directives, and the contents of an unknown block are not reported again. The finding suggests listing the directive's module in `nginx.modules` and widening `nginx.min` and `nginx.max`, or with `nginx.distro`, which may not be set with those, where only a directive the distro's nginx is too old for is reported here, choosing a distro release whose nginx has it or removing `nginx.distro`. The `strict` preset refuses, and the dokku presets turn it off. Whenever `limits.zones_total` is set, the rule refuses, even when its action is `off`, since a directive outside the tables could declare shared memory [zone-size](zone-size.md) cannot count.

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
