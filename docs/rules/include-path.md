# include-path

Refuses included files outside `paths.include`. The directory itself counts as inside. Files are compared after the include glob is expanded and, with `paths.check: resolve`, after symlinks are followed. A refused file is not read.

Include patterns that nginx could read differently, with `[`, `?`, `\`, an empty, `.` or `..` segment or a trailing `/`, make the check fail, as do includes nested more than 10 deep and cycles.

| Risk | Default action |
|---|---|
| high | refuse |

## Examples

Refused:

```nginx
include /home/otherapp/nginx.conf;
```

Allowed:

```nginx
include /etc/nginx/mime.types;
```
