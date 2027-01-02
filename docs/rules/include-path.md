# include-path

Refuses included files outside `paths.include`. The directory itself counts as inside. Files are compared after the include glob is expanded and, with `paths.check: resolve`, after symlinks are followed. A refused file is not read.

An include glob may list only directories inside `paths.include`, after symlinks are followed. One that would list any other directory is refused before that directory is listed, whether or not anything in it matches, so what is in a directory outside `paths.include` never changes the outcome. Where the filesystem tells the path a directory was listed at, as `validator.RootFS` does on Linux, that path is checked as well, whatever was found there, and a directory listed outside the root of the filesystem makes the check fail. Elsewhere, a directory swapped in between the check and the listing is still listed. A refused match, such as a symlink in an allowed directory that points out of it, is named by the pattern, never by its own name, and the first one stops the glob. Each glob is reported once. File names are kept out of findings and errors only while the rule refuses: at `warn`, the glob is expanded and its matches read anyway, even outside `paths.include`, so later findings and errors can name them. With the rule `off`, as in the `dokku-openresty-include` preset, globs list any directory.

A wildcard in the middle of a path, as in `include /etc/nginx/*/site.conf;`, lists every entry the wildcard matches, files and symlinks included, to look for `site.conf` in it. When any of them resolves outside `paths.include`, such as a symlink to a file elsewhere, the whole include is refused, even if no file would be read through it. To avoid that, name the directories without a wildcard, or keep every entry next to them inside `paths.include`.

Findings name the pattern as written. A relative pattern is read from the conf root, which the finding names too, as does the error for a directory listed outside the root of the filesystem.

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
