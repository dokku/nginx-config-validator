# dot-segment-in-path

Refuses `.` and `..` segments, also written as `%2e`, in file paths and request uris, including segments that become `.` or `..` once their variables are filled in. For `rewrite` replacements, `try_files` fallbacks and `error_page` targets only the part before the first `?` is checked. Uris must start with `/` or `$uri`, so a `rewrite` cannot leave the request uri relative.

Arguments of directives outside the [directive tables](../../README.md#directive-tables) are all checked as uris. Index names must be a single file name or start with `/`.

| Risk | Default action |
|---|---|
| high | refuse |

## Examples

Refused:

```nginx
try_files /..$uri =404;
root /srv/app/..$1;
rewrite ^/([a-z]+)$ $1 break;
```

Allowed:

```nginx
try_files $uri $uri/ =404;
return 302 /next?a=../b;
```
