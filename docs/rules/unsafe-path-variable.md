# unsafe-path-variable

Refuses variables in paths that can hold `/`, `.` or `..` where the path does not expect them. Only `$host`, `$uri`, `$document_uri`, `$document_root`, `$realpath_root`, `$fastcgi_script_name`, `$fastcgi_path_info` and safe regex captures may be used: see [variables in paths](../variables.md).

It also refuses a root-valued variable that is not at the start of a value or is glued to a sibling name, two uri variables in one value, a root-valued variable in a uri, and, in `try_files` fallbacks and `error_page` targets, a variable before the query string that can hold a `?`, since nginx splits those at the first `?` of the evaluated value.

| Risk | Default action |
|---|---|
| high | refuse |

## Examples

Refused:

```nginx
if (-f $request_filename) { return 403; }
ssl_certificate /certs/$ssl_server_name.pem;
try_files $uri $uri.html;
```

Allowed:

```nginx
root /srv/app/$host;
try_files $uri $uri/ /index.php?$query_string;
```
