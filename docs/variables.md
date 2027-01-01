# Variables in paths

The path rules do not keep a list of safe-looking values. They work out what each variable can hold from nginx's source and from the rest of the config, then judge every path built from them.

## Which variables may be used

| Class | Variables | What they hold |
|---|---|---|
| Segment-valued | `$host`, safe regex captures | Never a `/`, `.` or `..`, but may be empty |
| Root-valued | `$document_root`, `$realpath_root` | The effective `root` or `alias`, which `serve-path` already contains |
| Uri | `$uri`, `$document_uri`, `$fastcgi_script_name`, `$fastcgi_path_info` | The request uri: never holds a `..` segment, and starts with `/` inside a prefix or exact location whose name does |

Every other variable is refused in paths, including `$request_filename`, `$request_uri`, `$args`, `$is_args`, `$http_*`, `$arg_*`, `$server_name` and `$ssl_server_name`.

- `$host` comes from the Host header, which nginx validates (`ngx_http_validate_host`): it never holds `/` or `..`. Without a Host header it is the server's first `server_name`, so a name holding `/`, or that is `.` or `..` once one leading `.` is removed, makes `$host` unsafe in the whole config. Before nginx 1.29.4 the Host header may hold `?`. Set `nginx.min` to 1.29.4 or later to rule that out.
- `$uri` is decoded and normalized by nginx, but a decoded `%3F` stays in it as a literal `?`.
- An internal redirect can set a uri that does not start with `/` and is not normalized: a backend's `X-Accel-Redirect: -other/secret` is accepted, as long as it holds no `..` segment. Such a uri cannot match a prefix or exact location whose name starts with `/`, or any location nested in one, so there the uri variables start with `/`. Everywhere else, at the server level and in regex and named locations, they may start with any text, such as `-other`, `.` or `./`.
- `$fastcgi_script_name` and `$fastcgi_path_info` are uris unless a `fastcgi_split_path_info` regex in the config can break them, but `$fastcgi_path_info` can also be empty, when no split matched, and so can `$fastcgi_script_name` when a split's first group can match nothing, as in `^(.*)(/.*)\z`. Without a split, or when it does not match, `$fastcgi_script_name` is `$uri`. A value may not start with a variable that can be empty, and text right after one must start with `/` unless the text before it ends in `/`. A regex is accepted only in the form `^(...)(/...)\z`: two groups, the second starting with a literal `/` and running to `\z`. A closing `$` is refused, since it also matches before a final newline, which nginx decodes from `%0A` (the CVE-2019-11043 pattern).
- `$1` to `$9` are safe when every regex in the config that sets them keeps the group inside one segment that is never `.` or `..`, and the check sees a whole config, or the policy sets `allow.fragment_captures`: in a fragment, a map in a config the check never sees can set them. See [unsafe-regex-capture](rules/unsafe-regex-capture.md).

## Judging a value

- Segments are judged with every segment-valued variable empty and set to its other values, so `/srv/app/..$1` is refused when `$1` can be empty. `%2e` counts as a dot.
- A value is contained in a directory when it starts with a root-valued variable, or when the literal text before the first variable is inside the directory: the text before a uri variable where the uri starts with `/` or that text ends in `/`, or the complete segments before any other variable. So `/var/log/nginx/app/$host.log` is contained, and `/var/log/nginx$host/x` and `/srv/app$host/x` are not. `/srv/app$uri` is contained by `/srv/app` in a `location /`, but only by `/srv` in a regex location, where it can name `/srv/app-other`.
- A `.` segment at the start or end of a uri variable is allowed alone, but not next to a literal `.`, so `/srv/app/.$uri` is refused where the uri can start with `./`.
- A root-valued variable must start the value and be followed by `/` or a uri variable, so `${document_root}x` is refused. A value may hold only one uri variable.
- Uris must start with `/` or a uri variable, so a `rewrite` cannot leave `$uri` relative.
- nginx splits a `rewrite` replacement at the first `?` written in the config, but splits `try_files` fallbacks and `error_page` targets at the first `?` of the evaluated value. In those, a variable before the query string that can hold a `?` is refused: `$uri`, `$document_uri`, the fastcgi variables, captures whose group can match `?`, and `$host` when `nginx.min` is below 1.29.4.
