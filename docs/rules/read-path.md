# read-path

Checks files nginx reads at startup or per request: certificates, keys, CRLs, password files, `auth_basic_user_file`, `js_import`, the files named by `ssl_conf_command`, `lua_ssl_conf_command`, `js_fetch_conf_command` and the upstream `*_ssl_conf_command` forms, `geoip2` databases, the `-f` files of `echo_subrequest`, and the other directives tagged `read-file` in the argument kinds. The echo directives are read the way echo reads them: leading arguments that start with `-` are echo's own options and are dropped, up to one starting with `--`, and `echo_subrequest` reads its `-q`, `-b` and `-f` options after expanding variables, so an option written as a variable is taken to be `-f`, and the argument after it is checked as a file.

Relative paths resolve against the conf root. `data:` values are skipped and `engine:` keys are refused in every mode. A value with variables must be contained in `paths.read` in every mode, so with an empty `paths.read` it is refused.

| Risk | Default action |
|---|---|
| high | refuse |

## Options

| Option | Values | Default | Meaning |
|---|---|---|---|
| `mode` | caller-readable, deny, paths | `caller-readable` | `caller-readable` needs the caller to be able to open the file; `deny` refuses every directive that reads a file; `paths` contains values in `paths.read` |

## Examples

Refused:

```nginx
ssl_certificate_key engine:pkcs11:id;
auth_basic_user_file /etc/$http_x;
```

Allowed:

```nginx
ssl_certificate /etc/ssl/app.crt;
ssl_certificate data:...;
```
