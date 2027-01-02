# shared-variable-definition

Applies one rule to every variable name a config registers for the whole `http` block, whether as a directive's target or as a named group of a regex, including entries of files included into a `map` block: the name may not be a built-in variable, and, when the rule's `prefix` option is set, it must start with that prefix. `auth_request_set` is the one exception, described below. nginx keeps one set of variables for the whole `http` block. A file that is included into a shared `http` block, as dokku includes each app's `nginx.conf`, can use `map`, `geo` and the like to give a variable a value in every other file's servers too: `map $remote_addr $http_upgrade { default websocket; }` changes the `Upgrade` header every server sends to its backend with `proxy_set_header Upgrade $http_upgrade`, and when two files define the same variable with a `map`, one of them takes it over for both.

The rule checks these directives, which are in the directive tables, and entries of `geoip2` blocks, whose module is not:

| Directive | Blocks | Variable |
|---|---|---|
| `map` | `http` | `map string $variable` |
| `geo` | `http` | `geo [$address] $variable` |
| `split_clients` | `http` | `split_clients string $variable` |
| `json_set` | `http` | `json_set $variable $source path` |
| `perl_set` | `http` | `perl_set $variable handler` |
| `js_set` | `http`, `server`, `location` | `js_set $variable function` |
| `js_var` | `http`, `server`, `location` | `js_var $variable [value]` |
| a `geoip2` entry | `geoip2` in `http` | `$variable ... lookup path` |

`js_set` and `js_var` are checked in every block, since nginx gives their variable one handler for the whole `http` block wherever they are set.

`auth_request_set` only sets its variable in requests to its own block, but nginx registers the name for the whole `http` block in a way that takes over a built-in variable of that name, or under a built-in prefix, so `location /x { auth_request /s; auth_request_set $http_upgrade v; }` empties `$http_upgrade` for every server. Another file's `map` of the same name is not taken over. It is checked in every block, and only built-in variables are refused, whether or not a prefix is set. The named groups of regexes, such as `(?<name>...)`, `(?'name'...)` and `(?P<name>...)`, are registered the same way, so `location ~ ^/(?<name>nomatch)$ {}` empties another file's `$name`. Named groups are checked in `location`, `server_name`, `if`, `rewrite` and other regex arguments, and in the regex keys of `map` entries, including entries in a file included into a `map` block. Every text that starts a named group is checked wherever it is in the regex, including inside a character class, a `(?#...)` comment, a `\Q...\E` quote or after a backslash, since PCRE has enough ways to make such text part of the pattern. So `location ~ ^/[(?<http_x>)]$` is refused even though the group text is inside a character class there. `set` and the `set_*` directives built on the ndk register the name so that a built-in variable still wins, and only set the variable in requests to their own block, so they are not checked. nginx does not accept `set` in the `http` block. Variables in `stream` blocks are separate from the `http` block's and are not checked.

A variable is built-in when the variable tables list it under that name in any nginx release read, whether nginx lets `set` and `map` change it or not, such as `$host`, `$args`, `$limit_rate` and `$invalid_referer`, or when its name starts with one of the prefixes nginx defines variables under: `http_`, `arg_`, `cookie_`, `sent_http_`, `sent_trailer_`, `upstream_http_`, `upstream_cookie_`, `upstream_trailer_` and `proxy_protocol_tlv_`. Built-in variables are refused whether or not a prefix is set. The variable tables are read from nginx's own source, so variables third-party modules define, such as the `ngx_coolkit` module's `$location` and `$remote_passwd`, the redis module's `$redis_db` and `$redis_auth`, or the echo module's `$echo_request_body`, are not treated as built in. Names are compared ignoring case, as nginx does, so `$HTTP_Host` is `$http_host`.

With no prefix set, the default, other variables are allowed, so a caller that does not supply one keeps working. A caller that sets a prefix must make it unique to each config it checks, and not a prefix of another config's prefix, or one config can define the other's variables. dokku app names can contain `-` and repeated `-`, and nginx variable names cannot, so a prefix made by turning each `-` into `_` is not unique: `app_a_` is a prefix of `app_a_b_`, the prefix for app `a-b`.

A leading `$` in the prefix is ignored.

The rule is off by default. The dokku presets turn it on, and set `prefix` from their `VariablePrefix` field.

| Risk | Default action |
|---|---|
| high | off |

## Options

| Option | Values | Default | Meaning |
|---|---|---|---|
| `prefix` | string | none | The prefix every variable the config defines for the whole `http` block must start with |

```yaml
rules:
  shared-variable-definition:
    action: refuse
    prefix: "dokku_app_"
```

## Examples

Refused, with or without a prefix:

```nginx
map $remote_addr $http_upgrade { default websocket; }
map $remote_addr $host { default example.com; }
geo $arg_debug { default 1; }
js_set $cookie_session main.session;
location /x { auth_request /auth; auth_request_set $http_connection $upstream_http_x; }
location ~ ^/(?<http_upgrade>[a-z]+)$ { return 204; }
map $remote_addr $invalid_referer { default 0; }
```

Refused with `prefix: "dokku_app_"`, allowed with no prefix:

```nginx
map $http_upgrade $connection_upgrade { default upgrade; '' close; }
split_clients $remote_addr $variant { 50% a; * b; }
location ~ ^/(?<name>[a-z]+)$ { return 204; }
```

Allowed with `prefix: "dokku_app_"`:

```nginx
map $http_upgrade $dokku_app_connection_upgrade { default upgrade; '' close; }
geo $dokku_app_office { default 0; 10.0.0.0/8 1; }
server {
  set $x 1;
  location ~ ^/(?<dokku_app_name>[a-z]+)$ { return 204; }
  location /x { auth_request /auth; auth_request_set $dokku_app_user $upstream_http_x_user; }
}
```
