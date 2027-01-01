# server-name-not-allowed

Refuses a `server_name` value that is not an entry of `domains.allow`. nginx sends a request to the server whose name matches its Host header, and when two servers on the same address and port have the same name it only warns and uses the first one it loaded, so a config that names another config's domain can take that domain's requests.

Host names are compared with entries without case, as nginx lowercases them. Wildcard names such as `*.example.com` and `.example.com` must equal an entry: an entry `*.example.com` allows that wildcard, not the names under it. Regex names (starting with `~`) must equal an entry unless `domains.allow_regex` is set, and `_`, `""` and names with a variable such as `$hostname` must equal an entry unless `domains.allow_catch_all` is set.

Without a `domains` section, the default, the rule finds nothing. A `domains` section with an empty `allow` list allows no `server_name` at all. It does not stop a config from receiving requests for hosts no server names, which nginx sends to the default server of an address and port.

| Risk | Default action |
|---|---|
| high | refuse |

## Examples

Refused, with `domains.allow` set to `[app.example.com, "*.app.example.com"]`:

```nginx
server_name victim.example.com;
server_name other.app.example.com;
server_name ~^app\.example\.com$;
server_name _;
```

Allowed:

```nginx
server_name app.example.com *.app.example.com;
server_name APP.example.com;
```
