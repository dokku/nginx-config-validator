# h2c-smuggling

Reports `proxy_set_header Upgrade $http_upgrade` next to a `proxy_set_header Connection` that uses a client header variable such as `$http_connection`, in the same block. The upstream then sees the client's own `Upgrade` and `Connection` headers, so a client can upgrade the upstream connection to h2c and send requests past nginx's location rules. Setting `Connection` from any variable that is not a client header, such as a `map` over `$http_upgrade`, is not reported, even when the map passes `upgrade` for every `Upgrade` value; to keep h2c out, forward only websocket upgrades, as in the second example. It does not require `proxy_http_version 1.1`, since nginx accepts a `101` from the upstream either way. semgrep's h2c rule reports any forwarded `Connection`; this one reports only one the client controls. It is one of the gixy-style checks, which report config mistakes rather than policy violations: they warn by default, and refuse only when the policy says so or their risk is above `max_risk`. The dokku presets turn it off.

| Risk | Default action |
|---|---|
| medium | warn |

## Examples

Warned:

```nginx
proxy_set_header Upgrade $http_upgrade;
proxy_set_header Connection $http_connection;
```

Allowed:

```nginx
map $http_upgrade $websocket_upgrade {
  default "";
  ~*^websocket$ websocket;
}
map $websocket_upgrade $connection_upgrade {
  default close;
  websocket upgrade;
}
proxy_set_header Upgrade $websocket_upgrade;
proxy_set_header Connection $connection_upgrade;
```
