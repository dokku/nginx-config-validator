# listen-socket-option

Refuses `listen` parameters that nginx applies to the listening socket, which every server on the same address and port shares, so a config that nginx loads beside others cannot change how their servers accept connections. These are `bind`, `setfib`, `fastopen`, `backlog`, `rcvbuf`, `sndbuf`, `accept_filter`, `deferred`, `ipv6only`, `reuseport`, `multipath`, `so_keepalive` and `proxy_protocol`. nginx accepts the socket options from one server on an address and uses them for all of its servers, and turns `proxy_protocol` on for the address when any server asks for it, so `listen 80 proxy_protocol;` in one config makes every server on port 80 wait for a PROXY protocol header.

`ssl` is also turned on for the whole address when any server asks for it. When `listen.tls_ports` is set, `ssl` is refused on any other port, so a config cannot make a port that other servers use for plain HTTP expect TLS. List only ports that every config nginx loads uses for TLS. With `listen.tls_ports` empty, the default, `ssl` is not checked.

`default_server`, `http2` and `quic` are allowed. A port given as a number listens on every address, and an address without a port listens on port 80. `listen` on a unix socket is left to other rules.

The rule is off by default, since a config that is the only one nginx loads may set these parameters. The dokku presets refuse with it.

| Risk | Default action |
|---|---|
| high | off |

## Examples

Refused, with `listen.tls_ports` set to `[443]`:

```nginx
listen 80 proxy_protocol;
listen 80 backlog=1024;
listen [::]:80 reuseport;
listen 80 ssl;
```

Allowed:

```nginx
listen 80;
listen 443 ssl http2;
listen [::]:443 quic;
```
