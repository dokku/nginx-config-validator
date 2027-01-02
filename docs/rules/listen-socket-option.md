# listen-socket-option

Refuses `listen` parameters and addresses that reach the servers of other configs nginx loads into the same block, so a config that shares nginx with others cannot change or take their connections.

Always refused:

- Parameters nginx applies to the listening socket, which every server on the same address and port shares: `bind`, `setfib`, `fastopen`, `backlog`, `rcvbuf`, `sndbuf`, `accept_filter`, `deferred`, `ipv6only`, `reuseport`, `multipath`, `so_keepalive` and `proxy_protocol`. nginx accepts the socket options from one server on an address and uses them for all of its servers, and turns `proxy_protocol` on for the address when any server asks for it, so `listen 80 proxy_protocol;` in one config makes every server on port 80 wait for a PROXY protocol header.
- `default_server` and its older form `default`, which make the server take the requests for every host no other server on the address and port names, unless the rule's `default_server` option is `allow`.
- `ssl on;`, which before nginx 1.25.1 turns TLS on for every server on the addresses its server is the default for.
- A unix socket, written `unix:` in any case as nginx reads it, unless `allow.unix_sockets` is set, and a host name as the address, which nginx resolves when it loads the config. `allow.unix_sockets` also allows unix socket upstreams, see [unix-socket-upstream](unix-socket-upstream.md).

With a `listen` section in the policy, also refused:

- An explicit address that is not in `listen.addresses`. nginx only looks at the servers listening on an address for connections to it, so `listen 10.0.0.1:80;` would take every request to that address from the servers on `*:80`. With `listen.addresses` empty, only the wildcard addresses may be used: a port alone, `*:port`, `0.0.0.0:port` and `[::]:port`. The wildcard addresses stay allowed when `listen.addresses` is set: nginx hands a connection to the servers that name its address, so a server on the wildcard address only gets connections to addresses no server names, and cannot take another config's. It does make nginx listen on every address, which `listen.addresses` does not prevent.
- A port outside `listen.ports`, when it is set.
- `ssl` on a port outside `listen.tls_ports`. nginx turns `ssl` on for the whole address when any server asks for it, so a config could make a port that other servers use for plain HTTP expect TLS. List only ports every config uses for TLS, such as the https and grpcs ports.
- `http2` on a port outside `listen.tls_ports` and `listen.h2c_ports`. Before nginx 1.25.1, `http2` on a plain port makes it accept only HTTP/2 for every server on it. List plain ports every config uses only for HTTP/2, such as gRPC ports, in `listen.h2c_ports`.

`quic` is allowed. A port given as a number listens on every address, and an address without a port listens on port 80.

The rule is off by default, since a config that is the only one nginx loads may set these parameters. The dokku presets refuse with it.

| Risk | Default action |
|---|---|
| high | off |

## Options

| Option | Values | Default | Meaning |
|---|---|---|---|
| `default_server` | deny, allow | `deny` | `allow` lets listen use default_server |

## Examples

Refused, with `listen.tls_ports` set to `[443]`:

```nginx
listen 80 proxy_protocol;
listen 80 backlog=1024;
listen 80 default_server;
listen 10.0.0.1:80;
listen 80 ssl;
listen 80 http2;
ssl on;
```

Allowed:

```nginx
listen 80;
listen [::]:80;
listen 443 ssl http2;
listen [::]:443 quic;
```
