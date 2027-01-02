# upstream-destination

Refuses hosts nginx connects to that the policy's `upstreams` section does not allow, so a config cannot reach this machine, its internal networks or the cloud metadata service through nginx. Without an `upstreams` section the rule finds nothing.

It checks the target of `proxy_pass` (in `http` and `stream`), `fastcgi_pass`, `uwsgi_pass`, `scgi_pass`, `grpc_pass`, `memcached_pass`, `tunnel_pass`, `memc_pass`, `redis_pass` and `redis2_pass`, the address of each `server` in an `upstream` block (in `http` and `stream`), and the urls of `ssl_ocsp_responder`, `ssl_stapling_responder`, `auth_http` and `js_fetch_proxy`. The host is only the literal text after a leading literal `scheme://`, where the scheme is a name with no variable, or from the start of the value when there is none, up to the first literal `/`, `?` or `:`, or between a literal `[` and `]` for IPv6. So the `://` in `auth_http 127.0.0.1:9000/auth?u=http://x` is part of the uri. The parameters after an upstream `server` address, such as `weight=`, `backup` and `resolve`, are ignored. `unix:` targets are left to [unix-socket-upstream](unix-socket-upstream.md). `stream`'s `pass`, which hands a connection to one of nginx's own listening sockets, is not checked.

Each host is one of:

- A variable. A variable before the end of the host, or directly after it, is refused, since its value can continue the host or, through a `:` or `//` of its own, replace it: after `rewrite ^ 4.169.254 break;`, `proxy_pass http://169.25$uri;` connects to `169.254.169.254`. That includes `$uri`, `$document_uri`, `$request_uri` and `$is_args`, since a `map` or `geo` can give `$args` any value, so `proxy_pass http://169.25$is_args$args;` with `map $host $args { default "4.169.254"; }` connects to `169.254.169.254` on a request without a query string. A variable is only allowed after a literal `/`, `?` or `:` port that ends the host, so put a literal `/` after the host, as in `http://backend/api$request_uri` or `http://backend/api$is_args$args`, or use a target without variables. Without a literal `scheme://`, a variable before the first literal `/` or `?` is refused, even one in the port as in `fastcgi_pass 203.0.113.5:$fpm_port;` or `fastcgi_pass php-fpm:$port;`, since nginx strips a scheme only after filling in variables, and so is any variable in a value that starts with a scheme name and `:`, as in `proxy_pass http:$t;`. A variable scheme such as `$scheme://` or `$http_x://` is refused for the same reason. A variable in the port after a literal `scheme://`, or in the uri, is allowed. In `js_fetch_proxy`, a variable before the `@` of a `user:password@` is refused. `tunnel_pass` with no target connects to each request's `$host:$request_port` and is refused.
- An upstream block. For a `*_pass` target whose host has no port and matches the name of an `upstream` block in the checked config or the files it includes, compared folding only ASCII letters as nginx does, the target is that upstream, and the block's own `server` entries are checked instead. This holds even for a name that looks like an address, since nginx looks for an upstream block of that name first. The block must be in the same module, `http` or `stream`, as the target.
- An address. IPv4 hosts are read the way nginx reads them, which is not always the dotted form. nginx first reads four dotted decimal parts, where an empty part is `0` and leading zeros keep a part decimal, so `0177.0.0.1` is `177.0.0.1` and `127.0..1` is `127.0.0.1`. When that fails it hands the host to the C library, which also reads one to four parts, each decimal, octal after a leading `0` or hex after `0x`, with the last part filling the remaining bytes: `127.1`, `2130706433`, `0x7f.1` and `017700000001` are all `127.0.0.1`, and `0300.0.0.1` is `192.0.0.1`. IPv4-mapped IPv6 addresses such as `[::ffff:127.0.0.1]` are checked as the IPv4 address they map. An address in one of these ranges is refused unless a CIDR in `upstreams.allow` holds it:

  | Range | What it is |
  |---|---|
  | `0.0.0.0/8`, `::` | this network and the unspecified address, which Linux connects to this machine |
  | `127.0.0.0/8`, `::1` | loopback |
  | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7` | private and unique local |
  | `100.64.0.0/10` | shared address space (carrier-grade NAT), used by some overlay and cluster networks |
  | `169.254.0.0/16`, `fe80::/10` | link-local, which holds the cloud metadata address `169.254.169.254` |

  Every other address is allowed. An IPv6 host between brackets that nginx would not accept, such as one with a zone (`[fe80::1%eth0]`), is refused.
- A host name. A host or an `upstream` block name with characters outside ASCII is refused, since nginx compares names byte by byte, folding only ASCII letters, so `upstream metadata.google.İnternal` is not the host `metadata.google.internal`. `localhost` and names ending in `.localhost` are always refused, whatever the policy says, since they name this machine. Any other name, including one that matches an `upstream` block defined in a config the check does not see, follows `upstreams.hostnames`:

  | Value | Host names |
  |---|---|
  | `list` (the default when unset) | allowed when `upstreams.hostname_list` holds the name, compared folding only ASCII letters and without a trailing `.` |
  | `allow` | all allowed |
  | `deny` | all refused |

  A host name's address is only known when nginx resolves it, when it loads the config or at run time with `resolve` or a `resolver`, so the rule cannot tell where a name leads. `allow` gives no protection against a name that resolves to an internal address, or to a loopback address through `/etc/hosts`, such as `ip6-localhost` or the machine's own host name. List only names whose DNS you control.

OCSP: `ssl_stapling on`, and `ssl_ocsp on` or `leaf`, make nginx fetch OCSP responses from the url in the certificate's Authority Information Access extension, which whoever supplies the certificate chooses. They are refused unless a non-empty `ssl_stapling_responder` or `ssl_ocsp_responder` is in effect, set in the same block, an enclosing block or at the top level, so the checked responder url is used instead. An empty responder is refused itself, since nginx treats it as unset, and it overrides one set in an enclosing block. For `ssl_stapling`, a non-empty `ssl_stapling_file` in effect is enough, since nginx then never fetches. An empty `ssl_stapling_file` is refused like an empty responder, since nginx only uses a non-empty name and otherwise fetches from the certificate's url. A responder or `ssl_stapling_file` without an argument counts as empty. An empty responder or `ssl_stapling_file` is reported once, where it is written, and not again at the `ssl_stapling` or `ssl_ocsp` it applies to. In a fragment the setting must be in the fragment. An `ssl_stapling on` in the `http` block outside the checked fragment is the operator's own setting, which the check does not see.

Messages name the directive, its target, the address the host was read as and the setting that would allow it.

| Risk | Default action |
|---|---|
| high | refuse |

## Policy

```yaml
upstreams:
  allow: [172.17.0.0/16]
  hostnames: list
  hostname_list: [api.example.com]
```

The `strict` preset sets `upstreams.hostnames` to `list` with an empty `hostname_list` and no `allow` entries, so internal addresses and every host name outside the config's own upstream blocks are refused until the policy lists them. The `standard` preset and the dokku presets leave the rule off, since proxying to a local port is the most common setup.

## Upgrading

A policy that already has an `upstreams` section, written before this rule existed, starts refusing with it, since a rule the policy does not list runs at its default action, `refuse`. Set `rules.upstream-destination.action` to `off`, or fill in `upstreams.allow` and `upstreams.hostname_list`, before upgrading.

## Examples

Refused, with an empty upstreams section:

```nginx
proxy_pass http://127.0.0.1:5000;
proxy_pass http://127.1:5000;
proxy_pass http://[::ffff:10.0.0.1];
proxy_pass http://169.254.169.254/latest/;
proxy_pass http://$http_x_backend;
proxy_pass $scheme://203.0.113.5;
proxy_pass http://127.0.0.1$request_uri;
fastcgi_pass localhost:9000;
fastcgi_pass 203.0.113.5:$fpm_port;
proxy_pass http://app-web$is_args$args;
ssl_stapling on;
proxy_pass http://api.example.com;
```

Allowed, with 172.17.0.0/16 in upstreams.allow and api.example.com in upstreams.hostname_list:

```nginx
proxy_pass http://172.17.0.5:5000;
proxy_pass https://203.0.113.5/api$request_uri;
proxy_pass http://app-web/api$is_args$args;
proxy_pass http://api.example.com/v1/;
proxy_pass http://app-web;
upstream app-web {
    server 172.17.0.6:5000 max_fails=3;
}
```

Under the `strict` preset, which also sets `tls.require_upstream_verify`, `tls-floor` refuses the `https://` target above unless `proxy_ssl_verify on` and a `proxy_ssl_trusted_certificate` are in effect for it.
