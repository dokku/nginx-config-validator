# resolver-not-allowed

Refuses `resolver` addresses that are not in the policy's `upstreams.resolvers`, so a config cannot point nginx's run-time name lookups at a DNS server of its choosing, which would then decide where `*_pass` targets with variables and upstream servers with `resolve` connect. Without an `upstreams` section the rule finds nothing.

Each address of every `resolver`, in `http`, `server`, `location`, `upstream`, `stream` and `mail`, is read as nginx reads it: an IPv4 address in any of the forms [upstream-destination](upstream-destination.md) describes, such as `127.53` for `127.0.0.53`, or an IPv6 address between `[` and `]`, each with an optional port. IPv4-mapped IPv6 addresses are compared as the IPv4 address they map. The `valid=`, `ipv4=` and `ipv6=` parameters are ignored, and `unix:` addresses are left to [unix-socket-upstream](unix-socket-upstream.md). An IPv6 address without brackets, which nginx does not accept, is refused with a message saying to add them. OpenResty's `local=on`, or `local=` with a file, uses the name servers of the machine's `resolv.conf`, which the list cannot name, so it is refused; `local=off` is ignored.

`upstreams.resolvers` holds IP addresses and CIDRs. An address outside all of them is refused, and so is a host name, which nginx resolves itself when it loads the config, so the rule cannot tell which server it names. To allow any resolver given as an IP address, as dokku's `dns-resolver` property does, set `upstreams.resolvers` to `[0.0.0.0/0, "::/0"]`.

Messages name the resolver address, the address it was read as and the setting that would allow it.

| Risk | Default action |
|---|---|
| high | refuse |

## Policy

```yaml
upstreams:
  resolvers: [127.0.0.53, "10.0.0.0/8"]
```

The `strict` preset leaves `upstreams.resolvers` empty, so every `resolver` is refused until the policy lists it. The `standard` preset and the dokku presets leave the rule off.

## Upgrading

A policy that already has an `upstreams` section, written before this rule existed, starts refusing with it, since a rule the policy does not list runs at its default action, `refuse`. Set `rules.resolver-not-allowed.action` to `off`, or list the resolvers in `upstreams.resolvers`, before upgrading.

## Examples

Refused, with 127.0.0.53 in upstreams.resolvers:

```nginx
resolver 8.8.8.8;
resolver 127.0.0.53 10.0.0.2;
resolver dns.example.com;
resolver local=on;
```

Allowed, with 127.0.0.53 in upstreams.resolvers:

```nginx
resolver 127.0.0.53 valid=30s ipv6=off;
resolver 127.0.0.53:53;
resolver [::ffff:127.0.0.53];
```
