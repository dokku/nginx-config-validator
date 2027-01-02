# tls-floor

Refuses TLS protocols older than the policy's `tls.min`, whether a config lists them or leaves nginx to enable them by default, cipher lists that enable weak ciphers, OpenSSL commands that change either, and, when the policy asks for it, TLS upstreams whose certificate nginx does not check. Without a `tls` section the rule finds nothing.

Protocols:

- `ssl_protocols`, `proxy_ssl_protocols`, `grpc_ssl_protocols` and `uwsgi_ssl_protocols`, in `http`, `stream` and `mail`, may not list a protocol below `tls.min`, which defaults to `TLSv1.2` when the section leaves it out. Protocol names are compared without case, as nginx does, so `tlsv1` is TLSv1.
- When TLS is on for a side and its directive is not set in the block or any enclosing block, nginx uses its default, which has changed over time:

  | nginx | Default protocols |
  |---|---|
  | 1.9.1 to 1.23.3 | `TLSv1 TLSv1.1 TLSv1.2` |
  | 1.23.4 to 1.27.2 | `TLSv1 TLSv1.1 TLSv1.2 TLSv1.3` |
  | 1.27.3 and later | `TLSv1.2 TLSv1.3` (`TLSv1 TLSv1.1` when built with an OpenSSL too old for TLSv1.2) |

  TLS is on for the server side with a `listen ... ssl`, `ssl on` or, in `mail`, `starttls on` or `only`, and for an upstream side with `proxy_pass https://`, `grpc_pass grpcs://`, `uwsgi_pass suwsgi://` or, in `stream`, `proxy_ssl on`. nginx turns `ssl` on for every server on an address and port when any `listen` on it has `ssl`, so a `listen` without `ssl` that shares an address and port with one that has it counts too, when both are in the checked config. An `ssl`, `starttls` or `proxy_ssl` set in an enclosing block is judged at each server that inherits it, with that server's own settings, so a server that turns it off or sets its own protocols is not refused. In a whole config, checked with the `main` context, the rule takes the default of `nginx.min`, the oldest release the policy covers, and refuses it when it holds a protocol below `tls.min`, once per block. A fragment cannot see what its parent blocks set, so there the rule checks only `ssl_protocols`, and only when the policy sets `tls.parent_protocols` to the protocols the parent `http` block sets. Otherwise the unset case is not checked in a fragment.

Ciphers: each list of `ssl_ciphers`, `proxy_ssl_ciphers`, `grpc_ssl_ciphers` and `uwsgi_ssl_ciphers` is split on `:`, spaces, commas and semicolons, as OpenSSL does. An element that names `NULL`, `eNULL`, `aNULL`, `ADH`, `AECDH`, `anon`, `EXPORT`, `EXP`, `RC4`, `DES`, `3DES`, `MD5`, `ALL`, `COMPLEMENTOFALL` or `COMPLEMENTOFDEFAULT`, compared without case, is refused, whether as the whole element, as one of the `+`-joined parts OpenSSL combines, or as a `-` or `_` separated part of a cipher name, so `DES-CBC3-SHA` and `TLS_RSA_WITH_3DES_EDE_CBC_SHA` match but `AESGCM` does not. A `DES` part of a name that also holds `CBC3`, `EDE` or `3DES` counts as `3DES`. Elements starting with `!` or `-` remove ciphers and `+` moves them, so they enable nothing, and a name excluded with `!` anywhere in the list is never refused, since OpenSSL never adds it back. OpenSSL matches the name after `!` with case, so `!null` removes nothing and does not excuse `NULL`, and `!DES` does not remove 3DES. OpenSSL starts a command at every `@` after an element's first character, so `HIGH@SECLEVEL=0` is `HIGH` followed by `@SECLEVEL=0`, and the check reads it the same way. Every command is refused except `@STRENGTH` and `@SECLEVEL=1` to `@SECLEVEL=5` written exactly so, since `@SECLEVEL=0` lets OpenSSL use every cipher it was built with and OpenSSL releases differ in how they read other values. `!aNULL` also removes `ADH`, `AECDH` and `anon`, and `!eNULL` and `!NULL` remove each other, as the OpenSSL aliases do. `anon` is only a part of cipher names, not an OpenSSL alias, so `!anon` removes nothing and does not excuse a name such as `TLS_DH_anon_WITH_AES_128_CBC_SHA`. A `@SECLEVEL=` command outside 1 to 5 is reported as lowering the security level, and any other command, such as `@strength`, as one the rule does not allow. The check matches names, not the ciphers OpenSSL expands a list to: it does not know which ciphers a group such as `HIGH`, `MEDIUM` or `DEFAULT` holds in the OpenSSL nginx is built with, so a weak cipher such a group holds in an old OpenSSL, such as 3DES in `HIGH` before OpenSSL 1.1.0, is not refused.

OpenSSL commands: `ssl_conf_command`, `proxy_ssl_conf_command`, `grpc_ssl_conf_command` and `uwsgi_ssl_conf_command` may not set `Protocol`, `MinProtocol`, `MaxProtocol`, `CipherString` or `Ciphersuites`, compared without case, since those override the protocols and ciphers the directives above set, and `Ciphersuites` can enable TLSv1.3 suites without encryption. Other commands are allowed.

Upstream certificates: with `tls.require_upstream_verify` set, a `proxy_pass https://`, `grpc_pass grpcs://` or `uwsgi_pass suwsgi://` target, or `proxy_ssl on` in `stream`, needs `proxy_ssl_verify`, `grpc_ssl_verify` or `uwsgi_ssl_verify` `on` in its block or an enclosing one. In a fragment it must be set in the fragment itself. A target whose scheme is a variable is not checked; [proxy-pass-variable-scheme](proxy-pass-variable-scheme.md) reports those.

Messages name the directive, its value and the setting that would allow it.

| Risk | Default action |
|---|---|
| medium | refuse |

## Policy

```yaml
nginx:
  min: 1.24.0
tls:
  min: TLSv1.2
  require_upstream_verify: true
  parent_protocols: [TLSv1.2, TLSv1.3]
```

The `strict` preset sets `tls.min` to `TLSv1.2` and `tls.require_upstream_verify`. The `standard` preset leaves the rule off, since the stock `nginx.conf` of Debian 12 and Ubuntu 22.04 enables TLSv1 and TLSv1.1, and the dokku presets leave it off too.

## Upgrading

A policy that already has a `tls` section, written before this rule existed, starts refusing with it, since a rule the policy does not list runs at its default action, `refuse`. Set `rules.tls-floor.action` to `off`, or fix the protocols, ciphers and OpenSSL commands it reports, before upgrading.

## Examples

Refused, with tls.min TLSv1.2 and tls.require_upstream_verify set:

```nginx
ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
ssl_ciphers HIGH:RC4-SHA;
grpc_ssl_ciphers HIGH@SECLEVEL=0;
proxy_ssl_ciphers DES-CBC3-SHA;
ssl_conf_command MinProtocol TLSv1;
location / {
    proxy_pass https://api.example.com;
}
```

Allowed, with tls.min TLSv1.2 and tls.require_upstream_verify set:

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers HIGH:!aNULL:!MD5;
location / {
    proxy_ssl_verify on;
    proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
    proxy_ssl_protocols TLSv1.2 TLSv1.3;
    proxy_pass https://api.example.com;
}
```
