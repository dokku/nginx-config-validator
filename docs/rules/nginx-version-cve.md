# nginx-version-cve

Warns about nginx security advisories that affect a release between `nginx.min` and `nginx.max`. Each advisory is reported once per check, against the entry file, with no line.

Advisories come from `data/cves.json`, which a scheduled CI job rebuilds from [nginx.org's security advisories](https://nginx.org/en/security_advisories.html). A release is affected when it is in a vulnerable range and not fixed. A fixed entry such as `1.30.9+` covers later releases of its branch, and the newest fixed entry covers every later release. The releases tested are `nginx.min`, `nginx.max` and every release in the directive tables between them. When only one of them is set, an unset `nginx.min` is the oldest release in the directive tables, 1.18.0, and an unset `nginx.max` is the newest, as is `latest`. A policy that sets none of `nginx.min`, `nginx.max` and `nginx.distro` leaves the rule off. The message shows nginx.org's severity when the advisory gives one; the advisories nginx.org lists today give none. Advisories for nginx/Windows only, and ones listed as affecting every release with no fix, are left out.

The rule is skipped when `nginx.distro` is set, since distro packages carry fixes without changing the version. Raising `nginx.min` past the fixed release removes the finding.

| Risk | Default action |
|---|---|
| low | warn |

The risk is always `low`, so a `max_risk` ceiling never makes it refuse.

## Examples

The rule reads only the policy, so these examples are policies.

Warned for any config, since advisories affect nginx 1.24.0:

```yaml
nginx:
  min: 1.24.0
  max: 1.24.0
```

Allowed for any config, since distro packages carry fixes without changing the version:

```yaml
nginx:
  distro: debian-12
```
