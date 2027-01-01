# nginx-version-cve

Warns about nginx security advisories that affect a release between `nginx.min` and `nginx.max`. Each advisory is reported once per check, against the entry file, with no line.

Advisories come from `data/cves.json`, which a scheduled CI job rebuilds from [nginx.org's security advisories](https://nginx.org/en/security_advisories.html). A release is affected when it is in a vulnerable range and not fixed. A fixed entry such as `1.30.9+` covers later releases of its branch, and the newest fixed entry covers every later release. The releases tested are `nginx.min`, `nginx.max` and every release in the directive tables between them. When only one of them is set, an unset `nginx.min` is the oldest release in the directive tables, 1.18.0, and an unset `nginx.max` is the newest, as is `latest`, or `nginx.min` when that is newer, since the tables lag nginx releases. A policy that sets none of `nginx.min`, `nginx.max` and `nginx.distro` leaves the rule off. The message shows nginx.org's severity when the advisory gives one; the advisories nginx.org lists today give none. Two kinds of advisory are left out: ones whose vulnerable releases are all nginx/Windows ranges, and ones listed as affecting every release with no fixed release. nginx/Windows ranges are also left out of advisories that have other ranges. Any other advisory without a CVE or a vulnerable release range makes the rebuild fail.

When nginx.min is affected, the message names the fixed release on nginx.min's branch, or the newest fixed release when that branch has none, and says to raise nginx.max too when that release is above an explicit nginx.max. When nginx.max is unset or `latest`, it follows a newer nginx.min, so the message only says to raise nginx.min. When only a later release is affected, it says to lower nginx.max below that release. nginx.min may not be above an explicit nginx.max, and both must be versions the validator can compare.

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
