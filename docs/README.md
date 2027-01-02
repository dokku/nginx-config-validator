# Documentation

- [Variables in paths](variables.md): which variables paths may use and how values are judged
- [sandbox-test](sandbox-test.md): running `nginx -t` in a throwaway container from the CLI
- [Presets](presets.md): the `standard`, `strict`, `dokku-app` and `dokku-openresty-include` policies
- [Custom rules](custom-rules.md): rules written in CEL in the policy
- [Simulate](simulate.md): which server and location nginx picks for a request
- [Language server](lsp.md): checking files as they are edited

## Rules

| Rule | Risk | Default action |
|---|---|---|
| [startup-code-directive](rules/startup-code-directive.md) | critical | refuse |
| [scripting-directive](rules/scripting-directive.md) | high | refuse |
| [include-arguments](rules/include-arguments.md) | high | refuse |
| [include-path](rules/include-path.md) | high | refuse |
| [include-not-allowed](rules/include-not-allowed.md) | high | off |
| [autoindex-not-allowed](rules/autoindex-not-allowed.md) | medium | off |
| [serve-path](rules/serve-path.md) | high | refuse |
| [read-path](rules/read-path.md) | high | refuse |
| [log-path](rules/log-path.md) | high | refuse |
| [cache-path](rules/cache-path.md) | high | refuse |
| [variable-in-path](rules/variable-in-path.md) | high | refuse |
| [unsafe-path-variable](rules/unsafe-path-variable.md) | high | refuse |
| [dot-segment-in-path](rules/dot-segment-in-path.md) | high | refuse |
| [unsafe-regex-capture](rules/unsafe-regex-capture.md) | high | refuse |
| [alias-prefix-slash-mismatch](rules/alias-prefix-slash-mismatch.md) | high | refuse |
| [server-name-form](rules/server-name-form.md) | high | refuse |
| [unix-socket-upstream](rules/unix-socket-upstream.md) | high | refuse |
| [deprecated-directive](rules/deprecated-directive.md) | low | warn |
| [module-unavailable](rules/module-unavailable.md) | low | warn |
| [nginx-version-cve](rules/nginx-version-cve.md) | low | warn |
| [reserved-name](rules/reserved-name.md) | high | refuse |
| [inherited-http-directive](rules/inherited-http-directive.md) | high | off |
| [listen-socket-option](rules/listen-socket-option.md) | high | off |
| [server-name-not-allowed](rules/server-name-not-allowed.md) | high | refuse |
| [location-path-charset](rules/location-path-charset.md) | medium | off |
| [control-character-in-value](rules/control-character-in-value.md) | high | off |
| [value-blocklist](rules/value-blocklist.md) | low | off |
| [fragment-context](rules/fragment-context.md) | high | refuse |
| [unknown-directive](rules/unknown-directive.md) | medium | warn |
| [module-not-allowed](rules/module-not-allowed.md) | high | refuse |
| [shared-variable-definition](rules/shared-variable-definition.md) | high | off |
| [zone-size](rules/zone-size.md) | medium | refuse |
| [size-limit](rules/size-limit.md) | medium | refuse |
| [timeout-range](rules/timeout-range.md) | low | refuse |
| [upstream-destination](rules/upstream-destination.md) | high | refuse |
| [resolver-not-allowed](rules/resolver-not-allowed.md) | high | refuse |
| [tls-floor](rules/tls-floor.md) | medium | refuse |

## gixy-style checks

These report config mistakes rather than policy violations. They warn by default, and refuse only when the policy sets their action to `refuse` or their risk is above `max_risk`. They are written from the descriptions of gixy's checks, and of semgrep's nginx rules where gixy has none, not from their code. They do not always match those checks; each page says where it differs.

| Rule | Risk | Default action |
|---|---|---|
| [alias-traversal](rules/alias-traversal.md) | medium | warn |
| [proxy-pass-variable-host](rules/proxy-pass-variable-host.md) | medium | warn |
| [proxy-pass-variable-scheme](rules/proxy-pass-variable-scheme.md) | medium | warn |
| [header-injection](rules/header-injection.md) | medium | warn |
| [host-spoofing](rules/host-spoofing.md) | low | warn |
| [add-header-redefinition](rules/add-header-redefinition.md) | low | warn |
| [unanchored-regex](rules/unanchored-regex.md) | low | warn |
| [regex-redos](rules/regex-redos.md) | low | warn |
| [missing-internal](rules/missing-internal.md) | low | warn |
| [h2c-smuggling](rules/h2c-smuggling.md) | medium | warn |
