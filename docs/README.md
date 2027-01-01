# Documentation

- [Variables in paths](variables.md): which variables paths may use and how values are judged
- [Presets](presets.md): the `dokku-app` and `dokku-openresty-include` policies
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
