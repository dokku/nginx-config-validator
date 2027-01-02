# Custom rules

`custom_rules` in the policy holds rules written in [CEL](https://cel.dev), run with [cel-go](https://github.com/cel-expr/cel-go). Custom rules are written by the policy author, not by the author of the config being checked.

```yaml
version: 1
custom_rules:
  - id: custom-no-server-tokens-on
    risk: low
    action: warn
    directives: [server_tokens]
    message: server_tokens should be off
    expr: args[0] == "on"
```

| Key | Meaning |
|---|---|
| `id` | The rule ID. It must start with `custom-` and be unique in the policy |
| `risk` | `low`, `medium`, `high` or `critical`. A risk above `max_risk` makes the rule refuse, unless its action is `off` |
| `action` | `refuse`, `warn` or `off` |
| `directives` | The directive names the rule sees. Left out or empty, the rule sees every statement |
| `message` | The start of each finding's message. Required |
| `expr` | A CEL expression that returns `true` when the statement violates the rule |

## Variables

The expression sees one statement at a time:

| Variable | Type | Value |
|---|---|---|
| `name` | `string` | The directive name |
| `args` | `list(string)` | The arguments, with quotes removed |
| `file` | `string` | The absolute path of the file the statement is in |
| `line` | `int` | The line the statement starts on, as nginx counts it, which can be lower than the real line after a Lua block (see the README) |
| `block_path` | `list(string)` | The enclosing blocks, outermost first, starting with the blocks of the check's context. For a `server` fragment, a statement in a `location` has `["http", "server", "location"]` |

Only CEL's standard functions and macros are available, such as `size`, `startsWith`, `endsWith`, `contains`, `matches`, `in`, `exists` and `all`.

Entries of `map`, `geo`, `types`, `split_clients` and `charset_map` blocks are not statements and are not seen. Statements of files given as capture context are not seen either.

## Errors

- An expression is compiled when the policy loads. A syntax error, an unknown variable, a type error or an expression that does not return a `bool` makes the policy invalid.
- An error while evaluating one statement, such as `args[0]` on a statement with no arguments, is a finding of the rule, with the rule's action and the error in its message. Guard with `size(args) > 0 && args[0] == "on"` to avoid it.
- Each evaluation may cost at most 100000 in cel-go's cost units, which roughly count the operations it performs, and all custom rules together may cost at most 10000000 in one check. Toward the check's budget, each evaluation costs at least 1, and reading `block_path` also costs its length. Going over either limit stops the check with an error, which callers treat as not allowed. A config with very many statements can reach the check's budget, so give each rule the directive names it needs rather than none.
- A constant regex passed to `matches` is compiled with the policy, so a regex that does not compile makes the policy invalid.

## Findings

A finding names the rule's message, the statement and the custom rule ID, for example:

```text
server_tokens should be off: "server_tokens on" (custom rule custom-no-server-tokens-on in custom_rules)
```

To allow what a custom rule flags, change its `action` or `expr` in `custom_rules`.
