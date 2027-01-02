# value-blocklist

Reports parameters that contain a word from `words`, compared without case, both as written and after nginx removes quotes and escapes. Directive names are not checked, but the keys of `map` and other value block entries are. It follows ingress-nginx's annotation word blocklist. It is not a security boundary: a substring list is easy to get around, as ingress-nginx's own history shows. When turned on, set its action to `refuse`.

```yaml
rules:
  value-blocklist:
    action: refuse
    words: [_by_lua, load_module]
```

| Risk | Default action |
|---|---|
| low | off |

## Options

| Option | Values | Default | Meaning |
|---|---|---|---|
| `words` | a list of strings | empty | the words to report; an empty list reports nothing |

## Examples

Refused:

```nginx
add_header X "foo_by_lua";
```

Allowed:

```nginx
add_header X "foo";
```
