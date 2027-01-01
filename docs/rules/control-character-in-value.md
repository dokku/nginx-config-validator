# control-character-in-value

Refuses a directive whose name or a parameter holds a carriage return or line feed, either written inside a quoted string that spans lines or as a `\r` or `\n` escape, which nginx turns into the character. Entries of `map` and other value blocks are checked too, since their values can end up in headers. The parser already refuses NUL bytes. Multi-line quoted strings, such as a `log_format` split over lines inside one pair of quotes, are refused as well, which is why it is off by default. The `strict` preset turns it on.

| Risk | Default action |
|---|---|
| high | off |

## Examples

Refused:

```nginx
add_header X "a\r\nSet-Cookie: x=1";
map $uri $x { default "a\nb"; }
```

Allowed:

```nginx
add_header X "a b";
log_format main '$remote_addr '
                '$request';
```
