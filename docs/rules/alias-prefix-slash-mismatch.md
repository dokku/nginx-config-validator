# alias-prefix-slash-mismatch

Refuses an `alias` in a prefix location unless both end in `/` or neither does, judged with every variable in the alias empty. nginx replaces the prefix with the alias, so `location /x` with `alias /dir/` maps `/x../file` to `/dir/../file`.

| Risk | Default action |
|---|---|
| high | refuse |

## Examples

Refused:

```nginx
location /x { alias /srv/app/; }
location /x { alias /srv/app/$host; }
```

Allowed:

```nginx
location /x/ { alias /srv/app/; }
```
