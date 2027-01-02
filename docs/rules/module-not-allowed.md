# module-not-allowed

Refuses directives from modules listed in `deny.modules`, and directives listed in `deny.directives`. A module name matches the module itself and its `http_`, `stream_` and `mail_` forms, so `perl` matches `http_perl` and `lua` matches `lua` and `stream_lua`. When a directive has definitions in several modules, the ones allowed in the block it sits in decide. The `standard` preset denies `perl`, `strict` denies `perl`, `lua` and `njs`, and the dokku presets turn it off.

| Risk | Default action |
|---|---|
| high | refuse |

## Examples

Refused:

```nginx
# with deny.modules [perl, lua]
perl_set $x 'sub { 1 }';
location / { content_by_lua_block { ngx.say(1) } }
```

Allowed:

```nginx
# with deny.modules [perl, lua]
location / { js_content main.handler; }
```
