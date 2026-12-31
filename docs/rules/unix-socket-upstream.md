# unix-socket-upstream

Refuses `*_pass` targets, `upstream` servers and `resolver` addresses on unix sockets unless the policy sets `allow.unix_sockets`. nginx parses a `*_pass` target with variables at run time and accepts a `unix:` host there, so a target with variables is also refused unless the literal text before its first variable settles that its host cannot start with `unix:`: it must hold a whole `://` followed by host text that is not the start of `unix:`, or, with no `://`, be neither the start of `unix:` nor the start of a scheme nginx strips (`http://`, `https://`, `grpc://`, `grpcs://`, `uwsgi://` or `suwsgi://`).

A variable the target's `location` sets to a literal is read as that literal, since nginx runs every `set` of the location before it builds the target, and a `set` value stays in place even when another config defines the variable with a `map` or `js_set`. This holds only when the location sets the variable to one literal, has no `if`, `rewrite`, `return`, `break` or `include`, and no other directive writes the variable, such as `set_unescape_uri`. A `set` in the enclosing `server` is not read this way.

| Risk | Default action |
|---|---|
| high | refuse |

## Examples

Refused:

```nginx
proxy_pass http://unix:/var/run/docker.sock:/;
proxy_pass http://$http_x_upstream;
fastcgi_pass $backend;
proxy_pass http:$http_x;
resolver unix:/dev/log;

location / {
    set $upstream "unix:/var/run/docker.sock:";
    proxy_pass http://$upstream;
}
```

Allowed:

```nginx
proxy_pass http://127.0.0.1:5000;
proxy_pass http://127.0.0.1:5000$request_uri;
fastcgi_pass localhost:$port;

location / {
    set $upstream "app.web.1:5000";
    proxy_pass http://$upstream;
}
```
