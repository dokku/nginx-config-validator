# unix-socket-upstream

Refuses `*_pass` targets, `upstream` servers and `resolver` addresses on unix sockets unless the policy sets `allow.unix_sockets`. The same setting also allows `listen` on a unix socket, see [listen-socket-option](listen-socket-option.md), so set it only when both are acceptable. nginx parses a `*_pass` target with variables at run time and accepts a `unix:` host there, so a target with variables is also refused unless the literal text before its first variable settles that its host cannot start with `unix:`: it must hold a whole `://` followed by host text that is not the start of `unix:`, or, with no `://`, be neither the start of `unix:` nor the start of a scheme nginx strips (`http://`, `https://`, `grpc://`, `grpcs://`, `uwsgi://` or `suwsgi://`).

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
```

Allowed:

```nginx
proxy_pass http://127.0.0.1:5000;
proxy_pass http://127.0.0.1:5000$request_uri;
fastcgi_pass localhost:$port;
```
