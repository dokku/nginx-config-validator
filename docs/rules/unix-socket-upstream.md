# unix-socket-upstream

Refuses `*_pass` targets and `upstream` servers on unix sockets unless the policy sets `allow.unix_sockets`. nginx parses a `*_pass` target with variables at run time and accepts a `unix:` host there, so a target is also refused when its scheme holds a variable, or its host starts with a variable or with literal text that a variable could turn into `unix:`.

| Risk | Default action |
|---|---|
| high | refuse |

## Examples

Refused:

```nginx
proxy_pass http://unix:/var/run/docker.sock:/;
proxy_pass http://$http_x_upstream;
fastcgi_pass $backend;
```

Allowed:

```nginx
proxy_pass http://127.0.0.1:5000;
proxy_pass http://127.0.0.1:5000$request_uri;
```
