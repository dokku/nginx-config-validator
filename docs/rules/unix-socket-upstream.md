# unix-socket-upstream

Refuses `*_pass` targets and `upstream` servers on unix sockets unless the policy sets `allow.unix_sockets`.

| Risk | Default action |
|---|---|
| high | refuse |

## Examples

Refused:

```nginx
proxy_pass http://unix:/var/run/docker.sock:/;
```

Allowed:

```nginx
proxy_pass http://127.0.0.1:5000;
```
