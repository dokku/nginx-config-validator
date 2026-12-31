# variable-in-path

Refuses variables and regex captures in file paths and request uris unless the policy sets `allow.variable_paths`. Log paths are left to `log-path`, and only the part of a uri before its query string is checked.

| Risk | Default action |
|---|---|
| high | refuse |

## Examples

Refused:

```nginx
root /srv/app/$host;
try_files $uri $uri/ /index.html;
```

Allowed:

```nginx
root /srv/app;
return 301 https://$host$request_uri;
```
