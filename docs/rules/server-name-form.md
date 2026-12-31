# server-name-form

Refuses a `server_name` that is not a host name, `_`, `""`, `$hostname`, `*.name`, `.name` or `name.*` with no empty, `.` or `..` labels, and a regex name that contains `/`. nginx uses the first server name as `$host` for requests without a Host header.

| Risk | Default action |
|---|---|
| high | refuse |

## Examples

Refused:

```nginx
server_name ...;
server_name /..;
```

Allowed:

```nginx
server_name app.example.com *.example.com;
```
