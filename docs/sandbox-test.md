# sandbox-test

`check --sandbox-test` runs `nginx -t` on a config after the policy allows it. It never runs when the policy refuses the config. When `nginx -t` fails, the check reports one `sandbox-test` finding holding every error nginx printed, at the file and line the last one names, and exits 1. nginx stops at its first error, but it echoes config text as written, so a line feed in the config can make more lines that look like errors; the finding writes the line feeds between them as `\x0a`. Warnings are left out, since `nginx -t` passes a config it only warns about. The SDK does not offer this; only the CLI runs it.

```shell
nginx-config-validator check --preset standard --sandbox-test [--image IMAGE] [--network bridge|none] FILE
```

## The container

`nginx -t` runs in a throwaway docker container:

- `--rm --read-only --network <mode> --name nginx-config-validator-<pid>-<random> --label com.dokku.nginx-config-validator.sandbox`.
- `--user` set to the caller's uid and gid. A caller running as root gets uid and gid 65534 instead, since nginx started as root without capabilities cannot set up its temp directories. Files the config names must then be readable by that user, and a finding for a permission error says so.
- `--cap-drop ALL --security-opt no-new-privileges --pids-limit 64 --memory 1g`.
- `--sysctl net.ipv4.ip_unprivileged_port_start=0 --sysctl net.ipv4.ip_nonlocal_bind=1`, and `net.ipv6.ip_nonlocal_bind=1` when the host has IPv6.
- An empty tmpfs (`--mount type=tmpfs`, mode 1777, 16 MB) over `/tmp`, `/run`, `/var/log/nginx`, `/var/lib/nginx`, `/var/cache/nginx` every `paths.log` and `paths.cache` directory, and the directories the image's nginx was built to write its pid, lock and log files and temp files to, read from `nginx -V` in a first container, which runs read-only as the same user, with no network, mounts or capabilities and with a process and memory limit. OpenResty images write those under their prefix, such as `/usr/local/openresty/nginx/logs`.
- Read-only bind mounts (`--mount type=bind,...,readonly`) of the config and every file it includes, every certificate or other file without variables that `read-path` allowed, and the `paths.serve` directories, except one that holds the `--conf-root` directory. Nothing else from the host. A file that does not exist or is not a regular file, and a serve directory that does not exist, is not mounted, so docker never creates it on the host; `nginx -t` then fails on a missing file as it would on the host. A path with a control character cannot be mounted and exits 3.
- `--entrypoint nginx`, so the image's own startup scripts do not run.

The run is killed after 120 seconds, and the container is removed with `docker rm --force` afterwards, also when the check is interrupted once. A second interrupt, or killing the CLI, exits right away and can leave a container and a temporary directory holding the generated config behind. To remove leftover containers:

```shell
docker ps --all --quiet --filter label=com.dokku.nginx-config-validator.sandbox | xargs --no-run-if-empty docker rm --force
```

A failure of the sandbox itself, such as nginx writing to a directory that has no tmpfs, exits 3 rather than refusing the config.

## Fragments

nginx -t is pointed at a generated config mounted in the `--conf-root` directory, so relative includes resolve against the same directory as in the static check. It includes the file inside the blocks its context needs: `events {}`, then `http { server { location / { ... } } }` down to the context, or `stream { ... }` for the stream contexts. The generated stream server listens on a unix socket under `/tmp`, since nginx requires a listen there; the generated http server has none, so a fragment's own `listen` does not clash with it. A config checked with context `main` is included at the top level.

## Network

The network defaults to `bridge`, because `nginx -t` resolves upstream host names and fails on them without a network. With `bridge`, the config can make DNS lookups and connections while `nginx -t` runs. Use `--network none` for configs whose upstreams are IP addresses.

## Image

`--image` names the image, which cannot start with `-`. The default is `nginx:<nginx.max>`, or `nginx:mainline` when `nginx.max` is `latest` or unset. With `nginx.distro` set, such as `ubuntu-22.04`, the default is an image built from the distro's base image with its own `nginx` package, tagged `nginx-config-validator/<distro>:<hash of the Dockerfile>` and reused while that tag exists. OpenResty users pass their image. With `--image`, `nginx.distro` is not used, unless the image is the distro's own tag. A missing image is pulled first; pulling or building may take up to ten minutes.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The policy and `nginx -t` allow the config |
| 1 | The policy or `nginx -t` refuses the config |
| 3 | docker is missing, the image could not be pulled or built, docker failed, the sandbox failed, or `nginx -t` did not finish in time |
