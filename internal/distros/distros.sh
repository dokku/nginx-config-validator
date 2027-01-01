#!/usr/bin/env bash
set -eo pipefail

# Runs inspect.sh in each distro's container and regenerates data/distros.json. Needs docker.

main() {
  declare desc="regenerate the distro table"
  local repo_root work
  repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT

  local distros=(
    "ubuntu-22.04=ubuntu:22.04"
    "ubuntu-24.04=ubuntu:24.04"
    "ubuntu-26.04=ubuntu:26.04"
    "debian-12=debian:12"
    "debian-13=debian:13"
  )

  local args=() spec name image
  for spec in "${distros[@]}"; do
    name="${spec%%=*}"
    image="${spec#*=}"
    docker run --rm --pull always -v "$repo_root/internal/distros/inspect.sh:/inspect.sh:ro" "$image" bash /inspect.sh >"$work/$name.txt"
    args+=("$name=$image=$work/$name.txt")
  done

  (cd "$repo_root" && go run ./internal/distros -out data/distros.json "${args[@]}")
}

main "$@"
