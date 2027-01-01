#!/usr/bin/env bash
set -eo pipefail

# Runs inspect.sh in each distro's container and regenerates data/distros.json. Needs docker. The images are pinned
# by digest; a new digest is a hand edit.

main() {
  declare desc="regenerate the distro table"
  local repo_root work
  repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT

  local distros=(
    "ubuntu-22.04=ubuntu:22.04@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f"
    "ubuntu-24.04=ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09"
    "ubuntu-26.04=ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd"
    "debian-12=debian:12@sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6"
    "debian-13=debian:13@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c"
  )

  local args=() spec name image
  for spec in "${distros[@]}"; do
    name="${spec%%=*}"
    image="${spec#*=}"
    docker run --rm --cap-drop ALL --security-opt no-new-privileges --pids-limit 256 --memory 2g \
      -v "$repo_root/internal/distros/inspect.sh:/inspect.sh:ro" "$image" bash /inspect.sh >"$work/$name.txt"
    args+=("$name=$image=$work/$name.txt")
  done

  (cd "$repo_root" && go run ./internal/distros -out data/distros.json "${args[@]}")
}

main "$@"
