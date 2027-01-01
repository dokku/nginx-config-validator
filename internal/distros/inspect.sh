#!/usr/bin/env bash
set -eo pipefail

# Runs inside a distro container. Lists the nginx versions and the nginx module symbols of every nginx package in the
# distro's own archives: Ubuntu main and universe, Debian main.

main() {
  declare desc="print the nginx versions and module symbols the distro packages"
  export DEBIAN_FRONTEND=noninteractive
  restrict_sources
  apt-get update -qq >/dev/null
  apt-get install -y -qq --no-install-recommends binutils >/dev/null

  local version
  while read -r version; do
    echo "version $version"
  done < <(apt-cache madison nginx | awk -F'|' '{gsub(/ /, "", $2); print $2}')

  local work pkg candidate file symbol
  work="$(mktemp -d)"
  chmod 777 "$work"
  while read -r pkg; do
    candidate="$(apt-cache policy "$pkg" | awk '/Candidate:/ {print $2}')"
    if [[ -z "$candidate" || "$candidate" == "(none)" ]]; then
      continue
    fi
    echo "package $pkg $candidate"
    (cd "$work" && apt-get download -qq "$pkg" >/dev/null)
    mkdir -p "$work/$pkg"
    dpkg-deb -x "$work/${pkg}"_*.deb "$work/$pkg"
    while read -r file; do
      while read -r symbol; do
        echo "symbol $pkg $symbol"
      done < <(nm -D --defined-only "$file" | awk '{print $3}' | grep -E '^(ngx|ndk)_[a-z0-9_]+_module$' | sort -u)
    done < <(find "$work/$pkg" -type f \( -path '*/sbin/nginx' -o -name '*.so' \))
  done < <(apt-cache pkgnames | grep -E '^(nginx|nginx-(core|light|full|extras)|libnginx-mod-.+)$' | sort)
}

restrict_sources() {
  declare desc="limit apt to the distro's own archives"
  local id components
  id="$(awk -F= '$1 == "ID" {gsub(/"/, "", $2); print $2}' /etc/os-release)"
  components="main"
  if [[ "$id" == "ubuntu" ]]; then
    components="main universe"
  fi
  if [[ -f /etc/apt/sources.list ]]; then
    sed -E "s/^(deb[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]+)[[:space:]].*/\1 $components/" /etc/apt/sources.list | awk '!seen[$0]++' >/tmp/sources.list
    mv /tmp/sources.list /etc/apt/sources.list
  fi
  local file
  for file in /etc/apt/sources.list.d/*.sources; do
    if [[ -f "$file" ]]; then
      sed -i -E "s/^Components:.*/Components: $components/" "$file"
    fi
  done
}

main "$@"
