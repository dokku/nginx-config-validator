#!/usr/bin/env bash
set -eo pipefail

# Runs inside a distro container. Lists the nginx versions and the nginx module symbols of every nginx package in the
# distro's own archives: Ubuntu main and universe, Debian main.

main() {
  declare desc="print the nginx versions and module symbols the distro packages"
  export DEBIAN_FRONTEND=noninteractive
  configure_apt
  restrict_sources
  apt-get update -qq >/dev/null
  apt-get install -y -qq --no-install-recommends binutils >/dev/null

  local versions version
  versions="$(apt-cache madison nginx | awk -F'|' '{gsub(/ /, "", $2); print $2}')"
  for version in $versions; do
    echo "version $version"
  done

  local work packages pkg candidate files file symbols
  work="$(mktemp -d)"
  chmod 777 "$work"
  packages="$(apt-cache pkgnames | sort)"
  for pkg in $packages; do
    if [[ ! "$pkg" =~ ^(nginx|nginx-(core|light|full|extras)|libnginx-mod-.+)$ ]]; then
      continue
    fi
    candidate="$(apt-cache policy "$pkg" | awk '/Candidate:/ {print $2}')"
    if [[ -z "$candidate" || "$candidate" == "(none)" ]]; then
      continue
    fi
    echo "package $pkg $candidate"
    (cd "$work" && apt-get download -qq "$pkg" >/dev/null)
    mkdir -p "$work/$pkg"
    dpkg-deb -x "$work/${pkg}"_*.deb "$work/$pkg"
    files="$(find "$work/$pkg" -type f \( -path '*/sbin/nginx' -o -name '*.so' \) | sort)"
    for file in $files; do
      nm -D --defined-only "$file" >"$work/symbols"
      symbols="$(awk '{print $3}' "$work/symbols" | sort -u)"
      for symbol in $symbols; do
        if [[ "$symbol" =~ ^(ngx|ndk)_[a-z0-9_]+_module$ ]]; then
          echo "symbol $pkg $symbol"
        fi
      done
    done
  done
}

configure_apt() {
  declare desc="let apt run as root without capabilities, in directories root owns"
  mkdir -p /tmp/apt/archives/partial /tmp/apt/lists/partial
  {
    echo 'APT::Sandbox::User "root";'
    echo 'Dir::Cache::Archives "/tmp/apt/archives/";'
    echo 'Dir::State::Lists "/tmp/apt/lists/";'
  } >/etc/apt/apt.conf.d/99inspect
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
