#!/usr/bin/env bash
set -eo pipefail

# Clones nginx and the third-party modules into a cache directory and regenerates directives/table.gen.go.
# The module list follows the modules OpenResty enables by default, plus njs.

main() {
  declare desc="regenerate the directive tables"
  local repo_root cache
  repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
  cache="${GENERATE_CACHE:-$repo_root/tmp/generate}"
  mkdir -p "$cache"

  fetch "$cache/nginx" https://github.com/nginx/nginx.git

  local modules=(
    "lua=https://github.com/openresty/lua-nginx-module.git"
    "stream_lua=https://github.com/openresty/stream-lua-nginx-module.git"
    "njs=https://github.com/nginx/njs.git"
    "ndk=https://github.com/vision5/ngx_devel_kit.git"
    "echo=https://github.com/openresty/echo-nginx-module.git"
    "headers_more=https://github.com/openresty/headers-more-nginx-module.git"
    "set_misc=https://github.com/openresty/set-misc-nginx-module.git"
    "srcache=https://github.com/openresty/srcache-nginx-module.git"
    "memc=https://github.com/openresty/memc-nginx-module.git"
    "redis2=https://github.com/openresty/redis2-nginx-module.git"
    "rds_json=https://github.com/openresty/rds-json-nginx-module.git"
    "rds_csv=https://github.com/openresty/rds-csv-nginx-module.git"
    "encrypted_session=https://github.com/openresty/encrypted-session-nginx-module.git"
    "form_input=https://github.com/calio/form-input-nginx-module.git"
    "xss=https://github.com/openresty/xss-nginx-module.git"
    "array_var=https://github.com/openresty/array-var-nginx-module.git"
    "lua_upstream=https://github.com/openresty/lua-upstream-nginx-module.git"
  )

  local args=(-nginx "$cache/nginx" -out "$repo_root/directives/table.gen.go")
  local spec name url
  for spec in "${modules[@]}"; do
    name="${spec%%=*}"
    url="${spec#*=}"
    fetch "$cache/$name" "$url"
    args+=(-module "$name=$cache/$name")
  done

  (cd "$repo_root" && go run ./internal/generate "${args[@]}")
}

fetch() {
  declare desc="clone a repository, or update an existing clone"
  local dir="$1" url="$2"
  if [[ -d "$dir/.git" ]]; then
    git -C "$dir" fetch --quiet --tags origin
    git -C "$dir" reset --quiet --hard origin/HEAD
  else
    git clone --quiet "$url" "$dir"
  fi
}

main "$@"
