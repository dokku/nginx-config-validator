#!/usr/bin/env bash
set -eo pipefail

# refresh.sh runs sigil on the template it copies, so only point it at a trusted dokku checkout.

main() {
  declare desc="copies dokku's default nginx template from a dokku checkout, renders it and regenerates the golden files for review"
  declare DOKKU_CHECKOUT="$1"
  if [[ -z "$DOKKU_CHECKOUT" ]]; then
    echo "usage: refresh.sh DOKKU_CHECKOUT" >&2
    return 1
  fi
  local dir repo commit template
  template="plugins/nginx-vhosts/templates/nginx.conf.sigil"
  if [[ -n "$(cd "$DOKKU_CHECKOUT" && git status --porcelain -- "$template")" ]]; then
    echo "$DOKKU_CHECKOUT has uncommitted changes to $template; commit or discard them so COMMIT names what is copied" >&2
    return 1
  fi
  dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  repo="$(cd "$dir/../../.." && pwd)"
  commit="$(cd "$DOKKU_CHECKOUT" && git rev-parse HEAD)"
  cp "$DOKKU_CHECKOUT/$template" "$dir/nginx.conf.sigil"
  echo "$commit" >"$dir/COMMIT"
  bash "$dir/render.sh"
  (cd "$repo" && GOWORK=off go test ./validator -run TestDokkuTemplateGolden -update)
  echo "copied the template at dokku commit $commit; review the diff of $dir before committing it"
}

main "$@"
