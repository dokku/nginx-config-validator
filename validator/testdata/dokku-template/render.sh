#!/usr/bin/env bash
set -eo pipefail

usage() {
  declare desc="prints how to call the script"
  echo "usage: render.sh" >&2
  echo "renders nginx.conf.sigil into http.conf and https.conf with sigil, using the inputs of dokku's plugins/nginx-vhosts/template_test.go" >&2
}

common_inputs() {
  declare desc="prints the inputs both renders share, one per line"
  cat <<'INPUTS'
APP=app
DOKKU_ROOT=/home/dokku
DOKKU_LIB_ROOT=/var/lib/dokku
NOSSL_SERVER_NAME=app.example.com
APP_SSL_PATH=/home/dokku/app/tls
DOKKU_APP_WEB_LISTENERS=127.0.0.1:5000
DOKKU_APP_WEB_LISTENER_HOST=app.web.bridge.docker
PROXY_UPSTREAM_PORTS=5000
PROXY_PORT=80
PROXY_SSL_PORT=443
PROXY_KEEPALIVE=
NGINX_BIND_ADDRESS_IP4=
NGINX_BIND_ADDRESS_IP6=::
NGINX_DNS_RESOLVER=
NGINX_DNS_RESOLVER_TIMEOUT=5s
NGINX_DNS_ZONE=docker
NGINX_ACCESS_LOG_PATH=/var/log/nginx/app-access.log
NGINX_ACCESS_LOG_FORMAT=
NGINX_ERROR_LOG_PATH=/var/log/nginx/app-error.log
NGINX_UNDERSCORE_IN_HEADERS=off
CLIENT_BODY_TIMEOUT=60s
CLIENT_HEADER_TIMEOUT=60s
CLIENT_MAX_BODY_SIZE=1m
KEEPALIVE_TIMEOUT=75s
LINGERING_TIMEOUT=5s
SEND_TIMEOUT=60s
PROXY_HTTP_VERSION=1.1
PROXY_CONNECT_TIMEOUT=60s
PROXY_READ_TIMEOUT=60s
PROXY_SEND_TIMEOUT=60s
PROXY_BUFFER_SIZE=4k
PROXY_BUFFERING=on
PROXY_BUFFERS=8 4k
PROXY_BUSY_BUFFERS_SIZE=8k
PROXY_X_FORWARDED_FOR=$remote_addr
PROXY_X_FORWARDED_PORT=$server_port
PROXY_X_FORWARDED_PROTO=$scheme
PROXY_X_FORWARDED_SSL=
HTTP2_DIRECTIVE_SUPPORTED=true
HTTP2_ENABLED=true
HTTP2_PUSH_SUPPORTED=false
HTTP3_ENABLED=false
HTTP3_SUPPORTED=false
PROXY_ROUTES=
PROXY_ROUTE_LISTENERS=
PROXY_REDIRECTS=
INPUTS
}

render() {
  declare desc="renders the template into a file with the common inputs and the given ones"
  declare DIR="$1" OUTPUT="$2"
  shift 2
  local -a inputs=()
  local line
  while IFS= read -r line; do
    inputs+=("$line")
  done < <(common_inputs)
  inputs+=("$@")
  sigil -f "$DIR/nginx.conf.sigil" "${inputs[@]}" | cat -s >"$DIR/$OUTPUT"
}

main() {
  declare desc="renders the template with https off and on"
  if [[ "$#" -gt 0 ]]; then
    usage
    return 1
  fi
  if ! command -v sigil >/dev/null; then
    echo "sigil is not installed" >&2
    return 1
  fi
  local dir
  dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  render "$dir" http.conf "PROXY_PORT_MAP=http:80:5000" "SSL_INUSE=" "SSL_SERVER_NAME="
  render "$dir" https.conf "PROXY_PORT_MAP=http:80:5000 https:443:5000" "SSL_INUSE=true" "SSL_SERVER_NAME=app.example.com"
}

main "$@"
