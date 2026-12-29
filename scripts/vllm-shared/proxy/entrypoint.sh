#!/bin/sh
# Render, check, start. Any problem stops the container before it listens.
set -eu
RUN="${PROXY_RUN:-/tmp/vllm-proxy}"
HERE="$(cd "$(dirname "$0")" && pwd)"
"$HERE/render.sh" "$RUN"
nginx -t -q -c "$RUN/proxy.conf"
exec nginx -c "$RUN/proxy.conf" -g 'daemon off;'
