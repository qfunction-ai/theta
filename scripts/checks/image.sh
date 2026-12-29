#!/usr/bin/env bash
# Looks into an image:  bash scripts/checks/image.sh <image>
set -euo pipefail
cd "$(dirname "$0")/../.."
IMAGE="${1:?which image}"

# how it starts if nobody says anything else: as the server's user, and never as root
CONFIG="$(docker image inspect --format '{{.Config.User}}|{{json .Config.Entrypoint}}|{{json .Config.Volumes}}|{{range $p, $_ := .Config.ExposedPorts}}{{$p}} {{end}}' "$IMAGE")"
if [ "$CONFIG" != '21001:21001|null|null|8283/tcp ' ]; then echo "WRONG  the image's own settings: $CONFIG" >&2; exit 1; fi

exec docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 256 --memory 2g \
  --tmpfs /tmp:size=512m,mode=1777 -v "$PWD/scripts/checks/inside_the_image.py:/check.py:ro" "$IMAGE" python -I /check.py
