#!/usr/bin/env bash
# Runs a command with a Postgres of its own, which is gone afterwards. For the tests that need LETTA_TEST_PG_URI:
#
#   bash scripts/checks/with_postgres.sh uv run pytest tests/security/test_tools_through_the_runner_for_real.py -q
set -euo pipefail
[ $# -gt 0 ] || { sed -n '2,4p' "$0"; exit 2; }
NAME=theta-test-postgres-$$
POSTGRES_PASSWORD=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
export POSTGRES_PASSWORD  # Docker takes it from here, so it stands in no command
IMAGE=$(sed -n 's/^ *image: \(pgvector[^ ]*@sha256:[0-9a-f]*\)$/\1/p' "$(dirname "$0")/../../deploy/compose.yaml")  # the one that Theta comes with
[ -n "$IMAGE" ] || { echo "deploy/compose.yaml names no image of Postgres" >&2; exit 1; }
docker run -d --rm --name "$NAME" --memory 1g --cpus 2 --pids-limit 256 -e POSTGRES_PASSWORD -p 127.0.0.1::5432 "$IMAGE" >/dev/null
trap 'docker stop -t 5 "$NAME" >/dev/null' EXIT
for i in $(seq 61); do
  docker exec "$NAME" pg_isready -q -h 127.0.0.1 -U postgres && break
  [ "$i" -le 60 ] || { echo "Postgres didn't start within a minute" >&2; exit 1; }
  sleep 1
done
PORT=$(docker port "$NAME" 5432/tcp | sed 's/.*://')
LETTA_TEST_PG_URI="postgresql://postgres:$POSTGRES_PASSWORD@127.0.0.1:$PORT/postgres" "$@"
