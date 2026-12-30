#!/usr/bin/env bash
# The tests of scripts/theta-backup.sh. They start Theta's containers for real, two or three times, and take about ten minutes.
#
#   THETA_IMAGE=theta-containers:dev bash scripts/checks/backup_tests.sh [more arguments for pytest]
#
# They need Docker, `age` (brew install age, apt install age), and Python with pytest. Each installation has a project of its own, whose
# name begins with `bk`, and goes away at the end. Nothing else is touched.
set -euo pipefail
cd "$(dirname "$0")/../.."
for program in docker age age-keygen; do
  command -v "$program" >/dev/null || { echo "$program is missing" >&2; exit 2; }
done
[ -n "${THETA_IMAGE:-}" ] || { echo "THETA_IMAGE has to name the image" >&2; exit 2; }
docker image inspect "$THETA_IMAGE" >/dev/null || exit 2
exec "${PYTHON:-python3}" -m pytest -q -p no:cacheprovider --no-header tests/backup "$@"
