#!/usr/bin/env bash
# The tests of what runs as root: the container for tools, and the setup of the secrets. They need Linux and several users, so everybody runs them
# in a container, a Mac and GitHub alike.
#
#   bash scripts/checks/runner_tests.sh                          all of them, about a minute
#   bash scripts/checks/runner_tests.sh -k "the_time_is_over"    or any other options of pytest
#
# The tests need more rights than what they test: they look at other users' processes and give files away. They start each program with exactly the
# rights that it has in the real containers. The limits are for the machine: one of the tools here forks without end. 1024 processes, because one
# test has 64 places. The files are copied inside the container: Landlock doesn't know a file again that comes from the shared folders of a Mac.
set -euo pipefail
cd "$(dirname "$0")/../.."
NAME=theta-runner-test
FILES=()  # no mapfile: the Bash of a Mac is 3.2
while IFS= read -r file; do FILES+=("$file"); done < <(bash scripts/checks/ci_tests.sh list runner)
TESTS=()  # without the rest of tests, whose conftest needs the whole of Theta
for folder in tests/runner tests/setup; do if [ -d "$folder" ]; then TESTS+=(-v "$PWD/$folder:/given/$folder:ro"); fi; done
MARKITDOWN="$(sed -n '/^name = "markitdown"$/{n;s/version = "\(.*\)"/\1/p;}' uv.lock)"

docker build -q -t "$NAME" --build-arg "MARKITDOWN=$MARKITDOWN" - <<'IMAGE' >/dev/null
FROM python:3.12-slim
ARG MARKITDOWN
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends libseccomp2 \
 && pip install -q --root-user-action=ignore pytest "markitdown[pdf,docx]==$MARKITDOWN"
IMAGE

exec docker run --rm --name "$NAME" --cap-add SYS_PTRACE --pids-limit 1024 --memory 4g --memory-swap 4g --cpus 2 --tmpfs /tmp:size=1g,mode=1777 \
  -v "$PWD/letta:/given/letta:ro" "${TESTS[@]}" -e PYTHONDONTWRITEBYTECODE=1 "$NAME" \
  sh -c 'umask 022 && cp -r /given /theta && cd /theta && exec "$@"' sh python -m pytest "${FILES[@]}" -q --no-header -p no:cacheprovider -rfEs "$@"
