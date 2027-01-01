#!/usr/bin/env bash
# Which test files each job on GitHub runs. The workflows call this, so a new test file never needs a change in a workflow.
#
#   bash scripts/checks/ci_tests.sh host       the set of the pre-push hook, in groups side by side
#   bash scripts/checks/ci_tests.sh postgres   the files that skip themselves without LETTA_TEST_PG_URI
#   bash scripts/checks/ci_tests.sh runner     the container for tools and the setup of the secrets, in a container (scripts/checks/runner_tests.sh)
#   bash scripts/checks/ci_tests.sh list postgres    only says which files these are
#
# PYTEST says how pytest is started, for example "uv run --frozen pytest".
#
# The set "host" runs in groups side by side, the way the pre-push hook runs it: the long run on Python 3.11 was stopped at its
# limit of 45 minutes, and the runs before it took 42 to 44 minutes. The number of groups is the number of processors, at least 1
# and at most 6; CI_TESTS_AT_ONCE says another number from 1 to 16.
set -euo pipefail
cd "$(dirname "$0")/../.."
read -ra PYTEST_COMMAND <<< "${PYTEST:-pytest}"
HERE="$(pwd)/scripts/checks"

files_of() {
  case "$1" in
    host) ls tests/test_v041_*.py tests/security/*.py tests/runner/test_runner_client.py ;;
    postgres)
      # found by what stands in them. test_k9_migration_data.py has a step of its own, test_cross_org_ids.py gets its database
      # from the folder's conftest, and the last two only read the workflow
      { grep -lE 'LETTA_TEST_PG_URI|fresh_pg' tests/security/test_*.py; echo tests/security/test_cross_org_ids.py; } \
        | grep -vE '/test_(k9_migration_data|migration_data_in_ci|migration_test_workflow)\.py$' | sort -u ;;
    # without those that need the whole of Theta: they're in the set "host"
    runner) find tests/runner tests/setup -name "test_*.py" ! -name test_runner_client.py 2>/dev/null | sort || true ;;
    *) echo "unknown set: $1" >&2; exit 2 ;;
  esac
}

if [ "${1:-}" = list ]; then files_of "${2:?which set}"; exit; fi
SET="${1:?which set: host, postgres or runner}"
if [ "$SET" = runner ]; then exec bash scripts/checks/runner_tests.sh; fi
FILES=()  # no mapfile: the Bash of a Mac is 3.2
while IFS= read -r file; do FILES+=("$file"); done < <(files_of "$SET")
if [ "${#FILES[@]}" -eq 0 ]; then
  echo "no test files found for $1" >&2; exit 1
fi
printf 'runs: %s\n' "${FILES[@]}"
if [ "$1" = postgres ] && [ -z "${LETTA_TEST_PG_URI:-}" ]; then echo "LETTA_TEST_PG_URI is missing, and every one of these would skip itself" >&2; exit 1; fi
if [ "$SET" != host ]; then
  exec "${PYTEST_COMMAND[@]}" "${FILES[@]}" -q --no-header -p no:cacheprovider -rfEs
fi

# --- the set "host", in groups side by side -------------------------------------------------------------
#
# The groups are the hook's: every group collects all the tests and takes its share, so the groups agree on what there is. In the
# end the shares are added up: a test that no group ran, or that two groups ran, is an error, and so is a group that ends without
# saying what it ran. The exit code is the hook's: 0, 1 for tests that failed, anything else for a run that isn't complete.
HOW_MANY="${CI_TESTS_AT_ONCE:-}"
if [ -z "${HOW_MANY}" ]; then
  HOW_MANY="$(python3 -c 'import os; print(max(1, min(6, os.cpu_count() or 1)))')"
elif ! [[ "${HOW_MANY}" =~ ^[0-9]+$ ]] || [ "${HOW_MANY}" -lt 1 ] || [ "${HOW_MANY}" -gt 16 ]; then
  echo "ci_tests: CI_TESTS_AT_ONCE has to be a number from 1 to 16, not ${HOW_MANY}" >&2; exit 1
fi

WORK="$(mktemp -d)"
# The folder of the records of the groups stays, so that what each group ran can be read after the run.
THE_RECORDS="${CI_TESTS_RECORDS:-${WORK}/records}"
mkdir -p "${THE_RECORDS}"
# The helper travels with the run: only this one file is on the path, so that no other program of scripts/checks can be imported by a test.
cp "${HERE}/side_by_side.py" "${WORK}/side_by_side.py"
# The watcher looks for this file: it is how the watcher knows that the script is still there.
touch "${WORK}/running"

# The groups are killed with the script: if the script is stopped, its groups end too. The whole process group of a group goes
# down, so that a pytest of it does not stay behind.
GROUPS_PID=""
stop_the_groups() {
  rm -f "${WORK}/running"
  if [ -n "${GROUPS_PID}" ]; then kill "${GROUPS_PID}" 2>/dev/null || true; fi
  # Each group wrote down the number of its command; that command is the leader of its own group.
  for PID_FILE in "${WORK}"/*.pid; do
    [ -f "${PID_FILE}" ] || continue
    THE_COMMAND="$(cat "${PID_FILE}" 2>/dev/null)"
    [ -n "${THE_COMMAND}" ] || continue
    kill -- "-${THE_COMMAND}" 2>/dev/null || kill "${THE_COMMAND}" 2>/dev/null || true
  done
  for PID in ${GROUP_PIDS:-}; do kill "${PID}" 2>/dev/null || true; done
  rm -rf "${WORK}"
}
trap stop_the_groups EXIT INT TERM

# Each group gets a folder of its own under the one that is set, so that two groups never share a folder.
THE_DIR="${LETTA_TESTS_LETTA_DIR:-}"
if [ -z "${THE_DIR}" ]; then THE_DIR="${WORK}/letta-tests"; fi
mkdir -p "${THE_DIR}"

GROUP_PIDS=()
for ((I = 0; I < HOW_MANY; I++)); do
  GROUP_DIR="${THE_DIR}/group-${I}"
  mkdir -p "${GROUP_DIR}"
  (
    # The group is a process group of its own, so that the whole of it — the pytest and everything it starts — goes down with it.
    # `set -m` gives the command that follows its own group, and its number is its own; the shell waits for it and keeps its code.
    set -m
    export CI_TESTS_GROUP="${I}"
    export CI_TESTS_GROUPS="${HOW_MANY}"
    export CI_TESTS_SAID="${THE_RECORDS}/${I}.json"
    export LETTA_TESTS_LETTA_DIR="${GROUP_DIR}"
    export PYTHONPATH="${WORK}${PYTHONPATH:+:${PYTHONPATH}}"
    "${PYTEST_COMMAND[@]}" "${FILES[@]}" -q --no-header -p no:cacheprovider -p side_by_side -rfEs &
    THE_COMMAND=$!
    echo "${THE_COMMAND}" > "${WORK}/${I}.pid"
    wait "${THE_COMMAND}"
  ) > "${WORK}/${I}.out" 2>&1 < /dev/null &
  GROUP_PIDS+=("$!")
done

# While it runs, a line at least every minute, so that nobody takes it for stuck. The line says how many groups are done.
#
# The watcher waits in short steps and looks whether the script is still there. A `sleep 60` would outlive the script: killing the
# shell would not kill the sleep, and that one would hold the output open for a minute after the tests are done. The line comes
# every minute, so the watcher counts the steps.
(
  STEPS=0
  while [ -e "${WORK}/running" ]; do
    sleep 1
    STEPS=$((STEPS + 1))
    [ "${STEPS}" -lt 60 ] && continue
    STEPS=0
    DONE=0
    for ((I = 0; I < HOW_MANY; I++)); do [ -f "${THE_RECORDS}/${I}.json" ] && DONE=$((DONE + 1)); done
    printf '%s still running: %s of %s groups finished\n' "$(date -u +%H:%M:%S)" "${DONE}" "${HOW_MANY}" >&2
  done
) &
WATCHER=$!
GROUPS_PID="${WATCHER}"

CODES=()
for PID in "${GROUP_PIDS[@]}"; do
  ONE=0
  wait "${PID}" || ONE=$?
  CODES+=("${ONE}")
done
rm -f "${WORK}/running"
kill "${WATCHER}" 2>/dev/null || true
GROUPS_PID=""

for ((I = 0; I < HOW_MANY; I++)); do cat "${WORK}/${I}.out"; done
python3 -I "${WORK}/side_by_side.py" "${THE_RECORDS}" "${CODES[@]}" || exit $?
