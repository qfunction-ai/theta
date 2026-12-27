#!/usr/bin/env bash
# Which test files each job on GitHub runs. The workflows call this, so a new test file never needs a change in a workflow.
#
#   bash scripts/checks/ci_tests.sh host       the set of the pre-push hook
#   bash scripts/checks/ci_tests.sh postgres   the files that skip themselves without LETTA_TEST_PG_URI
#   bash scripts/checks/ci_tests.sh runner     the container for tools and the setup of the secrets, in a container (scripts/checks/runner_tests.sh)
#   bash scripts/checks/ci_tests.sh list postgres    only says which files these are
#
# PYTEST says how pytest is started, for example "uv run --frozen pytest".
set -euo pipefail
cd "$(dirname "$0")/../.."
read -ra PYTEST_COMMAND <<< "${PYTEST:-pytest}"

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
exec "${PYTEST_COMMAND[@]}" "${FILES[@]}" -q --no-header -p no:cacheprovider -rfEs
