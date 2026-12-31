#!/usr/bin/env bash
# Backing up Theta's containers and putting them back.
#
#   theta-backup.sh create  --project P --to FOLDER --recipient age1...
#                           --keys-to FOLDER --keys-recipient age1...
#   theta-backup.sh check   --data FOLDER --identity FILE --keys FILE --keys-identity FILE
#   theta-backup.sh restore --project P --data FOLDER --identity FILE --keys FILE --keys-identity FILE
#
# A backup is a new folder in --to and a new file in --keys-to, both named after the project
# and the time. What's there already stays: a night that works leaves the older backups
# alone, and a night that fails leaves everything alone too.
#
# The folder holds three archives, each encrypted with `age`: the database, the state of the
# server, and the files of the agents. The file of the keys is one more archive, for another
# recipient: the volume with Theta's keys, and the SHA-256 of the three, so that parts of two
# backups can't be mixed.
#
# Everything goes through pipes: nothing that isn't encrypted ever touches a disk, and no
# secret stands in a command. A backup gets its name only when it is complete.
#
# It works with the containers that are there, whatever Compose files made them, from any
# folder. Bash 3.2, because people use it on a Mac too.
set -euo pipefail

SCRIPT_NAME="$(basename "$0")"

readonly SERVICE_SETUP="theta-setup"
readonly SERVICE_DB="theta-db"
readonly SERVICE_MIGRATE="theta-migrate"
readonly SERVICE_SERVER="theta-server"

readonly PART_DATABASE="database.age"
readonly PART_STATE="state.age"
readonly PART_FILES="files.age"
readonly THE_PARTS="${PART_DATABASE} ${PART_STATE} ${PART_FILES}"

# The temporary names, and what they are: only these go away after a failure.
THE_TEMPORARY_FOLDER=""
THE_TEMPORARY_FILE=""
HALF_FILLED=""

die() {
  echo "$SCRIPT_NAME: $*" >&2
  exit 1
}

say() {
  echo "$*"
}

# Only this temporary folder and file go away after a failure.
on_exit() {
  [ -n "${THE_TEMPORARY_FOLDER}" ] && rm -rf "${THE_TEMPORARY_FOLDER}"
  [ -n "${THE_TEMPORARY_FILE}" ] && rm -f "${THE_TEMPORARY_FILE}"
  [ -n "${HALF_FILLED}" ] && echo "$SCRIPT_NAME: the volumes are half filled. Remove them (docker compose down -v), make them again, and start over" >&2
  return 0
}
trap on_exit EXIT

# --- the containers of the project -----------------------------------------------------------------------------------------

# The container of a service, by the labels Compose gave it. One that `docker compose run` made for a moment isn't it.
the_container() {
  local found
  found="$(docker ps -a --filter "label=com.docker.compose.oneoff=False" --filter "label=com.docker.compose.project=${PROJECT}" --filter "label=com.docker.compose.service=${1}" --format '{{.ID}}')"
  [ -n "${found}" ] || die "the project ${PROJECT} has no container of ${1}"
  echo "${found}" | head -1
}

# Every container of the project, by the same labels.
the_containers() {
  docker ps -a --filter "label=com.docker.compose.project=${PROJECT}" --format '{{.ID}}'
}

# The volume of a service at a place inside it.
the_volume() {
  local name
  name="$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "'"$2"'"}}{{.Name}}{{end}}{{end}}' "$(the_container "${1}")")"
  [ -n "${name}" ] || die "the volume of ${1} at ${2} is not there"
  echo "${name}"
}

# The image of the product: it comes from the container of the database.
the_image() {
  docker inspect -f '{{.Config.Image}}' "$(the_container "${SERVICE_DB}")"
}

# A helper that reads a volume: no network, a root file system that is read-only, and only
# the right to read.
read_a_volume() {
  docker run --rm --network none --read-only --cap-drop ALL --cap-add DAC_READ_SEARCH \
    --security-opt no-new-privileges:true --user 0:0 --entrypoint sh \
    --tmpfs /tmp:size=1m,mode=1777 \
    -v "${1}:${2}:ro" "$(the_image)" -c "${3}"
}

# A helper that fills a volume: no network, a root file system that is read-only, and only
# the rights to write.
fill_a_volume() {
  docker run --rm -i --network none --read-only --cap-drop ALL \
    --cap-add CHOWN --cap-add FOWNER --cap-add DAC_OVERRIDE --security-opt no-new-privileges:true \
    --user 0:0 --entrypoint sh -v "${1}:${2}" "$(the_image)" -c "${3}"
}

# The exit code of a container that has run.
the_exit_code() {
  docker inspect -f '{{.State.ExitCode}}' "$(the_container "${1}")"
}

# --- the arguments ------------------------------------------------------------------------------------------------------

# The arguments of one command. Nothing is guessed: a name that is missing is an error that
# says which one. Both forms are read: `--name value` and `--name=value`.
parse_arguments() {
  PROJECT=""; TO=""; RECIPIENT=""; KEYS_TO=""; KEYS_RECIPIENT=""
  DATA=""; IDENTITY=""; KEYS_FILE=""; KEYS_IDENTITY=""
  local name value
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --*=*)
        name="${1%%=*}"; value="${1#*=}"
        shift
        ;;
      --*)
        name="$1"; shift
        [ "$#" -gt 0 ] || die "the option ${name} has no value"
        value="$1"
        # the value is the word we just read: the loop must not step over
        # it, so it is taken away here
        shift
        ;;
      *) die "unexpected argument ${1}" ;;
    esac
    [ "${name}" != "${value}" ] || die "the option ${name} has no value"
    case "${name}" in
      --project) PROJECT="${value}" ;;
      --to) TO="${value}" ;;
      --recipient) RECIPIENT="${value}" ;;
      --keys-to) KEYS_TO="${value}" ;;
      --keys-recipient) KEYS_RECIPIENT="${value}" ;;
      --data) DATA="${value}" ;;
      --identity) IDENTITY="${value}" ;;
      --keys) KEYS_FILE="${value}" ;;
      --keys-identity) KEYS_IDENTITY="${value}" ;;
      *) die "unknown option ${name}" ;;
    esac
  done
}

need() {
  [ -n "${2:-}" ] || die "${1} is missing"
}

# A public key of age: anything else is not one.
check_recipient() {
  case "${2}" in
    age1*) ;;
    *) die "${1} is not an age public key" ;;
  esac
}

# The SHA-256 of a file.
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# --- the parts of the backup -----------------------------------------------------------------------------------------------

# The archive of one volume: the contents of the volume, read only, as a tar on the standard
# output. With a marker beside it, for the state: the file RESTORED tells the server that it
# was put back, and it is written while the backup is made, so that nobody can forget it at a
# restore. The server keeps running, so a file can change while it is read: tar then ends with 1,
# and only from 2 on something is wrong.
tar_of_volume() {
  local volume="$1" marker="${2:-}"
  if [ -n "${marker}" ]; then
    # one that lies in the volume from an earlier restore stays out. Without the "./", so that this doesn't hit the new one
    read_a_volume "${volume}" /v "mkdir -p /tmp/m && date -u +%FT%T.%NZ > /tmp/m/${marker} && { tar cf - --exclude ./${marker} -C /v . -C /tmp/m ${marker} || [ \$? = 1 ]; }"
  else
    read_a_volume "${volume}" /v "tar cf - -C /v . || [ \$? = 1 ]"
  fi
}

# The database: a dump of it, as a stream. The owner of the database needs no password on the
# database's own socket.
dump_the_database() {
  docker exec "$(the_container "${SERVICE_DB}")" pg_dump -Fc -U theta_owner -d theta
}

# One part: the archive is written to a file of its own, and the file has its name only when
# the archive is whole. A failure in the middle of the pipe is the failure of the whole.
write_part() {
  local target="$1" temporary="${1}.partial" recipient="$2"
  shift 2
  rm -f "${temporary}"
  if ! "$@" | age -r "${recipient}" -o "${temporary}"; then
    rm -f "${temporary}"
    return 1
  fi
  chmod 600 "${temporary}"
  mv "${temporary}" "${target}"
}

# --- making one -----------------------------------------------------------------------------------------------------------

create() {
  parse_arguments "$@"
  need "--project" "${PROJECT}"
  need "--to" "${TO}"
  need "--recipient" "${RECIPIENT}"
  need "--keys-to" "${KEYS_TO}"
  need "--keys-recipient" "${KEYS_RECIPIENT}"
  check_recipient "--recipient" "${RECIPIENT}"
  check_recipient "--keys-recipient" "${KEYS_RECIPIENT}"
  [ "${TO}" != "${KEYS_TO}" ] || die "the data and the keys may not lie in one place"

  # the containers have to be there: a backup of nothing is nothing
  the_container "${SERVICE_DB}" >/dev/null
  the_container "${SERVICE_SERVER}" >/dev/null

  mkdir -p "${TO}" "${KEYS_TO}"

  # the name of this backup: the project and the time. It has a temporary
  # name until all of it is complete.
  local what folder file temporary_folder temporary_file part
  what="${PROJECT}-$(date -u +%Y%m%dT%H%M%SZ)"
  folder="${TO}/${what}"; file="${KEYS_TO}/${what}.age"
  temporary_folder="${folder}.partial"; temporary_file="${file}.partial"
  THE_TEMPORARY_FOLDER="${temporary_folder}"
  THE_TEMPORARY_FILE="${temporary_file}"

  mkdir -p "${temporary_folder}"
  chmod 700 "${temporary_folder}"

  # the three parts, each through a pipe: the file has its name only when the archive is whole
  write_part "${temporary_folder}/${PART_DATABASE}" "${RECIPIENT}" dump_the_database || die "the database could not be backed up"
  write_part "${temporary_folder}/${PART_STATE}" "${RECIPIENT}" tar_of_volume "$(the_volume "${SERVICE_SERVER}" /data/theta)" RESTORED || die "the state could not be backed up"
  write_part "${temporary_folder}/${PART_FILES}" "${RECIPIENT}" tar_of_volume "$(the_volume "${SERVICE_SERVER}" /data/agent-files)" || die "the files could not be backed up"

  # the file of the keys: the volume with Theta's keys, and the fingerprints beside them. Nothing of it lies in the clear
  {
    for part in ${THE_PARTS}; do
      echo "$(sha256_of "${temporary_folder}/${part}") ${part}"
    done
  } | docker run --rm -i --network none --read-only --cap-drop ALL --cap-add DAC_READ_SEARCH --security-opt no-new-privileges:true \
        --user 0:0 --entrypoint sh --tmpfs /tmp:size=1m,mode=1777 -v "$(the_volume "${SERVICE_SETUP}" /secrets/keys):/v:ro" "$(the_image)" \
        -c "cat > /tmp/fingerprints.txt && tar cf - -C /v . -C /tmp ./fingerprints.txt" \
    | age -r "${KEYS_RECIPIENT}" -o "${temporary_file}" || die "the file of the keys could not be written"
  chmod 600 "${temporary_file}"

  # all of it is there: the names are the real ones now
  mv "${temporary_folder}" "${folder}"
  mv "${temporary_file}" "${file}"
  THE_TEMPORARY_FOLDER=""
  THE_TEMPORARY_FILE=""

  say "${folder}"
  say "${file}"
}

# --- reading one through --------------------------------------------------------------------------------------------------

check() {
  parse_arguments "$@"
  need "--data" "${DATA}"
  need "--identity" "${IDENTITY}"
  need "--keys" "${KEYS_FILE}"
  need "--keys-identity" "${KEYS_IDENTITY}"
  check_the_backup "${DATA}" "${IDENTITY}" "${KEYS_FILE}" "${KEYS_IDENTITY}"
}

# The check itself: the four it reads, and nothing else. The restore
# calls it, and the variables of the restore must survive the call.
check_the_backup() {
  local DATA="${1}" IDENTITY="${2}" KEYS_FILE="${3}" KEYS_IDENTITY="${4}"
  [ -d "${DATA}" ] || die "the folder of the data is not there"
  [ -f "${KEYS_FILE}" ] || die "the file of the keys is not there"

  # the parts are there
  local part
  for part in ${THE_PARTS}; do
    [ -f "${DATA}/${part}" ] || die "the part ${part} is missing"
  done

  # the identity of the keys opens the file of the keys
  local keys
  keys="$(age -d -i "${KEYS_IDENTITY}" "${KEYS_FILE}" | tar xOf - ./fingerprints.txt)" \
    || die "the file of the keys does not open with this identity"

  # the fingerprints of the parts are those of the file: parts of two backups can't be mixed
  local line want have
  for line in ${THE_PARTS}; do
    want="$(printf '%s\n' "${keys}" | awk -v n="${line}" '$2 == n {print $1}')"
    [ -n "${want}" ] || die "the file of the keys does not name the part ${line}"
    have="$(sha256_of "${DATA}/${line}")"
    [ "${want}" = "${have}" ] || die "the part ${line} is not the one of the file of the keys"
  done

  # the identity of the data opens every part
  for part in ${THE_PARTS}; do
    age -d -i "${IDENTITY}" "${DATA}/${part}" >/dev/null \
      || die "the part ${part} does not open with this identity"
  done
  say "the backup is whole"
}

# --- putting it back ------------------------------------------------------------------------------------------------------

# Nothing is ever overwritten. A volume that can't be read counts as one that isn't empty.
has_to_be_empty() {
  local content
  content="$(read_a_volume "$1" /v "ls -A /v")" || die "the volume ${1} can't be read. Nothing was changed"
  [ -z "${content}" ] || die "the volume ${1} is not empty. This installation has been used, and it is never overwritten"
}

# The archive of one part, into one volume, as it was: the owners and the rights come with it.
unpack_a_part() {
  age -d -i "${IDENTITY}" "${DATA}/${1}" \
    | fill_a_volume "${2}" /v "tar -xp --numeric-owner -f - -C /v"
}

# The database, started, and healthy.
start_the_database() {
  docker start "$(the_container "${SERVICE_DB}")" >/dev/null
  local waiting=0
  until [ "$(docker inspect -f '{{.State.Health.Status}}' "$(the_container "${SERVICE_DB}")" 2>/dev/null)" = "healthy" ]; do
    waiting=$((waiting + 1))
    [ "${waiting}" -lt 120 ] || die "the database did not become healthy"
    sleep 1
  done
}

restore() {
  parse_arguments "$@"
  need "--project" "${PROJECT}"
  need "--data" "${DATA}"
  need "--identity" "${IDENTITY}"
  need "--keys" "${KEYS_FILE}"
  need "--keys-identity" "${KEYS_IDENTITY}"

  # everything is looked at first, and nothing is changed until all of it is right
  check_the_backup "${DATA}" "${IDENTITY}" "${KEYS_FILE}" "${KEYS_IDENTITY}" >/dev/null || die "the backup is not right"

  # the containers have to exist
  the_container "${SERVICE_DB}" >/dev/null
  the_container "${SERVICE_SERVER}" >/dev/null

  # every volume of the installation has to be empty: a used installation is never overwritten
  local container volume
  for container in $(the_containers); do
    for volume in $(docker inspect -f '{{range .Mounts}}{{.Name}}{{"\n"}}{{end}}' "${container}"); do
      [ -n "${volume}" ] || continue
      has_to_be_empty "${volume}"
    done
  done

  # from here on it's half filled if something fails, and whoever restores has to know that
  HALF_FILLED=yes
  age -d -i "${KEYS_IDENTITY}" "${KEYS_FILE}" \
    | fill_a_volume "$(the_volume "${SERVICE_SETUP}" /secrets/keys)" /v "tar -xp --numeric-owner --exclude ./fingerprints.txt -f - -C /v" \
    || die "the keys of Theta could not be put back"
  docker start "$(the_container "${SERVICE_SETUP}")" >/dev/null
  docker wait "$(the_container "${SERVICE_SETUP}")" >/dev/null
  [ "$(the_exit_code "${SERVICE_SETUP}")" = "0" ] || die "theta-setup did not make the copies of the secrets (exit $(the_exit_code "${SERVICE_SETUP}"))"

  # the state and the files of the server
  unpack_a_part "${PART_STATE}" "$(the_volume "${SERVICE_SERVER}" /data/theta)" || die "the state could not be put back"
  unpack_a_part "${PART_FILES}" "$(the_volume "${SERVICE_SERVER}" /data/agent-files)" || die "the files could not be put back"

  # the database, alone: it is started, and the dump is read into it
  start_the_database
  age -d -i "${IDENTITY}" "${DATA}/${PART_DATABASE}" \
    | docker exec -i "$(the_container "${SERVICE_DB}")" pg_restore --no-owner --no-privileges --single-transaction -U theta_owner -d theta \
    || die "the database could not be put back"

  # the migration brings the database to this version and sets the rights of the two others
  docker start -a "$(the_container "${SERVICE_MIGRATE}")" >/dev/null || true  # its exit code is looked at below
  [ "$(the_exit_code "${SERVICE_MIGRATE}")" = "0" ] || die "theta-migrate did not run (exit $(the_exit_code "${SERVICE_MIGRATE}"))"

  # one line for the audit log: the event is written by the login of the audit process, and
  # by nobody else.
  docker exec -i "$(the_container "${SERVICE_DB}")" psql -U theta_owner -d theta -At -c \
    "SET SESSION AUTHORIZATION theta_audit_theta; SELECT audit.report('audit_restored', '{\"restored\": true}'::json)" \
    >/dev/null || die "the audit log could not be told about the restore"

  # the server is not started: whoever restores wants to look first
  docker stop "$(the_container "${SERVICE_DB}")" >/dev/null

  HALF_FILLED=""
  say "It's back. Start it with \`docker compose up -d\`. No app gets in until somebody has looked at the list:"
  say "theta deployment confirm-credentials"
}

# --- the commands -----------------------------------------------------------------------------------------------------------

case "${1:-}" in
  create) shift; create "$@" ;;
  check) shift; check "$@" ;;
  restore) shift; restore "$@" ;;
  *) die "usage: ${SCRIPT_NAME} create|check|restore ..." ;;
esac
