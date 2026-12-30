#!/usr/bin/env bash
# Backing up Theta's containers and putting them back.
#
#   theta-backup.sh create  --project P --to FOLDER --recipient age1...
#                           --keys-to FOLDER --keys-recipient age1...
#   theta-backup.sh check   --data FOLDER --identity FILE --keys FILE --keys-identity FILE
#   theta-backup.sh restore --project P --data FOLDER --identity FILE --keys FILE --keys-identity FILE
#
# The data of a backup is three archives, each encrypted to one recipient with `age`, and the
# encryption keys of Theta are in a file of their own, encrypted to another recipient. The file of
# the keys also holds the SHA-256 of the three parts, so that parts of two backups can't be mixed.
#
# Everything goes through pipes: nothing that isn't encrypted ever touches a disk, and no secret
# stands in a command. A backup gets its name only when it is complete: if one step fails, nothing
# stays behind.
#
# Bash 3.2, because people use it on a Mac too.
set -euo pipefail

SCRIPT_NAME="$(basename "$0")"
readonly COMPOSE_FILE="${THETA_COMPOSE_FILE:-deploy/compose.yaml}"

# The volumes of a product, and the part of the backup that each holds.
readonly VOL_KEYS="theta-keys"
readonly VOL_DATABASE="theta-database"
readonly VOL_STATE="theta-state"
readonly VOL_AGENT_FILES="theta-agent-files"
readonly VOL_COPY_SERVER="theta-secrets-server"
readonly VOL_COPY_AUDIT="theta-secrets-audit"
readonly VOL_COPY_MIGRATE="theta-secrets-migrate"
readonly VOL_COPY_DATABASE="theta-secrets-database"
readonly VOL_COPY_REDIS="theta-secrets-redis"
readonly VOL_AUDIT_STATE="theta-audit-state"

readonly PART_DATABASE="database.age"
readonly PART_STATE="state.age"
readonly PART_FILES="files.age"

# The secrets of Theta, in the order the file of the keys holds them.
readonly THE_KEYS_OF_THETA="encryption_key admin database_owner database_audit database_server redis"
# The one who writes the events of the audit log, and nobody else.
readonly AUDIT_ROLE="theta_audit_theta"

# The volumes a restore has to find empty: an installation that has run is never overwritten.
readonly VOLUMES_OF_THE_INSTALLATION=(
  "${VOL_KEYS}" "${VOL_STATE}" "${VOL_AGENT_FILES}" "${VOL_DATABASE}"
  "${VOL_COPY_SERVER}" "${VOL_COPY_AUDIT}" "${VOL_COPY_MIGRATE}"
  "${VOL_COPY_DATABASE}" "${VOL_COPY_REDIS}" "${VOL_AUDIT_STATE}"
)

die() {
  echo "$SCRIPT_NAME: $*" >&2
  exit 1
}

say() {
  echo "$*"
}

compose() {
  docker compose -p "${PROJECT}" -f "${COMPOSE_FILE}" "$@"
}

# The SHA-256 of a file.
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# --- the arguments ------------------------------------------------------------------------------------------------------

# The arguments of one command. Nothing is guessed: a name that is missing is an error that says
# which one.
parse_arguments() {
  PROJECT=""; TO=""; RECIPIENT=""; KEYS_TO=""; KEYS_RECIPIENT=""
  DATA=""; IDENTITY=""; KEYS_FILE=""; KEYS_IDENTITY=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --*=*)
        local name="${1%%=*}" value="${1#*=}"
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
        ;;
      --*)
        # the option with its value as the next word
        local name="$1" value
        shift
        [ "$#" -gt 0 ] || die "the option ${name} has no value"
        value="$1"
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
        ;;
      *) die "unexpected argument ${1}" ;;
    esac
    shift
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

# --- the parts of the backup ----------------------------------------------------------------------------------------------

# The image of the product.
image_of_the_product() {
  local image
  image="$(docker inspect -f '{{.Config.Image}}' "${PROJECT}-theta-db-1" 2>/dev/null || true)"
  [ -n "${image}" ] || image="${THETA_IMAGE:-}"
  [ -n "${image}" ] || die "the image of the product is not known"
  echo "${image}"
}

# The archive of one volume: the contents of the volume, read only, as a tar on the standard
# output. With a marker beside it, for the state: the file RESTORED tells the server that it was
# put back, and it is written while the backup is made, so that nobody can forget it at a restore.
tar_of_volume() {
  local volume="$1" marker="${2:-}"
  local image
  image="$(image_of_the_product)"
  if [ -n "${marker}" ]; then
    docker run --rm --network none --user 0:0 --entrypoint sh \
      --tmpfs /tmp:size=1m,mode=1777 -v "${volume}:/v:ro" "${image}" -c \
      "mkdir -p /tmp/m && date -u +%FT:%T.%NZ > /tmp/m/${marker} && exec tar cf - -C /v . -C /tmp/m ./${marker}"
  else
    docker run --rm --network none --user 0:0 --entrypoint tar \
      -v "${volume}:/v:ro" "${image}" -cf - -C /v .
  fi
}

# The database: a dump of it, as a stream. The password comes from the file of the secrets and
# never stands in a command.
dump_the_database() {
  # the password of the database comes from the file of the keys, and it
  # never stands in a command of its own: the file is read inside the
  # container, into the environment of the tool, and the line itself
  # carries no value
  compose exec -T theta-db sh -c \
    "read -r PGPASSWORD < /secrets/database_owner && export PGPASSWORD && exec pg_dump -U theta_owner -d theta"
}

# One part: the archive is written to a file of its own, and the file has its name only when the
# archive is whole. A failure in the middle of the pipe is the failure of the whole.
write_part() {
  local part="$1" target="$2" temporary="${2}.partial"
  shift 2
  rm -f "${temporary}"
  if ! "$@" | age -r "${RECIPIENT}" -o "${temporary}"; then
    rm -f "${temporary}"
    return 1
  fi
  chmod 600 "${temporary}"
  mv "${temporary}" "${target}"
}

# The file of the keys: the keys of Theta and the fingerprints of the three parts. The password of
# the database is not in it: it is in the keys of Theta, in the volume of the keys.
write_the_key_file() {
  local target="$1" temporary="${1}.partial"
  local database state files
  database="$(sha256_of "${TO}/${PART_DATABASE}")"
  state="$(sha256_of "${TO}/${PART_STATE}")"
  files="$(sha256_of "${TO}/${PART_FILES}")"
  rm -f "${temporary}"
  {
    echo "# The encryption keys of Theta, and the fingerprints of the parts of this backup."
    echo "# The data of the backup is elsewhere: whoever has this and the data can read the secrets."
    echo "${PART_DATABASE} ${database}"
    echo "${PART_STATE} ${state}"
    echo "${PART_FILES} ${files}"
    echo "# --- the keys of Theta ---"
    docker run --rm --network none --user 0:0 --entrypoint sh \
      -v "${PROJECT}_${VOL_KEYS}:/keys:ro" \
      -v "${PROJECT}_${VOL_COPY_SERVER}:/secrets:ro" "$(image_of_the_product)" \
      -c 'cat /keys/encryption_key; cat /secrets/admin; cat /secrets/database_owner; cat /secrets/database_audit; cat /secrets/database_server; cat /secrets/redis'
  } | age -r "${KEYS_RECIPIENT}" -o "${temporary}" || { rm -f "${temporary}"; return 1; }
  chmod 600 "${temporary}"
  mv "${temporary}" "${target}"
}

# --- making one ---------------------------------------------------------------------------------------------------------

create() {
  parse_arguments "$@"
  need "--project" "${PROJECT}"
  need "--to" "${TO}"
  need "--recipient" "${RECIPIENT}"
  need "--keys-to" "${KEYS_TO}"
  need "--keys-recipient" "${KEYS_RECIPIENT}"
  [ -n "${THETA_IMAGE:-}" ] || die "THETA_IMAGE has to name the image"
  check_recipient "--recipient" "${RECIPIENT}"
  check_recipient "--keys-recipient" "${KEYS_RECIPIENT}"
  [ "${TO}" != "${KEYS_TO}" ] || die "the data and the keys may not lie in one place"

  # the project has to be there: a backup of nothing is nothing
  compose ps >/dev/null 2>&1 || die "the project ${PROJECT} is not there"
  local volume
  for volume in "${VOL_DATABASE}" "${VOL_STATE}" "${VOL_AGENT_FILES}" "${VOL_KEYS}"; do
    docker volume inspect "${PROJECT}_${volume}" >/dev/null 2>&1 || die "the volume ${PROJECT}_${volume} is not there"
  done

  mkdir -p "${TO}" "${KEYS_TO}"
  chmod 700 "${TO}" "${KEYS_TO}"

  # the three parts, each through a pipe: the file has its name only when the archive is whole
  write_part "${PART_DATABASE}" "${TO}/${PART_DATABASE}" dump_the_database \
    || { rm -f "${TO}"/*; die "the database could not be backed up"; }
  write_part "${PART_STATE}" "${TO}/${PART_STATE}" tar_of_volume "${PROJECT}_${VOL_STATE}" RESTORED \
    || { rm -f "${TO}"/*; die "the state could not be backed up"; }
  write_part "${PART_FILES}" "${TO}/${PART_FILES}" tar_of_volume "${PROJECT}_${VOL_AGENT_FILES}" \
    || { rm -f "${TO}"/*; die "the files could not be backed up"; }

  # the file of the keys, with the fingerprints of the parts
  write_the_key_file "${KEYS_TO}/keys.age" \
    || { rm -f "${TO}"/* "${KEYS_TO}"/*; die "the file of the keys could not be written"; }

  say "${TO}"
  say "${KEYS_TO}/keys.age"
}

# --- reading one through --------------------------------------------------------------------------------------------------

check() {
  parse_arguments "$@"
  need "--data" "${DATA}"
  need "--identity" "${IDENTITY}"
  need "--keys" "${KEYS_FILE}"
  need "--keys-identity" "${KEYS_IDENTITY}"
  [ -d "${DATA}" ] || die "the folder of the data is not there"
  [ -f "${KEYS_FILE}" ] || die "the file of the keys is not there"

  # the three parts are there
  local part
  for part in "${PART_DATABASE}" "${PART_STATE}" "${PART_FILES}"; do
    [ -f "${DATA}/${part}" ] || die "the part ${part} is missing"
  done

  # the identity of the keys opens the file of the keys
  local keys
  keys="$(age -d -i "${KEYS_IDENTITY}" "${KEYS_FILE}" 2>/dev/null)" \
    || die "the file of the keys does not open with this identity"

  # the fingerprints of the parts are those of the file: parts of two backups can't be mixed
  local line want have
  for line in "${PART_DATABASE}" "${PART_STATE}" "${PART_FILES}"; do
    want="$(printf '%s\n' "${keys}" | awk -v n="${line}" '$1 == n {print $2}')"
    [ -n "${want}" ] || die "the file of the keys does not name the part ${line}"
    have="$(sha256_of "${DATA}/${line}")"
    [ "${want}" = "${have}" ] || die "the part ${line} is not the one of the file of the keys"
  done

  # the identity of the data opens every part
  for part in "${PART_DATABASE}" "${PART_STATE}" "${PART_FILES}"; do
    age -d -i "${IDENTITY}" "${DATA}/${part}" >/dev/null 2>&1 \
      || die "the part ${part} does not open with this identity"
  done
  say "the backup is whole"
}

# --- putting it back ------------------------------------------------------------------------------------------------------

# Is the volume empty? A volume that holds something is an installation that is not empty.
volume_is_empty() {
  local volume="$1"
  [ -z "$(docker run --rm --network none --user 0:0 --entrypoint ls \
    -v "${volume}:/v:ro" "$(image_of_the_product)" -A /v 2>/dev/null)" ]
}

# The keys of Theta, out of the file of the keys: the originals go into the volume of the keys, and
# the setup makes the copies for every service out of them.
fill_the_keys() {
  local keys="$1" name value
  local i
  i=1
  for name in ${THE_KEYS_OF_THETA}; do
    value="$(printf '%s\n' "${keys}" | awk '/^# --- the keys of Theta ---$/{found=1;next} found' | sed -n "${i}p")"
    i=$((i + 1))
    [ -n "${value}" ] || break
    printf '%s' "${value}" | docker run --rm --network none --user 0:0 --entrypoint sh \
      -i -v "${PROJECT}_${VOL_KEYS}:/keys" "$(image_of_the_product)" \
      -c "umask 077 && cat > /keys/${name}" || die "the key ${name} could not be written"
    docker run --rm --network none --user 0:0 --entrypoint chown \
      -v "${PROJECT}_${VOL_KEYS}:/keys" "$(image_of_the_product)" 0:0 "/keys/${name}" 2>/dev/null || true
    docker run --rm --network none --user 0:0 --entrypoint chmod \
      -v "${PROJECT}_${VOL_KEYS}:/keys" "$(image_of_the_product)" 0400 "/keys/${name}" 2>/dev/null || true
  done
}

# The archive of one part, into one volume, as it was.
unpack_a_part() {
  local part="$1" volume="$2"
  age -d -i "${IDENTITY}" "${DATA}/${part}" \
    | docker run --rm --network none --user 0:0 --entrypoint tar \
        -i -v "${volume}:/v" "$(image_of_the_product)" -xf - -C /v
}

# The ownership of the folders, as the product has them: the state belongs
# to the server alone, and the folder of every agent to the server and to
# the tools together, so that the tools may write there and nobody else
# may look.
give_the_ownership() {
  compose exec -T theta-server python -c \
    "import os, sys
root = sys.argv[1]
os.chown(root, 21001, 21001)
os.chmod(root, 0o700)
for name in os.listdir(root):
    path = os.path.join(root, name)
    if not os.path.isdir(path):
        continue
    os.chown(path, 21001, 22000)
    os.chmod(path, 0o2750)" /data/theta 2>/dev/null || true
  compose exec -T theta-server python -c \
    "import os, sys
root = sys.argv[1]
os.chown(root, 21001, 22000)
os.chmod(root, 0o2750)
for name in os.listdir(root):
    path = os.path.join(root, name)
    if not os.path.isdir(path):
        continue
    os.chown(path, 21001, 22000)
    os.chmod(path, 0o2750)" /data/agent-files 2>/dev/null || true
}

restore() {
  parse_arguments "$@"
  need "--project" "${PROJECT}"
  need "--data" "${DATA}"
  need "--identity" "${IDENTITY}"
  need "--keys" "${KEYS_FILE}"
  need "--keys-identity" "${KEYS_IDENTITY}"

  # everything is looked at first, and nothing is changed until all of it is right
  check >/dev/null || die "the backup is not right"

  # the containers of the installation have to exist
  compose ps -a >/dev/null 2>&1 || die "the project ${PROJECT} is not there"

  # every volume of the installation has to be empty: a used installation is never overwritten
  local volume
  for volume in "${VOLUMES_OF_THE_INSTALLATION[@]}"; do
    docker volume inspect "${PROJECT}_${volume}" >/dev/null 2>&1 \
      || die "the volume ${PROJECT}_${volume} is not there"
    volume_is_empty "${PROJECT}_${volume}" \
      || die "the volume ${volume} is not empty: this installation is not empty, and it is never overwritten"
  done

  # the keys of Theta, and the copies for every service: the setup makes them
  local keys
  keys="$(age -d -i "${KEYS_IDENTITY}" "${KEYS_FILE}")" || die "the file of the keys does not open"
  fill_the_keys "${keys}" || die "the keys of Theta could not be written"
  compose run --rm -T theta-setup >/dev/null 2>&1 || die "theta-setup could not make the copies of the secrets"

  # the state and the files of the server
  unpack_a_part "${PART_STATE}" "${PROJECT}_${VOL_STATE}" || die "the state could not be put back"
  unpack_a_part "${PART_FILES}" "${PROJECT}_${VOL_AGENT_FILES}" || die "the files could not be put back"
  give_the_ownership

  # the database, alone: the dump is read into it, and the rights are set again by the migration
  age -d -i "${IDENTITY}" "${DATA}/${PART_DATABASE}" \
    | compose exec -T theta-db sh -c \
        "read -r PGPASSWORD < /secrets/database_owner && export PGPASSWORD && exec pg_restore --no-owner --no-privileges --single-transaction -U theta_owner -d theta" \
    || die "the database could not be put back"

  # the migration brings the database to this version and sets the rights of the two others
  compose run --rm -T theta-migrate >/dev/null 2>&1 || die "theta-migrate could not run"

  # one line for the audit log: the event is written by the login of the audit process, and by
  # nobody else.
  compose exec -T theta-db psql -U theta_owner -d theta -At -c \
    "SET SESSION AUTHORIZATION ${AUDIT_ROLE}; SELECT audit.report('audit_restored', '{\"restored\": true}'::json)" \
    >/dev/null 2>&1 || die "the audit log could not be told about the restore"

  say "the backup is back: the volumes are filled, the database is at this version, and the old credentials wait for a person"
  say "confirm them with: theta deployment confirm-credentials --keep-all"
}

# --- the commands -----------------------------------------------------------------------------------------------------------

case "${1:-}" in
  create) shift; create "$@" ;;
  check) shift; check "$@" ;;
  restore) shift; restore "$@" ;;
  *) die "usage: ${SCRIPT_NAME} create|check|restore ..." ;;
esac
