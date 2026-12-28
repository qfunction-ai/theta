# Backing up and restoring Theta

Theta keeps state in three places. A backup needs all three.

| What | Where | Notes |
|---|---|---|
| The database | The image's internal Postgres: `/var/lib/postgresql/data` in the container. An external Postgres: wherever `LETTA_PG_URI` points. | Agents, memory, messages, tools, providers, policies, and secrets (stored encrypted — since v0.16.44 an encryption key is required). |
| The data directory | `/data/letta` in the container | Agent files, the tool execution directory and logs. With the internal Postgres, also `pg_password`, the generated database password (a copy also lives in the database directory). Holds `keys/` too — see below. |
| The encryption key | In the single-container image: `/data/letta/keys/encryption_key`, generated on first boot. Everywhere else: `LETTA_ENCRYPTION_KEY` (or the file named by `LETTA_ENCRYPTION_KEY_FILE`) in your deployment's secret store. | **Back up `keys/` as a separate artefact** — see below. Without the key, the secrets in a restored database can't be decrypted. Back it up with the same care as the data, and restore with the same key. |

Put both directories on volumes. A container whose database directory isn't on a volume loses its data when it's recreated.

## The encryption key

Since v0.16.44 an encryption key is required: without one the server refuses to start and secrets are refused at the API. Where the key comes from, in resolution order:

1. `LETTA_ENCRYPTION_KEY` in the environment;
2. the file named by `LETTA_ENCRYPTION_KEY_FILE`;
3. in the single-container image, the generated file `/data/letta/keys/encryption_key` (created on first boot, mode 0600 inside a 0700 directory, owned by root, and reused on every later boot — never replaced).

Compose and external-database users must set `LETTA_ENCRYPTION_KEY`; the image generates what they would otherwise have to manage. Never put the key and the data in the same archive: one stolen file must not hold both.

## Back up `keys/` separately

The data archive excludes the key directory (`tar --exclude=./keys`), and `keys/` is archived on its own — with the image's GNU tar, exactly as the witness does (BusyBox tar in other images behaves differently):

```bash
# the key tarball (separate artefact):
docker run --rm --entrypoint sh -v <data-volume>:/v:ro -v "$PWD":/b <image> -c "tar czf /b/keys.tgz -C /v ./keys"
```

Keep `keys.tgz` wherever you keep `LETTA_ENCRYPTION_KEY` — a credential store, not the backups shelf. Restore puts the directory back at mode 0700 and the file at 0600, owned by root, in the same `docker run` form:

```bash
docker run --rm --entrypoint sh -v <data-volume>:/v -v "$PWD":/b:ro <image> \
  -c "tar xzpf /b/keys.tgz -C /v ./keys && chmod 700 /v/keys && chmod 600 /v/keys/encryption_key && chown root:root /v/keys /v/keys/encryption_key"
```

## Internal Postgres (the image's default)

Back up with the stack stopped, so the database files are consistent (the image's GNU tar, as the witness uses):

```bash
# everything, also a database that runs in a container of its own
docker compose stop
docker run --rm --entrypoint sh -v <pgdata-volume>:/v:ro -v "$PWD":/b <image> -c "tar czf /b/pgdata.tgz -C /v ."
# the data, and with it the file RESTORED: a server that finds it knows that it was put back.
# It goes into the archive only, never into the live volume.
docker run --rm --entrypoint sh -v <data-volume>:/v:ro -v "$PWD":/b <image> -c \
  "mkdir -p /tmp/m && date -u +%FT%T.%NZ > /tmp/m/RESTORED && tar czf /b/data.tgz --exclude='./keys' -C /v . -C /tmp/m ./RESTORED"
docker run --rm --entrypoint sh -v <data-volume>:/v:ro -v "$PWD":/b <image> -c "tar czf /b/keys.tgz -C /v ./keys"
docker compose start
```

You now hold three archives: `data.tgz` (without `keys/`), `pgdata.tgz`, and `keys.tgz`. Also record the image you were running (`docker image inspect --format '{{.Id}}' <image>`).

To restore, create empty volumes, untar into them preserving ownership (`tar xzpf`), restore `keys/` back into the data volume at mode 0700 (directory) and 0600 (file) owned by root, and start the **same image version**. Do **not** set `LETTA_ENCRYPTION_KEY` when restoring an image install whose `keys/` you restored — the key file is reused as-is. If you do set one, it must hold the **same** key as the file: a different key is a key-resolution refusal, not maintenance mode — the preflight stops with its error code and the container stops with an error naming both key sources. Upgrade afterwards in the usual way: migrations run at startup. **App credentials don't work yet: see "After a restore" below.**

## External Postgres

Use your database's normal backup (`pg_dump -Fc`, or your managed service's snapshots), plus the `/data/letta` volume (without `keys/`, and with the file `RESTORED`: the `data.tgz` command above), plus `keys.tgz` if you run the image, or your copy of `LETTA_ENCRYPTION_KEY`. Always restore into a **new, empty** database, never into one that already holds tables: the audit log has a schema of its own, which stays when you drop the others, and events that are loaded into an existing log get the wrong time. Then start Theta against the restored database with the same key; migrations run at startup.

## After a restore: app credentials wait for a person

A backup brings old app credentials back, also those that somebody revoked after it was made. So after a restore, every app gets a
403 with the code `credential_awaiting_confirmation` until a person has looked at the list. The admin can work as always, except that no
batch goes on until then. Batches that were running when the backup was made end as failed, because their results may have been used
already.

```bash
# show the list
docker exec <container> theta deployment confirm-credentials

# say which ones stay and which ones go. Every one has to be named, or nothing is changed (exit code 2).
# The name of the list stands above it, so an old list can't confirm a later restore
docker exec <container> theta deployment confirm-credentials --list <name> --keep <id> --keep <id> --revoke <id>

# or keep all that are shown. It asks at the terminal
docker exec -it <container> theta deployment confirm-credentials --keep-all
```

The list shows the state of the backup: **a credential that you revoked after the backup looks good in it.** Compare it with your
own records before you confirm. Also look at the organization: if you took one away from an app, the backup has given it back.

**This also comes back with a backup, and nothing waits for you to look at it:**

| What | Look at |
|---|---|
| Ended apps | an app that you ended after the backup is active again. Revoke its credentials here, and end it again |
| Identity settings of an app | a signing key or an issuer that you removed is trusted again |
| Network access of tools | a tool whose access you withdrew has it again |
| Settings of single agents, tool policies, attached tools | something you forbade is allowed again |
| Provider keys, MCP servers, environment variables | a secret that you deleted or replaced is used again. Revoke it at the provider, too |
| Open approvals | a call that was decided already can be decided a second time |
| Users, agents, messages | what you deleted is there again. If you had to delete personal data, delete it again |
| The generated admin password | the one from the backup counts again |

### How the server knows

1. **The file `RESTORED`** in the data volume. The backup commands above put it into the archive. The server looks for it at its
   start, before the first request, and deletes it.
2. **A counter.** It goes up every minute, in the database and in the file `restore-check.json` in the data volume. If the database
   is more than five minutes behind the file or the running server, somebody put it back. Every wait moves the counter far ahead, so
   the same database put back a second time is noticed, too.
3. **You say so**, on a running server: `docker exec <container> theta deployment mark-restored`

**Make the file yourself, before the first start,** if you restore a backup from before 0.16.46, a snapshot of a machine or of both
volumes, or a copied volume:

```bash
docker run --rm --entrypoint sh -v <data-volume>:/v <image> -c "date -u +%FT%T.%NZ > /v/RESTORED"
```

If you move a server on purpose and nothing was revoked meanwhile, you can delete the file from the volume before the start.

**A stop of more than an hour only gives a warning**, in the log and for a week in `GET /v1/admin/posture`, because it can be a
restored snapshot or just a long weekend. With `LETTA_CONFIRM_AFTER_LONG_STOP=true`, app credentials wait after such a stop, too.

**What it doesn't notice:** a snapshot of a machine or of both volumes if nobody makes the file; a database that was put back with a new
or empty data volume; a database that was put back by five minutes or less; and a restore of single tables. Then use `mark-restored`. Stop every server before you restore a database.

## Losing the key

If the key is lost, only the stored secrets are lost: agents, memory, messages, tools and policies are unaffected — they are not encrypted with it. The recovery is:

```bash
docker exec <container> theta deployment key-reset --discard-secrets --yes
```

which discards every stored secret (a dry run without `--yes` prints counts per table/column) and writes a fresh key check. Restart the container after it, because it stays in maintenance mode until then, and re-enter the secrets through the API. Anything still running re-encrypts new writes with the current key.

In images before 0.16.45 the command is `letta deployment key-reset`.

## Maintenance mode

When the startup preflight cannot converge the stored secrets to the configured key, the container stays up but does not serve agents: `GET /v1/health` answers HTTP 503 with `{"status": "maintenance", "reason": ...}` — `key_mismatch` (the configured key is not the key the database was encrypted with) or `ambiguous_secrets` (values shaped like ciphertext that do not decrypt with the current key: an earlier key's ciphertext, or high-entropy plaintext — they need a decision). This is deliberate: the data is intact, and the container accepts `docker exec … letta …` for recovery. The recovery order:

1. `docker exec <container> letta secrets reencrypt --apply --yes` with the current key — rows that decrypt are marked;
2. only rows that still fail are treated as plaintext: `docker exec <container> letta secrets reencrypt --apply --treat-ambiguous-as-plaintext --yes` (this declares no other key has EVER been used on the database);
3. restart the container, so the preflight writes the key check and the server starts.

## Rolling back to v0.16.43

A v0.16.44 database stores marked ciphertext, which v0.16.43 can read — what it cannot read is the key file. Rolling back therefore means restoring the **pre-upgrade backup, which needs both the data and the key**: the data archives above, plus `keys.tgz` (or the key value for `LETTA_ENCRYPTION_KEY`).

A plain image swap to v0.16.43 is **not supported**: this release adds database migrations (deployment state, security-event scope, principals) that the older release does not know about, so the older image would run against a schema it cannot use. Restore the backup taken before the upgrade instead.

## Moving from Postgres 15 to 17

This is about the image with the database inside.

Since 0.16.44 the image holds Postgres 17. It refuses to start on a data
directory initialised by an older major — it prints the
dump-and-restore instructions and leaves the directory untouched.
Dump with `pg_dumpall` from the old image, strip the old client's
restriction markers with a filtered copy (the new client refuses a
marker it did not mint and would restore the later sections into the
wrong database):

```bash
grep -vE '^\\(un)?restrict ' letta-dump.sql > letta-dump.clean.sql
```

Then restore with the sequence a release test uses:

1. Start the new image on an **empty** data volume, with the postgres
   command overridden so no server, migrations or seed run:
   `docker run -d --name <tmp> -v <data-volume>:/var/lib/postgresql/data -e POSTGRES_USER=letta -e POSTGRES_PASSWORD=<pw> -e POSTGRES_DB=letta <new-image> postgres -c listen_addresses=''`
2. Restore into it with the same user and database:
   `docker exec -i <tmp> psql -U letta -d postgres -q < letta-dump.clean.sql`
3. Stop that container (`docker stop <tmp>`).
4. Start the new image normally on the same volume.

Fresh installs are unaffected: new volumes initialise directly on 17.
Compose and external databases are unaffected.

## Turning on encryption on an existing install

If the server ran without an encryption key, secrets (agent API keys, provider keys, MCP tokens) were stored as plaintext. Since v0.16.44 setting a key is enough to encrypt them; how depends on the install:

- **The image, also in the compose stack**: just restart. The startup script runs the deployment preflight, which **re-encrypts the plaintext rows with the current key automatically**, then records a key check.
- **Other installs** (pip, `python -c`): there is no startup preflight — after setting the key, run it once yourself:
  ```bash
  theta deployment preflight
  ```
  It does the same and records the key check.

Manual run (optional: the same work, for when you want to see the counts first, or not wait for a restart):

```bash
docker exec <container> letta secrets reencrypt            # dry run: counts, never values
docker exec <container> letta secrets reencrypt --apply --yes
```

Values that could be either plain text or encrypted with another key ("ambiguous") block `--apply` unless you re-enter those secrets through the API (the write path now encrypts them) or pass `--treat-ambiguous-as-plaintext --yes`, declaring no other key has ever been used on this database. A second `--apply` changes nothing. The command also encrypts and moves plaintext left in the legacy columns beside the encrypted ones (old MCP tokens, OAuth tokens, provider keys, environment variables), and clears those copies. It is safe to run against a live server: each row is rewritten only if it still holds the value the scan read, and rows changed mid-run are listed as "changed while this ran" — run it again for them. Run it as documented, then restart: tool execution stays on.

**Do not downgrade below v0.16.40 after secrets have been written (or after `--apply`) without restoring a database backup taken before the upgrade** — older versions take the encrypted values (`enc:v1:...`) for plain text and give them to tools as credentials. The same rule covers the whole v0.16.44 upgrade: its database migrations are one-way, so in a compose deployment a plain image swap back to an older release fails against the migrated schema — the rollback is restoring the pre-upgrade backup, and an older-version replica must not run against the migrated database alongside the new one.

## Tested

`scripts/smoke/backup_witness.sh` runs this procedure end to end against the image. It creates an agent with memory, a file, a policy and an encrypted secret, backs up (the data volumes without `keys/`, and `keys.tgz` separately), wipes every volume, restores (`keys/` back at 0700/0600), and checks that all of it comes back. Since v0.16.44 generation 1 runs with the **generated** key (no `LETTA_ENCRYPTION_KEY`), and the different-key generation expects maintenance mode — HTTP 503, reason `key_mismatch` — rather than handing tools garbage. `BKP_ENV_KEY=1` keeps the older compose variant that sets `LETTA_ENCRYPTION_KEY`. The release evidence records its result.
