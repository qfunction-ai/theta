# Backing up and restoring Theta

Theta keeps state in four volumes. A backup needs all four.

| What | Where | Notes |
|---|---|---|
| The database | Its own container, with the volume `theta-database`. An external Postgres: wherever `LETTA_PG_URI` points. | Agents, memory, messages, tools, providers, policies, and secrets (stored encrypted — since v0.16.44 an encryption key is required). |
| The keys and the passwords | The volume `theta-keys`, in the container of the setup: `/secrets`. | The encryption key and the passwords of the server and of the database. **Back up this volume as a separate artefact** — see below. Without the key, the secrets in a restored database can't be decrypted. |
| The state of the server | The volume `theta-state`: `/data/theta` in the server's container. | The server's own folder, with the counter `restore-check.json`. Its archive also holds the file `RESTORED`: **without it, app credentials that were revoked after the backup would work again after a restore** — see below. |
| The agents' files | The volume `theta-agent-files`: `/data/agent-files` in the server's container. | Agent files and the tool execution directory. |

Docker keeps a named volume until somebody removes it, for example with `docker compose down -v`. **That removes the data with it.**

## Backups of the containers

`scripts/theta-backup.sh` makes an encrypted backup of a running Theta, and puts it back. It needs Docker and [`age`](https://github.com/FiloSottile/age) (`apt install age`, `brew install age`). Each backup has two parts, and they belong in two places:

- **the data:** a folder with the database, the state of the server and the agents' files;
- **the keys:** one file with Theta's encryption key and passwords, and the checksums of the data.

Without the identity for it, neither can be read. And whoever gets the data together with its identity still can't read the stored secrets (agent variables, provider keys, MCP tokens), because those are encrypted with Theta's own key, and that key is in the other file.

### Two pairs of keys

Make them **on your own computer, not on the server**:

```bash
age-keygen -o theta-data.key
age-keygen -o theta-keys.key
```

Each file is an identity: whoever has it can read those backups. Each command also prints a public key that begins with `age1`. **Only the two public keys go to the server.** Keep the two identities in two different places that both survive the loss of the server, such as two password managers or two safes. Without them, no backup can be read again.

### Making one

```bash
scripts/theta-backup.sh create --project deploy \
  --to /backups/theta --recipient age1… \
  --keys-to /backups/theta-keys --keys-recipient age1…
```

`--project` is the name in the first column of `docker compose ls`: the name of the folder that the Compose file is in, if you gave no other. Theta keeps running. Each backup gets a new folder and a new file with the time in their names, and older ones stay. If a step fails, nothing of the new one is left, and the script ends with an error.

For one every night, put it into the crontab of an account that may use Docker:

```
0 3 * * * /opt/theta/scripts/theta-backup.sh create --project deploy --to /backups/theta --recipient age1… --keys-to /backups/theta-keys --keys-recipient age1…
```

Then **copy the two folders away from the server, to two different places**, and delete old backups there and here when you no longer need them. The script does neither.

### Checking one

On another computer, where the identities may lie. It needs no Docker and changes nothing:

```bash
scripts/theta-backup.sh check --data theta/deploy-20270131T030000Z --identity theta-data.key \
  --keys theta-keys/deploy-20270131T030000Z.age --keys-identity theta-keys.key
```

Do it now and then. A backup that nobody has tried to read is only a hope.

### Putting one back

Use the **same version** of Theta as at the time of the backup, and upgrade afterwards. The containers have to exist, and none may ever have run:

```bash
cd deploy && docker compose up --no-start && cd ..
scripts/theta-backup.sh restore --project deploy --data theta/deploy-20270131T030000Z --identity theta-data.key \
  --keys theta-keys/deploy-20270131T030000Z.age --keys-identity theta-keys.key
cd deploy && docker compose up -d --wait
```

It looks at everything first, and never overwrites an installation that has been used. If something fails after that, it says that the volumes are half filled and what to do. Remove the identities from the server when you're done.

**Then no app gets in until a person has looked at the list of credentials,** because the backup also brings back those that were revoked after it was made. See [After a restore](#after-a-restore-app-credentials-wait-for-a-person).

## Without the script

The rest of this page describes the same by hand, for an external database, or if you can't use `age`. **These archives aren't encrypted.**

## The encryption key

Since v0.16.44 an encryption key is required: without one the server refuses to start and secrets are refused at the API. Where the key comes from, in resolution order:

1. `LETTA_ENCRYPTION_KEY` in the environment;
2. the file named by `LETTA_ENCRYPTION_KEY_FILE`;

In the containers it's always the second: the first container makes the key once, keeps it in the volume `theta-keys` (mode 0400 inside a 0700 directory, owned by root), and never replaces it.

The containers generate what you would otherwise have to manage. Never put the key and the data in the same archive: one stolen file must not hold both.

## Back up the keys separately

The volume of the keys holds the original of every secret, and it is the one that belongs into a backup. **Back it up as an artefact of its own** — one stolen file must not hold both the key and the data.

With the stack stopped, so that nothing writes while the archives are made:

```bash
docker compose -f deploy/compose.yaml -f deploy/compose.override.yaml stop
# the keys: one archive, on its own
docker run --rm --user 0:0 --entrypoint sh -v <keys-volume>:/v:ro -v "$PWD":/b <image> -c "umask 077; tar czf /b/keys.tgz -C /v ."
# the database, with the stack still stopped
docker run --rm --user 0:0 --entrypoint sh -v <database-volume>:/v:ro -v "$PWD":/b <image> -c "tar czf /b/database.tgz -C /v ."
# the state of the server, with the file RESTORED in the archive: a server
# that finds it knows that it was put back. It goes into the archive only,
# never into the live volume.
docker run --rm --user 0:0 --entrypoint sh -v <state-volume>:/v:ro -v "$PWD":/b <image> -c "mkdir -p /tmp/m && date -u +%FT%T.%NZ > /tmp/m/RESTORED && tar czf /b/state.tgz -C /v . -C /tmp/m ./RESTORED"
# the agents' files
docker run --rm --user 0:0 --entrypoint sh -v <agent-files-volume>:/v:ro -v "$PWD":/b <image> -c "tar czf /b/agent-files.tgz -C /v ."
docker compose -f deploy/compose.yaml -f deploy/compose.override.yaml start
```

You now hold four archives: `keys.tgz`, `database.tgz`, `state.tgz` and `agent-files.tgz`. Also record the image you were running (`docker image inspect --format '{{.Id}}' <image>`).

## The order in which they come back

**Start nothing before all four are back.** A server that starts without the file `RESTORED` lets every credential of the backup in.

1. **The keys.** Create the empty volume, untar `keys.tgz` into it preserving ownership (`tar xzpf`), and keep the modes: 0700 for the folder, 0400 for the file, owned by root. **Do not set `LETTA_ENCRYPTION_KEY`** when the key file is restored — the file is reused as-is. If you do set one, it must hold the **same** key as the file: a different key is a key-resolution refusal — the migration stops with its error code and the server stops with an error naming both key sources.
2. **The database.** Create the empty volume, and untar `database.tgz` into it.
3. **The state of the server.** Create the empty volume and untar `state.tgz` into it. The file `RESTORED` comes back with it, and the server sees it at its start: **every app credential waits for a person**, also those that were revoked after the backup was made. See "After a restore" below.
4. **The agents' files.** Create the empty volume and untar `agent-files.tgz` into it. The server may run without them, but the agents' files are gone until they are back.

Then start the **same image version**. Upgrade afterwards in the usual way: the migrations run at the start.

## External Postgres

Use your database's normal backup (`pg_dump -Fc`, or your managed service's snapshots), plus the volumes of the server's state (with the file `RESTORED`: the `state.tgz` command above) and of the agents' files, plus `keys.tgz` or your copy of `LETTA_ENCRYPTION_KEY`. Always restore into a **new, empty** database, never into one that already holds tables: the audit log has a schema of its own, which stays when you drop the others, and events that are loaded into an existing log get the wrong time. Then start Theta against the restored database with the same key; the migrations run at the start.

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

1. **The file `RESTORED`** in the volume of the state. The backup commands above put it into the archive. The server looks for it at
   its start, before the first request, and deletes it.
2. **A counter.** It goes up every minute, in the database and in the file `restore-check.json` in the volume of the state. If the database
   is more than five minutes behind the file or the running server, somebody put it back. Every wait moves the counter far ahead, so
   the same database put back a second time is noticed, too.
3. **You say so**, on a running server: `docker exec <container> theta deployment mark-restored`

**Make the file yourself, before the first start,** if you restore a backup from before 0.16.46, a snapshot of a machine or of
volumes, or a copied volume:

```bash
docker run --rm --user 0:0 --entrypoint sh -v <state-volume>:/v <image> -c "date -u +%FT%T.%NZ > /v/RESTORED"
```

If you move a server on purpose and nothing was revoked meanwhile, you can delete the file from the volume before the start.

**A stop of more than an hour only gives a warning**, in the log and for a week in `GET /v1/admin/posture`, because it can be a
restored snapshot or just a long weekend. With `LETTA_CONFIRM_AFTER_LONG_STOP=true`, app credentials wait after such a stop, too.

**What it doesn't notice:** a snapshot of a machine or of both volumes if nobody makes the file; a database that was put back with a new
or empty data volume; a database that was put back by five minutes or less; and a restore of single tables. Then use `mark-restored`. Stop every server before you restore a database.

## Losing the key

If the key is lost, only the stored secrets are lost: agents, memory, messages, tools and policies are unaffected — they are not encrypted with it. The recovery is:

```bash
cd deploy && docker compose run --rm theta-migrate theta deployment key-reset --discard-secrets --yes
```

which discards every stored secret (a dry run without `--yes` prints counts per table/column) and writes a fresh key check. It has a container of its own, because the server doesn't start with another key. Start the containers after it, and re-enter the secrets through the API. Anything still running re-encrypts new writes with the current key.

## Rolling back to v0.16.43

A v0.16.44 database stores marked ciphertext, which v0.16.43 can read — what it cannot read is the key file. Rolling back therefore means restoring the **pre-upgrade backup, which needs both the data and the key**: the data archives above, plus `keys.tgz` (or the key value for `LETTA_ENCRYPTION_KEY`).

A plain image swap to v0.16.43 is **not supported**: this release adds database migrations (deployment state, security-event scope, principals) that the older release does not know about, so the older image would run against a schema it cannot use. Restore the backup taken before the upgrade instead.

## Turning on encryption on an existing install

If the server ran without an encryption key, secrets (agent API keys, provider keys, MCP tokens) were stored as plaintext. Since v0.16.44 setting a key is enough to encrypt them; how depends on the install:

- **The compose stack**: just restart. The migration runs the deployment preflight, which **re-encrypts the plaintext rows with the current key automatically**, then records a key check.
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

Open: the tests for this procedure come with the new backup.
