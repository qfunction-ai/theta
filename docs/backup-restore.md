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

`scripts/theta-backup.sh` makes a backup of a running Theta and puts it back. **The backup is encrypted with `age`, and only the public keys are ever on the server.** Two things come out of it, and they are kept apart:

- a folder with the data: `database.age`, `state.age` and `files.age`, each encrypted to one recipient;
- one file with the encryption keys of Theta: `keys.age`, encrypted to another recipient. It also holds the SHA-256 of the three parts, so that parts of two backups can't be mixed.

**Whoever steals the backup, or the place where it lies, must not be able to read anything of it.** And whoever needs it must be able to rely on it: `check` reads everything through, and a restore changes nothing until all of it is right.

### The two identities

One identity for the data, one for the keys, and they are never the same person:

```bash
age-keygen -o ~/theta-data.key      # the recipient of the data goes to the server
age-keygen -o ~/theta-keys.key      # the recipient of the keys goes somewhere else
```

**The public key** of each is what the server needs. Put the file of the data's identity on the server, and the file of the keys' identity **somewhere else entirely** — another machine, another account, a safe. The two are never in one place, because one of them alone is enough to read everything.

### Making a backup

The project is the name of your installation (`docker compose -p NAME`):

```bash
scripts/theta-backup.sh create --project NAME \
  --to /backups/theta --recipient "$(grep -o 'age1[0-9a-z]*' ~/theta-data.key | head -1)" \
  --keys-to /backups/theta-keys --keys-recipient "$(grep -o 'age1[0-9a-z]*' ~/theta-keys.key | head -1)"
```

**Each backup gets a new folder of its own inside `--to`, and a new file in `--keys-to`**, both named after the project and the time. What's there already stays: a night that works leaves the older backups alone, and a night that fails leaves everything alone too. The script prints both names.

The folder of the data is mode 0700 and the files in it 0600; the file of the keys is 0600. **The server keeps running.** Nothing that isn't encrypted ever touches a disk, and no secret stands in a command.

### Every night

```bash
0 3 * * * /path/to/scripts/theta-backup.sh create --project NAME --to /backups/theta --recipient age1... --keys-to /backups/theta-keys --keys-recipient age1...
```

Keep the two folders apart: the data of one night in one place, the file of the keys in another. A backup that nobody has tried to read is not a backup.

### Checking one on another machine

`check` needs no Docker and no Theta: it reads everything through, and it changes nothing.

```bash
scripts/theta-backup.sh check --data /backups/theta/NAME-20261229T030000Z --identity ~/theta-data.key \
  --keys /backups/theta-keys/NAME-20261229T030000Z.age --keys-identity ~/theta-keys.key
```

It fails, and says why, when a part is missing or cut, when a part is not the one of the file of the keys, or when the identity does not open it. **Run it on another machine, now and then: that is the proof that the backup is readable by the person who needs it.**

### Putting one back

The installation has to exist, and none of its containers may ever have run — `docker compose -p NAME up --no-start`. Then:

```bash
scripts/theta-backup.sh restore --project NAME --data /backups/theta/NAME-20261229T030000Z --identity ~/theta-data.key \
  --keys /backups/theta-keys/NAME-20261229T030000Z.age --keys-identity ~/theta-keys.key
```

The restore looks at everything first and changes nothing until all of it is right: both identities, every checksum, and that every volume of the installation is empty. **It never overwrites an installation that has run.**

Then it fills, in this order: the keys, `theta-setup`, the state and the files, the database alone, `theta-migrate`, one line for the audit log. **It starts no server.** If something fails after the first change, it says that the volumes are half filled and what to do: take them away with `docker compose -p NAME down -v` and put the backup back again.

**The old credentials wait for a person.** The file `RESTORED` comes back with the state, and the server sees it: every app credential waits until somebody has looked at the list. Confirm them with:

```bash
docker compose -p NAME exec -T theta-server theta deployment confirm-credentials --keep-all
```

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
docker run --rm --user 0:0 --entrypoint sh -v <keys-volume>:/v:ro -v "$PWD":/b <image> -c "tar czf /b/keys.tgz -C /v ."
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

**Make the file yourself, before the first start,** if you restore a backup from before 0.16.46, a snapshot of a machine, or a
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
