"""Who may do what in the database. `theta migrate` calls `apply` at every start, after the migrations, as the owner of the database.

There are three accounts, named after the database, because they belong to the whole of Postgres:
- theta_server_NAME, for the server: works with all tables, and may only add events to the audit log and read it.
- theta_audit_NAME, for the process that looks after the log: calls four functions, and changes nothing by itself.
- theta_log_owner_NAME owns the log. Nobody can sign in with it.

Every right is set anew each time, so whatever somebody has added is gone after the next start. If nothing is wrong, nothing is locked,
because the server may be working.
"""

import base64
import hashlib
import hmac
import os
import re
from pathlib import Path
from urllib.parse import unquote, urlparse

import pg8000.dbapi

LOG = "audit.security_events"
MOST_OF_A_NAME = 63 - len("theta_log_owner_")  # Postgres cuts longer names of accounts, and then two databases could share one
# what the server may name when it adds an event. `created_at` is allowed because Theta's code names it, but the trigger sets it anew
WRITES = (
    "id, agent_id, organization_id, step_id, run_id, event_type, event_data, created_at, actor_id, principal_id, principal_scope, idp_issuer, "
    "idp_subject, scope, _created_by_id, _last_updated_by_id"
)


class AccountsError(Exception):
    """Something that a person has to do first."""


def quoted(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def scram(password: str) -> str:
    """What Postgres stores of a password. It takes this value instead of the password, so no log of queries ever holds one."""
    salt, rounds = os.urandom(16), 4096
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, rounds)
    stored = hashlib.sha256(hmac.digest(key, b"Client Key", "sha256")).digest()
    text = [base64.b64encode(part).decode() for part in (salt, stored, hmac.digest(key, b"Server Key", "sha256"))]
    return f"SCRAM-SHA-256${rounds}:{text[0]}${text[1]}:{text[2]}"


def apply(uri: str, *, server_password: str, audit_password: str, keep_days: int = 365, server_connections: int = 60) -> None:
    """All of it or nothing: a start that fails leaves everything as it was."""
    for password in (server_password, audit_password):
        if not isinstance(password, str) or not re.fullmatch("[0-9a-f]{64}", password):
            raise ValueError("A password of the database has to be 64 characters of 0-9 and a-f.")
    if not 90 <= keep_days <= 3650:
        raise ValueError("The audit log has to be kept for 90 to 3650 days.")
    at = urlparse(uri)
    connection = pg8000.dbapi.connect(
        user=unquote(at.username or ""),
        password=unquote(at.password or ""),
        host=at.hostname,
        port=at.port or 5432,
        database=unquote(at.path[1:]),
        timeout=30,
    )
    try:
        setup = _Setup(connection)
        setup.make_the_accounts(server_password, audit_password, int(server_connections))
        setup.close_the_database()
        setup.put_the_log_right()
        setup.set_the_rights_on_the_log()
        setup.set_the_keeping_period(keep_days)
        setup.set_the_rights_on_the_tables()
        setup.look_at_the_result()
        connection.commit()
    finally:
        connection.close()  # without a commit, nothing stays


class _Setup:
    def __init__(self, connection):
        self.cursor = connection.cursor()
        # not always `public`: the image with a database inside has none
        ((versions,),) = self.run("SELECT pg_catalog.to_regclass('alembic_version')::pg_catalog.oid")
        # From here on, no function or operator that somebody has put into another schema is ever used. It would run with the owner's rights
        self.run("SET LOCAL search_path = pg_catalog, pg_temp")
        self.run("SET LOCAL lock_timeout = '3s'")
        ((self.me, self.database, encoding, superuser, may_make_roles),) = self.run(
            "SELECT current_user::text, current_database()::text, current_setting('server_encoding'), rolsuper, rolcreaterole "
            "FROM pg_roles WHERE rolname = current_user"
        )
        if versions is None:
            raise AccountsError("This database has no tables of Theta yet. `theta migrate` makes them.")
        if encoding != "UTF8":
            raise AccountsError(f"The encoding of this database is {encoding}, and it has to be UTF8.")
        if len(self.database.encode()) > MOST_OF_A_NAME:
            raise AccountsError(f"The name of the database may have at most {MOST_OF_A_NAME} characters.")
        ((self.schema,),) = self.run("SELECT relnamespace::regnamespace::text FROM pg_class WHERE oid = %s", versions)
        self.is_superuser, self.may_make_roles = superuser, superuser or may_make_roles
        self.names = [f"theta_server_{self.database}", f"theta_audit_{self.database}", f"theta_log_owner_{self.database}"]
        self.server, self.audit, self.owner = map(quoted, self.names)

    def run(self, query: str, *values) -> list:
        self.cursor.execute(query, values)
        return [tuple(row) for row in self.cursor.fetchall()] if self.cursor.description else []

    def make_the_accounts(self, server_password: str, audit_password: str, server_connections: int) -> None:
        there = {name for (name,) in self.run("SELECT rolname::text FROM pg_roles WHERE rolname = ANY(%s)", self.names)}
        missing = [name for name in self.names if name not in there]
        if missing and not self.may_make_roles:
            raise AccountsError(
                "The owner of this database may not make accounts. An administrator has to run this once, "
                "with the two passwords that theta-setup made for `migrate`:\n"
                f"CREATE ROLE {self.server} LOGIN CONNECTION LIMIT {server_connections} PASSWORD '...';\n"
                f"CREATE ROLE {self.audit} LOGIN CONNECTION LIMIT 5 PASSWORD '...';\n"
                f"CREATE ROLE {self.owner} NOLOGIN;\n"
                f"GRANT {self.owner} TO {quoted(self.me)};"
            )
        self.run("LOCK TABLE audit.settings IN SHARE ROW EXCLUSIVE MODE")  # one start at a time
        if self.may_make_roles:
            for name in missing:
                self.run(f"CREATE ROLE {quoted(name)}")
            plain = "NOCREATEROLE" + (" NOSUPERUSER NOBYPASSRLS NOREPLICATION NOCREATEDB" if self.is_superuser else "")
            self.run(f"ALTER ROLE {self.server} LOGIN {plain} CONNECTION LIMIT {server_connections} PASSWORD '{scram(server_password)}'")
            self.run(f"ALTER ROLE {self.audit} LOGIN {plain} CONNECTION LIMIT 5 PASSWORD '{scram(audit_password)}'")
            self.run(f"ALTER ROLE {self.owner} NOLOGIN {plain}")
            # a login can give itself settings, and some of them would stop the log
            for role in (self.server, self.audit, self.owner):
                self.run(f"ALTER ROLE {role} RESET ALL")
                self.run(f"ALTER ROLE {role} IN DATABASE {quoted(self.database)} RESET ALL")
            for group, member in self._wrong_memberships():
                self.run(f"REVOKE {quoted(group)} FROM {quoted(member)}")
            if not self.is_superuser:
                self.run(f"GRANT {self.owner} TO {quoted(self.me)}")

    def _wrong_memberships(self) -> list:
        """None of the three belongs to another group, and nobody but the owner of the database belongs to the owner of the log."""
        return self.run(
            "SELECT g.rolname::text, m.rolname::text FROM pg_auth_members a JOIN pg_roles g ON g.oid = a.roleid JOIN pg_roles m ON m.oid = a.member "
            "WHERE m.rolname = ANY(%s) OR (g.rolname = %s AND m.rolname <> current_user)",
            self.names,
            self.names[2],
        )

    def close_the_database(self) -> None:
        """Only our accounts come in, and none of them can make anything: no table, and no temporary one that hides a real one."""
        database = quoted(self.database)
        self.run(f"REVOKE ALL ON DATABASE {database} FROM PUBLIC, {self.server}, {self.audit}, {self.owner}")
        self.run(f"GRANT CONNECT ON DATABASE {database} TO {self.server}, {self.audit}")
        if self.run("SELECT 1 FROM pg_namespace WHERE nspname = 'public'"):
            self.run("REVOKE CREATE ON SCHEMA public FROM PUBLIC")

    def put_the_log_right(self) -> None:
        """The functions as this version has them, one trigger, and all of it belongs to the owner of the log."""
        self.run(f"GRANT USAGE, CREATE ON SCHEMA audit TO {self.owner}")
        self._give_all_to_the_owner()
        self.cursor.execute((Path(__file__).parent / "audit.sql").read_text(encoding="utf-8"))
        self._give_all_to_the_owner()
        triggers = dict(
            self.run("SELECT tgname::text, tgenabled::text FROM pg_trigger WHERE tgrelid = %s::regclass AND NOT tgisinternal", LOG)
        )
        for name in triggers:
            if name != "stamp" or triggers[name] != "O":
                self.run(f"DROP TRIGGER {quoted(name)} ON {LOG}")
        if triggers.get("stamp") != "O":
            self.run(f"CREATE TRIGGER stamp BEFORE INSERT ON {LOG} FOR EACH ROW EXECUTE FUNCTION audit.stamp()")

    def _give_all_to_the_owner(self) -> None:
        """Only what isn't his already. A change of the owner needs the table for itself, and the server may be writing."""
        for what in self.run(
            "SELECT CASE relkind WHEN 'S' THEN 'SEQUENCE' ELSE 'TABLE' END || ' audit.' || quote_ident(relname) FROM pg_class "
            "WHERE relnamespace = 'audit'::regnamespace AND relkind IN ('r', 'S') AND relowner <> %s::regrole "
            "UNION ALL SELECT 'FUNCTION ' || oid::regprocedure FROM pg_proc WHERE pronamespace = 'audit'::regnamespace AND proowner <> %s::regrole",
            self.owner,
            self.owner,
        ):
            self.run(f"ALTER {what[0]} OWNER TO {self.owner}")

    def set_the_rights_on_the_log(self) -> None:
        everybody = f"PUBLIC, {self.server}, {self.audit}"
        self.run(f"REVOKE ALL ON SCHEMA audit FROM {everybody}")
        self.run(f"REVOKE ALL ON ALL TABLES IN SCHEMA audit FROM {everybody}")  # the rights on single columns, too
        self.run(f"REVOKE ALL ON ALL FUNCTIONS IN SCHEMA audit FROM {everybody}")
        self.run(f"GRANT USAGE ON SCHEMA audit TO {self.server}, {self.audit}")
        self.run(f"GRANT SELECT, INSERT ({WRITES}) ON {LOG} TO {self.server}")
        self.run(f"GRANT SELECT ON {LOG}, audit.state, audit.settings TO {self.audit}")
        self.run(
            f"GRANT EXECUTE ON FUNCTION audit.number_events(int), audit.delete_due(), audit.report(text, json), audit.hash_of({LOG}) TO {self.audit}"
        )

    def set_the_keeping_period(self, days: int) -> None:
        self.run("DELETE FROM audit.writers")
        for role, writer in zip((*self.names[:2], self.me), ("server", "audit", "migrate"), strict=True):
            self.run("INSERT INTO audit.writers VALUES (%s, %s)", role, writer)
        ((before,),) = self.run("SELECT keep_days FROM audit.settings")
        if before != days:
            # first the event, so that it stays for the period that ends here
            self.run(
                f"INSERT INTO {LOG} (id, event_type, scope, event_data) VALUES "
                "('sevt-' || gen_random_uuid(), 'audit_retention_changed', 'deployment', json_build_object('from', %s::int, 'to', %s::int))",
                before,
                days,
            )
            self.run("UPDATE audit.settings SET keep_days = %s", days)

    def set_the_rights_on_the_tables(self) -> None:
        """Theta's own tables, and those of a later version, too. The view of the log is one of them, and it works with the server's rights."""
        for what in (f"SCHEMA {self.schema}", f"ALL TABLES IN SCHEMA {self.schema}", f"ALL SEQUENCES IN SCHEMA {self.schema}"):
            self.run(f"REVOKE ALL ON {what} FROM {self.server}, {self.audit}")
        self.run(f"GRANT USAGE ON SCHEMA {self.schema} TO {self.server}")
        self.run(f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA {self.schema} TO {self.server}")
        self.run(f"GRANT USAGE ON ALL SEQUENCES IN SCHEMA {self.schema} TO {self.server}")
        # which version the database has is not the server's to say
        self.run(f"REVOKE INSERT, UPDATE, DELETE ON {self.schema}.alembic_version FROM {self.server}")
        self.run(f"REVOKE UPDATE, DELETE ON {self.schema}.security_events FROM {self.server}")
        (options,) = self.run(
            "SELECT coalesce(reloptions::text, '') FROM pg_class WHERE oid = %s::regclass", f"{self.schema}.security_events"
        )
        if "security_invoker=true" not in options[0]:
            self.run(f"ALTER VIEW {self.schema}.security_events SET (security_invoker = true)")

    def look_at_the_result(self) -> None:
        """Postgres only warns when the owner may not take back what somebody else has given. So the result counts, and not the commands."""
        wrong = [f"{member} belongs to {group}" for group, member in self._wrong_memberships()]
        for name, may_create, may_make_temporary_ones, has_power, can_log_in in self.run(
            "SELECT rolname::text, has_schema_privilege(oid, %s, 'CREATE'), has_database_privilege(oid, current_database(), 'CREATE, TEMP'), "
            "rolsuper OR rolbypassrls OR rolcreaterole OR rolreplication, rolcanlogin FROM pg_roles WHERE rolname = ANY(%s)",
            self.schema.strip('"').replace('""', '"'),
            self.names[:2],
        ):
            wrong += [f"{name} may create something in the schema {self.schema}"] if may_create else []
            wrong += [f"{name} may create something in the database"] if may_make_temporary_ones else []
            wrong += [f"{name} has rights of an administrator"] if has_power else []
            wrong += [f"{name} can't sign in"] if not can_log_in else []
        if self.run("SELECT 1 WHERE has_database_privilege('public', current_database(), 'CONNECT')"):
            wrong.append("everybody may connect to the database")
        if not self.run("SELECT 1 WHERE pg_has_role(current_user, %s, 'MEMBER')", self.names[2]):
            wrong.append(f"{self.me} doesn't belong to {self.names[2]}")
        if wrong:
            raise AccountsError(
                "An administrator of Postgres has to change this first, the owner of the database can't: " + "; ".join(wrong) + "."
            )
