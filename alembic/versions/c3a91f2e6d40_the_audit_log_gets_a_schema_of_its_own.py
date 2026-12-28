"""The audit log gets a schema of its own

On Postgres, `security_events` moves into the schema `audit`, where the server's account can't change it (letta/database/accounts.py).
A view takes its old name and its old columns, so everything that reads and writes events stays as it is. On SQLite nothing changes.

Revision ID: c3a91f2e6d40
Revises: d4e5f6a7b8c9
Create Date: 2026-12-28

"""

from pathlib import Path
from typing import Sequence, Union

from alembic import op

revision: str = "c3a91f2e6d40"
down_revision: Union[str, None] = "d4e5f6a7b8c9"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

NEW = {"writer": "text", "keep_until": "timestamptz", "number": "bigint", "previous_hash": "text", "hash": "text", "log": "text"}


def _run(sql: str) -> None:
    """Without looking for parameters: the functions hold the character %."""
    op.get_bind().connection.cursor().execute(sql)


def _schema() -> str:
    """It isn't always `public`: the image with a database inside has none."""
    return op.get_bind().exec_driver_sql("SELECT relnamespace::regnamespace::text FROM pg_class WHERE oid = to_regclass('agents')").scalar()


def upgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    schema = _schema()
    ask = op.get_bind().exec_driver_sql
    columns = [
        name
        for (name,) in ask(
            "SELECT quote_ident(attname) FROM pg_attribute "
            f"WHERE attrelid = '{schema}.security_events'::regclass AND attnum > 0 AND NOT attisdropped ORDER BY attnum"
        )
    ]
    _run("CREATE SCHEMA audit")
    _run(f"ALTER TABLE {schema}.security_events SET SCHEMA audit")
    _run("ALTER TABLE audit.security_events " + ", ".join(f"ADD COLUMN {name} {kind}" for name, kind in NEW.items()))
    # events from before: nobody knows who wrote them, and they stay for the usual time
    _run(
        "UPDATE audit.security_events e SET writer = 'unknown', created_at = d.day, updated_at = d.day, keep_until = d.day + interval '365 days' "
        "FROM (SELECT id, CASE WHEN isfinite(created_at) THEN created_at ELSE now() END AS day FROM audit.security_events) d WHERE d.id = e.id"
    )
    _run("CREATE UNIQUE INDEX security_events_number ON audit.security_events (number)")
    _run("CREATE INDEX security_events_without_number ON audit.security_events (created_at) WHERE number IS NULL")
    _run((Path(__file__).resolve().parents[2] / "letta/database/audit.sql").read_text(encoding="utf-8"))
    _run("CREATE TRIGGER stamp BEFORE INSERT ON audit.security_events FOR EACH ROW EXECUTE FUNCTION audit.stamp()")
    # security_invoker: with the rights of the one who asks. Otherwise the server could delete through the view
    _run(f"CREATE VIEW {schema}.security_events WITH (security_invoker = true) AS SELECT {', '.join(columns)} FROM audit.security_events")


def downgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    schema = _schema()
    _run(f"DROP VIEW {schema}.security_events")
    _run("DROP TRIGGER stamp ON audit.security_events")
    _run("DROP FUNCTION audit.hash_of(audit.security_events)")
    _run("ALTER TABLE audit.security_events " + ", ".join(f"DROP COLUMN {name}" for name in NEW))
    _run(f"ALTER TABLE audit.security_events SET SCHEMA {schema}")
    _run("DROP SCHEMA audit CASCADE")
