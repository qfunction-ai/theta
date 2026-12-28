"""The deployment posture builder (v0.16.44).

build_posture() assembles the `GET /v1/admin/posture` response: the
sandbox/audit detail that moved off the public health schema, plus the
enforcement facts. **It must never include secret or key material** —
tests/security/test_admin_posture.py scans its output against every
configured secret class (server password, encryption key, provider API
key, app credential, sandbox env var, database password) in raw form,
base64, and any 16-character window. Only labels and booleans: the
encryption key appears solely as `key_source`, and the database
password solely as the `db_password_is_default` boolean.
"""

import asyncio
import base64
import os

from letta import __version__
from letta.log import get_logger

logger = get_logger(__name__)


def derive_sandbox_enforced(sandbox_executor: str | None, allow_unsandboxed: bool, reduced_isolation: bool) -> bool:
    """The public signal that tools run isolated: the configured executor
    is an isolating one (Landlock, e2b or modal — not local) and neither
    the unsandboxed opt-in nor the reduced-isolation opt-in is active.
    The kernel's Landlock network rules deliberately do NOT factor in:
    on kernels without them, network tools already fail closed and
    filesystem isolation still holds, so the public signal must not read
    false."""
    if sandbox_executor not in ("landlock", "e2b", "modal"):
        return False
    return not allow_unsandboxed and not reduced_isolation


def _secret_windows(secret: str, width: int = 16):
    """Case variants and sliding windows of a configured secret — what
    the leak scan looks for: the lowercased raw form, the lowercased
    base64 of the utf-8 encoding, and every sliding window."""
    lowered = secret.lower()
    yield lowered
    b64 = base64.b64encode(secret.encode("utf-8")).decode("ascii").lower()
    yield b64
    if len(lowered) >= width:
        for i in range(len(lowered) - width + 1):
            yield lowered[i : i + width]


def scan_for_secrets(payload: str, secrets, width: int = 16):
    """Return the indexes of configured secrets found in the payload
    (raw, base64, or any sliding window). Empty when clean."""
    hits = []
    lowered = payload.lower()
    for i, secret in enumerate(secrets):
        if not secret:
            continue
        for needle in _secret_windows(secret, width):
            if needle in lowered:
                hits.append(i)
                break
    return hits


async def _restore() -> dict:
    from letta.security import restore_wait

    wait = await restore_wait.current_wait()
    waiting = {"since": wait["since"], "reason": wait["reason"], "credentials": len(await restore_wait.credentials())} if wait else None
    return {"waiting": waiting, "long_stop": await restore_wait.long_stop_since()}


async def _audit_log() -> dict:
    """Is the log safe from this server, and does somebody number the events? Whoever can't look doesn't say yes."""
    from letta.settings import DatabaseChoice, settings

    if settings.database_engine is not DatabaseChoice.POSTGRES:
        return {"audit_log_protected": False, "audit_events_waiting": 0}
    from sqlalchemy import text

    from letta.server.db import db_registry

    may_change = """
        SELECT pg_has_role(current_user, relowner, 'MEMBER') OR has_table_privilege(oid, 'UPDATE, DELETE, TRUNCATE, TRIGGER')
        FROM pg_class WHERE oid = 'audit.security_events'::regclass
    """
    waiting = "SELECT count(*) FROM audit.security_events WHERE number IS NULL AND created_at < now() - interval '5 minutes'"
    try:
        async with db_registry.async_session() as session:
            return {
                "audit_log_protected": (await session.execute(text(may_change))).scalar_one() is False,
                "audit_events_waiting": (await session.execute(text(waiting))).scalar_one(),
            }
    except Exception:
        logger.warning("The state of the audit log couldn't be read", exc_info=True)
        return {"audit_log_protected": False, "audit_events_waiting": None}


async def _tools_runner() -> bool | None:
    """Whether the container theta-tools answers. Connecting is enough, no tool runs for it."""
    from letta.settings import tool_settings

    if not tool_settings.tools_socket:
        return None
    try:
        _, writer = await asyncio.wait_for(asyncio.open_unix_connection(tool_settings.tools_socket), 5)
    except (OSError, asyncio.TimeoutError):
        return False
    writer.close()
    return True


async def build_posture() -> dict:
    """Assemble the GET /v1/admin/posture payload. Labels and booleans
    only — the leak scan guards the boundary. Async because the grants
    count reads the database; fail-open: an unreadable grants store
    reports 0, never an error."""
    from letta.orm.app_security_managers import ToolNetworkGrantManager
    from letta.security.app_identity import get_deployment_id_async
    from letta.security.audit import get_audit_write_failures
    from letta.security.server_credentials import db_password_is_legacy_default, get_registered_server_password, server_is_insecure
    from letta.services.tool_sandbox._landlock_ctypes import WrongKernelError
    from letta.services.tool_sandbox._landlock_detect import detect_sandbox_health
    from letta.services.tool_sandbox.landlock_sandbox import reduced_isolation_opt_in_active
    from letta.settings import settings, tool_settings

    sandbox = detect_sandbox_health()
    allow_unsandboxed = os.environ.get("LETTA_ALLOW_UNSANDBOXED", "").lower() in ("1", "true", "yes")
    reduced = reduced_isolation_opt_in_active()
    detection_error = None
    try:
        executor = tool_settings.sandbox_type.value
    except WrongKernelError as exc:
        # The posture report shows the detection error instead of 500-ing;
        # the sandbox is NOT enforced when the executor is unknown.
        executor = None
        detection_error = str(exc)
    _, key_source = settings.resolved_encryption_key()
    provider_trace_capture = bool(settings.track_provider_trace)

    grants = 0
    try:
        grants = len(await ToolNetworkGrantManager().list())
    except Exception:
        grants = 0

    loop_cfg = settings.default_loop_detection or {}

    return {
        "version": __version__,
        "status": "ok",
        "sandbox_executor": executor,
        "sandbox_detection_error": detection_error,
        "allow_unsandboxed": allow_unsandboxed,
        "landlock_abi": sandbox["landlock_abi"],
        "landlock_net_rules_enforced": sandbox["landlock_net_rules_enforced"],
        "audit_write_failures": get_audit_write_failures(),
        **await _audit_log(),
        "restore": await _restore(),
        "sandbox_reduced_isolation": reduced,
        "tools_runner": await _tools_runner(),
        "sandbox_enforced": derive_sandbox_enforced(executor, allow_unsandboxed, reduced),
        "secure_mode": not server_is_insecure() and get_registered_server_password() != "",
        "encryption": key_source != "none",
        "key_source": key_source,
        "arg_validation_mode": settings.arg_validation_mode,
        "content_validation_default": settings.content_validation_default,
        "max_steps_ceiling": settings.max_steps_ceiling,
        "loop_stop_enabled": bool(loop_cfg.get("enabled", True)),
        "tool_network_grants": grants,
        # whether the raw provider request and response is
        # recorded for each step (OFF by default)
        "provider_trace_capture": provider_trace_capture,
        "db_password_is_default": db_password_is_legacy_default(),
        "server_uid_matches_sandbox": bool(sandbox["server_uid_matches_sandbox"]) if "server_uid_matches_sandbox" in sandbox else None,
        "deployment_id": await get_deployment_id_async(),
        # the tool-output cap and the per-tool resource limits (each an
        # operator setting; RLIMIT_AS is unset unless opted in)
        "tool_output_max_stream_bytes": tool_settings.tool_output_max_stream_bytes,
        "tool_rlimit_core": tool_settings.tool_rlimit_core,
        "tool_rlimit_nofile": tool_settings.tool_rlimit_nofile,
        "tool_rlimit_fsize": tool_settings.tool_rlimit_fsize,
        "tool_rlimit_cpu_grace_seconds": tool_settings.tool_rlimit_cpu_grace_seconds,
        "tool_rlimit_as_bytes": tool_settings.tool_rlimit_as_bytes,
    }
