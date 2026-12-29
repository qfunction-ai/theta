"""The in-image OTel collector and the dev compose use the current data dir.

v0.16.41 moved LETTA_DIR to /data/letta, but the collector configs still named /root/.letta/logs: the file
exporter's directory did not exist and the ClickHouse filelog receiver tailed a file the server no longer
writes. startup.sh now exports LETTA_LOG_DIR (the same directory letta/log.py writes to) before it starts the
collector, and the configs read it. development.compose.yml mounted its credentials and config at /root/.letta.
Rig check 32 checks that the collector is running with that directory.
"""

import pathlib
import re
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[2]
STARTUP = ROOT / "letta/server/startup.sh"
OTEL = ROOT / "otel"
RIG = ROOT / "scripts/smoke/smoke_test.sh"


def test_no_collector_config_or_dev_compose_names_root_letta():
    for f in [*sorted(OTEL.glob("*.yaml")), ROOT / "development.compose.yml"]:
        assert "/root/.letta" not in f.read_text(), f.name


def test_collector_configs_read_letta_log_dir():
    assert "path: ${env:LETTA_LOG_DIR}/traces.json" in (OTEL / "otel-collector-config-file.yaml").read_text()
    for name in ("otel-collector-config-clickhouse.yaml", "otel-collector-config-clickhouse-prod.yaml"):
        assert "- ${env:LETTA_LOG_DIR}/Letta.log" in (OTEL / name).read_text(), name


def _log_dir_lines():
    text = STARTUP.read_text()
    m = re.search(r'^export LETTA_LOG_DIR=.*\n^mkdir -p "\$\{LETTA_LOG_DIR\}".*\n', text, re.M)
    assert m, "startup.sh must export LETTA_LOG_DIR and create it"
    assert m.start() < text.index('/usr/local/bin/otelcol-contrib --config "$CONFIG_FILE" &'), "before the collector starts"
    return m.group(0)


def _resolve(env):
    script = "set -eu\n" + _log_dir_lines().replace('mkdir -p "${LETTA_LOG_DIR}"', ': "${LETTA_LOG_DIR}"') + 'printf %s "$LETTA_LOG_DIR"\n'
    return subprocess.run(["sh", "-c", script], env=env, capture_output=True, text=True, timeout=30).stdout


def test_log_dir_follows_letta_dir():
    assert _resolve({"PATH": "/usr/bin:/bin", "LETTA_DIR": "/data/letta", "HOME": "/root"}) == "/data/letta/logs"
    assert _resolve({"PATH": "/usr/bin:/bin", "LETTA_DIR": "/srv/x", "HOME": "/root"}) == "/srv/x/logs"


def test_log_dir_without_letta_dir_is_where_the_app_logs():
    # the old-layout boot leaves LETTA_DIR unset; letta/constants.py then uses ~/.letta
    assert _resolve({"PATH": "/usr/bin:/bin", "HOME": "/root"}) == "/root/.letta/logs"
    assert _resolve({"PATH": "/usr/bin:/bin"}) == "/root/.letta/logs"


def test_dev_compose_mounts_the_current_data_dir():
    text = (ROOT / "development.compose.yml").read_text()
    assert "~/.letta/credentials:/data/letta/credentials" in text
    assert "./configs/server_config.yaml:/data/letta/config" in text
