"""Runs a tool in the container theta-tools, over its socket (THETA_TOOLS_SOCKET). The server itself starts nothing and changes no user.

The request holds no path of the server: the runner has places of its own for the tool's folder and for the agent's files. The files that a tool
leaves for its agent come back with the answer.
"""

import asyncio
import os
import shutil
import tempfile
import time
from typing import Dict, Optional

from letta.helpers.agent_files import ensure_agent_dir
from letta.log import get_logger
from letta.schemas.agent import AgentState
from letta.schemas.enums import SandboxType
from letta.schemas.sandbox_config import LandlockSandboxConfig
from letta.schemas.tool_execution_result import ToolExecutionResult
from letta.services.helpers.tool_execution_helper import SandboxRefusalError, refuse_tool_venv
from letta.services.helpers.tool_parser_helper import parse_stdout_best_effort
from letta.services.tool_sandbox.base import AsyncToolSandboxBase
from letta.services.tool_sandbox.landlock_sandbox import with_server_pythonpath
from letta.services.tool_sandbox.output_limits import too_much_output
from letta.services.tool_sandbox.runner_client import MOST_ANSWER, SHARES, ToolsAnswer, ToolsRunner, ToolsRunnerError
from letta.settings import file_persistence_settings, settings, tool_settings
from letta.utils import get_friendly_error_msg, parse_stderr_error_msg

logger = get_logger(__name__)

OF_ONE_CALL = ".from-a-tool-"  # how the folder for the files of one call begins

# Only the container decides these. A stored configuration that changes one would silently get something else than it says.
NOT_FROM_HERE = ("allowed_read_paths", "allowed_write_paths", "allowed_execute_paths", "allow_tcp_bind")


class AsyncToolSandboxRunner(AsyncToolSandboxBase):
    _files: Optional[Dict[str, bytes]] = None  # what the tool left for its agent, until promote_staging_files

    async def run(
        self,
        agent_state: Optional[AgentState] = None,
        additional_env_vars: Optional[Dict] = None,
    ) -> ToolExecutionResult:
        sandbox_config = self.provided_sandbox_config or await self.sandbox_config_manager.get_or_create_default_sandbox_config_async(
            sandbox_type=SandboxType.LANDLOCK, actor=self.user
        )
        config = sandbox_config.get_landlock_config()
        _refuse_what_it_can_not_do(config)
        env = await self._gather_env_vars(agent_state, additional_env_vars, sandbox_config.id, is_local=True)
        script = await self.generate_execution_script(agent_state=agent_state, wrap_print_with_markers=True)
        most_output = tool_settings.tool_output_max_stream_bytes
        if self.agent_id:
            ensure_agent_dir(os.path.join(_all_agents(), self.agent_id))  # the tool looks for it, also before the first file
        try:
            async with SHARES.a_place_for(self.user.organization_id, tool_settings.tools_at_once_per_organization):
                answer = await ToolsRunner(tool_settings.tools_socket).run(
                    self._request(config, env, with_server_pythonpath(script)),
                    seconds=config.timeout,
                    most_output=most_output,
                    most_errors=most_output,
                    most_files=min(file_persistence_settings.max_total_size_bytes, MOST_ANSWER) if self.agent_id else 0,
                )
            if answer.how == "too much output":
                raise RuntimeError(too_much_output(most_output))
        except (ToolsRunnerError, RuntimeError, ValueError) as error:
            logger.error("The tool %s has no result: %s", self.tool_name, error)
            result = self._failed(type(error).__name__, str(error), str(error))
        else:
            if answer.how == "time":
                raise TimeoutError(f"Executing tool {self.tool_name} timed out after {config.timeout} seconds.")
            self._files = answer.files
            for name, size in answer.left_out.items():
                logger.warning("A file of the tool %s is too large and doesn't come: %r (%d bytes)", self.tool_name, name, size)
            result = self._result(answer)
        result.sandbox_config_fingerprint = sandbox_config.fingerprint()
        return result

    def _request(self, config: LandlockSandboxConfig, env: Dict[str, str], script: str) -> dict:
        """The fields that letta/bin/tools_child.py knows."""
        limits = {
            "core": tool_settings.tool_rlimit_core,
            "nofile": tool_settings.tool_rlimit_nofile,
            "fsize": tool_settings.tool_rlimit_fsize,
            "cpu": int(config.timeout) + tool_settings.tool_rlimit_cpu_grace_seconds,
        }
        if tool_settings.tool_rlimit_as_bytes:
            limits["as"] = tool_settings.tool_rlimit_as_bytes
        its_own = ("LETTA_AGENT_FILES_DIR", "LETTA_STAGING_DIR")  # the runner's places, not ours
        request = {
            "script": script,
            "env": {name: value for name, value in env.items() if name not in its_own},
            "network": config.allow_tcp_connect,
            "block_fork": config.block_fork,
            "blocked_syscalls": config.blocked_syscalls,
            "limits": limits,
        }
        if config.allow_tcp_connect:
            request["ports"] = config.allowed_tcp_connect_ports
        if self.agent_id:
            request["agent"] = self.agent_id
        return request

    def _result(self, answer: ToolsAnswer) -> ToolExecutionResult:
        errors = answer.errors.decode("utf-8", errors="replace")
        try:  # what came back is the tool's own work, so anything can be in it
            result, text = self.parse_out_function_results_markers(answer.output)
            value, agent_state = parse_stdout_best_effort(result)
        except Exception as error:
            logger.warning("The result of the tool %s can't be read (%s)", self.tool_name, type(error).__name__)
            return self._failed("ValueError", "Function ran, but its result can't be read: the output is corrupted.", errors)
        if answer.code != 0 and value is None:
            return self._failed(*parse_stderr_error_msg(errors), errors, text)
        return ToolExecutionResult(
            func_return=value,
            agent_state=agent_state,
            stdout=[text] if text else [],
            stderr=[errors] if errors else [],
            status="success" if answer.code == 0 else "error",
        )

    def _failed(self, kind: str, message: str, errors: str, text: str = "") -> ToolExecutionResult:
        return ToolExecutionResult(
            func_return=get_friendly_error_msg(function_name=self.tool_name, exception_name=kind, exception_message=message),
            agent_state=None,
            stdout=[text] if text else [],
            stderr=[errors] if errors else [],
            status="error",
        )

    async def promote_staging_files(self, agent_state: Optional[AgentState] = None, staging_dir: Optional[str] = None) -> None:
        """Each call has a folder of its own, so two tools of one agent can't take each other's files. It stands next to the folders of the
        agents, because a file can be moved only within a disk, and all of them can be on one of their own."""
        if not self.agent_id or not self._files:
            return
        files, self._files = self._files, None
        folder = tempfile.mkdtemp(dir=_all_agents(), prefix=OF_ONE_CALL)
        try:
            ensure_agent_dir(os.path.join(_all_agents(), self.agent_id))
            await asyncio.to_thread(self._write, folder, files)
            await super().promote_staging_files(agent_state, staging_dir=folder)
        finally:
            await asyncio.to_thread(shutil.rmtree, folder, ignore_errors=True)

    def _write(self, folder: str, files: Dict[str, bytes]) -> None:
        for name, content in files.items():
            try:
                path = os.path.join(folder, name)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "xb") as file:
                    file.write(content)
            except OSError as error:
                logger.warning("A file of the tool %s can't be written: %r (%s)", self.tool_name, name, type(error).__name__)
        for old in os.scandir(_all_agents()):  # a server that was killed left it
            if old.name.startswith(OF_ONE_CALL) and time.time() - old.stat(follow_symlinks=False).st_mtime > 3600:
                shutil.rmtree(old.path, ignore_errors=True)


def _all_agents() -> str:
    folder = file_persistence_settings.agent_files_dir or str(settings.letta_dir / "agent_files")
    os.makedirs(folder, exist_ok=True)
    return folder


def _refuse_what_it_can_not_do(config: LandlockSandboxConfig) -> None:
    refuse_tool_venv(config)
    usual = LandlockSandboxConfig()
    for name in NOT_FROM_HERE:
        if getattr(config, name) != getattr(usual, name):
            raise SandboxRefusalError(f"The sandbox configuration can't change {name}: the container theta-tools decides it.")
