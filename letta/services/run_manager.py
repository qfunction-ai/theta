import asyncio
from datetime import datetime
from typing import List, Literal, Optional

from letta.data_sources.redis_client import get_redis_client
from letta.helpers.datetime_helpers import get_utc_time
from letta.llm_api.open_requests import stop_the_requests_of
from letta.log import describe_error, get_logger
from letta.log_context import update_log_context
from letta.orm.errors import NoResultFound
from letta.orm.run import Run as RunModel
from letta.orm.run_metrics import RunMetrics as RunMetricsModel
from letta.orm.sqlalchemy_base import AccessType
from letta.otel.tracing import trace_method
from letta.schemas.enums import AgentType, ComparisonOperator, MessageRole, PrimitiveType, RunStatus
from letta.schemas.job import LettaRequestConfig
from letta.schemas.letta_message import LettaMessage
from letta.schemas.letta_response import LettaResponse
from letta.schemas.letta_stop_reason import LettaStopReason, StopReasonType
from letta.schemas.message import Message as PydanticMessage
from letta.schemas.run import Run as PydanticRun, RunUpdate
from letta.schemas.run_metrics import RunMetrics as PydanticRunMetrics
from letta.schemas.step import Step as PydanticStep
from letta.schemas.usage import LettaUsageStatistics, normalize_cache_tokens, normalize_reasoning_tokens
from letta.schemas.user import User as PydanticUser
from letta.security.audit import Attribution, AuditLogger
from letta.server.db import db_registry
from letta.services.agent_manager import AgentManager
from letta.services.callback_dispatch import dispatch_callback
from letta.services.helpers.agent_manager_helper import validate_agent_exists_async
from letta.services.message_manager import MessageManager
from letta.services.step_manager import StepManager
from letta.utils import enforce_types
from letta.validators import raise_on_invalid_id

logger = get_logger(__name__)


class RunManager:
    """Manager class to handle business logic related to Runs."""

    def __init__(self):
        """Initialize the RunManager."""
        self.step_manager = StepManager()
        self.message_manager = MessageManager()
        self.agent_manager = AgentManager()

    @enforce_types
    async def create_run(self, pydantic_run: PydanticRun, actor: PydanticUser) -> PydanticRun:
        """Create a new run."""
        from sqlalchemy import select

        from letta.orm.agent import Agent as AgentModel

        async with db_registry.async_session() as session:
            # Get agent_id from the pydantic object
            agent_id = pydantic_run.agent_id

            # Verify agent exists before creating the run; the project
            # comes from one narrow column query (id + organization, no
            # relationships loaded) that refuses if the row is gone
            await validate_agent_exists_async(session, agent_id, actor)
            organization_id = actor.organization_id

            run_data = pydantic_run.model_dump(exclude_none=True)
            # Handle metadata field mapping (Pydantic uses 'metadata', ORM uses 'metadata_')
            if "metadata" in run_data:
                run_data["metadata_"] = run_data.pop("metadata")

            run = RunModel(**run_data)
            run.organization_id = organization_id

            project_result = await session.execute(
                select(AgentModel.project_id, AgentModel.id).where(
                    AgentModel.id == agent_id,
                    AgentModel.organization_id == actor.organization_id,
                    AgentModel.is_deleted == False,
                )
            )
            agent_row = project_result.first()
            if agent_row is None:
                raise NoResultFound(f"Agent with ID {agent_id} not found")
            project_id = agent_row.project_id
            run.project_id = project_id

            run = await run.create_async(session, actor=actor, no_commit=True, no_refresh=True)

            update_log_context(run_id=run.id)

            # Create run metrics with start timestamp
            import time

            metrics = RunMetricsModel(
                id=run.id,
                organization_id=organization_id,
                agent_id=agent_id,
                project_id=project_id,
                run_start_ns=int(time.time() * 1e9),  # Current time in nanoseconds
                num_steps=0,  # Initialize to 0
            )
            await metrics.create_async(session)
            # context manager now handles commits
            # await session.commit()

        return run.to_pydantic()

    @enforce_types
    @raise_on_invalid_id(param_name="run_id", expected_prefix=PrimitiveType.RUN)
    async def get_run_by_id(self, run_id: str, actor: PydanticUser) -> PydanticRun:
        """Get a run by its ID."""
        update_log_context(run_id=run_id)
        async with db_registry.async_session() as session:
            run = await RunModel.read_async(db_session=session, identifier=run_id, actor=actor, access_type=AccessType.ORGANIZATION)
            if not run:
                raise NoResultFound(f"Run with id {run_id} not found")
            return run.to_pydantic()

    @enforce_types
    async def get_run_with_status(self, run_id: str, actor: PydanticUser) -> PydanticRun:
        """Get a run by its ID and update status from Lettuce if applicable."""
        update_log_context(run_id=run_id)
        run = await self.get_run_by_id(run_id=run_id, actor=actor)

        use_lettuce = run.metadata and run.metadata.get("lettuce")
        if use_lettuce and run.status not in [RunStatus.completed, RunStatus.failed, RunStatus.cancelled]:
            try:
                from letta.services.lettuce import LettuceClient

                lettuce_client = await LettuceClient.create()
                status = await lettuce_client.get_status(run_id=run_id)

                # Map the status to our enum
                if status == "RUNNING":
                    run.status = RunStatus.running
                elif status == "COMPLETED":
                    run.status = RunStatus.completed
                elif status == "FAILED":
                    run.status = RunStatus.failed
                elif status == "CANCELLED":
                    run.status = RunStatus.cancelled
            except Exception as e:
                logger.error(f"Failed to get status from Lettuce for run {run_id}: {str(e)}")
                # Return run with current status from DB if Lettuce fails

        return run

    @enforce_types
    async def list_runs(
        self,
        actor: PydanticUser,
        run_id: Optional[str] = None,
        agent_id: Optional[str] = None,
        agent_ids: Optional[List[str]] = None,
        statuses: Optional[List[RunStatus]] = None,
        limit: Optional[int] = 50,
        before: Optional[str] = None,
        after: Optional[str] = None,
        ascending: bool = False,
        stop_reason: Optional[str] = None,
        background: Optional[bool] = None,
        template_family: Optional[str] = None,
        step_count: Optional[int] = None,
        step_count_operator: ComparisonOperator = ComparisonOperator.EQ,
        tools_used: Optional[List[str]] = None,
        project_id: Optional[str] = None,
        conversation_id: Optional[str] = None,
        order_by: Literal["created_at", "duration"] = "created_at",
        duration_percentile: Optional[int] = None,
        duration_filter: Optional[dict] = None,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
    ) -> List[PydanticRun]:
        """List runs with filtering options."""
        async with db_registry.async_session() as session:
            from sqlalchemy import func, select

            # Always join with run_metrics to get duration data
            query = (
                select(RunModel, RunMetricsModel.run_ns)
                .outerjoin(RunMetricsModel, RunModel.id == RunMetricsModel.id)
                .filter(RunModel.organization_id == actor.organization_id)
            )

            # Filter by project_id if provided
            if project_id:
                query = query.filter(RunModel.project_id == project_id)

            if run_id:
                query = query.filter(RunModel.id == run_id)

            # Handle agent filtering
            if agent_id:
                agent_ids = [agent_id]
            if agent_ids:
                query = query.filter(RunModel.agent_id.in_(agent_ids))

            # Filter by status
            if statuses:
                query = query.filter(RunModel.status.in_(statuses))

            # Filter by stop reason
            if stop_reason:
                query = query.filter(RunModel.stop_reason == stop_reason)

            # Filter by background
            if background is not None:
                query = query.filter(RunModel.background == background)

            # Filter by conversation_id
            if conversation_id is not None:
                query = query.filter(RunModel.conversation_id == conversation_id)

            # Filter by template_family (base_template_id)
            if template_family:
                query = query.filter(RunModel.base_template_id == template_family)

            # Filter by date range
            if start_date:
                query = query.filter(RunModel.created_at >= start_date)
            if end_date:
                query = query.filter(RunModel.created_at <= end_date)

            # Filter by step_count with the specified operator
            if step_count is not None:
                if step_count_operator == ComparisonOperator.EQ:
                    query = query.filter(RunMetricsModel.num_steps == step_count)
                elif step_count_operator == ComparisonOperator.GTE:
                    query = query.filter(RunMetricsModel.num_steps >= step_count)
                elif step_count_operator == ComparisonOperator.LTE:
                    query = query.filter(RunMetricsModel.num_steps <= step_count)

            # Filter by tools used ids
            if tools_used:
                from sqlalchemy import String, cast as sa_cast, type_coerce
                from sqlalchemy.dialects.postgresql import ARRAY, JSONB

                # Use ?| operator to check if any tool_id exists in the array (OR logic)
                jsonb_tools = sa_cast(RunMetricsModel.tools_used, JSONB)
                tools_array = type_coerce(tools_used, ARRAY(String))
                query = query.filter(jsonb_tools.op("?|")(tools_array))

            # Ensure run_ns is not null when working with duration
            if order_by == "duration" or duration_percentile is not None or duration_filter is not None:
                query = query.filter(RunMetricsModel.run_ns.isnot(None))

            # Apply duration filter if requested
            if duration_filter is not None:
                duration_value = duration_filter.get("value") if isinstance(duration_filter, dict) else duration_filter.value
                duration_operator = duration_filter.get("operator") if isinstance(duration_filter, dict) else duration_filter.operator

                if duration_operator == "gt":
                    query = query.filter(RunMetricsModel.run_ns > duration_value)
                elif duration_operator == "lt":
                    query = query.filter(RunMetricsModel.run_ns < duration_value)
                elif duration_operator == "eq":
                    query = query.filter(RunMetricsModel.run_ns == duration_value)

            # Apply duration percentile filter if requested
            if duration_percentile is not None:
                # Calculate the percentile threshold
                percentile_query = (
                    select(func.percentile_cont(duration_percentile / 100.0).within_group(RunMetricsModel.run_ns))
                    .select_from(RunMetricsModel)
                    .join(RunModel, RunModel.id == RunMetricsModel.id)
                    .filter(RunModel.organization_id == actor.organization_id)
                    .filter(RunMetricsModel.run_ns.isnot(None))
                )

                # Apply same filters to percentile calculation
                if project_id:
                    percentile_query = percentile_query.filter(RunModel.project_id == project_id)
                if agent_ids:
                    percentile_query = percentile_query.filter(RunModel.agent_id.in_(agent_ids))
                if statuses:
                    percentile_query = percentile_query.filter(RunModel.status.in_(statuses))

                # Execute percentile query
                percentile_result = await session.execute(percentile_query)
                percentile_threshold = percentile_result.scalar()

                # Filter by percentile threshold (runs slower than the percentile)
                if percentile_threshold is not None:
                    query = query.filter(RunMetricsModel.run_ns >= percentile_threshold)

            # Apply sorting based on order_by
            if order_by == "duration":
                # Sort by duration
                if ascending:
                    query = query.order_by(RunMetricsModel.run_ns.asc())
                else:
                    query = query.order_by(RunMetricsModel.run_ns.desc())
            else:
                # Apply pagination for created_at ordering
                from letta.services.helpers.run_manager_helper import _apply_pagination_async

                query = await _apply_pagination_async(query, before, after, session, ascending=ascending)

            # Apply limit (always enforce a maximum to prevent unbounded queries)
            # If no limit specified, default to 100; enforce maximum of 1000
            effective_limit = limit if limit is not None else 100
            effective_limit = min(effective_limit, 1000)
            query = query.limit(effective_limit)

            result = await session.execute(query)
            rows = result.all()

            # Populate total_duration_ns from run_metrics.run_ns
            pydantic_runs = []
            for row in rows:
                run_model = row[0]
                run_ns = row[1]

                pydantic_run = run_model.to_pydantic()
                if run_ns is not None:
                    pydantic_run.total_duration_ns = run_ns

                pydantic_runs.append(pydantic_run)

            return pydantic_runs

    @enforce_types
    @raise_on_invalid_id(param_name="run_id", expected_prefix=PrimitiveType.RUN)
    async def delete_run(self, run_id: str, actor: PydanticUser) -> None:
        """Delete a run by its ID."""
        async with db_registry.async_session() as session:
            run = await RunModel.read_async(db_session=session, identifier=run_id, actor=actor, access_type=AccessType.ORGANIZATION)
            if not run:
                raise NoResultFound(f"Run with id {run_id} not found")

            await run.hard_delete_async(db_session=session, actor=actor)

    @enforce_types
    @raise_on_invalid_id(param_name="run_id", expected_prefix=PrimitiveType.RUN)
    @trace_method
    async def update_run_by_id_async(
        self,
        run_id: str,
        update: RunUpdate,
        actor: PydanticUser,
        refresh_result_messages: bool = True,
        conversation_id: Optional[str] = None,
        lock_token: Optional[str] = None,
        stopped_by=None,
    ) -> PydanticRun:
        """Update a run using a RunUpdate object. With `stopped_by`, somebody asked for its end: that's an event."""
        async with db_registry.async_session() as session:
            if stopped_by is not None or update.status is not None:
                from sqlalchemy import select

                from letta.orm.run import Run

                # several stops at the same time are one stop, with one event: the others wait here, and see it. So does the run's own
                # ending: it would say `completed` over a stop that came since it was read
                await session.execute(select(Run.id).where(Run.id == run_id).with_for_update(key_share=True))
            run = await RunModel.read_async(db_session=session, identifier=run_id, actor=actor)
            if stopped_by is not None and run.completed_at and run.stop_reason not in (None, StopReasonType.requires_approval):
                return run.to_pydantic()  # the stop came too late: it has ended, and says how

            # Check if this is a terminal update and whether we should dispatch a callback
            needs_callback = False
            callback_url = None
            not_completed_before = not bool(run.completed_at)
            is_terminal_update = update.status in {RunStatus.completed, RunStatus.failed, RunStatus.cancelled}
            if is_terminal_update and not_completed_before and run.callback_url:
                needs_callback = True
                callback_url = run.callback_url

            # validate run lifecycle (only log the errors)
            if run.status in {RunStatus.completed}:
                if update.status not in {RunStatus.cancelled}:
                    # a completed run can only be marked as cancelled
                    logger.error(
                        f"Run {run_id} is already completed with stop reason {run.stop_reason}, but is being marked as {update.status} with stop reason {update.stop_reason}"
                    )
                if update.stop_reason not in {StopReasonType.requires_approval}:
                    # a completed run can only be cancelled if the stop reason is requires approval
                    logger.error(
                        f"Run {run_id} is already completed with stop reason {run.stop_reason}, but is being marked as {update.status} with stop reason {update.stop_reason}"
                    )
            if run.status in {RunStatus.failed, RunStatus.cancelled} and update.status is not None:
                logger.error(
                    f"Run {run_id} is already in a terminal state {run.status} with stop reason {run.stop_reason}, but is being updated with status {update.status} and stop reason {update.stop_reason}"
                )

            # Housekeeping only when the run is actually completing
            if not_completed_before and is_terminal_update:
                if not update.stop_reason:
                    logger.error(f"Run {run_id} completed without a stop reason")
                if not update.completed_at:
                    logger.warning(f"Run {run_id} completed without a completed_at timestamp")
                    update.completed_at = get_utc_time().replace(tzinfo=None)

            # Update run attributes with only the fields that were explicitly set
            update_data = update.model_dump(to_orm=True, exclude_unset=True, exclude_none=True)

            # A cancelled run stays cancelled. The old turn's own ending
            # comes later - the client left, or the model call finished -
            # and it must not say `failed` or `completed`. A turn that is
            # only starting must not say `running` either. What else the
            # update knows, such as the security flags, is kept.
            stays_cancelled = run.status == RunStatus.cancelled and update.status is not None
            if stays_cancelled:
                for a_key in ("status", "stop_reason", "completed_at"):
                    update_data.pop(a_key, None)
                if isinstance(update_data.get("metadata_"), dict):
                    update_data["metadata_"].pop("error", None)

            # Merge metadata updates instead of overwriting.
            # This is important for streaming/background flows where different components update
            # different parts of metadata (e.g., run_type set at creation, error payload set at terminal).
            if "metadata_" in update_data and isinstance(update_data["metadata_"], dict):
                existing_metadata = run.metadata_ if isinstance(run.metadata_, dict) else {}
                update_data["metadata_"] = {**existing_metadata, **update_data["metadata_"]}

            # Automatically update the completion timestamp if status is set to 'completed'
            for key, value in update_data.items():
                # Ensure completed_at is timezone-naive for database compatibility
                if key == "completed_at" and value is not None and hasattr(value, "replace"):
                    value = value.replace(tzinfo=None)
                setattr(run, key, value)

            if stopped_by is not None and not stays_cancelled:
                # together with the change, so there's one event for one stop
                await AuditLogger().log(
                    agent_id=run.agent_id,
                    organization_id=run.organization_id,
                    event_type="run_cancelled",
                    run_id=run_id,
                    actor_id=actor.id,
                    principal_id=stopped_by.principal_id,
                    principal_scope=stopped_by.principal_scope,
                    idp_issuer=stopped_by.idp_issuer,
                    idp_subject=stopped_by.idp_subject,
                    session=session,
                )
            await run.update_async(db_session=session, actor=actor, no_commit=True, no_refresh=True)
            final_metadata = run.metadata_
            pydantic_run = run.to_pydantic()

            # context manager now handles commits
            # await session.commit()

        if stopped_by is not None:
            stop_the_requests_of(run_id)

        # Release conversation lock if conversation_id was provided.
        #
        # The release carries the HOLDER's token. When the caller did
        # not pass it (the status update, the cancel), the run's own
        # metadata carries it - the run was created with the token it
        # acquired the lock with. A release with no token never
        # deletes a held lock: the lock is left to expire.
        if is_terminal_update and conversation_id:
            release_token = lock_token
            if release_token is None:
                release_token = (run.metadata_ or {}).get("conversation_lock_token") if isinstance(run.metadata_, dict) else None
            try:
                redis_client = await get_redis_client()
                await redis_client.release_conversation_lock(conversation_id, token=release_token)
            except Exception as lock_error:
                logger.warning(f"Failed to release conversation lock for conversation {conversation_id}: {lock_error}")

        # Update agent's last_stop_reason when run completes
        # Do this after run update is committed to database
        if is_terminal_update and update.stop_reason and not stays_cancelled:
            try:
                from letta.schemas.agent import UpdateAgent

                await self.agent_manager.update_agent_async(
                    agent_id=pydantic_run.agent_id,
                    agent_update=UpdateAgent(last_stop_reason=update.stop_reason),
                    actor=actor,
                )
            except Exception as e:
                logger.error(f"Failed to update agent's last_stop_reason for run {run_id}: {e}")

        # update run metrics table
        num_steps = len(await self.step_manager.list_steps_async(run_id=run_id, actor=actor))

        # Collect tools used from run messages
        tools_used = set()
        messages = await self.message_manager.list_messages(actor=actor, run_id=run_id)
        for message in messages:
            if message.tool_calls:
                for tool_call in message.tool_calls:
                    if hasattr(tool_call, "function") and hasattr(tool_call.function, "name"):
                        # Get tool ID from tool name
                        from letta.services.tool_manager import ToolManager

                        tool_manager = ToolManager()
                        tool_name = tool_call.function.name
                        tool_id = await tool_manager.get_tool_id_by_name_async(tool_name, actor)
                        if tool_id:
                            tools_used.add(tool_id)

        async with db_registry.async_session() as session:
            metrics = await RunMetricsModel.read_async(db_session=session, identifier=run_id, actor=actor)
            # Calculate runtime if run is completing
            if is_terminal_update:
                # Use total_duration_ns from RunUpdate if provided
                # Otherwise fall back to system time
                if update.total_duration_ns is not None:
                    metrics.run_ns = update.total_duration_ns
                elif metrics.run_start_ns:
                    import time

                    current_ns = int(time.time() * 1e9)
                    metrics.run_ns = current_ns - metrics.run_start_ns
            metrics.num_steps = num_steps
            metrics.tools_used = list(tools_used) if tools_used else None
            await metrics.update_async(db_session=session, actor=actor, no_commit=True, no_refresh=True)
            # context manager now handles commits
            # await session.commit()

        # Dispatch callback outside of database session if needed
        if needs_callback:
            if refresh_result_messages:
                # Defensive: ensure stop_reason is never None
                stop_reason_value = pydantic_run.stop_reason if pydantic_run.stop_reason else StopReasonType.completed
                result = LettaResponse(
                    messages=await self.get_run_messages(run_id=run_id, actor=actor),
                    stop_reason=LettaStopReason(stop_reason=stop_reason_value),
                    usage=await self.get_run_usage(run_id=run_id, actor=actor),
                )
                final_metadata["result"] = result.model_dump()
            callback_info = {
                "run_id": run_id,
                "callback_url": callback_url,
                "status": update.status,
                "completed_at": get_utc_time().replace(tzinfo=None),
                "metadata": final_metadata,
            }
            callback_result = await self._dispatch_callback_async(callback_info)

            # Update callback status in a separate transaction
            async with db_registry.async_session() as session:
                run = await RunModel.read_async(db_session=session, identifier=run_id, actor=actor)
                run.callback_sent_at = callback_result["callback_sent_at"]
                run.callback_status_code = callback_result.get("callback_status_code")
                run.callback_error = callback_result.get("callback_error")
                pydantic_run = run.to_pydantic()
                await run.update_async(db_session=session, actor=actor, no_commit=True, no_refresh=True)
                # context manager now handles commits
                # await session.commit()

        return pydantic_run

    @trace_method
    async def _dispatch_callback_async(self, callback_info: dict) -> dict:
        """
        POST a standard JSON payload to callback_url and return callback status asynchronously.
        """
        payload = {
            "run_id": callback_info["run_id"],
            "status": callback_info["status"],
            "completed_at": callback_info["completed_at"].isoformat() if callback_info["completed_at"] else None,
            "metadata": callback_info["metadata"],
        }

        # the ONE callback path: through the shared egress guard, with a
        # no-oracle result (see callback_dispatch.dispatch_callback)
        return await dispatch_callback(callback_info["callback_url"], payload, owner=f"run {callback_info['run_id']}")

    @enforce_types
    @raise_on_invalid_id(param_name="run_id", expected_prefix=PrimitiveType.RUN)
    async def get_run_usage(self, run_id: str, actor: PydanticUser) -> LettaUsageStatistics:
        """Get usage statistics for a run."""
        async with db_registry.async_session() as session:
            run = await RunModel.read_async(db_session=session, identifier=run_id, actor=actor, access_type=AccessType.ORGANIZATION)
            if not run:
                raise NoResultFound(f"Run with id {run_id} not found")

        steps = await self.step_manager.list_steps_async(run_id=run_id, actor=actor)
        total_usage = LettaUsageStatistics()
        for step in steps:
            total_usage.prompt_tokens += step.prompt_tokens
            total_usage.completion_tokens += step.completion_tokens
            total_usage.total_tokens += step.total_tokens
            total_usage.step_count += 1

            # Aggregate cache and reasoning tokens from detailed breakdowns using normalized helpers
            # Handle None defaults: only set if we have data, accumulate if already set
            cached_input, cache_write = normalize_cache_tokens(step.prompt_tokens_details)
            if cached_input > 0 or total_usage.cached_input_tokens is not None:
                total_usage.cached_input_tokens = (total_usage.cached_input_tokens or 0) + cached_input
            if cache_write > 0 or total_usage.cache_write_tokens is not None:
                total_usage.cache_write_tokens = (total_usage.cache_write_tokens or 0) + cache_write
            reasoning = normalize_reasoning_tokens(step.completion_tokens_details)
            if reasoning > 0 or total_usage.reasoning_tokens is not None:
                total_usage.reasoning_tokens = (total_usage.reasoning_tokens or 0) + reasoning

        return total_usage

    @enforce_types
    @raise_on_invalid_id(param_name="run_id", expected_prefix=PrimitiveType.RUN)
    async def get_run_messages(
        self,
        run_id: str,
        actor: PydanticUser,
        limit: Optional[int] = 100,
        before: Optional[str] = None,
        after: Optional[str] = None,
        order: Literal["asc", "desc"] = "asc",
    ) -> List[LettaMessage]:
        """Get the result of a run."""
        run = await self.get_run_by_id(run_id=run_id, actor=actor)
        request_config = run.request_config
        agent = await self.agent_manager.get_agent_by_id_async(agent_id=run.agent_id, actor=actor, include_relationships=[])
        text_is_assistant_message = agent.agent_type == AgentType.letta_v1_agent

        messages = await self.message_manager.list_messages(
            actor=actor,
            run_id=run_id,
            limit=limit,
            before=before,
            after=after,
            ascending=(order == "asc"),
        )
        letta_messages = PydanticMessage.to_letta_messages_from_list(
            messages, reverse=(order != "asc"), text_is_assistant_message=text_is_assistant_message
        )

        if request_config and request_config.include_return_message_types:
            include_return_message_types_set = set(request_config.include_return_message_types)
            letta_messages = [msg for msg in letta_messages if msg.message_type in include_return_message_types_set]

        return letta_messages

    @enforce_types
    @raise_on_invalid_id(param_name="run_id", expected_prefix=PrimitiveType.RUN)
    async def get_run_request_config(self, run_id: str, actor: PydanticUser) -> Optional[LettaRequestConfig]:
        """Get the letta request config from a run."""
        async with db_registry.async_session() as session:
            run = await RunModel.read_async(db_session=session, identifier=run_id, actor=actor, access_type=AccessType.ORGANIZATION)
            if not run:
                raise NoResultFound(f"Run with id {run_id} not found")
            pydantic_run = run.to_pydantic()
            return pydantic_run.request_config

    @enforce_types
    @raise_on_invalid_id(param_name="run_id", expected_prefix=PrimitiveType.RUN)
    async def get_run_metrics_async(self, run_id: str, actor: PydanticUser) -> PydanticRunMetrics:
        """Get metrics for a run."""
        async with db_registry.async_session() as session:
            metrics = await RunMetricsModel.read_async(db_session=session, identifier=run_id, actor=actor)
            return metrics.to_pydantic()

    @enforce_types
    @raise_on_invalid_id(param_name="run_id", expected_prefix=PrimitiveType.RUN)
    async def get_run_steps(
        self,
        run_id: str,
        actor: PydanticUser,
        limit: Optional[int] = 100,
        before: Optional[str] = None,
        after: Optional[str] = None,
        ascending: bool = False,
    ) -> List[PydanticStep]:
        """Get steps for a run."""
        async with db_registry.async_session() as session:
            run = await RunModel.read_async(db_session=session, identifier=run_id, actor=actor, access_type=AccessType.ORGANIZATION)
            if not run:
                raise NoResultFound(f"Run with id {run_id} not found")

        steps = await self.step_manager.list_steps_async(
            actor=actor, run_id=run_id, limit=limit, before=before, after=after, order="asc" if ascending else "desc"
        )
        return steps

    @enforce_types
    async def stop_run(self, run: PydanticRun, actor: PydanticUser, attribution: Optional[Attribution] = None) -> PydanticRun:
        """The one way to stop a run: it ends the request to the model, and frees the conversation."""
        from letta.services.lock_renewal import one_after_the_other

        key, own = run.conversation_id or run.agent_id, (run.metadata or {}).get("conversation_lock_token")
        async with one_after_the_other(run.id):
            has_the_chat, was_taken_here = await self._has_the_chat(run, key, own, actor)
            try:
                if has_the_chat:
                    await self._close_the_question_it_answers(run, actor, attribution)
                return await self.update_run_by_id_async(
                    run_id=run.id,
                    update=RunUpdate(status=RunStatus.cancelled, stop_reason=StopReasonType.cancelled),
                    actor=actor,
                    # in agent-direct mode the lock is the agent's; the run's own token is checked
                    conversation_id=key,
                    stopped_by=attribution or Attribution.NO_API_PRINCIPAL,
                )
            finally:
                if was_taken_here:  # a run that ended in the meantime doesn't give it back a second time
                    await (await get_redis_client()).release_conversation_lock(key, token=own)

    async def _has_the_chat(self, run: PydanticRun, key: str, own: Optional[str], actor: PydanticUser) -> tuple[bool, bool]:
        """Whether the run still has the lock of its chat, and whether it was taken for it just now."""
        was_taken_here = False
        if not own:
            return False, False
        try:
            async with asyncio.timeout(5):
                redis_client = await get_redis_client()
                holder = await redis_client.the_holder_of(key)
                if holder is not None:
                    return holder == own, False  # if it isn't ours, somebody else goes on with the chat
                # either the run has ended since it was read and gave the lock back, or a Redis that started again has forgotten it
                if (await self.get_run_by_id(run_id=run.id, actor=actor)).status not in (RunStatus.created, RunStatus.running):
                    return False, False
                was_taken_here = True  # said before, because the time can be up in the middle of it
                await redis_client.acquire_conversation_lock(conversation_id=key, token=own, otid_hash=None)
                return True, True
        except Exception as e:  # the stop itself counts also without Redis
            logger.warning(f"The question that a stopped run answers couldn't be closed: {describe_error(e)}")
            return False, was_taken_here

    async def _close_the_question_it_answers(self, run: PydanticRun, actor: PydanticUser, attribution: Optional[Attribution]) -> None:
        """A run that works on the answer to an approval stores it together with the tool's result. Until then the chat ends with the question.

        If it stayed there, a second yes would run the same call again. This happens while the run still has the conversation, so nobody
        can answer in between, and the run can store nothing meanwhile. If it isn't done here, the run does it when it notices the stop.
        """
        agent_state = await self.agent_manager.get_agent_by_id_async(agent_id=run.agent_id, actor=actor)
        messages = await self._the_chat(agent_state, run.conversation_id, actor)
        if not messages or not messages[-1].is_approval_request() or messages[-1].run_id in (None, run.id):
            return
        asked_by = await self.get_run_by_id(run_id=messages[-1].run_id, actor=actor)
        await self._refuse_the_open_calls(agent_state, run.conversation_id, messages, asked_by, actor, attribution, it_had_begun=True)

    async def cancel_run(
        self,
        actor: PydanticUser,
        agent_id: Optional[str] = None,
        run_id: Optional[str] = None,
        attribution: Optional[Attribution] = None,
    ) -> bool:
        """Cancel a run. Gives whether it is stopped now: not, if it had ended before."""

        if not run_id:
            raise ValueError("A run is needed to cancel it")
        run = await self.get_run_by_id(run_id=run_id, actor=actor)
        if not run:
            raise NoResultFound(f"Run with id {run_id} not found")
        agent_id = run.agent_id

        logger.info(
            "[Interrupt] Processing cancellation for run=%s, agent=%s, current_status=%s, current_stop_reason=%s",
            run_id,
            agent_id,
            run.status,
            run.stop_reason,
        )

        # Cancellation should be idempotent: if a run is already terminated, treat this as a no-op.
        # This commonly happens when a run finishes between client request and server handling.
        if run.stop_reason and run.stop_reason not in [StopReasonType.requires_approval]:
            logger.debug(f"Run {run_id} cannot be cancelled because it is already terminated with stop reason: {run.stop_reason.value}")
            return run.status == RunStatus.cancelled

        if run.stop_reason == StopReasonType.requires_approval:
            return await self.stop_a_wait(run.agent_id, run.conversation_id, actor, attribution, run_id=run_id) is not None
        # The turn that runs writes its own messages, and nothing is written for it here ...
        run = await self.stop_run(run, actor, attribution)
        # ... unless its question to somebody outside stands in the chat already: between that and the end of the run, or after a crash
        try:
            waited = await self.stop_a_wait(run.agent_id, run.conversation_id, actor, attribution, run_id=run_id)
        except Exception as e:  # such as Redis being away: the run is stopped, and that's what was asked for
            logger.warning(f"After a stop, nobody could look for an open question: {describe_error(e)}")
            waited = None
        return waited is not None or run.status == RunStatus.cancelled

    async def stop_a_wait(
        self,
        agent_id: str,
        conversation_id: Optional[str],
        actor: PydanticUser,
        attribution: Optional[Attribution] = None,
        run_id: Optional[str] = None,
    ) -> Optional[PydanticRun]:
        """Stop a chat that waits for an approval, or for the result of a tool that the caller runs.

        `conversation_id` is None for the agent's own chat. Each open call gets a refusal as its result, so that the model finds an answer to
        everything that it asked. All of it happens under the lock of a turn: an answer that comes at the same time was either faster, or it
        finds nothing to answer. Gives the stopped run, and None if the chat doesn't wait (or, with `run_id`, not for this run).
        """
        from uuid import uuid4

        from letta.services.lock_renewal import take_the_lock_for_a_stop

        redis_client, lock_key, token = await get_redis_client(), conversation_id or agent_id, str(uuid4())
        if not await take_the_lock_for_a_stop(redis_client, lock_key, token):
            return None
        try:
            agent_state = await self.agent_manager.get_agent_by_id_async(agent_id=agent_id, actor=actor)
            messages = await self._the_chat(agent_state, conversation_id, actor)
            if not messages or not messages[-1].is_approval_request():
                return None
            waits = messages[-1].run_id or run_id  # an old message may not name its run
            if waits is None or (run_id is not None and waits != run_id):
                return None
            run = await self.get_run_by_id(run_id=waits, actor=actor)
            # first the refusals: once the run counts as stopped, nobody looks for its open calls again
            await self._refuse_the_open_calls(agent_state, conversation_id, messages, run, actor, attribution)
            return run if run.status == RunStatus.cancelled else await self.stop_run(run, actor, attribution)
        finally:
            await redis_client.release_conversation_lock(lock_key, token=token)

    async def _the_chat(self, agent_state, conversation_id: Optional[str], actor: PydanticUser) -> List[PydanticMessage]:
        """What the model sees of this chat. The agent's own one is its list of messages, without those of its conversations."""
        if conversation_id is None:
            return await self.message_manager.get_messages_by_ids_async(message_ids=agent_state.message_ids, actor=actor)
        from letta.services.conversation_manager import ConversationManager

        return list(await ConversationManager().get_messages_for_conversation(conversation_id=conversation_id, actor=actor))

    @staticmethod
    async def _refuse_the_open_calls(agent_state, conversation_id, messages, run, actor, attribution, it_had_begun=False) -> None:
        from letta.agents.agent_loop import AgentLoop
        from letta.agents.letta_agent_v3 import LettaAgentV3
        from letta.constants import TOOL_CALL_DENIAL_ON_CANCEL
        from letta.schemas.letta_message import ApprovalReturn
        from letta.schemas.message import ApprovalCreate
        from letta.server.rest_api.utils import (
            create_approval_response_message_from_input,
            create_tool_message_from_returns,
            create_tool_returns_for_denials,
        )

        why = TOOL_CALL_DENIAL_ON_CANCEL + (
            " It had been allowed before, so it may have run in part or as a whole." if it_had_begun else ""
        )
        request = messages[-1]
        asked = list(request.tool_calls or [])
        # calls of the same answer that needed nobody's yes stand in the message before it, and they have no result either
        before = messages[-2] if len(messages) > 1 and messages[-2].role == MessageRole.assistant else None
        others = [call for call in (before.tool_calls or [] if before else []) if call.id not in {a.id for a in asked}]
        answer = ApprovalCreate(
            approvals=[ApprovalReturn(tool_call_id=call.id, approve=False, reason=why) for call in asked],
            approval_request_id=request.id,
        )
        new_messages = [
            *await create_approval_response_message_from_input(agent_state=agent_state, input_message=answer, run_id=run.id),
            create_tool_message_from_returns(
                agent_id=agent_state.id,
                model=agent_state.llm_config.model,
                tool_returns=create_tool_returns_for_denials([*asked, *others], why, agent_state.timezone),
                run_id=run.id,
            ),
        ]
        attribution = attribution or Attribution.NO_API_PRINCIPAL
        if conversation_id is None:
            agent_loop = AgentLoop.load(agent_state=agent_state, actor=actor, attribution=attribution)
        else:
            agent_loop = LettaAgentV3(agent_state=agent_state, actor=actor, attribution=attribution, conversation_id=conversation_id)
        await agent_loop._checkpoint_messages(
            run_id=run.id, step_id=request.step_id, new_messages=new_messages, in_context_messages=[*messages, *new_messages]
        )
