"""ARQ orchestrator. The queue payload is only the job id."""

from __future__ import annotations

import os

from arq.connections import RedisSettings

from app.config import get_settings
from app.runtime import build_context
from app.services import execute_job, recover_stale_jobs


async def startup(ctx: dict) -> None:
    app_ctx = build_context(get_settings())
    ctx["app"] = app_ctx
    recover_stale_jobs(app_ctx)


async def run_extract(ctx: dict, job_id: str) -> str:
    execute_job(ctx["app"], job_id)
    return "ok"


class WorkerSettings:
    functions = [run_extract]
    on_startup = startup
    redis_settings = RedisSettings.from_dsn(os.environ.get("REDIS_URL", "redis://redis:6379/0"))
    max_jobs = 1
    max_tries = 1
    job_timeout = int(os.environ.get("MAX_EXTRACT_SECONDS", "600")) + 120
    keep_result = 0
