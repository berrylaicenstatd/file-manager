"""Process wiring: storage, keys, queue, and the extract transport."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Protocol

from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.crypto import KeyProvider, load_key_provider
from app.db import make_engine, make_session_factory
from app.extract import ArchiveExtractor, ExtractStats, Limits
from app.sandbox import extract_via_socket
from app.scan import build_scanner
from app.storage import LocalFilesystemBackend, StorageBackend


class SecretStore(Protocol):
    def put_token(self, token: str, envelope: dict, ttl: int) -> None: ...

    def pop_token(self, token: str) -> dict | None: ...


class MemorySecretStore:
    def __init__(self) -> None:
        self.values: dict[str, dict] = {}

    def put_token(self, token: str, envelope: dict, ttl: int) -> None:
        self.values[token] = envelope

    def pop_token(self, token: str) -> dict | None:
        return self.values.pop(token, None)


class RedisSecretStore:
    def __init__(self, url: str) -> None:
        import redis

        self.redis = redis.Redis.from_url(url, decode_responses=True)

    def put_token(self, token: str, envelope: dict, ttl: int) -> None:
        import json

        self.redis.set(f"extract-token:{token}", json.dumps(envelope), ex=ttl)

    def pop_token(self, token: str) -> dict | None:
        import json

        key = f"extract-token:{token}"
        raw = self.redis.getdel(key) if hasattr(self.redis, "getdel") else None
        if raw is None:
            raw = self.redis.get(key)
            if raw is not None:
                self.redis.delete(key)
        if raw is None:
            return None
        return json.loads(raw)


class JobQueue(Protocol):
    def enqueue_extract(self, job_id: str) -> None: ...


class InlineQueue:
    def __init__(self) -> None:
        self.payloads: list[dict] = []
        self.ctx: AppContext | None = None

    def bind(self, ctx: "AppContext") -> None:
        self.ctx = ctx

    def enqueue_extract(self, job_id: str) -> None:
        payload = {"task": "run_extract", "args": [job_id]}
        self.payloads.append(payload)
        from app.services import execute_job

        assert self.ctx is not None
        execute_job(self.ctx, job_id)


class ArqQueue:
    def __init__(self, redis_url: str) -> None:
        self.redis_url = redis_url

    def enqueue_extract(self, job_id: str) -> None:
        from arq import create_pool
        from arq.connections import RedisSettings

        async def _enqueue() -> None:
            pool = await create_pool(RedisSettings.from_dsn(self.redis_url))
            try:
                await pool.enqueue_job("run_extract", job_id)
            finally:
                await pool.close()

        asyncio.run(_enqueue())


class TransportExtractor:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.inner = ArchiveExtractor()

    def probe(self, archive_path):
        return self.inner.probe(archive_path)

    def extract(self, archive_path, dest, password, limits: Limits, archive_format=None) -> ExtractStats:
        if self.settings.extract_transport == "socket":
            return extract_via_socket(
                self.settings.extract_socket_path,
                archive_path,
                dest,
                password,
                limits,
                archive_format,
                timeout=limits.max_seconds + 30,
            )
        return self.inner.extract(archive_path, dest, password, limits, archive_format)


@dataclass
class AppContext:
    settings: Settings
    session_factory: sessionmaker[Session]
    storage: StorageBackend
    scanner: object
    keys: KeyProvider
    secrets: SecretStore
    queue: JobQueue
    extractor: TransportExtractor


def build_context(
    settings: Settings,
    *,
    engine=None,
    storage: StorageBackend | None = None,
    scanner=None,
    keys: KeyProvider | None = None,
    secrets: SecretStore | None = None,
    queue: JobQueue | None = None,
    extractor: TransportExtractor | None = None,
) -> AppContext:
    bound_engine = engine or make_engine(settings.database_url)
    factory = make_session_factory(bound_engine)
    ctx = AppContext(
        settings=settings,
        session_factory=factory,
        storage=storage or LocalFilesystemBackend(settings.storage_path),
        scanner=scanner if scanner is not None else build_scanner(settings.clamav_host, settings.clamav_port),
        keys=keys if keys is not None else load_key_provider(settings.kek_current_version, settings.kek_file),
        secrets=secrets if secrets is not None else RedisSecretStore(settings.redis_url),
        queue=queue if queue is not None else _default_queue(settings),
        extractor=extractor or TransportExtractor(settings),
    )
    if isinstance(ctx.queue, InlineQueue):
        ctx.queue.bind(ctx)
    return ctx


def _default_queue(settings: Settings) -> JobQueue:
    if settings.extract_transport == "inline":
        return InlineQueue()
    return ArqQueue(settings.redis_url)
