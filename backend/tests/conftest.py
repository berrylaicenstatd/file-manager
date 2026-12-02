import base64
import os

os.environ.setdefault("KEK_CURRENT_VERSION", "v1")
os.environ.setdefault("KEK_V1", base64.b64encode(b"0123456789abcdef0123456789abcdef").decode())

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool

from app.config import Settings
from app.crypto import StaticKeyProvider
from app.db import Base
from app.main import create_app
from app.models import User
from app.passwords import hash_password
from app.runtime import InlineQueue, MemorySecretStore

# Test-only key. The application refuses to start without a runtime KEK and does not embed one.
TEST_KEY = b"0123456789abcdef0123456789abcdef"


@pytest.fixture()
def app(tmp_path):
    def _build(**overrides):
        settings = Settings(
            database_url="sqlite://",
            storage_path=str(tmp_path / "storage"),
            work_path=str(tmp_path / "work"),
            extract_transport="inline",
            session_cookie_secure=False,
            kek_current_version="v1",
            bootstrap_admin_username="",
            bootstrap_admin_password="",
            max_upload_bytes=overrides.pop("max_upload_bytes", 8_000_000),
            max_extract_bytes=overrides.pop("max_extract_bytes", 20_000_000),
            max_extract_files=overrides.pop("max_extract_files", 1000),
            max_extract_ratio=overrides.pop("max_extract_ratio", 100),
            max_extract_seconds=overrides.pop("max_extract_seconds", 60),
            max_extract_memory_mb=overrides.pop("max_extract_memory_mb", 1024),
            environment="test",
        )
        engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(engine)
        queue = InlineQueue()
        application = create_app(
            settings,
            engine=engine,
            keys=StaticKeyProvider({"v1": TEST_KEY, "v2": b"v2-key-material-32-bytes-long!!"}, "v1"),
            secrets=MemorySecretStore(),
            queue=queue,
        )
        application.state.engine = engine
        return application

    return _build


@pytest.fixture()
def client(app):
    application = app()
    with TestClient(application) as test_client:
        test_client.app = application
        yield test_client


def add_user(application, username: str, password: str, role: str = "user") -> User:
    db = application.state.ctx.session_factory()
    user = User(username=username, display_name=username, password_hash=hash_password(password), role=role)
    db.add(user)
    db.commit()
    user_id = user.id
    db.close()
    db = application.state.ctx.session_factory()
    fresh = db.get(User, user_id)
    db.close()
    return fresh


def login(test_client: TestClient, username: str, password: str) -> TestClient:
    response = test_client.post("/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return test_client
