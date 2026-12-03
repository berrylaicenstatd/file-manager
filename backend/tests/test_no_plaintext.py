import io
import json
import logging

from fastapi.testclient import TestClient
from pyzipper import AESZipFile, WZ_AES

from app.extract import seven_zip_command, unrar_command
from app import logging_redact
from app.logging_redact import clear_secrets, register_secret, scrub
from app.models import ArchiveSecret, AuditEvent, ExtractJob
from app.sandbox import encode_request
from tests.conftest import add_user, login

PHRASE = "VaultPhrase-91c9-Unique"


def _aes_zip() -> bytes:
    buffer = io.BytesIO()
    with AESZipFile(buffer, "w", encryption=WZ_AES) as archive:
        archive.setpassword(PHRASE.encode())
        archive.writestr("secret.txt", b"classified body")
    return buffer.getvalue()


def test_redaction_filter_counts_and_scrubs(caplog):
    caplog.set_level(logging.DEBUG)
    before = logging_redact.leak_hits
    register_secret(PHRASE)
    logging.getLogger("app.test").info("failed with %s", PHRASE)
    try:
        assert logging_redact.leak_hits == before + 1
        assert PHRASE not in caplog.text
        cleaned, leaked = scrub('{"password":"%s"}' % PHRASE)
        assert leaked
        assert PHRASE not in cleaned
    finally:
        clear_secrets()


def test_flow_leaves_no_plaintext(app, caplog):
    caplog.set_level(logging.DEBUG)
    application = app()
    add_user(application, "ada", "ada-password-1")
    add_user(application, "cy", "cy-password-1", role="admin")
    before = logging_redact.leak_hits
    responses = []
    with TestClient(application) as ada, TestClient(application) as cy:
        responses.append(ada.post("/auth/login", json={"username": "ada", "password": "ada-password-1"}))
        responses.append(cy.post("/auth/login", json={"username": "cy", "password": "cy-password-1"}))
        uploaded = ada.post("/files", files={"file": ("locked.zip", _aes_zip(), "application/zip")})
        responses.append(uploaded)
        file_id = uploaded.json()["id"]
        responses.append(ada.post(f"/files/{file_id}/extract", json={"password": PHRASE}))
        responses.append(ada.get(f"/files/{file_id}"))
        responses.append(ada.get(f"/jobs/{responses[-2].json()['id']}"))
        responses.append(ada.post(f"/files/{file_id}/extract", json={"password": "wrong-phrase-value"}))
        bad = ada.post(
            f"/files/{file_id}/extract",
            json={"password": [PHRASE]},
        )
        responses.append(bad)
        responses.append(cy.get("/admin/audit"))
        responses.append(ada.get("/openapi.json"))
    assert bad.status_code == 422
    assert PHRASE not in bad.text
    for response in responses:
        assert PHRASE not in response.text
    assert logging_redact.leak_hits == before
    assert PHRASE not in caplog.text
    payloads = application.state.ctx.queue.payloads
    assert payloads
    assert PHRASE not in json.dumps(payloads)
    for payload in payloads:
        assert payload["task"] == "run_extract"
        assert payload["args"] and all(not str(arg).startswith("Vault") for arg in payload["args"])
    db = application.state.ctx.session_factory()
    for row in db.query(ArchiveSecret).all():
        assert PHRASE.encode() not in bytes(row.ciphertext)
        assert PHRASE.encode() not in bytes(row.wrapped_dek)
        assert PHRASE not in row.key_version
    for job in db.query(ExtractJob).all():
        for column in job.__table__.columns:
            value = getattr(job, column.name)
            assert PHRASE not in str(value)
    for event in db.query(AuditEvent).all():
        assert PHRASE not in event.action
        assert PHRASE not in json.dumps(event.detail)
    stored = application.state.ctx.secrets.values
    assert PHRASE not in json.dumps(stored)
    db.close()


def test_commands_never_embed_password(tmp_path):
    archive = tmp_path / "a.zip"
    dest = tmp_path / "out"
    archive.write_bytes(b"PK")
    for command in (
        seven_zip_command("/usr/bin/7z", archive, dest),
        unrar_command("/usr/bin/unrar", archive, dest, with_password=True),
        unrar_command("/usr/bin/unrar", archive, dest, with_password=False),
    ):
        rendered = " ".join(command)
        assert PHRASE not in rendered
        assert "-p" + PHRASE not in rendered
        assert not any(part.startswith("-p") and part not in {"-p-"} for part in command)


def test_socket_header_excludes_password():
    header = {"archive_path": "/data/storage/a", "dest_path": "/data/work/out", "limits": {"max_bytes": 1}}
    blob = encode_request(header, PHRASE.encode())
    header_len = int.from_bytes(blob[:4], "big")
    header_bytes = blob[4 : 4 + header_len]
    assert PHRASE.encode() not in header_bytes
    assert json.loads(header_bytes)["archive_path"] == "/data/storage/a"


def test_arq_payload_is_job_id_only(monkeypatch):
    from app.runtime import ArqQueue

    calls = []

    class FakePool:
        async def enqueue_job(self, name, *args, **kwargs):
            calls.append((name, args, kwargs))

        async def close(self):
            return None

    async def fake_create_pool(*_args, **_kwargs):
        return FakePool()

    monkeypatch.setattr("arq.create_pool", fake_create_pool)
    ArqQueue("redis://localhost:6379/0").enqueue_extract("job-123")
    assert calls == [("run_extract", ("job-123",), {})]
    assert PHRASE not in str(calls)
