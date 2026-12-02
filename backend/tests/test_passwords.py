import io
from pathlib import Path

from fastapi.testclient import TestClient
from pyzipper import AESZipFile, WZ_AES

from app.models import ArchiveSecret, AuditEvent, ExtractJob
from tests.conftest import add_user, login

PHRASE = "VaultPhrase-91c9-Unique"
FIXTURES = Path(__file__).parent / "fixtures"


def _aes_zip(password: str, content: bytes = b"top secret content") -> bytes:
    buffer = io.BytesIO()
    with AESZipFile(buffer, "w", encryption=WZ_AES) as archive:
        archive.setpassword(password.encode())
        archive.writestr("secret.txt", content)
    return buffer.getvalue()


def _secrets(application):
    db = application.state.ctx.session_factory()
    rows = db.query(ArchiveSecret).all()
    snapshot = [
        (row.owner_id, row.file_id, bytes(row.ciphertext), row.updated_at, row.key_version)
        for row in rows
    ]
    db.close()
    return snapshot


def test_password_rules_and_share_isolation(app):
    application = app()
    add_user(application, "ada", "ada-password-1")
    add_user(application, "bea", "bea-password-1")
    with TestClient(application) as ada, TestClient(application) as bea:
        login(ada, "ada", "ada-password-1")
        login(bea, "bea", "bea-password-1")
        uploaded = ada.post("/files", files={"file": ("locked.zip", _aes_zip(PHRASE), "application/zip")})
        assert uploaded.status_code == 200, uploaded.text
        body = uploaded.json()
        file_id = body["id"]
        assert body["encryption"] == "required"
        assert body["hasSavedPassword"] is False
        assert PHRASE not in uploaded.text

        missing = ada.post(f"/files/{file_id}/extract", json={})
        assert missing.status_code == 400
        assert missing.json()["detail"]["code"] == "password_required"
        assert missing.json()["detail"]["hasSavedPassword"] is False
        assert PHRASE not in missing.text

        unsaved = ada.post(f"/files/{file_id}/extract", json={"useSavedPassword": True})
        assert unsaved.status_code == 400
        assert unsaved.json()["detail"]["code"] == "password_not_saved"

        wrong = ada.post(f"/files/{file_id}/extract", json={"password": "not-the-phrase"})
        assert wrong.status_code == 200, wrong.text
        assert wrong.json()["status"] == "failed"
        assert wrong.json()["errorCode"] == "password_incorrect"
        assert _secrets(application) == []
        assert "not-the-phrase" not in wrong.text

        ok = ada.post(f"/files/{file_id}/extract", json={"password": PHRASE})
        assert ok.status_code == 200, ok.text
        assert ok.json()["status"] == "succeeded", ok.text
        assert PHRASE not in ok.text
        saved = _secrets(application)
        assert len(saved) == 1
        assert PHRASE.encode() not in saved[0][2]
        meta = ada.get(f"/files/{file_id}").json()
        assert meta["hasSavedPassword"] is True
        assert "password" not in meta or meta.get("password") is None
        listed = ada.get("/me/passwords")
        assert listed.status_code == 200, listed.text
        assert listed.json()["items"] == [
            {
                "fileId": file_id,
                "originalFilename": "locked.zip",
                "updatedAt": listed.json()["items"][0]["updatedAt"],
            }
        ]
        assert PHRASE not in listed.text
        assert bea.get("/me/passwords").json()["items"] == []

        again = ada.post(f"/files/{file_id}/extract", json={"useSavedPassword": True})
        assert again.status_code == 200, again.text
        assert again.json()["status"] == "succeeded"
        assert _secrets(application) == saved

        failed_update = ada.post(f"/files/{file_id}/extract", json={"password": "still-wrong-phrase"})
        assert failed_update.json()["status"] == "failed"
        assert failed_update.json()["errorCode"] == "password_incorrect"
        assert _secrets(application) == saved

        updated = ada.post(f"/files/{file_id}/extract", json={"password": PHRASE})
        assert updated.json()["status"] == "succeeded", updated.text
        replaced = _secrets(application)
        assert replaced[0][2] != saved[0][2]
        assert PHRASE.encode() not in replaced[0][2]

        ada.post(f"/files/{file_id}/shares", json={"username": "bea"})
        bea_view = bea.get(f"/files/{file_id}")
        assert bea_view.json()["hasSavedPassword"] is False
        denied = bea.post(f"/files/{file_id}/extract", json={"useSavedPassword": True})
        assert denied.status_code == 400
        assert denied.json()["detail"]["code"] == "password_not_saved"
        before = _secrets(application)
        bea_job = bea.post(f"/files/{file_id}/extract", json={"password": PHRASE})
        assert bea_job.json()["status"] == "succeeded", bea_job.text
        after = _secrets(application)
        assert len(after) == 2
        ada_secret = next(item for item in after if item[0] == before[0][0])
        assert ada_secret[2] == before[0][2]
        bea_only = bea.delete(f"/files/{file_id}/password")
        assert bea_only.status_code == 200
        remaining = _secrets(application)
        assert len(remaining) == 1
        assert remaining[0][0] == before[0][0]
        assert bea.get(f"/files/{file_id}").json()["hasSavedPassword"] is False
        assert ada.get(f"/files/{file_id}").json()["hasSavedPassword"] is True

        deleted = ada.delete(f"/files/{file_id}/password")
        assert deleted.status_code == 200
        assert _secrets(application) == []
        assert ada.get(f"/files/{file_id}").json()["hasSavedPassword"] is False


def test_plain_archive_does_not_store_unused_password(client):
    add_user(client.app, "ada", "ada-password-1")
    login(client, "ada", "ada-password-1")
    buffer = io.BytesIO()
    import zipfile

    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("a.txt", "hello")
    uploaded = client.post("/files", files={"file": ("plain.zip", buffer.getvalue(), "application/zip")})
    assert uploaded.json()["encryption"] == "none"
    job = client.post(f"/files/{uploaded.json()['id']}/extract", json={"password": PHRASE})
    assert job.json()["status"] == "succeeded", job.text
    assert _secrets(client.app) == []
    payloads = client.app.state.ctx.queue.payloads
    assert payloads
    assert all(item["args"] == [job.json()["id"]] or job.json()["id"] in item["args"] for item in payloads)
    assert PHRASE not in str(payloads)


def test_rar_and_seven_zip_extract(client, tmp_path):
    add_user(client.app, "ada", "ada-password-1")
    login(client, "ada", "ada-password-1")
    plain = (FIXTURES / "rar5-plain.rar").read_bytes()
    uploaded = client.post("/files", files={"file": ("plain.rar", plain, "application/vnd.rar")})
    assert uploaded.json()["archiveFormat"] == "rar"
    job = client.post(f"/files/{uploaded.json()['id']}/extract", json={})
    assert job.json()["status"] == "succeeded", job.text
    names = {item["originalFilename"] for item in client.get("/files", params={"sourceArchiveId": uploaded.json()["id"]}).json()["items"]}
    assert "stest1.txt" in names

    encrypted = (FIXTURES / "rar5-psw.rar").read_bytes()
    uploaded = client.post("/files", files={"file": ("locked.rar", encrypted, "application/vnd.rar")})
    assert uploaded.json()["encryption"] == "required"
    bad = client.post(f"/files/{uploaded.json()['id']}/extract", json={"password": "wrong-rar-phrase"})
    assert bad.json()["errorCode"] == "password_incorrect"
    good = client.post(f"/files/{uploaded.json()['id']}/extract", json={"password": "password"})
    assert good.json()["status"] == "succeeded", good.text

    import py7zr

    seven = tmp_path / "locked.7z"
    with py7zr.SevenZipFile(seven, "w", password=PHRASE) as archive:
        archive.writestr(b"seven-zip-body", "note.txt")
    uploaded = client.post("/files", files={"file": ("locked.7z", seven.read_bytes(), "application/x-7z-compressed")})
    assert uploaded.status_code == 200, uploaded.text
    assert uploaded.json()["archiveFormat"] == "7z"
    assert uploaded.json()["encryption"] == "required"
    job = client.post(f"/files/{uploaded.json()['id']}/extract", json={"password": PHRASE})
    assert job.json()["status"] == "succeeded", job.text
    children = client.get("/files", params={"sourceArchiveId": uploaded.json()["id"]}).json()["items"]
    assert any(item["originalFilename"] == "note.txt" for item in children)


def test_audit_records_password_actions_without_secret(app):
    application = app()
    add_user(application, "ada", "ada-password-1")
    add_user(application, "cy", "cy-password-1", role="admin")
    with TestClient(application) as ada, TestClient(application) as cy:
        login(ada, "ada", "ada-password-1")
        login(cy, "cy", "cy-password-1")
        uploaded = ada.post("/files", files={"file": ("locked.zip", _aes_zip(PHRASE), "application/zip")})
        file_id = uploaded.json()["id"]
        ada.post(f"/files/{file_id}/extract", json={"password": PHRASE})
        ada.post(f"/files/{file_id}/extract", json={"useSavedPassword": True})
        ada.delete(f"/files/{file_id}/password")
        audit = cy.get("/admin/audit")
        assert audit.status_code == 200
        text = audit.text
        assert PHRASE not in text
        actions = {item["action"] for item in audit.json()["items"]}
        assert "password.saved" in actions
        assert "password.used" in actions
        assert "password.deleted" in actions
        db = application.state.ctx.session_factory()
        for event in db.query(AuditEvent).all():
            assert PHRASE not in str(event.detail)
            assert PHRASE not in event.action
        for job in db.query(ExtractJob).all():
            blob = " ".join(str(getattr(job, column.name)) for column in job.__table__.columns)
            assert PHRASE not in blob
        db.close()
