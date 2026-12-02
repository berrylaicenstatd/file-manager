import io
import stat
import zipfile
from pathlib import Path

import pytest

from app.errors import ExtractError
from app.extract import sanitize_member_name
from tests.conftest import add_user, login

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize(
    "name",
    ["../evil.txt", "/tmp/evil.txt", "foo/../../etc/passwd", "C:/windows/notepad.exe", "a/../b", "..", "foo/../../x"],
)
def test_sanitize_rejects_escape(name):
    with pytest.raises(ExtractError) as caught:
        sanitize_member_name(name)
    assert caught.value.code == "extract_unsafe_path"


def test_extract_sandbox_rejects_paths_outside_work(tmp_path):
    from app.sandbox import assert_under_work_root

    root = tmp_path / "work"
    library = tmp_path / "storage" / "ab"
    library.mkdir(parents=True)
    secret = library / "object"
    secret.write_bytes(b"library")
    job = root / "job"
    job.mkdir(parents=True)
    staged = job / "source.bin"
    staged.write_bytes(b"archive")
    assert assert_under_work_root(root, staged) == staged.resolve()
    with pytest.raises(ExtractError) as caught:
        assert_under_work_root(root, secret)
    assert caught.value.code == "extract_failed"


def test_sanitize_accepts_relative():
    assert sanitize_member_name("docs/./readme.txt") == "docs/readme.txt"
    assert sanitize_member_name("folder\\file.txt") == "folder/file.txt"


def _zip_bytes(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, payload in members.items():
            archive.writestr(name, payload)
    return buffer.getvalue()


def _extract(client, file_id):
    return client.post(f"/files/{file_id}/extract", json={})


def test_zip_slip_is_rejected(client):
    add_user(client.app, "ada", "ada-password-1")
    login(client, "ada", "ada-password-1")
    payload = _zip_bytes({"../evil.txt": b"pwned", "ok.txt": b"safe"})
    uploaded = client.post("/files", files={"file": ("slip.zip", payload, "application/zip")})
    assert uploaded.status_code == 200, uploaded.text
    job = _extract(client, uploaded.json()["id"])
    assert job.status_code == 200, job.text
    body = job.json()
    assert body["status"] == "failed"
    assert body["errorCode"] == "extract_unsafe_path"
    listing = client.get("/files", params={"sourceArchiveId": uploaded.json()["id"]})
    assert listing.json()["total"] == 0


def test_absolute_member_is_rejected(client, tmp_path):
    add_user(client.app, "ada", "ada-password-1")
    login(client, "ada", "ada-password-1")
    payload = _zip_bytes({"/tmp/evil.txt": b"pwned"})
    uploaded = client.post("/files", files={"file": ("abs.zip", payload, "application/zip")})
    job = _extract(client, uploaded.json()["id"])
    assert job.json()["errorCode"] == "extract_unsafe_path"
    assert not (tmp_path / "evil.txt").exists()


def test_symlink_zip_is_rejected(client):
    add_user(client.app, "ada", "ada-password-1")
    login(client, "ada", "ada-password-1")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        info = zipfile.ZipInfo("link")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(info, "target.txt")
        archive.writestr("target.txt", b"ok")
    uploaded = client.post("/files", files={"file": ("links.zip", buffer.getvalue(), "application/zip")})
    assert uploaded.status_code == 200, uploaded.text
    job = _extract(client, uploaded.json()["id"])
    assert job.json()["status"] == "failed"
    assert job.json()["errorCode"] == "extract_unsafe_path"


def test_rar_symlink_and_hardlink_rejected(client):
    add_user(client.app, "ada", "ada-password-1")
    login(client, "ada", "ada-password-1")
    for fixture in ("rar5-symlink.rar", "rar5-hardlink.rar"):
        payload = (FIXTURES / fixture).read_bytes()
        uploaded = client.post("/files", files={"file": (fixture, payload, "application/vnd.rar")})
        assert uploaded.status_code == 200, uploaded.text
        assert uploaded.json()["archiveFormat"] == "rar"
        job = _extract(client, uploaded.json()["id"])
        assert job.json()["status"] == "failed", job.text
        assert job.json()["errorCode"] == "extract_unsafe_path"
        listing = client.get("/files", params={"sourceArchiveId": uploaded.json()["id"]})
        assert listing.json()["total"] == 0
