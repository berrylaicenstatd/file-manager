import io
import zipfile

from tests.conftest import add_user, login


def _zip(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, payload in members.items():
            archive.writestr(name, payload)
    return buffer.getvalue()


def test_file_count_limit(app):
    application = app(max_extract_files=2)
    from fastapi.testclient import TestClient

    with TestClient(application) as client:
        add_user(application, "ada", "ada-password-1")
        login(client, "ada", "ada-password-1")
        payload = _zip({f"f{i}.txt": b"hello" for i in range(5)})
        uploaded = client.post("/files", files={"file": ("many.zip", payload, "application/zip")})
        assert uploaded.status_code == 200, uploaded.text
        job = client.post(f"/files/{uploaded.json()['id']}/extract", json={})
        assert job.status_code == 200, job.text
        assert job.json()["status"] == "failed"
        assert job.json()["errorCode"] == "extract_limit_files"
        listing = client.get("/files", params={"sourceArchiveId": uploaded.json()["id"]})
        assert listing.json()["total"] == 0


def test_ratio_limit(app):
    application = app(max_extract_ratio=2, max_extract_bytes=50_000_000)
    from fastapi.testclient import TestClient

    with TestClient(application) as client:
        add_user(application, "ada", "ada-password-1")
        login(client, "ada", "ada-password-1")
        payload = _zip({"zeros.bin": b"\x00" * 200_000})
        uploaded = client.post("/files", files={"file": ("bomb.zip", payload, "application/zip")})
        assert uploaded.status_code == 200, uploaded.text
        job = client.post(f"/files/{uploaded.json()['id']}/extract", json={})
        assert job.json()["status"] == "failed"
        assert job.json()["errorCode"] == "extract_limit_ratio"


def test_nested_archive_is_not_extracted_automatically(client):
    add_user(client.app, "ada", "ada-password-1")
    login(client, "ada", "ada-password-1")
    inner = _zip({"note.txt": b"inside"})
    outer = _zip({"nested.zip": inner, "readme.txt": b"outer"})
    uploaded = client.post("/files", files={"file": ("outer.zip", outer, "application/zip")})
    job = client.post(f"/files/{uploaded.json()['id']}/extract", json={})
    assert job.json()["status"] == "succeeded", job.text
    children = client.get("/files", params={"sourceArchiveId": uploaded.json()["id"]})
    names = {item["originalFilename"] for item in children.json()["items"]}
    assert names == {"nested.zip", "readme.txt"}
    nested = next(item for item in children.json()["items"] if item["originalFilename"] == "nested.zip")
    assert nested["extractable"] is True
    grandchildren = client.get("/files", params={"sourceArchiveId": nested["id"]})
    assert grandchildren.json()["total"] == 0
