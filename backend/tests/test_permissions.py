import io
import zipfile

from fastapi.testclient import TestClient

from tests.conftest import add_user, login


def _zip() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("readme.txt", "hello")
    return buffer.getvalue()


def test_owner_grantee_and_stranger(app):
    application = app()
    owner_id = add_user(application, "ada", "ada-password-1").id
    add_user(application, "bea", "bea-password-1")
    add_user(application, "cy", "cy-password-1", role="admin")
    with TestClient(application) as ada, TestClient(application) as bea, TestClient(application) as cy:
        login(ada, "ada", "ada-password-1")
        login(bea, "bea", "bea-password-1")
        login(cy, "cy", "cy-password-1")
        uploaded = ada.post("/files", files={"file": ("notes.zip", _zip(), "application/zip")})
        assert uploaded.status_code == 200, uploaded.text
        file_id = uploaded.json()["id"]
        assert bea.get(f"/files/{file_id}").status_code == 404
        assert bea.get(f"/files/{file_id}/download").status_code == 404
        assert bea.delete(f"/files/{file_id}").status_code == 404
        assert cy.get(f"/files/{file_id}").status_code == 404
        bea_own = bea.post("/files", files={"file": ("bea.txt", b"bea file", "text/plain")})
        assert bea_own.status_code == 200, bea_own.text
        shared = ada.post(f"/files/{file_id}/shares", json={"username": "bea", "permission": "read"})
        assert shared.status_code == 200, shared.text
        bea_shared = bea.get("/files", params={"sharedWithMe": "true"})
        assert bea_shared.status_code == 200, bea_shared.text
        assert {item["id"] for item in bea_shared.json()["items"]} == {file_id}
        assert bea_shared.json()["total"] == 1
        ada_shared = ada.get("/files", params={"sharedWithMe": "true"})
        assert ada_shared.json()["items"] == []
        assert ada_shared.json()["total"] == 0
        bea_all = {item["originalFilename"] for item in bea.get("/files").json()["items"]}
        assert bea_all == {"notes.zip", "bea.txt"}
        assert bea.get(f"/files/{file_id}").status_code == 200
        assert bea.get(f"/files/{file_id}").json()["access"] == "shared"
        assert bea.get(f"/files/{file_id}/download").status_code == 200
        assert bea.delete(f"/files/{file_id}").status_code == 403
        assert bea.get(f"/files/{file_id}/shares").status_code == 403
        assert bea.post(f"/files/{file_id}/shares", json={"username": "cy"}).status_code == 403
        assert cy.get("/admin/audit").status_code == 200
        assert ada.get("/admin/audit").status_code == 403
        assert ada.get("/admin/users").status_code == 403
        created = cy.post("/admin/users", json={"username": "dee", "password": "dee-password-1", "displayName": "Dee"})
        assert created.status_code == 200, created.text
        assert created.json()["role"] == "user"
        assert "password" not in created.json()
        removed = ada.delete(f"/files/{file_id}/shares/{shared.json()['granteeUserId']}")
        assert removed.status_code == 200
        assert bea.get(f"/files/{file_id}").status_code == 404
        assert owner_id
