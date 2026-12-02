import io
import zipfile

from app.classify import classify_path
from tests.conftest import add_user, login


def test_detection_beats_extension_and_client_type(tmp_path, monkeypatch):
    from app import classify

    path = tmp_path / "sheet.xlsx"
    path.write_bytes(b"not-used")
    monkeypatch.setattr(classify, "magic_mime", lambda _path: "image/png")
    detected = classify_path(path, "sheet.xlsx")
    assert detected.mime == "image/png"
    assert detected.category == "image"
    assert detected.archive_format is None
    assert detected.detection_source == "libmagic"
    assert detected.extractable is False


def test_extension_fallback_only_when_unknown(tmp_path, monkeypatch):
    from app import classify

    path = tmp_path / "sheet.xlsx"
    path.write_bytes(b"binary")
    monkeypatch.setattr(classify, "magic_mime", lambda _path: "application/octet-stream")
    detected = classify_path(path, "sheet.xlsx")
    assert detected.category == "spreadsheet"
    assert detected.detection_source == "extension"
    assert detected.extractable is False


def test_extension_fallback_when_magic_fails(tmp_path, monkeypatch):
    from app import classify

    path = tmp_path / "notes.pdf"
    path.write_bytes(b"%PDF-fake")

    def boom(_path):
        raise RuntimeError("magic unavailable")

    monkeypatch.setattr(classify, "magic_mime", boom)
    detected = classify_path(path, "notes.pdf")
    assert detected.mime == "application/pdf"
    assert detected.category == "document"
    assert detected.detection_source == "extension"


def test_zip_named_as_document_stays_archive(tmp_path, monkeypatch):
    from app import classify

    path = tmp_path / "notes.docx"
    path.write_bytes(b"PK")
    monkeypatch.setattr(classify, "magic_mime", lambda _path: "application/zip")
    detected = classify_path(path, "notes.docx")
    assert detected.category == "archive"
    assert detected.archive_format == "zip"
    assert detected.extractable is True


def test_only_zip_7z_rar_are_archives(tmp_path, monkeypatch):
    from app import classify

    path = tmp_path / "archive.zip"
    path.write_bytes(b"x")
    for mime in ("application/gzip", "application/x-gzip", "application/x-tar", "application/x-bzip2", "application/x-xz"):
        monkeypatch.setattr(classify, "magic_mime", lambda _path, mime=mime: mime)
        detected = classify_path(path, "archive.zip")
        assert detected.category == "other", mime
        assert detected.archive_format is None
        assert detected.extractable is False
    monkeypatch.setattr(classify, "magic_mime", lambda _path: "application/x-7z-compressed")
    detected = classify_path(path, "notes.tar.gz")
    assert detected.category == "archive"
    assert detected.archive_format == "7z"


def test_spreadsheet_category_is_not_dropped(tmp_path, monkeypatch):
    from app import classify

    path = tmp_path / "table.bin"
    path.write_bytes(b"x")
    monkeypatch.setattr(
        classify,
        "magic_mime",
        lambda _path: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    )
    detected = classify_path(path, "table.bin")
    assert detected.category == "spreadsheet"


def test_real_magic_ignores_browser_content_type(client, app, tmp_path):
    application = client.app
    add_user(application, "ada", "ada-password-1")
    login(client, "ada", "ada-password-1")
    png = bytes.fromhex(
        "89504e470d0a1a0a0000000d4948445200000001000000010802000000907753de"
        "0000000c4944415408d763f8cfc00000000300010005fe02fe0000000049454e44ae426082"
    )
    response = client.post(
        "/files",
        files={"file": ("report.xlsx", io.BytesIO(png), "application/vnd.ms-excel")},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["mimeType"] == "image/png"
    assert body["category"] == "image"
    assert body["extractable"] is False

    pdf = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n"
    response = client.post("/files", files={"file": ("photo.png", io.BytesIO(pdf), "image/png")})
    assert response.status_code == 200, response.text
    assert response.json()["mimeType"] == "application/pdf"
    assert response.json()["category"] == "document"

    blob = b"\x00" * 64
    response = client.post("/files", files={"file": ("budget.xlsx", io.BytesIO(blob), "text/plain")})
    assert response.status_code == 200, response.text
    body = response.json()
    # High-entropy bytes are not a spreadsheet. libmagic reports them as unknown,
    # so the extension is allowed to classify the upload as 表格.
    assert body["mimeType"] == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    assert body["category"] == "spreadsheet"
    assert body["extractable"] is False

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("readme.txt", "hello")
    response = client.post(
        "/files",
        files={"file": ("notes.docx", io.BytesIO(buffer.getvalue()), "application/vnd.openxmlformats-officedocument.wordprocessingml.document")},
    )
    assert response.status_code == 200, response.text
    assert response.json()["mimeType"] == "application/zip"
    assert response.json()["category"] == "archive"
    assert response.json()["archiveFormat"] == "zip"

    import gzip
    import tarfile

    gz_buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=gz_buffer, mode="wb") as gz:
        gz.write(b"hello gzip")
    gz_upload = client.post("/files", files={"file": ("notes.gz", gz_buffer.getvalue(), "application/gzip")})
    assert gz_upload.status_code == 200, gz_upload.text
    assert gz_upload.json()["category"] == "other"
    assert gz_upload.json()["extractable"] is False

    tar_buffer = io.BytesIO()
    with tarfile.open(fileobj=tar_buffer, mode="w") as tar:
        payload = b"hello tar"
        info = tarfile.TarInfo("hello.txt")
        info.size = len(payload)
        tar.addfile(info, io.BytesIO(payload))
    tar_upload = client.post("/files", files={"file": ("bundle.tar", tar_buffer.getvalue(), "application/x-tar")})
    assert tar_upload.status_code == 200, tar_upload.text
    assert tar_upload.json()["category"] == "other"
    assert tar_upload.json()["extractable"] is False

    def names(params: dict) -> set[str]:
        listed = client.get("/files", params=params)
        assert listed.status_code == 200, listed.text
        body = listed.json()
        assert body["total"] == len(body["items"])
        return {item["originalFilename"] for item in body["items"]}

    assert names({"type": "表格"}) == {"budget.xlsx"}
    assert names({"type": "spreadsheet"}) == {"budget.xlsx"}
    assert names({"type": "image"}) == {"report.xlsx"}
    assert names({"type": "document"}) == {"photo.png"}
    assert names({"type": "archive"}) == {"notes.docx"}
    assert names({"type": "壓縮檔"}) == {"notes.docx"}
    assert names({"type": "other"}) == {"notes.gz", "bundle.tar"}
    assert names({"type": "其他"}) == {"notes.gz", "bundle.tar"}
