"""Unix-socket extract sandbox.

The isolated worker has no IP network. The orchestrator sends a JSON header
(no password) and then the password bytes. The password is never written to disk.
"""

from __future__ import annotations

import json
import os
import socket
import struct
from pathlib import Path

from app.crypto import wipe
from app.errors import ExtractError
from app.extract import ExtractStats, Limits, extract_archive

_HEADER = struct.Struct(">I")
_MAX_HEADER = 1024 * 1024
_MAX_PASSWORD = 1024


def encode_request(header: dict, password: bytes) -> bytes:
    body = json.dumps(header, separators=(",", ":")).encode("utf-8")
    return _HEADER.pack(len(body)) + body + _HEADER.pack(len(password)) + password


def _recv_exact(conn: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        piece = conn.recv(size - len(chunks))
        if not piece:
            raise ConnectionError("short read")
        chunks.extend(piece)
    return bytes(chunks)


def _send_json(conn: socket.socket, payload: dict) -> None:
    body = json.dumps(payload).encode("utf-8")
    conn.sendall(_HEADER.pack(len(body)) + body)


def assert_under_work_root(root: Path, path: Path) -> Path:
    """Reject paths outside the scratch volume, including symlink escapes."""
    base = root.resolve()
    resolved = path.resolve()
    if resolved != base and base not in resolved.parents:
        raise ExtractError("extract_failed")
    return resolved


def handle_connection(conn: socket.socket) -> None:
    password = bytearray()
    try:
        header_len = _HEADER.unpack(_recv_exact(conn, 4))[0]
        if header_len <= 0 or header_len > _MAX_HEADER:
            _send_json(conn, {"ok": False, "error_code": "extract_failed"})
            return
        header = json.loads(_recv_exact(conn, header_len).decode("utf-8"))
        password_len = _HEADER.unpack(_recv_exact(conn, 4))[0]
        if password_len < 0 or password_len > _MAX_PASSWORD:
            _send_json(conn, {"ok": False, "error_code": "password_invalid"})
            return
        if password_len:
            password = bytearray(_recv_exact(conn, password_len))
        limits = Limits.from_dict(header["limits"])
        work_root = Path(os.environ.get("WORK_PATH", "/data/work"))
        archive_path = assert_under_work_root(work_root, Path(header["archive_path"]))
        dest_path = assert_under_work_root(work_root, Path(header["dest_path"]))
        stats = extract_archive(
            archive_path,
            dest_path,
            bytes(password) if password else None,
            limits,
            header.get("archive_format"),
        )
        _send_json(conn, {"ok": True, "file_count": stats.file_count, "byte_count": stats.byte_count})
    except ExtractError as exc:
        _send_json(conn, {"ok": False, "error_code": exc.code})
    except Exception:
        _send_json(conn, {"ok": False, "error_code": "extract_failed"})
    finally:
        wipe(password)


def extract_via_socket(
    socket_path: str,
    archive_path: Path,
    dest: Path,
    password: bytes | None,
    limits: Limits,
    archive_format: str | None,
    timeout: float,
) -> ExtractStats:
    header = {
        "archive_path": str(archive_path),
        "dest_path": str(dest),
        "archive_format": archive_format,
        "limits": limits.as_dict(),
    }
    raw_password = password or b""
    payload = encode_request(header, raw_password)
    # The JSON header is the first frame; the password lives only in the following frame.
    header_len = _HEADER.unpack(payload[:4])[0]
    header_bytes = payload[4 : 4 + header_len]
    if raw_password and raw_password in header_bytes:
        raise ExtractError("extract_failed")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(timeout)
        conn.connect(socket_path)
        conn.sendall(payload)
        response_len = _HEADER.unpack(_recv_exact(conn, 4))[0]
        response = json.loads(_recv_exact(conn, response_len).decode("utf-8"))
    if not response.get("ok"):
        raise ExtractError(str(response.get("error_code") or "extract_failed"))
    return ExtractStats(int(response["file_count"]), int(response["byte_count"]))


def serve(socket_path: str) -> None:
    path = Path(socket_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    os.chmod(path, 0o600)
    server.listen(4)
    ready = path.parent / "ready"
    ready.write_text("ok", encoding="utf-8")
    while True:
        conn, _addr = server.accept()
        try:
            handle_connection(conn)
        finally:
            conn.close()


def main() -> None:
    serve(os.environ.get("EXTRACT_SOCKET_PATH", "/ipc/extract.sock"))


if __name__ == "__main__":
    main()
