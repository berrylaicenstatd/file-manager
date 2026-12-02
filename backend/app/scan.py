"""Virus-scan hook. Upload and post-extract both call this. No scanner means skip."""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ScanResult:
    infected: bool
    skipped: bool
    signature: str = ""


class SkippingScanner:
    def scan(self, path: Path) -> ScanResult:
        return ScanResult(infected=False, skipped=True)


class ClamAVScanner:
    """ClamAV clamd INSTREAM client. Fail closed when a scanner is configured but unreachable."""

    def __init__(self, host: str, port: int, timeout: float = 60.0) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout

    def scan(self, path: Path) -> ScanResult:
        try:
            with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
                sock.sendall(b"zINSTREAM\0")
                with path.open("rb") as handle:
                    while True:
                        chunk = handle.read(64 * 1024)
                        sock.sendall(struct.pack("!I", len(chunk)) + chunk)
                        if not chunk:
                            break
                response = b""
                while b"\0" not in response:
                    piece = sock.recv(4096)
                    if not piece:
                        break
                    response += piece
        except OSError as exc:
            raise ScanUnavailable() from exc
        text = response.decode("utf-8", "replace")
        if text.rstrip("\0").endswith("OK"):
            return ScanResult(infected=False, skipped=False)
        if "FOUND" in text:
            signature = text.split("FOUND", 1)[0].rsplit(":", 1)[-1].strip()
            return ScanResult(infected=True, skipped=False, signature=signature[:120])
        raise ScanUnavailable()


class ScanUnavailable(Exception):
    pass


def build_scanner(host: str, port: int):
    if host:
        return ClamAVScanner(host, port)
    return SkippingScanner()
