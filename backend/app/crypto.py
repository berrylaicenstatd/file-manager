"""Envelope encryption. KEK stays outside the database and the repository."""

from __future__ import annotations

import base64
import binascii
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def wipe(buffer: bytearray | None) -> None:
    if not buffer:
        return
    for index in range(len(buffer)):
        buffer[index] = 0


def make_aad(user_id: str, file_id: str) -> bytes:
    return b"archive-secret|" + user_id.encode("utf-8") + b"|" + file_id.encode("utf-8")


class KeyProvider(Protocol):
    """Department key-facility adapter. Phase 1 reads a KEK from the environment or a file.

    Ciphertext stores key_version so a later provider can still decrypt older rows
    after rotation. Implementations must not persist the KEK in the database.
    """

    def current_version(self) -> str: ...

    def get_key(self, version: str) -> bytes: ...


def _decode_key(raw: str) -> bytes:
    text = raw.strip()
    for decoder in (_decode_b64, _decode_hex):
        try:
            key = decoder(text)
        except (ValueError, binascii.Error):
            continue
        if len(key) == 32:
            return key
    raise ValueError("KEK must decode to 32 bytes")


def _decode_b64(text: str) -> bytes:
    padded = text + "=" * (-len(text) % 4)
    return base64.b64decode(padded, validate=True)


def _decode_hex(text: str) -> bytes:
    return bytes.fromhex(text)


class EnvKeyProvider:
    def __init__(self, current_version: str) -> None:
        if not current_version:
            raise RuntimeError("KEK is not configured")
        self._current = current_version
        self._cache: dict[str, bytes] = {}

    def current_version(self) -> str:
        return self._current

    def get_key(self, version: str) -> bytes:
        if version not in self._cache:
            env_name = "KEK_" + version.upper().replace("-", "_")
            raw = os.environ.get(env_name, "")
            if not raw:
                raise RuntimeError("KEK version is not available")
            self._cache[version] = _decode_key(raw)
        return self._cache[version]


class FileKeyProvider:
    """KEK file lines: `version=base64`. The file must live outside the repository."""

    def __init__(self, path: str, current_version: str) -> None:
        if not current_version:
            raise RuntimeError("KEK is not configured")
        self._current = current_version
        self._keys: dict[str, bytes] = {}
        file_path = Path(path)
        if not file_path.is_file():
            raise RuntimeError("KEK file is not available")
        for line in file_path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            version, material = stripped.split("=", 1)
            self._keys[version.strip()] = _decode_key(material)
        if current_version not in self._keys:
            raise RuntimeError("KEK current version is missing from the key file")

    def current_version(self) -> str:
        return self._current

    def get_key(self, version: str) -> bytes:
        try:
            return self._keys[version]
        except KeyError as exc:
            raise RuntimeError("KEK version is not available") from exc


class StaticKeyProvider:
    def __init__(self, keys: dict[str, bytes], current: str) -> None:
        self._keys = keys
        self._current = current

    def current_version(self) -> str:
        return self._current

    def get_key(self, version: str) -> bytes:
        return self._keys[version]


def load_key_provider(kek_current_version: str, kek_file: str) -> KeyProvider:
    if kek_file:
        return FileKeyProvider(kek_file, kek_current_version)
    return EnvKeyProvider(kek_current_version)


@dataclass(frozen=True)
class Envelope:
    ciphertext: bytes
    nonce: bytes
    wrapped_dek: bytes
    wrap_nonce: bytes
    key_version: str


def encrypt_secret(keys: KeyProvider, *, user_id: str, file_id: str, password: bytes) -> Envelope:
    dek = bytearray(os.urandom(32))
    try:
        nonce = os.urandom(12)
        ciphertext = AESGCM(bytes(dek)).encrypt(nonce, password, make_aad(user_id, file_id))
        version = keys.current_version()
        wrap_nonce = os.urandom(12)
        wrapped = AESGCM(keys.get_key(version)).encrypt(wrap_nonce, bytes(dek), f"dek:{version}".encode("utf-8"))
        return Envelope(ciphertext, nonce, wrapped, wrap_nonce, version)
    finally:
        wipe(dek)


def decrypt_secret(keys: KeyProvider, envelope: Envelope, *, user_id: str, file_id: str) -> bytearray:
    dek = bytearray(
        AESGCM(keys.get_key(envelope.key_version)).decrypt(
            envelope.wrap_nonce,
            envelope.wrapped_dek,
            f"dek:{envelope.key_version}".encode("utf-8"),
        )
    )
    try:
        plain = AESGCM(bytes(dek)).decrypt(envelope.nonce, envelope.ciphertext, make_aad(user_id, file_id))
        return bytearray(plain)
    finally:
        wipe(dek)
