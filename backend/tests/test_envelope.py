import pytest

from app.crypto import (
    EnvKeyProvider,
    FileKeyProvider,
    StaticKeyProvider,
    decrypt_secret,
    encrypt_secret,
)


def test_aad_binds_user_and_file_and_rotation(tmp_path, monkeypatch):
    keys = StaticKeyProvider({"v1": b"a" * 32, "v2": b"b" * 32}, "v1")
    envelope = encrypt_secret(keys, user_id="user-1", file_id="file-1", password=b"VaultPhrase-91c9-Unique")
    plain = decrypt_secret(keys, envelope, user_id="user-1", file_id="file-1")
    assert bytes(plain) == b"VaultPhrase-91c9-Unique"
    with pytest.raises(Exception):
        decrypt_secret(keys, envelope, user_id="user-2", file_id="file-1")
    with pytest.raises(Exception):
        decrypt_secret(keys, envelope, user_id="user-1", file_id="file-2")
    keys_v2 = StaticKeyProvider({"v1": b"a" * 32, "v2": b"b" * 32}, "v2")
    old = decrypt_secret(keys_v2, envelope, user_id="user-1", file_id="file-1")
    assert bytes(old) == b"VaultPhrase-91c9-Unique"
    rotated = encrypt_secret(keys_v2, user_id="user-1", file_id="file-1", password=b"next-secret-value")
    assert rotated.key_version == "v2"
    assert bytes(decrypt_secret(keys_v2, rotated, user_id="user-1", file_id="file-1")) == b"next-secret-value"

    import base64

    monkeypatch.setenv("KEK_V1", base64.b64encode(b"c" * 32).decode())
    provider = EnvKeyProvider("v1")
    assert provider.get_key("v1") == b"c" * 32
    path = tmp_path / "kek"
    path.write_text("v1=" + base64.b64encode(b"d" * 32).decode() + "\n", encoding="utf-8")
    file_provider = FileKeyProvider(str(path), "v1")
    assert file_provider.get_key("v1") == b"d" * 32


def test_production_requires_secure_session_cookie():
    from pydantic import ValidationError

    from app.config import Settings

    with pytest.raises(ValidationError):
        Settings(environment="production", session_cookie_secure=False, database_url="sqlite://")
    settings = Settings(environment="production", session_cookie_secure=True, database_url="sqlite://")
    assert settings.session_cookie_secure is True


def test_missing_kek_is_rejected():
    with pytest.raises(RuntimeError):
        EnvKeyProvider("v9").get_key("v9")
