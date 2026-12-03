"""File, share, session, and extract-job behaviour."""

from __future__ import annotations

import hashlib
import logging
import os
import secrets
import shutil
from datetime import timedelta
from pathlib import Path

from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.crypto import Envelope, decrypt_secret, encrypt_secret, wipe
from app.errors import AppError, ExtractError
from app.extract import Limits
from app.logging_redact import clear_secrets, current_secrets, register_secret
from app.classify import classify_path
from app.models import ArchiveSecret, AuditEvent, ExtractJob, FileRecord, Session as SessionRow, Share, User, new_id, utcnow
from app.passwords import hash_password, verify_password
from app.runtime import AppContext
from app.scan import ScanUnavailable

logger = logging.getLogger("app.services")

_FORBIDDEN_DETAIL = {
    "password",
    "passphrase",
    "secret",
    "kek",
    "dek",
    "ciphertext",
    "nonce",
    "wrappeddek",
    "wrapped_dek",
    "authorization",
    "cookie",
}


def write_audit(
    db: Session,
    *,
    actor_id: str | None,
    action: str,
    target_type: str,
    target_id: str | None,
    detail: dict | None = None,
) -> None:
    clean: dict = {}
    for key, value in (detail or {}).items():
        if key.lower().replace("-", "") in _FORBIDDEN_DETAIL or key.lower() in _FORBIDDEN_DETAIL:
            continue
        if isinstance(value, str):
            for secret in current_secrets():
                if secret and secret in value:
                    value = value.replace(secret, "[redacted]")
        clean[key] = value
    db.add(
        AuditEvent(
            actor_id=actor_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            detail=clean,
        )
    )


def _aware(value):
    if value is None:
        return None
    if value.tzinfo is None:
        from datetime import timezone

        return value.replace(tzinfo=timezone.utc)
    return value


def clean_filename(name: str | None) -> str:
    if not name:
        return "unnamed"
    base = name.replace("\\", "/").split("/")[-1]
    cleaned = "".join(ch for ch in base if ch.isprintable() and ch not in "\r\n")
    cleaned = cleaned.strip().strip(".")
    return (cleaned or "unnamed")[:240]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def limits_from(ctx: AppContext) -> Limits:
    settings = ctx.settings
    return Limits(
        max_bytes=settings.max_extract_bytes,
        max_files=settings.max_extract_files,
        max_ratio=settings.max_extract_ratio,
        max_seconds=settings.max_extract_seconds,
        max_memory_mb=settings.max_extract_memory_mb,
    )


def create_session(db: Session, ctx: AppContext, user: User) -> str:
    token = secrets.token_urlsafe(32)
    db.add(
        SessionRow(
            user_id=user.id,
            token_hash=hashlib.sha256(token.encode()).hexdigest(),
            expires_at=utcnow() + timedelta(seconds=ctx.settings.session_ttl_seconds),
        )
    )
    db.commit()
    return token


def user_from_token(db: Session, token: str) -> User | None:
    if not token:
        return None
    digest = hashlib.sha256(token.encode()).hexdigest()
    row = db.query(SessionRow).filter(SessionRow.token_hash == digest).one_or_none()
    if row is None or _aware(row.expires_at) <= utcnow():
        return None
    user = db.get(User, row.user_id)
    if user is None or not user.is_active:
        return None
    return user


def authenticate(db: Session, ctx: AppContext, username: str, password: str) -> User:
    register_secret(password)
    user = db.query(User).filter(User.username == username).one_or_none()
    if user is None or not user.password_hash or not user.is_active or not verify_password(user.password_hash, password):
        write_audit(db, actor_id=None, action="auth.login_failed", target_type="user", target_id=None, detail={"username": username})
        db.commit()
        raise AppError("invalid_credentials", 401)
    write_audit(db, actor_id=user.id, action="auth.login", target_type="user", target_id=user.id, detail={})
    db.commit()
    return user


def logout(db: Session, token: str, user: User | None) -> None:
    if token:
        digest = hashlib.sha256(token.encode()).hexdigest()
        db.query(SessionRow).filter(SessionRow.token_hash == digest).delete()
    if user is not None:
        write_audit(db, actor_id=user.id, action="auth.logout", target_type="user", target_id=user.id, detail={})
    db.commit()


def bootstrap_admin(ctx: AppContext) -> None:
    username = ctx.settings.bootstrap_admin_username
    password = ctx.settings.bootstrap_admin_password
    if not username or not password:
        return
    register_secret(password)
    db = ctx.session_factory()
    try:
        existing = db.query(User).filter(User.username == username).one_or_none()
        if existing is not None:
            return
        if len(password) < 8:
            logger.warning("bootstrap admin skipped: password too short")
            return
        db.add(
            User(
                username=username,
                display_name=username,
                password_hash=hash_password(password),
                role="admin",
            )
        )
        write_audit(db, actor_id=None, action="user.created", target_type="user", target_id=None, detail={"username": username, "role": "admin"})
        db.commit()
        logger.info("bootstrap admin created")
    finally:
        clear_secrets()
        db.close()


def create_local_user(db: Session, actor: User, *, username: str, password: str, display_name: str | None, role: str) -> User:
    register_secret(password)
    if role not in {"user", "admin"}:
        raise AppError("validation_error", 422)
    if len(password) < 8 or len(username) < 2 or len(username) > 150:
        raise AppError("validation_error", 422)
    if db.query(User).filter(User.username == username).one_or_none():
        raise AppError("username_taken", 409)
    user = User(
        username=username,
        display_name=(display_name or username)[:200],
        password_hash=hash_password(password),
        role=role,
    )
    db.add(user)
    db.flush()
    write_audit(
        db,
        actor_id=actor.id,
        action="user.created",
        target_type="user",
        target_id=user.id,
        detail={"username": username, "role": role},
    )
    db.commit()
    return user


def visible_files(db: Session, user: User):
    shared_ids = db.query(Share.file_id).filter(Share.grantee_user_id == user.id)
    return db.query(FileRecord).filter(
        FileRecord.status == "stored",
        or_(FileRecord.owner_id == user.id, FileRecord.id.in_(shared_ids)),
    )


def get_visible(db: Session, user: User, file_id: str) -> FileRecord:
    row = visible_files(db, user).filter(FileRecord.id == file_id).one_or_none()
    if row is None:
        raise AppError("not_found", 404)
    return row


def has_saved_password(db: Session, user_id: str, file_id: str) -> bool:
    return (
        db.query(ArchiveSecret.id)
        .filter(ArchiveSecret.owner_id == user_id, ArchiveSecret.file_id == file_id)
        .first()
        is not None
    )


def ingest_path(
    ctx: AppContext,
    db: Session,
    *,
    owner_id: str,
    src: Path,
    original_filename: str,
    source: str,
    source_archive_id: str | None,
    max_bytes: int,
) -> FileRecord:
    size = src.stat().st_size
    if size > max_bytes:
        raise AppError("upload_too_large", 413)
    detected = classify_path(src, original_filename)
    try:
        scan = ctx.scanner.scan(src)
    except ScanUnavailable as exc:
        raise AppError("scan_unavailable", 503) from exc
    if scan.infected:
        write_audit(
            db,
            actor_id=owner_id,
            action="scan.infected",
            target_type="file",
            target_id=None,
            detail={"source": source},
        )
        raise AppError("infected", 422)
    file_id = new_id()
    key = f"{file_id[:2]}/{file_id[2:4]}/{file_id}"
    encryption = "none"
    if detected.extractable:
        try:
            encryption = ctx.extractor.probe(src)
        except Exception:
            encryption = "unknown"
            logger.info("archive encryption probe inconclusive")
    ctx.storage.put(key, src)
    row = FileRecord(
        id=file_id,
        owner_id=owner_id,
        original_filename=original_filename[:255],
        mime_type=detected.mime[:255],
        category=detected.category,
        size=size,
        sha256=sha256_file(src),
        storage_key=key,
        source=source,
        source_archive_id=source_archive_id,
        status="stored",
        archive_format=detected.archive_format,
        extractable=detected.extractable,
        encryption=encryption,
    )
    try:
        db.add(row)
        db.flush()
    except Exception:
        ctx.storage.delete(key)
        raise
    return row


def store_upload(ctx: AppContext, db: Session, user: User, filename: str | None, stream) -> FileRecord:
    work = Path(ctx.settings.work_path)
    work.mkdir(parents=True, exist_ok=True)
    tmp = work / f"upload-{new_id()}"
    total = 0
    try:
        with tmp.open("wb") as handle:
            while True:
                chunk = stream.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > ctx.settings.max_upload_bytes:
                    raise AppError("upload_too_large", 413)
                handle.write(chunk)
        if total == 0:
            raise AppError("empty_upload", 400)
        row = ingest_path(
            ctx,
            db,
            owner_id=user.id,
            src=tmp,
            original_filename=clean_filename(filename),
            source="upload",
            source_archive_id=None,
            max_bytes=ctx.settings.max_upload_bytes,
        )
        write_audit(
            db,
            actor_id=user.id,
            action="file.upload",
            target_type="file",
            target_id=row.id,
            detail={"category": row.category, "size": row.size},
        )
        db.commit()
        return row
    finally:
        if tmp.exists():
            tmp.unlink()


def delete_owned_file(ctx: AppContext, db: Session, user: User, file_id: str) -> None:
    row = get_visible(db, user, file_id)
    if row.owner_id != user.id:
        raise AppError("forbidden", 403)
    db.query(FileRecord).filter(FileRecord.source_archive_id == row.id).update({FileRecord.source_archive_id: None})
    db.query(Share).filter(Share.file_id == row.id).delete()
    db.query(ArchiveSecret).filter(ArchiveSecret.file_id == row.id).delete()
    db.query(ExtractJob).filter(ExtractJob.file_id == row.id).update({ExtractJob.file_id: None})
    ctx.storage.delete(row.storage_key)
    write_audit(db, actor_id=user.id, action="file.delete", target_type="file", target_id=row.id, detail={})
    db.delete(row)
    db.commit()


def record_download(db: Session, user: User, row: FileRecord) -> None:
    write_audit(db, actor_id=user.id, action="file.download", target_type="file", target_id=row.id, detail={})
    db.commit()


def _envelope_from_mapping(payload: dict) -> Envelope:
    import base64

    return Envelope(
        ciphertext=base64.b64decode(payload["ciphertext"]),
        nonce=base64.b64decode(payload["nonce"]),
        wrapped_dek=base64.b64decode(payload["wrapped_dek"]),
        wrap_nonce=base64.b64decode(payload["wrap_nonce"]),
        key_version=payload["key_version"],
    )


def envelope_payload(envelope: Envelope) -> dict:
    import base64

    return {
        "ciphertext": base64.b64encode(envelope.ciphertext).decode("ascii"),
        "nonce": base64.b64encode(envelope.nonce).decode("ascii"),
        "wrapped_dek": base64.b64encode(envelope.wrapped_dek).decode("ascii"),
        "wrap_nonce": base64.b64encode(envelope.wrap_nonce).decode("ascii"),
        "key_version": envelope.key_version,
    }


def _validate_archive_password(password: str) -> None:
    if password == "" or len(password) > 1024 or any(ch in password for ch in ("\n", "\r", "\x00")):
        raise AppError("password_invalid", 400)


def request_extract(ctx: AppContext, db: Session, user: User, file_id: str, *, use_saved: bool | None, password: str | None) -> ExtractJob:
    row = get_visible(db, user, file_id)
    if not row.extractable:
        raise AppError("unsupported_archive", 400)
    if use_saved and password is not None:
        raise AppError("validation_error", 422)
    if row.encryption == "unknown":
        try:
            row.encryption = ctx.extractor.probe(ctx.storage.path_for(row.storage_key))
        except Exception:
            row.encryption = "unknown"
        db.commit()
    saved = has_saved_password(db, user.id, row.id)
    source = "none"
    ref = None
    manual_password = None
    if row.encryption == "required":
        if use_saved:
            if not saved:
                raise AppError("password_not_saved", 400)
            source = "saved"
        elif password is not None:
            _validate_archive_password(password)
            register_secret(password)
            manual_password = password
            envelope = encrypt_secret(ctx.keys, user_id=user.id, file_id=row.id, password=password.encode("utf-8"))
            ref = secrets.token_urlsafe(32)
            ctx.secrets.put_token(ref, envelope_payload(envelope), ctx.settings.token_ttl_seconds)
            source = "manual"
        else:
            raise AppError("password_required", 400, hasSavedPassword=saved)
    job = ExtractJob(
        file_id=row.id,
        requested_by=user.id,
        status="queued",
        password_source=source,
        password_ref=ref,
    )
    db.add(job)
    write_audit(
        db,
        actor_id=user.id,
        action="file.extract_requested",
        target_type="file",
        target_id=row.id,
        detail={"passwordSource": source},
    )
    db.commit()
    db.refresh(job)
    manual_password = None
    try:
        ctx.queue.enqueue_extract(job.id)
    except Exception:
        logger.exception("enqueue failed")
        job.status = "failed"
        job.error_code = "extract_unavailable"
        job.finished_at = utcnow()
        if ref:
            ctx.secrets.pop_token(ref)
            job.password_ref = None
        db.commit()
        raise AppError("extract_unavailable", 503)
    db.refresh(job)
    return job


def list_saved_passwords(db: Session, user: User) -> list[tuple[ArchiveSecret, FileRecord]]:
    """Metadata only. Callers must not serialize ciphertext or the password."""
    return (
        db.query(ArchiveSecret, FileRecord)
        .join(FileRecord, FileRecord.id == ArchiveSecret.file_id)
        .filter(ArchiveSecret.owner_id == user.id, FileRecord.status == "stored")
        .order_by(ArchiveSecret.updated_at.desc())
        .all()
    )


def delete_saved_password(ctx: AppContext, db: Session, user: User, file_id: str) -> None:
    row = get_visible(db, user, file_id)
    secret = (
        db.query(ArchiveSecret)
        .filter(ArchiveSecret.owner_id == user.id, ArchiveSecret.file_id == row.id)
        .one_or_none()
    )
    if secret is None:
        raise AppError("password_not_saved", 404)
    db.delete(secret)
    write_audit(db, actor_id=user.id, action="password.deleted", target_type="file", target_id=row.id, detail={})
    db.commit()


def _secret_row_envelope(row: ArchiveSecret) -> Envelope:
    return Envelope(row.ciphertext, row.nonce, row.wrapped_dek, row.wrap_nonce, row.key_version)


def _save_manual_password(ctx: AppContext, db: Session, user_id: str, file_id: str, password: bytes) -> None:
    envelope = encrypt_secret(ctx.keys, user_id=user_id, file_id=file_id, password=password)
    existing = (
        db.query(ArchiveSecret)
        .filter(ArchiveSecret.owner_id == user_id, ArchiveSecret.file_id == file_id)
        .one_or_none()
    )
    if existing is None:
        db.add(
            ArchiveSecret(
                owner_id=user_id,
                file_id=file_id,
                ciphertext=envelope.ciphertext,
                nonce=envelope.nonce,
                wrapped_dek=envelope.wrapped_dek,
                wrap_nonce=envelope.wrap_nonce,
                key_version=envelope.key_version,
            )
        )
        action = "password.saved"
    else:
        existing.ciphertext = envelope.ciphertext
        existing.nonce = envelope.nonce
        existing.wrapped_dek = envelope.wrapped_dek
        existing.wrap_nonce = envelope.wrap_nonce
        existing.key_version = envelope.key_version
        existing.updated_at = utcnow()
        action = "password.updated"
    write_audit(db, actor_id=user_id, action=action, target_type="file", target_id=file_id, detail={})


def _rollback_created(ctx: AppContext, db: Session, file_ids: list[str]) -> None:
    for file_id in file_ids:
        row = db.get(FileRecord, file_id)
        if row is None:
            continue
        ctx.storage.delete(row.storage_key)
        db.delete(row)
    db.commit()


def _fail_job(db: Session, job: ExtractJob, code: str) -> None:
    job.status = "failed"
    job.error_code = code
    job.finished_at = utcnow()
    job.password_ref = None
    write_audit(
        db,
        actor_id=job.requested_by,
        action="file.extract_failed",
        target_type="file",
        target_id=job.file_id,
        detail={"errorCode": code},
    )
    db.commit()


def _iter_extracted(dest: Path) -> list[tuple[Path, str]]:
    root = dest.resolve()
    found: list[tuple[Path, str]] = []
    for dirpath, _dirnames, filenames in os.walk(dest, followlinks=False):
        for name in filenames:
            path = Path(dirpath) / name
            if path.is_symlink() or not path.is_file():
                raise ExtractError("extract_unsafe_path")
            relative = path.resolve().relative_to(root).as_posix()
            found.append((path, relative))
    return found


def execute_job(ctx: AppContext, job_id: str) -> None:
    db = ctx.session_factory()
    password: bytearray | None = None
    work: Path | None = None
    created: list[str] = []
    try:
        job = db.get(ExtractJob, job_id)
        if job is None or job.status in {"succeeded", "failed"}:
            return
        file_row = db.get(FileRecord, job.file_id) if job.file_id else None
        if file_row is None or file_row.status != "stored":
            _fail_job(db, job, "not_found")
            return
        job.status = "running"
        job.started_at = utcnow()
        db.commit()
        if job.password_source == "manual":
            payload = ctx.secrets.pop_token(job.password_ref or "")
            if payload is None:
                _fail_job(db, job, "token_expired")
                return
            password = decrypt_secret(ctx.keys, _envelope_from_mapping(payload), user_id=job.requested_by, file_id=file_row.id)
            register_secret(password)
        elif job.password_source == "saved":
            secret_row = (
                db.query(ArchiveSecret)
                .filter(ArchiveSecret.owner_id == job.requested_by, ArchiveSecret.file_id == file_row.id)
                .one_or_none()
            )
            if secret_row is None:
                _fail_job(db, job, "password_not_saved")
                return
            password = decrypt_secret(ctx.keys, _secret_row_envelope(secret_row), user_id=job.requested_by, file_id=file_row.id)
            register_secret(password)
        work = Path(ctx.settings.work_path) / job.id
        out = work / "out"
        staged = work / "source.bin"
        try:
            # Copy one object into the scratch area. The extract sandbox only mounts that area.
            staged.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ctx.storage.path_for(file_row.storage_key), staged)
            ctx.extractor.extract(
                staged,
                out,
                bytes(password) if password is not None else None,
                limits_from(ctx),
                file_row.archive_format,
            )
            extracted = _iter_extracted(out)
        except ExtractError as exc:
            if exc.code == "password_required":
                file_row.encryption = "required"
            _fail_job(db, job, exc.code)
            return
        except AppError as exc:
            _fail_job(db, job, exc.code)
            return
        job.files_total = len(extracted)
        for path, relative in extracted:
            try:
                child = ingest_path(
                    ctx,
                    db,
                    owner_id=job.requested_by,
                    src=path,
                    original_filename=relative[:255],
                    source="extracted",
                    source_archive_id=file_row.id,
                    max_bytes=ctx.settings.max_extract_bytes,
                )
            except AppError as exc:
                _rollback_created(ctx, db, created)
                _fail_job(db, job, exc.code)
                return
            created.append(child.id)
            job.files_done += 1
            job.bytes_done += child.size
            db.commit()
        if job.password_source == "manual" and password is not None:
            _save_manual_password(ctx, db, job.requested_by, file_row.id, bytes(password))
        elif job.password_source == "saved":
            write_audit(db, actor_id=job.requested_by, action="password.used", target_type="file", target_id=file_row.id, detail={})
        if file_row.encryption == "unknown":
            file_row.encryption = "none"
        job.status = "succeeded"
        job.error_code = None
        job.password_ref = None
        job.finished_at = utcnow()
        write_audit(
            db,
            actor_id=job.requested_by,
            action="file.extract_succeeded",
            target_type="file",
            target_id=file_row.id,
            detail={"files": job.files_done, "bytes": job.bytes_done},
        )
        db.commit()
    except Exception:
        logger.exception("extract job failed")
        try:
            db.rollback()
            job = db.get(ExtractJob, job_id)
            if job is not None and job.status != "succeeded":
                _rollback_created(ctx, db, created)
                _fail_job(db, job, "extract_failed")
        except Exception:
            logger.exception("extract cleanup failed")
    finally:
        wipe(password)
        clear_secrets()
        if work is not None:
            shutil.rmtree(work, ignore_errors=True)
        db.close()


def recover_stale_jobs(ctx: AppContext) -> None:
    db = ctx.session_factory()
    try:
        cutoff = utcnow() - timedelta(seconds=ctx.settings.max_extract_seconds * 2)
        rows = db.query(ExtractJob).filter(ExtractJob.status == "running").all()
        for job in rows:
            started = _aware(job.started_at)
            if started is not None and started < cutoff:
                _fail_job(db, job, "extract_failed")
    finally:
        db.close()


def add_share(db: Session, user: User, file_id: str, username: str) -> Share:
    row = get_visible(db, user, file_id)
    if row.owner_id != user.id:
        raise AppError("forbidden", 403)
    grantee = db.query(User).filter(User.username == username, User.is_active.is_(True)).one_or_none()
    if grantee is None:
        raise AppError("not_found", 404)
    if grantee.id == user.id:
        raise AppError("validation_error", 422)
    existing = db.query(Share).filter(Share.file_id == row.id, Share.grantee_user_id == grantee.id).one_or_none()
    if existing is not None:
        raise AppError("already_shared", 409)
    share = Share(file_id=row.id, grantee_user_id=grantee.id, permission="read", created_by=user.id)
    db.add(share)
    write_audit(
        db,
        actor_id=user.id,
        action="share.created",
        target_type="file",
        target_id=row.id,
        detail={"grantee": grantee.username, "permission": "read"},
    )
    db.commit()
    db.refresh(share)
    return share


def remove_share(db: Session, user: User, file_id: str, grantee_id: str) -> None:
    row = get_visible(db, user, file_id)
    if row.owner_id != user.id:
        raise AppError("forbidden", 403)
    share = db.query(Share).filter(Share.file_id == row.id, Share.grantee_user_id == grantee_id).one_or_none()
    if share is None:
        raise AppError("not_found", 404)
    db.delete(share)
    write_audit(db, actor_id=user.id, action="share.deleted", target_type="file", target_id=row.id, detail={"granteeId": grantee_id})
    db.commit()


def upsert_oidc_user(db: Session, *, issuer: str, subject: str, username: str, display_name: str, email: str | None) -> User:
    user = db.query(User).filter(User.oidc_issuer == issuer, User.oidc_subject == subject).one_or_none()
    if user is not None:
        user.display_name = display_name[:200]
        if email:
            user.email = email
        user.updated_at = utcnow()
        db.commit()
        return user
    base = "".join(ch for ch in username if ch.isalnum() or ch in "._-")[:140] or "user"
    candidate = base
    suffix = 1
    while db.query(User).filter(User.username == candidate).one_or_none() is not None:
        suffix += 1
        candidate = f"{base}-{suffix}"
    user = User(
        username=candidate,
        display_name=display_name[:200] or candidate,
        email=email,
        role="user",
        oidc_issuer=issuer,
        oidc_subject=subject,
        password_hash=None,
    )
    db.add(user)
    db.flush()
    write_audit(db, actor_id=user.id, action="auth.login", target_type="user", target_id=user.id, detail={"method": "oidc"})
    db.commit()
    return user
