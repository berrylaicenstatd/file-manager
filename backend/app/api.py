from __future__ import annotations

from urllib.parse import quote

from fastapi import APIRouter, Depends, File, Query, Request, Response, UploadFile
from fastapi.responses import RedirectResponse, StreamingResponse
from sqlalchemy.orm import Session

from app.classify import CATEGORY_LABELS, normalize_category
from app.errors import AppError
from app.logging_redact import clear_secrets, register_secret
from app.models import AuditEvent, FileRecord, Share, User
from app.oidc import authorization_redirect, exchange_code, make_state, pkce_pair, valid_state
from app.runtime import AppContext
from app.schemas import (
    AuditList,
    AuditOut,
    AuthOptions,
    ExtractIn,
    FileList,
    FileOut,
    JobOut,
    LoginIn,
    SavedPasswordList,
    SavedPasswordOut,
    ShareIn,
    ShareOut,
    UserCreate,
    UserOut,
)
from app.services import (
    add_share,
    authenticate,
    create_local_user,
    create_session,
    delete_owned_file,
    delete_saved_password,
    list_saved_passwords,
    get_visible,
    has_saved_password,
    logout,
    record_download,
    remove_share,
    request_extract,
    store_upload,
    upsert_oidc_user,
    user_from_token,
    visible_files,
)

router = APIRouter()


def get_ctx(request: Request) -> AppContext:
    return request.app.state.ctx


def get_db(ctx: AppContext = Depends(get_ctx)):
    db = ctx.session_factory()
    try:
        yield db
    finally:
        db.close()


def _token_from_request(request: Request, ctx: AppContext) -> str:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return request.cookies.get(ctx.settings.session_cookie_name, "")


def current_user(request: Request, db: Session = Depends(get_db), ctx: AppContext = Depends(get_ctx)) -> User:
    user = user_from_token(db, _token_from_request(request, ctx))
    if user is None:
        raise AppError("unauthenticated", 401)
    return user


def admin_user(user: User = Depends(current_user)) -> User:
    if user.role != "admin":
        raise AppError("forbidden", 403)
    return user


def _set_session_cookie(response: Response, ctx: AppContext, token: str) -> None:
    response.set_cookie(
        ctx.settings.session_cookie_name,
        token,
        httponly=True,
        secure=ctx.settings.session_cookie_secure,
        samesite="lax",
        max_age=ctx.settings.session_ttl_seconds,
        path="/",
    )


def _user_out(user: User) -> UserOut:
    return UserOut(id=user.id, username=user.username, display_name=user.display_name, role=user.role)


def _file_out(db: Session, user: User, row) -> FileOut:
    return FileOut(
        id=row.id,
        owner_id=row.owner_id,
        original_filename=row.original_filename,
        mime_type=row.mime_type,
        category=row.category,
        size=row.size,
        sha256=row.sha256,
        created_at=row.created_at,
        source=row.source,
        source_archive_id=row.source_archive_id,
        archive_format=row.archive_format,
        extractable=row.extractable,
        encryption=row.encryption,
        has_saved_password=has_saved_password(db, user.id, row.id),
        access="owner" if row.owner_id == user.id else "shared",
    )


def _job_out(job) -> JobOut:
    return JobOut(
        id=job.id,
        file_id=job.file_id,
        status=job.status,
        error_code=job.error_code,
        files_total=job.files_total,
        files_done=job.files_done,
        bytes_done=job.bytes_done,
        created_at=job.created_at,
        started_at=job.started_at,
        finished_at=job.finished_at,
    )


@router.get("/health", tags=["meta"])
def health() -> dict:
    return {"status": "ok"}


@router.get("/auth/options", response_model=AuthOptions, tags=["auth"])
def auth_options(ctx: AppContext = Depends(get_ctx)) -> AuthOptions:
    return AuthOptions(local_enabled=True, oidc_enabled=ctx.settings.oidc_enabled, oidc_label=ctx.settings.oidc_label)


@router.post("/auth/login", response_model=UserOut, tags=["auth"], responses={401: {"model": dict}})
def login(body: LoginIn, response: Response, db: Session = Depends(get_db), ctx: AppContext = Depends(get_ctx)) -> UserOut:
    try:
        register_secret(body.password)
        user = authenticate(db, ctx, body.username, body.password)
        token = create_session(db, ctx, user)
        _set_session_cookie(response, ctx, token)
        return _user_out(user)
    finally:
        body.password = ""
        clear_secrets()


@router.post("/auth/logout", tags=["auth"])
def logout_route(request: Request, response: Response, db: Session = Depends(get_db), ctx: AppContext = Depends(get_ctx)) -> dict:
    token = _token_from_request(request, ctx)
    user = user_from_token(db, token)
    logout(db, token, user)
    response.delete_cookie(ctx.settings.session_cookie_name, path="/")
    return {"ok": True}


@router.get("/auth/me", response_model=UserOut, tags=["auth"])
def me(user: User = Depends(current_user)) -> UserOut:
    return _user_out(user)


@router.get("/auth/oidc/start", tags=["auth"])
def oidc_start(ctx: AppContext = Depends(get_ctx)):
    if not ctx.settings.oidc_enabled:
        raise AppError("oidc_disabled", 404)
    if not ctx.settings.session_secret:
        raise AppError("oidc_disabled", 503)
    state = make_state(ctx.settings.session_secret)
    verifier, challenge = pkce_pair()
    try:
        location = authorization_redirect(ctx.settings, state, challenge)
    except Exception as exc:
        raise AppError("oidc_unavailable", 502) from exc
    response = RedirectResponse(location, status_code=302)
    cookie_kwargs = {
        "httponly": True,
        "secure": ctx.settings.session_cookie_secure,
        "samesite": "lax",
        "max_age": 600,
        "path": "/",
    }
    response.set_cookie("oidc_state", state, **cookie_kwargs)
    response.set_cookie("oidc_verifier", verifier, **cookie_kwargs)
    return response


@router.get("/auth/oidc/callback", tags=["auth"])
def oidc_callback(
    request: Request,
    code: str = "",
    state: str = "",
    db: Session = Depends(get_db),
    ctx: AppContext = Depends(get_ctx),
):
    if not ctx.settings.oidc_enabled or not ctx.settings.session_secret:
        raise AppError("oidc_disabled", 404)
    cookie_state = request.cookies.get("oidc_state", "")
    verifier = request.cookies.get("oidc_verifier", "")
    if not code or not state or state != cookie_state or not valid_state(ctx.settings.session_secret, state):
        raise AppError("oidc_state_invalid", 400)
    try:
        info = exchange_code(ctx.settings, code, verifier)
    except Exception as exc:
        raise AppError("oidc_unavailable", 502) from exc
    subject = str(info.get("sub") or "")
    if not subject:
        raise AppError("oidc_unavailable", 502)
    username = str(info.get("preferred_username") or info.get("email") or subject)
    display = str(info.get("name") or username)
    email = info.get("email")
    user = upsert_oidc_user(
        db,
        issuer=ctx.settings.oidc_issuer,
        subject=subject,
        username=username,
        display_name=display,
        email=str(email) if email else None,
    )
    token = create_session(db, ctx, user)
    response = RedirectResponse("/", status_code=302)
    _set_session_cookie(response, ctx, token)
    response.delete_cookie("oidc_state", path="/")
    response.delete_cookie("oidc_verifier", path="/")
    return response


@router.get("/users", response_model=list[UserOut], tags=["users"])
def search_users(q: str = "", db: Session = Depends(get_db), user: User = Depends(current_user)) -> list[UserOut]:
    query = db.query(User).filter(User.is_active.is_(True), User.id != user.id)
    if q.strip():
        query = query.filter(User.username.ilike(f"%{q.strip()}%"))
    return [_user_out(row) for row in query.order_by(User.username).limit(20).all()]


@router.post("/files", response_model=FileOut, tags=["files"])
def upload_file(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    ctx: AppContext = Depends(get_ctx),
    user: User = Depends(current_user),
) -> FileOut:
    # Browser Content-Type is ignored. classify_path reads libmagic from the saved bytes.
    row = store_upload(ctx, db, user, file.filename, file.file)
    return _file_out(db, user, row)


@router.get("/files", response_model=FileList, tags=["files"])
def list_files(
    type: str | None = Query(default=None, description="Category code or 文件、表格、圖像、壓縮檔、影音、其他"),
    source_archive_id: str | None = Query(default=None, alias="sourceArchiveId"),
    shared_with_me: bool = Query(default=False, alias="sharedWithMe"),
    limit: int = 50,
    offset: int = 0,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> FileList:
    if limit < 1 or limit > 200 or offset < 0:
        raise AppError("validation_error", 422)
    if shared_with_me:
        shared_ids = db.query(Share.file_id).filter(Share.grantee_user_id == user.id)
        query = db.query(FileRecord).filter(
            FileRecord.status == "stored",
            FileRecord.owner_id != user.id,
            FileRecord.id.in_(shared_ids),
        )
    else:
        query = visible_files(db, user)
    if type:
        category = normalize_category(type)
        if category is None:
            raise AppError("invalid_category", 400)
        query = query.filter_by(category=category)
    if source_archive_id:
        query = query.filter_by(source_archive_id=source_archive_id)
    total = query.count()
    rows = query.order_by(FileRecord.created_at.desc()).offset(offset).limit(limit).all()
    return FileList(items=[_file_out(db, user, row) for row in rows], total=total)


@router.get("/files/{file_id}", response_model=FileOut, tags=["files"])
def get_file(file_id: str, db: Session = Depends(get_db), user: User = Depends(current_user)) -> FileOut:
    return _file_out(db, user, get_visible(db, user, file_id))


@router.get("/files/{file_id}/download", tags=["files"])
def download_file(file_id: str, db: Session = Depends(get_db), ctx: AppContext = Depends(get_ctx), user: User = Depends(current_user)):
    row = get_visible(db, user, file_id)
    path = ctx.storage.path_for(row.storage_key)
    if not path.is_file():
        raise AppError("not_found", 404)
    record_download(db, user, row)
    filename = quote(row.original_filename)

    def chunks():
        with path.open("rb") as handle:
            while True:
                block = handle.read(1024 * 1024)
                if not block:
                    break
                yield block

    return StreamingResponse(
        chunks(),
        media_type=row.mime_type or "application/octet-stream",
        headers={"Content-Disposition": f"attachment; filename*=UTF-8''{filename}", "Content-Length": str(row.size)},
    )


@router.delete("/files/{file_id}", tags=["files"])
def delete_file(file_id: str, db: Session = Depends(get_db), ctx: AppContext = Depends(get_ctx), user: User = Depends(current_user)) -> dict:
    delete_owned_file(ctx, db, user, file_id)
    return {"ok": True}


@router.post("/files/{file_id}/extract", response_model=JobOut, tags=["files"])
def extract_file(
    file_id: str,
    body: ExtractIn,
    db: Session = Depends(get_db),
    ctx: AppContext = Depends(get_ctx),
    user: User = Depends(current_user),
) -> JobOut:
    try:
        if body.password is not None:
            register_secret(body.password)
        job = request_extract(
            ctx,
            db,
            user,
            file_id,
            use_saved=body.use_saved_password,
            password=body.password,
        )
        return _job_out(job)
    finally:
        body.password = None
        clear_secrets()


@router.delete("/files/{file_id}/password", tags=["files"])
def delete_password(file_id: str, db: Session = Depends(get_db), ctx: AppContext = Depends(get_ctx), user: User = Depends(current_user)) -> dict:
    delete_saved_password(ctx, db, user, file_id)
    return {"ok": True}


@router.get("/me/passwords", response_model=SavedPasswordList, tags=["files"])
def saved_passwords(db: Session = Depends(get_db), user: User = Depends(current_user)) -> SavedPasswordList:
    """Files for which the current user has a saved archive password. No secret material."""
    items = [
        SavedPasswordOut(file_id=file_row.id, original_filename=file_row.original_filename, updated_at=secret.updated_at)
        for secret, file_row in list_saved_passwords(db, user)
    ]
    return SavedPasswordList(items=items)


@router.get("/files/{file_id}/shares", response_model=list[ShareOut], tags=["shares"])
def list_shares(file_id: str, db: Session = Depends(get_db), user: User = Depends(current_user)) -> list[ShareOut]:
    row = get_visible(db, user, file_id)
    if row.owner_id != user.id:
        raise AppError("forbidden", 403)
    shares = db.query(Share).filter(Share.file_id == row.id).all()
    result = []
    for share in shares:
        grantee = db.get(User, share.grantee_user_id)
        result.append(
            ShareOut(
                id=share.id,
                file_id=share.file_id,
                grantee_user_id=share.grantee_user_id,
                grantee_username=grantee.username if grantee else "",
                permission=share.permission,
                created_at=share.created_at,
            )
        )
    return result


@router.post("/files/{file_id}/shares", response_model=ShareOut, tags=["shares"])
def create_share(file_id: str, body: ShareIn, db: Session = Depends(get_db), user: User = Depends(current_user)) -> ShareOut:
    if body.permission != "read":
        raise AppError("validation_error", 422)
    share = add_share(db, user, file_id, body.username)
    grantee = db.get(User, share.grantee_user_id)
    return ShareOut(
        id=share.id,
        file_id=share.file_id,
        grantee_user_id=share.grantee_user_id,
        grantee_username=grantee.username if grantee else body.username,
        permission=share.permission,
        created_at=share.created_at,
    )


@router.delete("/files/{file_id}/shares/{grantee_id}", tags=["shares"])
def delete_share(file_id: str, grantee_id: str, db: Session = Depends(get_db), user: User = Depends(current_user)) -> dict:
    remove_share(db, user, file_id, grantee_id)
    return {"ok": True}


@router.get("/jobs/{job_id}", response_model=JobOut, tags=["jobs"])
def get_job(job_id: str, db: Session = Depends(get_db), user: User = Depends(current_user)) -> JobOut:
    from app.models import ExtractJob

    job = db.get(ExtractJob, job_id)
    if job is None or job.requested_by != user.id:
        raise AppError("not_found", 404)
    return _job_out(job)


@router.get("/admin/audit", response_model=AuditList, tags=["admin"])
def list_audit(
    limit: int = 50,
    offset: int = 0,
    db: Session = Depends(get_db),
    _admin: User = Depends(admin_user),
) -> AuditList:
    if limit < 1 or limit > 200 or offset < 0:
        raise AppError("validation_error", 422)
    total = db.query(AuditEvent).count()
    rows = (
        db.query(AuditEvent, User.username)
        .outerjoin(User, User.id == AuditEvent.actor_id)
        .order_by(AuditEvent.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    items = [
        AuditOut(
            id=event.id,
            actor_id=event.actor_id,
            actor_username=username,
            action=event.action,
            target_type=event.target_type,
            target_id=event.target_id,
            detail=event.detail or {},
            created_at=event.created_at,
        )
        for event, username in rows
    ]
    return AuditList(items=items, total=total)


@router.get("/admin/users", response_model=list[UserOut], tags=["admin"])
def list_users(db: Session = Depends(get_db), _admin: User = Depends(admin_user)) -> list[UserOut]:
    return [_user_out(row) for row in db.query(User).order_by(User.username).limit(200).all()]


@router.post("/admin/users", response_model=UserOut, tags=["admin"])
def create_user(body: UserCreate, db: Session = Depends(get_db), admin: User = Depends(admin_user)) -> UserOut:
    try:
        register_secret(body.password)
        user = create_local_user(
            db,
            admin,
            username=body.username,
            password=body.password,
            display_name=body.display_name,
            role=body.role,
        )
        return _user_out(user)
    finally:
        body.password = ""
        clear_secrets()


# Category contract: document 文件, spreadsheet 表格, image 圖像, archive 壓縮檔, media 影音, other 其他.
assert set(CATEGORY_LABELS) == {"document", "spreadsheet", "image", "archive", "media", "other"}
