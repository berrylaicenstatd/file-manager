from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api import router
from app.config import Settings, get_settings
from app.errors import AppError
from app.logging_redact import install
from app.runtime import AppContext, build_context
from app.services import bootstrap_admin

install()
logger = logging.getLogger("app")

OPENAPI_DESCRIPTION = """
Intranet file library, phase 1.

Type detection is performed on the server with libmagic. A browser-supplied
Content-Type never overrides a successful detection. The filename extension is
consulted only when detection fails or returns application/octet-stream or
another unknown result.

Categories: document (文件), spreadsheet (表格), image (圖像), archive (壓縮檔),
media (影音), other (其他). 壓縮檔 is ZIP, 7z, and RAR only. tar, gzip, and
other containers are 其他. Phase 1 extracts ZIP, 7z, and RAR only.

Saved archive passwords are envelope-encrypted. API responses, errors, and job
records never contain password plaintext. `hasSavedPassword` is only a boolean.
"""


def create_app(settings: Settings | None = None, **overrides) -> FastAPI:
    settings = settings or get_settings()
    logging.basicConfig(level=getattr(logging, settings.log_level.upper(), logging.INFO))
    ctx: AppContext = build_context(settings, **overrides)
    app = FastAPI(
        title="Intranet file archive",
        version="1.0.0",
        description=OPENAPI_DESCRIPTION,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
    )
    app.state.ctx = ctx
    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=[item.strip() for item in settings.cors_origins.split(",") if item.strip()],
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )

    @app.middleware("http")
    async def reject_password_query(request: Request, call_next):
        keys = {key.lower() for key in request.query_params.keys()}
        if "password" in keys or "passphrase" in keys:
            return JSONResponse(status_code=400, content={"detail": {"code": "password_in_query_forbidden"}})
        return await call_next(request)

    @app.exception_handler(AppError)
    async def on_app_error(_request: Request, exc: AppError):
        return JSONResponse(status_code=exc.status, content={"detail": {"code": exc.code, **exc.extra}})

    @app.exception_handler(RequestValidationError)
    async def on_validation(_request: Request, _exc: RequestValidationError):
        return JSONResponse(status_code=422, content={"detail": {"code": "validation_error"}})

    @app.exception_handler(Exception)
    async def on_unexpected(_request: Request, _exc: Exception):
        logger.exception("unhandled error")
        return JSONResponse(status_code=500, content={"detail": {"code": "internal_error"}})

    app.include_router(router)

    @app.on_event("startup")
    def _startup() -> None:
        bootstrap_admin(ctx)

    return app


app = create_app()
