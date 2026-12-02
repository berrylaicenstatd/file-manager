from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


def to_camel(name: str) -> str:
    head, *tail = name.split("_")
    return head + "".join(part[:1].upper() + part[1:] for part in tail)


class APIModel(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True)


class ErrorDetail(APIModel):
    code: str
    has_saved_password: bool | None = None


class ErrorResponse(APIModel):
    detail: ErrorDetail


class LoginIn(APIModel):
    username: str = Field(min_length=1, max_length=150)
    password: str = Field(min_length=1, max_length=1024)


class UserOut(APIModel):
    id: str
    username: str
    display_name: str
    role: str


class AuthOptions(APIModel):
    local_enabled: bool
    oidc_enabled: bool
    oidc_label: str


class UserCreate(APIModel):
    username: str = Field(min_length=2, max_length=150)
    password: str = Field(min_length=8, max_length=1024)
    display_name: str | None = None
    role: str = "user"


class FileOut(APIModel):
    id: str
    owner_id: str
    original_filename: str
    mime_type: str
    category: str = Field(
        description="document 文件, spreadsheet 表格, image 圖像, archive 壓縮檔 (ZIP, 7z, RAR only), media 影音, other 其他"
    )
    size: int
    sha256: str
    created_at: datetime
    source: str
    source_archive_id: str | None
    archive_format: str | None
    extractable: bool
    encryption: str = Field(description="none, required, or unknown")
    has_saved_password: bool
    access: str


class FileList(APIModel):
    items: list[FileOut]
    total: int


class ExtractIn(APIModel):
    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True, extra="forbid")
    use_saved_password: bool | None = None
    password: str | None = None


class SavedPasswordOut(APIModel):
    file_id: str
    original_filename: str
    updated_at: datetime


class SavedPasswordList(APIModel):
    items: list[SavedPasswordOut]


class JobOut(APIModel):
    id: str
    file_id: str | None
    status: str
    error_code: str | None
    files_total: int | None
    files_done: int
    bytes_done: int
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class ShareIn(APIModel):
    username: str = Field(min_length=1, max_length=150)
    permission: str = "read"


class ShareOut(APIModel):
    id: str
    file_id: str
    grantee_user_id: str
    grantee_username: str
    permission: str
    created_at: datetime


class AuditOut(APIModel):
    id: str
    actor_id: str | None
    actor_username: str | None
    action: str
    target_type: str
    target_id: str | None
    detail: dict
    created_at: datetime


class AuditList(APIModel):
    items: list[AuditOut]
    total: int
