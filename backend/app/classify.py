"""Authoritative server-side type detection.

libmagic / magic bytes win. A browser Content-Type is never an input.
A file extension is used only when detection fails or returns
application/octet-stream (or another unknown result). When the extension
and the detected content disagree, the detection result is used.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

# Categories: 文件, 表格, 圖像, 壓縮檔, 影音, 其他.
# 表格 is required. 影音 is additional.
# 壓縮檔 / archive is ZIP, 7z, and RAR only. tar, gzip, and other containers are 其他.

CATEGORIES = ("document", "spreadsheet", "image", "archive", "media", "other")

CATEGORY_LABELS = {
    "document": "文件",
    "spreadsheet": "表格",
    "image": "圖像",
    "archive": "壓縮檔",
    "media": "影音",
    "other": "其他",
}

CHINESE_TO_CODE = {label: code for code, label in CATEGORY_LABELS.items()}

UNKNOWN_MIMES = {
    "",
    "application/octet-stream",
    "application/x-empty",
    "inode/x-empty",
    "application/x-unknown",
    "unknown",
    "binary",
}

EXTENSION_MIME = {
    ".pdf": "application/pdf",
    ".doc": "application/msword",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".rtf": "application/rtf",
    ".odt": "application/vnd.oasis.opendocument.text",
    ".ppt": "application/vnd.ms-powerpoint",
    ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ".txt": "text/plain",
    ".md": "text/markdown",
    ".html": "text/html",
    ".htm": "text/html",
    ".xls": "application/vnd.ms-excel",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".xlsm": "application/vnd.ms-excel.sheet.macroenabled.12",
    ".ods": "application/vnd.oasis.opendocument.spreadsheet",
    ".csv": "text/csv",
    ".tsv": "text/tab-separated-values",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".bmp": "image/bmp",
    ".tif": "image/tiff",
    ".tiff": "image/tiff",
    ".svg": "image/svg+xml",
    ".zip": "application/zip",
    ".7z": "application/x-7z-compressed",
    ".rar": "application/vnd.rar",
    ".gz": "application/gzip",
    ".tgz": "application/gzip",
    ".tar": "application/x-tar",
    ".bz2": "application/x-bzip2",
    ".xz": "application/x-xz",
    ".mp4": "video/mp4",
    ".mkv": "video/x-matroska",
    ".mov": "video/quicktime",
    ".webm": "video/webm",
    ".mp3": "audio/mpeg",
    ".wav": "audio/wav",
    ".aac": "audio/aac",
    ".flac": "audio/flac",
}

SPREADSHEET_MIMES = {
    "application/vnd.ms-excel",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.ms-excel.sheet.macroenabled.12",
    "application/vnd.oasis.opendocument.spreadsheet",
    "text/csv",
    "text/tab-separated-values",
    "application/csv",
}

DOCUMENT_MIMES = {
    "application/pdf",
    "application/msword",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/rtf",
    "text/rtf",
    "application/vnd.oasis.opendocument.text",
    "application/vnd.ms-powerpoint",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "application/vnd.oasis.opendocument.presentation",
    "text/plain",
    "text/html",
    "text/markdown",
    "text/xml",
    "application/xml",
    "application/json",
}

EXTRACTABLE_MIME = {
    "application/zip": "zip",
    "application/x-zip-compressed": "zip",
    "application/x-7z-compressed": "7z",
    "application/x-rar": "rar",
    "application/vnd.rar": "rar",
    "application/x-rar-compressed": "rar",
}

# Detected or extension-fallback types that must not be labelled 壓縮檔.
OTHER_CONTAINER_MIMES = {
    "application/gzip",
    "application/x-gzip",
    "application/x-tar",
    "application/x-gtar",
    "application/x-bzip2",
    "application/x-xz",
    "application/zstd",
    "application/x-compress",
    "application/x-cpio",
    "application/x-iso9660-image",
}


@dataclass(frozen=True)
class DetectedType:
    mime: str
    category: str
    archive_format: str | None
    extractable: bool
    detection_source: str


def magic_mime(path: Path) -> str | None:
    try:
        import magic
    except Exception:
        return None
    try:
        value = magic.from_file(str(path), mime=True)
    except Exception:
        return None
    if not value:
        return None
    return str(value).split(";", 1)[0].strip().lower()


def category_for_mime(mime: str) -> tuple[str, str | None, bool]:
    if mime in EXTRACTABLE_MIME:
        return "archive", EXTRACTABLE_MIME[mime], True
    if mime in OTHER_CONTAINER_MIMES:
        return "other", None, False
    if mime in SPREADSHEET_MIMES:
        return "spreadsheet", None, False
    if mime in DOCUMENT_MIMES or mime.startswith("text/"):
        return "document", None, False
    if mime.startswith("image/"):
        return "image", None, False
    if mime.startswith("video/") or mime.startswith("audio/"):
        return "media", None, False
    return "other", None, False


def mime_from_extension(filename: str) -> str | None:
    suffix = Path(filename).suffix.lower()
    return EXTENSION_MIME.get(suffix)


def classify_path(path: Path, original_filename: str) -> DetectedType:
    detected: str | None
    try:
        detected = magic_mime(path)
    except Exception:
        detected = None
    if detected is None or detected in UNKNOWN_MIMES:
        fallback = mime_from_extension(original_filename)
        if fallback:
            mime = fallback
            source = "extension"
        else:
            mime = "application/octet-stream"
            source = "unknown"
    else:
        # Successful detection is authoritative, even when the extension disagrees.
        mime = detected
        source = "libmagic"
    category, archive_format, extractable = category_for_mime(mime)
    return DetectedType(mime, category, archive_format, extractable, source)


def normalize_category(value: str) -> str | None:
    cleaned = value.strip()
    if cleaned in CATEGORIES:
        return cleaned
    return CHINESE_TO_CODE.get(cleaned)
