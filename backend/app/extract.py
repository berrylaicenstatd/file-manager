"""Archive extraction. Decompression only; RAR compression is not implemented.

The official UnRAR utility and 7-Zip are fallback decompressors. UnRAR source
code is not vendored and is not used to re-create the RAR compression
algorithm or to develop a RAR (WinRAR) compatible archiver. See
docs/licenses/UNRAR_LICENSE.txt and docs/licenses/7ZIP_LICENSE.txt.

Passwords are passed on stdin or in memory. They are never placed in argv,
the environment, or a temporary password file.
"""

from __future__ import annotations

import ctypes
import os
import shutil
import signal
import stat
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from app.errors import ExtractError

ARCHIVE_EOF = 1
ARCHIVE_OK = 0
ARCHIVE_WARN = -20
AE_IFMT = 0o170000
AE_IFREG = 0o100000
AE_IFDIR = 0o040000
AE_IFLNK = 0o120000


@dataclass(frozen=True)
class Limits:
    max_bytes: int
    max_files: int
    max_ratio: int
    max_seconds: int
    max_memory_mb: int

    def as_dict(self) -> dict[str, int]:
        return {
            "max_bytes": self.max_bytes,
            "max_files": self.max_files,
            "max_ratio": self.max_ratio,
            "max_seconds": self.max_seconds,
            "max_memory_mb": self.max_memory_mb,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Limits":
        return cls(
            max_bytes=int(data["max_bytes"]),
            max_files=int(data["max_files"]),
            max_ratio=int(data["max_ratio"]),
            max_seconds=int(data["max_seconds"]),
            max_memory_mb=int(data["max_memory_mb"]),
        )


@dataclass
class ExtractStats:
    file_count: int
    byte_count: int


def sanitize_member_name(name: str) -> str:
    if not name or "\x00" in name:
        raise ExtractError("extract_unsafe_path")
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
        raise ExtractError("extract_unsafe_path")
    parts: list[str] = []
    for part in normalized.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            raise ExtractError("extract_unsafe_path")
        if len(part) > 180:
            raise ExtractError("extract_unsafe_path")
        parts.append(part)
    if not parts:
        raise ExtractError("extract_unsafe_path")
    relative = "/".join(parts)
    if len(relative) > 240:
        raise ExtractError("extract_unsafe_path")
    return relative


def _reset_dir(dest: Path) -> None:
    resolved = dest.resolve()
    if resolved == Path(resolved.anchor).resolve():
        raise ExtractError("extract_failed")
    shutil.rmtree(dest, ignore_errors=True)
    dest.mkdir(parents=True, exist_ok=True)


def _contained(dest: Path, path: Path) -> None:
    root = dest.resolve()
    try:
        path.resolve().relative_to(root)
    except ValueError as exc:
        raise ExtractError("extract_unsafe_path") from exc


def post_validate(dest: Path, limits: Limits, archive_size: int) -> ExtractStats:
    root = dest.resolve()
    files = 0
    total = 0
    seen_inodes: set[tuple[int, int]] = set()
    for dirpath, dirnames, filenames in os.walk(dest, followlinks=False):
        current = Path(dirpath)
        if current.is_symlink():
            raise ExtractError("extract_unsafe_path")
        _contained(dest, current)
        for name in dirnames:
            candidate = current / name
            if candidate.is_symlink():
                raise ExtractError("extract_unsafe_path")
        for name in filenames:
            candidate = current / name
            if candidate.is_symlink():
                raise ExtractError("extract_unsafe_path")
            info = candidate.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise ExtractError("extract_unsafe_path")
            if info.st_nlink > 1:
                raise ExtractError("extract_unsafe_path")
            inode = (info.st_dev, info.st_ino)
            if inode in seen_inodes:
                raise ExtractError("extract_unsafe_path")
            seen_inodes.add(inode)
            _contained(dest, candidate)
            relative = candidate.resolve().relative_to(root).as_posix()
            sanitize_member_name(relative)
            files += 1
            total += info.st_size
            if files > limits.max_files:
                raise ExtractError("extract_limit_files")
            if total > limits.max_bytes:
                raise ExtractError("extract_limit_bytes")
            if archive_size >= 0 and total > max(archive_size, 1) * limits.max_ratio:
                raise ExtractError("extract_limit_ratio")
    return ExtractStats(files, total)


class _Libarchive:
    def __init__(self) -> None:
        self.lib = ctypes.CDLL("libarchive.so.13")
        lib = self.lib
        lib.archive_read_new.restype = ctypes.c_void_p
        lib.archive_read_free.argtypes = [ctypes.c_void_p]
        lib.archive_read_support_filter_all.argtypes = [ctypes.c_void_p]
        lib.archive_read_support_format_all.argtypes = [ctypes.c_void_p]
        lib.archive_read_open_filename.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
        lib.archive_read_open_filename.restype = ctypes.c_int
        lib.archive_read_next_header.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        lib.archive_read_next_header.restype = ctypes.c_int
        lib.archive_entry_pathname.argtypes = [ctypes.c_void_p]
        lib.archive_entry_pathname.restype = ctypes.c_char_p
        lib.archive_entry_size.argtypes = [ctypes.c_void_p]
        lib.archive_entry_size.restype = ctypes.c_longlong
        lib.archive_entry_size_is_set.argtypes = [ctypes.c_void_p]
        lib.archive_entry_size_is_set.restype = ctypes.c_int
        lib.archive_entry_filetype.argtypes = [ctypes.c_void_p]
        lib.archive_entry_filetype.restype = ctypes.c_uint
        lib.archive_entry_symlink.argtypes = [ctypes.c_void_p]
        lib.archive_entry_symlink.restype = ctypes.c_char_p
        lib.archive_entry_hardlink.argtypes = [ctypes.c_void_p]
        lib.archive_entry_hardlink.restype = ctypes.c_char_p
        lib.archive_read_data_block.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.POINTER(ctypes.c_longlong),
        ]
        lib.archive_read_data_block.restype = ctypes.c_int
        lib.archive_read_add_passphrase.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        lib.archive_read_add_passphrase.restype = ctypes.c_int
        lib.archive_error_string.argtypes = [ctypes.c_void_p]
        lib.archive_error_string.restype = ctypes.c_char_p

    def error(self, archive: int) -> str:
        raw = self.lib.archive_error_string(archive)
        if not raw:
            return ""
        return raw.decode("utf-8", "replace")


def _map_libarchive_error(message: str, *, had_password: bool) -> str:
    lower = message.lower()
    password_rejected = any(
        phrase in lower
        for phrase in (
            "incorrect passphrase",
            "wrong passphrase",
            "incorrect password",
            "wrong password",
            "bad password",
            "invalid password",
        )
    )
    if password_rejected:
        return "password_incorrect" if had_password else "password_required"
    if "passphrase" in lower and "required" in lower:
        return "password_required"
    if any(token in lower for token in ("unsupported", "not supported", "encrypt", "decrypt", "rar")):
        return "extract_unsupported"
    return "extract_failed"


def _extract_libarchive(
    archive_path: Path,
    dest: Path,
    password: bytes | None,
    limits: Limits,
    deadline: float,
) -> None:
    bridge = _Libarchive()
    lib = bridge.lib
    archive = lib.archive_read_new()
    files = 0
    total = 0
    archive_size = archive_path.stat().st_size
    try:
        lib.archive_read_support_filter_all(archive)
        lib.archive_read_support_format_all(archive)
        if password is not None:
            lib.archive_read_add_passphrase(archive, password)
        if lib.archive_read_open_filename(archive, str(archive_path).encode(), 10240) != ARCHIVE_OK:
            raise ExtractError(_map_libarchive_error(bridge.error(archive), had_password=password is not None))
        entry = ctypes.c_void_p()
        while True:
            if time.monotonic() > deadline:
                raise ExtractError("extract_limit_time")
            code = lib.archive_read_next_header(archive, ctypes.byref(entry))
            if code == ARCHIVE_EOF:
                break
            if code != ARCHIVE_OK and code != ARCHIVE_WARN:
                raise ExtractError(_map_libarchive_error(bridge.error(archive), had_password=password is not None))
            raw_name = lib.archive_entry_pathname(entry)
            name = raw_name.decode("utf-8", "surrogateescape") if raw_name else ""
            symlink = lib.archive_entry_symlink(entry)
            hardlink = lib.archive_entry_hardlink(entry)
            filetype = lib.archive_entry_filetype(entry) & AE_IFMT
            if symlink or filetype == AE_IFLNK or hardlink:
                raise ExtractError("extract_unsafe_path")
            if filetype == AE_IFDIR or name.endswith("/"):
                relative = sanitize_member_name(name)
                target = dest / relative
                _contained(dest, target)
                target.mkdir(parents=True, exist_ok=True)
                continue
            if filetype not in (0, AE_IFREG):
                raise ExtractError("extract_unsafe_path")
            relative = sanitize_member_name(name)
            target = dest / relative
            _contained(dest, target)
            declared = -1
            if lib.archive_entry_size_is_set(entry):
                declared = int(lib.archive_entry_size(entry))
            if declared > 0 and (total + declared > limits.max_bytes or declared > max(archive_size, 1) * limits.max_ratio):
                if total + declared > limits.max_bytes:
                    raise ExtractError("extract_limit_bytes")
                raise ExtractError("extract_limit_ratio")
            if files + 1 > limits.max_files:
                raise ExtractError("extract_limit_files")
            target.parent.mkdir(parents=True, exist_ok=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            fd = os.open(target, flags, 0o644)
            written = 0
            try:
                buf = ctypes.c_void_p()
                size = ctypes.c_size_t()
                offset = ctypes.c_longlong()
                while True:
                    if time.monotonic() > deadline:
                        raise ExtractError("extract_limit_time")
                    data_code = lib.archive_read_data_block(archive, ctypes.byref(buf), ctypes.byref(size), ctypes.byref(offset))
                    if data_code == ARCHIVE_EOF:
                        break
                    if data_code != ARCHIVE_OK and data_code != ARCHIVE_WARN:
                        raise ExtractError(_map_libarchive_error(bridge.error(archive), had_password=password is not None))
                    if buf.value and size.value:
                        chunk = ctypes.string_at(buf.value, size.value)
                        os.write(fd, chunk)
                        written += len(chunk)
                        total += len(chunk)
                        if total > limits.max_bytes:
                            raise ExtractError("extract_limit_bytes")
                        if total > max(archive_size, 1) * limits.max_ratio:
                            raise ExtractError("extract_limit_ratio")
            finally:
                os.close(fd)
            files += 1
    finally:
        lib.archive_read_free(archive)


def find_tool(names: list[str]) -> str | None:
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    return None


def seven_zip_command(binary: str, archive: Path, dest: Path) -> list[str]:
    # No -p switch. A password, when required, is written to stdin by the caller.
    return [binary, "x", "-y", "-bso0", "-bsp0", f"-o{dest}", str(archive)]


def unrar_command(binary: str, archive: Path, dest: Path, *, with_password: bool) -> list[str]:
    # Official unrar decompression only. Never pass -p<password>.
    # Do not pass -idq: newer UnRAR then hides the password failure text.
    command = [binary, "x", "-y", "-o+", str(archive), str(dest) + os.sep]
    if not with_password:
        command.insert(2, "-p-")
    return command


def tool_env(tmp: Path) -> dict[str, str]:
    return {
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TMPDIR": str(tmp),
    }


def _limit_child(limits: Limits) -> None:
    import resource

    seconds = max(1, int(limits.max_seconds))
    resource.setrlimit(resource.RLIMIT_CPU, (seconds, seconds))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    mem = max(64, int(limits.max_memory_mb)) * 1024 * 1024
    try:
        resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
    except (ValueError, OSError):
        pass
    file_cap = max(1, int(limits.max_bytes))
    try:
        resource.setrlimit(resource.RLIMIT_FSIZE, (file_cap, file_cap))
    except (ValueError, OSError, OverflowError):
        pass


def _run_tool(command: list[str], password: bytes | None, limits: Limits, tmp: Path) -> str:
    env = tool_env(tmp)
    payload: bytes | None = None
    if password is not None:
        buf = bytearray(password)
        buf.extend(b"\n")
        payload = bytes(buf)
        for index in range(len(buf)):
            buf[index] = 0
    try:
        proc = subprocess.Popen(
            command,
            stdin=subprocess.PIPE if password is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            start_new_session=True,
            preexec_fn=lambda: _limit_child(limits),
        )
        try:
            _out, err = proc.communicate(payload, timeout=limits.max_seconds)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5)
            raise ExtractError("extract_limit_time")
    finally:
        if payload is not None:
            payload = b""
    text = (err + b"\n" + _out).decode("utf-8", "replace")
    if proc.returncode == 0:
        return text
    if proc.returncode < 0:
        sig = -proc.returncode
        if sig in (getattr(signal, "SIGXCPU", 24), getattr(signal, "SIGKILL", 9)):
            raise ExtractError("extract_limit_time")
        if sig == getattr(signal, "SIGXFSZ", 25):
            raise ExtractError("extract_limit_bytes")
    lower = text.lower()
    had_password = password is not None
    password_rejected = any(
        phrase in lower
        for phrase in (
            "wrong password",
            "incorrect password",
            "bad password",
            "invalid password",
            "password is incorrect",
            "checksum error",
            "crc failed",
        )
    )
    # UnRAR uses exit status 11 for a password failure on current builds.
    if proc.returncode == 11:
        password_rejected = True
    if password_rejected:
        raise ExtractError("password_incorrect" if had_password else "password_required")
    if "enter password" in lower:
        raise ExtractError("password_required" if not had_password else "password_incorrect")
    if "unsupported" in lower:
        raise ExtractError("extract_unsupported")
    raise ExtractError("extract_failed")


def _parse_7z_listing(text: str) -> list[dict[str, str]]:
    blocks: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for line in text.splitlines():
        if line.startswith("----------"):
            if "Folder" in current or "Size" in current and "Path" in current:
                blocks.append(current)
            current = {}
            continue
        if " = " in line:
            key, value = line.split(" = ", 1)
            current[key.strip()] = value.strip()
    if "Path" in current and ("Folder" in current or "Size" in current):
        blocks.append(current)
    return blocks


def probe_encryption(archive_path: Path) -> str:
    """Header probe only. Does not receive or return a password."""
    binary = find_tool(["7zz", "7z"])
    if binary:
        proc = subprocess.run(
            [binary, "l", "-slt", "-bso0", str(archive_path)],
            capture_output=True,
            timeout=120,
            env=tool_env(archive_path.parent),
            check=False,
        )
        text = proc.stdout.decode("utf-8", "replace")
        if "Encrypted = +" in text:
            return "required"
        if proc.returncode == 0:
            return "none"
    scratch = Path(os.environ.get("TMPDIR", "/tmp")) / f"probe-{os.getpid()}"
    scratch.mkdir(parents=True, exist_ok=True)
    try:
        _extract_libarchive(
            archive_path,
            scratch,
            None,
            Limits(1024 * 1024, 5, 1000, 30, 512),
            time.monotonic() + 30,
        )
        return "none"
    except ExtractError as exc:
        if exc.code in {"password_required", "password_incorrect", "extract_unsupported"}:
            return "required"
        return "none"
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def _preflight_7z(archive_path: Path, limits: Limits) -> None:
    binary = find_tool(["7zz", "7z"])
    if not binary:
        return
    proc = subprocess.run(
        [binary, "l", "-slt", "-bso0", str(archive_path)],
        capture_output=True,
        timeout=min(120, limits.max_seconds),
        env=tool_env(archive_path.parent),
        check=False,
    )
    blocks = _parse_7z_listing(proc.stdout.decode("utf-8", "replace"))
    files = 0
    total = 0
    archive_size = max(archive_path.stat().st_size, 1)
    for block in blocks:
        if block.get("Folder") == "+":
            sanitize_member_name(block.get("Path", ""))
            continue
        if "Path" not in block:
            continue
        sanitize_member_name(block["Path"])
        files += 1
        try:
            total += int(block.get("Size") or 0)
        except ValueError:
            continue
        if files > limits.max_files:
            raise ExtractError("extract_limit_files")
        if total > limits.max_bytes:
            raise ExtractError("extract_limit_bytes")
        if total > archive_size * limits.max_ratio:
            raise ExtractError("extract_limit_ratio")


def _fallback_extract(
    archive_path: Path,
    dest: Path,
    password: bytes | None,
    limits: Limits,
    archive_format: str | None,
) -> None:
    _preflight_7z(archive_path, limits)
    seven = find_tool(["7zz", "7z"])
    unrar = find_tool(["unrar"])
    order: list[tuple[str, list[str]]] = []
    if archive_format == "rar" and unrar:
        order.append(("unrar", unrar_command(unrar, archive_path, dest, with_password=password is not None)))
    if seven:
        order.append(("7z", seven_zip_command(seven, archive_path, dest)))
    if archive_format != "rar" and unrar:
        order.append(("unrar", unrar_command(unrar, archive_path, dest, with_password=password is not None)))
    if not order:
        raise ExtractError("extract_unsupported")
    last: ExtractError | None = None
    for _name, command in order:
        _reset_dir(dest)
        try:
            _run_tool(command, password, limits, dest.parent)
            return
        except ExtractError as exc:
            _reset_dir(dest)
            last = exc
            if exc.code in {
                "password_incorrect",
                "password_required",
                "extract_limit_time",
                "extract_limit_bytes",
                "extract_limit_files",
                "extract_limit_ratio",
                "extract_unsafe_path",
            }:
                raise
            continue
    raise last or ExtractError("extract_failed")


def extract_archive(
    archive_path: Path,
    dest: Path,
    password: bytes | None,
    limits: Limits,
    archive_format: str | None = None,
) -> ExtractStats:
    _reset_dir(dest)
    deadline = time.monotonic() + limits.max_seconds
    archive_size = archive_path.stat().st_size
    try:
        try:
            _extract_libarchive(archive_path, dest, password, limits, deadline)
        except ExtractError as exc:
            _reset_dir(dest)
            # Newer libarchive reports some RAR/7z password failures as a generic
            # read error. Official UnRAR / 7-Zip still classify those.
            if exc.code not in {"extract_unsupported", "extract_failed"}:
                raise
            if exc.code == "extract_failed" and archive_format not in {"rar", "7z", "zip"}:
                raise
            _fallback_extract(archive_path, dest, password, limits, archive_format)
        stats = post_validate(dest, limits, archive_size)
        return stats
    except Exception:
        _reset_dir(dest)
        raise


class ArchiveExtractor:
    def probe(self, archive_path: Path) -> str:
        return probe_encryption(archive_path)

    def extract(
        self,
        archive_path: Path,
        dest: Path,
        password: bytes | None,
        limits: Limits,
        archive_format: str | None = None,
    ) -> ExtractStats:
        return extract_archive(archive_path, dest, password, limits, archive_format)
