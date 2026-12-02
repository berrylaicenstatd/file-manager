"""Log redaction. Passwords must not reach handlers, traces, or crash text."""

from __future__ import annotations

import logging
import re
import traceback
from contextvars import ContextVar

MIN_SECRET_LEN = 6

_secrets: ContextVar[frozenset[str]] = ContextVar("redact_secrets", default=frozenset())
leak_hits = 0
_installed = False

_JSON_SECRET = re.compile(
    r'(?i)("(?:password|passphrase|secret|kek|dek|authorization)"\s*:\s*")([^"]*)(")'
)
_FORM_SECRET = re.compile(
    r"(?i)(?:^|[\s&?])((?:password|passphrase|secret|kek|dek)=)([^&\s]+)"
)


def register_secret(value: str | bytes | bytearray | None) -> None:
    if value is None:
        return
    if isinstance(value, (bytes, bytearray)):
        try:
            text = bytes(value).decode("utf-8")
        except UnicodeDecodeError:
            return
    else:
        text = str(value)
    if len(text) < MIN_SECRET_LEN:
        return
    current = set(_secrets.get())
    current.add(text)
    _secrets.set(frozenset(current))


def current_secrets() -> frozenset[str]:
    return _secrets.get()


def clear_secrets() -> None:
    _secrets.set(frozenset())


def scrub(text: str) -> tuple[str, bool]:
    leaked = False
    secrets = [item for item in _secrets.get() if len(item) >= MIN_SECRET_LEN]
    for secret in secrets:
        if secret in text:
            text = text.replace(secret, "[redacted]")
            leaked = True

    def repl_json(match: re.Match[str]) -> str:
        nonlocal leaked
        value = match.group(2)
        if any(value == secret or secret in value for secret in secrets):
            leaked = True
        return match.group(1) + "[redacted]" + match.group(3)

    def repl_form(match: re.Match[str]) -> str:
        nonlocal leaked
        value = match.group(2)
        if any(value == secret or secret in value for secret in secrets):
            leaked = True
        prefix = match.group(0)[: match.start(1) - match.start(0)]
        return prefix + match.group(1) + "[redacted]"

    text = _JSON_SECRET.sub(repl_json, text)
    text = _FORM_SECRET.sub(repl_form, text)
    return text, leaked


def scrub_record(record: logging.LogRecord) -> None:
    global leak_hits
    if getattr(record, "_scrubbed", False):
        return
    raw = record.getMessage()
    clean, leaked = scrub(raw)
    if leaked:
        leak_hits += 1
    record.msg = clean
    record.args = None
    if record.exc_info:
        formatted = "".join(traceback.format_exception(*record.exc_info))
        clean_tb, leaked_tb = scrub(formatted)
        if leaked_tb:
            leak_hits += 1
        record.exc_text = clean_tb
        record.exc_info = None
    elif record.exc_text:
        record.exc_text, leaked_tb = scrub(record.exc_text)
        if leaked_tb:
            leak_hits += 1
    record._scrubbed = True  # type: ignore[attr-defined]


def install() -> None:
    global _installed
    if _installed:
        return
    original = logging.Handler.handle

    def handle(self: logging.Handler, record: logging.LogRecord) -> bool:
        scrub_record(record)
        return original(self, record)

    logging.Handler.handle = handle  # type: ignore[method-assign]
    _installed = True


install()
