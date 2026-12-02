"""Storage backend. Phase 1 implements the local filesystem only."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Protocol


class StorageBackend(Protocol):
    def put(self, key: str, source: Path) -> None: ...

    def path_for(self, key: str) -> Path: ...

    def delete(self, key: str) -> None: ...


class LocalFilesystemBackend:
    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def path_for(self, key: str) -> Path:
        if not key or ".." in Path(key).parts or key.startswith(("/", "\\")):
            raise ValueError("invalid storage key")
        path = (self.root / key).resolve()
        if self.root.resolve() not in path.parents and path != self.root.resolve():
            raise ValueError("invalid storage key")
        return path

    def put(self, key: str, source: Path) -> None:
        dest = self.path_for(key)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, dest)

    def delete(self, key: str) -> None:
        path = self.path_for(key)
        if path.is_file():
            path.unlink()
