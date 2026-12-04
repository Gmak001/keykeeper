"""OS-specific master key storage and directory protection."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional, Protocol, runtime_checkable

from ..errors import StorageError

IS_WINDOWS = sys.platform == "win32"
MASTER_KEY_FILE = "master.key"


@runtime_checkable
class MasterKeyStore(Protocol):
    """Where the 256-bit master key lives."""

    def load(self) -> Optional[bytes]: ...

    def save(self, key: bytes) -> None: ...


def default_storage_dir() -> Path:
    if IS_WINDOWS:
        from .windows import data_home
    else:
        from .linux import data_home
    base = data_home()
    new, old = base / "keykeeper", base / "keyguard"
    return old if old.exists() and not new.exists() else new


def default_master_key_store(directory: Path) -> MasterKeyStore:
    if IS_WINDOWS:
        from .windows import DPAPIMasterKeyStore

        return DPAPIMasterKeyStore(directory / MASTER_KEY_FILE)
    from .linux import choose_master_key_store

    return choose_master_key_store(directory)


def prepare_directory(directory: Path, *, create: bool) -> None:
    """Create the storage directory owner-only, or check an existing one."""
    if IS_WINDOWS:
        from .windows import prepare_directory as impl
    else:
        from .linux import prepare_directory as impl
    try:
        impl(directory, create=create)
    except OSError as exc:
        raise StorageError(f"cannot prepare key storage directory {directory}") from exc
