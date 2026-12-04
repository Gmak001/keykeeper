"""OS-specific master key storage and directory protection.

Windows: %LOCALAPPDATA%\\keyguard, ACL restricted to the current user and
         SYSTEM; the master key is encrypted with DPAPI (user scope).
Linux:   $XDG_DATA_HOME/keyguard (default ~/.local/share/keyguard), mode 0700;
         the master key goes in the Secret Service (GNOME Keyring or KWallet)
         when `keyring` is installed and a real backend is running, otherwise
         in an owner-only (0600) file.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional, Protocol, runtime_checkable

from ..errors import StorageError

IS_WINDOWS = sys.platform == "win32"
MASTER_KEY_FILE = "master.key"


@runtime_checkable
class MasterKeyStore(Protocol):
    """Where the 256-bit master key lives.

    Implement this to keep the master key in a KMS, HSM or vault. `load`
    returns None when no master key has been stored yet.
    """

    def load(self) -> Optional[bytes]: ...

    def save(self, key: bytes) -> None: ...


def default_storage_dir() -> Path:
    if IS_WINDOWS:
        from .windows import default_storage_dir as impl
    else:
        from .linux import default_storage_dir as impl
    return impl()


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
