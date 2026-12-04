"""Linux (and other POSIX) backend: Secret Service, or an owner-only file."""

from __future__ import annotations

import base64
import logging
import os
import stat
from pathlib import Path
from typing import Optional

from .._fs import atomic_write
from ..errors import KeyUnavailableError, StorageError

log = logging.getLogger("keyguard")

_SERVICE = "keyguard"
_REJECTED_BACKENDS = ("keyring.backends.fail", "keyring.backends.null", "keyrings.alt")


def check_private(path: Path) -> None:
    """Refuse paths that another user owns or can read (like ssh does)."""
    st = path.stat()
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise StorageError(f"{path} is not owned by the current user")
    if stat.S_IMODE(st.st_mode) & 0o077:
        expected = "0700" if stat.S_ISDIR(st.st_mode) else "0600"
        raise StorageError(f"{path} is accessible to other users; set its mode to {expected}")


def prepare_directory(directory: Path, *, create: bool) -> None:
    if not directory.exists():
        if not create:
            raise StorageError(f"key storage directory {directory} does not exist")
        directory.mkdir(mode=0o700, parents=True)
        os.chmod(directory, 0o700)  # mkdir's mode is reduced by the umask
    if not directory.is_dir():
        raise StorageError(f"{directory} exists but is not a directory")
    check_private(directory)


def default_storage_dir() -> Path:
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg and os.path.isabs(xdg) else Path.home() / ".local" / "share"
    return base / "keyguard"


class FileMasterKeyStore:
    """Master key in an owner-only file (0600) inside an owner-only directory (0700).

    This is protected only by filesystem permissions: root, and anyone who can
    read the disk or its backups, can read the key. Prefer the Secret Service
    or a KMS-backed MasterKeyStore where available.
    """

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def __repr__(self) -> str:
        return f"FileMasterKeyStore({str(self.path)!r})"

    def load(self) -> Optional[bytes]:
        if not self.path.exists():
            return None
        try:
            check_private(self.path)
            return self.path.read_bytes()
        except OSError as exc:
            raise StorageError(f"cannot read master key file {self.path}") from exc

    def save(self, key: bytes) -> None:
        atomic_write(self.path, key)


class SecretServiceMasterKeyStore:
    """Master key in the desktop Secret Service via the optional `keyring` package."""

    def __init__(self, account: str) -> None:
        self.account = account

    def __repr__(self) -> str:
        return f"SecretServiceMasterKeyStore({self.account!r})"

    @staticmethod
    def available() -> bool:
        try:
            import keyring
        except ImportError:
            return False
        try:
            backend = keyring.get_keyring()
        except Exception:
            return False
        module = type(backend).__module__
        return getattr(backend, "priority", 0) > 0 and not module.startswith(_REJECTED_BACKENDS)

    def load(self) -> Optional[bytes]:
        import keyring

        try:
            value = keyring.get_password(_SERVICE, self.account)
        except Exception as exc:
            raise KeyUnavailableError(
                f"Secret Service is unavailable or locked ({type(exc).__name__})"
            ) from None
        if value is None:
            return None
        try:
            return base64.b64decode(value, validate=True)
        except ValueError:
            raise StorageError("master key in the Secret Service is corrupted") from None

    def save(self, key: bytes) -> None:
        import keyring

        keyring.set_password(_SERVICE, self.account, base64.b64encode(key).decode("ascii"))


def choose_master_key_store(directory: Path):
    """An existing key file wins; otherwise prefer the Secret Service, then a file."""
    key_file = directory / "master.key"
    if key_file.exists():
        return FileMasterKeyStore(key_file)
    if SecretServiceMasterKeyStore.available():
        return SecretServiceMasterKeyStore(str(directory.resolve()))
    log.warning(
        "Secret Service unavailable; the master key will be stored in the owner-only file %s",
        key_file,
    )
    return FileMasterKeyStore(key_file)
