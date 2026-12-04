"""Keyring persistence."""

from __future__ import annotations

import base64
import json
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Iterator, Optional, Tuple

from . import crypto
from ._fs import FileLock, atomic_write
from .crypto import KeyMaterial
from .domain import KeyState, KeyVersion, Keyring
from .errors import (
    AuthenticationError,
    InvalidCiphertextError,
    KeyKeeperError,
    KeyUnavailableError,
    StorageError,
)
from .platform import MasterKeyStore, prepare_directory

KEYRING_FILE = "keyring.bin"
LOCK_FILE = "keyring.lock"
_FORMAT = 1


_NO_STORAGE = (
    "no key storage found in {}: create a key with create_key(), "
    "or restore your key files from backup"
)


class KeyringStorage:
    def __init__(self, directory: Path, master_key_store: MasterKeyStore) -> None:
        self.directory = directory
        self.master_key_store = master_key_store
        self._path = directory / KEYRING_FILE
        self._lock_path = directory / LOCK_FILE
        if directory.exists():
            prepare_directory(directory, create=False)
            with FileLock(self._lock_path):
                self._is_complete()

    def exists(self) -> bool:
        if not self.directory.exists():
            return False
        with FileLock(self._lock_path):
            return self._is_complete()

    @contextmanager
    def read(self) -> Iterator[Keyring]:
        self._require_directory()
        with FileLock(self._lock_path):
            kek, ring = self._load()
            try:
                yield ring
            finally:
                ring.wipe()
                kek.wipe()

    @contextmanager
    def write(self, *, create: bool = False) -> Iterator[Keyring]:
        """Yield the keyring and save it if the block succeeds; create=True sets up new storage."""
        if create:
            prepare_directory(self.directory, create=True)
        else:
            self._require_directory()
        with FileLock(self._lock_path):
            if create and not self._is_complete():
                self._initialize()
            kek, ring = self._load()
            try:
                yield ring
                self._save(ring, kek)
            finally:
                ring.wipe()
                kek.wipe()

    def _require_directory(self) -> None:
        if not self.directory.exists():
            raise StorageError(_NO_STORAGE.format(self.directory))

    def _is_complete(self) -> bool:
        """True if storage is set up, False if empty; raises if only half of it exists."""
        kek = self._load_master_key()
        has_keyring = self._path.exists()
        if kek is not None:
            kek.wipe()
            if not has_keyring:
                raise StorageError(
                    f"keyring file {self._path} is missing but a master key exists; "
                    "restore keyring.bin from backup"
                )
            return True
        if has_keyring:
            raise KeyUnavailableError(
                "master key is missing, so the existing keyring cannot be opened; "
                "restore the master key from backup"
            )
        return False

    def _initialize(self) -> None:
        kek = KeyMaterial.generate()
        try:
            self._save(Keyring(), kek)
            try:
                self.master_key_store.save(kek.export_for_storage())
            except BaseException:
                self._path.unlink()  # undo, so a retry starts clean
                raise
        except KeyKeeperError:
            raise
        except Exception as exc:
            raise StorageError(f"could not initialize key storage ({type(exc).__name__})") from exc
        finally:
            kek.wipe()

    def _load_master_key(self) -> Optional[KeyMaterial]:
        try:
            raw = self.master_key_store.load()
        except KeyKeeperError:
            raise
        except Exception as exc:
            raise KeyUnavailableError(
                f"master key store could not be read ({type(exc).__name__})"
            ) from None
        if raw is None:
            return None
        try:
            return KeyMaterial(raw)
        except ValueError:
            raise StorageError("master key is corrupted") from None

    def _load(self) -> Tuple[KeyMaterial, Keyring]:
        kek = self._load_master_key()
        if kek is None:
            if not self._path.exists():
                raise StorageError(_NO_STORAGE.format(self.directory))
            raise KeyUnavailableError("master key is missing; restore it from backup")
        try:
            try:
                blob = self._path.read_bytes()
            except FileNotFoundError:
                raise StorageError(
                    f"keyring file {self._path} is missing; restore it from backup"
                ) from None
            except OSError as exc:
                raise StorageError(f"cannot read keyring file {self._path}") from exc
            try:
                raw = crypto.open_blob(kek, blob)
            except (AuthenticationError, InvalidCiphertextError):
                raise StorageError(
                    "keyring file failed its integrity check: it is corrupted, was "
                    "tampered with, or belongs to a different master key"
                ) from None
            return kek, _decode(raw)
        except BaseException:
            kek.wipe()
            raise

    def _save(self, ring: Keyring, kek: KeyMaterial) -> None:
        blob = crypto.seal_blob(kek, _encode(ring))
        try:
            atomic_write(self._path, blob)
        except OSError as exc:
            raise StorageError(f"cannot write keyring file {self._path}") from exc


def _ts(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() if value is not None else None


def _parse_ts(value: Optional[str]) -> Optional[datetime]:
    return datetime.fromisoformat(value) if value is not None else None


def _encode(ring: Keyring) -> bytes:
    keys = {}
    for name in ring.names():
        keys[name] = [
            {
                "version": kv.version,
                "state": kv.state.value,
                "created_at": _ts(kv.created_at),
                "rotated_at": _ts(kv.rotated_at),
                "revoked_at": _ts(kv.revoked_at),
                "destroyed_at": _ts(kv.destroyed_at),
                "reason": kv.revocation_reason,
                "material": (
                    base64.b64encode(kv.material.export_for_storage()).decode("ascii")
                    if kv.material is not None
                    else None
                ),
            }
            for kv in ring.versions(name)
        ]
    return json.dumps({"format": _FORMAT, "keys": keys}, separators=(",", ":")).encode("utf-8")


def _decode(raw: bytes) -> Keyring:
    try:
        doc = json.loads(raw)
        if doc.get("format") != _FORMAT:
            raise StorageError("keyring file has an unsupported format")
        keys = {}
        for name, items in doc["keys"].items():
            versions = []
            for item in items:
                material = item["material"]
                versions.append(
                    KeyVersion(
                        name=name,
                        version=int(item["version"]),
                        state=KeyState(item["state"]),
                        created_at=_parse_ts(item["created_at"]),
                        material=(
                            KeyMaterial(base64.b64decode(material, validate=True))
                            if material is not None
                            else None
                        ),
                        rotated_at=_parse_ts(item["rotated_at"]),
                        revoked_at=_parse_ts(item["revoked_at"]),
                        destroyed_at=_parse_ts(item["destroyed_at"]),
                        revocation_reason=item["reason"],
                    )
                )
            keys[name] = versions
        return Keyring(keys)
    except StorageError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError):
        raise StorageError("keyring file content is malformed") from None
