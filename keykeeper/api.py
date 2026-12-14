from __future__ import annotations

import functools
import logging
import os
import warnings
from copy import copy
from pathlib import Path
from typing import List, Optional, Union

from . import crypto
from .crypto import KeyMaterial
from .domain import MAX_REASON_LENGTH, KeyState, KeyVersionInfo, validate_key_name
from .errors import (
    AuthenticationError,
    InvalidCiphertextError,
    InvalidTokenWarning,
    KeyExistsWarning,
    KeyKeeperError,
    KeyKeeperWarning,
    KeyRevokedError,
    OldKeyVersionWarning,
)
from .platform import MasterKeyStore, default_master_key_store, default_storage_dir
from .storage import KeyringStorage

log = logging.getLogger("keykeeper")


def _warn(message: str, category: type, error: type = Exception) -> None:
    warning = category(message)
    warning.error = error
    # no source line attached, so only the message is shown
    warnings.warn_explicit(warning, category, "keykeeper", 0, module="keykeeper")


def _never_raises(default=None):
    """Turn any problem into a logged warning and return `default`, so the caller's code keeps running."""

    def decorate(method):
        @functools.wraps(method)
        def run(*args, **kwargs):
            try:
                return method(*args, **kwargs)
            except (KeyKeeperError, ValueError, TypeError) as exc:
                log.warning("%s failed: %s", method.__name__, exc)
                _warn(str(exc), KeyKeeperWarning, type(exc))
                return default(*args, **kwargs) if callable(default) else copy(default)

        return run

    return decorate


def _same_token(self, key_name, token=None, *args, **kwargs) -> Optional[str]:
    # a failed reencrypt hands back the old token, so saving the result never loses data
    if token is None or isinstance(token, str):
        return token
    return crypto.to_token(bytes(token)) if isinstance(token, (bytes, bytearray, memoryview)) else None


class KeyManager:
    """Encrypt, decrypt, rotate and revoke named keys without ever touching key bytes."""

    def __init__(
        self,
        storage_dir: Optional[Union[str, os.PathLike]] = None,
        *,
        master_key_store: Optional[MasterKeyStore] = None,
    ) -> None:
        directory = Path(storage_dir) if storage_dir is not None else default_storage_dir()
        store = master_key_store if master_key_store is not None else default_master_key_store(directory)
        self._storage = KeyringStorage(directory, store)

    def __repr__(self) -> str:
        return f"KeyManager(storage_dir={str(self._storage.directory)!r})"

    def __reduce_ex__(self, protocol):
        raise TypeError("KeyManager cannot be pickled")

    @_never_raises()
    def encrypt(
        self,
        key_name: str,
        plaintext: Union[str, bytes],
        associated_data: Optional[Union[str, bytes]] = None,
    ) -> Optional[str]:
        """Encrypt text or bytes with the key's current version."""
        validate_key_name(key_name)
        with self._storage.read() as ring:
            kv = ring.active(key_name)
            return crypto.to_token(
                crypto.seal(kv.material, kv.name, kv.version, plaintext, associated_data)
            )

    @_never_raises()
    def decrypt(
        self,
        key_name: str,
        token: Optional[Union[str, bytes]],
        associated_data: Optional[Union[str, bytes]] = None,
    ) -> Optional[Union[str, bytes]]:
        """Decrypt a token made with the key's current version; old versions warn and return None."""
        if token is None:
            return None
        envelope = self._parse_token(key_name, token)
        with self._storage.read() as ring:
            kv = ring.get(envelope.key_name, envelope.key_version)
            kv.ensure_not_destroyed()
            if kv.state is not KeyState.ACTIVE:
                _warn(self._old_version_message(ring, kv.name, kv.version, kv.state), OldKeyVersionWarning)
                return None
            return self._open(kv, envelope, associated_data)

    @_never_raises(_same_token)
    def reencrypt(
        self,
        key_name: str,
        token: Optional[Union[str, bytes]],
        associated_data: Optional[Union[str, bytes]] = None,
        *,
        allow_compromised: bool = False,
    ) -> Optional[str]:
        """Return a new token made with the key's current version; on failure, the old token unchanged."""
        if token is None:
            return None
        envelope = self._parse_token(key_name, token)
        with self._storage.read() as ring:
            old = ring.get(envelope.key_name, envelope.key_version)
            old.ensure_can_reencrypt(allow_compromised=allow_compromised)
            new = ring.active(envelope.key_name)
            plaintext = self._open(old, envelope, associated_data)
            if plaintext is None:
                return _same_token(self, key_name, token)
            return crypto.to_token(
                crypto.seal(new.material, new.name, new.version, plaintext, associated_data)
            )

    @_never_raises()
    def needs_reencryption(self, token: Optional[Union[str, bytes]]) -> Optional[bool]:
        """True if the token was made with an old version and should be re-encrypted."""
        if token is None:
            return None
        envelope = crypto.parse_envelope(token)
        with self._storage.read() as ring:
            return ring.active(envelope.key_name).version != envelope.key_version

    @_never_raises()
    def create_key(self, key_name: str) -> Optional[KeyVersionInfo]:
        """Create a new key; if it already exists, warn and return its latest version unchanged."""
        validate_key_name(key_name)
        with self._storage.write(create=True) as ring:
            if key_name in ring.names():
                info = ring.versions(key_name)[-1].info()
                _warn(f"key {key_name!r} already exists", KeyExistsWarning)
                return info
            info = ring.create(key_name, KeyMaterial.generate()).info()
        log.info("created key %r version %d", key_name, info.version)
        return info

    @_never_raises()
    def rotate_key(self, key_name: str) -> Optional[KeyVersionInfo]:
        """Create a new current version used for all new encryption."""
        validate_key_name(key_name)
        with self._storage.write() as ring:
            info = ring.rotate(key_name, KeyMaterial.generate()).info()
        log.info("rotated key %r to version %d", key_name, info.version)
        return info

    @_never_raises()
    def revoke_key(
        self,
        key_name: str,
        version: Optional[int] = None,
        *,
        compromised: bool = False,
        reason: Optional[str] = None,
    ) -> Optional[KeyVersionInfo]:
        """Stop a version from being used. Defaults to the current version."""
        validate_key_name(key_name)
        if reason is not None and (not isinstance(reason, str) or len(reason) > MAX_REASON_LENGTH):
            raise ValueError(f"reason must be a string of at most {MAX_REASON_LENGTH} characters")
        with self._storage.write() as ring:
            info = ring.revoke(key_name, version, compromised=compromised, reason=reason).info()
        log.warning("%s key %r version %d", info.state.value, key_name, info.version)
        return info

    @_never_raises()
    def destroy_key(self, key_name: str, version: int) -> Optional[KeyVersionInfo]:
        """Permanently erase one old version. Its tokens can never be decrypted again."""
        validate_key_name(key_name)
        with self._storage.write() as ring:
            info = ring.destroy(key_name, version).info()
        log.warning("destroyed key %r version %d", key_name, info.version)
        return info

    @_never_raises(0)
    def delete_key(self, key_name: str) -> int:
        """Permanently erase a key and all its versions, and free the name for reuse."""
        validate_key_name(key_name)
        with self._storage.write() as ring:
            count = ring.delete(key_name)
        log.warning("deleted key %r and all %d of its versions", key_name, count)
        return count

    @_never_raises([])
    def list_versions(self, key_name: str) -> List[KeyVersionInfo]:
        """All versions of a key, oldest first."""
        validate_key_name(key_name)
        with self._storage.read() as ring:
            return [kv.info() for kv in ring.versions(key_name)]

    @_never_raises([])
    def list_keys(self) -> List[str]:
        """Names of all keys, sorted."""
        if not self._storage.exists():
            return []
        with self._storage.read() as ring:
            return ring.names()

    @staticmethod
    def _parse_token(key_name: str, token: Union[str, bytes]) -> crypto.Envelope:
        validate_key_name(key_name)
        envelope = crypto.parse_envelope(token)
        if envelope.key_name != key_name:
            raise InvalidCiphertextError(
                f"token was encrypted with key {envelope.key_name!r}, not {key_name!r}"
            )
        return envelope

    @staticmethod
    def _open(kv, envelope: crypto.Envelope, associated_data) -> Optional[Union[str, bytes]]:
        try:
            return crypto.open_envelope(kv.material, envelope, associated_data)
        except AuthenticationError:
            log.warning("rejected token for key %r version %d: failed authentication", kv.name, kv.version)
            _warn(
                f"key {kv.name!r}: token cannot be opened with version {kv.version}. It was changed, "
                "made with a different key (for example one that was deleted and created again), "
                "or the associated data does not match",
                InvalidTokenWarning,
            )
            return None

    @staticmethod
    def _old_version_message(ring, name: str, version: int, state: KeyState) -> str:
        try:
            current = f"current is version {ring.active(name).version}"
        except KeyRevokedError:
            current = "no current version; call rotate_key() first"
        extra = ", allow_compromised=True" if state is KeyState.COMPROMISED else ""
        return (
            f"key {name!r}: token uses old version {version} ({current}). "
            f"Re-encrypt it first: token = km.reencrypt({name!r}, token{extra})"
        )
