"""Public API. Applications only need KeyManager."""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path
from typing import List, Optional, Union

from . import crypto
from .crypto import KeyMaterial
from .domain import MAX_REASON_LENGTH, KeyState, KeyVersionInfo, validate_key_name
from .errors import InvalidCiphertextError, KeyRevokedError
from .platform import MasterKeyStore, default_master_key_store, default_storage_dir
from .storage import KeyringStorage

log = logging.getLogger("keyguard")


class KeyManager:
    """Encrypt, decrypt, rotate and revoke named keys without ever touching key bytes.

    Args:
        storage_dir: where the keyring lives. Defaults to the OS location
            (%LOCALAPPDATA%\\keyguard on Windows, ~/.local/share/keyguard on Linux).
        master_key_store: where the master key lives. Defaults to DPAPI on Windows,
            or the Secret Service (else an owner-only file) on Linux.
        create_if_missing: create new storage when none exists. Set False in
            production so a missing keyring fails loudly instead of starting empty.
    """

    def __init__(
        self,
        storage_dir: Optional[Union[str, os.PathLike]] = None,
        *,
        master_key_store: Optional[MasterKeyStore] = None,
        create_if_missing: bool = True,
    ) -> None:
        directory = Path(storage_dir) if storage_dir is not None else default_storage_dir()
        store = master_key_store if master_key_store is not None else default_master_key_store(directory)
        self._storage = KeyringStorage(directory, store, create_if_missing=create_if_missing)

    def __repr__(self) -> str:
        return f"KeyManager(storage_dir={str(self._storage.directory)!r})"

    def __reduce_ex__(self, protocol):
        raise TypeError("KeyManager cannot be pickled")

    # -- data operations -------------------------------------------------

    def encrypt(
        self,
        key_name: str,
        plaintext: Union[str, bytes],
        associated_data: Optional[Union[str, bytes]] = None,
    ) -> str:
        """Encrypt text or bytes with the key's current version.

        Returns a text token (URL-safe base64) to store. Pass the optional
        `associated_data` (for example "customer:42") again to decrypt().
        Raises KeyNotFoundError if the key does not exist, KeyRevokedError if
        it has no current version.
        """
        validate_key_name(key_name)
        with self._storage.read() as ring:
            kv = ring.active(key_name)
            return crypto.to_token(
                crypto.seal(kv.material, kv.name, kv.version, plaintext, associated_data)
            )

    def decrypt(
        self,
        key_name: str,
        token: Union[str, bytes],
        associated_data: Optional[Union[str, bytes]] = None,
    ) -> Optional[Union[str, bytes]]:
        """Decrypt a token made with the key's current version.

        Returns str if text was encrypted, bytes if bytes were. A token made
        with an old version is not decrypted: a warning is printed to stderr
        and None is returned; move it with reencrypt() first. Raises
        InvalidCiphertextError for a malformed token or a different key's token,
        AuthenticationError if it was altered, KeyUnavailableError if its
        version was destroyed.
        """
        envelope = self._parse_token(key_name, token)
        with self._storage.read() as ring:
            kv = ring.get(envelope.key_name, envelope.key_version)
            if kv.state is KeyState.DESTROYED:
                kv.ensure_can_decrypt(allow_revoked=True, allow_compromised=True)  # raises
            if kv.state is not KeyState.ACTIVE:
                self._warn_old_version(ring, kv.name, kv.version, kv.state)
                return None
            return crypto.open_envelope(kv.material, envelope, associated_data)

    def reencrypt(
        self,
        key_name: str,
        token: Union[str, bytes],
        associated_data: Optional[Union[str, bytes]] = None,
        *,
        allow_compromised: bool = False,
    ) -> str:
        """Return a new token for the same data, made with the key's current version.

        Never returns the plaintext. Works for retired and revoked versions;
        compromised versions need allow_compromised=True. Save the returned
        token in place of the old one. Raises InvalidCiphertextError if the
        token belongs to a different key.
        """
        envelope = self._parse_token(key_name, token)
        with self._storage.read() as ring:
            old = ring.get(envelope.key_name, envelope.key_version)
            old.ensure_can_decrypt(allow_revoked=True, allow_compromised=allow_compromised)
            new = ring.active(envelope.key_name)
            plaintext = crypto.open_envelope(old.material, envelope, associated_data)
            return crypto.to_token(
                crypto.seal(new.material, new.name, new.version, plaintext, associated_data)
            )

    def needs_reencryption(self, token: Union[str, bytes]) -> bool:
        """True if the token was made with an old version and should be re-encrypted."""
        envelope = crypto.parse_envelope(token)
        with self._storage.read() as ring:
            return ring.active(envelope.key_name).version != envelope.key_version

    # -- lifecycle -------------------------------------------------------

    def create_key(self, key_name: str) -> KeyVersionInfo:
        """Create a new key; version 1 becomes current.

        Names are 1-64 characters: letters, digits, '.', '_', '-'. Raises
        KeyStateError if the name is taken, ValueError if it is invalid.
        """
        validate_key_name(key_name)
        with self._storage.write() as ring:
            info = ring.create(key_name, KeyMaterial.generate()).info()
        log.info("created key %r version %d", key_name, info.version)
        return info

    def rotate_key(self, key_name: str) -> KeyVersionInfo:
        """Create a new current version used for all new encryption.

        Tokens made with older versions are no longer decrypted; move them with
        reencrypt().
        """
        validate_key_name(key_name)
        with self._storage.write() as ring:
            info = ring.rotate(key_name, KeyMaterial.generate()).info()
        log.info("rotated key %r to version %d", key_name, info.version)
        return info

    def revoke_key(
        self,
        key_name: str,
        version: Optional[int] = None,
        *,
        compromised: bool = False,
        reason: Optional[str] = None,
    ) -> KeyVersionInfo:
        """Stop a version from being used. Defaults to the current version.

        compromised=True marks it as stolen: its tokens can then only be moved
        with reencrypt(key_name, token, allow_compromised=True). Revoking the current
        version leaves the key unable to encrypt until rotate_key() is called.
        """
        validate_key_name(key_name)
        if reason is not None and (not isinstance(reason, str) or len(reason) > MAX_REASON_LENGTH):
            raise ValueError(f"reason must be a string of at most {MAX_REASON_LENGTH} characters")
        with self._storage.write() as ring:
            info = ring.revoke(key_name, version, compromised=compromised, reason=reason).info()
        log.info("%s key %r version %d", info.state.value, key_name, info.version)
        return info

    def destroy_key(self, key_name: str, version: int) -> KeyVersionInfo:
        """Permanently erase one old version. Its tokens can never be decrypted again.

        The current version cannot be destroyed; rotate or revoke it first.
        """
        validate_key_name(key_name)
        with self._storage.write() as ring:
            info = ring.destroy(key_name, version).info()
        log.info("destroyed key %r version %d", key_name, info.version)
        return info

    def delete_key(self, key_name: str) -> int:
        """Permanently erase a key and all its versions, and free the name for reuse.

        Every token made with this key becomes undecryptable. There is no undo.
        Returns how many versions were erased.
        """
        validate_key_name(key_name)
        with self._storage.write() as ring:
            count = ring.delete(key_name)
        log.info("deleted key %r and all %d of its versions", key_name, count)
        return count

    # -- metadata --------------------------------------------------------

    def list_versions(self, key_name: str) -> List[KeyVersionInfo]:
        """All versions of a key, oldest first.

        print(km.list_versions("keyone"))
        # [version 1 (created 2026-12-05 01:56), version 2 (created 2026-12-05 01:57)]

        Each item also has .state, .rotated_at, .revoked_at, .destroyed_at.
        """
        validate_key_name(key_name)
        with self._storage.read() as ring:
            return [kv.info() for kv in ring.versions(key_name)]

    def list_keys(self) -> List[str]:
        """Names of all keys, sorted."""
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
    def _warn_old_version(ring, name: str, version: int, state: KeyState) -> None:
        try:
            current = f"current is version {ring.active(name).version}"
        except KeyRevokedError:
            current = "no current version; call rotate_key() first"
        args = f"{name!r}, token, allow_compromised=True" if state is KeyState.COMPROMISED else f"{name!r}, token"
        fix = f"km.reencrypt({args})"
        print(
            f"WARNING: key {name!r}: token uses old version {version} ({current}). "
            f"Not decrypted. Re-encrypt it first: token = {fix}",
            file=sys.stderr,
        )
