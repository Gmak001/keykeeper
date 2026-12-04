"""Public API. Applications only need KeyManager."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import List, Optional, Union

from . import crypto
from .crypto import BytesLike, Data, KeyMaterial

Token = Union[str, BytesLike]
from .domain import MAX_REASON_LENGTH, KeyState, KeyVersionInfo, validate_key_name
from .errors import InvalidCiphertextError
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
        allow_decrypt_with_revoked: if False (strict mode), revoked versions cannot
            decrypt either; their data can still be migrated with reencrypt().
        create_if_missing: create new storage when none exists. Set False in
            production so a missing keyring fails loudly instead of starting empty.
    """

    def __init__(
        self,
        storage_dir: Optional[Union[str, os.PathLike]] = None,
        *,
        master_key_store: Optional[MasterKeyStore] = None,
        allow_decrypt_with_revoked: bool = True,
        create_if_missing: bool = True,
    ) -> None:
        directory = Path(storage_dir) if storage_dir is not None else default_storage_dir()
        store = master_key_store if master_key_store is not None else default_master_key_store(directory)
        self._storage = KeyringStorage(directory, store, create_if_missing=create_if_missing)
        self._allow_revoked = allow_decrypt_with_revoked

    def __repr__(self) -> str:
        return f"KeyManager(storage_dir={str(self._storage.directory)!r})"

    def __reduce_ex__(self, protocol):
        raise TypeError("KeyManager cannot be pickled")

    # -- data operations -------------------------------------------------

    def encrypt(
        self, key_name: str, plaintext: Data, associated_data: Optional[Data] = None
    ) -> str:
        """Encrypt text (str) or binary data (bytes) with the key's active version.

        Returns a printable token (URL-safe base64) to store as ordinary text.

        `associated_data` (for example "customer:42") is authenticated but not
        stored; the same value must be passed to decrypt().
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
        token: Token,
        associated_data: Optional[Data] = None,
        *,
        allow_compromised: bool = False,
    ) -> Union[str, bytes]:
        """Decrypt a token made by encrypt() with the named key.

        The right key version is picked automatically, even after rotation.
        Fails if the token was made with a different key. Returns str if a
        str was encrypted, bytes if bytes were.
        """
        validate_key_name(key_name)
        envelope = crypto.parse_envelope(token)
        if envelope.key_name != key_name:
            raise InvalidCiphertextError(
                f"token was encrypted with key {envelope.key_name!r}, not {key_name!r}"
            )
        with self._storage.read() as ring:
            kv = ring.get(envelope.key_name, envelope.key_version)
            kv.ensure_can_decrypt(
                allow_revoked=self._allow_revoked, allow_compromised=allow_compromised
            )
            plaintext = crypto.open_envelope(kv.material, envelope, associated_data)
            self._warn_if_unsafe(kv.name, kv.version, kv.state)
            return plaintext

    def reencrypt(
        self,
        ciphertext: Token,
        associated_data: Optional[Data] = None,
        *,
        allow_compromised: bool = False,
    ) -> str:
        """Move a ciphertext to the key's active version without returning plaintext.

        Revoked versions are always accepted here, because migrating away from
        them is the point. Compromised versions need allow_compromised=True.
        """
        envelope = crypto.parse_envelope(ciphertext)
        with self._storage.read() as ring:
            old = ring.get(envelope.key_name, envelope.key_version)
            old.ensure_can_decrypt(allow_revoked=True, allow_compromised=allow_compromised)
            new = ring.active(envelope.key_name)
            plaintext = crypto.open_envelope(old.material, envelope, associated_data)
            self._warn_if_unsafe(old.name, old.version, old.state)
            return crypto.to_token(
                crypto.seal(new.material, new.name, new.version, plaintext, associated_data)
            )

    def needs_reencryption(self, ciphertext: Token) -> bool:
        """True if the ciphertext was not made with the key's active version."""
        envelope = crypto.parse_envelope(ciphertext)
        with self._storage.read() as ring:
            return ring.active(envelope.key_name).version != envelope.key_version

    # -- lifecycle -------------------------------------------------------

    def create_key(self, key_name: str) -> KeyVersionInfo:
        validate_key_name(key_name)
        with self._storage.write() as ring:
            info = ring.create(key_name, KeyMaterial.generate()).info()
        log.info("created key %r version %d", key_name, info.version)
        return info

    def rotate_key(self, key_name: str) -> KeyVersionInfo:
        """Create a new active version. Older versions keep decrypting their data."""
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
        """Stop a version from encrypting. Defaults to the active version.

        compromised=True also blocks decryption unless explicitly allowed.
        Revoking the active version leaves the key unable to encrypt until
        rotate_key() is called.
        """
        validate_key_name(key_name)
        if reason is not None and (not isinstance(reason, str) or len(reason) > MAX_REASON_LENGTH):
            raise ValueError(f"reason must be a string of at most {MAX_REASON_LENGTH} characters")
        with self._storage.write() as ring:
            info = ring.revoke(key_name, version, compromised=compromised, reason=reason).info()
        log.warning("%s key %r version %d", info.state.value, key_name, info.version)
        return info

    def destroy_key(self, key_name: str, version: int) -> KeyVersionInfo:
        """Permanently erase a non-active version. Its data becomes unrecoverable."""
        validate_key_name(key_name)
        with self._storage.write() as ring:
            info = ring.destroy(key_name, version).info()
        log.warning("destroyed key %r version %d", key_name, info.version)
        return info

    def delete_key(self, key_name: str, *, confirm: bool = False) -> int:
        """Permanently erase a key and all its versions, and free the name for reuse.

        Every token made with this key becomes undecryptable. There is no undo,
        so confirm=True is required. Returns how many versions were erased.
        """
        validate_key_name(key_name)
        if confirm is not True:
            raise ValueError(
                "delete_key() erases every version and makes all its tokens unreadable "
                "forever; call it with confirm=True"
            )
        with self._storage.write() as ring:
            count = ring.delete(key_name)
        log.warning("deleted key %r and all %d of its versions", key_name, count)
        return count

    # -- metadata --------------------------------------------------------

    def list_versions(self, key_name: str) -> List[KeyVersionInfo]:
        """All versions of a key, oldest first. The active one is used by encrypt().

            for v in km.list_versions("keyone"):
                print(v)    # keyone version 2: active (created ...)  <- used for new encryption
        """
        validate_key_name(key_name)
        with self._storage.read() as ring:
            return [kv.info() for kv in ring.versions(key_name)]

    def list_keys(self) -> List[str]:
        with self._storage.read() as ring:
            return ring.names()

    @staticmethod
    def _warn_if_unsafe(name: str, version: int, state: KeyState) -> None:
        if state in (KeyState.REVOKED, KeyState.COMPROMISED):
            log.warning(
                "decrypted with %s key %r version %d; re-encrypt this data",
                state.value, name, version,
            )
