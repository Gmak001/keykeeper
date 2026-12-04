"""Key lifecycle rules: states, allowed transitions and the decryption policy.

    ACTIVE ──rotate──▶ RETIRED ──revoke──▶ REVOKED ──destroy──▶ DESTROYED
       │                  │                   │                     ▲
       └──revoke──────────┼──────▶ REVOKED    │                     │
       └──compromise──────┴─────────┴──▶ COMPROMISED ──destroy──────┘

ACTIVE      encrypts and decrypts. At most one per key.
RETIRED     decrypts only (replaced by rotation).
REVOKED     never encrypts. Decrypts unless the manager runs in strict mode.
COMPROMISED never encrypts. Decrypts only with explicit allow_compromised=True.
DESTROYED   key material erased. Data encrypted with it is unrecoverable.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import TYPE_CHECKING, Dict, Iterator, List, Optional

from .errors import (
    KeyCompromisedError,
    KeyNotFoundError,
    KeyRevokedError,
    KeyStateError,
    KeyUnavailableError,
    UnsupportedKeyVersionError,
)

if TYPE_CHECKING:
    from .crypto import KeyMaterial

_KEY_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_MAX_VERSION = 0xFFFFFFFF
MAX_REASON_LENGTH = 256


def validate_key_name(name: object) -> None:
    if not isinstance(name, str) or not _KEY_NAME.fullmatch(name):
        raise ValueError(
            "key name must be 1-64 characters of letters, digits, '.', '_' or '-', "
            "starting with a letter or digit"
        )


class KeyState(str, Enum):
    ACTIVE = "active"
    RETIRED = "retired"
    REVOKED = "revoked"
    COMPROMISED = "compromised"
    DESTROYED = "destroyed"


_TRANSITIONS = {
    KeyState.ACTIVE: {KeyState.RETIRED, KeyState.REVOKED, KeyState.COMPROMISED},
    KeyState.RETIRED: {KeyState.REVOKED, KeyState.COMPROMISED, KeyState.DESTROYED},
    KeyState.REVOKED: {KeyState.COMPROMISED, KeyState.DESTROYED},
    KeyState.COMPROMISED: {KeyState.DESTROYED},
    KeyState.DESTROYED: set(),
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class KeyVersionInfo:
    """Metadata about one key version. Safe to log or return; holds no key material."""

    name: str
    version: int
    state: KeyState
    created_at: datetime
    rotated_at: Optional[datetime] = None
    revoked_at: Optional[datetime] = None
    destroyed_at: Optional[datetime] = None
    revocation_reason: Optional[str] = None

    def __str__(self) -> str:
        text = f"{self.name} version {self.version}: {self.state.value} (created {self.created_at:%Y-%m-%d %H:%M})"
        if self.state is KeyState.ACTIVE:
            text += "  <- used for new encryption"
        if self.revocation_reason:
            text += f"  reason: {self.revocation_reason}"
        return text


@dataclass
class KeyVersion:
    name: str
    version: int
    state: KeyState
    created_at: datetime
    material: Optional["KeyMaterial"] = field(default=None, repr=False, compare=False)
    rotated_at: Optional[datetime] = None
    revoked_at: Optional[datetime] = None
    destroyed_at: Optional[datetime] = None
    revocation_reason: Optional[str] = None

    def info(self) -> KeyVersionInfo:
        return KeyVersionInfo(
            name=self.name,
            version=self.version,
            state=self.state,
            created_at=self.created_at,
            rotated_at=self.rotated_at,
            revoked_at=self.revoked_at,
            destroyed_at=self.destroyed_at,
            revocation_reason=self.revocation_reason,
        )

    def transition(self, target: KeyState) -> None:
        if target not in _TRANSITIONS[self.state]:
            raise KeyStateError(
                f"key {self.name!r} version {self.version} cannot change "
                f"from {self.state.value} to {target.value}"
            )
        self.state = target

    def ensure_can_decrypt(self, *, allow_revoked: bool, allow_compromised: bool) -> None:
        label = f"key {self.name!r} version {self.version}"
        if self.state is KeyState.DESTROYED or self.material is None:
            raise KeyUnavailableError(f"{label} was destroyed; its data cannot be decrypted")
        if self.state is KeyState.COMPROMISED and not allow_compromised:
            raise KeyCompromisedError(
                f"{label} is compromised; pass allow_compromised=True to recover data "
                "and re-encrypt it with the current key"
            )
        if self.state is KeyState.REVOKED and not allow_revoked:
            raise KeyRevokedError(f"{label} is revoked; use reencrypt() to migrate its data")


class Keyring:
    """All key versions, grouped by key name, oldest version first."""

    def __init__(self, keys: Optional[Dict[str, List[KeyVersion]]] = None) -> None:
        self._keys: Dict[str, List[KeyVersion]] = keys if keys is not None else {}

    def names(self) -> List[str]:
        return sorted(self._keys)

    def versions(self, name: str) -> List[KeyVersion]:
        try:
            return self._keys[name]
        except KeyError:
            raise KeyNotFoundError(f"key {name!r} does not exist") from None

    def get(self, name: str, version: int) -> KeyVersion:
        for kv in self.versions(name):
            if kv.version == version:
                return kv
        raise UnsupportedKeyVersionError(f"key {name!r} has no version {version}")

    def active(self, name: str) -> KeyVersion:
        for kv in reversed(self.versions(name)):
            if kv.state is KeyState.ACTIVE:
                return kv
        raise KeyRevokedError(f"key {name!r} has no active version; call rotate_key() to create one")

    def create(self, name: str, material: "KeyMaterial") -> KeyVersion:
        if name in self._keys:
            raise KeyStateError(f"key {name!r} already exists")
        kv = KeyVersion(name, 1, KeyState.ACTIVE, _now(), material)
        self._keys[name] = [kv]
        return kv

    def rotate(self, name: str, material: "KeyMaterial") -> KeyVersion:
        versions = self.versions(name)
        next_version = versions[-1].version + 1
        if next_version > _MAX_VERSION:
            raise KeyStateError(f"key {name!r} has reached the maximum version number")
        now = _now()
        for kv in versions:
            if kv.state is KeyState.ACTIVE:
                kv.transition(KeyState.RETIRED)
                kv.rotated_at = now
        new = KeyVersion(name, next_version, KeyState.ACTIVE, now, material)
        versions.append(new)
        return new

    def revoke(
        self, name: str, version: Optional[int], *, compromised: bool, reason: Optional[str]
    ) -> KeyVersion:
        kv = self.active(name) if version is None else self.get(name, version)
        kv.transition(KeyState.COMPROMISED if compromised else KeyState.REVOKED)
        kv.revoked_at = _now()
        if reason is not None:
            kv.revocation_reason = reason
        return kv

    def destroy(self, name: str, version: int) -> KeyVersion:
        kv = self.get(name, version)
        kv.transition(KeyState.DESTROYED)
        if kv.material is not None:
            kv.material.wipe()
            kv.material = None
        kv.destroyed_at = _now()
        return kv

    def delete(self, name: str) -> int:
        """Erase every version of a key and free its name. Returns the version count."""
        versions = self.versions(name)
        for kv in versions:
            if kv.material is not None:
                kv.material.wipe()
                kv.material = None
        del self._keys[name]
        return len(versions)

    def all_versions(self) -> Iterator[KeyVersion]:
        for versions in self._keys.values():
            yield from versions

    def wipe(self) -> None:
        for kv in self.all_versions():
            if kv.material is not None:
                kv.material.wipe()
