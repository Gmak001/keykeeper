"""keyguard: key management with AES-256-GCM, rotation, revocation and OS-protected storage."""

from .api import KeyManager
from .domain import KeyState, KeyVersionInfo
from .errors import (
    AuthenticationError,
    InvalidCiphertextError,
    KeyCompromisedError,
    KeyGuardError,
    KeyNotFoundError,
    KeyRevokedError,
    KeyStateError,
    KeyUnavailableError,
    OldKeyVersionWarning,
    StorageError,
    UnsupportedKeyVersionError,
)
from .platform import MasterKeyStore

__version__ = "0.1.0"

__all__ = [
    "KeyManager",
    "KeyState",
    "KeyVersionInfo",
    "MasterKeyStore",
    "KeyGuardError",
    "KeyNotFoundError",
    "KeyRevokedError",
    "KeyCompromisedError",
    "KeyUnavailableError",
    "KeyStateError",
    "InvalidCiphertextError",
    "AuthenticationError",
    "UnsupportedKeyVersionError",
    "StorageError",
    "OldKeyVersionWarning",
]
