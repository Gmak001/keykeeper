"""keyguard: simple, secure key management."""

import logging

from .api import KeyManager
from .domain import KeyState, KeyVersionInfo
from .errors import (
    AuthenticationError,
    InvalidCiphertextError,
    InvalidTokenWarning,
    KeyCompromisedError,
    KeyExistsWarning,
    KeyGuardError,
    KeyGuardWarning,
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

# silent unless the app configures logging
logging.getLogger("keyguard").addHandler(logging.NullHandler())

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
    "KeyGuardWarning",
    "OldKeyVersionWarning",
    "KeyExistsWarning",
    "InvalidTokenWarning",
]
