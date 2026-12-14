"""keykeeper: simple, secure key management."""

import logging

from .api import KeyManager
from .domain import KeyState, KeyVersionInfo
from .errors import (
    AuthenticationError,
    InvalidCiphertextError,
    InvalidTokenWarning,
    KeyCompromisedError,
    KeyExistsWarning,
    KeyKeeperError,
    KeyKeeperWarning,
    KeyNotFoundError,
    KeyRevokedError,
    KeyStateError,
    KeyUnavailableError,
    OldKeyVersionWarning,
    StorageError,
    UnsupportedKeyVersionError,
)
from .platform import MasterKeyStore

__version__ = "0.2.1"

# silent unless the app configures logging
logging.getLogger("keykeeper").addHandler(logging.NullHandler())

__all__ = [
    "KeyManager",
    "KeyState",
    "KeyVersionInfo",
    "MasterKeyStore",
    "KeyKeeperError",
    "KeyNotFoundError",
    "KeyRevokedError",
    "KeyCompromisedError",
    "KeyUnavailableError",
    "KeyStateError",
    "InvalidCiphertextError",
    "AuthenticationError",
    "UnsupportedKeyVersionError",
    "StorageError",
    "KeyKeeperWarning",
    "OldKeyVersionWarning",
    "KeyExistsWarning",
    "InvalidTokenWarning",
]
