"""Exceptions raised by keyguard.

Messages may name a key and a version number. They never contain key material.
"""


class KeyGuardError(Exception):
    """Base class for every keyguard error."""


class KeyNotFoundError(KeyGuardError):
    """No key with the requested name exists."""


class KeyRevokedError(KeyGuardError):
    """The key version is revoked, or the key has no active version to encrypt with."""


class KeyCompromisedError(KeyRevokedError):
    """The key version is marked compromised; decryption needs explicit opt-in."""


class KeyUnavailableError(KeyGuardError):
    """Key material cannot be used: it was destroyed, or the master key cannot be unlocked."""


class KeyStateError(KeyGuardError):
    """The requested lifecycle change is not allowed from the key's current state."""


class InvalidCiphertextError(KeyGuardError):
    """The input is not a well-formed keyguard ciphertext."""


class AuthenticationError(KeyGuardError):
    """The ciphertext failed authentication: it was altered, or the wrong key or associated data was used."""


class UnsupportedKeyVersionError(KeyGuardError):
    """The ciphertext refers to a key version this keyring does not contain."""


class OldKeyVersionWarning(UserWarning):
    """Data was decrypted with an old key version and should be re-encrypted."""


class StorageError(KeyGuardError):
    """Key storage is missing, corrupted, insecure, or could not be read or written."""
