"""Exceptions raised by keyguard."""


class KeyGuardError(Exception):
    """Base class for every keyguard error."""


class KeyNotFoundError(KeyGuardError):
    """No key with the requested name exists."""


class KeyRevokedError(KeyGuardError):
    """The key version is revoked, or the key has no active version to encrypt with."""


class KeyCompromisedError(KeyRevokedError):
    """The key version is marked compromised; decryption needs explicit opt-in."""


class KeyGuardWarning(UserWarning):
    """Shown instead of raising; `error` holds the type of the problem, e.g. KeyNotFoundError."""

    error: type = Exception


class OldKeyVersionWarning(KeyGuardWarning):
    """decrypt() got a token made with an old key version; nothing was decrypted."""


class KeyUnavailableError(KeyGuardError):
    """Key was destroyed, or the master key cannot be unlocked."""


class KeyStateError(KeyGuardError):
    """The requested lifecycle change is not allowed from the key's current state."""


class InvalidCiphertextError(KeyGuardError):
    """The input is not a well-formed keyguard ciphertext."""


class AuthenticationError(KeyGuardError):
    """Token was altered, or the wrong key or associated data was used."""


class UnsupportedKeyVersionError(KeyGuardError):
    """The ciphertext refers to a key version this keyring does not contain."""


class InvalidTokenWarning(KeyGuardWarning):
    """The token could not be opened: it was changed, or the key or associated data does not match."""


class KeyExistsWarning(KeyGuardWarning):
    """create_key() was called for a key that already exists; the existing key is kept."""


class StorageError(KeyGuardError):
    """Key storage is missing, corrupted, insecure, or could not be read or written."""
