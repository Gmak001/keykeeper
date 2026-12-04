"""Exceptions raised by keykeeper."""


class KeyKeeperError(Exception):
    """Base class for every keykeeper error."""


class KeyNotFoundError(KeyKeeperError):
    """No key with the requested name exists."""


class KeyRevokedError(KeyKeeperError):
    """The key version is revoked, or the key has no active version to encrypt with."""


class KeyCompromisedError(KeyRevokedError):
    """The key version is marked compromised; decryption needs explicit opt-in."""


class KeyKeeperWarning(UserWarning):
    """Shown in place of an error. `error` is the error type, for example KeyNotFoundError."""

    error: type = Exception


class OldKeyVersionWarning(KeyKeeperWarning):
    """decrypt() got a token made with an old key version; nothing was decrypted."""


class KeyUnavailableError(KeyKeeperError):
    """Key was destroyed, or the master key cannot be unlocked."""


class KeyStateError(KeyKeeperError):
    """The requested lifecycle change is not allowed from the key's current state."""


class InvalidCiphertextError(KeyKeeperError):
    """The input is not a well-formed keykeeper ciphertext."""


class AuthenticationError(KeyKeeperError):
    """Token was altered, or the wrong key or associated data was used."""


class UnsupportedKeyVersionError(KeyKeeperError):
    """The ciphertext refers to a key version this keyring does not contain."""


class InvalidTokenWarning(KeyKeeperWarning):
    """The token could not be opened: it was changed, or the key or associated data does not match."""


class KeyExistsWarning(KeyKeeperWarning):
    """create_key() was called for a key that already exists; the existing key is kept."""


class StorageError(KeyKeeperError):
    """Key storage is missing, corrupted, insecure, or could not be read or written."""
