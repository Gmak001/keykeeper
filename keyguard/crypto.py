"""AES-256-GCM encryption and the ciphertext envelope format.

Envelope layout (integers are big-endian). The whole header is passed to
AES-GCM as associated data, so any change to it fails authentication.

    magic     2 bytes   b"KG"
    format    1 byte    0x01
    content   1 byte    0 = bytes, 1 = UTF-8 text (decrypt returns the same type)
    name_len  1 byte    length of the UTF-8 key name (1-64)
    name      n bytes   key name
    version   4 bytes   key version
    nonce    12 bytes   random, fresh for every encryption
    body      rest      ciphertext followed by the 16-byte GCM tag
"""

from __future__ import annotations

import base64
import os
import struct
from dataclasses import dataclass
from typing import Optional, Union

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import AuthenticationError, InvalidCiphertextError

KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16
MAX_NAME_BYTES = 64

_MAGIC = b"KG"
_FORMAT = 1
_PREFIX = struct.Struct(">2sBBB")
_VERSION = struct.Struct(">I")
_BLOB_HEADER = b"KGR\x01"
_CONTENT_BYTES = 0
_CONTENT_TEXT = 1

BytesLike = Union[bytes, bytearray, memoryview]
Data = Union[str, bytes, bytearray, memoryview]


class KeyMaterial:
    """Raw key bytes, kept out of reach of accidental exposure.

    It has no __dict__, prints as redacted, and refuses pickling and copying.
    It is internal: the public API never returns one.
    """

    __slots__ = ("_key",)

    def __init__(self, key: bytes) -> None:
        if len(key) != KEY_SIZE:
            raise ValueError("key material must be 32 bytes")
        self._key = bytearray(key)

    @classmethod
    def generate(cls) -> "KeyMaterial":
        # AESGCM.generate_key draws from os.urandom (the OS CSPRNG).
        return cls(AESGCM.generate_key(bit_length=256))

    def encrypt(self, nonce: bytes, data: bytes, aad: bytes) -> bytes:
        return AESGCM(bytes(self._key)).encrypt(nonce, data, aad)

    def decrypt(self, nonce: bytes, data: bytes, aad: bytes) -> bytes:
        try:
            return AESGCM(bytes(self._key)).decrypt(nonce, data, aad)
        except InvalidTag:
            raise AuthenticationError(
                "ciphertext failed authentication: it was altered, or the key "
                "or associated data does not match"
            ) from None

    def export_for_storage(self) -> bytes:
        """Raw bytes, for the storage layer to persist under encryption only."""
        return bytes(self._key)

    def wipe(self) -> None:
        """Best-effort zeroing. Python may still hold transient copies."""
        self._key[:] = bytes(len(self._key))
        del self._key[:]

    def __repr__(self) -> str:
        return "KeyMaterial(<redacted>)"

    __str__ = __repr__

    def __reduce_ex__(self, protocol):
        raise TypeError("key material cannot be pickled or copied")


@dataclass(frozen=True)
class Envelope:
    key_name: str
    key_version: int
    is_text: bool
    nonce: bytes
    header: bytes
    body: bytes


def _as_bytes(value: object, what: str) -> bytes:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"{what} must be bytes-like, not {type(value).__name__}")


def _as_data(value: object, what: str) -> bytes:
    """Accept text (encoded as UTF-8) or bytes."""
    if isinstance(value, str):
        return value.encode("utf-8")
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"{what} must be str or bytes, not {type(value).__name__}")


def _aad(associated_data: Optional[Data]) -> bytes:
    return b"" if associated_data is None else _as_data(associated_data, "associated_data")


def seal(
    material: KeyMaterial,
    key_name: str,
    key_version: int,
    plaintext: Data,
    associated_data: Optional[Data] = None,
) -> bytes:
    content = _CONTENT_TEXT if isinstance(plaintext, str) else _CONTENT_BYTES
    data = _as_data(plaintext, "plaintext")
    aad = _aad(associated_data)
    name = key_name.encode("utf-8")
    nonce = os.urandom(NONCE_SIZE)
    header = (
        _PREFIX.pack(_MAGIC, _FORMAT, content, len(name)) + name + _VERSION.pack(key_version) + nonce
    )
    return header + material.encrypt(nonce, data, header + aad)


def to_token(ciphertext: bytes) -> str:
    """Raw envelope -> printable token (URL-safe base64, no padding)."""
    return base64.urlsafe_b64encode(ciphertext).rstrip(b"=").decode("ascii")


def from_token(token: Union[str, BytesLike]) -> bytes:
    """Printable token -> raw envelope. Raw bytes are accepted as-is."""
    if not isinstance(token, str):
        return _as_bytes(token, "token")
    try:
        return base64.b64decode(token + "=" * (-len(token) % 4), altchars=b"-_", validate=True)
    except (ValueError, UnicodeEncodeError):
        raise InvalidCiphertextError("not a keyguard token") from None


def parse_envelope(ciphertext: Union[str, BytesLike]) -> Envelope:
    data = from_token(ciphertext)
    if len(data) < _PREFIX.size:
        raise InvalidCiphertextError("ciphertext is too short")
    magic, fmt, content, name_len = _PREFIX.unpack_from(data)
    if magic != _MAGIC:
        raise InvalidCiphertextError("not a keyguard ciphertext")
    if fmt != _FORMAT:
        raise InvalidCiphertextError(f"unsupported ciphertext format {fmt}")
    if content not in (_CONTENT_BYTES, _CONTENT_TEXT) or not 1 <= name_len <= MAX_NAME_BYTES:
        raise InvalidCiphertextError("ciphertext header is malformed")
    name_end = _PREFIX.size + name_len
    header_len = name_end + _VERSION.size + NONCE_SIZE
    if len(data) < header_len + TAG_SIZE:
        raise InvalidCiphertextError("ciphertext is too short")
    try:
        name = data[_PREFIX.size:name_end].decode("utf-8")
    except UnicodeDecodeError:
        raise InvalidCiphertextError("ciphertext header is malformed") from None
    (version,) = _VERSION.unpack_from(data, name_end)
    return Envelope(
        key_name=name,
        key_version=version,
        is_text=content == _CONTENT_TEXT,
        nonce=data[header_len - NONCE_SIZE:header_len],
        header=data[:header_len],
        body=data[header_len:],
    )


def open_envelope(
    material: KeyMaterial, envelope: Envelope, associated_data: Optional[Data] = None
) -> Union[str, bytes]:
    """Return str if a str was encrypted, bytes if bytes were."""
    data = material.decrypt(envelope.nonce, envelope.body, envelope.header + _aad(associated_data))
    if not envelope.is_text:
        return data
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise InvalidCiphertextError("ciphertext text content is not valid UTF-8") from None


def seal_blob(material: KeyMaterial, data: bytes) -> bytes:
    """Encrypt the keyring file under the master key."""
    nonce = os.urandom(NONCE_SIZE)
    return _BLOB_HEADER + nonce + material.encrypt(nonce, data, _BLOB_HEADER)


def open_blob(material: KeyMaterial, blob: bytes) -> bytes:
    start = len(_BLOB_HEADER)
    if len(blob) < start + NONCE_SIZE + TAG_SIZE or not blob.startswith(_BLOB_HEADER):
        raise InvalidCiphertextError("not a keyguard keyring file")
    nonce = blob[start:start + NONCE_SIZE]
    return material.decrypt(nonce, blob[start + NONCE_SIZE:], _BLOB_HEADER)
