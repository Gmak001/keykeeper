"""Windows backend: DPAPI-protected master key and a user-only directory ACL."""

from __future__ import annotations

import csv
import ctypes
import logging
import os
import subprocess
from ctypes import wintypes
from pathlib import Path
from typing import Optional

from .._fs import atomic_write
from ..errors import KeyUnavailableError, StorageError

log = logging.getLogger("keyguard")

_CRYPTPROTECT_UI_FORBIDDEN = 0x1
_ENTROPY = b"keyguard/master-key/v1"
_SYSTEM_SID = "S-1-5-18"


class _Blob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


_crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

_crypt32.CryptProtectData.argtypes = [
    ctypes.POINTER(_Blob), wintypes.LPCWSTR, ctypes.POINTER(_Blob),
    ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_Blob),
]
_crypt32.CryptProtectData.restype = wintypes.BOOL
_crypt32.CryptUnprotectData.argtypes = [
    ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.POINTER(_Blob),
    ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_Blob),
]
_crypt32.CryptUnprotectData.restype = wintypes.BOOL
_kernel32.LocalFree.argtypes = [ctypes.c_void_p]
_kernel32.LocalFree.restype = ctypes.c_void_p


def _dpapi(func, data: bytes) -> bytes:
    in_buf = ctypes.create_string_buffer(data, len(data))
    ent_buf = ctypes.create_string_buffer(_ENTROPY, len(_ENTROPY))
    in_blob = _Blob(len(data), ctypes.cast(in_buf, ctypes.POINTER(ctypes.c_char)))
    ent_blob = _Blob(len(_ENTROPY), ctypes.cast(ent_buf, ctypes.POINTER(ctypes.c_char)))
    out = _Blob()
    try:
        if not func(ctypes.byref(in_blob), None, ctypes.byref(ent_blob), None, None,
                    _CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return ctypes.string_at(out.pbData, out.cbData)
        finally:
            ctypes.memset(out.pbData, 0, out.cbData)
            _kernel32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))
    finally:
        ctypes.memset(in_buf, 0, len(data))


def protect(data: bytes) -> bytes:
    return _dpapi(_crypt32.CryptProtectData, data)


def unprotect(blob: bytes) -> bytes:
    return _dpapi(_crypt32.CryptUnprotectData, blob)


class DPAPIMasterKeyStore:
    """Master key encrypted with DPAPI: only the same Windows user can decrypt it."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def __repr__(self) -> str:
        return f"DPAPIMasterKeyStore({str(self.path)!r})"

    def load(self) -> Optional[bytes]:
        try:
            blob = self.path.read_bytes()
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise StorageError(f"cannot read master key file {self.path}") from exc
        try:
            return unprotect(blob)
        except OSError:
            raise KeyUnavailableError(
                "master key cannot be unlocked by the current Windows user (DPAPI); "
                "it is corrupted or belongs to another account"
            ) from None

    def save(self, key: bytes) -> None:
        atomic_write(self.path, protect(key))


def default_storage_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return Path(base) / "keyguard"


def _system_tool(name: str) -> str:
    # Absolute path, so a planted whoami.exe/icacls.exe on PATH is never run.
    return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", name)


def _current_user_sid() -> str:
    out = subprocess.run(
        [_system_tool("whoami.exe"), "/user", "/fo", "csv", "/nh"],
        capture_output=True, text=True, check=True, timeout=15,
    ).stdout
    sid = next(csv.reader([out.strip()]))[1]
    if not sid.startswith("S-1-"):
        raise ValueError("unexpected whoami output")
    return sid


def harden_directory(directory: Path) -> None:
    """Remove inherited ACEs; grant full control to the current user and SYSTEM only."""
    try:
        sid = _current_user_sid()
        subprocess.run(
            [_system_tool("icacls.exe"), str(directory), "/inheritance:r", "/grant:r",
             f"*{sid}:(OI)(CI)F", f"*{_SYSTEM_SID}:(OI)(CI)F"],
            capture_output=True, check=True, timeout=15,
        )
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        log.warning(
            "could not restrict the ACL of %s to the current user; "
            "the master key is still protected by DPAPI", directory,
        )


def prepare_directory(directory: Path, *, create: bool) -> None:
    if directory.is_dir():
        return
    if directory.exists():
        raise StorageError(f"{directory} exists but is not a directory")
    if not create:
        raise StorageError(f"key storage directory {directory} does not exist")
    directory.mkdir(parents=True)
    harden_directory(directory)
