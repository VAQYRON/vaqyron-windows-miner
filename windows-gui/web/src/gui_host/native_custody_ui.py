"""Native Windows out-of-WebView wallet self-custody UI and dedicated custody pipe client.

Security invariants:
- Communicates EXCLUSIVELY with ``\\\\.\\pipe\\VAQYRON-testnet-gui-broker-CoreOwner-Custody``.
- Secrets (private keys, recovery descriptors, passphrases, Windows credentials) NEVER enter
  the WebView HTTP bridge, logs, telemetry, or command-line arguments.
- All user-selected encrypted backup/restore file I/O executes strictly under the authenticated
  user's own OS permissions (never by the privileged CoreOwner service), blocking unauthorized
  overwrites, reparse-point/symlink abuse, and access to protected runtime directories.
- All Win32 ctypes calls define explicit pointer-sized argtypes and restype for Windows x64 safety.
- Genuine Windows user reauthentication via ``CredUIPromptForWindowsCredentialsW`` +
  ``CredUnPackAuthenticationBufferW`` and server-side ``LogonUserW`` verification.
- Clearly distinguishes individual address private keys from wallet-wide extended private keys.
"""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes as wintypes
import hashlib
import json
import os
import secrets
import threading
import time
from pathlib import Path, PureWindowsPath
from typing import Any, Callable

from gui_backend.gui_broker import (
    GUI_BROKER_PIPE_NAME,
    GuiBrokerError,
    win32_gui_pipe_client_exchange,
)

CUSTODY_PIPE_NAME = GUI_BROKER_PIPE_NAME + "-CoreOwner-Custody"
MAX_ENCRYPTED_ENVELOPE_BYTES = 8 * 1024 * 1024
MAX_CUSTODY_FRAME_OVERHEAD_BYTES = 64 * 1024
# Base64 expands envelope bytes by 4/3; add 64 KiB for JSON framing & metadata.
MAX_CUSTODY_MESSAGE_BYTES = (
    ((MAX_ENCRYPTED_ENVELOPE_BYTES + 2) // 3) * 4 + MAX_CUSTODY_FRAME_OVERHEAD_BYTES
)
MIN_PASSPHRASE_LENGTH = 12
ENCRYPTED_BACKUP_MAGIC = "VAQYRON-ENCRYPTED-WALLET-BACKUP-V1"

CUSTODY_ACTIONS = frozenset(
    {
        "export_private_key",
        "export_descriptors",
        "import",
        "encrypted_backup",
        "encrypted_restore",
        "send_vqrn",
    }
)

# Win32 file/handle constants
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
_INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF
_FILE_ATTRIBUTE_DIRECTORY = 0x00000010
_FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
_FILE_ATTRIBUTE_NORMAL = 0x00000080
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_FILE_TYPE_DISK = 0x0001
_GENERIC_READ = 0x80000000
_GENERIC_WRITE = 0x40000000
_FILE_SHARE_READ = 0x00000001
_CREATE_NEW = 1
_OPEN_EXISTING = 3


class UserBackupPathError(ValueError):
    """Raised when a user-selected backup/restore path violates safety invariants."""


# ---------------------------------------------------------------------------
# Hardened User-Context Encrypted Backup/Restore File I/O (x64-safe Win32)
# ---------------------------------------------------------------------------
class _BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("dwFileAttributes", wintypes.DWORD),
        ("ftCreationTime", wintypes.FILETIME),
        ("ftLastAccessTime", wintypes.FILETIME),
        ("ftLastWriteTime", wintypes.FILETIME),
        ("dwVolumeSerialNumber", wintypes.DWORD),
        ("nFileSizeHigh", wintypes.DWORD),
        ("nFileSizeLow", wintypes.DWORD),
        ("nNumberOfLinks", wintypes.DWORD),
        ("nFileIndexHigh", wintypes.DWORD),
        ("nFileIndexLow", wintypes.DWORD),
    ]


def _win32_kernel32() -> ctypes.WinDLL:
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    k.GetModuleHandleW.restype = wintypes.HMODULE
    k.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
    k.GetFileAttributesW.restype = wintypes.DWORD
    k.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    k.CreateFileW.restype = wintypes.HANDLE
    k.GetFileType.argtypes = [wintypes.HANDLE]
    k.GetFileType.restype = wintypes.DWORD
    k.GetFileInformationByHandle.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_BY_HANDLE_FILE_INFORMATION),
    ]
    k.GetFileInformationByHandle.restype = wintypes.BOOL
    k.WriteFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    k.WriteFile.restype = wintypes.BOOL
    k.ReadFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    k.ReadFile.restype = wintypes.BOOL
    k.FlushFileBuffers.argtypes = [wintypes.HANDLE]
    k.FlushFileBuffers.restype = wintypes.BOOL
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    k.CloseHandle.restype = wintypes.BOOL
    return k


def _protected_runtime_roots() -> tuple[PureWindowsPath, ...]:
    roots: list[PureWindowsPath] = []
    for env_key, sub in (
        ("ProgramData", "VAQYRON"),
        ("ProgramFiles", "VAQYRON"),
        ("ProgramFiles(x86)", "VAQYRON"),
        ("SystemRoot", None),
        ("WINDIR", None),
    ):
        val = os.environ.get(env_key)
        if val:
            base = PureWindowsPath(val)
            roots.append(base / sub if sub else base)
    # Also protect the running VAQYRON runtime installation root
    try:
        runtime_root = Path(__file__).resolve().parents[3]
        roots.append(PureWindowsPath(str(runtime_root)))
    except Exception:
        pass
    # Static canonical fallbacks
    roots.extend(
        [
            PureWindowsPath(r"C:\ProgramData\VAQYRON"),
            PureWindowsPath(r"C:\Program Files\VAQYRON"),
            PureWindowsPath(r"C:\Program Files (x86)\VAQYRON"),
            PureWindowsPath(r"C:\Windows"),
        ]
    )
    return tuple(roots)


def _is_under_root(candidate: PureWindowsPath, root: PureWindowsPath) -> bool:
    c_parts = tuple(p.casefold() for p in candidate.parts)
    r_parts = tuple(p.casefold() for p in root.parts)
    return len(c_parts) >= len(r_parts) and c_parts[: len(r_parts)] == r_parts


def validate_user_backup_path(raw_path: str | Path) -> Path:
    """Validate a user-selected backup/restore path against traversal, protected roots, and reparse points."""
    text = str(raw_path).strip()
    if not text or len(text) > 260 or any(ord(ch) < 32 for ch in text):
        raise UserBackupPathError("Invalid backup file path")
    if text.startswith("\\\\"):
        raise UserBackupPathError("UNC and device paths are not permitted")
    win_path = PureWindowsPath(text)
    if not win_path.is_absolute() or not win_path.drive or ".." in win_path.parts:
        raise UserBackupPathError("Backup path must be a normalized local absolute path without '..'")

    for protected in _protected_runtime_roots():
        if _is_under_root(win_path, protected):
            raise UserBackupPathError("Access to protected VAQYRON runtime or OS directories is prohibited")

    if os.name == "nt":
        k = _win32_kernel32()
        # Check target and every existing ancestor for reparse points (symlinks, junctions, mount points)
        to_check = [win_path] + list(win_path.parents)
        for p in to_check:
            attrs = int(k.GetFileAttributesW(str(p)))
            if attrs != _INVALID_FILE_ATTRIBUTES and (attrs & _FILE_ATTRIBUTE_REPARSE_POINT):
                raise UserBackupPathError("Reparse points, symbolic links, and junctions are rejected")

    return Path(str(win_path))


def write_user_encrypted_backup_file(path: str | Path, encrypted_bytes: bytes) -> dict[str, Any]:
    """Write encrypted wallet backup under user permissions with FlushFileBuffers, disk readback, and SHA-256 verification."""
    if os.name != "nt":
        raise UserBackupPathError("Windows user-context backup file I/O requires Windows")
    if type(encrypted_bytes) is not bytes or not encrypted_bytes or len(encrypted_bytes) > MAX_ENCRYPTED_ENVELOPE_BYTES:
        raise UserBackupPathError("Encrypted backup payload size is invalid")
    target = validate_user_backup_path(path)
    if not target.parent.is_dir():
        raise UserBackupPathError("Destination directory does not exist")

    expected_sha256 = hashlib.sha256(encrypted_bytes).hexdigest()
    k = _win32_kernel32()
    # CREATE_NEW prevents unauthorized overwrite; FILE_FLAG_OPEN_REPARSE_POINT never follows symlinks.
    handle = k.CreateFileW(
        str(target),
        _GENERIC_WRITE,
        0,
        None,
        _CREATE_NEW,
        _FILE_ATTRIBUTE_NORMAL | _FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle in (None, 0, -1, _INVALID_HANDLE_VALUE):
        err = ctypes.get_last_error()
        if err == 80:  # ERROR_FILE_EXISTS
            raise UserBackupPathError("Destination file already exists; refusing to overwrite existing file")
        raise UserBackupPathError(f"Unable to create user backup file (Win32 error {err})")

    try:
        if k.GetFileType(handle) != _FILE_TYPE_DISK:
            raise UserBackupPathError("Destination is not a regular disk file")
        info = _BY_HANDLE_FILE_INFORMATION()
        if not k.GetFileInformationByHandle(handle, ctypes.byref(info)):
            raise UserBackupPathError("Unable to inspect destination file handle")
        if (
            (info.dwFileAttributes & _FILE_ATTRIBUTE_REPARSE_POINT)
            or (info.dwFileAttributes & _FILE_ATTRIBUTE_DIRECTORY)
            or info.nNumberOfLinks != 1
        ):
            raise UserBackupPathError("Unsafe destination file attributes or link count")

        offset = 0
        total = len(encrypted_bytes)
        while offset < total:
            chunk = encrypted_bytes[offset:]
            buf = ctypes.create_string_buffer(chunk, len(chunk))
            written = wintypes.DWORD(0)
            if not k.WriteFile(handle, buf, len(chunk), ctypes.byref(written), None) or written.value <= 0:
                raise UserBackupPathError(f"Failed writing encrypted backup (Win32 error {ctypes.get_last_error()})")
            offset += int(written.value)
        if not k.FlushFileBuffers(handle):
            raise UserBackupPathError(f"FlushFileBuffers failed for encrypted backup (Win32 error {ctypes.get_last_error()})")
    finally:
        k.CloseHandle(handle)

    # Read back actual written file from disk and compare SHA-256 before reporting success
    readback = read_user_encrypted_backup_file(target, max_bytes=MAX_ENCRYPTED_ENVELOPE_BYTES)
    actual_sha256 = hashlib.sha256(readback).hexdigest()
    if len(readback) != len(encrypted_bytes) or not secrets.compare_digest(actual_sha256, expected_sha256):
        raise UserBackupPathError("Encrypted backup disk readback SHA-256 verification failed")

    return {
        "destination": str(target),
        "size_bytes": len(readback),
        "sha256": actual_sha256,
        "flushed": True,
        "readback_verified": True,
    }


def read_user_encrypted_backup_file(path: str | Path, *, max_bytes: int = MAX_ENCRYPTED_ENVELOPE_BYTES) -> bytes:
    """Read an encrypted wallet backup file under the authenticated user's permissions without reparse abuse."""
    if os.name != "nt":
        raise UserBackupPathError("Windows user-context backup file I/O requires Windows")
    target = validate_user_backup_path(path)
    k = _win32_kernel32()
    handle = k.CreateFileW(
        str(target),
        _GENERIC_READ,
        _FILE_SHARE_READ,
        None,
        _OPEN_EXISTING,
        _FILE_ATTRIBUTE_NORMAL | _FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle in (None, 0, -1, _INVALID_HANDLE_VALUE):
        raise UserBackupPathError(f"Unable to open backup file (Win32 error {ctypes.get_last_error()})")

    try:
        if k.GetFileType(handle) != _FILE_TYPE_DISK:
            raise UserBackupPathError("Backup source is not a regular disk file")
        info = _BY_HANDLE_FILE_INFORMATION()
        if not k.GetFileInformationByHandle(handle, ctypes.byref(info)):
            raise UserBackupPathError("Unable to inspect backup file handle")
        if (
            (info.dwFileAttributes & _FILE_ATTRIBUTE_REPARSE_POINT)
            or (info.dwFileAttributes & _FILE_ATTRIBUTE_DIRECTORY)
            or info.nNumberOfLinks != 1
        ):
            raise UserBackupPathError("Reparse points, directories, and multi-linked files are rejected")
        size = (int(info.nFileSizeHigh) << 32) | int(info.nFileSizeLow)
        if size <= 0 or size > max_bytes:
            raise UserBackupPathError("Backup file size is empty or exceeds safety limit")

        accum = bytearray()
        while len(accum) < size:
            to_read = min(65536, size - len(accum))
            buf = ctypes.create_string_buffer(to_read)
            got = wintypes.DWORD(0)
            if not k.ReadFile(handle, buf, to_read, ctypes.byref(got), None):
                raise UserBackupPathError(f"Failed reading backup file (Win32 error {ctypes.get_last_error()})")
            if got.value == 0:
                break
            accum.extend(buf.raw[: int(got.value)])
        data = bytes(accum)
    finally:
        k.CloseHandle(handle)

    # Pre-validate envelope magic before transmitting to CoreOwner
    try:
        env = json.loads(data.decode("ascii"))
    except Exception as exc:
        raise UserBackupPathError("Selected file is not a valid VAQYRON encrypted backup") from exc
    if type(env) is not dict or env.get("magic") != ENCRYPTED_BACKUP_MAGIC:
        raise UserBackupPathError("Selected file header does not match VAQYRON encrypted backup format")
    return data


class NativeCustodyClient:
    """Dedicated local client for the CoreOwner-Custody named pipe."""

    def __init__(
        self,
        *,
        installation_id: str,
        pipe_name: str = CUSTODY_PIPE_NAME,
        timeout_seconds: float = 15.0,
        exchange_fn: Callable[..., bytes] | None = None,
    ) -> None:
        self._installation_id = installation_id
        self._pipe_name = pipe_name
        self._timeout_seconds = float(timeout_seconds)
        self._exchange = exchange_fn or win32_gui_pipe_client_exchange
        self._lock = threading.Lock()

    def _send(self, payload: dict[str, Any]) -> dict[str, Any]:
        req = dict(payload)
        req["installation_id"] = self._installation_id
        raw = json.dumps(req, separators=(",", ":"), allow_nan=False).encode("utf-8")
        with self._lock:
            resp = self._exchange(
                self._pipe_name,
                raw,
                timeout_seconds=self._timeout_seconds,
                max_response_bytes=MAX_CUSTODY_MESSAGE_BYTES,
            )
        return json.loads(resp.decode("ascii"))

    def capabilities(self) -> dict[str, Any]:
        return self._send({"operation": "custody_capabilities"})

    def new_receiving_address(self) -> dict[str, Any]:
        return self._send({"operation": "custody_new_receiving_address"})

    def address_history(self) -> dict[str, Any]:
        return self._send({"operation": "custody_address_history"})

    def transaction_status(self, txid: str) -> dict[str, Any]:
        return self._send({"operation": "custody_tx_status", "txid": txid})

    def send_preview(
        self,
        *,
        recipient_address: str,
        amount_vqrn: str | int | float | None = None,
        send_max: bool = False,
    ) -> dict[str, Any]:
        return self._send(
            {
                "operation": "custody_send_preview",
                "recipient_address": recipient_address,
                "amount_vqrn": amount_vqrn,
                "send_max": bool(send_max),
            }
        )

    def request_challenge(self, target_operation: str) -> dict[str, Any]:
        return self._send(
            {
                "operation": "custody_request_challenge",
                "target_operation": target_operation,
            }
        )

    def execute_sensitive(
        self,
        operation: str,
        *,
        challenge_id: str,
        acknowledged_warning: bool,
        reauth_username: str,
        reauth_domain: str,
        reauth_password: str,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "operation": operation,
            "challenge_id": challenge_id,
            "acknowledged_warning": bool(acknowledged_warning),
            "reauth_username": reauth_username,
            "reauth_domain": reauth_domain,
            "reauth_password": reauth_password,
        }
        if extra:
            payload.update(extra)
        return self._send(payload)


# ---------------------------------------------------------------------------
# Native Win32 Dialog Helpers (Explicit pointer-sized x64 ctypes signatures)
# ---------------------------------------------------------------------------
_WNDPROC_TYPE = ctypes.WINFUNCTYPE(
    ctypes.c_ssize_t,
    wintypes.HWND,
    wintypes.UINT,
    wintypes.WPARAM,
    wintypes.LPARAM,
)


class _WNDCLASSEXW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.UINT),
        ("style", wintypes.UINT),
        ("lpfnWndProc", _WNDPROC_TYPE),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wintypes.HINSTANCE),
        ("hIcon", wintypes.HICON),
        ("hCursor", wintypes.HICON),
        ("hbrBackground", wintypes.HBRUSH),
        ("lpszMenuName", wintypes.LPCWSTR),
        ("lpszClassName", wintypes.LPCWSTR),
        ("hIconSm", wintypes.HICON),
    ]


class _MSG(ctypes.Structure):
    _fields_ = [
        ("hwnd", wintypes.HWND),
        ("message", wintypes.UINT),
        ("wParam", wintypes.WPARAM),
        ("lParam", wintypes.LPARAM),
        ("time", wintypes.DWORD),
        ("pt", wintypes.POINT),
    ]


def _win32_user32() -> ctypes.WinDLL:
    u = ctypes.WinDLL("user32", use_last_error=True)
    u.MessageBoxW.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.UINT]
    u.MessageBoxW.restype = ctypes.c_int
    u.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    u.DefWindowProcW.restype = ctypes.c_ssize_t
    u.RegisterClassExW.argtypes = [ctypes.POINTER(_WNDCLASSEXW)]
    u.RegisterClassExW.restype = wintypes.ATOM
    u.UnregisterClassW.argtypes = [wintypes.LPCWSTR, wintypes.HINSTANCE]
    u.UnregisterClassW.restype = wintypes.BOOL
    u.CreateWindowExW.argtypes = [
        wintypes.DWORD,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.HWND,
        wintypes.HMENU,
        wintypes.HINSTANCE,
        wintypes.LPVOID,
    ]
    u.CreateWindowExW.restype = wintypes.HWND
    u.DestroyWindow.argtypes = [wintypes.HWND]
    u.DestroyWindow.restype = wintypes.BOOL
    u.GetWindowTextLengthW.argtypes = [wintypes.HWND]
    u.GetWindowTextLengthW.restype = ctypes.c_int
    u.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    u.GetWindowTextW.restype = ctypes.c_int
    u.SetFocus.argtypes = [wintypes.HWND]
    u.SetFocus.restype = wintypes.HWND
    u.GetMessageW.argtypes = [ctypes.POINTER(_MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
    u.GetMessageW.restype = ctypes.c_int
    u.TranslateMessage.argtypes = [ctypes.POINTER(_MSG)]
    u.TranslateMessage.restype = wintypes.BOOL
    u.DispatchMessageW.argtypes = [ctypes.POINTER(_MSG)]
    u.DispatchMessageW.restype = ctypes.c_ssize_t
    u.PostQuitMessage.argtypes = [ctypes.c_int]
    u.PostQuitMessage.restype = None
    return u


def _win32_message_box(title: str, text: str, flags: int) -> int:
    user32 = _win32_user32()
    return int(user32.MessageBoxW(None, text, title, flags))


def prompt_warning_ack(title: str, body: str) -> bool:
    MB_YESNO = 0x00000004
    MB_ICONWARNING = 0x00000030
    MB_DEFBUTTON2 = 0x00000100
    MB_TOPMOST = 0x00040000
    IDYES = 6
    return _win32_message_box(title, body, MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_TOPMOST) == IDYES


def show_info(title: str, body: str) -> None:
    _win32_message_box(title, body, 0x00000040 | 0x00040000)


def show_error(title: str, body: str) -> None:
    _win32_message_box(title, body, 0x00000010 | 0x00040000)


def prompt_windows_reauth(caption: str, message: str) -> tuple[str, str, str] | None:
    """Prompt genuine Windows Security credentials via CredUIPromptForWindowsCredentialsW."""
    if os.name != "nt":
        return None

    class _CREDUI_INFOW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("hwndParent", wintypes.HWND),
            ("pszMessageText", wintypes.LPCWSTR),
            ("pszCaptionText", wintypes.LPCWSTR),
            ("hbmBanner", wintypes.HBITMAP),
        ]

    credui = ctypes.WinDLL("credui", use_last_error=True)
    ole32 = ctypes.WinDLL("ole32", use_last_error=True)

    credui.CredUIPromptForWindowsCredentialsW.argtypes = [
        ctypes.POINTER(_CREDUI_INFOW),
        wintypes.DWORD,
        ctypes.POINTER(wintypes.ULONG),
        ctypes.c_void_p,
        wintypes.ULONG,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
        ctypes.POINTER(wintypes.BOOL),
        wintypes.DWORD,
    ]
    credui.CredUIPromptForWindowsCredentialsW.restype = wintypes.DWORD
    credui.CredUnPackAuthenticationBufferW.argtypes = [
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    credui.CredUnPackAuthenticationBufferW.restype = wintypes.BOOL
    ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
    ole32.CoTaskMemFree.restype = None

    info = _CREDUI_INFOW()
    info.cbSize = ctypes.sizeof(_CREDUI_INFOW)
    info.hwndParent = None
    info.pszMessageText = message
    info.pszCaptionText = caption
    info.hbmBanner = None

    auth_pkg = wintypes.ULONG(0)
    out_buf = ctypes.c_void_p()
    out_size = wintypes.ULONG(0)
    save = wintypes.BOOL(False)
    CREDUIWIN_GENERIC = 0x00000001

    rc = credui.CredUIPromptForWindowsCredentialsW(
        ctypes.byref(info),
        0,
        ctypes.byref(auth_pkg),
        None,
        0,
        ctypes.byref(out_buf),
        ctypes.byref(out_size),
        ctypes.byref(save),
        CREDUIWIN_GENERIC,
    )
    if rc != 0 or not out_buf.value:
        return None

    try:
        u_len = wintypes.DWORD(256)
        d_len = wintypes.DWORD(256)
        p_len = wintypes.DWORD(256)
        u_buf = ctypes.create_unicode_buffer(u_len.value)
        d_buf = ctypes.create_unicode_buffer(d_len.value)
        p_buf = ctypes.create_unicode_buffer(p_len.value)
        ok = credui.CredUnPackAuthenticationBufferW(
            0,
            out_buf,
            out_size,
            u_buf,
            ctypes.byref(u_len),
            d_buf,
            ctypes.byref(d_len),
            p_buf,
            ctypes.byref(p_len),
        )
        if not ok:
            return None
        raw_user = u_buf.value
        domain = d_buf.value
        password = p_buf.value
        if "\\" in raw_user and not domain:
            domain, raw_user = raw_user.split("\\", 1)
        return raw_user, domain or ".", password
    finally:
        if out_buf.value:
            ctypes.memset(out_buf, 0, int(out_size.value))
            ole32.CoTaskMemFree(out_buf)


def _win32_file_dialog(*, save: bool, title: str, default_ext: str, file_filter: str) -> str | None:
    class _OPENFILENAMEW(ctypes.Structure):
        _fields_ = [
            ("lStructSize", wintypes.DWORD),
            ("hwndOwner", wintypes.HWND),
            ("hInstance", wintypes.HINSTANCE),
            ("lpstrFilter", wintypes.LPCWSTR),
            ("lpstrCustomFilter", wintypes.LPWSTR),
            ("nMaxCustFilter", wintypes.DWORD),
            ("nFilterIndex", wintypes.DWORD),
            ("lpstrFile", wintypes.LPWSTR),
            ("nMaxFile", wintypes.DWORD),
            ("lpstrFileTitle", wintypes.LPWSTR),
            ("nMaxFileTitle", wintypes.DWORD),
            ("lpstrInitialDir", wintypes.LPCWSTR),
            ("lpstrTitle", wintypes.LPCWSTR),
            ("Flags", wintypes.DWORD),
            ("nFileOffset", wintypes.WORD),
            ("nFileExtension", wintypes.WORD),
            ("lpstrDefExt", wintypes.LPCWSTR),
            ("lCustData", ctypes.c_void_p),
            ("lpfnHook", ctypes.c_void_p),
            ("lpTemplateName", wintypes.LPCWSTR),
            ("pvReserved", ctypes.c_void_p),
            ("dwReserved", wintypes.DWORD),
            ("FlagsEx", wintypes.DWORD),
        ]

    comdlg32 = ctypes.WinDLL("comdlg32", use_last_error=True)
    fn = comdlg32.GetSaveFileNameW if save else comdlg32.GetOpenFileNameW
    fn.argtypes = [ctypes.POINTER(_OPENFILENAMEW)]
    fn.restype = wintypes.BOOL

    file_buf = ctypes.create_unicode_buffer(1024)
    ofn = _OPENFILENAMEW()
    ofn.lStructSize = ctypes.sizeof(_OPENFILENAMEW)
    ofn.lpstrFilter = file_filter
    ofn.lpstrFile = ctypes.cast(file_buf, wintypes.LPWSTR)
    ofn.nMaxFile = 1024
    ofn.lpstrTitle = title
    ofn.lpstrDefExt = default_ext
    ofn.Flags = (0x00000002 | 0x00000800) if save else (0x00001000 | 0x00000800)
    if not fn(ctypes.byref(ofn)):
        return None
    return file_buf.value or None


def _windows_apps_use_light_theme() -> bool:
    """Read Windows per-user theme preference (defaults to VAQYRON Dark)."""
    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
        ) as key:
            val, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
            return bool(val)
    except Exception:
        return False


def _win32_window_dpi(user32: ctypes.WinDLL, hwnd: int | None = None) -> int:
    try:
        if hwnd:
            fn = getattr(user32, "GetDpiForWindow", None)
            if fn is not None:
                fn.argtypes = [wintypes.HWND]
                fn.restype = wintypes.UINT
                dpi = int(fn(hwnd))
                if 96 <= dpi <= 480:
                    return dpi
        fn_sys = getattr(user32, "GetDpiForSystem", None)
        if fn_sys is not None:
            fn_sys.argtypes = []
            fn_sys.restype = wintypes.UINT
            dpi = int(fn_sys())
            if 96 <= dpi <= 480:
                return dpi
    except Exception:
        pass
    return 96


def _apply_dwm_titlebar_theme(hwnd: int, *, dark: bool) -> None:
    try:
        dwmapi = ctypes.WinDLL("dwmapi", use_last_error=True)
        dwmapi.DwmSetWindowAttribute.argtypes = [
            wintypes.HWND,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        dwmapi.DwmSetWindowAttribute.restype = ctypes.c_long
        flag = wintypes.DWORD(1 if dark else 0)
        # DWMWA_USE_IMMERSIVE_DARK_MODE (20)
        dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(flag), ctypes.sizeof(flag))
    except Exception:
        pass


def prompt_native_text_dialog(
    title: str,
    prompt_text: str,
    *,
    password_mode: bool = False,
    multiline: bool = False,
    initial_text: str = "",
    readonly: bool = False,
    on_hwnd_created: Callable[[int, int], None] | None = None,
) -> str | None:
    """Pure Win32 x64-safe DPI-aware VAQYRON-branded modal input/display window (keeps secrets outside WebView)."""
    user32 = _win32_user32()
    kernel32 = _win32_kernel32()
    gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
    gdi32.CreateSolidBrush.argtypes = [wintypes.COLORREF]
    gdi32.CreateSolidBrush.restype = wintypes.HBRUSH
    gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
    gdi32.DeleteObject.restype = wintypes.BOOL
    gdi32.SetTextColor.argtypes = [wintypes.HDC, wintypes.COLORREF]
    gdi32.SetTextColor.restype = wintypes.COLORREF
    gdi32.SetBkColor.argtypes = [wintypes.HDC, wintypes.COLORREF]
    gdi32.SetBkColor.restype = wintypes.COLORREF
    gdi32.CreateFontW.argtypes = [
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
        wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
        wintypes.LPCWSTR,
    ]
    gdi32.CreateFontW.restype = wintypes.HFONT
    user32.SendMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.SendMessageW.restype = ctypes.c_ssize_t

    # Exact VAQYRON website Dark (#090d12 / #111920 / #e9edf0) & Light (#f4f6f1 / #ffffff / #17211d) COLORREFs (0x00BBGGRR)
    is_light = _windows_apps_use_light_theme()
    bg_color = 0x00F1F6F4 if is_light else 0x00120D09
    input_bg = 0x00FFFFFF if is_light else 0x00201911
    fg_color = 0x001D2117 if is_light else 0x00F0EDE9
    bg_brush = gdi32.CreateSolidBrush(bg_color)
    input_brush = gdi32.CreateSolidBrush(input_bg)

    result_box: dict[str, str | None] = {"value": None}
    edit_hwnd_box: dict[str, int] = {"hwnd": 0}
    cls_name = f"VaqyronCustodyDlg_{secrets.token_hex(6)}"
    hinst = kernel32.GetModuleHandleW(None)
    if not hinst:
        gdi32.DeleteObject(bg_brush)
        gdi32.DeleteObject(input_brush)
        return None

    WM_COMMAND = 0x0111
    WM_CLOSE = 0x0010
    WM_DESTROY = 0x0002
    WM_SETFONT = 0x0030
    WM_CTLCOLOREDIT = 0x0133
    WM_CTLCOLORSTATIC = 0x0138
    ID_OK = 1001
    ID_CANCEL = 1002

    def _wndproc(hwnd: int, msg: int, wparam: int, lparam: int) -> int:
        if msg == WM_CTLCOLORSTATIC:
            hdc = wintypes.HDC(wparam)
            gdi32.SetTextColor(hdc, fg_color)
            gdi32.SetBkColor(hdc, bg_color)
            return int(bg_brush)
        if msg == WM_CTLCOLOREDIT:
            hdc = wintypes.HDC(wparam)
            gdi32.SetTextColor(hdc, fg_color)
            gdi32.SetBkColor(hdc, input_bg)
            return int(input_brush)
        if msg == WM_COMMAND:
            cmd_id = wparam & 0xFFFF
            if cmd_id == ID_OK:
                eh = edit_hwnd_box["hwnd"]
                length = int(user32.GetWindowTextLengthW(eh))
                buf = ctypes.create_unicode_buffer(length + 1)
                user32.GetWindowTextW(eh, buf, length + 1)
                result_box["value"] = buf.value
                user32.DestroyWindow(hwnd)
                return 0
            if cmd_id == ID_CANCEL:
                result_box["value"] = None
                user32.DestroyWindow(hwnd)
                return 0
        elif msg == WM_CLOSE:
            result_box["value"] = None
            user32.DestroyWindow(hwnd)
            return 0
        elif msg == WM_DESTROY:
            user32.PostQuitMessage(0)
            return 0
        return int(user32.DefWindowProcW(hwnd, msg, wparam, lparam))

    wndproc_cb = _WNDPROC_TYPE(_wndproc)
    wc = _WNDCLASSEXW()
    wc.cbSize = ctypes.sizeof(_WNDCLASSEXW)
    wc.lpfnWndProc = wndproc_cb
    wc.hInstance = hinst
    wc.hbrBackground = bg_brush
    wc.lpszClassName = cls_name

    if not user32.RegisterClassExW(ctypes.byref(wc)):
        gdi32.DeleteObject(bg_brush)
        gdi32.DeleteObject(input_brush)
        return None

    dpi = _win32_window_dpi(user32)
    def _s(px: int) -> int:
        return max(1, int(round(px * dpi / 96.0)))

    width = _s(660 if multiline else 500)
    height = _s(440 if multiline else 220)
    WS_OVERLAPPED = 0x00000000
    WS_CAPTION = 0x00C00000
    WS_SYSMENU = 0x00080000
    WS_VISIBLE = 0x10000000
    WS_CHILD = 0x40000000
    WS_BORDER = 0x00800000
    WS_VSCROLL = 0x00200000
    WS_EX_TOPMOST = 0x00000008
    ES_PASSWORD = 0x0020
    ES_MULTILINE = 0x0004
    ES_AUTOHSCROLL = 0x0080
    ES_AUTOVSCROLL = 0x0040
    ES_READONLY = 0x0800

    hwnd = user32.CreateWindowExW(
        WS_EX_TOPMOST,
        cls_name,
        title,
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
        _s(180),
        _s(140),
        width,
        height,
        None,
        None,
        hinst,
        None,
    )
    if not hwnd:
        user32.UnregisterClassW(cls_name, hinst)
        gdi32.DeleteObject(bg_brush)
        gdi32.DeleteObject(input_brush)
        return None

    _apply_dwm_titlebar_theme(int(hwnd), dark=(not is_light))
    ui_font = gdi32.CreateFontW(
        -_s(14), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, "Segoe UI"
    )
    mono_font = gdi32.CreateFontW(
        -_s(13), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, "Cascadia Mono"
    )

    try:
        lbl = user32.CreateWindowExW(
            0, "STATIC", prompt_text, WS_CHILD | WS_VISIBLE,
            _s(18), _s(14), width - _s(52), _s(50), hwnd, None, hinst, None,
        )
        if lbl and ui_font:
            user32.SendMessageW(lbl, WM_SETFONT, ui_font, 1)
        edit_style = WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL
        if password_mode:
            edit_style |= ES_PASSWORD
        if multiline:
            edit_style |= ES_MULTILINE | ES_AUTOVSCROLL | WS_VSCROLL
        if readonly:
            edit_style |= ES_READONLY
        edit_h = _s(264 if multiline else 30)
        eh = user32.CreateWindowExW(
            0, "EDIT", initial_text, edit_style,
            _s(18), _s(70), width - _s(52), edit_h, hwnd, None, hinst, None,
        )
        if not eh:
            user32.DestroyWindow(hwnd)
            return None
        edit_font = mono_font if (multiline or readonly) and mono_font else ui_font
        if edit_font:
            user32.SendMessageW(eh, WM_SETFONT, edit_font, 1)
        edit_hwnd_box["hwnd"] = int(eh)
        btn_y = _s(70) + edit_h + _s(16)
        ok_btn = user32.CreateWindowExW(
            0, "BUTTON", "Close" if readonly else "OK", WS_CHILD | WS_VISIBLE,
            width - _s(216), btn_y, _s(90), _s(32), hwnd, wintypes.HMENU(ID_OK), hinst, None,
        )
        if ok_btn and ui_font:
            user32.SendMessageW(ok_btn, WM_SETFONT, ui_font, 1)
        if not readonly:
            cancel_btn = user32.CreateWindowExW(
                0, "BUTTON", "Cancel", WS_CHILD | WS_VISIBLE,
                width - _s(118), btn_y, _s(90), _s(32), hwnd, wintypes.HMENU(ID_CANCEL), hinst, None,
            )
            if cancel_btn and ui_font:
                user32.SendMessageW(cancel_btn, WM_SETFONT, ui_font, 1)
        user32.SetFocus(eh)
        if callable(on_hwnd_created):
            on_hwnd_created(int(hwnd), int(eh))
        msg = _MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))
        return result_box["value"]
    finally:
        user32.UnregisterClassW(cls_name, hinst)
        for obj in (ui_font, mono_font, bg_brush, input_brush):
            if obj:
                gdi32.DeleteObject(obj)


# ---------------------------------------------------------------------------
# Native Dashboard Custody Workflow Coordinator
# ---------------------------------------------------------------------------
class NativeCustodyWorkflow:
    """Runs native out-of-WebView custody actions directly against CoreOwner-Custody pipe."""

    def __init__(
        self,
        *,
        installation_id: str,
        client: NativeCustodyClient | None = None,
    ) -> None:
        self._client = client or NativeCustodyClient(installation_id=installation_id)
        self._active_lock = threading.Lock()
        self._status_lock = threading.Lock()
        self._last_send: dict[str, Any] = {"state": "idle"}
        self._last_tx_reconcile_mono: float = 0.0
        self._reconcile_in_flight: bool = False
        self._reconcile_seq: int = 0

    def last_send_status(self) -> dict[str, Any]:
        now = time.monotonic()
        txid: str | None = None
        should_reconcile = False
        with self._status_lock:
            snap = dict(self._last_send)
            if snap.get("state") == "sent" and isinstance(snap.get("txid"), str) and not self._reconcile_in_flight:
                interval = 15.0 if snap.get("status") == "confirmed" else 5.0
                if (now - self._last_tx_reconcile_mono) >= interval:
                    txid = snap["txid"]
                    self._reconcile_in_flight = True
                    self._last_tx_reconcile_mono = now
                    should_reconcile = True
        if not should_reconcile or txid is None:
            return snap
        try:
            resp = self._client.transaction_status(txid)
            if isinstance(resp, dict) and resp.get("ok") is True and isinstance(resp.get("data"), dict):
                d = resp["data"]
                with self._status_lock:
                    if self._last_send.get("state") == "sent" and self._last_send.get("txid") == txid:
                        self._reconcile_seq += 1
                        self._last_send["status"] = d.get("status", self._last_send.get("status", "pending"))
                        self._last_send["confirmations"] = d.get("confirmations", 0)
                        self._last_send["blockheight"] = d.get("blockheight")
                        self._last_send["blockhash"] = d.get("blockhash")
                        self._last_send["status_stale"] = False
                        self._last_send["authoritative"] = True
                        self._last_send["reconciled_seq"] = self._reconcile_seq
                    return dict(self._last_send)
            with self._status_lock:
                if self._last_send.get("state") == "sent" and self._last_send.get("txid") == txid:
                    self._last_send["status_stale"] = True
                return dict(self._last_send)
        except Exception:
            with self._status_lock:
                if self._last_send.get("state") == "sent" and self._last_send.get("txid") == txid:
                    self._last_send["status_stale"] = True
                return dict(self._last_send)
        finally:
            with self._status_lock:
                self._reconcile_in_flight = False

    def new_receiving_address(self) -> dict[str, Any]:
        return self._client.new_receiving_address()

    def address_history(self) -> dict[str, Any]:
        return self._client.address_history()

    def _set_send_status(self, status: dict[str, Any]) -> None:
        with self._status_lock:
            self._last_send = dict(status)

    def launch_async(self, action: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if action not in CUSTODY_ACTIONS:
            return {"ok": False, "error": "invalid_custody_action"}
        if not self._active_lock.acquire(blocking=False):
            return {"ok": False, "error": "custody_dialog_already_open"}
        if action == "send_vqrn":
            self._set_send_status({"state": "in_progress", "message": "Validating transaction with CoreOwner..."})

        def _runner() -> None:
            try:
                self.run_action(action, params=params)
            except Exception as exc:
                if action == "send_vqrn":
                    self._set_send_status({"state": "error", "error": str(exc)})
                show_error("VAQYRON Wallet Custody", f"Custody operation failed: {exc}")
            finally:
                self._active_lock.release()

        threading.Thread(target=_runner, name=f"vaqyron-custody-{action}", daemon=True).start()
        return {"ok": True, "launched": True, "action": action}

    def _authenticate_and_call(
        self,
        operation: str,
        *,
        warning_title: str,
        warning_body: str,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        if not prompt_warning_ack(warning_title, warning_body):
            return None
        ch_resp = self._client.request_challenge(operation)
        if not ch_resp.get("ok"):
            show_error("VAQYRON Wallet Custody", ch_resp.get("detail") or ch_resp.get("error") or "Challenge failed")
            return None
        challenge_id = ch_resp["data"]["challenge_id"]
        creds = prompt_windows_reauth(
            "VAQYRON Wallet Custody — Local User Reauthentication",
            f"Re-enter your Windows password to authorize: {operation}",
        )
        if creds is None:
            return None
        username, domain, password = creds
        return self._client.execute_sensitive(
            operation,
            challenge_id=challenge_id,
            acknowledged_warning=True,
            reauth_username=username,
            reauth_domain=domain,
            reauth_password=password,
            extra=extra,
        )

    def run_action(self, action: str, params: dict[str, Any] | None = None) -> None:
        if action == "send_vqrn":
            p = params or {}
            recipient = str(p.get("recipient_address") or "").strip()
            send_max = bool(p.get("send_max") is True)
            amount_vqrn = p.get("amount_vqrn")
            if not recipient:
                entered = prompt_native_text_dialog(
                    "Send VQRN (TESTNET) — Recipient Address",
                    "Enter the recipient VAQYRON TESTNET address (tvqrn1...):",
                )
                if not entered or not entered.strip():
                    self._set_send_status({"state": "cancelled", "message": "Send cancelled"})
                    return
                recipient = entered.strip()
            if not send_max and (amount_vqrn is None or str(amount_vqrn).strip() == ""):
                entered_amt = prompt_native_text_dialog(
                    "Send VQRN (TESTNET) — Amount",
                    "Enter the amount in tVQRN to send:",
                )
                if not entered_amt or not entered_amt.strip():
                    self._set_send_status({"state": "cancelled", "message": "Send cancelled"})
                    return
                amount_vqrn = entered_amt.strip()

            preview_resp = self._client.send_preview(
                recipient_address=recipient,
                amount_vqrn=None if send_max else amount_vqrn,
                send_max=send_max,
            )
            if not preview_resp.get("ok"):
                err_msg = preview_resp.get("detail") or preview_resp.get("error") or "Transaction validation failed"
                self._set_send_status({"state": "error", "error": err_msg})
                show_error("Send VQRN — Validation Failed", err_msg)
                return

            pv = preview_resp["data"]
            mode_label = "SEND MAX (fee subtracted from output)" if pv.get("send_max") else "Standard Send"
            confirm_body = (
                f"Review VAQYRON TESTNET Transaction ({mode_label}):\n\n"
                f"Recipient: {pv['recipient_address']}\n"
                f"Recipient Receives: {pv['amount_vqrn']:.8f} tVQRN\n"
                f"Estimated Network Fee: {pv['fee_vqrn']:.8f} tVQRN ({pv.get('fee_source', 'core')})\n"
                f"Total Debit: {pv['total_debit_vqrn']:.8f} tVQRN\n"
                f"Spendable Balance: {pv['spendable_balance_vqrn']:.8f} tVQRN\n\n"
                "Transactions are irreversible once broadcast.\n"
                "Confirm and proceed to Windows local user reauthentication?"
            )
            submission_id = "send-" + secrets.token_hex(16)
            resp = self._authenticate_and_call(
                "custody_send_execute",
                warning_title="Confirm Send VQRN Transaction",
                warning_body=confirm_body,
                extra={
                    "preview_id": pv["preview_id"],
                    "approved_preview_sha256": pv["preview_sha256"],
                    "recipient_address": pv["recipient_address"],
                    "amount_vqrn": pv["amount_vqrn"],
                    "fee_vqrn": pv["fee_vqrn"],
                    "total_debit_vqrn": pv["total_debit_vqrn"],
                    "send_max": pv["send_max"],
                    "submission_id": submission_id,
                },
            )
            if not resp:
                self._set_send_status({"state": "cancelled", "message": "Transaction cancelled by user"})
                return
            if not resp.get("ok"):
                err_msg = resp.get("detail") or resp.get("error") or "Broadcast failed"
                self._set_send_status({"state": "error", "error": err_msg})
                show_error("Send VQRN Failed", err_msg)
                return
            d = resp["data"]
            self._set_send_status(
                {
                    "state": "sent",
                    "txid": d["txid"],
                    "explorer_url": d["explorer_url"],
                    "recipient_address": d["recipient_address"],
                    "amount_vqrn": d["amount_vqrn"],
                    "fee_vqrn": d["fee_vqrn"],
                    "total_debit_vqrn": d["total_debit_vqrn"],
                    "status": d.get("status", "pending"),
                    "confirmations": 0,
                    "blockheight": None,
                    "blockhash": None,
                    "status_stale": False,
                    "authoritative": False,
                    "reconciled_seq": 0,
                }
            )
            with self._status_lock:
                self._last_tx_reconcile_mono = 0.0
            show_info(
                "VAQYRON TESTNET Transaction Broadcast",
                f"Transaction broadcast successfully!\n\n"
                f"TXID: {d['txid']}\n"
                f"Recipient Receives: {d['amount_vqrn']:.8f} tVQRN\n"
                f"Fee: {d['fee_vqrn']:.8f} tVQRN\n"
                f"Total Debit: {d['total_debit_vqrn']:.8f} tVQRN\n"
                f"Explorer: {d['explorer_url']}",
            )
            return

        if action == "export_private_key":
            caps = self._client.capabilities()
            default_addr = (caps.get("data") or {}).get("active_payout_address") or ""
            addr = prompt_native_text_dialog(
                "Export Individual Address Private Key",
                "Enter the owned receiving/payout address to export its INDIVIDUAL private key (WIF):",
                initial_text=default_addr,
            )
            if not addr or not addr.strip():
                return
            resp = self._authenticate_and_call(
                "custody_export_private_key",
                warning_title="Security Warning — Export Individual Private Key",
                warning_body=(
                    "You are about to export the INDIVIDUAL private key (WIF) for a SINGLE address.\n\n"
                    "• This key controls ONLY that specific address (NOT wallet-wide extended keys).\n"
                    "• Anyone who obtains this key can spend funds sent to this address.\n\n"
                    "Do you acknowledge this risk and want to proceed?"
                ),
                extra={"address": addr.strip()},
            )
            if not resp:
                return
            if not resp.get("ok"):
                show_error("Export Private Key Failed", resp.get("detail") or resp.get("error") or "Error")
                return
            d = resp["data"]
            text = (
                "SCOPE: INDIVIDUAL ADDRESS PRIVATE KEY ONLY (NOT WALLET-WIDE)\r\n"
                f"Address: {d.get('address')}\r\n"
                f"HD Keypath: {d.get('hdkeypath')}\r\n"
                f"Derivation Verified: {d.get('derivation_verified')}\r\n\r\n"
                f"Single-Key WIF:\r\n{d.get('single_key_wif')}\r\n\r\n"
                f"Single-Key Descriptor:\r\n{d.get('single_key_descriptor')}\r\n\r\n"
                f"Warning: {d.get('warning')}\r\n"
            )
            prompt_native_text_dialog(
                "Individual Address Private Key (NOT Wallet-Wide)",
                "Copy and store offline securely. Close when finished.",
                multiline=True,
                initial_text=text,
                readonly=True,
            )
            return

        if action == "export_descriptors":
            resp = self._authenticate_and_call(
                "custody_export_descriptors",
                warning_title="Security Warning — Export Wallet-Wide Extended Private Keys",
                warning_body=(
                    "CRITICAL WARNING: You are about to export WALLET-WIDE EXTENDED PRIVATE KEYS (tprv/xprv descriptors).\n\n"
                    "• Unlike a single-address private key, these descriptors control ALL addresses and ALL funds in this wallet.\n"
                    "• Store offline in an encrypted vault.\n\n"
                    "Do you acknowledge this risk and want to proceed?"
                ),
            )
            if not resp:
                return
            if not resp.get("ok"):
                show_error("Export Descriptors Failed", resp.get("detail") or resp.get("error") or "Error")
                return
            d = resp["data"]
            formatted = json.dumps(d, indent=2)
            prompt_native_text_dialog(
                "WALLET-WIDE EXTENDED PRIVATE RECOVERY DESCRIPTORS",
                "WALLET-WIDE EXTENDED PRIVATE KEYS — controls ALL addresses in this wallet. Store offline.",
                multiline=True,
                initial_text=formatted.replace("\n", "\r\n"),
                readonly=True,
            )
            return

        if action == "import":
            raw_input = prompt_native_text_dialog(
                "Import Private Key (WIF) or Recovery Descriptors",
                "Paste a single WIF private key OR a JSON array of recovery descriptors (imported with active=False; payout address unchanged):",
                multiline=True,
            )
            if not raw_input or not raw_input.strip():
                return
            cleaned = raw_input.strip()
            extra: dict[str, Any]
            if cleaned.startswith("[") or cleaned.startswith("{"):
                parsed = json.loads(cleaned)
                if isinstance(parsed, dict) and isinstance(parsed.get("descriptors"), list):
                    extra = {"descriptors": parsed["descriptors"]}
                elif isinstance(parsed, list):
                    extra = {"descriptors": parsed}
                else:
                    show_error("Import Error", "Expected a JSON list of descriptors or a descriptor export object.")
                    return
            else:
                extra = {"wif_private_key": cleaned}
            resp = self._authenticate_and_call(
                "custody_import",
                warning_title="Confirm Wallet Import",
                warning_body=(
                    "Imported keys/descriptors are added with active=False.\n"
                    "Your active mining payout address, existing wallet, balances and history will be preserved.\n\n"
                    "Proceed with import?"
                ),
                extra=extra,
            )
            if not resp:
                return
            if not resp.get("ok"):
                show_error("Import Failed", resp.get("detail") or resp.get("error") or "Error")
                return
            d = resp["data"]
            show_info(
                "Import Complete",
                f"Imported {d.get('imported_count')} descriptor(s).\n"
                f"Active payout address preserved: {d.get('active_payout_address_preserved')}",
            )
            return

        if action == "encrypted_backup":
            pw1 = prompt_native_text_dialog(
                "Encrypted Wallet Backup — Passphrase",
                f"Enter an encryption passphrase (minimum {MIN_PASSPHRASE_LENGTH} characters):",
                password_mode=True,
            )
            if not pw1 or len(pw1) < MIN_PASSPHRASE_LENGTH:
                show_error("Passphrase Too Short", f"Passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters.")
                return
            pw2 = prompt_native_text_dialog(
                "Encrypted Wallet Backup — Confirm Passphrase",
                "Re-enter the encryption passphrase to confirm:",
                password_mode=True,
            )
            if pw1 != pw2:
                show_error("Passphrase Mismatch", "The passphrases did not match.")
                return
            dest = _win32_file_dialog(
                save=True,
                title="Save Encrypted VAQYRON Wallet Backup",
                default_ext="vqrnbak",
                file_filter="VAQYRON Encrypted Backup (*.vqrnbak)\0*.vqrnbak\0All Files (*.*)\0*.*\0\0",
            )
            if not dest:
                return
            try:
                validated_dest = validate_user_backup_path(dest)
            except UserBackupPathError as exc:
                show_error("Invalid Backup Destination", str(exc))
                return
            if validated_dest.exists():
                show_error("Destination Exists", "Destination file already exists. Choose a new filename to prevent overwrite.")
                return
            resp = self._authenticate_and_call(
                "custody_encrypted_backup",
                warning_title="Confirm Encrypted Wallet Backup",
                warning_body=(
                    f"Create AES-256-GCM (PBKDF2-HMAC-SHA256 600,000 rounds) encrypted wallet backup?\n\n"
                    f"Destination (written under your user permissions): {validated_dest}\n\n"
                    "Your active wallet, balances, and payout address remain untouched."
                ),
                extra={"passphrase": pw1},
            )
            if not resp:
                return
            if not resp.get("ok"):
                show_error("Encrypted Backup Failed", resp.get("detail") or resp.get("error") or "Error")
                return
            d = resp["data"]
            enc_bytes = base64.b64decode(d["envelope_b64"].encode("ascii"), validate=True)
            receipt = write_user_encrypted_backup_file(validated_dest, enc_bytes)
            if not secrets.compare_digest(receipt["sha256"], str(d.get("sha256", ""))):
                raise UserBackupPathError("Disk readback SHA-256 did not match CoreOwner encrypted backup digest")
            show_info(
                "Encrypted Backup Verified",
                f"Backup encrypted by CoreOwner and saved under your user permissions.\n"
                f"Destination: {receipt['destination']}\n"
                f"Size: {receipt['size_bytes']} bytes\n"
                f"SHA-256: {receipt['sha256']}",
            )
            return

        if action == "encrypted_restore":
            src = _win32_file_dialog(
                save=False,
                title="Select Encrypted VAQYRON Wallet Backup to Restore",
                default_ext="vqrnbak",
                file_filter="VAQYRON Encrypted Backup (*.vqrnbak)\0*.vqrnbak\0All Files (*.*)\0*.*\0\0",
            )
            if not src:
                return
            try:
                enc_bytes = read_user_encrypted_backup_file(src)
            except UserBackupPathError as exc:
                show_error("Invalid Backup Source", str(exc))
                return
            pw = prompt_native_text_dialog(
                "Restore Encrypted Backup — Passphrase",
                "Enter the passphrase used to encrypt this backup:",
                password_mode=True,
            )
            if not pw:
                return
            target_wallet = prompt_native_text_dialog(
                "Restore Encrypted Backup — Recovery Wallet Name",
                "Enter a separate recovery wallet name (will NOT overwrite your live mining wallet):",
                initial_text="vaqyron-recovery-" + secrets.token_hex(4),
            )
            if not target_wallet or not target_wallet.strip():
                return
            resp = self._authenticate_and_call(
                "custody_encrypted_restore",
                warning_title="Confirm Encrypted Wallet Restore",
                warning_body=(
                    f"Decrypt and restore backup into separate recovery wallet '{target_wallet.strip()}'?\n\n"
                    "Your live mining wallet, balances, history and payout address will NOT be modified."
                ),
                extra={
                    "envelope_b64": base64.b64encode(enc_bytes).decode("ascii"),
                    "passphrase": pw,
                    "target_wallet_name": target_wallet.strip(),
                },
            )
            if not resp:
                return
            if not resp.get("ok"):
                show_error("Encrypted Restore Failed", resp.get("detail") or resp.get("error") or "Error")
                return
            d = resp["data"]
            show_info(
                "Encrypted Restore Verified",
                f"Restored into wallet: {d.get('wallet_name')}\n"
                f"Verified Payout Address: {d.get('verified_payout_address')}\n"
                f"Ownership Verified (ismine & solvable): {d.get('ismine')}",
            )
