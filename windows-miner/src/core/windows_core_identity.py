from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import re
from typing import Protocol


_SID_RE = re.compile(r"^S-\d-\d+(?:-\d+)+$", re.IGNORECASE)


class SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]


class TOKEN_USER(ctypes.Structure):
    _fields_ = [("User", SID_AND_ATTRIBUTES)]


class WindowsIdentityNativeError(RuntimeError):
    def __init__(
        self,
        message: str,
        *,
        native_api: str | None = None,
        native_error_code: int | None = None,
    ):
        self.native_api = native_api
        self.native_error_code = native_error_code
        super().__init__(message)


class WindowsNativeIdentityBoundary(Protocol):
    def current_process_sid(self) -> str: ...
    def process_sid(self, process_handle: int) -> str: ...
    def impersonated_pipe_client_sid(self) -> str: ...


class WindowsNativeIdentity:
    """Fail-closed Windows token/SID verification using supported Win32 APIs."""

    def _libraries(self):
        if ctypes is None:
            raise WindowsIdentityNativeError("Windows native API unavailable")
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        return kernel32, advapi32

    def current_process_sid(self) -> str:
        kernel32, advapi32 = self._libraries()
        pseudo = ctypes.c_void_p(-1)
        return self._process_sid(pseudo, kernel32, advapi32)

    def current_process_primary_token_handle(self) -> int:
        kernel32, advapi32 = self._libraries()
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        source = wintypes.HANDLE()
        advapi32.OpenProcessToken.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.HANDLE),
        ]
        advapi32.OpenProcessToken.restype = wintypes.BOOL
        if not advapi32.OpenProcessToken(
            kernel32.GetCurrentProcess(),
            0x000A,
            ctypes.byref(source),
        ):
            error = ctypes.get_last_error()
            raise WindowsIdentityNativeError(
                f"OpenProcessToken failed (Win32 error {error})",
                native_api="OpenProcessToken",
                native_error_code=error,
            )
        if not source.value:
            raise WindowsIdentityNativeError(
                "OpenProcessToken returned an invalid token handle",
                native_api="OpenProcessToken",
            )
        duplicate = wintypes.HANDLE()
        advapi32.DuplicateTokenEx.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.HANDLE),
        ]
        advapi32.DuplicateTokenEx.restype = wintypes.BOOL
        if not advapi32.DuplicateTokenEx(
            source,
            0x000F01FF,
            None,
            2,
            1,
            ctypes.byref(duplicate),
        ):
            error = ctypes.get_last_error()
            primary_error = WindowsIdentityNativeError(
                f"DuplicateTokenEx failed (Win32 error {error})",
                native_api="DuplicateTokenEx",
                native_error_code=error,
            )
            try:
                if not kernel32.CloseHandle(source):
                    close_error = ctypes.get_last_error()
                    raise WindowsIdentityNativeError(
                        f"CloseHandle failed (Win32 error {close_error})",
                        native_api="CloseHandle",
                        native_error_code=close_error,
                    )
            except Exception as cleanup_error:
                raise ExceptionGroup(
                    "CoreOwner token duplication and cleanup failed",
                    [primary_error, cleanup_error],
                ) from None
            raise primary_error
        if not kernel32.CloseHandle(source):
            error = ctypes.get_last_error()
            close_error = WindowsIdentityNativeError(
                f"CloseHandle failed (Win32 error {error})",
                native_api="CloseHandle",
                native_error_code=error,
            )
            try:
                if not kernel32.CloseHandle(duplicate):
                    duplicate_error = ctypes.get_last_error()
                    raise WindowsIdentityNativeError(
                        f"CloseHandle failed (Win32 error {duplicate_error})",
                        native_api="CloseHandle",
                        native_error_code=duplicate_error,
                    )
            except Exception as cleanup_error:
                raise ExceptionGroup(
                    "CoreOwner token handle cleanup failed",
                    [close_error, cleanup_error],
                ) from None
            raise close_error
        if not duplicate.value:
            raise WindowsIdentityNativeError(
                "DuplicateTokenEx returned an invalid token handle",
                native_api="DuplicateTokenEx",
            )
        return int(duplicate.value)

    def process_sid(self, process_handle: int) -> str:
        kernel32, advapi32 = self._libraries()
        return self._process_sid(wintypes.HANDLE(process_handle), kernel32, advapi32)

    def impersonated_pipe_client_sid(self) -> str:
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        advapi32.ImpersonateNamedPipeClient.argtypes = [wintypes.HANDLE]
        advapi32.ImpersonateNamedPipeClient.restype = wintypes.BOOL
        advapi32.RevertToSelf.argtypes = []
        advapi32.RevertToSelf.restype = wintypes.BOOL
        # The pipe handle is supplied through the server implementation using
        # current-thread impersonation immediately around this call.
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        token = wintypes.HANDLE()
        advapi32.OpenThreadToken.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.BOOL,
            ctypes.POINTER(wintypes.HANDLE),
        ]
        advapi32.OpenThreadToken.restype = wintypes.BOOL
        if not advapi32.OpenThreadToken(
            kernel32.GetCurrentThread(),
            0x0008,
            True,
            ctypes.byref(token),
        ):
            raise WindowsIdentityNativeError("connected pipe client token unavailable")
        try:
            return self._token_sid(token, advapi32)
        finally:
            advapi32.RevertToSelf()
            kernel32.CloseHandle(token)

    def _process_sid(self, process, kernel32, advapi32) -> str:
        token = wintypes.HANDLE()
        advapi32.OpenProcessToken.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.HANDLE),
        ]
        advapi32.OpenProcessToken.restype = wintypes.BOOL
        if not advapi32.OpenProcessToken(process, 0x0008, ctypes.byref(token)):
            raise WindowsIdentityNativeError("process token unavailable")
        try:
            return self._token_sid(token, advapi32)
        finally:
            kernel32.CloseHandle(token)

    def _token_sid(self, token, advapi32) -> str:
        needed = wintypes.DWORD()
        advapi32.GetTokenInformation.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.GetTokenInformation.restype = wintypes.BOOL
        advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))
        if not needed.value or needed.value > 65536:
            raise WindowsIdentityNativeError("invalid process token size")
        buffer = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(
            token, 1, buffer, needed.value, ctypes.byref(needed)
        ):
            raise WindowsIdentityNativeError("process token information unavailable")
        token_user = ctypes.cast(buffer, ctypes.POINTER(TOKEN_USER)).contents
        sid = ctypes.c_void_p(token_user.User.Sid)
        advapi32.ConvertSidToStringSidW.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.LPWSTR),
        ]
        advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
        text = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)):
            raise WindowsIdentityNativeError("token SID conversion failed")
        try:
            value = text.value
        finally:
            ctypes.WinDLL("kernel32", use_last_error=True).LocalFree(text)
        if not isinstance(value, str) or not _SID_RE.fullmatch(value):
            raise WindowsIdentityNativeError("token SID is malformed")
        return value
