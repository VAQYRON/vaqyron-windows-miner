from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import json
import math
import re
import sys
import threading
import time
from typing import Any, Callable, Protocol


MAX_REQUEST_BYTES = 16384
MAX_RESPONSE_BYTES = 4096
_INSTALLATION_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_PROCESS_QUERY_LIMITED_INFORMATION = 0x00001000
_ERROR_FILE_NOT_FOUND = 2
_ERROR_BROKEN_PIPE = 109
_ERROR_SEM_TIMEOUT = 121
_ERROR_PIPE_BUSY = 231
_ERROR_NO_DATA = 232
_CLIENT_DISCONNECT_ERRORS = frozenset({_ERROR_BROKEN_PIPE, _ERROR_NO_DATA})
_CLIENT_DISCONNECT_APIS = frozenset(
    {"ReadFile", "WriteFile", "GetOverlappedResult"}
)
_TRANSIENT_CONNECT_ERRORS = frozenset(
    {_ERROR_FILE_NOT_FOUND, _ERROR_PIPE_BUSY}
)
_TRANSIENT_TRANSPORT_ERRORS = frozenset(
    {
        _ERROR_FILE_NOT_FOUND,
        _ERROR_BROKEN_PIPE,
        _ERROR_SEM_TIMEOUT,
        _ERROR_PIPE_BUSY,
        _ERROR_NO_DATA,
    }
)
_TRANSIENT_TRANSPORT_APIS = frozenset(
    {
        "CreateFileW",
        "WaitNamedPipeW",
        "ReadFile",
        "WriteFile",
        "GetOverlappedResult",
    }
)
_CONNECT_RETRY_DELAY_SECONDS = 0.02
_MAX_CONNECT_ATTEMPTS = 250


def _is_finite_number(value: object) -> bool:
    if type(value) not in (int, float):
        return False
    try:
        return math.isfinite(float(value))
    except OverflowError:
        return False


def _reject_duplicate_json_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise NamedPipeError("duplicate named-pipe JSON key")
        result[key] = value
    return result


class NamedPipeError(RuntimeError):
    def __init__(
        self,
        message: str,
        *,
        native_api: str | None = None,
        win32_error: int | None = None,
    ) -> None:
        self.native_api = native_api
        self.win32_error = win32_error
        super().__init__(message)


class NamedPipeTimeoutError(NamedPipeError):
    """Typed transient timeout error on a Windows named-pipe transport."""


class NamedPipeRequestRejectedError(NamedPipeError):
    """Recoverable per-request schema/framing rejection from a pipe client."""

    recoverable_request_error = True

    def __init__(self, message: str, *, predicate: str = "pipe.request_rejected") -> None:
        self.predicate = predicate
        super().__init__(message)


def _is_client_disconnect_pipe_error(exc: BaseException | None) -> bool:
    return (
        isinstance(exc, NamedPipeError)
        and exc.win32_error in _CLIENT_DISCONNECT_ERRORS
        and exc.native_api in _CLIENT_DISCONNECT_APIS
    )


def _is_recoverable_request_error(exc: BaseException | None) -> bool:
    return exc is not None and (
        isinstance(exc, NamedPipeRequestRejectedError)
        or getattr(exc, "recoverable_request_error", False) is True
    )


def is_transient_named_pipe_error(exc: BaseException) -> bool:
    """Return True only for genuine transient named-pipe transport timeouts/disconnects."""
    if isinstance(exc, NamedPipeTimeoutError):
        return True
    if not isinstance(exc, NamedPipeError):
        return False
    if (
        exc.win32_error in _TRANSIENT_TRANSPORT_ERRORS
        and exc.native_api in _TRANSIENT_TRANSPORT_APIS
    ):
        return True
    if (
        exc.win32_error is None
        and exc.native_api is None
        and len(exc.args) == 1
        and type(exc.args[0]) is str
        and exc.args[0].endswith(" timed out")
    ):
        return True
    return False


def _native_api_error(api: str, error: int, detail: str) -> NamedPipeError:
    return NamedPipeError(
        f"{detail} (Win32 error {error})",
        native_api=api,
        win32_error=error,
    )


def _last_api_error(api: str, detail: str) -> NamedPipeError:
    error = ctypes.get_last_error()
    return _native_api_error(api, error, detail)


def _emit_named_pipe_diagnostic(
    sink,
    operation,
    outcome,
    *,
    run_id=None,
    details=None,
):
    if sink is None:
        return
    if (
        isinstance(details, dict)
        and details.get("operation") not in (None, "acceptance_rpc")
        and details.get("diagnostic_scope") != "pipe_io_failure"
    ):
        return
    try:
        from core.windows_service_host import emit_runtime_diagnostic

        emit_runtime_diagnostic(
            sink,
            component="windows_named_pipe",
            operation=operation,
            outcome=outcome,
            details=details,
            run_id=run_id,
        )
    except Exception as diagnostic_error:
        import sys

        print(
            "HYBRID_SERVICE_DIAGNOSTICS=UNAVAILABLE "
            "component=windows_named_pipe "
            f"error_type={type(diagnostic_error).__name__}",
            file=sys.stderr,
        )


class NativePipeBoundary(Protocol):
    def create_server(self, name: str, security_descriptor: str) -> int: ...
    def connect_server(self, name: str, timeout_seconds: float) -> int: ...
    def get_client_sid(self, handle: int) -> str: ...
    def get_server_sid(self, handle: int) -> str: ...
    def get_client_process_id(self, handle: int) -> int: ...
    def get_server_process_id(self, handle: int) -> int: ...
    def read(self, handle: int, size: int, timeout_seconds: float) -> bytes: ...
    def write(self, handle: int, data: bytes, timeout_seconds: float) -> None: ...
    def close(self, handle: int) -> None: ...


class _OVERLAPPED(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_void_p),
        ("InternalHigh", ctypes.c_void_p),
        ("Offset", wintypes.DWORD),
        ("OffsetHigh", wintypes.DWORD),
        ("hEvent", wintypes.HANDLE),
    ]


_ERROR_INSUFFICIENT_BUFFER = 122
_ERROR_IO_PENDING = 997
_ERROR_OPERATION_ABORTED = 995
_ERROR_PIPE_CONNECTED = 535
_ERROR_NOT_FOUND = 1168
_FILE_FLAG_OVERLAPPED = 0x40000000
_PIPE_READMODE_MESSAGE = 0x00000002
_PIPE_TYPE_MESSAGE = 0x00000004
_PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
_WAIT_OBJECT_0 = 0
_WAIT_TIMEOUT = 258
_WAIT_FAILED = 0xFFFFFFFF


def _configure(function, argtypes, restype):
    function.argtypes = argtypes
    function.restype = restype
    return function


def _pointer_value(value):
    if isinstance(value, ctypes.c_void_p):
        return value.value
    return value if type(value) is int else None


def _invalid_handle(value) -> bool:
    raw = _pointer_value(value)
    return raw in (None, 0, -1, ctypes.c_void_p(-1).value)


def _timeout_milliseconds(timeout_seconds: float) -> int:
    if (
        type(timeout_seconds) not in (int, float)
        or not 0 < timeout_seconds <= 30
    ):
        raise NamedPipeError("invalid named-pipe timeout")
    return max(1, int(timeout_seconds * 1000))


def _close_handle(kernel32, handle) -> None:
    close_handle = _configure(
        kernel32.CloseHandle,
        [wintypes.HANDLE],
        wintypes.BOOL,
    )
    if not close_handle(wintypes.HANDLE(_pointer_value(handle))):
        raise _last_api_error("CloseHandle", "named-pipe handle cleanup failed")


def _local_free(kernel32, allocation) -> None:
    if _invalid_handle(allocation):
        return
    local_free = _configure(
        kernel32.LocalFree,
        [ctypes.c_void_p],
        ctypes.c_void_p,
    )
    if _pointer_value(local_free(ctypes.c_void_p(_pointer_value(allocation)))):
        raise _last_api_error("LocalFree", "named-pipe allocation cleanup failed")


def _complete_overlapped(
    kernel32,
    handle,
    event,
    overlapped,
    transferred,
    timeout_seconds,
    operation,
    *,
    wait_for_event,
) -> int:
    get_result = _configure(
        kernel32.GetOverlappedResult,
        [
            wintypes.HANDLE,
            ctypes.POINTER(_OVERLAPPED),
            ctypes.POINTER(wintypes.DWORD),
            wintypes.BOOL,
        ],
        wintypes.BOOL,
    )
    if not wait_for_event:
        completed = bool(
            get_result(
                wintypes.HANDLE(_pointer_value(handle)),
                ctypes.byref(overlapped),
                ctypes.byref(transferred),
                False,
            )
        )
        if not completed:
            error = ctypes.get_last_error()
            raise _native_api_error(
                "GetOverlappedResult",
                error,
                f"{operation} completion could not be verified",
            )
        return int(transferred.value)

    wait = _configure(
        kernel32.WaitForSingleObject,
        [wintypes.HANDLE, wintypes.DWORD],
        wintypes.DWORD,
    )
    wait_result = wait(
        wintypes.HANDLE(_pointer_value(event)),
        _timeout_milliseconds(timeout_seconds),
    )
    wait_error = (
        ctypes.get_last_error()
        if wait_result == _WAIT_FAILED
        else None
    )
    if wait_result == _WAIT_OBJECT_0:
        completed = bool(
            get_result(
                wintypes.HANDLE(_pointer_value(handle)),
                ctypes.byref(overlapped),
                ctypes.byref(transferred),
                False,
            )
        )
        if not completed:
            error = ctypes.get_last_error()
            raise _native_api_error(
                "GetOverlappedResult",
                error,
                f"{operation} completion could not be verified",
            )
        return int(transferred.value)

    timed_out = wait_result == _WAIT_TIMEOUT
    cancel = _configure(
        kernel32.CancelIoEx,
        [wintypes.HANDLE, ctypes.POINTER(_OVERLAPPED)],
        wintypes.BOOL,
    )
    cancelled = bool(
        cancel(
            wintypes.HANDLE(_pointer_value(handle)),
            ctypes.byref(overlapped),
        )
    )
    cancel_error = None if cancelled else ctypes.get_last_error()

    # Keep OVERLAPPED, its event, and its buffers alive until cancellation completes.
    completed = bool(
        get_result(
            wintypes.HANDLE(_pointer_value(handle)),
            ctypes.byref(overlapped),
            ctypes.byref(transferred),
            True,
        )
    )
    completion_error = None if completed else ctypes.get_last_error()
    if completed:
        return int(transferred.value)
    if (
        timed_out
        and completion_error == _ERROR_OPERATION_ABORTED
        and (cancelled or cancel_error == _ERROR_NOT_FOUND)
    ):
        raise NamedPipeTimeoutError(f"{operation} timed out")
    if not cancelled and cancel_error != _ERROR_NOT_FOUND:
        raise _native_api_error(
            "CancelIoEx",
            cancel_error,
            f"{operation} cancellation could not be verified",
        )
    if wait_result == _WAIT_FAILED:
        raise _native_api_error(
            "WaitForSingleObject",
            wait_error,
            f"{operation} wait failed",
        )
    raise _native_api_error(
        "GetOverlappedResult",
        completion_error,
        f"{operation} completion could not be verified",
    )


class Win32NamedPipeBoundary:
    """Supported Windows named-pipe API boundary; no endpoint is started here."""

    def _token_sid(self, token, advapi32, kernel32) -> str:
        class SID_AND_ATTRIBUTES(ctypes.Structure):
            _fields_ = [
                ("Sid", ctypes.c_void_p),
                ("Attributes", wintypes.DWORD),
            ]

        class TOKEN_USER(ctypes.Structure):
            _fields_ = [("User", SID_AND_ATTRIBUTES)]

        needed = wintypes.DWORD()
        get_token_information = _configure(
            advapi32.GetTokenInformation,
            [
                wintypes.HANDLE,
                wintypes.DWORD,
                ctypes.c_void_p,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
            ],
            wintypes.BOOL,
        )
        sized = bool(get_token_information(
            token,
            1,
            None,
            0,
            ctypes.byref(needed),
        ))
        size_error = None if sized else ctypes.get_last_error()
        if sized:
            raise NamedPipeError("pipe client token size unavailable")
        if size_error != _ERROR_INSUFFICIENT_BUFFER:
            raise _native_api_error(
                "GetTokenInformation",
                size_error,
                "pipe client token size unavailable",
            )
        if not needed.value or needed.value > 65536:
            raise NamedPipeError("invalid pipe client token size")
        buffer = ctypes.create_string_buffer(needed.value)
        if not get_token_information(
            token,
            1,
            buffer,
            needed.value,
            ctypes.byref(needed),
        ):
            raise _last_api_error(
                "GetTokenInformation",
                "pipe client token information unavailable",
            )
        token_user = ctypes.cast(buffer, ctypes.POINTER(TOKEN_USER)).contents
        if not token_user.User.Sid:
            raise NamedPipeError("pipe client SID is unavailable")
        convert_sid = _configure(
            advapi32.ConvertSidToStringSidW,
            [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)],
            wintypes.BOOL,
        )
        text = wintypes.LPWSTR()
        if not convert_sid(
            ctypes.c_void_p(token_user.User.Sid),
            ctypes.byref(text),
        ):
            raise _last_api_error(
                "ConvertSidToStringSidW",
                "pipe client SID conversion failed",
            )
        try:
            value = text.value
        finally:
            _local_free(kernel32, ctypes.cast(text, ctypes.c_void_p))
        if not isinstance(value, str) or not re.fullmatch(
            r"^S-\d-\d+(?:-\d+)+$",
            value,
        ):
            raise NamedPipeError("pipe client SID is malformed")
        return value

    def create_server(self, name: str, security_descriptor: str) -> int:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        sd = ctypes.c_void_p()
        convert_descriptor = _configure(
            advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW,
            [
                wintypes.LPCWSTR,
                wintypes.DWORD,
                ctypes.POINTER(ctypes.c_void_p),
                ctypes.POINTER(wintypes.DWORD),
            ],
            wintypes.BOOL,
        )
        if not convert_descriptor(
            security_descriptor,
            1,
            ctypes.byref(sd),
            None,
        ):
            raise _last_api_error(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                "named-pipe security descriptor conversion failed",
            )
        if _invalid_handle(sd):
            raise NamedPipeError("named-pipe security descriptor is unavailable")
        pipe = None
        event = None
        handed_off = False
        try:
            class SECURITY_ATTRIBUTES(ctypes.Structure):
                _fields_ = [
                    ("nLength", wintypes.DWORD),
                    ("lpSecurityDescriptor", ctypes.c_void_p),
                    ("bInheritHandle", wintypes.BOOL),
                ]

            sa = SECURITY_ATTRIBUTES(
                ctypes.sizeof(SECURITY_ATTRIBUTES),
                sd,
                False,
            )
            create_pipe = _configure(
                kernel32.CreateNamedPipeW,
                [
                    wintypes.LPCWSTR,
                    wintypes.DWORD,
                    wintypes.DWORD,
                    wintypes.DWORD,
                    wintypes.DWORD,
                    wintypes.DWORD,
                    wintypes.DWORD,
                    ctypes.POINTER(SECURITY_ATTRIBUTES),
                ],
                wintypes.HANDLE,
            )
            pipe = create_pipe(
                name,
                0x00000003 | _FILE_FLAG_OVERLAPPED,
                _PIPE_TYPE_MESSAGE
                | _PIPE_READMODE_MESSAGE
                | _PIPE_REJECT_REMOTE_CLIENTS,
                1,
                MAX_REQUEST_BYTES,
                MAX_RESPONSE_BYTES,
                0,
                ctypes.byref(sa),
            )
            _local_free(kernel32, sd)
            sd = ctypes.c_void_p()
            if _invalid_handle(pipe):
                error = ctypes.get_last_error()
                raise _native_api_error(
                    "CreateNamedPipeW",
                    error,
                    "CreateNamedPipeW failed",
                )

            create_event = _configure(
                kernel32.CreateEventW,
                [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR],
                wintypes.HANDLE,
            )
            event = create_event(None, True, False, None)
            if _invalid_handle(event):
                error = ctypes.get_last_error()
                raise _native_api_error(
                    "CreateEventW",
                    error,
                    "named-pipe connection event unavailable",
                )

            overlapped = _OVERLAPPED(hEvent=wintypes.HANDLE(_pointer_value(event)))
            connect = _configure(
                kernel32.ConnectNamedPipe,
                [wintypes.HANDLE, ctypes.POINTER(_OVERLAPPED)],
                wintypes.BOOL,
            )
            if not connect(
                wintypes.HANDLE(_pointer_value(pipe)),
                ctypes.byref(overlapped),
            ):
                error = ctypes.get_last_error()
                if error == _ERROR_IO_PENDING:
                    _complete_overlapped(
                        kernel32,
                        pipe,
                        event,
                        overlapped,
                        wintypes.DWORD(),
                        5.0,
                        "named-pipe connection",
                        wait_for_event=True,
                    )
                elif error != _ERROR_PIPE_CONNECTED:
                    raise _native_api_error(
                        "ConnectNamedPipe",
                        error,
                        "named-pipe connection wait failed",
                    )

            _close_handle(kernel32, event)
            event = None
            pipe_value = _pointer_value(pipe)
            handed_off = True
            return pipe_value
        finally:
            try:
                if not _invalid_handle(sd):
                    _local_free(kernel32, sd)
            finally:
                try:
                    if event is not None and not _invalid_handle(event):
                        _close_handle(kernel32, event)
                finally:
                    if not handed_off and not _invalid_handle(pipe):
                        _close_handle(kernel32, pipe)

    def connect_server(self, name: str, timeout_seconds: float) -> int:
        _timeout_milliseconds(timeout_seconds)
        deadline = time.monotonic() + float(timeout_seconds)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        wait_named_pipe = _configure(
            kernel32.WaitNamedPipeW,
            [wintypes.LPCWSTR, wintypes.DWORD],
            wintypes.BOOL,
        )
        create_file = _configure(
            kernel32.CreateFileW,
            [
                wintypes.LPCWSTR,
                wintypes.DWORD,
                wintypes.DWORD,
                ctypes.c_void_p,
                wintypes.DWORD,
                wintypes.DWORD,
                wintypes.HANDLE,
            ],
            wintypes.HANDLE,
        )
        handle = None
        last_api = "WaitNamedPipeW"
        last_error = _ERROR_FILE_NOT_FOUND
        last_detail = "named-pipe endpoint is unavailable"
        for attempt in range(_MAX_CONNECT_ATTEMPTS):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            if not wait_named_pipe(name, _timeout_milliseconds(remaining)):
                error = ctypes.get_last_error()
                last_api = "WaitNamedPipeW"
                last_error = error
                last_detail = "named-pipe endpoint is unavailable"
                if error in _TRANSIENT_CONNECT_ERRORS:
                    remaining = deadline - time.monotonic()
                    if remaining > 0 and attempt + 1 < _MAX_CONNECT_ATTEMPTS:
                        time.sleep(min(_CONNECT_RETRY_DELAY_SECONDS, remaining))
                        continue
                raise _native_api_error(last_api, last_error, last_detail)
            candidate = create_file(
                name,
                0xC0000000,
                0,
                None,
                3,
                _FILE_FLAG_OVERLAPPED,
                None,
            )
            if _invalid_handle(candidate):
                error = ctypes.get_last_error()
                last_api = "CreateFileW"
                last_error = error
                last_detail = "named-pipe connection failed"
                if error in _TRANSIENT_CONNECT_ERRORS:
                    remaining = deadline - time.monotonic()
                    if remaining > 0 and attempt + 1 < _MAX_CONNECT_ATTEMPTS:
                        time.sleep(min(_CONNECT_RETRY_DELAY_SECONDS, remaining))
                        continue
                raise _native_api_error(last_api, last_error, last_detail)
            handle = candidate
            break
        if handle is None or _invalid_handle(handle):
            raise _native_api_error(last_api, last_error, last_detail)
        set_mode = _configure(
            kernel32.SetNamedPipeHandleState,
            [
                wintypes.HANDLE,
                ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(wintypes.DWORD),
            ],
            wintypes.BOOL,
        )
        read_mode = wintypes.DWORD(_PIPE_READMODE_MESSAGE)
        if not set_mode(
            wintypes.HANDLE(_pointer_value(handle)),
            ctypes.byref(read_mode),
            None,
            None,
        ):
            error = ctypes.get_last_error()
            try:
                _close_handle(kernel32, handle)
            except NamedPipeError as cleanup_error:
                raise _native_api_error(
                    "SetNamedPipeHandleState",
                    error,
                    "named-pipe message framing could not be enabled",
                ) from cleanup_error
            raise _native_api_error(
                "SetNamedPipeHandleState",
                error,
                "named-pipe message framing could not be enabled",
            )
        return _pointer_value(handle)

    def get_client_sid(self, handle: int) -> str:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        impersonate = _configure(
            advapi32.ImpersonateNamedPipeClient,
            [wintypes.HANDLE],
            wintypes.BOOL,
        )
        if not impersonate(wintypes.HANDLE(handle)):
            raise _last_api_error(
                "ImpersonateNamedPipeClient",
                "named-pipe client identity could not be impersonated",
            )
        try:
            get_current_thread = _configure(
                kernel32.GetCurrentThread,
                [],
                wintypes.HANDLE,
            )
            open_thread_token = _configure(
                advapi32.OpenThreadToken,
                [
                    wintypes.HANDLE,
                    wintypes.DWORD,
                    wintypes.BOOL,
                    ctypes.POINTER(wintypes.HANDLE),
                ],
                wintypes.BOOL,
            )
            token = wintypes.HANDLE()
            if not open_thread_token(
                get_current_thread(),
                0x0008,
                True,
                ctypes.byref(token),
            ):
                raise _last_api_error(
                    "OpenThreadToken",
                    "named-pipe client token unavailable",
                )
            if _invalid_handle(token):
                raise NamedPipeError("named-pipe client token handle is invalid")
            try:
                return self._token_sid(token, advapi32, kernel32)
            finally:
                _close_handle(kernel32, token)
        finally:
            revert = _configure(advapi32.RevertToSelf, [], wintypes.BOOL)
            if not revert():
                raise _last_api_error(
                    "RevertToSelf",
                    "named-pipe client impersonation could not be reverted",
                )

    def get_server_sid(self, handle: int) -> str:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        get_server_pid = _configure(
            kernel32.GetNamedPipeServerProcessId,
            [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)],
            wintypes.BOOL,
        )
        pid = wintypes.DWORD()
        if not get_server_pid(wintypes.HANDLE(handle), ctypes.byref(pid)):
            raise _last_api_error(
                "GetNamedPipeServerProcessId",
                "named-pipe server process identity unavailable",
            )
        open_process = _configure(
            kernel32.OpenProcess,
            [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD],
            wintypes.HANDLE,
        )
        process = open_process(
            _PROCESS_QUERY_LIMITED_INFORMATION,
            False,
            pid.value,
        )
        if _invalid_handle(process):
            raise _last_api_error(
                "OpenProcess",
                "named-pipe server process could not be opened",
            )
        try:
            token = wintypes.HANDLE()
            open_process_token = _configure(
                advapi32.OpenProcessToken,
                [
                    wintypes.HANDLE,
                    wintypes.DWORD,
                    ctypes.POINTER(wintypes.HANDLE),
                ],
                wintypes.BOOL,
            )
            if not open_process_token(
                process,
                0x0008,
                ctypes.byref(token),
            ):
                raise _last_api_error(
                    "OpenProcessToken",
                    "named-pipe server token unavailable",
                )
            if _invalid_handle(token):
                raise NamedPipeError("named-pipe server token handle is invalid")
            try:
                return self._token_sid(token, advapi32, kernel32)
            finally:
                _close_handle(kernel32, token)
        finally:
            _close_handle(kernel32, process)

    def get_client_process_id(self, handle: int) -> int:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        get_client_pid = _configure(
            kernel32.GetNamedPipeClientProcessId,
            [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)],
            wintypes.BOOL,
        )
        process_id = wintypes.ULONG()
        if not get_client_pid(
            wintypes.HANDLE(handle),
            ctypes.byref(process_id),
        ) or process_id.value <= 0:
            if process_id.value <= 0:
                raise NamedPipeError(
                    "named-pipe client process identity unavailable"
                )
            raise _last_api_error(
                "GetNamedPipeClientProcessId",
                "named-pipe client process identity unavailable",
            )
        return int(process_id.value)

    def get_server_process_id(self, handle: int) -> int:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        get_server_pid = _configure(
            kernel32.GetNamedPipeServerProcessId,
            [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)],
            wintypes.BOOL,
        )
        process_id = wintypes.ULONG()
        if not get_server_pid(
            wintypes.HANDLE(handle),
            ctypes.byref(process_id),
        ) or process_id.value <= 0:
            if process_id.value <= 0:
                raise NamedPipeError(
                    "named-pipe server process identity unavailable"
                )
            raise _last_api_error(
                "GetNamedPipeServerProcessId",
                "named-pipe server process identity unavailable",
            )
        return int(process_id.value)

    def read(self, handle: int, size: int, timeout_seconds: float) -> bytes:
        if type(size) is not int or not 1 <= size <= MAX_REQUEST_BYTES:
            raise NamedPipeError("invalid named-pipe read size")
        _timeout_milliseconds(timeout_seconds)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        create_event = _configure(
            kernel32.CreateEventW,
            [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR],
            wintypes.HANDLE,
        )
        event = create_event(None, True, False, None)
        if _invalid_handle(event):
            error = ctypes.get_last_error()
            raise _native_api_error(
                "CreateEventW",
                error,
                "named-pipe read event unavailable",
            )
        overlapped = _OVERLAPPED(hEvent=wintypes.HANDLE(_pointer_value(event)))
        buffer = ctypes.create_string_buffer(size)
        read = wintypes.DWORD()
        read_file = _configure(
            kernel32.ReadFile,
            [
                wintypes.HANDLE,
                ctypes.c_void_p,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(_OVERLAPPED),
            ],
            wintypes.BOOL,
        )
        try:
            completed = bool(read_file(
                wintypes.HANDLE(handle),
                ctypes.cast(buffer, ctypes.c_void_p),
                size,
                None,
                ctypes.byref(overlapped),
            ))
            if not completed:
                error = ctypes.get_last_error()
                if error != _ERROR_IO_PENDING:
                    raise _native_api_error(
                        "ReadFile",
                        error,
                        "named-pipe read failed",
                    )
            _complete_overlapped(
                kernel32,
                handle,
                event,
                overlapped,
                read,
                timeout_seconds,
                "named-pipe read",
                wait_for_event=not completed,
            )
            return buffer.raw[: read.value]
        finally:
            _close_handle(kernel32, event)

    def write(self, handle: int, data: bytes, timeout_seconds: float) -> None:
        if (
            not isinstance(data, bytes)
            or len(data) > max(MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES)
        ):
            raise NamedPipeError("invalid named-pipe write")
        _timeout_milliseconds(timeout_seconds)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        written = wintypes.DWORD()
        create_event = _configure(
            kernel32.CreateEventW,
            [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR],
            wintypes.HANDLE,
        )
        event = create_event(None, True, False, None)
        if _invalid_handle(event):
            error = ctypes.get_last_error()
            raise _native_api_error(
                "CreateEventW",
                error,
                "named-pipe write event unavailable",
            )
        overlapped = _OVERLAPPED(hEvent=wintypes.HANDLE(_pointer_value(event)))
        buffer = ctypes.create_string_buffer(data, max(1, len(data)))
        write_file = _configure(
            kernel32.WriteFile,
            [
                wintypes.HANDLE,
                ctypes.c_void_p,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(_OVERLAPPED),
            ],
            wintypes.BOOL,
        )
        try:
            completed = bool(write_file(
                wintypes.HANDLE(handle),
                ctypes.cast(buffer, ctypes.c_void_p),
                len(data),
                None,
                ctypes.byref(overlapped),
            ))
            if not completed:
                error = ctypes.get_last_error()
                if error != _ERROR_IO_PENDING:
                    raise _native_api_error(
                        "WriteFile",
                        error,
                        "named-pipe write failed",
                    )
            _complete_overlapped(
                kernel32,
                handle,
                event,
                overlapped,
                written,
                timeout_seconds,
                "named-pipe write",
                wait_for_event=not completed,
            )
            if written.value != len(data):
                raise NamedPipeError("named-pipe write incomplete")
        finally:
            _close_handle(kernel32, event)

    def close(self, handle: int) -> None:
        if _invalid_handle(handle):
            raise NamedPipeError("named-pipe handle is invalid")
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        _close_handle(kernel32, handle)


class WindowsNamedPipeServer:
    def __init__(
        self,
        installation_id: str,
        broker_request: Callable[[dict[str, Any], str], dict[str, Any]],
        *,
        native: NativePipeBoundary,
        diagnostic_sink=None,
        core_owner_sid: str,
        miner_reader_sid: str,
        timeout_seconds: float = 5.0,
    ) -> None:
        if (
            not _INSTALLATION_RE.fullmatch(installation_id)
            or not callable(broker_request)
            or not callable(getattr(native, "create_server", None))
            or not re.fullmatch(r"^S-\d-\d+(?:-\d+)+$", core_owner_sid)
            or not re.fullmatch(r"^S-\d-\d+(?:-\d+)+$", miner_reader_sid)
            or type(timeout_seconds) not in (int, float)
            or not 0 < timeout_seconds <= 30
            or (
                diagnostic_sink is not None
                and not (
                    callable(diagnostic_sink)
                    or callable(getattr(diagnostic_sink, "emit", None))
                )
            )
        ):
            raise NamedPipeError("named-pipe server configuration is invalid")
        self.installation_id = installation_id
        self._broker_request = broker_request
        self._native = native
        self._diagnostic_sink = diagnostic_sink
        self._timeout = float(timeout_seconds)
        self._endpoint = f"\\\\.\\pipe\\VAQYRON-{installation_id}"
        self._sddl = (
            "D:P"
            "(A;;GA;;;SY)"
            f"(A;;GA;;;{core_owner_sid})"
            f"(A;;GA;;;{miner_reader_sid})"
        )
        self.last_run_id = None

    def serve_once(self) -> dict[str, Any]:
        try:
            handle = self._native.create_server(self._endpoint, self._sddl)
        except Exception as exc:
            if not (
                isinstance(exc, NamedPipeTimeoutError)
                and exc.args == ("named-pipe connection timed out",)
            ):
                _emit_named_pipe_diagnostic(
                    self._diagnostic_sink,
                    "server_connection",
                    "failed",
                    details={
                        "exception_type": type(exc).__name__,
                        "native_api": getattr(exc, "native_api", None),
                        "native_error_code": getattr(
                            exc,
                            "win32_error",
                            getattr(exc, "winerror", None),
                        ),
                    },
                )
            raise
        operation = "unknown"
        run_id = None
        try:
            try:
                raw = self._native.read(
                    handle,
                    MAX_REQUEST_BYTES,
                    self._timeout,
                )
            except Exception as exc:
                error_code = getattr(
                    exc,
                    "win32_error",
                    getattr(exc, "winerror", None),
                )
                if error_code != _WAIT_TIMEOUT:
                    _emit_named_pipe_diagnostic(
                        self._diagnostic_sink,
                        "server_request",
                        "read_failed",
                        details={
                            "diagnostic_scope": "pipe_io_failure",
                            "operation": "server_pipe_read",
                            "exception_type": type(exc).__name__,
                            "native_api": getattr(exc, "native_api", None),
                            "native_error_code": error_code,
                        },
                    )
                raise
            try:
                client_sid = self._native.get_client_sid(handle)
            except Exception as exc:
                _emit_named_pipe_diagnostic(
                    self._diagnostic_sink,
                    "server_client_identity",
                    "failed",
                    details={
                        "diagnostic_scope": "pipe_io_failure",
                        "exception_type": type(exc).__name__,
                        "operation": "server_client_identity",
                        "native_api": getattr(exc, "native_api", None),
                        "native_error_code": getattr(
                            exc,
                            "win32_error",
                            getattr(exc, "winerror", None),
                        ),
                    },
                )
                raise
            if len(raw) > MAX_REQUEST_BYTES:
                raise NamedPipeRequestRejectedError(
                    "oversized named-pipe request",
                    predicate="pipe.request_oversized",
                )
            try:
                request = json.loads(
                    raw.decode("utf-8"),
                    object_pairs_hook=_reject_duplicate_json_keys,
                )
            except (
                UnicodeDecodeError,
                json.JSONDecodeError,
                ValueError,
                RecursionError,
                NamedPipeError,
            ) as exc:
                raise NamedPipeRequestRejectedError(
                    "malformed named-pipe request",
                    predicate="pipe.request_malformed_json",
                ) from exc
            common_fields = {
                "operation",
                "installation_id",
                "nonce",
                "issued_at",
            }
            operation_fields = {
                "start": common_fields,
                "status": common_fields,
                "stop": common_fields,
                "session_prepare": common_fields,
                "session_status": common_fields,
                "session_cancel": common_fields,
                "session_release": common_fields,
                "wallet_prepare": common_fields,
                "wallet_status": common_fields,
                "payout_verify": common_fields,
                "issue_mining_authorization": common_fields
                | {"max_total_attempts", "max_runtime_seconds"},
                "consume_mining_authorization": common_fields
                | {"authorization"},
                "acceptance_rpc": common_fields
                | {
                    "role",
                    "run_id",
                    "profile_sha256",
                    "authorization_envelope",
                    "public_anchor",
                    "client_process_id",
                    "client_creation_time",
                    "method",
                    "params",
                    "wallet",
                },
            }
            if type(request) is not dict:
                raise NamedPipeRequestRejectedError(
                    "strict named-pipe request schema required",
                    predicate="pipe.request_not_dict",
                )
            operation = request.get("operation")
            run_id = request.get("run_id")
            self.last_run_id = run_id
            if operation == "acceptance_rpc":
                _emit_named_pipe_diagnostic(
                    self._diagnostic_sink,
                    "server_connection",
                    "accepted",
                    run_id=run_id,
                    details={"operation": operation},
                )
            expected_fields = (
                operation_fields.get(operation)
                if type(operation) is str
                else None
            )
            if expected_fields is None or set(request) != expected_fields:
                raise NamedPipeRequestRejectedError(
                    "strict named-pipe request schema required",
                    predicate="pipe.request_schema_invalid",
                )
            if (
                type(request["installation_id"]) is not str
                or request["installation_id"] != self.installation_id
                or type(request["nonce"]) is not str
                or not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", request["nonce"])
                or not _is_finite_number(request["issued_at"])
            ):
                raise NamedPipeRequestRejectedError(
                    "invalid named-pipe request fields",
                    predicate="pipe.request_fields_invalid",
                )
            try:
                response = self._broker_request(request, client_sid)
            except Exception as exc:
                wire_error = getattr(exc, "wire_error", "request_rejected")
                if wire_error not in ("request_rejected", "temporary_readiness_unavailable"):
                    wire_error = "request_rejected"
                failure_predicate = getattr(exc, "predicate", None)
                _emit_named_pipe_diagnostic(
                    self._diagnostic_sink,
                    "server_request",
                    "rejected",
                    run_id=run_id,
                    details={
                        "operation": operation,
                        "exception_type": type(exc).__name__,
                        "failure_predicate": failure_predicate,
                        "response": wire_error,
                    },
                )
                try:
                    self._native.write(
                        handle,
                        json.dumps(
                            {
                                "schema_version": 1,
                                "error": wire_error,
                            },
                            separators=(",", ":"),
                        ).encode("ascii"),
                        self._timeout,
                    )
                except Exception as write_error:
                    _emit_named_pipe_diagnostic(
                        self._diagnostic_sink,
                        "server_response",
                        "failed",
                        run_id=run_id,
                        details={
                            "operation": operation,
                            "response": wire_error,
                            "failure_predicate": failure_predicate,
                            "exception_type": type(write_error).__name__,
                            "native_api": getattr(
                                write_error,
                                "native_api",
                                None,
                            ),
                            "native_error_code": getattr(
                                write_error,
                                "win32_error",
                                getattr(write_error, "winerror", None),
                            ),
                        },
                    )
                    # Preserve original fatal/non-recoverable exceptions during
                    # secondary write failures, and preserve recoverable request
                    # rejections across benign client disconnects, but never
                    # silently suppress unexpected pipe write failures behind a
                    # recoverable request error.
                    if (
                        not _is_recoverable_request_error(exc)
                        or _is_client_disconnect_pipe_error(write_error)
                    ):
                        raise exc
                    raise
                _emit_named_pipe_diagnostic(
                    self._diagnostic_sink,
                    "server_response",
                    "sent",
                    run_id=run_id,
                    details={
                        "operation": operation,
                        "failure_predicate": failure_predicate,
                        "response": wire_error,
                    },
                )
                raise
            encoded = json.dumps(
                response,
                separators=(",", ":"),
                allow_nan=False,
                ensure_ascii=True,
            ).encode("utf-8")
            if len(encoded) > MAX_RESPONSE_BYTES:
                raise NamedPipeError("oversized named-pipe response")
            try:
                self._native.write(handle, encoded, self._timeout)
            except Exception as exc:
                _emit_named_pipe_diagnostic(
                    self._diagnostic_sink,
                    "server_response",
                    "failed",
                    run_id=run_id,
                    details={
                        "operation": operation,
                        "exception_type": type(exc).__name__,
                        "native_api": getattr(exc, "native_api", None),
                        "native_error_code": getattr(
                            exc,
                            "win32_error",
                            getattr(exc, "winerror", None),
                        ),
                    },
                )
                raise
            _emit_named_pipe_diagnostic(
                self._diagnostic_sink,
                "server_response",
                "sent",
                run_id=run_id,
                details={"operation": operation, "response": "success"},
            )
            return response
        finally:
            active_error = sys.exc_info()[1]
            cleanup_failed = False
            try:
                self._native.close(handle)
            except Exception as exc:
                cleanup_failed = True
                _emit_named_pipe_diagnostic(
                    self._diagnostic_sink,
                    "server_cleanup",
                    "failed",
                    run_id=run_id,
                    details={
                        "operation": operation,
                        "exception_type": type(exc).__name__,
                        "native_api": getattr(exc, "native_api", None),
                        "native_error_code": getattr(
                            exc,
                            "win32_error",
                            getattr(exc, "winerror", None),
                        ),
                    },
                )
                # Never let pipe cleanup failures mask an active fatal/non-recoverable
                # exception, but do not silently suppress unexpected cleanup failures
                # behind recoverable request errors or benign client disconnects.
                if (
                    active_error is None
                    or _is_recoverable_request_error(active_error)
                    or _is_client_disconnect_pipe_error(active_error)
                ):
                    raise
            if not cleanup_failed:
                _emit_named_pipe_diagnostic(
                    self._diagnostic_sink,
                    "server_cleanup",
                    "completed",
                    run_id=run_id,
                    details={"operation": operation},
                )


class WindowsNamedPipeClient:
    def __init__(
        self,
        installation_id: str,
        expected_server_sid: str,
        *,
        native: NativePipeBoundary,
        diagnostic_sink=None,
        timeout_seconds: float = 5.0,
    ) -> None:
        if (
            not _INSTALLATION_RE.fullmatch(installation_id)
            or not isinstance(expected_server_sid, str)
            or not re.fullmatch(r"^S-\d-\d+(?:-\d+)+$", expected_server_sid)
            or type(timeout_seconds) not in (int, float)
            or not 0 < timeout_seconds <= 30
            or (
                diagnostic_sink is not None
                and not (
                    callable(diagnostic_sink)
                    or callable(getattr(diagnostic_sink, "emit", None))
                )
            )
        ):
            raise NamedPipeError("named-pipe client configuration is invalid")
        self._endpoint = f"\\\\.\\pipe\\VAQYRON-{installation_id}"
        self._server_sid = expected_server_sid
        self._native = native
        self._diagnostic_sink = diagnostic_sink
        self._timeout = float(timeout_seconds)

    def request(self, request: dict[str, Any], *, deadline: float | None = None) -> dict[str, Any]:
        def remaining():
            if deadline is None:
                return self._timeout
            left = deadline - time.monotonic()
            if not left > 0:
                raise NamedPipeError("named-pipe request deadline expired")
            return min(self._timeout, left)

        if type(request) is not dict:
            raise NamedPipeError("malformed named-pipe request")
        run_id = request.get("run_id")
        operation = request.get("operation")
        try:
            handle = self._native.connect_server(self._endpoint, remaining())
        except Exception as exc:
            _emit_named_pipe_diagnostic(
                self._diagnostic_sink,
                "client_connection",
                "failed",
                run_id=run_id,
                details={
                    "operation": operation,
                    "exception_type": type(exc).__name__,
                    "native_api": getattr(exc, "native_api", None),
                    "native_error_code": getattr(
                        exc,
                        "win32_error",
                        getattr(exc, "winerror", None),
                    ),
                },
            )
            raise
        _emit_named_pipe_diagnostic(
            self._diagnostic_sink,
            "client_connection",
            "connected",
            run_id=run_id,
            details={"operation": operation},
        )
        try:
            server_sid = self._native.get_server_sid(handle)
            if server_sid.casefold() != self._server_sid.casefold():
                _emit_named_pipe_diagnostic(
                    self._diagnostic_sink,
                    "client_server_identity",
                    "rejected",
                    run_id=run_id,
                    details={"operation": operation},
                )
                raise NamedPipeError("incorrect named-pipe server identity")
            encoded = json.dumps(
                request,
                separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8")
            if len(encoded) > MAX_REQUEST_BYTES:
                raise NamedPipeError("oversized named-pipe request")
            try:
                self._native.write(handle, encoded, remaining())
            except Exception as exc:
                _emit_named_pipe_diagnostic(
                    self._diagnostic_sink,
                    "client_request",
                    "write_failed",
                    run_id=run_id,
                    details={
                        "operation": operation,
                        "exception_type": type(exc).__name__,
                        "native_api": getattr(exc, "native_api", None),
                        "native_error_code": getattr(
                            exc,
                            "win32_error",
                            getattr(exc, "winerror", None),
                        ),
                    },
                )
                raise
            _emit_named_pipe_diagnostic(
                self._diagnostic_sink,
                "client_request",
                "sent",
                run_id=run_id,
                details={"operation": operation},
            )
            try:
                raw = self._native.read(
                    handle,
                    MAX_RESPONSE_BYTES,
                    remaining(),
                )
            except Exception as exc:
                _emit_named_pipe_diagnostic(
                    self._diagnostic_sink,
                    "client_response",
                    "read_failed",
                    run_id=run_id,
                    details={
                        "operation": operation,
                        "exception_type": type(exc).__name__,
                        "native_api": getattr(exc, "native_api", None),
                        "native_error_code": getattr(
                            exc,
                            "win32_error",
                            getattr(exc, "winerror", None),
                        ),
                    },
                )
                raise
            remaining()
            if len(raw) > MAX_RESPONSE_BYTES:
                raise NamedPipeError("oversized named-pipe response")
            try:
                response = json.loads(
                    raw.decode("utf-8"),
                    object_pairs_hook=_reject_duplicate_json_keys,
                )
            except (UnicodeDecodeError, json.JSONDecodeError, NamedPipeError) as exc:
                raise NamedPipeError("malformed named-pipe response") from exc
            if type(response) is not dict:
                raise NamedPipeError("malformed named-pipe response")
            _emit_named_pipe_diagnostic(
                self._diagnostic_sink,
                "client_response",
                "received",
                run_id=run_id,
                details={
                    "operation": operation,
                    "request_rejected": response.get("error")
                    == "request_rejected",
                },
            )
            return response
        finally:
            try:
                self._native.close(handle)
            except Exception as exc:
                _emit_named_pipe_diagnostic(
                    self._diagnostic_sink,
                    "client_cleanup",
                    "failed",
                    run_id=run_id,
                    details={
                        "operation": operation,
                        "exception_type": type(exc).__name__,
                        "native_api": getattr(exc, "native_api", None),
                        "native_error_code": getattr(
                            exc,
                            "win32_error",
                            getattr(exc, "winerror", None),
                        ),
                    },
                )
                raise
            _emit_named_pipe_diagnostic(
                self._diagnostic_sink,
                "client_cleanup",
                "completed",
                run_id=run_id,
                details={"operation": operation},
            )
