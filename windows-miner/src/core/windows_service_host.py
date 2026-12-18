"""Windows service dispatcher for the CoreOwner broker host."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import json
import os
import re
import stat
import sys
import threading
import time
import traceback
from dataclasses import dataclass
from datetime import datetime, timezone

from core.core_owner_broker_entry import CoreOwnerBrokerEntryError


_SERVICE_STOPPED = 0x00000001
_SERVICE_START_PENDING = 0x00000002
_SERVICE_STOP_PENDING = 0x00000003
_SERVICE_RUNNING = 0x00000004
_SERVICE_ACCEPT_STOP = 0x00000001
_SERVICE_ACCEPT_SHUTDOWN = 0x00000004
_SERVICE_ACCEPT_POWEREVENT = 0x40
_SERVICE_ACCEPT_SESSIONCHANGE = 0x80
_SERVICE_CONTROL_STOP = 0x00000001
_SERVICE_CONTROL_SHUTDOWN = 0x00000005
_SERVICE_CONTROL_INTERROGATE = 0x00000004
_ERROR_CALL_NOT_IMPLEMENTED = 120
_ERROR_SERVICE_SPECIFIC_ERROR = 1066
_ERROR_SERVICE_CANNOT_ACCEPT_CTRL = 1061
_SENSITIVE_ASSIGNMENT_RE = re.compile(
    r"""(?ix)
    (["']?(?:password|passwd|secret|token|authorization(?:[_ -]?signature)?|
    signature|private[_ -]?key|wallet[_ -]?key|rpcuser|rpcpassword|rpcauth)["']?
    \s*[:=]\s*)
    (?:"[^"]*"|'[^']*'|[^\s,;}\]]+)
    """
)
_URL_CREDENTIAL_RE = re.compile(r"(?i)(https?://[^:/\s]+:)[^@/\s]+@")
_WIF_PRIVATE_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9])[5KLc][1-9A-HJ-NP-Za-km-z]{50,51}(?![A-Za-z0-9])"
)
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----",
    re.IGNORECASE | re.DOTALL,
)
_BASIC_AUTH_RE = re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/=]{16,}")
_NATIVE_API_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*W?)\s+failed\b")
_WIN32_ERROR_RE = re.compile(r"\bWin32(?:\s+error)?\s*[:=]?\s*(\d+)\b", re.I)
_NTSTATUS_RE = re.compile(r"\bNTSTATUS\s*[:=]\s*(0x[0-9a-f]{1,8})\b", re.I)
_RUNTIME_DIAGNOSTIC_SEQUENCE_LOCK = threading.Lock()
_RUNTIME_DIAGNOSTIC_SEQUENCE = 0


def _safe_diagnostic_text(value, *, limit=512):
    text = str(value)
    text = _PEM_PRIVATE_KEY_RE.sub("[REDACTED PRIVATE KEY]", text)
    text = _URL_CREDENTIAL_RE.sub(r"\1[REDACTED]@", text)
    text = _BASIC_AUTH_RE.sub("Basic [REDACTED]", text)
    text = _SENSITIVE_ASSIGNMENT_RE.sub(r"\1[REDACTED]", text)
    text = _WIF_PRIVATE_KEY_RE.sub("[REDACTED WALLET KEY]", text)
    text = "".join(
        character if character.isprintable() else " "
        for character in text
    )
    return text[:limit]


def safe_diagnostic_message(error):
    return _safe_diagnostic_text(error)


def _exception_chain(error):
    records = []
    seen = set()
    pending = [error]
    while pending and len(records) < 8:
        current = pending.pop(0)
        if not isinstance(current, BaseException) or id(current) in seen:
            continue
        seen.add(id(current))
        message = _safe_diagnostic_text(current)
        record = {
            "type": type(current).__name__,
            "message": message,
            "frames": [
                {
                    "file": _safe_diagnostic_text(
                        os.path.basename(frame.filename),
                        limit=160,
                    ),
                    "line": int(frame.lineno),
                    "function": _safe_diagnostic_text(
                        frame.name,
                        limit=96,
                    ),
                }
                for frame in traceback.extract_tb(current.__traceback__)[-6:]
            ],
        }
        diagnostic_stage = getattr(current, "diagnostic_stage", None)
        if isinstance(diagnostic_stage, str):
            record["diagnostic_stage"] = _safe_diagnostic_text(
                diagnostic_stage,
                limit=96,
            )
        native_api = getattr(current, "native_api", None)
        native_code = getattr(
            current,
            "native_error_code",
            getattr(current, "winerror", None),
        )
        if not isinstance(native_api, str):
            api_match = _NATIVE_API_RE.search(message)
            native_api = api_match.group(1) if api_match else None
        if type(native_code) is not int:
            win32_match = _WIN32_ERROR_RE.search(message)
            ntstatus_match = _NTSTATUS_RE.search(message)
            if win32_match:
                native_code = int(win32_match.group(1))
            elif ntstatus_match:
                native_code = ntstatus_match.group(1).upper()
        if isinstance(native_api, str):
            record["native_api"] = _safe_diagnostic_text(
                native_api,
                limit=96,
            )
        if type(native_code) is int and 0 <= native_code <= 0xFFFFFFFF:
            record["native_error_code"] = native_code
        elif isinstance(native_code, str) and re.fullmatch(
            r"0x[0-9A-Fa-f]{1,8}",
            native_code,
        ):
            record["native_error_code"] = native_code.upper()
        records.append(record)
        children = getattr(current, "exceptions", None)
        if isinstance(children, tuple):
            pending.extend(children)
        cause = current.__cause__ or (
            None if current.__suppress_context__ else current.__context__
        )
        if isinstance(cause, BaseException):
            pending.append(cause)
    return records


def emit_runtime_diagnostic(
    sink,
    *,
    component,
    operation,
    outcome,
    details=None,
    run_id=None,
):
    global _RUNTIME_DIAGNOSTIC_SEQUENCE
    if sink is None:
        return

    def bounded(value, depth=0, field_name=""):
        if depth > 4:
            return "[TRUNCATED]"
        if field_name and re.search(
            r"(?i)(?:password|passwd|secret|token|private.?key|"
            r"wallet.?key|rpcuser|rpcpassword|rpcauth|cookie|mnemonic|"
            r"seed.?phrase|xprv)",
            field_name,
        ):
            return "[REDACTED]"
        if type(value) is str:
            return _safe_diagnostic_text(value, limit=256)
        if type(value) is dict:
            return {
                _safe_diagnostic_text(key, limit=64): bounded(
                    item,
                    depth + 1,
                    key,
                )
                for key, item in list(value.items())[:32]
                if type(key) is str
            }
        if type(value) in (list, tuple):
            return [bounded(item, depth + 1) for item in value[:32]]
        if value is None or type(value) in (bool, int, float):
            return value
        return _safe_diagnostic_text(type(value).__name__, limit=64)

    with _RUNTIME_DIAGNOSTIC_SEQUENCE_LOCK:
        _RUNTIME_DIAGNOSTIC_SEQUENCE += 1
        sequence = _RUNTIME_DIAGNOSTIC_SEQUENCE
    record = {
        "schema": 1,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "process_id": os.getpid(),
        "component": _safe_diagnostic_text(component, limit=64),
        "operation": _safe_diagnostic_text(operation, limit=96),
        "sequence": sequence,
        "run_id": (
            _safe_diagnostic_text(run_id, limit=64)
            if type(run_id) is str
            else None
        ),
        "outcome": _safe_diagnostic_text(outcome, limit=64),
    }
    if details is not None:
        record["details"] = bounded(details)
    try:
        emit = sink if callable(sink) else getattr(sink, "emit", None)
        if not callable(emit) or emit(record) is False:
            raise CoreOwnerBrokerEntryError(
                "runtime diagnostic sink rejected the event"
            )
    except Exception as diagnostic_error:
        print(
            "HYBRID_SERVICE_DIAGNOSTICS=UNAVAILABLE "
            f"component={record['component']} "
            f"operation={record['operation']} "
            f"error_type={type(diagnostic_error).__name__}",
            file=sys.stderr,
        )


class _SERVICE_STATUS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wintypes.DWORD),
        ("dwCurrentState", wintypes.DWORD),
        ("dwControlsAccepted", wintypes.DWORD),
        ("dwWin32ExitCode", wintypes.DWORD),
        ("dwServiceSpecificExitCode", wintypes.DWORD),
        ("dwCheckPoint", wintypes.DWORD),
        ("dwWaitHint", wintypes.DWORD),
    ]


@dataclass(frozen=True)
class ServiceStatus:
    current_state: int
    controls_accepted: int = 0
    win32_exit_code: int = 0
    service_specific_exit_code: int = 0
    checkpoint: int = 0
    wait_hint_ms: int = 0


@dataclass
class _ServiceOperation:
    name: str
    completed: threading.Event
    result: object = None
    error: Exception | None = None
    thread: threading.Thread | None = None
    completed_at: float | None = None


class WindowsServiceApi:
    def dispatch(self, service_name, service_main): ...

    def register_control_handler(self, service_name, handler): ...

    def set_status(self, status_handle, status): ...


class Win32WindowsServiceApi:
    """Typed Win32 service dispatcher binding with retained callback lifetimes."""

    def __init__(self, *, library_factory=None):
        self._library_factory = library_factory
        self._callbacks = []
        self._advapi32 = None

    def _library(self):
        factory = self._library_factory or getattr(ctypes, "WinDLL", None)
        if not callable(factory):
            raise CoreOwnerBrokerEntryError("Win32 service dispatcher is unavailable")
        try:
            library = factory("advapi32", use_last_error=True)
        except OSError as exc:
            raise CoreOwnerBrokerEntryError(
                "Windows service dispatcher library is unavailable"
            ) from exc
        self._advapi32 = library
        return library

    @staticmethod
    def _callback_type(restype, *argtypes):
        factory = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)
        return factory(restype, *argtypes)

    def dispatch(self, service_name, service_main):
        advapi32 = self._library()
        service_main_type = self._callback_type(
            None,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.LPWSTR),
        )
        handler_type = self._callback_type(
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            ctypes.c_void_p,
        )

        class SERVICE_TABLE_ENTRYW(ctypes.Structure):
            _fields_ = [
                ("lpServiceName", wintypes.LPWSTR),
                ("lpServiceProc", service_main_type),
            ]

        def service_main_callback(argc, argv):
            service_main(int(argc), argv)

        callback = service_main_type(service_main_callback)
        table = (SERVICE_TABLE_ENTRYW * 2)()
        table[0].lpServiceName = service_name
        table[0].lpServiceProc = callback
        table[1].lpServiceName = None
        table[1].lpServiceProc = service_main_type()
        advapi32.StartServiceCtrlDispatcherW.argtypes = [
            ctypes.POINTER(SERVICE_TABLE_ENTRYW)
        ]
        advapi32.StartServiceCtrlDispatcherW.restype = wintypes.BOOL
        self._callbacks.extend((service_main_type, handler_type, callback, table))
        if not advapi32.StartServiceCtrlDispatcherW(table):
            error = ctypes.get_last_error()
            raise CoreOwnerBrokerEntryError(
                f"StartServiceCtrlDispatcherW failed: Win32 {error}"
            )
        return True

    def register_control_handler(self, service_name, handler):
        if self._advapi32 is None:
            raise CoreOwnerBrokerEntryError(
                "service dispatcher has not been initialized"
            )
        callback_type = self._callback_type(
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            ctypes.c_void_p,
        )
        callback = callback_type(handler)
        self._advapi32.RegisterServiceCtrlHandlerExW.argtypes = [
            wintypes.LPCWSTR,
            callback_type,
            ctypes.c_void_p,
        ]
        self._advapi32.RegisterServiceCtrlHandlerExW.restype = wintypes.HANDLE
        handle = self._advapi32.RegisterServiceCtrlHandlerExW(
            service_name,
            callback,
            None,
        )
        if not handle:
            error = ctypes.get_last_error()
            raise CoreOwnerBrokerEntryError(
                f"RegisterServiceCtrlHandlerExW failed: Win32 {error}"
            )
        self._callbacks.append(callback)
        return handle

    def set_status(self, status_handle, status):
        if self._advapi32 is None:
            raise CoreOwnerBrokerEntryError(
                "service dispatcher has not been initialized"
            )
        self._advapi32.SetServiceStatus.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_SERVICE_STATUS),
        ]
        self._advapi32.SetServiceStatus.restype = wintypes.BOOL
        native_status = _SERVICE_STATUS(
            0x00000010,
            status.current_state,
            status.controls_accepted,
            status.win32_exit_code,
            status.service_specific_exit_code,
            status.checkpoint,
            status.wait_hint_ms,
        )
        if not self._advapi32.SetServiceStatus(
            status_handle,
            ctypes.byref(native_status),
        ):
            error = ctypes.get_last_error()
            raise CoreOwnerBrokerEntryError(
                f"SetServiceStatus failed: Win32 {error}"
            )
        return True


class WindowsEventLogDiagnosticSink:
    """Write bounded, sanitized startup diagnostics to the Application log."""

    _fallback_lock = threading.Lock()
    _fallback_max_bytes = 256 * 1024
    _fallback_max_record_bytes = 24576
    _routine_fallback_outcomes = frozenset(
        {"verified", "connected", "sent", "received", "observed"}
    )

    def __init__(
        self,
        *,
        library_factory=None,
        fallback_path=None,
        fallback_failures_only=False,
    ):
        self._library_factory = library_factory
        self._fallback_path = fallback_path
        self._fallback_failures_only = bool(fallback_failures_only)

    def configure_fallback_path(self, fallback_path, *, failures_only=None):
        path = os.fspath(fallback_path)
        if not os.path.isabs(path) or not os.path.dirname(path):
            raise CoreOwnerBrokerEntryError(
                "startup diagnostic fallback path is invalid"
            )
        self._fallback_path = path
        if failures_only is not None:
            self._fallback_failures_only = bool(failures_only)

    def _should_write_fallback(self, record):
        if self._fallback_path is None:
            return False
        if not self._fallback_failures_only:
            return True
        if type(record) is not dict:
            return True
        if record.get("exception_chain") or record.get("failure_role"):
            return True
        phase = record.get("phase")
        if phase in {
            "startup",
            "startup-readiness",
            "service-liveness",
            "cleanup",
            "cleanup-recovery",
        }:
            return True
        outcome = record.get("outcome")
        if type(outcome) is str and outcome in self._routine_fallback_outcomes:
            return False
        return True

    @staticmethod
    def _fallback_file_stat(path):
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return None
        if (
            not stat.S_ISREG(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & 0x400
            or getattr(info, "st_nlink", 1) != 1
        ):
            raise CoreOwnerBrokerEntryError(
                "startup diagnostic fallback file is unsafe"
            )
        return info

    def _write_fallback(self, event_text):
        if self._fallback_path is None:
            return False
        path = os.fspath(self._fallback_path)
        parent = os.path.dirname(path)
        if not parent or not os.path.isabs(path):
            raise CoreOwnerBrokerEntryError(
                "startup diagnostic fallback path is invalid"
            )
        parent_stat = os.stat(parent, follow_symlinks=False)
        if (
            not stat.S_ISDIR(parent_stat.st_mode)
            or getattr(parent_stat, "st_file_attributes", 0) & 0x400
        ):
            raise CoreOwnerBrokerEntryError(
                "startup diagnostic fallback directory is unsafe"
            )
        payload = (event_text + "\n").encode("utf-8")
        if (
            len(payload) > self._fallback_max_record_bytes
            or len(payload) > self._fallback_max_bytes
        ):
            raise CoreOwnerBrokerEntryError(
                "startup diagnostic fallback record exceeds its storage bound"
            )
        flags = os.O_WRONLY | os.O_APPEND
        flags |= getattr(os, "O_BINARY", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        with self._fallback_lock:
            path_stat = self._fallback_file_stat(path)
            if (
                path_stat is not None
                and path_stat.st_size + len(payload) > self._fallback_max_bytes
            ):
                archive = path + ".previous"
                self._fallback_file_stat(archive)
                os.replace(path, archive)
                path_stat = None
            if path_stat is None:
                flags |= os.O_CREAT | os.O_EXCL
            descriptor = os.open(path, flags, 0o600)
            try:
                opened = os.fstat(descriptor)
                if (
                    not stat.S_ISREG(opened.st_mode)
                    or getattr(opened, "st_file_attributes", 0) & 0x400
                    or getattr(opened, "st_nlink", 1) != 1
                    or opened.st_size + len(payload)
                    > self._fallback_max_bytes
                    or (
                        path_stat is not None
                        and (
                            getattr(opened, "st_dev", None)
                            != getattr(path_stat, "st_dev", None)
                            or getattr(opened, "st_ino", None)
                            != getattr(path_stat, "st_ino", None)
                        )
                    )
                ):
                    raise CoreOwnerBrokerEntryError(
                        "startup diagnostic fallback file exceeded bounds or changed"
                    )
                offset = 0
                while offset < len(payload):
                    written = os.write(descriptor, payload[offset:])
                    if written <= 0:
                        raise OSError("diagnostic evidence write made no progress")
                    offset += written
            finally:
                os.close(descriptor)
        return True

    def emit(self, record):
        sensitive_field = re.compile(
            r"(?i)(?:password|passwd|secret|token|private.?key|"
            r"wallet.?key|rpcuser|rpcpassword|rpcauth|cookie|mnemonic|"
            r"seed.?phrase|xprv)"
        )

        def sanitize(value, depth=0, field_name=""):
            if depth > 8:
                return "[TRUNCATED]"
            if field_name and sensitive_field.search(field_name):
                return "[REDACTED]"
            if type(value) is str:
                return _safe_diagnostic_text(value, limit=1024)
            if type(value) is dict:
                return {
                    _safe_diagnostic_text(key, limit=96): sanitize(
                        item,
                        depth + 1,
                        key,
                    )
                    for key, item in list(value.items())[:32]
                    if type(key) is str
                }
            if type(value) in (list, tuple):
                return [sanitize(item, depth + 1) for item in value[:32]]
            if value is None or type(value) in (bool, int, float):
                return value
            return _safe_diagnostic_text(type(value).__name__, limit=96)

        event_text = (
            "VAQYRON_HYBRID_SERVICE_DIAGNOSTIC "
            + json.dumps(
                sanitize(record),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
            )
        )
        fallback_written = False
        fallback_error = None
        if self._should_write_fallback(record):
            try:
                fallback_written = self._write_fallback(event_text)
            except Exception as exc:
                fallback_error = exc
        if os.name != "nt":
            if fallback_written:
                return True
            raise CoreOwnerBrokerEntryError(
                "Windows Application event log and fallback are unavailable"
            ) from fallback_error
        try:
            factory = self._library_factory or getattr(ctypes, "WinDLL", None)
            if not callable(factory):
                raise CoreOwnerBrokerEntryError(
                    "Windows Application event log API is unavailable"
                )
            advapi32 = factory("advapi32", use_last_error=True)
            advapi32.RegisterEventSourceW.argtypes = [
                wintypes.LPCWSTR,
                wintypes.LPCWSTR,
            ]
            advapi32.RegisterEventSourceW.restype = wintypes.HANDLE
            advapi32.ReportEventW.argtypes = [
                wintypes.HANDLE,
                wintypes.WORD,
                wintypes.WORD,
                wintypes.DWORD,
                ctypes.c_void_p,
                wintypes.WORD,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.LPCWSTR),
                ctypes.c_void_p,
            ]
            advapi32.ReportEventW.restype = wintypes.BOOL
            advapi32.DeregisterEventSource.argtypes = [wintypes.HANDLE]
            advapi32.DeregisterEventSource.restype = wintypes.BOOL
            source = advapi32.RegisterEventSourceW(None, "Application")
            if not source:
                error = ctypes.get_last_error()
                raise OSError(
                    error,
                    f"RegisterEventSourceW failed (Win32 error {error})",
                )
            reported = False
            try:
                if len(event_text) > 28000:
                    raise CoreOwnerBrokerEntryError(
                        "startup diagnostic event exceeds its size limit"
                    )
                strings = (wintypes.LPCWSTR * 1)(event_text)
                if not advapi32.ReportEventW(
                    source,
                    0x0001,
                    0,
                    1003,
                    None,
                    1,
                    0,
                    strings,
                    None,
                ):
                    error = ctypes.get_last_error()
                    raise OSError(
                        error,
                        f"ReportEventW failed (Win32 error {error})",
                    )
                reported = True
            finally:
                if not advapi32.DeregisterEventSource(source) and not reported:
                    error = ctypes.get_last_error()
                    raise OSError(
                        error,
                        f"DeregisterEventSource failed (Win32 error {error})",
                    )
            return True
        except Exception as event_error:
            if fallback_written:
                return True
            raise CoreOwnerBrokerEntryError(
                "Windows Application event log and fallback are unavailable"
            ) from event_error


class CoreOwnerWindowsService:
    def __init__(
        self,
        service_name,
        host,
        *,
        readiness_probe,
        service_api=None,
        diagnostic_sink=None,
        startup_timeout_seconds=30.0,
        shutdown_timeout_seconds=30.0,
        status_poll_interval_seconds=0.1,
        checkpoint_interval_seconds=1.0,
        clock=time.monotonic,
        sleep=time.sleep,
    ):
        if (
            not isinstance(service_name, str)
            or not service_name
            or not callable(getattr(host, "start_server", None))
            or not callable(getattr(host, "stop_server", None))
            or not hasattr(host, "server_running")
            or not callable(readiness_probe)
            or type(startup_timeout_seconds) not in (int, float)
            or not 0.1 <= float(startup_timeout_seconds) <= 300.0
            or type(shutdown_timeout_seconds) not in (int, float)
            or not 0.1 <= float(shutdown_timeout_seconds) <= 120.0
            or type(status_poll_interval_seconds) not in (int, float)
            or not 0.01 <= float(status_poll_interval_seconds) <= 1.0
            or type(checkpoint_interval_seconds) not in (int, float)
            or not 0.01 <= float(checkpoint_interval_seconds) <= 5.0
        ):
            raise CoreOwnerBrokerEntryError(
                "CoreOwner Windows service configuration is invalid"
            )
        self._service_name = service_name
        self._host = host
        self._probe = readiness_probe
        self._api = service_api or Win32WindowsServiceApi()
        self._diagnostic_sink = diagnostic_sink
        role = getattr(host, "role", None)
        if role not in {"core", "miner"}:
            role = getattr(getattr(host, "_arguments", None), "role", None)
        self._role = role if role in {"core", "miner"} else "unknown"
        self._startup_timeout = float(startup_timeout_seconds)
        self._shutdown_timeout = float(shutdown_timeout_seconds)
        self._status_poll_interval = float(status_poll_interval_seconds)
        self._checkpoint_interval = float(checkpoint_interval_seconds)
        self._clock = clock
        self._sleep = sleep
        self._stop_requested = threading.Event()
        self._status_handle = None
        self._status_lock = threading.Lock()
        self._publish_lock = threading.Lock()
        self._transition_lock = threading.Lock()
        self._operation_lock = threading.Lock()
        self._cleanup_lock = threading.Lock()
        self._cleanup_active = False
        self._active_operation: _ServiceOperation | None = None
        self._cleanup_quarantined = False
        self._status = ServiceStatus(_SERVICE_START_PENDING)
        self._checkpoint = 0
        self._exit_code = 0
        self._started_host = False
        self._diagnostic_once = set()
        self._primary_failure = None

    def _emit_diagnostic(
        self,
        phase,
        outcome,
        *,
        error=None,
        detail=None,
        once=False,
    ):
        sink = self._diagnostic_sink
        if sink is None:
            return
        safe_phase = _safe_diagnostic_text(phase, limit=96)
        if once:
            key = (safe_phase, str(outcome))
            if key in self._diagnostic_once:
                return
            self._diagnostic_once.add(key)
        try:
            record = {
                "schema": 1,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "service_name": _safe_diagnostic_text(
                    self._service_name,
                    limit=128,
                ),
                "role": self._role,
                "process_id": os.getpid(),
                "phase": safe_phase,
                "outcome": _safe_diagnostic_text(outcome, limit=64),
            }
            if error is not None:
                record["exception_chain"] = _exception_chain(error)
            if detail is not None:
                record["detail"] = _safe_diagnostic_text(
                    detail,
                    limit=256,
                )
            secondary = safe_phase.startswith(
                ("cleanup", "operation-drain")
            )
            if secondary:
                record["failure_role"] = "secondary"
                if self._primary_failure is not None:
                    record["primary_failure"] = self._primary_failure
            elif outcome not in {
                "success",
                "verified",
                "started",
                "checking",
                "accepted",
                "in_progress",
            }:
                record["failure_role"] = "primary"
                if self._primary_failure is None:
                    self._primary_failure = {
                        "phase": safe_phase,
                        "outcome": _safe_diagnostic_text(
                            outcome,
                            limit=64,
                        ),
                        "exception_chain": record.get(
                            "exception_chain",
                            [],
                        ),
                        "detail": record.get("detail", ""),
                    }
            emit = sink if callable(sink) else getattr(sink, "emit", None)
            if not callable(emit):
                raise CoreOwnerBrokerEntryError(
                    "startup diagnostic sink is unavailable"
                )
            if emit(record) is False:
                raise CoreOwnerBrokerEntryError(
                    "startup diagnostic sink rejected the event"
                )
        except Exception as diagnostic_error:
            print(
                "HYBRID_SERVICE_DIAGNOSTICS=UNAVAILABLE "
                f"phase={safe_phase} "
                f"error_type={type(diagnostic_error).__name__}",
                file=sys.stderr,
            )
            try:
                diagnostic_chain = _exception_chain(diagnostic_error)
            except Exception:
                diagnostic_chain = ()
            for native_error in diagnostic_chain:
                if "native_api" in native_error:
                    suffix = (
                        f" native_api={native_error['native_api']}"
                        f" native_error_code="
                        f"{native_error.get('native_error_code', 'unknown')}"
                    )
                    print(
                        "HYBRID_SERVICE_DIAGNOSTICS=API_FAILURE"
                        + suffix,
                        file=sys.stderr,
                    )

    @property
    def last_status(self):
        with self._status_lock:
            return self._status

    def run(self):
        if not callable(getattr(self._api, "dispatch", None)):
            raise CoreOwnerBrokerEntryError(
                "Windows service dispatcher boundary is incomplete"
            )
        self._api.dispatch(self._service_name, self._service_main)
        return self._exit_code

    def _publish(
        self,
        state,
        *,
        controls=0,
        win32_exit_code=0,
        specific_exit_code=0,
        pending=False,
        wait_hint_ms=30000,
    ):
        with self._publish_lock:
            if pending:
                self._checkpoint += 1
                checkpoint = self._checkpoint
                wait_hint = max(1000, min(30000, int(wait_hint_ms)))
            else:
                self._checkpoint = 0
                checkpoint = 0
                wait_hint = 0
            status = ServiceStatus(
                state,
                controls,
                win32_exit_code,
                specific_exit_code,
                checkpoint,
                wait_hint,
            )
            with self._status_lock:
                self._status = status
            if self._status_handle is not None:
                if self._api.set_status(self._status_handle, status) is not True:
                    raise CoreOwnerBrokerEntryError(
                        "Windows service status update failed"
                    )

    def _register_handler(self):
        register = getattr(self._api, "register_control_handler", None)
        if not callable(register):
            raise CoreOwnerBrokerEntryError(
                "Windows service control handler is unavailable"
            )
        self._status_handle = register(
            self._service_name,
            self._control_handler,
        )
        if not self._status_handle:
            raise CoreOwnerBrokerEntryError(
                "Windows service control handler registration failed"
            )

    def _control_handler(self, control, event_type=0, event_data=None, context=None):
        try:
            if control in (_SERVICE_CONTROL_STOP, _SERVICE_CONTROL_SHUTDOWN):
                with self._transition_lock:
                    current = self.last_status
                    if current.current_state == _SERVICE_STOPPED:
                        return 0
                    if self._cleanup_quarantined:
                        self._emit_diagnostic(
                            "control-handler",
                            "control-rejected-quarantined",
                            detail=(
                                f"control={int(control)} "
                                "win32_return_code="
                                f"{_ERROR_SERVICE_CANNOT_ACCEPT_CTRL}"
                            ),
                        )
                        return _ERROR_SERVICE_CANNOT_ACCEPT_CTRL
                    if (
                        current.current_state == _SERVICE_STOP_PENDING
                        or self._stop_requested.is_set()
                    ):
                        return 0
                    self._stop_requested.set()
                    self._publish(
                        (
                            _SERVICE_START_PENDING
                            if current.current_state == _SERVICE_START_PENDING
                            else _SERVICE_STOP_PENDING
                        ),
                        controls=(
                            _SERVICE_ACCEPT_STOP | _SERVICE_ACCEPT_SHUTDOWN
                        ) if current.current_state == _SERVICE_START_PENDING else 0,
                        win32_exit_code=current.win32_exit_code,
                        specific_exit_code=current.service_specific_exit_code,
                        pending=True,
                    )
                return 0
            if control in (13, 14):
                dispatch = getattr(self._host, "dispatch_control", None)
                if dispatch and dispatch(control, event_type, event_data):
                    return 0
            if control == _SERVICE_CONTROL_INTERROGATE:
                status = self.last_status
                if self._status_handle is not None:
                    self._api.set_status(self._status_handle, status)
                return 0
        except Exception as exc:
            self._emit_diagnostic(
                "control-handler",
                "exception",
                error=exc,
            )
            return _ERROR_SERVICE_SPECIFIC_ERROR
        return _ERROR_CALL_NOT_IMPLEMENTED

    def _begin_operation(self, name, operation):
        with self._operation_lock:
            if (
                self._active_operation is not None
                and not self._active_operation.completed.is_set()
            ):
                raise CoreOwnerBrokerEntryError(
                    "a CoreOwner service operation is already active"
                )
            active = _ServiceOperation(name, threading.Event())

            def invoke():
                try:
                    active.result = operation()
                except Exception as exc:
                    active.error = exc
                finally:
                    active.completed_at = self._clock()
                    active.completed.set()

            worker = threading.Thread(
                target=invoke,
                name=f"vaqyron-coreowner-service-{name}",
                daemon=False,
            )
            active.thread = worker
            self._active_operation = active
            try:
                worker.start()
            except Exception:
                self._active_operation = None
                raise
            return active

    def _finish_operation(self, operation):
        if not operation.completed.is_set():
            raise CoreOwnerBrokerEntryError(
                "CoreOwner service operation is still active"
            )
        if operation.thread is not None:
            operation.thread.join()
        with self._operation_lock:
            if self._active_operation is operation:
                self._active_operation = None
        return operation.result, operation.error

    def _wait_operation(
        self,
        operation,
        deadline,
        *,
        state,
        exit_code=0,
        specific_exit_code=0,
        cancel_on_stop=False,
        publish_checkpoints=True,
    ):
        next_checkpoint = self._clock() + self._checkpoint_interval
        while not operation.completed.is_set():
            if cancel_on_stop and self._stop_requested.is_set():
                return "cancelled"
            now = self._clock()
            remaining = deadline - now
            if remaining <= 0:
                return "timeout"
            checkpoint_remaining = max(0.0, next_checkpoint - now)
            wait_seconds = min(
                self._status_poll_interval,
                remaining,
                checkpoint_remaining or self._status_poll_interval,
            )
            operation.completed.wait(wait_seconds)
            now = self._clock()
            if (
                publish_checkpoints
                and not operation.completed.is_set()
                and now >= next_checkpoint
            ):
                self._publish(
                    state,
                    controls=(
                        _SERVICE_ACCEPT_STOP | _SERVICE_ACCEPT_SHUTDOWN
                    ) if state == _SERVICE_START_PENDING else 0,
                    win32_exit_code=exit_code,
                    specific_exit_code=specific_exit_code,
                    pending=True,
                    wait_hint_ms=max(
                        1000,
                        min(30000, int(max(0.0, deadline - now) * 1000)),
                    ),
                )
                next_checkpoint = now + self._checkpoint_interval
        if (
            operation.completed_at is not None
            and operation.completed_at >= deadline
        ):
            return "timeout"
        return "complete"

    def _wait_for_operation(self, operation, *, state, exit_code, specific_exit_code):
        next_checkpoint = self._clock() + self._checkpoint_interval
        while not operation.completed.wait(self._status_poll_interval):
            now = self._clock()
            if now >= next_checkpoint:
                self._publish(
                    state,
                    controls=(
                        _SERVICE_ACCEPT_STOP | _SERVICE_ACCEPT_SHUTDOWN
                    ) if state == _SERVICE_START_PENDING else 0,
                    win32_exit_code=exit_code,
                    specific_exit_code=specific_exit_code,
                    pending=True,
                )
                next_checkpoint = now + self._checkpoint_interval

    def _host_is_running(self):
        try:
            value = self._host.server_running
        except Exception as exc:
            self._emit_diagnostic(
                "service-readiness-state",
                "exception",
                error=exc,
                once=True,
            )
            return None
        return value if type(value) is bool else None

    def _start_host(self):
        cancellable_start = getattr(
            self._host,
            "start_server_with_cancellation",
            None,
        )
        if callable(cancellable_start):
            return cancellable_start(self._stop_requested)
        return self._host.start_server()

    def _publish_running_if_not_cancelled(
        self,
        *,
        win32_exit_code=0,
        specific_exit_code=0,
    ):
        with self._transition_lock:
            if self._stop_requested.is_set():
                return False
            self._publish(
                _SERVICE_RUNNING,
                controls=(
                    _SERVICE_ACCEPT_STOP | _SERVICE_ACCEPT_SHUTDOWN
                    | ((_SERVICE_ACCEPT_POWEREVENT | _SERVICE_ACCEPT_SESSIONCHANGE)
                       if getattr(self._host, "role", None) == "miner" else 0)
                ),
                win32_exit_code=win32_exit_code,
                specific_exit_code=specific_exit_code,
            )
            return True

    def _verify_broker_ready(self, deadline):
        while self._clock() < deadline:
            if self._stop_requested.is_set():
                return False, "cancelled"
            try:
                operation = self._begin_operation("readiness", self._probe)
            except Exception as exc:
                self._emit_diagnostic(
                    "broker-readiness",
                    "operation-start-failed",
                    error=exc,
                )
                return False, "readiness operation could not start"
            outcome = self._wait_operation(
                operation,
                deadline,
                state=_SERVICE_START_PENDING,
                cancel_on_stop=True,
            )
            if outcome != "complete":
                return False, outcome
            result, error = self._finish_operation(operation)
            if error is not None:
                self._emit_diagnostic(
                    "broker-readiness",
                    "exception",
                    error=error,
                )
                return False, "authenticated broker readiness probe failed"
            if (
                result is True
                and self._host_is_running() is True
                and not self._stop_requested.is_set()
            ):
                return True, None
            remaining = deadline - self._clock()
            if remaining > 0:
                self._sleep(min(0.1, remaining))
        return False, "authenticated broker readiness timed out"

    def _drain_active_operation(self, *, state, exit_code, specific_exit_code):
        with self._operation_lock:
            operation = self._active_operation
        if operation is None:
            return
        self._wait_for_operation(
            operation,
            state=state,
            exit_code=exit_code,
            specific_exit_code=specific_exit_code,
        )
        _, error = self._finish_operation(operation)
        if error is not None:
            self._emit_diagnostic(
                "operation-drain",
                "exception",
                error=error,
                detail=operation.name,
            )

    def _stop_and_finish(self, failure_code, failure_detail):
        if failure_code:
            if self._primary_failure is None:
                self._primary_failure = {
                    "phase": "service-startup",
                    "outcome": "failed",
                }
            if type(failure_code) is int:
                self._primary_failure["win32_exit_code"] = failure_code
            if type(failure_detail) is int:
                self._primary_failure[
                    "service_specific_exit_code"
                ] = failure_detail
        with self._cleanup_lock:
            if self._cleanup_active:
                self._emit_diagnostic(
                    "cleanup",
                    "overlapping-cleanup-rejected",
                    once=True,
                )
                return
            self._cleanup_active = True
        try:
            self._stop_and_finish_once(failure_code, failure_detail)
        finally:
            with self._cleanup_lock:
                self._cleanup_active = False

    def _stop_and_finish_once(self, failure_code, failure_detail):
        deadline_failed = False
        cleanup_failure_logged = False
        cleanup_attempts = 0
        max_cleanup_attempts = 3

        def finish_if_verified(result, error):
            nonlocal deadline_failed
            running = self._host_is_running()
            if result is not True or error is not None or running is not False:
                return False
            self._started_host = False
            self._exit_code = (
                failure_code
                or (
                    _ERROR_SERVICE_SPECIFIC_ERROR
                    if deadline_failed
                    else 0
                )
            )
            self._publish(
                _SERVICE_STOPPED,
                win32_exit_code=self._exit_code,
                specific_exit_code=failure_detail if self._exit_code else 0,
            )
            self._emit_diagnostic(
                "cleanup",
                "success",
                detail="host stopped and verified absent",
            )
            return True

        while self._started_host:
            if cleanup_attempts >= max_cleanup_attempts:
                if not self._cleanup_quarantined:
                    with self._transition_lock:
                        self._cleanup_quarantined = True
                    self._publish(
                        _SERVICE_STOP_PENDING,
                        controls=0,
                        win32_exit_code=(
                            self._exit_code
                            or _ERROR_SERVICE_SPECIFIC_ERROR
                        ),
                        specific_exit_code=failure_detail or 2,
                        pending=False,
                    )
                    self._emit_diagnostic(
                        "cleanup",
                        "cleanup-quarantined",
                        detail=(
                            "automatic cleanup attempts exhausted; STOP_PENDING "
                            "controls are disabled and process absence is unverified"
                        ),
                        once=True,
                    )
                with self._operation_lock:
                    active = self._active_operation
                if active is not None and not active.completed.is_set():
                    active.completed.wait(self._status_poll_interval)
                    continue
                if active is not None:
                    result, error = self._finish_operation(active)
                    if finish_if_verified(result, error):
                        return
                    if error is not None:
                        self._emit_diagnostic(
                            "cleanup",
                            "late-operation-exception",
                            error=error,
                            once=True,
                        )
                recovery_probe = getattr(
                    self._host,
                    "cleanup_recovery_probe",
                    None,
                )
                if callable(recovery_probe):
                    try:
                        recovery_operation = self._begin_operation(
                            "cleanup-recovery",
                            recovery_probe,
                        )
                        recovery_outcome = self._wait_operation(
                            recovery_operation,
                            self._clock() + self._shutdown_timeout,
                            state=_SERVICE_STOP_PENDING,
                            exit_code=self._exit_code
                            or _ERROR_SERVICE_SPECIFIC_ERROR,
                            specific_exit_code=failure_detail or 2,
                            publish_checkpoints=False,
                        )
                        if recovery_outcome == "complete":
                            recovered, recovery_error = self._finish_operation(
                                recovery_operation
                            )
                            if recovery_error is not None:
                                self._emit_diagnostic(
                                    "cleanup-recovery",
                                    "identity-probe-failed",
                                    error=recovery_error,
                                    once=True,
                                )
                            elif (
                                recovered is True
                                and self._host_is_running() is False
                            ):
                                evidence = getattr(
                                    self._host,
                                    "cleanup_recovery_evidence",
                                    None,
                                )
                                if callable(evidence):
                                    evidence = evidence()
                                self._started_host = False
                                self._exit_code = (
                                    self._exit_code
                                    or _ERROR_SERVICE_SPECIFIC_ERROR
                                )
                                self._publish(
                                    _SERVICE_STOPPED,
                                    win32_exit_code=self._exit_code,
                                    specific_exit_code=failure_detail or 2,
                                )
                                self._emit_diagnostic(
                                    "cleanup-recovery",
                                    "quarantine-recovered",
                                    detail=(
                                        str(evidence)
                                        if evidence is not None
                                        else "read-only identity-bound absence verified"
                                    ),
                                )
                                return
                            elif recovered is not False and recovered is not True:
                                self._emit_diagnostic(
                                    "cleanup-recovery",
                                    "invalid-probe-result",
                                    detail=type(recovered).__name__,
                                    once=True,
                                )
                    except Exception as exc:
                        self._emit_diagnostic(
                            "cleanup-recovery",
                            "identity-probe-failed",
                            error=exc,
                            once=True,
                        )
                threading.Event().wait(self._status_poll_interval)
                continue

            cleanup_attempts += 1
            self._publish(
                _SERVICE_STOP_PENDING,
                controls=0,
                win32_exit_code=failure_code,
                specific_exit_code=failure_detail,
                pending=True,
            )
            try:
                operation = self._begin_operation(
                    "cleanup",
                    self._host.stop_server,
                )
            except Exception as exc:
                if not cleanup_failure_logged:
                    self._emit_diagnostic(
                        "cleanup",
                        "operation-start-failed",
                        error=exc,
                        once=True,
                    )
                    cleanup_failure_logged = True
                self._exit_code = _ERROR_SERVICE_SPECIFIC_ERROR
                continue

            deadline = self._clock() + self._shutdown_timeout
            outcome = self._wait_operation(
                operation,
                deadline,
                state=_SERVICE_STOP_PENDING,
                exit_code=failure_code,
                specific_exit_code=failure_detail,
            )
            exceeded_deadline = outcome == "timeout"
            if exceeded_deadline:
                deadline_failed = True
                self._exit_code = _ERROR_SERVICE_SPECIFIC_ERROR
                failure_detail = 3
            if not operation.completed.is_set():
                self._exit_code = _ERROR_SERVICE_SPECIFIC_ERROR
                cleanup_attempts = max_cleanup_attempts
                continue

            result, error = self._finish_operation(operation)
            if finish_if_verified(result, error):
                return

            if not cleanup_failure_logged:
                if error is not None:
                    self._emit_diagnostic(
                        "cleanup",
                        "exception",
                        error=error,
                    )
                else:
                    self._emit_diagnostic(
                        "cleanup",
                        "postcondition-failed",
                        detail=(
                            "stop result was not True or host remained running"
                        ),
                    )
                cleanup_failure_logged = True
            self._exit_code = _ERROR_SERVICE_SPECIFIC_ERROR
            failure_detail = 2 if not exceeded_deadline else 3

    def _service_main(self, argc=0, argv=None):
        startup_failure = 0
        failure_detail = 0
        phase = "register-control-handler"
        try:
            self._register_handler()
            bind = getattr(self._host, "bind_status_handle", None)
            if bind:
                bind(self._status_handle)
            self._publish(
                _SERVICE_START_PENDING,
                controls=(
                    _SERVICE_ACCEPT_STOP | _SERVICE_ACCEPT_SHUTDOWN
                ),
                pending=True,
            )
            startup_deadline = self._clock() + self._startup_timeout
            if self._stop_requested.is_set():
                startup_failure = _ERROR_SERVICE_SPECIFIC_ERROR
                failure_detail = 1
                self._emit_diagnostic(
                    "startup",
                    "cancelled",
                    detail="stop requested before startup operation",
                )
                return self._publish(
                    _SERVICE_STOPPED,
                    win32_exit_code=startup_failure,
                    specific_exit_code=failure_detail,
                )
            phase = "startup-operation"
            operation = self._begin_operation(
                "startup",
                self._start_host,
            )
            outcome = self._wait_operation(
                operation,
                startup_deadline,
                state=_SERVICE_START_PENDING,
                cancel_on_stop=True,
            )
            if outcome != "complete":
                self._stop_requested.set()
                startup_failure = _ERROR_SERVICE_SPECIFIC_ERROR
                failure_detail = 1 if outcome == "cancelled" else 5
                self._emit_diagnostic(
                    "startup",
                    outcome,
                    detail="startup operation did not complete before deadline",
                )
                if not operation.completed.is_set():
                    self._wait_for_operation(
                        operation,
                        state=_SERVICE_START_PENDING,
                        exit_code=startup_failure,
                        specific_exit_code=failure_detail,
                    )
            started, start_error = self._finish_operation(operation)
            self._started_host = True
            if start_error is not None and outcome != "complete":
                self._emit_diagnostic(
                    "startup-operation",
                    "exception-after-deadline-or-cancellation",
                    error=start_error,
                )
            if outcome == "complete" and (
                start_error is not None or started is not True
            ):
                startup_failure = _ERROR_SERVICE_SPECIFIC_ERROR
                failure_detail = 6
                if start_error is not None:
                    self._emit_diagnostic(
                        "startup",
                        "exception",
                        error=start_error,
                    )
                else:
                    self._emit_diagnostic(
                        "startup",
                        "rejected",
                        detail=(
                            "start_server returned "
                            + type(started).__name__
                            + " instead of True"
                        ),
                    )
            if startup_failure:
                self._stop_and_finish(startup_failure, failure_detail)
                return

            phase = "broker-readiness"
            ready, readiness_error = self._verify_broker_ready(
                startup_deadline
            )
            if (
                not ready
                or self._stop_requested.is_set()
                or self._clock() >= startup_deadline
                or self._host_is_running() is not True
            ):
                self._drain_active_operation(
                    state=_SERVICE_START_PENDING,
                    exit_code=_ERROR_SERVICE_SPECIFIC_ERROR,
                    specific_exit_code=7,
                )
                startup_failure = _ERROR_SERVICE_SPECIFIC_ERROR
                failure_detail = (
                    1 if readiness_error == "cancelled" else 7
                )
                self._emit_diagnostic(
                    "startup-readiness",
                    "failed",
                    detail=readiness_error or "service readiness postcondition failed",
                )
                self._stop_and_finish(startup_failure, failure_detail)
                return
            self._emit_diagnostic("startup", "success")
            if not self._publish_running_if_not_cancelled():
                self._emit_diagnostic(
                    "startup",
                    "cancelled",
                    detail="stop requested before RUNNING status",
                )
                self._stop_and_finish(
                    _ERROR_SERVICE_SPECIFIC_ERROR,
                    1,
                )
                return
        except Exception as exc:
            startup_failure = _ERROR_SERVICE_SPECIFIC_ERROR
            failure_detail = 6
            self._emit_diagnostic(
                phase,
                "exception",
                error=exc,
            )
            if self._started_host:
                try:
                    self._drain_active_operation(
                        state=_SERVICE_STOP_PENDING,
                        exit_code=startup_failure,
                        specific_exit_code=failure_detail,
                    )
                    self._stop_and_finish(
                        startup_failure,
                        failure_detail,
                    )
                except Exception as cleanup_error:
                    self._emit_diagnostic(
                        "cleanup",
                        "exception",
                        error=cleanup_error,
                    )
                    self._exit_code = startup_failure
                    self._publish(
                        _SERVICE_STOP_PENDING,
                        controls=0,
                        win32_exit_code=self._exit_code,
                        specific_exit_code=failure_detail,
                        pending=True,
                    )
                return
            self._exit_code = startup_failure
            try:
                self._publish(
                    _SERVICE_STOPPED,
                    win32_exit_code=self._exit_code,
                    specific_exit_code=failure_detail,
                )
            except Exception as status_error:
                self._emit_diagnostic(
                    "service-status",
                    "exception",
                    error=status_error,
                )
                self._exit_code = _ERROR_SERVICE_SPECIFIC_ERROR
            return

        while True:
            if self._stop_requested.wait(self._status_poll_interval):
                self._stop_and_finish(0, 0)
                return
            if self._host_is_running() is not True:
                self._emit_diagnostic(
                    "service-liveness",
                    "failed",
                    detail="host server_running was not True",
                )
                self._stop_and_finish(
                    _ERROR_SERVICE_SPECIFIC_ERROR,
                    4,
                )
                return
