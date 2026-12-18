"""Windows service controller and CoreOwner broker entry point."""

from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes as wintypes
import re
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import PureWindowsPath


class CoreOwnerBrokerEntryError(RuntimeError):
    pass


@dataclass(frozen=True)
class CoreOwnerHostLaunchContract:
    installation_id: str
    core_owner_sid: str
    miner_reader_sid: str
    rpc_port: int
    timeout_seconds: float = 10.0
    executable_path: str | None = None
    config_path: str | None = None
    service_account: str = "VAQYRON-CoreOwner"
    profile_id: str = "PUBLIC-TRIAL"

    def __post_init__(self):
        if self.profile_id != "PUBLIC-TRIAL":
            raise CoreOwnerBrokerEntryError(
                "CoreOwner host profile is invalid"
            )
        if self.service_account != "VAQYRON-CoreOwner":
            raise CoreOwnerBrokerEntryError(
                "CoreOwner host account is invalid"
            )
        if (
            not isinstance(self.installation_id, str)
            or not self.installation_id
            or not isinstance(self.core_owner_sid, str)
            or not self.core_owner_sid
            or not isinstance(self.miner_reader_sid, str)
            or not self.miner_reader_sid
            or type(self.rpc_port) is not int
            or not 1 <= self.rpc_port <= 65535
            or type(self.timeout_seconds) not in (int, float)
            or not 0.1 <= float(self.timeout_seconds) <= 30.0
        ):
            raise CoreOwnerBrokerEntryError("CoreOwner host launch contract is invalid")
        if self.core_owner_sid.casefold() == self.miner_reader_sid.casefold():
            raise CoreOwnerBrokerEntryError(
                "CoreOwner and MinerReader identities must differ"
            )
        if (self.executable_path is None) != (self.config_path is None):
            raise CoreOwnerBrokerEntryError(
                "CoreOwner service paths must be configured together"
            )
        for value in (self.executable_path, self.config_path):
            if value is None:
                continue
            if not isinstance(value, str) or value != value.strip():
                raise CoreOwnerBrokerEntryError("CoreOwner service path is invalid")
            path = PureWindowsPath(value)
            if (
                not path.is_absolute()
                or not path.drive
                or ".." in path.parts
                or path.drive.startswith("\\\\")
            ):
                raise CoreOwnerBrokerEntryError(
                    "CoreOwner service path must be absolute and local"
                )

    @property
    def service_name(self) -> str:
        safe = re.sub(r"[^A-Za-z0-9_-]", "-", self.installation_id)
        safe = safe[:96].strip("-")
        if not safe:
            raise CoreOwnerBrokerEntryError("invalid host service name")
        return "VAQYRON-CoreOwner-" + safe

    @property
    def qualified_service_account(self) -> str:
        return ".\\" + self.service_account

    @property
    def service_command_line(self) -> str:
        if self.executable_path is None or self.config_path is None:
            raise CoreOwnerBrokerEntryError("CoreOwner service paths are unavailable")
        return subprocess.list2cmdline(
            [
                self.executable_path,
                "-B",
                "-m",
                "core.core_owner_broker_entry",
                "--service-mode",
                "--config-file",
                self.config_path,
            ]
        )


@dataclass(frozen=True)
class HostServiceSnapshot:
    state: str
    pid: int = 0
    creation_time: int = 0
    owner_sid: str | None = None
    image_path: str | None = None

    def __post_init__(self):
        if self.state not in ("stopped", "starting", "stopping", "running", "unknown"):
            raise CoreOwnerBrokerEntryError("CoreOwner service state is invalid")
        if self.state == "running" and (
            type(self.pid) is not int
            or self.pid <= 0
            or type(self.creation_time) is not int
            or self.creation_time <= 0
            or not isinstance(self.owner_sid, str)
            or not self.owner_sid
            or not isinstance(self.image_path, str)
            or not self.image_path
        ):
            raise CoreOwnerBrokerEntryError(
                "running CoreOwner service identity is incomplete"
            )


class NativeHostServiceBoundary:
    def status(self, service_name: str) -> HostServiceSnapshot: ...

    def verify_configuration(self, contract: CoreOwnerHostLaunchContract) -> bool: ...

    def verify_owner_sid(self, service_name: str, expected_sid: str) -> bool: ...

    def start(
        self,
        service_name: str,
        timeout_seconds: float,
        *,
        process_observer=None,
        start_request_observer=None,
        cancellation=None,
        expected_owner_sid=None,
        contract=None,
    ) -> bool: ...

    def stop(
        self,
        service_name: str,
        timeout_seconds: float,
        *,
        expected_pid: int,
        expected_creation_time: int,
        expected_owner_sid: str,
    ) -> bool: ...


_SC_MANAGER_CONNECT = 0x0001
_SERVICE_QUERY_CONFIG = 0x0001
_SERVICE_QUERY_STATUS = 0x0004
_SERVICE_START = 0x0010
_SERVICE_STOP = 0x0020
_SERVICE_CONTROL_STOP = 0x00000001
_SERVICE_WIN32_OWN_PROCESS = 0x00000010
_ERROR_SERVICE_ALREADY_RUNNING = 1056
_ERROR_SERVICE_NOT_ACTIVE = 1062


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


class _SERVICE_STATUS_PROCESS(ctypes.Structure):
    _fields_ = _SERVICE_STATUS._fields_ + [
        ("dwProcessId", wintypes.DWORD),
        ("dwServiceFlags", wintypes.DWORD),
    ]


class _QUERY_SERVICE_CONFIGW(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wintypes.DWORD),
        ("dwStartType", wintypes.DWORD),
        ("dwErrorControl", wintypes.DWORD),
        ("lpBinaryPathName", wintypes.LPWSTR),
        ("lpLoadOrderGroup", wintypes.LPWSTR),
        ("dwTagId", wintypes.DWORD),
        ("lpDependencies", wintypes.LPWSTR),
        ("lpServiceStartName", wintypes.LPWSTR),
        ("lpDisplayName", wintypes.LPWSTR),
    ]


class Win32HostServiceBoundary:
    """Least-privilege SCM controller with process-identity continuity checks."""

    def __init__(
        self,
        *,
        library_factory=None,
        clock=time.monotonic,
        sleep=time.sleep,
    ):
        self._library_factory = library_factory
        self._clock = clock
        self._sleep = sleep

    def _library(self, name):
        factory = self._library_factory or getattr(ctypes, "WinDLL", None)
        if not callable(factory):
            raise CoreOwnerBrokerEntryError("Win32 service APIs are unavailable")
        try:
            return factory(name, use_last_error=True)
        except OSError as exc:
            raise CoreOwnerBrokerEntryError(
                f"Win32 service API library unavailable: {name}"
            ) from exc

    @staticmethod
    def _configure_advapi32(advapi32):
        advapi32.OpenSCManagerW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.DWORD,
        ]
        advapi32.OpenSCManagerW.restype = wintypes.HANDLE
        advapi32.OpenServiceW.argtypes = [
            wintypes.HANDLE,
            wintypes.LPCWSTR,
            wintypes.DWORD,
        ]
        advapi32.OpenServiceW.restype = wintypes.HANDLE
        advapi32.CloseServiceHandle.argtypes = [wintypes.HANDLE]
        advapi32.CloseServiceHandle.restype = wintypes.BOOL
        advapi32.QueryServiceStatusEx.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.QueryServiceStatusEx.restype = wintypes.BOOL
        advapi32.QueryServiceConfigW.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.QueryServiceConfigW.restype = wintypes.BOOL
        advapi32.StartServiceW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.LPCWSTR),
        ]
        advapi32.StartServiceW.restype = wintypes.BOOL
        advapi32.ControlService.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.POINTER(_SERVICE_STATUS),
        ]
        advapi32.ControlService.restype = wintypes.BOOL
        advapi32.OpenProcessToken.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.HANDLE),
        ]
        advapi32.OpenProcessToken.restype = wintypes.BOOL
        advapi32.GetTokenInformation.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.GetTokenInformation.restype = wintypes.BOOL
        advapi32.ConvertSidToStringSidW.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.LPWSTR),
        ]
        advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

    def _open_service(self, advapi32, service_name, desired_access):
        manager = advapi32.OpenSCManagerW(None, None, _SC_MANAGER_CONNECT)
        if not manager:
            raise CoreOwnerBrokerEntryError("service control manager unavailable")
        try:
            service = advapi32.OpenServiceW(
                manager,
                service_name,
                desired_access,
            )
        finally:
            advapi32.CloseServiceHandle(manager)
        if not service:
            raise CoreOwnerBrokerEntryError(
                "provisioned CoreOwner host service unavailable"
            )
        return service

    @staticmethod
    def _normalized_path(value):
        return (
            str(PureWindowsPath(value))
            .replace("/", "\\")
            .casefold()
            .rstrip("\\")
        )

    def _process_identity(self, pid):
        advapi32 = self._library("advapi32")
        kernel32 = self._library("kernel32")
        self._configure_advapi32(advapi32)
        kernel32.OpenProcess.argtypes = [
            wintypes.DWORD,
            wintypes.BOOL,
            wintypes.DWORD,
        ]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.GetProcessTimes.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.FILETIME),
            ctypes.POINTER(wintypes.FILETIME),
            ctypes.POINTER(wintypes.FILETIME),
            ctypes.POINTER(wintypes.FILETIME),
        ]
        kernel32.GetProcessTimes.restype = wintypes.BOOL
        kernel32.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
        ]
        kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
        kernel32.LocalFree.restype = wintypes.HLOCAL

        process = kernel32.OpenProcess(0x1000, False, pid)
        if not process:
            raise CoreOwnerBrokerEntryError(
                "CoreOwner service process is unavailable"
            )
        try:
            creation = wintypes.FILETIME()
            exit_time = wintypes.FILETIME()
            kernel_time = wintypes.FILETIME()
            user_time = wintypes.FILETIME()
            if not kernel32.GetProcessTimes(
                process,
                ctypes.byref(creation),
                ctypes.byref(exit_time),
                ctypes.byref(kernel_time),
                ctypes.byref(user_time),
            ):
                raise CoreOwnerBrokerEntryError(
                    "CoreOwner service creation time is unavailable"
                )
            creation_time = (int(creation.dwHighDateTime) << 32) | int(
                creation.dwLowDateTime
            )
            token = wintypes.HANDLE()
            if not advapi32.OpenProcessToken(
                process,
                0x0008,
                ctypes.byref(token),
            ):
                raise CoreOwnerBrokerEntryError(
                    "CoreOwner service process token is unavailable"
                )
            try:
                needed = wintypes.DWORD()
                advapi32.GetTokenInformation(
                    token,
                    1,
                    None,
                    0,
                    ctypes.byref(needed),
                )
                if needed.value <= 0:
                    raise CoreOwnerBrokerEntryError(
                        "CoreOwner token identity is unavailable"
                    )
                buffer = ctypes.create_string_buffer(needed.value)
                if not advapi32.GetTokenInformation(
                    token,
                    1,
                    buffer,
                    needed.value,
                    ctypes.byref(needed),
                ):
                    raise CoreOwnerBrokerEntryError(
                        "CoreOwner token identity is unavailable"
                    )

                class SID_AND_ATTRIBUTES(ctypes.Structure):
                    _fields_ = [
                        ("Sid", ctypes.c_void_p),
                        ("Attributes", wintypes.DWORD),
                    ]

                class TOKEN_USER(ctypes.Structure):
                    _fields_ = [("User", SID_AND_ATTRIBUTES)]

                token_user = ctypes.cast(
                    buffer,
                    ctypes.POINTER(TOKEN_USER),
                ).contents
                sid_text = wintypes.LPWSTR()
                if not advapi32.ConvertSidToStringSidW(
                    token_user.User.Sid,
                    ctypes.byref(sid_text),
                ):
                    raise CoreOwnerBrokerEntryError(
                        "CoreOwner token SID conversion failed"
                    )
                try:
                    owner_sid = sid_text.value
                finally:
                    kernel32.LocalFree(sid_text)
            finally:
                kernel32.CloseHandle(token)

            image_buffer = ctypes.create_unicode_buffer(32768)
            image_length = wintypes.DWORD(len(image_buffer))
            if not kernel32.QueryFullProcessImageNameW(
                process,
                0,
                image_buffer,
                ctypes.byref(image_length),
            ):
                raise CoreOwnerBrokerEntryError(
                    "CoreOwner service executable identity is unavailable"
                )
            return creation_time, owner_sid, image_buffer.value
        finally:
            kernel32.CloseHandle(process)

    def status(self, service_name):
        advapi32 = self._library("advapi32")
        self._configure_advapi32(advapi32)
        service = self._open_service(
            advapi32,
            service_name,
            _SERVICE_QUERY_STATUS,
        )
        try:
            status = _SERVICE_STATUS_PROCESS()
            needed = wintypes.DWORD()
            if not advapi32.QueryServiceStatusEx(
                service,
                0,
                ctypes.byref(status),
                ctypes.sizeof(status),
                ctypes.byref(needed),
            ):
                raise CoreOwnerBrokerEntryError(
                    "CoreOwner host service status unavailable"
                )
            state = {
                1: "stopped",
                2: "starting",
                3: "stopping",
                4: "running",
            }.get(status.dwCurrentState, "unknown")
            if state != "running":
                return HostServiceSnapshot(state)
            pid = int(status.dwProcessId)
            if pid <= 0:
                raise CoreOwnerBrokerEntryError(
                    "running CoreOwner service PID is invalid"
                )
            creation_time, owner_sid, image_path = self._process_identity(pid)
            return HostServiceSnapshot(
                state,
                pid,
                creation_time,
                owner_sid,
                image_path,
            )
        finally:
            advapi32.CloseServiceHandle(service)

    def verify_configuration(self, contract):
        if (
            type(contract) is not CoreOwnerHostLaunchContract
            or contract.executable_path is None
            or contract.config_path is None
        ):
            return False
        advapi32 = self._library("advapi32")
        self._configure_advapi32(advapi32)
        service = self._open_service(
            advapi32,
            contract.service_name,
            _SERVICE_QUERY_CONFIG,
        )
        try:
            needed = wintypes.DWORD()
            advapi32.QueryServiceConfigW(
                service,
                None,
                0,
                ctypes.byref(needed),
            )
            if needed.value <= 0:
                raise CoreOwnerBrokerEntryError(
                    "CoreOwner host service configuration is unavailable"
                )
            buffer = ctypes.create_string_buffer(needed.value)
            if not advapi32.QueryServiceConfigW(
                service,
                buffer,
                needed.value,
                ctypes.byref(needed),
            ):
                raise CoreOwnerBrokerEntryError(
                    "CoreOwner host service configuration is unavailable"
                )
            config = ctypes.cast(
                buffer,
                ctypes.POINTER(_QUERY_SERVICE_CONFIGW),
            ).contents
            return (
                config.dwServiceType == _SERVICE_WIN32_OWN_PROCESS
                and isinstance(config.lpBinaryPathName, str)
                and config.lpBinaryPathName.casefold()
                == contract.service_command_line.casefold()
                and isinstance(config.lpServiceStartName, str)
                and config.lpServiceStartName.casefold()
                == contract.service_account.casefold()
            )
        finally:
            advapi32.CloseServiceHandle(service)

    def verify_owner_sid(self, service_name, expected_sid):
        snapshot = self.status(service_name)
        return (
            snapshot.state == "running"
            and isinstance(expected_sid, str)
            and snapshot.owner_sid.casefold() == expected_sid.casefold()
        )

    def start(
        self,
        service_name,
        timeout_seconds,
        *,
        process_observer=None,
        start_request_observer=None,
        cancellation=None,
        expected_owner_sid=None,
        contract=None,
    ):
        if contract is not None and (
            type(contract) is not CoreOwnerHostLaunchContract
            or contract.service_name != service_name
            or self.verify_configuration(contract) is not True
        ):
            raise CoreOwnerBrokerEntryError(
                "CoreOwner host service configuration changed before start"
            )
        advapi32 = self._library("advapi32")
        self._configure_advapi32(advapi32)
        service = self._open_service(
            advapi32,
            service_name,
            _SERVICE_START | _SERVICE_QUERY_STATUS,
        )
        try:
            if not advapi32.StartServiceW(service, 0, None):
                error = ctypes.get_last_error()
                if error == _ERROR_SERVICE_ALREADY_RUNNING:
                    return False
                raise CoreOwnerBrokerEntryError(
                    f"CoreOwner host service start failed: Win32 {error}"
                )
            if callable(start_request_observer):
                start_request_observer()
        finally:
            advapi32.CloseServiceHandle(service)

        deadline = self._clock() + timeout_seconds
        while self._clock() < deadline:
            snapshot = self.status(service_name)
            if snapshot.state == "running":
                if (
                    expected_owner_sid is not None
                    and snapshot.owner_sid.casefold()
                    != expected_owner_sid.casefold()
                ):
                    raise CoreOwnerBrokerEntryError(
                        "started CoreOwner host identity mismatch"
                    )
                if callable(process_observer):
                    process_observer(snapshot)
                if cancellation is not None and cancellation.is_set():
                    return False
                return True
            if snapshot.state in ("stopped", "unknown"):
                return False
            self._sleep(min(0.1, max(0.0, deadline - self._clock())))
        return False

    def stop(
        self,
        service_name,
        timeout_seconds,
        *,
        expected_pid,
        expected_creation_time,
        expected_owner_sid,
    ):
        if (
            type(expected_pid) is not int
            or expected_pid <= 0
            or type(expected_creation_time) is not int
            or expected_creation_time <= 0
            or not isinstance(expected_owner_sid, str)
            or not expected_owner_sid
        ):
            raise CoreOwnerBrokerEntryError(
                "owned CoreOwner service identity is invalid"
            )
        before = self.status(service_name)
        if before.state == "stopped":
            return True
        if (
            before.state != "running"
            or before.pid != expected_pid
            or before.creation_time != expected_creation_time
            or before.owner_sid.casefold() != expected_owner_sid.casefold()
        ):
            return False
        advapi32 = self._library("advapi32")
        self._configure_advapi32(advapi32)
        service = self._open_service(
            advapi32,
            service_name,
            _SERVICE_STOP | _SERVICE_QUERY_STATUS,
        )
        try:
            output_status = _SERVICE_STATUS()
            if not advapi32.ControlService(
                service,
                _SERVICE_CONTROL_STOP,
                ctypes.byref(output_status),
            ):
                error = ctypes.get_last_error()
                if error != _ERROR_SERVICE_NOT_ACTIVE:
                    raise CoreOwnerBrokerEntryError(
                        f"CoreOwner host service stop failed: Win32 {error}"
                    )
        finally:
            advapi32.CloseServiceHandle(service)

        deadline = self._clock() + timeout_seconds
        while self._clock() < deadline:
            current = self.status(service_name)
            if current.state == "stopped":
                return True
            if current.state == "running" and (
                current.pid != expected_pid
                or current.creation_time != expected_creation_time
                or current.owner_sid.casefold()
                != expected_owner_sid.casefold()
            ):
                return False
            self._sleep(min(0.1, max(0.0, deadline - self._clock())))
        return False


class CoreOwnerHostLauncher:
    def __init__(
        self,
        contract,
        native_service,
        *,
        readiness_probe,
        cancellation=None,
        clock=time.monotonic,
        sleep=time.sleep,
    ):
        if type(contract) is not CoreOwnerHostLaunchContract:
            raise CoreOwnerBrokerEntryError("host launch contract is invalid")
        if (
            not callable(getattr(native_service, "start", None))
            or not callable(getattr(native_service, "status", None))
            or not callable(getattr(native_service, "stop", None))
            or not callable(getattr(native_service, "verify_owner_sid", None))
        ):
            raise CoreOwnerBrokerEntryError("host service boundary is incomplete")
        if not callable(readiness_probe):
            raise CoreOwnerBrokerEntryError("authenticated host readiness is required")
        if cancellation is not None and not callable(
            getattr(cancellation, "is_set", None)
        ):
            raise CoreOwnerBrokerEntryError("host launch cancellation is invalid")
        self._contract = contract
        self._native = native_service
        self._probe = readiness_probe
        self._cancellation = cancellation or threading.Event()
        self._clock = clock
        self._sleep = sleep
        self._lock = threading.Lock()
        self._owned_identity = None
        self._adopted_identity = None
        self._start_requested = False
        self._ready = False
        self._stopping = False

    @property
    def ready(self):
        with self._lock:
            return self._ready

    @property
    def owns_host(self):
        with self._lock:
            return self._owned_identity is not None

    @staticmethod
    def _normalized_path(value):
        return (
            str(PureWindowsPath(value))
            .replace("/", "\\")
            .casefold()
            .rstrip("\\")
        )

    def _validate_snapshot(self, snapshot):
        if (
            type(snapshot) is not HostServiceSnapshot
            or snapshot.state != "running"
            or type(snapshot.pid) is not int
            or snapshot.pid <= 0
            or type(snapshot.creation_time) is not int
            or snapshot.creation_time <= 0
            or not isinstance(snapshot.owner_sid, str)
            or snapshot.owner_sid.casefold()
            != self._contract.core_owner_sid.casefold()
            or not isinstance(snapshot.image_path, str)
            or not snapshot.image_path
        ):
            raise CoreOwnerBrokerEntryError(
                "CoreOwner host process identity verification failed"
            )
        if self._contract.executable_path is not None and (
            self._normalized_path(snapshot.image_path)
            != self._normalized_path(self._contract.executable_path)
        ):
            raise CoreOwnerBrokerEntryError(
                "CoreOwner host executable identity mismatch"
            )

    def _record_owned_identity(self, snapshot):
        self._validate_snapshot(snapshot)
        with self._lock:
            self._owned_identity = (
                snapshot.pid,
                snapshot.creation_time,
            )

    def _record_start_request(self):
        with self._lock:
            self._start_requested = True

    def _cleanup_after_failed_start(self):
        with self._lock:
            cleanup_required = (
                self._owned_identity is not None
                or self._start_requested
            )
        if cleanup_required and not self.stop():
            raise CoreOwnerBrokerEntryError(
                "CoreOwner host cleanup after startup failure remains retryable"
            )

    def start(self, *, cancellation=None):
        if cancellation is not None:
            if not callable(getattr(cancellation, "is_set", None)):
                raise CoreOwnerBrokerEntryError(
                    "host launch cancellation is invalid"
                )
            self._cancellation = cancellation
        if self._cancellation.is_set():
            return False
        if self._contract.executable_path is not None:
            verifier = getattr(self._native, "verify_configuration", None)
            if not callable(verifier) or verifier(self._contract) is not True:
                raise CoreOwnerBrokerEntryError(
                    "CoreOwner host service configuration mismatch"
                )

        snapshot = self._native.status(self._contract.service_name)
        if type(snapshot) is not HostServiceSnapshot:
            raise CoreOwnerBrokerEntryError(
                "CoreOwner host service identity query is incomplete"
            )
        if snapshot.state == "running":
            self._validate_snapshot(snapshot)
            with self._lock:
                self._adopted_identity = (
                    snapshot.pid,
                    snapshot.creation_time,
                )
        elif snapshot.state == "starting":
            deadline = self._clock() + self._contract.timeout_seconds
            while self._clock() < deadline:
                if self._cancellation.is_set():
                    return False
                snapshot = self._native.status(
                    self._contract.service_name
                )
                if type(snapshot) is not HostServiceSnapshot:
                    raise CoreOwnerBrokerEntryError(
                        "CoreOwner host service identity query is incomplete"
                    )
                if snapshot.state == "running":
                    self._validate_snapshot(snapshot)
                    with self._lock:
                        self._adopted_identity = (
                            snapshot.pid,
                            snapshot.creation_time,
                        )
                    break
                if snapshot.state != "starting":
                    raise CoreOwnerBrokerEntryError(
                        "CoreOwner host service left its pending start state"
                    )
                self._sleep(
                    min(0.1, max(0.0, deadline - self._clock()))
                )
            else:
                raise CoreOwnerBrokerEntryError(
                    "CoreOwner host service start timed out"
                )
        elif snapshot.state == "stopped":
            try:
                started = self._native.start(
                    self._contract.service_name,
                    self._contract.timeout_seconds,
                    process_observer=self._record_owned_identity,
                    start_request_observer=self._record_start_request,
                    cancellation=self._cancellation,
                    expected_owner_sid=self._contract.core_owner_sid,
                    contract=self._contract,
                )
            except Exception:
                self._cleanup_after_failed_start()
                raise
            if started is not True:
                self._cleanup_after_failed_start()
                if self._cancellation.is_set():
                    return False
                raise CoreOwnerBrokerEntryError(
                    "CoreOwner host startup timed out or ownership was not established"
                )
            with self._lock:
                if self._owned_identity is None:
                    raise CoreOwnerBrokerEntryError(
                        "trusted service start boundary did not establish ownership"
                    )
        else:
            raise CoreOwnerBrokerEntryError(
                "CoreOwner host service state is not safe to start"
            )

        if self._cancellation.is_set():
            self._cleanup_after_failed_start()
            return False
        if not self._native.verify_owner_sid(
            self._contract.service_name,
            self._contract.core_owner_sid,
        ):
            self._cleanup_after_failed_start()
            raise CoreOwnerBrokerEntryError(
                "CoreOwner host process token verification failed"
            )
        identity = self._owned_identity or self._adopted_identity
        current = self._native.status(self._contract.service_name)
        self._validate_snapshot(current)
        if identity != (current.pid, current.creation_time):
            self._cleanup_after_failed_start()
            raise CoreOwnerBrokerEntryError(
                "CoreOwner host process identity changed during startup"
            )

        deadline = self._clock() + self._contract.timeout_seconds
        while self._clock() < deadline:
            if self._cancellation.is_set():
                self._cleanup_after_failed_start()
                return False
            try:
                ready = self._probe()
            except Exception:
                self._cleanup_after_failed_start()
                raise
            if ready is True:
                current = self._native.status(self._contract.service_name)
                self._validate_snapshot(current)
                if identity != (current.pid, current.creation_time):
                    self._cleanup_after_failed_start()
                    raise CoreOwnerBrokerEntryError(
                        "CoreOwner host changed after broker readiness"
                    )
                with self._lock:
                    self._ready = True
                return True
            self._sleep(min(0.1, max(0.0, deadline - self._clock())))

        self._cleanup_after_failed_start()
        raise CoreOwnerBrokerEntryError(
            "authenticated CoreOwner broker readiness timed out"
        )

    def stop(self):
        with self._lock:
            if self._stopping:
                return False
            self._stopping = True
            owned_identity = self._owned_identity
            adopted_identity = self._adopted_identity
        try:
            if adopted_identity is not None and owned_identity is None:
                with self._lock:
                    self._adopted_identity = None
                    self._ready = False
                return True
            if owned_identity is None and not self._start_requested:
                return True
            current = self._native.status(self._contract.service_name)
            if current.state == "stopped":
                confirmed = True
            elif current.state == "running" and owned_identity is None:
                return False
            elif (
                current.state == "running"
                and owned_identity is not None
                and current.pid == owned_identity[0]
                and current.creation_time == owned_identity[1]
                and current.owner_sid.casefold()
                == self._contract.core_owner_sid.casefold()
            ):
                confirmed = self._native.stop(
                    self._contract.service_name,
                    self._contract.timeout_seconds,
                    expected_pid=owned_identity[0],
                    expected_creation_time=owned_identity[1],
                    expected_owner_sid=self._contract.core_owner_sid,
                ) is True
            else:
                return False
            if not confirmed:
                return False
            final = self._native.status(self._contract.service_name)
            if final.state != "stopped":
                return False
            with self._lock:
                if self._owned_identity == owned_identity:
                    self._owned_identity = None
                    self._start_requested = False
                    self._ready = False
            return True
        finally:
            with self._lock:
                self._stopping = False


_COREOWNER_HOST_ACTIVATION_ENABLED = False


def _authenticated_broker_ready(host, owner_sid):
    if getattr(host, "server_running", False) is not True:
        return False
    pipe_client = getattr(host, "pipe_client", None)
    installation_id = getattr(host, "_installation_id", None)
    if (
        not callable(getattr(pipe_client, "request", None))
        or not isinstance(installation_id, str)
        or not installation_id
    ):
        return False
    response = pipe_client.request(
        {
            "operation": "status",
            "installation_id": installation_id,
            "nonce": "service-" + uuid.uuid4().hex,
            "issued_at": float(time.monotonic()),
        }
    )
    if (
        type(response) is not dict
        or response.get("operation") != "status"
        or type(response.get("snapshot")) is not dict
    ):
        return False
    snapshot = response["snapshot"]
    return (
        snapshot.get("owner_sid") == owner_sid
        and snapshot.get("state") in ("absent", "running")
    )


def _run_windows_service(config_file):
    from core.windows_service_host import CoreOwnerWindowsService
    from miner.windows_runtime_providers import (
        WindowsRuntimeProviderError,
        WindowsRuntimeProviders,
    )

    providers = WindowsRuntimeProviders()
    configuration = providers.core_owner_configuration_provider(config_file)
    if configuration is None:
        raise CoreOwnerBrokerEntryError(
            "independent runtime configuration unavailable"
        )
    dependencies = providers.managed_lifecycle_dependencies(
        configuration,
        None,
        production_activation_enabled=True,
        execution_role="core-owner-host",
    )
    host = getattr(dependencies, "broker_host", None)
    if host is None:
        raise CoreOwnerBrokerEntryError("CoreOwner broker host unavailable")
    contract = CoreOwnerHostLaunchContract(
        installation_id=host._installation_id,
        core_owner_sid=configuration.runtime.core_owner_sid,
        miner_reader_sid=configuration.runtime.miner_reader_sid,
        rpc_port=configuration.runtime.rpc_port,
    )
    service = CoreOwnerWindowsService(
        contract.service_name,
        host,
        readiness_probe=lambda: _authenticated_broker_ready(
            host,
            contract.core_owner_sid,
        ),
        startup_timeout_seconds=contract.timeout_seconds,
        shutdown_timeout_seconds=30.0,
    )
    try:
        return service.run()
    except WindowsRuntimeProviderError as exc:
        raise CoreOwnerBrokerEntryError(
            "CoreOwner service runtime configuration failed"
        ) from exc


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="VAQYRON dedicated CoreOwner broker host"
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--service-mode", action="store_true")
    mode.add_argument("--diagnostic-mode", action="store_true")
    parser.add_argument("--config-file")
    args = parser.parse_args(argv)

    if _COREOWNER_HOST_ACTIVATION_ENABLED is not True:
        print("COREOWNER_HOST=DISABLED")
        return 2
    if args.service_mode is not True:
        print("COREOWNER_HOST=DIAGNOSTIC_ONLY")
        return 2
    if not isinstance(args.config_file, str) or not args.config_file:
        print("COREOWNER_HOST=REJECTED: protected config path required")
        return 2
    try:
        return int(_run_windows_service(args.config_file))
    except (
        CoreOwnerBrokerEntryError,
        OSError,
        TypeError,
        ValueError,
    ) as exc:
        print(f"COREOWNER_HOST=REJECTED: {exc}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
