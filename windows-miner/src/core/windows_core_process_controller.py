from __future__ import annotations

import hashlib
import os
from contextlib import ExitStack, contextmanager, nullcontext
import re
import time
import ctypes
import ctypes.wintypes as wintypes
import subprocess
import threading
from dataclasses import dataclass
from pathlib import PureWindowsPath
from types import MappingProxyType
from typing import Callable, Protocol

from core.core_lifecycle_contract import (
    CoreLifecycleError,
    CoreProcessSnapshot,
    CoreProcessState,
)
from miner.foundation import CHAIN_TYPE, GENESIS_HASH


class CoreControllerDisabledError(CoreLifecycleError):
    pass


class CoreNativeApiError(CoreLifecycleError):
    def __init__(self, api: str, error_code: int, detail: str):
        self.native_api = api
        self.native_error_code = error_code
        super().__init__(
            f"{api} failed (Win32 error {error_code}): {detail}"
        )


@dataclass(frozen=True)
class CoreStartupPlan:
    executable_path: str
    arguments: tuple[str, ...]
    command_line_sha256: str


def canonical_startup_command_sha256(
    executable_path: str,
    arguments: tuple[str, ...],
) -> str:
    if type(arguments) is not tuple or any(type(arg) is not str for arg in arguments):
        raise CoreLifecycleError("Core startup arguments are invalid")
    import json
    payload = json.dumps(
        {"argv": [executable_path, *arguments]},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class NativeProcessBoundary(Protocol):
    def snapshot(self) -> CoreProcessSnapshot: ...
    def start_fixed(self, executable: str, arguments: tuple[str, ...], data_dir: str) -> CoreProcessSnapshot: ...
    def stop_graceful(self, pid: int, creation_time: int) -> None: ...
    def wait_for_exit(self, pid: int, creation_time: int, timeout_seconds: float) -> bool: ...


def _load_native_libraries():
    return (
        ctypes.WinDLL("kernel32", use_last_error=True),
        ctypes.WinDLL("advapi32", use_last_error=True),
    )


class _FILETIME(ctypes.Structure):
    _fields_ = [
        ("dwLowDateTime", wintypes.DWORD),
        ("dwHighDateTime", wintypes.DWORD),
    ]


def _filetime_value(value: _FILETIME) -> int:
    return (int(value.dwHighDateTime) << 32) | int(value.dwLowDateTime)


def _raw_handle_value(value) -> int:
    raw = getattr(value, "value", value)
    if raw is None:
        return 0
    if type(raw) is not int:
        raise CoreLifecycleError("native process handle is invalid")
    return raw


def _handle_value(value) -> int:
    raw = _raw_handle_value(value)
    if raw <= 0:
        raise CoreLifecycleError("native process handle is invalid")
    return raw


def _close_native_handle(kernel32, handle) -> None:
    if not kernel32.CloseHandle(wintypes.HANDLE(handle)):
        error = ctypes.get_last_error()
        raise CoreNativeApiError(
            "CloseHandle",
            error,
            "native process resource could not be released",
        )


# Populated only after a reproduced Core build and capability review.
# The signed runtime manifest by itself does not attest this protocol.
CORE_STARTUP_CHANNEL_IMAGES = MappingProxyType({"b12aae9e8f0e346fb41d79d269e0038768700d700ed8eea2906991331185dbd0": 8635904})
_STARTUP_ENV = "VAQYRON_TESTNET_BOOT_EVENTS"
_STARTUP_INHERIT_LOCK = threading.Lock()


class _StartupChannel:
    def __init__(self, kernel):
        self.kernel = kernel
        self.resources = ExitStack()
        self.latched = False
        def bind(name, result, *args):
            function = getattr(kernel, name)
            function.restype, function.argtypes = result, args

        handle, dword, boolean = wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL
        pointer, size = ctypes.c_void_p, ctypes.c_size_t
        bind("GetCurrentProcess", handle)
        bind("CreateEventW", handle, pointer, boolean, boolean, wintypes.LPCWSTR)
        bind("DuplicateHandle", boolean, handle, handle, handle, ctypes.POINTER(handle), dword, boolean, dword)
        bind("InitializeProcThreadAttributeList", boolean, pointer, dword, dword, ctypes.POINTER(size))
        bind("UpdateProcThreadAttribute", boolean, pointer, dword, size, pointer, size, pointer, pointer)
        bind("DeleteProcThreadAttributeList", None, pointer)
        bind("SetEvent", boolean, handle)
        bind("WaitForSingleObject", dword, handle, dword)
        with ExitStack() as pending:
            self.events = []
            for _ in range(4):
                event = kernel.CreateEventW(None, True, False, None)
                if not event:
                    self.fail("CreateEventW")
                self.events.append(_handle_value(event))
                pending.callback(_close_native_handle, kernel, self.events[-1])
            self.resources = pending.pop_all()

    @staticmethod
    def fail(api):
        raise CoreNativeApiError(api, ctypes.get_last_error(), "Core startup capability unavailable")

    @contextmanager
    def create_parameters(self, startup):
        class StartupInfoEx(ctypes.Structure):
            _fields_ = [("startup", type(startup)), ("attributes", ctypes.c_void_p)]

        kernel = self.kernel
        env = dict(os.environ)
        if any(key.casefold() == _STARTUP_ENV.casefold() for key in env):
            raise CoreLifecycleError("Core startup capability environment is occupied")
        with _STARTUP_INHERIT_LOCK, ExitStack() as temporary:
            handles = (wintypes.HANDLE * 4)()
            current = kernel.GetCurrentProcess()
            for index, access in enumerate((0x00100000, 2, 2, 2)):
                child = wintypes.HANDLE()
                if not kernel.DuplicateHandle(
                    current, self.events[index], current, ctypes.byref(child), access, True, 0,
                ):
                    self.fail("DuplicateHandle")
                handles[index] = _handle_value(child)
                temporary.callback(_close_native_handle, kernel, child.value)
            size = ctypes.c_size_t()
            kernel.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
            if not 0 < size.value <= 4096:
                self.fail("InitializeProcThreadAttributeList")
            buffer = ctypes.create_string_buffer(size.value)
            attributes = ctypes.cast(buffer, ctypes.c_void_p)
            if not kernel.InitializeProcThreadAttributeList(attributes, 1, 0, ctypes.byref(size)):
                self.fail("InitializeProcThreadAttributeList")
            temporary.callback(kernel.DeleteProcThreadAttributeList, attributes)
            if not kernel.UpdateProcThreadAttribute(
                attributes, 0, 0x00020002, ctypes.cast(handles, ctypes.c_void_p),
                ctypes.sizeof(handles), None, None,
            ):
                self.fail("UpdateProcThreadAttribute")
            env[_STARTUP_ENV] = ":".join(map(str, handles))
            block = ctypes.create_unicode_buffer(
                "\0".join(f"{key}={env[key]}" for key in sorted(env, key=str.casefold)) + "\0"
            )
            info = StartupInfoEx(startup, attributes)
            info.startup.cb = ctypes.sizeof(info)
            yield ctypes.cast(ctypes.byref(info), ctypes.POINTER(type(startup))), ctypes.cast(block, ctypes.c_void_p)

    def request(self):
        if not self.latched:
            if not self.kernel.SetEvent(self.events[0]):
                self.fail("SetEvent")
            self.latched = True

    def completed(self):
        observed = []
        for event in reversed(self.events[1:]):
            status = self.kernel.WaitForSingleObject(event, 0)
            if status not in (0, 0x102):
                self.fail("WaitForSingleObject")
            observed.append(status == 0)
        complete, consumed, ready = observed
        if complete and not consumed or consumed and not ready:
            raise CoreLifecycleError("Core startup acknowledgement order is invalid")
        return self.latched and complete


class Win32NativeProcessBoundary:
    """Native fixed-process API boundary. It launches only when explicitly activated."""

    def __init__(
        self,
        *,
        executable_path: str,
        executable_sha256: str,
        executable_size: int,
        core_owner_sid: str,
        chain: str,
        genesis: str,
        process_token_provider: Callable[[], int],
        graceful_stop: Callable[[int, int], bool],
        require_retained_shutdown_handle: bool = False,
        authorize_startup_cancellation: Callable[[], None] | None = None,
        on_process_created: Callable[[int, int], None] | None = None,
    ) -> None:
        if (
            not callable(process_token_provider)
            or not callable(graceful_stop)
            or type(require_retained_shutdown_handle) is not bool
            or (authorize_startup_cancellation is not None and not callable(authorize_startup_cancellation))
            or (on_process_created is not None and not callable(on_process_created))
            or not re.fullmatch(r"^[0-9a-fA-F]{64}$", executable_sha256)
        ):
            raise CoreLifecycleError("native process boundary configuration is invalid")
        self._executable = executable_path
        self._sha256 = executable_sha256.lower()
        self._size = executable_size
        self._owner = core_owner_sid
        self._chain = chain
        self._genesis = genesis
        self._process_token_provider = process_token_provider
        self._graceful_stop = graceful_stop
        self._require_retained_shutdown_handle = require_retained_shutdown_handle
        self._authorize_startup_cancellation = authorize_startup_cancellation
        self._on_process_created = on_process_created
        self._startup_channel = None
        self._pid: int | None = None
        self._creation_time: int | None = None
        self._process_handle: int | None = None
        self._thread_handle: int | None = None
        self._token_handle: int | None = None
        self._last_exit_code: int | None = None
        self._exe_pin: tuple[tuple, float, str, dict, int] | None = None

    def _close_exe_pin(self) -> None:
        pin = self._exe_pin
        self._exe_pin = None
        if pin is not None:
            try:
                from provisioning.acl_policy import _WindowsNativeApi
                _WindowsNativeApi().close_handle(pin[4])
            except Exception:
                pass

    def __del__(self) -> None:
        try:
            self._close_exe_pin()
        except Exception:
            pass

    def snapshot(self) -> CoreProcessSnapshot:
        kernel32, _ = _load_native_libraries()
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.OpenProcess.argtypes = [
            wintypes.DWORD,
            wintypes.BOOL,
            wintypes.DWORD,
        ]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.GetProcessTimes.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
        ]
        kernel32.GetProcessTimes.restype = wintypes.BOOL
        kernel32.WaitForSingleObject.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
        ]
        kernel32.WaitForSingleObject.restype = wintypes.DWORD
        kernel32.GetExitCodeProcess.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.DWORD),
        ]
        kernel32.GetExitCodeProcess.restype = wintypes.BOOL
        kernel32.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
        ]
        kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL

        if self._token_handle is not None:
            _close_native_handle(kernel32, self._token_handle)
            self._token_handle = None
        if self._thread_handle is not None:
            _close_native_handle(kernel32, self._thread_handle)
            self._thread_handle = None

        if self._pid is None:
            discovered = self._discover_existing_core()
            if discovered is None:
                return CoreProcessSnapshot(
                    CoreProcessState.ABSENT,
                    exit_code=self._last_exit_code,
                )
            pid, creation_time = discovered
            self._pid = pid
            self._creation_time = creation_time
            self._last_exit_code = None

        process_handle = self._process_handle
        temporary_handle = False
        if process_handle is None:
            process = kernel32.OpenProcess(
                0x00100000 | 0x00000400 | 0x00000010,
                False,
                self._pid,
            )
            if not process:
                error = ctypes.get_last_error()
                if error == 87:
                    self._pid = None
                    self._creation_time = None
                    self._close_exe_pin()
                    return CoreProcessSnapshot(CoreProcessState.ABSENT)
                detail = (
                    "process inspection access was denied"
                    if error == 5
                    else "process identity could not be verified"
                )
                raise CoreNativeApiError("OpenProcess", error, detail)
            process_handle = _handle_value(process)
            temporary_handle = True

        try:
            process = wintypes.HANDLE(process_handle)
            wait_result = kernel32.WaitForSingleObject(process, 0)
            if wait_result == 0:
                exit_code = wintypes.DWORD()
                if not kernel32.GetExitCodeProcess(
                    process,
                    ctypes.byref(exit_code),
                ):
                    error = ctypes.get_last_error()
                    raise CoreNativeApiError(
                        "GetExitCodeProcess",
                        error,
                        "terminated Core exit code could not be read",
                    )
                self._last_exit_code = int(exit_code.value)
                if temporary_handle:
                    self._process_handle = process_handle
                    temporary_handle = False
                if self._process_handle is not None:
                    _close_native_handle(kernel32, process_handle)
                    self._process_handle = None
                self._pid = None
                self._creation_time = None
                self._close_exe_pin()
                return CoreProcessSnapshot(
                    CoreProcessState.ABSENT,
                    exit_code=self._last_exit_code,
                )
            if wait_result == 0xFFFFFFFF:
                error = ctypes.get_last_error()
                raise CoreNativeApiError(
                    "WaitForSingleObject",
                    error,
                    "process termination state could not be verified",
                )
            if wait_result != 0x00000102:
                raise CoreLifecycleError(
                    "Core process wait returned an unexpected result"
                )

            creation = _FILETIME()
            exit_time = _FILETIME()
            kernel_time = _FILETIME()
            user_time = _FILETIME()
            if not kernel32.GetProcessTimes(
                process,
                ctypes.byref(creation),
                ctypes.byref(exit_time),
                ctypes.byref(kernel_time),
                ctypes.byref(user_time),
            ):
                error = ctypes.get_last_error()
                raise CoreNativeApiError(
                    "GetProcessTimes",
                    error,
                    "Core process creation identity could not be verified",
                )
            actual_creation_time = _filetime_value(creation)
            if self._creation_time is None:
                self._creation_time = actual_creation_time
            elif actual_creation_time != self._creation_time:
                raise CoreLifecycleError(
                    "Core process creation identity changed; PID reuse rejected"
                )

            image = ctypes.create_unicode_buffer(32768)
            length = wintypes.DWORD(len(image))
            if not kernel32.QueryFullProcessImageNameW(
                process,
                0,
                image,
                ctypes.byref(length),
            ):
                error = ctypes.get_last_error()
                raise CoreNativeApiError(
                    "QueryFullProcessImageNameW",
                    error,
                    "Core executable path could not be verified",
                )
            executable_path = image.value
            from core.windows_core_identity import WindowsNativeIdentity
            actual_owner = WindowsNativeIdentity().process_sid(process_handle)
            if actual_owner.casefold() != self._owner.casefold():
                raise CoreLifecycleError(
                    "Core process owner does not match CoreOwner SID"
                )
            from miner.windows_rpc_identity import (
                WindowsIdentityError,
                _query_process_command_line,
            )
            try:
                command_line = _query_process_command_line(
                    process_handle,
                    self._pid,
                    self._creation_time,
                    executable_path,
                )
            except WindowsIdentityError as exc:
                raise CoreLifecycleError(
                    "Core command line identity unavailable"
                ) from exc
        finally:
            if temporary_handle:
                try:
                    _close_native_handle(kernel32, process_handle)
                except Exception:
                    self._process_handle = process_handle
                    raise
        try:
            from provisioning.acl_policy import _WindowsNativeApi

            native_api = _WindowsNativeApi()
            now_mono = time.monotonic()
            actual_hash = None
            actual_size = None
            pin = self._exe_pin
            if pin is not None and now_mono - pin[1] <= 30.0:
                pin_key, _, pin_hash, pin_desc, pin_handle = pin
                try:
                    native_api.verify_exact_handle_path(pin_handle, executable_path)
                    p_id = native_api.identity(pin_handle)
                    p_size = native_api.file_size(pin_handle)
                    p_desc = native_api.descriptor(pin_handle)
                    if (
                        pin_key == (
                            self._pid,
                            self._creation_time,
                            executable_path.casefold(),
                            p_id.get("object_id"),
                            p_size,
                        )
                        and p_desc == pin_desc
                    ):
                        actual_hash = pin_hash
                        actual_size = p_size
                except Exception:
                    actual_hash = None
            if actual_hash is None:
                self._close_exe_pin()
                pin_handle = native_api.open_handle(
                    executable_path,
                    0x80000000 | 0x00020000 | 0x00000080,
                    share_mode=_WindowsNativeApi.FILE_SHARE_READ,
                )
                handed_off = False
                try:
                    native_api.verify_exact_handle_path(pin_handle, executable_path)
                    p_id = native_api.identity(pin_handle)
                    actual_size = native_api.file_size(pin_handle)
                    p_desc = native_api.descriptor(pin_handle)
                    content = native_api.read_file(pin_handle)
                    if type(content) is not bytes or len(content) != actual_size:
                        raise CoreLifecycleError("Core executable read size mismatch")
                    actual_hash = hashlib.sha256(content).hexdigest()
                    native_api.verify_exact_handle_path(pin_handle, executable_path)
                    if (
                        native_api.identity(pin_handle) != p_id
                        or native_api.file_size(pin_handle) != actual_size
                        or native_api.descriptor(pin_handle) != p_desc
                    ):
                        raise CoreLifecycleError("Core executable changed during hashing")
                    self._exe_pin = (
                        (
                            self._pid,
                            self._creation_time,
                            executable_path.casefold(),
                            p_id.get("object_id"),
                            actual_size,
                        ),
                        now_mono,
                        actual_hash,
                        p_desc,
                        pin_handle,
                    )
                    handed_off = True
                finally:
                    if not handed_off:
                        try:
                            native_api.close_handle(pin_handle)
                        except Exception:
                            pass
        except CoreLifecycleError:
            raise
        except Exception as exc:
            raise CoreLifecycleError("Core executable identity unavailable") from exc
        if actual_size != self._size or actual_hash.lower() != self._sha256:
            raise CoreLifecycleError("Core executable identity mismatch")
        command_hash = canonical_startup_command_sha256(
            command_line[0],
            tuple(command_line[1:]),
        )
        return CoreProcessSnapshot(
            CoreProcessState.RUNNING,
            pid=self._pid,
            creation_time=self._creation_time,
            owner_sid=self._owner,
            executable_path=executable_path,
            executable_sha256=actual_hash,
            executable_size=actual_size,
            profile_id="testnet-submission",
            command_line_sha256=command_hash,
            chain=self._chain,
            genesis=self._genesis,
            rpc_available=False,
            synchronized=False,
        )

    def _discover_existing_core(self) -> tuple[int, int] | None:
        kernel32, _ = _load_native_libraries()
        class PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", wintypes.LONG),
                ("dwFlags", wintypes.DWORD),
                ("szExeFile", wintypes.WCHAR * 260),
            ]
        kernel32.CreateToolhelp32Snapshot.argtypes = [
            wintypes.DWORD,
            wintypes.DWORD,
        ]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Process32FirstW.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(PROCESSENTRY32W),
        ]
        kernel32.Process32FirstW.restype = wintypes.BOOL
        kernel32.Process32NextW.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(PROCESSENTRY32W),
        ]
        kernel32.Process32NextW.restype = wintypes.BOOL
        kernel32.GetProcessTimes.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
        ]
        kernel32.GetProcessTimes.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        snapshot = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
        snapshot_value = _raw_handle_value(snapshot)
        if (
            snapshot_value in (0, -1, wintypes.HANDLE(-1).value)
        ):
            error = ctypes.get_last_error()
            raise CoreNativeApiError(
                "CreateToolhelp32Snapshot",
                error,
                "Core process discovery snapshot could not be created",
            )
        try:
            entry = PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
            if not kernel32.Process32FirstW(snapshot, ctypes.byref(entry)):
                error = ctypes.get_last_error()
                if error == 18:
                    return None
                raise CoreNativeApiError(
                    "Process32FirstW",
                    error,
                    "Core process discovery could not enumerate processes",
                )
            candidate_pids: list[int] = []
            while True:
                if entry.szExeFile.casefold() == "bitcoind.exe":
                    candidate_pids.append(int(entry.th32ProcessID))
                if not kernel32.Process32NextW(snapshot, ctypes.byref(entry)):
                    error = ctypes.get_last_error()
                    if error == 18:
                        break
                    raise CoreNativeApiError(
                        "Process32NextW",
                        error,
                        "Core process discovery enumeration failed",
                    )
            matches: list[int] = []
            kernel32.OpenProcess.argtypes = [
                wintypes.DWORD,
                wintypes.BOOL,
                wintypes.DWORD,
            ]
            kernel32.OpenProcess.restype = wintypes.HANDLE
            kernel32.QueryFullProcessImageNameW.argtypes = [
                wintypes.HANDLE,
                wintypes.DWORD,
                wintypes.LPWSTR,
                ctypes.POINTER(wintypes.DWORD),
            ]
            kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
            for pid in candidate_pids:
                process = kernel32.OpenProcess(
                    0x00100000 | 0x00000400 | 0x00000010,
                    False,
                    pid,
                )
                if not process:
                    error = ctypes.get_last_error()
                    if error == 87:
                        continue
                    detail = (
                        "Core process identity inspection access was denied"
                        if error == 5
                        else "Core process identity could not be opened"
                    )
                    raise CoreNativeApiError(
                        "OpenProcess",
                        error,
                        detail,
                    )
                process_handle = _handle_value(process)
                try:
                    image = ctypes.create_unicode_buffer(32768)
                    length = wintypes.DWORD(len(image))
                    if not kernel32.QueryFullProcessImageNameW(
                        process,
                        0,
                        image,
                        ctypes.byref(length),
                    ):
                        error = ctypes.get_last_error()
                        raise CoreNativeApiError(
                            "QueryFullProcessImageNameW",
                            error,
                            "Core executable path could not be verified",
                        )
                    if (
                        PureWindowsPath(image.value).as_posix().casefold()
                        != PureWindowsPath(self._executable).as_posix().casefold()
                    ):
                        continue
                    from core.windows_core_identity import WindowsNativeIdentity
                    actual_owner = WindowsNativeIdentity().process_sid(
                        process_handle
                    )
                    if actual_owner.casefold() != self._owner.casefold():
                        continue
                    try:
                        actual_size = __import__("os").path.getsize(image.value)
                        with open(image.value, "rb") as stream:
                            actual_hash = hashlib.sha256(stream.read()).hexdigest()
                    except OSError as exc:
                        raise CoreLifecycleError(
                            "Core executable identity unavailable"
                        ) from exc
                    if actual_size != self._size or actual_hash.lower() != self._sha256:
                        continue
                finally:
                    _close_native_handle(kernel32, process_handle)
                matches.append(pid)
            if len(matches) == 0:
                return None
            if len(matches) > 1:
                raise CoreLifecycleError(
                    "duplicate installation-local Core instances detected"
                )
            pid = matches[0]
            process = kernel32.OpenProcess(
                0x00100000 | 0x00000400 | 0x00000010,
                False,
                pid,
            )
            if not process:
                error = ctypes.get_last_error()
                raise CoreNativeApiError(
                    "OpenProcess",
                    error,
                    "installation-local Core process changed during discovery",
                )
            process_handle = _handle_value(process)
            try:
                creation = _FILETIME()
                exit_time = _FILETIME()
                kernel_time = _FILETIME()
                user_time = _FILETIME()
                if not kernel32.GetProcessTimes(
                    process,
                    ctypes.byref(creation),
                    ctypes.byref(exit_time),
                    ctypes.byref(kernel_time),
                    ctypes.byref(user_time),
                ):
                    error = ctypes.get_last_error()
                    raise CoreNativeApiError(
                        "GetProcessTimes",
                        error,
                        "Core process creation time unavailable",
                    )
                creation_time = _filetime_value(creation)
            finally:
                _close_native_handle(kernel32, process_handle)
            return pid, creation_time
        finally:
            _close_native_handle(kernel32, _handle_value(snapshot))

    def start_fixed(
        self,
        executable: str,
        arguments: tuple[str, ...],
        data_dir: str,
    ) -> CoreProcessSnapshot:
        if executable != self._executable:
            raise CoreLifecycleError("native process boundary refused a different executable")
        if PureWindowsPath(executable).is_absolute() is not True:
            raise CoreLifecycleError("Core executable path is not absolute")
        try:
            actual_size = __import__("os").path.getsize(executable)
            with open(executable, "rb") as stream:
                actual_hash = hashlib.sha256(stream.read()).hexdigest()
        except OSError as exc:
            raise CoreLifecycleError("trusted Core executable is unavailable") from exc
        if actual_size != self._size or actual_hash.lower() != self._sha256:
            raise CoreLifecycleError("trusted Core executable integrity mismatch")
        if self._pid is not None:
            raise CoreLifecycleError("duplicate Core instance is prevented")

        kernel32, advapi32 = _load_native_libraries()
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        class PROCESS_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("hProcess", wintypes.HANDLE),
                ("hThread", wintypes.HANDLE),
                ("dwProcessId", wintypes.DWORD),
                ("dwThreadId", wintypes.DWORD),
            ]
        class STARTUPINFO(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("lpReserved", wintypes.LPWSTR),
                ("lpDesktop", wintypes.LPWSTR),
                ("lpTitle", wintypes.LPWSTR),
                ("dwX", wintypes.DWORD),
                ("dwY", wintypes.DWORD),
                ("dwXSize", wintypes.DWORD),
                ("dwYSize", wintypes.DWORD),
                ("dwXCountChars", wintypes.DWORD),
                ("dwYCountChars", wintypes.DWORD),
                ("dwFillAttribute", wintypes.DWORD),
                ("dwFlags", wintypes.DWORD),
                ("wShowWindow", wintypes.WORD),
                ("cbReserved2", wintypes.WORD),
                ("lpReserved2", ctypes.POINTER(wintypes.BYTE)),
                ("hStdInput", wintypes.HANDLE),
                ("hStdOutput", wintypes.HANDLE),
                ("hStdError", wintypes.HANDLE),
            ]
        token_value = self._process_token_provider()
        token_handle = _handle_value(token_value)
        if token_handle <= 0:
            raise CoreLifecycleError(
                "same-identity launch requires a verified CoreOwner execution context"
            )
        self._token_handle = token_handle
        command = subprocess.list2cmdline([executable, *arguments])
        command_buffer = ctypes.create_unicode_buffer(command)
        startup = STARTUPINFO()
        startup.cb = ctypes.sizeof(STARTUPINFO)
        information = PROCESS_INFORMATION()
        token = wintypes.HANDLE(token_handle)
        advapi32.CreateProcessAsUserW.argtypes = [
            wintypes.HANDLE,
            wintypes.LPCWSTR,
            wintypes.LPWSTR,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            wintypes.BOOL,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.LPCWSTR,
            ctypes.POINTER(STARTUPINFO),
            ctypes.POINTER(PROCESS_INFORMATION),
        ]
        advapi32.CreateProcessAsUserW.restype = wintypes.BOOL
        channel = None
        try:
            if self._startup_channel is not None:
                self._startup_channel.resources.close()
                self._startup_channel = None
            if self._authorize_startup_cancellation is not None and self._sha256 in CORE_STARTUP_CHANNEL_IMAGES:
                if CORE_STARTUP_CHANNEL_IMAGES[self._sha256] != self._size:
                    raise CoreLifecycleError("Core startup capability image size mismatch")
                channel = _StartupChannel(kernel32)
            parameters = (
                channel.create_parameters(startup)
                if channel is not None else nullcontext((ctypes.byref(startup), None))
            )
            with parameters as (startup_pointer, environment):
                flags = 0x00000008 | (0x00080400 if channel is not None else 0)
                created = advapi32.CreateProcessAsUserW(
                    token, executable, command_buffer, None, None,
                    channel is not None, flags, environment, data_dir,
                    startup_pointer, ctypes.byref(information),
                )
                error = ctypes.get_last_error() if not created else 0
                if created:
                    self._pid = int(information.dwProcessId)
                    self._creation_time = None
                    self._last_exit_code = None
                    self._startup_channel = channel
                    self._process_handle = _handle_value(information.hProcess)
                    self._thread_handle = _handle_value(information.hThread)
        except BaseException:
            _close_native_handle(kernel32, token_handle)
            self._token_handle = None
            raise
        finally:
            if channel is not None and self._startup_channel is not channel:
                channel.resources.close()
        if not created:
            primary_error = CoreNativeApiError(
                "CreateProcessAsUserW",
                error,
                "Core process creation was rejected",
            )
            try:
                _close_native_handle(kernel32, token_handle)
            except Exception as cleanup_error:
                raise ExceptionGroup(
                    "Core process creation and token cleanup failed",
                    [primary_error, cleanup_error],
                ) from None
            self._token_handle = None
            raise primary_error

        try:
            _close_native_handle(kernel32, token_handle)
        except Exception:
            raise
        self._token_handle = None
        if self._thread_handle is not None:
            _close_native_handle(kernel32, self._thread_handle)
            self._thread_handle = None
        snapshot = self.snapshot()
        if self._on_process_created is not None:
            try:
                self._on_process_created(snapshot.pid, snapshot.creation_time)
            except Exception as exc:
                try:
                    self._terminate_after_provisioning_failure(kernel32)
                except Exception as cleanup_exc:
                    raise ExceptionGroup(
                        "managed Core child provisioning and fail-closed termination failed",
                        [
                            CoreLifecycleError(
                                "managed Core child object-access provisioning failed"
                            ),
                            cleanup_exc,
                        ],
                    ) from exc
                raise CoreLifecycleError(
                    "managed Core child object-access provisioning failed"
                ) from exc
        return snapshot

    def _terminate_after_provisioning_failure(
        self,
        kernel32,
        *,
        exit_wait_timeout_ms: int = 5000,
    ) -> None:
        kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
        kernel32.TerminateProcess.restype = wintypes.BOOL
        kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel32.WaitForSingleObject.restype = wintypes.DWORD
        kernel32.GetExitCodeProcess.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.DWORD),
        ]
        kernel32.GetExitCodeProcess.restype = wintypes.BOOL

        handle = self._process_handle
        if handle is None:
            raise CoreLifecycleError(
                "cannot terminate managed Core child after provisioning failure: process handle is missing"
            )
        terminated = bool(kernel32.TerminateProcess(wintypes.HANDLE(handle), 1))
        term_err = ctypes.get_last_error() if not terminated else 0
        wait_rc = kernel32.WaitForSingleObject(
            wintypes.HANDLE(handle),
            wintypes.DWORD(exit_wait_timeout_ms),
        )
        exit_code = wintypes.DWORD(0)
        got_exit = bool(
            kernel32.GetExitCodeProcess(
                wintypes.HANDLE(handle),
                ctypes.byref(exit_code),
            )
        )
        confirmed_exited = (
            wait_rc == 0
            and got_exit
            and exit_code.value != 259
        )
        if not terminated and not confirmed_exited:
            raise CoreNativeApiError(
                "TerminateProcess",
                term_err,
                "managed Core child termination failed after provisioning error; process state preserved for recovery",
            )
        if not confirmed_exited:
            raise CoreLifecycleError(
                f"managed Core child did not confirm exit after TerminateProcess (wait={wait_rc}); process state preserved for recovery"
            )
        self._last_exit_code = int(exit_code.value)
        try:
            _close_native_handle(kernel32, handle)
        finally:
            self._process_handle = None
            if self._startup_channel is not None:
                try:
                    self._startup_channel.resources.close()
                except Exception:
                    pass
                self._startup_channel = None
            self._pid = None
            self._creation_time = None
            self._close_exe_pin()

    @property
    def startup_channel_active(self) -> bool:
        return self._startup_channel is not None

    def request_startup_cancellation(self, pid: int, creation_time: int) -> bool:
        if self._startup_channel is None:
            return False
        if self._process_handle is None or (pid, creation_time) != (self._pid, self._creation_time):
            raise CoreLifecycleError("Core startup cancellation process identity changed")
        self._authorize_startup_cancellation()
        self._startup_channel.request()
        return True

    def startup_cancellation_complete(self) -> bool | None:
        channel = self._startup_channel
        if channel is None or not channel.latched:
            return None
        return channel.completed()

    def stop_graceful(self, pid: int, creation_time: int) -> None:
        if pid != self._pid or creation_time != self._creation_time:
            raise CoreLifecycleError("Core process identity changed; graceful stop rejected")
        if self._require_retained_shutdown_handle and self._process_handle is None:
            raise CoreLifecycleError("Retained Core process handle is required for shutdown")
        if self._graceful_stop(pid, creation_time) is not True:
            raise CoreLifecycleError("authenticated Core graceful stop was rejected")

    def wait_for_exit(
        self,
        pid: int,
        creation_time: int,
        timeout_seconds: float,
    ) -> bool:
        if pid != self._pid or creation_time != self._creation_time:
            raise CoreLifecycleError(
                "Core process identity changed before termination wait"
            )
        kernel32, _ = _load_native_libraries()
        kernel32.OpenProcess.argtypes = [
            wintypes.DWORD,
            wintypes.BOOL,
            wintypes.DWORD,
        ]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.GetExitCodeProcess.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.DWORD),
        ]
        kernel32.GetExitCodeProcess.restype = wintypes.BOOL
        kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel32.WaitForSingleObject.restype = wintypes.DWORD
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        process_handle = self._process_handle
        temporary_handle = False
        if process_handle is None:
            if self._require_retained_shutdown_handle:
                raise CoreLifecycleError("Retained Core process handle is unavailable")
            process = kernel32.OpenProcess(
                0x00100000 | 0x00001000,
                False,
                pid,
            )
            if not process:
                error = ctypes.get_last_error()
                if error == 87:
                    self._pid = None
                    self._creation_time = None
                    self._last_exit_code = None
                    self._close_exe_pin()
                    return True
                detail = (
                    "Core process inspection access was denied"
                    if error == 5
                    else "Core process could not be opened for termination wait"
                )
                raise CoreNativeApiError("OpenProcess", error, detail)
            process_handle = _handle_value(process)
            temporary_handle = True

        kernel32.GetProcessTimes.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
        ]
        kernel32.GetProcessTimes.restype = wintypes.BOOL
        process = wintypes.HANDLE(process_handle)
        try:
            creation = _FILETIME()
            exit_time = _FILETIME()
            kernel_time = _FILETIME()
            user_time = _FILETIME()
            if not kernel32.GetProcessTimes(
                process,
                ctypes.byref(creation),
                ctypes.byref(exit_time),
                ctypes.byref(kernel_time),
                ctypes.byref(user_time),
            ):
                error = ctypes.get_last_error()
                raise CoreNativeApiError(
                    "GetProcessTimes",
                    error,
                    "Core process identity could not be verified before wait",
                )
            if _filetime_value(creation) != creation_time:
                raise CoreLifecycleError(
                    "Core process PID was reused; graceful cleanup refused"
                )

            wait_result = kernel32.WaitForSingleObject(
                process,
                int(max(0.0, timeout_seconds) * 1000),
            )
            if wait_result == 0x00000102:
                return False
            if wait_result == 0xFFFFFFFF:
                error = ctypes.get_last_error()
                raise CoreNativeApiError(
                    "WaitForSingleObject",
                    error,
                    "Core process termination could not be verified",
                )
            if wait_result != 0:
                raise CoreLifecycleError(
                    "Core process wait returned an unexpected result"
                )
            exit_code = wintypes.DWORD()
            if not kernel32.GetExitCodeProcess(
                process,
                ctypes.byref(exit_code),
            ):
                error = ctypes.get_last_error()
                raise CoreNativeApiError(
                    "GetExitCodeProcess",
                    error,
                    "terminated Core exit code could not be read",
                )
            self._last_exit_code = int(exit_code.value)
            if temporary_handle:
                self._process_handle = process_handle
                temporary_handle = False
            if self._process_handle is not None:
                _close_native_handle(kernel32, process_handle)
                self._process_handle = None
            self._pid = None
            self._creation_time = None
            self._close_exe_pin()
            return True
        finally:
            if temporary_handle:
                try:
                    _close_native_handle(kernel32, process_handle)
                except Exception:
                    self._process_handle = process_handle
                    raise


class WindowsCoreProcessController:
    """Fixed production Core controller; activation remains explicitly disabled."""

    def __init__(
        self,
        *,
        executable_path: str,
        executable_sha256: str,
        executable_size: int,
        testnet_data_dir: str,
        core_owner_sid: str,
        chain: str,
        genesis: str,
        native: NativeProcessBoundary,
        startup_timeout_seconds: float = 60.0,
        stop_timeout_seconds: float = 30.0,
        activation_enabled: bool = False,
        startup_plan: CoreStartupPlan | None = None,
        rpc_status_verifier: Callable[[], tuple[bool, str, str, bool]] | None = None,
        require_startup_plan: bool = False,
        process_bound_rpc_status_verifier: Callable | None = None,
        activation_evidence=None,
        activation_evidence_required=False,
        shutdown_port_is_unbound: Callable[[], bool] | None = None,
    ) -> None:
        exe = PureWindowsPath(executable_path)
        data = PureWindowsPath(testnet_data_dir)
        if not exe.is_absolute() or ".." in exe.parts or exe.drive.startswith("\\\\"):
            raise CoreLifecycleError("Core executable path is invalid")
        if not data.is_absolute() or ".." in data.parts or data.drive.startswith("\\\\"):
            raise CoreLifecycleError("Core TESTNET datadir is invalid")
        if not re.fullmatch(r"^[0-9a-fA-F]{64}$", executable_sha256):
            raise CoreLifecycleError("Core executable SHA256 is invalid")
        if type(executable_size) is not int or executable_size <= 0:
            raise CoreLifecycleError("Core executable size is invalid")
        if not re.fullmatch(r"^S-\d-\d+(?:-\d+)+$", core_owner_sid):
            raise CoreLifecycleError("CoreOwner SID is invalid")
        if chain != CHAIN_TYPE or genesis.casefold() != GENESIS_HASH.casefold():
            raise CoreLifecycleError("Core chain or genesis is invalid")
        if type(activation_enabled) is not bool:
            raise CoreLifecycleError("Core activation setting is invalid")
        if (
            not callable(getattr(native, "snapshot", None))
            or not callable(getattr(native, "start_fixed", None))
            or not callable(getattr(native, "stop_graceful", None))
            or not callable(getattr(native, "wait_for_exit", None))
        ):
            missing = [
                name
                for name in (
                    "snapshot",
                    "start_fixed",
                    "stop_graceful",
                    "wait_for_exit",
                )
                if not callable(getattr(native, name, None))
            ]
            raise CoreLifecycleError(
                "Core native process boundary is incomplete: "
                + ", ".join(missing)
            )
        if startup_plan is not None:
            if type(startup_plan) is not CoreStartupPlan:
                raise CoreLifecycleError("Core startup plan is invalid")
            if not isinstance(startup_plan.arguments, tuple):
                raise CoreLifecycleError("Core startup arguments are invalid")
            if startup_plan.executable_path.casefold() != executable_path.casefold():
                raise CoreLifecycleError("Core startup executable does not match")
            if not re.fullmatch(r"^[0-9a-fA-F]{64}$", startup_plan.command_line_sha256):
                raise CoreLifecycleError("Core startup command-line hash is invalid")
            actual_hash = canonical_startup_command_sha256(
                startup_plan.executable_path,
                startup_plan.arguments,
            )
            if actual_hash != startup_plan.command_line_sha256.casefold():
                raise CoreLifecycleError(
                    "Core startup plan hash does not match its actual arguments"
                )
        if require_startup_plan and startup_plan is None:
            raise CoreLifecycleError(
                "production Core route requires a valid canonical startup plan"
            )
        if rpc_status_verifier is not None and not callable(rpc_status_verifier):
            raise CoreLifecycleError("Core RPC status verifier is invalid")
        self._exe = str(exe)
        self._hash = executable_sha256.lower()
        self._size = executable_size
        self._data = str(data)
        self._owner = core_owner_sid
        self._native = native
        self._startup_timeout = float(startup_timeout_seconds)
        self._stop_timeout = float(stop_timeout_seconds)
        self._activation = activation_enabled
        if activation_enabled is True and activation_evidence is None:
            if activation_evidence_required is True:
                raise CoreLifecycleError(
                    "Activated Core route requires verified TESTNET activation evidence"
                )
        if activation_evidence is not None:
            from installer.hybrid_activation_gate import (
                require_verified_activation,
            )
            require_verified_activation(activation_evidence)
            if (
                activation_evidence.operation != "core-start"
                or activation_evidence.canonical_target.casefold()
                != self._exe.casefold()
            ):
                raise CoreLifecycleError(
                    "Core activation evidence operation or target mismatch"
                )
        self._activation_evidence = activation_evidence
        self._activation_evidence_required = (
            activation_evidence_required is True
        )
        self._startup_plan = startup_plan
        if process_bound_rpc_status_verifier is not None:
            if not callable(process_bound_rpc_status_verifier):
                raise CoreLifecycleError("Process-bound RPC verifier is invalid")
            if rpc_status_verifier is not None:
                raise CoreLifecycleError("Conflicting RPC verifiers")
        self._process_bound_rpc_status_verifier = process_bound_rpc_status_verifier
        self._rpc_status_verifier = rpc_status_verifier
        self._require_startup_plan = require_startup_plan
        if shutdown_port_is_unbound is not None and not callable(shutdown_port_is_unbound):
            raise CoreLifecycleError("Core shutdown port verifier is invalid")
        self._shutdown_port_is_unbound = shutdown_port_is_unbound
        self._shutdown_acknowledgement = None
        self._startup_cancel_identity = None
        self._startup_rpc_verified = False
        self._known_pid: int | None = None
        self._known_creation_time: int | None = None
        self._last_exit_code: int | None = None
        self._lifecycle_lock = threading.RLock()

    def start(self) -> CoreProcessSnapshot:
        snapshot, _ = self.start_with_ownership()
        return snapshot

    def start_with_ownership(
        self,
        process_observer: Callable[[CoreProcessSnapshot, bool], None] | None = None,
    ) -> tuple[CoreProcessSnapshot, bool]:
        with self._lifecycle_lock:
            if not self._activation:
                raise CoreControllerDisabledError(
                    "Core process activation is disabled; no process will be started"
                )
            if (
                self._activation_evidence_required
                and self._activation_evidence is None
            ):
                raise CoreLifecycleError(
                    "Activated Core route requires verified TESTNET activation evidence"
                )
            if process_observer is not None and not callable(process_observer):
                raise CoreLifecycleError("Core process-start observer is invalid")
            current = self.status()
            if current.state is CoreProcessState.RUNNING:
                return current, False
            if current.state is not CoreProcessState.ABSENT:
                raise CoreLifecycleError("existing Core process is not in a safe state")
            if self._startup_plan is None:
                raise CoreLifecycleError(
                    "activated independent Core route requires a valid startup plan"
                )
            arguments = self._startup_plan.arguments
            self._startup_rpc_verified = False
            self._shutdown_acknowledgement = None
            self._startup_cancel_identity = None
            snapshot = self._native.start_fixed(self._exe, arguments, self._data)
            if (
                type(snapshot) is CoreProcessSnapshot
                and snapshot.state in (
                    CoreProcessState.RUNNING,
                    CoreProcessState.STOPPING,
                )
                and type(snapshot.pid) is int
                and snapshot.pid > 0
                and type(snapshot.creation_time) is int
                and snapshot.creation_time > 0
            ):
                self._known_pid = snapshot.pid
                self._known_creation_time = snapshot.creation_time
                if process_observer is not None:
                    process_observer(snapshot, True)
            self._validate_snapshot(snapshot)
            self._known_pid = snapshot.pid
            self._known_creation_time = snapshot.creation_time
            self._last_exit_code = None
            return snapshot, True

    def status(self) -> CoreProcessSnapshot:
        with self._lifecycle_lock:
            snapshot = self._native.snapshot()
            if type(snapshot) is not CoreProcessSnapshot:
                raise CoreLifecycleError("Core process snapshot is invalid")
            if snapshot.state is CoreProcessState.ABSENT:
                self._validate_snapshot(snapshot)
                self._last_exit_code = snapshot.exit_code
                return snapshot
            if type(snapshot.pid) is int and type(snapshot.creation_time) is int:
                if (
                    self._known_pid is not None
                    and (
                        snapshot.pid != self._known_pid
                        or snapshot.creation_time != self._known_creation_time
                    )
                ):
                    raise CoreLifecycleError(
                        "Core process identity changed; PID reuse or creation-time mismatch rejected"
                    )
            self._validate_snapshot(snapshot)
            if (self._rpc_status_verifier is not None
                    or self._process_bound_rpc_status_verifier is not None):
                if self._process_bound_rpc_status_verifier is not None:
                    if snapshot.state is not CoreProcessState.RUNNING:
                        return snapshot
                    verifier = self._process_bound_rpc_status_verifier
                    rpc_available, chain, genesis, synchronized = (
                        verifier(snapshot.pid, snapshot.creation_time)
                    )
                else:
                    verifier = self._rpc_status_verifier
                    rpc_available, chain, genesis, synchronized = verifier()
                if (
                    type(rpc_available) is not bool
                    or (chain is not None and not isinstance(chain, str))
                    or (genesis is not None and not isinstance(genesis, str))
                    or type(synchronized) is not bool
                    or (synchronized and not rpc_available)
                ):
                    raise CoreLifecycleError("Core RPC readiness response is invalid")
                rpc_failure_transient = None
                if rpc_available:
                    if chain != CHAIN_TYPE:
                        raise CoreLifecycleError("Core RPC reports the wrong chain")
                    if genesis is None or genesis.casefold() != GENESIS_HASH.casefold():
                        raise CoreLifecycleError("Core RPC reports the wrong genesis")
                    self._startup_rpc_verified = True
                else:
                    raw_transient = getattr(
                        getattr(verifier, "__self__", None),
                        "last_status_failure_transient",
                        None,
                    )
                    rpc_failure_transient = (
                        raw_transient if type(raw_transient) is bool else False
                    )
                snapshot = CoreProcessSnapshot(
                    state=snapshot.state,
                    pid=snapshot.pid,
                    creation_time=snapshot.creation_time,
                    owner_sid=snapshot.owner_sid,
                    executable_path=snapshot.executable_path,
                    executable_sha256=snapshot.executable_sha256,
                    executable_size=snapshot.executable_size,
                    profile_id=snapshot.profile_id,
                    command_line_sha256=snapshot.command_line_sha256,
                    chain=chain,
                    genesis=genesis,
                    rpc_available=rpc_available,
                    synchronized=synchronized,
                    rpc_failure_transient=rpc_failure_transient,
                )
            self._validate_snapshot(snapshot)
            if snapshot.state is CoreProcessState.RUNNING:
                self._known_pid = snapshot.pid
                self._known_creation_time = snapshot.creation_time
            return snapshot

    def process_running(self) -> bool:
        with self._lifecycle_lock:
            snapshot = self._native.snapshot()
            if type(snapshot) is not CoreProcessSnapshot:
                raise CoreLifecycleError("Core process snapshot is invalid")
            if snapshot.state is CoreProcessState.ABSENT:
                self._validate_snapshot(snapshot)
                self._last_exit_code = snapshot.exit_code
                return False
            if type(snapshot.pid) is int and type(snapshot.creation_time) is int:
                if (
                    self._known_pid is not None
                    and (
                        snapshot.pid != self._known_pid
                        or snapshot.creation_time != self._known_creation_time
                    )
                ):
                    raise CoreLifecycleError(
                        "Core process identity changed; PID reuse or creation-time mismatch rejected"
                    )
            self._validate_snapshot(snapshot)
            if snapshot.state is CoreProcessState.RUNNING:
                self._known_pid = snapshot.pid
                self._known_creation_time = snapshot.creation_time
                return True
            return False

    def stop(self) -> CoreProcessSnapshot:
        with self._lifecycle_lock:
            if not self._activation:
                raise CoreControllerDisabledError(
                    "Core process activation is disabled; no process will be stopped"
                )
            if (
                not getattr(self, "_startup_rpc_verified", False)
                and getattr(self._native, "startup_channel_active", False) is True
            ):
                snapshot = self._native.snapshot()
                self._validate_snapshot(snapshot)
                if snapshot.state is not CoreProcessState.ABSENT:
                    if (snapshot.pid, snapshot.creation_time) != (
                        self._known_pid, self._known_creation_time,
                    ):
                        raise CoreLifecycleError("Retained startup process identity was not verified")
            else:
                snapshot = self.status()
            if snapshot.state is CoreProcessState.ABSENT:
                if self._shutdown_port_is_unbound is not None:
                    self._require_absent_shutdown_proof(snapshot)
                return snapshot
            if snapshot.pid is None or snapshot.creation_time is None:
                raise CoreLifecycleError("Core process identity is incomplete")
            before = (snapshot.pid, snapshot.creation_time)
            if self._shutdown_port_is_unbound is None or self._shutdown_acknowledgement != before:
                request = getattr(self._native, "request_startup_cancellation", None)
                requested = (
                    self._shutdown_port_is_unbound is not None
                    and not getattr(self, "_startup_rpc_verified", False)
                    and callable(request)
                    and request(*before) is True
                )
                if requested:
                    self._startup_cancel_identity = before
                else:
                    self._native.stop_graceful(*before)
                self._shutdown_acknowledgement = before
            if not self._native.wait_for_exit(
                snapshot.pid,
                snapshot.creation_time,
                self._stop_timeout,
            ):
                raise CoreLifecycleError("Core graceful shutdown timed out")
            after = self.status()
            if after.state is not CoreProcessState.ABSENT:
                raise CoreLifecycleError("Core process did not exit")
            if self._shutdown_port_is_unbound is not None:
                self._verify_shutdown_completion(after)
            return after

    def verify_absent_shutdown(self) -> CoreProcessSnapshot:
        with self._lifecycle_lock:
            snapshot = self._native.snapshot()
            self._validate_snapshot(snapshot)
            if snapshot.state is not CoreProcessState.ABSENT:
                raise CoreLifecycleError("Core process absence is unverified")
            if self._shutdown_port_is_unbound is not None:
                self._require_absent_shutdown_proof(snapshot)
            return snapshot

    def _require_absent_shutdown_proof(self, snapshot: CoreProcessSnapshot) -> None:
        if self._known_pid is not None:
            self._verify_shutdown_completion(snapshot)
        elif (
            getattr(self._native, "startup_channel_active", False) is True
            or self._shutdown_port_is_unbound() is not True
        ):
            raise CoreLifecycleError("Core startup or listener absence is unverified")

    def _verify_shutdown_completion(self, snapshot: CoreProcessSnapshot) -> None:
        if self._shutdown_acknowledgement != (self._known_pid, self._known_creation_time):
            raise CoreLifecycleError("Core shutdown acknowledgement is unavailable")
        if type(snapshot.exit_code) is not int or snapshot.exit_code != 0:
            raise CoreLifecycleError("Core graceful shutdown exit code is unverified or nonzero")
        check = getattr(self._native, "startup_cancellation_complete", None)
        if (
            getattr(self, "_startup_cancel_identity", None) is not None
            and (not callable(check) or check() is not True)
        ):
            raise CoreLifecycleError("Core startup cancellation cleanup acknowledgement is unverified")
        if self._shutdown_port_is_unbound() is not True:
            raise CoreLifecycleError("Core RPC listener absence is unverified")

    @property
    def last_exit_code(self) -> int | None:
        return self._last_exit_code

    def _validate_snapshot(self, snapshot: CoreProcessSnapshot) -> None:
        if snapshot.state is CoreProcessState.ABSENT:
            if (
                snapshot.exit_code is not None
                and (
                    type(snapshot.exit_code) is not int
                    or not 0 <= snapshot.exit_code <= 0xFFFFFFFF
                )
            ):
                raise CoreLifecycleError(
                    "Core process exit-code evidence is invalid"
                )
            return
        if snapshot.state is CoreProcessState.FAILED:
            raise CoreLifecycleError("Core process is failed")
        if snapshot.state not in (CoreProcessState.RUNNING, CoreProcessState.STOPPING):
            return
        if (
            snapshot.exit_code is not None
            or type(snapshot.pid) is not int
            or snapshot.pid <= 0
            or type(snapshot.creation_time) is not int
            or snapshot.creation_time <= 0
            or not isinstance(snapshot.owner_sid, str)
            or snapshot.owner_sid.casefold() != self._owner.casefold()
            or not isinstance(snapshot.executable_path, str)
            or PureWindowsPath(snapshot.executable_path).as_posix().casefold()
            != PureWindowsPath(self._exe).as_posix().casefold()
            or not isinstance(snapshot.executable_sha256, str)
            or snapshot.executable_sha256.casefold() != self._hash
            or snapshot.executable_size != self._size
            or (
                snapshot.rpc_available
                and (
                    snapshot.chain != CHAIN_TYPE
                    or not isinstance(snapshot.genesis, str)
                    or snapshot.genesis.casefold() != GENESIS_HASH.casefold()
                )
            )
        ):
            raise CoreLifecycleError("foreign or wrong-identity Core process rejected")
        if self._startup_plan is not None:
            if (
                not isinstance(snapshot.command_line_sha256, str)
                or snapshot.command_line_sha256.casefold()
                != self._startup_plan.command_line_sha256.casefold()
            ):
                raise CoreLifecycleError(
                    "Core process command line does not match the startup plan"
                )
