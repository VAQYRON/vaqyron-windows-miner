"""Fail-closed native Windows process command-line inspection."""

from __future__ import annotations

import ctypes
import ntpath
import os
import struct
from dataclasses import dataclass
from typing import Protocol

import ctypes.wintypes as wintypes


_PROCESS_COMMAND_LINE_INFORMATION = 60
_STATUS_SUCCESS = 0x00000000
_STATUS_INFO_LENGTH_MISMATCH = 0xC0000004
_MAX_COMMAND_LINE_CHARS = 32768
_MAX_COMMAND_LINE_BYTES = _MAX_COMMAND_LINE_CHARS * 2
_MAX_ARG_COUNT = 256
_MAX_ARGV_ALLOCATION = 128 * 1024
_PROCESS_QUERY_LIMITED_INFORMATION = 0x00001000


class ProcessCommandLineError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class _ProcessSnapshot:
    process_id: int
    creation_time: int
    image_path: str
    running: bool


class _ProcessCommandLineApi(Protocol):
    def snapshot(self, process_handle) -> _ProcessSnapshot: ...
    def current_process_id(self) -> int: ...
    def current_command_line(self) -> str: ...
    def remote_command_line(self, process_handle) -> str: ...
    def parse_command_line(self, command_line: str) -> tuple[str, ...]: ...


class _UnicodeString(ctypes.Structure):
    _fields_ = [
        ("length", wintypes.USHORT),
        ("maximum_length", wintypes.USHORT),
        ("buffer", ctypes.c_void_p),
    ]


class _FileTime(ctypes.Structure):
    _fields_ = [
        ("low", wintypes.DWORD),
        ("high", wintypes.DWORD),
    ]


def _validate_command_line_text(value: str) -> str:
    if type(value) is not str or not value:
        raise ProcessCommandLineError("process command line is empty or invalid")
    if "\x00" in value:
        raise ProcessCommandLineError("process command line contains an embedded NUL")
    try:
        encoded = value.encode("utf-16-le", "strict")
    except UnicodeEncodeError as exc:
        raise ProcessCommandLineError(
            "process command line contains invalid UTF-16"
        ) from exc
    if len(encoded) > _MAX_COMMAND_LINE_BYTES:
        raise ProcessCommandLineError("process command line exceeds its size limit")
    return value


def _decode_utf16(data: bytes, *, message: str) -> str:
    if not data or len(data) % 2:
        raise ProcessCommandLineError(message)
    try:
        value = data.decode("utf-16-le", "strict")
    except UnicodeDecodeError as exc:
        raise ProcessCommandLineError(message) from exc
    return _validate_command_line_text(value)


def _validate_argument(value: str) -> None:
    if type(value) is not str or "\x00" in value:
        raise ProcessCommandLineError("process argument is invalid")
    try:
        encoded = value.encode("utf-16-le", "strict")
    except UnicodeEncodeError as exc:
        raise ProcessCommandLineError(
            "process argument contains invalid UTF-16"
        ) from exc
    if len(encoded) > _MAX_COMMAND_LINE_BYTES:
        raise ProcessCommandLineError("process argument exceeds its size limit")


def _validate_snapshot(snapshot: _ProcessSnapshot) -> None:
    if (
        not isinstance(snapshot, _ProcessSnapshot)
        or type(snapshot.process_id) is not int
        or snapshot.process_id <= 0
        or type(snapshot.creation_time) is not int
        or snapshot.creation_time <= 0
        or type(snapshot.image_path) is not str
        or not snapshot.image_path
        or type(snapshot.running) is not bool
    ):
        raise ProcessCommandLineError("native process snapshot is invalid")
    _validate_argument(snapshot.image_path)


def _decode_unicode_string_buffer(
    buffer: ctypes.Array,
    returned_length: int,
) -> str:
    header_size = ctypes.sizeof(_UnicodeString)
    allocated_length = ctypes.sizeof(buffer)
    base = ctypes.addressof(buffer)
    if (
        type(returned_length) is not int
        or returned_length < header_size
        or returned_length > allocated_length
    ):
        raise ProcessCommandLineError(
            "native process command-line buffer length is invalid"
        )

    record = _UnicodeString.from_buffer(buffer)
    length = int(record.length)
    maximum_length = int(record.maximum_length)
    data_pointer = record.buffer
    end = base + returned_length
    if (
        not data_pointer
        or length <= 0
        or length % 2
        or length > _MAX_COMMAND_LINE_BYTES
        or maximum_length < length
        or maximum_length % 2
        or data_pointer % 2
        or data_pointer < base + header_size
        or data_pointer > end
        or maximum_length > end - data_pointer
    ):
        raise ProcessCommandLineError(
            "native process command-line buffer bounds are invalid"
        )
    return _decode_utf16(
        ctypes.string_at(data_pointer, length),
        message="native process command line is not valid UTF-16",
    )


def _ntstatus_code(status: int) -> int:
    return int(status) & 0xFFFFFFFF


def _query_native_process_command_line(nt_query, process_handle) -> str:
    required = wintypes.ULONG()
    status = _ntstatus_code(
        nt_query(
            process_handle,
            _PROCESS_COMMAND_LINE_INFORMATION,
            None,
            0,
            ctypes.byref(required),
        )
    )
    if status not in (_STATUS_INFO_LENGTH_MISMATCH, _STATUS_SUCCESS):
        raise ProcessCommandLineError(
            f"native process command-line query failed (NTSTATUS 0x{status:08X})"
        )
    buffer_length = int(required.value)
    if not (
        ctypes.sizeof(_UnicodeString)
        <= buffer_length
        <= _MAX_COMMAND_LINE_BYTES + ctypes.sizeof(_UnicodeString)
    ):
        raise ProcessCommandLineError(
            "native process command-line allocation length is invalid"
        )

    for _ in range(3):
        buffer = ctypes.create_string_buffer(buffer_length)
        returned = wintypes.ULONG()
        status = _ntstatus_code(
            nt_query(
                process_handle,
                _PROCESS_COMMAND_LINE_INFORMATION,
                ctypes.cast(buffer, ctypes.c_void_p),
                buffer_length,
                ctypes.byref(returned),
            )
        )
        actual_length = int(returned.value)
        if status == _STATUS_INFO_LENGTH_MISMATCH:
            if (
                actual_length <= buffer_length
                or actual_length
                > _MAX_COMMAND_LINE_BYTES + ctypes.sizeof(_UnicodeString)
            ):
                raise ProcessCommandLineError(
                    "native process command-line resize request is invalid"
                )
            buffer_length = actual_length
            continue
        if status != _STATUS_SUCCESS:
            raise ProcessCommandLineError(
                f"native process command-line query failed (NTSTATUS 0x{status:08X})"
            )
        return _decode_unicode_string_buffer(buffer, actual_length)
    raise ProcessCommandLineError(
        "native process command-line changed during bounded query"
    )


def _normalized_windows_path(value: str) -> str:
    return ntpath.normcase(ntpath.normpath(value))


def query_process_command_line(
    process_handle,
    *,
    process_id: int,
    creation_time: int,
    executable_path: str,
    native_api: _ProcessCommandLineApi | None = None,
) -> tuple[str, ...]:
    if type(process_id) is not int or process_id <= 0:
        raise ProcessCommandLineError("process ID is invalid")
    if type(creation_time) is not int or creation_time <= 0:
        raise ProcessCommandLineError("process creation identity is invalid")
    _validate_command_line_text(executable_path)

    api = native_api or _WindowsNativeApi()
    before = api.snapshot(process_handle)
    _validate_snapshot(before)
    if (
        before.process_id != process_id
        or before.creation_time != creation_time
        or not before.running
        or _normalized_windows_path(before.image_path)
        != _normalized_windows_path(executable_path)
    ):
        raise ProcessCommandLineError(
            "process handle identity does not match the expected process"
        )

    if api.current_process_id() == process_id:
        command_line = api.current_command_line()
    else:
        command_line = api.remote_command_line(process_handle)
    _validate_command_line_text(command_line)
    arguments = api.parse_command_line(command_line)
    if (
        type(arguments) is not tuple
        or not arguments
    ):
        raise ProcessCommandLineError(
            "process image and command-line arguments disagree"
        )
    for argument in arguments:
        _validate_argument(argument)
    if _normalized_windows_path(arguments[0]) != _normalized_windows_path(
        executable_path
    ):
        raise ProcessCommandLineError(
            "process image and command-line arguments disagree"
        )

    after = api.snapshot(process_handle)
    _validate_snapshot(after)
    if (
        after != before
        or not after.running
        or _normalized_windows_path(after.image_path)
        != _normalized_windows_path(executable_path)
    ):
        raise ProcessCommandLineError(
            "process identity changed during command-line inspection"
        )
    return arguments


def _parse_command_line_allocation(
    command_line: str,
    command_line_to_argv,
    local_size,
    local_free,
) -> tuple[str, ...]:
    argument_count = ctypes.c_int()
    allocation = command_line_to_argv(
        command_line,
        ctypes.byref(argument_count),
    )
    if not allocation:
        error = ctypes.get_last_error()
        raise ProcessCommandLineError(
            f"native command-line parsing failed (Win32 error {error})"
        )

    try:
        count = int(argument_count.value)
        allocation_size = int(local_size(allocation))
        base = int(allocation)
        end = base + allocation_size
        pointer_size = ctypes.sizeof(ctypes.c_void_p)
        array_end = base + count * pointer_size
        if (
            count < 1
            or count > _MAX_ARG_COUNT
            or allocation_size <= 0
            or allocation_size > _MAX_ARGV_ALLOCATION
            or array_end < base
            or array_end > end
        ):
            raise ProcessCommandLineError(
                "native command-line argument allocation is invalid"
            )

        result = []
        for index in range(count):
            argument_pointer = ctypes.c_void_p.from_address(
                base + index * pointer_size
            ).value
            if (
                not argument_pointer
                or argument_pointer % 2
                or argument_pointer < array_end
                or argument_pointer >= end
            ):
                raise ProcessCommandLineError(
                    "native command-line argument pointer is invalid"
                )
            available_units = min(
                _MAX_COMMAND_LINE_CHARS + 1,
                (end - argument_pointer) // 2,
            )
            units = []
            for unit_index in range(available_units):
                unit = ctypes.c_uint16.from_address(
                    argument_pointer + unit_index * 2
                ).value
                if unit == 0:
                    break
                units.append(unit)
            else:
                raise ProcessCommandLineError(
                    "native command-line argument is not terminated"
                )
            raw = b"".join(struct.pack("<H", unit) for unit in units)
            try:
                argument = raw.decode("utf-16-le", "strict")
            except UnicodeDecodeError as exc:
                raise ProcessCommandLineError(
                    "native command-line argument is not valid UTF-16"
                ) from exc
            result.append(argument)
        return tuple(result)
    finally:
        if local_free(allocation):
            raise ProcessCommandLineError(
                "native command-line argument allocation could not be freed"
            )


def command_line_to_arguments(command_line: str) -> tuple[str, ...]:
    _validate_command_line_text(command_line)
    if os.name != "nt":
        raise ProcessCommandLineError(
            "native Windows command-line parsing is unavailable"
        )

    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    shell32.CommandLineToArgvW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.POINTER(ctypes.c_int),
    ]
    shell32.CommandLineToArgvW.restype = ctypes.c_void_p
    kernel32.LocalSize.argtypes = [ctypes.c_void_p]
    kernel32.LocalSize.restype = ctypes.c_size_t
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    return _parse_command_line_allocation(
        command_line,
        shell32.CommandLineToArgvW,
        kernel32.LocalSize,
        kernel32.LocalFree,
    )


class _WindowsNativeApi:
    def __init__(self) -> None:
        if os.name != "nt":
            raise ProcessCommandLineError(
                "native process inspection requires Windows"
            )
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._nt_query = None

    def current_process_id(self) -> int:
        self._kernel32.GetCurrentProcessId.argtypes = []
        self._kernel32.GetCurrentProcessId.restype = wintypes.DWORD
        return int(self._kernel32.GetCurrentProcessId())

    def snapshot(self, process_handle) -> _ProcessSnapshot:
        self._kernel32.GetProcessId.argtypes = [wintypes.HANDLE]
        self._kernel32.GetProcessId.restype = wintypes.DWORD
        process_id = int(self._kernel32.GetProcessId(process_handle))
        if process_id <= 0:
            error = ctypes.get_last_error()
            raise ProcessCommandLineError(
                f"process handle PID could not be read (Win32 error {error})"
            )

        self._kernel32.GetProcessTimes.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_FileTime),
            ctypes.POINTER(_FileTime),
            ctypes.POINTER(_FileTime),
            ctypes.POINTER(_FileTime),
        ]
        self._kernel32.GetProcessTimes.restype = wintypes.BOOL
        created = _FileTime()
        exited = _FileTime()
        kernel = _FileTime()
        user = _FileTime()
        if not self._kernel32.GetProcessTimes(
            process_handle,
            ctypes.byref(created),
            ctypes.byref(exited),
            ctypes.byref(kernel),
            ctypes.byref(user),
        ):
            error = ctypes.get_last_error()
            raise ProcessCommandLineError(
                f"process creation time could not be read (Win32 error {error})"
            )
        creation_time = (int(created.high) << 32) | int(created.low)
        if creation_time <= 0:
            raise ProcessCommandLineError("process creation time is invalid")

        image_path = self._image_path(process_handle)
        running = not (int(exited.low) or int(exited.high))
        return _ProcessSnapshot(process_id, creation_time, image_path, running)

    def _image_path(self, process_handle) -> str:
        self._kernel32.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
        ]
        self._kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
        buffer = ctypes.create_unicode_buffer(_MAX_COMMAND_LINE_CHARS)
        length = wintypes.DWORD(len(buffer))
        if not self._kernel32.QueryFullProcessImageNameW(
            process_handle,
            0,
            buffer,
            ctypes.byref(length),
        ):
            error = ctypes.get_last_error()
            raise ProcessCommandLineError(
                f"process executable path could not be read (Win32 error {error})"
            )
        if length.value <= 0 or length.value >= len(buffer):
            raise ProcessCommandLineError(
                "process executable path length is invalid"
            )
        value = ctypes.wstring_at(ctypes.addressof(buffer), length.value)
        if "\x00" in value:
            raise ProcessCommandLineError(
                "process executable path contains an embedded NUL"
            )
        try:
            value.encode("utf-16-le", "strict")
        except UnicodeEncodeError as exc:
            raise ProcessCommandLineError(
                "process executable path contains invalid UTF-16"
            ) from exc
        return value

    def current_command_line(self) -> str:
        self._kernel32.GetCommandLineW.argtypes = []
        self._kernel32.GetCommandLineW.restype = ctypes.c_void_p
        pointer = self._kernel32.GetCommandLineW()
        return _read_current_command_line(pointer)

    def remote_command_line(self, process_handle) -> str:
        if self._nt_query is None:
            ntdll = ctypes.WinDLL("ntdll")
            try:
                nt_query = ntdll.NtQueryInformationProcess
            except AttributeError as exc:
                raise ProcessCommandLineError(
                    "native process command-line API is unavailable"
                ) from exc
            nt_query.argtypes = [
                wintypes.HANDLE,
                wintypes.ULONG,
                ctypes.c_void_p,
                wintypes.ULONG,
                ctypes.POINTER(wintypes.ULONG),
            ]
            nt_query.restype = wintypes.LONG
            self._nt_query = nt_query
        return _query_native_process_command_line(
            self._nt_query,
            process_handle,
        )

    def parse_command_line(self, command_line: str) -> tuple[str, ...]:
        return command_line_to_arguments(command_line)

    def current_process_handle(self):
        self._kernel32.GetCurrentProcess.argtypes = []
        self._kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        return self._kernel32.GetCurrentProcess()

    def open_process(self, process_id: int):
        self._kernel32.OpenProcess.argtypes = [
            wintypes.DWORD,
            wintypes.BOOL,
            wintypes.DWORD,
        ]
        self._kernel32.OpenProcess.restype = wintypes.HANDLE
        handle = self._kernel32.OpenProcess(
            _PROCESS_QUERY_LIMITED_INFORMATION,
            False,
            process_id,
        )
        if not handle:
            error = ctypes.get_last_error()
            raise ProcessCommandLineError(
                f"process inspection access was denied or unavailable "
                f"(Win32 error {error})"
            )
        return handle

    def close_handle(self, process_handle) -> None:
        self._kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        self._kernel32.CloseHandle.restype = wintypes.BOOL
        if not self._kernel32.CloseHandle(process_handle):
            error = ctypes.get_last_error()
            raise ProcessCommandLineError(
                f"process handle cleanup failed (Win32 error {error})"
            )


def _read_current_command_line(pointer) -> str:
    if not pointer:
        raise ProcessCommandLineError("current process command line is unavailable")
    address = int(pointer)
    max_user_address = (
        0x00007FFFFFFFFFFF
        if ctypes.sizeof(ctypes.c_void_p) == 8
        else 0x7FFEFFFF
    )
    if address < 0x10000 or address > max_user_address:
        raise ProcessCommandLineError(
            "current process command-line pointer is invalid"
        )
    units = []
    for index in range(_MAX_COMMAND_LINE_CHARS + 1):
        unit_address = address + index * 2
        if unit_address > max_user_address - 1:
            raise ProcessCommandLineError(
                "current process command-line pointer exceeds user space"
            )
        unit = ctypes.c_uint16.from_address(unit_address).value
        if unit == 0:
            if not units:
                raise ProcessCommandLineError(
                    "current process command line is empty"
                )
            raw = b"".join(struct.pack("<H", value) for value in units)
            return _decode_utf16(
                raw,
                message="current process command line is not valid UTF-16",
            )
        units.append(unit)
    raise ProcessCommandLineError(
        "current process command line is not bounded or terminated"
    )
