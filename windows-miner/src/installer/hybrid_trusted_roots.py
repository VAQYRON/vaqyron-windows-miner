"""Resolve Windows installation roots using the native Shell API."""

import ctypes
import os
from pathlib import PureWindowsPath


def resolve_windows_roots():
    if os.name != "nt":
        raise RuntimeError("Windows required")

    if ctypes.sizeof(ctypes.c_void_p) != 8:
        raise RuntimeError("Windows x64 process required")

    shell = ctypes.WinDLL("shell32")
    resolve = shell.SHGetFolderPathW

    resolve.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_uint,
        ctypes.c_wchar_p,
    ]
    resolve.restype = ctypes.c_long

    def folder(identifier):
        buffer = ctypes.create_unicode_buffer(32768)
        result = resolve(None, identifier, None, 0, buffer)

        if result != 0 or not buffer.value:
            raise RuntimeError("Windows folder resolution failed")

        path = PureWindowsPath(buffer.value)

        if not path.is_absolute() or len(path.drive) != 2:
            raise RuntimeError("Invalid Windows installation root")

        return str(path)

    return folder(0x0026), folder(0x0023)


def verify_windows_roots(program_files, program_data):
    expected = resolve_windows_roots()

    supplied = (program_files, program_data)

    if any(type(value) is not str for value in supplied):
        raise RuntimeError("Invalid installation roots")

    if tuple(x.casefold() for x in supplied) != tuple(
        x.casefold() for x in expected
    ):
        raise RuntimeError("Untrusted installation roots")

    return expected
