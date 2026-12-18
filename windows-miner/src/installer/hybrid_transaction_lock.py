
"""Exclusive Windows transaction lock for hybrid provisioning."""

import os
from pathlib import Path
from contextlib import contextmanager
import stat


class TransactionLockError(RuntimeError):
    pass


@contextmanager
def exclusive_transaction_lock(state_path):
    if os.name != "nt":
        raise TransactionLockError("Windows locking required")

    path = Path(state_path)

    if not path.is_absolute():
        raise TransactionLockError("Absolute state path required")

    if not path.parent.is_dir():
        raise TransactionLockError("Transaction parent must exist")

    lock_path = path.with_name(path.name + ".lock")

    if lock_path.is_symlink():
        raise TransactionLockError("Lock reparse point rejected")

    try:
        if lock_path.exists():
            lock_identity = lock_path.stat(follow_symlinks=False)
            if (
                stat.S_ISLNK(lock_identity.st_mode)
                or lock_identity.st_nlink != 1
                or not stat.S_ISREG(lock_identity.st_mode)
            ):
                raise TransactionLockError("Unsafe lock-file identity")
    except OSError as exc:
        raise TransactionLockError("Lock identity unavailable") from exc

    flags = os.O_RDWR | os.O_CREAT
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.LockFileEx.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
    ]
    kernel32.LockFileEx.restype = wintypes.BOOL
    kernel32.UnlockFileEx.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
    ]
    kernel32.UnlockFileEx.restype = wintypes.BOOL
    kernel32.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetFileAttributesW.restype = wintypes.DWORD
    kernel32.GetFileInformationByHandle.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
    ]
    kernel32.GetFileInformationByHandle.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
    FILE_ATTRIBUTE_REPARSE_POINT = 0x400
    OPEN_ALWAYS = 4
    FILE_ATTRIBUTE_NORMAL = 0x80
    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    LOCKFILE_EXCLUSIVE_LOCK = 0x00000002
    LOCKFILE_FAIL_IMMEDIATELY = 0x00000001

    attributes = kernel32.GetFileAttributesW(str(lock_path))
    if attributes != 0xFFFFFFFF:
        if attributes & FILE_ATTRIBUTE_REPARSE_POINT:
            raise TransactionLockError("Lock reparse point rejected")

    handle = kernel32.CreateFileW(
        str(lock_path),
        GENERIC_READ | GENERIC_WRITE,
        0,
        None,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        None,
    )
    if handle in (0, INVALID_HANDLE_VALUE):
        raise TransactionLockError("Lock unavailable")

    acquired = False
    try:
        class OVERLAPPED(ctypes.Structure):
            _fields_ = [
                ("Internal", ctypes.c_ulonglong),
                ("InternalHigh", ctypes.c_ulonglong),
                ("Offset", wintypes.DWORD),
                ("OffsetHigh", wintypes.DWORD),
                ("hEvent", wintypes.HANDLE),
            ]

        overlap = OVERLAPPED()
        overlap.Offset = 0
        overlap.OffsetHigh = 0
        overlap.hEvent = None

        if not kernel32.LockFileEx(
            handle,
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            ctypes.byref(overlap),
        ):
            raise TransactionLockError("Concurrent transaction blocked")
        acquired = True

        class BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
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

        info = BY_HANDLE_FILE_INFORMATION()
        if not kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
            raise TransactionLockError("Lock identity unavailable")
        if (
            info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT
            or info.nNumberOfLinks != 1
            or info.dwFileAttributes & 0x10
        ):
            raise TransactionLockError("Unsafe lock-file identity")

        current_attributes = kernel32.GetFileAttributesW(str(lock_path))
        if (
            current_attributes == 0xFFFFFFFF
            or current_attributes & FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise TransactionLockError("Lock replacement detected")

        yield

        current_attributes = kernel32.GetFileAttributesW(str(lock_path))
        if (
            current_attributes == 0xFFFFFFFF
            or current_attributes & FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise TransactionLockError("Lock replacement detected")
    finally:
        if acquired:
            overlap = OVERLAPPED()
            overlap.Offset = 0
            overlap.OffsetHigh = 0
            overlap.hEvent = None
            kernel32.UnlockFileEx(handle, 0, 1, 0, ctypes.byref(overlap))
        kernel32.CloseHandle(handle)
