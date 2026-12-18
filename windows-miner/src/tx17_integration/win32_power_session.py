"""Win32 Power Broadcast (GUID_ACDC_POWER_SOURCE) and WTS Session Logoff monitor.

Wires genuine Windows power-source transitions and user session logoff events
directly into ``GuiLifecycleCoordinator`` using a lightweight hidden message
window on a background daemon thread (standard-user compatible, clean shutdown).
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import os
import threading
from typing import Callable

_WM_CLOSE = 0x0010
_WM_POWERBROADCAST = 0x0218
_WM_WTSSESSION_CHANGE = 0x02B1
_PBT_POWERSETTINGCHANGE = 0x8013
_WTS_SESSION_LOGOFF = 0x6
_NOTIFY_FOR_THIS_SESSION = 0
_DEVICE_NOTIFY_WINDOW_HANDLE = 0x00000000


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


# GUID_ACDC_POWER_SOURCE = {5D3E9A59-E9D5-4B00-A6BD-FF34FF516548}
_GUID_ACDC_POWER_SOURCE = _GUID(
    0x5D3E9A59,
    0xE9D5,
    0x4B00,
    (ctypes.c_ubyte * 8)(0xA6, 0xBD, 0xFF, 0x34, 0xFF, 0x51, 0x65, 0x48),
)


class _POWERBROADCAST_SETTING(ctypes.Structure):
    _fields_ = [
        ("PowerSetting", _GUID),
        ("DataLength", wintypes.DWORD),
        ("Data", ctypes.c_ubyte * 4),
    ]


class Win32PowerAndSessionMonitor:
    """Listens for real Windows AC/Battery and Session Logoff notifications."""

    def __init__(
        self,
        *,
        on_power_change: Callable[[bool], object],
        on_session_logoff: Callable[[], object],
    ) -> None:
        self._on_power_change = on_power_change
        self._on_session_logoff = on_session_logoff
        self._hwnd: int | None = None
        self._ready = threading.Event()
        self._thread: threading.Thread | None = None
        self._registered = False

    @property
    def is_registered(self) -> bool:
        return self._registered

    def start(self) -> bool:
        if os.name != "nt":
            return False
        self._thread = threading.Thread(
            target=self._run_loop,
            name="vaqyron-win32-power-session",
            daemon=True,
        )
        self._thread.start()
        self._ready.wait(timeout=3.0)
        return self._registered

    def stop(self) -> None:
        if os.name == "nt" and self._hwnd:
            user32 = ctypes.WinDLL("user32", use_last_error=True)
            user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
            user32.PostMessageW(self._hwnd, _WM_CLOSE, 0, 0)
        if self._thread is not None:
            self._thread.join(timeout=3.0)

    def _run_loop(self) -> None:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)

        class WNDCLASSEXW(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.UINT),
                ("style", wintypes.UINT),
                ("lpfnWndProc", ctypes.c_void_p),
                ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int),
                ("hInstance", wintypes.HANDLE),
                ("hIcon", wintypes.HANDLE),
                ("hCursor", wintypes.HANDLE),
                ("hbrBackground", wintypes.HANDLE),
                ("lpszMenuName", wintypes.LPCWSTR),
                ("lpszClassName", wintypes.LPCWSTR),
                ("hIconSm", wintypes.HANDLE),
            ]

        kernel32.GetModuleHandleW.restype = wintypes.HMODULE
        user32.RegisterClassExW.argtypes = [ctypes.c_void_p]
        user32.RegisterClassExW.restype = wintypes.ATOM
        user32.CreateWindowExW.argtypes = [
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
        user32.CreateWindowExW.restype = wintypes.HWND
        user32.DestroyWindow.argtypes = [wintypes.HWND]
        user32.DestroyWindow.restype = wintypes.BOOL
        user32.PostQuitMessage.argtypes = [ctypes.c_int]
        user32.GetMessageW.argtypes = [
            ctypes.POINTER(wintypes.MSG),
            wintypes.HWND,
            wintypes.UINT,
            wintypes.UINT,
        ]
        user32.GetMessageW.restype = wintypes.BOOL
        user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
        user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
        user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user32.DefWindowProcW.restype = ctypes.c_ssize_t
        user32.RegisterPowerSettingNotification.argtypes = [wintypes.HANDLE, ctypes.POINTER(_GUID), wintypes.DWORD]
        user32.RegisterPowerSettingNotification.restype = wintypes.HANDLE
        user32.UnregisterPowerSettingNotification.argtypes = [wintypes.HANDLE]
        wtsapi32.WTSRegisterSessionNotification.argtypes = [wintypes.HWND, wintypes.DWORD]
        wtsapi32.WTSRegisterSessionNotification.restype = wintypes.BOOL
        wtsapi32.WTSUnRegisterSessionNotification.argtypes = [wintypes.HWND]

        def wnd_proc(hwnd, msg, wparam, lparam):
            if msg == _WM_POWERBROADCAST and wparam == _PBT_POWERSETTINGCHANGE and lparam:
                setting = ctypes.cast(lparam, ctypes.POINTER(_POWERBROADCAST_SETTING)).contents
                val = int(setting.Data[0])
                # 0 = PoAc (AC), 1 = PoDc (Battery), 2 = PoHot (Short-term DC)
                self._on_power_change(val != 0)
                return 1
            if msg == _WM_WTSSESSION_CHANGE and wparam == _WTS_SESSION_LOGOFF:
                self._on_session_logoff()
                return 0
            if msg == _WM_CLOSE:
                user32.DestroyWindow(hwnd)
                user32.PostQuitMessage(0)
                return 0
            return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

        cb = ctypes.WINFUNCTYPE(
            ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM
        )(wnd_proc)
        cls_name = f"VAQYRONPowerSessionMonitor_{os.getpid()}_{id(self)}"
        wc = WNDCLASSEXW()
        wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
        wc.lpfnWndProc = ctypes.cast(cb, ctypes.c_void_p)
        wc.hInstance = kernel32.GetModuleHandleW(None)
        wc.lpszClassName = cls_name
        user32.RegisterClassExW(ctypes.byref(wc))

        hwnd = user32.CreateWindowExW(0, cls_name, cls_name, 0, 0, 0, 0, 0, None, None, wc.hInstance, None)
        if not hwnd:
            self._ready.set()
            return
        self._hwnd = int(hwnd)
        pwr_handle = user32.RegisterPowerSettingNotification(
            hwnd, ctypes.byref(_GUID_ACDC_POWER_SOURCE), _DEVICE_NOTIFY_WINDOW_HANDLE
        )
        wts_ok = bool(wtsapi32.WTSRegisterSessionNotification(hwnd, _NOTIFY_FOR_THIS_SESSION))
        self._registered = bool(pwr_handle) and wts_ok
        self._ready.set()

        msg = wintypes.MSG()
        try:
            while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        finally:
            if pwr_handle:
                user32.UnregisterPowerSettingNotification(pwr_handle)
            if wts_ok:
                wtsapi32.WTSUnRegisterSessionNotification(hwnd)
            self._hwnd = None
