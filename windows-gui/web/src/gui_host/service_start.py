"""Dashboard-only recovery. No arguments or paths from HTTP enter ShellExecuteEx."""
import ctypes as c
from ctypes import wintypes as w
import hashlib
from pathlib import Path
import threading
import time
import winreg

from gui_backend.gui_broker import get_current_windows_user_sid

GUI = Path(r"C:\Program Files\VAQYRON\gui")
HELPER = GUI / "StartTestnet.exe"
EXPECTED_SHA256 = "e46fe2eb91f4f58826d21300b150ec588fe1acbb20f5d6c2cc38d6e9a4b2abd3"
CORE = "VAQYRON-Testnet-Core"
MINER = "VAQYRON-Testnet-Miner"
STOPPED, START_PENDING, RUNNING = 1, 2, 4


def operator():
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\VAQYRON\Testnet",
                        0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        sids, kind = winreg.QueryValueEx(key, "GuiOperatorSids")
    sid = get_current_windows_user_sid()
    return kind == winreg.REG_MULTI_SZ and sid.startswith("S-1-5-21-") and sids == [sid]


def states():
    api = c.WinDLL("advapi32", use_last_error=True)
    api.OpenSCManagerW.argtypes = (w.LPCWSTR, w.LPCWSTR, w.DWORD)
    api.OpenSCManagerW.restype = w.HANDLE
    api.OpenServiceW.argtypes = (w.HANDLE, w.LPCWSTR, w.DWORD)
    api.OpenServiceW.restype = w.HANDLE
    api.QueryServiceStatusEx.argtypes = (w.HANDLE, w.DWORD, c.c_void_p, w.DWORD, c.POINTER(w.DWORD))
    api.CloseServiceHandle.argtypes = (w.HANDLE,)
    manager = api.OpenSCManagerW(None, None, 1)
    if not manager:
        raise c.WinError(c.get_last_error())
    results = []
    try:
        for name in (CORE, MINER):
            service = api.OpenServiceW(manager, name, 4)  # SERVICE_QUERY_STATUS
            if not service:
                raise c.WinError(c.get_last_error())
            try:
                info = (w.DWORD * 9)()
                needed = w.DWORD()
                if not api.QueryServiceStatusEx(service, 0, info, c.sizeof(info), c.byref(needed)):
                    raise c.WinError(c.get_last_error())
                results.append(info[1])
            finally:
                api.CloseServiceHandle(service)
    finally:
        api.CloseServiceHandle(manager)
    return tuple(results)


class ShellInfo(c.Structure):
    _fields_ = [
        ("size", w.DWORD), ("mask", w.ULONG), ("window", w.HWND),
        ("verb", w.LPCWSTR), ("file", w.LPCWSTR), ("params", w.LPCWSTR),
        ("directory", w.LPCWSTR), ("show", c.c_int), ("instance", w.HINSTANCE),
        ("idlist", c.c_void_p), ("classname", w.LPCWSTR), ("key", w.HKEY),
        ("hotkey", w.DWORD), ("icon", w.HANDLE), ("process", w.HANDLE),
    ]


def elevate():
    if (Path(__file__).resolve().parents[2] != GUI or HELPER.resolve(strict=True) != HELPER
            or hashlib.sha256(HELPER.read_bytes()).hexdigest() != EXPECTED_SHA256):
        return "invalid"
    shell = c.WinDLL("shell32", use_last_error=True)
    kernel = c.WinDLL("kernel32", use_last_error=True)
    shell.ShellExecuteExW.argtypes = (c.POINTER(ShellInfo),)
    kernel.WaitForSingleObject.argtypes = (w.HANDLE, w.DWORD)
    kernel.GetExitCodeProcess.argtypes = (w.HANDLE, c.POINTER(w.DWORD))
    kernel.CloseHandle.argtypes = (w.HANDLE,)
    info = ShellInfo()
    info.size = c.sizeof(info)
    info.mask = 0x40 | 0x100 | 0x400  # process handle, synchronous launch, no shell error dialog
    info.verb, info.file, info.directory = "runas", str(HELPER), str(GUI)
    if not shell.ShellExecuteExW(c.byref(info)):
        return "cancelled" if c.get_last_error() == 1223 else "failed"
    if not info.process:
        return "failed"
    try:
        exit_code = w.DWORD()
        wait = kernel.WaitForSingleObject(info.process, 330000)
        if wait == 258:
            return "timeout"
        if wait or not kernel.GetExitCodeProcess(info.process, c.byref(exit_code)):
            return "failed"
        return {0:"waiting", 10:"denied", 11:"invalid", 13:"busy"}.get(exit_code.value, "failed")
    finally:
        kernel.CloseHandle(info.process)


class Recovery:
    def __init__(self):
        self.lock = threading.Lock()
        self.phase = None
        self.until = 0
        self.generation = 0

    def _status(self):
        try:
            if not operator():
                return "denied"
            core, miner = states()
        except (OSError, RuntimeError, ValueError):
            return "unavailable"
        if self.phase == "consent":
            return "consent"
        if self.phase == "busy":
            # A transition raced the prompt. Re-evaluate SCM without issuing another request.
            self.phase = None
        if self.phase == "waiting":
            if time.monotonic() >= self.until:
                self.phase = "timeout"
            elif miner == STOPPED and core != START_PENDING:
                self.phase = "failed"
            else:
                return "waiting"
        if miner == STOPPED and core in (RUNNING, STOPPED):
            return self.phase or "stopped"
        if self.phase == "timeout":
            return "broker_timeout"
        if START_PENDING in (core, miner):
            return "waiting"
        return "broker_offline" if miner == RUNNING else "busy"

    def status(self):
        with self.lock:
            return self._status()

    def request(self):
        with self.lock:
            state = self._status()
            if state not in ("stopped", "cancelled", "failed", "timeout"):
                return {"ok":False, "recovery":state}
            self.generation += 1
            self.phase = "consent"
            try:
                threading.Thread(target=self._run, args=(self.generation,), daemon=True).start()
            except RuntimeError:
                self.phase = "failed"
                return {"ok":False, "recovery":"failed"}
            return {"ok":True, "recovery":"consent"}

    def _run(self, generation):
        try:
            result = elevate()
        except Exception:
            result = "failed"
        with self.lock:
            if self.generation == generation:
                self.phase = result
                self.until = time.monotonic() + 320

    def authenticated_snapshot(self):
        # SCM running or helper exit zero alone never indicates broker readiness.
        with self.lock:
            self.generation += 1
            self.phase = None
