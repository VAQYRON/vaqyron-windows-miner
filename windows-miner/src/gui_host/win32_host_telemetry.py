"""Standard-user Windows x64 host & process-tree telemetry (CPU, memory, AC/battery power).

Never requires administrator privileges or kernel drivers.
Uses actual Win32 APIs (``GetSystemTimes``, ``GetProcessTimes``,
``GetProcessMemoryInfo``, ``CreateToolhelp32Snapshot``) with explicit x64
``argtypes``/``restype``, verified ``(pid, creation_time)`` process identities,
non-blocking delta sampling, and logical-processor CPU normalization.
Unsupported or inaccessible metrics return ``None`` so the dashboard displays
``Unavailable`` honestly.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import os
import threading
import time
from typing import Any, Sequence

_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_TH32CS_SNAPPROCESS = 0x00000002
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
_ALL_PROCESSOR_GROUPS = 0xFFFF
_MIN_SAMPLE_DELTA_100NS = 500_000  # 50 ms guard against rapid-call jitter
_ERROR_INVALID_PARAMETER = 87


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]


class _SYSTEM_POWER_STATUS(ctypes.Structure):
    _fields_ = [
        ("ACLineStatus", ctypes.c_byte),
        ("BatteryFlag", ctypes.c_byte),
        ("BatteryLifePercent", ctypes.c_byte),
        ("SystemStatusFlag", ctypes.c_byte),
        ("BatteryLifeTime", wintypes.DWORD),
        ("BatteryFullLifeTime", wintypes.DWORD),
    ]


class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


class _PROCESSENTRY32W(ctypes.Structure):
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


def _ft_to_int(ft: _FILETIME) -> int:
    return (int(ft.dwHighDateTime) << 32) | int(ft.dwLowDateTime)


_WIN32_APIS_LOCK = threading.Lock()
_WIN32_APIS_CACHE: tuple[Any, Any] | None = None


def _get_win32_apis():
    global _WIN32_APIS_CACHE
    if _WIN32_APIS_CACHE is not None:
        return _WIN32_APIS_CACHE
    with _WIN32_APIS_LOCK:
        if _WIN32_APIS_CACHE is not None:
            return _WIN32_APIS_CACHE
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)

        kernel32.GetCurrentProcess.argtypes = []
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE

        kernel32.GetSystemTimes.argtypes = [
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
        ]
        kernel32.GetSystemTimes.restype = wintypes.BOOL

        kernel32.GetSystemTimeAsFileTime.argtypes = [ctypes.POINTER(_FILETIME)]
        kernel32.GetSystemTimeAsFileTime.restype = None

        kernel32.GetSystemPowerStatus.argtypes = [ctypes.POINTER(_SYSTEM_POWER_STATUS)]
        kernel32.GetSystemPowerStatus.restype = wintypes.BOOL

        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE

        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        kernel32.GetProcessTimes.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
        ]
        kernel32.GetProcessTimes.restype = wintypes.BOOL

        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE

        kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
        kernel32.Process32FirstW.restype = wintypes.BOOL

        kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
        kernel32.Process32NextW.restype = wintypes.BOOL

        try:
            kernel32.GetActiveProcessorCount.argtypes = [wintypes.WORD]
            kernel32.GetActiveProcessorCount.restype = wintypes.DWORD
        except AttributeError:
            pass

        psapi.GetProcessMemoryInfo.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_PROCESS_MEMORY_COUNTERS),
            wintypes.DWORD,
        ]
        psapi.GetProcessMemoryInfo.restype = wintypes.BOOL

        _WIN32_APIS_CACHE = (kernel32, psapi)
        return _WIN32_APIS_CACHE


def logical_processor_count() -> int:
    """Return active logical processor count across all Windows processor groups."""
    if os.name == "nt":
        try:
            k, _ = _get_win32_apis()
            count = int(k.GetActiveProcessorCount(_ALL_PROCESSOR_GROUPS))
            if count > 0:
                return count
        except Exception:
            pass
    return max(1, int(os.cpu_count() or 1))


def query_process_identity_and_metrics_detailed(
    pid: int,
    *,
    expected_creation_time: int | None = None,
) -> tuple[str, tuple[int, int, int] | None]:
    """Return ``(status, (creation_time_100ns, cpu_time_100ns, working_set_bytes) | None)``.

    ``status`` is one of:
      - ``"ok"``: running process verified and sampled.
      - ``"exited"``: process no longer exists (ERROR_INVALID_PARAMETER) or has exited.
      - ``"mismatch"``: running process creation_time did not match ``expected_creation_time``.
      - ``"inaccessible"``: process exists but could not be opened/queried (e.g. ERROR_ACCESS_DENIED).
    """
    if os.name != "nt" or type(pid) is not int or pid <= 0:
        return "inaccessible", None
    k, psapi = _get_win32_apis()
    handle = k.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        err = ctypes.get_last_error()
        if err == _ERROR_INVALID_PARAMETER:
            return "exited", None
        return "inaccessible", None
    try:
        c_ft, e_ft, k_ft, u_ft = _FILETIME(), _FILETIME(), _FILETIME(), _FILETIME()
        if not k.GetProcessTimes(
            handle,
            ctypes.byref(c_ft),
            ctypes.byref(e_ft),
            ctypes.byref(k_ft),
            ctypes.byref(u_ft),
        ):
            return "inaccessible", None
        creation_100ns = _ft_to_int(c_ft)
        if _ft_to_int(e_ft) != 0:
            return "exited", None
        if creation_100ns <= 0:
            return "inaccessible", None
        if expected_creation_time is not None and creation_100ns != expected_creation_time:
            return "mismatch", None
        cpu_100ns = _ft_to_int(k_ft) + _ft_to_int(u_ft)

        pmc = _PROCESS_MEMORY_COUNTERS()
        pmc.cb = ctypes.sizeof(_PROCESS_MEMORY_COUNTERS)
        if not psapi.GetProcessMemoryInfo(handle, ctypes.byref(pmc), pmc.cb):
            return "inaccessible", None
        return "ok", (creation_100ns, cpu_100ns, int(pmc.WorkingSetSize))
    finally:
        k.CloseHandle(handle)


def query_process_identity_and_metrics(
    pid: int,
    *,
    expected_creation_time: int | None = None,
) -> tuple[int, int, int] | None:
    """Return ``(creation_time_100ns, cpu_time_100ns, working_set_bytes)`` or ``None``.

    Uses ``PROCESS_QUERY_LIMITED_INFORMATION`` (no elevation required for owned processes).
    If ``expected_creation_time`` is provided, mismatches fail closed and return ``None``.
    """
    status, metrics = query_process_identity_and_metrics_detailed(
        pid, expected_creation_time=expected_creation_time
    )
    return metrics if status == "ok" else None


def current_process_creation_time() -> int | None:
    """Return the current process's Win32 FILETIME creation timestamp (100ns ticks)."""
    res = query_process_identity_and_metrics(os.getpid())
    return res[0] if res is not None else None


def _snapshot_children_by_parent() -> dict[int, list[int]] | None:
    """Build ``parent_pid -> [child_pids]`` using ``CreateToolhelp32Snapshot`` (None on failure)."""
    if os.name != "nt":
        return None
    k, _ = _get_win32_apis()
    snap = k.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if not snap or snap == _INVALID_HANDLE_VALUE:
        return None
    children: dict[int, list[int]] = {}
    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        if not k.Process32FirstW(snap, ctypes.byref(entry)):
            return None
        while True:
            pid = int(entry.th32ProcessID)
            ppid = int(entry.th32ParentProcessID)
            if pid > 0 and pid != ppid:
                children.setdefault(ppid, []).append(pid)
            if not k.Process32NextW(snap, ctypes.byref(entry)):
                break
    finally:
        k.CloseHandle(snap)
    return children


def _system_filetime_now() -> int:
    if os.name != "nt":
        return 0
    k, _ = _get_win32_apis()
    ft = _FILETIME()
    k.GetSystemTimeAsFileTime(ctypes.byref(ft))
    return _ft_to_int(ft)


class Win32ProcessResourceTracker:
    """Non-blocking, deduplicated Windows process-tree CPU (%) and RAM (MiB) tracker.

    - Verifies ``(pid, creation_time)`` identity for every root and descendant process.
    - Deduplicates all discovered processes by ``(pid, creation_time)`` to prevent double counting.
    - Normalizes CPU usage across all active logical processors (0.0–100.0%).
    - Handles process restarts, spawned children, and inaccessible processes cleanly
      without blocking or fabricating values.
    """

    def __init__(self, *, logical_cpus: int | None = None) -> None:
        self._lock = threading.Lock()
        self._logical_cpus = max(1, int(logical_cpus or logical_processor_count()))
        self._prev_wall_100ns: int | None = None
        self._prev_sys_ft: int = 0
        self._prev_proc_cpu: dict[tuple[int, int], int] = {}
        self._last_cpu_percent: float | None = None

    def reset(self) -> None:
        with self._lock:
            self._prev_wall_100ns = None
            self._prev_sys_ft = 0
            self._prev_proc_cpu = {}
            self._last_cpu_percent = None

    def sample(
        self,
        root_specs: Sequence[tuple[int, int | None]],
        *,
        include_children: bool = True,
        exclude_pids: set[int] | None = None,
    ) -> dict[str, Any]:
        """Collect non-blocking CPU (%) and Working Set RAM (MiB) for verified process trees.

        Fails closed (returns ``cpu_percent=None, memory_mb=None, incomplete_tree=True``)
        if any root process fails verification/access, if process-tree enumeration fails,
        or if any live child process is inaccessible (never silently reports an incomplete
        tree as complete).
        """
        if os.name != "nt" or not root_specs:
            self.reset()
            return {"cpu_percent": None, "memory_mb": None, "process_count": 0, "incomplete_tree": False}

        excluded = exclude_pids or set()
        if include_children:
            children_map = _snapshot_children_by_parent()
            if children_map is None:
                self.reset()
                return {"cpu_percent": None, "memory_mb": None, "process_count": 0, "incomplete_tree": True}
        else:
            children_map = {}

        # Deduplicated map: (pid, creation_time_100ns) -> (cpu_100ns, working_set_bytes)
        cur_procs: dict[tuple[int, int], tuple[int, int]] = {}
        bfs_queue: list[tuple[int, int]] = []  # (pid, creation_time_100ns)
        visited_pids: set[int] = set()

        for root_pid, expected_ctime in root_specs:
            if type(root_pid) is not int or root_pid <= 0 or root_pid in excluded:
                self.reset()
                return {"cpu_percent": None, "memory_mb": None, "process_count": 0, "incomplete_tree": True}
            if root_pid in visited_pids:
                continue
            status, metrics = query_process_identity_and_metrics_detailed(
                root_pid, expected_creation_time=expected_ctime
            )
            if status != "ok" or metrics is None:
                self.reset()
                return {"cpu_percent": None, "memory_mb": None, "process_count": 0, "incomplete_tree": True}
            ctime, cpu_100ns, ws_bytes = metrics
            visited_pids.add(root_pid)
            cur_procs[(root_pid, ctime)] = (cpu_100ns, ws_bytes)
            if include_children:
                bfs_queue.append((root_pid, ctime))

        while bfs_queue:
            parent_pid, parent_ctime = bfs_queue.pop(0)
            for child_pid in children_map.get(parent_pid, ()):
                if child_pid in visited_pids or child_pid in excluded:
                    continue
                status, metrics = query_process_identity_and_metrics_detailed(child_pid)
                if status == "exited":
                    # Child exited between CreateToolhelp32Snapshot and OpenProcess.
                    continue
                if status != "ok" or metrics is None:
                    # Live child is inaccessible (e.g. ERROR_ACCESS_DENIED): fail closed
                    # rather than reporting incomplete RAM/CPU as complete.
                    self.reset()
                    return {"cpu_percent": None, "memory_mb": None, "process_count": 0, "incomplete_tree": True}
                child_ctime, cpu_100ns, ws_bytes = metrics
                # Guard against PID reuse: a genuine child cannot predate its parent.
                if child_ctime < parent_ctime:
                    continue
                visited_pids.add(child_pid)
                cur_procs[(child_pid, child_ctime)] = (cpu_100ns, ws_bytes)
                bfs_queue.append((child_pid, child_ctime))

        if not cur_procs:
            self.reset()
            return {"cpu_percent": None, "memory_mb": None, "process_count": 0, "incomplete_tree": False}

        now_wall_100ns = time.perf_counter_ns() // 100
        now_sys_ft = _system_filetime_now()
        total_ws = sum(ws for _, ws in cur_procs.values())
        memory_mb = round(total_ws / (1024 * 1024), 1)

        with self._lock:
            if self._prev_wall_100ns is None:
                self._prev_wall_100ns = now_wall_100ns
                self._prev_sys_ft = now_sys_ft
                self._prev_proc_cpu = {k: v[0] for k, v in cur_procs.items()}
                self._last_cpu_percent = None
                cpu_pct = None
            else:
                delta_wall = now_wall_100ns - self._prev_wall_100ns
                if delta_wall < _MIN_SAMPLE_DELTA_100NS:
                    cpu_pct = self._last_cpu_percent
                else:
                    delta_cpu = 0
                    for key, (cpu_100ns, _) in cur_procs.items():
                        prev_cpu = self._prev_proc_cpu.get(key)
                        if prev_cpu is not None:
                            if cpu_100ns > prev_cpu:
                                delta_cpu += cpu_100ns - prev_cpu
                        elif self._prev_sys_ft > 0 and key[1] >= self._prev_sys_ft:
                            # Process spawned during this sampling interval.
                            delta_cpu += cpu_100ns
                    denom = delta_wall * self._logical_cpus
                    raw_pct = (delta_cpu / denom) * 100.0 if denom > 0 else 0.0
                    cpu_pct = round(max(0.0, min(100.0, raw_pct)), 1)
                    self._prev_wall_100ns = now_wall_100ns
                    self._prev_sys_ft = now_sys_ft
                    self._prev_proc_cpu = {k: v[0] for k, v in cur_procs.items()}
                    self._last_cpu_percent = cpu_pct

        return {
            "cpu_percent": cpu_pct,
            "memory_mb": memory_mb,
            "process_count": len(cur_procs),
            "incomplete_tree": False,
        }

    def sample_self_tree(self, *, exclude_pids: set[int] | None = None) -> dict[str, Any]:
        """Sample the current process and all verified descendants without double counting."""
        pid = os.getpid()
        ctime = current_process_creation_time()
        if ctime is None:
            self.reset()
            return {"cpu_percent": None, "memory_mb": None, "process_count": 0}
        return self.sample([(pid, ctime)], include_children=True, exclude_pids=exclude_pids)


class Win32HostTelemetry:
    """Collects genuine standard-user Windows CPU, GUI+WebView2, RAM, and AC/battery telemetry."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._prev_times: tuple[int, int, int] | None = None
        self._prev_cpu_wall_100ns: int | None = None
        self._last_host_cpu_percent: float | None = None
        self._logical_cpus = logical_processor_count()
        self._gui_tracker = Win32ProcessResourceTracker(logical_cpus=self._logical_cpus)
        # Non-blocking initial baseline so the first dashboard poll already has a valid delta.
        try:
            self.cpu_usage_percent()
            self._gui_tracker.sample_self_tree()
        except Exception:
            pass

    def cpu_usage_percent(self) -> float | None:
        if os.name != "nt":
            return None
        k, _ = _get_win32_apis()
        idle, kernel, user = _FILETIME(), _FILETIME(), _FILETIME()
        if not k.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)):
            return None
        cur = (_ft_to_int(idle), _ft_to_int(kernel), _ft_to_int(user))
        now_100ns = time.perf_counter_ns() // 100
        with self._lock:
            prev = self._prev_times
            prev_wall = self._prev_cpu_wall_100ns
            if prev is None or prev_wall is None:
                self._prev_times = cur
                self._prev_cpu_wall_100ns = now_100ns
                return None
            if (now_100ns - prev_wall) < _MIN_SAMPLE_DELTA_100NS:
                return self._last_host_cpu_percent
            self._prev_times = cur
            self._prev_cpu_wall_100ns = now_100ns
            d_idle = cur[0] - prev[0]
            d_total = (cur[1] - prev[1]) + (cur[2] - prev[2])
            if d_total <= 0:
                return self._last_host_cpu_percent
            busy = round(max(0.0, min(100.0, (1.0 - (d_idle / d_total)) * 100.0)), 1)
            self._last_host_cpu_percent = busy
            return busy

    def power_status(self) -> dict[str, Any]:
        if os.name != "nt":
            return {"on_battery": None, "battery_percent": None}
        k, _ = _get_win32_apis()
        sps = _SYSTEM_POWER_STATUS()
        if not k.GetSystemPowerStatus(ctypes.byref(sps)):
            return {"on_battery": None, "battery_percent": None}
        ac = int(sps.ACLineStatus) & 0xFF
        pct = int(sps.BatteryLifePercent) & 0xFF
        on_battery = True if ac == 0 else (False if ac == 1 else None)
        battery_percent = pct if 0 <= pct <= 100 else None
        return {
            "on_battery": on_battery,
            "battery_percent": battery_percent,
        }

    def gui_process_tree_resources(self) -> dict[str, Any]:
        """Return live CPU (%) and Working Set RAM (MiB) for GUI host + WebView2 children."""
        return self._gui_tracker.sample_self_tree()

    def current_process_memory_mb(self) -> float | None:
        return self.gui_process_tree_resources()["memory_mb"]

    def snapshot(self) -> dict[str, Any]:
        pwr = self.power_status()
        gui_res = self.gui_process_tree_resources()
        return {
            "host_cpu_percent": self.cpu_usage_percent(),
            "gui_cpu_percent": gui_res["cpu_percent"],
            "gui_memory_mb": gui_res["memory_mb"],
            "logical_cpu_count": self._logical_cpus,
            "os_on_battery": pwr["on_battery"],
            "battery_percent": pwr["battery_percent"],
            "cpu_temperature_c": None,  # Unavailable without privileged kernel sensors
        }
