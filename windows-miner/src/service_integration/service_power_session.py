"""Service-level Windows power and session lifecycle controller for GUI-05 / M4.

Handles both:
1. Windows SCM HandlerEx control codes:
   - SERVICE_CONTROL_POWEREVENT (0x0000000D) + PBT_POWERSETTINGCHANGE (0x8013) + GUID_ACDC_POWER_SOURCE
   - SERVICE_CONTROL_SESSIONCHANGE (0x0000000E) + WTS_SESSION_LOGOFF (0x6)
2. Interactive desktop Win32PowerAndSessionMonitor callbacks.

Preserves manual-stop precedence and logout-stop precedence.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import threading
from dataclasses import dataclass
from typing import Any

# Win32 SCM HandlerEx control codes
SERVICE_CONTROL_POWEREVENT = 0x0000000D
SERVICE_CONTROL_SESSIONCHANGE = 0x0000000E
PBT_POWERSETTINGCHANGE = 0x8013
WTS_SESSION_LOGOFF = 0x6

# GUID_ACDC_POWER_SOURCE = {5D3E9A59-E9D5-4B00-A6BD-FF34FF516548}
_GUID_ACDC_BYTES = bytes(
    [
        0x59, 0x9A, 0x3E, 0x5D,
        0xD5, 0xE9,
        0x00, 0x4B,
        0xA6, 0xBD,
        0xFF, 0x34, 0xFF, 0x51, 0x65, 0x48,
    ]
)


class _POWERBROADCAST_SETTING(ctypes.Structure):
    _fields_ = [
        ("PowerSetting", ctypes.c_ubyte * 16),
        ("DataLength", wintypes.DWORD),
        ("Data", ctypes.c_ubyte * 4),
    ]


@dataclass(frozen=True)
class ServiceControlDispatchResult:
    handled: bool
    control_code: int
    event_type: int
    resulting_state: str
    action_taken: str


class ServicePowerAndSessionController:
    """Routes Windows SCM HandlerEx power/session events to the GUI lifecycle coordinator."""

    def __init__(self, lifecycle: Any) -> None:
        self._lifecycle = lifecycle
        self._lock = threading.RLock()
        self._history: list[ServiceControlDispatchResult] = []

    @property
    def history(self) -> tuple[ServiceControlDispatchResult, ...]:
        with self._lock:
            return tuple(self._history)

    def handle_scm_control(
        self,
        control_code: int,
        event_type: int,
        event_data_ptr: int = 0,
    ) -> ServiceControlDispatchResult:
        """Process a Windows SCM HandlerEx control event."""
        with self._lock:
            if control_code == SERVICE_CONTROL_POWEREVENT and event_type == PBT_POWERSETTINGCHANGE:
                if not event_data_ptr:
                    res = ServiceControlDispatchResult(
                        handled=False,
                        control_code=control_code,
                        event_type=event_type,
                        resulting_state=self._lifecycle.current_runtime_state(),
                        action_taken="ignored_null_event_data",
                    )
                    self._history.append(res)
                    return res
                setting = ctypes.cast(event_data_ptr, ctypes.POINTER(_POWERBROADCAST_SETTING)).contents
                if bytes(setting.PowerSetting) == _GUID_ACDC_BYTES and int(setting.DataLength) >= 4:
                    power_src = int(setting.Data[0])
                    on_battery = power_src != 0  # Only confirmed AC may resume mining
                    self._lifecycle.on_power_source_change(on_battery=on_battery)
                    res = ServiceControlDispatchResult(
                        handled=True,
                        control_code=control_code,
                        event_type=event_type,
                        resulting_state=self._lifecycle.current_runtime_state(),
                        action_taken="battery_dc_event" if on_battery else "ac_power_event",
                    )
                    self._history.append(res)
                    return res

            if control_code == SERVICE_CONTROL_SESSIONCHANGE and event_type == WTS_SESSION_LOGOFF:
                self._lifecycle.on_session_logoff()
                res = ServiceControlDispatchResult(
                    handled=True,
                    control_code=control_code,
                    event_type=event_type,
                    resulting_state=self._lifecycle.current_runtime_state(),
                    action_taken="session_logoff_stop",
                )
                self._history.append(res)
                return res

            res = ServiceControlDispatchResult(
                handled=False,
                control_code=control_code,
                event_type=event_type,
                resulting_state=self._lifecycle.current_runtime_state(),
                action_taken="ignored_unrecognized_event",
            )
            self._history.append(res)
            return res
