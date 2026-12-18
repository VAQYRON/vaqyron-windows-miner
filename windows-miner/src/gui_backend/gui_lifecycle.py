"""Controlled Start/Stop, standby lifecycle, battery protection, and logout handling.

Preserves verified TX17 invariants:
- Single-worker baseline (``worker_count == 1`` strictly enforced).
- TESTNET only (``MAINNET DISABLED``).
- Wallet custody stays inside CoreOwner (backup returns SHA-256 receipt only).
- Service-enforced Battery Protection and Logout Handling persist even if the
  GUI process closes or crashes.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Protocol

from config.network_profiles import require_activation_allowed
from miner.backend_status import MiningBackendState, MiningBackendStatus
from wallet.wallet_contract import WalletBackupResult

from gui_backend.gui_broker import GuiBrokerServer
from gui_backend.gui_telemetry import GuiTelemetryAssembler

TX17_VERIFIED_WORKER_COUNT = 1


class GuiRuntimeState(str, Enum):
    OFFLINE = "offline"
    STARTING = "starting"
    SYNCHRONIZING = "synchronizing"
    READY = "ready"
    MINING = "mining"
    PAUSED = "paused"
    STOPPING = "stopping"
    ERROR = "error"


class MinerControlBoundary(Protocol):
    """Minimal TX17 MiningBackendController-compatible start/stop/status contract."""

    def start(self, worker_count: int = 1) -> bool: ...
    def stop(self) -> bool: ...
    def status(self) -> MiningBackendStatus: ...


@dataclass(frozen=True, slots=True)
class PowerPolicyState:
    pause_on_battery: bool = True
    stop_on_logout: bool = True
    on_battery: bool = False
    paused_by_battery: bool = False


class GuiLifecycleCoordinator:
    """Service-side lifecycle coordinator for the GUI-02 / M1 broker."""

    def __init__(
        self,
        *,
        miner_controller: MinerControlBoundary,
        backup_executor: Callable[[], WalletBackupResult] | None = None,
        pause_on_battery: bool = True,
        stop_on_logout: bool = True,
        on_battery: bool = False,
    ) -> None:
        require_activation_allowed("testnet")
        if (
            not callable(getattr(miner_controller, "start", None))
            or not callable(getattr(miner_controller, "stop", None))
            or not callable(getattr(miner_controller, "status", None))
        ):
            raise TypeError("valid TX17 MinerControlBoundary is required")
        self._controller = miner_controller
        self._backup_executor = backup_executor
        self._lock = threading.RLock()
        self._pause_on_battery = bool(pause_on_battery)
        self._stop_on_logout = bool(stop_on_logout)
        self._on_battery = bool(on_battery)
        self._paused_by_battery = False
        self._mining_desired = False
        self._manual_stop_active = False
        self._service_online = True

    def set_service_online(self, online: bool) -> None:
        with self._lock:
            self._service_online = bool(online)

    def current_runtime_state(self) -> str:
        """Compute the exact GUI-01B 8-state value from genuine backend status."""
        with self._lock:
            if not self._service_online:
                return GuiRuntimeState.OFFLINE.value
            paused_by_battery = self._paused_by_battery
            status = self._controller.status()
            if status.state is MiningBackendState.FAILED:
                return GuiRuntimeState.ERROR.value
            if status.state is MiningBackendState.STOPPING:
                return GuiRuntimeState.STOPPING.value
            if status.state is MiningBackendState.STARTING:
                if status.core_ready and not status.synchronized:
                    return GuiRuntimeState.SYNCHRONIZING.value
                return GuiRuntimeState.STARTING.value
            if status.state is MiningBackendState.RUNNING:
                return GuiRuntimeState.MINING.value
            # STOPPED in TX17 backend: distinguish Paused (battery), Syncing, Starting, Ready
            if paused_by_battery and self._mining_desired and not self._manual_stop_active:
                return GuiRuntimeState.PAUSED.value
            if not status.core_ready:
                return GuiRuntimeState.STARTING.value
            if not status.synchronized:
                return GuiRuntimeState.SYNCHRONIZING.value
            return GuiRuntimeState.READY.value

    def power_state(self) -> dict[str, Any]:
        with self._lock:
            return {
                "pause_on_battery": self._pause_on_battery,
                "stop_on_logout": self._stop_on_logout,
                "on_battery": self._on_battery,
                "paused_by_battery": self._paused_by_battery,
            }

    def start_mining(
        self,
        *,
        worker_count: int = TX17_VERIFIED_WORKER_COUNT,
        automatic: bool = False,
    ) -> dict[str, Any]:
        """Start mining strictly on TX17's verified 1-thread baseline (serialized)."""
        if type(worker_count) is not int or worker_count != TX17_VERIFIED_WORKER_COUNT:
            raise ValueError("TX17 baseline enforces exactly 1 CPU worker thread")
        with self._lock:
            if not self._service_online:
                return {
                    "accepted": False,
                    "reason": "service_offline",
                    "runtime_state": GuiRuntimeState.OFFLINE.value,
                }
            if automatic and self._manual_stop_active:
                return {
                    "accepted": False,
                    "reason": "manual_stop_active",
                    "runtime_state": self.current_runtime_state(),
                }
            self._manual_stop_active = False
            self._mining_desired = True
            if self._on_battery and self._pause_on_battery:
                self._paused_by_battery = True
                return {
                    "accepted": False,
                    "reason": "battery_protection_active",
                    "runtime_state": GuiRuntimeState.PAUSED.value,
                }
            self._paused_by_battery = False
            accepted = bool(self._controller.start(TX17_VERIFIED_WORKER_COUNT))
            state = self.current_runtime_state()
            if not accepted:
                if state in (
                    GuiRuntimeState.STARTING.value,
                    GuiRuntimeState.SYNCHRONIZING.value,
                ):
                    # Preserve mining intent while blockchain sync / wallet readiness completes.
                    return {
                        "accepted": True,
                        "pending_readiness": True,
                        "reason": "awaiting_readiness",
                        "worker_count": TX17_VERIFIED_WORKER_COUNT,
                        "runtime_state": state,
                    }
                self._mining_desired = False
            return {
                "accepted": accepted,
                "worker_count": TX17_VERIFIED_WORKER_COUNT,
                "runtime_state": state,
            }

    def stop_mining(self) -> dict[str, Any]:
        """Gracefully stop mining; manual Stop unconditionally blocks automatic restart."""
        with self._lock:
            self._mining_desired = False
            self._manual_stop_active = True
            self._paused_by_battery = False
            accepted = bool(self._controller.stop())
            return {
                "accepted": accepted,
                "runtime_state": self.current_runtime_state(),
            }

    def set_power_policy(
        self,
        *,
        pause_on_battery: bool,
        stop_on_logout: bool,
    ) -> dict[str, Any]:
        """Standardized ``set_power_policy`` handler (serialized under lifecycle lock)."""
        if type(pause_on_battery) is not bool or type(stop_on_logout) is not bool:
            raise ValueError("power policy flags must be booleans")

        with self._lock:
            self._pause_on_battery = pause_on_battery
            self._stop_on_logout = stop_on_logout
            current_status = self._controller.status()
            if (
                self._pause_on_battery
                and self._on_battery
                and current_status.state in (MiningBackendState.RUNNING, MiningBackendState.STARTING)
            ):
                self._paused_by_battery = True
                self._controller.stop()
            elif (
                not self._pause_on_battery
                and self._paused_by_battery
                and self._mining_desired
                and not self._manual_stop_active
                and self._service_online
            ):
                self._paused_by_battery = False
                self._controller.start(TX17_VERIFIED_WORKER_COUNT)
            elif not self._pause_on_battery:
                self._paused_by_battery = False

            result = self.power_state()
            result["runtime_state"] = self.current_runtime_state()
            return result

    def on_power_source_change(self, *, on_battery: bool) -> dict[str, Any]:
        """Service-side handler for Windows ``GUID_ACDC_POWER_SOURCE`` notifications."""
        if type(on_battery) is not bool:
            raise ValueError("on_battery must be a boolean")

        with self._lock:
            self._on_battery = on_battery
            status = self._controller.status()
            if on_battery and self._pause_on_battery:
                if status.state in (MiningBackendState.RUNNING, MiningBackendState.STARTING):
                    self._paused_by_battery = True
                    self._controller.stop()
            elif (
                not on_battery
                and self._paused_by_battery
                and self._mining_desired
                and not self._manual_stop_active
                and self._service_online
            ):
                self._paused_by_battery = False
                self._controller.start(TX17_VERIFIED_WORKER_COUNT)
            elif not on_battery:
                self._paused_by_battery = False

            result = self.power_state()
            result["runtime_state"] = self.current_runtime_state()
            return result

    def on_session_logoff(self) -> dict[str, Any]:
        """Service-side handler for Windows ``WTS_SESSION_LOGOFF`` events."""
        with self._lock:
            stopped = False
            if self._stop_on_logout:
                self._mining_desired = False
                self._paused_by_battery = False
                status = self._controller.status()
                if status.state in (
                    MiningBackendState.RUNNING,
                    MiningBackendState.STARTING,
                ):
                    self._controller.stop()
                    stopped = True

            return {
                "stopped_on_logout": stopped,
                "runtime_state": self.current_runtime_state(),
            }

    def trigger_wallet_backup(self) -> dict[str, Any]:
        """Invoke CoreOwner's verified backup policy and return sanitized receipt only."""
        if self._backup_executor is None:
            return {
                "supported": False,
                "verified": False,
                "reason": "backup_unavailable",
            }
        result = self._backup_executor()
        if type(result) is not WalletBackupResult:
            raise RuntimeError("invalid WalletBackupResult from CoreOwner")
        # Never expose full internal ProgramData backup path; return filename ID + SHA-256 only.
        backup_id = result.destination.replace("\\", "/").rsplit("/", 1)[-1]
        return {
            "supported": True,
            "backup_id": backup_id,
            "sha256": result.sha256,
            "size_bytes": result.size_bytes,
            "verified": result.verified,
        }


def compose_gui_broker_server(
    *,
    installation_id: str,
    authorized_sids: tuple[str, ...] | frozenset[str],
    lifecycle: GuiLifecycleCoordinator,
    telemetry: GuiTelemetryAssembler,
    pipe_name: str | None = None,
    owner_sid: str = "SY",
    clock=None,
) -> GuiBrokerServer:
    """Wire the 6 standardized GUI broker operations to lifecycle & telemetry."""
    handlers = {
        "gui_snapshot": lambda _req: telemetry.build_snapshot(),
        "miner_start": lambda _req: lifecycle.start_mining(),
        "miner_stop": lambda _req: lifecycle.stop_mining(),
        "set_power_policy": lambda req: lifecycle.set_power_policy(
            pause_on_battery=req["pause_on_battery"],
            stop_on_logout=req["stop_on_logout"],
        ),
        "wallet_backup_trigger": lambda _req: lifecycle.trigger_wallet_backup(),
        "recent_events": lambda req: telemetry.recent_events(limit=req["limit"]),
    }
    kwargs: dict[str, Any] = {
        "installation_id": installation_id,
        "authorized_sids": authorized_sids,
        "handlers": handlers,
        "owner_sid": owner_sid,
    }
    if pipe_name is not None:
        kwargs["pipe_name"] = pipe_name
    if clock is not None:
        kwargs["clock"] = clock
    return GuiBrokerServer(**kwargs)
