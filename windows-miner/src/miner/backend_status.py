from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Callable
import threading
import time
import inspect


class MiningBackendState(str, Enum):
    STOPPED = "stopped"
    STARTING = "starting"
    RUNNING = "running"
    STOPPING = "stopping"
    FAILED = "failed"


@dataclass(frozen=True)
class MiningBackendStatus:
    state: MiningBackendState
    core_ready: bool
    wallet_ready: bool
    payout_address: str | None
    hashrate: float | None
    uptime_seconds: float | None
    accepted_blocks: int
    error: str | None = None
    synchronized: bool = False
    worker_count: int = 0
    attempts: int = 0
    submitted_blocks: int = 0
    confirmed_blocks: int = 0
    rejected_blocks: int = 0
    stale_blocks: int = 0
    cpu_threads: int = 1
    activity: str | None = None

    def __post_init__(self) -> None:
        if type(self.hashrate) not in (type(None), int, float):
            raise TypeError("invalid hashrate")
        if type(self.accepted_blocks) is not int or self.accepted_blocks < 0:
            raise TypeError("invalid accepted block count")


class MiningBackendStatusProvider:
    """State contract for GUI integration; no fabricated counters."""

    def __init__(
        self,
        state_reader: Callable[[], MiningBackendStatus],
        state_store: "MiningBackendStateStore | None" = None,
    ) -> None:
        if not callable(state_reader):
            raise TypeError("backend state reader is required")
        self._state_reader = state_reader
        self._state_store = state_store

    def snapshot(self) -> MiningBackendStatus:
        status = self._state_reader()
        if type(status) is not MiningBackendStatus:
            raise TypeError("invalid backend status snapshot")
        return status

    def record_event(
        self,
        event_type: str,
        fields: dict[str, object],
    ) -> bool:
        if self._state_store is None:
            return False
        if event_type == "worker_scan":
            attempts = fields.get("attempts")
            rate = fields.get("hashes_per_second")
            if type(attempts) is int and type(rate) in (int, float):
                self._state_store.record_worker_scan(attempts, float(rate))
        elif event_type in (
            "block_submission",
            "block_result",
        ):
            self._state_store.record_block_event(event_type, fields)
        elif event_type == "error":
            self._state_store.set_stopped("Mining error")
        return True


class MiningBackendStateStore:
    """Thread-safe actual backend state; it never fabricates metrics."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._state = MiningBackendState.STOPPED
        self._core_ready = False
        self._wallet_ready = False
        self._payout_address: str | None = None
        self._hashrate: float | None = None
        self._started_at: float | None = None
        self._accepted_blocks = 0
        self._error: str | None = None
        self._worker_count = 0
        self._synchronized = False
        self._attempts = 0
        self._submitted_blocks = 0
        self._confirmed_blocks = 0
        self._rejected_blocks = 0
        self._stale_blocks = 0
        self._cpu_threads = 1
        self._activity = "Stopped"
        self._submitted_keys: set[str] = set()
        self._result_keys: set[str] = set()
        self._last_scan: tuple[object, ...] | None = None

    def begin_session(self) -> None:
        with self._lock:
            self._submitted_keys.clear()
            self._result_keys.clear()
            self._last_scan = None
            self._attempts = 0
            self._submitted_blocks = 0
            self._confirmed_blocks = 0
            self._rejected_blocks = 0
            self._stale_blocks = 0
            self._accepted_blocks = 0
            self._hashrate = None
            self._started_at = None
            self._worker_count = 0
            self._payout_address = None
            self._activity = "Starting"

    def set_preparing(self, phase: str) -> None:
        with self._lock:
            self._state = MiningBackendState.STARTING
            self._error = phase
            self._activity = phase

    def set_core_ready(self, ready: bool) -> None:
        with self._lock:
            self._core_ready = bool(ready)

    def set_synchronized(self, ready: bool) -> None:
        with self._lock:
            self._synchronized = bool(ready)

    def set_wallet_ready(
        self,
        ready: bool,
        payout_address: str | None,
    ) -> None:
        with self._lock:
            self._wallet_ready = bool(ready)
            self._payout_address = payout_address

    def set_running(
        self,
        worker_count: int,
    ) -> None:
        if type(worker_count) is not int or worker_count != 1:
            raise TypeError("the native worker supports exactly one CPU thread")
        with self._lock:
            self._state = MiningBackendState.RUNNING
            self._worker_count = worker_count
            self._cpu_threads = worker_count
            self._started_at = time.monotonic()
            self._error = None

    def record_worker_scan(
        self,
        attempts: int,
        hashes_per_second: float,
    ) -> None:
        if type(attempts) is not int or attempts < 0:
            return
        if type(hashes_per_second) not in (int, float):
            return
        with self._lock:
            signature = (attempts, float(hashes_per_second))
            if signature == self._last_scan:
                return
            self._last_scan = signature
            self._hashrate = float(hashes_per_second)
            self._attempts += attempts

    def record_block_event(
        self,
        event_type: str,
        fields: dict[str, object],
    ) -> None:
        if event_type == "block_submission":
            identity = str(fields.get("block_hash") or fields.get("height") or "")
            if identity in self._submitted_keys:
                return
            self._submitted_keys.add(identity)
            with self._lock:
                self._submitted_blocks += 1
                self._activity = "Block submitted"
            return
        if event_type != "block_result":
            return
        response = fields.get("response")
        result = fields.get("result")
        identity = str(fields.get("block_hash") or fields.get("height") or "")
        if identity and identity in self._result_keys:
            return
        if identity:
            self._result_keys.add(identity)
        with self._lock:
            if response == "rejected":
                self._rejected_blocks += 1
            elif response == "stale":
                self._stale_blocks += 1
            if result == "confirmed":
                self._confirmed_blocks += 1
            if response == "accepted":
                self._accepted_blocks += 1

    def set_stopped(self, error: str | None = None) -> None:
        with self._lock:
            self._state = (
                MiningBackendState.FAILED
                if error
                else MiningBackendState.STOPPED
            )
            self._hashrate = None
            self._started_at = None
            self._error = error
            self._worker_count = 0
            self._activity = error or "Stopped"

    def set_stopping(self) -> None:
        with self._lock:
            self._state = MiningBackendState.STOPPING
            self._activity = "Stopping"

    def set_backend_unavailable(self, error: str) -> None:
        with self._lock:
            self._state = MiningBackendState.FAILED
            self._error = error
            self._core_ready = False
            self._wallet_ready = False
            self._hashrate = None
            self._started_at = None

    def snapshot(self) -> MiningBackendStatus:
        with self._lock:
            uptime = (
                None
                if self._started_at is None
                else max(0.0, time.monotonic() - self._started_at)
            )
            return MiningBackendStatus(
                self._state,
                self._core_ready,
                self._wallet_ready,
                self._payout_address,
                self._hashrate,
                uptime,
                self._accepted_blocks,
                self._error,
                self._synchronized,
                self._worker_count,
                self._attempts,
                self._submitted_blocks,
                self._confirmed_blocks,
                self._rejected_blocks,
                self._stale_blocks,
                self._cpu_threads,
                self._activity,
            )


class MiningBackendController:
    """Thread-safe Start/Stop orchestration bridge for GUI and tests."""

    def __init__(
        self,
        start_orchestrator: Callable[[], object],
        stop_orchestrator: Callable[[], object],
        state_store: MiningBackendStateStore,
    ) -> None:
        if (
            not callable(start_orchestrator)
            or not callable(stop_orchestrator)
            or type(state_store) is not MiningBackendStateStore
        ):
            raise TypeError("mining backend controller is incomplete")
        self._start_orchestrator = start_orchestrator
        self._stop_orchestrator = stop_orchestrator
        self._state = state_store
        self._lock = threading.Lock()
        self._worker: threading.Thread | None = None
        self._cancellation = threading.Event()
        self._started = False
        self._epoch = 0

    def start(self, worker_count: int = 1) -> bool:
        if type(worker_count) is not int or worker_count != 1:
            raise ValueError(
                "the native worker supports exactly one CPU thread"
            )
        with self._lock:
            if self._started or (
                self._worker is not None and self._worker.is_alive()
            ):
                return False
            self._started = True
            self._cancellation.clear()
            self._epoch += 1
            epoch = self._epoch
        self._state.begin_session()

        def worker() -> None:
            try:
                self._state.set_preparing("Preparing Core")
                signature = inspect.signature(self._start_orchestrator)
                if "cancellation" in signature.parameters:
                    result = self._start_orchestrator(
                        worker_count,
                        cancellation=self._cancellation,
                    )
                else:
                    result = self._start_orchestrator(worker_count)
                if self._cancellation.is_set():
                    self._state.set_stopped("Mining stopped")
                    return
                if result is None:
                    raise RuntimeError("managed mining orchestration returned no result")
                snapshot = getattr(result, "snapshot", None)
                wait_until_running = getattr(
                    result,
                    "wait_until_running",
                    None,
                )
                if callable(wait_until_running):
                    current = wait_until_running(self._cancellation)
                    if self._cancellation.is_set():
                        self._state.set_stopped("Mining stopped")
                        return
                    state_value = getattr(
                        getattr(current, "state", None),
                        "value",
                        str(getattr(current, "state", None)),
                    )
                    if state_value not in ("running", "RUNNING"):
                        raise RuntimeError(
                            "managed mining preparation did not reach running"
                        )
                elif callable(snapshot):
                    try:
                        current = snapshot()
                        if getattr(current, "state", None) is not None:
                            state_value = getattr(current.state, "value", str(current.state))
                            if state_value not in ("running", "RUNNING"):
                                raise RuntimeError(
                                    "real mining execution is not active"
                                )
                    except Exception:
                        raise
                else:
                    raise RuntimeError(
                        "orchestrator did not expose an active session snapshot"
                    )
                self._state.set_running(worker_count)
                if hasattr(result, "wait"):
                    result.wait()
                    if self._cancellation.is_set():
                        self._state.set_stopped("Mining stopped")
                        return
                else:
                    while not self._cancellation.wait(0.1):
                        pass
            except Exception as exc:
                self._state.set_stopped(type(exc).__name__)
                with self._lock:
                    self._started = False
            else:
                if not self._cancellation.is_set():
                    status = getattr(result, "status", None)
                    final_state = getattr(result, "state", None)
                    if final_state is not None and str(final_state).casefold().endswith("failed"):
                        self._state.set_stopped("Mining session failed")
                    else:
                        self._state.set_stopped()
            finally:
                with self._lock:
                    self._started = False

        self._worker = threading.Thread(
            target=worker,
            name="vaqyron-miner-backend",
            daemon=True,
        )
        self._worker.start()
        return True

    def stop(self) -> bool:
        with self._lock:
            active = self._started
            if active:
                self._cancellation.set()
                self._state.set_stopping()
        if not active:
            try:
                stop_result = self._stop_orchestrator()
            except Exception as exc:
                self._state.set_stopped(type(exc).__name__)
                return False
            if stop_result is False:
                self._state.set_stopping()
                return False
            self._state.set_stopped()
            return True

        with self._lock:
            if self._started:
                self._cancellation.set()
                self._state.set_stopping()
        try:
            stop_result = self._stop_orchestrator()
        except Exception as exc:
            self._state.set_stopped(type(exc).__name__)
            return False
        if stop_result is False:
            self._state.set_stopping()
            return False
        worker = self._worker
        if worker is not None:
            worker.join(timeout=5.0)
            if worker.is_alive():
                self._state.set_stopping()
                return False
        self._state.set_stopped()
        with self._lock:
            self._started = False
        return True

    def status(self) -> MiningBackendStatus:
        return self._state.snapshot()

    def close(self) -> None:
        self.stop()
        if self._worker is not None:
            self._worker.join(timeout=5.0)
