from __future__ import annotations

import ctypes
import os
import threading
import time
from dataclasses import dataclass
from typing import Callable


class ContinuousSupervisorError(RuntimeError):
    pass


class MiningSessionAlreadyRunningError(ContinuousSupervisorError):
    pass


_SESSION_MUTEX_NAME = r"Local\VAQYRON.PublicMiner.TESTNET.Session"
_SESSION_STOP_EVENT_NAME = r"Local\VAQYRON.PublicMiner.TESTNET.Stop"
_WAIT_OBJECT_0 = 0
_WAIT_ABANDONED = 0x80
_WAIT_TIMEOUT = 0x102
_WAIT_FAILED = 0xFFFFFFFF
_ERROR_FILE_NOT_FOUND = 2
_SYNCHRONIZE = 0x00100000
_MUTEX_MODIFY_STATE = 0x0001
_EVENT_MODIFY_STATE = 0x0002


class _NativeWindowsSessionApi:
    def __init__(self) -> None:
        if os.name != "nt":
            raise ContinuousSupervisorError(
                "mining session control requires Windows"
            )
        self._kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self._kernel.CreateMutexW.argtypes = (
            ctypes.c_void_p,
            ctypes.c_bool,
            ctypes.c_wchar_p,
        )
        self._kernel.CreateMutexW.restype = ctypes.c_void_p
        self._kernel.OpenMutexW.argtypes = (
            ctypes.c_uint32,
            ctypes.c_bool,
            ctypes.c_wchar_p,
        )
        self._kernel.OpenMutexW.restype = ctypes.c_void_p
        self._kernel.CreateEventW.argtypes = (
            ctypes.c_void_p,
            ctypes.c_bool,
            ctypes.c_bool,
            ctypes.c_wchar_p,
        )
        self._kernel.CreateEventW.restype = ctypes.c_void_p
        self._kernel.OpenEventW.argtypes = (
            ctypes.c_uint32,
            ctypes.c_bool,
            ctypes.c_wchar_p,
        )
        self._kernel.OpenEventW.restype = ctypes.c_void_p
        self._kernel.WaitForSingleObject.argtypes = (
            ctypes.c_void_p,
            ctypes.c_uint32,
        )
        self._kernel.WaitForSingleObject.restype = ctypes.c_uint32
        self._kernel.ReleaseMutex.argtypes = (ctypes.c_void_p,)
        self._kernel.ReleaseMutex.restype = ctypes.c_bool
        self._kernel.ResetEvent.argtypes = (ctypes.c_void_p,)
        self._kernel.ResetEvent.restype = ctypes.c_bool
        self._kernel.SetEvent.argtypes = (ctypes.c_void_p,)
        self._kernel.SetEvent.restype = ctypes.c_bool
        self._kernel.CloseHandle.argtypes = (ctypes.c_void_p,)
        self._kernel.CloseHandle.restype = ctypes.c_bool

    @staticmethod
    def last_error() -> int:
        return ctypes.get_last_error()

    def create_mutex(self):
        return self._kernel.CreateMutexW(None, False, _SESSION_MUTEX_NAME)

    def open_mutex(self):
        return self._kernel.OpenMutexW(
            _SYNCHRONIZE | _MUTEX_MODIFY_STATE,
            False,
            _SESSION_MUTEX_NAME,
        )

    def create_event(self):
        return self._kernel.CreateEventW(
            None,
            True,
            False,
            _SESSION_STOP_EVENT_NAME,
        )

    def open_event(self):
        return self._kernel.OpenEventW(
            _EVENT_MODIFY_STATE,
            False,
            _SESSION_STOP_EVENT_NAME,
        )

    def wait(self, handle, milliseconds: int) -> int:
        return int(self._kernel.WaitForSingleObject(handle, milliseconds))

    def release_mutex(self, handle) -> bool:
        return bool(self._kernel.ReleaseMutex(handle))

    def reset_event(self, handle) -> bool:
        return bool(self._kernel.ResetEvent(handle))

    def set_event(self, handle) -> bool:
        return bool(self._kernel.SetEvent(handle))

    def close_handle(self, handle) -> bool:
        return bool(self._kernel.CloseHandle(handle))


class WindowsMiningSessionLease:
    """Ephemeral cross-process singleton and stop signal for foreground mining."""

    def __init__(self, api, mutex, stop_event) -> None:
        self._api = api
        self._mutex = mutex
        self._stop_event = stop_event
        self._monitor_done = threading.Event()
        self._monitor_thread: threading.Thread | None = None
        self._monitor_error: Exception | None = None
        self._closed = False

    @classmethod
    def acquire(cls, *, api=None) -> WindowsMiningSessionLease:
        native_api = _NativeWindowsSessionApi() if api is None else api
        mutex = native_api.create_mutex()
        if not mutex:
            raise cls._api_error(native_api, "create mining session mutex")
        wait_result = native_api.wait(mutex, 0)
        if wait_result == _WAIT_TIMEOUT:
            native_api.close_handle(mutex)
            raise MiningSessionAlreadyRunningError(
                "a TESTNET mining session is already running"
            )
        if wait_result not in (_WAIT_OBJECT_0, _WAIT_ABANDONED):
            native_api.close_handle(mutex)
            raise cls._api_error(native_api, "acquire mining session mutex")
        stop_event = native_api.create_event()
        if not stop_event:
            native_api.release_mutex(mutex)
            native_api.close_handle(mutex)
            raise cls._api_error(native_api, "create mining stop event")
        if not native_api.reset_event(stop_event):
            native_api.close_handle(stop_event)
            native_api.release_mutex(mutex)
            native_api.close_handle(mutex)
            raise cls._api_error(native_api, "reset mining stop event")
        return cls(native_api, mutex, stop_event)

    @classmethod
    def is_running(cls, *, api=None) -> bool:
        native_api = _NativeWindowsSessionApi() if api is None else api
        mutex = native_api.open_mutex()
        if not mutex:
            if native_api.last_error() == _ERROR_FILE_NOT_FOUND:
                return False
            raise cls._api_error(native_api, "open mining session mutex")
        result = None
        operation_error: OSError | None = None
        try:
            wait_result = native_api.wait(mutex, 0)
            if wait_result == _WAIT_TIMEOUT:
                result = True
            elif wait_result in (_WAIT_OBJECT_0, _WAIT_ABANDONED):
                if not native_api.release_mutex(mutex):
                    operation_error = cls._api_error(
                        native_api, "release mining status mutex"
                    )
                else:
                    result = False
            else:
                operation_error = cls._api_error(
                    native_api, "inspect mining session mutex"
                )
        except OSError as exc:
            operation_error = exc
        if not native_api.close_handle(mutex) and operation_error is None:
            operation_error = cls._api_error(
                native_api, "close mining status mutex"
            )
        if operation_error is not None:
            raise operation_error
        if type(result) is not bool:
            raise ContinuousSupervisorError("mining session status is unavailable")
        return result

    @classmethod
    def request_stop(cls, *, api=None) -> bool:
        native_api = _NativeWindowsSessionApi() if api is None else api
        if not cls.is_running(api=native_api):
            return False
        stop_event = native_api.open_event()
        if not stop_event:
            if native_api.last_error() == _ERROR_FILE_NOT_FOUND:
                if not cls.is_running(api=native_api):
                    return False
                raise ContinuousSupervisorError(
                    "active mining session has no stop-control event"
                )
            raise cls._api_error(native_api, "open mining stop event")
        operation_error: OSError | None = None
        requested = False
        try:
            if not native_api.set_event(stop_event):
                operation_error = cls._api_error(
                    native_api, "signal mining stop event"
                )
            else:
                requested = True
        except OSError as exc:
            operation_error = exc
        if not native_api.close_handle(stop_event) and operation_error is None:
            operation_error = cls._api_error(native_api, "close mining stop event")
        if operation_error is not None:
            raise operation_error
        return requested

    def start_stop_monitor(self, callback: Callable[[], object]) -> None:
        if self._closed or self._monitor_thread is not None:
            raise ContinuousSupervisorError("mining stop monitor is unavailable")
        if not callable(callback):
            raise TypeError("stop callback must be callable")

        def monitor() -> None:
            while not self._monitor_done.is_set():
                try:
                    result = self._api.wait(self._stop_event, 100)
                except OSError as exc:
                    self._monitor_error = exc
                    callback()
                    return
                if result == _WAIT_OBJECT_0:
                    callback()
                    return
                if result != _WAIT_TIMEOUT:
                    self._monitor_error = self._api_error(
                        self._api, "wait for mining stop request"
                    )
                    callback()
                    return

        self._monitor_thread = threading.Thread(
            target=monitor,
            name="vaqyron-miner-stop-control",
            daemon=True,
        )
        self._monitor_thread.start()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._monitor_done.set()
        if self._monitor_thread is not None:
            self._monitor_thread.join()
        error = self._monitor_error
        release_succeeded = self._api.release_mutex(self._mutex)
        release_error = (
            None
            if release_succeeded
            else self._api_error(self._api, "release mining session mutex")
        )
        event_closed = self._api.close_handle(self._stop_event)
        mutex_closed = self._api.close_handle(self._mutex)
        if error is not None:
            raise error
        if release_error is not None:
            raise release_error
        if not event_closed or not mutex_closed:
            raise self._api_error(self._api, "close mining session handles")

    @staticmethod
    def _api_error(api, operation: str) -> OSError:
        error_code = api.last_error()
        return OSError(error_code, f"could not {operation}")


@dataclass(frozen=True)
class SessionOutcome:
    outcome: str
    accepted: bool
    confirmed: bool
    attempts: int
    error_type: str | None = None


_CONTINUE_OUTCOMES = frozenset(
    {
        "completed",
        "confirmed",
        "submitted_unconfirmed",
        "nonce_batch_exhausted",
        "range_exhausted",
        "budget_exhausted",
    }
)
_RETRYABLE_OUTCOMES = frozenset({"rpc_retryable_failure"})


def _is_retryable_session_exception(exc: BaseException) -> bool:
    """Only a fresh session can recover from expiry. Replays remain terminal."""
    from core.hybrid_mining_authorization import HybridMiningAuthorizationExpired
    from miner.mining_controller import MiningControllerError
    if isinstance(exc, HybridMiningAuthorizationExpired) or (
        isinstance(exc, MiningControllerError) and isinstance(exc.__cause__, HybridMiningAuthorizationExpired)
    ):
        return True
    if isinstance(exc, OSError):
        return True
    try:
        from miner.hybrid_miner_adapter import (
            TransientBrokerReadinessError,
            TransientBrokerTimeoutError,
        )
    except ImportError:
        return False
    return isinstance(
        exc,
        (TransientBrokerTimeoutError, TransientBrokerReadinessError),
    ) or (
        isinstance(exc, MiningControllerError)
        and isinstance(
            exc.__cause__,
            (TransientBrokerTimeoutError, TransientBrokerReadinessError),
        )
    )


class ContinuousMiningSupervisor:
    def __init__(
        self,
        session_factory: Callable[[], object],
        *,
        continuous_mining: bool,
        max_attempts: int = 4096,
        max_runtime_seconds: float = 30.0,
        retry_limit: int = 4,
        retry_delay_seconds: float = 1.0,
    ):
        if not callable(session_factory):
            raise ContinuousSupervisorError("session factory is unavailable")
        if type(continuous_mining) is not bool or not continuous_mining:
            raise ContinuousSupervisorError("continuous mining requires explicit consent")
        if type(max_attempts) is not int or not 1 <= max_attempts <= 65_536:
            raise ContinuousSupervisorError("invalid attempt limit")
        if type(max_runtime_seconds) not in (int, float) or not 0 < float(max_runtime_seconds) <= 60:
            raise ContinuousSupervisorError("invalid runtime limit")
        if type(retry_limit) is not int or not 0 <= retry_limit <= 10:
            raise ContinuousSupervisorError("invalid retry limit")
        if type(retry_delay_seconds) not in (int, float) or not 0 < float(retry_delay_seconds) <= 30:
            raise ContinuousSupervisorError("invalid retry delay")
        self._session_factory = session_factory
        self._stop = threading.Event()
        self._cycle_lock = threading.Lock()
        self._continuous_lock = threading.Lock()
        self._retry_limit = retry_limit
        self._retry_delay_seconds = float(retry_delay_seconds)
        self.max_attempts = max_attempts
        self.max_runtime_seconds = float(max_runtime_seconds)
        self.history: list[SessionOutcome] = []

    def stop(self) -> None:
        self._stop.set()

    def run_cycle(
        self, cancellation: threading.Event | None = None
    ) -> SessionOutcome:
        if cancellation is not None and type(cancellation) is not threading.Event:
            raise TypeError("cancellation must be a threading.Event")
        if not self._cycle_lock.acquire(blocking=False):
            raise ContinuousSupervisorError("a mining cycle is already running")
        try:
            if self._is_cancelled(cancellation):
                return self._record(SessionOutcome("cancelled", False, False, 0))
            last_error: Exception | None = None
            last_outcome: SessionOutcome | None = None
            for attempt in range(self._retry_limit + 1):
                if self._is_cancelled(cancellation):
                    return self._record(SessionOutcome("cancelled", False, False, 0))
                try:
                    session = self._session_factory()
                    run = getattr(session, "run", None)
                    if not callable(run):
                        raise ContinuousSupervisorError("session run method unavailable")
                    result = self._run_with_cancellation(run, cancellation)
                    last_outcome = self._normalize_result(session, result)
                    if last_outcome.outcome not in _RETRYABLE_OUTCOMES:
                        return self._record(last_outcome)
                except Exception as exc:
                    if not _is_retryable_session_exception(exc):
                        raise
                    last_error = exc
                    try:
                        from miner.hybrid_miner_adapter import TransientBrokerReadinessError
                    except ImportError:
                        TransientBrokerReadinessError = ()
                    is_readiness = isinstance(exc, TransientBrokerReadinessError) or isinstance(
                        getattr(exc, "__cause__", None), TransientBrokerReadinessError
                    )
                    last_outcome = SessionOutcome(
                        "session_error"
                        if isinstance(exc, OSError)
                        else (
                            "broker_readiness_retryable"
                            if is_readiness
                            else "broker_timeout_retryable"
                        ),
                        False,
                        False,
                        0,
                        type(exc).__name__,
                    )

                if attempt < self._retry_limit and not self._wait_before_retry(
                    cancellation
                ):
                    return self._record(SessionOutcome("cancelled", False, False, 0))

            if last_error is not None:
                raise ContinuousSupervisorError(
                    "session failed after bounded retries"
                ) from last_error
            if last_outcome is None:
                raise ContinuousSupervisorError("session produced no outcome")
            return self._record(
                SessionOutcome(
                    "rpc_retry_exhausted",
                    False,
                    False,
                    last_outcome.attempts,
                    last_outcome.error_type,
                )
            )
        finally:
            self._cycle_lock.release()

    def run_continuously(
        self, cancellation: threading.Event | None = None
    ) -> SessionOutcome:
        if cancellation is not None and type(cancellation) is not threading.Event:
            raise TypeError("cancellation must be a threading.Event")
        if not self._continuous_lock.acquire(blocking=False):
            raise ContinuousSupervisorError("continuous mining is already running")
        try:
            while True:
                if self._is_cancelled(cancellation):
                    return SessionOutcome("cancelled", False, False, 0)
                outcome = self.run_cycle(cancellation)
                if outcome.outcome == "cancelled":
                    return outcome
                if outcome.outcome not in _CONTINUE_OUTCOMES:
                    return outcome
        finally:
            self._continuous_lock.release()

    def _run_with_cancellation(
        self,
        run: Callable[[threading.Event], object],
        cancellation: threading.Event | None,
    ) -> object:
        session_cancellation = threading.Event()
        monitor_done = threading.Event()

        def monitor() -> None:
            while not monitor_done.wait(0.05):
                if self._is_cancelled(cancellation):
                    session_cancellation.set()
                    return

        if self._is_cancelled(cancellation):
            session_cancellation.set()
        monitor_thread = threading.Thread(
            target=monitor,
            name="vaqyron-supervisor-cancellation",
            daemon=True,
        )
        monitor_thread.start()
        try:
            return run(session_cancellation)
        finally:
            monitor_done.set()
            monitor_thread.join()

    def _wait_before_retry(self, cancellation: threading.Event | None) -> bool:
        deadline = time.monotonic() + self._retry_delay_seconds
        while not self._is_cancelled(cancellation):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return True
            if self._stop.wait(min(remaining, 0.05)):
                return False
        return False

    def _is_cancelled(self, cancellation: threading.Event | None) -> bool:
        return self._stop.is_set() or (
            cancellation is not None and cancellation.is_set()
        )

    @staticmethod
    def _normalize_result(session: object, result: object) -> SessionOutcome:
        outcome = getattr(result, "value", result)
        if not isinstance(outcome, str) or not outcome or len(outcome) > 64:
            raise ContinuousSupervisorError("session returned an invalid outcome")
        attempts = getattr(result, "attempts", getattr(session, "attempts_used", 0))
        if type(attempts) is not int or attempts < 0:
            raise ContinuousSupervisorError("session returned invalid progress")
        accepted = outcome in {
            "completed",
            "confirmed",
            "submitted_unconfirmed",
        }
        confirmed = outcome == "confirmed"
        return SessionOutcome(outcome, accepted, confirmed, attempts)

    def _record(self, outcome: SessionOutcome) -> SessionOutcome:
        self.history.append(outcome)
        return outcome
