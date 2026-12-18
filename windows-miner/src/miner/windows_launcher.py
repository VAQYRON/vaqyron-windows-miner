"""Foreground-only command interface for the Windows VAQYRON TESTNET Miner."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from enum import Enum
import json
import math
import queue
from pathlib import PureWindowsPath
import re
import sys
import threading
import time
from typing import Callable, Protocol, TextIO

from miner.foundation import CHAIN_TYPE
from miner.mining_controller import MiningCycleStatus, NativeRpcRetryPolicy
from miner.mining_event_log import (
    MiningEventLog,
    MiningEventLogError,
    default_event_log_path,
    read_event_history,
)
from miner.testnet_peer_policy import (
    ApprovedTestnetPeerConfig,
    LOCAL_TESTNET_NODE1_RPC_PORT,
    LocalTwoNodeTestnetPeerConfig,
)
from supervisor.continuous_supervisor import (
    ContinuousMiningSupervisor,
    MiningSessionAlreadyRunningError,
    ContinuousSupervisorError,
    WindowsMiningSessionLease,
)


class LauncherConfigurationError(RuntimeError):
    """The protected TESTNET runtime is not configured for launch."""


class _LifecycleCleanupPendingError(LauncherConfigurationError):
    def __init__(self, message, retry_cleanup):
        super().__init__(message)
        self.retry_cleanup = retry_cleanup


class LauncherState(Enum):
    STARTING = "starting"
    RUNNING = "running"
    STOPPING = "stopping"
    STOPPED = "stopped"
    COMPLETED = "completed"
    FAILED = "failed"


_CLEAN_OUTCOMES = frozenset(
    {
        MiningCycleStatus.CONFIRMED,
        MiningCycleStatus.CANCELLED,
        MiningCycleStatus.BUDGET_EXHAUSTED,
        MiningCycleStatus.RANGE_EXHAUSTED,
    }
)


@dataclass(frozen=True)
class LauncherSnapshot:
    state: LauncherState
    attempts_used: int
    attempt_limit: int
    max_runtime_seconds: float
    outcome: str | None = None
    error_type: str | None = None
    hashes_per_second: float = 0.0
    connection_status: str = "unknown"
    worker_status: str = "unknown"
    log_error: str | None = None


class _RunnableSession(Protocol):
    attempts_used: int
    max_total_attempts: int
    max_runtime_seconds: float

    def run(self, cancellation: threading.Event) -> MiningCycleStatus: ...


@dataclass(frozen=True)
class WorkerImageIdentity:
    release_id: str
    path: str
    sha256: str
    size_bytes: int


@dataclass(frozen=True)
class WorkerReleaseApproval:
    approval_id: str
    image: WorkerImageIdentity


@dataclass(frozen=True)
class CoreRuntimeConfiguration:
    executable_path: str
    executable_sha256: str
    datadir: str
    owner_sid: str
    miner_reader_sid: str
    rpc_host: str
    rpc_port: int
    cookie_path: str
    cookie_owner_sid: str
    cookie_reader_sid: str
    wallet_name: str
    payout_address: str
    submission_profile: str
    approved_peers: ApprovedTestnetPeerConfig | LocalTwoNodeTestnetPeerConfig


@dataclass(frozen=True)
class SessionAuthorization:
    chain_type: str
    native_mining_enabled: bool
    block_submission_enabled: bool
    expires_at_unix: int
    max_total_attempts: int
    max_runtime_seconds: float


@dataclass(frozen=True)
class LauncherRuntimeConfiguration:
    chain_type: str
    core: CoreRuntimeConfiguration
    worker_image: WorkerImageIdentity
    authorization: SessionAuthorization


@dataclass(frozen=True)
class ManagedLifecycleDependencies:
    verify_installation_identity: Callable[[], bool]
    verify_c2_trust: Callable[[], bool]
    core: object
    core_start_permit: object
    wallet: object
    wallet_creation_authorization: object | None
    wallet_name: str
    payout_address: str
    verify_rpc_credentials: Callable[[], bool]
    verify_mining_prerequisites: Callable[[], bool]
    broker_client: object | None = None
    broker_host: object | None = None
    backend_status: object | None = None
    configure_verified_payout: Callable[[str], bool] | None = None
    host_launcher: object | None = None
    automatic_wallet_preparation: bool = False


_SID_RE = re.compile(r"^S-\d-\d+(?:-\d+)+$", re.IGNORECASE)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)
_RELEASE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_WALLET_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_DENIED_SIDS = frozenset({"S-1-5-18", "S-1-5-32-544"})
_LOCAL_RPC_HOST = "127.0.0.1"
_TESTNET_SUBMISSION_PROFILE = "testnet-submission"
_LOCAL_TWO_NODE_TESTNET_PROFILE = "local-two-node-testnet"


class _ForegroundRun:
    def __init__(
        self,
        session_factory: Callable[[], _RunnableSession],
        *,
        event_sink: Callable[[str, dict[str, object]], object] | None = None,
        asynchronous_startup: bool = False,
    ) -> None:
        self._session_factory = session_factory
        self._event_sink = event_sink
        self._asynchronous_startup = asynchronous_startup
        self._lock = threading.Lock()
        self._cancellation = threading.Event()
        self._state: LauncherState | None = None
        self._session: _RunnableSession | None = None
        self._thread: threading.Thread | None = None
        self._startup_complete = threading.Event()
        self._cleanup_retry = None
        self._outcome: str | None = None
        self._error_type: str | None = None
        self._log_error: str | None = None

    def start(self) -> None:
        with self._lock:
            if self._state is not None:
                raise RuntimeError("a foreground mining run can only be started once")
            self._state = LauncherState.STARTING

        if self._asynchronous_startup:
            thread = threading.Thread(
                target=self._prepare_and_run,
                name="vaqyron-testnet-miner",
                daemon=False,
            )
            with self._lock:
                self._thread = thread
            thread.start()
            return

        try:
            session = self._session_factory()
            self._validate_session(session)
        except Exception as exc:
            self._finish_failed(type(exc).__name__)
            self._emit(
                "error",
                {
                    "error_code": (
                        "authorization"
                        if isinstance(exc, LauncherConfigurationError)
                        else "session"
                    )
                },
            )
            raise

        thread = threading.Thread(
            target=self._run_session,
            args=(session,),
            name="vaqyron-testnet-miner",
            daemon=False,
        )
        try:
            with self._lock:
                self._session = session
                self._state = LauncherState.RUNNING
                self._thread = thread
            self._startup_complete.set()
            thread.start()
        except Exception as exc:
            self._finish_failed(type(exc).__name__)
            with self._lock:
                self._thread = None
            raise

    def _prepare_and_run(self) -> None:
        try:
            session = self._session_factory(self._cancellation)
            self._validate_session(session)
        except Exception as exc:
            cleanup_retry = getattr(exc, "retry_cleanup", None)
            if callable(cleanup_retry):
                with self._lock:
                    self._cleanup_retry = cleanup_retry
            if self._cancellation.is_set():
                with self._lock:
                    if callable(cleanup_retry):
                        self._state = LauncherState.FAILED
                        self._error_type = type(exc).__name__
                    else:
                        self._outcome = MiningCycleStatus.CANCELLED.value
                        self._state = LauncherState.STOPPED
                        self._error_type = None
                self._startup_complete.set()
                return
            self._finish_failed(type(exc).__name__)
            self._emit(
                "error",
                {
                    "error_code": (
                        "authorization"
                        if isinstance(exc, LauncherConfigurationError)
                        else "session"
                    )
                },
            )
            return

        with self._lock:
            self._session = session
            if self._cancellation.is_set():
                self._state = LauncherState.STOPPING
            else:
                self._state = LauncherState.RUNNING
        self._startup_complete.set()
        self._run_session(session)

    def stop(self) -> LauncherSnapshot:
        with self._lock:
            if self._state in (LauncherState.STARTING, LauncherState.RUNNING):
                self._state = LauncherState.STOPPING
                self._cancellation.set()
                session = None
            else:
                session = self._session
        cleanup = getattr(session, "cleanup", None)
        if not callable(cleanup):
            cleanup = self._cleanup_retry
        if callable(cleanup):
            cleanup()
            with self._lock:
                if self._cleanup_retry is cleanup:
                    self._cleanup_retry = None
                if self._cancellation.is_set() and self._state is LauncherState.FAILED:
                    self._state = LauncherState.STOPPED
                    self._outcome = MiningCycleStatus.CANCELLED.value
                    self._error_type = None
        return self.snapshot()

    def wait(self) -> LauncherSnapshot:
        with self._lock:
            thread = self._thread
        if thread is not None:
            thread.join()
        return self.snapshot()

    def wait_until_running(self, cancellation=None) -> LauncherSnapshot:
        while not self._startup_complete.wait(0.05):
            if cancellation is not None and cancellation.is_set():
                self.stop()
        return self.snapshot()

    def snapshot(self) -> LauncherSnapshot:
        with self._lock:
            state = self._state or LauncherState.STOPPED
            session = self._session
            outcome = self._outcome
            error_type = self._error_type
            log_error = self._log_error
        if session is None:
            attempts_used = 0
            attempt_limit = 0
            max_runtime_seconds = 0.0
        else:
            attempts_used = session.attempts_used
            attempt_limit = session.max_total_attempts
            max_runtime_seconds = session.max_runtime_seconds
            if (
                type(attempts_used) is not int
                or type(attempt_limit) is not int
                or not 0 <= attempts_used <= attempt_limit
                or type(max_runtime_seconds) not in (int, float)
                or not math.isfinite(float(max_runtime_seconds))
                or not 0 < max_runtime_seconds <= 60
            ):
                raise RuntimeError("mining session reported invalid bounded progress")
        hashes_per_second = (
            0.0 if session is None else getattr(session, "hashes_per_second", 0.0)
        )
        connection_status = (
            "unknown" if session is None else getattr(session, "connection_status", "unknown")
        )
        worker_status = (
            "unknown" if session is None else getattr(session, "worker_status", "unknown")
        )
        session_log_error = (
            None if session is None else getattr(session, "log_error", None)
        )
        if log_error is None and isinstance(session_log_error, str):
            log_error = session_log_error
        if (
            type(hashes_per_second) not in (int, float)
            or not math.isfinite(float(hashes_per_second))
            or hashes_per_second < 0
            or connection_status not in ("unknown", "not_started", "connected", "disconnected")
            or not isinstance(worker_status, str)
            or (log_error is not None and log_error != "MiningEventLogError")
        ):
            raise RuntimeError("mining session reported invalid operational status")
        return LauncherSnapshot(
            state=state,
            attempts_used=attempts_used,
            attempt_limit=attempt_limit,
            max_runtime_seconds=max_runtime_seconds,
            outcome=outcome,
            error_type=error_type,
            hashes_per_second=float(hashes_per_second),
            connection_status=connection_status,
            worker_status=worker_status,
            log_error=log_error,
        )

    def _run_session(self, session: _RunnableSession) -> None:
        try:
            outcome = session.run(self._cancellation)
            if type(outcome) is not MiningCycleStatus:
                raise TypeError("mining session returned an invalid status")
        except Exception as exc:
            self._finish_failed(type(exc).__name__)
            self._emit("error", {"error_code": "session"})
            self._emit_session_stop(session, "error")
            return

        with self._lock:
            self._outcome = outcome.value
            if outcome not in _CLEAN_OUTCOMES:
                self._state = LauncherState.FAILED
            elif outcome is MiningCycleStatus.CANCELLED:
                self._state = LauncherState.STOPPED
            else:
                self._state = LauncherState.COMPLETED
        self._emit_session_stop(session, outcome.value)

    def _emit(self, event_type: str, fields: dict[str, object]) -> None:
        if self._event_sink is None:
            return
        try:
            written = self._event_sink(event_type, fields)
        except (OSError, ValueError):
            written = False
        if written is False:
            with self._lock:
                self._log_error = "MiningEventLogError"

    def _emit_session_stop(self, session: _RunnableSession, outcome: str) -> None:
        attempts_used = getattr(session, "attempts_used", 0)
        if type(attempts_used) is not int:
            attempts_used = 0
        self._emit(
            "session_stop",
            {
                "outcome": outcome,
                "attempts_used": min(max(attempts_used, 0), 65_536),
            },
        )

    def _finish_failed(self, error_type: str) -> None:
        with self._lock:
            self._error_type = error_type
            self._state = LauncherState.FAILED
        self._startup_complete.set()

    @staticmethod
    def _validate_session(session: _RunnableSession) -> None:
        if not callable(getattr(session, "run", None)):
            raise TypeError("configured session cannot be run")
        attempts_used = getattr(session, "attempts_used", None)
        attempt_limit = getattr(session, "max_total_attempts", None)
        max_runtime_seconds = getattr(session, "max_runtime_seconds", None)
        if (
            type(attempts_used) is not int
            or type(attempt_limit) is not int
            or not 1 <= attempt_limit <= 65_536
            or not 0 <= attempts_used <= attempt_limit
            or type(max_runtime_seconds) not in (int, float)
            or not math.isfinite(float(max_runtime_seconds))
            or not 0 < max_runtime_seconds <= 60
        ):
            raise TypeError("configured session budget is not bounded")


class _ContinuousMiningSession:
    def __init__(
        self,
        session_factory: Callable[[], _RunnableSession],
        *,
        max_attempts: int,
        max_runtime_seconds: float,
        retry_limit: int,
        retry_delay_seconds: float,
    ) -> None:
        self._session_factory = session_factory
        self._max_attempts = max_attempts
        self._max_runtime_seconds = float(max_runtime_seconds)
        self._retry_limit = retry_limit
        self._retry_delay_seconds = float(retry_delay_seconds)
        self._current_session: _RunnableSession | None = None
        self._supervisor: ContinuousMiningSupervisor | None = None

    @property
    def attempts_used(self) -> int:
        session = self._current_session
        return 0 if session is None else session.attempts_used

    @property
    def max_total_attempts(self) -> int:
        return self._max_attempts

    @property
    def max_runtime_seconds(self) -> float:
        return self._max_runtime_seconds

    @property
    def hashes_per_second(self) -> float:
        return 0.0 if self._current_session is None else getattr(
            self._current_session, "hashes_per_second", 0.0
        )

    @property
    def connection_status(self) -> str:
        return "unknown" if self._current_session is None else getattr(
            self._current_session, "connection_status", "unknown"
        )

    @property
    def worker_status(self) -> str:
        return "unknown" if self._current_session is None else getattr(
            self._current_session, "worker_status", "unknown"
        )

    @property
    def log_error(self) -> str | None:
        return None if self._current_session is None else getattr(
            self._current_session, "log_error", None
        )

    def _create_session(self) -> _RunnableSession:
        session = self._session_factory()
        _ForegroundRun._validate_session(session)
        self._current_session = session
        return session

    def run(self, cancellation: threading.Event) -> MiningCycleStatus:
        self._supervisor = ContinuousMiningSupervisor(
            self._create_session,
            continuous_mining=True,
            max_attempts=self._max_attempts,
            max_runtime_seconds=self._max_runtime_seconds,
            retry_limit=self._retry_limit,
            retry_delay_seconds=self._retry_delay_seconds,
        )
        outcome = self._supervisor.run_continuously(cancellation)
        try:
            return MiningCycleStatus(outcome.outcome)
        except ValueError:
            return MiningCycleStatus.RPC_FAILED


def _continuous_session_factory(
    session_factory: Callable[[], _RunnableSession],
    *,
    max_attempts: int,
    max_runtime_seconds: float,
    retry_policy: NativeRpcRetryPolicy,
) -> Callable[[], _RunnableSession]:
    if type(retry_policy) is not NativeRpcRetryPolicy:
        raise TypeError("continuous mining requires an explicit retry policy")

    def create() -> _RunnableSession:
        return _ContinuousMiningSession(
            session_factory,
            max_attempts=max_attempts,
            max_runtime_seconds=max_runtime_seconds,
            retry_limit=retry_policy.max_retries,
            retry_delay_seconds=retry_policy.initial_delay_seconds,
        )

    return create


class ManagedLifecycleCleanup:
    def __init__(self, dependencies):
        self._dependencies = dependencies
        self._core_owned = False
        self._broker_owned = False
        self._session_managed = callable(
            getattr(dependencies.core, "release_session", None)
        )
        self._cleaned = False
        self._owned_pid = None
        self._owned_creation_time = None
        self._cleanup_pending = False
        self._cleanup_lock = threading.Lock()
        self._host_launcher_attempted = False

    def mark_core_owned(self, pid: int, creation_time: int) -> None:
        if (
            type(pid) is not int
            or pid <= 0
            or type(creation_time) is not int
            or creation_time <= 0
        ):
            raise LauncherConfigurationError(
                "trusted Core start identity is invalid"
            )
        self._core_owned = True
        self._owned_pid = pid
        self._owned_creation_time = creation_time

    def mark_broker_owned(self) -> None:
        self._broker_owned = True

    def mark_host_launcher_attempted(self) -> None:
        self._host_launcher_attempted = True

    def cleanup(self) -> None:
        with self._cleanup_lock:
            self._cleanup_locked()

    def _cleanup_locked(self) -> None:
        from core.core_lifecycle_contract import (
            CoreLifecycleAction,
            CoreOperationPermit,
            CoreProcessState,
        )
        if self._cleaned and not self._cleanup_pending:
            return
        self._cleaned = True
        self._cleanup_pending = False
        errors = []

        if self._session_managed:
            try:
                if self._dependencies.core.release_session() is not True:
                    errors.append("session release remains incomplete")
                    self._cleanup_pending = True
                else:
                    self._session_managed = False
            except Exception as exc:
                errors.append(f"session release failed: {exc}")
                self._cleanup_pending = True
        elif self._core_owned:
            try:
                current = self._dependencies.core.status()
                if (
                    current.process_running is False
                    and current.process_state is CoreProcessState.ABSENT
                ):
                    self._core_owned = False
                    self._owned_pid = None
                    self._owned_creation_time = None
                    current = None
                elif (
                    type(current.pid) is not int
                    or current.pid != self._owned_pid
                    or type(current.creation_time) is not int
                    or current.creation_time != self._owned_creation_time
                ):
                    errors.append(
                        "owned Core identity changed; foreign process was not stopped"
                    )
                    self._cleanup_pending = True
                    current = None
            except Exception as exc:
                errors.append(
                    f"owned Core identity could not be reverified: {exc}"
                )
                self._cleanup_pending = True
                current = None
            stopper = getattr(self._dependencies.core, "stop", None)
            if current is not None and not callable(stopper):
                errors.append("owned Core shutdown method is unavailable")
                self._cleanup_pending = True
            elif callable(stopper) and current is not None:
                try:
                    permit = CoreOperationPermit(
                        CoreLifecycleAction.STOP,
                        self._dependencies.core_start_permit.installation_id,
                        "managed-cleanup",
                    )
                    stopped = stopper(
                        permit
                    )
                    if (
                        getattr(stopped, "process_running", True)
                        or getattr(stopped, "process_state", None)
                        is not CoreProcessState.ABSENT
                    ):
                        errors.append("owned Core shutdown was not confirmed")
                        self._cleanup_pending = True
                    else:
                        self._core_owned = False
                        self._owned_pid = None
                        self._owned_creation_time = None
                except Exception as exc:
                    errors.append(f"owned Core shutdown failed: {exc}")

        if self._host_launcher_attempted and not errors:
            host_launcher = getattr(
                self._dependencies,
                "host_launcher",
                None,
            )
            stopper = getattr(host_launcher, "stop", None)
            if not callable(stopper):
                errors.append("CoreOwner host shutdown method is unavailable")
                self._cleanup_pending = True
            else:
                try:
                    if stopper() is not True:
                        errors.append(
                            "CoreOwner host termination was not confirmed"
                        )
                        self._cleanup_pending = True
                except Exception as exc:
                    errors.append(f"CoreOwner host cleanup failed: {exc}")
                    self._cleanup_pending = True

        if self._broker_owned and not errors:
            host = getattr(self._dependencies, "broker_host", None)
            stopper = getattr(host, "stop_server", None)
            if not callable(stopper):
                errors.append("broker host shutdown method is unavailable")
                self._cleanup_pending = True
            else:
                try:
                    if stopper() is not True:
                        errors.append("broker host cleanup was not confirmed")
                        self._cleanup_pending = True
                except Exception as exc:
                    errors.append(f"broker host cleanup failed: {exc}")
                    self._cleanup_pending = True

        if errors:
            self._cleaned = False
            self._cleanup_pending = True
            raise LauncherConfigurationError(
                "Managed lifecycle cleanup incomplete: " + "; ".join(errors)
            )
        self._cleaned = True
        self._broker_owned = False


def _lifecycle_gated_session_factory(
    session_factory: Callable[[], _RunnableSession],
    dependencies: ManagedLifecycleDependencies,
    *,
    cancellation=None,
    synchronization_policy=None,
) -> Callable[[], _RunnableSession]:
    from core.core_lifecycle_contract import CoreStatus
    from wallet.wallet_contract import WalletBackupResult, WalletReadyResult

    if (
        not callable(session_factory)
        or type(dependencies) is not ManagedLifecycleDependencies
        or not callable(dependencies.verify_installation_identity)
        or not callable(dependencies.verify_c2_trust)
        or not callable(getattr(dependencies.core, "start", None))
        or not callable(getattr(dependencies.wallet, "ensure_wallet", None))
        or not callable(dependencies.verify_rpc_credentials)
        or not callable(dependencies.verify_mining_prerequisites)
        or (
            dependencies.host_launcher is not None
            and (
                not callable(getattr(dependencies.host_launcher, "start", None))
                or not callable(getattr(dependencies.host_launcher, "stop", None))
            )
        )
    ):
        raise LauncherConfigurationError(
            "managed Core and wallet lifecycle dependencies are incomplete"
        )

    def create(startup_cancellation=None) -> _RunnableSession:
        active_cancellation = (
            startup_cancellation
            if startup_cancellation is not None
            else cancellation
        )
        cleanup = ManagedLifecycleCleanup(dependencies)
        try:
            return create_with_cleanup(cleanup, active_cancellation)
        except Exception as exc:
            try:
                cleanup.cleanup()
            except Exception as cleanup_exc:
                raise _LifecycleCleanupPendingError(
                    "lifecycle startup failed and cleanup failed: "
                    f"{cleanup_exc}",
                    cleanup.cleanup,
                ) from exc
            raise

    def create_with_cleanup(
        cleanup: ManagedLifecycleCleanup,
        active_cancellation,
    ) -> _RunnableSession:
        host = getattr(dependencies, "broker_host", None)
        if getattr(host, "server_running", False):
            cleanup.mark_broker_owned()
        if active_cancellation is not None:
            if not hasattr(active_cancellation, "is_set"):
                raise LauncherConfigurationError(
                    "lifecycle cancellation boundary is invalid"
                )
            if active_cancellation.is_set():
                raise LauncherConfigurationError(
                    "lifecycle startup cancelled"
                )
        if dependencies.verify_installation_identity() is not True:
            raise LauncherConfigurationError(
                "installation identity verification failed"
            )
        if dependencies.verify_c2_trust() is not True:
            raise LauncherConfigurationError(
                "C2 signed Core identity is missing or invalid"
            )
        host_launcher = dependencies.host_launcher
        if host_launcher is not None:
            cleanup.mark_host_launcher_attempted()
            if host_launcher.start(
                cancellation=active_cancellation,
            ) is not True:
                raise LauncherConfigurationError(
                    "CoreOwner host startup was cancelled or not confirmed"
                )
        wallet_starter = getattr(
            dependencies.core, "start_for_wallet", None
        )
        staged_start = callable(wallet_starter)

        if staged_start:
            process_observer = None
            if not cleanup._session_managed:
                def process_observer(status, started):
                    if started is True:
                        cleanup.mark_core_owned(
                            status.pid,
                            status.creation_time,
                        )
            core_status = wallet_starter(
                dependencies.core_start_permit,
                cancellation=active_cancellation,
                policy=synchronization_policy,
                process_observer=process_observer,
            )
        else:
            core_status = dependencies.core.start(
                dependencies.core_start_permit
            )

        if (
            type(core_status) is not CoreStatus
            or not core_status.ready_for_wallet
            or (not staged_start and not core_status.ready_for_mining)
        ):
            raise LauncherConfigurationError(
                "Core did not reach verified TESTNET mining readiness"
            )
        wallet = dependencies.wallet.ensure_wallet(
            dependencies.wallet_creation_authorization,
            cancellation=active_cancellation,
            policy=synchronization_policy,
        )
        if (
            type(wallet) is not WalletReadyResult
            or wallet.wallet_name != dependencies.wallet_name
            or not isinstance(wallet.payout_address, str)
            or not 1 <= len(wallet.payout_address) <= 128
            or not wallet.payout_address.isascii()
            or any(
                ord(character) < 33 or ord(character) > 126
                for character in wallet.payout_address
            )
            or (
                wallet.payout_address != dependencies.payout_address
                and not (
                    dependencies.automatic_wallet_preparation is True
                    and not dependencies.payout_address
                )
            )
            or wallet.payout_verified is not True
            or type(wallet.backup) is not WalletBackupResult
            or wallet.backup.verified is not True
            or not _is_local_absolute_windows_path(
                wallet.backup.destination
            )
            or not isinstance(wallet.backup.sha256, str)
            or _SHA256_RE.fullmatch(wallet.backup.sha256) is None
            or type(wallet.backup.size_bytes) is not int
            or wallet.backup.size_bytes <= 0
        ):
            raise LauncherConfigurationError(
                "TESTNET wallet, payout ownership, or backup verification failed"
            )
        if dependencies.configure_verified_payout is not None:
            if dependencies.configure_verified_payout(wallet.payout_address) is not True:
                raise LauncherConfigurationError(
                    "verified wallet payout propagation failed"
                )
        if staged_start:
            synchronizer = getattr(
                dependencies.core,
                "wait_until_synchronized",
                None,
            )
            if callable(synchronizer):
                mining_status = synchronizer(
                    dependencies.core_start_permit,
                    cancellation=active_cancellation,
                    policy=synchronization_policy,
                )
            else:
                mining_status = dependencies.core.start(
                    dependencies.core_start_permit
                )
            if (
                type(mining_status) is not CoreStatus
                or not mining_status.ready_for_mining
                or mining_status.pid != core_status.pid
                or mining_status.creation_time != core_status.creation_time
            ):
                raise LauncherConfigurationError(
                    "Core mining readiness or process continuity verification failed"
                )

        if dependencies.verify_rpc_credentials() is not True:
            raise LauncherConfigurationError(
                "TESTNET RPC credential verification failed"
            )
        if dependencies.verify_mining_prerequisites() is not True:
            raise LauncherConfigurationError(
                "TESTNET mining prerequisite verification failed"
            )
        if (
            active_cancellation is not None
            and active_cancellation.is_set()
        ):
            raise LauncherConfigurationError(
                "lifecycle startup cancelled before session construction"
            )
        try:
            session = session_factory()
        except Exception as exc:
            try:
                cleanup.cleanup()
            except LauncherConfigurationError as cleanup_exc:
                raise _LifecycleCleanupPendingError(
                    "session construction failed and lifecycle cleanup failed: "
                    f"{cleanup_exc}",
                    cleanup.cleanup,
                ) from exc
            raise
        try:
            _ForegroundRun._validate_session(session)
        except Exception as exc:
            try:
                cleanup.cleanup()
            except LauncherConfigurationError as cleanup_exc:
                raise _LifecycleCleanupPendingError(
                    "session validation failed and lifecycle cleanup failed: "
                    f"{cleanup_exc}",
                    cleanup.cleanup,
                ) from exc
            raise
        if (
            not getattr(host, "server_running", False)
            and not cleanup._core_owned
            and not cleanup._session_managed
        ):
            return session

        class LifecycleBoundSession:
            def __getattr__(self, name):
                return getattr(session, name)

            def cleanup(self):
                cleanup.cleanup()

            def run(self, cancellation):
                try:
                    return session.run(cancellation)
                finally:
                    try:
                        cleanup.cleanup()
                    except LauncherConfigurationError as exc:
                        raise LauncherConfigurationError(
                            str(exc)
                        ) from exc

        return LifecycleBoundSession()

    return create


def _is_local_absolute_windows_path(value: object) -> bool:
    if not isinstance(value, str) or not value or value != value.strip():
        return False
    if value.startswith(("\\\\", "\\\\?\\", "\\\\.\\", "\\??\\")):
        return False
    path = PureWindowsPath(value)
    return (
        path.is_absolute()
        and ".." not in path.parts
        and all(ord(character) >= 32 for character in value)
    )


def _is_beneath_windows_path(child: str, parent: str) -> bool:
    child_parts = tuple(part.casefold() for part in PureWindowsPath(child).parts)
    parent_parts = tuple(part.casefold() for part in PureWindowsPath(parent).parts)
    return (
        len(child_parts) > len(parent_parts)
        and child_parts[: len(parent_parts)] == parent_parts
    )


def _validate_worker_image(image: object) -> None:
    if (
        type(image) is not WorkerImageIdentity
        or not isinstance(image.release_id, str)
        or _RELEASE_ID_RE.fullmatch(image.release_id) is None
        or not _is_local_absolute_windows_path(image.path)
        or not isinstance(image.sha256, str)
        or _SHA256_RE.fullmatch(image.sha256) is None
        or type(image.size_bytes) is not int
        or image.size_bytes <= 0
    ):
        raise LauncherConfigurationError("worker image identity is invalid")


def _same_worker_image(
    left: WorkerImageIdentity, right: WorkerImageIdentity
) -> bool:
    return (
        left.release_id.casefold() == right.release_id.casefold()
        and left.path.casefold() == right.path.casefold()
        and left.sha256.casefold() == right.sha256.casefold()
        and left.size_bytes == right.size_bytes
    )


def _validate_runtime_configuration(
    configuration: object,
    approval: object,
    approval_verifier: Callable[[WorkerReleaseApproval], bool] | None,
    authorization_verifier: Callable[[LauncherRuntimeConfiguration], bool] | None,
) -> LauncherRuntimeConfiguration:
    if type(configuration) is not LauncherRuntimeConfiguration:
        raise LauncherConfigurationError("TESTNET runtime configuration is missing")
    if configuration.chain_type != CHAIN_TYPE:
        raise LauncherConfigurationError("only VAQYRON TESTNET is permitted")
    if type(configuration.core) is not CoreRuntimeConfiguration:
        raise LauncherConfigurationError("Core identity configuration is invalid")
    if type(configuration.authorization) is not SessionAuthorization:
        raise LauncherConfigurationError(
            "explicit bounded TESTNET authorization is required"
        )

    core = configuration.core
    if (
        not _is_local_absolute_windows_path(core.executable_path)
        or not isinstance(core.executable_sha256, str)
        or _SHA256_RE.fullmatch(core.executable_sha256) is None
        or not _is_local_absolute_windows_path(core.datadir)
        or not _is_local_absolute_windows_path(core.cookie_path)
        or not _is_beneath_windows_path(core.cookie_path, core.datadir)
    ):
        raise LauncherConfigurationError(
            "Core executable or datadir identity is invalid"
        )
    for sid in (
        core.owner_sid,
        core.miner_reader_sid,
        core.cookie_owner_sid,
        core.cookie_reader_sid,
    ):
        if not isinstance(sid, str) or _SID_RE.fullmatch(sid) is None:
            raise LauncherConfigurationError("Core or MinerReader SID is invalid")
        if sid.casefold() in _DENIED_SIDS:
            raise LauncherConfigurationError(
                "Core and MinerReader require dedicated SIDs"
            )
    if core.owner_sid.casefold() == core.miner_reader_sid.casefold():
        raise LauncherConfigurationError("Core and MinerReader identities must differ")
    if (
        core.cookie_owner_sid.casefold() != core.owner_sid.casefold()
        or core.cookie_reader_sid.casefold() != core.miner_reader_sid.casefold()
    ):
        raise LauncherConfigurationError(
            "cookie owner and reader identities do not match"
        )
    if (
        core.rpc_host != _LOCAL_RPC_HOST
        or type(core.rpc_port) is not int
        or not 1 <= core.rpc_port <= 65535
    ):
        raise LauncherConfigurationError(
            "RPC must use the exact IPv4 loopback endpoint"
        )
    if (
        not isinstance(core.wallet_name, str)
        or _WALLET_NAME_RE.fullmatch(core.wallet_name) is None
        or core.wallet_name in (".", "..")
        or not isinstance(core.payout_address, str)
        or not 1 <= len(core.payout_address) <= 128
        or not core.payout_address.isascii()
        or any(
            ord(character) < 33 or ord(character) > 126
            for character in core.payout_address
        )
    ):
        raise LauncherConfigurationError("TESTNET wallet payout identity is invalid")
    if core.submission_profile == _TESTNET_SUBMISSION_PROFILE:
        if (
            type(core.approved_peers) is not ApprovedTestnetPeerConfig
            or core.approved_peers.network != CHAIN_TYPE
            or not core.approved_peers.endpoints
        ):
            raise LauncherConfigurationError("approved TESTNET peers are required")
        try:
            ApprovedTestnetPeerConfig(
                core.approved_peers.network,
                core.approved_peers.endpoints,
            )
        except ValueError as exc:
            raise LauncherConfigurationError("approved TESTNET peers are invalid") from exc
    elif core.submission_profile == _LOCAL_TWO_NODE_TESTNET_PROFILE:
        if (
            core.rpc_port != LOCAL_TESTNET_NODE1_RPC_PORT
            or type(core.approved_peers) is not LocalTwoNodeTestnetPeerConfig
        ):
            raise LauncherConfigurationError(
                "the local TESTNET profile requires its fixed RPC endpoint and Node 2 peer"
            )
        try:
            LocalTwoNodeTestnetPeerConfig(
                core.approved_peers.network,
                core.approved_peers.endpoints,
            )
        except ValueError as exc:
            raise LauncherConfigurationError(
                "the local TESTNET peer is invalid"
            ) from exc
    else:
        raise LauncherConfigurationError("TESTNET submission profile is required")

    _validate_worker_image(configuration.worker_image)
    if type(approval) is not WorkerReleaseApproval:
        raise LauncherConfigurationError("approved worker release is required")
    _validate_worker_image(approval.image)
    if (
        not isinstance(approval.approval_id, str)
        or not _RELEASE_ID_RE.fullmatch(approval.approval_id)
        or not _same_worker_image(configuration.worker_image, approval.image)
    ):
        raise LauncherConfigurationError(
            "worker approval does not match the expected image"
        )

    authorization = configuration.authorization
    if (
        authorization.chain_type != CHAIN_TYPE
        or type(authorization.native_mining_enabled) is not bool
        or authorization.native_mining_enabled is not True
        or type(authorization.block_submission_enabled) is not bool
        or authorization.block_submission_enabled is not True
        or type(authorization.expires_at_unix) is not int
        or authorization.expires_at_unix <= int(time.time())
        or type(authorization.max_total_attempts) is not int
        or not 1 <= authorization.max_total_attempts <= 65_536
        or type(authorization.max_runtime_seconds) not in (int, float)
        or not math.isfinite(float(authorization.max_runtime_seconds))
        or not 0 < authorization.max_runtime_seconds <= 60
    ):
        raise LauncherConfigurationError(
            "TESTNET authorization is expired or unbounded"
        )
    if authorization.expires_at_unix - time.time() < authorization.max_runtime_seconds:
        raise LauncherConfigurationError(
            "TESTNET authorization expires before its runtime budget"
        )
    if approval_verifier is None or not callable(approval_verifier):
        raise LauncherConfigurationError(
            "trusted worker release approval is unavailable"
        )
    if approval_verifier(approval) is not True:
        raise LauncherConfigurationError("worker release approval was not verified")
    if authorization_verifier is None or not callable(authorization_verifier):
        raise LauncherConfigurationError("trusted session authorization is unavailable")
    if authorization_verifier(configuration) is not True:
        raise LauncherConfigurationError(
            "TESTNET session authorization was not verified"
        )
    return configuration


def compose_independent_windows_testnet_session(
    configuration,
    core_identity,
    activation,
    *,
    c2_lifecycle_verifier=None,
    retry_policy: NativeRpcRetryPolicy | None = None,
    event_sink: Callable[[str, dict[str, object]], object] | None = None,
):
    """Create an operator-local independent TESTNET session; it does not start RPC or mining."""
    from pathlib import Path

    from miner.independent_runtime import (
        C2_NODE1_RUNTIME_PROFILE,
        IndependentActivation,
        IndependentCoreIdentity,
        IndependentRuntimeConfig,
    )
    from miner.live_testnet_rpc import LiveRpcDisabledError, LiveTestnetRpcClient
    from miner.native_worker_bridge import prepare_native_job
    from miner.windows_miner import compose_independent_windows_testnet_miner
    from miner.windows_rpc_identity import (
        CoreIdentityExpectation,
        CoreRpcProfile,
        CoreShutdownIdentityVerifier,
        WindowsIdentityError,
        WindowsRpcIdentityVerifier,
    )
    from miner.yespower_bridge import NativeYespowerVerifier
    from miner.windows_native_image import NativeImageSecurityError

    if (
        type(configuration) is not IndependentRuntimeConfig
        or type(core_identity) is not IndependentCoreIdentity
        or type(activation) is not IndependentActivation
    ):
        raise LauncherConfigurationError("independent launcher configuration is incomplete")
    if core_identity.runtime is not configuration or activation.runtime is not configuration:
        raise LauncherConfigurationError("independent launcher configuration identities differ")
    if configuration.runtime_profile == C2_NODE1_RUNTIME_PROFILE:
        if type(c2_lifecycle_verifier) is not CoreShutdownIdentityVerifier:
            raise LauncherConfigurationError(
                "C2 signed Core lifecycle verification is required"
            )
    elif c2_lifecycle_verifier is not None:
        raise LauncherConfigurationError(
            "C2 lifecycle verification cannot be used by another profile"
        )

    try:
        identity_expectation = CoreIdentityExpectation(
            executable=Path(str(configuration.core_executable)),
            executable_sha256=core_identity.executable_sha256,
            datadir=Path(str(configuration.datadir)),
            core_owner_sid=configuration.core_owner_sid,
            miner_cookie_reader_sid=configuration.miner_reader_sid,
            rpc_port=configuration.rpc_port,
            executable_size=core_identity.executable_size,
            profile=CoreRpcProfile.TESTNET_SUBMISSION,
            wallet_name=configuration.wallet_name,
            peer_config=core_identity.peer_config,
            independent_route=True,
            rpc_credential_path=Path(str(configuration.rpc_credential_path)),
            runtime_profile=configuration.runtime_profile,
        )
    except (TypeError, ValueError) as exc:
        raise LauncherConfigurationError(
            "INDEPENDENT_IDENTITY_STAGE=REJECTED"
        ) from exc
    try:
        identity_arguments = {}
        if c2_lifecycle_verifier is not None:
            identity_arguments["c2_lifecycle_verifier"] = c2_lifecycle_verifier
        identity = WindowsRpcIdentityVerifier(
            identity_expectation,
            Path(str(configuration.cookie_path)),
            **identity_arguments,
        )
    except (TypeError, ValueError, WindowsIdentityError) as exc:
        raise LauncherConfigurationError(
            "INDEPENDENT_RPC_IDENTITY_STAGE=REJECTED"
        ) from exc
    try:
        rpc = LiveTestnetRpcClient(
            host=configuration.rpc_host,
            port=configuration.rpc_port,
            wallet_name=configuration.wallet_name,
            identity=identity,
            enabled=True,
            rpc_credential_path=str(configuration.rpc_credential_path),
        )
    except (TypeError, ValueError, LiveRpcDisabledError) as exc:
        raise LauncherConfigurationError(
            "INDEPENDENT_RPC_CLIENT_STAGE=REJECTED"
        ) from exc
    try:
        digest_verifier = NativeYespowerVerifier(
            library_path=Path(str(configuration.yespower_dll)),
            expected_miner_sid=configuration.miner_reader_sid,
            independent_pins=__import__(
                "miner.independent_native_image", fromlist=["IndependentNativeImagePins"]
            ).IndependentNativeImagePins(configuration),
        )
    except (TypeError, ValueError, NativeImageSecurityError) as exc:
        raise LauncherConfigurationError(
            "INDEPENDENT_NATIVE_VERIFIER_STAGE=REJECTED"
        ) from exc
    try:
        return compose_independent_windows_testnet_miner(
            configuration=configuration,
            core_identity=core_identity,
            activation=activation,
            rpc=rpc,
            identity=identity,
            digest_verifier=digest_verifier,
            canonical_job_builder=prepare_native_job,
            offline_only=False,
            retry_policy=retry_policy,
            event_sink=event_sink,
        )
    except (TypeError, ValueError, OSError) as exc:
        raise LauncherConfigurationError(
            "INDEPENDENT_SESSION_COMPOSITION_STAGE=REJECTED"
        ) from exc


def _compose_authorized_windows_session(
    configuration: LauncherRuntimeConfiguration,
    *,
    retry_policy: NativeRpcRetryPolicy | None = None,
    event_sink: Callable[[str, dict[str, object]], object] | None = None,
) -> _RunnableSession:
    from pathlib import Path

    from miner.live_testnet_rpc import LiveTestnetRpcClient
    from miner.mining_controller import (
        NativeMiningBudget,
        NativeSubmissionAuthorization,
    )
    from miner.native_worker_bridge import (
        WORKER_DLL_SHA256,
        WORKER_DLL_SIZE,
    )
    from miner.windows_miner import compose_authorized_windows_testnet_miner
    from miner.windows_rpc_identity import (
        CoreIdentityExpectation,
        CoreRpcProfile,
        WindowsRpcIdentityVerifier,
        _NATIVE_RUNTIME_WORKER_IMAGE_FILE,
    )
    from miner.yespower_bridge import NativeYespowerVerifier

    core = configuration.core
    image = configuration.worker_image
    if (
        image.sha256.casefold() != WORKER_DLL_SHA256.casefold()
        or image.size_bytes != WORKER_DLL_SIZE
        or PureWindowsPath(image.path).as_posix().casefold()
        != PureWindowsPath(str(_NATIVE_RUNTIME_WORKER_IMAGE_FILE)).as_posix().casefold()
    ):
        raise LauncherConfigurationError(
            "worker image is not the currently approved protected-runtime pin"
        )

    identity_expectation = CoreIdentityExpectation(
        executable=Path(core.executable_path),
        executable_sha256=core.executable_sha256,
        datadir=Path(core.datadir),
        core_owner_sid=core.owner_sid,
        miner_cookie_reader_sid=core.miner_reader_sid,
        rpc_port=core.rpc_port,
        profile=(
            CoreRpcProfile.LOCAL_TWO_NODE_TESTNET
            if core.submission_profile == _LOCAL_TWO_NODE_TESTNET_PROFILE
            else CoreRpcProfile.TESTNET_SUBMISSION
        ),
        wallet_name=core.wallet_name,
        peer_config=(
            core.approved_peers
            if type(core.approved_peers) is ApprovedTestnetPeerConfig
            else None
        ),
        local_peer_config=(
            core.approved_peers
            if type(core.approved_peers) is LocalTwoNodeTestnetPeerConfig
            else None
        ),
    )
    identity = WindowsRpcIdentityVerifier(
        identity_expectation,
        core.cookie_path,
    )
    rpc = LiveTestnetRpcClient(
        host=core.rpc_host,
        port=core.rpc_port,
        wallet_name=core.wallet_name,
        identity=identity,
        enabled=True,
    )
    digest_verifier = NativeYespowerVerifier(
        expected_miner_sid=core.miner_reader_sid,
    )
    authorization = configuration.authorization
    from miner.native_worker_bridge import prepare_native_job

    return compose_authorized_windows_testnet_miner(
        chain_type=configuration.chain_type,
        authorization=NativeSubmissionAuthorization(
            chain_type=authorization.chain_type,
            native_mining_enabled=authorization.native_mining_enabled,
            block_submission_enabled=authorization.block_submission_enabled,
        ),
        budget=NativeMiningBudget(
            max_total_attempts=authorization.max_total_attempts,
            max_runtime_seconds=authorization.max_runtime_seconds,
        ),
        worker_dll_path=image.path,
        worker_dll_directory=str(PureWindowsPath(image.path).parent),
        expected_miner_sid=core.miner_reader_sid,
        activation_configuration=configuration,
        payout_address=core.payout_address,
        rpc=rpc,
        digest_verifier=digest_verifier,
        canonical_job_builder=prepare_native_job,
        retry_policy=retry_policy,
        event_sink=event_sink,
    )


def _build_independent_session(
    *,
    configuration,
    peer_endpoints,
    activation,
    c2_lifecycle_verifier=None,
    retry_policy: NativeRpcRetryPolicy | None = None,
    event_sink: Callable[[str, dict[str, object]], object] | None = None,
) -> _RunnableSession:
    from miner.independent_runtime import (
        IndependentActivation,
        IndependentCoreIdentity,
        IndependentRuntimeConfig,
    )
    from miner.testnet_peer_policy import ApprovedTestnetPeerConfig
    from miner.windows_launcher import compose_independent_windows_testnet_session

    if type(configuration) is not IndependentRuntimeConfig:
        raise LauncherConfigurationError("independent runtime configuration is invalid")
    if type(activation) is not IndependentActivation:
        raise LauncherConfigurationError("independent activation configuration is invalid")
    if (
        activation.runtime is not configuration
        or type(peer_endpoints) not in (tuple, list)
        or not peer_endpoints
    ):
        raise LauncherConfigurationError("independent peer configuration is incomplete")
    peers = ApprovedTestnetPeerConfig.from_strings(
        CHAIN_TYPE,
        tuple(peer_endpoints),
    )
    identity = IndependentCoreIdentity(configuration, peers)
    return compose_independent_windows_testnet_session(
        configuration,
        identity,
        activation,
        c2_lifecycle_verifier=c2_lifecycle_verifier,
        retry_policy=retry_policy,
        event_sink=event_sink,
    )


def _build_authorized_session(
    *,
    configuration_provider: Callable[
        [], LauncherRuntimeConfiguration | None
    ] | None = None,
    release_approval_provider: Callable[[], WorkerReleaseApproval | None] | None = None,
    release_approval_verifier: Callable[[WorkerReleaseApproval], bool] | None = None,
    authorization_verifier: Callable[
        [LauncherRuntimeConfiguration], bool
    ] | None = None,
    session_factory: Callable[
        [LauncherRuntimeConfiguration], _RunnableSession
    ] | None = None,
    retry_policy: NativeRpcRetryPolicy | None = None,
    event_sink: Callable[[str, dict[str, object]], object] | None = None,
) -> _RunnableSession:
    if (
        configuration_provider is None
        or release_approval_provider is None
        or release_approval_verifier is None
        or authorization_verifier is None
        or not callable(configuration_provider)
        or not callable(release_approval_provider)
        or not callable(release_approval_verifier)
        or not callable(authorization_verifier)
        or (
            session_factory is not None
            and not callable(session_factory)
        )
        or (retry_policy is not None and type(retry_policy) is not NativeRpcRetryPolicy)
        or (event_sink is not None and not callable(event_sink))
    ):
        raise LauncherConfigurationError(
            "Start is disabled: no corrected worker release is approved in the "
            "production "
            "pin, and no verified live TESTNET runtime configuration is installed."
        )
    configuration = configuration_provider()
    approval = release_approval_provider()
    validated = _validate_runtime_configuration(
        configuration,
        approval,
        release_approval_verifier,
        authorization_verifier,
    )
    if session_factory is None:
        session = _compose_authorized_windows_session(
            validated,
            retry_policy=retry_policy,
            event_sink=event_sink,
        )
    else:
        session = session_factory(validated)
    from miner.mining_controller import NativeMiningSession

    if session_factory is None and type(session) is not NativeMiningSession:
        raise LauncherConfigurationError(
            "production factory did not return an authorized native session"
        )
    if (
        session_factory is not None
        and getattr(session, "offline_only", False) is not True
    ):
        raise LauncherConfigurationError(
            "injected test sessions must be explicitly marked offline"
        )
    authorization = validated.authorization
    attempt_limit = getattr(session, "max_total_attempts", None)
    runtime_limit = getattr(session, "max_runtime_seconds", None)
    if (
        type(attempt_limit) is not int
        or not 1 <= attempt_limit <= authorization.max_total_attempts
        or type(runtime_limit) not in (int, float)
        or not math.isfinite(float(runtime_limit))
        or not 0 < runtime_limit <= authorization.max_runtime_seconds
        or authorization.expires_at_unix - time.time() < runtime_limit
    ):
        raise LauncherConfigurationError(
            "composed session exceeds its TESTNET authorization"
        )
    if event_sink is not None:
        written = event_sink(
            "session_start",
            {
                "profile": CHAIN_TYPE,
                "rpc_host": validated.core.rpc_host,
                "rpc_port": validated.core.rpc_port,
                "worker_release": validated.worker_image.release_id,
            },
        )
        if written is False:
            mark_logging_failure = getattr(session, "mark_logging_failure", None)
            if callable(mark_logging_failure):
                mark_logging_failure()
    return session


def _read_commands(
    input_stream: TextIO, commands: queue.Queue[str | None]
) -> None:
    while True:
        try:
            line = input_stream.readline()
        except (OSError, ValueError):
            commands.put("__input_error__")
            return
        if not line:
            commands.put(None)
            return
        command = line.strip()
        commands.put(command)
        if command.casefold() == "stop":
            return


def _next_command(commands: queue.Queue[str | None]) -> str | None:
    return commands.get(timeout=0.1)


def _print_snapshot(
    output_stream: TextIO, label: str, snapshot: LauncherSnapshot
) -> None:
    details = (
        f"STATUS={snapshot.state.value.upper()} "
        f"ATTEMPTS={snapshot.attempts_used}/{snapshot.attempt_limit} "
        f"MAX_RUNTIME_SECONDS={snapshot.max_runtime_seconds:g} "
        f"HASHRATE_HPS={snapshot.hashes_per_second:.2f} "
        f"CONNECTION={snapshot.connection_status.upper()} "
        f"WORKER={snapshot.worker_status.upper()}"
    )
    if snapshot.outcome is not None:
        details += f" OUTCOME={snapshot.outcome.upper()}"
    if snapshot.error_type is not None:
        details += f" ERROR_TYPE={snapshot.error_type}"
    if snapshot.log_error is not None:
        details += f" LOGGING=DEGRADED LOG_ERROR={snapshot.log_error}"
    print(f"{label} {details}", file=output_stream)


def _run_foreground(
    run: _ForegroundRun,
    *,
    input_stream: TextIO,
    output_stream: TextIO,
) -> int:
    commands: queue.Queue[str | None] = queue.Queue()
    reader = threading.Thread(
        target=_read_commands,
        args=(input_stream, commands),
        name="vaqyron-miner-console",
        daemon=True,
    )
    reader.start()
    print(
        "Enter 'status' for progress or 'stop' to cancel; Ctrl+C also stops.",
        file=output_stream,
    )
    last_progress_at = time.monotonic()
    try:
        while True:
            snapshot = run.snapshot()
            if snapshot.state in (
                LauncherState.STOPPED,
                LauncherState.COMPLETED,
                LauncherState.FAILED,
            ):
                break
            try:
                command = _next_command(commands)
            except queue.Empty:
                now = time.monotonic()
                if now - last_progress_at >= 2.0:
                    _print_snapshot(output_stream, "PROGRESS", run.snapshot())
                    last_progress_at = now
                continue
            except KeyboardInterrupt:
                print("STOP_REQUESTED=CTRL+C", file=output_stream)
                run.stop()
                break

            if command is None:
                print("STOP_REQUESTED=INPUT_CLOSED", file=output_stream)
                run.stop()
                break
            if command == "__input_error__":
                print("STOP_REQUESTED=INPUT_ERROR", file=output_stream)
                run.stop()
                break
            if command.casefold() == "status":
                _print_snapshot(output_stream, "CURRENT", run.snapshot())
                last_progress_at = time.monotonic()
            elif command.casefold() == "stop":
                print("STOP_REQUESTED=USER", file=output_stream)
                run.stop()
                break
            else:
                print("ERROR=COMMAND_MUST_BE_STATUS_OR_STOP", file=output_stream)
    finally:
        if run.snapshot().state in (
            LauncherState.STARTING,
            LauncherState.RUNNING,
            LauncherState.STOPPING,
        ):
            run.stop()
        final = run.wait()

    _print_snapshot(output_stream, "FINAL", final)
    return 1 if final.state is LauncherState.FAILED else 0


def _run_managed_foreground(
    run: _ForegroundRun,
    *,
    input_stream: TextIO,
    output_stream: TextIO,
) -> int:
    try:
        lease = WindowsMiningSessionLease.acquire()
    except MiningSessionAlreadyRunningError as exc:
        print(f"MINING_SESSION=REJECTED: {exc}", file=output_stream)
        return 2
    try:
        run.start()
        lease.start_stop_monitor(run.stop)
        return _run_foreground(
            run,
            input_stream=input_stream,
            output_stream=output_stream,
        )
    finally:
        lease.close()


def main(
    argv: list[str] | None = None,
    *,
    input_stream: TextIO | None = None,
    output_stream: TextIO | None = None,
) -> int:
    return _main_with_providers(
        argv,
        input_stream=input_stream,
        output_stream=output_stream,
    )


def _main_with_providers(
    argv: list[str] | None = None,
    *,
    input_stream: TextIO | None = None,
    output_stream: TextIO | None = None,
    configuration_provider: Callable[[], LauncherRuntimeConfiguration | None] | None = None,
    release_approval_provider: Callable[[], WorkerReleaseApproval | None] | None = None,
    release_approval_verifier: Callable[[WorkerReleaseApproval], bool] | None = None,
    authorization_verifier: Callable[[LauncherRuntimeConfiguration], bool] | None = None,
    session_factory: Callable[[LauncherRuntimeConfiguration], _RunnableSession] | None = None,
    managed_lifecycle_provider: Callable[
        [object, object], ManagedLifecycleDependencies
    ] | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        description="Foreground-only VAQYRON TESTNET Miner control."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    start_parser = commands.add_parser(
        "start", help="explicitly request a bounded TESTNET session"
    )
    start_parser.add_argument("--log-file", help="local JSONL event history path")
    start_parser.add_argument("--retry-limit", type=int, default=4)
    start_parser.add_argument("--retry-initial-delay", type=float, default=0.5)
    start_parser.add_argument("--retry-max-delay", type=float, default=5.0)
    start_parser.add_argument(
        "--continuous",
        action="store_true",
        help="continue with bounded sessions until stopped",
    )
    commands.add_parser("stop", help="request stop for the active TESTNET session")
    commands.add_parser("status", help="report whether a TESTNET session is active")
    commands.add_parser("config", help="show non-sensitive TESTNET configuration status")
    history_parser = commands.add_parser(
        "history", help="inspect bounded local mining event history"
    )
    history_parser.add_argument("--log-file", help="local JSONL event history path")
    history_parser.add_argument("--limit", type=int, default=100)
    hybrid_parser = commands.add_parser(
        "hybrid",
        help="validate or explicitly request a fail-closed hybrid runtime",
    )
    hybrid_commands = hybrid_parser.add_subparsers(
        dest="hybrid_command",
        required=True,
    )
    for hybrid_command in ("validate-config", "start"):
        hybrid_command_parser = hybrid_commands.add_parser(
            hybrid_command,
            help=(
                "validate an offline hybrid configuration"
                if hybrid_command == "validate-config"
                else "request activation through the native verification gate"
            ),
        )
        hybrid_command_parser.add_argument(
            "--network",
            required=True,
            choices=("testnet", "mainnet"),
        )
        hybrid_command_parser.add_argument(
            "--program-files",
            required=True,
            help="explicit binary root",
        )
        hybrid_command_parser.add_argument(
            "--program-data",
            required=True,
            help="explicit persistent data root",
        )
    independent_parser = commands.add_parser(
        "independent",
        help="operator-local independent TESTNET configuration and launch",
    )
    independent_commands = independent_parser.add_subparsers(
        dest="independent_command",
        required=True,
    )
    independent_validate = independent_commands.add_parser(
        "validate",
        help="validate operator-local independent TESTNET configuration",
    )
    independent_validate.add_argument("--runtime-root", required=True)
    independent_validate.add_argument("--core-owner-sid", required=True)
    independent_validate.add_argument("--miner-reader-sid", required=True)
    independent_validate.add_argument("--wallet", required=True)
    independent_validate.add_argument("--payout", required=True)
    independent_validate.add_argument("--rpc-port", type=int, default=39732)
    independent_validate.add_argument("--peer", action="append", required=True)
    independent_validate.add_argument("--attempts", type=int, default=4096)
    independent_validate.add_argument("--runtime-seconds", type=float, default=30.0)
    independent_start = independent_commands.add_parser(
        "start",
        help="explicitly start a bounded independent TESTNET session",
    )
    independent_start.add_argument(
        "--config-file",
        help="strict user-owned TESTNET configuration file",
    )
    independent_start.add_argument("--runtime-root")
    independent_start.add_argument("--core-owner-sid")
    independent_start.add_argument("--miner-reader-sid")
    independent_start.add_argument("--wallet")
    independent_start.add_argument("--payout")
    independent_start.add_argument("--rpc-port", type=int)
    independent_start.add_argument("--peer", action="append")
    independent_start.add_argument("--attempts", type=int)
    independent_start.add_argument("--runtime-seconds", type=float)
    independent_start.add_argument("--log-file", help="local JSONL event history path")
    independent_start.add_argument("--retry-limit", type=int, default=4)
    independent_start.add_argument("--retry-initial-delay", type=float, default=0.5)
    independent_start.add_argument("--retry-max-delay", type=float, default=5.0)
    independent_start.add_argument(
        "--continuous",
        action="store_true",
        help="continue with bounded sessions until stopped",
    )
    independent_validate_config = independent_commands.add_parser(
        "validate-config",
        help="validate the user-owned independent TESTNET configuration file",
    )
    independent_validate_config.add_argument("--config-file")
    c2_parser = commands.add_parser(
        "c2",
        help="explicit existing Node 1 TESTNET compatibility mode",
    )
    c2_commands = c2_parser.add_subparsers(dest="c2_command", required=True)
    c2_validate_config = c2_commands.add_parser(
        "validate-config",
        help="validate the explicit C2 Node 1 configuration without live checks",
    )
    c2_validate_config.add_argument("--config-file", required=True)
    c2_start = c2_commands.add_parser(
        "start",
        help="start a bounded C2 miner session against an already-running Core",
    )
    c2_start.add_argument("--config-file", required=True)
    c2_start.add_argument("--log-file", help="local JSONL event history path")
    c2_start.add_argument("--retry-limit", type=int, default=4)
    c2_start.add_argument("--retry-initial-delay", type=float, default=0.5)
    c2_start.add_argument("--retry-max-delay", type=float, default=5.0)
    c2_start.add_argument(
        "--continuous",
        action="store_true",
        help="continue with bounded sessions until stopped",
    )
    c2_start.add_argument(
        "--manage-core-wallet",
        action="store_true",
        help=(
            "opt in to the disabled CoreOwner broker and wallet lifecycle boundary"
        ),
    )
    arguments = parser.parse_args(argv)
    output = output_stream if output_stream is not None else sys.stdout

    if arguments.command == "hybrid":
        from miner.hybrid_launcher import run_hybrid_command

        return run_hybrid_command(
            arguments.hybrid_command,
            network=arguments.network,
            program_files=arguments.program_files,
            program_data=arguments.program_data,
            output_stream=output,
        )

    if arguments.command == "c2":
        from miner.windows_runtime_providers import (
            WindowsRuntimeProviderError,
            WindowsRuntimeProviders,
        )

        providers = WindowsRuntimeProviders()
        try:
            configured = providers.c2_node1_configuration_provider(
                arguments.config_file
            )
        except WindowsRuntimeProviderError as exc:
            print(f"C2_CONFIG=REJECTED: {exc}", file=output)
            return 2
        if configured is None:
            print("C2_CONFIG=REJECTED REASON=CONFIGURATION_NOT_FOUND", file=output)
            return 2
        if arguments.c2_command == "validate-config":
            print(
                "C2_CONFIG=VALID MODE=NODE1 NETWORK=VAQYRON_TESTNET "
                "CREDENTIAL=NOT_CHECKED LIVE_TESTNET=NOT_PERFORMED",
                file=output,
            )
            return 0

        try:
            providers.require_rpc_credential_file(
                configured
            )
            c2_lifecycle_verifier = (
                providers.c2_node1_lifecycle_identity_provider(configured)
            )
            retry_policy = NativeRpcRetryPolicy(
                max_retries=arguments.retry_limit,
                initial_delay_seconds=arguments.retry_initial_delay,
                max_delay_seconds=arguments.retry_max_delay,
            )
            event_log = MiningEventLog(arguments.log_file)
        except (WindowsRuntimeProviderError, ValueError, MiningEventLogError, OSError) as exc:
            print(f"C2_START=REJECTED: {exc}", file=output)
            return 2

        peer_endpoints = tuple(
            (
                f"[{endpoint.address}]:{endpoint.port}"
                if ":" in endpoint.address
                else f"{endpoint.address}:{endpoint.port}"
            )
            for endpoint in configured.peers.endpoints
        )
        event_sink = event_log.emit
        session_factory = lambda: _build_independent_session(
            configuration=configured.runtime,
            peer_endpoints=peer_endpoints,
            activation=configured.activation,
            c2_lifecycle_verifier=c2_lifecycle_verifier,
            retry_policy=retry_policy,
            event_sink=event_sink,
        )
        if arguments.continuous:
            session_factory = _continuous_session_factory(
                session_factory,
                max_attempts=configured.activation.max_total_attempts,
                max_runtime_seconds=configured.activation.max_runtime_seconds,
                retry_policy=retry_policy,
            )
        if arguments.manage_core_wallet:
            provider = managed_lifecycle_provider
            if provider is None:
                provider = providers.managed_lifecycle_dependencies
            try:
                dependencies = provider(
                    configured,
                    c2_lifecycle_verifier,
                )
                session_factory = _lifecycle_gated_session_factory(
                    session_factory,
                    dependencies,
                )
            except (
                LauncherConfigurationError,
                WindowsRuntimeProviderError,
                TypeError,
                ValueError,
            ) as exc:
                print(f"C2_START=REJECTED: {exc}", file=output)
                return 2
        run = _ForegroundRun(session_factory, event_sink=event_sink)
        try:
            return _run_managed_foreground(
                run,
                input_stream=input_stream if input_stream is not None else sys.stdin,
                output_stream=output,
            )
        except LauncherConfigurationError as exc:
            print(f"C2_START=REJECTED: {exc}", file=output)
            return 2
        except Exception as exc:
            print(
                f"C2_START=FAILED ERROR_TYPE={type(exc).__name__}",
                file=output,
            )
            return 1

    if arguments.command == "independent":
        from miner.independent_runtime import (
            IndependentActivation,
            IndependentRuntimeConfig,
        )
        from miner.windows_runtime_providers import (
            WindowsRuntimeProviderError,
            WindowsRuntimeProviders,
        )

        if arguments.independent_command == "validate":
            try:
                independent_configuration = IndependentRuntimeConfig(
                    arguments.runtime_root,
                    arguments.core_owner_sid,
                    arguments.miner_reader_sid,
                    arguments.wallet,
                    arguments.rpc_port,
                )
                IndependentActivation(
                    independent_configuration,
                    arguments.payout,
                    arguments.attempts,
                    arguments.runtime_seconds,
                )
                ApprovedTestnetPeerConfig.from_strings(
                    CHAIN_TYPE,
                    tuple(arguments.peer),
                )
            except (ValueError, TypeError) as exc:
                print(
                    f"INDEPENDENT_VALIDATE=REJECTED ERROR_TYPE={type(exc).__name__}",
                    file=output,
                )
                return 2
            print(
                "INDEPENDENT_VALIDATE=VALID NETWORK=VAQYRON_TESTNET "
                f"RPC_ENDPOINT=127.0.0.1:{arguments.rpc_port}",
                file=output,
            )
            return 0

        if arguments.independent_command == "validate-config":
            try:
                configured = WindowsRuntimeProviders().independent_configuration_provider(
                    arguments.config_file
                )
            except WindowsRuntimeProviderError as exc:
                print(
                    f"INDEPENDENT_VALIDATE=REJECTED ERROR_TYPE={type(exc).__name__}",
                    file=output,
                )
                return 2
            if configured is None:
                print(
                    "INDEPENDENT_VALIDATE=REJECTED REASON=CONFIGURATION_NOT_FOUND",
                    file=output,
                )
                return 2
            print(
                "INDEPENDENT_VALIDATE=VALID NETWORK=VAQYRON_TESTNET "
                f"RPC_ENDPOINT=127.0.0.1:{configured.runtime.rpc_port}",
                file=output,
            )
            return 0

        print("INDEPENDENT_START=REQUESTED NETWORK=VAQYRON_TESTNET", file=output)
        print("CONFIGURATION=VALIDATING", file=output)
        try:
            if arguments.config_file is not None:
                if any(
                    value is not None
                    for value in (
                        arguments.runtime_root,
                        arguments.core_owner_sid,
                        arguments.miner_reader_sid,
                        arguments.wallet,
                        arguments.payout,
                        arguments.rpc_port,
                        arguments.peer,
                        arguments.attempts,
                        arguments.runtime_seconds,
                    )
                ):
                    raise WindowsRuntimeProviderError(
                        "configuration file cannot be combined with inline settings"
                    )
                configured = WindowsRuntimeProviders().independent_configuration_provider(
                    arguments.config_file
                )
                if configured is None:
                    raise WindowsRuntimeProviderError(
                        "independent TESTNET configuration is not available"
                    )
                independent_configuration = configured.runtime
                activation = configured.activation
                peer_endpoints = tuple(
                    (
                        f"[{endpoint.address}]:{endpoint.port}"
                        if ":" in endpoint.address
                        else f"{endpoint.address}:{endpoint.port}"
                    )
                    for endpoint in configured.peers.endpoints
                )
            else:
                if any(
                    value is None
                    for value in (
                        arguments.runtime_root,
                        arguments.core_owner_sid,
                        arguments.miner_reader_sid,
                        arguments.wallet,
                        arguments.payout,
                        arguments.peer,
                    )
                ):
                    raise WindowsRuntimeProviderError(
                        "inline independent TESTNET settings are incomplete"
                    )
                independent_configuration = IndependentRuntimeConfig(
                    arguments.runtime_root,
                    arguments.core_owner_sid,
                    arguments.miner_reader_sid,
                    arguments.wallet,
                    39732 if arguments.rpc_port is None else arguments.rpc_port,
                )
                activation = IndependentActivation(
                    independent_configuration,
                    arguments.payout,
                    4096 if arguments.attempts is None else arguments.attempts,
                    30.0
                    if arguments.runtime_seconds is None
                    else arguments.runtime_seconds,
                )
                peer_endpoints = tuple(arguments.peer)
                ApprovedTestnetPeerConfig.from_strings(
                    CHAIN_TYPE,
                    peer_endpoints,
                )
            retry_policy = NativeRpcRetryPolicy(
                max_retries=arguments.retry_limit,
                initial_delay_seconds=arguments.retry_initial_delay,
                max_delay_seconds=arguments.retry_max_delay,
            )
            event_log = MiningEventLog(arguments.log_file)
        except (
            WindowsRuntimeProviderError,
            ValueError,
            TypeError,
            MiningEventLogError,
            OSError,
        ) as exc:
            print(
                f"INDEPENDENT_START=REJECTED ERROR_TYPE={type(exc).__name__}",
                file=output,
            )
            return 2
        event_sink = event_log.emit
        session_factory = lambda: _build_independent_session(
            configuration=independent_configuration,
            peer_endpoints=peer_endpoints,
            activation=activation,
            retry_policy=retry_policy,
            event_sink=event_sink,
        )
        if arguments.continuous:
            session_factory = _continuous_session_factory(
                session_factory,
                max_attempts=activation.max_total_attempts,
                max_runtime_seconds=activation.max_runtime_seconds,
                retry_policy=retry_policy,
            )
        run = _ForegroundRun(session_factory, event_sink=event_sink)
        try:
            return _run_managed_foreground(
                run,
                input_stream=input_stream if input_stream is not None else sys.stdin,
                output_stream=output,
            )
        except LauncherConfigurationError as exc:
            print(f"INDEPENDENT_START=REJECTED: {exc}", file=output)
            return 2
        except Exception as exc:
            print(
                f"INDEPENDENT_START=FAILED ERROR_TYPE={type(exc).__name__}",
                file=output,
            )
            return 1

    if arguments.command == "status":
        try:
            running = WindowsMiningSessionLease.is_running()
        except (ContinuousSupervisorError, OSError) as exc:
            print(f"STATUS=UNAVAILABLE ERROR_TYPE={type(exc).__name__}", file=output)
            return 1
        print(
            f"STATUS={'RUNNING' if running else 'NOT_RUNNING'} MODE=WINDOWS_SESSION",
            file=output,
        )
        return 0
    if arguments.command == "stop":
        try:
            requested = WindowsMiningSessionLease.request_stop()
        except (ContinuousSupervisorError, OSError) as exc:
            print(f"STOP=FAILED ERROR_TYPE={type(exc).__name__}", file=output)
            return 1
        print(
            "STOP=REQUESTED" if requested else "STOP=NO_ACTIVE_SESSION",
            file=output,
        )
        return 0
    if arguments.command == "config":
        from miner.windows_runtime_providers import (
            WindowsRuntimeProviderError,
            WindowsRuntimeProviders,
        )

        try:
            providers = WindowsRuntimeProviders()
            configuration = providers.configuration_provider()
            independent_configuration = (
                providers.independent_configuration_provider()
            )
        except WindowsRuntimeProviderError as exc:
            print(
                f"CONFIGURATION=UNAVAILABLE ERROR_TYPE={type(exc).__name__}",
                file=output,
            )
            return 1
        if configuration is None:
            if independent_configuration is None:
                print(
                    "CONFIGURATION=NOT_PROVISIONED NETWORK=VAQYRON_TESTNET",
                    file=output,
                )
            else:
                print(
                    "CONFIGURATION=NOT_PROVISIONED NETWORK=VAQYRON_TESTNET "
                    "INDEPENDENT_CONFIGURATION=VALID "
                    f"RPC_ENDPOINT=127.0.0.1:{independent_configuration.runtime.rpc_port} "
                    "INDEPENDENT_START=EXPLICIT_COMMAND_REQUIRED",
                    file=output,
                )
            return 0
        if (
            type(configuration) is not LauncherRuntimeConfiguration
            or configuration.chain_type != CHAIN_TYPE
            or type(configuration.core) is not CoreRuntimeConfiguration
            or configuration.core.rpc_host != _LOCAL_RPC_HOST
            or type(configuration.core.rpc_port) is not int
            or not 1 <= configuration.core.rpc_port <= 65535
        ):
            print("CONFIGURATION=INVALID_OR_UNSUPPORTED", file=output)
            return 1
        core = configuration.core
        wallet_status = (
            "CONFIGURED"
            if isinstance(core.wallet_name, str) and bool(core.wallet_name)
            else "MISSING"
        )
        payout_status = (
            "CONFIGURED"
            if isinstance(core.payout_address, str) and bool(core.payout_address)
            else "MISSING"
        )
        print(
            "CONFIGURATION=PROTECTED "
            f"NETWORK={configuration.chain_type} "
            f"RPC_ENDPOINT={core.rpc_host}:{core.rpc_port} "
            f"PROFILE={core.submission_profile} "
            f"WALLET={wallet_status} PAYOUT={payout_status} "
            "LIVE_OWNERSHIP_VALIDATION=NOT_PERFORMED",
            file=output,
        )
        return 0
    if arguments.command == "history":
        try:
            records = read_event_history(
                arguments.log_file,
                limit=arguments.limit,
            )
        except (MiningEventLogError, OSError, ValueError) as exc:
            print(f"HISTORY=UNAVAILABLE ERROR_TYPE={type(exc).__name__}", file=output)
            return 1
        for record in records:
            print(
                json.dumps(
                    record,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=True,
                ),
                file=output,
            )
        print(f"HISTORY_RECORDS={len(records)}", file=output)
        return 0

    if session_factory is None and any(
        provider is not None
        for provider in (
            configuration_provider,
            release_approval_provider,
            release_approval_verifier,
            authorization_verifier,
        )
    ):
        print(
            "START=REJECTED: provider overrides require an offline-only test session",
            file=output,
        )
        return 2

    print("START=REQUESTED NETWORK=VAQYRON_TESTNET", file=output)
    print("CONFIGURATION=VALIDATING", file=output)
    try:
        retry_policy = NativeRpcRetryPolicy(
            max_retries=arguments.retry_limit,
            initial_delay_seconds=arguments.retry_initial_delay,
            max_delay_seconds=arguments.retry_max_delay,
        )
        event_log = MiningEventLog(arguments.log_file)
    except (ValueError, MiningEventLogError, OSError) as exc:
        print(f"START=REJECTED ERROR_TYPE={type(exc).__name__}", file=output)
        return 2
    event_sink = event_log.emit
    if all(
        provider is None
        for provider in (
            configuration_provider,
            release_approval_provider,
            release_approval_verifier,
            authorization_verifier,
            session_factory,
        )
    ):
        def authorized_session_factory():
            from miner.windows_runtime_providers import WindowsRuntimeProviders

            providers = WindowsRuntimeProviders()
            return _build_authorized_session(
                configuration_provider=providers.configuration_provider,
                release_approval_provider=providers.release_approval_provider,
                release_approval_verifier=providers.release_approval_verifier,
                authorization_verifier=providers.authorization_verifier,
                retry_policy=retry_policy,
                event_sink=event_sink,
            )
    else:
        authorized_session_factory = lambda: _build_authorized_session(
            configuration_provider=configuration_provider,
            release_approval_provider=release_approval_provider,
            release_approval_verifier=release_approval_verifier,
            authorization_verifier=authorization_verifier,
            session_factory=session_factory,
            retry_policy=retry_policy,
            event_sink=event_sink,
        )
    if arguments.continuous:
        authorized_session_factory = _continuous_session_factory(
            authorized_session_factory,
            max_attempts=65_536,
            max_runtime_seconds=60,
            retry_policy=retry_policy,
        )
    run = _ForegroundRun(authorized_session_factory, event_sink=event_sink)
    try:
        return _run_managed_foreground(
            run,
            input_stream=input_stream if input_stream is not None else sys.stdin,
            output_stream=output,
        )
    except LauncherConfigurationError as exc:
        print(f"START=REJECTED: {exc}", file=output)
        return 2
    except Exception as exc:
        print(
            f"START=FAILED ERROR_TYPE={type(exc).__name__}",
            file=output,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
