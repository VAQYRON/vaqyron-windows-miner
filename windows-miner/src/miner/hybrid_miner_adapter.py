"""Production-shaped TESTNET adapter for the verified independent Miner."""

from __future__ import annotations

from dataclasses import dataclass
import threading
import inspect
import math
import time

from config.network_profiles import require_activation_allowed
from miner.windows_miner import compose_independent_windows_testnet_miner


class HybridMinerAdapterError(RuntimeError):
    pass


class TransientBrokerTimeoutError(HybridMinerAdapterError):
    """Retryable named-pipe transport timeout during broker authorization."""

    def __init__(
        self,
        message: str,
        *,
        stage: str,
        ambiguous_issuance: bool = True,
    ) -> None:
        self.stage = stage
        self.ambiguous_issuance = bool(ambiguous_issuance)
        super().__init__(message)


class TransientBrokerReadinessError(HybridMinerAdapterError):
    """Retryable temporary Core/wallet/RPC readiness unavailability during broker authorization."""

    def __init__(
        self,
        message: str,
        *,
        stage: str,
        predicate: str = "client.broker_temporary_readiness_unavailable",
    ) -> None:
        self.stage = stage
        self.predicate = predicate
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class HybridProductionMinerAuthorization:
    authorization_id: str
    installation_id: str
    network: str
    genesis: str
    payload_sha256: str

    def __post_init__(self) -> None:
        if (
            type(self.authorization_id) is not str
            or not self.authorization_id
            or type(self.installation_id) is not str
            or not self.installation_id
            or self.network != "testnet"
            or len(self.payload_sha256) != 64
        ):
            raise HybridMinerAdapterError(
                "separate production Miner authorization is invalid"
            )


@dataclass(frozen=True, slots=True)
class HybridMinerComposition:
    network: str
    session: object
    core_owner_rpc_separate: bool
    miner_reader_rpc_separate: bool
    telemetry_call: object = None


class HybridProductionMiningAuthorizationGuard:
    """Consume and enforce one Core-issued, run-bound mining authorization."""

    def __init__(
        self,
        broker_client,
        configuration,
        *,
        clock=time.time,
        native_binding=None,
        diagnostic_sink=None,
    ):
        from config.hybrid_runtime import (
            HybridRuntimeConfiguration,
            is_supported_runtime_configuration,
        )

        if (
            not is_supported_runtime_configuration(configuration)
            or not callable(getattr(broker_client, "issue_mining_authorization", None))
            or not callable(
                getattr(broker_client, "consume_mining_authorization", None)
            )
            or not callable(clock)
        ):
            raise HybridMinerAdapterError(
                "local production mining authorization boundary is incomplete"
            )
        self._broker_client = broker_client
        self._configuration = configuration
        if native_binding is not None and not callable(native_binding):
            raise HybridMinerAdapterError("invalid native binding verifier")
        self._native_binding = native_binding
        self._clock = clock
        self._diagnostic_sink = (
            diagnostic_sink
            if diagnostic_sink is not None
            else getattr(broker_client, "_diagnostic_sink", None)
        )
        self._authorization = None
        self._lock = threading.Lock()

    def _emit_timeout_diagnostic(self, stage: str, exc: Exception) -> None:
        if self._diagnostic_sink is None:
            return
        from core.windows_service_host import emit_runtime_diagnostic

        emit_runtime_diagnostic(
            self._diagnostic_sink,
            component="hybrid_miner_adapter",
            operation="broker_authorization_timeout",
            outcome="retryable_timeout",
            details={
                "stage": stage,
                "ambiguous_issuance": True,
                "exception_type": type(exc).__name__,
                "native_api": getattr(exc, "native_api", None),
                "native_error_code": getattr(exc, "win32_error", None),
            },
        )

    def _emit_readiness_diagnostic(self, stage: str, exc: Exception) -> None:
        if self._diagnostic_sink is None:
            return
        from core.windows_service_host import emit_runtime_diagnostic

        emit_runtime_diagnostic(
            self._diagnostic_sink,
            component="hybrid_miner_adapter",
            operation="broker_authorization_readiness",
            outcome="retryable_readiness",
            details={
                "stage": stage,
                "failure_predicate": getattr(exc, "predicate", None),
                "exception_type": type(exc).__name__,
            },
        )

    def begin(
        self,
        *,
        max_total_attempts: int,
        max_runtime_seconds: float,
    ) -> None:
        from core.hybrid_mining_authorization import HybridMiningAuthorization
        from core.hybrid_service_broker import HybridBrokerTemporaryReadinessError
        from core.windows_named_pipe import is_transient_named_pipe_error

        with self._lock:
            if self._authorization is not None:
                raise HybridMinerAdapterError(
                    "a local mining authorization is already active"
                )
            try:
                authorization = self._broker_client.issue_mining_authorization(
                    max_total_attempts=max_total_attempts,
                    max_runtime_seconds=max_runtime_seconds,
                )
            except HybridBrokerTemporaryReadinessError as exc:
                self._authorization = None
                self._emit_readiness_diagnostic("issue_mining_authorization", exc)
                raise TransientBrokerReadinessError(
                    "Core/wallet readiness temporarily unavailable during authorization issuance",
                    stage="issue_mining_authorization",
                    predicate=exc.predicate,
                ) from exc
            except Exception as exc:
                if is_transient_named_pipe_error(exc):
                    self._authorization = None
                    self._emit_timeout_diagnostic("issue_mining_authorization", exc)
                    raise TransientBrokerTimeoutError(
                        "broker mining authorization issuance timed out; discarding ambiguous request",
                        stage="issue_mining_authorization",
                        ambiguous_issuance=True,
                    ) from exc
                raise
            if type(authorization) is not HybridMiningAuthorization:
                raise HybridMinerAdapterError(
                    "Core returned a malformed local mining authorization"
                )
            if self._native_binding is not None:
                self._native_binding(authorization)
            try:
                self._broker_client.consume_mining_authorization(authorization)
            except HybridBrokerTemporaryReadinessError as exc:
                self._authorization = None
                self._emit_readiness_diagnostic("consume_mining_authorization", exc)
                raise TransientBrokerReadinessError(
                    "Core/wallet readiness temporarily unavailable during authorization consumption; discarding unconsumed authorization",
                    stage="consume_mining_authorization",
                    predicate=exc.predicate,
                ) from exc
            except Exception as exc:
                if is_transient_named_pipe_error(exc):
                    self._authorization = None
                    self._emit_timeout_diagnostic("consume_mining_authorization", exc)
                    raise TransientBrokerTimeoutError(
                        "broker mining authorization consumption timed out; discarding ambiguous authorization",
                        stage="consume_mining_authorization",
                        ambiguous_issuance=True,
                    ) from exc
                raise
            if self._native_binding is not None:
                self._native_binding(authorization)
            self._authorization = authorization
        self.validate()

    def validate(self) -> None:
        from core.hybrid_mining_authorization import HybridMiningAuthorization

        with self._lock:
            authorization = self._authorization
        now = self._clock()
        if (
            type(authorization) is not HybridMiningAuthorization
            or type(now) not in (int, float)
            or not math.isfinite(float(now))
            or authorization.installation_id
            != self._configuration.installation_id
            or authorization.network != self._configuration.network.name
            or authorization.genesis
            != self._configuration.network.genesis_hash
            or authorization.service_sid.casefold()
            != self._configuration.miner_service_sid.casefold()
            or now < authorization.issued_at
        ):
            raise HybridMinerAdapterError("local TESTNET mining authorization is unbound")
        if now >= authorization.expires_at:
            from core.hybrid_mining_authorization import HybridMiningAuthorizationExpired
            raise HybridMiningAuthorizationExpired("active mining authorization expired")

    def end(self) -> None:
        with self._lock:
            self._authorization = None

    def current_authorization(self):
        self.validate()
        with self._lock:
            if self._authorization is None:
                raise HybridMinerAdapterError("no consumed mining authorization")
            return self._authorization


class HybridNativeMinerLifecycle:
    """Controlled thread lifecycle for an explicitly composed NativeMiningSession."""

    def __init__(
        self,
        session,
        *,
        readiness_probe,
        shutdown_timeout_seconds: float = 30.0,
        expected_installation_id: str | None = None,
        expected_network: str | None = None,
        expected_genesis: str | None = None,
        expected_payout_address: str | None = None,
        activation_evidence=None,
        clock=time.time,
    ):
        if not callable(readiness_probe):
            raise HybridMinerAdapterError(
                "Miner readiness probe is required"
            )
        if not callable(getattr(session, "run", None)):
            raise HybridMinerAdapterError(
                "authenticated native Miner session is incomplete"
            )
        try:
            parameters = inspect.signature(session.run).parameters
        except (TypeError, ValueError) as exc:
            raise HybridMinerAdapterError(
                "native Miner session run interface is unverifiable"
            ) from exc
        if (
            len(parameters) != 1
            or next(iter(parameters.values())).name not in ("cancellation", "cancel_event")
        ):
            raise HybridMinerAdapterError(
                "native Miner session run interface is incompatible"
            )
        if (
            type(shutdown_timeout_seconds) not in (int, float)
            or not 0 < float(shutdown_timeout_seconds) <= 120
        ):
            raise HybridMinerAdapterError(
                "native Miner shutdown timeout is invalid"
            )
        self._session = session
        self._readiness_probe = readiness_probe
        self._shutdown_timeout = float(shutdown_timeout_seconds)
        self._cancellation = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.RLock()
        self._restart_lock = threading.RLock()
        self._state = "stopped"
        self._last_status = None
        self._last_exception: Exception | None = None
        self._primed_status = None
        self._generation = 0
        self._expected_installation_id = expected_installation_id
        self._expected_network = expected_network
        self._expected_genesis = expected_genesis
        self._expected_payout_address = expected_payout_address
        if activation_evidence is not None:
            from installer.hybrid_activation_gate import (
                require_verified_activation,
            )
            activation_evidence = require_verified_activation(
                activation_evidence
            )
            if activation_evidence.operation != "miner-start":
                raise HybridMinerAdapterError(
                    "Miner activation evidence operation mismatch"
                )
            if (
                expected_installation_id
                != activation_evidence.configuration.installation_id
                or expected_network
                != activation_evidence.configuration.network.name
                or expected_genesis
                != activation_evidence.configuration.network.genesis_hash
            ):
                raise HybridMinerAdapterError(
                    "Miner activation evidence installation mismatch"
                )
            expected_worker = str(
                activation_evidence.configuration.resources["miner_bin"]
                / "vaqyron_mining_worker.dll"
            )
            if (
                activation_evidence.canonical_target.casefold()
                != expected_worker.casefold()
            ):
                raise HybridMinerAdapterError(
                    "Miner activation evidence target mismatch"
                )
        self._activation_evidence = activation_evidence
        self._clock = clock

    def prime_readiness(self, status) -> None:
        from core.hybrid_service_broker import HybridBrokerStatus
        if type(status) is not HybridBrokerStatus:
            raise HybridMinerAdapterError(
                "native Miner readiness snapshot is malformed"
            )
        now = self._clock()
        if type(now) not in (int, float) or not math.isfinite(float(now)):
            raise HybridMinerAdapterError(
                "native Miner readiness clock is invalid"
            )
        if (
            status.core_ready is not True
            or status.wallet_ready is not True
            or status.synchronized is not True
            or status.payout_ready is not True
            or not isinstance(status.payout_address, str)
            or not status.payout_address
            or type(status.observed_at) not in (int, float)
            or not math.isfinite(float(status.observed_at))
            or abs(float(now) - float(status.observed_at)) > 30.0
            or (
                self._expected_installation_id is not None
                and status.installation_id != self._expected_installation_id
            )
            or (
                self._expected_network is not None
                and status.network != self._expected_network
            )
            or (
                self._expected_genesis is not None
                and status.genesis != self._expected_genesis
            )
            or (
                self._expected_payout_address is not None
                and status.payout_address != self._expected_payout_address
            )
        ):
            raise HybridMinerAdapterError(
                "native Miner payout and Core readiness is missing"
            )
        self._primed_status = status

    @property
    def is_running(self) -> bool:
        with self._lock:
            thread = self._thread
            return (
                self._state in ("starting", "running", "stopping")
                and type(thread) is threading.Thread
                and thread.is_alive()
                and not self._cancellation.is_set()
            )

    def cleanup_recovery_probe(self) -> bool:
        with self._lock:
            thread = self._thread
            generation = self._generation
        if thread is not None and type(thread) is not threading.Thread:
            raise HybridMinerAdapterError(
                "native Miner thread identity is malformed"
            )
        alive = thread is not None and thread.is_alive()
        with self._lock:
            if (
                thread is not self._thread
                or generation != self._generation
                or alive
                or (thread is not None and thread.is_alive())
            ):
                return False
            return True

    def start(self) -> None:
        with self._restart_lock:
            with self._lock:
                if self._activation_evidence is not None:
                    from installer.hybrid_activation_gate import (
                        require_verified_activation,
                    )
                    require_verified_activation(self._activation_evidence)
                if self._state in ("starting", "running", "stopping"):
                    raise HybridMinerAdapterError(
                        "native Miner session is already running"
                    )
                thread = self._thread
                if type(thread) is threading.Thread and thread.is_alive():
                    raise HybridMinerAdapterError(
                        "native Miner session overlap is prohibited"
                    )
                if self._primed_status is not None:
                    status = self._primed_status
                    now = self._clock()
                    ready = (
                        type(now) in (int, float)
                        and math.isfinite(float(now))
                        and status.core_ready is True
                        and status.wallet_ready is True
                        and status.synchronized is True
                        and status.payout_ready is True
                        and isinstance(status.payout_address, str)
                        and bool(status.payout_address)
                        and type(status.observed_at) in (int, float)
                        and math.isfinite(float(status.observed_at))
                        and abs(float(now) - float(status.observed_at)) <= 30.0
                    )
                    session_payout = getattr(self._session, "_payout_address", None)
                    if (
                        isinstance(session_payout, str)
                        and session_payout != status.payout_address
                    ):
                        ready = False
                else:
                    try:
                        ready = self._readiness_probe()
                    except Exception as exc:
                        raise HybridMinerAdapterError(
                            "native Miner readiness evidence is unavailable"
                        ) from exc
                if ready is not True:
                    raise HybridMinerAdapterError(
                        "Core, wallet, chain or broker readiness is missing"
                    )
                primed = self._primed_status
                self._primed_status = None
                cancellation = threading.Event()
                self._cancellation = cancellation
                self._last_status = None
                self._last_exception = None
                self._state = "starting"
                generation = self._generation + 1
                self._generation = generation

            def run_session():
                try:
                    with self._lock:
                        if generation == self._generation:
                            self._state = "running"
                    result = self._session.run(cancellation)
                    with self._lock:
                        if generation == self._generation:
                            self._last_status = result
                            if cancellation.is_set():
                                self._state = "stopped"
                            elif self._state not in ("failed", "stopping"):
                                self._state = "stopped"
                except Exception as exc:
                    with self._lock:
                        if generation == self._generation:
                            self._last_exception = exc
                            self._last_status = exc
                            self._state = "failed"

            thread = threading.Thread(
                target=run_session,
                name="vaqyron-hybrid-native-miner",
                daemon=True,
            )
            with self._lock:
                self._thread = thread
            try:
                thread.start()
            except Exception as exc:
                with self._lock:
                    self._state = "failed"
                    self._last_exception = exc
                raise HybridMinerAdapterError(
                    "native Miner worker failed to start"
                ) from exc

    def stop(self) -> None:
        with self._restart_lock:
            with self._lock:
                thread = self._thread
                cancellation = self._cancellation
                generation = self._generation
                cancellation.set()
                if self._state not in ("stopped", "failed"):
                    self._state = "stopping"
            if thread is not None and thread.is_alive():
                thread.join(timeout=self._shutdown_timeout)
                if thread.is_alive():
                    raise HybridMinerAdapterError(
                        "native Miner shutdown timed out"
                    )
            with self._lock:
                if generation != self._generation:
                    raise HybridMinerAdapterError(
                        "native Miner stop completion belongs to a stale generation"
                    )
                if self._cancellation is not cancellation:
                    raise HybridMinerAdapterError(
                        "native Miner cancellation event changed during stop"
                    )
                if self._last_exception is not None:
                    raise HybridMinerAdapterError(
                        "native Miner worker failed"
                    ) from self._last_exception
                self._primed_status = None
                self._state = "stopped"

    def restart(self) -> None:
        with self._restart_lock:
            with self._lock:
                thread = self._thread
                if self._state in ("starting", "running", "stopping"):
                    raise HybridMinerAdapterError(
                        "native Miner restart requires a stopped worker"
                    )
                if type(thread) is threading.Thread and thread.is_alive():
                    raise HybridMinerAdapterError(
                        "native Miner restart rejected while a worker is alive"
                    )
                self._last_status = None
                self._last_exception = None
                self._primed_status = None
            self.start()


class _ContinuousHybridNativeMinerSession:
    """Supervised continuous native Miner session using fresh bounded cycles."""

    def __init__(
        self,
        session_factory,
        *,
        payout_address: str,
        max_attempts: int = 65536,
        max_runtime_seconds: float = 60.0,
        retry_limit: int = 4,
        retry_delay_seconds: float = 1.0,
    ):
        from supervisor.continuous_supervisor import ContinuousMiningSupervisor

        self._payout_address = payout_address
        self._lock = threading.Lock()
        self._active_session = None
        self._completed_attempts = 0
        outer = self

        class _TrackedCycleSession:
            def __init__(self, inner):
                self._inner = inner

            @property
            def attempts_used(self):
                return getattr(self._inner, "attempts_used", 0)

            @property
            def last_status(self):
                return getattr(self._inner, "last_status", None)

            def run(self, cancellation):
                try:
                    return self._inner.run(cancellation)
                finally:
                    used = getattr(self._inner, "attempts_used", 0)
                    with outer._lock:
                        if type(used) is int and used > 0:
                            outer._completed_attempts += used
                        if outer._active_session is self._inner:
                            outer._active_session = None

        def tracked_factory():
            session = session_factory()
            with self._lock:
                self._active_session = session
            return _TrackedCycleSession(session)

        self._supervisor = ContinuousMiningSupervisor(
            tracked_factory,
            continuous_mining=True,
            max_attempts=max_attempts,
            max_runtime_seconds=max_runtime_seconds,
            retry_limit=retry_limit,
            retry_delay_seconds=retry_delay_seconds,
        )

    @property
    def history(self):
        return tuple(self._supervisor.history)

    @property
    def cycles_completed(self) -> int:
        return len(self._supervisor.history)

    @property
    def total_attempts(self) -> int:
        with self._lock:
            completed = self._completed_attempts
            active = self._active_session
        active_attempts = getattr(active, "attempts_used", 0) if active is not None else 0
        return completed + (active_attempts if type(active_attempts) is int and active_attempts > 0 else 0)

    def run(self, cancellation: threading.Event | None = None):
        from miner.mining_controller import MiningCycleStatus

        outcome = self._supervisor.run_continuously(cancellation)
        if outcome.outcome == "cancelled":
            return MiningCycleStatus.CANCELLED
        raise HybridMinerAdapterError(
            f"continuous native Miner session failed: {outcome.outcome}"
        )


class HybridMinerReadinessCancelledError(HybridMinerAdapterError):
    """Raised when cancellable startup/synchronization readiness waiting is stopped cleanly."""


def wait_for_hybrid_broker_readiness(
    *,
    broker_client,
    configuration,
    timeout_seconds: float | None = None,
    poll_interval_seconds: float = 1.0,
    cancellation=None,
    progress_callback=None,
):
    """Wait (with cancellation and progress) for authenticated Core, wallet, genesis, payout, and sync readiness.

    When ``timeout_seconds`` is ``None`` (the production live default), legitimate synchronization
    exceeding 120 seconds waits cleanly in a cancellable Synchronizing/Waiting state without fatal
    service failure. Never bypasses any identity, genesis, freshness, wallet, or authorization check.
    Identity/network/genesis mismatches fail closed immediately without retrying.
    """
    import time
    from core.hybrid_service_broker import HybridBrokerError, HybridBrokerStatus

    if timeout_seconds is not None and (
        type(timeout_seconds) not in (int, float) or float(timeout_seconds) < 0.0
    ):
        raise HybridMinerAdapterError("Hybrid readiness timeout is invalid")
    if type(poll_interval_seconds) not in (int, float) or not 0.005 <= float(poll_interval_seconds) <= 10.0:
        raise HybridMinerAdapterError("Hybrid readiness poll interval is invalid")

    deadline = (time.monotonic() + float(timeout_seconds)) if timeout_seconds is not None else None
    last_reason = "Hybrid Core, wallet, genesis or payout readiness is missing"
    last_phase = None

    def _report(phase: str, detail: str) -> None:
        nonlocal last_phase
        if callable(progress_callback) and phase != last_phase:
            last_phase = phase
            try:
                progress_callback(phase, detail)
            except Exception:
                pass

    def _sleep_cancellable() -> None:
        if deadline is not None:
            wait_s = min(float(poll_interval_seconds), max(0.005, deadline - time.monotonic()))
        else:
            wait_s = float(poll_interval_seconds)
        if cancellation is not None and callable(getattr(cancellation, "wait", None)):
            if cancellation.wait(wait_s):
                raise HybridMinerReadinessCancelledError("Hybrid readiness wait cancelled")
        else:
            time.sleep(wait_s)

    while True:
        if cancellation is not None and callable(getattr(cancellation, "is_set", None)) and cancellation.is_set():
            raise HybridMinerReadinessCancelledError("Hybrid readiness wait cancelled")
        try:
            status = broker_client.status()
        except (HybridBrokerError, OSError) as exc:
            last_reason = f"Hybrid broker unavailable while waiting for readiness: {type(exc).__name__}"
            _report("waiting_for_broker", last_reason)
            if deadline is not None and time.monotonic() >= deadline:
                raise HybridMinerAdapterError(last_reason) from exc
            _sleep_cancellable()
            continue

        if type(status) is not HybridBrokerStatus:
            raise HybridMinerAdapterError("Hybrid Core, wallet, genesis or payout readiness is missing")
        # Identity/network/genesis mismatch is permanent — fail closed immediately!
        if (
            status.installation_id != configuration.installation_id
            or status.network != configuration.network.name
            or status.genesis != configuration.network.genesis_hash
        ):
            raise HybridMinerAdapterError("Hybrid Core, wallet, genesis or payout readiness is missing")

        stale = (
            status.observed_at is not None
            and (
                type(status.observed_at) not in (int, float)
                or abs(time.time() - float(status.observed_at)) > 30.0
            )
        )
        if stale:
            last_reason = "Hybrid broker readiness snapshot is stale"
            _report("waiting_for_fresh_status", last_reason)
        elif status.core_ready is not True:
            last_reason = "Hybrid Core, wallet, genesis or payout readiness is missing"
            _report("waiting_for_core", "Waiting for Core service readiness")
        elif status.wallet_ready is not True:
            last_reason = "Hybrid Core, wallet, genesis or payout readiness is missing"
            _report("waiting_for_wallet", "Waiting for wallet readiness")
        elif status.synchronized is not True:
            last_reason = "Hybrid Core, wallet, genesis or payout readiness is missing"
            _report("waiting_for_sync", "Synchronizing VAQYRON TESTNET blockchain...")
        elif status.payout_ready is not True or not isinstance(status.payout_address, str) or not status.payout_address:
            last_reason = "Hybrid Core, wallet, genesis or payout readiness is missing"
            _report("waiting_for_payout", "Waiting for verified payout address")
        else:
            _report("ready", "Core, wallet, genesis, payout, and synchronization verified")
            return status

        if deadline is not None and time.monotonic() >= deadline:
            raise HybridMinerAdapterError(last_reason)
        _sleep_cancellable()


def compose_hybrid_native_miner_session(
   *,
   configuration,
   authorization,
   pre_start,
   runtime_verifier,
   broker_client,
   rpc=None,
   identity=None,
   digest_verifier=None,
   native_worker=None,
   offline_only: bool = False,
   payout_address: str | None = None,
   max_total_attempts: int = 65536,
   max_runtime_seconds: float = 60.0,
   current_generation=None,
   retry_policy=None,
   event_sink=None,
   approved_peers=None,
   hybrid_peer_verifier=None,
   isolated_credential_provider=None,
   isolated_activation_session=None,
   evidence_authorizer=None,
   host_sha256=None,
   run_id=None,
   transaction_id=None,
   continuous_mining: bool = False,
   readiness_timeout_seconds: float | None = None,
   readiness_poll_interval_seconds: float = 1.0,
   readiness_cancellation=None,
   readiness_progress_callback=None,
):
   """Compose one bounded native TESTNET session from verified Hybrid evidence."""
   from config.hybrid_install_authorization import (
       VerifiedHybridInstallationAuthorization,
   )
   from config.hybrid_runtime import (
       HybridRuntimeConfiguration,
       is_supported_runtime_configuration,
   )
   from config.hybrid_install_authorization import approved_peers_sha256
   from core.hybrid_service_broker import HybridBrokerStatus
   from miner.foundation import CHAIN_TYPE
   from miner.live_testnet_rpc import LiveTestnetRpcClient
   from miner.mining_controller import (
       CachedGenerationToken,
       CanonicalCandidateBlockVerifier,
       MiningController,
       NativeMiningBudget,
       NativeMiningSession,
       NativeSubmissionAuthorization,
       _NativeSubmissionContext,
   )
   from miner.native_worker_bridge import (
       NativeWorkerBridge,
       prepare_native_job,
   )
   from miner.testnet_peer_policy import ApprovedTestnetPeerConfig
   from miner.windows_hybrid_verification import (
       HybridPreStartEvidence,
       WindowsHybridRuntimeVerifier,
   )
   from miner.windows_rpc_identity import (
       CoreIdentityExpectation,
       CoreRpcProfile,
       WindowsRpcIdentityVerifier,
   )
   from miner.yespower_bridge import NativeYespowerVerifier

   if (
       not is_supported_runtime_configuration(configuration)
       or type(authorization)
       is not VerifiedHybridInstallationAuthorization
       or type(pre_start) is not HybridPreStartEvidence
       or type(runtime_verifier) is not WindowsHybridRuntimeVerifier
   ):
       raise HybridMinerAdapterError(
           "Hybrid native Miner composition requires verified production evidence"
       )
   require_activation_allowed(configuration.network.name)
   if configuration.network.name != "testnet":
       raise HybridMinerAdapterError(
           "Hybrid native Miner composition is TESTNET-only"
       )
   if isolated_credential_provider is not None:
       from installer.hybrid_activation_gate import (
           IsolatedTestnetActivationSession,
       )
       from installer.isolated_rpc_credentials import (
           IsolatedRpcCredentialProvider,
       )
       if (
           type(isolated_credential_provider)
           is not IsolatedRpcCredentialProvider
           or type(isolated_activation_session)
           is not IsolatedTestnetActivationSession
           or isolated_activation_session.configuration
           is not isolated_credential_provider.configuration
           or isolated_activation_session.authorization_type
           != "execution"
           or isolated_activation_session.ledger.run_id
           != isolated_credential_provider.configuration.run_id
           or not isolated_credential_provider.matches_hybrid_runtime(
               configuration
           )
       ):
           raise HybridMinerAdapterError(
               "Signed isolated TESTNET credential binding is invalid"
           )
   elif isolated_activation_session is not None:
       raise HybridMinerAdapterError(
           "Isolated TESTNET activation session requires its provider"
       )
   if (
       authorization.authorization.installation_id != configuration.installation_id
       or pre_start.installation_id != configuration.installation_id
       or pre_start.network != configuration.network.name
       or runtime_verifier._provenance != "win32"
       or authorization.authorization.network != configuration.network.name
       or authorization.authorization.genesis != configuration.network.genesis_hash
       or authorization.authorization.runtime_manifest_sha256
       != pre_start.runtime_manifest_sha256
       or authorization.pre_start_binding_sha256 != pre_start.binding_sha256
       or authorization.authorization.miner_service_sid
       != configuration.miner_service_sid
       or authorization.authorization.core_service_sid
       != configuration.core_service_sid
   ):
       raise HybridMinerAdapterError(
           "Hybrid Miner evidence is bound to another installation or network"
       )
   if type(offline_only) is not bool:
       raise HybridMinerAdapterError(
           "Hybrid native Miner execution boundary is invalid"
       )
   if type(continuous_mining) is not bool:
       raise HybridMinerAdapterError(
           "Hybrid continuous mining mode is invalid"
       )
   if continuous_mining and evidence_authorizer is not None:
       raise HybridMinerAdapterError(
           "continuous native Miner cannot be combined with bounded physical evidence runs"
       )
   if not (
       callable(getattr(broker_client, "status", None))
       and callable(getattr(broker_client, "issue_mining_authorization", None))
       and callable(getattr(broker_client, "consume_mining_authorization", None))
   ):
       raise HybridMinerAdapterError(
           "authenticated Hybrid mining authorization broker is unavailable"
       )

   effective_timeout = (
       0.0
       if readiness_timeout_seconds is None and offline_only
       else (None if readiness_timeout_seconds is None else float(readiness_timeout_seconds))
   )
   status = wait_for_hybrid_broker_readiness(
       broker_client=broker_client,
       configuration=configuration,
       timeout_seconds=effective_timeout,
       poll_interval_seconds=readiness_poll_interval_seconds,
       cancellation=readiness_cancellation,
       progress_callback=readiness_progress_callback,
   )
   if payout_address is not None and payout_address != status.payout_address:
       raise HybridMinerAdapterError(
           "payout address does not match authenticated broker readiness"
       )
   verified_payout = status.payout_address

   executable = configuration.resources["core_bin"] / "bitcoind.exe"
   worker = configuration.resources["miner_bin"] / "vaqyron_mining_worker.dll"
   yespower = configuration.resources["miner_bin"] / "vaqyron_yespower_bridge.dll"
   executable_evidence = None
   worker_evidence = None
   yespower_evidence = None
   for path in pre_start.verified_paths:
       normalized = str(path.path).casefold()
       if normalized == str(executable).casefold():
           executable_evidence = path
       elif normalized == str(worker).casefold():
           worker_evidence = path
       elif normalized == str(yespower).casefold():
           yespower_evidence = path
   if (
       executable_evidence is None
       or worker_evidence is None
       or yespower_evidence is None
   ):
       raise HybridMinerAdapterError(
           "Hybrid native runtime manifest is missing native image evidence"
       )
   from miner.native_worker_bridge import WORKER_DLL_SHA256, WORKER_DLL_SIZE
   from miner.yespower_bridge import DEFAULT_LIBRARY_SHA256, DEFAULT_LIBRARY_SIZE
   if (
      worker_evidence.sha256 is None
      or worker_evidence.sha256.casefold() != WORKER_DLL_SHA256.casefold()
      or worker_evidence.size != WORKER_DLL_SIZE
      or not str(worker_evidence.path).casefold()
      == str(worker).casefold()
      or type(worker_evidence.owner_sid) is not str
      or worker_evidence.owner_sid.casefold()
      != "s-1-5-18"
      or yespower_evidence.sha256 is None
      or yespower_evidence.sha256.casefold() != DEFAULT_LIBRARY_SHA256.casefold()
      or yespower_evidence.size != DEFAULT_LIBRARY_SIZE
      or not str(yespower_evidence.path).casefold()
      == str(yespower).casefold()
      or type(yespower_evidence.owner_sid) is not str
      or yespower_evidence.owner_sid.casefold()
      != "s-1-5-18"
   ):
      raise HybridMinerAdapterError(
          "Hybrid pre-start evidence does not match pinned native DLL identities"
      )

   datadir = configuration.resources["core_data"]
   cookie_path = datadir / "vaqyron-testnet" / ".cookie"
   credential_path = (
       configuration.resources["miner_credentials"] / "miner-rpc.credentials"
   )
   if (
       type(approved_peers) is not tuple
       or not approved_peers
       or any(type(peer) is not str for peer in approved_peers)
   ):
       approved_peers = configuration.approved_peers
   if approved_peers != configuration.approved_peers:
       raise HybridMinerAdapterError(
           "Miner peer configuration was modified outside authenticated network configuration"
       )
   if (
       authorization.authorization.approved_peers_sha256
       != approved_peers_sha256(configuration.approved_peers)
   ):
       raise HybridMinerAdapterError(
           "Miner peers do not match the signed installation authorization"
       )
   peer_config = ApprovedTestnetPeerConfig.from_strings(
       CHAIN_TYPE,
       approved_peers,
   )
   if peer_config.p2p_port != configuration.p2p_port:
       raise HybridMinerAdapterError(
           "Hybrid TESTNET peer port is not network-bound"
       )
   try:
       rpc_identity = CoreIdentityExpectation(
           executable=executable,
           executable_sha256=executable_evidence.sha256,
           datadir=datadir,
           core_owner_sid=configuration.core_service_sid,
           miner_cookie_reader_sid=configuration.miner_service_sid,
           rpc_port=configuration.rpc_port,
           executable_size=executable_evidence.size,
           profile=CoreRpcProfile.TESTNET_SUBMISSION,
           wallet_name=configuration.wallet_name,
           peer_config=peer_config,
           independent_route=isolated_credential_provider is None,
           rpc_credential_path=(
               credential_path
               if isolated_credential_provider is None
               else None
           ),
           runtime_profile="independent",
       )
   except (TypeError, ValueError) as exc:
       raise HybridMinerAdapterError(
           "Hybrid Miner RPC identity evidence is invalid"
       ) from exc

   if identity is None:
       try:
           identity = WindowsRpcIdentityVerifier(
               rpc_identity,
               cookie_path,
           )
       except Exception as exc:
           raise HybridMinerAdapterError(
               "Hybrid authenticated Miner RPC identity is unavailable"
           ) from exc
   if type(identity) is not WindowsRpcIdentityVerifier:
       raise HybridMinerAdapterError(
           "Hybrid Miner RPC identity provider is incomplete"
       )

   if rpc is None:
       if offline_only:
           raise HybridMinerAdapterError(
               "offline Hybrid composition requires an explicit controlled RPC provider"
           )
       try:
           rpc = LiveTestnetRpcClient(
               host=configuration.rpc_host,
               port=configuration.rpc_port,
               wallet_name=configuration.wallet_name,
               identity=identity,
               enabled=True,
               rpc_credential_path=str(credential_path),
               hybrid_peer_verifier=(
                   hybrid_peer_verifier
                   if hybrid_peer_verifier is not None
                   else runtime_verifier
               ),
               hybrid_configuration=configuration,
               hybrid_pre_start=pre_start,
               isolated_credential_provider=isolated_credential_provider,
               isolated_activation_session=isolated_activation_session,
           )
       except Exception as exc:
           raise HybridMinerAdapterError(
               "authenticated Hybrid Miner RPC provider is unavailable"
           ) from exc
   if type(rpc) is not LiveTestnetRpcClient:
       raise HybridMinerAdapterError(
           "Hybrid native RPC transport must be the authenticated live client"
       )
   if getattr(rpc, "_enabled", True) is not (False if offline_only else True):
       raise HybridMinerAdapterError(
           "Hybrid native RPC execution gate mismatch"
       )
   if getattr(rpc, "_wallet_name", None) != configuration.wallet_name:
       raise HybridMinerAdapterError(
           "Hybrid Miner RPC wallet identity mismatch"
       )
   if (
       isolated_credential_provider is not None
       and (
           getattr(rpc, "_isolated_credential_provider", None)
           is not isolated_credential_provider
           or getattr(rpc, "_isolated_activation_session", None)
           is not isolated_activation_session
       )
   ):
       raise HybridMinerAdapterError(
           "Hybrid Miner RPC isolated credentials are not bound to this run"
       )

   if digest_verifier is None:
       if offline_only:
           raise HybridMinerAdapterError(
               "offline Hybrid composition requires an explicit controlled digest provider"
           )
       try:
           digest_verifier = NativeYespowerVerifier(
               library_path=yespower,
               expected_miner_sid=configuration.miner_service_sid,
               approved_preloaded_directory=configuration.resources["python_runtime"],
           )
       except Exception as exc:
           raise HybridMinerAdapterError(
               "native Hybrid Yespower verifier is unavailable"
           ) from exc
   if type(digest_verifier) is not NativeYespowerVerifier:
       raise HybridMinerAdapterError(
           "native Hybrid Yespower verifier is incomplete"
       )
   if digest_verifier.reader_sid.casefold() != (
       configuration.miner_service_sid.casefold()
   ):
       raise HybridMinerAdapterError(
           "native Hybrid Yespower verifier SID mismatch"
       )

   if native_worker is None:
       if offline_only:
           raise HybridMinerAdapterError(
               "offline Hybrid composition requires an explicit controlled native worker"
           )
       try:
           native_worker = NativeWorkerBridge(
               worker,
               expected_directory=configuration.resources["miner_bin"],
               expected_miner_sid=configuration.miner_service_sid,
               approved_preloaded_directory=configuration.resources["python_runtime"],
           )
       except Exception as exc:
           raise HybridMinerAdapterError(
               "native Hybrid worker provider is unavailable"
           ) from exc
   if not callable(getattr(native_worker, "scan_job", None)):
       raise HybridMinerAdapterError(
           "native Hybrid worker provider is incomplete"
       )

   def require_native_binding(current_authorization):
       import os
       from miner.windows_native_image import require_retained_native_image
       from miner.windows_hybrid_verification import NativeProcessIdentity
       process = runtime_verifier.verify_service_host_process(
           configuration, pre_start, role="miner", process_id=os.getpid(),
       )
       if (type(process) is not NativeProcessIdentity
               or process.process_id != os.getpid()
               or process.process_id != current_authorization.process_id
               or process.creation_time != current_authorization.process_creation_time
               or process.user_sid.casefold() != current_authorization.service_sid.casefold()
               or current_authorization.service_sid.casefold()
               not in {sid.casefold() for sid in process.restricted_sids}):
           raise HybridMinerAdapterError("native mining SCM identity mismatch")
       require_retained_native_image(
           native_worker._library, worker,
           expected_sha256=worker_evidence.sha256, expected_size=worker_evidence.size,
       )
       require_retained_native_image(
           digest_verifier._library, yespower,
           expected_sha256=yespower_evidence.sha256, expected_size=yespower_evidence.size,
       )

   guard = HybridProductionMiningAuthorizationGuard(
       broker_client, configuration,
       native_binding=None if offline_only else require_native_binding,
   )
   physical_evidence_submitter = None
   physical_restart_submitter = None
   if evidence_authorizer is not None:
       from core.physical_mining_evidence import ProtectedPhysicalEvidenceAuthorizer
       if offline_only or type(evidence_authorizer) is not ProtectedPhysicalEvidenceAuthorizer:
           raise HybridMinerAdapterError("trusted physical evidence authorization is required")
       if evidence_authorizer.phase == "restart":
           physical_restart_submitter = lambda: evidence_authorizer.submit_restart(broker_client)
   if evidence_authorizer is not None and physical_restart_submitter is None:
       if host_sha256 is None:
           from core.physical_mining_evidence import read_trusted_host_sha256
           host_sha256 = read_trusted_host_sha256()
       if run_id is None:
           run_id = getattr(pre_start, "authorization_id", None)
       if transaction_id is None:
           transaction_id = getattr(authorization, "session_id", None)
       if not isinstance(run_id, str) or not len(run_id) == 32:
           raise HybridMinerAdapterError("physical evidence run identity is invalid")
       if not isinstance(transaction_id, str) or not transaction_id:
           raise HybridMinerAdapterError("physical evidence transaction identity is invalid")
       from core.physical_mining_evidence import (
           IndependentCoreMiningEvidenceVerifier,
           PhysicalMinerEvidenceSubmitter,
           PhysicalMiningEvidenceComposition,
           TrustedCoreRpcEvidenceReader,
           TrustedWalletCoinbaseReader,
       )
       rpc_reader = TrustedCoreRpcEvidenceReader(rpc)
       wallet_reader = TrustedWalletCoinbaseReader(rpc)
       core_verifier = IndependentCoreMiningEvidenceVerifier(
           rpc_reader, wallet_reader,
       )
       composition = PhysicalMiningEvidenceComposition(
           configuration=configuration,
           pre_start=pre_start,
           authorization_issuer=None,
           trust_boundary=None,
           yespower_verifier=digest_verifier,
           worker_verifier=native_worker,
           core_verifier=core_verifier,
           runtime_verifier=runtime_verifier,
           authorization=authorization,
           host_sha256=host_sha256,
           run_id=run_id,
           transaction_id=transaction_id,
       )
       physical_evidence_submitter = PhysicalMinerEvidenceSubmitter(
           composition,
           broker_client,
           evidence_authorizer,
           runtime_verifier=runtime_verifier,
           process_id=__import__("os").getpid(),
           authorization_provider=guard.current_authorization,
           native_binding=require_native_binding,
       )

   generation_cache = CachedGenerationToken()
   if current_generation is not None:
       if not callable(current_generation):
           raise HybridMinerAdapterError(
               "Hybrid native generation provider is invalid"
           )
       generation_cache.publish(current_generation())
   controller = MiningController(
       rpc=rpc,
       assembler=None,
       worker=None,
       verifier=CanonicalCandidateBlockVerifier(),
       current_generation=generation_cache,
       native_worker=native_worker,
       _native_submission_context=_NativeSubmissionContext(
           rpc,
           digest_verifier,
           configuration.miner_service_sid,
       ),
   )
   def _build_bounded_session():
       cycle_guard = (
           guard
           if not continuous_mining
           else HybridProductionMiningAuthorizationGuard(
               broker_client,
               configuration,
               native_binding=None if offline_only else require_native_binding,
           )
       )
       return NativeMiningSession(
           controller=controller,
           rpc=rpc,
           digest_verifier=digest_verifier,
           authorization=NativeSubmissionAuthorization(
               chain_type=CHAIN_TYPE,
               native_mining_enabled=True,
               block_submission_enabled=True,
           ),
           budget=NativeMiningBudget(
               max_total_attempts=max_total_attempts,
               max_runtime_seconds=max_runtime_seconds,
           ),
           payout_address=verified_payout,
           canonical_job_builder=prepare_native_job,
           generation_cache=generation_cache,
           retry_policy=retry_policy,
           event_sink=event_sink,
           production_authorization=cycle_guard,
           physical_evidence_submitter=physical_evidence_submitter,
           physical_restart_submitter=physical_restart_submitter,
       )

   try:
       if continuous_mining:
           # Validate one bounded session construction upfront so composition fails closed on invalid parameters.
           _build_bounded_session()
           session = _ContinuousHybridNativeMinerSession(
               _build_bounded_session,
               payout_address=verified_payout,
               max_attempts=max_total_attempts,
               max_runtime_seconds=max_runtime_seconds,
           )
       else:
           session = _build_bounded_session()
   except (TypeError, ValueError, OSError) as exc:
       raise HybridMinerAdapterError(
           "Hybrid native MiningSession composition failed"
       ) from exc
   def telemetry_call(method, params, *, wallet, deadline, cancellation):
       if params or (method, wallet) not in {
           ("getblockchaininfo", False), ("getmininginfo", False),
           ("getwalletinfo", True),
       }:
           raise ValueError("unsupported miner telemetry")
       return rpc._call(method, wallet=wallet, deadline=deadline, cancellation=cancellation)

   return HybridMinerComposition(
       network=configuration.network.name,
       session=session,
       telemetry_call=telemetry_call,
       core_owner_rpc_separate=True,
       miner_reader_rpc_separate=True,
   )


def compose_hybrid_testnet_miner(
    *,
    configuration,
    core_identity,
    activation,
    rpc,
    identity,
    digest_verifier,
    canonical_job_builder,
    offline_only: bool = True,
    production_authorization: HybridProductionMinerAuthorization | None = None,
) -> HybridMinerComposition:
    profile = require_activation_allowed("testnet")
    if getattr(configuration, "chain", None) != "vaqyron-testnet":
        raise HybridMinerAdapterError(
            "hybrid Miner composition requires VAQYRON TESTNET"
        )
    if offline_only:
        if production_authorization is not None:
            raise HybridMinerAdapterError(
                "offline composition cannot carry production authorization"
            )
        live_boundary = True
    else:
        if (
            type(production_authorization)
            is not HybridProductionMinerAuthorization
        ):
            raise HybridMinerAdapterError(
                "production Miner authorization is required"
            )
        live_boundary = False
    session = compose_independent_windows_testnet_miner(
        configuration=getattr(configuration, "runtime", configuration),
        core_identity=core_identity,
        activation=activation,
        rpc=rpc,
        identity=identity,
        digest_verifier=digest_verifier,
        canonical_job_builder=canonical_job_builder,
        offline_only=live_boundary,
    )
    return HybridMinerComposition(
        network=profile.chain_id,
        session=session,
        core_owner_rpc_separate=True,
        miner_reader_rpc_separate=True,
    )
