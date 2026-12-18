"""Role-specific composition adapters for hybrid Core and Miner services."""

from __future__ import annotations

import inspect
import re
import threading
import time
import math
from typing import Protocol

from config.hybrid_runtime import (
    HybridRuntimeConfiguration,
    is_supported_runtime_configuration,
)
from config.network_profiles import require_activation_allowed
from core.core_lifecycle_contract import (
    CoreLifecycleAction,
    CoreLifecycleAdapter,
    CoreOperationPermit,
    CoreProcessState,
    CoreStatus,
)
from core.hybrid_service_broker import (
    HybridBrokerError,
    HybridBrokerStatus,
)
from wallet.wallet_contract import (
    WalletCreationAuthorization,
    WalletReadyResult,
)


HYBRID_SERVICE_START_ORDER = ("core", "miner")
HYBRID_SERVICE_STOP_ORDER = ("miner", "core")


class HybridServiceComponentError(RuntimeError):
    pass


class WalletLifecycle(Protocol):
    def ensure_wallet(
        self,
        creation_authorization: WalletCreationAuthorization | None = None,
        *,
        cancellation=None,
        policy=None,
    ) -> WalletReadyResult: ...

    def verify_payout_status(self) -> dict: ...


class BrokerLifecycle(Protocol):
    @property
    def is_running(self) -> bool: ...

    def start(self) -> None: ...

    def stop(self) -> None: ...


class MinerLifecycle(Protocol):
    @property
    def is_running(self) -> bool: ...

    def start(self) -> None: ...

    def stop(self) -> None: ...


def _validate_permit(
    permit: CoreOperationPermit,
    configuration: HybridRuntimeConfiguration,
    authorization_id: str,
    action: CoreLifecycleAction,
) -> None:
    if (
        type(permit) is not CoreOperationPermit
        or permit.action is not action
        or permit.installation_id != configuration.installation_id
        or permit.authorization_id != authorization_id
    ):
        raise HybridServiceComponentError(
            "hybrid Core lifecycle permit is not authorized"
        )


def _wallet_ready_status(
    wallet: WalletLifecycle,
    *,
    core_status: CoreStatus | None = None,
) -> dict:
    verify = wallet.verify_payout_status
    if core_status is not None:
        try:
            params = inspect.signature(verify).parameters
        except (TypeError, ValueError):
            params = {}
        if "core_status" in params:
            status = verify(core_status=core_status)
        else:
            status = verify()
    else:
        status = verify()
    if (
        type(status) is not dict
        or set(status) != {
            "wallet_ready",
            "payout_address",
            "backup_verified",
        }
        or type(status["wallet_ready"]) is not bool
        or type(status["payout_address"]) not in (str, type(None))
        or type(status["backup_verified"]) is not bool
        or (
            status["wallet_ready"]
            and not status["payout_address"]
        )
    ):
        raise HybridServiceComponentError(
            "hybrid wallet readiness evidence is malformed"
        )
    return status


class HybridCoreServiceComponent:
    role = "core"

    def __init__(
        self,
        configuration: HybridRuntimeConfiguration,
        *,
        core: CoreLifecycleAdapter,
        wallet: WalletLifecycle,
        wallet_authorization: WalletCreationAuthorization,
        installation_authorization_id: str,
        start_permit: CoreOperationPermit,
        stop_permit: CoreOperationPermit,
    ):
        if (
            not is_supported_runtime_configuration(configuration)
            or not callable(getattr(core, "start_for_wallet", None))
            or not callable(getattr(core, "status", None))
            or not callable(getattr(core, "stop", None))
            or not callable(getattr(wallet, "ensure_wallet", None))
            or not callable(getattr(wallet, "verify_payout_status", None))
            or type(wallet_authorization) is not WalletCreationAuthorization
            or type(installation_authorization_id) is not str
            or re.fullmatch(r"[A-Za-z0-9._-]{1,128}", installation_authorization_id)
            is None
        ):
            raise HybridServiceComponentError(
                "hybrid Core service dependencies are incomplete"
            )
        require_activation_allowed(configuration.network.name)
        _validate_permit(
            start_permit,
            configuration,
            installation_authorization_id,
            CoreLifecycleAction.START,
        )
        _validate_permit(
            stop_permit,
            configuration,
            installation_authorization_id,
            CoreLifecycleAction.STOP,
        )
        self.configuration = configuration
        self.installation_authorization_id = installation_authorization_id
        self._core = core
        self._wallet = wallet
        self._wallet_authorization = wallet_authorization
        self._start_permit = start_permit
        self._stop_permit = stop_permit
        self._broker: BrokerLifecycle | None = None
        self._core_start_attempted = False
        self._broker_start_attempted = False
        self._last_core_exit_code: int | None = None
        self._last_recovery_evidence: str | None = None
        self._broker_status_lock = threading.Lock()
        self._broker_status_generation = 0
        self._broker_status_inflight: threading.Event | None = None
        self._broker_status_cache: tuple[float, int, tuple[int, int], HybridBrokerStatus] | None = None
        self._broker_status_cache_ttl = 1.0

    def _invalidate_broker_status_cache(self) -> None:
        with self._broker_status_lock:
            self._broker_status_generation += 1
            self._broker_status_cache = None

    def _core_identity_matches(self, expected_identity: tuple[int, int]) -> bool:
        expected_pid, expected_ctime = expected_identity
        if (
            type(expected_pid) is not int
            or expected_pid <= 0
            or type(expected_ctime) is not int
            or expected_ctime <= 0
        ):
            return False
        check_running = getattr(self._core, "process_running", None)
        if callable(check_running) and check_running() is not True:
            return False
        get_ident = getattr(self._core, "current_identity", None)
        if callable(get_ident):
            return get_ident() == expected_identity
        wallet_ident = getattr(self._wallet, "_verified_core_identity", None)
        if wallet_ident is not None and wallet_ident != expected_identity:
            return False
        transport = getattr(getattr(self._wallet, "_rpc", None), "_transport", None)
        api = getattr(getattr(transport, "_verifier", None), "_api", None)
        query_ctime = getattr(api, "query_process_creation_time", None)
        if callable(query_ctime):
            try:
                return query_ctime(expected_pid) == expected_ctime
            except Exception:
                return False
        return False

    def _resolve_broker_status_deadline(self, deadline: float | None) -> float:
        limits: list[float] = []
        now_mono = time.monotonic()
        if deadline is not None:
            limits.append(float(deadline) - now_mono)
        try:
            from wallet.hybrid_wallet_rpc_transport import HybridWalletRpcTransport
            scope = HybridWalletRpcTransport._active_deadline_scope()
        except Exception:
            scope = None
        if scope is not None:
            limits.append(float(scope[0]) - float(scope[1]()))
        if not limits:
            return now_mono + 10.0
        return now_mono + min(limits)

    def attach_broker(self, broker: BrokerLifecycle) -> None:
        if (
            self._broker is not None
            or not callable(getattr(broker, "start", None))
            or not callable(getattr(broker, "stop", None))
            or not hasattr(broker, "is_running")
        ):
            raise HybridServiceComponentError(
                "hybrid broker lifecycle cannot be attached"
            )
        self._broker = broker

    def broker_status(
        self,
        *,
        deadline: float | None = None,
        cancellation=None,
    ) -> HybridBrokerStatus:
        effective_deadline = self._resolve_broker_status_deadline(deadline)
        attempts = 0
        while True:
            if cancellation is not None and cancellation.is_set():
                raise HybridServiceComponentError("hybrid broker status cancelled")
            rem = effective_deadline - time.monotonic()
            if rem <= 0.0:
                raise TimeoutError("hybrid broker status deadline expired")
            if attempts >= 4:
                raise TimeoutError("hybrid broker status contention limit exceeded")
            attempts += 1

            acquired = self._broker_status_lock.acquire(timeout=max(0.001, rem))
            if not acquired:
                raise TimeoutError("hybrid broker status lock deadline expired")
            try:
                if cancellation is not None and cancellation.is_set():
                    raise HybridServiceComponentError("hybrid broker status cancelled")
                now_mono = time.monotonic()
                if now_mono >= effective_deadline:
                    raise TimeoutError("hybrid broker status deadline expired")
                cached = self._broker_status_cache
                current_gen = self._broker_status_generation
                cached_candidate = None
                if (
                    cached is not None
                    and cached[1] == current_gen
                    and (now_mono - cached[0]) <= self._broker_status_cache_ttl
                ):
                    cached_candidate = cached
                    inflight = None
                    is_leader = False
                    start_gen = current_gen
                else:
                    inflight = self._broker_status_inflight
                    if inflight is None or inflight.is_set():
                        inflight = threading.Event()
                        self._broker_status_inflight = inflight
                        start_gen = current_gen
                        is_leader = True
                    else:
                        start_gen = current_gen
                        is_leader = False
            finally:
                self._broker_status_lock.release()

            if cached_candidate is not None:
                _, cached_gen, cached_identity, cached_status = cached_candidate
                if self._core_identity_matches(cached_identity):
                    recheck_rem = effective_deadline - time.monotonic()
                    if recheck_rem <= 0.0:
                        raise TimeoutError("hybrid broker status deadline expired")
                    if not self._broker_status_lock.acquire(timeout=max(0.001, recheck_rem)):
                        raise TimeoutError("hybrid broker status lock deadline expired")
                    try:
                        if cancellation is not None and cancellation.is_set():
                            raise HybridServiceComponentError("hybrid broker status cancelled")
                        if time.monotonic() >= effective_deadline:
                            raise TimeoutError("hybrid broker status deadline expired")
                        if (
                            self._broker_status_generation == cached_gen
                            and self._broker_status_cache is cached_candidate
                        ):
                            return cached_status
                    finally:
                        self._broker_status_lock.release()
                inv_rem = effective_deadline - time.monotonic()
                if inv_rem <= 0.0:
                    raise TimeoutError("hybrid broker status deadline expired")
                if not self._broker_status_lock.acquire(timeout=max(0.001, inv_rem)):
                    raise TimeoutError("hybrid broker status lock deadline expired")
                try:
                    self._broker_status_generation += 1
                    self._broker_status_cache = None
                finally:
                    self._broker_status_lock.release()
                continue

            if not is_leader:
                while not inflight.is_set():
                    if cancellation is not None and cancellation.is_set():
                        raise HybridServiceComponentError("hybrid broker status cancelled")
                    wait_rem = effective_deadline - time.monotonic()
                    if wait_rem <= 0.0:
                        raise TimeoutError("hybrid broker status wait deadline expired")
                    if inflight.wait(timeout=min(0.05, wait_rem)):
                        break
                continue

            try:
                if cancellation is not None and cancellation.is_set():
                    raise HybridServiceComponentError("hybrid broker status cancelled")
                if time.monotonic() >= effective_deadline:
                    raise TimeoutError("hybrid broker status deadline expired")
                core_status = self._core.status()
                if type(core_status) is not CoreStatus:
                    raise HybridServiceComponentError(
                        "hybrid Core status evidence is malformed"
                    )
                if cancellation is not None and cancellation.is_set():
                    raise HybridServiceComponentError("hybrid broker status cancelled")
                if time.monotonic() >= effective_deadline:
                    raise TimeoutError("hybrid broker status deadline expired")
                wallet_status = _wallet_ready_status(self._wallet, core_status=core_status)
                if wallet_status["wallet_ready"] is True:
                    if (
                        wallet_status["backup_verified"] is not True
                        or not isinstance(wallet_status["payout_address"], str)
                        or not wallet_status["payout_address"]
                    ):
                        raise HybridServiceComponentError(
                            "hybrid wallet payout readiness evidence is incomplete"
                        )
                status = HybridBrokerStatus(
                    installation_id=self.configuration.installation_id,
                    network=self.configuration.network.name,
                    genesis=self.configuration.network.genesis_hash,
                    core_ready=core_status.ready_for_wallet,
                    wallet_ready=wallet_status["wallet_ready"],
                    synchronized=core_status.synchronized,
                    observed_at=time.time(),
                    payout_ready=(
                        wallet_status["wallet_ready"]
                        and wallet_status["backup_verified"]
                        and isinstance(wallet_status["payout_address"], str)
                        and bool(wallet_status["payout_address"])
                    ),
                    payout_address=wallet_status["payout_address"],
                )
                core_identity = (core_status.pid, core_status.creation_time)
                valid_identity = (
                    type(core_status.pid) is int
                    and core_status.pid > 0
                    and type(core_status.creation_time) is int
                    and core_status.creation_time > 0
                )
                if cancellation is not None and cancellation.is_set():
                    raise HybridServiceComponentError("hybrid broker status cancelled")
                pub_rem = effective_deadline - time.monotonic()
                if pub_rem <= 0.0:
                    raise TimeoutError("hybrid broker status deadline expired")
                if not self._broker_status_lock.acquire(timeout=max(0.001, pub_rem)):
                    raise TimeoutError("hybrid broker status lock deadline expired")
                try:
                    if cancellation is not None and cancellation.is_set():
                        raise HybridServiceComponentError("hybrid broker status cancelled")
                    if time.monotonic() >= effective_deadline:
                        raise TimeoutError("hybrid broker status deadline expired")
                    if self._broker_status_generation != start_gen:
                        self._broker_status_cache = None
                        raise HybridServiceComponentError(
                            "hybrid broker status invalidated during collection"
                        )
                    if (
                        status.core_ready
                        and status.wallet_ready
                        and status.payout_ready
                        and valid_identity
                    ):
                        self._broker_status_cache = (
                            time.monotonic(),
                            start_gen,
                            core_identity,
                            status,
                        )
                    else:
                        self._broker_status_cache = None
                finally:
                    self._broker_status_lock.release()
                if cancellation is not None and cancellation.is_set():
                    raise HybridServiceComponentError("hybrid broker status cancelled")
                if time.monotonic() >= effective_deadline:
                    raise TimeoutError("hybrid broker status deadline expired")
                return status
            finally:
                fin_acquired = self._broker_status_lock.acquire(timeout=0.5)
                try:
                    if fin_acquired and self._broker_status_inflight is inflight:
                        self._broker_status_inflight = None
                finally:
                    if fin_acquired:
                        self._broker_status_lock.release()
                    inflight.set()

    @property
    def server_running(self) -> bool:
        check = getattr(self._core, "process_running", None)
        if callable(check):
            process_running = check()
        else:
            core_status = self._core.status()
            if type(core_status) is not CoreStatus:
                raise HybridServiceComponentError(
                    "hybrid Core process ownership evidence is malformed"
                )
            process_running = core_status.process_running
        broker = self._broker
        broker_running = False if broker is None else broker.is_running
        if (
            type(process_running) is not bool
            or type(broker_running) is not bool
        ):
            raise HybridServiceComponentError(
                "hybrid Core process ownership evidence is malformed"
            )
        return process_running or broker_running

    def readiness_probe(self) -> bool:
        broker = self._require_broker()
        core_status = self._core.status()
        wallet_status = _wallet_ready_status(self._wallet, core_status=core_status)
        broker_running = broker.is_running
        if (
            type(core_status) is not CoreStatus
            or type(broker_running) is not bool
        ):
            raise HybridServiceComponentError(
                "hybrid Core service readiness evidence is malformed"
            )
        return (
            core_status.ready_for_wallet
            and wallet_status["wallet_ready"]
            and broker_running
        )

    def start_server(self) -> bool:
        return self.start_server_with_cancellation(None)

    def start_server_with_cancellation(self, cancellation) -> bool:
        if cancellation is not None and not callable(
            getattr(cancellation, "is_set", None)
        ):
            raise HybridServiceComponentError(
                "hybrid Core startup cancellation boundary is invalid"
            )
        self._invalidate_broker_status_cache()
        self._require_broker()
        self._core_start_attempted = True
        core_status = self._core.start_for_wallet(
            self._start_permit,
            cancellation=cancellation,
        )
        if (
            type(core_status) is not CoreStatus
            or not core_status.ready_for_wallet
        ):
            raise HybridServiceComponentError(
                "hybrid Core did not reach verified wallet readiness"
            )
        wallet_result = self._wallet.ensure_wallet(
            self._wallet_authorization,
            cancellation=cancellation,
        )
        if (
            type(wallet_result) is not WalletReadyResult
            or wallet_result.payout_verified is not True
        ):
            raise HybridServiceComponentError(
                "hybrid wallet preparation did not produce verified readiness"
            )
        if cancellation is not None and cancellation.is_set():
            raise HybridServiceComponentError(
                "hybrid Core startup cancelled before broker activation"
            )
        broker = self._require_broker()
        self._broker_start_attempted = True
        broker.start()
        if broker.is_running is not True:
            raise HybridServiceComponentError(
                "hybrid broker failed to enter its serving state"
            )
        return True

    @property
    def last_exit_code(self) -> int | None:
        return self._last_core_exit_code

    def stop_server(self) -> bool:
        self._invalidate_broker_status_cache()
        failures = []
        broker = self._broker
        if self._broker_start_attempted and broker is not None:
            try:
                broker.stop()
                self._broker_start_attempted = False
            except Exception as exc:
                failures.append(exc)
        if self._core_start_attempted:
            try:
                status = self._core.stop(self._stop_permit)
                if (
                    type(status) is not CoreStatus
                    or status.process_running
                    or status.process_state is not CoreProcessState.ABSENT
                ):
                    raise HybridServiceComponentError(
                        "hybrid Core stop did not verify process absence"
                    )
                if (
                    status.process_exit_code is not None
                    and (
                        type(status.process_exit_code) is not int
                        or not 0 <= status.process_exit_code <= 0xFFFFFFFF
                    )
                ):
                    raise HybridServiceComponentError(
                        "hybrid Core exit-code evidence is malformed"
                    )
                self._last_core_exit_code = status.process_exit_code
                self._core_start_attempted = False
            except Exception as exc:
                failures.append(exc)
        if failures:
            raise ExceptionGroup(
                "hybrid Core service cleanup failed",
                failures,
            )
        return True

    @property
    def cleanup_recovery_evidence(self) -> str | None:
        return self._last_recovery_evidence

    def cleanup_recovery_probe(self) -> bool:
        broker = self._broker
        if broker is not None:
            broker_running = broker.is_running
            if type(broker_running) is not bool:
                raise HybridServiceComponentError(
                    "hybrid broker cleanup identity is malformed"
                )
            if broker_running:
                self._last_recovery_evidence = "broker_thread=alive"
                return False
        core_status = self._core.status()
        if type(core_status) is not CoreStatus:
            raise HybridServiceComponentError(
                "hybrid Core cleanup identity is malformed"
            )
        self._last_recovery_evidence = (
            f"core_state={getattr(core_status.process_state, 'value', 'unknown')} "
            f"pid={core_status.pid} creation_time={core_status.creation_time} "
            f"exit_code={core_status.process_exit_code}"
        )
        if (
            core_status.process_running is not False
            or core_status.process_state is not CoreProcessState.ABSENT
        ):
            return False
        if (
            core_status.process_exit_code is not None
            and (
                type(core_status.process_exit_code) is not int
                or not 0 <= core_status.process_exit_code <= 0xFFFFFFFF
            )
        ):
            raise HybridServiceComponentError(
                "hybrid Core recovery exit-code evidence is malformed"
            )
        if self._core_start_attempted:
            verify = getattr(self._core, "verify_absent_shutdown", None)
            if not callable(verify):
                self._last_recovery_evidence = "core_verified_shutdown_unavailable"
                return False
            confirmed = verify(self._stop_permit)
            if type(confirmed) is not CoreStatus or confirmed != core_status:
                self._last_recovery_evidence = "core_verified_shutdown_changed"
                return False
        self._last_core_exit_code = core_status.process_exit_code
        self._core_start_attempted = False
        self._broker_start_attempted = False
        return True

    def _require_broker(self) -> BrokerLifecycle:
        if self._broker is None:
            raise HybridBrokerError(
                "hybrid Core service broker is not composed"
            )
        return self._broker


class HybridMinerServiceComponent:
    role = "miner"

    def __init__(
        self,
        configuration: HybridRuntimeConfiguration,
        *,
        broker_client,
        miner: MinerLifecycle,
        installation_authorization_id: str,
    ):
        if (
            not is_supported_runtime_configuration(configuration)
            or not callable(getattr(broker_client, "status", None))
            or not callable(getattr(miner, "start", None))
            or not callable(getattr(miner, "stop", None))
            or not hasattr(miner, "is_running")
            or type(installation_authorization_id) is not str
            or re.fullmatch(r"[A-Za-z0-9._-]{1,128}", installation_authorization_id)
            is None
        ):
            raise HybridServiceComponentError(
                "hybrid Miner service dependencies are incomplete"
            )
        require_activation_allowed(configuration.network.name)
        self.configuration = configuration
        self.installation_authorization_id = installation_authorization_id
        self._broker_client = broker_client
        self._miner = miner
        self._start_attempted = False
        self._last_recovery_evidence: str | None = None

    @property
    def server_running(self) -> bool:
        probe = getattr(self._miner, "cleanup_recovery_probe", None)
        if callable(probe):
            complete = probe()
            if type(complete) is not bool:
                raise HybridServiceComponentError(
                    "hybrid Miner cleanup identity is malformed"
                )
            return not complete
        running = self._miner.is_running
        if type(running) is not bool:
            raise HybridServiceComponentError(
                "hybrid Miner running state is malformed"
            )
        return running

    def readiness_probe(self) -> bool:
        status = self._broker_client.status()
        if (
            type(status) is not HybridBrokerStatus
            or status.installation_id != self.configuration.installation_id
            or status.network != self.configuration.network.name
            or status.genesis != self.configuration.network.genesis_hash
        ):
            raise HybridServiceComponentError(
                "hybrid Core broker is bound to another installation"
            )
        if (
            type(status.observed_at) not in (int, float)
            or not math.isfinite(float(status.observed_at))
            or abs(time.time() - float(status.observed_at)) > 30.0
        ):
            raise HybridServiceComponentError(
                "hybrid broker status snapshot is stale"
            )
        running = self._miner.is_running
        if type(running) is not bool:
            raise HybridServiceComponentError(
                "hybrid Miner running state is malformed"
            )
        return (
            running
            and status.core_ready
            and status.wallet_ready
            and status.synchronized
            and status.payout_ready
            and isinstance(status.payout_address, str)
            and bool(status.payout_address)
        )

    def start_server(self) -> bool:
        status = self._broker_client.status()
        if (
            type(status) is not HybridBrokerStatus
            or status.installation_id != self.configuration.installation_id
            or status.network != self.configuration.network.name
            or status.genesis != self.configuration.network.genesis_hash
            or status.core_ready is not True
            or status.wallet_ready is not True
            or status.synchronized is not True
            or status.payout_ready is not True
            or not isinstance(status.payout_address, str)
            or not status.payout_address
        ):
            raise HybridServiceComponentError(
                "hybrid Core, wallet, or chain is not ready for mining"
            )
        if (
            type(status.observed_at) not in (int, float)
            or not math.isfinite(float(status.observed_at))
            or abs(time.time() - float(status.observed_at)) > 30.0
        ):
            raise HybridServiceComponentError(
                "hybrid broker status snapshot is stale"
            )
        self._start_attempted = True
        prime = getattr(self._miner, "prime_readiness", None)
        if callable(prime):
            prime(status)
        self._miner.start()
        if self._miner.is_running is not True:
            raise HybridServiceComponentError(
                "hybrid Miner did not enter its running state"
            )
        return True

    def stop_server(self) -> bool:
        if self._start_attempted:
            self._miner.stop()
            self._start_attempted = False
        return True

    @property
    def cleanup_recovery_evidence(self) -> str | None:
        return self._last_recovery_evidence

    def cleanup_recovery_probe(self) -> bool:
        if not self._start_attempted:
            return True
        probe = getattr(self._miner, "cleanup_recovery_probe", None)
        if not callable(probe):
            self._last_recovery_evidence = "native_thread_identity=unavailable"
            return False
        complete = probe()
        if type(complete) is not bool:
            raise HybridServiceComponentError(
                "hybrid Miner cleanup identity is malformed"
            )
        if complete:
            self._start_attempted = False
            self._last_recovery_evidence = (
                "native_thread_identity=verified_absent"
            )
        else:
            self._last_recovery_evidence = (
                "native_thread_identity=still_active"
            )
        return complete
