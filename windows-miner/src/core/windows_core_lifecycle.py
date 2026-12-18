from __future__ import annotations

import re
import time
from pathlib import PureWindowsPath
from typing import Callable, Protocol

from core.core_lifecycle_contract import (
    CoreLifecycleError,
    CoreLifecycleAction,
    CoreLifecycleExpectation,
    CoreOperation,
    SynchronizationPolicy,
    CoreOperationPermit,
    CoreBrokerResponse,
    CoreProcessSnapshot,
    CoreProcessState,
    CoreStatus,
)
from config.service_sid import calculate_service_sid
from miner.foundation import CHAIN_TYPE, GENESIS_HASH


_SID_RE = re.compile(r"^S-1-5-21-(?:\d+-){2}\d+-\d+$", re.IGNORECASE)
_INSTALLATION_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)
_ALLOWED_PROFILES = frozenset(
    {
        "testnet-submission",
        "c2-node1-testnet-core-shutdown-v1",
    }
)


class CoreOwnerBrokerDisabledError(CoreLifecycleError):
    pass


class ForeignCoreProcessError(CoreLifecycleError):
    pass


class CoreReadinessError(CoreLifecycleError):
    pass


class CoreOwnerBroker(Protocol):
    def request(
        self,
        operation: CoreOperation,
        installation_id: str,
        *,
        process_observer=None,
    ) -> CoreBrokerResponse: ...


class CoreIdentityVerifier(Protocol):
    def verify(
        self,
        snapshot: CoreProcessSnapshot,
        expectation: CoreLifecycleExpectation,
    ) -> bool: ...


class DisabledCoreOwnerBroker:
    """Production boundary stays unavailable until a broker transport is approved."""

    def request(
        self,
        operation: CoreOperation,
        installation_id: str,
        *,
        process_observer=None,
    ) -> CoreBrokerResponse:
        raise CoreOwnerBrokerDisabledError(
            "CoreOwner broker transport is disabled; no service or IPC endpoint is registered"
        )


def validate_expectation(expectation: CoreLifecycleExpectation) -> None:
    if type(expectation) is not CoreLifecycleExpectation:
        raise CoreLifecycleError("trusted Core installation expectation is required")
    if (
        not isinstance(expectation.installation_id, str)
        or not _INSTALLATION_ID_RE.fullmatch(expectation.installation_id)
        or not isinstance(expectation.core_owner_sid, str)
        or not (
            _SID_RE.fullmatch(expectation.core_owner_sid)
            or (
                expectation.profile_id == 'testnet-submission'
                and expectation.core_owner_sid.casefold()
                == calculate_service_sid('VAQYRON-Testnet-Core').casefold()
            )
        )
        or not isinstance(expectation.profile_id, str)
        or expectation.profile_id not in _ALLOWED_PROFILES
        or not isinstance(expectation.chain, str)
        or expectation.chain != CHAIN_TYPE
        or not isinstance(expectation.genesis, str)
        or not _SHA256_RE.fullmatch(expectation.genesis)
        or expectation.genesis.casefold() != GENESIS_HASH.casefold()
        or not isinstance(expectation.executable_sha256, str)
        or not _SHA256_RE.fullmatch(expectation.executable_sha256)
        or not isinstance(expectation.command_line_sha256, str)
        or not _SHA256_RE.fullmatch(expectation.command_line_sha256)
        or type(expectation.executable_size) is not int
        or expectation.executable_size <= 0
        or not isinstance(expectation.wallet_name, str)
        or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", expectation.wallet_name)
        or type(expectation.startup_timeout_seconds) not in (int, float)
        or not 0 < expectation.startup_timeout_seconds <= 300
        or type(expectation.stop_timeout_seconds) not in (int, float)
        or not 0 < expectation.stop_timeout_seconds <= 120
        or not isinstance(expectation.executable_path, str)
    ):
        raise CoreLifecycleError("Core lifecycle expectation is invalid")

    executable = PureWindowsPath(expectation.executable_path)
    if (
        not executable.is_absolute()
        or executable.drive.startswith("\\\\")
        or ".." in executable.parts
        or expectation.executable_path.startswith(
            ("\\\\", "\\\\?\\", "\\\\.\\", "\\??\\")
        )
    ):
        raise CoreLifecycleError("Core executable path is not a trusted local path")


def _normalized_path(value: str) -> str:
    return str(PureWindowsPath(value)).replace("/", "\\").casefold().rstrip("\\")


class WindowsCoreLifecycleAdapter:
    """Typed lifecycle state machine; native token transition is delegated to a broker."""

    def __init__(
        self,
        expectation: CoreLifecycleExpectation,
        broker: CoreOwnerBroker,
        *,
        identity_verifier: CoreIdentityVerifier,
        installation_identity_verifier: Callable[
            [CoreLifecycleExpectation], bool
        ],
        trust_verifier: Callable[[CoreLifecycleExpectation], bool],
        authorization_verifier: Callable[[CoreOperationPermit], bool],
        monotonic: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        poll_interval_seconds: float = 0.1,
    ) -> None:
        validate_expectation(expectation)
        if (
            not callable(getattr(broker, "request", None))
            or not callable(getattr(identity_verifier, "verify", None))
            or not callable(installation_identity_verifier)
            or not callable(trust_verifier)
            or not callable(authorization_verifier)
            or type(poll_interval_seconds) not in (int, float)
            or not 0 < poll_interval_seconds <= 5
        ):
            raise CoreLifecycleError("Core lifecycle providers are incomplete")
        self._expectation = expectation
        self._broker = broker
        self._identity_verifier = identity_verifier
        self._installation_identity_verifier = installation_identity_verifier
        self._trust_verifier = trust_verifier
        self._authorization_verifier = authorization_verifier
        self._monotonic = monotonic
        self._sleep = sleep
        self._poll_interval = float(poll_interval_seconds)

    def status(self) -> CoreStatus:
        self._require_trust()
        snapshot = self._request_snapshot(CoreOperation.STATUS)
        if snapshot.state is CoreProcessState.ABSENT:
            return CoreStatus(
                False,
                False,
                False,
                False,
                False,
                process_state=CoreProcessState.ABSENT,
                process_exit_code=snapshot.exit_code,
            )
        self._validate_running_snapshot(snapshot)
        return CoreStatus(
            process_running=True,
            rpc_available=snapshot.rpc_available,
            chain_identity_verified=snapshot.chain == self._expectation.chain,
            genesis_verified=snapshot.genesis == self._expectation.genesis,
            synchronized=snapshot.synchronized,
            pid=snapshot.pid,
            creation_time=snapshot.creation_time,
            owner_sid=snapshot.owner_sid,
            profile_id=snapshot.profile_id,
            process_state=snapshot.state,
            rpc_failure_transient=snapshot.rpc_failure_transient,
        )

    def process_running(self) -> bool:
        self._require_trust()
        check = getattr(self._broker, "process_running", None)
        if callable(check):
            running = check(self._expectation.installation_id)
            if type(running) is not bool:
                raise CoreLifecycleError("Core process liveness evidence is invalid")
            return running
        return self.status().process_running

    def start(self, permit: CoreOperationPermit) -> CoreStatus:
        self._authorize(permit, CoreLifecycleAction.START)
        current = self.status()
        if current.process_running:
            if current.process_state is CoreProcessState.STOPPING:
                self._wait_until_absent()
                self._request(CoreOperation.START)
                return self._wait_until_ready()
            if not current.ready_for_mining:
                return self._wait_until_ready()
            return current

        self._request(CoreOperation.START)
        return self._wait_until_ready()

    def start_for_wallet(
        self,
        permit: CoreOperationPermit,
        *,
        cancellation=None,
        policy=None,
        process_observer: Callable[[CoreStatus, bool], None] | None = None,
    ) -> CoreStatus:
        self._authorize(permit, CoreLifecycleAction.START)
        if cancellation is not None and not hasattr(cancellation, "is_set"):
            raise CoreReadinessError("session cancellation boundary is invalid")
        if cancellation is not None and cancellation.is_set():
            raise CoreReadinessError("Core wallet startup cancelled")
        current = self.status()
        if cancellation is not None and cancellation.is_set():
            raise CoreReadinessError("Core wallet startup cancelled")

        if current.process_running:
            if process_observer is not None:
                process_observer(current, False)
            if current.process_state is CoreProcessState.STOPPING:
                self._wait_until_absent(cancellation=cancellation)
                self._start_at_trusted_boundary(
                    process_observer,
                    cancellation=cancellation,
                )
            elif current.ready_for_wallet:
                if cancellation is not None and cancellation.is_set():
                    raise CoreReadinessError("Core wallet startup cancelled")
                return current
        else:
            self._start_at_trusted_boundary(
                process_observer,
                cancellation=cancellation,
            )

        deadline = self._monotonic() + float(
            self._expectation.startup_timeout_seconds
        )

        while self._monotonic() < deadline:
            if cancellation is not None and cancellation.is_set():
                raise CoreReadinessError("Core wallet startup cancelled")
            current = self.status()
            if current.ready_for_wallet:
                return current
            self._sleep(self._poll_interval)

        raise CoreReadinessError(
            "Core wallet readiness timed out"
        )

    def _start_at_trusted_boundary(
        self,
        process_observer: Callable[[CoreStatus, bool], None] | None,
        *,
        cancellation=None,
    ) -> None:
        if cancellation is not None and cancellation.is_set():
            raise CoreReadinessError("Core wallet startup cancelled")

        observed_start = False

        def observe_start(
            snapshot: CoreProcessSnapshot,
            started: bool,
        ) -> None:
            nonlocal observed_start
            if (
                type(snapshot) is not CoreProcessSnapshot
                or type(started) is not bool
                or snapshot.state not in (
                    CoreProcessState.RUNNING,
                    CoreProcessState.STOPPING,
                )
                or type(snapshot.pid) is not int
                or snapshot.pid <= 0
                or type(snapshot.creation_time) is not int
                or snapshot.creation_time <= 0
            ):
                raise CoreLifecycleError(
                    "Core process-start boundary returned an invalid identity"
                )
            if process_observer is not None:
                process_observer(self._status_from_snapshot(snapshot), started)
                observed_start = True

        response = self._request(
            CoreOperation.START,
            process_observer=(
                observe_start if process_observer is not None else None
            ),
        )
        snapshot = response.snapshot
        if snapshot.state is CoreProcessState.ABSENT:
            return
        self._validate_running_snapshot(snapshot)
        if process_observer is not None and not observed_start:
            process_observer(
                self._status_from_snapshot(snapshot),
                response.process_started,
            )

    def _status_from_snapshot(
        self,
        snapshot: CoreProcessSnapshot,
    ) -> CoreStatus:
        return CoreStatus(
            process_running=True,
            rpc_available=snapshot.rpc_available,
            chain_identity_verified=snapshot.chain == self._expectation.chain,
            genesis_verified=snapshot.genesis == self._expectation.genesis,
            synchronized=snapshot.synchronized,
            pid=snapshot.pid,
            creation_time=snapshot.creation_time,
            owner_sid=snapshot.owner_sid,
            profile_id=snapshot.profile_id,
            process_state=snapshot.state,
            process_exit_code=snapshot.exit_code,
            rpc_failure_transient=snapshot.rpc_failure_transient,
        )

    def wait_until_synchronized(
        self,
        permit: CoreOperationPermit,
        *,
        cancellation=None,
        policy: SynchronizationPolicy | None = None,
    ) -> CoreStatus:
        self._authorize(permit, CoreLifecycleAction.START)
        if cancellation is not None and not hasattr(cancellation, "is_set"):
            raise CoreReadinessError("synchronization cancellation is invalid")
        if policy is None:
            policy = SynchronizationPolicy()
        if type(policy) is not SynchronizationPolicy:
            raise CoreReadinessError("synchronization policy is invalid")
        timeout = float(policy.timeout_seconds)
        poll_interval = float(policy.poll_interval_seconds)
        deadline = self._monotonic() + timeout
        while self._monotonic() < deadline:
            if cancellation is not None and cancellation.is_set():
                raise CoreReadinessError("synchronization wait cancelled")
            current = self.status()
            if (
                current.process_running
                and current.ready_for_mining
            ):
                return current
            self._sleep(poll_interval)
        raise CoreReadinessError("Core blockchain synchronization timed out")

    def stop(self, permit: CoreOperationPermit) -> CoreStatus:
        self._authorize(permit, CoreLifecycleAction.STOP)
        current = self.status()
        if not current.process_running:
            if callable(getattr(self._broker, "verify_absent_shutdown", None)):
                return self.verify_absent_shutdown(permit)
            return current

        before = (current.pid, current.creation_time)
        if current.process_state is not CoreProcessState.STOPPING:
            latest = self.status()
            if not latest.process_running or (latest.pid, latest.creation_time) != before:
                raise ForeignCoreProcessError(
                    "Core process identity changed before graceful shutdown"
                )
            stop_response = self._request(CoreOperation.STOP)
            if stop_response.authenticated_stop_accepted is not True:
                raise CoreLifecycleError(
                    "broker did not confirm authenticated graceful shutdown"
                )
            self._validate_stop_response(stop_response, before)
        absent = self._wait_until_absent()
        if callable(getattr(self._broker, "verify_absent_shutdown", None)):
            return self.verify_absent_shutdown(permit)
        return absent

    def verify_absent_shutdown(self, permit: CoreOperationPermit) -> CoreStatus:
        self._authorize(permit, CoreLifecycleAction.STOP)
        self._require_trust()
        verify = getattr(self._broker, "verify_absent_shutdown", None)
        if not callable(verify):
            return self.status()
        snapshot = verify(self._expectation.installation_id)
        if type(snapshot) is not CoreProcessSnapshot or snapshot.state is not CoreProcessState.ABSENT:
            raise CoreLifecycleError("Authenticated Core shutdown absence is unverified")
        return CoreStatus(
            False, False, False, False, False,
            process_state=CoreProcessState.ABSENT,
            process_exit_code=snapshot.exit_code,
        )

    def restart(self, permit: CoreOperationPermit) -> CoreStatus:
        self._authorize(permit, CoreLifecycleAction.RESTART)
        current = self.status()
        if current.process_running:
            if current.process_state is CoreProcessState.STOPPING:
                self._wait_until_absent()
            else:
                before = (current.pid, current.creation_time)
                latest = self.status()
                if not latest.process_running or (latest.pid, latest.creation_time) != before:
                    raise ForeignCoreProcessError(
                        "Core process identity changed before controlled restart"
                    )
                stop_response = self._request(CoreOperation.STOP)
                if stop_response.authenticated_stop_accepted is not True:
                    raise CoreLifecycleError(
                        "broker did not confirm authenticated graceful shutdown"
                    )
                self._validate_stop_response(stop_response, before)
                self._wait_until_absent()

        verify = getattr(self._broker, "verify_absent_shutdown", None)
        if callable(verify):
            absence = verify(self._expectation.installation_id)
            if type(absence) is not CoreProcessSnapshot or absence.state is not CoreProcessState.ABSENT:
                raise CoreLifecycleError("Authenticated Core shutdown absence is unverified before restart")
        self._request(CoreOperation.START)
        return self._wait_until_ready()

    def _wait_until_ready(self) -> CoreStatus:
        deadline = self._monotonic() + float(
            self._expectation.startup_timeout_seconds
        )
        while self._monotonic() < deadline:
            current = self.status()
            if current.process_running and current.ready_for_mining:
                return current
            self._sleep(self._poll_interval)
        raise CoreReadinessError("Core startup readiness timed out")

    def _wait_until_absent(self, *, cancellation=None) -> CoreStatus:
        deadline = self._monotonic() + float(
            self._expectation.stop_timeout_seconds
        )
        while self._monotonic() < deadline:
            if cancellation is not None and cancellation.is_set():
                raise CoreReadinessError(
                    "Core startup cancelled while waiting for prior process shutdown"
                )
            current = self.status()
            if not current.process_running:
                return current
            self._sleep(self._poll_interval)
        raise CoreReadinessError("Core graceful shutdown timed out")

    def _request(
        self,
        operation: CoreOperation,
        *,
        process_observer=None,
    ) -> CoreBrokerResponse:
        if process_observer is None:
            response = self._broker.request(
                operation,
                self._expectation.installation_id,
            )
        else:
            response = self._broker.request(
                operation,
                self._expectation.installation_id,
                process_observer=process_observer,
            )
        if (
            type(response) is not CoreBrokerResponse
            or response.operation is not operation
            or type(response.snapshot) is not CoreProcessSnapshot
            or type(response.authenticated_stop_accepted) is not bool
            or type(response.process_started) is not bool
        ):
            raise CoreLifecycleError("Core broker returned an invalid response")
        if not isinstance(response.snapshot.state, CoreProcessState):
            raise CoreLifecycleError("Core broker returned an invalid process state")
        if operation is CoreOperation.STOP and not response.authenticated_stop_accepted:
            raise CoreLifecycleError(
                "broker did not confirm authenticated graceful shutdown"
            )
        return response

    def _request_snapshot(self, operation: CoreOperation) -> CoreProcessSnapshot:
        response = self._request(operation)
        return response.snapshot

    def _validate_stop_response(
        self,
        response: CoreBrokerResponse,
        previous_identity: tuple[int | None, int | None],
    ) -> None:
        snapshot = response.snapshot
        if snapshot.state is CoreProcessState.ABSENT:
            return
        self._validate_running_snapshot(snapshot)
        if (snapshot.pid, snapshot.creation_time) != previous_identity:
            raise ForeignCoreProcessError(
                "Core process identity changed while graceful stop was requested"
            )

    def _validate_running_snapshot(self, snapshot: CoreProcessSnapshot) -> None:
        if snapshot.state is CoreProcessState.FAILED:
            raise CoreLifecycleError("Core broker reported a failed process state")
        if snapshot.state is not CoreProcessState.RUNNING and snapshot.state is not CoreProcessState.STOPPING:
            raise CoreLifecycleError("Core broker returned an unexpected process state")
        expected = self._expectation
        if (
            type(snapshot.pid) is not int
            or snapshot.pid <= 0
            or type(snapshot.creation_time) is not int
            or snapshot.creation_time <= 0
            or not isinstance(snapshot.owner_sid, str)
            or snapshot.owner_sid.casefold() != expected.core_owner_sid.casefold()
            or not isinstance(snapshot.executable_path, str)
            or _normalized_path(snapshot.executable_path)
            != _normalized_path(expected.executable_path)
            or not isinstance(snapshot.executable_sha256, str)
            or snapshot.executable_sha256.casefold()
            != expected.executable_sha256.casefold()
            or type(snapshot.executable_size) is not int
            or snapshot.executable_size != expected.executable_size
            or snapshot.profile_id != expected.profile_id
            or not isinstance(snapshot.command_line_sha256, str)
            or snapshot.command_line_sha256.casefold()
            != expected.command_line_sha256.casefold()
            or type(snapshot.rpc_available) is not bool
            or type(snapshot.synchronized) is not bool
        ):
            raise ForeignCoreProcessError(
                "Core process does not match the authorized TESTNET identity"
            )
        if (
            snapshot.rpc_available
            and (
                snapshot.chain != expected.chain
                or not isinstance(snapshot.genesis, str)
                or snapshot.genesis.casefold() != expected.genesis.casefold()
            )
        ):
            raise ForeignCoreProcessError(
                "Core RPC identity does not match the authorized TESTNET chain"
            )
        if self._identity_verifier.verify(snapshot, expected) is not True:
            raise ForeignCoreProcessError(
                "signed Core process identity is not verified"
            )

    def _require_trust(self) -> None:
        if self._installation_identity_verifier(self._expectation) is not True:
            raise CoreLifecycleError("installation identity is missing or invalid")
        if self._trust_verifier(self._expectation) is not True:
            raise CoreLifecycleError("C2 signed Core identity is missing or invalid")

    def _authorize(
        self,
        permit: CoreOperationPermit,
        action: CoreLifecycleAction,
    ) -> None:
        if (
            type(permit) is not CoreOperationPermit
            or permit.action is not action
            or permit.installation_id != self._expectation.installation_id
            or not isinstance(permit.authorization_id, str)
            or not permit.authorization_id
            or self._authorization_verifier(permit) is not True
        ):
            raise CoreLifecycleError(
                f"Core {action.value} authorization is missing or invalid"
            )
