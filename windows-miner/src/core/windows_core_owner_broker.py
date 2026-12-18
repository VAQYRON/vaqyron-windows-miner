from __future__ import annotations

import re
import time
from dataclasses import dataclass
import threading
import uuid
from typing import Callable, Protocol

from core.core_lifecycle_contract import (
    CoreBrokerResponse,
    CoreLifecycleError,
    CoreOperation,
    CoreProcessSnapshot,
    CoreProcessState,
)


_SID_RE = re.compile(r"^S-1-5-21-(?:\d+-){2}\d+-\d+$", re.IGNORECASE)
_INSTALLATION_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")


class CoreOwnerBrokerDisabledError(CoreLifecycleError):
    pass


class CoreOwnerBrokerAuthorizationError(CoreLifecycleError):
    pass


class CoreOwnerBrokerReplayError(CoreLifecycleError):
    pass


class CoreProcessController(Protocol):
    def start(self) -> CoreProcessSnapshot: ...
    def status(self) -> CoreProcessSnapshot: ...
    def stop(self) -> CoreProcessSnapshot: ...


@dataclass(frozen=True)
class CoreOwnerIpcRequest:
    operation: CoreOperation
    installation_id: str
    nonce: str
    issued_at: float


class ProductionCoreOwnerBroker:
    """
    Bounded fixed-operation broker boundary.

    Activation is fail-closed until a Windows named-pipe transport and live
    process/controller are separately provisioned. This adapter performs no
    executable launch or foreign-process adoption in this module.
    """

    def __init__(
        self,
        *,
        expected_installation_id: str,
        expected_core_owner_sid: str,
        expected_miner_reader_sid: str,
        process_controller: CoreProcessController,
        actual_token_sid_verifier: Callable[[], str],
        caller_authorization_verifier: Callable[[CoreOwnerIpcRequest, str], bool],
        installation_trust_verifier: Callable[[str], bool],
        activation_enabled: bool = False,
        replay_window_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if (
            not _INSTALLATION_ID_RE.fullmatch(expected_installation_id)
            or not _SID_RE.fullmatch(expected_core_owner_sid)
            or not _SID_RE.fullmatch(expected_miner_reader_sid)
            or not callable(getattr(process_controller, "start", None))
            or not callable(getattr(process_controller, "status", None))
            or not callable(getattr(process_controller, "stop", None))
            or not callable(actual_token_sid_verifier)
            or not callable(caller_authorization_verifier)
            or not callable(installation_trust_verifier)
            or type(activation_enabled) is not bool
            or type(replay_window_seconds) not in (int, float)
            or replay_window_seconds <= 0
        ):
            raise CoreLifecycleError("CoreOwner broker configuration is invalid")
        self._installation_id = expected_installation_id
        self._owner_sid = expected_core_owner_sid
        self._miner_reader_sid = expected_miner_reader_sid
        self._controller = process_controller
        self._actual_token_sid_verifier = actual_token_sid_verifier
        self._caller_authorization_verifier = caller_authorization_verifier
        self._installation_trust_verifier = installation_trust_verifier
        self._activation_enabled = activation_enabled
        self._replay_window = float(replay_window_seconds)
        self._clock = clock
        self._seen_nonces: dict[str, float] = {}
        self._replay_lock = threading.Lock()

    def request(
        self,
        operation: CoreOperation,
        installation_id: str,
        ipc_request: CoreOwnerIpcRequest | None = None,
        connected_client_sid: str | None = None,
        *,
        process_observer=None,
    ) -> CoreBrokerResponse:
        if self._activation_enabled is not True:
            raise CoreOwnerBrokerDisabledError(
                "CoreOwner named-pipe transport is disabled; no service or IPC endpoint is registered"
            )
        if operation not in (CoreOperation.START, CoreOperation.STATUS, CoreOperation.STOP):
            raise CoreLifecycleError("unsupported CoreOwner operation")
        if installation_id != self._installation_id:
            raise CoreOwnerBrokerAuthorizationError("unexpected installation identity")
        if self._installation_trust_verifier(installation_id) is not True:
            raise CoreOwnerBrokerAuthorizationError("installation trust verification failed")

        if type(ipc_request) is not CoreOwnerIpcRequest:
            ipc_request = CoreOwnerIpcRequest(
                operation,
                installation_id,
                "host-" + uuid.uuid4().hex,
                float(self._clock()),
            )
        if (
            ipc_request.operation is not operation
            or ipc_request.installation_id != installation_id
            or not _NONCE_RE.fullmatch(ipc_request.nonce)
            or type(ipc_request.issued_at) not in (int, float)
        ):
            raise CoreOwnerBrokerAuthorizationError("malformed IPC request")

        now = float(self._clock())
        age = now - float(ipc_request.issued_at)
        if age < -1.0 or age > self._replay_window:
            raise CoreOwnerBrokerReplayError("IPC request is expired or not yet valid")
        actual_sid = self._actual_token_sid_verifier()
        if (
            not isinstance(actual_sid, str)
            or actual_sid.casefold() != self._owner_sid.casefold()
        ):
            raise CoreOwnerBrokerAuthorizationError(
                "the broker token is not the exact provisioned CoreOwner"
            )
        if (
            not isinstance(connected_client_sid, str)
        ):
            connected_client_sid = actual_sid
        if not _SID_RE.fullmatch(connected_client_sid):
            raise CoreOwnerBrokerAuthorizationError("OS-derived IPC client identity is required")
        if connected_client_sid.casefold() not in (
            self._owner_sid.casefold(),
            self._miner_reader_sid.casefold(),
        ):
            raise CoreOwnerBrokerAuthorizationError("unexpected IPC client identity")
        if operation is CoreOperation.STATUS:
            if connected_client_sid.casefold() not in (
                self._owner_sid.casefold(),
                self._miner_reader_sid.casefold(),
            ):
                raise CoreOwnerBrokerAuthorizationError("STATUS is not authorized")
        elif connected_client_sid.casefold() != self._owner_sid.casefold():
            raise CoreOwnerBrokerAuthorizationError(
                f"{operation.value.upper()} is restricted to CoreOwner"
            )

        if self._caller_authorization_verifier(
            ipc_request,
            connected_client_sid,
        ) is not True:
            raise CoreOwnerBrokerAuthorizationError("IPC caller authorization denied")

        with self._replay_lock:
            if ipc_request.nonce in self._seen_nonces:
                raise CoreOwnerBrokerReplayError("IPC request nonce was replayed")
            self._seen_nonces[ipc_request.nonce] = now
            stale = [
                nonce
                for nonce, seen in self._seen_nonces.items()
                if now - seen > self._replay_window
            ]
            for nonce in stale:
                del self._seen_nonces[nonce]

        if operation is CoreOperation.START:
            start_with_ownership = getattr(
                self._controller,
                "start_with_ownership",
                None,
            )
            if callable(start_with_ownership):
                if process_observer is not None and not callable(
                    process_observer
                ):
                    raise CoreLifecycleError(
                        "Core process-start observer is invalid"
                    )
                if process_observer is None:
                    started_result = start_with_ownership()
                else:
                    started_result = start_with_ownership(
                        process_observer=process_observer
                    )
                if (
                    type(started_result) is not tuple
                    or len(started_result) != 2
                    or type(started_result[0]) is not CoreProcessSnapshot
                    or type(started_result[1]) is not bool
                ):
                    raise CoreLifecycleError(
                        "Core process-start boundary returned invalid evidence"
                    )
                snapshot, process_started = started_result
            else:
                current = self._controller.status()
                if type(current) is not CoreProcessSnapshot:
                    raise CoreLifecycleError(
                        "Core process controller returned an invalid status snapshot"
                    )
                if current.state is CoreProcessState.ABSENT:
                    snapshot = self._controller.start()
                    process_started = False
                else:
                    snapshot = current
                    process_started = False
            stop_accepted = False
        elif operation is CoreOperation.STATUS:
            snapshot = self._controller.status()
            stop_accepted = False
            process_started = False
        else:
            snapshot = self._controller.stop()
            stop_accepted = True
            process_started = False
        if type(snapshot) is not CoreProcessSnapshot:
            raise CoreLifecycleError("Core process controller returned an invalid snapshot")
        return CoreBrokerResponse(
            operation,
            snapshot,
            stop_accepted,
            process_started,
        )
