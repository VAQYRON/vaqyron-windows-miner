from __future__ import annotations

import time
import threading
import uuid
import re
from pathlib import PureWindowsPath
from typing import Callable, Protocol

from core.core_lifecycle_contract import (
    CoreBrokerResponse,
    CoreLifecycleError,
    CoreOperation,
)
from core.windows_core_owner_broker import (
    CoreOwnerIpcRequest,
    CoreOwnerBrokerDisabledError,
)
from core.windows_named_pipe import (
    NativePipeBoundary,
    WindowsNamedPipeClient,
    WindowsNamedPipeServer,
)
from core.core_lifecycle_contract import (
    CoreProcessSnapshot,
    CoreProcessState,
    CoreStatus,
)
from miner.foundation import CHAIN_TYPE, GENESIS_HASH


class BrokerHostError(CoreLifecycleError):
    pass


_SHA256_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)


class MinerReaderBrokerClient:
    """MinerReader-side named-pipe adapter; no owner credentials or owner-local calls."""

    def __init__(
        self,
        pipe_client: WindowsNamedPipeClient,
        installation_id: str,
        miner_reader_sid: str,
        *,
        clock= time.monotonic,
        timeout_seconds: float = 5.0,
    ) -> None:
        if (
            not isinstance(pipe_client, WindowsNamedPipeClient)
            or not isinstance(installation_id, str)
            or not isinstance(miner_reader_sid, str)
        ):
            raise BrokerHostError("MinerReader broker client configuration is invalid")
        self._pipe_client = pipe_client
        self._installation_id = installation_id
        self._miner_reader_sid = miner_reader_sid
        self._clock = clock
        self._timeout = float(timeout_seconds)
        self._seen_nonces = set()
        self._prepared_session_response = None
        self._active_session_nonce = None
        self._active_session_generation = None
        self._session_lock = threading.Lock()

    def _request(self, operation: str, nonce: str | None = None) -> dict:
        nonce = nonce or "miner-" + uuid.uuid4().hex
        response = self._pipe_client.request({
            "operation": operation,
            "installation_id": self._installation_id,
            "nonce": nonce,
            "issued_at": float(self._clock()),
        })
        if (
            type(response) is not dict
            or set(response) < {"operation"}
            or response.get("operation") != operation
        ):
            raise BrokerHostError("MinerReader IPC response correlation failed")
        return response

    def status(self) -> dict:
        return self._request("status")

    def prepare_session(self) -> dict:
        with self._session_lock:
            if self._active_session_nonce is not None:
                response = self._request(
                    "session_status",
                    self._active_session_nonce,
                )
                if response.get("session_nonce") != self._active_session_nonce:
                    raise BrokerHostError("cached session nonce mismatch")
                if (
                    type(response.get("session_generation")) is not int
                    or response["session_generation"]
                    != self._active_session_generation
                ):
                    raise BrokerHostError("cached session generation mismatch")
                if response.get("session_state") not in (
                    "FAILED",
                    "STOPPED",
                ):
                    return {
                        "operation": "session_prepare",
                        "session_nonce": self._active_session_nonce,
                        "session_generation": self._active_session_generation,
                        "session_state": response["session_state"],
                        "acknowledged": True,
                    }
                self._active_session_nonce = None
                self._active_session_generation = None
        response = self._request("session_prepare")
        if (
            response.get("operation") != "session_prepare"
            or response.get("acknowledged") is not True
            or not isinstance(response.get("session_nonce"), str)
            or not response["session_nonce"]
            or type(response.get("session_generation")) is not int
            or response["session_generation"] <= 0
            or response.get("session_state") not in (
                "PREPARING",
                "CORE_STARTING",
                "WALLET_PREPARING",
                "SYNCHRONIZING",
            )
        ):
            raise BrokerHostError("session preparation acknowledgment is invalid")
        with self._session_lock:
            self._active_session_nonce = response["session_nonce"]
            self._active_session_generation = response["session_generation"]
        return response

    def session_status(self, session_nonce: str) -> dict:
        if not isinstance(session_nonce, str):
            raise BrokerHostError("session nonce is invalid")
        response = self._request("session_status", session_nonce)
        if response.get("session_nonce") != session_nonce:
            raise BrokerHostError("session status nonce mismatch")
        if (
            type(response.get("session_generation")) is not int
            or response["session_generation"] <= 0
        ):
            raise BrokerHostError("session status generation is invalid")
        with self._session_lock:
            if (
                session_nonce == self._active_session_nonce
                and response["session_generation"]
                != self._active_session_generation
            ):
                raise BrokerHostError("session status generation mismatch")
        return response

    def session_cancel(self, session_nonce: str) -> dict:
        if not isinstance(session_nonce, str):
            raise BrokerHostError("session nonce is invalid")
        response = self._request("session_cancel", session_nonce)
        if response.get("session_nonce") != session_nonce:
            raise BrokerHostError("session cancel nonce mismatch")
        self._validate_session_generation(session_nonce, response)
        return response

    def session_release(self, session_nonce: str) -> dict:
        if not isinstance(session_nonce, str):
            raise BrokerHostError("session nonce is invalid")
        response = self._request("session_release", session_nonce)
        if response.get("session_nonce") != session_nonce:
            raise BrokerHostError("session release nonce mismatch")
        self._validate_session_generation(session_nonce, response)
        if response.get("released") is True:
            with self._session_lock:
                if self._active_session_nonce == session_nonce:
                    self._active_session_nonce = None
                    self._active_session_generation = None
        return response

    def _validate_session_generation(
        self,
        session_nonce: str,
        response: dict,
    ) -> None:
        generation = response.get("session_generation")
        if type(generation) is not int or generation <= 0:
            raise BrokerHostError("session control generation is invalid")
        with self._session_lock:
            if (
                session_nonce == self._active_session_nonce
                and generation != self._active_session_generation
            ):
                raise BrokerHostError("session control generation mismatch")

    def payout_verify(self) -> dict:
        return self._request("payout_verify")

    def wallet_status(self) -> dict:
        return self._request("wallet_status")


class MinerReaderWalletLifecycle:
    """Typed wallet result retrieval only; owner wallet operations stay on host."""

    def __init__(
        self,
        client: MinerReaderBrokerClient,
        wallet_name: str,
        *,
        monotonic: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if (
            not isinstance(client, MinerReaderBrokerClient)
            or not isinstance(wallet_name, str)
            or not callable(monotonic)
            or not callable(sleep)
        ):
            raise BrokerHostError("MinerReader wallet lifecycle configuration is invalid")
        self._client = client
        self._wallet_name = wallet_name
        self._monotonic = monotonic
        self._sleep = sleep

    def ensure_wallet(
        self,
        authorization=None,
        *,
        cancellation=None,
        policy=None,
    ):
        from wallet.wallet_contract import WalletBackupResult, WalletReadyResult
        from core.core_lifecycle_contract import SynchronizationPolicy
        policy = SynchronizationPolicy() if policy is None else policy
        if type(policy) is not SynchronizationPolicy:
            raise BrokerHostError("wallet preparation policy is invalid")
        if cancellation is not None and not hasattr(cancellation, "is_set"):
            raise BrokerHostError("wallet preparation cancellation is invalid")
        ack = self._client.prepare_session()
        nonce = ack["session_nonce"]
        generation = ack["session_generation"]
        deadline = self._monotonic() + float(policy.timeout_seconds)
        response = None
        while self._monotonic() < deadline:
            if cancellation is not None and cancellation.is_set():
                self._client.session_cancel(nonce)
                raise BrokerHostError("owner wallet preparation cancelled")
            response = self._client.session_status(nonce)
            if (
                response.get("session_generation") != generation
                or self._monotonic() >= deadline
            ):
                raise BrokerHostError("owner wallet preparation status timed out")
            if cancellation is not None and cancellation.is_set():
                self._client.session_cancel(nonce)
                raise BrokerHostError("owner wallet preparation cancelled")
            state = response.get("session_state")
            if state == "READY":
                break
            if state == "FAILED":
                raise BrokerHostError(
                    response.get("error", "owner wallet preparation failed")
                )
            if state in ("CANCELLING", "STOPPED"):
                raise BrokerHostError("owner wallet preparation cancelled")
            self._sleep(
                min(
                    float(policy.poll_interval_seconds),
                    max(0.0, deadline - self._monotonic()),
                )
            )
        else:
            raise BrokerHostError("owner wallet preparation status timed out")
        if (
            type(response) is not dict
            or response.get("session_state") != "READY"
            or response.get("session_nonce") != nonce
            or response.get("session_generation") != generation
            or response.get("wallet_ready") is not True
            or not isinstance(response.get("payout_address"), str)
            or not self._valid_payout_address(response["payout_address"])
            or response.get("payout_verified") is not True
        ):
            raise BrokerHostError("owner host did not return verified wallet readiness")
        if response.get("backup_verified") is not True:
            raise BrokerHostError("owner host did not verify wallet backup")
        destination = response.get("backup_destination")
        digest = response.get("backup_sha256")
        size = response.get("backup_size")
        if (
            not self._valid_backup_destination(destination)
            or not isinstance(digest, str)
            or _SHA256_RE.fullmatch(digest) is None
            or type(size) is not int
            or size <= 0
        ):
            raise BrokerHostError("owner host wallet backup evidence is incomplete")
        backup = WalletBackupResult(
            destination,
            digest,
            size,
            True,
        )
        return WalletReadyResult(
            self._wallet_name,
            response["payout_address"],
            backup,
            True,
        )

    @staticmethod
    def _valid_payout_address(address: str) -> bool:
        return (
            isinstance(address, str)
            and 1 <= len(address) <= 128
            and address.isascii()
            and all(33 <= ord(character) <= 126 for character in address)
        )

    @staticmethod
    def _valid_backup_destination(destination: object) -> bool:
        if not isinstance(destination, str) or not destination:
            return False
        if destination.startswith(("\\\\", "\\\\?\\", "\\\\.\\", "\\??\\")):
            return False
        path = PureWindowsPath(destination)
        return (
            path.is_absolute()
            and not path.drive.startswith("\\\\")
            and ".." not in path.parts
        )

    def inspect_wallet_status(self) -> dict:
        return self._client.wallet_status()

    def verify_payout_status(self) -> dict:
        return self._client.payout_verify()


class MinerReaderCoreLifecycle:
    """Narrow Core lifecycle adapter exposed to MinerReader; no owner credentials."""

    def __init__(
        self,
        client: MinerReaderBrokerClient,
        expectation,
        sync_policy=None,
        *,
        monotonic: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if (
            not isinstance(client, MinerReaderBrokerClient)
            or not callable(monotonic)
            or not callable(sleep)
        ):
            raise BrokerHostError("MinerReader broker client is required")
        self._client = client
        self._expectation = expectation
        self._sync_policy = sync_policy
        self._prepared_session_nonce = None
        self._prepared_session_generation = None
        self._monotonic = monotonic
        self._sleep = sleep

    def _snapshot_status(self) -> "CoreStatus":
        from core.core_lifecycle_contract import (
            CoreProcessSnapshot,
            CoreProcessState,
            CoreStatus,
        )
        response = self._client.status()
        snapshot = response.get("snapshot")
        if type(snapshot) is not dict:
            raise BrokerHostError("broker status snapshot is missing")
        try:
            state = CoreProcessState(snapshot["state"])
        except Exception as exc:
            raise BrokerHostError("broker status state is invalid") from exc
        if state is CoreProcessState.ABSENT:
            return CoreStatus(
                False,
                False,
                False,
                False,
                False,
                process_state=CoreProcessState.ABSENT,
            )
        if (
            state not in (CoreProcessState.RUNNING, CoreProcessState.STOPPING)
            or type(snapshot.get("pid")) is not int
            or snapshot["pid"] <= 0
            or type(snapshot.get("creation_time")) is not int
            or snapshot["creation_time"] <= 0
            or type(snapshot.get("rpc_available")) is not bool
            or type(snapshot.get("synchronized")) is not bool
            or not isinstance(snapshot.get("chain"), str)
            or not isinstance(snapshot.get("genesis"), str)
        ):
            raise BrokerHostError("broker status process identity is invalid")
        process = CoreProcessSnapshot(
            state=state,
            pid=snapshot.get("pid"),
            creation_time=snapshot.get("creation_time"),
            owner_sid=snapshot.get("owner_sid"),
            executable_path=snapshot.get("executable_path"),
            executable_sha256=snapshot.get("executable_sha256"),
            executable_size=snapshot.get("executable_size"),
            profile_id=snapshot.get("profile_id"),
            command_line_sha256=snapshot.get("command_line_sha256"),
            chain=snapshot.get("chain"),
            genesis=snapshot.get("genesis"),
            rpc_available=snapshot["rpc_available"],
            synchronized=snapshot["synchronized"],
        )
        return CoreStatus(
            process_running=True,
            rpc_available=process.rpc_available,
            chain_identity_verified=process.chain == self._expectation.chain,
            genesis_verified=process.genesis == self._expectation.genesis,
            synchronized=process.synchronized,
            pid=process.pid,
            creation_time=process.creation_time,
            owner_sid=process.owner_sid,
            profile_id=process.profile_id,
            process_state=process.state,
        )

    def status(self) -> "CoreStatus":
        return self._snapshot_status()

    def start_for_wallet(
        self,
        permit,
        *,
        cancellation=None,
        policy=None,
        process_observer=None,
    ) -> "CoreStatus":
        response = self._client.prepare_session()
        from core.core_lifecycle_contract import (
            CoreStatus,
            CoreProcessState,
            SynchronizationPolicy,
        )
        policy = self._sync_policy if policy is None else policy
        policy = SynchronizationPolicy() if policy is None else policy
        if type(policy) is not SynchronizationPolicy:
            raise BrokerHostError("session preparation policy is invalid")
        if cancellation is not None and not hasattr(cancellation, "is_set"):
            raise BrokerHostError("session cancellation boundary is invalid")
        nonce = response["session_nonce"]
        generation = response["session_generation"]
        self._prepared_session_nonce = nonce
        self._prepared_session_generation = generation
        deadline = self._monotonic() + float(policy.timeout_seconds)
        while self._monotonic() < deadline:
            if cancellation is not None and cancellation.is_set():
                self._client.session_cancel(nonce)
                raise BrokerHostError("session preparation was cancelled")
            status = self._client.session_status(nonce)
            if (
                status.get("session_generation") != generation
                or self._monotonic() >= deadline
            ):
                raise BrokerHostError("session preparation status timed out")
            if cancellation is not None and cancellation.is_set():
                self._client.session_cancel(nonce)
                raise BrokerHostError("session preparation was cancelled")
            state = status.get("session_state")
            if state == "READY":
                return self._validated_ready_status(
                    status,
                    nonce,
                    generation,
                )
            if state == "FAILED":
                raise BrokerHostError(status.get("error", "session preparation failed"))
            if state in ("CANCELLING", "STOPPED"):
                raise BrokerHostError("session preparation was cancelled or stopped")
            self._sleep(
                min(
                    float(policy.poll_interval_seconds),
                    max(0.0, deadline - self._monotonic()),
                )
            )
        raise BrokerHostError("session preparation status timed out")

    @staticmethod
    def _validated_ready_status(
        response: dict,
        nonce: str,
        generation: int,
    ) -> "CoreStatus":
        from core.core_lifecycle_contract import CoreProcessState, CoreStatus

        address = response.get("payout_address")
        destination = response.get("backup_destination")
        digest = response.get("backup_sha256")
        size = response.get("backup_size")
        if (
            response.get("session_state") != "READY"
            or response.get("session_nonce") != nonce
            or type(response.get("session_generation")) is not int
            or response["session_generation"] != generation
            or response.get("wallet_ready") is not True
            or response.get("payout_verified") is not True
            or not MinerReaderWalletLifecycle._valid_payout_address(address)
            or response.get("backup_verified") is not True
            or not MinerReaderWalletLifecycle._valid_backup_destination(destination)
            or not isinstance(digest, str)
            or _SHA256_RE.fullmatch(digest) is None
            or type(size) is not int
            or size <= 0
            or type(response.get("pid")) is not int
            or response["pid"] <= 0
            or type(response.get("creation_time")) is not int
            or response["creation_time"] <= 0
            or response.get("chain") != CHAIN_TYPE
            or response.get("genesis_verified") is not True
            or response.get("synchronized") is not True
        ):
            raise BrokerHostError("owner returned incomplete READY session evidence")
        return CoreStatus(
            process_running=True,
            rpc_available=True,
            chain_identity_verified=True,
            genesis_verified=True,
            synchronized=True,
            pid=response["pid"],
            creation_time=response["creation_time"],
            process_state=CoreProcessState.RUNNING,
        )

    def start(self, permit) -> "CoreStatus":
        return self.start_for_wallet(permit)

    def wait_until_synchronized(
        self,
        permit,
        *,
        cancellation=None,
        policy=None,
    ) -> "CoreStatus":
        from core.core_lifecycle_contract import (
            CoreProcessState,
            CoreStatus,
            SynchronizationPolicy,
        )
        if cancellation is not None and not hasattr(cancellation, "is_set"):
            raise BrokerHostError("synchronization cancellation is invalid")
        policy = self._sync_policy if policy is None else policy
        policy = SynchronizationPolicy() if policy is None else policy
        if type(policy) is not SynchronizationPolicy:
            raise BrokerHostError("synchronization policy is invalid")
        deadline = self._monotonic() + float(policy.timeout_seconds)
        while self._monotonic() < deadline:
            if cancellation is not None and cancellation.is_set():
                raise BrokerHostError("synchronization wait cancelled")
            if (
                self._prepared_session_nonce is None
                or self._prepared_session_generation is None
            ):
                raise BrokerHostError("session nonce unavailable")
            response = self._client.session_status(
                self._prepared_session_nonce
            )
            if (
                response.get("session_generation")
                != self._prepared_session_generation
                or self._monotonic() >= deadline
            ):
                raise BrokerHostError("Core blockchain synchronization timed out")
            if cancellation is not None and cancellation.is_set():
                raise BrokerHostError("synchronization wait cancelled")
            state = response.get("session_state")
            if state == "READY":
                return self._validated_ready_status(
                    response,
                    self._prepared_session_nonce,
                    self._prepared_session_generation,
                )
            if state == "FAILED":
                raise BrokerHostError(
                    response.get("error", "session preparation failed")
                )
            if state in ("CANCELLING", "STOPPED"):
                raise BrokerHostError("session preparation cancelled")
            self._sleep(
                min(
                    float(policy.poll_interval_seconds),
                    max(0.0, deadline - self._monotonic()),
                )
            )
        raise BrokerHostError("Core blockchain synchronization timed out")

    def release_session(self) -> bool:
        if self._prepared_session_nonce is None:
            return True
        nonce = self._prepared_session_nonce
        released = self._client.session_release(nonce)
        if released.get("released") is not True:
            return False
        self._prepared_session_nonce = None
        self._prepared_session_generation = None
        return True

    def stop(self, permit) -> "CoreStatus":
        if not self.release_session():
            raise BrokerHostError("session release was not confirmed")
        return CoreStatus(
            process_running=False,
            rpc_available=False,
            chain_identity_verified=False,
            genesis_verified=False,
            synchronized=False,
            process_state=CoreProcessState.ABSENT,
        )

    def _snapshot_from_response(self, response: dict) -> "CoreStatus":
        snapshot = response.get("snapshot")
        if type(snapshot) is not dict:
            raise BrokerHostError("broker lifecycle snapshot is missing")
        from core.core_lifecycle_contract import (
            CoreProcessSnapshot,
            CoreProcessState,
            CoreStatus,
        )
        try:
            state = CoreProcessState(snapshot["state"])
        except Exception as exc:
            raise BrokerHostError("broker lifecycle state is invalid") from exc
        if state is CoreProcessState.ABSENT:
            return CoreStatus(False, False, False, False, False,
                              process_state=CoreProcessState.ABSENT)
        process = CoreProcessSnapshot(
            state=state,
            pid=snapshot.get("pid"),
            creation_time=snapshot.get("creation_time"),
            owner_sid=snapshot.get("owner_sid"),
            executable_path=snapshot.get("executable_path"),
            executable_sha256=snapshot.get("executable_sha256"),
            executable_size=snapshot.get("executable_size"),
            profile_id=snapshot.get("profile_id"),
            command_line_sha256=snapshot.get("command_line_sha256"),
            chain=snapshot.get("chain"),
            genesis=snapshot.get("genesis"),
            rpc_available=bool(snapshot.get("rpc_available", False)),
            synchronized=bool(snapshot.get("synchronized", False)),
        )
        return CoreStatus(
            process_running=True,
            rpc_available=process.rpc_available,
            chain_identity_verified=process.chain == self._expectation.chain,
            genesis_verified=process.genesis == self._expectation.genesis,
            synchronized=process.synchronized,
            pid=process.pid,
            creation_time=process.creation_time,
            owner_sid=process.owner_sid,
            profile_id=process.profile_id,
            process_state=process.state,
        )


class WindowsCoreOwnerBrokerHost:
    """
    Coherent host entry point for a provisioned CoreOwner broker process.

    The pipe server is never created or started here. Privileged START/STOP
    operations are available only to host identity and authenticated OS callers.
    """

    def __init__(
        self,
        *,
        installation_id: str,
        core_owner_sid: str,
        miner_reader_sid: str,
        broker: object,
        native_pipe: NativePipeBoundary,
        activation_enabled: bool = False,
        timeout_seconds: float = 5.0,
        clock: Callable[[], float] = time.monotonic,
        host_identity_verifier: Callable[[], str] | None = None,
        wallet_lifecycle: object | None = None,
        wallet_authorization: object | None = None,
    ) -> None:
        if (
            not isinstance(installation_id, str)
            or not isinstance(core_owner_sid, str)
            or not isinstance(miner_reader_sid, str)
            or not callable(getattr(broker, "request", None))
            or type(activation_enabled) is not bool
        ):
            raise BrokerHostError("broker host configuration is invalid")
        self._installation_id = installation_id
        self._core_owner_sid = core_owner_sid
        self._miner_reader_sid = miner_reader_sid
        self._broker = broker
        self._native_pipe = native_pipe
        self._activation_enabled = activation_enabled
        self._timeout = timeout_seconds
        self._clock = clock
        self._host_identity_verifier = host_identity_verifier
        self._wallet_lifecycle = wallet_lifecycle
        self._wallet_authorization = wallet_authorization
        self._wallet_name = None
        self._expected_payout_address = None
        self._server_lock = threading.Lock()
        self._server_stop_lock = threading.Lock()
        self._server_thread = None
        self._server_cancellation = None
        self._session_lock = threading.Lock()
        self._session_cleanup_lock = threading.Lock()
        self._seen_session_nonces = set()
        self._active_session_nonce = None
        self._owner_core_lifecycle = None
        self._owner_sync_policy = None
        self._session_state = "STOPPED"
        self._session_result = None
        self._session_error = None
        self._session_cancel_event = None
        self._session_worker = None
        self._session_generation = 0
        self._released_session_nonces = set()
        self._released_session_generations = {}
        self._owned_core_identity = None
        self._session_core_identity = None
        self._session_adopted_core = False
        self._session_cleanup_complete = False
        self._server = WindowsNamedPipeServer(
            installation_id,
            self._handle_pipe_request,
            native=native_pipe,
            core_owner_sid=core_owner_sid,
            miner_reader_sid=miner_reader_sid,
            timeout_seconds=timeout_seconds,
        )
        self._client = WindowsNamedPipeClient(
            installation_id,
            core_owner_sid,
            native=native_pipe,
            timeout_seconds=timeout_seconds,
        )

    @property
    def pipe_client(self) -> WindowsNamedPipeClient:
        return self._client

    def configure_wallet_host(
        self,
        wallet_lifecycle: object,
        wallet_authorization: object,
        *,
        wallet_name: str | None = None,
        payout_address: str | None = None,
    ) -> None:
        if not callable(getattr(wallet_lifecycle, "ensure_wallet", None)):
            raise BrokerHostError("wallet lifecycle is incomplete")
        if wallet_name is not None and (
            not isinstance(wallet_name, str)
            or re.fullmatch(r"[A-Za-z0-9._-]{1,64}", wallet_name) is None
        ):
            raise BrokerHostError("wallet host identity is invalid")
        if payout_address is not None and not MinerReaderWalletLifecycle._valid_payout_address(
            payout_address
        ):
            raise BrokerHostError("wallet host payout is invalid")
        self._wallet_lifecycle = wallet_lifecycle
        self._wallet_authorization = wallet_authorization
        self._wallet_name = wallet_name
        self._expected_payout_address = payout_address

    def configure_owner_lifecycle(
        self,
        core_lifecycle: object,
        sync_policy,
    ) -> None:
        if not callable(getattr(core_lifecycle, "start_for_wallet", None)):
            raise BrokerHostError("owner Core lifecycle is incomplete")
        if not callable(getattr(core_lifecycle, "status", None)):
            raise BrokerHostError("owner Core identity status is unavailable")
        if not callable(getattr(core_lifecycle, "wait_until_synchronized", None)):
            raise BrokerHostError("owner synchronization lifecycle is unavailable")
        self._owner_core_lifecycle = core_lifecycle
        self._owner_sync_policy = sync_policy

    def _transition_session(
        self,
        nonce: str,
        generation: int,
        state: str,
        *,
        result=None,
        error=None,
    ) -> bool:
        with self._session_lock:
            if (
                nonce != self._active_session_nonce
                or generation != self._session_generation
                or (
                    self._session_state == "CANCELLING"
                    and state not in ("STOPPED", "FAILED")
                )
            ):
                return False
            self._session_state = state
            if result is not None:
                self._session_result = result
            if error is not None:
                self._session_error = error
            return True

    def _cleanup_owned_core(self, nonce: str, generation: int) -> str | None:
        with self._session_cleanup_lock:
            with self._session_lock:
                if (
                    nonce != self._active_session_nonce
                    or generation != self._session_generation
                ):
                    if nonce in self._released_session_nonces:
                        return None
                    return "session ownership changed before Core cleanup"
                if self._session_cleanup_complete:
                    return None
                adopted = self._session_adopted_core
                owned_identity = self._owned_core_identity

            if adopted:
                with self._session_lock:
                    if (
                        nonce != self._active_session_nonce
                        or generation != self._session_generation
                    ):
                        return "session ownership changed during Core cleanup"
                    self._session_cleanup_complete = True
                return None
            if not callable(getattr(self._owner_core_lifecycle, "status", None)):
                return "owner Core identity status unavailable"
            try:
                status = self._owner_core_lifecycle.status()
            except Exception as exc:
                return f"owner Core identity could not be reverified: {exc}"

            if owned_identity is None:
                confirmed = (
                    type(status) is CoreStatus
                    and status.process_running is False
                    and status.process_state is CoreProcessState.ABSENT
                )
                if not confirmed:
                    return (
                        "Core ownership was not established; the running process "
                        "was left untouched"
                    )
            elif (
                type(status) is CoreStatus
                and status.process_running is False
                and status.process_state is CoreProcessState.ABSENT
            ):
                confirmed = True
            elif (
                type(status) is not CoreStatus
                or type(status.pid) is not int
                or type(status.creation_time) is not int
                or (status.pid, status.creation_time) != owned_identity
            ):
                return "owned Core identity changed; foreign process not stopped"
            else:
                stopper = getattr(self._owner_core_lifecycle, "stop", None)
                if not callable(stopper):
                    return "owner Core cleanup method unavailable"
                from core.core_lifecycle_contract import (
                    CoreLifecycleAction,
                    CoreOperationPermit,
                )
                permit = CoreOperationPermit(
                    CoreLifecycleAction.STOP,
                    self._installation_id,
                    "session-cleanup-" + nonce,
                )
                try:
                    stopped = stopper(permit)
                except Exception as exc:
                    return f"owned Core termination failed: {exc}"
                confirmed = (
                    type(stopped) is CoreStatus
                    and stopped.process_running is False
                    and stopped.process_state is CoreProcessState.ABSENT
                )
                if not confirmed:
                    return "owned Core termination not confirmed"

            with self._session_lock:
                if (
                    nonce != self._active_session_nonce
                    or generation != self._session_generation
                ):
                    return "session ownership changed during Core cleanup"
                if not adopted:
                    self._owned_core_identity = None
                self._session_cleanup_complete = True
            return None

    def _observe_session_core(
        self,
        nonce: str,
        generation: int,
        status: "CoreStatus",
        started: bool,
    ) -> None:
        if (
            type(status) is not CoreStatus
            or type(status.pid) is not int
            or status.pid <= 0
            or type(status.creation_time) is not int
            or status.creation_time <= 0
            or type(started) is not bool
        ):
            raise BrokerHostError("Core process-start evidence is invalid")
        identity = (status.pid, status.creation_time)
        with self._session_lock:
            if (
                nonce != self._active_session_nonce
                or generation != self._session_generation
            ):
                raise BrokerHostError("Core process-start evidence is stale")
            self._session_core_identity = identity
            if started:
                self._session_adopted_core = False
                self._owned_core_identity = identity
                self._session_cleanup_complete = False
            elif self._owned_core_identity is None:
                self._session_adopted_core = True

    def _publish_session_ready(
        self,
        nonce: str,
        generation: int,
        cancel_event: threading.Event,
        result: dict,
    ) -> bool:
        with self._session_lock:
            identity = (result.get("pid"), result.get("creation_time"))
            if (
                nonce != self._active_session_nonce
                or generation != self._session_generation
                or cancel_event.is_set()
                or self._session_state == "CANCELLING"
                or identity != self._session_core_identity
            ):
                return False
            self._session_result = result
            self._session_error = None
            self._session_state = "READY"
            return True

    @staticmethod
    def _validate_core_session_status(
        status: "CoreStatus",
        *,
        mining: bool,
    ) -> tuple[int, int]:
        if (
            type(status) is not CoreStatus
            or status.process_running is not True
            or status.process_state is not CoreProcessState.RUNNING
            or status.rpc_available is not True
            or status.chain_identity_verified is not True
            or status.genesis_verified is not True
            or type(status.pid) is not int
            or status.pid <= 0
            or type(status.creation_time) is not int
            or status.creation_time <= 0
            or (mining and status.synchronized is not True)
        ):
            raise BrokerHostError(
                "verified TESTNET Core readiness or identity is invalid"
            )
        return status.pid, status.creation_time

    def _validate_session_wallet(self, wallet) -> None:
        from wallet.wallet_contract import WalletBackupResult, WalletReadyResult

        if (
            type(wallet) is not WalletReadyResult
            or not isinstance(wallet.wallet_name, str)
            or not wallet.wallet_name
            or (
                self._wallet_name is not None
                and wallet.wallet_name != self._wallet_name
            )
            or not MinerReaderWalletLifecycle._valid_payout_address(
                wallet.payout_address
            )
            or (
                self._expected_payout_address is not None
                and wallet.payout_address != self._expected_payout_address
            )
            or wallet.payout_verified is not True
            or type(wallet.backup) is not WalletBackupResult
            or wallet.backup.verified is not True
            or not MinerReaderWalletLifecycle._valid_backup_destination(
                wallet.backup.destination
            )
            or not isinstance(wallet.backup.sha256, str)
            or _SHA256_RE.fullmatch(wallet.backup.sha256) is None
            or type(wallet.backup.size_bytes) is not int
            or wallet.backup.size_bytes <= 0
        ):
            raise BrokerHostError(
                "wallet payout or verified backup evidence is incomplete"
            )

    def _prepare_authorized_session(self, request: dict) -> dict:
        nonce = request["nonce"]
        installation_id = request["installation_id"]
        if installation_id != self._installation_id:
            raise BrokerHostError("session installation identity mismatch")
        if self._owner_core_lifecycle is None:
            raise BrokerHostError("owner Core lifecycle unavailable")
        if self._wallet_lifecycle is None:
            raise BrokerHostError("owner wallet lifecycle unavailable")

        with self._session_lock:
            if nonce in self._seen_session_nonces:
                raise BrokerHostError("session preparation nonce replay rejected")
            if self._active_session_nonce is not None:
                raise BrokerHostError("duplicate active mining session preparation")
            self._seen_session_nonces.add(nonce)
            self._active_session_nonce = nonce
            self._session_generation += 1
            generation = self._session_generation
            self._session_state = "PREPARING"
            self._session_result = None
            self._session_error = None
            self._session_cancel_event = threading.Event()
            self._owned_core_identity = None
            self._session_core_identity = None
            self._session_adopted_core = False
            self._session_cleanup_complete = False
            cancel_event = self._session_cancel_event

        def worker():
            try:
                if cancel_event.is_set():
                    raise BrokerHostError("session preparation cancelled")
                self._transition_session(
                    nonce, generation, "CORE_STARTING"
                )
                from core.core_lifecycle_contract import (
                    CoreLifecycleAction,
                    CoreOperationPermit,
                )
                permit = CoreOperationPermit(
                    CoreLifecycleAction.START,
                    self._installation_id,
                    "session-" + nonce,
                )
                core_status = self._owner_core_lifecycle.start_for_wallet(
                    permit,
                    cancellation=cancel_event,
                    policy=self._owner_sync_policy,
                    process_observer=lambda status, started: (
                        self._observe_session_core(
                            nonce,
                            generation,
                            status,
                            started,
                        )
                    ),
                )
                if cancel_event.is_set():
                    raise BrokerHostError("session preparation cancelled")
                identity = self._validate_core_session_status(
                    core_status,
                    mining=False,
                )
                with self._session_lock:
                    observed_identity = self._session_core_identity
                    if observed_identity is None:
                        self._session_core_identity = identity
                        self._session_adopted_core = True
                        observed_identity = identity
                if observed_identity != identity:
                    raise BrokerHostError("Core process changed during startup")

                self._transition_session(
                    nonce, generation, "WALLET_PREPARING"
                )
                if cancel_event.is_set():
                    raise BrokerHostError("session preparation cancelled")
                wallet_identity_status = self._owner_core_lifecycle.status()
                if (
                    self._validate_core_session_status(
                        wallet_identity_status,
                        mining=False,
                    )
                    != identity
                ):
                    raise BrokerHostError(
                        "Core process changed before wallet preparation"
                    )
                wallet = self._wallet_lifecycle.ensure_wallet(
                    self._wallet_authorization,
                    cancellation=cancel_event,
                    policy=self._owner_sync_policy,
                )
                if cancel_event.is_set():
                    raise BrokerHostError("session preparation cancelled")
                self._validate_session_wallet(wallet)
                post_wallet_status = self._owner_core_lifecycle.status()
                if (
                    self._validate_core_session_status(
                        post_wallet_status,
                        mining=False,
                    )
                    != identity
                ):
                    raise BrokerHostError(
                        "Core process changed during wallet preparation"
                    )

                self._transition_session(
                    nonce, generation, "SYNCHRONIZING"
                )
                core_status = (
                    self._owner_core_lifecycle.wait_until_synchronized(
                        permit,
                        cancellation=cancel_event,
                        policy=self._owner_sync_policy,
                    )
                )
                if cancel_event.is_set():
                    raise BrokerHostError("session preparation cancelled")
                if self._validate_core_session_status(
                    core_status,
                    mining=True,
                ) != identity:
                    raise BrokerHostError("Core process changed during synchronization")
                final_status = self._owner_core_lifecycle.status()
                if self._validate_core_session_status(
                    final_status,
                    mining=True,
                ) != identity:
                    raise BrokerHostError(
                        "Core process changed before readiness publication"
                    )

                result = {
                    "session_nonce": nonce,
                    "session_generation": generation,
                    "wallet_ready": True,
                    "payout_verified": True,
                    "payout_address": wallet.payout_address,
                    "backup_verified": True,
                    "backup_destination": wallet.backup.destination,
                    "backup_sha256": wallet.backup.sha256,
                    "backup_size": wallet.backup.size_bytes,
                    "synchronized": True,
                    "pid": final_status.pid,
                    "creation_time": final_status.creation_time,
                    "chain": CHAIN_TYPE,
                    "genesis_verified": True,
                }
                if not self._publish_session_ready(
                    nonce,
                    generation,
                    cancel_event,
                    result,
                ):
                    if cancel_event.is_set():
                        raise BrokerHostError("session preparation cancelled")
                    raise BrokerHostError(
                        "session ownership changed before readiness publication"
                    )
            except Exception as exc:
                cleanup_error = self._cleanup_owned_core(nonce, generation)
                if cancel_event.is_set():
                    self._transition_session(
                        nonce,
                        generation,
                        "STOPPED" if cleanup_error is None else "FAILED",
                        error=(
                            "session preparation cancelled"
                            if cleanup_error is None
                            else "session preparation cancelled; " + cleanup_error
                        ),
                    )
                else:
                    self._transition_session(
                        nonce,
                        generation,
                        "FAILED",
                        error=(
                            str(exc)
                            if cleanup_error is None
                            else str(exc) + "; " + cleanup_error
                        ),
                    )

        with self._session_lock:
            self._session_worker = threading.Thread(
                target=worker,
                name="VAQYRON-Owner-Session",
                daemon=True,
            )
            self._session_worker.start()

        return {
            "operation": "session_prepare",
            "session_nonce": nonce,
            "session_generation": generation,
            "session_state": "PREPARING",
            "acknowledged": True,
        }

    def start_server(self) -> bool:
        if self._activation_enabled is not True:
            raise CoreOwnerBrokerDisabledError(
                "broker host activation is disabled"
            )
        if not callable(self._host_identity_verifier):
            raise BrokerHostError("broker host identity verifier unavailable")
        host_sid = self._host_identity_verifier()
        if (
            not isinstance(host_sid, str)
            or host_sid.casefold() != self._core_owner_sid.casefold()
        ):
            raise BrokerHostError("broker host is not running as CoreOwner")
        with self._server_lock:
            if self._server_thread is not None and self._server_thread.is_alive():
                return False
            try:
                handshake = self._host_operation(CoreOperation.STATUS)
                if (
                    not isinstance(handshake, dict)
                    or handshake.get("operation") != "status"
                ):
                    raise BrokerHostError("broker readiness handshake failed")
            except Exception as exc:
                raise BrokerHostError(
                    "broker readiness handshake failed"
                ) from exc
            cancellation = threading.Event()
            self._server_cancellation = cancellation

            def serve():
                try:
                    self.serve_until(
                        cancellation,
                        max_requests=65536,
                    )
                except Exception:
                    return

            thread = threading.Thread(
                target=serve,
                name="VAQYRON-CoreOwner-Broker",
                daemon=True,
            )
            self._server_thread = thread
            thread.start()
            return True

    def _release_active_session_for_shutdown(self) -> bool:
        with self._session_lock:
            nonce = self._active_session_nonce
            if nonce is None:
                return True
            generation = self._session_generation
            cancellation = self._session_cancel_event
            worker = self._session_worker
            if cancellation is not None:
                cancellation.set()
            self._session_state = "CANCELLING"

        if worker is not None:
            if worker is threading.current_thread():
                return False
            worker.join(timeout=self._timeout)
            if worker.is_alive():
                return False

        cleanup_error = self._cleanup_owned_core(nonce, generation)
        if cleanup_error is not None:
            with self._session_lock:
                if (
                    nonce == self._active_session_nonce
                    and generation == self._session_generation
                ):
                    self._session_error = cleanup_error
                    self._session_state = "CANCELLING"
            return False

        with self._session_lock:
            if nonce in self._released_session_nonces:
                return True
            if (
                nonce != self._active_session_nonce
                or generation != self._session_generation
            ):
                return False
            self._active_session_nonce = None
            self._session_state = "STOPPED"
            self._session_result = None
            self._session_error = None
            self._session_cancel_event = None
            self._session_worker = None
            self._released_session_nonces.add(nonce)
            self._released_session_generations[nonce] = generation
            self._owned_core_identity = None
            self._session_core_identity = None
            self._session_adopted_core = False
            self._session_cleanup_complete = True
        return True

    def stop_server(self) -> bool:
        with self._server_stop_lock:
            if not self._release_active_session_for_shutdown():
                return False
            with self._server_lock:
                thread = self._server_thread
                if thread is None:
                    return True
                if self._server_cancellation is not None:
                    self._server_cancellation.set()
            if thread is threading.current_thread():
                return False
            thread.join(timeout=min(5.0, max(0.1, self._timeout)))
            with self._server_lock:
                if thread.is_alive():
                    return False
                if self._server_thread is thread:
                    self._server_thread = None
                    self._server_cancellation = None
                return self._server_thread is None

    @property
    def server_running(self) -> bool:
        return (
            self._server_thread is not None
            and self._server_thread.is_alive()
        )

    def _handle_wallet_operation(self, operation: str) -> dict:
        if self._activation_enabled is not True:
            raise BrokerHostError("wallet host activation is disabled")
        if operation not in ("wallet_prepare", "wallet_status", "payout_verify"):
            raise BrokerHostError("unsupported wallet operation")
        if not callable(self._host_identity_verifier):
            raise BrokerHostError("wallet host identity verifier unavailable")
        host_sid = self._host_identity_verifier()
        if (
            not isinstance(host_sid, str)
            or host_sid.casefold() != self._core_owner_sid.casefold()
        ):
            raise BrokerHostError("wallet host is not running as CoreOwner")
        if self._wallet_lifecycle is None:
            raise BrokerHostError("wallet lifecycle is unavailable")
        if operation == "wallet_status":
            if callable(
                getattr(self._wallet_lifecycle, "inspect_wallet_status", None)
            ):
                status = self._wallet_lifecycle.inspect_wallet_status()
                return {
                    "operation": operation,
                    **status,
                }
            return {
                "operation": operation,
                "wallet_ready": False,
                "payout_address": None,
                "backup_verified": False,
            }
        if operation == "payout_verify":
            if callable(
                getattr(self._wallet_lifecycle, "verify_payout_status", None)
            ):
                status = self._wallet_lifecycle.verify_payout_status()
                return {
                    "operation": operation,
                    **status,
                }
            return {
                "operation": operation,
                "wallet_ready": False,
                "payout_address": None,
                "backup_verified": False,
            }
        if not callable(
            getattr(self._wallet_lifecycle, "ensure_wallet", None)
        ):
            raise BrokerHostError("wallet lifecycle method unavailable")
        wallet = self._wallet_lifecycle.ensure_wallet(
            self._wallet_authorization,
            cancellation=self._server_cancellation,
        )
        return {
            "operation": operation,
            "wallet_ready": bool(wallet.payout_verified),
            "payout_address": wallet.payout_address,
            "backup_verified": (
                wallet.backup is not None
                and wallet.backup.verified is True
            ),
            "backup_destination": (
                wallet.backup.destination if wallet.backup is not None else None
            ),
            "backup_sha256": (
                wallet.backup.sha256 if wallet.backup is not None else None
            ),
            "backup_size": (
                wallet.backup.size_bytes if wallet.backup is not None else None
            ),
        }

    def request(
        self,
        operation: CoreOperation,
        installation_id: str,
        ipc_request: CoreOwnerIpcRequest | None = None,
        connected_client_sid: str | None = None,
        *,
        process_observer=None,
    ) -> CoreBrokerResponse:
        if not callable(self._host_identity_verifier):
            raise BrokerHostError("host process identity verifier unavailable")
        host_sid = self._host_identity_verifier()
        if (
            not isinstance(host_sid, str)
            or host_sid.casefold() != self._core_owner_sid.casefold()
        ):
            raise BrokerHostError("broker host process is not running as CoreOwner")
        if ipc_request is None:
            ipc_request = CoreOwnerIpcRequest(
                operation,
                installation_id,
                "host-" + uuid.uuid4().hex,
                float(self._clock()),
            )
        if process_observer is None:
            response = self._broker.request(
                operation,
                installation_id,
                ipc_request,
                host_sid,
            )
        else:
            response = self._broker.request(
                operation,
                installation_id,
                ipc_request,
                host_sid,
                process_observer=process_observer,
            )
        return response

    def _handle_pipe_request(
        self,
        request: dict,
        connected_client_sid: str,
    ) -> dict:
        if self._activation_enabled is not True:
            raise CoreOwnerBrokerDisabledError(
                "broker host activation is disabled"
            )
        operation_name = request["operation"]
        if operation_name == "session_prepare":
            if connected_client_sid.casefold() != self._miner_reader_sid.casefold():
                raise BrokerHostError(
                    "session preparation is restricted to the MinerReader"
                )
            return self._prepare_authorized_session(request)
        if operation_name in ("session_status", "session_cancel", "session_release"):
            if connected_client_sid.casefold() != self._miner_reader_sid.casefold():
                raise BrokerHostError(
                    "session control is restricted to the MinerReader"
                )
            nonce = request["nonce"]
            if operation_name == "session_cancel":
                with self._session_lock:
                    if nonce in self._released_session_nonces:
                        return {
                            "operation": "session_cancel",
                            "session_nonce": nonce,
                            "session_generation": (
                                self._released_session_generations[nonce]
                            ),
                            "session_state": "STOPPED",
                        }
                    if nonce != self._active_session_nonce:
                        raise BrokerHostError(
                            "mismatched or inactive session nonce"
                        )
                    if self._session_state in ("STOPPED", "FAILED"):
                        response_state = self._session_state
                    else:
                        self._session_state = "CANCELLING"
                        if self._session_cancel_event is not None:
                            self._session_cancel_event.set()
                        response_state = "CANCELLING"
                    generation = self._session_generation
                return {
                    "operation": "session_cancel",
                    "session_nonce": nonce,
                    "session_generation": generation,
                    "session_state": response_state,
                }
            if operation_name == "session_release":
                with self._session_lock:
                    if nonce in self._released_session_nonces:
                        return {
                            "operation": "session_release",
                            "session_nonce": nonce,
                            "session_generation": (
                                self._released_session_generations[nonce]
                            ),
                            "released": True,
                            "session_state": "STOPPED",
                        }
                    if nonce != self._active_session_nonce:
                        raise BrokerHostError("mismatched session release nonce")
                    generation = self._session_generation
                    cancel_event = self._session_cancel_event
                    worker = self._session_worker
                    if cancel_event is not None:
                        cancel_event.set()
                    self._session_state = "CANCELLING"
                if worker is not None:
                    worker.join(timeout=self._timeout)
                    with self._session_lock:
                        if (
                            nonce != self._active_session_nonce
                            or generation != self._session_generation
                        ):
                            if nonce in self._released_session_nonces:
                                return {
                                    "operation": "session_release",
                                    "session_nonce": nonce,
                                    "session_generation": (
                                        self._released_session_generations[nonce]
                                    ),
                                    "released": True,
                                    "session_state": "STOPPED",
                                }
                            raise BrokerHostError(
                                "session ownership changed while joining worker"
                            )
                        if worker.is_alive():
                            return {
                                "operation": "session_release",
                                "session_nonce": nonce,
                                "session_generation": generation,
                                "released": False,
                                "session_state": "CANCELLING",
                            }
                cleanup_error = self._cleanup_owned_core(nonce, generation)
                if cleanup_error is not None:
                    with self._session_lock:
                        if (
                            nonce != self._active_session_nonce
                            or generation != self._session_generation
                        ):
                            raise BrokerHostError("session ownership changed during cleanup")
                        self._session_error = cleanup_error
                        self._session_state = "CANCELLING"
                    return {
                        "operation": "session_release",
                        "session_nonce": nonce,
                        "session_generation": generation,
                        "released": False,
                        "session_state": "CANCELLING",
                        "error": cleanup_error,
                    }
                with self._session_lock:
                    if nonce in self._released_session_nonces:
                        return {
                            "operation": "session_release",
                            "session_nonce": nonce,
                            "session_generation": (
                                self._released_session_generations[nonce]
                            ),
                            "released": True,
                            "session_state": "STOPPED",
                        }
                    if (
                        nonce != self._active_session_nonce
                        or generation != self._session_generation
                    ):
                        raise BrokerHostError("session ownership changed during release")
                    self._active_session_nonce = None
                    self._session_state = "STOPPED"
                    self._session_result = None
                    self._session_error = None
                    self._session_cancel_event = None
                    self._session_worker = None
                    self._released_session_nonces.add(nonce)
                    self._released_session_generations[nonce] = generation
                    self._owned_core_identity = None
                    self._session_core_identity = None
                    self._session_adopted_core = False
                    self._session_cleanup_complete = True
                return {
                    "operation": "session_release",
                    "session_nonce": nonce,
                    "session_generation": generation,
                    "released": True,
                    "session_state": "STOPPED",
                }
            with self._session_lock:
                if nonce != self._active_session_nonce:
                    raise BrokerHostError("mismatched or inactive session nonce")
                generation = self._session_generation
                state = self._session_state
                result = self._session_result
                error = self._session_error
            response = {
                "operation": "session_status",
                "session_nonce": nonce,
                "session_generation": generation,
                "session_state": state,
            }
            if state == "READY" and type(result) is dict:
                for key in (
                    "session_generation",
                    "wallet_ready",
                    "payout_verified",
                    "payout_address",
                    "backup_verified",
                    "backup_destination",
                    "backup_sha256",
                    "backup_size",
                    "synchronized",
                    "pid",
                    "creation_time",
                    "chain",
                    "genesis_verified",
                ):
                    if key in result:
                        response[key] = result[key]
            elif state == "FAILED":
                response["error"] = error or "session preparation failed"
            return response
        if operation_name in ("wallet_prepare", "wallet_status", "payout_verify"):
            if connected_client_sid.casefold() != self._core_owner_sid.casefold():
                raise BrokerHostError(
                    "privileged wallet operations are restricted to CoreOwner"
                )
            if not callable(
                getattr(self, "_handle_wallet_operation", None)
            ):
                raise BrokerHostError("wallet host operation unavailable")
            return self._handle_wallet_operation(operation_name)
        if operation_name not in ("start", "status", "stop"):
            raise BrokerHostError("unsupported host operation")
        operation = CoreOperation(request["operation"])
        ipc_request = CoreOwnerIpcRequest(
            operation,
            request["installation_id"],
            request["nonce"],
            float(request["issued_at"]),
        )
        response = self._broker.request(
            operation,
            request["installation_id"],
            ipc_request,
            connected_client_sid,
        )
        if operation is CoreOperation.STOP:
            with self._session_lock:
                self._active_session_nonce = None
        snapshot = response.snapshot
        return {
            "operation": response.operation.value,
            "authenticated_stop_accepted": response.authenticated_stop_accepted,
            "snapshot": {
                "state": snapshot.state.value,
                "pid": snapshot.pid,
                "creation_time": snapshot.creation_time,
                "owner_sid": snapshot.owner_sid,
                "executable_path": snapshot.executable_path,
                "executable_sha256": snapshot.executable_sha256,
                "executable_size": snapshot.executable_size,
                "profile_id": snapshot.profile_id,
                "command_line_sha256": snapshot.command_line_sha256,
                "chain": snapshot.chain,
                "genesis": snapshot.genesis,
                "rpc_available": snapshot.rpc_available,
                "synchronized": snapshot.synchronized,
            },
        }

    def serve_once(self) -> dict:
        if self._activation_enabled is not True:
            raise CoreOwnerBrokerDisabledError(
                "broker host activation is disabled"
            )
        return self._server.serve_once()

    def serve_until(
        self,
        cancellation,
        *,
        max_requests: int | None = None,
    ) -> int:
        if type(max_requests) not in (int, type(None)):
            raise BrokerHostError("broker host request bound is invalid")
        if max_requests is not None and max_requests <= 0:
            raise BrokerHostError("broker host request bound is invalid")
        if cancellation is None or not hasattr(cancellation, "is_set"):
            raise BrokerHostError("broker host cancellation is invalid")
        if self._activation_enabled is not True:
            raise CoreOwnerBrokerDisabledError(
                "broker host activation is disabled"
            )
        count = 0
        while not cancellation.is_set():
            if max_requests is not None and count >= max_requests:
                break
            try:
                self.serve_once()
            except CoreOwnerBrokerDisabledError:
                raise
            except Exception:
                if cancellation.is_set():
                    break
                continue
            count += 1
        return count

    def status(self) -> dict:
        return self._pipe_request(CoreOperation.STATUS)

    def start_managed_core(self) -> dict:
        return self._host_operation(CoreOperation.START)

    def stop_managed_core(self) -> dict:
        return self._host_operation(CoreOperation.STOP)

    def _host_operation(self, operation: CoreOperation) -> dict:
        if self._activation_enabled is not True:
            raise CoreOwnerBrokerDisabledError(
                "broker host activation is disabled"
            )
        if not callable(self._host_identity_verifier):
            raise BrokerHostError(
                "host process identity verifier is unavailable"
            )
        host_sid = self._host_identity_verifier()
        if host_sid.casefold() != self._core_owner_sid.casefold():
            raise BrokerHostError(
                "broker host process is not running as CoreOwner"
            )
        ipc_request = CoreOwnerIpcRequest(
            operation,
            self._installation_id,
            "host-" + uuid.uuid4().hex,
            float(self._clock()),
        )
        response = self._broker.request(
            operation,
            self._installation_id,
            ipc_request,
            host_sid,
        )
        snapshot = response.snapshot
        return {
            "operation": response.operation.value,
            "authenticated_stop_accepted": response.authenticated_stop_accepted,
            "snapshot": {
                "state": snapshot.state.value,
                "pid": snapshot.pid,
                "creation_time": snapshot.creation_time,
                "owner_sid": snapshot.owner_sid,
            },
        }

    def _pipe_request(self, operation: CoreOperation) -> dict:
        if self._activation_enabled is not True:
            raise CoreOwnerBrokerDisabledError(
                "broker host activation is disabled"
            )
        request = {
            "operation": operation.value,
            "installation_id": self._installation_id,
            "nonce": "pipe-" + uuid.uuid4().hex,
            "issued_at": float(self._clock()),
        }
        return self._client.request(request)


def run_owner_broker_host(
    host: WindowsCoreOwnerBrokerHost,
    *,
    cancellation=None,
    max_requests: int = 65536,
) -> int:
    if type(host) is not WindowsCoreOwnerBrokerHost:
        raise BrokerHostError("owner broker host implementation is invalid")
    if cancellation is None or not hasattr(cancellation, "is_set"):
        raise BrokerHostError("owner broker cancellation is required")
    if type(max_requests) is not int or not 1 <= max_requests <= 65536:
        raise BrokerHostError("owner broker request bound is invalid")
    if not host.start_server():
        raise BrokerHostError("owner broker host is already running or unavailable")
    try:
        import time
        while not cancellation.is_set() and host.server_running:
            time.sleep(0.1)
        return 0
    finally:
        host.stop_server()
