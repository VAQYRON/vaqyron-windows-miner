"""Network-pinned, read-only named-pipe broker for hybrid services."""

from __future__ import annotations

import base64
import binascii
import ctypes
import ctypes.wintypes as wintypes
import hashlib
import json
import math
import os
import re
import secrets
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from config.hybrid_runtime import (
    HybridRuntimeConfiguration,
    is_supported_runtime_configuration,
)
from installer.hybrid_msi_authorization import (
    MsiAuthorizationError,
    MsiSignatureTrustBoundary,
    _PINNED_RELEASE_KEY_SHA256,
)
from core.hybrid_mining_authorization import (
    HybridMiningAuthorization,
    HybridMiningAuthorizationError,
    HybridMiningAuthorizationExpired,
    HybridMiningAuthorizationIssuer,
    HybridMiningAuthorizationRollbackError,
)
from core.windows_core_lifecycle import CoreReadinessError
from core.windows_named_pipe import (
    MAX_REQUEST_BYTES,
    MAX_RESPONSE_BYTES,
    NamedPipeError,
    NamedPipeRequestRejectedError,
    NativePipeBoundary,
    WindowsNamedPipeClient,
    WindowsNamedPipeServer,
)
from core.windows_broker_security import (
    BrokerObjectAccessError,
    ensure_current_core_broker_access,
)
from core.physical_mining_evidence import (
    PhysicalMiningEvidenceError,
    PhysicalMiningEvidenceStore,
    PhysicalMiningEvidenceComposition,
)
from miner.rpc_client import RpcTimeoutError
from miner.windows_hybrid_verification import (
    HybridPreStartEvidence,
    HybridVerificationError,
    NativeProcessIdentity,
    WindowsHybridRuntimeVerifier,
)
from wallet.wallet_contract import (
    WalletRpcFailure,
    WalletRpcTimeout,
)


_NONCE_RE = re.compile(r"[A-Za-z0-9_-]{16,128}")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_RUN_ID_RE = re.compile(r"[0-9a-f]{32}")
_SANDBOX_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,128}")
_PIPE_TIMEOUT_MESSAGE = "named-pipe connection timed out"
_ERROR_BROKEN_PIPE = 109
_ERROR_NO_DATA = 232
_CLIENT_DISCONNECT_ERRORS = frozenset({_ERROR_BROKEN_PIPE, _ERROR_NO_DATA})
_CLIENT_DISCONNECT_APIS = frozenset(
    {"ReadFile", "WriteFile", "GetOverlappedResult"}
)
_MAX_NONCES = 4096
_MAX_SANDBOX_ENVELOPE_BYTES = 12 * 1024
_MAX_SANDBOX_PUBLIC_ANCHOR_BYTES = 16 * 1024
_SYSTEM_SID = "S-1-5-18"
_SANDBOX_PROFILE_PURPOSE = "vaqyron-hybrid-sandbox-runtime-acceptance"
_SANDBOX_PROFILE_ALGORITHM = "ECDSA-P256-SHA256"
_VIRTUALBOX_PROFILE_PURPOSE = "vaqyron-hybrid-virtualbox-runtime-acceptance"
_VIRTUALBOX_PROFILE_PROVIDER = "VirtualBox"
_VIRTUALBOX_PROFILE_SCHEMA = 2
_VIRTUALBOX_UUID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
)
_VIRTUALBOX_CHAIN_SEED_MAX_AGE_SECONDS = 24 * 60 * 60
_VIRTUALBOX_BASE_OPERATIONS = (
    "verify-payload",
    "provision-testnet-services",
    "provision-production-runtime",
    "start-core",
    "verify-authenticated-testnet-rpc",
    "create-or-load-testnet-wallet",
    "verify-payout-address",
    "start-miner",
    "issue-and-consume-production-mining-authorization",
    "run-native-yespower",
    "submit-and-verify-testnet-block",
    "verify-coinbase-payout",
    "graceful-stop-miner",
    "graceful-stop-core",
    "restart-and-verify-persistence",
    "identity-checked-service-cleanup",
)
_BROKER_REJECTION_RESPONSE = {
    "schema_version": 1,
    "error": "request_rejected",
}
_BROKER_TEMP_READINESS_RESPONSE = {
    "schema_version": 1,
    "error": "temporary_readiness_unavailable",
}


def _is_finite_number(value: object) -> bool:
    if type(value) not in (int, float):
        return False
    try:
        return math.isfinite(float(value))
    except OverflowError:
        return False


def _is_transient_wallet_rpc_error(exc: BaseException) -> bool:
    return isinstance(exc, WalletRpcTimeout) or (
        isinstance(exc, WalletRpcFailure)
        and getattr(exc, "transient", False) is True
    )


def _is_client_disconnect_error(exc: Exception) -> bool:
    return (
        isinstance(exc, NamedPipeError)
        and exc.win32_error in _CLIENT_DISCONNECT_ERRORS
        and exc.native_api in _CLIENT_DISCONNECT_APIS
    )


def _unique_json_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def _canonical_json(document):
    return json.dumps(
        document,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def _decode_profile_field(value, *, expected_length=None, maximum_length):
    if type(value) is not str:
        raise ValueError("invalid encoded profile field")
    decoded = base64.b64decode(value.encode("ascii"), validate=True)
    if (
        not decoded
        or len(decoded) > maximum_length
        or (
            expected_length is not None
            and len(decoded) != expected_length
        )
    ):
        raise ValueError("invalid encoded profile field")
    return decoded


def _windows_process_creation_time(process_id: int) -> int:
    if type(process_id) is not int or process_id <= 0 or os.name != "nt":
        raise HybridBrokerError(
            "sandbox acceptance process lifetime is not verified"
        )
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [
        wintypes.DWORD,
        wintypes.BOOL,
        wintypes.DWORD,
    ]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    process = kernel32.OpenProcess(0x1000, False, process_id)
    if not process:
        raise HybridBrokerError(
            "sandbox acceptance process lifetime is not verified"
        )

    class _FileTime(ctypes.Structure):
        _fields_ = [("low", wintypes.DWORD), ("high", wintypes.DWORD)]

    creation = _FileTime()
    exit_time = _FileTime()
    kernel_time = _FileTime()
    user_time = _FileTime()
    exit_code = wintypes.DWORD()
    kernel32.GetProcessTimes.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_FileTime),
        ctypes.POINTER(_FileTime),
        ctypes.POINTER(_FileTime),
        ctypes.POINTER(_FileTime),
    ]
    kernel32.GetProcessTimes.restype = wintypes.BOOL
    kernel32.GetExitCodeProcess.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    try:
        if (
            not kernel32.GetProcessTimes(
                process,
                ctypes.byref(creation),
                ctypes.byref(exit_time),
                ctypes.byref(kernel_time),
                ctypes.byref(user_time),
            )
            or not kernel32.GetExitCodeProcess(process, ctypes.byref(exit_code))
            or exit_code.value != 259
        ):
            raise HybridBrokerError(
                "sandbox acceptance process lifetime is not verified"
            )
        return (int(creation.high) << 32) | int(creation.low)
    finally:
        kernel32.CloseHandle(process)


class HybridBrokerError(RuntimeError):
    pass


class HybridBrokerFatalError(HybridBrokerError):
    """Fatal broker runtime integrity, composition, clock, or network-binding failure."""

    def __init__(
        self,
        message: str,
        *,
        predicate: str = "broker.fatal_integrity_error",
    ) -> None:
        self.predicate = predicate
        super().__init__(message)


class HybridBrokerRequestRejectedError(HybridBrokerError):
    """Recoverable per-request rejection that must not terminate the broker serving loop."""

    recoverable_request_error = True

    def __init__(
        self,
        message: str,
        *,
        predicate: str,
        operation: str | None = None,
        wire_error: str = "request_rejected",
    ) -> None:
        if wire_error not in ("request_rejected", "temporary_readiness_unavailable"):
            raise ValueError("unsupported broker wire_error")
        self.predicate = predicate
        self.operation = operation
        self.wire_error = wire_error
        super().__init__(message)


class HybridBrokerTemporaryReadinessError(HybridBrokerRequestRejectedError):
    """Recoverable per-request rejection due to temporary Core/wallet/RPC readiness unavailability."""

    def __init__(
        self,
        message: str,
        *,
        predicate: str,
        operation: str | None = None,
    ) -> None:
        super().__init__(
            message,
            predicate=predicate,
            operation=operation,
            wire_error="temporary_readiness_unavailable",
        )


@dataclass(frozen=True, slots=True)
class HybridBrokerStatus:
    installation_id: str
    network: str
    genesis: str
    core_ready: bool
    wallet_ready: bool
    synchronized: bool
    observed_at: float | None = None
    payout_ready: bool = False
    payout_address: str | None = None

    def __post_init__(self) -> None:
        if (
            type(self.installation_id) is not str
            or type(self.network) is not str
            or type(self.genesis) is not str
            or type(self.core_ready) is not bool
            or type(self.wallet_ready) is not bool
            or type(self.synchronized) is not bool
            or (
                self.observed_at is not None
                and not _is_finite_number(self.observed_at)
            )
            or type(self.payout_ready) is not bool
            or type(self.payout_address) not in (str, type(None))
            or (self.payout_ready and not self.payout_address)
        ):
            raise HybridBrokerError("hybrid broker status is malformed")


def _hybrid_pipe_sddl(configuration: HybridRuntimeConfiguration) -> str:
    return (
        f"O:{configuration.core_service_sid}D:P"
        "(A;;0x001F01FF;;;SY)"
        "(A;;0x001F01FF;;;BA)"
        f"(A;;0x0012019F;;;{configuration.core_service_sid})"
        f"(A;;0x0012019F;;;{configuration.miner_service_sid})"
    )


class _PinnedPipeBoundary:
    def __init__(
        self,
        configuration: HybridRuntimeConfiguration,
        native: NativePipeBoundary,
    ):
        self._configuration = configuration
        self._native = native
        self._endpoint = configuration.services.broker_pipe
        self._sddl = _hybrid_pipe_sddl(configuration)
        self._legacy_sddl = (
            "D:P"
            "(A;;GA;;;SY)"
            f"(A;;GA;;;{configuration.core_service_sid})"
            f"(A;;GA;;;{configuration.miner_service_sid})"
        )
        self.last_client_process_id: int | None = None
        # GUI polling and mining share this boundary but never each other's PID.
        self._peer = threading.local()

    @property
    def last_server_process_id(self):
        return getattr(self._peer, "pid", None)

    def create_server(self, name: str, security_descriptor: str) -> int:
        if name != self._endpoint or security_descriptor != self._legacy_sddl:
            raise NamedPipeError("hybrid pipe endpoint or ACL is not canonical")
        return self._native.create_server(name, self._sddl)

    def connect_server(self, name: str, timeout_seconds: float) -> int:
        if name != self._endpoint:
            raise NamedPipeError("hybrid pipe endpoint is not canonical")
        return self._native.connect_server(name, timeout_seconds)

    def get_client_sid(self, handle: int) -> str:
        self.last_client_process_id = self._native.get_client_process_id(handle)
        if (
            type(self.last_client_process_id) is not int
            or self.last_client_process_id <= 0
        ):
            raise NamedPipeError("hybrid named-pipe client process is invalid")
        return self._native.get_client_sid(handle)

    def get_server_sid(self, handle: int) -> str:
        self._peer.pid = self._native.get_server_process_id(handle)
        if (
            type(self.last_server_process_id) is not int
            or self.last_server_process_id <= 0
        ):
            raise NamedPipeError("hybrid named-pipe server process is invalid")
        return self._native.get_server_sid(handle)

    def read(self, handle: int, size: int, timeout_seconds: float) -> bytes:
        if size > max(MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES):
            raise NamedPipeError("hybrid pipe read exceeds its limit")
        return self._native.read(handle, size, timeout_seconds)

    def write(self, handle: int, data: bytes, timeout_seconds: float) -> None:
        if len(data) > max(MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES):
            raise NamedPipeError("hybrid pipe write exceeds its limit")
        self._native.write(handle, data, timeout_seconds)

    def close(self, handle: int) -> None:
        self._native.close(handle)


class HybridBrokerServer:
    def __init__(
        self,
        configuration: HybridRuntimeConfiguration,
        status_provider: Callable[[], HybridBrokerStatus],
        *,
        native: NativePipeBoundary,
        runtime_verifier: WindowsHybridRuntimeVerifier,
        pre_start: HybridPreStartEvidence,
        mining_authorization_issuer: HybridMiningAuthorizationIssuer | None = None,
        rpc_observer: Callable[[str, list, bool], object] | None = None,
        physical_mining_evidence_store: PhysicalMiningEvidenceStore | None = None,
        physical_mining_evidence_composition: PhysicalMiningEvidenceComposition | None = None,
        core_process_id: int | None = None,
        diagnostic_sink=None,
        clock: Callable[[], float] = time.time,
        timeout_seconds: float = 5.0,
    ):
        if (
            not is_supported_runtime_configuration(configuration)
            or not callable(status_provider)
            or not callable(getattr(native, "create_server", None))
            or type(runtime_verifier) is not WindowsHybridRuntimeVerifier
            or type(pre_start) is not HybridPreStartEvidence
            or (
                mining_authorization_issuer is not None
                and type(mining_authorization_issuer)
                is not HybridMiningAuthorizationIssuer
                or (
                    mining_authorization_issuer is not None
                    and mining_authorization_issuer._configuration
                    is not configuration
                )
            )
            or (rpc_observer is not None and not callable(rpc_observer))
            or (
                physical_mining_evidence_store is not None
                and type(physical_mining_evidence_store)
                is not PhysicalMiningEvidenceStore
            )
            or (
                physical_mining_evidence_composition is not None
                and type(physical_mining_evidence_composition)
                is not PhysicalMiningEvidenceComposition
            )
            or (
                physical_mining_evidence_composition is not None
                and (type(core_process_id) is not int or core_process_id <= 0)
            )
            or (
                physical_mining_evidence_store is not None
                and physical_mining_evidence_composition is not None
            )
            or (
                diagnostic_sink is not None
                and not (
                    callable(diagnostic_sink)
                    or callable(getattr(diagnostic_sink, "emit", None))
                )
            )
            or not callable(clock)
            or type(timeout_seconds) not in (int, float)
            or not 0 < timeout_seconds <= 30
        ):
            raise HybridBrokerError("hybrid broker configuration is invalid")
        self._configuration = configuration
        self._status_provider = status_provider
        self._runtime_verifier = runtime_verifier
        self._pre_start = pre_start
        self._mining_authorization_issuer = mining_authorization_issuer
        self._rpc_observer = rpc_observer
        if physical_mining_evidence_composition is not None:
            physical_mining_evidence_store = PhysicalMiningEvidenceStore(
                physical_mining_evidence_composition,
                core_process_id=core_process_id,
            )
        self._physical_mining_evidence_store = physical_mining_evidence_store
        self._diagnostic_sink = diagnostic_sink
        self._clock = clock
        self._nonce_lock = threading.Lock()
        self._nonces: dict[str, float] = {}
        boundary = _PinnedPipeBoundary(configuration, native)
        self._native = boundary
        self._server = WindowsNamedPipeServer(
            configuration.installation_id,
            self._handle_request,
            native=boundary,
            core_owner_sid=configuration.core_service_sid,
            miner_reader_sid=configuration.miner_service_sid,
            diagnostic_sink=diagnostic_sink,
            timeout_seconds=float(timeout_seconds),
        )
        self._server._endpoint = configuration.services.broker_pipe

    @property
    def endpoint(self) -> str:
        return self._configuration.services.broker_pipe

    @property
    def security_descriptor(self) -> str:
        return _hybrid_pipe_sddl(self._configuration)

    def serve_once(self) -> dict:
        return self._server.serve_once()

    def _handle_request(self, request: dict, client_sid: str) -> dict:
        configuration = self._configuration
        if type(request) is not dict:
            raise HybridBrokerRequestRejectedError(
                "hybrid broker request is unauthorized",
                predicate="broker.request_not_dict",
            )
        operation = request.get("operation")
        common_fields = {"operation", "installation_id", "nonce", "issued_at"}
        request_fields = {
            "status": common_fields,
            "issue_mining_authorization": common_fields
            | {"max_total_attempts", "max_runtime_seconds"},
            "consume_mining_authorization": common_fields
            | {"authorization"},
            "submit_physical_mining_evidence": common_fields
            | {"payload_b64", "signature_b64", "key_id", "algorithm"},
            "submit_physical_mining_restart_evidence": common_fields
            | {"payload_b64", "signature_b64", "key_id", "algorithm"},
            "acceptance_rpc": common_fields
            | {
                "role",
                "run_id",
                "profile_sha256",
                "authorization_envelope",
                "public_anchor",
                "client_process_id",
                "client_creation_time",
                "method",
                "params",
                "wallet",
            },
        }
        expected_fields = (
            request_fields.get(operation)
            if type(operation) is str
            else None
        )
        expected_client_sid = (
            _SYSTEM_SID
            if operation == "acceptance_rpc"
            else configuration.miner_service_sid
        )
        op_label = operation if type(operation) is str else None
        if expected_fields is None:
            raise HybridBrokerRequestRejectedError(
                "hybrid broker request is unauthorized",
                predicate="broker.operation_unsupported",
                operation=op_label,
            )
        if set(request) != expected_fields:
            raise HybridBrokerRequestRejectedError(
                "hybrid broker request is unauthorized",
                predicate="broker.request_fields_mismatch",
                operation=op_label,
            )
        if request["installation_id"] != configuration.installation_id:
            raise HybridBrokerRequestRejectedError(
                "hybrid broker request is unauthorized",
                predicate="broker.installation_id_mismatch",
                operation=op_label,
            )
        if (
            type(client_sid) is not str
            or client_sid.casefold() != expected_client_sid.casefold()
        ):
            raise HybridBrokerRequestRejectedError(
                "hybrid broker request is unauthorized",
                predicate="broker.client_sid_mismatch",
                operation=op_label,
            )
        if (
            type(request["nonce"]) is not str
            or _NONCE_RE.fullmatch(request["nonce"]) is None
        ):
            raise HybridBrokerRequestRejectedError(
                "hybrid broker request is unauthorized",
                predicate="broker.nonce_malformed",
                operation=op_label,
            )
        if not _is_finite_number(request["issued_at"]):
            raise HybridBrokerRequestRejectedError(
                "hybrid broker request is unauthorized",
                predicate="broker.issued_at_invalid",
                operation=op_label,
            )
        now = self._clock()
        if not _is_finite_number(now):
            raise HybridBrokerFatalError(
                "hybrid broker clock is invalid",
                predicate="broker.clock_invalid",
            )
        if abs(float(now) - float(request["issued_at"])) > 30:
            raise HybridBrokerRequestRejectedError(
                "hybrid broker request is stale",
                predicate="broker.request_stale",
                operation=op_label,
            )
        with self._nonce_lock:
            self._nonces = {
                nonce: issued
                for nonce, issued in self._nonces.items()
                if now - issued <= 60
            }
            if request["nonce"] in self._nonces:
                raise HybridBrokerRequestRejectedError(
                    "hybrid broker request was replayed",
                    predicate="broker.nonce_replayed",
                    operation=op_label,
                )
            if len(self._nonces) >= _MAX_NONCES:
                raise HybridBrokerRequestRejectedError(
                    "hybrid broker replay window is full",
                    predicate="broker.replay_window_full",
                    operation=op_label,
                )
            self._nonces[request["nonce"]] = request["issued_at"]
        if operation == "acceptance_rpc":
            try:
                return self._handle_acceptance_rpc(request, now)
            except HybridBrokerFatalError:
                raise
            except HybridBrokerRequestRejectedError:
                raise
            except HybridBrokerError as exc:
                raise HybridBrokerRequestRejectedError(
                    str(exc),
                    predicate="broker.acceptance_rpc_rejected",
                    operation=op_label,
                ) from exc
        client_process_id = self._native.last_client_process_id
        try:
            process = self._runtime_verifier.verify_service_host_process(
                configuration,
                self._pre_start,
                role="miner",
                process_id=client_process_id,
            )
        except HybridVerificationError as exc:
            raise HybridBrokerRequestRejectedError(
                "hybrid broker client process is unauthorized",
                predicate="broker.client_pid_unauthorized",
                operation=op_label,
            ) from exc
        if type(process) is not NativeProcessIdentity or process.process_id != client_process_id:
            raise HybridBrokerRequestRejectedError(
                "hybrid broker client process identity is invalid",
                predicate="broker.client_pid_mismatch",
                operation=op_label,
            )
        if process.user_sid.casefold() != configuration.miner_service_sid.casefold():
            raise HybridBrokerRequestRejectedError(
                "hybrid broker client process identity is invalid",
                predicate="broker.client_process_sid_mismatch",
                operation=op_label,
            )
        if operation in (
            "submit_physical_mining_evidence",
            "submit_physical_mining_restart_evidence",
        ):
            if self._physical_mining_evidence_store is None:
                raise HybridBrokerFatalError(
                    "mandatory authenticated physical mining evidence is not composed",
                    predicate="broker.evidence_store_uncomposed",
                )
            try:
                payload = base64.b64decode(
                    request["payload_b64"], validate=True,
                )
                signature = base64.b64decode(
                    request["signature_b64"], validate=True,
                )
            except (binascii.Error, ValueError, TypeError) as exc:
                raise HybridBrokerRequestRejectedError(
                    "physical mining evidence envelope is malformed",
                    predicate="broker.evidence_envelope_malformed",
                    operation=op_label,
                ) from exc
            try:
                kwargs = {
                    "signature": signature,
                    "key_id": request["key_id"],
                    "algorithm": request["algorithm"],
                }
                if operation == "submit_physical_mining_evidence":
                    kwargs["process"] = process
                    return self._physical_mining_evidence_store.record_execution(
                        payload, **kwargs,
                    )
                return self._physical_mining_evidence_store.record_restart(
                    payload, **kwargs,
                )
            except PhysicalMiningEvidenceError as exc:
                raise HybridBrokerFatalError(
                    "authenticated physical mining evidence integrity failure",
                    predicate="broker.physical_evidence_integrity_error",
                ) from exc
        try:
            status = self._status_provider()
        except HybridBrokerFatalError:
            raise
        except (TimeoutError, ConnectionError, RpcTimeoutError, WalletRpcTimeout) as exc:
            raise HybridBrokerTemporaryReadinessError(
                "Core or wallet RPC readiness is temporarily unavailable",
                predicate="broker.status_provider_rpc_timeout",
                operation=op_label,
            ) from exc
        except WalletRpcFailure as exc:
            if not _is_transient_wallet_rpc_error(exc):
                raise
            raise HybridBrokerTemporaryReadinessError(
                "Core or wallet RPC readiness is temporarily unavailable",
                predicate="broker.status_provider_rpc_timeout",
                operation=op_label,
            ) from exc
        except CoreReadinessError as exc:
            raise HybridBrokerTemporaryReadinessError(
                "Core or wallet readiness status collection temporarily failed",
                predicate="broker.status_provider_temporarily_unavailable",
                operation=op_label,
            ) from exc
        if (
            type(status) is not HybridBrokerStatus
            or status.installation_id != configuration.installation_id
            or status.network != configuration.network.name
            or status.genesis != configuration.network.genesis_hash
        ):
            raise HybridBrokerFatalError(
                "hybrid broker status is not bound to this network",
                predicate="broker.status_network_binding_violation",
            )
        if status.observed_at is not None and not _is_finite_number(status.observed_at):
            raise HybridBrokerTemporaryReadinessError(
                "Core/wallet readiness snapshot timestamp is invalid",
                predicate="broker.readiness_observed_at_invalid",
                operation=op_label,
            )
        response = {
            "schema_version": 1,
            "installation_id": status.installation_id,
            "network": status.network,
            "genesis": status.genesis,
            "core_ready": status.core_ready,
            "wallet_ready": status.wallet_ready,
            "synchronized": status.synchronized,
            "observed_at": (
                status.observed_at
                if status.observed_at is not None
                else self._clock()
            ),
            "payout_ready": status.payout_ready,
            "payout_address": status.payout_address,
        }
        if operation == "status":
            return response
        issuer = self._mining_authorization_issuer
        if issuer is None:
            raise HybridBrokerFatalError(
                "local TESTNET mining authorization is not composed",
                predicate="broker.mining_issuer_uncomposed",
            )
        status_checked_at = self._clock()
        if not _is_finite_number(status_checked_at):
            raise HybridBrokerFatalError(
                "hybrid broker clock is invalid",
                predicate="broker.status_clock_invalid",
            )
        if status.core_ready is not True:
            raise HybridBrokerTemporaryReadinessError(
                "Core readiness is missing",
                predicate="broker.readiness_core_not_ready",
                operation=op_label,
            )
        if status.wallet_ready is not True:
            raise HybridBrokerTemporaryReadinessError(
                "Wallet readiness is missing",
                predicate="broker.readiness_wallet_not_ready",
                operation=op_label,
            )
        if status.synchronized is not True:
            raise HybridBrokerTemporaryReadinessError(
                "Chain synchronization readiness is missing",
                predicate="broker.readiness_not_synchronized",
                operation=op_label,
            )
        if (
            status.payout_ready is not True
            or not isinstance(status.payout_address, str)
            or not status.payout_address
        ):
            raise HybridBrokerTemporaryReadinessError(
                "Payout address readiness is missing",
                predicate="broker.readiness_payout_not_ready",
                operation=op_label,
            )
        observed_at = status.observed_at
        if observed_at is None:
            raise HybridBrokerTemporaryReadinessError(
                "Core/wallet readiness snapshot is stale",
                predicate="broker.readiness_snapshot_stale",
                operation=op_label,
            )
        if not _is_finite_number(observed_at):
            raise HybridBrokerTemporaryReadinessError(
                "Core/wallet readiness snapshot timestamp is invalid",
                predicate="broker.readiness_observed_at_invalid",
                operation=op_label,
            )
        if abs(float(status_checked_at) - float(observed_at)) > 30.0:
            raise HybridBrokerTemporaryReadinessError(
                "Core/wallet readiness snapshot is stale",
                predicate="broker.readiness_snapshot_stale",
                operation=op_label,
            )
        try:
            if self._physical_mining_evidence_store is not None:
                self._physical_mining_evidence_store.require_execution_profile()
            if operation == "issue_mining_authorization":
                attempts = request["max_total_attempts"]
                runtime = request["max_runtime_seconds"]
                if (
                    type(attempts) is not int
                    or not 1 <= attempts <= 65_536
                    or not _is_finite_number(runtime)
                    or not 0 < float(runtime) <= 60.0
                ):
                    raise HybridBrokerRequestRejectedError(
                        "requested mining authorization budget is invalid",
                        predicate="broker.mining_budget_invalid",
                        operation=op_label,
                    )
                authorization = issuer.issue(
                    process,
                    max_total_attempts=attempts,
                    max_runtime_seconds=float(runtime),
                )
                return {
                    "schema_version": 1,
                    "authorization": authorization.to_document(),
                }
            authorization = HybridMiningAuthorization.from_document(
                request["authorization"]
            )
            try:
                issuer.consume(authorization, process)
            except HybridMiningAuthorizationExpired:
                self._emit_diagnostic("consume_mining_authorization", "expired", details={
                    "stage": "ledger_consumption",
                    "elapsed_ms": int(1000 * max(0, self._clock() - now)),
                    "remaining_ms": 0,
                })
                # An expired, otherwise verified request must not kill the broker.
                return {"schema_version": 1, "authorization_id": authorization.authorization_id,
                        "consumed": False, "error": "expired"}
            if self._physical_mining_evidence_store is not None:
                try:
                    self._physical_mining_evidence_store.capture_authorized_baseline(authorization)
                except (TimeoutError, ConnectionError, RpcTimeoutError, WalletRpcTimeout) as exc:
                    raise HybridBrokerTemporaryReadinessError(
                        "physical Core baseline was not established",
                        predicate="broker.physical_baseline_unavailable",
                        operation=op_label,
                    ) from exc
                except WalletRpcFailure as exc:
                    if not _is_transient_wallet_rpc_error(exc):
                        raise
                    raise HybridBrokerTemporaryReadinessError(
                        "physical Core baseline was not established",
                        predicate="broker.physical_baseline_unavailable",
                        operation=op_label,
                    ) from exc
            return {
                "schema_version": 1,
                "authorization_id": authorization.authorization_id,
                "consumed": True,
            }
        except PhysicalMiningEvidenceError as exc:
            raise HybridBrokerFatalError(
                "physical mining evidence integrity failure",
                predicate="broker.physical_evidence_integrity_error",
            ) from exc
        except HybridMiningAuthorizationRollbackError as exc:
            raise HybridBrokerFatalError(
                "local TESTNET mining authorization ledger rollback detected",
                predicate="broker.mining_authorization_rollback",
            ) from exc
        except HybridMiningAuthorizationError as exc:
            raise HybridBrokerRequestRejectedError(
                "local TESTNET mining authorization was rejected",
                predicate="broker.mining_authorization_rejected",
                operation=op_label,
            ) from exc

    def _handle_acceptance_rpc(self, request: dict, now: float) -> dict:
        run_id = request.get("run_id") if type(request) is dict else None
        requested_pid = (
            request.get("client_process_id")
            if type(request) is dict
            else None
        )
        requested_creation_time = (
            request.get("client_creation_time")
            if type(request) is dict
            else None
        )
        self._emit_diagnostic(
            "acceptance_rpc.requested_identity",
            "observed",
            run_id=run_id,
            details={
                "native_client_pid": self._native.last_client_process_id,
                "native_client_pid_type": type(
                    self._native.last_client_process_id
                ).__name__,
                "requested_pid": requested_pid,
                "requested_pid_type": type(requested_pid).__name__,
                "requested_creation_time": requested_creation_time,
                "requested_creation_time_type": type(
                    requested_creation_time
                ).__name__,
            },
        )
        identity_request_predicates = (
            (
                "broker.requested_pid_type",
                type(requested_pid) is not int,
            ),
            (
                "broker.requested_pid_invalid",
                type(requested_pid) is int and requested_pid <= 0,
            ),
            (
                "broker.requested_creation_time_type",
                type(requested_creation_time) is not int,
            ),
            (
                "broker.requested_creation_time_invalid",
                type(requested_creation_time) is int
                and requested_creation_time <= 0,
            ),
        )
        for predicate, rejected in identity_request_predicates:
            if rejected:
                self._emit_diagnostic(
                    "acceptance_rpc.requested_identity",
                    "rejected",
                    run_id=run_id,
                    details={
                        "failure_predicate": predicate,
                        "requested_pid": requested_pid,
                        "requested_pid_type": type(requested_pid).__name__,
                        "requested_creation_time": requested_creation_time,
                        "requested_creation_time_type": type(
                            requested_creation_time
                        ).__name__,
                    },
                )
        if (
            self._rpc_observer is None
            or request["role"] != "acceptance_runner"
            or type(request["run_id"]) is not str
            or _RUN_ID_RE.fullmatch(request["run_id"]) is None
            or type(request["profile_sha256"]) is not str
            or _SHA256_RE.fullmatch(request["profile_sha256"]) is None
            or type(request["client_process_id"]) is not int
            or request["client_process_id"] <= 0
            or type(request["client_creation_time"]) is not int
            or request["client_creation_time"] <= 0
        ):
            raise HybridBrokerError(
                "Sandbox acceptance RPC authorization is invalid"
            )
        required_operation = self._acceptance_rpc_operation(
            request["method"],
            request["params"],
            request["wallet"],
        )
        self._verify_acceptance_profile(
            request,
            now=now,
            required_operation=required_operation,
        )
        client_process_id = self._native.last_client_process_id
        if type(client_process_id) is not int:
            self._emit_diagnostic(
                "acceptance_rpc.identity",
                "rejected",
                run_id=run_id,
                details={
                    "failure_predicate": "broker.native_client_pid_type",
                    "native_client_pid_type": type(client_process_id).__name__,
                    "requested_pid": request["client_process_id"],
                    "requested_pid_type": type(
                        request["client_process_id"]
                    ).__name__,
                },
            )
            raise HybridBrokerError(
                "Sandbox acceptance process identity is invalid"
            )
        if client_process_id != request["client_process_id"]:
            self._emit_diagnostic(
                "acceptance_rpc.identity",
                "rejected",
                run_id=run_id,
                details={
                    "failure_predicate": "broker.client_pid_mismatch",
                    "native_client_pid": client_process_id,
                    "native_client_pid_type": type(client_process_id).__name__,
                    "requested_pid": request["client_process_id"],
                    "requested_pid_type": type(
                        request["client_process_id"]
                    ).__name__,
                },
            )
            raise HybridBrokerError(
                "Sandbox acceptance process identity is invalid"
            )
        alive = self._acceptance_process_is_alive(
            client_process_id,
            request["client_creation_time"],
            run_id=run_id,
        )
        if not alive:
            self._emit_diagnostic(
                "acceptance_rpc.identity",
                "rejected",
                run_id=run_id,
                details={
                    "failure_predicate": "broker.client_process_not_alive",
                    "native_client_pid": client_process_id,
                    "native_client_pid_type": type(client_process_id).__name__,
                    "requested_pid": request["client_process_id"],
                    "requested_pid_type": type(
                        request["client_process_id"]
                    ).__name__,
                    "expected_creation_time": request[
                        "client_creation_time"
                    ],
                    "process_alive": alive,
                },
            )
            raise HybridBrokerError(
                "Sandbox acceptance process identity is invalid"
            )
        try:
            result = self._rpc_observer(
                request["method"],
                request["params"],
                request["wallet"],
            )
        except (OSError, RuntimeError, TypeError, ValueError):
            raise HybridBrokerError(
                "Sandbox authenticated RPC operation failed"
            ) from None
        if not self._acceptance_process_is_alive(
            client_process_id,
            request["client_creation_time"],
            run_id=run_id,
        ):
            self._emit_diagnostic(
                "acceptance_rpc.identity",
                "rejected",
                run_id=run_id,
                details={
                    "failure_predicate": "broker.client_lifetime_changed",
                    "native_client_pid": client_process_id,
                    "requested_pid": request["client_process_id"],
                    "expected_creation_time": request[
                        "client_creation_time"
                    ],
                    "process_alive": False,
                },
            )
            raise HybridBrokerError(
                "Sandbox acceptance process lifetime changed"
            )
        response = {"schema_version": 1, "rpc_result": result}
        try:
            encoded = json.dumps(
                response,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError):
            raise HybridBrokerError(
                "Sandbox authenticated RPC response is invalid"
            ) from None
        if len(encoded) > MAX_RESPONSE_BYTES:
            raise HybridBrokerError(
                "Sandbox authenticated RPC response exceeds its limit"
            )
        return response

    def _emit_diagnostic(self, operation, outcome, *, run_id=None, details=None):
        try:
            from core.windows_service_host import emit_runtime_diagnostic

            emit_runtime_diagnostic(
                self._diagnostic_sink,
                component="hybrid_service_broker",
                operation=operation,
                outcome=outcome,
                details=details,
                run_id=run_id,
            )
        except Exception as diagnostic_error:
            import sys

            print(
                "HYBRID_SERVICE_DIAGNOSTICS=UNAVAILABLE "
                "component=hybrid_service_broker "
                f"error_type={type(diagnostic_error).__name__}",
                file=sys.stderr,
            )

    def _acceptance_process_is_alive(self, process_id, creation_time, run_id):
        from miner.windows_rpc_identity import _windows_process_is_alive

        if self._diagnostic_sink is None:
            return _windows_process_is_alive(process_id, creation_time)
        return _windows_process_is_alive(
            process_id,
            creation_time,
            diagnostic_sink=self._diagnostic_sink,
            run_id=run_id,
        )

    def _acceptance_rpc_operation(self, method, params, wallet) -> str:
        operations = {
            "getblockchaininfo": ("verify-authenticated-testnet-rpc", False),
            "getblockheader": ("verify-authenticated-testnet-rpc", False),
            "getblockhash": ("verify-authenticated-testnet-rpc", False),
            "getblock": ("verify-authenticated-testnet-rpc", False),
            "listwalletdir": ("create-or-load-testnet-wallet", False),
            "listwallets": ("create-or-load-testnet-wallet", False),
            "createwallet": ("create-or-load-testnet-wallet", False),
            "loadwallet": ("create-or-load-testnet-wallet", False),
            "getwalletinfo": ("create-or-load-testnet-wallet", True),
            "getnewaddress": ("verify-payout-address", True),
            "getaddressinfo": ("verify-payout-address", True),
        }
        policy = operations.get(method) if type(method) is str else None
        if (
            policy is None
            or type(wallet) is not bool
            or wallet is not policy[1]
            or type(params) is not list
        ):
            raise HybridBrokerError(
                "Sandbox RPC method is outside the authorized TESTNET allowlist"
            )
        if method in {"getblockchaininfo", "listwalletdir", "listwallets",
                      "getwalletinfo", "getnewaddress"}:
            if params:
                raise HybridBrokerError(
                    "Sandbox RPC parameters are invalid"
                )
        elif method == "getblockhash":
            if (
                len(params) != 1
                or type(params[0]) is not int
                or params[0] < 0
            ):
                raise HybridBrokerError(
                    "Sandbox RPC parameters are invalid"
                )
        elif method == "getblockheader":
            if (
                len(params) != 1
                or type(params[0]) is not str
                or re.fullmatch(r"[0-9a-fA-F]{64}", params[0]) is None
            ):
                raise HybridBrokerError(
                    "Sandbox RPC parameters are invalid"
                )
        elif method == "getblock":
            if (
                len(params) != 2
                or type(params[0]) is not str
                or re.fullmatch(r"[0-9a-fA-F]{64}", params[0]) is None
                or type(params[1]) is not int
                or params[1] != 2
            ):
                raise HybridBrokerError(
                    "Sandbox RPC parameters are invalid"
                )
        elif method in {"createwallet", "loadwallet"}:
            if (
                len(params) != 1
                or type(params[0]) is not str
                or params[0] != self._configuration.wallet_name
            ):
                raise HybridBrokerError(
                    "Sandbox wallet target is unauthorized"
                )
        elif method == "getaddressinfo":
            if (
                len(params) != 1
                or type(params[0]) is not str
                or not 1 <= len(params[0]) <= 128
            ):
                raise HybridBrokerError(
                    "Sandbox RPC parameters are invalid"
                )
        return policy[0]

    def _verify_sandbox_profile(
        self,
        request: dict,
        *,
        now: float,
        required_operation: str,
    ) -> None:
        try:
            envelope = request["authorization_envelope"].encode("ascii")
            anchor = request["public_anchor"].encode("ascii")
        except (AttributeError, UnicodeEncodeError):
            raise HybridBrokerError(
                "Sandbox authorization encoding is invalid"
            ) from None
        if (
            not 0 < len(envelope) <= _MAX_SANDBOX_ENVELOPE_BYTES
            or not 0 < len(anchor) <= _MAX_SANDBOX_PUBLIC_ANCHOR_BYTES
            or hashlib.sha256(envelope).hexdigest()
            != request["profile_sha256"]
        ):
            raise HybridBrokerError(
                "Sandbox authorization digest is invalid"
            )
        try:
            outer = json.loads(
                envelope.decode("ascii"),
                object_pairs_hook=_unique_json_fields,
            )
            if (
                type(outer) is not dict
                or set(outer)
                != {"algorithm", "key_id", "payload_b64", "signature_b64"}
                or _canonical_json(outer) != envelope
            ):
                raise ValueError("invalid Sandbox authorization envelope")
            if (
                outer["algorithm"] != _SANDBOX_PROFILE_ALGORITHM
                or outer["key_id"] != _PINNED_RELEASE_KEY_SHA256
            ):
                raise ValueError("invalid Sandbox authorization signature")
            payload = _decode_profile_field(
                outer["payload_b64"],
                maximum_length=_MAX_SANDBOX_ENVELOPE_BYTES,
            )
            signature = _decode_profile_field(
                outer["signature_b64"],
                expected_length=64,
                maximum_length=64,
            )
            document = json.loads(
                payload.decode("ascii"),
                object_pairs_hook=_unique_json_fields,
            )
            expected_fields = {
                "schema_version",
                "purpose",
                "key_id",
                "release_id",
                "network",
                "mainnet_enabled",
                "release_inventory_sha256",
                "runtime_manifest_sha256",
                "chain_initialization",
                "expected_genesis",
                "chain_snapshot_inventory_sha256",
                "harness_inventory_sha256",
                "installation_id",
                "transaction_id",
                "run_id",
                "host_identity_sha256",
                "issued_at",
                "expires_at",
                "sandbox",
                "authorized_operations",
                "mining_budget",
                "services",
                "resource_ownership",
            }
            if (
                type(document) is not dict
                or set(document) != expected_fields
                or _canonical_json(document) != payload
            ):
                raise ValueError("invalid Sandbox authorization payload")
            MsiSignatureTrustBoundary(
                public_anchor_bytes=anchor
            ).verify_signature(
                payload,
                key_id=outer["key_id"],
                algorithm=outer["algorithm"],
                signature=signature,
            )
        except (
            ImportError,
            MsiAuthorizationError,
            UnicodeDecodeError,
            ValueError,
            RecursionError,
            TypeError,
        ):
            raise HybridBrokerError(
                "Sandbox authorization signature is invalid"
            ) from None
        except OSError:
            raise HybridBrokerError(
                "Sandbox authorization signature could not be verified"
            ) from None

        sandbox = document["sandbox"]
        operations = document["authorized_operations"]
        issued_at = document["issued_at"]
        expires_at = document["expires_at"]
        valid_sha256_fields = (
            "release_inventory_sha256",
            "runtime_manifest_sha256",
            "harness_inventory_sha256",
            "host_identity_sha256",
        )
        if (
            type(document["schema_version"]) is not int
            or document["schema_version"] != 2
            or document["purpose"] != _SANDBOX_PROFILE_PURPOSE
            or document["key_id"] != outer["key_id"]
            or document["network"] != "testnet"
            or document["mainnet_enabled"] is not False
            or document["installation_id"]
            != self._configuration.installation_id
            or document["run_id"] != request["run_id"]
            or document["runtime_manifest_sha256"]
            != self._pre_start.runtime_manifest_sha256
            or document["expected_genesis"]
            != self._configuration.network.genesis_hash
            or document["chain_initialization"]
            not in {"verified-chain-seed", "fresh-testnet-genesis"}
            or any(
                type(document[name]) is not str
                or _SHA256_RE.fullmatch(document[name]) is None
                for name in valid_sha256_fields
            )
            or type(operations) is not list
            or any(type(operation) is not str for operation in operations)
            or len(operations) != len(set(operations))
            or required_operation not in operations
            or type(sandbox) is not dict
            or set(sandbox)
            != {
                "provider",
                "instance_id",
                "networking",
                "expected_guest_account",
                "host_identity_sha256",
            }
            or sandbox["provider"] != "WindowsSandbox"
            or sandbox["instance_id"] != request["run_id"]
            or sandbox["networking"] is not False
            or sandbox["expected_guest_account"] != "WDAGUtilityAccount"
            or sandbox["host_identity_sha256"]
            != document["host_identity_sha256"]
            or type(issued_at) is not int
            or type(expires_at) is not int
            or issued_at > now + 30
            or expires_at <= now
            or expires_at <= issued_at
            or expires_at - issued_at > 3600
        ):
            raise HybridBrokerError(
                "Sandbox authorization scope is invalid or expired"
            )
        if (
            document["chain_initialization"] == "verified-chain-seed"
            and (
                type(document["chain_snapshot_inventory_sha256"]) is not str
                or _SHA256_RE.fullmatch(
                    document["chain_snapshot_inventory_sha256"]
                ) is None
            )
        ) or (
            document["chain_initialization"] == "fresh-testnet-genesis"
            and document["chain_snapshot_inventory_sha256"] is not None
        ):
            raise HybridBrokerError(
                "Sandbox chain initialization authorization is invalid"
            )

    def _verify_acceptance_profile(
        self,
        request: dict,
        *,
        now: float,
        required_operation: str,
    ) -> None:
        if "authorization_envelope" not in request:
            self._verify_sandbox_profile(
                request,
                now=now,
                required_operation=required_operation,
            )
            return
        try:
            envelope = request["authorization_envelope"].encode("ascii")
            outer = json.loads(
                envelope.decode("ascii"),
                object_pairs_hook=_unique_json_fields,
            )
            if type(outer) is not dict:
                raise ValueError("invalid authorization envelope")
            payload = _decode_profile_field(
                outer.get("payload_b64"),
                maximum_length=_MAX_SANDBOX_ENVELOPE_BYTES,
            )
            document = json.loads(
                payload.decode("ascii"),
                object_pairs_hook=_unique_json_fields,
            )
        except (
            AttributeError,
            UnicodeEncodeError,
            UnicodeDecodeError,
            ValueError,
            RecursionError,
            TypeError,
            KeyError,
        ):
            raise HybridBrokerError(
                "Acceptance authorization provider is invalid"
            ) from None
        if type(document) is not dict:
            raise HybridBrokerError(
                "Acceptance authorization provider is invalid"
            )
        purpose = document.get("purpose")
        if purpose == _SANDBOX_PROFILE_PURPOSE:
            self._verify_sandbox_profile(
                request,
                now=now,
                required_operation=required_operation,
            )
        elif (
            purpose == _VIRTUALBOX_PROFILE_PURPOSE
            and document.get("provider") == _VIRTUALBOX_PROFILE_PROVIDER
        ):
            self._verify_virtualbox_profile(
                request,
                now=now,
                required_operation=required_operation,
            )
        else:
            raise HybridBrokerError(
                "Acceptance authorization provider is not supported"
            )

    def _observed_virtualbox_guest_identity(self) -> dict[str, str]:
        if os.name != "nt":
            raise HybridBrokerError(
                "VirtualBox guest identity cannot be observed on this platform"
            )
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Cryptography",
                0,
                winreg.KEY_READ,
            ) as key:
                machine_guid, _ = winreg.QueryValueEx(key, "MachineGuid")
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName",
                0,
                winreg.KEY_READ,
            ) as key:
                computer_name, _ = winreg.QueryValueEx(key, "ComputerName")
        except (ImportError, OSError, TypeError):
            raise HybridBrokerError(
                "VirtualBox guest identity could not be observed"
            ) from None
        if (
            type(machine_guid) is not str
            or re.fullmatch(
                r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
                machine_guid,
            ) is None
            or type(computer_name) is not str
            or re.fullmatch(r"[A-Za-z0-9-]{1,63}", computer_name) is None
        ):
            raise HybridBrokerError(
                "VirtualBox guest identity is malformed"
            )
        powershell = (
            Path(os.environ.get("WINDIR", r"C:\Windows"))
            / "System32"
            / "WindowsPowerShell"
            / "v1.0"
            / "powershell.exe"
        )
        result = subprocess.run(
            [
                str(powershell),
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$ErrorActionPreference='Stop'; "
                "$v=(Get-CimInstance -ClassName Win32_ComputerSystemProduct "
                "-Property UUID -ErrorAction Stop).UUID; "
                "[ordered]@{vm_uuid=[string]$v} | ConvertTo-Json -Compress",
            ],
            capture_output=True,
            check=False,
            timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if result.returncode != 0 or len(result.stdout) > 4096:
            raise HybridBrokerError(
                "VirtualBox VM identity could not be observed"
            )
        try:
            vm_observation = json.loads(result.stdout.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise HybridBrokerError(
                "VirtualBox VM identity observation is malformed"
            ) from None
        vm_uuid = (
            vm_observation.get("vm_uuid")
            if type(vm_observation) is dict
            and set(vm_observation) == {"vm_uuid"}
            else None
        )
        if (
            type(vm_uuid) is not str
            or _VIRTUALBOX_UUID_RE.fullmatch(vm_uuid.lower()) is None
        ):
            raise HybridBrokerError(
                "VirtualBox VM identity observation is malformed"
            )
        return {
            "computer_name": computer_name.upper(),
            "machine_guid": machine_guid.lower(),
            "vm_uuid": vm_uuid.lower(),
        }

    def _expected_virtualbox_service_profile(self) -> list[dict]:
        configuration = self._configuration
        descriptor = str(configuration.descriptor_path)
        python_exe = str(
            configuration.storage.binaries / "python" / "python.exe"
        )
        rows = (
            (
                configuration.services.core_service,
                "VAQYRON TESTNET Core",
                "VAQYRON TESTNET CoreOwner service",
                configuration.core_service_sid,
                "NT SERVICE\\" + configuration.services.core_service,
                "-I -B -m miner.hybrid_service --role core "
                + "--descriptor-file " + f'"{descriptor}"',
                ["RpcSs"],
            ),
            (
                configuration.services.miner_service,
                "VAQYRON TESTNET Miner",
                "VAQYRON TESTNET MinerReader service",
                configuration.miner_service_sid,
                "NT SERVICE\\" + configuration.services.miner_service,
                "-I -B -m miner.hybrid_service --role miner "
                + "--descriptor-file " + f'"{descriptor}"',
                [configuration.services.core_service],
            ),
        )
        result = []
        for name, display, description, sid, account, arguments, dependencies in rows:
            command = '"' + python_exe + '" ' + arguments
            result.append({
                "name": name,
                "display_name": display,
                "description": description,
                "account": account,
                "service_sid": sid,
                "service_sid_type": "restricted",
                "service_type": "own_process",
                "start_type": "demand",
                "error_control": "normal",
                "dependencies": dependencies,
                "binary_path": command,
                "binary_path_sha256": hashlib.sha256(
                    command.encode("utf-16le")
                ).hexdigest(),
            })
        return result

    def _verify_virtualbox_profile(
        self,
        request: dict,
        *,
        now: float,
        required_operation: str,
    ) -> None:
        try:
            envelope = request["authorization_envelope"].encode("ascii")
            anchor = request["public_anchor"].encode("ascii")
        except (AttributeError, UnicodeEncodeError):
            raise HybridBrokerError(
                "VirtualBox authorization encoding is invalid"
            ) from None
        if (
            not 0 < len(envelope) <= _MAX_SANDBOX_ENVELOPE_BYTES
            or not 0 < len(anchor) <= _MAX_SANDBOX_PUBLIC_ANCHOR_BYTES
            or hashlib.sha256(envelope).hexdigest()
            != request["profile_sha256"]
        ):
            raise HybridBrokerError(
                "VirtualBox authorization digest is invalid"
            )
        try:
            outer = json.loads(
                envelope.decode("ascii"),
                object_pairs_hook=_unique_json_fields,
            )
            if (
                type(outer) is not dict
                or set(outer)
                != {"algorithm", "key_id", "payload_b64", "signature_b64"}
                or _canonical_json(outer) != envelope
                or outer["algorithm"] != _SANDBOX_PROFILE_ALGORITHM
                or outer["key_id"] != _PINNED_RELEASE_KEY_SHA256
            ):
                raise ValueError("invalid VirtualBox authorization envelope")
            payload = _decode_profile_field(
                outer["payload_b64"],
                maximum_length=_MAX_SANDBOX_ENVELOPE_BYTES,
            )
            signature = _decode_profile_field(
                outer["signature_b64"],
                expected_length=64,
                maximum_length=64,
            )
            document = json.loads(
                payload.decode("ascii"),
                object_pairs_hook=_unique_json_fields,
            )
            expected_fields = {
                "schema_version",
                "purpose",
                "provider",
                "key_id",
                "release_id",
                "network",
                "mainnet_enabled",
                "release_inventory_sha256",
                "runtime_manifest_sha256",
                "chain_initialization",
                "chain_tip",
                "expected_genesis",
                "chain_snapshot_inventory_sha256",
                "harness_inventory_sha256",
                "installation_id",
                "transaction_id",
                "run_id",
                "host_identity_sha256",
                "issued_at",
                "expires_at",
                "virtualbox",
                "authorized_operations",
                "mining_budget",
                "services",
                "resource_ownership",
            }
            if (
                type(document) is not dict
                or set(document) != expected_fields
                or _canonical_json(document) != payload
            ):
                raise ValueError("invalid VirtualBox authorization payload")
            MsiSignatureTrustBoundary(
                public_anchor_bytes=anchor
            ).verify_signature(
                payload,
                key_id=outer["key_id"],
                algorithm=outer["algorithm"],
                signature=signature,
            )
        except (
            ImportError,
            MsiAuthorizationError,
            UnicodeDecodeError,
            ValueError,
            RecursionError,
            TypeError,
        ):
            raise HybridBrokerError(
                "VirtualBox authorization signature is invalid"
            ) from None
        except OSError:
            raise HybridBrokerError(
                "VirtualBox authorization signature could not be verified"
            ) from None

        binding = document["virtualbox"]
        operations = document["authorized_operations"]
        issued_at = document["issued_at"]
        expires_at = document["expires_at"]
        chain_mode = document["chain_initialization"]
        valid_sha256_fields = (
            "release_inventory_sha256",
            "runtime_manifest_sha256",
            "harness_inventory_sha256",
            "host_identity_sha256",
        )
        if (
            type(document["schema_version"]) is not int
            or document["schema_version"] != _VIRTUALBOX_PROFILE_SCHEMA
            or document["purpose"] != _VIRTUALBOX_PROFILE_PURPOSE
            or document["provider"] != _VIRTUALBOX_PROFILE_PROVIDER
            or document["key_id"] != outer["key_id"]
            or document["network"] != "testnet"
            or document["mainnet_enabled"] is not False
            or document["installation_id"]
            != self._configuration.installation_id
            or document["run_id"] != request["run_id"]
            or type(document["release_id"]) is not str
            or _SANDBOX_ID_RE.fullmatch(document["release_id"]) is None
            or type(document["transaction_id"]) is not str
            or _SANDBOX_ID_RE.fullmatch(document["transaction_id"]) is None
            or document["runtime_manifest_sha256"]
            != self._pre_start.runtime_manifest_sha256
            or document["expected_genesis"]
            != self._configuration.network.genesis_hash
            or chain_mode
            not in {"verified-chain-seed", "fresh-testnet-genesis"}
            or any(
                type(document[name]) is not str
                or _SHA256_RE.fullmatch(document[name]) is None
                for name in valid_sha256_fields
            )
            or type(binding) is not dict
            or set(binding)
            != {
                "provider",
                "vm_uuid",
                "host_identity_sha256",
                "guest_identity_sha256",
                "guest_hostname",
                "networking",
            }
            or binding["provider"] != _VIRTUALBOX_PROFILE_PROVIDER
            or type(binding["vm_uuid"]) is not str
            or _VIRTUALBOX_UUID_RE.fullmatch(binding["vm_uuid"]) is None
            or binding["host_identity_sha256"]
            != document["host_identity_sha256"]
            or type(binding["guest_identity_sha256"]) is not str
            or _SHA256_RE.fullmatch(binding["guest_identity_sha256"]) is None
            or type(binding["guest_hostname"]) is not str
            or re.fullmatch(r"[A-Z0-9-]{1,63}", binding["guest_hostname"])
            is None
            or binding["networking"] is not False
            or type(operations) is not list
            or any(type(operation) is not str for operation in operations)
            or len(operations) != len(set(operations))
            or type(document["mining_budget"]) is not dict
            or set(document["mining_budget"])
            != {"max_total_attempts", "max_runtime_seconds"}
            or type(document["mining_budget"]["max_total_attempts"]) is not int
            or document["mining_budget"]["max_total_attempts"] != 65536
            or type(document["mining_budget"]["max_runtime_seconds"]) is not float
            or document["mining_budget"]["max_runtime_seconds"] != 60.0
            or document["services"]
            != self._expected_virtualbox_service_profile()
            or type(document["resource_ownership"]) is not list
            or type(issued_at) is not int
            or type(expires_at) is not int
            or issued_at > now + 30
            or expires_at <= now
            or expires_at <= issued_at
            or expires_at - issued_at > 3600
        ):
            raise HybridBrokerError(
                "VirtualBox authorization scope is invalid or expired"
            )
        if chain_mode == "verified-chain-seed":
            chain_tip = document["chain_tip"]
            if (
                type(chain_tip) is not dict
                or set(chain_tip)
                != {
                    "schema_version",
                    "network",
                    "genesis_hash",
                    "height",
                    "hash",
                    "time",
                    "mediantime",
                }
                or type(chain_tip["schema_version"]) is not int
                or chain_tip["schema_version"] != 1
                or chain_tip["network"] != "testnet"
                or chain_tip["genesis_hash"]
                != self._configuration.network.genesis_hash
                or type(chain_tip["height"]) is not int
                or chain_tip["height"] < 0
                or type(chain_tip["hash"]) is not str
                or _SHA256_RE.fullmatch(chain_tip["hash"]) is None
                or type(chain_tip["time"]) is not int
                or type(chain_tip["mediantime"]) is not int
                or chain_tip["mediantime"] > chain_tip["time"]
                or chain_tip["time"] > now + 30
                or chain_tip["mediantime"] > now + 30
                or now - chain_tip["mediantime"]
                > _VIRTUALBOX_CHAIN_SEED_MAX_AGE_SECONDS
                or type(document["chain_snapshot_inventory_sha256"]) is not str
                or _SHA256_RE.fullmatch(
                    document["chain_snapshot_inventory_sha256"]
                ) is None
            ):
                raise HybridBrokerError(
                    "CHAIN_SEED_EXPIRED or invalid VirtualBox chain seed"
                )
            initialization_operation = "install-verified-testnet-chain-seed"
        else:
            if (
                document["chain_tip"] is not None
                or document["chain_snapshot_inventory_sha256"] is not None
            ):
                raise HybridBrokerError(
                    "VirtualBox chain initialization authorization is invalid"
                )
            initialization_operation = "initialize-fresh-testnet-genesis"
        expected_operations = [
            *_VIRTUALBOX_BASE_OPERATIONS,
            initialization_operation,
        ]
        expected_services = self._expected_virtualbox_service_profile()
        expected_ownership = [
            {
                "resource_id": "testnet-service-"
                + service["name"].rsplit("-", 1)[-1].lower(),
                "kind": "scm-service",
                "name": service["name"],
                "configuration_sha256": hashlib.sha256(
                    _canonical_json(service)
                ).hexdigest(),
                "owner_service_sid": service["service_sid"],
                "cleanup_rule": (
                    "graceful-stop-then-exact-configuration-delete"
                ),
            }
            for service in expected_services
        ]
        if (
            operations != expected_operations
            or required_operation not in operations
            or document["resource_ownership"] != expected_ownership
        ):
            raise HybridBrokerError(
                "VirtualBox authorization operation or ownership scope is invalid"
            )
        observed_guest_identity = self._observed_virtualbox_guest_identity()
        observed_guest_identity_sha256 = hashlib.sha256(
            _canonical_json({
                "computer_name": observed_guest_identity["computer_name"],
                "machine_guid": observed_guest_identity["machine_guid"],
            })
        ).hexdigest()
        if (
            observed_guest_identity_sha256 != binding["guest_identity_sha256"]
            or observed_guest_identity["computer_name"]
            != binding["guest_hostname"]
            or observed_guest_identity["vm_uuid"] != binding["vm_uuid"]
        ):
            raise HybridBrokerError(
                "VirtualBox guest or VM identity does not match signed authorization"
            )


class HybridBrokerClient:
    def __init__(
        self,
        configuration: HybridRuntimeConfiguration,
        *,
        native: NativePipeBoundary,
        runtime_verifier: WindowsHybridRuntimeVerifier,
        pre_start: HybridPreStartEvidence,
        clock: Callable[[], float] = time.time,
        diagnostic_sink=None,
        timeout_seconds: float = 30.0,
    ):
        if (
            not is_supported_runtime_configuration(configuration)
            or not callable(getattr(native, "connect_server", None))
            or type(runtime_verifier) is not WindowsHybridRuntimeVerifier
            or type(pre_start) is not HybridPreStartEvidence
            or not callable(clock)
            or (
                diagnostic_sink is not None
                and not (
                    callable(diagnostic_sink)
                    or callable(getattr(diagnostic_sink, "emit", None))
                )
            )
            or type(timeout_seconds) not in (int, float)
            or not 0 < timeout_seconds <= 30
        ):
            raise HybridBrokerError("hybrid broker client configuration is invalid")
        self._configuration = configuration
        self._clock = clock
        self._runtime_verifier = runtime_verifier
        self._pre_start = pre_start
        self._diagnostic_sink = diagnostic_sink
        boundary = _PinnedPipeBoundary(configuration, native)
        self._boundary = boundary
        self._client = WindowsNamedPipeClient(
            configuration.installation_id,
            configuration.core_service_sid,
            native=boundary,
            diagnostic_sink=diagnostic_sink,
            timeout_seconds=float(timeout_seconds),
        )
        self._client._endpoint = configuration.services.broker_pipe

    def status(self, *, deadline: float | None = None) -> HybridBrokerStatus:
        now = self._clock()
        if not _is_finite_number(now):
            raise HybridBrokerError("hybrid broker client clock is invalid")
        response = self._request("status", now=now, deadline=deadline)
        expected = {
            "schema_version",
            "installation_id",
            "network",
            "genesis",
            "core_ready",
            "wallet_ready",
            "synchronized",
            "observed_at",
            "payout_ready",
            "payout_address",
        }
        if (
            type(response) is not dict
            or set(response) != expected
            or type(response["schema_version"]) is not int
            or response["schema_version"] != 1
            or type(response["installation_id"]) is not str
            or response["installation_id"]
            != self._configuration.installation_id
            or type(response["network"]) is not str
            or response["network"] != self._configuration.network.name
            or type(response["genesis"]) is not str
            or response["genesis"]
            != self._configuration.network.genesis_hash
            or any(
                type(response[name]) is not bool
                for name in (
                    "core_ready",
                    "wallet_ready",
                    "synchronized",
                )
            )
            or not _is_finite_number(response["observed_at"])
            or type(response["payout_ready"]) is not bool
            or type(response["payout_address"]) not in (str, type(None))
            or (
                response["payout_ready"]
                and not response["payout_address"]
            )
        ):
            raise HybridBrokerError(
                "hybrid broker response is not bound to this installation"
            )
        checked_at = self._clock()
        if not _is_finite_number(checked_at):
            raise HybridBrokerError("hybrid broker client clock is invalid")
        observed_at = float(response["observed_at"])
        if abs(float(checked_at) - observed_at) > 30.0:
            raise HybridBrokerError("hybrid broker status snapshot is stale")
        return HybridBrokerStatus(
            installation_id=response["installation_id"],
            network=response["network"],
            genesis=response["genesis"],
            core_ready=response["core_ready"],
            wallet_ready=response["wallet_ready"],
            synchronized=response["synchronized"],
            observed_at=observed_at,
            payout_ready=response["payout_ready"],
            payout_address=response["payout_address"],
        )

    def acceptance_rpc(
        self,
        *,
        run_id: str,
        profile_sha256: str,
        authorization_envelope: bytes,
        public_anchor: bytes,
        method: str,
        params: list,
        wallet: bool,
    ):
        if (
            type(run_id) is not str
            or _RUN_ID_RE.fullmatch(run_id) is None
            or type(profile_sha256) is not str
            or _SHA256_RE.fullmatch(profile_sha256) is None
            or type(authorization_envelope) is not bytes
            or not 0 < len(authorization_envelope)
            <= _MAX_SANDBOX_ENVELOPE_BYTES
            or type(public_anchor) is not bytes
            or not 0 < len(public_anchor)
            <= _MAX_SANDBOX_PUBLIC_ANCHOR_BYTES
            or type(method) is not str
            or type(params) is not list
            or type(wallet) is not bool
        ):
            raise HybridBrokerError(
                "Sandbox acceptance RPC request is invalid"
            )
        try:
            envelope_text = authorization_envelope.decode("ascii")
            anchor_text = public_anchor.decode("ascii")
        except UnicodeDecodeError:
            raise HybridBrokerError(
                "Sandbox acceptance authorization is not ASCII"
            ) from None
        process_id = os.getpid()
        creation_time = _windows_process_creation_time(process_id)
        response = self._request(
            "acceptance_rpc",
            {
                "role": "acceptance_runner",
                "run_id": run_id,
                "profile_sha256": profile_sha256,
                "authorization_envelope": envelope_text,
                "public_anchor": anchor_text,
                "client_process_id": process_id,
                "client_creation_time": creation_time,
                "method": method,
                "params": params,
                "wallet": wallet,
            },
        )
        if (
            type(response) is not dict
            or set(response) != {"schema_version", "rpc_result"}
            or type(response["schema_version"]) is not int
            or response["schema_version"] != 1
        ):
            raise HybridBrokerError(
                "Sandbox authenticated RPC response is malformed"
            )
        return response["rpc_result"]

    def submit_physical_mining_evidence(
        self,
        payload: bytes,
        *,
        signature: bytes,
        key_id: str,
        algorithm: str,
    ) -> dict:
        if (type(payload) is not bytes or not 1 <= len(payload) <= 16384
                or type(signature) is not bytes
                or not 1 <= len(signature) <= 4096
                or type(key_id) is not str
                or type(algorithm) is not str):
            raise HybridBrokerError(
                "physical mining evidence arguments are malformed"
            )
        response = self._request(
            "submit_physical_mining_evidence",
            {
                "payload_b64": base64.b64encode(payload).decode("ascii"),
                "signature_b64": base64.b64encode(signature).decode("ascii"),
                "key_id": key_id,
                "algorithm": algorithm,
            },
        )
        if (type(response) is not dict
                or set(response)
                != {"schema_version", "accepted", "evidence_id", "payload_sha256"}
                or response["schema_version"] != 1
                or response["accepted"] is not True
                or type(response["evidence_id"]) is not str
                or _SHA256_RE.fullmatch(response["evidence_id"]) is None
                or type(response["payload_sha256"]) is not str
                or _SHA256_RE.fullmatch(response["payload_sha256"]) is None):
            raise HybridBrokerError(
                "authenticated physical mining evidence response is malformed"
            )
        return response

    def submit_physical_mining_restart_evidence(
        self,
        payload: bytes,
        *,
        signature: bytes,
        key_id: str,
        algorithm: str,
    ) -> dict:
        if (type(payload) is not bytes or not 1 <= len(payload) <= 16384
                or type(signature) is not bytes
                or not 1 <= len(signature) <= 4096
                or type(key_id) is not str
                or type(algorithm) is not str):
            raise HybridBrokerError("restart evidence arguments are malformed")
        response = self._request(
            "submit_physical_mining_restart_evidence",
            {
                "payload_b64": base64.b64encode(payload).decode("ascii"),
                "signature_b64": base64.b64encode(signature).decode("ascii"),
                "key_id": key_id,
                "algorithm": algorithm,
            },
        )
        fields = {"schema_version", "accepted", "evidence_id", "payload_sha256"}
        if (type(response) is not dict
                or set(response) not in (fields, fields | {"verified_export"})
                or response["schema_version"] != 1
                or response["accepted"] is not True
                or type(response["evidence_id"]) is not str
                or _SHA256_RE.fullmatch(response["evidence_id"]) is None
                or type(response["payload_sha256"]) is not str
                or _SHA256_RE.fullmatch(response["payload_sha256"]) is None):
            raise HybridBrokerError("authenticated restart evidence response is malformed")
        if "verified_export" in response:
            import hashlib
            proof = response["verified_export"]
            try:
                expected = json.loads(payload)
                valid = (
                    type(proof) is dict
                    and proof.keys() == {
                        "execution_evidence_id", "block_hash", "height", "reward_satoshis",
                        "payout_address", "core_pid", "core_creation",
                    }
                    and response["payload_sha256"] == hashlib.sha256(payload).hexdigest()
                    and proof["execution_evidence_id"] == expected["execution_evidence_id"]
                    and proof["block_hash"] == expected["persisted_block_hash"]
                    and proof["payout_address"] == expected["persisted_payout_address"]
                    and proof["height"] == expected["persisted_height"]
                    and proof["core_pid"] == expected["core_restart_pid"]
                    and proof["core_creation"] == expected["core_restart_creation"]
                    and type(proof["height"]) is int and proof["height"] > 4608
                    and type(proof["reward_satoshis"]) is int and proof["reward_satoshis"] > 0
                    and proof["core_pid"] == self._boundary.last_server_process_id
                )
            except (TypeError, ValueError, KeyError):
                valid = False
            if not valid:
                raise HybridBrokerError("authenticated restart export binding differs")
        return response

    def issue_mining_authorization(
        self,
        *,
        max_total_attempts: int,
        max_runtime_seconds: float,
    ) -> HybridMiningAuthorization:
        if (
            type(max_total_attempts) is not int
            or not 1 <= max_total_attempts <= 65_536
            or not _is_finite_number(max_runtime_seconds)
            or not 0 < float(max_runtime_seconds) <= 60.0
        ):
            raise HybridBrokerError("requested mining authorization budget is invalid")
        response = self._request(
            "issue_mining_authorization",
            {
                "max_total_attempts": max_total_attempts,
                "max_runtime_seconds": float(max_runtime_seconds),
            },
        )
        if (
            type(response) is not dict
            or set(response) != {"schema_version", "authorization"}
            or response["schema_version"] != 1
        ):
            raise HybridBrokerError(
                "local mining authorization response is malformed"
            )
        try:
            authorization = HybridMiningAuthorization.from_document(
                response["authorization"]
            )
            process = self._runtime_verifier.verify_service_host_process(
                self._configuration,
                self._pre_start,
                role="miner",
                process_id=os.getpid(),
            )
        except (HybridMiningAuthorizationError, RuntimeError) as exc:
            raise HybridBrokerError(
                "local mining authorization is not bound to this Miner process"
            ) from exc
        if (
            type(process) is not NativeProcessIdentity
            or authorization.installation_id
            != self._configuration.installation_id
            or authorization.network != self._configuration.network.name
            or authorization.genesis
            != self._configuration.network.genesis_hash
            or authorization.service_sid.casefold()
            != self._configuration.miner_service_sid.casefold()
            or authorization.process_id != process.process_id
            or authorization.process_creation_time != process.creation_time
            or authorization.max_total_attempts != max_total_attempts
            or authorization.max_runtime_seconds
            != float(max_runtime_seconds)
        ):
            raise HybridBrokerError(
                "local mining authorization claims are not bound to this run"
            )
        now = self._clock()
        if not _is_finite_number(now) or float(now) < authorization.issued_at:
            raise HybridBrokerError("invalid mining authorization time")
        if float(now) >= authorization.expires_at:
            raise HybridMiningAuthorizationExpired("authorization expired before consumption")
        return authorization

    def _verify_consumption_process(self, authorization):
        try:
            process = self._runtime_verifier.verify_service_host_process(
                self._configuration, self._pre_start,
                role="miner", process_id=os.getpid(),
            )
        except RuntimeError as exc:
            raise HybridBrokerError("Miner consumption identity unavailable") from exc
        now = self._clock()
        if (
            type(process) is not NativeProcessIdentity
            or process.process_id != os.getpid()
            or process.process_id != authorization.process_id
            or process.creation_time != authorization.process_creation_time
            or process.user_sid.casefold() != authorization.service_sid.casefold()
            or authorization.service_sid.casefold() != self._configuration.miner_service_sid.casefold()
            or authorization.installation_id != self._configuration.installation_id
            or authorization.network != "testnet"
            or authorization.network != self._configuration.network.name
            or authorization.genesis != self._configuration.network.genesis_hash
            or not _is_finite_number(now)
            or float(now) < authorization.issued_at
        ):
            raise HybridBrokerError("Miner consumption identity or authorization invalid")
        if float(now) >= authorization.expires_at:
            raise HybridMiningAuthorizationExpired("authorization expired during consumption")
        return process

    def consume_mining_authorization(
        self,
        authorization: HybridMiningAuthorization,
    ) -> None:
        if type(authorization) is not HybridMiningAuthorization:
            raise HybridBrokerError("a local mining authorization is required")
        before = self._verify_consumption_process(authorization)
        response = self._request(
            "consume_mining_authorization",
            {"authorization": authorization.to_document()},
        )
        if response == {"schema_version": 1, "authorization_id": authorization.authorization_id,
                        "consumed": False, "error": "expired"}:
            raise HybridMiningAuthorizationExpired("Core rejected expired authorization")
        if (
            type(response) is not dict
            or set(response)
            != {"schema_version", "authorization_id", "consumed"}
            or response["schema_version"] != 1
            or response["authorization_id"]
            != authorization.authorization_id
            or response["consumed"] is not True
        ):
            raise HybridBrokerError(
                "local mining authorization consumption was not confirmed"
            )
        if self._verify_consumption_process(authorization) != before:
            raise HybridBrokerError("Miner process identity changed during consumption")

    def _request(
        self,
        operation: str,
        extra: dict | None = None,
        *,
        now: float | None = None,
        deadline: float | None = None,
    ) -> dict:
        issued_at = self._clock() if now is None else now
        if not _is_finite_number(issued_at):
            raise HybridBrokerError("hybrid broker client clock is invalid")
        request = {
            "operation": operation,
            "installation_id": self._configuration.installation_id,
            "nonce": secrets.token_urlsafe(32),
            "issued_at": issued_at,
        }
        if extra is not None:
            request.update(extra)
        response = (self._client.request(request) if deadline is None
                    else self._client.request(request, deadline=deadline))
        try:
            process = self._runtime_verifier.verify_service_host_process(
                self._configuration,
                self._pre_start,
                role="core",
                process_id=self._boundary.last_server_process_id,
            )
        except RuntimeError as exc:
            raise HybridBrokerError(
                "hybrid broker server process is unauthorized"
            ) from exc
        if (
            type(process) is not NativeProcessIdentity
            or process.user_sid.casefold()
            != self._configuration.core_service_sid.casefold()
        ):
            raise HybridBrokerError(
                "hybrid broker server process identity is invalid"
            )
        if response == _BROKER_TEMP_READINESS_RESPONSE:
            raise HybridBrokerTemporaryReadinessError(
                "Core, wallet, or RPC readiness is temporarily unavailable",
                predicate="client.broker_temporary_readiness_unavailable",
                operation=operation,
            )
        if response == _BROKER_REJECTION_RESPONSE:
            raise HybridBrokerRequestRejectedError(
                "hybrid broker request rejected",
                predicate="client.broker_request_rejected",
                operation=operation,
            )
        if type(response) is not dict:
            raise HybridBrokerError("hybrid broker response is malformed")
        return response


class HybridBrokerService:
    def __init__(
        self,
        server: HybridBrokerServer,
        *,
        idle_poll_seconds: float = 0.1,
        shutdown_timeout_seconds: float = 7.0,
    ):
        if (
            type(server) is not HybridBrokerServer
            or type(idle_poll_seconds) not in (int, float)
            or not 0.01 <= idle_poll_seconds <= 1.0
            or type(shutdown_timeout_seconds) not in (int, float)
            or not 1.0 <= shutdown_timeout_seconds <= 30.0
        ):
            raise HybridBrokerError("hybrid broker service configuration is invalid")
        self._server = server
        self._idle_poll = float(idle_poll_seconds)
        self._shutdown_timeout = float(shutdown_timeout_seconds)
        self._stop = threading.Event()
        self._ready = threading.Event()
        self._thread: threading.Thread | None = None
        self._failure: Exception | None = None

    def _emit_diagnostic(self, operation, outcome, *, run_id=None, details=None):
        try:
            from core.windows_service_host import emit_runtime_diagnostic

            emit_runtime_diagnostic(
                getattr(self._server, "_diagnostic_sink", None),
                component="hybrid_broker_service",
                operation=operation,
                outcome=outcome,
                details=details,
                run_id=run_id,
            )
        except Exception as diagnostic_error:
            import sys

            print(
                "HYBRID_SERVICE_DIAGNOSTICS=UNAVAILABLE "
                "component=hybrid_broker_service "
                f"error_type={type(diagnostic_error).__name__}",
                file=sys.stderr,
            )

    @property
    def is_running(self) -> bool:
        return (
            self._thread is not None
            and self._thread.is_alive()
            and not self._stop.is_set()
            and self._failure is None
        )

    @property
    def failure(self) -> Exception | None:
        return self._failure

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            raise HybridBrokerError("hybrid broker service is already running")
        try:
            ensure_current_core_broker_access(
                self._server._configuration,
                self._server._runtime_verifier,
                self._server._pre_start,
            )
        except BrokerObjectAccessError as exc:
            self._emit_diagnostic(
                "broker_object_access_provisioning",
                "failed",
                details=exc.diagnostic_details(),
            )
            raise HybridBrokerError(
                "hybrid broker process/token access provisioning failed"
            ) from exc
        self._stop.clear()
        self._ready.clear()
        self._failure = None
        self._thread = threading.Thread(
            target=self._serve_loop,
            name="vaqyron-hybrid-broker",
            daemon=True,
        )
        self._emit_diagnostic(
            "serving_loop",
            "starting",
            details={"failure": False},
        )
        self._thread.start()
        if not self._ready.wait(2.0) or not self.is_running:
            raise HybridBrokerError(
                "hybrid broker service did not enter its serving state"
            )

    def stop(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread is None:
            return
        thread.join(self._shutdown_timeout)
        if thread.is_alive():
            raise HybridBrokerError(
                "hybrid broker service did not stop within its deadline"
            )
        if self._failure is not None:
            raise HybridBrokerError(
                "hybrid broker service stopped after an error"
            ) from self._failure
        self._thread = None

    def _serve_loop(self) -> None:
        self._ready.set()
        self._emit_diagnostic(
            "serving_loop",
            "serving",
            details={"failure": False},
        )
        while not self._stop.is_set():
            try:
                self._server.serve_once()
            except HybridBrokerRequestRejectedError as exc:
                self._emit_diagnostic(
                    "serving_loop",
                    "request_rejected",
                    run_id=getattr(
                        getattr(self._server, "_server", None),
                        "last_run_id",
                        None,
                    ),
                    details={
                        "failure": False,
                        "failure_predicate": exc.predicate,
                        "request_operation": exc.operation,
                        "wire_error": exc.wire_error,
                        "temporary_readiness": isinstance(
                            exc, HybridBrokerTemporaryReadinessError
                        ),
                        "exception_type": type(exc).__name__,
                        "request_rejected": True,
                    },
                )
                if self._stop.is_set():
                    return
                continue
            except NamedPipeRequestRejectedError as exc:
                self._emit_diagnostic(
                    "serving_loop",
                    "request_rejected",
                    run_id=getattr(
                        getattr(self._server, "_server", None),
                        "last_run_id",
                        None,
                    ),
                    details={
                        "failure": False,
                        "failure_predicate": exc.predicate,
                        "exception_type": type(exc).__name__,
                        "request_rejected": True,
                    },
                )
                if self._stop.is_set():
                    return
                continue
            except NamedPipeError as exc:
                if exc.args == (_PIPE_TIMEOUT_MESSAGE,):
                    if self._stop.is_set():
                        return
                    continue
                if _is_client_disconnect_error(exc):
                    self._emit_diagnostic(
                        "serving_loop",
                        "client_disconnected",
                        run_id=getattr(
                            getattr(self._server, "_server", None),
                            "last_run_id",
                            None,
                        ),
                        details={
                            "failure": False,
                            "native_api": exc.native_api,
                            "native_error_code": exc.win32_error,
                            "connection_closed": True,
                        },
                    )
                    if self._stop.is_set():
                        return
                    continue
                self._failure = exc
                self._stop.set()
                self._emit_diagnostic(
                    "serving_loop",
                    "terminated",
                    run_id=getattr(
                        getattr(self._server, "_server", None),
                        "last_run_id",
                        None,
                    ),
                    details={
                        "failure_predicate": "broker.pipe_request_error",
                        "exception_type": type(exc).__name__,
                        "native_api": getattr(exc, "native_api", None),
                        "native_error_code": getattr(
                            exc,
                            "win32_error",
                            getattr(exc, "winerror", None),
                        ),
                        "request_rejected": False,
                    },
                )
                return
            except Exception as exc:
                self._failure = exc
                self._stop.set()
                fatal_predicate = getattr(exc, "predicate", None) or (
                    "broker.fatal_integrity_error"
                    if isinstance(exc, HybridBrokerFatalError)
                    else "broker.unhandled_serve_error"
                )
                self._emit_diagnostic(
                    "serving_loop",
                    "terminated",
                    run_id=getattr(
                        getattr(self._server, "_server", None),
                        "last_run_id",
                        None,
                    ),
                    details={
                        "failure_predicate": fatal_predicate,
                        "exception_type": type(exc).__name__,
                        "native_api": getattr(exc, "native_api", None),
                        "native_error_code": getattr(
                            exc,
                            "win32_error",
                            getattr(exc, "winerror", None),
                        ),
                        "request_rejected": False,
                    },
                )
                return
