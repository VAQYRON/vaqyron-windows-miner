
"""Authenticated Hybrid Core wallet RPC transport."""

import base64
import http.client
import json
import os
import re
import socket
import time
from contextlib import contextmanager
from urllib.parse import quote

from config.hybrid_runtime import HybridRuntimeConfiguration
from config.rpc_policy import (
    CORE_CUSTODY_RPC_METHODS,
    CORE_CUSTODY_RPC_WALLET_METHODS,
    CORE_RPC_METHODS,
)
from miner import windows_hybrid_verification as native
from wallet.windows_wallet_rpc import WalletRpcFailure, WalletRpcTimeout
from wallet.wallet_contract import WalletRpcAuthorizationError
from threading import Lock
import threading


_READINESS_DIAGNOSTIC_LIMIT = 128
_PROCESS_BOUND_TRANSIENT_RETRIES = 3
_PROCESS_BOUND_RETRY_DELAY_SECONDS = 0.25


def _transient_rpc_failure(message: str) -> WalletRpcFailure:
    err = WalletRpcFailure(message)
    err.transient = True
    return err


def _is_transient_http_rpc_response(response) -> bool:
    if response.status == 503:
        return True
    if response.status != 500:
        return False
    try:
        snippet = response.read(4096)
        payload = json.loads(snippet.decode("utf-8", errors="strict"))
        err = payload.get("error") if isinstance(payload, dict) else None
        return isinstance(err, dict) and err.get("code") == -28
    except Exception:
        return False


class HybridWalletRpcTransport:
    _backup_transaction_lock = Lock()
    _backup_transaction_owner = None
    _thread_deadline_state = threading.local()

    @classmethod
    @contextmanager
    def cumulative_deadline_scope(cls, deadline: float | None, clock=time.monotonic):
        """Bind a cumulative deadline for all transport RPCs and nested Core readiness on this thread."""
        prev = getattr(cls._thread_deadline_state, "scope", None)
        if deadline is not None:
            effective_deadline = float(deadline)
            if prev is not None:
                # Clock origins can differ. Propagate the shorter remaining budget.
                outer = prev[0] if prev[1] is clock else clock() + (prev[0] - prev[1]())
                effective_deadline = min(effective_deadline, outer)
            cls._thread_deadline_state.scope = (effective_deadline, clock)
        try:
            yield
        finally:
            if prev is None:
                try:
                    delattr(cls._thread_deadline_state, "scope")
                except AttributeError:
                    pass
            else:
                cls._thread_deadline_state.scope = prev

    @classmethod
    def _active_deadline_scope(cls):
        return getattr(cls._thread_deadline_state, "scope", None)

    @staticmethod
    def _remaining_or_timeout(deadline: float, clock) -> float:
        remaining = float(deadline) - float(clock())
        if remaining <= 0.0:
            err = WalletRpcTimeout("Authenticated Hybrid wallet RPC timed out")
            err.transient = True
            raise err
        return remaining


    _WALLET_METHODS = frozenset({
        "getbalances",
        "listtransactions",
        "getwalletinfo",
        "getnewaddress",
        "backupwallet",
        "getaddressinfo",
    })

    def __init__(
        self,
        configuration,
        verifier,
        pre_start,
        *,
        activation_evidence=None,
        diagnostic_sink=None,
        isolated_credential_provider=None,
        isolated_activation_session=None,
    ):
        if (
            type(configuration) is not HybridRuntimeConfiguration
            or type(verifier) is not native.WindowsHybridRuntimeVerifier
            or type(pre_start) is not native.HybridPreStartEvidence
            or verifier._provenance != "win32"
            or pre_start.provenance != "win32"
            or pre_start._verification_token
                is not verifier._verification_token
            or pre_start.installation_id
                != configuration.installation_id
            or pre_start.network != configuration.network.name
            or configuration.rpc_host != "127.0.0.1"
        ):
            raise WalletRpcFailure(
                "Authenticated Hybrid RPC configuration required"
            )
        if diagnostic_sink is not None and not (
            callable(diagnostic_sink)
            or callable(getattr(diagnostic_sink, "emit", None))
        ):
            raise WalletRpcFailure(
                "Hybrid RPC diagnostic sink is invalid"
            )

        native.require_activation_allowed(
            configuration.network.name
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
            ):
                raise WalletRpcFailure(
                    "Signed isolated TESTNET credential binding is invalid"
                )
            isolated_configuration = isolated_credential_provider.configuration
            if (
                isolated_activation_session.configuration
                is not isolated_configuration
                or isolated_activation_session.authorization_type
                != "execution"
                or isolated_activation_session.ledger.run_id
                != isolated_configuration.run_id
                or not isolated_credential_provider.matches_hybrid_runtime(
                    configuration
                )
            ):
                raise WalletRpcFailure(
                    "Signed isolated TESTNET credential binding is invalid"
                )
        elif isolated_activation_session is not None:
            raise WalletRpcFailure(
                "Isolated TESTNET activation session requires its provider"
            )

        self._configuration = configuration
        self._verifier = verifier
        self._pre_start = pre_start
        self._isolated_credential_provider = isolated_credential_provider
        self._isolated_activation_session = isolated_activation_session
        self._diagnostic_sink = diagnostic_sink
        self._diagnostic_lock = threading.Lock()
        self._readiness_diagnostics = {}
        self._verified_identity_local = threading.local()
        if activation_evidence is not None:
            from installer.hybrid_activation_gate import (
                require_verified_activation,
            )
            activation_evidence = require_verified_activation(
                activation_evidence
            )
            from wallet.hybrid_wallet_backup_policy import (
                wallet_backup_base,
            )
            if (
                activation_evidence.operation != "wallet-backup"
                or activation_evidence.configuration is not configuration
                or activation_evidence.canonical_target.casefold()
                != wallet_backup_base(configuration).casefold()
            ):
                raise WalletRpcFailure(
                    "Wallet activation evidence operation or target mismatch"
                )
        self._activation_evidence = activation_evidence

    @property
    def last_verified_core_identity(self) -> tuple[int, int] | None:
        return getattr(self._verified_identity_local, "core_identity", None)

    def _emit_readiness_diagnostic(
        self,
        process_id,
        stage,
        outcome,
        *,
        error=None,
        readiness_fields=None,
    ):
        sink = self._diagnostic_sink
        if sink is None:
            return
        safe_process_id = (
            process_id
            if type(process_id) is int and process_id > 0
            else 0
        )
        safe_stage = re.sub(
            r"[^a-z0-9_]+",
            "_",
            str(stage).casefold(),
        )[:96]
        safe_outcome = re.sub(
            r"[^a-z0-9_]+",
            "_",
            str(outcome).casefold(),
        )[:64]
        key = (safe_process_id, safe_stage)
        with self._diagnostic_lock:
            if (
                key not in self._readiness_diagnostics
                and len(self._readiness_diagnostics)
                >= _READINESS_DIAGNOSTIC_LIMIT
            ):
                self._readiness_diagnostics.clear()
            if self._readiness_diagnostics.get(key) == safe_outcome:
                return
            record = {
                "schema": 1,
                "component": "hybrid_core_rpc_readiness",
                "process_id": safe_process_id,
                "stage": safe_stage,
                "outcome": safe_outcome,
                "failure_role": (
                    "primary"
                    if safe_outcome not in {
                        "verified",
                        "response_validated",
                        "in_progress",
                    }
                    else "observation"
                ),
            }
            if type(readiness_fields) is dict:
                integer_fields = {"blocks", "headers", "elapsed_ms", "remaining_ms"}
                boolean_fields = {
                    "initial_block_download",
                    "rpc_fields_valid",
                    "height_fields_match",
                    "height_values_bounded",
                    "ibd_complete",
                }
                for field_name, value in readiness_fields.items():
                    if field_name in integer_fields:
                        if (
                            type(value) is int
                            and 0 <= value <= 0x7FFFFFFF
                        ):
                            record[field_name] = value
                    elif field_name in boolean_fields and type(value) is bool:
                        record[field_name] = value
            if error is not None:
                record["error_type"] = type(error).__name__[:96]
                native_error = getattr(
                    error,
                    "native_error_code",
                    getattr(error, "winerror", None),
                )
                if type(native_error) is int and 0 <= native_error <= 0xFFFFFFFF:
                    record["native_error_code"] = native_error
                diagnostic_stage = getattr(
                    error,
                    "diagnostic_stage",
                    None,
                )
                if type(diagnostic_stage) is str:
                    record["verification_stage"] = diagnostic_stage[:96]
            try:
                emit = sink if callable(sink) else sink.emit
                if emit(record) is False:
                    raise RuntimeError("diagnostic sink rejected the record")
                self._readiness_diagnostics[key] = safe_outcome
            except Exception as exc:
                import sys

                print(
                    "HYBRID_CORE_RPC_DIAGNOSTICS=UNAVAILABLE "
                    f"stage={safe_stage} error_type={type(exc).__name__}",
                    file=sys.stderr,
                )

    @property
    def last_status_failure_transient(self) -> bool | None:
        return getattr(self, "_last_status_failure_transient", None)

    def process_bound_status(
        self,
        process_id,
        creation_time,
        *,
        deadline: float | None = None,
        clock=None,
    ):
        self._last_status_failure_transient = None
        if (
            type(process_id) is not int
            or process_id <= 0
            or type(creation_time) is not int
            or creation_time <= 0
        ):
            self._last_status_failure_transient = False
            self._emit_readiness_diagnostic(
                process_id, "managed_process_identity", "rejected"
            )
            return False, None, None, False

        active_scope = self._active_deadline_scope()
        effective_clock = clock or (active_scope[1] if active_scope is not None else time.monotonic)
        effective_deadline = deadline
        def _status_remaining() -> float | None:
            limits = []
            if active_scope is not None:
                limits.append(active_scope[0] - active_scope[1]())
            if effective_deadline is not None:
                limits.append(float(effective_deadline) - float(effective_clock()))
            return min(limits) if limits else None

        rem = _status_remaining()
        if rem is not None and rem <= 0.0:
            self._last_status_failure_transient = True
            return False, None, None, False

        try:
            before = self._verify_endpoint()
            managed = before[1]
            if (
                managed.process_id != process_id
                or managed.creation_time != creation_time
            ):
                self._last_status_failure_transient = False
                self._emit_readiness_diagnostic(
                    process_id, "managed_process_identity", "rejected"
                )
                return False, None, None, False
        except (native.HybridVerificationError, WalletRpcFailure) as exc:
            self._last_status_failure_transient = False
            self._emit_readiness_diagnostic(
                process_id,
                "managed_process_identity",
                "unavailable",
                error=exc,
            )
            return False, None, None, False

        blockchain = None
        genesis = None
        for attempt in range(_PROCESS_BOUND_TRANSIENT_RETRIES):
            rem = _status_remaining()
            if rem is not None and rem <= 0.0:
                self._last_status_failure_transient = True
                return False, None, None, False
            try:
                call_timeout = 10.0 if rem is None else min(10.0, rem)
                blockchain = self.call(
                    "getblockchaininfo",
                    wallet=False,
                    timeout_seconds=call_timeout,
                )
                rem = _status_remaining()
                if rem is not None and rem <= 0.0:
                    self._last_status_failure_transient = True
                    return False, None, None, False
                call_timeout = 10.0 if rem is None else min(10.0, rem)
                genesis = self.call(
                    "getblockhash",
                    [0],
                    wallet=False,
                    timeout_seconds=call_timeout,
                )
                break
            except WalletRpcFailure as exc:
                is_transient = getattr(exc, "transient", False) is True or isinstance(exc, WalletRpcTimeout)
                if is_transient:
                    rem = _status_remaining()
                    if rem is not None and rem <= 0.0:
                        self._last_status_failure_transient = True
                        return False, None, None, False
                    try:
                        endpoint_ok = self._verify_endpoint() == before
                    except (native.HybridVerificationError, WalletRpcFailure):
                        endpoint_ok = False
                    if not endpoint_ok:
                        is_transient = False
                    elif attempt + 1 < _PROCESS_BOUND_TRANSIENT_RETRIES:
                        rem = _status_remaining()
                        if rem is not None and rem <= 0.0:
                            self._last_status_failure_transient = True
                            return False, None, None, False
                        delay = (
                            _PROCESS_BOUND_RETRY_DELAY_SECONDS
                            if rem is None
                            else min(_PROCESS_BOUND_RETRY_DELAY_SECONDS, rem)
                        )
                        time.sleep(delay)
                        continue
                self._last_status_failure_transient = is_transient
                self._emit_readiness_diagnostic(
                    process_id,
                    "authenticated_rpc",
                    "unavailable",
                    error=exc,
                )
                return False, None, None, False

        rem = _status_remaining()
        if rem is not None and rem <= 0.0:
            self._last_status_failure_transient = True
            return False, None, None, False

        try:
            endpoint_unchanged = self._verify_endpoint_continuity(before)
        except (native.HybridVerificationError, WalletRpcFailure) as exc:
            self._last_status_failure_transient = False
            self._emit_readiness_diagnostic(
                process_id,
                "managed_process_identity",
                "unavailable",
                error=exc,
            )
            return False, None, None, False
        rem = _status_remaining()
        if rem is not None and rem <= 0:
            self._last_status_failure_transient = True
            return False, None, None, False
        if not endpoint_unchanged:
            self._last_status_failure_transient = False
            self._emit_readiness_diagnostic(
                process_id, "managed_process_identity", "changed"
            )
            return False, None, None, False

        if (
            type(blockchain) is not dict
            or type(blockchain.get("chain")) is not str
            or type(genesis) is not str
            or re.fullmatch(r"[0-9a-fA-F]{64}", genesis) is None
        ):
            self._last_status_failure_transient = False
            self._emit_readiness_diagnostic(
                process_id, "http_rpc_response_validation", "invalid"
            )
            return False, None, None, False

        chain = blockchain["chain"]
        expected_chain = self._configuration.network.chain_id
        expected_genesis = self._configuration.network.genesis_hash
        if (
            chain != expected_chain
            or genesis.casefold() != expected_genesis.casefold()
        ):
            self._emit_readiness_diagnostic(
                process_id,
                "chain_genesis_verification",
                "mismatch",
            )
            return True, chain, genesis, False
        self._emit_readiness_diagnostic(
            process_id,
            "chain_genesis_verification",
            "verified",
        )

        blocks = blockchain.get("blocks")
        headers = blockchain.get("headers")
        in_initial_download = blockchain.get("initialblockdownload")
        valid_heights = (
            type(blocks) is int
            and type(headers) is int
            and blocks >= 0
            and headers >= 0
        )
        valid_ibd = type(in_initial_download) is bool
        height_fields_match = valid_heights and blocks == headers
        height_values_bounded = (
            valid_heights
            and blocks <= 0x7FFFFFFF
            and headers <= 0x7FFFFFFF
        )
        synchronized = (
            valid_ibd
            and in_initial_download is False
            and height_fields_match
        )
        readiness_fields = {
            "blocks": blocks,
            "headers": headers,
            "initial_block_download": in_initial_download,
            "rpc_fields_valid": valid_heights and valid_ibd,
            "height_fields_match": height_fields_match,
            "height_values_bounded": height_values_bounded,
            "ibd_complete": valid_ibd and in_initial_download is False,
        }
        self._emit_readiness_diagnostic(
            process_id,
            "synchronization_ibd_readiness",
            (
                "invalid"
                if not valid_heights or not valid_ibd
                else "verified" if synchronized else "in_progress"
            ),
            readiness_fields=readiness_fields,
        )
        return True, chain, genesis, synchronized

    def _verify_endpoint(self):
        c = self._configuration
        v = self._verifier
        pre = self._pre_start

        try:
            host = v.verify_service_host_process(
                c, pre, role="core", process_id=os.getpid()
            )
        except Exception as exc:
            self._emit_readiness_diagnostic(
                os.getpid(),
                "service_host_identity",
                "rejected",
                error=exc,
            )
            raise
        self._emit_readiness_diagnostic(
            os.getpid(), "service_host_identity", "verified"
        )

        try:
            managed = v._require_managed_core_identity(c, host, pre)
        except Exception as exc:
            stage = getattr(
                exc,
                "diagnostic_stage",
                "managed_core_process_identity",
            )
            self._emit_readiness_diagnostic(
                os.getpid(),
                stage,
                "rejected",
                error=exc,
            )
            raise
        self._emit_readiness_diagnostic(
            managed.process_id,
            "managed_core_process_identity",
            "verified",
        )

        try:
            listener = v._api.rpc_listener(c.rpc_host, c.rpc_port)
        except Exception as exc:
            self._emit_readiness_diagnostic(
                managed.process_id,
                "rpc_listener_ownership",
                "unavailable",
                error=exc,
            )
            raise

        if (
            type(host) is not native.NativeProcessIdentity
            or type(managed) is not native.NativeProcessIdentity
            or type(listener) is not native.NativeRpcListener
            or type(managed.process_id) is not int
            or managed.process_id <= 0
            or type(managed.creation_time) is not int
            or managed.creation_time <= 0
            or listener.process_id != managed.process_id
            or type(listener.process_id) is not int
            or type(listener.local_address) is not str
            or c.rpc_host != "127.0.0.1"
            or listener.local_address != c.rpc_host
            or type(listener.local_port) is not int
            or listener.local_port != c.rpc_port
        ):
            self._emit_readiness_diagnostic(
                managed.process_id,
                "rpc_listener_ownership",
                "rejected",
            )
            raise WalletRpcFailure(
                "Hybrid RPC listener identity mismatch"
            )

        self._emit_readiness_diagnostic(
            managed.process_id,
            "rpc_listener_ownership",
            "verified",
        )
        return host, managed, listener

    def _verify_endpoint_continuity(self, before) -> bool:
        """Fast kernel & SCM continuity check after an in-call full _verify_endpoint().
        Verifies live SCM Core service state/PID, live OS kernel creation times for
        both Core host and managed bitcoind, and live TCP listener ownership; falls
        back to full _verify_endpoint() when lightweight kernel APIs are unavailable.
        """
        api = getattr(self._verifier, "_api", None)
        query_ctime = getattr(api, "query_process_creation_time", None)
        rpc_listener = getattr(api, "rpc_listener", None)
        query_service = getattr(api, "query_service_process", None)
        if not (callable(query_ctime) and callable(rpc_listener) and callable(query_service)):
            return self._verify_endpoint() == before
        host, managed, listener = before
        service = query_service(self._configuration.services.core_service)
        if (
            type(service) is not native.NativeServiceProcess
            or service.service_name != self._configuration.services.core_service
            or service.state not in {"running", "start_pending"}
            or service.process_id != host.process_id
        ):
            return False
        if (
            query_ctime(host.process_id) != host.creation_time
            or query_ctime(managed.process_id) != managed.creation_time
        ):
            return False
        live_listener = rpc_listener(
            self._configuration.rpc_host,
            self._configuration.rpc_port,
        )
        return (
            live_listener == listener
            and live_listener.process_id == managed.process_id
        )

    def _verify_connected_peer(
        self,
        connection,
        *,
        expected_listener=None,
        expected_managed_core=None,
    ):
        sock = getattr(connection, "sock", None)
        if sock is None:
            raise WalletRpcFailure(
                "Hybrid RPC connected socket is unavailable"
            )
        try:
            peer = sock.getpeername()
            local = sock.getsockname()
        except (OSError, socket.error) as exc:
            raise WalletRpcFailure(
                "Hybrid RPC connected peer could not be verified"
            ) from exc
        if (
            type(peer) not in (tuple, list)
            or len(peer) < 2
            or peer[0] != self._configuration.rpc_host
            or peer[1] != self._configuration.rpc_port
        ):
            raise WalletRpcFailure(
                "Hybrid RPC connected peer is not the canonical loopback endpoint"
            )
        if (
            type(local) not in (tuple, list)
            or len(local) < 2
            or local[0] != "127.0.0.1"
            or type(local[1]) is not int
            or not 1 <= local[1] <= 65535
        ):
            raise WalletRpcFailure(
                "Hybrid RPC local socket endpoint is invalid"
            )
        if getattr(sock, "family", socket.AF_INET) not in (
            socket.AF_INET,
            getattr(socket, "AF_INET6", socket.AF_INET),
        ):
            raise WalletRpcFailure(
                "Hybrid RPC connected peer family is unauthorized"
            )
        listener = expected_listener if expected_listener is not None else self._verify_endpoint()[2]
        if (
            listener.local_address != peer[0]
            or listener.local_port != peer[1]
            or listener.process_id <= 0
        ):
            raise WalletRpcFailure(
                "Hybrid RPC connected peer does not match the managed listener"
            )
        verify_owner = getattr(
            self._verifier,
            "verify_connected_rpc_peer",
            None,
        )
        if not callable(verify_owner):
            raise WalletRpcFailure(
                "Native connected RPC process verification is unavailable"
            )
        verify_kwargs = {
            "local_address": peer[0],
            "local_port": peer[1],
            "remote_address": local[0],
            "remote_port": local[1],
        }
        if expected_managed_core is not None and (
            type(self._verifier) is native.WindowsHybridRuntimeVerifier
            or "verified_managed_core" in getattr(
                getattr(verify_owner, "__code__", None), "co_varnames", ()
            )
        ):
            verify_kwargs["verified_managed_core"] = expected_managed_core
        owner_evidence = verify_owner(
            self._configuration,
            self._pre_start,
            **verify_kwargs,
        )
        self._emit_readiness_diagnostic(
            listener.process_id,
            "connected_socket_ownership",
            "verified",
        )
        return sock, owner_evidence

    def _validate_parameters(self, method, params):
        values = [] if params is None else params
        c = self._configuration

        no_parameters = {
            "getbalances",
            "getblockchaininfo",
            "getconnectioncount",
            "listwalletdir",
            "listwallets",
            "getwalletinfo",
        }

        allowed = False

        if method in no_parameters:
            allowed = values == []

        elif method == "getnewaddress":
            allowed = (
                values == []
                or (
                    len(values) == 2
                    and values[0] in ("", "receiving")
                    and values[1] == "bech32"
                )
            )

        elif method == "listreceivedbyaddress":
            allowed = (
                len(values) == 3
                and values[0] == 0
                and values[1] is True
                and values[2] is False
            )

        elif method == "listtransactions":
            allowed = (type(values) is list and len(values) == 4 and values[0] == "*"
                       and type(values[1]) is int and values[1] in (1, 25, 200)
                       and type(values[2]) is int and 0 <= values[2] <= 2147483647
                       and values[3] is False)
        elif method == "getblockhash":
            allowed = (
                len(values) == 1
                and type(values[0]) is int
                and 0 <= values[0] <= 2147483647
            )

        elif method == "getblock":
            allowed = (
                len(values) == 2
                and type(values[0]) is str
                and re.fullmatch(r"[0-9a-fA-F]{64}", values[0]) is not None
                and type(values[1]) is int
                and values[1] == 2
            )

        elif method in ("createwallet", "loadwallet"):
            allowed = (
                len(values) == 1
                and type(values[0]) is str
                and values[0] == c.wallet_name
            )

        elif method == "getaddressinfo":
            allowed = (
                len(values) == 1
                and type(values[0]) is str
                and 1 <= len(values[0]) <= 128
                and values[0].isascii()
                and values[0].isalnum()
            )

        elif method == "listdescriptors":
            allowed = values == [] or (len(values) == 1 and type(values[0]) is bool)

        elif method == "getdescriptorinfo":
            allowed = (
                len(values) == 1
                and type(values[0]) is str
                and 1 <= len(values[0]) <= 2048
            )

        elif method == "deriveaddresses":
            allowed = (
                len(values) in (1, 2)
                and type(values[0]) is str
                and 1 <= len(values[0]) <= 2048
                and (
                    len(values) == 1
                    or (
                        type(values[1]) is list
                        and len(values[1]) == 2
                        and type(values[1][0]) is int
                        and type(values[1][1]) is int
                        and 0 <= values[1][0] <= values[1][1]
                    )
                )
            )

        elif method == "importdescriptors":
            allowed = (
                len(values) == 1
                and type(values[0]) is list
                and 1 <= len(values[0]) <= 64
                and all(
                    type(item) is dict
                    and type(item.get("desc")) is str
                    and bool(item["desc"])
                    and item.get("active") is False
                    for item in values[0]
                )
            )

        elif method == "restorewallet":
            allowed = (
                len(values) == 2
                and type(values[0]) is str
                and re.fullmatch(r"[A-Za-z0-9._-]{1,64}", values[0]) is not None
                and values[0] != c.wallet_name
                and type(values[1]) is str
                and 1 <= len(values[1]) <= 260
            )

        elif method == "validateaddress":
            allowed = (
                len(values) == 1
                and type(values[0]) is str
                and 1 <= len(values[0]) <= 128
                and values[0].isascii()
            )

        elif method == "estimatesmartfee":
            allowed = (
                len(values) in (1, 2)
                and type(values[0]) is int
                and 1 <= values[0] <= 1008
            )

        elif method == "listunspent":
            allowed = (
                len(values) in (0, 1, 2)
                and all(type(v) is int and v >= 0 for v in values)
            )

        elif method == "createrawtransaction":
            allowed = (
                len(values) == 2
                and type(values[0]) is list
                and type(values[1]) is list
                and 1 <= len(values[1]) <= 4
            )

        elif method == "fundrawtransaction":
            allowed = (
                len(values) in (1, 2)
                and type(values[0]) is str
                and len(values[0]) <= 200000
                and (len(values) == 1 or type(values[1]) is dict)
            )

        elif method == "signrawtransactionwithwallet":
            allowed = (
                len(values) in (1, 2)
                and type(values[0]) is str
                and len(values[0]) <= 200000
            )

        elif method == "testmempoolaccept":
            allowed = (
                len(values) == 1
                and type(values[0]) is list
                and len(values[0]) == 1
                and type(values[0][0]) is str
            )

        elif method == "sendrawtransaction":
            allowed = (
                len(values) in (1, 2)
                and type(values[0]) is str
                and len(values[0]) <= 200000
            )

        elif method == "gettransaction":
            allowed = (
                len(values) == 1
                and type(values[0]) is str
                and re.fullmatch(r"[0-9a-fA-F]{64}", values[0]) is not None
            )

        elif method == "backupwallet":
            # Remain disabled until a protected backup
            # destination policy is connected.
            allowed = False

        if not allowed:
            raise WalletRpcFailure(
                "Hybrid wallet RPC parameters are unauthorized"
            )

    def call(
        self, method, params=None, *,
        wallet=False, timeout_seconds=10.0
    ):
        if method == "backupwallet":
            raise WalletRpcFailure(
                "Protected backup transaction required"
            )
        return self._execute_authenticated_rpc(
            method, params, wallet=wallet,
            timeout_seconds=timeout_seconds,
        )

    def call_custody(
        self, method, params=None, *,
        wallet_name=None, timeout_seconds=10.0
    ):
        """CoreOwner-only authenticated custody RPC supporting separate recovery wallet targets."""
        if method == "backupwallet":
            raise WalletRpcFailure(
                "Protected backup transaction required"
            )
        use_wallet = wallet_name is not None
        return self._execute_authenticated_rpc(
            method, params, wallet=use_wallet,
            timeout_seconds=timeout_seconds,
            _wallet_name_override=wallet_name if use_wallet else None,
            _custody_channel=True,
        )

    def backup_wallet_transaction(
        self, wallet_name, destination
    ):
        if not self._backup_transaction_lock.acquire(
            blocking=False
        ):
            raise WalletRpcFailure(
                "Concurrent backup transaction rejected"
            )
        owner = object()
        type(self)._backup_transaction_owner = (
            threading.current_thread().ident,
            owner,
        )
        try:
            return self._run_backup_transaction(
                wallet_name,
                destination,
                _transaction_owner=owner,
            )
        finally:
            type(self)._backup_transaction_owner = None
            self._backup_transaction_lock.release()

    def _run_backup_transaction(
        self,
        wallet_name,
        destination,
        *,
        _transaction_owner=None,
    ):
        owner = type(self)._backup_transaction_owner
        if (
            type(_transaction_owner) is not object
            or owner is None
            or owner[0] != threading.current_thread().ident
            or owner[1] is not _transaction_owner
        ):
            raise WalletRpcFailure(
                "Protected backup transaction ownership required"
            )
        from wallet.hybrid_wallet_backup_policy import (
            validate_wallet_backup_destination,
            _build_authenticated_backup_boundary,
            _execute_backup_transaction,
        )

        if wallet_name != self._configuration.wallet_name:
            raise WalletRpcFailure("Wallet identity mismatch")

        activation_evidence = getattr(
            self, "_activation_evidence", None
        )
        if activation_evidence is None:
            raise WalletRpcFailure(
                "Wallet backup activation evidence required"
            )

        validate_wallet_backup_destination(
            self._configuration, destination
        )

        def request_rpc(staging_path):
            if getattr(self, "_active_backup_permit", None) is not None:
                raise WalletRpcFailure(
                    "Backup request already active"
                )

            permit = object()
            self._active_backup_permit = (
                permit, [staging_path]
            )

            try:
                return self._execute_authenticated_rpc(
                    "backupwallet", [staging_path],
                    wallet=True,
                    _backup_permit=permit,
                )
            finally:
                self._active_backup_permit = None

        from provisioning.native_trial_activation import (
            authenticated_hybrid_wallet_backup_gate,
        )

        with authenticated_hybrid_wallet_backup_gate(
            activation_evidence
        ):
            boundary = _build_authenticated_backup_boundary(
                self._configuration,
                self._verifier,
                self._pre_start,
                destination,
                request_rpc,
                activation_evidence=activation_evidence,
            )
            return _execute_backup_transaction(boundary)

    def _execute_authenticated_rpc(
        self,
        method,
        params=None,
        *,
        wallet=False,
        timeout_seconds=10.0,
        _backup_permit=None,
        _wallet_name_override=None,
        _custody_channel=False,
    ):
        allowed_methods = CORE_CUSTODY_RPC_METHODS if _custody_channel else CORE_RPC_METHODS
        wallet_methods = CORE_CUSTODY_RPC_WALLET_METHODS if _custody_channel else self._WALLET_METHODS
        if (
            type(method) is not str
            or method not in allowed_methods
            or method == "stop"
            or type(wallet) is not bool
            or wallet != (method in wallet_methods)
            or type(timeout_seconds) not in (int, float)
            or not 0 < timeout_seconds <= 30
            or (params is not None and type(params) is not list)
        ):
            raise WalletRpcFailure(
                "Hybrid wallet RPC request is unauthorized"
            )

        if method == "backupwallet":
            from wallet import hybrid_wallet_backup_policy as policy
            from pathlib import PureWindowsPath
            import re

            if getattr(self, "_activation_evidence", None) is None:
                raise WalletRpcFailure(
                    "Wallet backup activation evidence required"
                )
            from provisioning.native_trial_activation import (
                NativeTrialActivationError,
                native_gate_enabled,
                require_active_hybrid_wallet_backup_gate,
            )

            if not native_gate_enabled(
                "hybrid_backup_transaction",
                policy._NATIVE_BACKUP_TRANSACTION_ENABLED,
            ):
                raise WalletRpcFailure(
                    "Native backup transaction disabled"
                )
            try:
                require_active_hybrid_wallet_backup_gate(
                    self._activation_evidence
                )
            except NativeTrialActivationError as exc:
                raise WalletRpcFailure(
                    "Authenticated wallet backup transaction scope required"
                ) from exc

            permit = getattr(self, "_active_backup_permit", None)

            if (
                permit is None
                or permit[0] is not _backup_permit
                or permit[1] != params
                or wallet is not True
                or type(params) is not list
                or len(params) != 1
                or type(params[0]) is not str
            ):
                raise WalletRpcFailure(
                    "Protected backup permit required"
                )

            target = PureWindowsPath(params[0])
            parent = PureWindowsPath(
                policy.wallet_backup_base(self._configuration)
            ).parent

            if (
                str(target) != params[0]
                or target.parent.parent != parent
                or target.name != "backup.dat"
                or not re.fullmatch(
                    r"transaction-[0-9a-f]{32}",
                    target.parent.name
                )
            ):
                raise WalletRpcFailure(
                    "Unauthorized backup staging path"
                )

            self._active_backup_permit = None
        else:
            self._validate_parameters(method, params)

        c = self._configuration
        v = self._verifier
        pre = self._pre_start
        connection = None
        diagnostic_process_id = os.getpid()
        diagnostic_stage = "http_rpc_response_validation"
        failure = None
        try:
            active_scope = self._active_deadline_scope()
            rpc_clock = active_scope[1] if active_scope is not None else time.monotonic
            rpc_started = float(rpc_clock())
            rpc_deadline = rpc_started + float(timeout_seconds)
            if active_scope is not None:
                rpc_deadline = min(rpc_deadline, active_scope[0])

            payload = json.dumps(
                {
                    "jsonrpc": "1.0",
                    "id": 1,
                    "method": method,
                    "params": [] if params is None else params,
                },
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            ).encode("ascii")

            if len(payload) > 65536:
                raise WalletRpcFailure(
                    "Hybrid RPC request exceeds bounds"
                )

            self._remaining_or_timeout(rpc_deadline, rpc_clock)
            diagnostic_stage = "endpoint_before_request"
            before = self._verify_endpoint()
            diagnostic_process_id = before[1].process_id

            target_wallet = _wallet_name_override or c.wallet_name
            endpoint = (
                "/wallet/" + quote(target_wallet, safe="")
                if wallet else "/"
            )

            diagnostic_stage = "http_connect"
            connect_timeout = self._remaining_or_timeout(rpc_deadline, rpc_clock)
            connection = http.client.HTTPConnection(
                c.rpc_host,
                c.rpc_port,
                timeout=connect_timeout,
            )

            connection.auto_open = False
            connection.connect()

            diagnostic_stage = "connected_socket_ownership"
            self._remaining_or_timeout(rpc_deadline, rpc_clock)
            verified_socket, verified_owner = self._verify_connected_peer(
                connection,
                expected_listener=before[2],
                expected_managed_core=before[1],
            )

            if (
                verified_owner.process_id != before[1].process_id
                or verified_owner.process_creation_time != before[1].creation_time
            ):
                raise WalletRpcFailure(
                    "Hybrid RPC endpoint changed before request"
                )

            if (
                getattr(connection, "sock", None)
                is not verified_socket
            ):
                raise WalletRpcFailure(
                    "Hybrid RPC socket changed before credential use"
                )

            diagnostic_stage = "credential_identity_verification"
            self._remaining_or_timeout(rpc_deadline, rpc_clock)
            try:
                isolated_provider = getattr(
                    self,
                    "_isolated_credential_provider",
                    None,
                )
                if isolated_provider is not None:
                    username, password = (
                        isolated_provider.read_for_operation(
                            self._isolated_activation_session,
                            role="core",
                            operation="rpc-connect",
                        )
                    )
                else:
                    username, password = (
                        native._read_authenticated_role_rpc_credentials(
                            v, c, pre, role="core"
                        )
                    )
            except Exception as exc:
                self._emit_readiness_diagnostic(
                    diagnostic_process_id,
                    diagnostic_stage,
                    "rejected",
                    error=exc,
                )
                raise
            if username != c.core_rpc_identity:
                self._emit_readiness_diagnostic(
                    diagnostic_process_id,
                    diagnostic_stage,
                    "mismatch",
                )
                raise WalletRpcFailure(
                    "Hybrid RPC credential identity mismatch"
                )
            self._emit_readiness_diagnostic(
                diagnostic_process_id,
                diagnostic_stage,
                "verified",
            )

            token = base64.b64encode(
                (username + ":" + password).encode("ascii")
            ).decode("ascii")

            self._remaining_or_timeout(rpc_deadline, rpc_clock)
            second_socket, second_owner = self._verify_connected_peer(
                connection,
                expected_listener=before[2],
                expected_managed_core=before[1],
            )
            if (
                second_owner != verified_owner
                or second_owner.process_id != before[1].process_id
                or second_owner.process_creation_time != before[1].creation_time
                or second_socket is not verified_socket
                or getattr(connection, "sock", None)
                is not verified_socket
            ):
                raise WalletRpcFailure(
                    "Hybrid RPC socket changed after credential use"
                )
            if getattr(connection, "sock", None) is not verified_socket:
                raise WalletRpcFailure(
                    "Hybrid RPC socket changed before transmission"
                )

            diagnostic_stage = "http_request"
            req_timeout = self._remaining_or_timeout(rpc_deadline, rpc_clock)
            if hasattr(verified_socket, "settimeout"):
                verified_socket.settimeout(req_timeout)
            connection.request(
                "POST",
                endpoint,
                body=payload,
                headers={
                    "Authorization": "Basic " + token,
                    "Content-Type": "application/json",
                    "Connection": "close",
                },
            )

            diagnostic_stage = "http_rpc_response_validation"
            resp_timeout = self._remaining_or_timeout(rpc_deadline, rpc_clock)
            if hasattr(verified_socket, "settimeout"):
                verified_socket.settimeout(resp_timeout)
            response = connection.getresponse()

            if response.status in (401, 403):
                self._emit_readiness_diagnostic(diagnostic_process_id, diagnostic_stage, "unauthorized")
                raise WalletRpcAuthorizationError("wallet RPC authorization rejected")
            if response.status != 200:
                if _is_transient_http_rpc_response(response):
                    self._emit_readiness_diagnostic(
                        diagnostic_process_id,
                        diagnostic_stage,
                        "http_status_transient_busy",
                    )
                    raise _transient_rpc_failure(
                        "Hybrid RPC temporarily unavailable during Core startup/IBD"
                    )
                self._emit_readiness_diagnostic(
                    diagnostic_process_id,
                    diagnostic_stage,
                    "http_status_rejected",
                )
                raise WalletRpcFailure(
                    "Hybrid RPC request failed"
                )

            length = response.getheader("Content-Length")

            response_limit = (
                16 * 1024 * 1024 if method == "getblock" else 1048576
            )
            if length is not None:
                try:
                    response_length = int(length)
                except ValueError:
                    self._emit_readiness_diagnostic(
                        diagnostic_process_id,
                        diagnostic_stage,
                        "content_length_invalid",
                    )
                    raise WalletRpcFailure(
                        "Hybrid RPC response length is invalid"
                    ) from None
                if not 0 <= response_length <= response_limit:
                    self._emit_readiness_diagnostic(
                        diagnostic_process_id,
                        diagnostic_stage,
                        "response_size_rejected",
                    )
                    raise WalletRpcFailure(
                        "Hybrid RPC response exceeds bounds"
                    )

            read_timeout = self._remaining_or_timeout(rpc_deadline, rpc_clock)
            if hasattr(verified_socket, "settimeout"):
                verified_socket.settimeout(read_timeout)
            body = response.read(response_limit + 1)

            if len(body) > response_limit:
                self._emit_readiness_diagnostic(
                    diagnostic_process_id,
                    diagnostic_stage,
                    "response_size_rejected",
                )
                raise WalletRpcFailure(
                    "Hybrid RPC response exceeds bounds"
                )

            try:
                result = native._parse_rpc_result(body, 1)
            except Exception as exc:
                self._emit_readiness_diagnostic(
                    diagnostic_process_id,
                    "rpc_response_validation",
                    "rejected",
                    error=exc,
                )
                raise
            self._emit_readiness_diagnostic(
                diagnostic_process_id,
                "rpc_response_validation",
                "verified",
            )
            if method == "getwalletinfo":
                self._emit_readiness_diagnostic(
                    diagnostic_process_id,
                    "wallet_readiness",
                    "response_validated",
                )

            self._remaining_or_timeout(rpc_deadline, rpc_clock)
            diagnostic_stage = "endpoint_after_response"
            if not self._verify_endpoint_continuity(before):
                raise WalletRpcFailure(
                    "Hybrid RPC endpoint changed after request"
                )

            self._remaining_or_timeout(rpc_deadline, rpc_clock)
            self._verified_identity_local.core_identity = (
                before[1].process_id,
                before[1].creation_time,
            )
            return result

        except WalletRpcAuthorizationError as exc:
            failure = exc
            raise
        except WalletRpcFailure as exc:
            failure = exc
            self._emit_readiness_diagnostic(
                diagnostic_process_id,
                diagnostic_stage,
                "timeout" if isinstance(exc, WalletRpcTimeout) else (
                    "transient" if getattr(exc, "transient", False) else "rejected"),
                error=exc,
            )
            raise
        except (TimeoutError, socket.timeout) as exc:
            failure = exc
            if diagnostic_stage not in ("http_connect", "http_request", "http_rpc_response_validation"):
                self._emit_readiness_diagnostic(
                    diagnostic_process_id,
                    diagnostic_stage,
                    "failed",
                )
                raise WalletRpcTimeout(
                    "Authenticated Hybrid wallet RPC timed out"
                ) from None
            self._emit_readiness_diagnostic(
                diagnostic_process_id,
                diagnostic_stage,
                "transient_timeout",
            )
            timeout_err = WalletRpcTimeout(
                "Authenticated Hybrid wallet RPC timed out"
            )
            timeout_err.transient = True
            raise timeout_err from None
        except (
            ConnectionRefusedError,
            ConnectionResetError,
            BrokenPipeError,
            http.client.RemoteDisconnected,
        ) as exc:
            failure = exc
            if diagnostic_stage not in ("http_connect", "http_request", "http_rpc_response_validation"):
                self._emit_readiness_diagnostic(
                    diagnostic_process_id,
                    diagnostic_stage,
                    "failed",
                )
                raise WalletRpcFailure(
                    "Authenticated Hybrid wallet RPC failed"
                ) from None
            self._emit_readiness_diagnostic(
                diagnostic_process_id,
                diagnostic_stage,
                "transient_transport_failed",
            )
            raise _transient_rpc_failure(
                "Authenticated Hybrid wallet RPC transiently unavailable"
            ) from None
        except (
            RuntimeError,
            OSError,
            ValueError,
            TypeError,
            http.client.HTTPException,
        ) as exc:
            failure = exc
            self._emit_readiness_diagnostic(
                diagnostic_process_id,
                diagnostic_stage,
                "failed",
            )
            raise WalletRpcFailure(
                "Authenticated Hybrid wallet RPC failed"
            ) from None
        finally:
            if connection is not None:
                connection.close()
            if failure is not None and self._diagnostic_sink is not None:
                if "rpc_deadline" in locals():
                    now = float(rpc_clock())
                    category = ("timeout" if isinstance(failure, (TimeoutError, WalletRpcTimeout))
                                else "authorization" if isinstance(failure, WalletRpcAuthorizationError)
                                else "transient" if getattr(failure, "transient", False)
                                else "rejected")
                    self._emit_readiness_diagnostic(
                        diagnostic_process_id, method + "_" + diagnostic_stage, category,
                        readiness_fields={"elapsed_ms": int(max(0, now - rpc_started) * 1000),
                                          "remaining_ms": int(max(0, rpc_deadline - now) * 1000)})


from wallet.windows_wallet_rpc import WindowsWalletRpcAdapter


class HybridWindowsWalletRpcAdapter(WindowsWalletRpcAdapter):

    def __init__(self, wallet_name, transport, **kwargs):
        if type(transport) is not HybridWalletRpcTransport:
            raise WalletRpcFailure(
                "Authenticated Hybrid transport required"
            )
        super().__init__(wallet_name, transport, **kwargs)
        self._hybrid_transport = transport

    def backup_wallet(self, wallet_name, destination):
        if wallet_name != self._wallet_name:
            raise WalletRpcFailure("Wallet identity mismatch")

        return self._hybrid_transport.backup_wallet_transaction(
            wallet_name, destination
        )
