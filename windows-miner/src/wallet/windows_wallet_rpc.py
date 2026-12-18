from __future__ import annotations

from dataclasses import dataclass
import hashlib
import http.client
import inspect
import json
import os
import re
import threading
import time
from pathlib import PureWindowsPath
import base64
from pathlib import Path
from typing import Any, Protocol

from miner.foundation import CHAIN_TYPE, GENESIS_HASH
from wallet.wallet_contract import (
    WalletBackupResult,
    WalletCreationAuthorization,
    WalletInspection,
    WalletPresence,
    WalletPayoutVerification,
    WalletRpcAuthorizationError,
    WalletRpcFailure,
    WalletRpcTimeout,
)


@dataclass(frozen=True, slots=True)
class ProcessBoundChainGenesisEvidence:
    """Process-bound chain/genesis proof tied to an authenticated Core PID + creation time."""

    process_id: int
    creation_time: int
    chain: str
    genesis: str
    observed_monotonic: float


_SHA256_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)
_CORE_OWNER_WALLET_METHODS = frozenset({
    "backupwallet",
    "createwallet",
    "getaddressinfo",
    "getblockchaininfo",
    "getblockhash",
    "getnewaddress",
    "getwalletinfo",
    "listwalletdir",
    "listwallets",
    "loadwallet",
})


def _reject_wallet_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise WalletRpcFailure("duplicate wallet RPC JSON key")
        result[key] = value
    return result


class WalletRpcTransport(Protocol):
    def call(
        self,
        method: str,
        params: list[Any] | dict[str, Any] | None = None,
        *,
        wallet: bool = False,
        timeout_seconds: float = 10.0,
    ) -> Any: ...


class LiveWalletRpcTransport:
    """Narrow transport binding to the existing attested live TESTNET RPC client."""

    def __init__(self, live_client: Any) -> None:
        if not callable(getattr(live_client, "call_wallet_preparation_rpc", None)):
            raise WalletRpcFailure("live wallet preparation RPC client is unavailable")
        self._live_client = live_client

    def call(
        self,
        method: str,
        params: list[Any] | dict[str, Any] | None = None,
        *,
        wallet: bool = False,
        timeout_seconds: float = 10.0,
    ) -> Any:
        if type(timeout_seconds) not in (int, float) or not 0 < timeout_seconds <= 30:
            raise WalletRpcFailure("wallet RPC timeout is invalid")
        return self._live_client.call_wallet_preparation_rpc(
            method,
            params,
            wallet=wallet,
        )


class CoreOwnerWalletRpcTransport:
    """Authenticated loopback wallet transport for the CoreOwner process."""

    def __init__(
        self,
        runtime,
        startup_command_hash,
        expected_rpcauth,
        *,
        activation_enabled=False,
        identity_adapter=None,
        connection_factory=None,
        credential_reader=None,
        process_snapshot_provider=None,
        timeout_seconds=10.0,
        clock=time.monotonic,
    ):
        from miner.independent_runtime import (
            IndependentRuntimeConfig,
            INDEPENDENT_CORE_EXECUTABLE_SHA256,
            INDEPENDENT_CORE_EXECUTABLE_SIZE,
            STANDARD_RUNTIME_PROFILE,
        )
        from miner.core_shutdown_identity import command_line_sha256
        from provisioning.core_owner_credentials import read_protected_core_owner_credentials
        from miner.windows_rpc_identity import NativeWindowsIdentityAdapter

        if (
            type(runtime) is not IndependentRuntimeConfig
            or runtime.runtime_profile != STANDARD_RUNTIME_PROFILE
            or type(activation_enabled) is not bool
            or activation_enabled is not True
        ):
            raise WalletRpcAuthorizationError(
                "CoreOwner wallet RPC activation is disabled"
            )
        if (
            type(startup_command_hash) is not str
            or not re.fullmatch(r"[0-9a-fA-F]{64}", startup_command_hash)
            or startup_command_hash == "0" * 64
        ):
            raise WalletRpcAuthorizationError("Core startup identity is invalid")
        if not callable(process_snapshot_provider):
            raise WalletRpcAuthorizationError("Core process snapshot provider unavailable")
        if type(timeout_seconds) not in (int, float) or not 0 < timeout_seconds <= 30:
            raise WalletRpcFailure("wallet RPC timeout is invalid")

        self._runtime = runtime
        self._command_hash = startup_command_hash.casefold()
        self._rpcauth = expected_rpcauth
        self._identity = identity_adapter or NativeWindowsIdentityAdapter()
        self._connection_factory = connection_factory
        self._credential_reader = (
            credential_reader or read_protected_core_owner_credentials
        )
        self._snapshot_provider = process_snapshot_provider
        self._timeout = float(timeout_seconds)
        self._clock = clock
        self._command_line_sha256 = command_line_sha256
        self._executable_sha256 = INDEPENDENT_CORE_EXECUTABLE_SHA256
        self._executable_size = INDEPENDENT_CORE_EXECUTABLE_SIZE
        self._lock = threading.Lock()
        self._request_id = 0

    def _attest(self, connection, pid, creation_time):
        runtime = self._runtime
        if (
            self._identity.current_process_sid().casefold()
            != runtime.core_owner_sid.casefold()
            or self._identity.is_elevated_administrator()
        ):
            raise WalletRpcAuthorizationError("CoreOwner wallet RPC identity rejected")
        sock = connection.sock
        if sock is None:
            raise WalletRpcFailure("wallet RPC socket unavailable")
        if self._identity.listener_pid(sock, runtime.rpc_port) != pid:
            raise WalletRpcFailure("wallet RPC listener PID mismatch")
        process = self._identity.inspect_process(
            pid,
            runtime.core_owner_sid,
            runtime.miner_reader_sid,
        )
        if (
            process.pid != pid
            or process.creation_time != creation_time
            or process.owner_sid.casefold() != runtime.core_owner_sid.casefold()
            or PureWindowsPath(process.executable) != runtime.core_executable
            or process.executable_sha256.casefold()
            != self._executable_sha256.casefold()
            or process.executable_size != self._executable_size
            or self._command_line_sha256(process.command_line).casefold()
            != self._command_hash
            or self._identity.process_is_alive(pid, creation_time) is not True
        ):
            raise WalletRpcAuthorizationError("wallet RPC Core identity mismatch")

    def call(
        self,
        method,
        params=None,
        *,
        wallet=False,
        timeout_seconds=10.0,
    ):
        if method not in _CORE_OWNER_WALLET_METHODS:
            raise WalletRpcAuthorizationError(
                "wallet RPC method is not CoreOwner-authorized"
            )
        if type(timeout_seconds) not in (int, float) or not 0 < timeout_seconds <= 30:
            raise WalletRpcFailure("wallet RPC timeout is invalid")
        if params is None:
            params = []
        if type(params) not in (list, dict):
            raise WalletRpcFailure("wallet RPC parameters are invalid")
        if wallet and method not in {
            "backupwallet",
            "getaddressinfo",
            "getnewaddress",
            "getwalletinfo",
        }:
            raise WalletRpcAuthorizationError(
                "wallet RPC route is not authorized for this method"
            )

        with self._lock:
            snapshot = self._snapshot_provider()
            if (
                type(snapshot.pid) is not int
                or snapshot.pid <= 0
                or type(snapshot.creation_time) is not int
                or snapshot.creation_time <= 0
            ):
                raise WalletRpcFailure("Core process identity is unavailable")
            connection = None
            try:
                if self._connection_factory is None:
                    connection = http.client.HTTPConnection(
                        "127.0.0.1",
                        self._runtime.rpc_port,
                        timeout=timeout_seconds,
                    )
                    connection.auto_open = False
                    connection.connect()
                else:
                    connection = self._connection_factory(
                        "127.0.0.1",
                        self._runtime.rpc_port,
                        timeout=timeout_seconds,
                    )
                    connection.auto_open = False
                    connection.connect()

                sock = connection.sock
                if sock is None:
                    raise WalletRpcFailure("wallet RPC socket unavailable")
                self._attest(connection, snapshot.pid, snapshot.creation_time)

                username, password = self._credential_reader(
                    self._runtime,
                    self._rpcauth,
                )
                if (
                    type(username) is not str
                    or type(password) is not str
                    or username != "vaqyron-core-owner"
                    or not re.fullmatch(r"[A-Za-z0-9_-]{43}", password)
                ):
                    raise WalletRpcAuthorizationError("invalid CoreOwner credentials")
                authorization = base64.b64encode(
                    (username + ":" + password).encode("ascii")
                ).decode("ascii")

                self._request_id += 1
                request_id = self._request_id
                body = json.dumps(
                    {
                        "jsonrpc": "1.0",
                        "id": request_id,
                        "method": method,
                        "params": params,
                    },
                    separators=(",", ":"),
                    allow_nan=False,
                ).encode("ascii")
                if len(body) > 16384:
                    raise WalletRpcFailure("wallet RPC request is oversized")

                route = (
                    "/wallet/" + self._runtime.wallet_name
                    if wallet
                    else "/"
                )
                self._attest(connection, snapshot.pid, snapshot.creation_time)
                connection.request(
                    "POST",
                    route,
                    body=body,
                    headers={
                        "Authorization": "Basic " + authorization,
                        "Content-Type": "application/json",
                        "Connection": "close",
                    },
                )
                response = connection.getresponse()
                raw = response.read(16385)
                if (
                    response.status != 200
                    or len(raw) > 16384
                    or response.getheader("Content-Type", "")
                    .split(";", 1)[0].strip().casefold()
                    != "application/json"
                ):
                    raise WalletRpcFailure("wallet RPC response rejected")
                envelope = json.loads(
                    raw,
                    object_pairs_hook=lambda pairs: _reject_wallet_duplicate_keys(pairs),
                )
                if (
                    type(envelope) is not dict
                    or type(envelope.get("id")) is not int
                    or envelope["id"] != request_id
                    or "result" not in envelope
                    or "error" not in envelope
                    or envelope["error"] is not None
                ):
                    raise WalletRpcFailure("malformed wallet RPC response")
                self._attest(connection, snapshot.pid, snapshot.creation_time)
                if connection.sock is not sock:
                    raise WalletRpcFailure("wallet RPC socket changed")
                return envelope["result"]
            except WalletRpcAuthorizationError:
                raise
            except WalletRpcFailure:
                raise
            except (OSError, TimeoutError, http.client.HTTPException):
                raise WalletRpcTimeout("wallet RPC connection or response timed out") from None
            except Exception:
                raise WalletRpcFailure("wallet RPC call failed") from None
            finally:
                if connection is not None:
                    connection.close()


class WindowsWalletRpcAdapter:
    """Real TESTNET wallet RPC adapter over an authenticated transport."""

    def __init__(
        self,
        wallet_name: str,
        transport: WalletRpcTransport,
        *,
        timeout_seconds: float = 10.0,
    ) -> None:
        if (
            not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", wallet_name)
            or not callable(getattr(transport, "call", None))
            or type(timeout_seconds) not in (int, float)
            or not 0 < timeout_seconds <= 30
        ):
            raise WalletRpcFailure("wallet RPC adapter configuration is invalid")
        self._wallet_name = wallet_name
        self._transport = transport
        self._timeout = float(timeout_seconds)

    def _effective_timeout(
        self,
        *,
        deadline: float | None = None,
        clock=time.monotonic,
    ) -> float:
        if deadline is None:
            return self._timeout
        remaining = float(deadline) - float(clock())
        if remaining <= 0.0:
            err = WalletRpcTimeout("wallet RPC cumulative deadline expired")
            err.transient = True
            raise err
        return min(self._timeout, remaining)

    def _call(
        self,
        method: str,
        params: list[Any] | dict[str, Any] | None = None,
        *,
        wallet: bool = False,
        deadline: float | None = None,
        clock=time.monotonic,
    ) -> Any:
        timeout = self._effective_timeout(deadline=deadline, clock=clock)
        try:
            return self._transport.call(
                method,
                params,
                wallet=wallet,
                timeout_seconds=timeout,
            )
        except WalletRpcAuthorizationError:
            raise
        except WalletRpcTimeout:
            raise
        except TimeoutError as exc:
            err = WalletRpcTimeout("wallet RPC call timed out")
            err.transient = True
            raise err from exc
        except WalletRpcFailure as exc:
            if getattr(exc, "transient", False) is True:
                transient_err = WalletRpcFailure("wallet RPC temporarily unavailable")
                transient_err.transient = True
                raise transient_err from exc
            text = str(exc).casefold()
            if "timeout" in text or "timed out" in text:
                raise WalletRpcTimeout("wallet RPC call timed out") from exc
            if any(
                token in text
                for token in (
                    "authentication",
                    "unauthorized",
                    "authorization",
                    "credential",
                    "401",
                    "403",
                )
            ):
                raise WalletRpcAuthorizationError("wallet RPC authentication failed") from exc
            raise WalletRpcFailure("wallet RPC call failed") from exc
        except Exception as exc:
            if getattr(exc, "transient", False) is True:
                transient_err = WalletRpcFailure("wallet RPC temporarily unavailable")
                transient_err.transient = True
                raise transient_err from exc
            text = str(exc).casefold()
            if "timeout" in text or "timed out" in text:
                raise WalletRpcTimeout("wallet RPC call timed out") from exc
            if any(
                token in text
                for token in (
                    "authentication",
                    "unauthorized",
                    "authorization",
                    "credential",
                    "401",
                    "403",
                )
            ):
                raise WalletRpcAuthorizationError("wallet RPC authentication failed") from exc
            raise WalletRpcFailure("wallet RPC call failed") from exc

    def _validate_chain_genesis_evidence(
        self,
        evidence: ProcessBoundChainGenesisEvidence | None,
        *,
        clock=time.monotonic,
    ) -> tuple[int, int] | None:
        if evidence is None:
            return None
        if (
            type(evidence) is not ProcessBoundChainGenesisEvidence
            or type(evidence.process_id) is not int
            or evidence.process_id <= 0
            or type(evidence.creation_time) is not int
            or evidence.creation_time <= 0
            or type(evidence.chain) is not str
            or evidence.chain != CHAIN_TYPE
            or type(evidence.genesis) is not str
            or evidence.genesis.casefold() != GENESIS_HASH.casefold()
            or type(evidence.observed_monotonic) not in (int, float)
        ):
            raise WalletRpcFailure("process-bound chain/genesis evidence is invalid")
        age = float(clock()) - float(evidence.observed_monotonic)
        if age < 0.0 or age > 5.0:
            raise WalletRpcFailure("process-bound chain/genesis evidence is stale")
        if not hasattr(self._transport, "last_verified_core_identity"):
            return None
        return (evidence.process_id, evidence.creation_time)

    def _assert_same_verified_core(self, expected_identity: tuple[int, int] | None) -> None:
        if expected_identity is None:
            return
        observed = getattr(self._transport, "last_verified_core_identity", None)
        if observed != expected_identity:
            raise WalletRpcFailure(
                "wallet RPC Core process identity diverged from chain/genesis evidence"
            )

    def inspect_wallet(
        self,
        wallet_name: str,
        *,
        deadline: float | None = None,
        clock=time.monotonic,
        chain_genesis_evidence: ProcessBoundChainGenesisEvidence | None = None,
    ) -> WalletInspection:
        if wallet_name != self._wallet_name:
            raise WalletRpcFailure("wallet discovery requested a different wallet")
        bound_core = self._validate_chain_genesis_evidence(
            chain_genesis_evidence, clock=clock
        )
        if bound_core is None:
            chain_info = self._call("getblockchaininfo", deadline=deadline, clock=clock)
            genesis = self._call("getblockhash", [0], deadline=deadline, clock=clock)
            if (
                not isinstance(chain_info, dict)
                or chain_info.get("chain") != CHAIN_TYPE
                or not isinstance(genesis, str)
                or genesis.casefold() != GENESIS_HASH.casefold()
            ):
                raise WalletRpcFailure("wallet RPC node identity is not VAQYRON TESTNET")

        result = self._call("listwalletdir", deadline=deadline, clock=clock)
        self._assert_same_verified_core(bound_core)
        names: list[Any]
        if isinstance(result, dict) and isinstance(result.get("wallets"), list):
            names = result["wallets"]
        elif isinstance(result, list):
            names = result
        else:
            raise WalletRpcFailure("wallet discovery returned an invalid result")
        discovered: list[str] = []
        for item in names:
            name = item.get("name") if isinstance(item, dict) else item
            if isinstance(name, str):
                discovered.append(name)
        loaded_result = self._call("listwallets", deadline=deadline, clock=clock)
        self._assert_same_verified_core(bound_core)
        loaded_names: list[str] = []
        if isinstance(loaded_result, list):
            for item in loaded_result:
                if isinstance(item, str):
                    loaded_names.append(item)
                elif isinstance(item, dict) and isinstance(item.get("name"), str):
                    loaded_names.append(item["name"])
        elif isinstance(loaded_result, dict) and isinstance(
            loaded_result.get("wallets"), list
        ):
            for item in loaded_result["wallets"]:
                if isinstance(item, str):
                    loaded_names.append(item)
                elif isinstance(item, dict) and isinstance(item.get("name"), str):
                    loaded_names.append(item["name"])
        else:
            raise WalletRpcFailure("loaded wallet discovery returned an invalid result")
        if wallet_name not in loaded_names and wallet_name in discovered:
            exact_loaded = [False]
        else:
            exact_loaded = [wallet_name in loaded_names]
        exact = [name for name in discovered if name == wallet_name]
        if len(exact) > 1:
            presence = WalletPresence.AMBIGUOUS
        elif len(exact) == 0:
            presence = WalletPresence.ABSENT
        else:
            if exact_loaded == [True]:
                # Retry only this idempotent read, never a create/load request.
                # listwallets already reported loaded. An error is not absence.
                try:
                    wallet_info = self._call("getwalletinfo", wallet=True, deadline=deadline, clock=clock)
                    self._assert_same_verified_core(bound_core)
                except WalletRpcFailure as exc:
                    if (deadline is None or deadline <= clock()
                            or not (isinstance(exc, WalletRpcTimeout) or getattr(exc, "transient", False) is True)):
                        raise
                    wallet_info = self._call("getwalletinfo", wallet=True, deadline=deadline, clock=clock)
                    self._assert_same_verified_core(bound_core)
                if not isinstance(wallet_info, dict) or wallet_info.get("walletname") != wallet_name:
                    raise WalletRpcFailure("loaded wallet identity mismatch")
                presence = WalletPresence.LOADED
            else:
                presence = WalletPresence.UNLOADED
        self._assert_same_verified_core(bound_core)
        return WalletInspection(wallet_name, presence, CHAIN_TYPE, GENESIS_HASH)

    def _inspect_with_deadline(
        self,
        wallet_name: str,
        *,
        deadline: float | None = None,
        clock=time.monotonic,
    ) -> WalletInspection:
        if deadline is not None:
            try:
                params = inspect.signature(self.inspect_wallet).parameters
            except (TypeError, ValueError):
                params = {}
            if "deadline" in params:
                return self.inspect_wallet(wallet_name, deadline=deadline, clock=clock)
        return self.inspect_wallet(wallet_name)

    def create_wallet(
        self,
        wallet_name: str,
        authorization: WalletCreationAuthorization,
        *,
        deadline: float | None = None,
        clock=time.monotonic,
    ) -> WalletInspection:
        if (
            type(authorization) is not WalletCreationAuthorization
            or authorization.wallet_name != wallet_name
            or not authorization.authorization_id
        ):
            raise WalletRpcAuthorizationError("wallet creation authorization is missing")
        result = self._call("createwallet", [wallet_name], deadline=deadline, clock=clock)
        if not isinstance(result, dict) or result.get("name") not in (None, wallet_name):
            raise WalletRpcFailure("wallet creation returned an unexpected result")
        return self._inspect_with_deadline(wallet_name, deadline=deadline, clock=clock)

    def load_wallet(
        self,
        wallet_name: str,
        *,
        deadline: float | None = None,
        clock=time.monotonic,
    ) -> WalletInspection:
        result = self._call("loadwallet", [wallet_name], deadline=deadline, clock=clock)
        if not isinstance(result, dict) or result.get("name") not in (None, wallet_name):
            raise WalletRpcFailure("wallet load returned an unexpected result")
        return self._inspect_with_deadline(wallet_name, deadline=deadline, clock=clock)

    def create_or_select_payout_address(
        self,
        wallet_name: str,
        *,
        deadline: float | None = None,
        clock=time.monotonic,
    ) -> str:
        if wallet_name != self._wallet_name:
            raise WalletRpcFailure("payout address requested for a different wallet")
        result = self._call("getnewaddress", [], wallet=True, deadline=deadline, clock=clock)
        if not isinstance(result, str) or not result or len(result) > 128:
            raise WalletRpcFailure("wallet RPC returned an invalid payout address")
        return result

    def backup_wallet(
        self,
        wallet_name: str,
        destination: str,
        *,
        deadline: float | None = None,
        clock=time.monotonic,
    ) -> WalletBackupResult:
        if wallet_name != self._wallet_name:
            raise WalletRpcFailure("backup requested for a different wallet")
        if os.path.exists(destination):
            raise WalletRpcFailure("wallet backup destination already exists")
        result = self._call(
            "backupwallet",
            [destination],
            wallet=True,
            deadline=deadline,
            clock=clock,
        )
        if not isinstance(result, str):
            raise WalletRpcFailure("wallet backup RPC returned no backup destination")
        if not re.fullmatch(r"[A-Za-z]:\\[^<>:\"|?*\r\n]+", destination):
            raise WalletRpcFailure("wallet backup destination is not a trusted local path")
        if os.path.abspath(result).casefold() != os.path.abspath(destination).casefold():
            raise WalletRpcFailure("wallet backup returned a different destination")
        try:
            path = Path(destination)
            info = path.stat()
            if not path.is_file() or info.st_nlink != 1 or info.st_size <= 0:
                raise WalletRpcFailure("wallet backup is not a verified regular file")
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
        except WalletRpcFailure:
            raise
        except OSError as exc:
            raise WalletRpcFailure("wallet backup file is unavailable") from exc
        return WalletBackupResult(destination, digest.hexdigest(), info.st_size, True)

    def verify_payout_ownership(
        self,
        wallet_name: str,
        payout_address: str,
        *,
        deadline: float | None = None,
        clock=time.monotonic,
        chain_genesis_evidence: ProcessBoundChainGenesisEvidence | None = None,
    ) -> WalletPayoutVerification:
        if wallet_name != self._wallet_name:
            raise WalletRpcFailure("payout verification requested for a different wallet")
        bound_core = self._validate_chain_genesis_evidence(
            chain_genesis_evidence, clock=clock
        )
        result = self._call(
            "getaddressinfo", [payout_address], wallet=True, deadline=deadline, clock=clock
        )
        if not isinstance(result, dict):
            raise WalletRpcFailure("payout ownership RPC returned an invalid result")
        owned = result.get("ismine") is True
        if bound_core is None:
            chain_info = self._call("getblockchaininfo", deadline=deadline, clock=clock)
            genesis = self._call("getblockhash", [0], deadline=deadline, clock=clock)
            if (
                not isinstance(chain_info, dict)
                or chain_info.get("chain") != CHAIN_TYPE
                or not isinstance(genesis, str)
                or genesis.casefold() != GENESIS_HASH.casefold()
            ):
                raise WalletRpcFailure("payout RPC node identity is not VAQYRON TESTNET")
        else:
            self._assert_same_verified_core(bound_core)
        return WalletPayoutVerification(
            wallet_name,
            payout_address,
            CHAIN_TYPE,
            GENESIS_HASH,
            owned,
        )
