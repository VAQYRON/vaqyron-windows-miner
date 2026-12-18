"""Process-bound independent TESTNET CoreOwner readiness RPC."""

from __future__ import annotations

import base64
import http.client
import json
import re
import threading
import time
from dataclasses import dataclass
from pathlib import PureWindowsPath
from typing import Callable

from miner.core_shutdown_identity import command_line_sha256
from miner.foundation import CHAIN_TYPE, GENESIS_HASH
from miner.independent_runtime import (
    INDEPENDENT_CORE_EXECUTABLE_SHA256,
    INDEPENDENT_CORE_EXECUTABLE_SIZE,
    IndependentRuntimeConfig,
    STANDARD_RUNTIME_PROFILE,
)
from miner.windows_rpc_identity import NativeWindowsIdentityAdapter
from provisioning.core_owner_credentials import (
    CoreOwnerCredentialError,
    read_protected_core_owner_credentials,
)


class IndependentReadinessError(RuntimeError):
    pass


@dataclass(frozen=True)
class IndependentReadinessResult:
    pid: int
    creation_time: int
    chain: str
    genesis: str
    blocks: int
    headers: int
    best_block_hash: str
    synchronized: bool


_HASH_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_ALLOWED_METHODS = frozenset({
    "getblockchaininfo",
    "getblockhash",
    "getmininginfo",
})


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise IndependentReadinessError("Malformed RPC response")
        result[key] = value
    return result


class IndependentReadinessClient:
    def __init__(
        self,
        runtime,
        startup_command_hash,
        expected_rpcauth,
        *,
        activation_enabled=False,
        identity_adapter=None,
        connection_factory: Callable[..., http.client.HTTPConnection] | None = None,
        credential_reader: Callable[..., tuple[str, str]] | None = None,
        clock: Callable[[], float] = time.monotonic,
        timeout_seconds=10.0,
    ):
        if (
            type(runtime) is not IndependentRuntimeConfig
            or runtime.runtime_profile != STANDARD_RUNTIME_PROFILE
        ):
            raise IndependentReadinessError("Independent runtime required")
        if (
            type(startup_command_hash) is not str
            or not re.fullmatch(r"[0-9a-fA-F]{64}", startup_command_hash)
            or startup_command_hash == "0" * 64
        ):
            raise IndependentReadinessError("Invalid startup identity")
        if type(activation_enabled) is not bool:
            raise IndependentReadinessError("Invalid activation state")
        if type(timeout_seconds) not in (int, float) or not 0 < timeout_seconds <= 30:
            raise IndependentReadinessError("Invalid RPC timeout")
        if identity_adapter is not None and not callable(
            getattr(identity_adapter, "current_process_sid", None)
        ):
            raise IndependentReadinessError("Identity adapter is invalid")
        if connection_factory is not None and not callable(connection_factory):
            raise IndependentReadinessError("Connection factory is invalid")
        if credential_reader is not None and not callable(credential_reader):
            raise IndependentReadinessError("Credential reader is invalid")
        if not callable(clock):
            raise IndependentReadinessError("RPC clock is invalid")

        self._runtime = runtime
        self._command_hash = startup_command_hash.casefold()
        self._rpcauth = expected_rpcauth
        self._enabled = activation_enabled
        self._identity_adapter = identity_adapter
        self._connection_factory = connection_factory
        self._credential_reader = credential_reader or read_protected_core_owner_credentials
        self._clock = clock
        self._timeout_seconds = float(timeout_seconds)
        self._lock = threading.Lock()

    def _attest(self, adapter, connection, pid, creation_time):
        runtime = self._runtime
        if (
            adapter.current_process_sid().casefold()
            != runtime.core_owner_sid.casefold()
            or adapter.is_elevated_administrator()
        ):
            raise IndependentReadinessError("CoreOwner identity rejected")

        sock = connection.sock
        if sock is None:
            raise IndependentReadinessError("RPC socket unavailable")
        if adapter.listener_pid(sock, runtime.rpc_port) != pid:
            raise IndependentReadinessError("RPC listener mismatch")

        process = adapter.inspect_process(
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
            != INDEPENDENT_CORE_EXECUTABLE_SHA256.casefold()
            or process.executable_size != INDEPENDENT_CORE_EXECUTABLE_SIZE
            or command_line_sha256(process.command_line).casefold()
            != self._command_hash
            or adapter.process_is_alive(pid, creation_time) is not True
        ):
            raise IndependentReadinessError("Core process identity mismatch")

    def check(self, pid, creation_time):
        if self._enabled is not True:
            raise IndependentReadinessError("Readiness activation disabled")
        if (
            type(pid) is not int
            or not 0 < pid <= 0xFFFFFFFF
            or type(creation_time) is not int
            or creation_time <= 0
        ):
            raise IndependentReadinessError("Invalid process identity")

        connection = None
        with self._lock:
            try:
                adapter = self._identity_adapter or NativeWindowsIdentityAdapter()
                if (
                    adapter.current_process_sid().casefold()
                    != self._runtime.core_owner_sid.casefold()
                    or adapter.is_elevated_administrator()
                ):
                    raise IndependentReadinessError("CoreOwner identity rejected")

                if self._connection_factory is None:
                    connection = http.client.HTTPConnection(
                        "127.0.0.1",
                        self._runtime.rpc_port,
                        timeout=self._timeout_seconds,
                    )
                    connection.auto_open = False
                    connection.connect()
                else:
                    connection = self._connection_factory(
                        "127.0.0.1",
                        self._runtime.rpc_port,
                        timeout=self._timeout_seconds,
                    )
                    if not callable(getattr(connection, "connect", None)):
                        raise IndependentReadinessError("RPC connection unavailable")
                    connection.auto_open = False
                    connection.connect()

                sock = connection.sock
                if sock is None:
                    raise IndependentReadinessError("RPC socket unavailable")
                self._attest(adapter, connection, pid, creation_time)

                try:
                    username, password = self._credential_reader(
                        self._runtime,
                        self._rpcauth,
                    )
                except CoreOwnerCredentialError:
                    raise IndependentReadinessError("Protected credential rejected") from None

                if (
                    type(username) is not str
                    or type(password) is not str
                    or username != "vaqyron-core-owner"
                    or not re.fullmatch(r"[A-Za-z0-9_-]{43}", password)
                ):
                    raise IndependentReadinessError("Invalid credential material")

                authorization = base64.b64encode(
                    (username + ":" + password).encode("ascii")
                ).decode("ascii")

                deadline = self._clock() + self._timeout_seconds
                chain_info = self._rpc(
                    connection,
                    sock,
                    adapter,
                    pid,
                    creation_time,
                    authorization,
                    "getblockchaininfo",
                    [],
                    1,
                    deadline,
                )
                genesis = self._rpc(
                    connection,
                    sock,
                    adapter,
                    pid,
                    creation_time,
                    authorization,
                    "getblockhash",
                    [0],
                    2,
                    deadline,
                )
                mining_info = self._rpc(
                    connection,
                    sock,
                    adapter,
                    pid,
                    creation_time,
                    authorization,
                    "getmininginfo",
                    [],
                    3,
                    deadline,
                )

                if (
                    type(chain_info) is not dict
                    or chain_info.get("chain") != CHAIN_TYPE
                ):
                    raise IndependentReadinessError("Unexpected chain identity")
                blocks = chain_info.get("blocks")
                headers = chain_info.get("headers")
                best_hash = chain_info.get("bestblockhash")
                if (
                    type(blocks) is not int
                    or isinstance(blocks, bool)
                    or not 0 <= blocks <= 0x7FFFFFFF
                    or type(headers) is not int
                    or isinstance(headers, bool)
                    or not 0 <= headers <= 0x7FFFFFFF
                    or blocks > headers
                    or type(chain_info.get("initialblockdownload")) is not bool
                    or type(best_hash) is not str
                    or not _HASH_RE.fullmatch(best_hash)
                ):
                    raise IndependentReadinessError("Invalid synchronization fields")
                if type(genesis) is not str or genesis.casefold() != GENESIS_HASH.casefold():
                    raise IndependentReadinessError("Unexpected genesis")
                if (
                    type(mining_info) is not dict
                    or mining_info.get("chain") != CHAIN_TYPE
                    or type(mining_info.get("blocks")) is not int
                    or isinstance(mining_info.get("blocks"), bool)
                    or not 0 <= mining_info["blocks"] <= 0x7FFFFFFF
                ):
                    raise IndependentReadinessError("Invalid mining readiness")

                return IndependentReadinessResult(
                    pid,
                    creation_time,
                    CHAIN_TYPE,
                    GENESIS_HASH,
                    blocks,
                    headers,
                    best_hash.lower(),
                    (
                        chain_info["initialblockdownload"] is False
                        and blocks == headers
                        and mining_info["blocks"] == blocks
                    ),
                )
            except IndependentReadinessError:
                raise
            except Exception:
                raise IndependentReadinessError(
                    "Authenticated Core readiness not confirmed"
                ) from None
            finally:
                if connection is not None:
                    connection.close()

    def _rpc(
        self,
        connection,
        original_sock,
        adapter,
        pid,
        creation_time,
        authorization,
        method,
        params,
        request_id,
        deadline,
    ):
        if method not in _ALLOWED_METHODS:
            raise IndependentReadinessError("Unauthorized readiness RPC method")
        if self._clock() >= deadline:
            raise IndependentReadinessError("RPC deadline exceeded")
        self._attest(adapter, connection, pid, creation_time)
        if connection.sock is not original_sock:
            raise IndependentReadinessError("RPC socket changed")

        body = json.dumps({
            "jsonrpc": "1.0",
            "id": request_id,
            "method": method,
            "params": params,
        }, separators=(",", ":"), allow_nan=False).encode("ascii")
        if len(body) > 16384:
            raise IndependentReadinessError("RPC request oversized")

        try:
            connection.request(
                "POST",
                "/",
                body=body,
                headers={
                    "Authorization": "Basic " + authorization,
                    "Content-Type": "application/json",
                    "Connection": "close",
                },
            )
            response = connection.getresponse()
            if response.status != 200:
                raise IndependentReadinessError("RPC HTTP response rejected")
            raw = response.read(16385)
        except (OSError, TimeoutError, http.client.HTTPException):
            raise IndependentReadinessError("RPC connection or response timed out") from None

        if len(raw) > 16384:
            raise IndependentReadinessError("RPC response oversized")
        content_type = response.getheader("Content-Type", "")
        if content_type.split(";", 1)[0].strip().casefold() != "application/json":
            raise IndependentReadinessError("Malformed RPC response")
        try:
            envelope = json.loads(raw, object_pairs_hook=_reject_duplicate_keys)
        except (json.JSONDecodeError, UnicodeDecodeError, IndependentReadinessError):
            raise IndependentReadinessError("Malformed RPC response") from None

        if (
            type(envelope) is not dict
            or envelope.get("jsonrpc") not in ("1.0", "2.0")
            or type(envelope.get("id")) is not int
            or envelope["id"] != request_id
            or "result" not in envelope
            or "error" not in envelope
            or envelope["error"] is not None
        ):
            raise IndependentReadinessError("Malformed RPC response")
        self._attest(adapter, connection, pid, creation_time)
        if connection.sock is not original_sock:
            raise IndependentReadinessError("RPC socket changed")
        if self._clock() >= deadline:
            raise IndependentReadinessError("RPC deadline exceeded")
        return envelope["result"]
