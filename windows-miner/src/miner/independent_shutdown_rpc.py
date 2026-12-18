"""Process-bound independent TESTNET Core shutdown."""

import base64
import http.client
import json
import threading
from pathlib import PureWindowsPath

from miner.independent_runtime import (
    IndependentRuntimeConfig,
    STANDARD_RUNTIME_PROFILE,
    INDEPENDENT_CORE_EXECUTABLE_SHA256,
    INDEPENDENT_CORE_EXECUTABLE_SIZE,
)
from miner.core_shutdown_identity import command_line_sha256
from miner.windows_rpc_identity import NativeWindowsIdentityAdapter
from provisioning.core_owner_credentials import (
    read_protected_core_owner_credentials,
)


class IndependentShutdownError(RuntimeError):
    pass


class IndependentShutdownClient:
    def __init__(
        self,
        runtime,
        startup_command_hash,
        expected_rpcauth,
        *,
        activation_enabled=False,
        credential_reader=None,
        activation_evidence=None,
    ):
        if (
            type(runtime) is not IndependentRuntimeConfig
            or runtime.runtime_profile != STANDARD_RUNTIME_PROFILE
        ):
            raise IndependentShutdownError("Independent runtime required")

        if (
            type(startup_command_hash) is not str
            or len(startup_command_hash) != 64
            or any(c not in "0123456789abcdefABCDEF"
                   for c in startup_command_hash)
            or startup_command_hash == "0" * 64
        ):
            raise IndependentShutdownError("Invalid startup identity")

        if type(activation_enabled) is not bool:
            raise IndependentShutdownError("Invalid activation state")

        self._runtime = runtime
        self._command_hash = startup_command_hash.casefold()
        self._rpcauth = expected_rpcauth
        self._enabled = activation_enabled
        if activation_evidence is not None:
            from installer.hybrid_activation_gate import (
                require_verified_activation,
            )
            activation_evidence = require_verified_activation(
                activation_evidence
            )
            if (
                activation_evidence.operation != "core-stop"
                or activation_evidence.canonical_target.casefold()
                != str(runtime.core_executable).casefold()
            ):
                raise IndependentShutdownError(
                    "Core shutdown activation evidence operation or target mismatch"
                )
        self._activation_evidence = activation_evidence
        self._attempted = set()
        self._lock = threading.Lock()
        if credential_reader is not None and not callable(credential_reader):
            raise IndependentShutdownError("Shutdown credential reader is invalid")
        self._credential_reader = credential_reader

    def _attest(self, adapter, connection, pid, creation_time):
        runtime = self._runtime

        if (
            adapter.current_process_sid().casefold()
            != runtime.core_owner_sid.casefold()
            or adapter.is_elevated_administrator()
        ):
            raise IndependentShutdownError("CoreOwner identity rejected")

        if adapter.listener_pid(connection, runtime.rpc_port) != pid:
            raise IndependentShutdownError("RPC listener mismatch")

        process = adapter.inspect_process(
            pid,
            runtime.core_owner_sid,
            runtime.miner_reader_sid,
        )

        if (
            process.pid != pid
            or process.creation_time != creation_time
            or process.owner_sid.casefold()
                != runtime.core_owner_sid.casefold()
            or PureWindowsPath(process.executable)
                != runtime.core_executable
            or process.executable_sha256.casefold()
                != INDEPENDENT_CORE_EXECUTABLE_SHA256.casefold()
            or process.executable_size
                != INDEPENDENT_CORE_EXECUTABLE_SIZE
            or command_line_sha256(process.command_line).casefold()
                != self._command_hash
            or adapter.process_is_alive(pid, creation_time) is not True
        ):
            raise IndependentShutdownError("Core process identity mismatch")

    def stop(self, pid, creation_time):
        if self._enabled is not True:
            raise IndependentShutdownError("Shutdown activation disabled")
        if self._activation_evidence is None:
            raise IndependentShutdownError(
                "Core shutdown activation evidence required"
            )

        if (
            type(pid) is not int
            or not 0 < pid <= 0xFFFFFFFF
            or type(creation_time) is not int
            or creation_time <= 0
        ):
            raise IndependentShutdownError("Invalid process identity")

        with self._lock:
            key = (pid, creation_time)

            if key in self._attempted:
                raise IndependentShutdownError("Shutdown already attempted")

            connection = None

            try:
                adapter = NativeWindowsIdentityAdapter()

                if (
                    adapter.current_process_sid().casefold()
                    != self._runtime.core_owner_sid.casefold()
                    or adapter.is_elevated_administrator()
                ):
                    raise IndependentShutdownError("CoreOwner identity rejected")

                connection = http.client.HTTPConnection(
                    "127.0.0.1",
                    self._runtime.rpc_port,
                    timeout=10,
                )

                connection.auto_open = False
                connection.connect()
                sock = connection.sock

                if sock is None:
                    raise IndependentShutdownError("RPC socket unavailable")

                self._attest(adapter, sock, pid, creation_time)

                if self._credential_reader is not None:
                    username, password = self._credential_reader(
                        self._runtime,
                        self._rpcauth,
                    )
                else:
                    username, password = read_protected_core_owner_credentials(
                        self._runtime,
                        self._rpcauth,
                    )

                authorization = base64.b64encode(
                    (username + ":" + password).encode("ascii")
                ).decode("ascii")

                body = json.dumps({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "stop",
                    "params": [],
                }).encode("ascii")

                self._attest(adapter, sock, pid, creation_time)

                if connection.sock is not sock:
                    raise IndependentShutdownError("RPC socket changed")

                self._attempted.add(key)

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
                    raise IndependentShutdownError("Shutdown response rejected")

                raw = response.read(16385)

                if len(raw) > 16384:
                    raise IndependentShutdownError("Shutdown response oversized")

                result = json.loads(raw)

                if (
                    type(result) is not dict
                    or result.get("jsonrpc") != "2.0"
                    or type(result.get("id")) is not int
                    or result.get("id") != 1
                    or result.get("error") is not None
                    or type(result.get("result")) is not str
                    or not result["result"].strip()
                ):
                    raise IndependentShutdownError("Invalid shutdown response")

                return True

            except Exception:
                raise IndependentShutdownError(
                    "Authenticated shutdown not confirmed"
                ) from None

            finally:
                if connection is not None:
                    connection.close()
