"""Authenticated TESTNET Core shutdown for the Hybrid service runtime."""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import sys
import threading
from pathlib import PureWindowsPath


class HybridShutdownError(RuntimeError):
    def __init__(
        self,
        message,
        *,
        diagnostic_stage=None,
        diagnostic_code=None,
        diagnostic_operation=None,
    ):
        super().__init__(message)
        self.diagnostic_stage = diagnostic_stage
        self.diagnostic_code = diagnostic_code
        self.diagnostic_operation = diagnostic_operation


_RPC_AUTH_RE = re.compile(
    r"rpcauth=([A-Za-z0-9_-]{1,64}):([0-9a-f]{32})\$([0-9a-f]{64})\Z"
)
_PASSWORD_RE = re.compile(r"[A-Za-z0-9_-]{43}\Z")
_FILE_ID_RE = re.compile(r"[0-9a-f]{32}\Z")
_SYSTEM_SID = "S-1-5-18"
_SHUTDOWN_ATTESTATION_STAGES = frozenset({
    "activation_evidence",
    "service_identity",
    "rpc_endpoint",
    "rpc_listener_owner",
    "managed_core_process_identity",
    "managed_core_process_lookup",
    "managed_core_open_process",
    "managed_core_executable_path",
    "managed_core_handle_cleanup",
    "managed_core_pid_creation_time",
    "managed_core_parent_identity",
    "managed_core_service_sid",
    "managed_core_command_line",
    "service_host_process_verification",
    "service_host_identity",
    "restricted_sid_verification",
    "executable_identity",
    "executable_integrity",
    "connected_rpc_peer_owner",
})


def _normalized_path(value: str) -> str:
    return str(PureWindowsPath(value)).replace("/", "\\").casefold()


def _reject_duplicate_json_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate RPC response key")
        result[key] = value
    return result


def _read_verified_file(configuration, verification_api, path, resource, limit):
    from miner.windows_hybrid_verification import (
        NativePathSnapshot,
        _expected_resource_acl,
    )

    snapshot = verification_api.inspect_path(
        str(path),
        read_content=True,
        max_bytes=limit,
    )
    expected_descriptor = _expected_resource_acl(
        configuration,
        resource,
        is_directory=False,
    )
    content = getattr(snapshot, "content", None)
    if (
        type(snapshot) is not NativePathSnapshot
        or _normalized_path(snapshot.path) != _normalized_path(str(path))
        or type(snapshot.identity) is not tuple
        or len(snapshot.identity) != 2
        or type(snapshot.identity[0]) is not int
        or snapshot.identity[0] < 0
        or type(snapshot.identity[1]) is not str
        or _FILE_ID_RE.fullmatch(snapshot.identity[1]) is None
        or type(snapshot.size) is not int
        or not 1 <= snapshot.size <= limit
        or snapshot.is_directory is not False
        or type(snapshot.hard_link_count) is not int
        or snapshot.hard_link_count != 1
        or snapshot.is_reparse is not False
        or snapshot.delete_pending is not False
        or type(snapshot.owner_sid) is not str
        or snapshot.owner_sid != _SYSTEM_SID
        or type(snapshot.security_descriptor) is not dict
        or snapshot.security_descriptor != expected_descriptor
        or type(content) is not bytes
        or len(content) != snapshot.size
        or snapshot.sha256 != hashlib.sha256(content).hexdigest()
    ):
        raise HybridShutdownError(
            "Protected Hybrid Core configuration identity is invalid"
        )
    return content


def _parse_core_rpc_configuration(configuration, data: bytes) -> str:
    from miner.windows_hybrid_verification import (
        HybridVerificationError,
        _parse_core_rpc_configuration_sections,
    )

    try:
        sections = _parse_core_rpc_configuration_sections(data)
        global_directives = sections[""]
        directives = sections["vaqyron-testnet"]

        from config.rpc_policy import (
            CORE_OWNER_BITCOIND_RPC_WHITELIST,
            MINER_RPC_METHODS,
        )

        expected = {
            "rpcbind": ["127.0.0.1"],
            "rpcallowip": ["127.0.0.1"],
            "rpcport": [str(configuration.rpc_port)],
            "port": [str(configuration.p2p_port)],
            "walletdir": [f'{configuration.resources["wallet_root"]}'],
            "debuglogfile": [
                f'{configuration.resources["core_logs"] / "debug.log"}'
            ],
            "rpcwhitelistdefault": ["1"],
            "rpcwhitelist": [
                configuration.core_rpc_identity
                + ":"
                + ",".join(sorted(CORE_OWNER_BITCOIND_RPC_WHITELIST)),
                configuration.miner_rpc_identity
                + ":"
                + ",".join(sorted(MINER_RPC_METHODS)),
            ],
        }
        expected_global = {
            "server": ["1"],
            "chain": [configuration.network.chain_id],
        }
        auth_values = directives.pop("rpcauth")
        if len(auth_values) != 2:
            raise ValueError("Core RPC authentication is incomplete")
        if global_directives != expected_global or directives != expected:
            raise ValueError("Core configuration differs from Hybrid policy")

        auth_by_user = {}
        for value in auth_values:
            match = _RPC_AUTH_RE.fullmatch("rpcauth=" + value)
            if match is None:
                raise ValueError("Core RPC authentication is malformed")
            username = match.group(1)
            if username in auth_by_user:
                raise ValueError("duplicate Core RPC identity")
            auth_by_user[username] = "rpcauth=" + value
        if set(auth_by_user) != {
            configuration.core_rpc_identity,
            configuration.miner_rpc_identity,
        }:
            raise ValueError("Core RPC identities differ from Hybrid policy")
        return auth_by_user[configuration.core_rpc_identity]
    except (HybridVerificationError, KeyError, ValueError):
        raise HybridShutdownError(
            "Protected Hybrid Core RPC policy is invalid"
        ) from None


def _validate_core_credentials(
    configuration,
    data: bytes,
    expected_rpcauth: str,
) -> tuple[str, str]:
    try:
        text = data.decode("ascii")
        username, password = text.split(":", 1)
    except (UnicodeDecodeError, ValueError):
        raise HybridShutdownError(
            "Protected Hybrid Core credentials are malformed"
        ) from None

    match = _RPC_AUTH_RE.fullmatch(expected_rpcauth)
    if (
        match is None
        or username != configuration.core_rpc_identity
        or match.group(1) != configuration.core_rpc_identity
        or _PASSWORD_RE.fullmatch(password) is None
        or len(data) > 256
    ):
        raise HybridShutdownError(
            "Protected Hybrid Core credentials do not match the RPC identity"
        )
    salt = match.group(2)
    digest = hmac.new(
        salt.encode("ascii"),
        password.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(digest, match.group(3)):
        raise HybridShutdownError(
            "Protected Hybrid Core credentials do not match the RPC verifier"
        )
    return username, password


class HybridAuthenticatedShutdownProvider:
    """Stops only the attested Core process for one signed Hybrid activation."""

    def __init__(
        self,
        *,
        configuration,
        executable_path: str,
        executable_sha256: str,
        executable_size: int,
        startup_plan,
        activation_evidence,
        verification_api=None,
        identity_adapter=None,
        connection_factory=None,
        credential_reader=None,
        runtime_verifier=None,
        pre_start=None,
        diagnostic_sink=None,
        isolated_credential_provider=None,
        isolated_activation_session=None,
    ):
        from config.hybrid_runtime import (
            HybridRuntimeConfiguration,
            is_supported_runtime_configuration,
        )
        from core.windows_core_process_controller import (
            CoreStartupPlan,
            canonical_startup_command_sha256,
        )

        expected_arguments = (
            "-conf="
            + str(configuration.resources["core_config"] / "vaqyron.conf"),
            "-datadir=" + str(configuration.resources["core_data"]),
            configuration.core_connect_argument,
        ) if is_supported_runtime_configuration(configuration) else ()
        if (
            not is_supported_runtime_configuration(configuration)
            or configuration.network.name != "testnet"
            or type(executable_path) is not str
            or type(executable_sha256) is not str
            or re.fullmatch(r"[0-9a-fA-F]{64}", executable_sha256) is None
            or type(executable_size) is not int
            or executable_size <= 0
            or type(startup_plan) is not CoreStartupPlan
            or type(startup_plan.executable_path) is not str
            or type(startup_plan.arguments) is not tuple
            or startup_plan.arguments != expected_arguments
            or type(startup_plan.command_line_sha256) is not str
            or re.fullmatch(
                r"[0-9a-fA-F]{64}",
                startup_plan.command_line_sha256,
            ) is None
            or _normalized_path(startup_plan.executable_path)
            != _normalized_path(executable_path)
            or startup_plan.command_line_sha256.casefold()
            != canonical_startup_command_sha256(
                startup_plan.executable_path,
                startup_plan.arguments,
            )
        ):
            raise HybridShutdownError(
                "Canonical Hybrid Core shutdown configuration is required"
            )

        self._configuration = configuration
        self._executable_path = executable_path
        self._executable_sha256 = executable_sha256.casefold()
        self._executable_size = executable_size
        self._startup_plan = startup_plan
        self._activation_evidence = activation_evidence
        self._require_activation_evidence()

        if verification_api is None or identity_adapter is None:
            import os
            if os.name != "nt":
                raise HybridShutdownError(
                    "Native Hybrid shutdown providers require Windows"
                )
            if verification_api is None:
                from miner.windows_hybrid_verification import (
                    Win32HybridVerificationApi,
                )
                verification_api = Win32HybridVerificationApi()
            if identity_adapter is None:
                from miner.windows_rpc_identity import (
                    NativeWindowsIdentityAdapter,
                )
                identity_adapter = NativeWindowsIdentityAdapter()
        for name in (
            "inspect_path",
        ):
            if not callable(getattr(verification_api, name, None)):
                raise HybridShutdownError(
                    "Hybrid protected-file verifier is unavailable"
                )
        for name in (
            "current_process_sid",
            "is_elevated_administrator",
            "listener_pid",
            "inspect_process",
            "process_is_alive",
        ):
            if not callable(getattr(identity_adapter, name, None)):
                raise HybridShutdownError(
                    "Hybrid process identity verifier is unavailable"
                )
        if connection_factory is None:
            connection_factory = http.client.HTTPConnection
        if not callable(connection_factory):
            raise HybridShutdownError("Hybrid RPC connection factory is invalid")
        if credential_reader is not None and not callable(credential_reader):
            raise HybridShutdownError("Hybrid credential reader is invalid")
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
                or credential_reader is not None
            ):
                raise HybridShutdownError(
                    "Signed isolated TESTNET credential binding is invalid"
                )
            def read_isolated_credentials():
                return isolated_credential_provider.read_for_operation(
                    isolated_activation_session,
                    role="core",
                    operation="rpc-connect",
                )

            credential_reader = read_isolated_credentials
        elif isolated_activation_session is not None:
            raise HybridShutdownError(
                "Isolated TESTNET activation session requires its provider"
            )
        if (runtime_verifier is None) != (pre_start is None):
            raise HybridShutdownError(
                "Hybrid shutdown process verification evidence is incomplete"
            )
        if runtime_verifier is not None:
            from miner.windows_hybrid_verification import (
                HybridPreStartEvidence,
                WindowsHybridRuntimeVerifier,
            )
            if (
                type(runtime_verifier) is not WindowsHybridRuntimeVerifier
                or type(pre_start) is not HybridPreStartEvidence
                or runtime_verifier._provenance != "win32"
                or pre_start.provenance != "win32"
                or pre_start._verification_token
                    is not runtime_verifier._verification_token
                or pre_start.installation_id
                    != configuration.installation_id
                or pre_start.network != configuration.network.name
            ):
                raise HybridShutdownError(
                    "Native Hybrid shutdown process evidence is invalid"
                )
        if diagnostic_sink is not None and not (
            callable(diagnostic_sink)
            or callable(getattr(diagnostic_sink, "emit", None))
        ):
            raise HybridShutdownError(
                "Hybrid shutdown diagnostic sink is invalid"
            )
        self._verification_api = verification_api
        self._identity_adapter = identity_adapter
        self._connection_factory = connection_factory
        self._credential_reader = credential_reader
        self._runtime_verifier = runtime_verifier
        self._pre_start = pre_start
        self._diagnostic_sink = diagnostic_sink
        self._attempted_key = None
        self._attempt_count = 0
        self._transmitted_key = None
        self._lock = threading.Lock()

    def _require_activation_evidence(self):
        from installer.hybrid_activation_gate import (
            HybridActivationGateError,
            require_verified_activation,
        )

        try:
            evidence = require_verified_activation(self._activation_evidence)
        except HybridActivationGateError as exc:
            raise HybridShutdownError(
                "Signed Hybrid Core shutdown evidence is invalid"
            ) from exc
        expected_executable = str(
            self._configuration.resources["core_bin"] / "bitcoind.exe"
        )
        if (
            evidence.configuration != self._configuration
            or evidence.operation != "core-stop"
            or evidence.canonical_target.casefold()
            != expected_executable.casefold()
            or expected_executable.casefold()
            != self._executable_path.casefold()
        ):
            raise HybridShutdownError(
                "Signed Hybrid Core shutdown evidence is invalid"
            )

    def _assert_caller(self):
        adapter = self._identity_adapter
        if (
            adapter.current_process_sid().casefold()
            != self._configuration.core_service_sid.casefold()
            or adapter.is_elevated_administrator() is not False
        ):
            raise HybridShutdownError(
                "Hybrid Core service identity rejected"
            )

    def _attest_stage(self, stage, process_id, attempt, operation):
        self._emit_diagnostic(stage, "checking", process_id, attempt)
        try:
            result = operation()
        except Exception as exc:
            diagnostic_stage = getattr(
                exc, "diagnostic_stage", None
            )
            if (
                type(diagnostic_stage) is not str
                or diagnostic_stage not in _SHUTDOWN_ATTESTATION_STAGES
            ):
                diagnostic_stage = stage
            diagnostic_code = getattr(exc, "diagnostic_code", None)
            diagnostic_operation = getattr(
                exc, "diagnostic_operation", None
            )
            native_error_code = getattr(exc, "native_error_code", None)
            if (
                type(diagnostic_operation) is not str
                or re.fullmatch(r"[a-z0-9_]{1,48}", diagnostic_operation)
                is None
            ):
                diagnostic_operation = (
                    "executable_integrity_inspection"
                    if diagnostic_stage == "executable_integrity"
                    else None
                )
            if (
                type(diagnostic_code) is not str
                or re.fullmatch(r"[a-z0-9_]{1,48}", diagnostic_code) is None
            ):
                if (
                    type(native_error_code) is int
                    and 0 <= native_error_code <= 0xFFFFFFFF
                ):
                    diagnostic_code = (
                        f"win32_error_{native_error_code:08x}"
                    )
                else:
                    diagnostic_code = (
                        "executable_integrity_inspection_failed"
                        if diagnostic_stage == "executable_integrity"
                        else None
                    )
            raise HybridShutdownError(
                "Authenticated Core shutdown identity verification failed",
                diagnostic_stage=diagnostic_stage,
                diagnostic_code=diagnostic_code,
                diagnostic_operation=diagnostic_operation,
            ) from None
        self._emit_diagnostic(stage, "verified", process_id, attempt)
        return result

    def _attest_connection(
        self, connection, pid, creation_time, attempt
    ):
        from miner.windows_rpc_identity import ProcessIdentity

        self._attest_stage(
            "service_identity",
            pid,
            attempt,
            self._assert_caller,
        )
        self._attest_stage(
            "activation_evidence",
            pid,
            attempt,
            self._require_activation_evidence,
        )

        def verify_rpc_endpoint():
            try:
                peer = connection.getpeername()
                local = connection.getsockname()
                peer_host, peer_port = peer[0], peer[1]
                local_host, local_port = local[0], local[1]
            except (AttributeError, OSError, TypeError, IndexError):
                raise HybridShutdownError(
                    "Hybrid Core RPC endpoint could not be verified",
                    diagnostic_stage="rpc_endpoint",
                ) from None
            if (
                peer_host != self._configuration.rpc_host
                or peer_port != self._configuration.rpc_port
                or local_host != self._configuration.rpc_host
                or type(local_port) is not int
                or not 1 <= local_port <= 65535
            ):
                raise HybridShutdownError(
                    "Hybrid Core RPC socket is not the canonical loopback endpoint",
                    diagnostic_stage="rpc_endpoint",
                )
            return peer_host, peer_port, local_host, local_port

        peer_host, peer_port, local_host, local_port = (
            self._attest_stage(
                "rpc_endpoint",
                pid,
                attempt,
                verify_rpc_endpoint,
            )
        )

        def verify_listener_owner():
            if self._identity_adapter.listener_pid(
                connection,
                self._configuration.rpc_port,
            ) != pid:
                raise HybridShutdownError(
                    "Hybrid Core RPC listener owner mismatch",
                    diagnostic_stage="rpc_listener_owner",
                )

        self._attest_stage(
            "rpc_listener_owner",
            pid,
            attempt,
            verify_listener_owner,
        )

        def inspect_managed_process():
            return self._identity_adapter.inspect_process(
                pid,
                self._configuration.core_service_sid,
                self._configuration.miner_service_sid,
            )

        process = self._attest_stage(
            "managed_core_process_lookup",
            pid,
            attempt,
            inspect_managed_process,
        )

        def verify_managed_pid_creation():
            if (
                type(process) is not ProcessIdentity
                or process.pid != pid
                or process.creation_time != creation_time
                or self._identity_adapter.process_is_alive(
                    pid, creation_time
                )
                is not True
            ):
                raise HybridShutdownError(
                    "Hybrid Core process identity mismatch",
                    diagnostic_stage="managed_core_pid_creation_time",
                )

        self._attest_stage(
            "managed_core_pid_creation_time",
            pid,
            attempt,
            verify_managed_pid_creation,
        )

        def verify_managed_service_sid():
            if (
                type(process.owner_sid) is not str
                or process.owner_sid.casefold()
                != self._configuration.core_service_sid.casefold()
            ):
                raise HybridShutdownError(
                    "Hybrid Core service SID identity mismatch",
                    diagnostic_stage="managed_core_service_sid",
                )

        self._attest_stage(
            "managed_core_service_sid",
            pid,
            attempt,
            verify_managed_service_sid,
        )

        def verify_managed_command_line():
            expected_command = (
                self._startup_plan.executable_path,
                *self._startup_plan.arguments,
            )
            from core.windows_core_process_controller import (
                canonical_startup_command_sha256,
            )
            if (
                type(process.command_line) is not tuple
                or process.command_line != expected_command
                or canonical_startup_command_sha256(
                    process.command_line[0],
                    tuple(process.command_line[1:]),
                )
                != self._startup_plan.command_line_sha256.casefold()
            ):
                raise HybridShutdownError(
                    "Hybrid Core command line identity mismatch",
                    diagnostic_stage="managed_core_command_line",
                )

        self._attest_stage(
            "managed_core_command_line",
            pid,
            attempt,
            verify_managed_command_line,
        )

        def verify_executable_identity():
            if (
                _normalized_path(process.executable)
                != _normalized_path(self._executable_path)
            ):
                raise HybridShutdownError(
                    "Hybrid Core process executable identity mismatch",
                    diagnostic_stage="executable_identity",
                    diagnostic_code="executable_path_mismatch",
                )
            if (
                process.executable_sha256.casefold()
                != self._executable_sha256
            ):
                raise HybridShutdownError(
                    "Hybrid Core process executable integrity mismatch",
                    diagnostic_stage="executable_integrity",
                    diagnostic_code="executable_sha256_mismatch",
                )
            if process.executable_size != self._executable_size:
                raise HybridShutdownError(
                    "Hybrid Core process executable integrity mismatch",
                    diagnostic_stage="executable_integrity",
                    diagnostic_code="executable_size_mismatch",
                )

        self._attest_stage(
            "executable_identity",
            pid,
            attempt,
            verify_executable_identity,
        )

        if self._runtime_verifier is not None:
            from miner.windows_hybrid_verification import (
                NativeProcessIdentity,
                NativeTcpConnectionOwner,
            )

            host = self._attest_stage(
                "service_host_process_verification",
                pid,
                attempt,
                lambda: self._runtime_verifier.verify_service_host_process(
                    self._configuration,
                    self._pre_start,
                    role="core",
                    process_id=os.getpid(),
                    allow_stop_pending=True,
                ),
            )
            managed = self._attest_stage(
                "managed_core_process_identity",
                pid,
                attempt,
                lambda: self._runtime_verifier._require_managed_core_identity(
                    self._configuration,
                    host,
                    self._pre_start,
                ),
            )
            if (
                type(managed) is not NativeProcessIdentity
                or managed.process_id != pid
                or managed.creation_time != creation_time
            ):
                raise HybridShutdownError(
                    "Hybrid managed Core process identity mismatch",
                    diagnostic_stage="managed_core_pid_creation_time",
                )
            owner = self._attest_stage(
                "connected_rpc_peer_owner",
                pid,
                attempt,
                lambda: self._runtime_verifier.verify_connected_rpc_peer(
                    self._configuration,
                    self._pre_start,
                    local_address=peer_host,
                    local_port=peer_port,
                    remote_address=local_host,
                    remote_port=local_port,
                    allow_stop_pending=True,
                ),
            )
            if (
                type(owner) is not NativeTcpConnectionOwner
                or owner.process_id != pid
            ):
                raise HybridShutdownError(
                    "Hybrid connected Core RPC peer identity mismatch",
                    diagnostic_stage="connected_rpc_peer_owner",
                )

    def _read_protected_credentials(self):
        configuration = self._configuration
        core_config = configuration.resources["core_config"] / "vaqyron.conf"
        rpc_configuration = _read_verified_file(
            configuration,
            self._verification_api,
            core_config,
            "core_config",
            16 * 1024,
        )
        expected_rpcauth = _parse_core_rpc_configuration(
            configuration,
            rpc_configuration,
        )
        credential_data = _read_verified_file(
            configuration,
            self._verification_api,
            configuration.core_rpc_credentials,
            "core_credentials",
            1024,
        )
        return _validate_core_credentials(
            configuration,
            credential_data,
            expected_rpcauth,
        )

    def stop(self, pid: int, creation_time: int) -> bool:
        if (
            type(pid) is not int
            or not 0 < pid <= 0xFFFFFFFF
            or type(creation_time) is not int
            or creation_time <= 0
        ):
            raise HybridShutdownError(
                "Hybrid Core process identity is invalid"
            )

        with self._lock:
            key = (pid, creation_time)
            if self._transmitted_key == key:
                raise HybridShutdownError("Hybrid Core shutdown transmission was already attempted")
            if self._attempted_key != key:
                self._attempted_key = key
                self._attempt_count = 0
            if self._attempt_count >= 3:
                raise HybridShutdownError(
                    "Hybrid Core shutdown retry limit reached"
                )
            self._attempt_count += 1
            attempt = self._attempt_count
            stage = "activation_evidence"
            self._emit_diagnostic(stage, "checking", pid, attempt)
            connection = None
            try:
                self._require_activation_evidence()
                stage = "service_identity"
                self._assert_caller()
                stage = "rpc_connection"
                connection = self._connection_factory(
                    self._configuration.rpc_host,
                    self._configuration.rpc_port,
                    timeout=10,
                )
                connection.auto_open = False
                connection.connect()
                rpc_socket = connection.sock
                if rpc_socket is None:
                    raise HybridShutdownError(
                        "Hybrid Core RPC socket is unavailable"
                    )

                stage = "managed_process_and_socket_owner"
                self._attest_connection(
                    rpc_socket, pid, creation_time, attempt
                )
                stage = "protected_credentials"
                if self._credential_reader is None:
                    username, password = self._read_protected_credentials()
                else:
                    username, password = self._credential_reader()
                if (
                    username != self._configuration.core_rpc_identity
                    or type(password) is not str
                    or _PASSWORD_RE.fullmatch(password) is None
                ):
                    raise HybridShutdownError(
                        "Hybrid CoreOwner credentials are invalid"
                    )

                stage = "managed_process_and_socket_owner"
                self._attest_connection(
                    rpc_socket, pid, creation_time, attempt
                )
                if connection.sock is not rpc_socket:
                    raise HybridShutdownError(
                        "Hybrid Core RPC socket changed before shutdown"
                    )
                authorization = base64.b64encode(
                    (username + ":" + password).encode("ascii")
                ).decode("ascii")
                body = json.dumps(
                    {
                        "jsonrpc": "1.0",
                        "id": 1,
                        "method": "stop",
                        "params": [],
                    },
                    separators=(",", ":"),
                ).encode("ascii")
                stage = "authenticated_stop_request"
                self._transmitted_key = key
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
                    raise HybridShutdownError(
                        "Hybrid Core shutdown response was rejected"
                    )
                raw = response.read(16385)
                if not 0 < len(raw) <= 16384:
                    raise HybridShutdownError(
                        "Hybrid Core shutdown response size is invalid"
                    )
                try:
                    result = json.loads(
                        raw.decode("ascii"),
                        object_pairs_hook=_reject_duplicate_json_keys,
                    )
                except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
                    raise HybridShutdownError(
                        "Hybrid Core shutdown response is invalid"
                    ) from None
                if (
                    type(result) is not dict
                    or set(result) != {"result", "error", "id"}
                    or type(result.get("id")) is not int
                    or result.get("id") != 1
                    or result.get("error") is not None
                    or result.get("result") != "VAQYRON Core stopping"
                ):
                    raise HybridShutdownError(
                        "Hybrid Core shutdown response is invalid"
                    )
                self._emit_diagnostic(
                    "authenticated_stop_request", "accepted", pid, attempt
                )
                return True
            except HybridShutdownError as exc:
                diagnostic_stage = getattr(
                    exc, "diagnostic_stage", None
                )
                if (
                    type(diagnostic_stage) is not str
                    or diagnostic_stage not in _SHUTDOWN_ATTESTATION_STAGES
                ):
                    diagnostic_stage = stage
                self._emit_diagnostic(
                    diagnostic_stage,
                    "rejected",
                    pid,
                    attempt,
                    diagnostic_code=exc.diagnostic_code,
                    diagnostic_operation=exc.diagnostic_operation,
                )
                raise
            except Exception:
                self._emit_diagnostic(stage, "failed", pid, attempt)
                raise HybridShutdownError(
                    "Authenticated Hybrid Core shutdown was not confirmed"
                ) from None
            finally:
                if connection is not None:
                    connection.close()

    def _emit_diagnostic(
        self,
        stage,
        outcome,
        process_id,
        attempt,
        *,
        diagnostic_code=None,
        diagnostic_operation=None,
    ):
        sink = self._diagnostic_sink
        if sink is None:
            return
        record = {
            "schema": 1,
            "component": "hybrid_core_shutdown",
            "process_id": process_id,
            "attempt": attempt,
            "stage": stage,
            "outcome": outcome,
        }
        if (
            type(diagnostic_code) is str
            and re.fullmatch(r"[a-z0-9_]{1,48}", diagnostic_code) is not None
        ):
            record["detail_code"] = diagnostic_code
        if (
            type(diagnostic_operation) is str
            and re.fullmatch(
                r"[a-z0-9_]{1,48}", diagnostic_operation
            ) is not None
        ):
            record["detail_operation"] = diagnostic_operation
        try:
            emit = sink if callable(sink) else sink.emit
            emit(record)
        except Exception as exc:
            print(
                "HYBRID_CORE_SHUTDOWN_DIAGNOSTICS=UNAVAILABLE "
                f"stage={stage} error_type={type(exc).__name__}",
                file=sys.stderr,
            )
