"""Entrypoint contract for network-bound hybrid Windows services."""

from __future__ import annotations

import argparse
import os
import sys
from dataclasses import dataclass
from typing import Callable, Sequence

from config.hybrid_install_authorization import (
    HybridAuthorizationStore,
    HybridInstallationAuthorizationVerifier,
)
from config.hybrid_runtime import build_hybrid_runtime_configuration
from core.hybrid_service_host import (
    HybridServiceHostError,
    HybridWindowsServiceHost,
)
from core.windows_service_host import safe_diagnostic_message
from miner.windows_hybrid_verification import (
    HybridPreStartEvidence,
    WindowsHybridRuntimeVerifier,
)
from installer.hybrid_msi_authorization import (
    MsiAuthorizationError,
    MsiSignatureTrustBoundary,
)
from config.hybrid_install_authorization import HybridAuthorizationStore


class HybridProductionBootstrapError(HybridServiceHostError):
    pass


def _startup_failure(sink, stage):
    from core.windows_service_host import emit_runtime_diagnostic

    emit_runtime_diagnostic(
        sink, component="hybrid_service", operation=stage, outcome="failed",
    )


def _verify_installed_release_public_anchor(configuration, verification_api, *, as_boundary=False):
    import hashlib
    from pathlib import PureWindowsPath

    from miner.windows_hybrid_verification import (
        NativePathSnapshot,
        _descriptor_acl,
    )

    anchor_path = (
        configuration.storage.config_root / "pinned-msi-public-key.json"
    )
    snapshot = verification_api.inspect_path(
        str(anchor_path),
        read_content=True,
        max_bytes=16 * 1024,
    )
    content = getattr(snapshot, "content", None)
    if (
        type(snapshot) is not NativePathSnapshot
        or PureWindowsPath(snapshot.path).as_posix().casefold()
        != PureWindowsPath(str(anchor_path)).as_posix().casefold()
        or type(snapshot.identity) is not tuple
        or len(snapshot.identity) != 2
        or type(snapshot.identity[0]) is not int
        or type(snapshot.identity[1]) is not str
        or not snapshot.identity[1]
        or type(snapshot.size) is not int
        or not 1 <= snapshot.size <= 16 * 1024
        or snapshot.is_directory is not False
        or snapshot.hard_link_count != 1
        or snapshot.is_reparse is not False
        or snapshot.delete_pending is not False
        or snapshot.owner_sid != "S-1-5-18"
        or snapshot.security_descriptor != _descriptor_acl(configuration)
        or type(content) is not bytes
        or len(content) != snapshot.size
        or snapshot.sha256 != hashlib.sha256(content).hexdigest()
    ):
        raise HybridProductionBootstrapError(
            "committed production public trust anchor identity is invalid"
        )
    boundary = MsiSignatureTrustBoundary(public_anchor_bytes=content)
    identity = boundary.verify_public_anchor()
    return boundary if as_boundary else identity


def __hybrid_status_ready(status, configuration, native_session=None) -> bool:
    from core.hybrid_service_broker import HybridBrokerStatus
    if not (
        type(status) is HybridBrokerStatus
        and status.installation_id == configuration.installation_id
        and status.network == configuration.network.name
        and status.genesis == configuration.network.genesis_hash
        and status.core_ready is True
        and status.wallet_ready is True
        and status.synchronized is True
        and status.payout_ready is True
        and isinstance(status.payout_address, str)
        and bool(status.payout_address)
    ):
        return False
    if native_session is not None:
        session_payout = getattr(native_session, "_payout_address", None)
        if (
            isinstance(session_payout, str)
            and session_payout != status.payout_address
        ):
            return False
    return True


def compose_hybrid_miner_component(
    *,
    configuration,
    broker_client,
    native_session,
    installation_authorization_id,
    activation_evidence=None,
):
    """Compose a native session only through verified Hybrid broker readiness."""
    from core.hybrid_service_components import HybridMinerServiceComponent
    from miner.hybrid_miner_adapter import HybridNativeMinerLifecycle

    from config.hybrid_runtime import (
        HybridRuntimeConfiguration,
        is_supported_runtime_configuration,
    )
    if not is_supported_runtime_configuration(configuration):
        raise HybridProductionBootstrapError(
            "validated Hybrid runtime configuration is required"
        )
    if not callable(getattr(broker_client, "status", None)):
        raise HybridProductionBootstrapError(
            "authenticated Hybrid broker client is required"
        )
    if not callable(getattr(native_session, "run", None)):
        raise HybridProductionBootstrapError(
            "verified production native Miner session is required"
        )
    from installer.hybrid_activation_gate import (
        HybridActivationGateError,
        require_verified_activation,
    )
    try:
        activation_evidence = require_verified_activation(
            activation_evidence
        )
    except HybridActivationGateError as exc:
        raise HybridProductionBootstrapError(
            "verified native Miner activation evidence is required"
        ) from exc
    if activation_evidence.operation != "miner-start":
        raise HybridProductionBootstrapError(
            "native Miner activation evidence operation mismatch"
        )
    expected_worker = str(
        configuration.resources["miner_bin"]
        / "vaqyron_mining_worker.dll"
    )
    if (
        activation_evidence.configuration != configuration
        or activation_evidence.canonical_target.casefold()
        != expected_worker.casefold()
    ):
        raise HybridProductionBootstrapError(
            "native Miner activation evidence target mismatch"
        )
    lifecycle = None

    def fresh_readiness():
        status = broker_client.status()
        if not __hybrid_status_ready(
            status,
            configuration,
            native_session,
        ):
            return False
        lifecycle.prime_readiness(status)
        return True

    lifecycle = HybridNativeMinerLifecycle(
        native_session,
        readiness_probe=fresh_readiness,
        expected_installation_id=configuration.installation_id,
        expected_network=configuration.network.name,
        expected_genesis=configuration.network.genesis_hash,
        expected_payout_address=getattr(
            native_session,
            "_payout_address",
            None,
        ),
        activation_evidence=activation_evidence,
    )
    return HybridMinerServiceComponent(
        configuration,
        broker_client=broker_client,
        miner=lifecycle,
        installation_authorization_id=installation_authorization_id,
    )


@dataclass(frozen=True, slots=True)
class HybridProductionServiceBootstrap:
    network: str
    program_files_root: str
    program_data_root: str
    authorization_store: HybridAuthorizationStore
    signature_verifier: object
    pre_start: HybridPreStartEvidence
    runtime_verifier: WindowsHybridRuntimeVerifier
    component: object

    def build(self, role: str) -> HybridWindowsServiceHost:
        if type(role) is not str or role not in {"core", "miner"}:
            raise HybridProductionBootstrapError("invalid hybrid service role")
        configuration = build_hybrid_runtime_configuration(
            self.network,
            program_files_root=self.program_files_root,
            program_data_root=self.program_data_root,
        )
        verifier = HybridInstallationAuthorizationVerifier(
            self.signature_verifier
        )
        authorization = self.authorization_store.load_and_verify(
            verifier,
            configuration,
            self.pre_start,
        )
        return HybridWindowsServiceHost(
            configuration,
            role=role,
            component=self.component,
            pre_start=self.pre_start,
            authorization_verifier=verifier,
            authorization=authorization,
            runtime_verifier=self.runtime_verifier,
        )


def default_production_bootstrap(
    arguments: argparse.Namespace,
    *,
    diagnostic_sink=None,
    cancellation=None,
) -> HybridWindowsServiceHost:
    role = getattr(arguments, "role", None)
    if role not in {"core", "miner"}:
        raise HybridProductionBootstrapError("invalid hybrid service role")
    if sys.platform != "win32":
        raise HybridProductionBootstrapError(
            "production Windows bootstrap requires Windows x64"
        )
    if type(arguments.descriptor_file) is not str:
        raise HybridProductionBootstrapError(
            "committed runtime descriptor is required"
        )
    from pathlib import Path
    descriptor = Path(arguments.descriptor_file)
    if not descriptor.is_absolute():
        raise HybridProductionBootstrapError(
            "runtime descriptor path must be absolute"
        )
    from installer.hybrid_trusted_roots import resolve_windows_roots

    program_files, program_data = resolve_windows_roots()
    configuration = build_hybrid_runtime_configuration(
        "testnet",
        program_files_root=program_files,
        program_data_root=program_data,
    )
    from pathlib import PureWindowsPath

    if PureWindowsPath(str(descriptor)) != configuration.descriptor_path:
        raise HybridProductionBootstrapError(
            "Noncanonical runtime descriptor path"
        )
    from miner.windows_hybrid_verification import (
        Win32HybridVerificationApi,
    )
    from installer.hybrid_runtime_trust import (
        RuntimeLocalSignatureTrustBoundary,
    )

    verification_api = Win32HybridVerificationApi()
    try:
        release_trust = _verify_installed_release_public_anchor(
            configuration,
            verification_api,
            as_boundary=True,
        )
    except (MsiAuthorizationError, OSError, RuntimeError, ValueError) as exc:
        raise HybridProductionBootstrapError(
            "committed production public trust anchor is unavailable"
        ) from exc
    runtime_verifier = WindowsHybridRuntimeVerifier(
        api=verification_api,
        diagnostic_sink=diagnostic_sink,
    )
    authorization_store = HybridAuthorizationStore(
        str(descriptor.parent / "hybrid-installation-authorization.json")
    )
    descriptor_object = None
    from config.hybrid_runtime import HYBRID_RUNTIME_DESCRIPTOR_FILENAME
    from miner.windows_descriptor_boundary import (
        read_windows_descriptor_snapshot,
        DescriptorBoundaryError,
    )
    from installer.hybrid_activation_gate import (
        HybridActivationGateError,
        require_testnet_service_activation_gate,
    )
    try:
        snapshot = read_windows_descriptor_snapshot(str(descriptor))
        if snapshot is None:
            raise HybridProductionBootstrapError(
                "committed runtime descriptor is missing"
            )
        from config.hybrid_runtime import HybridRuntimeDescriptor
        descriptor_object = HybridRuntimeDescriptor.from_json(
            snapshot.payload,
            configuration,
        )
        pre_start = runtime_verifier.verify_pre_start(
            configuration,
            descriptor_object,
            snapshot,
            role=role,
            include_broker_peer=True,
        )
        if pre_start.provenance != "win32":
            raise HybridProductionBootstrapError(
                "Native runtime verification evidence required"
            )

        local_trust_boundary = RuntimeLocalSignatureTrustBoundary(
            configuration,
            pre_start.runtime_manifest_sha256,
            api=verification_api,
            role=role,
        )

        verifier = HybridInstallationAuthorizationVerifier(
            local_trust_boundary
        )

        authorized = authorization_store.load_and_verify(
            verifier,
            configuration,
            pre_start,
        )
        from core.physical_mining_evidence import (
            ProtectedPhysicalEvidenceAuthorizer, load_physical_scm_profile,
        )
        physical_profile = load_physical_scm_profile(
            configuration, pre_start, verification_api, release_trust,
        )
    except (
        DescriptorBoundaryError,
        HybridActivationGateError,
        HybridServiceHostError,
        RuntimeError,
        OSError,
        ValueError,
    ) as exc:
        raise HybridProductionBootstrapError(
            "committed runtime descriptor or authorization verification failed"
        ) from exc

    if role == "core":
        from core.hybrid_core_factory import compose_hybrid_core_lifecycle
        from core.hybrid_core_factory import compose_core_component
        from core.windows_named_pipe import Win32NamedPipeBoundary
        from core.windows_core_process_controller import (
            WindowsCoreProcessController,
            Win32NativeProcessBoundary,
            CoreStartupPlan,
            canonical_startup_command_sha256,
        )
        from core.windows_core_identity import WindowsNativeIdentity
        from core.windows_service_host import WindowsEventLogDiagnosticSink
        from wallet.hybrid_wallet_rpc_transport import HybridWalletRpcTransport
        executable = str(configuration.resources["core_bin"] / "bitcoind.exe")
        fallback_path = (
            configuration.resources["core_logs"]
            / "startup-diagnostics-current.jsonl"
        )
        if diagnostic_sink is None:
            diagnostic_sink = WindowsEventLogDiagnosticSink(
                fallback_path=fallback_path
            )
        else:
            diagnostic_sink.configure_fallback_path(fallback_path)
        runtime_verifier._diagnostic_sink = diagnostic_sink
        try:
            from wallet.hybrid_wallet_backup_policy import wallet_backup_base
            wallet_activation_evidence = require_testnet_service_activation_gate(
                configuration=configuration,
                authorization_verifier=verifier,
                authorization=authorized,
                pre_start=pre_start,
                operation="wallet-backup",
                target=wallet_backup_base(configuration),
            )
            core_start_evidence = require_testnet_service_activation_gate(
                configuration=configuration,
                authorization_verifier=verifier,
                authorization=authorized,
                pre_start=pre_start,
                operation="core-start",
                target=executable,
            )
            core_stop_evidence = require_testnet_service_activation_gate(
                configuration=configuration,
                authorization_verifier=verifier,
                authorization=authorized,
                pre_start=pre_start,
                operation="core-stop",
                target=executable,
            )
        except HybridActivationGateError as exc:
            _startup_failure(diagnostic_sink, "core_activation")
            raise HybridProductionBootstrapError(
                "authenticated Core lifecycle evidence is unavailable"
            ) from exc
        executable_evidence = next(
            (
                item
                for item in pre_start.verified_paths
                if str(item.path).casefold() == executable.casefold()
            ),
            None,
        )
        if (
            executable_evidence is None
            or executable_evidence.sha256 is None
            or executable_evidence.size <= 0
        ):
            raise HybridProductionBootstrapError(
                "authenticated Core executable evidence is unavailable"
            )

        native_identity = WindowsNativeIdentity()

        def authenticated_process_token():
            geteuid = getattr(os, "geteuid", None)
            if callable(geteuid) and geteuid() == 0:
                raise HybridProductionBootstrapError(
                    "elevated execution is not an authenticated CoreOwner role"
                )
            sid = native_identity.current_process_sid()
            if (
                not isinstance(sid, str)
                or sid.casefold() != configuration.core_service_sid.casefold()
            ):
                raise HybridProductionBootstrapError(
                    "Core process token SID mismatch"
                )
            token_provider = getattr(
                native_identity,
                "current_process_primary_token_handle",
                None,
            )
            if not callable(token_provider):
                raise HybridProductionBootstrapError(
                    "CoreOwner primary token provider unavailable"
                )
            token = token_provider()
            if type(token) is not int or token <= 0:
                raise HybridProductionBootstrapError(
                    "CoreOwner primary token invalid"
                )
            return token

        core_arguments = (
            "-conf=" + str(configuration.resources["core_config"] / "vaqyron.conf"),
            "-datadir=" + str(configuration.resources["core_data"]),
            configuration.core_connect_argument,
        )
        startup_plan = CoreStartupPlan(
            executable,
            core_arguments,
            canonical_startup_command_sha256(executable, core_arguments),
        )
        from miner.hybrid_shutdown import (
            HybridAuthenticatedShutdownProvider,
            HybridShutdownError,
        )
        from miner.windows_rpc_identity import NativeWindowsIdentityAdapter
        try:
            shutdown_provider = HybridAuthenticatedShutdownProvider(
                configuration=configuration,
                executable_path=executable,
                executable_sha256=executable_evidence.sha256,
                executable_size=executable_evidence.size,
                startup_plan=startup_plan,
                activation_evidence=core_stop_evidence,
                verification_api=verification_api,
                identity_adapter=NativeWindowsIdentityAdapter(
                    diagnostic_sink=diagnostic_sink,
                ),
                runtime_verifier=runtime_verifier,
                pre_start=pre_start,
                diagnostic_sink=diagnostic_sink,
            )
        except HybridShutdownError as exc:
            raise HybridProductionBootstrapError(
                "authenticated Hybrid Core shutdown provider is unavailable"
            ) from exc

        def authorize_startup_cancellation():
            shutdown_provider._require_activation_evidence()
            shutdown_provider._assert_caller()

        def provision_managed_core_access(
            child_pid: int,
            child_creation_time: int,
        ) -> None:
            from core.windows_broker_security import (
                ensure_managed_core_process_access,
            )

            ensure_managed_core_process_access(
                configuration,
                runtime_verifier,
                pre_start,
                process_id=child_pid,
                process_creation_time=child_creation_time,
            )

        native_process = Win32NativeProcessBoundary(
            executable_path=executable,
            executable_sha256=executable_evidence.sha256,
            executable_size=executable_evidence.size,
            core_owner_sid=configuration.core_service_sid,
            chain=configuration.network.chain_id,
            genesis=configuration.network.genesis_hash,
            process_token_provider=authenticated_process_token,
            graceful_stop=shutdown_provider.stop,
            require_retained_shutdown_handle=True,
            authorize_startup_cancellation=authorize_startup_cancellation,
            on_process_created=provision_managed_core_access,
        )
        readiness_transport = HybridWalletRpcTransport(
            configuration,
            runtime_verifier,
            pre_start,
            diagnostic_sink=diagnostic_sink,
        )
        process_controller = WindowsCoreProcessController(
            executable_path=executable,
            executable_sha256=executable_evidence.sha256,
            executable_size=executable_evidence.size,
            testnet_data_dir=str(configuration.resources["core_data"]),
            core_owner_sid=configuration.core_service_sid,
            chain=configuration.network.chain_id,
            genesis=configuration.network.genesis_hash,
            native=native_process,
            activation_enabled=True,
            activation_evidence=core_start_evidence,
            startup_plan=startup_plan,
            require_startup_plan=True,
            activation_evidence_required=True,
            process_bound_rpc_status_verifier=(
                readiness_transport.process_bound_status
            ),
            shutdown_port_is_unbound=lambda: verification_api.rpc_port_is_unbound(
                configuration.rpc_port
            ),
        )

        core = compose_hybrid_core_lifecycle(
            configuration=configuration,
            runtime_verifier=runtime_verifier,
            pre_start=pre_start,
            authorization_verifier=verifier,
            authorization=authorized,
            process_controller=process_controller,
        )
        try:
            native_pipe = Win32NamedPipeBoundary()
        except (RuntimeError, OSError, ValueError) as exc:
            _startup_failure(diagnostic_sink, "native_broker_initialization")
            raise HybridProductionBootstrapError(
                "native named-pipe provider is unavailable"
            ) from exc
        component = compose_core_component(
            configuration=configuration,
            authorization_verifier=verifier,
            authorization=authorized,
            runtime_verifier=runtime_verifier,
            pre_start=pre_start,
            core=core,
            native_pipe=native_pipe,
            wallet_activation_evidence=wallet_activation_evidence,
            diagnostic_sink=diagnostic_sink,
            physical_profile=physical_profile,
            physical_release_trust=release_trust,
        )
        return HybridWindowsServiceHost(
            configuration,
            role="core",
            component=component,
            pre_start=pre_start,
            authorization_verifier=verifier,
            authorization=authorized,
            runtime_verifier=runtime_verifier,
        )

    from core.windows_service_host import WindowsEventLogDiagnosticSink

    miner_fallback_path = (
        configuration.resources["miner_logs"]
        / "miner-failure-diagnostics-current.jsonl"
    )
    if diagnostic_sink is None:
        diagnostic_sink = WindowsEventLogDiagnosticSink(
            fallback_path=miner_fallback_path,
            fallback_failures_only=True,
        )
    else:
        diagnostic_sink.configure_fallback_path(
            miner_fallback_path,
            failures_only=True,
        )
    runtime_verifier._diagnostic_sink = diagnostic_sink
    from core.hybrid_service_broker import HybridBrokerClient
    from core.windows_named_pipe import Win32NamedPipeBoundary

    try:
        native_pipe = Win32NamedPipeBoundary()
        broker_client = HybridBrokerClient(
            configuration,
            native=native_pipe,
            runtime_verifier=runtime_verifier,
            pre_start=pre_start,
            diagnostic_sink=diagnostic_sink,
            timeout_seconds=30.0,
        )
    except (RuntimeError, OSError, ValueError) as exc:
        _startup_failure(diagnostic_sink, "native_broker_initialization")
        raise HybridProductionBootstrapError(
            "native named-pipe provider is unavailable"
        ) from exc
    from miner.hybrid_miner_adapter import (
        compose_hybrid_native_miner_session,
        HybridMinerAdapterError,
    )
    try:
        miner_activation_evidence = require_testnet_service_activation_gate(
            configuration=configuration,
            authorization_verifier=verifier,
            authorization=authorized,
            pre_start=pre_start,
            operation="miner-start",
            target=str(
                configuration.resources["miner_bin"]
                / "vaqyron_mining_worker.dll"
            ),
        )
    except HybridActivationGateError as exc:
        _startup_failure(diagnostic_sink, "miner_activation")
        raise HybridProductionBootstrapError(
            "authenticated Miner lifecycle evidence is unavailable"
        ) from exc
    # The server authenticates this process on the first broker request.
    from core.windows_broker_security import ensure_current_miner_broker_access
    try:
        ensure_current_miner_broker_access(configuration, runtime_verifier, pre_start)
    except (RuntimeError, OSError, ValueError) as exc:
        _startup_failure(diagnostic_sink, "miner_broker_access")
        raise HybridProductionBootstrapError(
            "Miner broker inspection access is unavailable"
        ) from exc
    if physical_profile is None:
        from service_integration.tx17_service_integrated_host import GuiMinerService

        def _compose_gui_miner_after_readiness(cancel_event, progress_cb):
            composition = compose_hybrid_native_miner_session(
                configuration=configuration,
                authorization=authorized,
                pre_start=pre_start,
                runtime_verifier=runtime_verifier,
                broker_client=broker_client,
                approved_peers=configuration.approved_peers,
                continuous_mining=True,
                readiness_timeout_seconds=None,
                readiness_cancellation=cancel_event,
                readiness_progress_callback=progress_cb,
            )
            native_comp = compose_hybrid_miner_component(
                configuration=configuration,
                broker_client=broker_client,
                native_session=composition.session,
                installation_authorization_id=authorized.authorization.authorization_id,
                activation_evidence=miner_activation_evidence,
            )
            return native_comp, composition

        component = GuiMinerService(
            None,
            None,
            broker_client,
            configuration=configuration,
            installation_authorization_id=authorized.authorization.authorization_id,
            session_composer=_compose_gui_miner_after_readiness,
        )
    else:
        try:
            composition = compose_hybrid_native_miner_session(
                configuration=configuration,
                authorization=authorized,
                pre_start=pre_start,
                runtime_verifier=runtime_verifier,
                broker_client=broker_client,
                approved_peers=configuration.approved_peers,
                evidence_authorizer=ProtectedPhysicalEvidenceAuthorizer(
                    configuration, verification_api, release_trust, physical_profile,
                    request_sink=getattr(diagnostic_sink, "emit", diagnostic_sink),
                ),
                host_sha256=physical_profile.host_sha256,
                run_id=physical_profile.run_id,
                transaction_id=physical_profile.transaction_id,
                continuous_mining=False,
                readiness_timeout_seconds=None,
                readiness_cancellation=cancellation,
            )
        except (HybridMinerAdapterError, RuntimeError, OSError, ValueError) as exc:
            _startup_failure(diagnostic_sink, "native_yespower_composition")
            raise HybridProductionBootstrapError(
                "native Hybrid Yespower Miner production composition is unavailable"
            ) from exc
        component = compose_hybrid_miner_component(
            configuration=configuration,
            broker_client=broker_client,
            native_session=composition.session,
            installation_authorization_id=authorized.authorization.authorization_id,
            activation_evidence=miner_activation_evidence,
        )
    return HybridWindowsServiceHost(
        configuration,
        role="miner",
        component=component,
        pre_start=pre_start,
        authorization_verifier=verifier,
        authorization=authorized,
        runtime_verifier=runtime_verifier,
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vaqyron-hybrid-service")
    parser.add_argument("--role", choices=("core", "miner"), required=True)
    parser.add_argument("--descriptor-file", required=True)
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    bootstrap: Callable[
        [argparse.Namespace],
        HybridWindowsServiceHost,
    ] | None = None,
    service_api=None,
) -> int:
    arguments = _parser().parse_args(argv)
    if bootstrap is None and (sys.platform == "win32" or service_api is not None):
        return _run_deferred_production_service(
            arguments,
            service_api=service_api,
        )
    if bootstrap is None:
        bootstrap = default_production_bootstrap
    try:
        host = bootstrap(arguments)
    except (HybridServiceHostError, OSError, ValueError) as exc:
        print(
            f"HYBRID_SERVICE=BLOCKED: {safe_diagnostic_message(exc)}",
            file=sys.stderr,
        )
        return 3
    if (
        type(host) is not HybridWindowsServiceHost
        or host.role != arguments.role
    ):
        print(
            "HYBRID_SERVICE=BLOCKED: bootstrap returned an invalid service role",
            file=sys.stderr,
        )
        return 3
    return host.run()


class _DeferredProductionComponent:
    """Run expensive authenticated bootstrap only after SCM dispatch begins."""

    def __init__(self, arguments, bootstrap):
        self._arguments = arguments
        self._bootstrap = bootstrap
        self._host = None
        self.role = arguments.role
        self.installation_authorization_id = "deferred"

    @property
    def server_running(self):
        if self._host is None:
            return False
        return self._host._component.server_running

    def bind_status_handle(self, handle):
        self._status_handle = handle

    def dispatch_control(self, control, event_type, data):
        if self._host is not None:
            handler = getattr(self._host._component, "dispatch_control", None)
            if handler:
                return handler(control, event_type, data)
        return False

    def start_server(self):
        return self.start_server_with_cancellation(None)

    def start_server_with_cancellation(self, cancellation):
        if cancellation is not None and not callable(
            getattr(cancellation, "is_set", None)
        ):
            raise HybridProductionBootstrapError(
                "hybrid startup cancellation boundary is invalid"
            )
        if cancellation is not None and cancellation.is_set():
            raise HybridProductionBootstrapError(
                "hybrid startup cancelled before production bootstrap"
            )
        try:
            import inspect
            sig = inspect.signature(self._bootstrap)
            if "cancellation" in sig.parameters:
                host = self._bootstrap(self._arguments, cancellation=cancellation)
            else:
                host = self._bootstrap(self._arguments)
        except (ImportError, OSError, RuntimeError, ValueError) as exc:
            print(
                f"HYBRID_SERVICE=BLOCKED: {safe_diagnostic_message(exc)}",
                file=sys.stderr,
            )
            raise
        if (
            type(host) is not HybridWindowsServiceHost
            or host.role != self.role
        ):
            raise HybridProductionBootstrapError(
                "bootstrap returned an invalid service role"
            )
        try:
            host._runtime_verifier.verify_service_host_process(
                host.configuration,
                host._pre_start,
                role=self.role,
                process_id=os.getpid(),
            )
        except RuntimeError as exc:
            print(
                f"HYBRID_SERVICE=BLOCKED: {safe_diagnostic_message(exc)}",
                file=sys.stderr,
            )
            raise HybridProductionBootstrapError(
                "hybrid service host process identity is invalid"
            ) from exc
        self._host = host
        try:
            bind = getattr(host._component, "bind_status_handle", None)
            if bind:
                bind(self._status_handle)
            cancellable_start = getattr(
                host._component,
                "start_server_with_cancellation",
                None,
            )
            if callable(cancellable_start):
                return cancellable_start(cancellation)
            if cancellation is not None and cancellation.is_set():
                raise HybridProductionBootstrapError(
                    "hybrid startup cancelled before component activation"
                )
            return host._component.start_server()
        except (OSError, RuntimeError, ValueError) as exc:
            print(
                f"HYBRID_SERVICE=BLOCKED: {safe_diagnostic_message(exc)}",
                file=sys.stderr,
            )
            raise

    def stop_server(self):
        if self._host is None:
            return True
        return self._host._component.stop_server()

    def readiness_probe(self):
        if self._host is None:
            return False
        return self._host._component.readiness_probe()

    @property
    def cleanup_recovery_evidence(self):
        if self._host is None:
            return None
        return self._host._component.cleanup_recovery_evidence

    def cleanup_recovery_probe(self):
        if self._host is None:
            return False
        return self._host._component.cleanup_recovery_probe()


def _run_deferred_production_service(arguments, *, service_api=None) -> int:
    from config.service_identity import build_service_identity
    from core.windows_service_host import (
        CoreOwnerWindowsService,
        Win32WindowsServiceApi,
        WindowsEventLogDiagnosticSink,
    )

    if type(arguments.role) is not str or arguments.role not in {"core", "miner"}:
        print(
            "HYBRID_SERVICE=BLOCKED: invalid hybrid service role",
            file=sys.stderr,
        )
        return 3
    try:
        service_identity = build_service_identity("testnet")
        service_name = (
            service_identity.core_service
            if arguments.role == "core"
            else service_identity.miner_service
        )
        diagnostic_sink = None
        production_bootstrap = default_production_bootstrap
        if service_api is None and os.name == "nt":
            diagnostic_sink = WindowsEventLogDiagnosticSink()
            if arguments.role in {"core", "miner"}:
                def production_bootstrap_with_diagnostics(
                    configured_arguments,
                ):
                    return default_production_bootstrap(
                        configured_arguments,
                        diagnostic_sink=diagnostic_sink,
                    )

                production_bootstrap = (
                    production_bootstrap_with_diagnostics
                )
        component = _DeferredProductionComponent(
            arguments,
            production_bootstrap,
        )
        service = CoreOwnerWindowsService(
            service_name,
            component,
            readiness_probe=component.readiness_probe,
            service_api=service_api or Win32WindowsServiceApi(),
            diagnostic_sink=diagnostic_sink,
            startup_timeout_seconds=(
                180.0 if arguments.role == "core" else 120.0
            ),
            status_poll_interval_seconds=1.0,
        )
        return service.run()
    except (HybridServiceHostError, OSError, RuntimeError, ValueError) as exc:
        print(
            f"HYBRID_SERVICE=BLOCKED: {safe_diagnostic_message(exc)}",
            file=sys.stderr,
        )
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
