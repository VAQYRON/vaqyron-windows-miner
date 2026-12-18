"""Offline hybrid runtime composition and fail-closed activation gate."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import PureWindowsPath
import re

from config.hybrid_runtime import (
    HYBRID_RUNTIME_DESCRIPTOR_FILENAME,
    HYBRID_RUNTIME_DESCRIPTOR_MAX_BYTES,
    IsolatedTestnetRuntimeConfiguration,
    HybridRuntimeConfiguration,
    HybridRuntimeDescriptor,
    is_supported_runtime_configuration,
)
from config.network_profiles import require_activation_allowed
from config.rpc_policy import (
    CORE_RPC_METHODS,
    CORE_RPC_ROOT_METHODS,
    CORE_RPC_WALLET_METHODS,
    MINER_RPC_METHODS,
    MINER_RPC_ROOT_METHODS,
    MINER_RPC_WALLET_METHODS,
)
from config.service_access_policy import AccessRule
from miner.windows_descriptor_boundary import (
    DescriptorBoundaryError,
    InstalledRuntimeDescriptorSnapshot,
    read_windows_descriptor_snapshot,
)
from miner.windows_hybrid_verification import (
    HybridPostStartEvidence,
    HybridPreStartEvidence,
    HybridVerificationError,
    WindowsHybridRuntimeVerifier,
)


class HybridRuntimeProviderError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class HybridServicePlan:
    role: str
    service_name: str
    account_name: str
    service_sid: str
    executable_path: PureWindowsPath
    executable_directory: PureWindowsPath
    configuration_directory: PureWindowsPath
    runtime_directories: tuple[PureWindowsPath, ...]
    data_directories: tuple[PureWindowsPath, ...]
    log_directory: PureWindowsPath
    credentials_file: PureWindowsPath | None
    rpc_identity: str
    rpc_root_methods: frozenset[str]
    rpc_wallet_methods: frozenset[str]
    access_rules: tuple[AccessRule, ...]
    resource_paths: tuple[tuple[str, PureWindowsPath], ...]
    native_payloads: tuple[PureWindowsPath, ...] = ()
    credential_identity: str | None = None

    @property
    def rpc_methods(self) -> frozenset[str]:
        return self.rpc_root_methods | self.rpc_wallet_methods


@dataclass(frozen=True, slots=True)
class HybridOfflineComposition:
    configuration: HybridRuntimeConfiguration
    core: HybridServicePlan
    miner: HybridServicePlan
    rpc_host: str
    rpc_port: int
    p2p_port: int
    wallet_path: PureWindowsPath
    broker_pipe: str
    activation_enabled: bool = False
    readiness_state: str = "offline-uncommitted"


def _rules_for_sid(
    configuration: HybridRuntimeConfiguration,
    sid: str,
) -> tuple[AccessRule, ...]:
    return tuple(
        rule for rule in configuration.access_rules
        if rule.principal_sid == sid
    )


def _rules_for_resources(
    configuration: HybridRuntimeConfiguration,
    sid: str,
    names: tuple[str, ...],
) -> tuple[AccessRule, ...]:
    allowed = frozenset(names)
    return tuple(
        rule for rule in configuration.access_rules
        if rule.principal_sid == sid and rule.resource in allowed
    )


def _resource_paths(
    configuration: HybridRuntimeConfiguration,
    names: tuple[str, ...],
) -> tuple[tuple[str, PureWindowsPath], ...]:
    return tuple((name, configuration.resources[name]) for name in names)


def _validate_service_plan(
    configuration: HybridRuntimeConfiguration,
    plan: HybridServicePlan,
) -> None:
    paths = dict(plan.resource_paths)
    if (
        len(paths) != len(plan.resource_paths)
        or any(
            name not in configuration.resources
            or path != configuration.resources[name]
            for name, path in paths.items()
        )
        or {rule.resource for rule in plan.access_rules} != set(paths)
        or any(
            not any(
                rule.resource == name and rule.principal_sid == plan.service_sid
                for rule in plan.access_rules
            )
            for name in paths
        )
    ):
        raise HybridRuntimeProviderError(
            "Hybrid service plan does not match the resource access policy"
        )


def compose_hybrid_offline_runtime(
    configuration: HybridRuntimeConfiguration,
) -> HybridOfflineComposition:
    if not is_supported_runtime_configuration(configuration):
        raise TypeError("Validated hybrid runtime configuration is required")
    resources = configuration.resources
    isolated = type(configuration) is IsolatedTestnetRuntimeConfiguration
    core_resources = (
        (
            "core_bin",
            "core_executable",
            "core_data",
            "chain_data",
            "core_config",
            "core_state",
            "core_backups",
            "wallet_root",
            "core_credentials",
            "core_logs",
        )
        if isolated
        else (
            "core_bin",
            "python_runtime",
            "miner_python",
            "core_data",
            "core_config",
            "core_state",
            "core_backups",
            "wallet_root",
            "core_credentials",
            "core_logs",
        )
    )
    miner_resources = (
        (
            "miner_bin",
            "miner_executable",
            "miner_config",
            "miner_state",
            "miner_backups",
            "miner_credentials",
            "miner_logs",
        )
        if isolated
        else (
            "miner_bin",
            "python_runtime",
            "miner_python",
            "miner_config",
            "miner_state",
            "miner_backups",
            "miner_credentials",
            "miner_logs",
        )
    )
    core = HybridServicePlan(
        role="core",
        service_name=configuration.services.core_service,
        account_name=configuration.services.core_account,
        service_sid=configuration.core_service_sid,
        executable_path=resources["core_bin"] / "bitcoind.exe",
        executable_directory=resources["core_bin"],
        configuration_directory=resources["core_config"],
        runtime_directories=(
            ()
            if isolated
            else (
                resources["python_runtime"],
                resources["miner_python"],
            )
        ),
        data_directories=(
            resources["core_data"],
            *((resources["chain_data"],) if isolated else ()),
            resources["wallet_root"],
            resources["core_state"],
            resources["core_backups"],
            resources["core_logs"],
        ),
        log_directory=resources["core_logs"],
        credentials_file=(
            resources["core_credentials"] / "core-rpc.credentials"
        ),
        rpc_identity=configuration.core_rpc_identity,
        rpc_root_methods=CORE_RPC_ROOT_METHODS,
        rpc_wallet_methods=CORE_RPC_WALLET_METHODS,
        access_rules=(
            _rules_for_resources(
                configuration,
                configuration.core_service_sid,
                core_resources,
            )
            if isolated
            else _rules_for_sid(
                configuration,
                configuration.core_service_sid,
            )
        ),
        resource_paths=_resource_paths(
            configuration,
            core_resources,
        ),
        credential_identity=(
            configuration.core_rpc_credential_identity
            if isolated
            else None
        ),
    )
    miner_executable = (
        configuration.miner_executable_path
        if isolated
        else resources["python_runtime"] / "python.exe"
    )
    miner = HybridServicePlan(
        role="miner",
        service_name=configuration.services.miner_service,
        account_name=configuration.services.miner_account,
        service_sid=configuration.miner_service_sid,
        executable_path=miner_executable,
        executable_directory=resources["miner_bin"],
        configuration_directory=resources["miner_config"],
        runtime_directories=(
            ()
            if isolated
            else (
                resources["python_runtime"],
                resources["miner_python"],
            )
        ),
        data_directories=(
            resources["miner_state"],
            resources["miner_backups"],
            resources["miner_logs"],
        ),
        log_directory=resources["miner_logs"],
        credentials_file=(
            resources["miner_credentials"] / "miner-rpc.credentials"
        ),
        rpc_identity=configuration.miner_rpc_identity,
        rpc_root_methods=MINER_RPC_ROOT_METHODS,
        rpc_wallet_methods=MINER_RPC_WALLET_METHODS,
        access_rules=(
            _rules_for_resources(
                configuration,
                configuration.miner_service_sid,
                miner_resources,
            )
            if isolated
            else _rules_for_sid(
                configuration,
                configuration.miner_service_sid,
            )
        ),
        resource_paths=_resource_paths(
            configuration,
            miner_resources,
        ),
        native_payloads=(
            ()
            if isolated
            else (
                resources["miner_bin"] / "vaqyron_mining_worker.dll",
                resources["miner_bin"] / "vaqyron_yespower_bridge.dll",
            )
        ),
        credential_identity=(
            configuration.miner_rpc_credential_identity
            if isolated
            else None
        ),
    )
    _validate_service_plan(configuration, core)
    _validate_service_plan(configuration, miner)
    return HybridOfflineComposition(
        configuration=configuration,
        core=core,
        miner=miner,
        rpc_host=configuration.rpc_host,
        rpc_port=configuration.rpc_port,
        p2p_port=configuration.p2p_port,
        wallet_path=configuration.core_wallet_path,
        broker_pipe=configuration.services.broker_pipe,
    )


class HybridRuntimeProvider:
    def __init__(
        self,
        configuration: HybridRuntimeConfiguration,
        *,
        verifier: WindowsHybridRuntimeVerifier | None = None,
    ):
        if not is_supported_runtime_configuration(configuration):
            raise TypeError("Validated hybrid runtime configuration is required")
        if verifier is not None and type(verifier) is not WindowsHybridRuntimeVerifier:
            raise TypeError("Hybrid Windows verification boundary is invalid")
        self.configuration = configuration
        self._verifier = (
            WindowsHybridRuntimeVerifier() if verifier is None else verifier
        )

    @property
    def descriptor_path(self) -> PureWindowsPath:
        return (
            self.configuration.storage.config_root
            / HYBRID_RUNTIME_DESCRIPTOR_FILENAME
        )

    def read_descriptor(
        self,
        *,
        descriptor_reader=None,
    ) -> tuple[
        HybridRuntimeDescriptor,
        InstalledRuntimeDescriptorSnapshot,
    ] | None:
        if type(self.configuration) is IsolatedTestnetRuntimeConfiguration:
            raise HybridRuntimeProviderError(
                "Isolated TESTNET profiles do not use the installed MSI descriptor"
            )
        if descriptor_reader is None:
            try:
                snapshot = read_windows_descriptor_snapshot(
                    str(self.descriptor_path)
                )
            except DescriptorBoundaryError as exc:
                raise HybridRuntimeProviderError(str(exc)) from exc
        else:
            reader = getattr(descriptor_reader, "read", None)
            if not callable(reader):
                raise HybridRuntimeProviderError(
                    "Hybrid descriptor reader boundary is incomplete"
                )
            snapshot = reader(str(self.descriptor_path))
        if snapshot is None:
            return None
        descriptor = self._parse_descriptor_snapshot(snapshot)
        return descriptor, snapshot

    def _parse_descriptor_snapshot(
        self,
        snapshot: InstalledRuntimeDescriptorSnapshot,
    ) -> HybridRuntimeDescriptor:
        expected_path = str(self.descriptor_path)
        if (
            type(snapshot) is not InstalledRuntimeDescriptorSnapshot
            or type(snapshot.path) is not str
            or PureWindowsPath(snapshot.path).as_posix().casefold()
            != PureWindowsPath(expected_path).as_posix().casefold()
            or type(snapshot.payload) is not bytes
            or not 1 <= len(snapshot.payload) <= HYBRID_RUNTIME_DESCRIPTOR_MAX_BYTES
            or type(snapshot.size) is not int
            or snapshot.size != len(snapshot.payload)
            or type(snapshot.is_disk) is not bool
            or snapshot.is_disk is not True
            or type(snapshot.is_directory) is not bool
            or snapshot.is_directory
            or type(snapshot.is_reparse) is not bool
            or snapshot.is_reparse
            or type(snapshot.delete_pending) is not bool
            or snapshot.delete_pending
            or type(snapshot.hard_link_count) is not int
            or snapshot.hard_link_count != 1
            or type(snapshot.identity) is not tuple
            or len(snapshot.identity) != 2
            or type(snapshot.identity[0]) is not int
            or snapshot.identity[0] < 0
            or type(snapshot.identity[1]) is not str
            or re.fullmatch(r"[0-9a-f]{32}", snapshot.identity[1]) is None
            or type(snapshot.descriptor) is not dict
        ):
            raise HybridRuntimeProviderError(
                "Hybrid runtime descriptor physical identity is unsafe"
            )
        from provisioning.acl_policy import (
            build_hybrid_runtime_descriptor_acl,
        )

        expected_acl = build_hybrid_runtime_descriptor_acl(
            self.configuration.network.name
        )
        if snapshot.descriptor != expected_acl:
            raise HybridRuntimeProviderError(
                "Hybrid runtime descriptor ACL is invalid"
            )
        try:
            descriptor = HybridRuntimeDescriptor.from_json(
                snapshot.payload,
                self.configuration,
            )
        except ValueError as exc:
            raise HybridRuntimeProviderError(
                f"Hybrid runtime descriptor is invalid: {exc}"
            ) from exc
        return descriptor

    def verify_pre_start_readiness(
        self,
        descriptor: HybridRuntimeDescriptor | None,
        snapshot: InstalledRuntimeDescriptorSnapshot | None,
    ) -> HybridPreStartEvidence:
        try:
            require_activation_allowed(self.configuration.network.name)
        except PermissionError:
            raise
        if (
            type(descriptor) is not HybridRuntimeDescriptor
            or type(snapshot) is not InstalledRuntimeDescriptorSnapshot
            or not descriptor.matches_configuration(self.configuration)
        ):
            raise HybridRuntimeProviderError(
                "Committed authenticated hybrid runtime evidence is required"
            )
        if self._parse_descriptor_snapshot(snapshot) != descriptor:
            raise HybridRuntimeProviderError(
                "Hybrid descriptor is not bound to the verified physical file"
            )
        try:
            evidence = self._verifier.verify_pre_start(
                self.configuration,
                descriptor,
                snapshot,
            )
        except HybridVerificationError as exc:
            raise HybridRuntimeProviderError(
                f"Hybrid pre-start verification failed: {exc}"
            ) from exc
        if (
            type(evidence) is not HybridPreStartEvidence
            or evidence.provenance != "win32"
        ):
            raise HybridRuntimeProviderError(
                "Production Windows pre-start verification evidence is required"
            )
        return evidence

    def verify_post_start_readiness(
        self,
        pre_start: HybridPreStartEvidence,
        *,
        broker_pipe_handle: int,
    ) -> HybridPostStartEvidence:
        try:
            evidence = self._verifier.verify_post_start(
                self.configuration,
                pre_start,
                broker_pipe_handle=broker_pipe_handle,
            )
        except HybridVerificationError as exc:
            raise HybridRuntimeProviderError(
                f"Hybrid post-start verification failed: {exc}"
            ) from exc
        if (
            type(evidence) is not HybridPostStartEvidence
            or evidence.provenance != "win32"
        ):
            raise HybridRuntimeProviderError(
                "Production Windows post-start verification evidence is required"
            )
        return evidence
