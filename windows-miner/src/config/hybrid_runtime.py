"""Immutable, network-aware configuration for the hybrid Windows runtime."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import re
from pathlib import PureWindowsPath
from types import MappingProxyType
from typing import Mapping

from config.consensus_profiles import (
    ConsensusProfile,
    get_consensus_profile,
)
from config.network_profiles import (
    NetworkProfile,
    get_network_profile,
)
from config.combined_access_plan import build_combined_access_plan
from config.resource_mapping import build_resource_mapping
from config.service_access_policy import (
    AccessRule,
    build_service_access_policy,
)
from config.service_identity import (
    ServiceIdentity,
    build_service_identity,
)
from config.service_sid import get_network_service_sids
from config.storage_layout import StorageLayout, build_storage_layout


HYBRID_RUNTIME_DESCRIPTOR_FILENAME = "hybrid-runtime.json"
HYBRID_RUNTIME_DESCRIPTOR_SCHEMA = 2
HYBRID_RUNTIME_DESCRIPTOR_MAX_BYTES = 16 * 1024
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_LEGACY_RUNTIME_ROOTS = (
    PureWindowsPath(r"C:\ProgramData\VAQYRON-PUBLIC-INSTALLER"),
    PureWindowsPath(r"C:\ProgramData\VAQYRON-PUBLIC-TRIAL02"),
    PureWindowsPath(r"E:\VAQYRON-SecureRuntime"),
)
_DESCRIPTOR_FIELDS = frozenset(
    {
        "schema_version",
        "readiness_state",
        "installation_id",
        "network",
        "genesis",
        "binary_root",
        "data_root",
        "core_service",
        "core_account",
        "core_service_sid",
        "miner_service",
        "miner_account",
        "miner_service_sid",
        "core_rpc_identity",
        "miner_rpc_identity",
        "rpc_host",
        "rpc_port",
        "p2p_port",
        "wallet_name",
        "runtime_manifest_sha256",
        "installation_authorization_id",
    }
)
_DESCRIPTOR_VALUE_TYPES = {
    "schema_version": int,
    "readiness_state": str,
    "installation_id": str,
    "network": str,
    "genesis": str,
    "binary_root": str,
    "data_root": str,
    "core_service": str,
    "core_account": str,
    "core_service_sid": str,
    "miner_service": str,
    "miner_account": str,
    "miner_service_sid": str,
    "core_rpc_identity": str,
    "miner_rpc_identity": str,
    "rpc_host": str,
    "rpc_port": int,
    "p2p_port": int,
    "wallet_name": str,
    "runtime_manifest_sha256": str,
    "installation_authorization_id": str,
}


def _is_beneath(path: PureWindowsPath, root: PureWindowsPath) -> bool:
    path_parts = tuple(part.casefold() for part in path.parts)
    root_parts = tuple(part.casefold() for part in root.parts)
    return (
        len(path_parts) >= len(root_parts)
        and path_parts[: len(root_parts)] == root_parts
    )


def _reject_legacy_roots(*roots: str) -> None:
    candidates = tuple(PureWindowsPath(value) for value in roots)
    if (
        _is_beneath(candidates[0], candidates[1])
        or _is_beneath(candidates[1], candidates[0])
    ):
        raise ValueError("Hybrid binary and data roots must not overlap")
    for candidate in candidates:
        if any(
            _is_beneath(candidate, legacy_root)
            for legacy_root in _LEGACY_RUNTIME_ROOTS
        ):
            raise ValueError("Hybrid runtime cannot use a legacy installation root")


def _mapping_matches(actual: Mapping, expected: Mapping) -> bool:
    if type(actual) is not type(expected) or set(actual) != set(expected):
        return False
    for key, value in expected.items():
        actual_value = actual[key]
        if isinstance(value, Mapping):
            if (
                not isinstance(actual_value, Mapping)
                or type(actual_value) is not type(value)
            ):
                return False
            if dict(actual_value) != dict(value):
                return False
        elif actual_value != value:
            return False
    return True


@dataclass(frozen=True, slots=True)
class HybridRuntimeConfiguration:
    network: NetworkProfile
    consensus: ConsensusProfile
    storage: StorageLayout
    services: ServiceIdentity
    core_service_sid: str
    miner_service_sid: str
    core_rpc_identity: str
    miner_rpc_identity: str
    rpc_host: str
    rpc_port: int
    p2p_port: int
    wallet_name: str
    program_files_root: str
    program_data_root: str
    resources: Mapping[str, PureWindowsPath]
    access_rules: tuple[AccessRule, ...]
    combined_access_plan: Mapping
    approved_peers: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if type(self.network) is not NetworkProfile:
            raise ValueError("Canonical hybrid network profile is required")
        try:
            canonical_network = get_network_profile(self.network.name)
            canonical_consensus = get_consensus_profile(canonical_network)
        except ValueError as exc:
            raise ValueError("Unsupported hybrid network identity") from exc
        if (
            self.network is not canonical_network
            or type(self.consensus) is not ConsensusProfile
            or self.consensus is not canonical_consensus
        ):
            raise ValueError("Hybrid network or consensus identity is not canonical")

        if (
            type(self.program_files_root) is not str
            or type(self.program_data_root) is not str
        ):
            raise ValueError("Explicit hybrid storage roots are required")
        _reject_legacy_roots(self.program_files_root, self.program_data_root)
        expected_storage = build_storage_layout(
            self.network.name,
            self.program_files_root,
            self.program_data_root,
        )
        expected_services = build_service_identity(self.network.name)
        expected_core_sid, expected_miner_sid = get_network_service_sids(
            self.network.name
        )
        if (
            type(self.storage) is not StorageLayout
            or self.storage != expected_storage
            or type(self.services) is not ServiceIdentity
            or self.services != expected_services
            or self.core_service_sid != expected_core_sid
            or self.miner_service_sid != expected_miner_sid
            or self.core_service_sid == self.miner_service_sid
        ):
            raise ValueError("Hybrid service identity or storage mapping is invalid")

        expected_resources = build_resource_mapping(
            self.network.name,
            self.program_files_root,
            self.program_data_root,
        )
        expected_rules = build_service_access_policy(self.network.name)
        expected_combined = build_combined_access_plan(
            self.program_files_root,
            self.program_data_root,
        )
        if (
            type(self.resources) is not MappingProxyType
            or not _mapping_matches(self.resources, expected_resources)
            or type(self.access_rules) is not tuple
            or self.access_rules != expected_rules
            or type(self.combined_access_plan) is not MappingProxyType
            or not _mapping_matches(self.combined_access_plan, expected_combined)
        ):
            raise ValueError("Hybrid resource access plan is invalid")

        expected_core_rpc_identity = (
            f"vaqyron_{self.network.name}_core_owner"
        )
        if (
            type(self.core_rpc_identity) is not str
            or type(self.miner_rpc_identity) is not str
            or type(self.rpc_host) is not str
            or type(self.wallet_name) is not str
            or self.core_rpc_identity != expected_core_rpc_identity
            or self.miner_rpc_identity != self.network.rpc_identity
            or self.core_rpc_identity.casefold()
            == self.miner_rpc_identity.casefold()
            or self.rpc_host != "127.0.0.1"
            or type(self.rpc_port) is not int
            or self.rpc_port != self.network.rpc_port
            or type(self.p2p_port) is not int
            or self.p2p_port != self.network.p2p_port
            or self.wallet_name != self.network.wallet_name
        ):
            raise ValueError("Hybrid RPC or wallet identity is invalid")
        if self.network.name == "testnet":
            if (
                type(self.approved_peers) is not tuple
                or not self.approved_peers
                or self.approved_peers != self.network.approved_peers
            ):
                raise ValueError("Hybrid approved TESTNET peer configuration is invalid")

    @property
    def core_connect_argument(self) -> str:
        peers = self.approved_peers
        if (self.network != get_network_profile("testnet")
                or type(peers) is not tuple or len(peers) != 1
                or type(peers[0]) is not str
                or peers != self.network.approved_peers):
            raise ValueError("Expected the approved TESTNET Core peer")
        return "-connect=" + peers[0]

    @property
    def installation_id(self) -> str:
        material = "|".join(
            (
                self.network.name,
                self.network.chain_id,
                self.network.genesis_hash,
                str(self.storage.binaries).casefold(),
                str(self.storage.data_root).casefold(),
                self.core_service_sid,
                self.miner_service_sid,
            )
        )
        return "hybrid-" + hashlib.sha256(
            material.encode("utf-8")
        ).hexdigest()[:32]

    @property
    def descriptor_path(self) -> PureWindowsPath:
        return (
            self.storage.config_root
            / HYBRID_RUNTIME_DESCRIPTOR_FILENAME
        )

    @property
    def core_wallet_path(self) -> PureWindowsPath:
        return self.storage.wallet_root / self.wallet_name

    @property
    def core_rpc_credentials(self) -> PureWindowsPath:
        return (
            self.resources["core_credentials"]
            / "core-rpc.credentials"
        )

    @property
    def miner_rpc_credentials(self) -> PureWindowsPath:
        return (
            self.resources["miner_credentials"]
            / "miner-rpc.credentials"
        )


def build_hybrid_runtime_configuration(
    network: str,
    *,
    program_files_root: str,
    program_data_root: str,
) -> HybridRuntimeConfiguration:
    profile = get_network_profile(network)
    consensus = get_consensus_profile(profile)
    storage = build_storage_layout(
        profile.name,
        program_files_root,
        program_data_root,
    )
    services = build_service_identity(profile.name)
    core_sid, miner_sid = get_network_service_sids(profile.name)
    resources = build_resource_mapping(
        profile.name,
        program_files_root,
        program_data_root,
    )
    return HybridRuntimeConfiguration(
        network=profile,
        consensus=consensus,
        storage=storage,
        services=services,
        core_service_sid=core_sid,
        miner_service_sid=miner_sid,
        core_rpc_identity=f"vaqyron_{profile.name}_core_owner",
        miner_rpc_identity=profile.rpc_identity,
        rpc_host="127.0.0.1",
        rpc_port=profile.rpc_port,
        p2p_port=profile.p2p_port,
        wallet_name=profile.wallet_name,
        program_files_root=program_files_root,
        program_data_root=program_data_root,
        resources=resources,
        access_rules=build_service_access_policy(profile.name),
        combined_access_plan=build_combined_access_plan(
            program_files_root,
            program_data_root,
        ),
        approved_peers=profile.approved_peers,
    )


_ISOLATED_TESTNET_CONFIGURATION_CAPABILITY = object()


@dataclass(frozen=True, slots=True, kw_only=True)
class IsolatedTestnetRuntimeConfiguration(HybridRuntimeConfiguration):
    runtime_plan: object
    authorizations: object
    _bridge_capability: object = field(
        default=None,
        repr=False,
        compare=False,
    )

    def __post_init__(self) -> None:
        _validate_isolated_testnet_configuration(self)

    @property
    def run_id(self) -> str:
        return self.runtime_plan.run_id

    @property
    def core_executable_path(self) -> PureWindowsPath:
        return self.resources["core_executable"]

    @property
    def miner_executable_path(self) -> PureWindowsPath:
        return self.resources["miner_executable"]

    @property
    def core_rpc_credential_identity(self) -> str:
        return dict(self.runtime_plan.credential_names)["core_rpc"]

    @property
    def miner_rpc_credential_identity(self) -> str:
        return dict(self.runtime_plan.credential_names)["miner_rpc"]

    @property
    def core_rpc_credentials(self) -> PureWindowsPath:
        return (
            self.resources["core_credentials"]
            / "core-rpc.credentials"
        )

    @property
    def miner_rpc_credentials(self) -> PureWindowsPath:
        return (
            self.resources["miner_credentials"]
            / "miner-rpc.credentials"
        )


def _isolated_testnet_values(plan):
    from config.service_sid import calculate_service_sid
    from tests.native_testnet_profile import (
        NativeTestnetRuntimePlan,
        validate_runtime_plan,
    )

    if type(plan) is not NativeTestnetRuntimePlan:
        raise ValueError("Verified isolated TESTNET run plan is required")

    validate_runtime_plan(plan)
    root = PureWindowsPath(plan.runtime_root)
    directories = {
        key: PureWindowsPath(value)
        for key, value in plan.directories
    }
    if (
        set(directories)
        != {
            "bin", "core_data", "chain_data", "wallet", "core_config",
            "miner_config", "core_logs", "miner_logs", "miner_work",
            "backups", "recovery",
        }
        or directories["bin"] != root / "bin"
        or any(
            not _is_beneath(path, root)
            for path in directories.values()
        )
    ):
        raise ValueError("Isolated TESTNET directory plan is invalid")

    service_names = dict(plan.service_names)
    service_sids = dict(plan.service_sids)
    expected_roles = {"core", "miner"}
    if (
        set(service_names) != expected_roles
        or set(service_sids) != expected_roles
        or any(
            service_sids[role] != calculate_service_sid(service_names[role])
            for role in expected_roles
        )
        or service_names["core"].casefold()
        == service_names["miner"].casefold()
        or service_sids["core"] == service_sids["miner"]
    ):
        raise ValueError("Isolated TESTNET service identities are invalid")

    resources = {
        "core_bin": directories["bin"] / "core-bin",
        "miner_bin": directories["bin"] / "miner-bin",
        "python_runtime": directories["bin"] / "python",
        "miner_python": directories["bin"] / "miner-python" / "src",
        "core_executable": (
            directories["bin"] / "core-bin" / "bitcoind.exe"
        ),
        "miner_executable": (
            directories["bin"] / "python" / "python.exe"
        ),
        "miner_service_entrypoint": (
            directories["bin"]
            / "miner-python"
            / "src"
            / "miner"
            / "hybrid_service.py"
        ),
        "miner_worker": (
            directories["bin"]
            / "miner-bin"
            / "vaqyron_mining_worker.dll"
        ),
        "miner_yespower": (
            directories["bin"]
            / "miner-bin"
            / "vaqyron_yespower_bridge.dll"
        ),
        "core_data": directories["core_data"],
        "chain_data": directories["chain_data"],
        "core_config": directories["core_config"],
        "miner_config": directories["miner_config"],
        "core_state": directories["recovery"],
        "miner_state": directories["miner_work"],
        "core_backups": directories["backups"],
        "miner_backups": directories["backups"],
        "wallet_root": directories["wallet"],
        "core_credentials": directories["core_config"],
        "miner_credentials": directories["miner_config"],
        "core_logs": directories["core_logs"],
        "miner_logs": directories["miner_logs"],
    }
    core_sid = service_sids["core"]
    miner_sid = service_sids["miner"]
    access_rules = (
        AccessRule("core_bin", core_sid, "read"),
        AccessRule("core_bin", miner_sid, "traverse"),
        AccessRule("miner_bin", core_sid, "traverse"),
        AccessRule("miner_bin", miner_sid, "read"),
        AccessRule("python_runtime", core_sid, "read"),
        AccessRule("python_runtime", miner_sid, "read"),
        AccessRule("miner_python", core_sid, "read"),
        AccessRule("miner_python", miner_sid, "read"),
        AccessRule("core_executable", core_sid, "execute"),
        AccessRule("miner_executable", core_sid, "execute"),
        AccessRule("miner_executable", miner_sid, "execute"),
        AccessRule("miner_service_entrypoint", core_sid, "read"),
        AccessRule("miner_service_entrypoint", miner_sid, "read"),
        AccessRule("miner_worker", miner_sid, "execute"),
        AccessRule("miner_yespower", miner_sid, "execute"),
        AccessRule("core_data", core_sid, "modify"),
        AccessRule("chain_data", core_sid, "modify"),
        AccessRule("core_config", core_sid, "read"),
        AccessRule("miner_config", miner_sid, "read"),
        AccessRule("core_state", core_sid, "modify"),
        AccessRule("miner_state", miner_sid, "modify"),
        AccessRule("core_backups", core_sid, "modify"),
        AccessRule("miner_backups", miner_sid, "modify"),
        AccessRule("wallet_root", core_sid, "modify"),
        AccessRule("core_credentials", core_sid, "read"),
        AccessRule("miner_credentials", miner_sid, "read"),
        AccessRule("core_logs", core_sid, "modify"),
        AccessRule("miner_logs", miner_sid, "modify"),
    )
    combined: dict[PureWindowsPath, dict[str, str]] = {}
    for rule in access_rules:
        path = resources[rule.resource]
        combined.setdefault(path, {})[rule.principal_sid] = rule.permission
    combined_access_plan = MappingProxyType({
        path: MappingProxyType(principals)
        for path, principals in combined.items()
    })
    profile = get_network_profile("testnet")
    storage = StorageLayout(
        network="testnet",
        binaries=directories["bin"],
        core_bin=directories["bin"],
        miner_bin=directories["bin"],
        python_runtime=directories["bin"],
        data_root=directories["chain_data"],
        core_data=directories["core_data"],
        wallet_root=directories["wallet"],
        config_root=root,
        credentials_root=root,
        logs_root=root,
        state_root=directories["recovery"],
        backup_root=directories["backups"],
    )
    services = ServiceIdentity(
        network="testnet",
        core_service=service_names["core"],
        core_account="NT SERVICE\\" + service_names["core"],
        miner_service=service_names["miner"],
        miner_account="NT SERVICE\\" + service_names["miner"],
        broker_pipe=plan.broker_pipe,
        activation_allowed=profile.activation_allowed,
    )
    run_suffix = plan.run_id
    return {
        "network": profile,
        "consensus": get_consensus_profile(profile),
        "storage": storage,
        "services": services,
        "core_service_sid": core_sid,
        "miner_service_sid": miner_sid,
        "core_rpc_identity": "vaqyron_testnet_" + run_suffix + "_core_owner",
        "miner_rpc_identity": "vaqyron_testnet_" + run_suffix + "_miner",
        "rpc_host": "127.0.0.1",
        "rpc_port": plan.rpc_port,
        "p2p_port": plan.p2p_port,
        "wallet_name": "wallet-" + run_suffix,
        "program_files_root": str(root),
        "program_data_root": str(root),
        "resources": MappingProxyType(resources),
        "access_rules": access_rules,
        "combined_access_plan": combined_access_plan,
        "approved_peers": profile.approved_peers,
    }


def _validate_isolated_testnet_configuration(configuration) -> None:
    if (
        type(configuration) is not IsolatedTestnetRuntimeConfiguration
        or configuration._bridge_capability
        is not _ISOLATED_TESTNET_CONFIGURATION_CAPABILITY
    ):
        raise ValueError("Isolated TESTNET configuration is not factory-issued")
    from tests.native_testnet_profile import (
        NATIVE_TESTNET_AUTHORIZATION_TYPES,
        NATIVE_TESTNET_COMPONENTS,
        NativeTestnetAuthorizationSet,
        validate_runtime_plan,
    )
    from tests.native_test_authorization import (
        NativeTestnetAuthorization,
        TestAuthorizationError,
        require_verified_testnet_authorization,
    )

    plan = configuration.runtime_plan
    authorizations = configuration.authorizations
    validate_runtime_plan(plan)
    if type(authorizations) is not NativeTestnetAuthorizationSet:
        raise ValueError("Separate signed TESTNET authorizations are required")
    values = _isolated_testnet_values(plan)
    if any(
        getattr(configuration, name) != expected
        for name, expected in values.items()
    ):
        raise ValueError("Isolated TESTNET configuration binding changed")

    signed = tuple(
        (authorization_type, authorizations.for_type(authorization_type))
        for authorization_type in NATIVE_TESTNET_AUTHORIZATION_TYPES
    )
    if (
        len({authorization.nonce for _, authorization in signed}) != 3
        or len({
            authorization.bundle_sha256
            for _, authorization in signed
        }) != 3
    ):
        raise ValueError("Isolated TESTNET authorizations are replayed")
    expected_resources = plan.resource_documents()
    for authorization_type, authorization in signed:
        if (
            type(authorization) is not NativeTestnetAuthorization
            or authorization.authorization_type != authorization_type
            or authorization.profile_version != 4
            or authorization.run_id != plan.run_id
            or authorization.runtime_path.casefold()
            != plan.runtime_root.casefold()
            or authorization.executable_hashes != plan.executable_hashes
            or authorization.execution_contract_sha256
            != plan.execution_contract_sha256
            or tuple(authorization.components) != NATIVE_TESTNET_COMPONENTS
            or authorization.host_identity_sha256
            != authorizations.provisioning.host_identity_sha256
            or {
                resource_id: {
                    "component": resource.component,
                    "kind": resource.kind,
                    "locator": resource.locator,
                    "owner_sid": resource.owner_sid,
                }
                for resource_id, resource in authorization.resource_identities
            } != expected_resources
        ):
            raise ValueError("Signed TESTNET authorization binding changed")
        try:
            for component in NATIVE_TESTNET_COMPONENTS:
                require_verified_testnet_authorization(
                    authorization,
                    component=component,
                    sandbox=plan.runtime_root,
                    owner_sid="S-1-5-18",
                )
        except TestAuthorizationError as exc:
            raise ValueError(
                "Signed TESTNET authorization is unverified or expired"
            ) from exc


def build_isolated_testnet_runtime_configuration(
    runtime_plan: object,
    authorizations: object,
) -> IsolatedTestnetRuntimeConfiguration:
    from tests.native_testnet_profile import (
        NativeTestnetAuthorizationSet,
        NativeTestnetRuntimePlan,
    )

    if (
        type(runtime_plan) is not NativeTestnetRuntimePlan
        or type(authorizations) is not NativeTestnetAuthorizationSet
    ):
        raise ValueError("Verified isolated TESTNET inputs are required")
    values = _isolated_testnet_values(runtime_plan)
    return IsolatedTestnetRuntimeConfiguration(
        **values,
        runtime_plan=runtime_plan,
        authorizations=authorizations,
        _bridge_capability=_ISOLATED_TESTNET_CONFIGURATION_CAPABILITY,
    )


def require_supported_runtime_configuration(configuration) -> None:
    if type(configuration) is HybridRuntimeConfiguration:
        return
    if type(configuration) is IsolatedTestnetRuntimeConfiguration:
        _validate_isolated_testnet_configuration(configuration)
        return
    raise ValueError("Supported hybrid runtime configuration is required")


def is_supported_runtime_configuration(configuration) -> bool:
    try:
        require_supported_runtime_configuration(configuration)
    except (ValueError, RuntimeError):
        return False
    return True


def _reject_duplicate_json_keys(
    pairs: list[tuple[str, object]],
) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate hybrid runtime descriptor field")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON constant: {value}")


def _descriptor_expected_values(
    configuration: HybridRuntimeConfiguration,
) -> dict[str, object]:
    return {
        "schema_version": HYBRID_RUNTIME_DESCRIPTOR_SCHEMA,
        "installation_id": configuration.installation_id,
        "network": configuration.network.name,
        "genesis": configuration.network.genesis_hash,
        "binary_root": str(configuration.storage.binaries),
        "data_root": str(configuration.storage.data_root),
        "core_service": configuration.services.core_service,
        "core_account": configuration.services.core_account,
        "core_service_sid": configuration.core_service_sid,
        "miner_service": configuration.services.miner_service,
        "miner_account": configuration.services.miner_account,
        "miner_service_sid": configuration.miner_service_sid,
        "core_rpc_identity": configuration.core_rpc_identity,
        "miner_rpc_identity": configuration.miner_rpc_identity,
        "rpc_host": configuration.rpc_host,
        "rpc_port": configuration.rpc_port,
        "p2p_port": configuration.p2p_port,
        "wallet_name": configuration.wallet_name,
    }


@dataclass(frozen=True, slots=True)
class HybridRuntimeDescriptor:
    schema_version: int
    readiness_state: str
    installation_id: str
    network: str
    genesis: str
    binary_root: str
    data_root: str
    core_service: str
    core_account: str
    core_service_sid: str
    miner_service: str
    miner_account: str
    miner_service_sid: str
    core_rpc_identity: str
    miner_rpc_identity: str
    rpc_host: str
    rpc_port: int
    p2p_port: int
    wallet_name: str
    runtime_manifest_sha256: str
    installation_authorization_id: str

    @classmethod
    def from_json(
        cls,
        payload: bytes,
        configuration: HybridRuntimeConfiguration,
    ) -> HybridRuntimeDescriptor:
        if (
            type(payload) is not bytes
            or not 1 <= len(payload) <= HYBRID_RUNTIME_DESCRIPTOR_MAX_BYTES
        ):
            raise ValueError("Hybrid runtime descriptor size is invalid")
        try:
            document = json.loads(
                payload.decode("utf-8"),
                object_pairs_hook=_reject_duplicate_json_keys,
                parse_constant=_reject_json_constant,
            )
        except (
            UnicodeDecodeError,
            json.JSONDecodeError,
            ValueError,
            RecursionError,
        ) as exc:
            raise ValueError("Hybrid runtime descriptor JSON is invalid") from exc
        return cls.from_document(document, configuration)

    @classmethod
    def from_document(
        cls,
        document: object,
        configuration: HybridRuntimeConfiguration,
    ) -> HybridRuntimeDescriptor:
        if (
            type(configuration) is not HybridRuntimeConfiguration
            or type(document) is not dict
            or set(document) != _DESCRIPTOR_FIELDS
        ):
            raise ValueError("Hybrid runtime descriptor schema is invalid")
        if any(
            type(document[key]) is not expected_type
            for key, expected_type in _DESCRIPTOR_VALUE_TYPES.items()
        ):
            raise ValueError("Hybrid runtime descriptor field types are invalid")
        if (
            document["schema_version"] != HYBRID_RUNTIME_DESCRIPTOR_SCHEMA
            or document["readiness_state"] != "committed"
        ):
            raise ValueError("Hybrid runtime descriptor is not committed")
        expected = _descriptor_expected_values(configuration)
        for key, value in expected.items():
            if document[key] != value:
                raise ValueError(
                    f"Hybrid runtime descriptor {key} does not match the selected runtime"
                )
        if (
            _SHA256_RE.fullmatch(document["runtime_manifest_sha256"]) is None
            or re.fullmatch(
                r"[A-Za-z0-9._-]{1,128}",
                document["installation_authorization_id"],
            )
            is None
        ):
            raise ValueError("Hybrid runtime authorization binding is invalid")
        return cls(**document)

    def matches_configuration(
        self,
        configuration: HybridRuntimeConfiguration,
    ) -> bool:
        if type(configuration) is not HybridRuntimeConfiguration:
            return False
        expected = _descriptor_expected_values(configuration)
        return (
            all(
                type(getattr(self, key)) is expected_type
                for key, expected_type in _DESCRIPTOR_VALUE_TYPES.items()
            )
            and self.schema_version == HYBRID_RUNTIME_DESCRIPTOR_SCHEMA
            and self.readiness_state == "committed"
            and _SHA256_RE.fullmatch(self.runtime_manifest_sha256) is not None
            and re.fullmatch(
                r"[A-Za-z0-9._-]{1,128}",
                self.installation_authorization_id,
            ) is not None
            and all(
                type(getattr(self, key)) is type(value)
                and getattr(self, key) == value
                for key, value in expected.items()
            )
        )
