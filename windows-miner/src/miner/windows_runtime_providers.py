"""Runtime providers for protected and independent public TESTNET paths."""

from __future__ import annotations

from dataclasses import dataclass
import json
import hashlib
import os
import re
from pathlib import Path, PureWindowsPath
import stat
import time
from typing import TYPE_CHECKING, Callable

from config.public_miner_config import (
    PublicMinerConfig,
    PublicMinerInstallationSettings,
)
from miner.foundation import CHAIN_TYPE, GENESIS_HASH
from miner.independent_runtime import (
    C2_CORE_OWNER_SID,
    C2_MINER_READER_SID,
    C2_NODE1_RUNTIME_PROFILE,
    C2_RUNTIME_ROOT,
    INSTALLER_RUNTIME_PROFILE,
    HP_TRIAL_02_RUNTIME_PROFILE,
    IndependentActivation,
    IndependentRuntimeConfig,
    STANDARD_RUNTIME_PROFILE,
)
from miner.testnet_peer_policy import ApprovedTestnetPeerConfig
from provisioning.installation_profiles import (
    HP_TRIAL_02_PROFILE,
    PUBLIC_TRIAL_PROFILE,
    InstallationProfile,
    installation_profile_for_runtime,
    resolve_installation_profile,
)

if TYPE_CHECKING:
    from miner.core_shutdown_identity import C2TrustedPublicKeySource
    from miner.windows_launcher import LauncherRuntimeConfiguration, WorkerReleaseApproval
    from miner.windows_rpc_identity import CoreShutdownIdentityVerifier, WindowsIdentityAdapter


_CONFIG_FILENAME = "independent-testnet.json"
_C2_CONFIG_FILENAME = "existing-runtime-node1-c2.json"
_INSTALLED_RUNTIME_DESCRIPTOR_FILENAME = "installed-runtime.json"
_MAX_CONFIG_BYTES = 16 * 1024
_CONFIG_FIELDS = frozenset(
    {
        "schema_version",
        "network",
        "rpc_host",
        "rpc_port",
        "runtime_root",
        "core_owner_sid",
        "miner_reader_sid",
        "wallet_name",
        "payout_address",
        "peers",
        "max_attempts",
        "max_runtime_seconds",
    }
)
_HP_TRIAL_02_CONFIG_FIELDS = _CONFIG_FIELDS | {
    "profile_id",
    "p2p_port",
}
_C2_CONFIG_FIELDS = frozenset(
    {
        "schema_version",
        "mode",
        "network",
        "genesis",
        "rpc_host",
        "rpc_port",
        "wallet_name",
        "payout_address",
        "peers",
        "max_attempts",
        "max_runtime_seconds",
    }
)
_INSTALLED_RUNTIME_DESCRIPTOR_FIELDS = frozenset({
    "schema_version",
    "commit_status",
    "installation_id",
    "network",
    "genesis",
    "rpc_host",
    "rpc_port",
    "runtime_root",
    "core_owner_sid",
    "miner_reader_sid",
    "wallet_name",
    "peers",
    "max_attempts",
    "max_runtime_seconds",
    "automatic_wallet_preparation",
})
_HP_TRIAL_02_DESCRIPTOR_FIELDS = (
    _INSTALLED_RUNTIME_DESCRIPTOR_FIELDS
    | {"profile_id", "p2p_port"}
)
_PROTECTED_ROOTS = (
    PureWindowsPath(r"C:\ProgramData\VAQYRON-PUBLIC-INSTALLER"),
    PureWindowsPath(r"C:\ProgramData\VAQYRON-PUBLIC-TRIAL02"),
    PureWindowsPath(r"E:\VAQYRON-SecureRuntime"),
)


class WindowsRuntimeProviderError(RuntimeError):
    pass


@dataclass(frozen=True)
class InstalledRuntimeDescriptorSnapshot:
    path: str
    payload: bytes
    descriptor: dict
    identity: tuple[int, str]
    size: int
    is_disk: bool
    is_directory: bool
    is_reparse: bool
    delete_pending: bool
    hard_link_count: int


class WindowsInstalledRuntimeDescriptorBoundary:
    def read(self, path: str) -> InstalledRuntimeDescriptorSnapshot | None:
        from provisioning.acl_policy import (
            AclPolicyError,
            read_verified_descriptor_snapshot,
        )

        try:
            snapshot = read_verified_descriptor_snapshot(
                path,
                max_bytes=_MAX_CONFIG_BYTES,
            )
        except AclPolicyError as exc:
            raise WindowsRuntimeProviderError(str(exc)) from exc
        if snapshot is None:
            return None
        return InstalledRuntimeDescriptorSnapshot(
            path=snapshot["path"],
            payload=snapshot["payload"],
            descriptor=snapshot["descriptor"],
            identity=snapshot["identity"],
            size=snapshot["size"],
            is_disk=snapshot["is_disk"],
            is_directory=snapshot["is_directory"],
            is_reparse=snapshot["is_reparse"],
            delete_pending=snapshot["delete_pending"],
            hard_link_count=snapshot["hard_link_count"],
        )


def _windows_path_identity(value: str | os.PathLike[str]) -> str:
    path = PureWindowsPath(str(value))
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("C2 lifecycle path is invalid")
    return str(path).replace("/", "\\").casefold().rstrip("\\")


@dataclass(frozen=True)
class IndependentMinerConfiguration:
    runtime: IndependentRuntimeConfig
    activation: IndependentActivation
    peers: ApprovedTestnetPeerConfig
    config_path: str | None = None
    automatic_wallet_preparation: bool = False

    def __post_init__(self) -> None:
        if (
            type(self.runtime) is not IndependentRuntimeConfig
            or type(self.activation) is not IndependentActivation
            or type(self.peers) is not ApprovedTestnetPeerConfig
        ):
            raise ValueError("independent miner configuration is invalid")
        if type(self.automatic_wallet_preparation) is not bool:
            raise ValueError("automatic wallet preparation must be explicit")
        if (
            self.automatic_wallet_preparation
            and self.activation.payout_address
        ):
            raise ValueError(
                "automatic wallet preparation requires a wallet-generated payout"
            )


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate configuration key")
        result[key] = value
    return result


def _is_beneath(path: PureWindowsPath, root: PureWindowsPath) -> bool:
    path_parts = tuple(part.casefold() for part in path.parts)
    root_parts = tuple(part.casefold() for part in root.parts)
    return len(path_parts) >= len(root_parts) and path_parts[: len(root_parts)] == root_parts


def _reject_protected_path(path: Path) -> None:
    candidate = PureWindowsPath(str(path))
    if any(_is_beneath(candidate, root) for root in _PROTECTED_ROOTS):
        raise WindowsRuntimeProviderError("protected runtime paths are prohibited")


def _configuration_path(
    config_path: str | os.PathLike[str] | None,
    filename: str,
) -> Path | None:
    if config_path is None:
        local_app_data = os.environ.get("LOCALAPPDATA")
        if not local_app_data:
            return None
        path = Path(local_app_data) / "VAQYRON" / "miner" / filename
    else:
        path = Path(config_path)
    if not path.is_absolute():
        raise WindowsRuntimeProviderError("configuration path must be absolute")
    _reject_protected_path(path)
    return path


def _independent_installation_id(runtime: IndependentRuntimeConfig) -> str:
    if type(runtime) is not IndependentRuntimeConfig:
        raise WindowsRuntimeProviderError(
            "independent runtime identity is invalid"
        )
    profile = installation_profile_for_runtime(runtime.runtime_root)
    if profile == HP_TRIAL_02_PROFILE:
        try:
            return profile.installation_id(
                core_owner_sid=runtime.core_owner_sid,
                miner_reader_sid=runtime.miner_reader_sid,
            )
        except ValueError as exc:
            raise WindowsRuntimeProviderError(
                "isolated installation identity is invalid"
            ) from exc
    material = (
        str(runtime.runtime_root)
        + "|"
        + runtime.core_owner_sid
        + "|"
        + runtime.miner_reader_sid
        + "|"
        + runtime.wallet_name
    )
    return (
        "independent-"
        + hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]
    )


def build_installed_runtime_descriptor_document(
    configuration: IndependentMinerConfiguration,
) -> dict:
    profile = installation_profile_for_runtime(
        configuration.runtime.runtime_root
    )
    expected_runtime_profile = (
        INSTALLER_RUNTIME_PROFILE
        if profile == PUBLIC_TRIAL_PROFILE
        else HP_TRIAL_02_RUNTIME_PROFILE
    )
    if (
        type(configuration) is not IndependentMinerConfiguration
        or profile not in (
            PUBLIC_TRIAL_PROFILE,
            HP_TRIAL_02_PROFILE,
        )
        or configuration.runtime.runtime_profile != expected_runtime_profile
        or configuration.automatic_wallet_preparation is not True
        or configuration.activation.payout_address != ""
        or configuration.peers.p2p_port != configuration.runtime.p2p_port
    ):
        raise WindowsRuntimeProviderError(
            "automatic installed TESTNET runtime configuration is required"
        )
    endpoints = [
        f"{endpoint.address}:{endpoint.port}"
        for endpoint in configuration.peers.endpoints
    ]
    document = {
        "schema_version": 1,
        "commit_status": "committed",
        "installation_id": _independent_installation_id(
            configuration.runtime
        ),
        "network": CHAIN_TYPE,
        "genesis": GENESIS_HASH,
        "rpc_host": "127.0.0.1",
        "rpc_port": configuration.runtime.rpc_port,
        "runtime_root": profile.runtime_root,
        "core_owner_sid": configuration.runtime.core_owner_sid,
        "miner_reader_sid": configuration.runtime.miner_reader_sid,
        "wallet_name": configuration.runtime.wallet_name,
        "peers": endpoints,
        "max_attempts": configuration.activation.max_total_attempts,
        "max_runtime_seconds": (
            configuration.activation.max_runtime_seconds
        ),
        "automatic_wallet_preparation": True,
    }
    if profile == HP_TRIAL_02_PROFILE:
        document["profile_id"] = profile.profile_id
        document["p2p_port"] = profile.p2p_port
    return document


def _read_configuration_document(path: Path) -> object | None:
    try:
        file_info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError:
        raise WindowsRuntimeProviderError("configuration file is unavailable") from None

    reparse_point = bool(getattr(file_info, "st_file_attributes", 0) & 0x400)
    if (
        not stat.S_ISREG(file_info.st_mode)
        or reparse_point
        or file_info.st_nlink != 1
        or not 1 <= file_info.st_size <= _MAX_CONFIG_BYTES
    ):
        raise WindowsRuntimeProviderError("configuration file is not a safe regular file")

    try:
        content = path.read_bytes()
        after_info = path.lstat()
    except OSError:
        raise WindowsRuntimeProviderError("configuration file is unavailable") from None
    if (
        len(content) != file_info.st_size
        or len(content) > _MAX_CONFIG_BYTES
        or (file_info.st_dev, file_info.st_ino, file_info.st_mtime_ns)
        != (after_info.st_dev, after_info.st_ino, after_info.st_mtime_ns)
    ):
        raise WindowsRuntimeProviderError("configuration file changed while being read")

    try:
        return json.loads(
            content.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        raise WindowsRuntimeProviderError("configuration JSON is invalid") from None


class WindowsRuntimeProviders:
    """Keep signed activation separate from user-owned independent configuration."""

    def configuration_provider(self) -> LauncherRuntimeConfiguration | None:
        return None

    def release_approval_provider(self) -> WorkerReleaseApproval | None:
        return None

    @staticmethod
    def release_approval_verifier(approval: WorkerReleaseApproval) -> bool:
        return False

    @staticmethod
    def authorization_verifier(
        configuration: LauncherRuntimeConfiguration,
    ) -> bool:
        return False

    def independent_configuration_provider(
        self,
        config_path: str | os.PathLike[str] | None = None,
    ) -> IndependentMinerConfiguration | None:
        path = _configuration_path(config_path, _CONFIG_FILENAME)
        if path is None:
            return None
        document = _read_configuration_document(path)
        if document is None:
            return None
        return self._parse_independent_configuration(
            document,
            config_path=str(path),
        )

    def installed_runtime_configuration_provider(
        self,
        *,
        descriptor_boundary=None,
        account_identity_boundary=None,
    ) -> IndependentMinerConfiguration | None:
        from provisioning.acl_policy import (
            SYSTEM_SID,
            build_installed_runtime_descriptor_acl,
        )
        descriptor_paths = tuple(
            str(PureWindowsPath(profile.runtime_root)
                / _INSTALLED_RUNTIME_DESCRIPTOR_FILENAME)
            for profile in (
                PUBLIC_TRIAL_PROFILE,
                HP_TRIAL_02_PROFILE,
            )
        )
        boundary = (
            WindowsInstalledRuntimeDescriptorBoundary()
            if descriptor_boundary is None
            else descriptor_boundary
        )
        reader = getattr(boundary, "read", None)
        if not callable(reader):
            raise WindowsRuntimeProviderError(
                "installed runtime descriptor boundary is incomplete"
            )
        snapshot = None
        descriptor_path = None
        for candidate in descriptor_paths:
            snapshot = reader(candidate)
            if snapshot is not None:
                descriptor_path = candidate
                break
        if snapshot is None:
            return None
        selected_profile = installation_profile_for_runtime(
            str(PureWindowsPath(descriptor_path).parent)
        )
        if selected_profile not in (
            PUBLIC_TRIAL_PROFILE,
            HP_TRIAL_02_PROFILE,
        ):
            raise WindowsRuntimeProviderError(
                "installed runtime profile is unsupported"
            )
        expected_fields = (
            _HP_TRIAL_02_DESCRIPTOR_FIELDS
            if selected_profile == HP_TRIAL_02_PROFILE
            else _INSTALLED_RUNTIME_DESCRIPTOR_FIELDS
        )
        if (
            type(snapshot) is not InstalledRuntimeDescriptorSnapshot
            or type(snapshot.path) is not str
            or _windows_path_identity(snapshot.path)
            != _windows_path_identity(descriptor_path)
            or type(snapshot.payload) is not bytes
            or type(snapshot.descriptor) is not dict
            or not 1 <= len(snapshot.payload) <= _MAX_CONFIG_BYTES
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
            or not re.fullmatch(r"[0-9a-f]{32}", snapshot.identity[1])
        ):
            raise WindowsRuntimeProviderError(
                "installed runtime descriptor identity is unsafe"
            )
        try:
            document = json.loads(
                snapshot.payload.decode("utf-8"),
                object_pairs_hook=_reject_duplicate_keys,
            )
        except (
            UnicodeDecodeError,
            json.JSONDecodeError,
            ValueError,
            RecursionError,
        ):
            raise WindowsRuntimeProviderError(
                "installed runtime descriptor JSON is invalid"
            ) from None
        if (
            type(document) is not dict
            or set(document) != expected_fields
            or type(document["schema_version"]) is not int
            or document["schema_version"] != 1
            or document["commit_status"] != "committed"
            or document["network"] != CHAIN_TYPE
            or document["genesis"] != GENESIS_HASH
            or document["rpc_host"] != "127.0.0.1"
            or document["runtime_root"] != selected_profile.runtime_root
            or type(document["rpc_port"]) is not int
            or type(document["core_owner_sid"]) is not str
            or type(document["miner_reader_sid"]) is not str
            or type(document["wallet_name"]) is not str
            or type(document["peers"]) is not list
            or any(type(peer) is not str for peer in document["peers"])
            or type(document["max_attempts"]) is not int
            or type(document["max_runtime_seconds"]) not in (int, float)
            or type(document["automatic_wallet_preparation"]) is not bool
            or document["automatic_wallet_preparation"] is not True
            or (
                selected_profile == HP_TRIAL_02_PROFILE
                and (
                    document["profile_id"] != selected_profile.profile_id
                    or document["p2p_port"] != selected_profile.p2p_port
                )
            )
        ):
            raise WindowsRuntimeProviderError(
                "installed runtime descriptor schema or TESTNET identity is invalid"
            )
        account_boundary = account_identity_boundary
        if account_boundary is None:
            from provisioning.account_provisioning import (
                RealWindowsAccountAdapter,
            )

            account_boundary = RealWindowsAccountAdapter()
        resolver = getattr(account_boundary, "resolve_sid", None)
        if (
            not callable(resolver)
            or resolver(selected_profile.core_owner_account)
                != document["core_owner_sid"]
            or resolver(selected_profile.miner_reader_account)
                != document["miner_reader_sid"]
        ):
            raise WindowsRuntimeProviderError(
                "installed runtime account identities are not verified"
            )
        configuration_document = {
            "schema_version": 1,
            "network": document["network"],
            "rpc_host": document["rpc_host"],
            "rpc_port": document["rpc_port"],
            "runtime_root": document["runtime_root"],
            "core_owner_sid": document["core_owner_sid"],
            "miner_reader_sid": document["miner_reader_sid"],
            "wallet_name": document["wallet_name"],
            "payout_address": "",
            "peers": document["peers"],
            "max_attempts": document["max_attempts"],
            "max_runtime_seconds": document["max_runtime_seconds"],
            "automatic_wallet_preparation": True,
        }
        if selected_profile == HP_TRIAL_02_PROFILE:
            configuration_document["profile_id"] = selected_profile.profile_id
            configuration_document["p2p_port"] = selected_profile.p2p_port
        configuration = self._parse_independent_configuration(
            configuration_document,
            config_path=descriptor_path,
            allow_protected_runtime_root=selected_profile.runtime_root,
        )
        expected_installation_id = _independent_installation_id(
            configuration.runtime
        )
        if document["installation_id"] != expected_installation_id:
            raise WindowsRuntimeProviderError(
                "installed runtime descriptor installation identity mismatch"
            )
        expected_descriptor = build_installed_runtime_descriptor_acl(
            configuration.runtime.core_owner_sid,
            configuration.runtime.miner_reader_sid,
        )
        if (
            snapshot.descriptor.get("owner") != SYSTEM_SID
            or snapshot.descriptor != expected_descriptor
        ):
            raise WindowsRuntimeProviderError(
                "installed runtime descriptor access policy is invalid"
            )
        return configuration

    def installer_core_owner_configuration_provider(
        self,
        config_path: str | os.PathLike[str],
        *,
        expected_runtime_root: str,
        expected_rpc_port: int,
        expected_profile_id: str | None = None,
    ) -> IndependentMinerConfiguration | None:
        expected_profile = installation_profile_for_runtime(
            expected_runtime_root
        )

        if (
            not isinstance(config_path, (str, os.PathLike))
            or expected_profile is None
            or type(expected_rpc_port) is not int
            or not 1024 <= expected_rpc_port <= 65535
            or (
                expected_profile_id is not None
                and expected_profile_id != expected_profile.profile_id
            )
            or expected_rpc_port != expected_profile.rpc_port
        ):
            raise WindowsRuntimeProviderError(
                "explicit installer configuration contract is invalid"
            )
        path = _configuration_path(config_path, _CONFIG_FILENAME)
        if path is None:
            raise WindowsRuntimeProviderError(
                "explicit installer configuration path is required"
            )
        document = _read_configuration_document(path)
        if document is None:
            return None
        configuration = self._parse_independent_configuration(
            document,
            config_path=str(path),
            allow_protected_runtime_root=expected_profile.runtime_root,
        )
        if (
            configuration.runtime.runtime_root != expected_runtime_root
            or configuration.runtime.rpc_port != expected_rpc_port
        ):
            raise WindowsRuntimeProviderError(
                "installer configuration does not match the requested runtime"
            )
        return configuration

    @staticmethod
    def build_installer_configuration(
        settings: PublicMinerInstallationSettings,
        *,
        core_owner_sid: str,
        miner_reader_sid: str,
        account_adapter,
    ) -> IndependentMinerConfiguration:
        from miner.foundation import CHAIN_TYPE

        profile = (
            resolve_installation_profile(settings.profile_id)
            if (
                type(settings) is PublicMinerInstallationSettings
                and settings.profile_id is not None
            )
            else installation_profile_for_runtime(
                getattr(settings, "runtime_root", "")
            )
        )
        core_account = (
            profile.core_owner_account
            if profile is not None
            else "VAQYRON-CoreOwner"
        )
        miner_account = (
            profile.miner_reader_account
            if profile is not None
            else "VAQYRON-MinerReader"
        )
        resolver = getattr(account_adapter, "resolve_sid", None)
        if (
            type(settings) is not PublicMinerInstallationSettings
            or not callable(resolver)
            or resolver(core_account) != core_owner_sid
            or resolver(miner_account) != miner_reader_sid
        ):
            raise WindowsRuntimeProviderError(
                "verified provisioned account identities are required"
            )
        try:
            settings.bind_accounts(
                core_owner_sid=core_owner_sid,
                miner_reader_sid=miner_reader_sid,
            )
            runtime = IndependentRuntimeConfig(
                settings.runtime_root,
                core_owner_sid,
                miner_reader_sid,
                settings.wallet_name,
                settings.rpc_port,
                (
                    HP_TRIAL_02_RUNTIME_PROFILE
                    if profile == HP_TRIAL_02_PROFILE
                    else INSTALLER_RUNTIME_PROFILE
                ),
                settings.p2p_port,
            )
            activation = IndependentActivation(
                runtime,
                "",
                settings.max_attempts,
                settings.max_runtime_seconds,
            )
            peers = ApprovedTestnetPeerConfig.from_strings(
                CHAIN_TYPE,
                settings.peers,
                p2p_port=settings.p2p_port,
            )
        except (TypeError, ValueError):
            raise WindowsRuntimeProviderError(
                "verified accounts cannot be bound to TESTNET installation settings"
            ) from None
        return IndependentMinerConfiguration(
            runtime,
            activation,
            peers,
            automatic_wallet_preparation=True,
        )

    def core_owner_configuration_provider(
        self,
        config_path: str | os.PathLike[str],
    ) -> IndependentMinerConfiguration | None:
        from provisioning.native_payload_installer import (
            core_owner_service_configuration_path,
        )
        if not isinstance(config_path, (str, os.PathLike)):
            raise WindowsRuntimeProviderError(
                "protected CoreOwner configuration path is required"
            )
        candidate = PureWindowsPath(str(config_path))
        selected_profile = next(
            (
                profile
                for profile in (
                    PUBLIC_TRIAL_PROFILE,
                    HP_TRIAL_02_PROFILE,
                )
                if candidate.parent
                == PureWindowsPath(profile.runtime_root)
                / "protected-config"
            ),
            None,
        )
        if (
            not candidate.is_absolute()
            or selected_profile is None
            or not re.fullmatch(
                r"core-owner-independent-[0-9a-f]{32}\.json",
                candidate.name,
            )
        ):
            raise WindowsRuntimeProviderError(
                "CoreOwner configuration path is outside its protected installation"
            )
        path = Path(str(config_path))
        document = _read_configuration_document(path)
        if document is None:
            return None
        configuration = self._parse_independent_configuration(
            document,
            config_path=str(candidate),
            allow_protected_runtime_root=selected_profile.runtime_root,
        )
        expected = PureWindowsPath(
            core_owner_service_configuration_path(
                _independent_installation_id(configuration.runtime),
                runtime_root=selected_profile.runtime_root,
            )
        )
        if str(candidate).casefold() != str(expected).casefold():
            raise WindowsRuntimeProviderError(
                "CoreOwner configuration does not match its installation identity"
            )
        return configuration

    def c2_node1_configuration_provider(
        self,
        config_path: str | os.PathLike[str] | None = None,
    ) -> IndependentMinerConfiguration | None:
        path = _configuration_path(config_path, _C2_CONFIG_FILENAME)
        if path is None:
            return None
        document = _read_configuration_document(path)
        if document is None:
            return None
        return self._parse_c2_node1_configuration(
            document,
            config_path=str(path),
        )

    @staticmethod
    def require_rpc_credential_file(
        configuration: IndependentMinerConfiguration,
    ) -> None:
        if (
            type(configuration) is not IndependentMinerConfiguration
            or type(configuration.runtime) is not IndependentRuntimeConfig
            or configuration.runtime.runtime_profile != C2_NODE1_RUNTIME_PROFILE
        ):
            raise WindowsRuntimeProviderError(
                "dedicated RPC credential preflight requires explicit C2 selection"
            )
        expected = (
            PureWindowsPath(C2_RUNTIME_ROOT)
            / "testnet-data-node1"
            / "miner-rpc.credentials"
        )
        credential_path = Path(str(configuration.runtime.rpc_credential_path))
        if (
            PureWindowsPath(str(configuration.runtime.rpc_credential_path))
            != expected
        ):
            raise WindowsRuntimeProviderError(
                "C2 MinerReader RPC credential path is not pinned"
            )
        WindowsRuntimeProviders._validate_rpc_credential_file(credential_path)

    def c2_node1_lifecycle_identity_provider(
        self,
        configuration: IndependentMinerConfiguration,
        *,
        trust_source: C2TrustedPublicKeySource | None = None,
        store_directory: Path | None = None,
        boot_identity: Callable[[], str] | None = None,
        read_file: Callable[[Path, int], bytes] | None = None,
        signature_verifier: Callable[[bytes, bytes, str], bool] | None = None,
        adapter: WindowsIdentityAdapter | None = None,
    ) -> CoreShutdownIdentityVerifier:
        from miner import core_shutdown_identity as shutdown
        from miner.independent_runtime import (
            INDEPENDENT_CORE_EXECUTABLE_SHA256,
            INDEPENDENT_CORE_EXECUTABLE_SIZE,
        )
        from miner.windows_rpc_identity import (
            CoreShutdownExpectation,
            CoreShutdownIdentityVerifier,
            WindowsIdentityError,
        )

        if (
            type(configuration) is not IndependentMinerConfiguration
            or type(configuration.runtime) is not IndependentRuntimeConfig
            or configuration.runtime.runtime_profile != C2_NODE1_RUNTIME_PROFILE
        ):
            raise WindowsRuntimeProviderError(
                "signed lifecycle verification requires explicit C2 selection"
            )
        source = (
            shutdown.C2TrustedPublicKeySource()
            if trust_source is None
            else trust_source
        )
        if type(source) is not shutdown.C2TrustedPublicKeySource:
            raise WindowsRuntimeProviderError(
                "trusted C2 public-key source is invalid"
            )
        identity_store = (
            shutdown.IDENTITY_STORE
            if store_directory is None
            else Path(store_directory)
        )
        boot_identity_provider = (
            shutdown.machine_boot_identity
            if boot_identity is None
            else boot_identity
        )
        identity_file_reader = (
            shutdown._read_regular_file if read_file is None else read_file
        )
        signature_check = (
            shutdown.verify_rsa_signature
            if signature_verifier is None
            else signature_verifier
        )
        if (
            not callable(boot_identity_provider)
            or not callable(identity_file_reader)
            or not callable(signature_check)
        ):
            raise WindowsRuntimeProviderError(
                "C2 lifecycle verification providers are incomplete"
            )

        def load_expectation() -> CoreShutdownExpectation:
            record = shutdown.read_active_record(
                public_key_resolver=source.resolve,
                expected_boot_id=boot_identity_provider(),
                store_directory=identity_store,
                read_file=identity_file_reader,
                signature_verifier=signature_check,
            )
            if (
                record.payload.get("profile_id")
                != shutdown.C2_NODE1_CORE_SHUTDOWN_PROFILE_ID
            ):
                raise shutdown.ShutdownIdentityRecordError(
                    "active identity record is not the C2 Node 1 profile"
                )
            expectation = shutdown.expectation_from_record(record)
            expected_paths = (
                (
                    expectation.executable,
                    configuration.runtime.core_executable,
                ),
                (
                    expectation.datadir,
                    configuration.runtime.datadir,
                ),
                (
                    expectation.cookie_path,
                    configuration.runtime.cookie_path,
                ),
            )
            if any(
                _windows_path_identity(left) != _windows_path_identity(right)
                for left, right in expected_paths
            ) or (
                expectation.profile_id
                != shutdown.C2_NODE1_CORE_SHUTDOWN_PROFILE_ID
                or expectation.executable_sha256.casefold()
                != INDEPENDENT_CORE_EXECUTABLE_SHA256.casefold()
                or expectation.executable_size != INDEPENDENT_CORE_EXECUTABLE_SIZE
                or expectation.core_owner_sid.casefold()
                != configuration.runtime.core_owner_sid.casefold()
                or expectation.miner_cookie_reader_sid.casefold()
                != configuration.runtime.miner_reader_sid.casefold()
                or expectation.rpc_host != configuration.runtime.rpc_host
                or expectation.rpc_port != configuration.runtime.rpc_port
                or expectation.chain != configuration.runtime.chain
            ):
                raise shutdown.ShutdownIdentityRecordError(
                    "signed C2 identity does not match the selected runtime"
                )
            return expectation

        try:
            expectation = load_expectation()
            verifier = CoreShutdownIdentityVerifier(
                expectation,
                adapter=adapter,
                expectation_loader=load_expectation,
            )
            verifier.assert_current_record()
            return verifier
        except (
            shutdown.ShutdownIdentityRecordError,
            WindowsIdentityError,
            OSError,
            TypeError,
            ValueError,
        ) as exc:
            raise WindowsRuntimeProviderError(
                f"C2 lifecycle identity is not verified: {exc}"
            ) from exc

    @staticmethod
    def managed_lifecycle_dependencies(
        configuration: IndependentMinerConfiguration,
        identity_verifier: CoreShutdownIdentityVerifier,
        *,
        native_process_boundary=None,
        native_pipe_boundary=None,
        wallet_rpc_transport=None,
        core_rpc_transport=None,
        wallet_rpc_live_client=None,
        native_identity=None,
        wallet_backup_destination=None,
        production_activation_enabled: bool = False,
        backend_state_store=None,
        rpc_status_verifier=None,
        graceful_stop_callback=None,
        core_readiness_client=None,
        native_service_boundary=None,
        execution_role: str = "miner-reader",
    ):
        from miner.independent_runtime import C2_NODE1_RUNTIME_PROFILE
        from miner.windows_rpc_identity import CoreShutdownIdentityVerifier
        from core.core_lifecycle_contract import (
            CoreLifecycleAction,
            CoreLifecycleExpectation,
            CoreOperation,
            CoreOperationPermit,
        )
        from core.windows_core_owner_broker import (
            ProductionCoreOwnerBroker,
        )
        from core.windows_core_lifecycle import (
            WindowsCoreLifecycleAdapter,
        )
        from core.windows_core_process_controller import (
            WindowsCoreProcessController,
            Win32NativeProcessBoundary,
        )
        from core.windows_named_pipe import Win32NamedPipeBoundary
        from core.windows_broker_host import WindowsCoreOwnerBrokerHost
        from core.core_owner_broker_entry import (
            CoreOwnerHostLaunchContract,
            CoreOwnerHostLauncher,
            Win32HostServiceBoundary,
        )
        from core.windows_core_identity import WindowsNativeIdentity
        from wallet.wallet_contract import (
            WalletCreationAuthorization,
            WalletPlan,
            WalletRpcFailure,
        )
        from wallet.windows_wallet_lifecycle import (
            WindowsWalletLifecycleAdapter,
        )
        from wallet.windows_wallet_rpc import (
            LiveWalletRpcTransport,
            WindowsWalletRpcAdapter,
        )
        from miner.backend_status import (
            MiningBackendState,
            MiningBackendStatus,
            MiningBackendStatusProvider,
            MiningBackendStateStore,
        )
        from miner.windows_launcher import ManagedLifecycleDependencies
        import hashlib
        from pathlib import PureWindowsPath
        from core.windows_core_process_controller import CoreStartupPlan
        from provisioning.rpc_credentials import load_protected_rpc_configuration

        if type(production_activation_enabled) is not bool:
            raise WindowsRuntimeProviderError(
                "production activation must be an explicit boolean"
            )

        if (
            type(configuration) is not IndependentMinerConfiguration
            or type(configuration.runtime) is not IndependentRuntimeConfig
            or (
                configuration.runtime.runtime_profile == C2_NODE1_RUNTIME_PROFILE
                and type(identity_verifier) is not CoreShutdownIdentityVerifier
            )
        ):
            raise WindowsRuntimeProviderError(
                "managed Core lifecycle requires a valid independent or C2 runtime"
            )

        runtime = configuration.runtime
        shutdown_expectation = (
            identity_verifier.expectation
            if (
                runtime.runtime_profile == C2_NODE1_RUNTIME_PROFILE
                and type(identity_verifier) is CoreShutdownIdentityVerifier
            )
            else None
        )
        if shutdown_expectation is None:
            from miner.independent_runtime import (
                INDEPENDENT_CORE_EXECUTABLE_SHA256,
                INDEPENDENT_CORE_EXECUTABLE_SIZE,
            )
            executable_sha256 = INDEPENDENT_CORE_EXECUTABLE_SHA256
            executable_size = INDEPENDENT_CORE_EXECUTABLE_SIZE
            profile_id = "testnet-submission"
            command_line_sha256 = ("0" * 64)
        else:
            executable_sha256 = shutdown_expectation.executable_sha256
            executable_size = shutdown_expectation.executable_size
            profile_id = shutdown_expectation.profile_id
            command_line_sha256 = (
                shutdown_expectation.command_line_sha256
                if len(shutdown_expectation.command_line_sha256) == 64
                else ("0" * 64)
            )
        if runtime.runtime_profile == C2_NODE1_RUNTIME_PROFILE:
            installation_id = "independent-c2-node1"
        else:
            installation_id = _independent_installation_id(runtime)

        if native_identity is None:
            native_identity = WindowsNativeIdentity()
        if not callable(getattr(native_identity, "current_process_sid", None)):
            raise WindowsRuntimeProviderError(
                "native broker process identity verifier is unavailable"
            )

        startup_plan = None
        if (
            runtime.runtime_profile != C2_NODE1_RUNTIME_PROFILE
            and production_activation_enabled
            and execution_role == "core-owner-host"
        ):
            protected_path = Path(str(runtime.runtime_root)) / "protected-config" / "rpc-authentication.conf"
            try:
                current_sid = native_identity.current_process_sid()
            except Exception as exc:
                raise WindowsRuntimeProviderError(
                    "broker process identity is unavailable"
                ) from exc
            if current_sid.casefold() != runtime.core_owner_sid.casefold():
                raise WindowsRuntimeProviderError(
                    "protected configuration requires the exact CoreOwner process"
                )
            try:
                protected = load_protected_rpc_configuration(
                    protected_path,
                    core_owner_sid=runtime.core_owner_sid,
                )
            except Exception as exc:
                raise WindowsRuntimeProviderError(
                    "protected CoreOwner RPC configuration is unavailable"
                ) from exc
            if runtime.runtime_profile == C2_NODE1_RUNTIME_PROFILE:
                from miner.core_shutdown_identity import (
                    C2_NODE1_CORE_SHUTDOWN_PROFILE_ID,
                    approved_profile_arguments,
                )
                argv = approved_profile_arguments(
                    "-" + protected.core_rpcauth,
                    C2_NODE1_CORE_SHUTDOWN_PROFILE_ID,
                    miner_rpc_auth_argument="-"+protected.miner_rpcauth,
                    wallet_name=runtime.wallet_name,
                    peer_config=configuration.peers,
                )
            else:
                from miner.independent_runtime import build_independent_core_startup_arguments
                argv = build_independent_core_startup_arguments(
                    runtime,
                    configuration.peers,
                    "-" + protected.core_rpcauth,
                    "-" + protected.miner_rpcauth,
                    tuple(sorted(protected.miner_whitelist)),
                )
            arguments = argv[1:]
            from miner.core_shutdown_identity import command_line_sha256
            command_hash = command_line_sha256(argv)
            startup_plan = CoreStartupPlan(
                str(runtime.core_executable),
                arguments,
                command_hash,
            )

        independent_shutdown_client = None

        if (
            runtime.runtime_profile != C2_NODE1_RUNTIME_PROFILE
            and production_activation_enabled
            and startup_plan is not None
            and graceful_stop_callback is None
        ):
            from miner.independent_shutdown_rpc import (
                IndependentShutdownClient,
            )

            independent_shutdown_client = IndependentShutdownClient(
                runtime,
                command_hash,
                protected.core_rpcauth,
                activation_enabled=production_activation_enabled,
            )

            graceful_stop_callback = independent_shutdown_client.stop

        independent_readiness_client = core_readiness_client
        if (
            runtime.runtime_profile != C2_NODE1_RUNTIME_PROFILE
            and production_activation_enabled
            and startup_plan is not None
            and independent_readiness_client is None
        ):
            from miner.independent_readiness_rpc import (
                IndependentReadinessClient,
            )

            independent_readiness_client = IndependentReadinessClient(
                runtime,
                command_hash,
                protected.core_rpcauth,
                activation_enabled=True,
            )

        if native_pipe_boundary is None:
            native_pipe_boundary = Win32NamedPipeBoundary()
        if not callable(getattr(native_pipe_boundary, "create_server", None)):
            raise WindowsRuntimeProviderError(
                "native named-pipe boundary is unavailable"
            )

        def graceful_stop_core(pid: int, creation_time: int) -> bool:
            if not production_activation_enabled:
                return False
            if (
                type(pid) is not int
                or pid <= 0
                or type(creation_time) is not int
                or creation_time <= 0
            ):
                return False
            if not callable(graceful_stop_callback):
                return False
            try:
                return graceful_stop_callback(pid, creation_time) is True
            except Exception:
                return False

        def verified_core_owner_token():
            if not production_activation_enabled:
                raise WindowsRuntimeProviderError(
                    "CoreOwner token acquisition is disabled"
                )
            sid = native_identity.current_process_sid()
            if not isinstance(sid, str) or sid.casefold() != runtime.core_owner_sid.casefold():
                raise WindowsRuntimeProviderError(
                    "CoreOwner execution identity mismatch"
                )
            provider = getattr(
                native_identity,
                "current_process_primary_token_handle",
                None,
            )
            if not callable(provider):
                raise WindowsRuntimeProviderError(
                    "CoreOwner primary token provider unavailable"
                )
            token = provider()
            if type(token) is not int or token <= 0:
                raise WindowsRuntimeProviderError(
                    "CoreOwner primary token invalid"
                )
            return token


        if native_process_boundary is None:
            native_process_boundary = Win32NativeProcessBoundary(
                executable_path=str(runtime.core_executable),
                executable_sha256=executable_sha256,
                executable_size=executable_size,
                core_owner_sid=runtime.core_owner_sid,
                chain=CHAIN_TYPE,
                genesis=GENESIS_HASH,
                process_token_provider=verified_core_owner_token,
                graceful_stop=graceful_stop_core,
            )

        def _verified_rpc_status(transport, pid=None, creation_time=None):
            if runtime.runtime_profile != C2_NODE1_RUNTIME_PROFILE:
                if not production_activation_enabled:
                    return False, None, None, False
                if independent_readiness_client is None:
                    return False, None, None, False
                try:
                    if (
                        type(pid) is not int
                        or pid <= 0
                        or type(creation_time) is not int
                        or creation_time <= 0
                    ):
                        return False, None, None, False
                    result = independent_readiness_client.check(
                        pid,
                        creation_time,
                    )
                    if (
                        getattr(result, "chain", None) != CHAIN_TYPE
                        or getattr(result, "genesis", None) != GENESIS_HASH
                        or type(getattr(result, "pid", None)) is not int
                        or getattr(result, "pid", None) != pid
                        or type(getattr(result, "creation_time", None)) is not int
                        or getattr(result, "creation_time", None) != creation_time
                        or type(getattr(result, "synchronized", None)) is not bool
                    ):
                        return False, None, None, False
                    return (
                        True,
                        result.chain,
                        result.genesis,
                        result.synchronized,
                    )
                except Exception:
                    return False, None, None, False
            try:
                chain_info = transport.call(
                    "getblockchaininfo",
                    [],
                    wallet=False,
                    timeout_seconds=10.0,
                )
                genesis = transport.call(
                    "getblockhash",
                    [0],
                    wallet=False,
                    timeout_seconds=10.0,
                )
                mining_info = transport.call(
                    "getmininginfo",
                    [],
                    wallet=False,
                    timeout_seconds=10.0,
                )
                observed_chain = (
                    chain_info.get("chain")
                    if isinstance(chain_info, dict)
                    else None
                )
                observed_genesis = genesis if isinstance(genesis, str) else None
                if not isinstance(mining_info, dict):
                    return True, observed_chain, observed_genesis, False
                synchronized = (
                    isinstance(chain_info, dict)
                    and observed_chain == CHAIN_TYPE
                    and observed_genesis == GENESIS_HASH
                    and chain_info.get("initialblockdownload") is False
                    and type(chain_info.get("blocks")) is int
                    and type(chain_info.get("headers")) is int
                    and chain_info["blocks"] >= 0
                    and chain_info["blocks"] == chain_info["headers"]
                )
                return True, observed_chain, observed_genesis, synchronized
            except Exception:
                return False, None, None, False

        process_bound_verifier = None
        if callable(rpc_status_verifier):
            default_rpc_status_verifier = rpc_status_verifier
        elif runtime.runtime_profile == C2_NODE1_RUNTIME_PROFILE:
            if (
                core_rpc_transport is not None
                and callable(getattr(core_rpc_transport, "call", None))
            ):
                default_rpc_status_verifier = (
                    lambda: _verified_rpc_status(core_rpc_transport)
                )
            else:
                default_rpc_status_verifier = (
                    lambda: (False, None, None, False)
                )
        else:
            default_rpc_status_verifier = None
            process_bound_verifier = (
                lambda pid, creation_time: _verified_rpc_status(
                    None, pid, creation_time
                )
            )

        controller = WindowsCoreProcessController(
            executable_path=str(runtime.core_executable),
            executable_sha256=executable_sha256,
            executable_size=executable_size,
            testnet_data_dir=str(runtime.datadir),
            core_owner_sid=runtime.core_owner_sid,
            chain=CHAIN_TYPE,
            genesis=GENESIS_HASH,
            native=native_process_boundary,
            startup_timeout_seconds=60.0,
            stop_timeout_seconds=30.0,
            activation_enabled=production_activation_enabled,
            startup_plan=startup_plan,
            require_startup_plan=(
                runtime.runtime_profile != C2_NODE1_RUNTIME_PROFILE
                and execution_role == "core-owner-host"
            ),
            rpc_status_verifier=default_rpc_status_verifier,
            process_bound_rpc_status_verifier=process_bound_verifier,
        )

        def actual_token_sid() -> str:
            return native_identity.current_process_sid()

        broker = ProductionCoreOwnerBroker(
            expected_installation_id=installation_id,
            expected_core_owner_sid=runtime.core_owner_sid,
            expected_miner_reader_sid=runtime.miner_reader_sid,
            process_controller=controller,
            actual_token_sid_verifier=actual_token_sid,
            caller_authorization_verifier=lambda request, connected_client_sid: (
                request.installation_id == installation_id
                and request.operation in (
                    CoreOperation.STATUS,
                    CoreOperation.START,
                    CoreOperation.STOP,
                )
                and (
                    connected_client_sid.casefold()
                    in (
                        runtime.core_owner_sid.casefold(),
                        runtime.miner_reader_sid.casefold(),
                    )
                )
                and (
                    request.operation is CoreOperation.STATUS
                    or connected_client_sid.casefold()
                    == runtime.core_owner_sid.casefold()
                )
            ),
            installation_trust_verifier=lambda request_installation_id: (
                shutdown_expectation is not None
                and shutdown_expectation.core_owner_sid == runtime.core_owner_sid
                and shutdown_expectation.miner_cookie_reader_sid
                == runtime.miner_reader_sid
            ) if runtime.runtime_profile == C2_NODE1_RUNTIME_PROFILE else (
                request_installation_id == installation_id
                and runtime.core_owner_sid != runtime.miner_reader_sid
            ),
            activation_enabled=production_activation_enabled,
        )

        broker_host = WindowsCoreOwnerBrokerHost(
            installation_id=installation_id,
            core_owner_sid=runtime.core_owner_sid,
            miner_reader_sid=runtime.miner_reader_sid,
            broker=broker,
            native_pipe=native_pipe_boundary,
            activation_enabled=production_activation_enabled,
            host_identity_verifier=actual_token_sid,
        )

        lifecycle_expectation = CoreLifecycleExpectation(
            installation_id=installation_id,
            core_owner_sid=runtime.core_owner_sid,
            profile_id=profile_id,
            executable_path=str(runtime.core_executable),
            executable_sha256=executable_sha256,
            executable_size=executable_size,
            command_line_sha256=(
                startup_plan.command_line_sha256
                if startup_plan is not None
                else command_line_sha256
            ),
            chain=CHAIN_TYPE,
            genesis=GENESIS_HASH,
            wallet_name=runtime.wallet_name,
            startup_timeout_seconds=60.0,
            stop_timeout_seconds=30.0,
        )

        def identity_verifies(self, snapshot, expectation):
            if (
                snapshot.owner_sid.casefold()
                != runtime.core_owner_sid.casefold()
                or snapshot.executable_sha256.casefold()
                != executable_sha256.casefold()
            ):
                return False
            try:
                if shutdown_expectation is not None:
                    identity_verifier.assert_current_record()
                return True
            except Exception:
                return False

        core_lifecycle = WindowsCoreLifecycleAdapter(
            lifecycle_expectation,
            broker_host,
            identity_verifier=type(
                "SnapshotIdentityVerifier",
                (),
                {"verify": identity_verifies},
            )(),
            installation_identity_verifier=lambda expectation: (
                expectation.installation_id == installation_id
                and (
                    shutdown_expectation is None
                    or shutdown_expectation.core_owner_sid
                    == runtime.core_owner_sid
                )
            ),
            trust_verifier=lambda expectation: (
                expectation.chain == CHAIN_TYPE
                and expectation.genesis == GENESIS_HASH
                and (
                    shutdown_expectation is None
                    or (
                        shutdown_expectation.chain == CHAIN_TYPE
                        and shutdown_expectation.core_owner_sid
                        == runtime.core_owner_sid
                        and shutdown_expectation.miner_cookie_reader_sid
                        == runtime.miner_reader_sid
                    )
                )
            ),
            authorization_verifier=lambda permit: (
                permit.installation_id == installation_id
                and permit.action in (
                    CoreLifecycleAction.START,
                    CoreLifecycleAction.STOP,
                )
            ),
        )

        if wallet_rpc_transport is None:
            if wallet_rpc_live_client is not None:
                if (
                    runtime.runtime_profile == C2_NODE1_RUNTIME_PROFILE
                    or not production_activation_enabled
                ):
                    wallet_rpc_transport = LiveWalletRpcTransport(
                        wallet_rpc_live_client
                    )
                else:
                    raise WindowsRuntimeProviderError(
                        "standard independent wallet RPC must use the CoreOwner transport"
                    )
            else:
                if production_activation_enabled:
                    if runtime.runtime_profile == C2_NODE1_RUNTIME_PROFILE:
                        raise WindowsRuntimeProviderError(
                            "C2 wallet RPC transport is unavailable"
                        )
                    if execution_role == "miner-reader":
                        class UnavailableMinerReaderWalletTransport:
                            def call(
                                self,
                                method,
                                params=None,
                                *,
                                wallet=False,
                                timeout_seconds=10.0,
                            ):
                                raise WalletRpcFailure(
                                    "MinerReader must use the owner broker host"
                                )
                        wallet_rpc_transport = (
                            UnavailableMinerReaderWalletTransport()
                        )
                    else:
                        if startup_plan is None:
                            raise WindowsRuntimeProviderError(
                                "CoreOwner wallet RPC startup identity is unavailable"
                            )
                        from wallet.windows_wallet_rpc import (
                            CoreOwnerWalletRpcTransport,
                        )
                        wallet_rpc_transport = CoreOwnerWalletRpcTransport(
                            runtime,
                            startup_plan.command_line_sha256,
                            protected.core_rpcauth,
                            activation_enabled=True,
                            process_snapshot_provider=(
                                native_process_boundary.snapshot
                            ),
                        )
                else:
                    class UnavailableWalletRpcTransport:
                        def call(
                            self,
                            method,
                            params=None,
                            *,
                            wallet=False,
                            timeout_seconds=10.0,
                        ):
                            raise WalletRpcFailure(
                                "wallet RPC transport is unavailable"
                            )

                    wallet_rpc_transport = UnavailableWalletRpcTransport()

        exposed_core = core_lifecycle

        wallet_rpc = WindowsWalletRpcAdapter(
            runtime.wallet_name,
            wallet_rpc_transport,
            timeout_seconds=10.0,
        )
        wallet_plan = WalletPlan(
            runtime.wallet_name,
            configuration.activation.payout_address,
            backup_required=True,
            ownership_verified=True,
        )
        if wallet_backup_destination is None:
            wallet_backup_destination = str(
                runtime.datadir / "wallet-backups" / "wallet-backup.dat"
            )
        if not isinstance(wallet_backup_destination, str):
            raise WindowsRuntimeProviderError(
                "wallet backup destination is invalid"
            )
        wallet = WindowsWalletLifecycleAdapter(
            wallet_plan,
            backup_destination=wallet_backup_destination,
            core=exposed_core,
            rpc=wallet_rpc,
            creation_authorization_verifier=lambda authorization: (
                authorization.wallet_name == runtime.wallet_name
                and bool(authorization.authorization_id)
            ),
        )
        exposed_wallet = wallet
        wallet_authorization = WalletCreationAuthorization(
            runtime.wallet_name,
            "installation-" + installation_id,
        )
        core_start_permit = CoreOperationPermit(
            CoreLifecycleAction.START,
            installation_id,
            "installation-" + installation_id,
        )

        broker_host.configure_wallet_host(
            wallet,
            wallet_authorization,
            wallet_name=runtime.wallet_name,
            payout_address=configuration.activation.payout_address,
        )
        if execution_role == "core-owner-host":
            from core.core_lifecycle_contract import SynchronizationPolicy
            broker_host.configure_owner_lifecycle(
                core_lifecycle,
                SynchronizationPolicy(),
            )
        if production_activation_enabled:
            if execution_role == "core-owner-host":
                if runtime.runtime_profile == C2_NODE1_RUNTIME_PROFILE:
                    pass
                elif not callable(getattr(broker_host, "start_server", None)):
                    raise WindowsRuntimeProviderError(
                        "CoreOwner host server is unavailable"
                    )
            elif runtime.runtime_profile != C2_NODE1_RUNTIME_PROFILE:
                # The MinerReader process connects to the separate owner host.
                # It must never create the owner pipe server or substitute
                # owner-local lifecycle objects.
                pass

        def verify_rpc_credentials() -> bool:
            if shutdown_expectation is None:
                return production_activation_enabled
            if not callable(getattr(identity_verifier, "assert_current_record", None)):
                return False
            try:
                identity_verifier.assert_current_record()
                return production_activation_enabled
            except Exception:
                return False

        def verify_mining_prerequisites() -> bool:
            status = exposed_core.status()
            backend_state.set_core_ready(
                status.ready_for_mining
            )
            backend_state.set_synchronized(
                status.synchronized
            )
            return bool(status.ready_for_mining)

        backend_state = (
            backend_state_store
            if type(backend_state_store) is MiningBackendStateStore
            else MiningBackendStateStore()
        )
        if production_activation_enabled:
            backend_state.set_preparing("Production activation requested")
        backend_status = MiningBackendStatusProvider(
            backend_state.snapshot,
            backend_state,
        )

        def configure_verified_payout(address: str) -> bool:
            if not isinstance(address, str) or not address:
                return False
            try:
                object.__setattr__(
                    configuration.activation,
                    "payout_address",
                    address,
                )
            except Exception:
                return False
            backend_state.set_wallet_ready(True, address)
            return True

        exposed_core = core_lifecycle
        host_launcher = None
        if (
            execution_role == "miner-reader"
            and runtime.runtime_profile != C2_NODE1_RUNTIME_PROFILE
        ):
            from core.windows_broker_host import (
                MinerReaderBrokerClient,
                MinerReaderCoreLifecycle,
                MinerReaderWalletLifecycle,
            )
            miner_reader_client = MinerReaderBrokerClient(
                broker_host.pipe_client,
                installation_id,
                runtime.miner_reader_sid,
                clock=time.monotonic,
                timeout_seconds=5.0,
            )
            exposed_core = MinerReaderCoreLifecycle(
                miner_reader_client,
                lifecycle_expectation,
            )
            exposed_wallet = MinerReaderWalletLifecycle(
                miner_reader_client,
                runtime.wallet_name,
            )
            if production_activation_enabled:
                from provisioning.native_payload_installer import (
                    core_owner_service_configuration_path,
                )

                service_binary = (
                    PureWindowsPath(str(runtime.runtime_root))
                    / "python-runtime"
                    / "python.exe"
                )
                installation_profile = installation_profile_for_runtime(
                    runtime.runtime_root
                )
                if installation_profile is None:
                    raise WindowsRuntimeProviderError(
                        "CoreOwner runtime has no approved installation profile"
                    )
                service_contract = CoreOwnerHostLaunchContract(
                    installation_id=installation_id,
                    core_owner_sid=runtime.core_owner_sid,
                    miner_reader_sid=runtime.miner_reader_sid,
                    rpc_port=runtime.rpc_port,
                    executable_path=str(service_binary),
                    config_path=core_owner_service_configuration_path(
                        installation_id,
                        runtime_root=runtime.runtime_root,
                    ),
                    service_account=(
                        installation_profile.core_owner_account
                    ),
                    profile_id=installation_profile.profile_id,
                )
                native_service = (
                    Win32HostServiceBoundary()
                    if native_service_boundary is None
                    else native_service_boundary
                )

                def authenticated_host_status():
                    response = miner_reader_client.status()
                    snapshot = response.get("snapshot")
                    return (
                        response.get("operation") == "status"
                        and type(snapshot) is dict
                        and snapshot.get("state") in ("absent", "running")
                    )

                host_launcher = CoreOwnerHostLauncher(
                    service_contract,
                    native_service,
                    readiness_probe=authenticated_host_status,
                )

        return ManagedLifecycleDependencies(
            verify_installation_identity=lambda: (
                runtime.core_owner_sid != runtime.miner_reader_sid
                and (
                    shutdown_expectation is None
                    or (
                        shutdown_expectation.core_owner_sid
                        == runtime.core_owner_sid
                        and shutdown_expectation.miner_cookie_reader_sid
                        == runtime.miner_reader_sid
                        and shutdown_expectation.rpc_port == runtime.rpc_port
                    )
                )
            ),
            verify_c2_trust=lambda: (
                shutdown_expectation is None
                or (
                    shutdown_expectation.chain == CHAIN_TYPE
                    and shutdown_expectation.rpc_host == "127.0.0.1"
                )
            ),
            core=exposed_core,
            core_start_permit=core_start_permit,
            wallet=exposed_wallet,
            wallet_creation_authorization=wallet_authorization,
            wallet_name=runtime.wallet_name,
            payout_address=configuration.activation.payout_address,
            verify_rpc_credentials=verify_rpc_credentials,
            verify_mining_prerequisites=verify_mining_prerequisites,
            broker_client=broker_host.pipe_client,
            broker_host=broker_host,
            backend_status=backend_status,
            configure_verified_payout=configure_verified_payout,
            host_launcher=host_launcher,
            automatic_wallet_preparation=(
                configuration.automatic_wallet_preparation
            ),
        )

    @staticmethod
    def _validate_rpc_credential_file(credential_path: Path) -> None:
        windows_path = PureWindowsPath(str(credential_path))
        if (
            not credential_path.is_absolute()
            or not windows_path.is_absolute()
            or ".." in windows_path.parts
            or windows_path.drive.startswith("\\\\")
        ):
            raise WindowsRuntimeProviderError(
                "dedicated MinerReader RPC credential path is invalid"
            )
        try:
            info = credential_path.lstat()
        except FileNotFoundError:
            raise WindowsRuntimeProviderError(
                "dedicated MinerReader RPC credentials are missing; provision "
                "the C2 credential file and its reviewed ACL before starting"
            ) from None
        except OSError:
            raise WindowsRuntimeProviderError(
                "dedicated MinerReader RPC credentials are unavailable"
            ) from None
        if (
            not stat.S_ISREG(info.st_mode)
            or bool(getattr(info, "st_file_attributes", 0) & 0x400)
            or info.st_nlink != 1
            or not 1 <= info.st_size <= 1024
        ):
            raise WindowsRuntimeProviderError(
                "dedicated MinerReader RPC credential file is not a safe regular file"
            )

    @staticmethod
    def _parse_independent_configuration(
        document: object,
        *,
        config_path: str | None = None,
        allow_protected_runtime_root: str | None = None,
    ) -> IndependentMinerConfiguration:
        auto_fields = _CONFIG_FIELDS | {"automatic_wallet_preparation"}
        hp_fields = _HP_TRIAL_02_CONFIG_FIELDS
        hp_auto_fields = hp_fields | {"automatic_wallet_preparation"}
        if type(document) is not dict or set(document) not in (
            _CONFIG_FIELDS,
            auto_fields,
            hp_fields,
            hp_auto_fields,
        ):
            raise WindowsRuntimeProviderError("configuration fields are incomplete or unsupported")
        automatic_wallet_preparation = document.get(
            "automatic_wallet_preparation",
            False,
        )
        if (
            type(automatic_wallet_preparation) is not bool
            or (
                automatic_wallet_preparation
                and (
                    allow_protected_runtime_root is None
                    or document["payout_address"] != ""
                )
            )
        ):
            raise WindowsRuntimeProviderError(
                "automatic payout preparation is not valid for this configuration"
            )
        if (
            type(document["schema_version"]) is not int
            or document["schema_version"] != 1
            or document["network"] != CHAIN_TYPE
            or document["rpc_host"] != "127.0.0.1"
        ):
            raise WindowsRuntimeProviderError("configuration network or schema is unsupported")
        if (
            type(document["runtime_root"]) is not str
            or type(document["core_owner_sid"]) is not str
            or type(document["miner_reader_sid"]) is not str
            or type(document["wallet_name"]) is not str
            or type(document["payout_address"]) is not str
            or type(document["rpc_port"]) is not int
            or type(document["peers"]) is not list
            or any(type(peer) is not str for peer in document["peers"])
            or type(document["max_attempts"]) is not int
            or type(document["max_runtime_seconds"]) not in (int, float)
        ):
            raise WindowsRuntimeProviderError("configuration field types are invalid")

        runtime_root = document["runtime_root"]
        selected_profile = installation_profile_for_runtime(runtime_root)
        has_profile_fields = (
            "profile_id" in document or "p2p_port" in document
        )
        if allow_protected_runtime_root is None:
            _reject_protected_path(Path(runtime_root))
            if has_profile_fields:
                raise WindowsRuntimeProviderError(
                    "profile fields are reserved for protected installer profiles"
                )
        else:
            if (
                selected_profile is None
                or allow_protected_runtime_root
                    != selected_profile.runtime_root
                or runtime_root != selected_profile.runtime_root
            ):
                raise WindowsRuntimeProviderError(
                    "protected runtime root is not an approved installer profile"
                )
        if (
            (selected_profile == HP_TRIAL_02_PROFILE)
            != has_profile_fields
        ):
            raise WindowsRuntimeProviderError(
                "isolated profile identity fields are incomplete"
            )
        if selected_profile == HP_TRIAL_02_PROFILE and (
            document["profile_id"] != selected_profile.profile_id
            or type(document["p2p_port"]) is not int
            or document["p2p_port"] != selected_profile.p2p_port
        ):
            raise WindowsRuntimeProviderError(
                "isolated profile identity does not match its approved values"
            )
        p2p_port = (
            selected_profile.p2p_port
            if selected_profile is not None
            else 39733
        )
        peer_endpoints = tuple(document["peers"])
        try:
            PublicMinerConfig(
                runtime_root=runtime_root,
                core_owner_sid=document["core_owner_sid"],
                miner_reader_sid=document["miner_reader_sid"],
                wallet_name=document["wallet_name"],
                payout_address=document["payout_address"],
                rpc_port=document["rpc_port"],
                peers=peer_endpoints,
                p2p_port=p2p_port,
                profile_id=(
                    selected_profile.profile_id
                    if selected_profile == HP_TRIAL_02_PROFILE
                    else None
                ),
                core_owner_account=(
                    selected_profile.core_owner_account
                    if selected_profile is not None
                    else "VAQYRON-CoreOwner"
                ),
                miner_reader_account=(
                    selected_profile.miner_reader_account
                    if selected_profile is not None
                    else "VAQYRON-MinerReader"
                ),
                max_attempts=document["max_attempts"],
                max_runtime_seconds=document["max_runtime_seconds"],
                automatic_wallet_preparation=automatic_wallet_preparation,
            )
            runtime = IndependentRuntimeConfig(
                runtime_root,
                document["core_owner_sid"],
                document["miner_reader_sid"],
                document["wallet_name"],
                document["rpc_port"],
                (
                    (
                        HP_TRIAL_02_RUNTIME_PROFILE
                        if selected_profile == HP_TRIAL_02_PROFILE
                        else INSTALLER_RUNTIME_PROFILE
                    )
                    if allow_protected_runtime_root is not None
                    else STANDARD_RUNTIME_PROFILE
                ),
                p2p_port,
            )
            activation = IndependentActivation(
                runtime,
                document["payout_address"],
                document["max_attempts"],
                document["max_runtime_seconds"],
            )
            peers = ApprovedTestnetPeerConfig.from_strings(
                CHAIN_TYPE,
                peer_endpoints,
                p2p_port=p2p_port,
            )
        except (TypeError, ValueError):
            raise WindowsRuntimeProviderError(
                "independent TESTNET configuration is invalid"
            ) from None
        return IndependentMinerConfiguration(
            runtime,
            activation,
            peers,
            config_path,
            automatic_wallet_preparation,
        )

    @staticmethod
    def _parse_c2_node1_configuration(
        document: object,
        *,
        config_path: str | None = None,
    ) -> IndependentMinerConfiguration:
        if type(document) is not dict or set(document) != _C2_CONFIG_FIELDS:
            raise WindowsRuntimeProviderError(
                "C2 configuration fields are incomplete or unsupported"
            )
        if (
            type(document["schema_version"]) is not int
            or document["schema_version"] != 1
            or document["mode"] != C2_NODE1_RUNTIME_PROFILE
            or document["network"] != CHAIN_TYPE
            or document["genesis"] != GENESIS_HASH
            or document["rpc_host"] != "127.0.0.1"
            or type(document["rpc_port"]) is not int
            or document["rpc_port"] != 39732
        ):
            raise WindowsRuntimeProviderError(
                "C2 profile, network, genesis, or RPC endpoint is unsupported"
            )
        if (
            type(document["wallet_name"]) is not str
            or type(document["payout_address"]) is not str
            or type(document["peers"]) is not list
            or any(type(peer) is not str for peer in document["peers"])
            or type(document["max_attempts"]) is not int
            or type(document["max_runtime_seconds"]) not in (int, float)
        ):
            raise WindowsRuntimeProviderError("C2 configuration field types are invalid")
        if not document["payout_address"]:
            raise WindowsRuntimeProviderError(
                "C2 payout address must be explicitly configured"
            )
        if (
            not 1 <= document["max_attempts"] <= 4096
            or not 0 < float(document["max_runtime_seconds"]) <= 30
        ):
            raise WindowsRuntimeProviderError("C2 mining budget is outside its safe bounds")

        try:
            runtime = IndependentRuntimeConfig(
                C2_RUNTIME_ROOT,
                C2_CORE_OWNER_SID,
                C2_MINER_READER_SID,
                document["wallet_name"],
                document["rpc_port"],
                C2_NODE1_RUNTIME_PROFILE,
            )
            activation = IndependentActivation(
                runtime,
                document["payout_address"],
                document["max_attempts"],
                document["max_runtime_seconds"],
            )
            peers = ApprovedTestnetPeerConfig.from_strings(
                CHAIN_TYPE,
                tuple(document["peers"]),
            )
        except (TypeError, ValueError):
            raise WindowsRuntimeProviderError(
                "C2 TESTNET wallet, payout, runtime, or peer configuration is invalid"
            ) from None
        return IndependentMinerConfiguration(
            runtime,
            activation,
            peers,
            config_path,
        )

    def verify_activation(self) -> LauncherRuntimeConfiguration:
        raise WindowsRuntimeProviderError(
            "trusted TESTNET runtime activation is not provisioned"
        )
