from __future__ import annotations

import threading
import re
from dataclasses import dataclass
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import PureWindowsPath


INSTALLER_CONTAINER_ROOT = r"C:\ProgramData"
INSTALLER_PARENT_ROOT = (
    INSTALLER_CONTAINER_ROOT + r"\VAQYRON-PUBLIC-INSTALLER"
)
TRIAL_RUNTIME_ROOT = (
    INSTALLER_PARENT_ROOT + r"\VAQYRON-PUBLIC-TRIAL"
)

_ACTIVE_GATE_NAMES = frozenset({
    "hybrid_directory_creation",
    "hybrid_journal_persistence",
    "hybrid_journal_creation",
    "hybrid_rollback_lock_creation",
    "hybrid_rollback_journal_staging_creation",
    "hybrid_config_persistence",
    "hybrid_credential_persistence",
    "hybrid_local_key_creation",
    "hybrid_local_signing",
    "hybrid_backup_lock_creation",
    "hybrid_backup_lock_verification",
    "hybrid_backup_transaction",
    "hybrid_rpc_transaction",
    "hybrid_msi_provisioning",
    "hybrid_msi_rollback",
    "native_payload_install",
    "native_sequence_execution",
    "native_root_transaction",
    "native_password_directory_integration",
    "native_root_acl_finalization",
    "native_installer_orchestration",
    "acl_mutation",
    "runtime_root_creation",
    "installer_parent_creation",
    "password_directory_creation",
    "password_file_creation",
    "password_file_mutation",
    "password_record_open",
    "payload_creation",
    "payload_mutation",
    "payload_migration",
    "account_transaction",
    "password_transaction",
    "rpc_transaction",
    "account_mutation",
    "dpapi_persistence",
    "dpapi_retrieval",
})

_TRIAL_CAPABILITY = object()
_ACTIVE_TRIAL: ContextVar[object | None] = ContextVar(
    "vaqyron_authorized_native_trial",
    default=None,
)
_HYBRID_GATE_CAPABILITY = object()
_ACTIVE_HYBRID_GATES: ContextVar[
    tuple[object, frozenset[str], object] | None
] = ContextVar(
    "vaqyron_authenticated_hybrid_native_gates",
    default=None,
)
_TRIAL_LOCK = threading.Lock()
_SYSTEM_SID = "S-1-5-18"


class NativeTrialActivationError(RuntimeError):
    pass


@dataclass(frozen=True)
class AuthenticatedInstallationRoute:
    kind: str
    runtime_root: str
    journal_path: str
    journal_sha256: str
    parent_identity: tuple[int, str]
    runtime_identity: tuple[int, str] | None
    account_sids: tuple[tuple[str, str], ...]
    profile_id: str = "PUBLIC-TRIAL"

    def __post_init__(self):
        from provisioning.installation_profiles import (
            PUBLIC_TRIAL_PROFILE,
            resolve_installation_profile,
        )

        try:
            profile = resolve_installation_profile(self.profile_id)
        except ValueError as exc:
            raise NativeTrialActivationError(
                "authenticated installation profile is invalid"
            ) from exc
        allowed_journals = {profile.journal_path.casefold()}
        if profile == PUBLIC_TRIAL_PROFILE:
            allowed_journals.add(
                (
                    profile.installer_parent
                    + r"\installation-state.attempt7.json"
                ).casefold()
            )
        if (
            self.kind not in ("fresh", "interrupted", "committed")
            or self.runtime_root.casefold() != profile.runtime_root.casefold()
            or self.journal_path.casefold() not in allowed_journals
            or not re.fullmatch(r"[0-9A-F]{64}", self.journal_sha256)
            or type(self.parent_identity) is not tuple
            or len(self.parent_identity) != 2
            or type(self.parent_identity[0]) is not int
            or type(self.parent_identity[1]) is not str
            or not re.fullmatch(r"[0-9a-f]{32}", self.parent_identity[1])
            or (
                self.runtime_identity is not None
                and (
                    type(self.runtime_identity) is not tuple
                    or len(self.runtime_identity) != 2
                    or type(self.runtime_identity[0]) is not int
                    or type(self.runtime_identity[1]) is not str
                    or not re.fullmatch(
                        r"[0-9a-f]{32}", self.runtime_identity[1]
                    )
                )
            )
        ):
            raise NativeTrialActivationError(
                "authenticated installation route is malformed"
            )


def native_gate_enabled(name: str, configured: object) -> bool:
    if name not in _ACTIVE_GATE_NAMES:
        raise NativeTrialActivationError(
            "unregistered native mutation gate"
        )
    if type(configured) is not bool or configured is not False:
        return False
    active_hybrid = _ACTIVE_HYBRID_GATES.get()
    return (
        (_ACTIVE_TRIAL.get() is _TRIAL_CAPABILITY and not name.startswith("hybrid_"))
        or (
            active_hybrid is not None
            and active_hybrid[0] is _HYBRID_GATE_CAPABILITY
            and name in active_hybrid[1]
        )
    )


@dataclass(frozen=True)
class IsolatedPayloadAclTestEvidence:
    sandbox: str
    owner_sid: str
    allowed_paths: frozenset[str]


@contextmanager
def authenticated_isolated_payload_acl_gates(
    authorization,
    *,
    sandbox: str,
    owner_sid: str,
    allowed_paths,
):
    from tests.native_test_authorization import (
        TestAuthorizationError,
        require_verified_testnet_authorization,
    )

    if (
        type(sandbox) is not str
        or type(owner_sid) is not str
        or owner_sid != _SYSTEM_SID
        or type(allowed_paths) is not tuple
        or not allowed_paths
        or any(type(path) is not str for path in allowed_paths)
    ):
        raise NativeTrialActivationError(
            "isolated payload ACL authorization is invalid"
        )
    try:
        require_verified_testnet_authorization(
            authorization,
            component="payload-security",
            sandbox=sandbox,
            owner_sid=owner_sid,
        )
        sandbox_path = PureWindowsPath(sandbox)
        if (
            not sandbox_path.is_absolute()
            or str(sandbox_path) != sandbox
            or ".." in sandbox_path.parts
        ):
            raise NativeTrialActivationError(
                "isolated payload sandbox path is not canonical"
            )
        normalized_paths = set()
        for path in allowed_paths:
            target = PureWindowsPath(path)
            if (
                not target.is_absolute()
                or str(target) != path
                or ".." in target.parts
                or tuple(
                    part.casefold() for part in target.parts[:len(sandbox_path.parts)]
                ) != tuple(part.casefold() for part in sandbox_path.parts)
                or len(target.parts) <= len(sandbox_path.parts)
            ):
                raise NativeTrialActivationError(
                    "isolated payload ACL target escapes the sandbox"
                )
            normalized_paths.add(str(target).casefold())
        authorized_paths = {
            resource.locator.casefold()
            for _, resource in authorization.resource_identities
            if resource.component == "payload-security"
        }
        if (
            len(normalized_paths) != len(allowed_paths)
            or not normalized_paths.issubset(authorized_paths)
        ):
            raise NativeTrialActivationError(
                "isolated payload ACL targets are not signed"
            )
    except TestAuthorizationError as exc:
        raise NativeTrialActivationError(
            "verified isolated TESTNET authorization is required"
        ) from exc

    current = _ACTIVE_HYBRID_GATES.get()
    if current is not None:
        raise NativeTrialActivationError(
            "another authenticated native context is active"
        )
    evidence = IsolatedPayloadAclTestEvidence(
        sandbox=sandbox,
        owner_sid=owner_sid,
        allowed_paths=frozenset(normalized_paths),
    )
    token = _ACTIVE_HYBRID_GATES.set((
        _HYBRID_GATE_CAPABILITY,
        frozenset({"acl_mutation"}),
        evidence,
    ))
    try:
        yield evidence
    finally:
        _ACTIVE_HYBRID_GATES.reset(token)


def require_active_payload_acl_test_target(path: str) -> None:
    active = _ACTIVE_HYBRID_GATES.get()
    if (
        active is None
        or active[0] is not _HYBRID_GATE_CAPABILITY
        or type(active[2]) is not IsolatedPayloadAclTestEvidence
    ):
        return
    value = path
    if value.startswith("\\\\?\\"):
        value = value[4:]
    target = PureWindowsPath(value)
    if (
        not target.is_absolute()
        or str(target).casefold() not in active[2].allowed_paths
    ):
        raise NativeTrialActivationError(
            "native payload ACL handle is outside the signed test inventory"
        )


def require_active_hybrid_authorization(
    authorization_receipt,
    configuration,
    operation: str,
):
    active = _ACTIVE_HYBRID_GATES.get()
    if (
        type(active) is not tuple
        or len(active) != 3
        or active[0] is not _HYBRID_GATE_CAPABILITY
        or type(operation) is not str
        or not operation
    ):
        raise NativeTrialActivationError(
            "Authenticated Hybrid execution context is required"
        )

    evidence = active[2]
    from installer.hybrid_activation_gate import (
        require_verified_activation,
    )

    evidence = require_verified_activation(evidence)
    if (
        evidence.receipt is not authorization_receipt
        or evidence.configuration is not configuration
        or evidence.receipt.operation != operation
    ):
        raise NativeTrialActivationError(
            "Native authorization does not match the active transaction"
        )
    return evidence


@contextmanager
def authenticated_hybrid_native_gates(evidence, names):
    from installer.hybrid_activation_gate import (
        require_verified_activation,
    )

    evidence = require_verified_activation(evidence)
    rollback = evidence.receipt.operation == "rollback"
    if (
        evidence.receipt.operation not in {
            "provision",
            "repair",
            "upgrade",
            "rollback",
        }
        or evidence.operation != ("rollback" if rollback else "directory")
        or evidence.canonical_target
            != str(evidence.configuration.storage.state_root)
        or type(names) is not frozenset
        or not names
        or not names.issubset(_ACTIVE_GATE_NAMES)
        or (
            rollback
            and not names.issubset(frozenset({
                "hybrid_journal_persistence",
                "hybrid_rollback_lock_creation",
                "hybrid_rollback_journal_staging_creation",
                "password_file_mutation",
                "acl_mutation",
                "payload_migration",
                "hybrid_msi_rollback",
            }))
        )
    ):
        raise NativeTrialActivationError(
            "authenticated Hybrid native operation scope is invalid"
        )

    token = _ACTIVE_HYBRID_GATES.set(
        (_HYBRID_GATE_CAPABILITY, names, evidence)
    )
    try:
        yield
    finally:
        _ACTIVE_HYBRID_GATES.reset(token)


_WALLET_BACKUP_SERVICE_GATES = frozenset({
    "hybrid_backup_transaction",
})


def _require_verified_wallet_backup_service_evidence(evidence):
    from installer.hybrid_activation_gate import (
        HybridActivationGateError,
        VerifiedHybridServiceActivationEvidence,
        require_verified_activation,
    )

    try:
        evidence = require_verified_activation(evidence)
    except HybridActivationGateError as exc:
        raise NativeTrialActivationError(
            "Verified wallet backup service activation is required"
        ) from exc

    from config.hybrid_runtime import HybridRuntimeConfiguration
    from wallet.hybrid_wallet_backup_policy import wallet_backup_base

    if (
        type(evidence) is not VerifiedHybridServiceActivationEvidence
        or type(evidence.configuration) is not HybridRuntimeConfiguration
        or evidence.configuration.network.name != "testnet"
        or evidence.operation != "wallet-backup"
        or evidence.canonical_target.casefold()
        != wallet_backup_base(evidence.configuration).casefold()
    ):
        raise NativeTrialActivationError(
            "Verified wallet backup service activation is out of scope"
        )
    return evidence


@contextmanager
def authenticated_hybrid_wallet_backup_gate(evidence):
    if (
        _ACTIVE_HYBRID_GATES.get() is not None
        or _ACTIVE_TRIAL.get() is not None
    ):
        raise NativeTrialActivationError(
            "Nested native execution contexts are not authorized"
        )

    evidence = _require_verified_wallet_backup_service_evidence(evidence)
    token = _ACTIVE_HYBRID_GATES.set((
        _HYBRID_GATE_CAPABILITY,
        _WALLET_BACKUP_SERVICE_GATES,
        evidence,
    ))
    try:
        yield evidence
    finally:
        _ACTIVE_HYBRID_GATES.reset(token)


def require_active_hybrid_wallet_backup_gate(evidence):
    active = _ACTIVE_HYBRID_GATES.get()
    if (
        type(active) is not tuple
        or len(active) != 3
        or active[0] is not _HYBRID_GATE_CAPABILITY
        or active[1] != _WALLET_BACKUP_SERVICE_GATES
        or active[2] is not evidence
    ):
        raise NativeTrialActivationError(
            "Authenticated wallet backup transaction scope is required"
        )
    return _require_verified_wallet_backup_service_evidence(evidence)


def native_trial_gate_configuration(
    *,
    account_adapter=None,
    password_store=None,
    profile_id: str = "PUBLIC-TRIAL",
) -> dict[str, object]:
    from provisioning import (
        account_provisioning,
        acl_policy,
        native_payload_installer,
        rpc_credentials,
    )
    from provisioning.account_provisioning import RealWindowsAccountAdapter
    from provisioning.password_storage import WindowsDpapiPasswordStorage
    from provisioning.installation_profiles import resolve_installation_profile

    profile = resolve_installation_profile(profile_id)
    api_type = acl_policy._WindowsNativeApi
    if account_adapter is None:
        account_adapter = RealWindowsAccountAdapter()
    if password_store is None:
        password_store = WindowsDpapiPasswordStorage(
            profile.runtime_root
            + r"\installation-state\protected-passwords"
        )
    values = {
        "native_payload_install":
            native_payload_installer._NATIVE_PAYLOAD_INSTALL_ENABLED,
        "native_sequence_execution":
            native_payload_installer._NATIVE_SEQUENCE_EXECUTION_ENABLED,
        "native_root_transaction":
            native_payload_installer._NATIVE_ROOT_TRANSACTION_ENABLED,
        "native_password_directory_integration":
            native_payload_installer
            ._NATIVE_PASSWORD_DIRECTORY_INTEGRATION_ENABLED,
        "native_root_acl_finalization":
            native_payload_installer._NATIVE_ROOT_ACL_FINALIZATION_ENABLED,
        "native_installer_orchestration":
            native_payload_installer._NATIVE_INSTALLER_ORCHESTRATION_ENABLED,
        "acl_mutation": acl_policy._NATIVE_MUTATION_ENABLED,
        "runtime_root_creation":
            api_type._NATIVE_RUNTIME_ROOT_CREATION_ENABLED,
        "installer_parent_creation":
            api_type._INSTALLER_PARENT_CREATION_ENABLED,
        "password_directory_creation":
            api_type._PASSWORD_DIRECTORY_CREATION_ENABLED,
        "password_file_creation": api_type._PASSWORD_FILE_CREATION_ENABLED,
        "password_file_mutation": api_type._PASSWORD_FILE_MUTATION_ENABLED,
        "password_record_open": api_type._PASSWORD_RECORD_OPEN_ENABLED,
        "payload_creation": api_type._PAYLOAD_CREATION_ENABLED,
        "payload_mutation": api_type._PAYLOAD_MUTATION_ENABLED,
        "payload_migration": api_type._PAYLOAD_MIGRATION_ENABLED,
        "account_transaction":
            account_provisioning._NATIVE_ACCOUNT_TRANSACTION_ENABLED,
        "password_transaction":
            account_provisioning._NATIVE_PASSWORD_TRANSACTION_ENABLED,
        "rpc_transaction": rpc_credentials._NATIVE_RPC_TRANSACTION_ENABLED,
        "account_mutation": (
            getattr(account_adapter, "allow_real_mutation", None)
        ),
        "dpapi_persistence": (
            getattr(password_store, "native_persistence_enabled", None)
        ),
        "dpapi_retrieval": (
            getattr(password_store, "native_retrieval_enabled", None)
        ),
        "legacy_credential_creation":
            acl_policy._NATIVE_CREDENTIAL_CREATION_ENABLED,
        "legacy_credential_mutation":
            acl_policy._NATIVE_CREDENTIAL_MUTATION_ENABLED,
        "password_record_delete": api_type._PASSWORD_RECORD_DELETE_ENABLED,
        "dpapi_removal": (
            getattr(password_store, "native_removal_enabled", None)
        ),
    }
    return values


def require_default_disabled_native_gates(
    *,
    account_adapter=None,
    password_store=None,
    profile_id: str = "PUBLIC-TRIAL",
) -> dict[str, object]:
    values = native_trial_gate_configuration(
        account_adapter=account_adapter,
        password_store=password_store,
        profile_id=profile_id,
    )
    if any(type(value) is not bool or value is not False for value in values.values()):
        raise NativeTrialActivationError(
            "native mutation gates are not in their disabled default state"
        )
    return values


def _validate_preflight_result(
    result,
    profile_id: str = "PUBLIC-TRIAL",
) -> None:
    from provisioning.installation_profiles import resolve_installation_profile

    profile = resolve_installation_profile(profile_id)
    if (
        getattr(result, "runtime_root", None) != profile.runtime_root
        or getattr(
            getattr(result, "unified_plan", None),
            "runtime_root",
            None,
        ) != profile.runtime_root
        or getattr(result, "administrator", None) is not True
        or getattr(result, "payload_verified", None) is not True
        or getattr(result, "volume_type", None) != "NTFS"
        or type(getattr(result, "available_bytes", None)) is not int
        or result.available_bytes < 10 * 1024 * 1024 * 1024
        or type(getattr(result, "rpc_port", None)) is not int
        or not 1024 <= result.rpc_port <= 65535
        or result.rpc_port in (39732, 39733)
        or getattr(result, "account_collisions", None) != ()
        or getattr(result, "profile_id", None) != profile.profile_id
        or result.rpc_port != profile.rpc_port
        or getattr(result, "p2p_port", None) != profile.p2p_port
        or getattr(result, "accounts", None) != profile.account_names
    ):
        raise NativeTrialActivationError(
            "canonical Windows trial preflight is incomplete"
        )


def _validate_recovery_preflight_result(result, route) -> None:
    from provisioning.installation_profiles import resolve_installation_profile

    if type(route) is not AuthenticatedInstallationRoute or route.kind not in (
        "interrupted",
        "committed",
    ):
        raise NativeTrialActivationError(
            "authenticated existing-installation route is required"
        )
    collisions = getattr(result, "account_collisions", None)
    profile = resolve_installation_profile(route.profile_id)
    if (
        getattr(result, "runtime_root", None) != route.runtime_root
        or getattr(
            getattr(result, "unified_plan", None),
            "runtime_root",
            None,
        ) != route.runtime_root
        or getattr(result, "administrator", None) is not True
        or getattr(result, "payload_verified", None) is not True
        or getattr(result, "volume_type", None) != "NTFS"
        or type(getattr(result, "available_bytes", None)) is not int
        or result.available_bytes < 10 * 1024 * 1024 * 1024
        or type(getattr(result, "rpc_port", None)) is not int
        or not 1024 <= result.rpc_port <= 65535
        or result.rpc_port in (39732, 39733)
        or getattr(result, "profile_id", None) != profile.profile_id
        or result.rpc_port != profile.rpc_port
        or getattr(result, "p2p_port", None) != profile.p2p_port
        or type(collisions) is not tuple
        or set(collisions)
            != {name for name, _ in route.account_sids}
        or tuple(getattr(result, "accounts", ()))
            != profile.account_names
        or (
            (route.runtime_identity is not None)
            != bool(getattr(result, "runtime_exists", False))
        )
    ):
        raise NativeTrialActivationError(
            "authenticated recovery preflight is incomplete"
        )


@contextmanager
def authorized_native_trial(
    preflight_result,
    *,
    explicit_authorization: bool,
    profile_id: str = "PUBLIC-TRIAL",
):
    if explicit_authorization is not True:
        raise NativeTrialActivationError(
            "explicit Windows trial authorization is required"
        )
    _validate_preflight_result(preflight_result, profile_id)
    if _ACTIVE_TRIAL.get() is not None:
        raise NativeTrialActivationError(
            "nested native trial activation is prohibited"
        )
    require_default_disabled_native_gates(profile_id=profile_id)
    from provisioning.native_payload_installer import (
        verify_native_installer_host_prerequisites,
    )
    if verify_native_installer_host_prerequisites() is not True:
        raise NativeTrialActivationError(
            "elevated Windows x64 prerequisites are not satisfied"
        )
    if not _TRIAL_LOCK.acquire(blocking=False):
        raise NativeTrialActivationError(
            "another native trial activation is active"
        )
    token = _ACTIVE_TRIAL.set(_TRIAL_CAPABILITY)
    try:
        yield
    finally:
        try:
            _ACTIVE_TRIAL.reset(token)
        finally:
            _TRIAL_LOCK.release()


@contextmanager
def authorized_native_recovery(
    preflight_result,
    route,
    *,
    explicit_authorization: bool,
):
    if explicit_authorization is not True:
        raise NativeTrialActivationError(
            "explicit Windows recovery authorization is required"
        )
    _validate_recovery_preflight_result(preflight_result, route)
    if _ACTIVE_TRIAL.get() is not None:
        raise NativeTrialActivationError(
            "nested native trial activation is prohibited"
        )
    require_default_disabled_native_gates(
        profile_id=route.profile_id,
    )
    from provisioning.native_payload_installer import (
        verify_native_installer_host_prerequisites,
    )
    if verify_native_installer_host_prerequisites() is not True:
        raise NativeTrialActivationError(
            "elevated Windows x64 prerequisites are not satisfied"
        )
    if not _TRIAL_LOCK.acquire(blocking=False):
        raise NativeTrialActivationError(
            "another native trial activation is active"
        )
    token = _ACTIVE_TRIAL.set(_TRIAL_CAPABILITY)
    try:
        yield
    finally:
        try:
            _ACTIVE_TRIAL.reset(token)
        finally:
            _TRIAL_LOCK.release()


def native_trial_is_active() -> bool:
    return _ACTIVE_TRIAL.get() is _TRIAL_CAPABILITY
