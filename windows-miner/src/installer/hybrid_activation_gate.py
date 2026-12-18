"""Authorization-controlled TESTNET activation boundaries."""

from __future__ import annotations

from pathlib import PureWindowsPath
from dataclasses import dataclass
import hashlib
import os
import secrets
import threading


class HybridActivationGateError(RuntimeError):
    pass


_OPERATIONS = frozenset({
    "directory",
    "journal",
    "provision",
    "repair",
    "upgrade",
    "rollback",
    "uninstall",
    "key-create",
    "sign",
    "config",
    "credential",
    "wallet-backup",
    "core-start",
    "core-stop",
    "miner-start",
    "miner-stop",
})

_RECEIPT_OPERATION_TO_SUBOPERATIONS = {
    "provision": frozenset({
        "directory", "journal", "key-create", "sign", "config",
        "credential", "wallet-backup", "core-start", "core-stop",
        "miner-start", "miner-stop",
    }),
    "repair": frozenset({
        "directory", "journal", "key-create", "sign", "config",
        "credential", "wallet-backup", "core-start", "core-stop",
        "miner-start", "miner-stop",
    }),
    "upgrade": frozenset({
        "directory", "journal", "key-create", "sign", "config",
        "credential", "wallet-backup", "core-start", "core-stop",
        "miner-start", "miner-stop",
    }),
    "rollback": frozenset({"rollback"}),
}


@dataclass(frozen=True, slots=True)
class VerifiedHybridActivationEvidence:
    receipt: object
    configuration: object
    operation: str
    canonical_target: str
    _operation_nonce: str


@dataclass(frozen=True, slots=True)
class VerifiedHybridServiceActivationEvidence:
    authorization_verifier: object
    authorization: object
    pre_start: object
    configuration: object
    operation: str
    canonical_target: str
    _operation_nonce: str


@dataclass(frozen=True, slots=True)
class VerifiedIsolatedTestnetActivationEvidence:
    session: object
    authorization: object
    configuration: object
    authorization_type: str
    operation: str
    component: str
    resource_id: str
    canonical_target: str
    _issue_sequence: int
    _operation_nonce: str


_VERIFIED_ACTIVATION_REGISTRY = {}
_VERIFIED_SERVICE_ACTIVATION_REGISTRY = {}
_VERIFIED_ISOLATED_ACTIVATION_REGISTRY = {}
_ISOLATED_ACTIVATION_SESSIONS = {}
_ISOLATED_OPERATIONS = {
    "service-provision": (
        "provisioning",
        "restricted-service-scm",
        frozenset({"service-core", "service-miner"}),
    ),
    "core-start": (
        "execution",
        "core-native-runtime",
        frozenset({
            "core-executable", "core-config", "core-rpc-config", "core-data",
        }),
    ),
    "core-stop": (
        "execution",
        "core-native-runtime",
        frozenset({
            "core-executable", "core-config", "core-rpc-config", "core-data",
        }),
    ),
    "wallet-create": (
        "execution",
        "rpc-wallet-lifecycle",
        frozenset({"wallet-data", "core-rpc-credential", "rpc-port"}),
    ),
    "wallet-backup": (
        "execution",
        "rpc-wallet-lifecycle",
        frozenset({"wallet-data"}),
    ),
    "rpc-connect": (
        "execution",
        "rpc-wallet-lifecycle",
        frozenset({"core-rpc-credential", "rpc-port"}),
    ),
    "broker-connect": (
        "execution",
        "named-pipe-broker",
        frozenset({"broker-pipe"}),
    ),
    "blockchain-readiness": (
        "execution",
        "testnet-blockchain",
        frozenset({"chain-data", "p2p-port"}),
    ),
    "miner-start": (
        "execution",
        "yespower-miner",
        frozenset({
            "miner-executable", "miner-service-entrypoint", "miner-worker",
            "miner-yespower", "miner-config", "miner-work",
            "miner-rpc-credential",
        }),
    ),
    "miner-stop": (
        "execution",
        "yespower-miner",
        frozenset({
            "miner-executable", "miner-service-entrypoint", "miner-worker",
            "miner-yespower", "miner-config", "miner-work",
            "miner-rpc-credential",
        }),
    ),
    "mining-authorize": (
        "execution",
        "yespower-miner",
        frozenset({"miner-auth-key", "miner-rpc-credential"}),
    ),
    "core-credential-provision": (
        "provisioning",
        "rpc-wallet-lifecycle",
        frozenset({"core-rpc-credential"}),
    ),
    "miner-credential-provision": (
        "provisioning",
        "yespower-miner",
        frozenset({"miner-rpc-credential"}),
    ),
    "core-config-provision": (
        "provisioning",
        "core-native-runtime",
        frozenset({"core-rpc-config"}),
    ),
    "core-credential-recovery": (
        "recovery",
        "rpc-wallet-lifecycle",
        frozenset({"core-rpc-credential"}),
    ),
    "miner-credential-recovery": (
        "recovery",
        "yespower-miner",
        frozenset({"miner-rpc-credential"}),
    ),
    "core-config-recovery": (
        "recovery",
        "core-native-runtime",
        frozenset({"core-rpc-config"}),
    ),
    "recovery": (
        "recovery",
        "native-restart-recovery",
        frozenset({
            "recovery-journal",
            "recovery-backups",
            "recovery-cng-key",
        }),
    ),
}


def _activatee_nonce(receipt, configuration, operation, target):
    material = "\0".join((
        receipt.transaction_id,
        receipt.installation_id,
        receipt.payload_sha256,
        receipt.signature_sha256,
        receipt.network,
        configuration.installation_id,
        operation,
        target.casefold(),
    ))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _canonical_resource_target(configuration, operation, target):
    from installer.hybrid_directory_plan import build_complete_directory_plan
    from installer.hybrid_config_record_policy import build_config_record_plan
    from installer.hybrid_credential_policy import build_protected_credential_plan
    from wallet.hybrid_wallet_backup_policy import wallet_backup_base

    if type(target) is not str:
        raise HybridActivationGateError("Activation target is invalid")
    path = PureWindowsPath(target)
    if not path.is_absolute() or ".." in path.parts:
        raise HybridActivationGateError("Activation target is not canonical")
    canonical = str(path)

    if operation == "directory":
        allowed = {
            item_target for _, item_target, _ in build_complete_directory_plan(
                "testnet",
                configuration.program_files_root,
                configuration.program_data_root,
            )
        }
        if canonical not in allowed:
            raise HybridActivationGateError(
                "Directory target is outside the approved TESTNET plan"
            )
    elif operation == "journal":
        state = str(configuration.storage.data_root / "state")
        if canonical != state:
            raise HybridActivationGateError("Journal target is not canonical")
    elif operation == "rollback":
        state = str(configuration.storage.data_root / "state")
        if canonical != state:
            raise HybridActivationGateError("Rollback target is not canonical")
    elif operation in {"key-create", "sign"}:
        state = str(configuration.storage.data_root / "state")
        if canonical != state:
            raise HybridActivationGateError("CNG target is not canonical")
    elif operation == "config":
        if canonical not in build_config_record_plan(configuration):
            raise HybridActivationGateError("Configuration target is unauthorized")
    elif operation == "credential":
        if canonical not in build_protected_credential_plan(configuration):
            raise HybridActivationGateError("Credential target is unauthorized")
    elif operation == "wallet-backup":
        base = PureWindowsPath(wallet_backup_base(configuration))
        if PureWindowsPath(canonical).parent != base.parent:
            raise HybridActivationGateError("Wallet backup target is unauthorized")
    elif operation in {"core-start", "core-stop"}:
        executable = str(configuration.resources["core_bin"] / "bitcoind.exe")
        config = str(configuration.resources["core_config"] / "vaqyron.conf")
        data = str(configuration.resources["core_data"])
        if canonical not in {executable, config, data}:
            raise HybridActivationGateError("Core target is unauthorized")
    elif operation in {"miner-start", "miner-stop"}:
        worker = str(configuration.resources["miner_bin"] / "vaqyron_mining_worker.dll")
        yespower = str(configuration.resources["miner_bin"] / "vaqyron_yespower_bridge.dll")
        if canonical not in {worker, yespower}:
            raise HybridActivationGateError("Miner target is unauthorized")
    else:
        raise HybridActivationGateError("Unsupported activation target")
    return canonical


def require_verified_activation(evidence):
    if type(evidence) is VerifiedIsolatedTestnetActivationEvidence:
        return _require_verified_isolated_activation(evidence)
    if type(evidence) is VerifiedHybridServiceActivationEvidence:
        return _require_verified_service_activation(evidence)
    if type(evidence) is not VerifiedHybridActivationEvidence:
        raise HybridActivationGateError(
            "Genuine registered activation evidence required"
        )
    nonce = evidence._operation_nonce
    registered = _VERIFIED_ACTIVATION_REGISTRY.get(nonce)
    if (
        type(registered) is not tuple
        or not any(item is evidence for item in registered)
    ):
        raise HybridActivationGateError(
            "Activation evidence was not registered"
        )

    from config.hybrid_runtime import HybridRuntimeConfiguration
    from installer.hybrid_msi_transaction import (
        require_verified_msi_receipt,
        require_verified_msi_operation,
    )
    if type(evidence.configuration) is not HybridRuntimeConfiguration:
        raise HybridActivationGateError("Activation configuration type is invalid")
    if evidence.configuration.network.name != "testnet":
        raise HybridActivationGateError("Activation network is not TESTNET")
    require_verified_msi_receipt(evidence.receipt)
    require_verified_msi_operation(
        evidence.receipt,
        network="testnet",
        installation_id=evidence.configuration.installation_id,
        transaction_id=evidence.receipt.transaction_id,
        operation=evidence.receipt.operation,
        canonical_target=evidence.receipt.canonical_target,
    )
    permitted = _RECEIPT_OPERATION_TO_SUBOPERATIONS.get(
        evidence.receipt.operation,
        frozenset(),
    )
    if evidence.operation not in permitted:
        raise HybridActivationGateError(
            "Receipt does not authorize the requested suboperation"
        )
    canonical = _canonical_resource_target(
        evidence.configuration,
        evidence.operation,
        evidence.canonical_target,
    )
    if canonical != evidence.canonical_target:
        raise HybridActivationGateError("Activation target binding changed")
    if nonce != _activatee_nonce(
        evidence.receipt,
        evidence.configuration,
        evidence.operation,
        evidence.canonical_target,
    ):
        raise HybridActivationGateError("Activation evidence binding changed")
    if evidence.receipt.installation_id != evidence.configuration.installation_id:
        raise HybridActivationGateError("Activation installation identity mismatch")
    return evidence


class IsolatedTestnetActivationSession:
    def __init__(
        self,
        configuration,
        authorization_type: str,
        authorization,
        ledger,
        session_nonce: str,
    ) -> None:
        self.configuration = configuration
        self.authorization_type = authorization_type
        self.authorization = authorization
        self.ledger = ledger
        self._session_nonce = session_nonce
        self._closed = False
        self._issued_bindings = set()
        self._issued_scopes = set()
        self._issue_lock = threading.Lock()
        self._issue_sequence = 0

    def issue(self, operation: str, target: str):
        if (
            self._closed
            or _ISOLATED_ACTIVATION_SESSIONS.get(self._session_nonce)
            is not self
        ):
            raise HybridActivationGateError(
                "Isolated TESTNET activation session is closed"
            )
        policy = _ISOLATED_OPERATIONS.get(operation)
        if (
            type(operation) is not str
            or policy is None
            or policy[0] != self.authorization_type
            or type(target) is not str
        ):
            raise HybridActivationGateError(
                "Isolated TESTNET operation is not authorized"
            )
        _, component, allowed_resource_ids = policy
        authorization = self.authorization
        resource_map = dict(authorization.resource_identities)
        resource_ids = [
            resource_id
            for resource_id in sorted(allowed_resource_ids)
            if resource_id in resource_map
            and resource_map[resource_id].locator == target
            and resource_map[resource_id].component == component
        ]
        if len(resource_ids) != 1:
            raise HybridActivationGateError(
                "Isolated TESTNET target is not in the signed resource scope"
            )
        resource_id = resource_ids[0]
        resource = resource_map[resource_id]
        _require_isolated_resource_ownership(
            self,
            resource_id,
            component,
            resource,
            target,
        )
        scope = (operation, resource_id, target.casefold())
        with self._issue_lock:
            if (
                scope in self._issued_scopes
                and operation not in {"rpc-connect", "mining-authorize"}
            ):
                raise HybridActivationGateError(
                    "Isolated TESTNET activation scope replay is rejected"
                )
            if self._issue_sequence >= 0x7FFFFFFF:
                raise HybridActivationGateError(
                    "Isolated TESTNET activation operation limit reached"
                )
            sequence = self._issue_sequence + 1
            nonce = hashlib.sha256("\0".join((
                self._session_nonce,
                self.authorization.bundle_sha256,
                operation,
                component,
                resource_id,
                target.casefold(),
                str(sequence),
            )).encode("utf-8")).hexdigest()
            if nonce in self._issued_bindings:
                raise HybridActivationGateError(
                    "Isolated TESTNET activation evidence replay is rejected"
                )
            self._issue_sequence = sequence
            self._issued_bindings.add(nonce)
            self._issued_scopes.add(scope)
        evidence = VerifiedIsolatedTestnetActivationEvidence(
            session=self,
            authorization=authorization,
            configuration=self.configuration,
            authorization_type=self.authorization_type,
            operation=operation,
            component=component,
            resource_id=resource_id,
            canonical_target=target,
            _issue_sequence=sequence,
            _operation_nonce=nonce,
        )
        registered = _VERIFIED_ISOLATED_ACTIVATION_REGISTRY.get(nonce)
        if type(registered) is tuple:
            if not any(item is evidence for item in registered):
                _VERIFIED_ISOLATED_ACTIVATION_REGISTRY[nonce] = (
                    registered + (evidence,)
                )
        else:
            _VERIFIED_ISOLATED_ACTIVATION_REGISTRY[nonce] = (evidence,)

        return require_verified_activation(evidence)

    def close(self) -> None:
        if _ISOLATED_ACTIVATION_SESSIONS.get(self._session_nonce) is self:
            del _ISOLATED_ACTIVATION_SESSIONS[self._session_nonce]
        for nonce, evidence_set in tuple(
            _VERIFIED_ISOLATED_ACTIVATION_REGISTRY.items()
        ):
            if any(item.session is self for item in evidence_set):
                del _VERIFIED_ISOLATED_ACTIVATION_REGISTRY[nonce]
        self._closed = True


def begin_isolated_testnet_activation(
    configuration,
    *,
    authorization_type: str,
    ledger,
):
    from config.hybrid_runtime import (
        IsolatedTestnetRuntimeConfiguration,
        require_supported_runtime_configuration,
    )
    from tests.native_test_authorization import ResourceOwnershipLedger
    from tests.native_testnet_profile import (
        NATIVE_TESTNET_AUTHORIZATION_TYPES,
        consume_authorization_once,
        read_host_identity_sha256,
    )

    if (
        type(configuration) is not IsolatedTestnetRuntimeConfiguration
        or authorization_type not in NATIVE_TESTNET_AUTHORIZATION_TYPES
        or not isinstance(ledger, ResourceOwnershipLedger)
        or ledger.run_id != configuration.runtime_plan.run_id
    ):
        raise HybridActivationGateError(
            "Verified isolated TESTNET configuration and ownership ledger are required"
        )
    try:
        require_supported_runtime_configuration(configuration)
        authorization = configuration.authorizations.for_type(
            authorization_type
        )
        if authorization_type == "recovery":
            recovery_ids = {
                "recovery-journal",
                "recovery-backups",
                "recovery-cng-key",
                "core-rpc-credential",
                "miner-rpc-credential",
                "core-rpc-config",
            }
            if not any(
                type(item) is dict
                and item.get("resource_id") in recovery_ids
                and item.get("owner_id") == ledger.owner_id
                and (
                    (
                        item.get("resource_id") in {
                            "recovery-journal",
                            "recovery-backups",
                            "recovery-cng-key",
                        }
                        and item.get("authorized_component")
                        == "native-restart-recovery"
                    )
                    or (
                        item.get("resource_id") == "core-rpc-credential"
                        and item.get("authorized_component")
                        == "rpc-wallet-lifecycle"
                    )
                    or (
                        item.get("resource_id") == "miner-rpc-credential"
                        and item.get("authorized_component")
                        == "yespower-miner"
                    )
                    or (
                        item.get("resource_id") == "core-rpc-config"
                        and item.get("authorized_component")
                        == "core-native-runtime"
                    )
                )
                and item.get("status") in {
                    "CREATE_INTENT", "OWNED", "CLEANUP_INTENT",
                }
                for item in ledger.pending_resources()
            ):
                raise HybridActivationGateError(
                    "Recovery authorization requires owned run-scoped resources"
                )
        consume_authorization_once(
            authorization,
            authorization_type=authorization_type,
            plan=configuration.runtime_plan,
            host_identity_sha256=read_host_identity_sha256(),
            ledger=ledger,
        )
    except (ValueError, RuntimeError) as exc:
        raise HybridActivationGateError(
            "Isolated TESTNET authorization was rejected or replayed"
        ) from exc
    session_nonce = secrets.token_hex(32)
    session = IsolatedTestnetActivationSession(
        configuration,
        authorization_type,
        authorization,
        ledger,
        session_nonce,
    )
    _ISOLATED_ACTIVATION_SESSIONS[session_nonce] = session
    return session


def _require_isolated_resource_ownership(
    session,
    resource_id: str,
    component: str,
    resource,
    target: str,
) -> None:
    allowed_statuses = (
        {"CREATE_INTENT", "OWNED"}
        if session.authorization_type == "provisioning"
        else {"OWNED"}
        if session.authorization_type == "execution"
        else {"CREATE_INTENT", "OWNED", "CLEANUP_INTENT"}
    )
    try:
        entries = session.ledger.pending_resources()
    except (OSError, RuntimeError) as exc:
        raise HybridActivationGateError(
            "Isolated TESTNET resource ownership could not be verified"
        ) from exc
    if not any(
        type(item) is dict
        and item.get("resource_id") == resource_id
        and item.get("owner_id") == session.ledger.owner_id
        and item.get("authorized_component") == component
        and item.get("kind") == resource.kind
        and item.get("locator") == target
        and item.get("owner_sid") == resource.owner_sid
        and item.get("status") in allowed_statuses
        and (
            (
                type(item.get("actual_identity")) is dict
                and bool(item.get("actual_identity"))
            )
            or (
                item.get("status") == "CREATE_INTENT"
                and item.get("actual_identity") is None
                and session.authorization_type
                in {"provisioning", "recovery"}
            )
        )
        for item in entries
    ):
        raise HybridActivationGateError(
            "Isolated TESTNET target is not owned by this runtime ledger"
        )


def _require_verified_isolated_activation(evidence):
    from config.hybrid_runtime import (
        IsolatedTestnetRuntimeConfiguration,
        require_supported_runtime_configuration,
    )
    from tests.native_test_authorization import (
        NATIVE_TESTNET_COMPONENTS,
        require_verified_testnet_authorization,
    )

    nonce = evidence._operation_nonce
    registered = _VERIFIED_ISOLATED_ACTIVATION_REGISTRY.get(nonce)
    policy = _ISOLATED_OPERATIONS.get(evidence.operation)
    if (
        type(registered) is not tuple
        or not any(item is evidence for item in registered)
        or type(evidence.session) is not IsolatedTestnetActivationSession
        or _ISOLATED_ACTIVATION_SESSIONS.get(
            evidence.session._session_nonce
        ) is not evidence.session
        or evidence.session._closed
        or type(evidence.configuration)
        is not IsolatedTestnetRuntimeConfiguration
        or evidence.configuration is not evidence.session.configuration
        or evidence.authorization is not evidence.session.authorization
        or type(evidence._issue_sequence) is not int
        or not 1 <= evidence._issue_sequence <= 0x7FFFFFFF
        or policy is None
        or policy[0] != evidence.authorization_type
        or policy[1] != evidence.component
        or evidence.authorization_type
        != evidence.session.authorization_type
        or evidence.authorization
        is not evidence.configuration.authorizations.for_type(
            evidence.authorization_type
        )
        or evidence.resource_id not in policy[2]
    ):
        raise HybridActivationGateError(
            "Isolated TESTNET activation evidence is not registered"
        )
    try:
        require_supported_runtime_configuration(evidence.configuration)
        authorization = evidence.authorization
        resource = authorization.resource(evidence.resource_id)
        require_verified_testnet_authorization(
            authorization,
            component=evidence.component,
            sandbox=evidence.configuration.runtime_plan.runtime_root,
            owner_sid="S-1-5-18",
        )
    except (ValueError, RuntimeError) as exc:
        raise HybridActivationGateError(
            "Isolated TESTNET authorization is no longer verified"
        ) from exc
    expected_nonce = hashlib.sha256("\0".join((
        evidence.session._session_nonce,
        authorization.bundle_sha256,
        evidence.operation,
        evidence.component,
        evidence.resource_id,
        evidence.canonical_target.casefold(),
        str(evidence._issue_sequence),
    )).encode("utf-8")).hexdigest()
    if (
        resource.component != evidence.component
        or resource.locator != evidence.canonical_target
        or evidence._operation_nonce != expected_nonce
        or evidence.canonical_target.startswith("E:\\")
        or evidence.configuration.network.name != "testnet"
    ):
        raise HybridActivationGateError(
            "Isolated TESTNET activation binding changed"
        )
    _require_isolated_resource_ownership(
        evidence.session,
        evidence.resource_id,
        evidence.component,
        resource,
        evidence.canonical_target,
    )
    return evidence


def require_verified_restoration(restoration):
    from installer.hybrid_msi_transaction import (
        VerifiedRollbackRestoration,
        _VERIFIED_ROLLBACK_REGISTRY,
        _rollback_restoration_fingerprint,
    )
    if type(restoration) is not VerifiedRollbackRestoration:
        raise HybridActivationGateError(
            "Verified rollback restoration evidence required"
        )
    nonce = getattr(restoration, "_verification_nonce", "")
    registered = _VERIFIED_ROLLBACK_REGISTRY.get(nonce)
    if (
        registered is None
        or registered[0] is not restoration
        or registered[1] != _rollback_restoration_fingerprint(restoration)
        or not restoration.postconditions_verified
        or not restoration.rollback_complete
        or not restoration.wallet_preserved
        or not restoration.persistent_data_preserved
        or not restoration.restored_resources
        or not restoration.postcondition_digest
        or not restoration.failed_step
    ):
        raise HybridActivationGateError(
            "Rollback restoration evidence is missing or incomplete"
        )
    return restoration


def _service_activation_nonce(authorization, pre_start, configuration, operation, target):
    material = "\0".join((
        authorization.authorization.payload_sha256,
        pre_start.binding_sha256,
        configuration.installation_id,
        operation,
        target.casefold(),
    ))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _require_verified_service_activation(evidence):
    nonce = evidence._operation_nonce
    registered = _VERIFIED_SERVICE_ACTIVATION_REGISTRY.get(nonce)
    if (
        type(registered) is not tuple
        or not any(item is evidence for item in registered)
    ):
        raise HybridActivationGateError(
            "Service activation evidence was not registered"
        )
    from config.hybrid_install_authorization import (
        HybridAuthorizationError,
        HybridInstallationAuthorizationVerifier,
        VerifiedHybridInstallationAuthorization,
    )
    from config.hybrid_runtime import HybridRuntimeConfiguration
    from miner.windows_hybrid_verification import HybridPreStartEvidence

    if (
        type(evidence.authorization_verifier)
        is not HybridInstallationAuthorizationVerifier
        or type(evidence.authorization)
        is not VerifiedHybridInstallationAuthorization
        or type(evidence.pre_start) is not HybridPreStartEvidence
        or type(evidence.configuration) is not HybridRuntimeConfiguration
        or evidence.configuration.network.name != "testnet"
        or evidence.pre_start.provenance != "win32"
        or evidence.operation not in {
            "wallet-backup", "core-start", "core-stop", "miner-start",
        }
    ):
        raise HybridActivationGateError(
            "Verified TESTNET service activation evidence is invalid"
        )
    try:
        evidence.authorization_verifier.require_verified(
            evidence.authorization,
            evidence.configuration,
            evidence.pre_start,
        )
    except HybridAuthorizationError as exc:
        raise HybridActivationGateError(
            "Service activation authorization is no longer verified"
        ) from exc
    canonical = _canonical_resource_target(
        evidence.configuration,
        evidence.operation,
        evidence.canonical_target,
    )
    if (
        canonical != evidence.canonical_target
        or nonce != _service_activation_nonce(
            evidence.authorization,
            evidence.pre_start,
            evidence.configuration,
            evidence.operation,
            canonical,
        )
    ):
        raise HybridActivationGateError(
            "Service activation evidence binding changed"
        )
    authorization = evidence.authorization.authorization
    if (
        authorization.installation_id
        != evidence.configuration.installation_id
        or evidence.pre_start.installation_id
        != evidence.configuration.installation_id
        or evidence.pre_start.network != "testnet"
        or evidence.pre_start.binding_sha256
        != evidence.authorization.pre_start_binding_sha256
    ):
        raise HybridActivationGateError(
            "Service activation installation binding mismatch"
        )
    return evidence


def require_testnet_service_activation_gate(
    *,
    configuration,
    authorization_verifier,
    authorization,
    pre_start,
    operation,
    target,
):
    from config.hybrid_install_authorization import (
        HybridAuthorizationError,
        HybridInstallationAuthorizationVerifier,
        VerifiedHybridInstallationAuthorization,
    )
    from config.hybrid_runtime import HybridRuntimeConfiguration
    from miner.windows_hybrid_verification import HybridPreStartEvidence

    if (
        type(configuration) is not HybridRuntimeConfiguration
        or configuration.network.name != "testnet"
        or type(authorization_verifier)
        is not HybridInstallationAuthorizationVerifier
        or type(authorization)
        is not VerifiedHybridInstallationAuthorization
        or type(pre_start) is not HybridPreStartEvidence
        or pre_start.provenance != "win32"
        or type(operation) is not str
        or operation not in {
            "wallet-backup", "core-start", "core-stop", "miner-start",
        }
    ):
        raise HybridActivationGateError(
            "Verified TESTNET service authorization is required"
        )
    try:
        authorization_verifier.require_verified(
            authorization,
            configuration,
            pre_start,
        )
    except HybridAuthorizationError as exc:
        raise HybridActivationGateError(
            "Service lifecycle authorization is not verified"
        ) from exc
    canonical_target = _canonical_resource_target(
        configuration,
        operation,
        target,
    )
    nonce = _service_activation_nonce(
        authorization,
        pre_start,
        configuration,
        operation,
        canonical_target,
    )
    evidence = VerifiedHybridServiceActivationEvidence(
        authorization_verifier=authorization_verifier,
        authorization=authorization,
        pre_start=pre_start,
        configuration=configuration,
        operation=operation,
        canonical_target=canonical_target,
        _operation_nonce=nonce,
    )
    registered = _VERIFIED_SERVICE_ACTIVATION_REGISTRY.get(nonce)
    if type(registered) is tuple:
        if not any(item is evidence for item in registered):
            _VERIFIED_SERVICE_ACTIVATION_REGISTRY[nonce] = (
                registered + (evidence,)
            )
    else:
        _VERIFIED_SERVICE_ACTIVATION_REGISTRY[nonce] = (evidence,)
    return evidence


def require_testnet_activation_gate(
    *,
    configuration,
    authorization_receipt,
    operation,
    target,
):
    from config.hybrid_runtime import HybridRuntimeConfiguration
    from installer.hybrid_msi_transaction import (
        VerifiedMsiAuthorizationReceipt,
        require_verified_msi_receipt,
        require_verified_msi_operation,
        bind_verified_msi_operation,
    )

    if type(configuration) is not HybridRuntimeConfiguration:
        raise HybridActivationGateError("Hybrid runtime configuration required")
    if configuration.network.name != "testnet":
        raise HybridActivationGateError("Only TESTNET activation is permitted")
    if type(authorization_receipt) is not VerifiedMsiAuthorizationReceipt:
        raise HybridActivationGateError(
            "Verified operation-specific authorization receipt required"
        )
    if type(operation) is not str or operation not in _OPERATIONS:
        raise HybridActivationGateError("Unsupported activation operation")
    if type(target) is not str or not target:
        raise HybridActivationGateError("Canonical activation target required")

    target_path = PureWindowsPath(target)
    if not target_path.is_absolute() or ".." in target_path.parts:
        raise HybridActivationGateError("Activation target is not canonical")

    permitted = _RECEIPT_OPERATION_TO_SUBOPERATIONS.get(
        authorization_receipt.operation,
        frozenset(),
    )
    if operation not in permitted:
        raise HybridActivationGateError(
            "Receipt lifecycle operation does not permit requested suboperation"
        )

    try:
        require_verified_msi_receipt(authorization_receipt)
        bind_verified_msi_operation(
            authorization_receipt,
            network="testnet",
            installation_id=configuration.installation_id,
            transaction_id=authorization_receipt.transaction_id,
            operation=authorization_receipt.operation,
            canonical_target=authorization_receipt.canonical_target,
        )
        require_verified_msi_operation(
            authorization_receipt,
            network="testnet",
            installation_id=configuration.installation_id,
            transaction_id=authorization_receipt.transaction_id,
            operation=authorization_receipt.operation,
            canonical_target=authorization_receipt.canonical_target,
        )
    except Exception as exc:
        raise HybridActivationGateError(
            "Operation does not match genuine registered TESTNET authorization"
        ) from exc

    canonical_target = _canonical_resource_target(
        configuration,
        operation,
        str(target_path),
    )
    nonce = _activatee_nonce(
        authorization_receipt,
        configuration,
        operation,
        canonical_target,
    )
    evidence = VerifiedHybridActivationEvidence(
        receipt=authorization_receipt,
        configuration=configuration,
        operation=operation,
        canonical_target=canonical_target,
        _operation_nonce=nonce,
    )
    registered = _VERIFIED_ACTIVATION_REGISTRY.get(nonce)
    if type(registered) is tuple:
        if not any(item is evidence for item in registered):
            _VERIFIED_ACTIVATION_REGISTRY[nonce] = (
                registered + (evidence,)
            )
    else:
        _VERIFIED_ACTIVATION_REGISTRY[nonce] = (evidence,)
    return evidence


class NativeExecutionContext:
    """Temporarily authorize native mutation only for a verified Windows TESTNET transaction."""

    def __init__(self, evidence):
        evidence = require_verified_activation(evidence)
        if (
            type(evidence) is not VerifiedHybridActivationEvidence
            or evidence.receipt.operation not in {
                "provision",
                "repair",
                "upgrade",
                "rollback",
            }
        ) or (
            evidence.operation not in {"directory", "rollback"}
            or evidence.canonical_target
            != str(evidence.configuration.storage.state_root)
        ):
            raise HybridActivationGateError(
                "Native execution requires the canonical installation scope"
            )
        if os.name != "nt":
            raise HybridActivationGateError(
                "Native execution requires an actual Windows host"
            )
        self._evidence = evidence
        self._gate_context = None

    def __enter__(self):
        if self._gate_context is not None:
            raise HybridActivationGateError(
                "Native execution context is already active"
            )
        from provisioning.native_trial_activation import (
            authenticated_hybrid_native_gates,
        )
        gate_names = (
            frozenset({
                "hybrid_directory_creation",
                "hybrid_journal_persistence",
                "hybrid_journal_creation",
                "hybrid_config_persistence",
                "hybrid_credential_persistence",
                "hybrid_local_key_creation",
                "hybrid_local_signing",
                "hybrid_backup_lock_creation",
                "hybrid_backup_lock_verification",
                "hybrid_backup_transaction",
                "hybrid_rpc_transaction",
                "hybrid_msi_provisioning",
                "acl_mutation",
                "runtime_root_creation",
                "payload_creation",
                "payload_mutation",
                "payload_migration",
                "password_file_creation",
                "password_file_mutation",
                "password_record_open",
                "rpc_transaction",
            })
            if self._evidence.receipt.operation != "rollback"
            else frozenset({
                "hybrid_journal_persistence",
                "hybrid_rollback_lock_creation",
                "hybrid_rollback_journal_staging_creation",
                "password_file_mutation",
                "acl_mutation",
                "payload_migration",
                "hybrid_msi_rollback",
            })
        )
        self._gate_context = authenticated_hybrid_native_gates(
            self._evidence,
            gate_names,
        )
        try:
            self._gate_context.__enter__()
        except Exception:
            self._gate_context = None
            raise
        return self

    def __exit__(self, exc_type, exc, tb):
        gate_context = self._gate_context
        self._gate_context = None
        if gate_context is None:
            raise HybridActivationGateError(
                "Native execution context is not active"
            )
        return gate_context.__exit__(exc_type, exc, tb)


@dataclass(frozen=True, slots=True)
class ActivationStep:
    name: str
    action: object
    rollback: object
    restoration_factory: object
    restored_resources: tuple = ()

    def __post_init__(self):
        if (
            type(self.name) is not str
            or not self.name
            or not callable(self.action)
            or not callable(self.rollback)
            or not callable(self.restoration_factory)
            or type(self.restored_resources) is not tuple
        ):
            raise HybridActivationGateError(
                "Activation step contract is incomplete"
            )


class OfflineActivationOrchestrator:
    """Offline composition and rollback proof without native mutation."""

    def __init__(self, evidence):
        require_verified_activation(evidence)
        self._evidence = evidence

    def execute(
        self,
        steps,
        *,
        transaction_id=None,
        restored_resources=(),
        failed_step=None,
    ):
        if type(steps) is not tuple or not steps:
            raise HybridActivationGateError("Activation steps required")
        if type(transaction_id) is not str or not transaction_id:
            raise HybridActivationGateError(
                "Rollback transaction identity required"
            )
        if type(restored_resources) is not tuple:
            raise HybridActivationGateError(
                "Restored resources must be a tuple"
            )
        if type(failed_step) is not str or not failed_step:
            raise HybridActivationGateError(
                "Failed step identity required"
            )
        completed = []
        rollback = []
        restoration_factories = []
        restored_step_resources = []
        partial_contract = None
        try:
            for step in steps:
                if type(step) is ActivationStep:
                    partial_contract = step
                    result = step.action()
                    completed.append(result)
                    rollback.append(step.rollback)
                    restoration_factories.append(step.restoration_factory)
                    restored_step_resources.append(step.restored_resources)
                    partial_contract = None
                    continue
                if not callable(step):
                    raise HybridActivationGateError("Invalid activation step")
                result = step()
                completed.append(result)
                rollback_evidence = getattr(result, "rollback_evidence", None)
                rollback.append(getattr(result, "rollback", None))
                restoration_factories.append(
                    getattr(result, "restoration_factory", None)
                )
                restored_step_resources.append(
                    getattr(result, "restored_resources", ())
                )
        except Exception as exc:
            recovery_errors = []
            if partial_contract is not None:
                rollback.insert(
                    0,
                    partial_contract.rollback,
                )
                restoration_factories.insert(
                    0,
                    partial_contract.restoration_factory,
                )
                restored_step_resources.insert(
                    0,
                    partial_contract.restored_resources,
                )
            for callback, factory, resources in reversed(
                list(zip(rollback, restoration_factories, restored_step_resources))
            ):
                if not callable(callback) or not callable(factory):
                    recovery_errors.append(
                        HybridActivationGateError(
                            "Rollback callback or restoration factory missing"
                        )
                    )
                    continue
                try:
                    callback()
                    restoration = factory(
                        transaction_id=transaction_id,
                        restored_resources=(
                            tuple(restored_resources)
                            if tuple(restored_resources)
                            else tuple(resources)
                        ),
                        failed_step=failed_step,
                    )
                    require_verified_restoration(restoration)
                    if restoration.transaction_id != transaction_id:
                        raise HybridActivationGateError(
                            "Rollback restoration is bound to another transaction"
                        )
                except Exception as recovery_exc:
                    recovery_errors.append(recovery_exc)
            if recovery_errors:
                raise HybridActivationGateError(
                    "Activation rollback verification incomplete"
                ) from ExceptionGroup(
                    "Activation and rollback failures",
                    [exc, *recovery_errors],
                )
            raise HybridActivationGateError(
                "Offline activation step failed; rollback verified"
            ) from exc
        return tuple(completed)
