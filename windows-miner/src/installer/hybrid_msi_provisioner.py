"""Offline MSI provisioning plan and protected installation state contract."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import PureWindowsPath

from config.hybrid_runtime import build_hybrid_runtime_configuration
from config.network_profiles import require_activation_allowed
from installer.hybrid_msi_credentials import generate_msi_rpc_credentials
from provisioning.native_trial_activation import native_gate_enabled


class MsiProvisioningError(RuntimeError):
    pass


_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,128}")
_SHA_RE = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True, slots=True)
class MsiProvisioningPlan:
    installation_id: str
    network: str
    program_files_root: str
    program_data_root: str
    core_service: str
    miner_service: str
    core_service_sid: str
    miner_service_sid: str
    wallet_name: str
    rpc_port: int
    core_username: str
    miner_username: str
    runtime_manifest_sha256: str
    payload_sha256: str
    core_password: str
    miner_password: str
    core_rpcauth: str
    miner_rpcauth: str

    def __post_init__(self) -> None:
        if (
            type(self.installation_id) is not str
            or _ID_RE.fullmatch(self.installation_id) is None
            or self.network != "testnet"
            or type(self.runtime_manifest_sha256) is not str
            or _SHA_RE.fullmatch(self.runtime_manifest_sha256) is None
            or type(self.payload_sha256) is not str
            or _SHA_RE.fullmatch(self.payload_sha256) is None
            or type(self.core_password) is not str
            or type(self.miner_password) is not str
            or type(self.core_rpcauth) is not str
            or type(self.miner_rpcauth) is not str
        ):
            raise MsiProvisioningError("MSI provisioning plan is invalid")


def build_hybrid_msi_provisioning_plan(
    *,
    installation_id: str,
    network: str,
    program_files_root: str,
    program_data_root: str,
    runtime_manifest_sha256: str,
    payload_sha256: str,
) -> MsiProvisioningPlan:
    require_activation_allowed(network)
    configuration = build_hybrid_runtime_configuration(
        network,
        program_files_root=program_files_root,
        program_data_root=program_data_root,
    )
    credentials = generate_msi_rpc_credentials(network=network)
    return MsiProvisioningPlan(
        installation_id=installation_id,
        network=network,
        program_files_root=program_files_root,
        program_data_root=program_data_root,
        core_service=configuration.services.core_service,
        miner_service=configuration.services.miner_service,
        core_service_sid=configuration.core_service_sid,
        miner_service_sid=configuration.miner_service_sid,
        wallet_name=configuration.wallet_name,
        rpc_port=configuration.rpc_port,
        core_username=credentials.core_username,
        miner_username=credentials.miner_username,
        runtime_manifest_sha256=runtime_manifest_sha256,
        payload_sha256=payload_sha256,
        core_password=credentials.core_password,
        miner_password=credentials.miner_password,
        core_rpcauth=credentials.core_rpcauth,
        miner_rpcauth=credentials.miner_rpcauth,
    )


def build_protected_descriptor(plan: MsiProvisioningPlan) -> dict:
    if type(plan) is not MsiProvisioningPlan:
        raise MsiProvisioningError("verified provisioning plan is required")
    configuration = build_hybrid_runtime_configuration(
        plan.network,
        program_files_root=plan.program_files_root,
        program_data_root=plan.program_data_root,
    )
    document = {
        "schema_version": 2,
        "readiness_state": "committed",
        "installation_id": plan.installation_id,
        "network": plan.network,
        "genesis": configuration.network.genesis_hash,
        "binary_root": str(configuration.storage.binaries),
        "data_root": str(configuration.storage.data_root),
        "core_service": plan.core_service,
        "core_account": configuration.services.core_account,
        "core_service_sid": plan.core_service_sid,
        "miner_service": plan.miner_service,
        "miner_account": configuration.services.miner_account,
        "miner_service_sid": plan.miner_service_sid,
        "core_rpc_identity": configuration.core_rpc_identity,
        "miner_rpc_identity": configuration.miner_rpc_identity,
        "rpc_host": configuration.rpc_host,
        "rpc_port": plan.rpc_port,
        "p2p_port": configuration.p2p_port,
        "wallet_name": plan.wallet_name,
        "runtime_manifest_sha256": plan.runtime_manifest_sha256,
        "installation_authorization_id": "msi-authorization-" + plan.installation_id,
    }
    from config.hybrid_runtime import HybridRuntimeDescriptor

    HybridRuntimeDescriptor.from_document(
        document, configuration
    )

    return document


@dataclass(frozen=True, slots=True)
class MsiProvisioningResult:
    installation_id: str
    network: str
    state_path: str
    descriptor_path: str
    manifest_path: str
    authorization_path: str
    wallet_preserved: bool


@dataclass(frozen=True, slots=True)
class MsiUninstallPlan:
    installation_id: str
    network: str
    state_path: str
    preserve_wallet: bool
    preserve_persistent_data: bool
    destructive_cleanup: bool

    def __post_init__(self) -> None:
        if (
            type(self.installation_id) is not str
            or _ID_RE.fullmatch(self.installation_id) is None
            or self.network != "testnet"
            or type(self.state_path) is not str
            or not PureWindowsPath(self.state_path).is_absolute()
            or type(self.preserve_wallet) is not bool
            or type(self.preserve_persistent_data) is not bool
            or type(self.destructive_cleanup) is not bool
        ):
            raise MsiProvisioningError("MSI uninstall plan is invalid")
        if not self.preserve_wallet or not self.preserve_persistent_data:
            raise MsiProvisioningError(
                "destructive uninstall cleanup is not authorized"
            )
        if self.destructive_cleanup:
            raise MsiProvisioningError(
                "destructive MSI cleanup is disabled"
            )


def build_hybrid_msi_uninstall_plan(
    *,
    installation_id: str,
    network: str,
    program_files_root: str,
    program_data_root: str,
) -> MsiUninstallPlan:
    require_activation_allowed(network)
    configuration = build_hybrid_runtime_configuration(
        network,
        program_files_root=program_files_root,
        program_data_root=program_data_root,
    )
    if installation_id != configuration.installation_id:
        raise MsiProvisioningError(
            "uninstall plan is not bound to the canonical installation"
        )
    return MsiUninstallPlan(
        installation_id=installation_id,
        network=network,
        state_path=str(configuration.storage.state_root),
        preserve_wallet=True,
        preserve_persistent_data=True,
        destructive_cleanup=False,
    )


class MsiProvisioningExecutor:
    """Offline-safe executor with explicit Windows adapters."""

    def __init__(
        self,
        *,
        directory_creator=None,
        acl_provider=None,
        credential_writer=None,
        service_adapter=None,
        authorization_receipt=None,
        json_writer=None,
        clock=None,
        verified_release_evidence=None,
        verification_api=None,
        release_public_key_anchor=None,
    ):
        self._directory_creator = directory_creator
        self._acl_provider = acl_provider
        self._credential_writer = credential_writer
        self._service_adapter = service_adapter
        self._authorization_receipt = authorization_receipt
        self._json_writer = json_writer
        self._verified_release_evidence = verified_release_evidence
        self._verification_api = verification_api
        self._clock = clock
        self._release_public_key_anchor = (
            dict(release_public_key_anchor)
            if type(release_public_key_anchor) is dict
            else release_public_key_anchor
        )

    def require_activation_gate(self, configuration, target, operation):
        from installer.hybrid_activation_gate import (
            require_testnet_activation_gate,
        )
        return require_testnet_activation_gate(
            configuration=configuration,
            authorization_receipt=self._authorization_receipt,
            operation=operation,
            target=target,
        )

    def execute(
        self,
        plan,
        *,
        preserve_existing_wallet=True,
        repair=False,
        upgrade=False,
        failure_boundary=None,
        receipt=None,
        transaction_store=None,
        transaction_id=None,
        activation_evidence=None,
    ):
        from installer.hybrid_msi_transaction import (
            MsiTransactionStore,
        )

        if type(transaction_store) is not MsiTransactionStore:
            raise MsiProvisioningError(
                "Explicit canonical transaction store required"
            )

        with transaction_store.exclusive_session():
            return self._execute_locked(
                plan,
                preserve_existing_wallet=preserve_existing_wallet,
                repair=repair,
                upgrade=upgrade,
                failure_boundary=failure_boundary,
                receipt=receipt,
                transaction_store=transaction_store,
                transaction_id=transaction_id,
                activation_evidence=activation_evidence,
            )

    def _execute_locked(
        self,
        plan: MsiProvisioningPlan,
        *,
        preserve_existing_wallet: bool = True,
        repair: bool = False,
        upgrade: bool = False,
        failure_boundary: str | None = None,
        receipt=None,
        transaction_store=None,
        transaction_id: str | None = None,
        activation_evidence=None,
    ) -> MsiProvisioningResult:
        if type(plan) is not MsiProvisioningPlan:
            raise MsiProvisioningError("verified provisioning plan required")
        if type(preserve_existing_wallet) is not bool:
            raise MsiProvisioningError("wallet preservation mode is invalid")
        if type(repair) is not bool or type(upgrade) is not bool:
            raise MsiProvisioningError("repair/upgrade mode is invalid")
        from installer.hybrid_msi_transaction import (
            VerifiedMsiAuthorizationReceipt,
            MsiInstallTransaction,
            MsiTransactionState,
            MsiTransactionStore,
            MsiTransactionError,
            require_verified_msi_receipt,
        )
        if type(receipt) is not VerifiedMsiAuthorizationReceipt:
            raise MsiProvisioningError(
                "authenticated MSI authorization receipt required"
            )
        try:
            require_verified_msi_receipt(receipt)
        except MsiTransactionError as exc:
            raise MsiProvisioningError(
                "cryptographically verified MSI authorization receipt required"
            ) from exc
        if (
            receipt.installation_id != plan.installation_id
            or receipt.payload_sha256 != plan.payload_sha256
        ):
            raise MsiProvisioningError(
                "authorization receipt is not bound to installation"
            )
        if transaction_store is not None and type(transaction_store) is not MsiTransactionStore:
            raise MsiProvisioningError(
                "canonical MSI transaction store required"
            )
        if transaction_id is None:
            transaction_id = "msi-" + plan.installation_id
        if type(transaction_id) is not str or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", transaction_id):
            raise MsiProvisioningError("MSI transaction identity required")
        if (
            not callable(self._directory_creator)
            or not callable(self._acl_provider)
            or not callable(self._credential_writer)
            or not callable(self._json_writer)
        ):
            raise MsiProvisioningError(
                "missing production provisioning adapters"
            )

        configuration = build_hybrid_runtime_configuration(
            plan.network,
            program_files_root=plan.program_files_root,
            program_data_root=plan.program_data_root,
        )
        operation = (
            "repair" if repair else "upgrade" if upgrade else "provision"
        )
        native_activation = activation_evidence is not None
        if native_activation:
            from installer.hybrid_activation_gate import (
                require_verified_activation,
            )
            try:
                activation_evidence = require_verified_activation(
                    activation_evidence
                )
            except Exception as exc:
                raise MsiProvisioningError(
                    "Verified native provisioning authorization required"
                ) from exc
            if (
                activation_evidence.receipt is not receipt
                or activation_evidence.configuration != configuration
                or activation_evidence.operation != "directory"
                or activation_evidence.canonical_target
                != str(configuration.storage.state_root)
            ):
                raise MsiProvisioningError(
                    "Native provisioning activation evidence mismatch"
                )
        from installer.hybrid_verified_manifest import (
            build_verified_manifest_document,
        )

        verified_manifest = None

        if self._verified_release_evidence is not None:
            verified_manifest = build_verified_manifest_document(
                self._verified_release_evidence,
                receipt,
                configuration,
                plan,
            )

        protected = (
            getattr(transaction_store, "_protected_backend", None)
            is not None
        )

        native_writer = isinstance(
            getattr(self._json_writer, "__self__", None),
            MsiWindowsProvisioningAdapter,
        )

        authenticated = (
            protected
            or native_writer
            or self._verified_release_evidence is not None
            or self._verification_api is not None
        )

        if self._verified_release_evidence is not None:
            try:
                from installer.hybrid_msi_authorization import (
                    MsiSignatureTrustBoundary,
                )
                anchor = self._release_public_key_anchor
                if type(anchor) is not dict:
                    raise ValueError("release trust anchor is missing")
                anchor_payload = json.dumps(
                    anchor,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=True,
                    allow_nan=False,
                ).encode("ascii")
                key_id, _ = MsiSignatureTrustBoundary().verify_public_anchor_bytes(
                    anchor_payload
                )
                if key_id != self._verified_release_evidence.key_id:
                    raise ValueError("release trust anchor binding mismatch")
            except Exception as exc:
                raise MsiProvisioningError(
                    "Pinned release public trust anchor is required"
                ) from exc
        elif self._release_public_key_anchor is not None:
            raise MsiProvisioningError(
                "Unverified release public trust anchor is rejected"
            )

        if authenticated:
            if (
                not protected
                or verified_manifest is None
                or self._verification_api is None
            ):
                raise MsiProvisioningError(
                    "Complete protected authorization boundary required"
                )

        if authenticated:
            from installer import hybrid_local_cng as local_cng

            if (
                not native_activation
                and (
                    operation == "provision"
                    and not local_cng._NATIVE_LOCAL_KEY_CREATION_ENABLED
                    or not local_cng._NATIVE_LOCAL_SIGNING_ENABLED
                )
            ):
                raise MsiProvisioningError(
                    "Protected local authorization disabled before provisioning"
                )

            local_cng._require_system_execution_identity()

            from wallet import hybrid_wallet_backup_policy as backup_policy
            from provisioning import acl_policy as native_acl

            if (
                not native_activation
                and (
                    not (
                        backup_policy._NATIVE_BACKUP_LOCK_CREATION_ENABLED
                        if operation == "provision"
                        else backup_policy
                            ._NATIVE_BACKUP_LOCK_VERIFICATION_ENABLED
                    )
                    or not native_acl._NATIVE_CREDENTIAL_MUTATION_ENABLED
                )
            ):
                raise MsiProvisioningError(
                    "Protected backup lock provisioning disabled"
                )


        data_root = configuration.storage.data_root
        config_root = data_root / "config"
        credentials_root = data_root / "credentials"
        state_root = data_root / "state"
        descriptor_path = config_root / "hybrid-runtime.json"
        manifest_path = config_root / "hybrid-runtime-manifest.json"
        authorization_path = config_root / "hybrid-installation-authorization.json"
        release_public_key_path = (
            config_root / "pinned-msi-public-key.json"
        )
        core_credential_path = (
            configuration.core_rpc_credentials
        )
        miner_credential_path = (
            configuration.miner_rpc_credentials
        )
        rpc_conf_path = (
            configuration.resources["core_config"] / "vaqyron.conf"
        )

        from pathlib import Path
        from installer.hybrid_credential_policy import (
            credential_set_action,
            verify_existing_credential_set,
            CredentialSetError,
        )

        credential_paths = (
            core_credential_path,
            miner_credential_path,
            rpc_conf_path,
        )

        from installer.hybrid_msi_transaction import (
            verify_predecessor_uninstalled_for_durable_reinstall,
        )

        transaction_store = (
            transaction_store
            if transaction_store is not None
            else MsiTransactionStore(str(state_root / "msi-transaction.json"))
        )
        transaction_store._require_exclusive_session()

        durable_reinstall = False
        if not repair and not upgrade and bool(getattr(receipt, "durable", False)):
            try:
                prev_tx = transaction_store.read_optional_current()
            except MsiTransactionError as exc:
                raise MsiProvisioningError(
                    "Unable to verify predecessor transaction state under exclusive lock"
                ) from exc
            if prev_tx is not None:
                if (
                    prev_tx.state is MsiTransactionState.COMMITTED
                    and prev_tx.installation_id == plan.installation_id
                    and prev_tx.network == plan.network
                    and prev_tx.transaction_id != transaction_id
                ):
                    try:
                        verify_predecessor_uninstalled_for_durable_reinstall(
                            configuration
                        )
                    except MsiTransactionError as exc:
                        raise MsiProvisioningError(str(exc)) from exc
                    durable_reinstall = True

        try:
            present = []
            for path in credential_paths:
                try:
                    Path(str(path)).lstat()
                except FileNotFoundError:
                    present.append(False)
                else:
                    present.append(True)

            effective_upgrade = upgrade or durable_reinstall
            credential_action = credential_set_action(
                tuple(present),
                repair=repair,
                upgrade=effective_upgrade,
            )

            migration = None
            if credential_action == "preserve-and-verify":
                checked = verify_existing_credential_set(
                    configuration, upgrade=effective_upgrade
                )
                if checked is not True:
                    migration = checked

        except (CredentialSetError, OSError) as exc:
            raise MsiProvisioningError(
                "Credential set preflight failed"
            ) from exc

        pending = MsiInstallTransaction(
            transaction_id,
            plan.installation_id,
            plan.network,
            plan.payload_sha256,
            MsiTransactionState.PENDING,
        )

        if not repair and not upgrade and not durable_reinstall:
            existing_committed = (
                descriptor_path.is_absolute()
                and Path(str(descriptor_path)).is_file()
            )
            state_path = transaction_store.path
            existing_state = state_path.is_file()
            if existing_committed or existing_state:
                raise MsiProvisioningError(
                    "duplicate MSI installation is rejected; repair or upgrade required"
                )

        if (
            receipt.transaction_id != pending.transaction_id
            or receipt.installation_id != pending.installation_id
            or receipt.payload_sha256 != pending.payload_sha256
        ):
            raise MsiProvisioningError(
                "Authorization transaction binding mismatch"
            )
        try:
            from installer.hybrid_msi_transaction import (
                bind_verified_msi_operation,
            )
            bind_verified_msi_operation(
                receipt,
                network=plan.network,
                installation_id=plan.installation_id,
                transaction_id=pending.transaction_id,
                operation=operation,
                canonical_target=str(state_root),
            )
        except MsiTransactionError as exc:
            raise MsiProvisioningError(
                "Provisioning operation authorization binding mismatch"
            ) from exc

        directories = {
            data_root,
            configuration.storage.core_data,
            configuration.storage.wallet_root,
            configuration.storage.config_root,
            configuration.storage.credentials_root,
            configuration.storage.state_root,
            configuration.storage.logs_root,
            configuration.storage.backup_root,
        }
        for path in configuration.resources.values():
            if path.is_relative_to(data_root):
                directories.add(path)

        directory_targets = tuple(str(path) for path in sorted(
            directories, key=lambda path: (len(path.parts), str(path).casefold()),
        ))
        bootstrap = None
        if protected:
            bootstrap = transaction_store._bootstrap_recovery
            adapter = getattr(self._directory_creator, "__self__", None)
            if (bootstrap is None or bootstrap.receipt is not receipt
                    or bootstrap.configuration != configuration
                    or not isinstance(adapter, MsiWindowsProvisioningAdapter)
                    or getattr(self._json_writer, "__self__", None) is not adapter
                    or getattr(self._credential_writer, "__self__", None) is not adapter):
                raise MsiProvisioningError("Protected resource ownership journal required")
            adapter._record_created_file = bootstrap.record_created_file
            for directory in directory_targets:
                if operation == "provision" and not durable_reinstall:
                    adapter.ensure_directories(directory, recovery_journal=bootstrap)
                else:
                    adapter.ensure_directories(directory, existing_only=True)

        if repair or upgrade or durable_reinstall:
            interrupted = transaction_store.begin_maintenance(
                pending,
                receipt=receipt,
                repair=repair,
                upgrade=(upgrade or durable_reinstall),
                durable_reinstall=durable_reinstall,
            )
        else:
            interrupted = transaction_store.begin(pending)

        transaction_store.bind_resource_history(interrupted)
        from installer.hybrid_native_rollback import (
            canonical_snapshot_resources,
        )

        snapshot_paths = canonical_snapshot_resources(configuration)
        for resource in snapshot_paths:
            transaction_store.snapshot_resource(resource)
        payload_snapshot = None
        if protected:
            adapter = getattr(self._acl_provider, "__self__", None)
            if not isinstance(adapter, MsiWindowsProvisioningAdapter):
                raise MsiProvisioningError(
                    "Protected provisioning requires native payload security"
                )
            try:
                payload_snapshot = adapter.capture_payload_security_snapshot(
                    plan,
                    self._verified_release_evidence,
                    receipt,
                    interrupted,
                    operation,
                )
                transaction_store.record_payload_security_snapshot(
                    interrupted,
                    payload_snapshot,
                    receipt,
                )
            except Exception as exc:
                raise MsiProvisioningError(
                    "Authenticated payload security snapshot failed before mutation"
                ) from exc
        transaction_store.seal_resource_history(
            interrupted,
            snapshot_paths,
        )

        if bootstrap is not None:
            # The rollback archive quotes the bounded ASCII history into the
            # retained bootstrap record. Leave room for phase and cleanup events.
            from installer.hybrid_bootstrap_recovery import _MAX_RECOVERY_BYTES

            payload = transaction_store._protected_backend.read_resource_history()
            if (payload is None or bootstrap.api.file_size(bootstrap.handle)
                    + 2 * len(payload) + 64 * 1024 > _MAX_RECOVERY_BYTES):
                raise MsiProvisioningError("Protected rollback archive budget exceeded")

        try:
            activation_context = None
            backup_lock_scope = None
            if native_activation:
                from installer.hybrid_activation_gate import (
                    NativeExecutionContext,
                )
                activation_context = NativeExecutionContext(activation_evidence)
                activation_context.__enter__()
            transaction_store.record_provisioning_mutations_started(
                interrupted
            )
            if bootstrap is None:
                for directory in directory_targets:
                    self._directory_creator(directory, exist_ok=True)
            if failure_boundary == "ACL":
                raise MsiProvisioningError("offline ACL provisioning failure")
            if payload_snapshot is not None:
                adapter.apply_payload_security(
                    plan,
                    self._verified_release_evidence,
                    receipt,
                    interrupted,
                    operation,
                    payload_snapshot,
                )
            if callable(self._acl_provider):
                self._acl_provider(plan)
            if failure_boundary == "CREDENTIAL":
                raise MsiProvisioningError("offline credential persistence failure")

            core_credential = (
                f"{plan.core_username}:{plan.core_password}"
            )
            miner_credential = (
                f"{plan.miner_username}:{plan.miner_password}"
            )
            from config.rpc_policy import CORE_OWNER_BITCOIND_RPC_WHITELIST, MINER_RPC_METHODS

            rpcauth_document = "\n".join((
                "server=1",
                f"chain={configuration.network.chain_id}",
                "[vaqyron-testnet]",
                "rpcbind=127.0.0.1",
                "rpcallowip=127.0.0.1",
                f"rpcport={configuration.rpc_port}",
                f"port={configuration.p2p_port}",
                f'walletdir={configuration.resources["wallet_root"]}',
                f'debuglogfile={configuration.resources["core_logs"] / "debug.log"}',
                "rpcwhitelistdefault=1",
                plan.core_rpcauth,
                plan.miner_rpcauth,
                f"rpcwhitelist={plan.core_username}:" + ",".join(sorted(CORE_OWNER_BITCOIND_RPC_WHITELIST)),
                f"rpcwhitelist={plan.miner_username}:" + ",".join(sorted(MINER_RPC_METHODS)),
            )) + "\n"

            if migration is not None:
                self._json_writer(str(rpc_conf_path), migration)
                verify_existing_credential_set(configuration)
            if credential_action == "generate":
                self._credential_writer(
                    str(core_credential_path), core_credential
                )
                self._credential_writer(
                    str(miner_credential_path), miner_credential
                )
                self._credential_writer(
                    str(rpc_conf_path), rpcauth_document
                )

            if authenticated:
                scope = _authenticated_backup_lock_scope(
                    configuration,
                    receipt,
                    self._verification_api,
                    transaction_store,
                    interrupted,
                    operation,
                    durable_reinstall=durable_reinstall,
                )
                scope.__enter__()
                backup_lock_scope = scope

            if failure_boundary == "SERVICE":
                raise MsiProvisioningError(
                    "offline service registration failure"
                )

            if failure_boundary == "AUTHORIZATION":
                raise MsiProvisioningError("offline authorization failure")
            descriptor = build_protected_descriptor(plan)
            manifest = verified_manifest
            if manifest is None:
                # Legacy offline compatibility only.
                manifest = {
                    "schema_version": 1,
                    "network": plan.network,
                    "payload_sha256": plan.payload_sha256,
                    "runtime_manifest_sha256": plan.runtime_manifest_sha256,
                    "wallet_preserved": bool(preserve_existing_wallet),
                }
            if authenticated:
                from installer.hybrid_installation_authorization import (
                    build_installation_authorization_document,
                )
                from installer.hybrid_persistence_evidence import (
                    verify_persisted_config_record,
                )

                from installer import hybrid_local_cng as cng
                from installer.hybrid_local_trust import (
                    _enroll_protected_local_key,
                    _reuse_protected_local_key,
                    verify_persisted_local_trust,
                )
                from installer.hybrid_installation_authorization import (
                    _build_signed_installation_authorization,
                    build_core_process_identity,
                )
                from miner.windows_hybrid_verification import (
                    _extract_signed_authorization_fields,
                )

                if (
                    not native_activation
                    and (
                        operation == "provision"
                        and not durable_reinstall
                        and not cng._NATIVE_LOCAL_KEY_CREATION_ENABLED
                        or not cng._NATIVE_LOCAL_SIGNING_ENABLED
                    )
                ):
                    raise MsiProvisioningError(
                        "Protected local authorization disabled"
                    )

                cng._require_system_execution_identity()

                from installer.hybrid_activation_gate import (
                    require_testnet_activation_gate,
                )
                if operation == "provision" and not durable_reinstall:
                    require_testnet_activation_gate(
                        configuration=configuration,
                        authorization_receipt=receipt,
                        operation="key-create",
                        target=str(
                            configuration.storage.data_root / "state"
                        ),
                    )
                require_testnet_activation_gate(
                    configuration=configuration,
                    authorization_receipt=receipt,
                    operation="sign",
                    target=str(configuration.storage.data_root / "state"),
                )

                cng_api = cng.WindowsLocalCngApi()
                security = cng.WindowsLocalKeySecurity()

                if operation == "provision" and not durable_reinstall:
                    enrollment = _enroll_protected_local_key(
                        configuration,
                        self._verified_release_evidence,
                        receipt,
                        transaction_store,
                        api=cng_api,
                        security=security,
                        verification_api=self._verification_api,
                        persist_record=self._json_writer,
                    )
                else:
                    enrollment = _reuse_protected_local_key(
                        configuration,
                        self._verified_release_evidence,
                        receipt,
                        transaction_store,
                        api=cng_api,
                        security=security,
                        verification_api=self._verification_api,
                        persist_record=self._json_writer,
                    )

                descriptor_evidence = self._json_writer(
                    str(descriptor_path), descriptor
                )

                manifest_evidence = self._json_writer(
                    str(manifest_path), manifest
                )

                release_key_evidence = self._json_writer(
                    str(release_public_key_path),
                    self._release_public_key_anchor,
                )
                persisted_release_key = verify_persisted_config_record(
                    configuration,
                    str(release_public_key_path),
                    self._release_public_key_anchor,
                    release_key_evidence,
                    api=self._verification_api,
                    authorization_receipt=receipt,
                )
                if (
                    persisted_release_key.content
                    != json.dumps(
                        self._release_public_key_anchor,
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=True,
                        allow_nan=False,
                    ).encode("ascii")
                ):
                    raise MsiProvisioningError(
                        "Persisted release public trust anchor changed"
                    )

                trust_document = enrollment["document"]
                trust_evidence = enrollment["persistence_evidence"]
                trusted = enrollment["verified_trust"]

                authorization = _build_signed_installation_authorization(
                    configuration,
                    plan,
                    self._verified_release_evidence,
                    receipt,
                    descriptor,
                    descriptor_evidence,
                    manifest_evidence,
                    transaction_store,
                    trust_document,
                    trust_evidence,
                    api=self._verification_api,
                    cng_api=cng_api,
                    security=security,
                )

                authorization_evidence = self._json_writer(
                    str(authorization_path), authorization
                )

                persisted = verify_persisted_config_record(
                    configuration,
                    str(authorization_path),
                    authorization,
                    authorization_evidence,
                    api=self._verification_api,
                    authorization_receipt=receipt,
                )

                parsed = _extract_signed_authorization_fields(
                    persisted.content
                )

                final_fields = build_installation_authorization_document(
                    configuration,
                    plan,
                    self._verified_release_evidence,
                    receipt,
                    descriptor,
                    descriptor_evidence,
                    manifest_evidence,
                    api=self._verification_api,
                )

                final_fields.update(
                    build_core_process_identity(
                        configuration,
                        manifest,
                        api=self._verification_api,
                    )
                )

                final_fields["signing_key_id"] = trusted["key_id"]
                final_fields["signature_algorithm"] = "ECDSA-P256-SHA256"

                if parsed["signed_fields"] != final_fields:
                    raise MsiProvisioningError(
                        "Final signed authorization changed"
                    )

                canonical_payload = json.dumps(
                    final_fields,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=True,
                    allow_nan=False,
                ).encode("ascii")

                cng.verify_local_signature(
                    trusted["public_blob"],
                    canonical_payload,
                    parsed["signature"],
                    expected_key_id=trusted["key_id"],
                )

                if verify_persisted_local_trust(
                    configuration,
                    trust_document,
                    trust_evidence,
                    self._verified_release_evidence,
                    receipt,
                    transaction_store,
                    api=self._verification_api,
                ) != trusted:
                    raise MsiProvisioningError(
                        "Final local trust changed"
                    )

                if verify_persisted_config_record(
                    configuration,
                    str(authorization_path),
                    authorization,
                    authorization_evidence,
                    api=self._verification_api,
                    authorization_receipt=receipt,
                ) != persisted:
                    raise MsiProvisioningError(
                        "Persisted signed authorization changed"
                    )

            else:
                # Legacy offline fixture compatibility only.
                for path, document in (
                    (descriptor_path, descriptor),
                    (manifest_path, manifest),
                    (
                        authorization_path,
                        {
                            "schema_version": 1,
                            "installation_id": plan.installation_id,
                            "network": plan.network,
                            "payload_sha256": plan.payload_sha256,
                            "receipt_present": True,
                        },
                    ),
                ):
                    self._json_writer(str(path), document)

            if backup_lock_scope is not None:
                scope = backup_lock_scope
                backup_lock_scope = None
                scope.__exit__(None, None, None)
            transaction_store.commit(interrupted, receipt=receipt)
            if activation_context is not None:
                activation_context.__exit__(None, None, None)
            return MsiProvisioningResult(
                installation_id=plan.installation_id,
                network=plan.network,
                state_path=str(state_root),
                descriptor_path=str(descriptor_path),
                manifest_path=str(manifest_path),
                authorization_path=str(authorization_path),
                wallet_preserved=preserve_existing_wallet,
            )
        except Exception as exc:
            if backup_lock_scope is not None:
                scope = backup_lock_scope
                backup_lock_scope = None
                try:
                    scope.__exit__(type(exc), exc, exc.__traceback__)
                except Exception as lock_error:
                    exc = ExceptionGroup(
                        "Provisioning and backup-lock verification failures",
                        [exc, lock_error],
                    )
            if activation_context is not None:
                activation_context.__exit__(type(exc), exc, exc.__traceback__)
            try:
                persisted = transaction_store.recover()

                if persisted != interrupted:
                    raise MsiTransactionError(
                        "Interrupted transaction binding mismatch"
                    )
            except Exception as recovery_error:
                raise MsiProvisioningError(
                    "Provisioning failed; interrupted transaction verification failed"
                ) from ExceptionGroup(
                    "Provisioning and recovery verification failures",
                    [exc, recovery_error],
                )
            raise MsiProvisioningError(
                "Provisioning failed; transaction remains interrupted and "
                "requires a verified restoration executor"
            ) from exc


class MsiWindowsProvisioningAdapter:
    """Real Windows adapter; invokes mutations only from an elevated MSI CA."""

    _NATIVE_PROVISIONING_MUTATION_ENABLED = False

    def __init__(self, program_files_root: str, program_data_root: str, *, authorization_receipt=None):
        if os.name != "nt":
            raise MsiProvisioningError(
                "Windows MSI provisioning is unavailable on this host"
            )
        self._program_files = PureWindowsPath(program_files_root)
        self._program_data = PureWindowsPath(program_data_root)
        self._authorization_receipt = authorization_receipt
        self._record_created_file = None

    def ensure_directories(self, path: str, *, exist_ok: bool = True, recovery_journal=None, existing_only=False) -> None:
        if not native_gate_enabled(
            "hybrid_msi_provisioning",
            self._NATIVE_PROVISIONING_MUTATION_ENABLED,
        ):
            raise MsiProvisioningError(
                "native Windows provisioning mutations are disabled"
            )
        if exist_ok is not True:
            raise MsiProvisioningError(
                "directory creation must preserve existing data"
            )
        target = PureWindowsPath(path)
        data_root = PureWindowsPath(
            str(self._program_data / "VAQYRON" / "testnet")
        )
        if target != data_root and not target.is_relative_to(data_root):
            raise MsiProvisioningError(
                "directory outside canonical TESTNET data root"
            )
        from provisioning.acl_policy import _WindowsNativeApi
        from installer.hybrid_native_directory import (
            ensure_hybrid_directory,
        )

        ensure_hybrid_directory(
            _WindowsNativeApi(),
            "testnet",
            str(self._program_files),
            str(self._program_data),
            str(target),
            authorization_receipt=self._authorization_receipt,
            recovery_journal=recovery_journal,
            existing_only=existing_only,
        )

    def apply_acl(self, plan: MsiProvisioningPlan) -> None:
        if not native_gate_enabled(
            "hybrid_msi_provisioning",
            self._NATIVE_PROVISIONING_MUTATION_ENABLED,
        ):
            raise MsiProvisioningError(
                "native Windows ACL mutations are disabled"
            )

        from installer.hybrid_directory_plan import (
            build_complete_directory_plan,
        )
        from installer.hybrid_msi_transaction import (
            require_verified_directory_scope,
        )
        from config.hybrid_runtime import (
            build_hybrid_runtime_configuration,
        )
        from provisioning.acl_policy import _WindowsNativeApi

        if type(plan) is not MsiProvisioningPlan:
            raise MsiProvisioningError("Canonical plan required")

        pf = str(self._program_files)
        pd = str(self._program_data)

        configuration = build_hybrid_runtime_configuration(
            "testnet",
            program_files_root=pf,
            program_data_root=pd,
        )

        if (
            plan.network != "testnet"
            or plan.installation_id != configuration.installation_id
            or plan.program_files_root != pf
            or plan.program_data_root != pd
        ):
            raise MsiProvisioningError("ACL plan binding mismatch")

        rows = build_complete_directory_plan("testnet", pf, pd)
        api = _WindowsNativeApi()
        retained = []

        try:
            for _, target, descriptor in rows:
                require_verified_directory_scope(
                    self._authorization_receipt,
                    network="testnet",
                    program_files_root=pf,
                    program_data_root=pd,
                    target=target,
                    operation="directory",
                )

                handle = api.open_handle(
                    target,
                    api.READ_CONTROL | api.FILE_READ_ATTRIBUTES,
                    api.FILE_SHARE_READ_WRITE,
                )

                retained.append((handle, target, descriptor))

                api.verify_exact_handle_path(handle, target)
                identity = api.identity(handle)

                if (
                    identity.get("is_disk") is not True
                    or identity.get("is_directory") is not True
                    or identity.get("is_reparse") is not False
                    or identity.get("delete_pending") is not False
                    or identity.get("hard_link_count") != 1
                    or not identity.get("object_id")
                    or api.descriptor(handle) != descriptor
                ):
                    raise MsiProvisioningError(
                        "Protected directory ACL verification failed"
                    )

                api.verify_exact_handle_path(handle, target)

                if api.identity(handle) != identity:
                    raise MsiProvisioningError(
                        "Protected directory identity changed"
                    )

            for handle, target, descriptor in retained:
                api.verify_exact_handle_path(handle, target)

                if api.descriptor(handle) != descriptor:
                    raise MsiProvisioningError(
                        "Protected directory ACL changed"
                    )

        finally:
            for handle, _, _ in reversed(retained):
                api.close_handle(handle)

    def capture_payload_security_snapshot(
        self,
        plan,
        evidence,
        receipt,
        transaction,
        operation,
    ):
        from config.hybrid_runtime import (
            build_hybrid_runtime_configuration,
        )
        from provisioning.acl_policy import _WindowsNativeApi
        from installer.hybrid_payload_security import (
            build_verified_payload_scope,
            capture_payload_security_snapshot,
        )

        pf = str(self._program_files)
        pd = str(self._program_data)
        configuration = build_hybrid_runtime_configuration(
            "testnet",
            program_files_root=pf,
            program_data_root=pd,
        )
        if (
            type(plan) is not MsiProvisioningPlan
            or plan.program_files_root != pf
            or plan.program_data_root != pd
            or plan.installation_id != configuration.installation_id
        ):
            raise MsiProvisioningError(
                "Payload security plan binding mismatch"
            )
        scope = build_verified_payload_scope(
            evidence=evidence,
            receipt=receipt,
            plan=plan,
            transaction=transaction,
            configuration=configuration,
            operation=operation,
        )
        return capture_payload_security_snapshot(
            _WindowsNativeApi(),
            scope,
        )

    def apply_payload_security(
        self,
        plan,
        evidence,
        receipt,
        transaction,
        operation,
        snapshot,
    ):
        from config.hybrid_runtime import (
            build_hybrid_runtime_configuration,
        )
        from provisioning.acl_policy import _WindowsNativeApi
        from provisioning.native_trial_activation import native_gate_enabled
        from installer.hybrid_payload_security import (
            PayloadSecurityError,
            apply_payload_security,
            build_verified_payload_scope,
        )

        if not native_gate_enabled(
            "hybrid_msi_provisioning",
            self._NATIVE_PROVISIONING_MUTATION_ENABLED,
        ):
            raise MsiProvisioningError(
                "Native payload security mutation is disabled"
            )
        pf = str(self._program_files)
        pd = str(self._program_data)
        configuration = build_hybrid_runtime_configuration(
            "testnet",
            program_files_root=pf,
            program_data_root=pd,
        )
        scope = build_verified_payload_scope(
            evidence=evidence,
            receipt=receipt,
            plan=plan,
            transaction=transaction,
            configuration=configuration,
            operation=operation,
        )
        try:
            apply_payload_security(
                _WindowsNativeApi(),
                scope,
                snapshot,
            )
        except PayloadSecurityError as exc:
            raise MsiProvisioningError(
                "Authenticated native payload security failed"
            ) from exc

    def persist_config_record(
        self,
        path: str,
        document: dict,
    ) -> dict:
        if not native_gate_enabled(
            "hybrid_msi_provisioning",
            self._NATIVE_PROVISIONING_MUTATION_ENABLED,
        ):
            raise MsiProvisioningError(
                "native configuration persistence is disabled"
            )

        from config.hybrid_runtime import (
            build_hybrid_runtime_configuration,
        )
        from provisioning.acl_policy import _WindowsNativeApi
        from installer.hybrid_native_config import (
            persist_hybrid_config_record,
        )
        from functools import partial

        configuration = build_hybrid_runtime_configuration(
            "testnet",
            program_files_root=str(self._program_files),
            program_data_root=str(self._program_data),
        )

        api = _WindowsNativeApi()

        creator = partial(
            api.create_hybrid_config_file,
            configuration=configuration,
            target=path,
            authorization_receipt=self._authorization_receipt,
        )

        return persist_hybrid_config_record(
            configuration,
            path,
            document,
            api=api,
            authorization_receipt=self._authorization_receipt,
            create_file=creator,
            record_created=self._record_created_file,
        )

    def persist_credentials(
        self,
        path: str,
        document: str,
    ) -> None:
        if not native_gate_enabled(
            "hybrid_msi_provisioning",
            self._NATIVE_PROVISIONING_MUTATION_ENABLED,
        ):
            raise MsiProvisioningError(
                "native credential persistence is disabled"
            )

        from config.hybrid_runtime import (
            build_hybrid_runtime_configuration,
        )
        from provisioning.acl_policy import _WindowsNativeApi
        from installer.hybrid_native_credentials import (
            persist_hybrid_credential,
        )
        from functools import partial

        configuration = build_hybrid_runtime_configuration(
            "testnet",
            program_files_root=str(self._program_files),
            program_data_root=str(self._program_data),
        )

        api = _WindowsNativeApi()

        creator = partial(
            api.create_hybrid_credential_file,
            configuration=configuration,
            target=path,
            authorization_receipt=self._authorization_receipt,
        )

        persist_hybrid_credential(
            configuration,
            path,
            document,
            api=api,
            authorization_receipt=self._authorization_receipt,
            create_file=creator,
            record_created=self._record_created_file,
        )

    def register_services(self, plan: MsiProvisioningPlan) -> None:
        raise MsiProvisioningError(
            "MSI owns service registration; Python service creation is "
            "intentionally prohibited"
        )


def _provision_authenticated_backup_lock(
    configuration, receipt, verification_api
):
    from functools import partial
    from pathlib import PureWindowsPath
    from provisioning.acl_policy import _WindowsNativeApi
    from miner.windows_hybrid_verification import (
        Win32HybridVerificationApi,
        _expected_resource_acl,
    )
    from wallet import hybrid_wallet_backup_policy as policy

    if not native_gate_enabled(
        "hybrid_backup_lock_creation",
        policy._NATIVE_BACKUP_LOCK_CREATION_ENABLED,
    ):
        raise MsiProvisioningError(
            "Native backup lock provisioning disabled"
        )

    if type(verification_api) is not Win32HybridVerificationApi:
        raise MsiProvisioningError(
            "Native backup lock verification required"
        )

    target = policy._backup_lock_path(configuration)
    parent = str(PureWindowsPath(target).parent)

    policy._authorize_native_backup_lock_creation(
        configuration,
        target,
        policy.BACKUP_LOCK_FILENAME,
        policy._backup_lock_descriptor(configuration),
        _expected_resource_acl(
            configuration, "core_credentials",
            is_directory=True,
        ),
        receipt,
    )

    api = _WindowsNativeApi()

    handle = api.open_handle(
        parent,
        api.READ_CONTROL | api.FILE_READ_ATTRIBUTES | 0x02,
        share_mode=3,
    )

    try:
        creator = partial(
            policy._create_native_backup_lock,
            api,
            configuration=configuration,
            receipt=receipt,
        )

        identity = policy._persist_backup_lock(
            configuration, api, handle, creator
        )
    finally:
        api.close_handle(handle)

    snapshot = policy._verify_backup_lock_snapshot(
        configuration, verification_api
    )

    if snapshot.identity != identity:
        raise MsiProvisioningError(
            "Persisted backup lock identity mismatch"
        )

    return snapshot


def _authenticated_backup_lock_scope(
    configuration,
    receipt,
    verification_api,
    transaction_store,
    transaction,
    operation,
    *,
    durable_reinstall=False,
):
    from provisioning.acl_policy import _WindowsNativeApi
    from miner.windows_hybrid_verification import (
        Win32HybridVerificationApi,
    )
    from wallet import hybrid_wallet_backup_policy as policy
    from installer.hybrid_msi_transaction import (
        MsiTransactionStore,
        require_verified_msi_operation,
    )

    if (
        type(verification_api) is not Win32HybridVerificationApi
        or type(transaction_store) is not MsiTransactionStore
        or type(operation) is not str
        or operation not in {"provision", "repair", "upgrade"}
        or receipt.operation != operation
    ):
        raise MsiProvisioningError(
            "Authenticated backup lock operation binding required"
        )

    if durable_reinstall and (operation != "provision" or not receipt.durable):
        raise MsiProvisioningError(
            "Durable reinstall backup lock reuse requires durable provision receipt"
        )

    if operation == "provision" and not durable_reinstall:
        snapshot = _provision_authenticated_backup_lock(
            configuration,
            receipt,
            verification_api,
        )
        recovery = getattr(transaction_store, "_bootstrap_recovery", None)
        if recovery is not None:
            recovery.record_created_file(
                policy._backup_lock_path(configuration), snapshot.identity,
                hashlib.sha256(policy.BACKUP_LOCK_CONTENT).hexdigest(),
            )
        return policy._authenticated_native_backup_lock(
            configuration,
            verification_api,
            _WindowsNativeApi(),
            expected_identity=snapshot.identity,
        )

    if not native_gate_enabled(
        "hybrid_backup_lock_verification",
        policy._NATIVE_BACKUP_LOCK_VERIFICATION_ENABLED,
    ):
        raise MsiProvisioningError(
            "Authenticated backup lock verification is disabled"
        )

    try:
        require_verified_msi_operation(
            receipt,
            network="testnet",
            installation_id=configuration.installation_id,
            transaction_id=transaction.transaction_id,
            operation=operation,
            canonical_target=str(configuration.storage.state_root),
        )
        predecessor = transaction_store.require_maintenance_predecessor(
            transaction,
            receipt,
        )
        from installer.hybrid_native_journal import (
            ProtectedJournalBackend,
        )
        from installer.hybrid_native_rollback import (
            _identity_from_token,
            _snapshot_resources_for_history,
            _validate_history,
        )
        backend = getattr(
            transaction_store, "_protected_backend", None
        )
        if (
            type(backend) is not ProtectedJournalBackend
            or backend.receipt is not receipt
            or backend.configuration != configuration
        ):
            raise MsiProvisioningError(
                "Protected maintenance journal required for backup lock reuse"
            )
        history = transaction_store.require_resource_history(
            transaction
        )
        if (
            history.get("snapshot_protocol") != 4
            or history.get("snapshots_complete") is not True
            or type(history.get("payload_security_snapshot")) is not dict
            or set(history.get("resources", {}))
                != _snapshot_resources_for_history(
                    configuration, history
                )
        ):
            raise MsiProvisioningError(
                "Complete retained backup lock evidence is required"
            )
        _validate_history(configuration, transaction, history)
        path = policy._backup_lock_path(configuration)
        record = history["resources"].get(path)
        if (
            type(record) is not dict
            or record.get("existed") is not True
            or type(record.get("native")) is not dict
            or type(record["native"].get("parent_identity")) is not str
        ):
            raise MsiProvisioningError(
                "Pre-existing backup lock evidence is required"
            )
        payload = base64.b64decode(
            record["payload"],
            validate=True,
        )
        if (
            payload != policy.BACKUP_LOCK_CONTENT
            or hashlib.sha256(payload).hexdigest()
                != record["payload_sha256"]
        ):
            raise MsiProvisioningError(
                "Retained backup lock content is invalid"
            )
        expected_identity = _identity_from_token(
            record["native"]["identity"]
        )
        expected_parent_identity = _identity_from_token(
            record["native"]["parent_identity"]
        )
        if predecessor.installation_id != transaction.installation_id:
            raise MsiProvisioningError(
                "Maintenance predecessor binding changed"
            )
    except MsiProvisioningError:
        raise
    except Exception as exc:
        raise MsiProvisioningError(
            "Authenticated backup lock evidence is invalid"
        ) from exc

    return policy._authenticated_native_backup_lock(
        configuration,
        verification_api,
        _WindowsNativeApi(),
        expected_identity=expected_identity,
        expected_parent_identity=expected_parent_identity,
    )
