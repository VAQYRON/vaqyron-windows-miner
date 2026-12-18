"""Offline-executable MSI custom-action entrypoint."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import base64
import re
from pathlib import Path, PureWindowsPath

from config.network_profiles import require_activation_allowed
from installer.hybrid_msi_provisioner import (
    build_hybrid_msi_provisioning_plan,
)
from installer.hybrid_msi_transaction import (
    MsiInstallTransaction,
    MsiTransactionState,
    MsiTransactionStore,
)
from installer.hybrid_msi_provisioner import (
    MsiProvisioningExecutor,
    MsiWindowsProvisioningAdapter,
)
from installer.hybrid_msi_transaction import (
    VerifiedMsiAuthorizationReceipt,
)

_MSI_PLACEHOLDER_RE = re.compile(r"\[[A-Za-z_][A-Za-z0-9_.]*\]")
_ARGUMENT_NAMES = frozenset({
    "--install-id",
    "--transaction-id",
    "--program-files",
    "--program-data",
    "--payload-sha256",
    "--manifest-sha256",
    "--authorization-file",
    "--public-key-file",
    "--authorization-signature-file",
    "--release-inventory-file",
})


class CustomActionArgumentError(ValueError):
    pass


def _argument_error_reason(message):
    if "required:" in message:
        names = [
            name for name in re.findall(r"--[A-Za-z0-9-]+", message)
            if name in _ARGUMENT_NAMES
        ]
        if names:
            return "Missing required argument(s): " + ", ".join(names)
        return "Missing required custom action argument(s)."

    if "invalid choice" in message and "operation" in message:
        return "Invalid value for argument: operation"

    if "expected one argument" in message:
        names = [
            name for name in re.findall(r"--[A-Za-z0-9-]+", message)
            if name in _ARGUMENT_NAMES
        ]
        if names:
            return "Missing value for argument: " + names[0]
        return "Missing value for custom action argument."

    if "unrecognized arguments:" in message:
        names = [
            name for name in re.findall(r"--[A-Za-z0-9-]+", message)
            if name in _ARGUMENT_NAMES
        ]
        if names:
            return "Unrecognized argument(s): " + ", ".join(names)
        return "Unrecognized custom action argument."

    return "Invalid custom action arguments."


class _CustomActionArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise CustomActionArgumentError(_argument_error_reason(message))


def _custom_action_parser():
    parser = _CustomActionArgumentParser(
        prog="hybrid-msi-custom-action"
    )

    parser.add_argument(
        "operation",
        choices=("provision", "rollback", "repair", "upgrade", "uninstall"),
    )
    parser.add_argument("--preflight", action="store_true")
    parser.add_argument("--install-id", required=True)
    parser.add_argument("--transaction-id", required=True)
    parser.add_argument("--program-files", required=True)
    parser.add_argument("--program-data", required=True)

    # Transitional compatibility with existing MSI arguments.
    parser.add_argument("--payload-sha256")
    parser.add_argument("--manifest-sha256")

    parser.add_argument("--authorization-file")
    parser.add_argument("--public-key-file")
    parser.add_argument("--authorization-signature-file")
    parser.add_argument("--release-inventory-file")

    return parser


def parse_custom_action_arguments(argv=None):
    arguments = list(sys.argv[1:] if argv is None else argv)
    for index, value in enumerate(arguments):
        if _MSI_PLACEHOLDER_RE.fullmatch(value):
            if index == 0:
                argument_name = "operation"
            elif arguments[index - 1] in _ARGUMENT_NAMES:
                argument_name = arguments[index - 1]
            else:
                argument_name = "custom action data"
            raise CustomActionArgumentError(
                "Unresolved MSI property placeholder for argument: "
                + argument_name
            )
    return _custom_action_parser().parse_args(arguments)


def canonicalize_windows_roots(program_files_root, program_data_root):
    if (
        type(program_files_root) is not str
        or type(program_data_root) is not str
    ):
        raise RuntimeError("Invalid installation roots")

    from installer.hybrid_trusted_roots import verify_windows_roots

    return verify_windows_roots(
        str(PureWindowsPath(program_files_root)),
        str(PureWindowsPath(program_data_root)),
    )


def rollback_journal_is_absent(state_path, transaction_id):
    state_file = Path(state_path)
    state_directory = state_file.parent
    try:
        state_directory.lstat()
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return False


def _matches_initial_transaction_prefix(payload, expected_payload):
    return (
        type(payload) is bytes
        and type(expected_payload) is bytes
        and 0 < len(payload) <= len(expected_payload)
        and hmac.compare_digest(
            payload,
            expected_payload[:len(payload)],
        )
    )


def _maintenance_rollback_has_no_resource_mutations(
    resource_history, resource_staging, recovery_journal,
):
    if (
        resource_history is not None
        or resource_staging
        or recovery_journal is None
    ):
        return False
    return recovery_journal.verify_uninitialized_recovery_state() is True


def _report_rollback_outcome(
    diagnostic_log,
    transaction_id,
    outcome,
    *,
    reason,
):
    results = {
        "restored-and-verified": ("RESTORED", 0),
        "no-side-effects": ("NO-SIDE-EFFECTS", 0),
        "incomplete-restoration": ("INCOMPLETE", 3),
        "unknown": ("UNKNOWN", 3),
    }
    if outcome not in results:
        raise ValueError("Invalid native rollback outcome")
    label, exit_code = results[outcome]
    _record(
        diagnostic_log,
        "native-rollback",
        outcome,
        reason=reason,
        exit_code=exit_code,
    )
    print("HYBRID_MSI_ROLLBACK=" + label + ":" + transaction_id)
    return exit_code


def _report_rollback_not_restored(diagnostic_log, transaction_id):
    return _report_rollback_outcome(
        diagnostic_log,
        transaction_id,
        "unknown",
        reason=(
            "No transaction journal or resource history exists; "
            "restoration state cannot be verified."
        ),
    )


def _retire_archived_rollback_records(backend, journal, archive):
    """Retry retirement only against the identities published in the archive."""
    from installer.hybrid_bootstrap_recovery import _identity_from_token
    from installer.hybrid_journal_record_policy import journal_file_descriptor

    artifacts = (
        ("resources", backend._resource_history_target(), backend.inspect_resource_history_record()),
        ("primary", backend.paths.journal, backend.inspect_optional_current_record()),
    )
    # Validate both before changing either. An absent member can be the result
    # of a prior interrupted retirement of this already durable archive.
    for label, _, record in artifacts:
        saved = archive[label]
        if record is not None and (saved is None or record != (
            _identity_from_token(saved["identity"]), saved["payload"].encode("ascii")
        )):
            raise RuntimeError("Rollback archive artifact no longer matches the live object")
    for _, target, record in artifacts:
        if record is not None:
            _delete_verified_journal_file(
                backend.api, target, journal_file_descriptor(),
                configuration=journal.configuration,
                authorization_receipt=journal.receipt,
                expected_identity=record[0],
                expected_sha256=hashlib.sha256(record[1]).hexdigest(),
            )


def _delete_verified_journal_file(
    api,
    path,
    descriptor,
    *,
    configuration,
    authorization_receipt,
    expected_identity=None,
    expected_sha256=None,
):
    handle = api.open_handle(
        str(path),
        api.GENERIC_READ
        | api.DELETE
        | api.READ_CONTROL
        | api.FILE_READ_ATTRIBUTES,
        share_mode=api.FILE_SHARE_READ,
    )
    try:
        api.verify_exact_handle_path(handle, str(path))
        identity = api.identity(handle)
        if (
            identity.get("is_disk") is not True
            or identity.get("is_directory") is not False
            or identity.get("is_reparse") is not False
            or identity.get("delete_pending") is not False
            or identity.get("hard_link_count") != 1
            or api.descriptor(handle) != descriptor
        ):
            raise RuntimeError(
                "Rollback journal artifact identity is unsafe"
            )
        if (
            expected_identity is not None
            and identity.get("object_id") != expected_identity
        ):
            raise RuntimeError(
                "Rollback journal artifact identity changed"
            )
        content = api.read_file(handle)
        digest = hashlib.sha256(content).hexdigest()
        if (
            expected_sha256 is not None
            and not hmac.compare_digest(digest, expected_sha256)
        ):
            raise RuntimeError(
                "Rollback journal artifact content changed"
            )
        object_id = identity["object_id"]
    finally:
        api.close_handle(handle)

    if api.delete_hybrid_journal_if_identity(
        str(path),
        object_id,
        configuration=configuration,
        authorization_receipt=authorization_receipt,
        expected_sha256=digest,
        expected_descriptor=descriptor,
    ) is not True:
        raise RuntimeError(
            "Rollback journal artifact removal was not verified"
        )


def _record(diagnostic_log, stage, outcome, *, reason=None, exit_code=None):
    if diagnostic_log is not None:
        diagnostic_log.record(
            stage,
            outcome,
            reason=reason,
            exit_code=exit_code,
        )


def _rollback_checkpoint(diagnostic_log, stage, outcome, *, reason=None):
    try:
        _record(diagnostic_log, stage, outcome, reason=reason)
    except Exception:
        # Extra instrumentation must not affect rollback or its exit status.
        pass


def main(argv=None, *, diagnostic_log=None) -> int:
    arguments = parse_custom_action_arguments(argv)
    stage = "authorization-policy"
    recovery_journal = None

    try:
        _record(diagnostic_log, stage, "started")
        require_activation_allowed("testnet")

        if os.name != "nt":
            raise RuntimeError("Windows verification required")

        if re.fullmatch(
            r"[A-Za-z0-9._-]{1,128}",
            arguments.transaction_id,
        ) is None:
            raise RuntimeError("Invalid transaction identity")

        stage = "canonical-roots"
        arguments.program_files, arguments.program_data = (
            canonicalize_windows_roots(
                arguments.program_files,
                arguments.program_data,
            )
        )
        _record(diagnostic_log, stage, "verified")

        def read_evidence(value, maximum):
            if not value:
                raise RuntimeError("Release evidence missing")

            path = Path(value)

            if not path.is_absolute() or not path.is_file():
                raise RuntimeError("Invalid release evidence path")

            with path.open("rb") as stream:
                payload = stream.read(maximum + 1)

            if not 0 < len(payload) <= maximum:
                raise RuntimeError("Invalid release evidence size")

            return payload

        stage = "authorization-reading"
        _record(diagnostic_log, stage, "started")
        authorization = read_evidence(
            arguments.authorization_file, 16384
        )

        signature = read_evidence(
            arguments.authorization_signature_file, 64
        )

        inventory = read_evidence(
            arguments.release_inventory_file, 1024 * 1024
        )

        stage = "authorization-verification"
        _record(diagnostic_log, stage, "started")
        evidence = verify_custom_action_release(
            program_files_root=arguments.program_files,
            program_data_root=arguments.program_data,
            installation_id=arguments.install_id,
            authorization_payload=authorization,
            signature=signature,
            public_key_path=arguments.public_key_file,
            inventory_payload=inventory,
            transaction_id=arguments.transaction_id,
            operation=arguments.operation,
        )
        _record(diagnostic_log, stage, "verified")

        if (
            arguments.payload_sha256 is not None
            and arguments.payload_sha256 != evidence.inventory_sha256
        ):
            raise RuntimeError("Payload argument binding mismatch")

        if (
            arguments.manifest_sha256 is not None
            and arguments.manifest_sha256
            != evidence.runtime_manifest_sha256
        ):
            raise RuntimeError("Manifest argument binding mismatch")

        if arguments.preflight:
            if arguments.operation not in ("provision", "repair", "upgrade"):
                raise RuntimeError("Invalid preflight operation")
            if arguments.operation == "provision" and evidence.durable:
                from installer.hybrid_msi_transaction import (
                    verify_predecessor_uninstalled_for_durable_reinstall,
                )
                verify_predecessor_uninstalled_for_durable_reinstall(None)
            print("HYBRID_MSI_PREFLIGHT=VERIFIED")
            return 0

        stage = "authorization-binding"
        receipt = VerifiedMsiAuthorizationReceipt.issue_verified(
            transaction_id=arguments.transaction_id,
            installation_id=evidence.installation_id,
            payload_sha256=evidence.inventory_sha256,
            signature_sha256=evidence.signature_sha256,
            verified_release_evidence=evidence,
        )

        plan = build_hybrid_msi_provisioning_plan(
            installation_id=evidence.installation_id,
            network="testnet",
            program_files_root=arguments.program_files,
            program_data_root=arguments.program_data,
            runtime_manifest_sha256=evidence.runtime_manifest_sha256,
            payload_sha256=evidence.inventory_sha256,
        )

        state_path = (
            Path(arguments.program_data)
            / "VAQYRON"
            / "testnet"
            / "state"
            / "msi-transaction.json"
        )
        store = MsiTransactionStore(state_path)
        if arguments.operation == "uninstall":
            from installer.hybrid_msi_provisioner import (
                build_hybrid_msi_uninstall_plan,
            )
            uninstall = build_hybrid_msi_uninstall_plan(
                installation_id=evidence.installation_id,
                network="testnet",
                program_files_root=arguments.program_files,
                program_data_root=arguments.program_data,
            )
            print(
                "HYBRID_MSI_UNINSTALL=PLANNED:"
                + uninstall.installation_id
                + ":wallet-preserved:"
                + str(uninstall.preserve_wallet).lower()
            )
            _record(
                diagnostic_log,
                "custom-action",
                "completed",
                reason="Persistent data and wallet remain preserved.",
                exit_code=0,
            )
            return 0

        from installer.hybrid_msi_authorization import (
            MsiSignatureTrustBoundary,
        )
        trust_boundary = MsiSignatureTrustBoundary(
            arguments.public_key_file
        )
        public_key_id, public_key_b64 = trust_boundary.verify_public_anchor()
        if public_key_id != evidence.key_id:
            raise RuntimeError(
                "Pinned release public trust anchor binding mismatch"
            )
        release_public_key_anchor = (
            MsiSignatureTrustBoundary.build_public_anchor_document(
                public_key_id,
                public_key_b64,
            )
        )

        adapter = MsiWindowsProvisioningAdapter(
            arguments.program_files,
            arguments.program_data,
            authorization_receipt=receipt,
        )


        from miner.windows_hybrid_verification import (
            Win32HybridVerificationApi,
        )

        executor = MsiProvisioningExecutor(
            directory_creator=adapter.ensure_directories,
            acl_provider=adapter.apply_acl,
            credential_writer=adapter.persist_credentials,
            json_writer=adapter.persist_config_record,
            verified_release_evidence=evidence,
            verification_api=Win32HybridVerificationApi(),
            release_public_key_anchor=release_public_key_anchor,
        )

        operation_repair = arguments.operation == "repair"
        operation_upgrade = arguments.operation == "upgrade"
        from config.hybrid_runtime import (
            build_hybrid_runtime_configuration,
        )
        from installer.hybrid_msi_transaction import (
            bind_verified_msi_operation,
        )
        from installer.hybrid_journal_bootstrap import (
            bootstrap_provisioning_journal,
            build_journal_paths,
        )
        from provisioning.acl_policy import _WindowsNativeApi

        configuration = build_hybrid_runtime_configuration(
            "testnet",
            program_files_root=arguments.program_files,
            program_data_root=arguments.program_data,
        )

        journal_paths = build_journal_paths(configuration)

        if str(journal_paths.journal) != str(state_path):
            raise RuntimeError("Journal path binding mismatch")

        if configuration.installation_id != evidence.installation_id:
            raise RuntimeError("Installation identity mismatch")

        bind_verified_msi_operation(
            receipt,
            network="testnet",
            installation_id=configuration.installation_id,
            transaction_id=arguments.transaction_id,
            operation=arguments.operation,
            canonical_target=str(journal_paths.directory),
        )
        from installer.hybrid_activation_gate import (
            NativeExecutionContext,
            require_testnet_activation_gate,
        )
        activation_operation = (
            "rollback"
            if arguments.operation == "rollback"
            else "directory"
        )
        stage = "authorization-activation-gate"
        _record(diagnostic_log, stage, "started")
        activation_evidence = require_testnet_activation_gate(
            configuration=configuration,
            authorization_receipt=receipt,
            operation=activation_operation,
            target=str(journal_paths.directory),
        )
        _record(
            diagnostic_log,
            "authorization-activation-gate",
            "verified",
        )

        if arguments.operation == "rollback":
            stage = "native-rollback"
            _record(diagnostic_log, stage, "started")
            from installer.hybrid_native_rollback import (
                restore_native_msi_resources,
                verify_native_msi_restoration,
            )
            from installer.hybrid_journal_bootstrap import (
                retain_journal_directory,
            )
            from installer.hybrid_native_journal import (
                ProtectedJournalBackend,
            )
            from installer.hybrid_msi_transaction import (
                MsiInstallTransaction,
                MsiTransactionError,
                MsiTransactionState,
            )

            if rollback_journal_is_absent(
                store.path,
                arguments.transaction_id,
            ):
                native_api = _WindowsNativeApi()
                from installer.hybrid_bootstrap_recovery import (
                    BootstrapRecoveryJournal,
                )
                with NativeExecutionContext(activation_evidence):
                    recovery_journal = (
                        BootstrapRecoveryJournal.open_optional(
                            configuration,
                            api=native_api,
                            authorization_receipt=receipt,
                        )
                    )
                    if recovery_journal is None:
                        return _report_rollback_not_restored(
                            diagnostic_log,
                            arguments.transaction_id,
                        )
                    try:
                        outcome = recovery_journal.recover_directories()
                    finally:
                        recovery_journal.close()
                mapped = {
                    "RESTORED": "restored-and-verified",
                    "NO-SIDE-EFFECTS": "no-side-effects",
                    "INCOMPLETE": "incomplete-restoration",
                    "UNKNOWN": "unknown",
                }.get(outcome, "unknown")
                reasons = {
                    "RESTORED": "Bootstrap directories were restored and verified.",
                    "NO-SIDE-EFFECTS": "The durable recovery record proves no directory mutation began.",
                    "INCOMPLETE": "One or more newly created directories remain or are nonempty.",
                    "UNKNOWN": "Bootstrap recovery ownership or identity could not be verified.",
                }
                return _report_rollback_outcome(
                    diagnostic_log,
                    arguments.transaction_id,
                    mapped,
                    reason=reasons.get(
                        outcome,
                        "Bootstrap rollback outcome is unknown.",
                    ),
                )

            native_api = _WindowsNativeApi()
            cleanup_initial_journal = False
            early_recovery_outcome = None
            initial_artifact_removed = False
            journal_backend = None
            with NativeExecutionContext(activation_evidence):
                from installer.hybrid_bootstrap_recovery import (
                    BootstrapRecoveryJournal,
                )
                recovery_journal = (
                    BootstrapRecoveryJournal.open_optional(
                        configuration,
                        api=native_api,
                        authorization_receipt=receipt,
                    )
                )
                if recovery_journal is None:
                    raise MsiTransactionError(
                        "Authenticated bootstrap recovery journal is required"
                    )
                archive = recovery_journal.rollback_archive()
                if recovery_journal._transaction_lock_state()["delete_intent"] is not None:
                    # Resume from the durable lock removal intent. Bootstrap
                    # rechecks the namespace before changing anything.
                    outcome = recovery_journal.recover_directories()
                    recovery_journal.close()
                    recovery_journal = None
                    return _report_rollback_outcome(
                        diagnostic_log, arguments.transaction_id,
                        {"RESTORED": "restored-and-verified",
                         "INCOMPLETE": "incomplete-restoration"}.get(outcome, "unknown"),
                        reason="Resumed authenticated bootstrap cleanup.",
                    )
                with retain_journal_directory(
                    configuration,
                    api=native_api,
                ) as retained:
                    retained_paths, parent_handle, parent_identity = retained
                    if retained_paths != journal_paths:
                        raise RuntimeError(
                            "Retained rollback journal path mismatch"
                        )
                    store.attach_bootstrap_recovery(recovery_journal)
                    backend = ProtectedJournalBackend(
                        configuration,
                        api=native_api,
                        parent_handle=parent_handle,
                        parent_identity=parent_identity,
                        authorization_receipt=receipt,
                    )
                    journal_backend = backend
                    store.attach_protected_backend(backend)
                    if backend._bootstrap_recovery is not recovery_journal:
                        raise MsiTransactionError(
                            "Bootstrap recovery journal was not bound before lock acquisition"
                        )
                    with store.exclusive_session():
                        attempt = MsiInstallTransaction(
                            arguments.transaction_id,
                            evidence.installation_id,
                            "testnet",
                            evidence.inventory_sha256,
                            MsiTransactionState.INTERRUPTED,
                        )
                        current_record = (
                            backend.inspect_optional_current_record()
                        )
                        pending_record = backend.inspect_pending_record()
                        resource_history = backend.read_resource_history()
                        resource_staging = (
                            backend.inspect_resource_history_staging()
                        )
                        maintenance_history = backend.read_history_record()
                        _rollback_checkpoint(
                            diagnostic_log,
                            "rollback-journal-probe",
                            "completed",
                            reason=(
                                f"current={current_record is not None} "
                                f"pending={pending_record is not None} "
                                f"resource-history={resource_history is not None} "
                                f"resource-staging={resource_staging} "
                                f"maintenance-history={maintenance_history is not None} "
                                f"archive={archive is not None}"
                            ),
                        )
                        expected_initial_record = json.dumps(
                            {
                                "transaction_id": attempt.transaction_id,
                                "installation_id": attempt.installation_id,
                                "network": attempt.network,
                                "payload_sha256": attempt.payload_sha256,
                                "state": attempt.state.value,
                            },
                            sort_keys=True,
                            separators=(",", ":"),
                            ensure_ascii=True,
                        ).encode("ascii")

                        if archive is not None:
                            if pending_record is not None or resource_staging or maintenance_history is not None:
                                raise MsiTransactionError("Rollback archive conflicts with staged or maintenance state")
                            cleanup_initial_journal = True
                        elif current_record is None:
                            if (
                                resource_history is not None
                                or resource_staging
                                or maintenance_history is not None
                                or recovery_journal is None
                            ):
                                raise MsiTransactionError(
                                    "Unpublished transaction recovery evidence is incomplete"
                                )
                            if pending_record is not None:
                                pending_identity, pending_payload = (
                                    pending_record
                                )
                                if (
                                    not _matches_initial_transaction_prefix(
                                        pending_payload,
                                        expected_initial_record,
                                    )
                                    or not recovery_journal
                                        .verify_uninitialized_recovery_state()
                                ):
                                    raise MsiTransactionError(
                                        "Pending transaction is not safely recoverable"
                                    )
                                from installer.hybrid_journal_record_policy import (
                                    journal_file_descriptor,
                                )
                                pending_path = str(journal_paths.journal) + (
                                    "." + arguments.transaction_id
                                    + ".pending"
                                )
                                _delete_verified_journal_file(
                                    native_api,
                                    pending_path,
                                    journal_file_descriptor(),
                                    configuration=configuration,
                                    authorization_receipt=receipt,
                                    expected_identity=pending_identity,
                                    expected_sha256=hashlib.sha256(
                                        pending_payload
                                    ).hexdigest(),
                                )
                                initial_artifact_removed = True
                            early_recovery_outcome = "DEFERRED"
                        elif pending_record is not None:
                            raise MsiTransactionError(
                                "Pending and published transaction records conflict"
                            )
                        elif (
                            hmac.compare_digest(
                                current_record[1],
                                expected_initial_record,
                            )
                            and resource_history is None
                            and not resource_staging
                            and maintenance_history is None
                            and recovery_journal
                                .verify_uninitialized_recovery_state()
                        ):
                            current_identity, current_payload = current_record
                            from installer.hybrid_journal_record_policy import (
                                journal_file_descriptor,
                            )
                            _delete_verified_journal_file(
                                native_api,
                                journal_paths.journal,
                                journal_file_descriptor(),
                                configuration=configuration,
                                authorization_receipt=receipt,
                                expected_identity=current_identity,
                                expected_sha256=hashlib.sha256(
                                    current_payload
                                ).hexdigest(),
                            )
                            initial_artifact_removed = True
                            early_recovery_outcome = "DEFERRED"
                        else:
                            current = store.read_current()

                            if (
                                current.transaction_id
                                == arguments.transaction_id
                                and current.installation_id
                                == evidence.installation_id
                                and current.payload_sha256
                                == evidence.inventory_sha256
                                and current.state in {
                                    MsiTransactionState.INTERRUPTED,
                                    MsiTransactionState.COMMITTED,
                                }
                            ):
                                _rollback_checkpoint(
                                    diagnostic_log, "rollback-restore-and-verify", "started",
                                )
                                rolled_back = store.rollback(
                                    current,
                                    restorer=lambda transaction: (
                                        restore_native_msi_resources(
                                            store,
                                            transaction,
                                            configuration,
                                            native_api,
                                            receipt,
                                        )
                                    ),
                                    verifier=lambda transaction, result: (
                                        verify_native_msi_restoration(
                                            backend,
                                            transaction,
                                            store.load_optional_resource_history(
                                                transaction
                                            ),
                                        )[1]
                                        == result.postcondition_digest
                                    ),
                                )
                                _rollback_checkpoint(
                                    diagnostic_log, "rollback-restore-and-verify", "completed",
                                    reason="journal-state=" + rolled_back.state.value,
                                )
                                cleanup_initial_journal = (
                                    rolled_back.state
                                    is MsiTransactionState.ROLLED_BACK
                                )
                                if recovery_journal is not None:
                                    history = (
                                        store.load_optional_resource_history(
                                            current
                                        )
                                    )
                                    _, restoration_digest = (
                                        verify_native_msi_restoration(
                                            backend,
                                            current,
                                            history,
                                        )
                                    )
                                    recovery_journal.record_native_restored(
                                        restoration_digest
                                    )
                            elif (
                                current.state
                                    is MsiTransactionState.ROLLED_BACK
                                and current.transaction_id
                                == arguments.transaction_id
                                and current.installation_id
                                == evidence.installation_id
                                and current.payload_sha256
                                == evidence.inventory_sha256
                            ):
                                if recovery_journal is None:
                                    raise MsiTransactionError(
                                        "Durable restoration evidence is unavailable"
                                    )
                                cleanup_initial_journal = True
                                history = (
                                    store.load_optional_resource_history(
                                        attempt
                                    )
                                )
                                if history is None:
                                    restoration_digest = (
                                        recovery_journal
                                        .optional_verified_native_restoration_digest()
                                    )
                                    if restoration_digest is None:
                                        _, restoration_digest = (
                                            verify_native_msi_restoration(
                                                backend,
                                                attempt,
                                                None,
                                            )
                                        )
                                else:
                                    _, restoration_digest = (
                                        verify_native_msi_restoration(
                                            backend,
                                            attempt,
                                            history,
                                        )
                                    )
                                recovery_journal.record_native_restored(
                                    restoration_digest
                                )
                            elif (
                                current.state
                                is MsiTransactionState.COMMITTED
                            ):
                                maintenance = maintenance_history
                                if maintenance is None:
                                    # Lock acquisition has already reauthenticated the
                                    # recorded predecessor and its protected journal.
                                    lock_record = recovery_journal._transaction_lock_state()["record"]
                                    pre_init_unmutated = (
                                        lock_record is None
                                        and recovery_journal.verify_uninitialized_recovery_state()
                                    )
                                    historical_locked = (
                                        lock_record is not None
                                        and lock_record.get("historical") is True
                                    )
                                    if (
                                        (not historical_locked and not pre_init_unmutated)
                                        or current.transaction_id == attempt.transaction_id
                                        or current.installation_id != attempt.installation_id
                                        or current.network != attempt.network
                                        or not _maintenance_rollback_has_no_resource_mutations(
                                            resource_history, resource_staging, recovery_journal,
                                        )
                                    ):
                                        raise MsiTransactionError(
                                            "Rollback transaction journal binding mismatch"
                                        )
                                    early_recovery_outcome = "DEFERRED"
                                else:
                                    try:
                                        previous = json.loads(
                                            maintenance.decode("ascii")
                                        )
                                    except (UnicodeDecodeError, ValueError) as exc:
                                        raise MsiTransactionError(
                                            "Maintenance rollback history is invalid"
                                        ) from exc
                                    if (
                                        type(previous) is not dict
                                        or previous.get("operation")
                                            not in {"repair", "upgrade"}
                                        or previous.get("next_transaction_id")
                                        != arguments.transaction_id
                                        or previous.get("next_payload_sha256")
                                        != evidence.inventory_sha256
                                        or previous.get("previous", {}).get(
                                            "transaction_id"
                                        ) != current.transaction_id
                                        or previous.get("previous", {}).get(
                                            "installation_id"
                                        ) != current.installation_id
                                        or previous.get("previous", {}).get(
                                            "payload_sha256"
                                        ) != current.payload_sha256
                                        or previous.get("previous", {}).get(
                                            "state"
                                        )
                                            != MsiTransactionState.COMMITTED.value
                                    ):
                                        raise MsiTransactionError(
                                            "Completed maintenance rollback binding mismatch"
                                        )
                                    if (
                                        _maintenance_rollback_has_no_resource_mutations(
                                            resource_history,
                                            resource_staging,
                                            recovery_journal,
                                        )
                                    ):
                                        early_recovery_outcome = "DEFERRED"
                                    else:
                                        history = store.require_resource_history(
                                            attempt
                                        )
                                        _, restoration_digest = (
                                            verify_native_msi_restoration(
                                                backend,
                                                attempt,
                                                history,
                                            )
                                        )
                                        if recovery_journal is not None:
                                            recovery_journal.record_native_restored(
                                                restoration_digest
                                            )
                            else:
                                raise MsiTransactionError(
                                    "Rollback transaction journal binding mismatch"
                                )
                        if cleanup_initial_journal:
                            if archive is None:
                                archive = recovery_journal.archive_rollback_records(
                                    backend.inspect_optional_current_record(),
                                    backend.inspect_resource_history_record(),
                                )
                            _retire_archived_rollback_records(backend, recovery_journal, archive)
                if recovery_journal is not None:
                    _rollback_checkpoint(
                        diagnostic_log, "rollback-bootstrap-cleanup", "started",
                    )
                    try:
                        outcome = (
                            early_recovery_outcome
                            if early_recovery_outcome not in (None, "DEFERRED")
                            else recovery_journal.recover_directories()
                        )
                    finally:
                        recovery_journal.close()
                        recovery_journal = None
                    _rollback_checkpoint(
                        diagnostic_log, "rollback-bootstrap-cleanup", "completed",
                        reason="bootstrap-outcome=" + outcome,
                    )
                    if outcome not in {"RESTORED", "NO-SIDE-EFFECTS"}:
                        return _report_rollback_outcome(
                            diagnostic_log,
                            arguments.transaction_id,
                            "incomplete-restoration"
                            if outcome == "INCOMPLETE"
                            else "unknown",
                            reason=(
                                "Native transaction resources were "
                                "verified, but bootstrap directory "
                                "cleanup was not complete."
                            ),
                        )
                    if early_recovery_outcome is not None:
                        return _report_rollback_outcome(
                            diagnostic_log,
                            arguments.transaction_id,
                            "no-side-effects"
                            if outcome == "NO-SIDE-EFFECTS"
                            else "restored-and-verified",
                            reason=(
                                "Authenticated transaction journal state "
                                + (
                                    "was removed and "
                                    if initial_artifact_removed
                                    else "was left unchanged; "
                                )
                                + "bootstrap state was verified."
                            ),
                        )
                else:
                    return _report_rollback_outcome(
                        diagnostic_log,
                        arguments.transaction_id,
                        "unknown",
                        reason=(
                            "Native resources were restored, but durable "
                            "bootstrap evidence is unavailable."
                        ),
                    )
            return _report_rollback_outcome(
                diagnostic_log,
                arguments.transaction_id,
                "restored-and-verified",
                reason="Native rollback restoration was verified.",
            )

        from installer.hybrid_native_journal import (
            ProtectedJournalBackend,
        )

        from installer.hybrid_verified_manifest import (
            build_verified_manifest_document,
        )

        if arguments.operation != "rollback":
            build_verified_manifest_document(
                evidence, receipt, configuration, plan
            )

        native_api = _WindowsNativeApi()

        stage = "native-provisioning"
        _record(diagnostic_log, stage, "started")
        with NativeExecutionContext(activation_evidence):
            from installer.hybrid_bootstrap_recovery import (
                BootstrapRecoveryJournal,
            )

            recovery_journal = BootstrapRecoveryJournal.create(
                configuration,
                api=native_api,
                authorization_receipt=receipt,
            )
            try:
                with bootstrap_provisioning_journal(
                    configuration,
                    api=native_api,
                    authorization_receipt=receipt,
                    recovery_journal=recovery_journal,
                ) as retained:
                    retained_paths, parent_handle, parent_identity = retained

                    if retained_paths != journal_paths:
                        raise RuntimeError(
                            "Retained journal path mismatch"
                        )

                    backend = ProtectedJournalBackend(
                        configuration,
                        api=native_api,
                        parent_handle=parent_handle,
                        parent_identity=parent_identity,
                        authorization_receipt=receipt,
                    )

                    store.attach_protected_backend(backend)
                    store.attach_bootstrap_recovery(recovery_journal)
                    result = executor.execute(
                        plan,
                        preserve_existing_wallet=True,
                        repair=operation_repair,
                        upgrade=operation_upgrade,
                        receipt=receipt,
                        transaction_store=store,
                        transaction_id=arguments.transaction_id,
                        activation_evidence=activation_evidence,
                    )
                recovery_journal.finalize_commit()
            finally:
                recovery_journal.close()
        _record(
            diagnostic_log,
            stage,
            "committed",
            exit_code=0,
        )
        print(
            "HYBRID_MSI_" + arguments.operation.upper()
            + "=COMMITTED:" + result.installation_id
        )
        return 0

    except Exception as exc:
        if recovery_journal is not None:
            try:
                recovery_journal.close()
            except Exception as close_exc:
                if diagnostic_log is not None:
                    diagnostic_log.exception(
                        "bootstrap-recovery-close",
                        close_exc,
                        exit_code=3,
                    )
            recovery_journal = None
        if diagnostic_log is not None:
            diagnostic_log.exception(
                stage,
                exc,
                exit_code=3,
            )
        if (
            arguments.operation == "rollback"
            and stage == "native-rollback"
        ):
            return _report_rollback_outcome(
                diagnostic_log,
                arguments.transaction_id,
                "unknown",
                reason=(
                    "Native rollback restoration could not be verified."
                ),
            )
        print(
            f"HYBRID_MSI=BLOCKED:{type(exc).__name__}",
            file=sys.stderr,
        )
        return 3




def verify_custom_action_release(
    *,
    program_files_root,
    program_data_root,
    installation_id,
    authorization_payload,
    signature,
    public_key_path,
    inventory_payload,
    transaction_id,
    operation,
):
    from config.hybrid_runtime import (
        build_hybrid_runtime_configuration,
    )
    from installer.hybrid_msi_authorization import (
        verify_signed_release_payload,
    )

    program_files_root, program_data_root = canonicalize_windows_roots(
        program_files_root,
        program_data_root,
    )

    configuration = build_hybrid_runtime_configuration(
        "testnet",
        program_files_root=program_files_root,
        program_data_root=program_data_root,
    )

    if installation_id != configuration.installation_id:
        raise RuntimeError("Canonical installation identity mismatch")

    evidence = verify_signed_release_payload(
        authorization_payload=authorization_payload,
        signature=signature,
        public_key_path=public_key_path,
        inventory_payload=inventory_payload,
        configuration=configuration,
        payload_root=Path(str(configuration.storage.binaries)),
        transaction_id=transaction_id,
        expected_operation=operation,
        expected_target=str(configuration.storage.state_root),
    )

    if evidence.installation_id != configuration.installation_id:
        raise RuntimeError("Verified installation identity mismatch")

    if evidence.runtime_manifest_sha256 != hashlib.sha256(
        evidence.runtime_manifest
    ).hexdigest():
        raise RuntimeError("Verified runtime manifest digest mismatch")

    return evidence


if __name__ == "__main__":
    raise SystemExit(main())
