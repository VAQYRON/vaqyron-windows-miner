
from pathlib import PureWindowsPath

from installer.hybrid_directory_authorization import (
    verify_hybrid_creation_parent,
)
from provisioning.native_trial_activation import native_gate_enabled


def _missing_directory_error(exc):
    return (
        isinstance(exc, FileNotFoundError)
        or getattr(exc, "winerror", None) in (2, 3)
    )


def _inspect_existing_shared_root(api, target):
    try:
        handle = api.open_handle(
            target,
            api.GENERIC_READ
            | api.GENERIC_WRITE
            | api.READ_CONTROL
            | api.FILE_READ_ATTRIBUTES,
            share_mode=api.FILE_SHARE_READ_WRITE,
        )
    except Exception as exc:
        if _missing_directory_error(exc):
            return None
        raise

    try:
        api.verify_exact_handle_path(handle, target)
        identity = api.identity(handle)
        if (
            identity.get("is_disk") is not True
            or identity.get("is_directory") is not True
            or identity.get("is_reparse") is not False
            or identity.get("delete_pending") is not False
            or identity.get("hard_link_count") != 1
            or not identity.get("object_id")
        ):
            raise HybridDirectoryCreationError(
                "Shared ProgramData root identity is unsafe"
            )
        descriptor = api.descriptor(handle)
        if (
            api.identity(handle) != identity
            or api.descriptor(handle) != descriptor
        ):
            raise HybridDirectoryCreationError(
                "Shared ProgramData root changed during inspection"
            )
        api.verify_exact_handle_path(handle, target)
        return {
            "identity": identity,
            "descriptor": descriptor,
        }
    finally:
        api.close_handle(handle)


class HybridDirectoryCreationError(RuntimeError):
    pass


def open_parent_directory_handle(api, parent, access):
    return api.open_handle(
        parent,
        access,
        share_mode=api.FILE_SHARE_READ_WRITE,
    )


def prepare_native_directory_creation(
    api, network, program_files_root, program_data_root,
    target, parent_handle, expected_parent_identity,
):
    parent, identity, parent_acl, descriptor = (
        verify_hybrid_creation_parent(
            api, network, program_files_root, program_data_root,
            target, parent_handle, expected_parent_identity,
        )
    )

    relative_name = PureWindowsPath(target).name

    if str(PureWindowsPath(parent) / relative_name) != target:
        raise HybridDirectoryCreationError(
            "Noncanonical directory target"
        )

    return {
        "parent_handle": parent_handle,
        "identity": identity,
        "expected_parent_descriptor": parent_acl,
        "descriptor": descriptor,
        "relative_name": relative_name,
        "expected_parent_path": parent,
        "is_runtime_root": False,
    }


_NATIVE_DIRECTORY_CREATION_ENABLED = False


def create_hybrid_directory(
    api=None,
    network=None,
    program_files_root=None,
    program_data_root=None,
    target=None,
    parent_handle=None,
    expected_parent_identity=None,
    *,
    authorization_receipt=None,
):
    if not native_gate_enabled(
        "hybrid_directory_creation",
        _NATIVE_DIRECTORY_CREATION_ENABLED,
    ):
        raise HybridDirectoryCreationError(
            "Native protected directory creation is disabled until "
            "committed provisioning authorization"
        )

    from config.hybrid_runtime import build_hybrid_runtime_configuration
    from installer.hybrid_activation_gate import require_testnet_activation_gate
    configuration = build_hybrid_runtime_configuration(
        "testnet",
        program_files_root=program_files_root,
        program_data_root=program_data_root,
    )
    try:
        require_testnet_activation_gate(
            configuration=configuration,
            authorization_receipt=authorization_receipt,
            operation="directory",
            target=str(PureWindowsPath(target)),
        )
    except Exception as exc:
        raise HybridDirectoryCreationError(
            "Protected directory activation authorization rejected"
        ) from exc

    from installer.hybrid_msi_transaction import (
        VerifiedMsiAuthorizationReceipt,
        require_verified_directory_scope,
    )

    if type(authorization_receipt) is not VerifiedMsiAuthorizationReceipt:
        raise HybridDirectoryCreationError(
            "verified provisioning authorization receipt required"
        )
    if network != "testnet":
        raise HybridDirectoryCreationError(
            "Cross-network protected directory authorization blocked"
        )
    canonical_target = str(PureWindowsPath(target))
    try:
        require_verified_directory_scope(
            authorization_receipt,
            network=network,
            program_files_root=program_files_root,
            program_data_root=program_data_root,
            target=canonical_target,
            operation="directory",
        )
    except Exception as exc:
        raise HybridDirectoryCreationError(
            "Protected directory operation binding mismatch"
        ) from exc

    prepared = prepare_native_directory_creation(
        api,
        network,
        program_files_root,
        program_data_root,
        target,
        parent_handle,
        expected_parent_identity,
    )

    try:
        handle, created_identity = api._create_directory_native(
            prepared["parent_handle"],
            prepared["identity"],
            prepared["expected_parent_descriptor"],
            prepared["descriptor"],
            relative_name=prepared["relative_name"],
            expected_parent_path=prepared["expected_parent_path"],
            is_runtime_root=prepared["is_runtime_root"],
            descriptor_builder=lambda descriptor: (
                api._build_hybrid_security_descriptor_buffers(
                    network,
                    program_files_root,
                    program_data_root,
                    target,
                    descriptor,
                )
            ),
        )
        try:
            api.verify_exact_handle_path(handle, target)
            identity = api.identity(handle)
            if (
                identity.get("object_id") != created_identity
                or identity.get("is_reparse")
                or identity.get("hard_link_count") != 1
                or identity.get("delete_pending")
                or not identity.get("is_directory")
                or api.descriptor(handle) != prepared["descriptor"]
            ):
                raise HybridDirectoryCreationError(
                    "Created protected directory identity mismatch"
                )
            return created_identity
        finally:
            api.close_handle(handle)
    except FileExistsError:
        raise
    except HybridDirectoryCreationError:
        raise
    except Exception as exc:
        raise HybridDirectoryCreationError(
            "Protected directory creation failed"
        ) from exc


def ensure_hybrid_directory(
    api, network, program_files_root, program_data_root,
    target, *, authorization_receipt, recovery_journal=None, existing_only=False,
):
    from installer.hybrid_msi_transaction import (
        require_verified_directory_scope,
    )
    from installer.hybrid_directory_plan import (
        build_complete_directory_plan,
    )

    if not native_gate_enabled(
        "hybrid_directory_creation",
        _NATIVE_DIRECTORY_CREATION_ENABLED,
    ):
        raise HybridDirectoryCreationError(
            "Native protected directory creation is disabled"
        )

    require_verified_directory_scope(
        authorization_receipt,
        network=network,
        program_files_root=program_files_root,
        program_data_root=program_data_root,
        target=target,
        operation="directory",
    )

    plan = build_complete_directory_plan(
        network, program_files_root, program_data_root
    )

    if type(existing_only) is not bool or (existing_only and recovery_journal is not None):
        raise HybridDirectoryCreationError("Invalid directory verification mode")
    requested = PureWindowsPath(target)
    completed = []

    access = (
        api.GENERIC_READ
        | api.GENERIC_WRITE
        | api.READ_CONTROL
        | api.FILE_READ_ATTRIBUTES
    )

    for _, directory, descriptor in plan:
        candidate = PureWindowsPath(directory)

        if candidate != requested and candidate not in requested.parents:
            continue

        require_verified_directory_scope(
            authorization_receipt,
            network=network,
            program_files_root=program_files_root,
            program_data_root=program_data_root,
            target=directory,
            operation="directory",
        )

        if (
            recovery_journal is not None
            and recovery_journal.receipt is authorization_receipt
            and authorization_receipt.operation == "provision"
            and recovery_journal.verify_recorded_directory(directory)
        ):
            completed.append(directory)
            continue

        parent = str(candidate.parent)
        shared_root = str(PureWindowsPath(program_data_root) / "VAQYRON")
        legacy_root_descriptor = None
        prior_root_identity = None
        if network == "testnet" and directory == shared_root:
            from installer.hybrid_directory_plan import (
                legacy_shared_root_descriptor,
            )

            existing_root = _inspect_existing_shared_root(
                api, directory
            )
            if existing_root is not None:
                actual_descriptor = existing_root["descriptor"]
                if actual_descriptor == descriptor:
                    pass
                elif actual_descriptor == legacy_shared_root_descriptor():
                    if recovery_journal is None:
                        raise HybridDirectoryCreationError(
                            "Legacy shared root requires durable recovery evidence"
                        )
                    legacy_root_descriptor = actual_descriptor
                    prior_root_identity = existing_root["identity"]
                else:
                    raise HybridDirectoryCreationError(
                        "Shared ProgramData root ACL is not a recognized policy"
                    )

        parent_handle = open_parent_directory_handle(
            api, parent, access
        )

        try:
            parent_identity = api.identity(parent_handle)
            parent_object_id = parent_identity.get("object_id")

            prepared = prepare_native_directory_creation(
                api, network, program_files_root,
                program_data_root, directory,
                parent_handle, parent_object_id,
            )

            if recovery_journal is not None:
                recovery_journal.record_intent(
                    directory,
                    descriptor,
                    prepared["identity"],
                    prior_descriptor=legacy_root_descriptor,
                    target_identity=prior_root_identity,
                )

            created_id = None
            creation_conflict = None
            if not existing_only:
                try:
                    created_id = create_hybrid_directory(
                        api=api,
                        network=network,
                        program_files_root=program_files_root,
                        program_data_root=program_data_root,
                        target=directory,
                        parent_handle=parent_handle,
                        expected_parent_identity=parent_object_id,
                        authorization_receipt=authorization_receipt,
                    )
                except FileExistsError as exc:
                    creation_conflict = exc

            directory_access = access
            if (
                directory == shared_root
                and legacy_root_descriptor is not None
            ):
                directory_access |= api.WRITE_DAC | api.WRITE_OWNER

            handle = api.open_handle(
                directory, directory_access, api.FILE_SHARE_READ_WRITE
            )

            try:
                api.verify_exact_handle_path(handle, directory)
                identity = api.identity(handle)
                actual_descriptor = api.descriptor(handle)

                if (
                    identity.get("is_disk") is not True
                    or identity.get("is_directory") is not True
                    or identity.get("is_reparse") is not False
                    or identity.get("delete_pending") is not False
                    or identity.get("hard_link_count") != 1
                    or not identity.get("object_id")
                    or (
                        created_id is not None
                        and identity.get("object_id") != created_id
                    )
                    or (
                        actual_descriptor != descriptor
                        and not (
                            directory == shared_root
                            and legacy_root_descriptor is not None
                            and identity == prior_root_identity
                            and actual_descriptor == legacy_root_descriptor
                        )
                    )
                ):
                    error = HybridDirectoryCreationError(
                        "Protected directory verification failed"
                    )
                    if creation_conflict is not None:
                        raise error from creation_conflict
                    raise error

                if (
                    legacy_root_descriptor is not None
                    and directory == shared_root
                ):
                    if (
                        identity != prior_root_identity
                        or actual_descriptor != legacy_root_descriptor
                    ):
                        raise HybridDirectoryCreationError(
                            "Legacy shared root changed before migration"
                        )
                    api.apply_hybrid_directory_descriptor(
                        handle,
                        network,
                        program_files_root,
                        program_data_root,
                        directory,
                        descriptor,
                    )
                    api.verify_exact_handle_path(handle, directory)
                    if (
                        api.identity(handle) != identity
                        or api.descriptor(handle) != descriptor
                    ):
                        raise HybridDirectoryCreationError(
                            "Shared ProgramData root migration verification failed"
                        )
                    actual_descriptor = descriptor

                if actual_descriptor != descriptor:
                    error = HybridDirectoryCreationError(
                        "Protected directory verification failed"
                    )
                    if creation_conflict is not None:
                        raise error from creation_conflict
                    raise error

                if (
                    api.identity(parent_handle)
                    != prepared["identity"]
                    or api.descriptor(parent_handle)
                    != prepared["expected_parent_descriptor"]
                ):
                    raise HybridDirectoryCreationError(
                        "Protected parent changed"
                    )

                api.verify_exact_handle_path(
                    parent_handle, parent
                )

                if recovery_journal is not None:
                    recovery_journal.record_result(
                        directory,
                        created=created_id is not None,
                        identity=identity,
                        descriptor=descriptor,
                    )

                completed.append(directory)
            finally:
                api.close_handle(handle)
        finally:
            api.close_handle(parent_handle)

    if not completed or completed[-1] != target:
        raise HybridDirectoryCreationError(
            "Requested directory was not verified"
        )

    return tuple(completed)
