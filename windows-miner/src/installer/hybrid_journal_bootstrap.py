from dataclasses import dataclass
from pathlib import PureWindowsPath

from config.hybrid_runtime import (
    HybridRuntimeConfiguration,
    build_hybrid_runtime_configuration,
)
from provisioning.native_trial_activation import native_gate_enabled


class JournalBootstrapError(RuntimeError):
    pass


@dataclass(frozen=True)
class JournalPaths:
    network: str
    installation_id: str
    directory: PureWindowsPath
    journal: PureWindowsPath
    lock: PureWindowsPath


def build_journal_paths(
    configuration: HybridRuntimeConfiguration,
) -> JournalPaths:
    if type(configuration) is not HybridRuntimeConfiguration:
        raise JournalBootstrapError("Canonical configuration required")

    canonical = build_hybrid_runtime_configuration(
        configuration.network.name,
        program_files_root=configuration.program_files_root,
        program_data_root=configuration.program_data_root,
    )

    if configuration != canonical:
        raise JournalBootstrapError("Configuration binding mismatch")

    directory = canonical.storage.data_root / "state"
    journal = directory / "msi-transaction.json"

    return JournalPaths(
        network=canonical.network.name,
        installation_id=canonical.installation_id,
        directory=directory,
        journal=journal,
        lock=journal.with_name(journal.name + ".lock"),
    )


def _planned_directory_descriptor(configuration, target):
    from copy import deepcopy
    from installer.hybrid_directory_plan import (
        build_complete_directory_plan,
    )

    paths = build_journal_paths(configuration)
    descriptors = [
        descriptor
        for _, path, descriptor in build_complete_directory_plan(
            paths.network,
            configuration.program_files_root,
            configuration.program_data_root,
        )
        if path == target
    ]

    if len(descriptors) != 1:
        raise JournalBootstrapError(
            "Journal directory is absent from the canonical directory plan"
        )

    return deepcopy(descriptors[0])


def journal_directory_descriptor(configuration) -> dict:
    paths = build_journal_paths(configuration)
    return _planned_directory_descriptor(
        configuration, str(paths.directory)
    )


def verify_journal_directory(
    api, handle, paths: JournalPaths, configuration,
):
    if (
        type(paths) is not JournalPaths
        or paths != build_journal_paths(configuration)
    ):
        raise JournalBootstrapError(
            "Canonical journal paths required"
        )

    api.verify_exact_handle_path(handle, str(paths.directory))
    identity = api.identity(handle)

    if (
        type(identity) is not dict
        or identity.get("is_disk") is not True
        or identity.get("is_directory") is not True
        or identity.get("is_reparse") is not False
        or identity.get("delete_pending") is not False
        or identity.get("hard_link_count") != 1
        or not identity.get("object_id")
    ):
        raise JournalBootstrapError("Unsafe journal directory identity")

    if (
        api.descriptor(handle)
        != journal_directory_descriptor(configuration)
    ):
        raise JournalBootstrapError("Journal directory ACL mismatch")

    api.verify_exact_handle_path(handle, str(paths.directory))

    if api.identity(handle) != identity:
        raise JournalBootstrapError("Journal directory identity changed")

    return identity["object_id"]


from contextlib import contextmanager


@contextmanager
def retain_journal_directory(configuration, *, api):
    paths = build_journal_paths(configuration)

    handle = api.open_handle(
        str(paths.directory),
        api.GENERIC_READ
        | api.GENERIC_WRITE
        | api.READ_CONTROL
        | api.FILE_READ_ATTRIBUTES,
        share_mode=api.FILE_SHARE_READ_WRITE,
    )

    try:
        identity = verify_journal_directory(
            api, handle, paths, configuration
        )
        yield paths, handle, identity

        if verify_journal_directory(
            api, handle, paths, configuration
        ) != identity:
            raise JournalBootstrapError("Journal directory binding changed")
    finally:
        api.close_handle(handle)


_NATIVE_JOURNAL_CREATION_ENABLED = False


def create_protected_journal_directory(
    configuration,
    *,
    api,
    parent_handle,
    expected_parent_identity,
    authorization_receipt=None,
):
    if not native_gate_enabled(
        "hybrid_journal_creation",
        _NATIVE_JOURNAL_CREATION_ENABLED,
    ):
        raise JournalBootstrapError(
            "Native journal creation is disabled"
        )

    from installer.hybrid_activation_gate import (
        require_testnet_activation_gate,
    )
    require_testnet_activation_gate(
        configuration=configuration,
        authorization_receipt=authorization_receipt,
        operation="journal",
        target=str(build_journal_paths(configuration).directory),
    )
    paths = build_journal_paths(configuration)

    if not native_gate_enabled(
        "hybrid_journal_creation",
        _NATIVE_JOURNAL_CREATION_ENABLED,
    ):
        raise JournalBootstrapError(
            "Native journal creation is disabled"
        )

    from installer.hybrid_msi_transaction import (
        VerifiedMsiAuthorizationReceipt,
        require_verified_directory_scope,
    )
    if type(authorization_receipt) is not VerifiedMsiAuthorizationReceipt:
        raise JournalBootstrapError(
            "verified journal authorization receipt required"
        )
    canonical_target = str(paths.directory)
    try:
        require_verified_directory_scope(
            authorization_receipt,
            network=configuration.network.name,
            program_files_root=configuration.program_files_root,
            program_data_root=configuration.program_data_root,
            target=canonical_target,
            operation="journal",
        )
    except Exception as exc:
        raise JournalBootstrapError(
            "Journal operation binding mismatch"
        ) from exc

    parent_path = str(paths.directory.parent)
    parent_descriptor = _planned_directory_descriptor(
        configuration, parent_path
    )
    descriptor = journal_directory_descriptor(configuration)

    api.verify_exact_handle_path(parent_handle, parent_path)
    identity = api.identity(parent_handle)

    if (
        type(identity) is not dict
        or identity.get("is_disk") is not True
        or identity.get("is_directory") is not True
        or identity.get("is_reparse") is not False
        or identity.get("delete_pending") is not False
        or identity.get("hard_link_count") != 1
        or not expected_parent_identity
        or identity.get("object_id") != expected_parent_identity
    ):
        raise JournalBootstrapError("Unsafe journal parent identity")

    if api.descriptor(parent_handle) != parent_descriptor:
        raise JournalBootstrapError("Unsafe journal parent ACL")

    handle, created_identity = api._create_directory_native(
        parent_handle,
        identity,
        parent_descriptor,
        descriptor,
        relative_name="state",
        expected_parent_path=parent_path,
        is_runtime_root=False,
        descriptor_builder=api._build_security_descriptor_buffers,
    )

    try:
        if verify_journal_directory(
            api, handle, paths, configuration
        ) != created_identity:
            raise JournalBootstrapError(
                "Created journal directory identity mismatch"
            )

        api.verify_exact_handle_path(parent_handle, parent_path)

        if (
            api.identity(parent_handle) != identity
            or api.descriptor(parent_handle) != parent_descriptor
        ):
            raise JournalBootstrapError("Journal parent binding changed")

        return created_identity
    finally:
        api.close_handle(handle)


@contextmanager
def bootstrap_provisioning_journal(
    configuration, *, api, authorization_receipt,
    recovery_journal,
):
    from installer.hybrid_bootstrap_recovery import (
        BootstrapRecoveryJournal,
    )
    from installer.hybrid_msi_transaction import (
        require_verified_directory_scope,
    )
    from installer.hybrid_native_directory import (
        ensure_hybrid_directory,
    )
    from installer.hybrid_directory_plan import (
        build_complete_directory_plan,
    )

    if not native_gate_enabled(
        "hybrid_journal_creation",
        _NATIVE_JOURNAL_CREATION_ENABLED,
    ):
        raise JournalBootstrapError(
            "Native journal bootstrap is disabled"
        )

    paths = build_journal_paths(configuration)

    network = configuration.network.name
    pf = configuration.program_files_root
    pd = configuration.program_data_root

    require_verified_directory_scope(
        authorization_receipt,
        network=network,
        program_files_root=pf,
        program_data_root=pd,
        target=str(paths.directory),
        operation="journal",
    )

    plan = build_complete_directory_plan(network, pf, pd)

    descriptors = [
        descriptor
        for _, path, descriptor in plan
        if path == str(paths.directory)
    ]

    if descriptors != [journal_directory_descriptor(configuration)]:
        raise JournalBootstrapError(
            "Journal directory policy mismatch"
        )
    if (
        type(recovery_journal) is not BootstrapRecoveryJournal
        or recovery_journal.configuration != configuration
        or recovery_journal.receipt is not authorization_receipt
    ):
        raise JournalBootstrapError(
            "Persistent bootstrap recovery journal is required"
        )

    ensure_hybrid_directory(
        api,
        network,
        pf,
        pd,
        str(paths.directory),
        authorization_receipt=authorization_receipt,
        recovery_journal=recovery_journal,
    )

    with retain_journal_directory(
        configuration, api=api
    ) as retained:
        yield retained
