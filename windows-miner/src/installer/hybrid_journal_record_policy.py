
"""Canonical protected transaction record policy."""

import re

from installer.hybrid_journal_bootstrap import (
    build_journal_paths,
    journal_directory_descriptor,
)


class JournalRecordPolicyError(RuntimeError):
    pass


def build_journal_record_plan(configuration, transaction_id):
    if (
        type(transaction_id) is not str
        or re.fullmatch(
            r"[A-Za-z0-9._-]{1,128}", transaction_id
        ) is None
        or transaction_id in (".", "..")
    ):
        raise JournalRecordPolicyError(
            "Invalid transaction identity"
        )

    paths = build_journal_paths(configuration)

    if paths.network != "testnet":
        raise JournalRecordPolicyError(
            "Only TESTNET journal provisioning permitted"
        )

    history = paths.journal.with_name(
        paths.journal.name + "." + transaction_id + ".previous"
    )
    resources = paths.journal.with_name(
        paths.journal.name + "." + transaction_id + ".resources.json"
    )

    return {
        "journal": str(paths.journal),
        "lock": str(paths.lock),
        "history": str(history),
        "resources": str(resources),
    }


def authorize_journal_record(
    configuration, target, *, authorization_receipt
):
    from installer.hybrid_msi_transaction import (
        require_verified_directory_scope,
    )

    paths = build_journal_paths(configuration)

    require_verified_directory_scope(
        authorization_receipt,
        network=paths.network,
        program_files_root=configuration.program_files_root,
        program_data_root=configuration.program_data_root,
        target=str(paths.directory),
        operation="journal",
    )

    plan = build_journal_record_plan(
        configuration,
        authorization_receipt.transaction_id,
    )

    if type(target) is not str or target not in plan.values():
        raise JournalRecordPolicyError(
            "Unauthorized journal record"
        )

    if (
        target == plan["history"]
        and authorization_receipt.operation
            not in ("repair", "upgrade", "rollback")
        and not (
            authorization_receipt.operation == "provision"
            and authorization_receipt.durable
        )
    ):
        raise JournalRecordPolicyError(
            "Maintenance history not authorized"
        )
    if (
        target == plan["resources"]
        and authorization_receipt.operation
            not in ("provision", "repair", "upgrade", "rollback")
    ):
        raise JournalRecordPolicyError(
            "Resource rollback history not authorized"
        )

    parent_descriptor = journal_directory_descriptor(configuration)

    return {
        "target": target,
        "parent": str(paths.directory),
        "parent_descriptor": parent_descriptor,
    }


def authorize_historical_journal_history(
    configuration, target, historical_transaction_id, *, authorization_receipt
):
    """Authorize read-only inspection of a predecessor transaction's canonical .previous record."""
    from installer.hybrid_msi_transaction import (
        require_verified_directory_scope,
    )

    paths = build_journal_paths(configuration)

    require_verified_directory_scope(
        authorization_receipt,
        network=paths.network,
        program_files_root=configuration.program_files_root,
        program_data_root=configuration.program_data_root,
        target=str(paths.directory),
        operation="journal",
    )

    if authorization_receipt.operation not in ("repair", "upgrade", "rollback") and not (
        authorization_receipt.operation == "provision"
        and authorization_receipt.durable
    ):
        raise JournalRecordPolicyError(
            "Historical maintenance history read not authorized"
        )

    if (
        type(historical_transaction_id) is not str
        or historical_transaction_id == authorization_receipt.transaction_id
    ):
        raise JournalRecordPolicyError(
            "Invalid historical transaction identity"
        )

    historical_plan = build_journal_record_plan(
        configuration,
        historical_transaction_id,
    )

    if type(target) is not str or target != historical_plan["history"]:
        raise JournalRecordPolicyError(
            "Unauthorized historical journal record"
        )

    parent_descriptor = journal_directory_descriptor(configuration)

    return {
        "target": target,
        "parent": str(paths.directory),
        "parent_descriptor": parent_descriptor,
        "historical_transaction_id": historical_transaction_id,
    }


def journal_file_descriptor():
    from copy import deepcopy
    from provisioning.acl_policy import _WindowsNativeApi

    descriptor = deepcopy(
        _WindowsNativeApi.restricted_staging_descriptor()
    )

    for ace in descriptor["aces"]:
        ace["inherit"] = "none"

    return descriptor


def build_native_journal_descriptor(
    configuration, target, descriptor, *,
    api, authorization_receipt,
):
    from installer.hybrid_sid_policy import (
        validate_hybrid_descriptor,
    )

    authorize_journal_record(
        configuration,
        target,
        authorization_receipt=authorization_receipt,
    )

    expected = journal_file_descriptor()

    if descriptor != expected:
        raise JournalRecordPolicyError(
            "Noncanonical journal file descriptor"
        )

    owner, aces = validate_hybrid_descriptor(
        "testnet", expected
    )

    return api._allocate_security_descriptor_buffers(
        owner, aces
    )


def authorize_journal_staging(
    configuration, target, *, authorization_receipt,
):
    from pathlib import PureWindowsPath

    paths = build_journal_paths(configuration)

    authorize_journal_record(
        configuration,
        str(paths.journal),
        authorization_receipt=authorization_receipt,
    )

    if authorization_receipt.operation not in (
        "provision", "repair", "upgrade", "rollback",
    ):
        raise JournalRecordPolicyError(
            "Journal staging operation not authorized"
        )

    transaction_id = authorization_receipt.transaction_id

    expected = paths.journal.with_name(
        paths.journal.name + "." + transaction_id + ".pending"
    )

    if type(target) is not str or target != str(expected):
        raise JournalRecordPolicyError(
            "Unauthorized journal staging target"
        )

    return {
        "target": target,
        "parent": str(paths.directory),
        "relative_name": PureWindowsPath(target).name,
        "parent_descriptor": journal_directory_descriptor(configuration),
        "descriptor": journal_file_descriptor(),
        "destination": str(paths.journal),
    }


def build_native_journal_staging_descriptor(
    configuration, target, descriptor, *,
    api, authorization_receipt,
):
    from installer.hybrid_sid_policy import (
        validate_hybrid_descriptor,
    )

    policy = authorize_journal_staging(
        configuration,
        target,
        authorization_receipt=authorization_receipt,
    )

    if descriptor != policy["descriptor"]:
        raise JournalRecordPolicyError(
            "Journal staging ACL mismatch"
        )

    owner, aces = validate_hybrid_descriptor(
        "testnet", descriptor
    )

    return api._allocate_security_descriptor_buffers(
        owner, aces
    )
