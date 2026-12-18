
"""Read-only protected Hybrid installation journal verification."""

import hashlib
import json
import re

from installer.hybrid_journal_bootstrap import (
    build_journal_paths,
    journal_directory_descriptor,
)
from installer.hybrid_native_journal import (
    journal_file_descriptor,
)
from installer.hybrid_msi_transaction import (
    MsiInstallTransaction,
    MsiTransactionState,
)
from miner.windows_hybrid_verification import NativePathSnapshot


class HybridRuntimeJournalError(RuntimeError):
    pass


def _unique_fields(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise HybridRuntimeJournalError(
                "Duplicate journal field"
            )
        result[key] = value

    return result


def _verify_snapshot(snapshot, target, descriptor, *, directory):
    if (
        type(snapshot) is not NativePathSnapshot
        or type(snapshot.path) is not str
        or snapshot.path.replace("/", "\\").casefold()
           != target.replace("/", "\\").casefold()
        or snapshot.is_directory is not directory
        or snapshot.is_reparse is not False
        or snapshot.delete_pending is not False
        or type(snapshot.hard_link_count) is not int
        or snapshot.hard_link_count != 1
        or snapshot.owner_sid != "S-1-5-18"
        or snapshot.security_descriptor != descriptor
    ):
        raise HybridRuntimeJournalError(
            "Unsafe journal object"
        )

    identity = snapshot.identity

    if (
        type(identity) is not tuple
        or len(identity) != 2
        or type(identity[0]) is not int
        or not 0 <= identity[0] < 2**64
        or type(identity[1]) is not str
        or re.fullmatch(r"[0-9a-f]{32}", identity[1]) is None
    ):
        raise HybridRuntimeJournalError(
            "Invalid journal object identity"
        )

    return snapshot


def verify_committed_runtime_journal(
    configuration, trust_document, *, api
):
    from installer.hybrid_local_trust import (
        validate_trust_document,
    )
    from installer.hybrid_trusted_roots import (
        verify_windows_roots,
    )

    if configuration.network.name != "testnet":
        raise HybridRuntimeJournalError(
            "Unsupported runtime network"
        )

    verify_windows_roots(
        configuration.program_files_root,
        configuration.program_data_root,
    )

    validate_trust_document(
        configuration, trust_document
    )

    paths = build_journal_paths(configuration)

    parent = str(paths.directory)
    target = str(paths.journal)

    parent_acl = journal_directory_descriptor(configuration)
    file_acl = journal_file_descriptor()

    def read_parent():
        return _verify_snapshot(
            api.inspect_path(parent),
            parent,
            parent_acl,
            directory=True,
        )

    def read_journal():
        snapshot = _verify_snapshot(
            api.inspect_path(
                target,
                read_content=True,
                max_bytes=65536,
            ),
            target,
            file_acl,
            directory=False,
        )

        if (
            type(snapshot.content) is not bytes
            or type(snapshot.size) is not int
            or not 1 <= snapshot.size <= 65536
            or len(snapshot.content) != snapshot.size
            or hashlib.sha256(
                snapshot.content
            ).hexdigest() != snapshot.sha256
        ):
            raise HybridRuntimeJournalError(
                "Invalid journal content evidence"
            )

        return snapshot

    parent_before = read_parent()
    snapshot = read_journal()

    try:
        document = json.loads(
            snapshot.content.decode("ascii"),
            object_pairs_hook=_unique_fields,
        )

        if type(document) is not dict or set(document) != {
            "transaction_id",
            "installation_id",
            "network",
            "payload_sha256",
            "state",
        }:
            raise HybridRuntimeJournalError(
                "Invalid journal schema"
            )

        transaction = MsiInstallTransaction(
            document["transaction_id"],
            document["installation_id"],
            document["network"],
            document["payload_sha256"],
            MsiTransactionState(document["state"]),
        )

    except (ValueError, TypeError, KeyError) as exc:
        raise HybridRuntimeJournalError(
            "Invalid journal document"
        ) from exc

    if (
        transaction.state is not MsiTransactionState.COMMITTED
        or transaction.installation_id != paths.installation_id
        or transaction.network != paths.network
        or transaction.transaction_id
           != trust_document["transaction_id"]
        or transaction.payload_sha256
           != trust_document["inventory_sha256"]
    ):
        raise HybridRuntimeJournalError(
            "Committed journal binding mismatch"
        )

    if read_journal() != snapshot:
        raise HybridRuntimeJournalError(
            "Journal changed during verification"
        )

    if read_parent() != parent_before:
        raise HybridRuntimeJournalError(
            "Journal directory changed during verification"
        )

    return {
        "transaction_id": transaction.transaction_id,
        "installation_id": transaction.installation_id,
        "network": transaction.network,
        "inventory_sha256": transaction.payload_sha256,
        "journal_identity": snapshot.identity,
        "journal_sha256": snapshot.sha256,
    }
