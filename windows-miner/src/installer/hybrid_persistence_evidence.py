"""Protected hybrid configuration persistence verification."""

import hashlib
import json
import re

from installer.hybrid_config_record_policy import (
    authorize_config_record,
)
from miner.windows_hybrid_verification import (
    NativePathSnapshot,
)


class HybridPersistenceEvidenceError(RuntimeError):
    pass


def verify_persisted_config_record(
    configuration,
    target,
    document,
    evidence,
    *,
    api,
    authorization_receipt,
):
    policy = authorize_config_record(
        configuration,
        target,
        authorization_receipt=authorization_receipt,
    )

    if type(document) is not dict or not document:
        raise HybridPersistenceEvidenceError(
            "Invalid configuration document"
        )

    payload = json.dumps(
        document,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")

    if not 1 <= len(payload) <= policy["max_bytes"]:
        raise HybridPersistenceEvidenceError(
            "Invalid configuration payload size"
        )

    digest = hashlib.sha256(payload).hexdigest()

    if (
        type(evidence) is not dict
        or set(evidence) != {
            "target", "object_id", "size", "sha256"
        }
        or evidence["target"] != target
        or type(evidence["size"]) is not int
        or evidence["size"] != len(payload)
        or evidence["sha256"] != digest
    ):
        raise HybridPersistenceEvidenceError(
            "Invalid persistence evidence"
        )

    identity = evidence["object_id"]

    if (
        type(identity) is not tuple
        or len(identity) != 2
        or type(identity[0]) is not int
        or not 0 <= identity[0] < 2**64
        or type(identity[1]) is not str
        or re.fullmatch(r"[0-9a-f]{32}", identity[1]) is None
    ):
        raise HybridPersistenceEvidenceError(
            "Invalid physical file identity"
        )

    snapshot = api.inspect_path(
        target,
        read_content=True,
        max_bytes=policy["max_bytes"],
    )

    if (
        type(snapshot) is not NativePathSnapshot
        or snapshot.path != target
        or snapshot.identity != identity
        or type(snapshot.size) is not int
        or snapshot.size != len(payload)
        or snapshot.is_directory is not False
        or snapshot.is_reparse is not False
        or snapshot.delete_pending is not False
        or type(snapshot.hard_link_count) is not int
        or snapshot.hard_link_count != 1
        or snapshot.owner_sid != "S-1-5-18"
        or snapshot.security_descriptor != policy["descriptor"]
        or type(snapshot.content) is not bytes
        or snapshot.content != payload
        or snapshot.sha256 != digest
    ):
        raise HybridPersistenceEvidenceError(
            "Physical configuration verification failed"
        )

    return snapshot
