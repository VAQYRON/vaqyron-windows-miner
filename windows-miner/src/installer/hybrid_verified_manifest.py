import hashlib
import json

from installer.hybrid_msi_authorization import (
    require_verified_release,
    MsiAuthorizationError,
)

from installer.hybrid_msi_transaction import (
    require_verified_msi_receipt,
)

from miner.windows_hybrid_verification import (
    _parse_runtime_manifest,
    _MAX_RUNTIME_MANIFEST_BYTES,
)


def build_verified_manifest_document(
    evidence, receipt, configuration, plan
):
    require_verified_release(evidence)
    require_verified_msi_receipt(receipt)

    if (
        evidence.installation_id != configuration.installation_id
        or evidence.installation_id != receipt.installation_id
        or evidence.installation_id != plan.installation_id
        or evidence.network != configuration.network.name
        or evidence.network != receipt.network
        or evidence.network != plan.network
        or evidence.transaction_id != receipt.transaction_id
        or evidence.release_id != receipt.release_id
        or evidence.operation != receipt.operation
        or evidence.canonical_target != receipt.canonical_target
        or evidence.issued_at != receipt.issued_at
        or evidence.expires_at != receipt.expires_at
        or bool(getattr(evidence, "durable", False)) != bool(getattr(receipt, "durable", False))
        or evidence.inventory_sha256 != receipt.payload_sha256
        or evidence.inventory_sha256 != plan.payload_sha256
        or evidence.signature_sha256 != receipt.signature_sha256
        or evidence.runtime_manifest_sha256
        != plan.runtime_manifest_sha256
    ):
        raise MsiAuthorizationError(
            "Runtime manifest authorization binding mismatch"
        )

    payload = evidence.runtime_manifest

    if (
        type(payload) is not bytes
        or not 0 < len(payload) <= _MAX_RUNTIME_MANIFEST_BYTES
        or hashlib.sha256(payload).hexdigest()
        != evidence.runtime_manifest_sha256
    ):
        raise MsiAuthorizationError(
            "Runtime manifest digest or size mismatch"
        )

    files = _parse_runtime_manifest(payload, configuration)

    if len(files) != evidence.file_count:
        raise MsiAuthorizationError(
            "Runtime manifest file count mismatch"
        )

    document = json.loads(payload.decode("ascii"))

    canonical = json.dumps(
        document,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")

    if canonical != payload:
        raise MsiAuthorizationError(
            "Runtime manifest canonical encoding mismatch"
        )

    return document
