
"""Protected read-only runtime signing trust verification."""

import hashlib
import json
import re

from installer.hybrid_local_trust import (
    validate_trust_document,
    encode_trust_document,
)
from installer.hybrid_config_record_policy import (
    build_config_record_plan,
)
from installer.hybrid_runtime_journal import (
    verify_committed_runtime_journal,
    _verify_snapshot,
    _unique_fields,
)
from installer.hybrid_trusted_roots import (
    verify_windows_roots,
)


class HybridRuntimeTrustError(RuntimeError):
    pass


def verify_runtime_local_trust(
    configuration,
    runtime_manifest_sha256,
    *,
    api,
    role=None,
):
    if role not in (None, "core", "miner"):
        raise HybridRuntimeTrustError(
            "Invalid runtime trust verification role"
        )
    if configuration.network.name != "testnet":
        raise HybridRuntimeTrustError(
            "Unsupported runtime network"
        )

    verify_windows_roots(
        configuration.program_files_root,
        configuration.program_data_root,
    )

    if (
        type(runtime_manifest_sha256) is not str
        or re.fullmatch(
            r"[0-9a-f]{64}",
            runtime_manifest_sha256,
        ) is None
    ):
        raise HybridRuntimeTrustError(
            "Invalid runtime manifest digest"
        )

    target = str(
        configuration.storage.config_root
        / "hybrid-local-signing-trust.json"
    )

    policy = build_config_record_plan(
        configuration
    )[target]

    parent = str(policy["parent"])

    def read_parent():
        return _verify_snapshot(
            api.inspect_path(parent),
            parent,
            policy["parent_descriptor"],
            directory=True,
        )

    def read_trust():
        snapshot = _verify_snapshot(
            api.inspect_path(
                target,
                read_content=True,
                max_bytes=policy["max_bytes"],
            ),
            target,
            policy["descriptor"],
            directory=False,
        )

        if (
            type(snapshot.content) is not bytes
            or type(snapshot.size) is not int
            or not 1 <= snapshot.size <= policy["max_bytes"]
            or len(snapshot.content) != snapshot.size
            or hashlib.sha256(
                snapshot.content
            ).hexdigest() != snapshot.sha256
        ):
            raise HybridRuntimeTrustError(
                "Invalid protected trust evidence"
            )

        return snapshot

    parent_before = read_parent()
    snapshot = read_trust()

    try:
        document = json.loads(
            snapshot.content.decode("ascii"),
            object_pairs_hook=_unique_fields,
        )
    except (ValueError, TypeError) as exc:
        raise HybridRuntimeTrustError(
            "Invalid trust document"
        ) from exc

    public_blob = validate_trust_document(
        configuration,
        document,
    )

    if encode_trust_document(document) != snapshot.content:
        raise HybridRuntimeTrustError(
            "Noncanonical trust document"
        )

    if (
        document["runtime_manifest_sha256"]
        != runtime_manifest_sha256
    ):
        raise HybridRuntimeTrustError(
            "Trust manifest binding mismatch"
        )

    journal = None
    if role is None:
        journal = verify_committed_runtime_journal(
            configuration,
            document,
            api=api,
        )

    if read_trust() != snapshot:
        raise HybridRuntimeTrustError(
            "Protected trust changed"
        )

    if read_parent() != parent_before:
        raise HybridRuntimeTrustError(
            "Trust directory changed"
        )

    if role is None and verify_committed_runtime_journal(
        configuration,
        document,
        api=api,
    ) != journal:
        raise HybridRuntimeTrustError(
            "Committed journal changed"
        )

    return {
        "key_id": document["key_id"],
        "public_blob": public_blob,
        "transaction_id": document["transaction_id"],
        "release_id": document["release_id"],
        "inventory_sha256": document["inventory_sha256"],
        "runtime_manifest_sha256": runtime_manifest_sha256,
        "trust_identity": snapshot.identity,
        "trust_sha256": snapshot.sha256,
        "journal_verified": role is None,
        "journal_identity": (
            None if journal is None else journal["journal_identity"]
        ),
        "journal_sha256": (
            None if journal is None else journal["journal_sha256"]
        ),
    }


def verify_runtime_authorization_signature(
    configuration,
    payload,
    runtime_manifest_sha256,
    *,
    api,
    role=None,
):
    from miner.windows_hybrid_verification import (
        _extract_signed_authorization_fields,
    )
    from installer.hybrid_local_cng import (
        authorization_digest,
        validate_signature,
        verify_local_signature,
    )

    authorization_digest(payload)

    extracted = _extract_signed_authorization_fields(
        payload
    )

    fields = extracted["signed_fields"]
    signature = extracted["signature"]

    validate_signature(signature)

    if (
        fields["installation_id"]
        != configuration.installation_id
        or fields["network"]
        != configuration.network.name
        or fields["runtime_manifest_sha256"]
        != runtime_manifest_sha256
    ):
        raise HybridRuntimeTrustError(
            "Signed authorization binding mismatch"
        )

    trusted = verify_runtime_local_trust(
        configuration,
        runtime_manifest_sha256,
        api=api,
        role=role,
    )

    if fields["signing_key_id"] != trusted["key_id"]:
        raise HybridRuntimeTrustError(
            "Authorization signing key mismatch"
        )

    canonical_payload = json.dumps(
        fields,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")

    authorization_digest(canonical_payload)

    verify_local_signature(
        trusted["public_blob"],
        canonical_payload,
        signature,
        expected_key_id=trusted["key_id"],
    )

    if verify_runtime_local_trust(
        configuration,
        runtime_manifest_sha256,
        api=api,
        role=role,
    ) != trusted:
        raise HybridRuntimeTrustError(
            "Runtime signing trust changed"
        )

    return {
        "signed_fields": fields,
        "native_fields": extracted["native_fields"],
        "signing_key_id": trusted["key_id"],
        "authorization_sha256":
            hashlib.sha256(payload).hexdigest(),
        "signed_payload_sha256":
            hashlib.sha256(canonical_payload).hexdigest(),
        "signature_sha256":
            hashlib.sha256(signature).hexdigest(),
        "trust_evidence": trusted,
    }


class RuntimeLocalSignatureTrustBoundary:
    """Verify machine-local authorization against committed trust."""

    def __init__(self, configuration, runtime_manifest_sha256, *, api, role=None):
        if role not in (None, "core", "miner"):
            raise HybridRuntimeTrustError(
                "Invalid runtime trust verification role"
            )
        self._configuration = configuration
        self._manifest_sha256 = runtime_manifest_sha256
        self._api = api
        self._role = role

    def verify_signature(
        self,
        payload,
        *,
        key_id,
        algorithm,
        signature,
    ):
        import base64

        from config.hybrid_install_authorization import (
            TrustedSignatureReceipt,
        )
        from installer.hybrid_local_cng import (
            authorization_digest,
            validate_signature,
        )

        authorization_digest(payload)
        validate_signature(signature)

        if (
            type(key_id) is not str
            or re.fullmatch(r"[0-9a-f]{64}", key_id) is None
            or algorithm != "ECDSA-P256-SHA256"
        ):
            raise HybridRuntimeTrustError(
                "Invalid local signature identity"
            )

        try:
            fields = json.loads(
                payload.decode("ascii"),
                object_pairs_hook=_unique_fields,
            )
        except (ValueError, TypeError) as exc:
            raise HybridRuntimeTrustError(
                "Invalid signed runtime payload"
            ) from exc

        if type(fields) is not dict:
            raise HybridRuntimeTrustError(
                "Invalid signed runtime fields"
            )

        canonical = json.dumps(
            fields,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")

        if (
            canonical != payload
            or fields.get("signing_key_id") != key_id
            or fields.get("signature_algorithm") != algorithm
        ):
            raise HybridRuntimeTrustError(
                "Local signature payload binding mismatch"
            )

        envelope = json.dumps(
            {
                "schema_magic": "VAQYRON-HYBRID-AUTHORIZATION",
                "authorization": fields,
                "signature": base64.b64encode(signature).decode("ascii"),
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")

        evidence = verify_runtime_authorization_signature(
            self._configuration,
            envelope,
            self._manifest_sha256,
            api=self._api,
            role=self._role,
        )

        payload_hash = hashlib.sha256(payload).hexdigest()
        signature_hash = hashlib.sha256(signature).hexdigest()

        if (
            evidence["signing_key_id"] != key_id
            or evidence["signed_fields"] != fields
            or evidence["signed_payload_sha256"] != payload_hash
            or evidence["signature_sha256"] != signature_hash
            or evidence["authorization_sha256"]
            != hashlib.sha256(envelope).hexdigest()
        ):
            raise HybridRuntimeTrustError(
                "Local signature receipt mismatch"
            )

        return TrustedSignatureReceipt(
            key_id=key_id,
            algorithm=algorithm,
            payload_sha256=payload_hash,
            signature_sha256=signature_hash,
        )
