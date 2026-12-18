
"""Canonical machine-local signing trust document."""

import base64
import hashlib
import json
import re

from installer.hybrid_local_signing_policy import (
    build_local_signing_policy,
    transaction_key_name,
    HybridLocalSigningPolicyError,
)
from installer.hybrid_local_cng import (
    validate_public_blob,
    require_local_key_transaction,
)
from provisioning.native_trial_activation import native_gate_enabled


class HybridLocalTrustError(RuntimeError):
    pass


_FIELDS = frozenset({
    "schema_version",
    "installation_id",
    "network",
    "key_name",
    "provider",
    "algorithm",
    "key_id",
    "public_key",
    "transaction_id",
    "release_id",
    "inventory_sha256",
    "runtime_manifest_sha256",
})


def encode_trust_document(document):
    if type(document) is not dict:
        raise HybridLocalTrustError("Invalid trust document")

    payload = json.dumps(
        document,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")

    if not 1 <= len(payload) <= 16384:
        raise HybridLocalTrustError("Invalid trust document size")

    return payload


def validate_trust_document(configuration, document):
    policy = build_local_signing_policy(configuration)

    if type(document) is not dict or type(document.get("schema_version")) is not int:
        raise HybridLocalTrustError("Invalid trust schema")
    version = document["schema_version"]
    fields = _FIELDS if version == 1 else _FIELDS | {"key_origin_transaction_id"}
    if version not in {1, 2} or set(document) != fields:
        raise HybridLocalTrustError("Unexpected trust fields")
    for name in fields - {"schema_version"}:
        if type(document[name]) is not str:
            raise HybridLocalTrustError("Invalid trust field type")
    origin = document.get("key_origin_transaction_id")
    try:
        key_name = policy.key_name if origin is None else transaction_key_name(configuration, origin)
    except HybridLocalSigningPolicyError as exc:
        raise HybridLocalTrustError("Invalid trust key origin") from exc

    expected = {
        "installation_id": policy.installation_id,
        "network": policy.network,
        "key_name": key_name,
        "provider": policy.provider,
        "algorithm": policy.algorithm,
    }

    for name, value in expected.items():
        if document[name] != value:
            raise HybridLocalTrustError(
                "Trust policy mismatch: " + name
            )

    for name in ("transaction_id", "release_id"):
        if re.fullmatch(
            r"[A-Za-z0-9._-]{1,128}", document[name]
        ) is None:
            raise HybridLocalTrustError("Invalid trust identity")

    for name in (
        "key_id",
        "inventory_sha256",
        "runtime_manifest_sha256",
    ):
        if re.fullmatch(
            r"[0-9a-f]{64}", document[name]
        ) is None:
            raise HybridLocalTrustError("Invalid trust digest")

    if len(document["public_key"]) != 96:
        raise HybridLocalTrustError("Invalid public key encoding")

    try:
        blob = base64.b64decode(
            document["public_key"], validate=True
        )
    except ValueError as exc:
        raise HybridLocalTrustError(
            "Invalid public key encoding"
        ) from exc

    if base64.b64encode(blob).decode("ascii") != document["public_key"]:
        raise HybridLocalTrustError("Noncanonical public key")

    if validate_public_blob(blob) != document["key_id"]:
        raise HybridLocalTrustError("Public key fingerprint mismatch")

    encode_trust_document(document)

    return blob


def build_local_trust_document(
    configuration,
    key_result,
    release_evidence,
    receipt,
    transaction_store,
):
    transaction = require_local_key_transaction(
        configuration,
        release_evidence,
        receipt,
        transaction_store,
    )
    return _build_local_trust_document(
        configuration,
        key_result,
        release_evidence,
        transaction,
        key_origin_transaction_id=transaction.transaction_id,
    )


def _build_maintenance_local_trust_document(
    configuration,
    key_result,
    release_evidence,
    receipt,
    transaction_store,
):
    from installer.hybrid_local_cng import (
        require_local_signing_transaction,
    )

    transaction = require_local_signing_transaction(
        configuration,
        release_evidence,
        receipt,
        transaction_store,
    )
    if type(key_result) is not dict:
        raise HybridLocalTrustError("Invalid maintenance key result")
    key_result = dict(key_result)
    origin = key_result.pop("key_origin_transaction_id", None)
    return _build_local_trust_document(
        configuration, key_result, release_evidence, transaction,
        key_origin_transaction_id=origin,
    )


def _build_local_trust_document(
    configuration,
    key_result,
    release_evidence,
    transaction,
    *,
    key_origin_transaction_id=None,
):
    policy = build_local_signing_policy(configuration)
    key_name = (policy.key_name if key_origin_transaction_id is None
                else transaction_key_name(configuration, key_origin_transaction_id))

    if type(key_result) is not dict or set(key_result) != {
        "transaction_id",
        "installation_id",
        "network",
        "key_name",
        "key_id",
        "public_blob",
    }:
        raise HybridLocalTrustError("Invalid key result")

    expected = {
        "transaction_id": transaction.transaction_id,
        "installation_id": policy.installation_id,
        "network": policy.network,
        "key_name": key_name,
    }

    for name, value in expected.items():
        if key_result[name] != value:
            raise HybridLocalTrustError("Key result binding mismatch")

    blob = key_result["public_blob"]

    if validate_public_blob(blob) != key_result["key_id"]:
        raise HybridLocalTrustError("Key result fingerprint mismatch")

    document = {
        "schema_version": 1,
        **expected,
        "provider": policy.provider,
        "algorithm": policy.algorithm,
        "key_id": key_result["key_id"],
        "public_key": base64.b64encode(blob).decode("ascii"),
        "release_id": release_evidence.release_id,
        "inventory_sha256": release_evidence.inventory_sha256,
        "runtime_manifest_sha256":
            release_evidence.runtime_manifest_sha256,
    }

    if key_origin_transaction_id is not None:
        document["schema_version"] = 2
        document["key_origin_transaction_id"] = key_origin_transaction_id
    validate_trust_document(configuration, document)
    return document


def verify_persisted_local_trust(
    configuration,
    document,
    persistence_evidence,
    release_evidence,
    receipt,
    transaction_store,
    *,
    api,
):
    from installer.hybrid_persistence_evidence import (
        verify_persisted_config_record,
    )

    from installer.hybrid_local_cng import (
        require_local_signing_transaction,
    )
    transaction = require_local_signing_transaction(
        configuration,
        release_evidence,
        receipt,
        transaction_store,
    )

    blob = validate_trust_document(
        configuration, document
    )

    expected = {
        "transaction_id": transaction.transaction_id,
        "release_id": release_evidence.release_id,
        "inventory_sha256": release_evidence.inventory_sha256,
        "runtime_manifest_sha256":
            release_evidence.runtime_manifest_sha256,
    }

    for name, value in expected.items():
        if document[name] != value:
            raise HybridLocalTrustError(
                "Persisted trust binding mismatch: " + name
            )

    target = str(
        configuration.storage.config_root
        / "hybrid-local-signing-trust.json"
    )

    snapshot = verify_persisted_config_record(
        configuration,
        target,
        document,
        persistence_evidence,
        api=api,
        authorization_receipt=receipt,
    )

    payload = encode_trust_document(document)

    if (
        snapshot.content != payload
        or snapshot.sha256 != hashlib.sha256(payload).hexdigest()
    ):
        raise HybridLocalTrustError(
            "Persisted trust content mismatch"
        )

    if require_local_signing_transaction(
        configuration,
        release_evidence,
        receipt,
        transaction_store,
    ) != transaction:
        raise HybridLocalTrustError(
            "Persisted trust transaction changed"
        )

    second = verify_persisted_config_record(
        configuration,
        target,
        document,
        persistence_evidence,
        api=api,
        authorization_receipt=receipt,
    )

    if second != snapshot:
        raise HybridLocalTrustError(
            "Persisted trust snapshot changed"
        )

    return {
        "key_id": validate_public_blob(blob),
        "public_blob": blob,
        "transaction_id": transaction.transaction_id,
        "trust_sha256": snapshot.sha256,
        "trust_identity": snapshot.identity,
    }


def _sign_with_persisted_local_trust(
    configuration,
    payload,
    document,
    persistence_evidence,
    release_evidence,
    receipt,
    transaction_store,
    *,
    api,
    security,
    verification_api,
):
    from installer import hybrid_local_cng as cng

    if not native_gate_enabled(
        "hybrid_local_signing",
        cng._NATIVE_LOCAL_SIGNING_ENABLED,
    ):
        raise HybridLocalTrustError("Local signing disabled")

    cng._require_system_execution_identity()

    cng.authorization_digest(payload)

    before = verify_persisted_local_trust(
        configuration,
        document,
        persistence_evidence,
        release_evidence,
        receipt,
        transaction_store,
        api=verification_api,
    )

    signature = cng._sign_with_existing_local_key(
        configuration,
        payload,
        expected_key_id=before["key_id"],
        key_origin_transaction_id=document.get("key_origin_transaction_id"),
        api=api,
        security=security,
        release_evidence=release_evidence,
        receipt=receipt,
        transaction_store=transaction_store,
    )

    cng.verify_local_signature(
        before["public_blob"],
        payload,
        signature,
        expected_key_id=before["key_id"],
    )

    after = verify_persisted_local_trust(
        configuration,
        document,
        persistence_evidence,
        release_evidence,
        receipt,
        transaction_store,
        api=verification_api,
    )

    if after != before:
        raise HybridLocalTrustError(
            "Protected signing trust changed"
        )

    return signature


def _enroll_protected_local_key(
    configuration,
    release_evidence,
    receipt,
    transaction_store,
    *,
    api,
    security,
    verification_api,
    persist_record,
):
    from installer import hybrid_local_cng as cng

    if not native_gate_enabled(
        "hybrid_local_key_creation",
        cng._NATIVE_LOCAL_KEY_CREATION_ENABLED,
    ):
        raise HybridLocalTrustError("Local enrollment disabled")

    cng._require_system_execution_identity()

    if not callable(persist_record):
        raise HybridLocalTrustError("Protected writer required")

    transaction = require_local_key_transaction(
        configuration,
        release_evidence,
        receipt,
        transaction_store,
    )

    key_result = cng._create_protected_local_key(
        configuration,
        api=api,
        security=security,
        release_evidence=release_evidence,
        receipt=receipt,
        transaction_store=transaction_store,
    )

    document = build_local_trust_document(
        configuration,
        key_result,
        release_evidence,
        receipt,
        transaction_store,
    )

    target = str(
        configuration.storage.config_root
        / "hybrid-local-signing-trust.json"
    )

    if require_local_key_transaction(
        configuration,
        release_evidence,
        receipt,
        transaction_store,
    ) != transaction:
        raise HybridLocalTrustError(
            "Enrollment transaction changed"
        )

    evidence = persist_record(target, document)

    verified = verify_persisted_local_trust(
        configuration,
        document,
        evidence,
        release_evidence,
        receipt,
        transaction_store,
        api=verification_api,
    )

    if (
        verified["key_id"] != key_result["key_id"]
        or verified["public_blob"] != key_result["public_blob"]
        or verified["transaction_id"] != transaction.transaction_id
    ):
        raise HybridLocalTrustError(
            "Enrollment readback mismatch"
        )

    if require_local_key_transaction(
        configuration,
        release_evidence,
        receipt,
        transaction_store,
    ) != transaction:
        raise HybridLocalTrustError(
            "Enrollment transaction changed"
        )

    return {
        "document": document,
        "persistence_evidence": evidence,
        "verified_trust": verified,
    }


def _reuse_protected_local_key(
    configuration,
    release_evidence,
    receipt,
    transaction_store,
    *,
    api,
    security,
    verification_api,
    persist_record,
):
    import base64
    import json

    from installer import hybrid_local_cng as cng
    from installer.hybrid_local_cng import (
        require_local_signing_transaction,
    )
    from installer.hybrid_bootstrap_recovery import BootstrapRecoveryError
    from installer.hybrid_msi_transaction import MsiTransactionError
    from installer.hybrid_native_rollback import (
        NativeMsiRollbackError,
        _identity_from_token,
    )
    from installer.hybrid_config_record_policy import (
        authorize_config_record,
    )
    from installer.hybrid_persistence_evidence import (
        verify_persisted_config_record,
    )
    from miner.windows_hybrid_verification import (
        Win32HybridVerificationApi,
        _extract_signed_authorization_fields,
    )

    if not native_gate_enabled(
        "hybrid_local_signing",
        cng._NATIVE_LOCAL_SIGNING_ENABLED,
    ):
        raise HybridLocalTrustError("Local signing disabled")
    cng._require_system_execution_identity()
    if (
        type(verification_api) is not Win32HybridVerificationApi
        or not callable(persist_record)
    ):
        raise HybridLocalTrustError(
            "Native trust verification and persistence are required"
        )

    transaction = require_local_signing_transaction(
        configuration,
        release_evidence,
        receipt,
        transaction_store,
    )
    predecessor = transaction_store.require_maintenance_predecessor(
        transaction,
        receipt,
    )
    try:
        history = transaction_store.require_maintenance_snapshot_history(transaction, receipt)
    except (BootstrapRecoveryError, MsiTransactionError, NativeMsiRollbackError) as exc:
        raise HybridLocalTrustError(
            "Maintenance resource evidence is invalid"
        ) from exc

    def retained_file(path):
        record = history["resources"].get(path)
        if type(record) is not dict or record.get("existed") is not True:
            raise HybridLocalTrustError(
                "Required retained authorization record is missing"
            )
        payload = base64.b64decode(
            record["payload"],
            validate=True,
        )
        expected_identity = _identity_from_token(
            record["native"]["identity"]
        )
        policy = authorize_config_record(
            configuration,
            path,
            authorization_receipt=receipt,
        )
        snapshot = verification_api.inspect_path(
            path,
            read_content=True,
            max_bytes=policy["max_bytes"],
        )
        if (
            snapshot.path != path
            or snapshot.identity != expected_identity
            or snapshot.content != payload
            or snapshot.sha256 != record["payload_sha256"]
            or snapshot.size != len(payload)
            or snapshot.is_directory is not False
            or snapshot.is_reparse is not False
            or snapshot.delete_pending is not False
            or snapshot.hard_link_count != 1
            or snapshot.owner_sid != "S-1-5-18"
            or snapshot.security_descriptor
                != record["native"]["descriptor"]
            or hashlib.sha256(payload).hexdigest()
                != record["payload_sha256"]
        ):
            raise HybridLocalTrustError(
                "Retained authorization record changed"
            )
        return record, payload, snapshot

    trust_path = str(
        configuration.storage.config_root
        / "hybrid-local-signing-trust.json"
    )
    _, trust_payload, trust_snapshot = retained_file(
        trust_path
    )

    def reject_duplicate_fields(pairs):
        document = {}
        for key, value in pairs:
            if key in document:
                raise HybridLocalTrustError(
                    "Retained trust record has duplicate fields"
                )
            document[key] = value
        return document

    try:
        old_document = json.loads(
            trust_payload.decode("ascii"),
            object_pairs_hook=reject_duplicate_fields,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HybridLocalTrustError(
            "Retained trust record is invalid"
        ) from exc

    old_public_blob = validate_trust_document(
        configuration,
        old_document,
    )
    if (
        old_document["transaction_id"] != predecessor.transaction_id
        or old_document["inventory_sha256"]
            != predecessor.payload_sha256
    ):
        raise HybridLocalTrustError(
            "Retained trust record does not match the committed predecessor"
        )

    manifest_path = str(
        configuration.storage.config_root
        / "hybrid-runtime-manifest.json"
    )
    _, previous_manifest, _ = retained_file(manifest_path)
    if (
        hashlib.sha256(previous_manifest).hexdigest()
        != old_document["runtime_manifest_sha256"]
    ):
        raise HybridLocalTrustError(
            "Retained runtime manifest does not match signing trust"
        )

    authorization_path = str(
        configuration.storage.config_root
        / "hybrid-installation-authorization.json"
    )
    _, previous_authorization, _ = retained_file(
        authorization_path
    )
    signed = _extract_signed_authorization_fields(
        previous_authorization
    )
    signed_fields = signed["signed_fields"]
    signed_payload = json.dumps(
        signed_fields,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")
    cng.verify_local_signature(
        old_public_blob,
        signed_payload,
        signed["signature"],
        expected_key_id=old_document["key_id"],
    )
    if (
        signed_fields["installation_id"]
            != configuration.installation_id
        or signed_fields["network"] != "testnet"
        or signed_fields["signing_key_id"]
            != old_document["key_id"]
        or signed_fields["runtime_manifest_sha256"]
            != old_document["runtime_manifest_sha256"]
        or signed_fields["signature_algorithm"]
            != "ECDSA-P256-SHA256"
    ):
        raise HybridLocalTrustError(
            "Retained installation authorization binding mismatch"
        )

    evidence = {
        "target": trust_path,
        "object_id": trust_snapshot.identity,
        "size": trust_snapshot.size,
        "sha256": trust_snapshot.sha256,
    }
    verify_persisted_config_record(
        configuration,
        trust_path,
        old_document,
        evidence,
        api=verification_api,
        authorization_receipt=receipt,
    )

    key_result = {
        "transaction_id": transaction.transaction_id,
        "installation_id": configuration.installation_id,
        "network": "testnet",
        "key_name": old_document["key_name"],
        "key_id": old_document["key_id"],
        "public_blob": old_public_blob,
    }
    if old_document["schema_version"] == 2:
        key_result["key_origin_transaction_id"] = old_document["key_origin_transaction_id"]
    challenge = (
        "VAQYRON-HYBRID-MAINTENANCE-KEY-REUSE-V1\0"
        + transaction.transaction_id
        + "\0"
        + receipt.operation
    ).encode("ascii")
    signature = cng._sign_with_existing_local_key(
        configuration,
        challenge,
        expected_key_id=old_document["key_id"],
        key_origin_transaction_id=old_document.get("key_origin_transaction_id"),
        api=api,
        security=security,
        release_evidence=release_evidence,
        receipt=receipt,
        transaction_store=transaction_store,
    )
    cng.verify_local_signature(
        old_public_blob,
        challenge,
        signature,
        expected_key_id=old_document["key_id"],
    )
    document = _build_maintenance_local_trust_document(
        configuration,
        key_result,
        release_evidence,
        receipt,
        transaction_store,
    )
    persistence_evidence = persist_record(trust_path, document)
    verified = verify_persisted_local_trust(
        configuration,
        document,
        persistence_evidence,
        release_evidence,
        receipt,
        transaction_store,
        api=verification_api,
    )
    if (
        verified["key_id"] != old_document["key_id"]
        or verified["public_blob"] != old_public_blob
        or verified["transaction_id"] != transaction.transaction_id
        or require_local_signing_transaction(
            configuration,
            release_evidence,
            receipt,
            transaction_store,
        ) != transaction
        or transaction_store.require_maintenance_predecessor(
            transaction,
            receipt,
        ) != predecessor
    ):
        raise HybridLocalTrustError(
            "Retained local key changed during maintenance"
        )
    return {
        "document": document,
        "persistence_evidence": persistence_evidence,
        "verified_trust": verified,
    }
