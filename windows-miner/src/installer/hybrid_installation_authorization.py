"""Build installation authorization from verified native evidence."""

import json
import hashlib

from installer.hybrid_verified_manifest import (
    build_verified_manifest_document,
)
from installer.hybrid_persistence_evidence import (
    verify_persisted_config_record,
)
from miner.windows_hybrid_verification import (
    validate_hybrid_service_configuration,
    _parse_installation_authorization,
    _parse_runtime_manifest,
    HybridRuntimeDescriptor,
    build_installation_provisioning_evidence,
)
from provisioning.native_trial_activation import native_gate_enabled


def build_installation_authorization_document(
    configuration,
    plan,
    release_evidence,
    receipt,
    descriptor_document,
    descriptor_evidence,
    manifest_evidence,
    *,
    api,
):
    if configuration.network.name != "testnet":
        raise RuntimeError("Only TESTNET provisioning authorized")

    manifest_document = build_verified_manifest_document(
        release_evidence,
        receipt,
        configuration,
        plan,
    )

    descriptor = HybridRuntimeDescriptor.from_document(
        descriptor_document,
        configuration,
    )

    descriptor_snapshot = verify_persisted_config_record(
        configuration,
        str(configuration.descriptor_path),
        descriptor_document,
        descriptor_evidence,
        api=api,
        authorization_receipt=receipt,
    )

    manifest_target = str(
        configuration.storage.config_root
        / "hybrid-runtime-manifest.json"
    )

    manifest_snapshot = verify_persisted_config_record(
        configuration,
        manifest_target,
        manifest_document,
        manifest_evidence,
        api=api,
        authorization_receipt=receipt,
    )

    if (
        manifest_snapshot.content != release_evidence.runtime_manifest
        or manifest_snapshot.sha256
            != release_evidence.runtime_manifest_sha256
        or descriptor.runtime_manifest_sha256
            != manifest_snapshot.sha256
    ):
        raise RuntimeError("Runtime manifest binding failed")

    _parse_runtime_manifest(
        manifest_snapshot.content,
        configuration,
    )

    core = api.query_service_configuration(
        configuration.services.core_service
    )

    miner = api.query_service_configuration(
        configuration.services.miner_service
    )

    core_digest = validate_hybrid_service_configuration(
        configuration, core, role="core"
    )

    miner_digest = validate_hybrid_service_configuration(
        configuration, miner, role="miner"
    )
    provisioning_evidence = build_installation_provisioning_evidence(
        api,
        configuration,
        manifest_document["files"],
    )

    document = {
        "schema_version": 2,
        "authorization_id":
            descriptor.installation_authorization_id,
        "installation_id": configuration.installation_id,
        "network": configuration.network.name,
        "genesis": configuration.network.genesis_hash,
        "binary_root": str(configuration.storage.binaries),
        "data_root": str(configuration.storage.data_root),
        "descriptor_sha256": descriptor_snapshot.sha256,
        "descriptor_volume_serial":
            descriptor_snapshot.identity[0],
        "descriptor_file_id":
            descriptor_snapshot.identity[1],
        "runtime_manifest_sha256": manifest_snapshot.sha256,
        "approved_peers_sha256": hashlib.sha256(
            json.dumps(
                list(configuration.approved_peers),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
            ).encode("ascii")
        ).hexdigest(),
        "core_service": configuration.services.core_service,
        "core_service_sid": configuration.core_service_sid,
        "core_service_command_sha256": core_digest,
        "miner_service": configuration.services.miner_service,
        "miner_service_sid": configuration.miner_service_sid,
        "miner_service_command_sha256": miner_digest,
        "provisioning_evidence": provisioning_evidence,
    }

    payload = json.dumps(
        document,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")

    parsed = _parse_installation_authorization(
        payload,
        configuration,
        descriptor,
        descriptor_snapshot.sha256,
        descriptor_snapshot.identity,
        manifest_snapshot.sha256,
        manifest=manifest_document["files"],
    )

    if parsed != document:
        raise RuntimeError("Authorization parser mismatch")

    if api.query_service_configuration(
        configuration.services.core_service
    ) != core:
        raise RuntimeError("Core service configuration changed")

    if api.query_service_configuration(
        configuration.services.miner_service
    ) != miner:
        raise RuntimeError("Miner service configuration changed")

    for target, doc, evidence, previous in (
        (
            str(configuration.descriptor_path),
            descriptor_document,
            descriptor_evidence,
            descriptor_snapshot,
        ),
        (
            manifest_target,
            manifest_document,
            manifest_evidence,
            manifest_snapshot,
        ),
    ):
        current = verify_persisted_config_record(
            configuration,
            target,
            doc,
            evidence,
            api=api,
            authorization_receipt=receipt,
        )

        if current != previous:
            raise RuntimeError("Configuration evidence changed")

    return document


def build_core_process_identity(configuration, manifest_document, *, api):
    import subprocess
    from miner.windows_hybrid_verification import (
        _verify_runtime_artifacts,
        _same_path,
    )

    if configuration.network.name != "testnet":
        raise RuntimeError("Only TESTNET authorized")

    relative = "core-bin/bitcoind.exe"
    target = str(configuration.storage.binaries / relative)
    manifest = manifest_document["files"]

    def verified_core():
        artifacts = _verify_runtime_artifacts(
            api, configuration, manifest
        )
        matches = [
            item for item in artifacts
            if _same_path(item.path, target)
        ]
        if len(matches) != 1:
            raise RuntimeError("Core executable identity unavailable")
        snapshot = matches[0]
        if snapshot.sha256 != manifest[relative]:
            raise RuntimeError("Core executable digest mismatch")
        return snapshot

    snapshot = verified_core()

    command = subprocess.list2cmdline([
        target,
        "-conf=" + str(
            configuration.resources["core_config"] / "vaqyron.conf"
        ),
        "-datadir=" + str(configuration.resources["core_data"]),
        configuration.core_connect_argument,
    ])

    if verified_core() != snapshot:
        raise RuntimeError("Core executable identity changed")

    return {
        "core_process_path": target,
        "core_process_size": snapshot.size,
        "core_process_sha256": snapshot.sha256,
        "core_process_command_sha256":
            hashlib.sha256(command.encode("utf-8")).hexdigest(),
    }


def _build_signed_installation_authorization(
    configuration,
    plan,
    release_evidence,
    receipt,
    descriptor_document,
    descriptor_evidence,
    manifest_evidence,
    transaction_store,
    trust_document,
    trust_evidence,
    *,
    api,
    cng_api,
    security,
):
    import base64

    from installer import hybrid_local_cng as cng
    from installer.hybrid_local_trust import (
        verify_persisted_local_trust,
        _sign_with_persisted_local_trust,
    )

    if not native_gate_enabled(
        "hybrid_local_signing",
        cng._NATIVE_LOCAL_SIGNING_ENABLED,
    ):
        raise RuntimeError("Local authorization signing disabled")

    cng._require_system_execution_identity()

    def build_fields():
        fields = build_installation_authorization_document(
            configuration,
            plan,
            release_evidence,
            receipt,
            descriptor_document,
            descriptor_evidence,
            manifest_evidence,
            api=api,
        )

        manifest = build_verified_manifest_document(
            release_evidence,
            receipt,
            configuration,
            plan,
        )

        fields.update(
            build_core_process_identity(
                configuration, manifest, api=api
            )
        )

        return fields

    fields = build_fields()

    trusted = verify_persisted_local_trust(
        configuration,
        trust_document,
        trust_evidence,
        release_evidence,
        receipt,
        transaction_store,
        api=api,
    )

    fields["signing_key_id"] = trusted["key_id"]
    fields["signature_algorithm"] = "ECDSA-P256-SHA256"

    payload = json.dumps(
        fields,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")

    cng.authorization_digest(payload)

    signature = _sign_with_persisted_local_trust(
        configuration,
        payload,
        trust_document,
        trust_evidence,
        release_evidence,
        receipt,
        transaction_store,
        api=cng_api,
        security=security,
        verification_api=api,
    )

    cng.validate_signature(signature)

    cng.verify_local_signature(
        trusted["public_blob"],
        payload,
        signature,
        expected_key_id=trusted["key_id"],
    )

    current = build_fields()
    current["signing_key_id"] = trusted["key_id"]
    current["signature_algorithm"] = "ECDSA-P256-SHA256"

    if current != fields:
        raise RuntimeError("Authorization evidence changed")

    if verify_persisted_local_trust(
        configuration,
        trust_document,
        trust_evidence,
        release_evidence,
        receipt,
        transaction_store,
        api=api,
    ) != trusted:
        raise RuntimeError("Authorization trust changed")

    envelope = {
        "schema_magic": "VAQYRON-HYBRID-AUTHORIZATION",
        "authorization": fields,
        "signature": base64.b64encode(signature).decode("ascii"),
    }

    encoded = json.dumps(
        envelope,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")

    if not 1 <= len(encoded) <= 64 * 1024:
        raise RuntimeError("Authorization envelope size invalid")

    return envelope
