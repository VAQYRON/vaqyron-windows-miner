"""Fail-closed native Hybrid configuration persistence."""

import json
import hmac
import hashlib
import uuid
from pathlib import PureWindowsPath

from provisioning.native_trial_activation import native_gate_enabled

_NATIVE_HYBRID_CONFIG_ENABLED = False


class HybridConfigPersistenceError(RuntimeError):
    pass


def persist_hybrid_config_record(
    configuration, target, document, *,
    api, authorization_receipt, create_file, record_created=None,
):
    if not native_gate_enabled(
        "hybrid_config_persistence",
        _NATIVE_HYBRID_CONFIG_ENABLED,
    ):
        raise HybridConfigPersistenceError(
            "Native configuration persistence disabled"
        )

    from installer.hybrid_activation_gate import (
        require_testnet_activation_gate,
    )
    rpc_upgrade = target == str(configuration.resources["core_config"] / "vaqyron.conf")
    require_testnet_activation_gate(
        configuration=configuration,
        authorization_receipt=authorization_receipt,
        operation="credential" if rpc_upgrade else "config",
        target=str(target),
    )
    from installer.hybrid_config_record_policy import (
        authorize_config_record,
    )

    if not native_gate_enabled(
        "hybrid_config_persistence",
        _NATIVE_HYBRID_CONFIG_ENABLED,
    ):
        raise HybridConfigPersistenceError(
            "Native configuration persistence disabled"
        )

    policy = authorize_config_record(
        configuration,
        target,
        authorization_receipt=authorization_receipt,
    )

    if authorization_receipt.operation not in {
        "provision",
        "repair",
        "upgrade",
    }:
        raise HybridConfigPersistenceError(
            "Verified configuration operation required"
        )

    if rpc_upgrade:
        from installer.hybrid_credential_policy import upgrade_core_policy, verify_existing_credential_set
        allow_rpc_upgrade = (
            authorization_receipt.operation == "upgrade"
            or (
                authorization_receipt.operation == "provision"
                and authorization_receipt.durable
            )
        )
        if (not allow_rpc_upgrade or not callable(record_created)
                or type(document) is not tuple or len(document) != 2
                or document != verify_existing_credential_set(configuration, upgrade=True)
                or document[1] != upgrade_core_policy(document[0], configuration)):
            raise HybridConfigPersistenceError("Core policy migration rejected")
        previous, data = document
    else:
        if type(document) is not dict or not document:
            raise HybridConfigPersistenceError(
                "Invalid configuration document"
            )
    
        data = json.dumps(
            document,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    
    if not data or len(data) > policy["max_bytes"]:
        raise HybridConfigPersistenceError(
            "Invalid configuration document size"
        )

    parent = policy["parent"]

    parent_handle = api.open_handle(
        parent,
        api.GENERIC_READ | api.GENERIC_WRITE
        | api.READ_CONTROL | api.FILE_READ_ATTRIBUTES,
        api.FILE_SHARE_READ_WRITE,
    )

    def verify_parent():
        api.verify_exact_handle_path(parent_handle, parent)
        identity = api.identity(parent_handle)

        if (
            identity.get("is_disk") is not True
            or identity.get("is_directory") is not True
            or identity.get("is_reparse") is not False
            or identity.get("delete_pending") is not False
            or identity.get("hard_link_count") != 1
            or not identity.get("object_id")
            or api.descriptor(parent_handle)
                != policy["parent_descriptor"]
        ):
            raise HybridConfigPersistenceError(
                "Configuration parent verification failed"
            )

        return identity

    try:
        parent_identity = verify_parent()

        current = api.inspect_authenticated_payload(
            parent_handle,
            expected_parent_identity=parent_identity["object_id"],
            expected_parent_descriptor=policy["parent_descriptor"],
            relative_name=policy["name"],
            file_descriptor=policy["descriptor"],
        )

        if rpc_upgrade and (current is None or
                current["sha256"] != hashlib.sha256(previous).hexdigest().upper()):
            raise HybridConfigPersistenceError("Core policy changed during upgrade")
        if current is None:
            handle, object_id = create_file(
                parent_handle,
                parent_identity["object_id"],
                policy["parent_descriptor"],
                PureWindowsPath(target).name,
                policy["descriptor"],
            )

            try:
                def verify_child():
                    api.verify_exact_handle_path(handle, target)
                    identity = api.identity(handle)

                    if (
                        not object_id
                        or identity.get("object_id") != object_id
                        or identity.get("is_disk") is not True
                        or identity.get("is_directory") is not False
                        or identity.get("is_reparse") is not False
                        or identity.get("delete_pending") is not False
                        or identity.get("hard_link_count") != 1
                        or api.descriptor(handle)
                            != policy["descriptor"]
                    ):
                        raise HybridConfigPersistenceError(
                            "Configuration file verification failed"
                        )

                verify_child()

                if api.read_bounded_journal(
                    handle, max_bytes=policy["max_bytes"]
                ) != b"":
                    raise HybridConfigPersistenceError(
                        "Configuration overwrite prohibited"
                    )

                written = api.write_file(handle, data)

                if type(written) is not int or written != len(data):
                    raise HybridConfigPersistenceError(
                        "Configuration short write"
                    )

                api.flush_file(handle)
                verify_child()

                if not hmac.compare_digest(
                    api.read_bounded_journal(
                        handle, max_bytes=policy["max_bytes"]
                    ),
                    data,
                ):
                    raise HybridConfigPersistenceError(
                        "Configuration read-back mismatch"
                    )

                verify_child()

                if verify_parent() != parent_identity:
                    raise HybridConfigPersistenceError(
                        "Configuration parent identity changed"
                    )

                verify_child()
                object_id = api.identity(handle)["object_id"]
                if record_created is not None:
                    record_created(target, object_id, hashlib.sha256(data).hexdigest())
            finally:
                api.close_handle(handle)

        else:
            if (
                current["size"] > policy["max_bytes"]
                or not current["identity"]
            ):
                raise HybridConfigPersistenceError(
                    "Existing configuration record is invalid"
                )

            digest = hashlib.sha256(data).hexdigest().upper()
            if (
                current["size"] == len(data)
                and hmac.compare_digest(current["sha256"], digest)
            ):
                object_id = current["identity"]
            else:
                staging_name = ".vaqyron-migrate-" + uuid.uuid4().hex
                staged = api.stage_authenticated_payload(
                    parent_handle,
                    expected_parent_identity=parent_identity["object_id"],
                    expected_parent_descriptor=policy["parent_descriptor"],
                    staging_name=staging_name,
                    payload=data,
                    expected_sha256=digest,
                    file_descriptor=policy["descriptor"],
                    hybrid_config_scope=(configuration, target, authorization_receipt),
                )
                replaced = False
                try:
                    if record_created is not None:
                        record_created(
                            target, staged["identity"], digest.lower(),
                            previous_identity=current["identity"],
                        )
                    replacement = api.replace_authenticated_payload(
                        parent_handle,
                        expected_parent_identity=parent_identity["object_id"],
                        expected_parent_descriptor=policy["parent_descriptor"],
                        destination_name=policy["name"],
                        expected_old_identity=current["identity"],
                        expected_old_sha256=current["sha256"],
                        expected_old_size=current["size"],
                        staging_name=staging_name,
                        expected_staging_identity=staged["identity"],
                        expected_new_sha256=digest,
                        expected_new_size=len(data),
                        file_descriptor=policy["descriptor"],
                    )
                    verified = api.inspect_authenticated_payload(
                        parent_handle,
                        expected_parent_identity=parent_identity["object_id"],
                        expected_parent_descriptor=policy["parent_descriptor"],
                        relative_name=policy["name"],
                        file_descriptor=policy["descriptor"],
                    )
                    if (
                        verified is None
                        or verified["identity"] != replacement["identity"]
                        or verified["size"] != len(data)
                        or not hmac.compare_digest(
                            verified["sha256"], digest
                        )
                    ):
                        raise HybridConfigPersistenceError(
                            "Replaced configuration record verification failed"
                        )
                    object_id = verified["identity"]
                    replaced = True
                finally:
                    if not replaced:
                        removed = api.delete_if_identity(
                            str(PureWindowsPath(parent) / staging_name),
                            staged["identity"],
                            expected_sha256=digest,
                            expected_descriptor=policy["descriptor"],
                        )
                        if removed is not True:
                            raise HybridConfigPersistenceError(
                                "Unpublished configuration staging cleanup failed"
                            )

        if verify_parent() != parent_identity:
            raise HybridConfigPersistenceError(
                "Configuration parent identity changed"
            )

    finally:
        api.close_handle(parent_handle)

    return {
        "target": target,
        "object_id": object_id,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }
