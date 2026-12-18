
"""Protected TESTNET credential persistence."""

from pathlib import PureWindowsPath
import hmac
import hashlib

from provisioning.native_trial_activation import native_gate_enabled

_NATIVE_HYBRID_CREDENTIALS_ENABLED = False


class HybridCredentialPersistenceError(RuntimeError):
    pass


def persist_hybrid_credential(
    configuration, target, document, *,
    api, authorization_receipt, create_file, record_created=None,
):
    if not native_gate_enabled(
        "hybrid_credential_persistence",
        _NATIVE_HYBRID_CREDENTIALS_ENABLED,
    ):
        raise HybridCredentialPersistenceError(
            "Native hybrid credential persistence disabled"
        )

    from installer.hybrid_activation_gate import (
        require_testnet_activation_gate,
    )
    require_testnet_activation_gate(
        configuration=configuration,
        authorization_receipt=authorization_receipt,
        operation="credential",
        target=str(target),
    )
    from installer.hybrid_credential_policy import (
        build_protected_credential_plan,
    )
    from installer.hybrid_msi_transaction import (
        require_verified_directory_scope,
    )

    if not native_gate_enabled(
        "hybrid_credential_persistence",
        _NATIVE_HYBRID_CREDENTIALS_ENABLED,
    ):
        raise HybridCredentialPersistenceError(
            "Native hybrid credential persistence disabled"
        )

    plan = build_protected_credential_plan(configuration)

    if type(target) is not str or target not in plan:
        raise HybridCredentialPersistenceError(
            "Unauthorized credential target"
        )

    if type(document) is not str:
        raise HybridCredentialPersistenceError(
            "Invalid credential document"
        )

    data = document.encode("utf-8")

    if not data or len(data) > 65536 or b"\x00" in data:
        raise HybridCredentialPersistenceError(
            "Invalid credential document size or content"
        )

    policy = plan[target]
    parent = policy["parent"]

    require_verified_directory_scope(
        authorization_receipt,
        network="testnet",
        program_files_root=configuration.program_files_root,
        program_data_root=configuration.program_data_root,
        target=parent,
        operation="directory",
    )

    if authorization_receipt.operation != "provision":
        raise HybridCredentialPersistenceError(
            "Credential generation requires fresh provisioning"
        )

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
            raise HybridCredentialPersistenceError(
                "Credential parent verification failed"
            )

        return identity

    try:
        parent_identity = verify_parent()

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
                    raise HybridCredentialPersistenceError(
                        "Credential file verification failed"
                    )

            verify_child()

            if api.read_file(handle) != b"":
                raise HybridCredentialPersistenceError(
                    "Credential overwrite prohibited"
                )

            written = api.write_file(handle, data)

            if type(written) is not int or written != len(data):
                raise HybridCredentialPersistenceError(
                    "Credential short write"
                )

            api.flush_file(handle)
            verify_child()

            if not hmac.compare_digest(api.read_file(handle), data):
                raise HybridCredentialPersistenceError(
                    "Credential read-back mismatch"
                )

            verify_child()

            if verify_parent() != parent_identity:
                raise HybridCredentialPersistenceError(
                    "Credential parent identity changed"
                )
            verify_child()
            if record_created is not None:
                record_created(target, object_id, hashlib.sha256(data).hexdigest())

        finally:
            api.close_handle(handle)

    finally:
        api.close_handle(parent_handle)


def build_native_credential_descriptor(
    configuration, target, descriptor, *, api
):
    from installer.hybrid_credential_policy import (
        build_protected_credential_plan,
    )
    from installer.hybrid_sid_policy import (
        validate_hybrid_descriptor,
    )

    plan = build_protected_credential_plan(configuration)

    if type(target) is not str or target not in plan:
        raise HybridCredentialPersistenceError(
            "Unauthorized credential descriptor target"
        )

    expected = plan[target]["descriptor"]

    if descriptor != expected:
        raise HybridCredentialPersistenceError(
            "Noncanonical credential descriptor"
        )

    owner, aces = validate_hybrid_descriptor(
        "testnet", expected
    )

    return api._allocate_security_descriptor_buffers(
        owner, aces
    )
