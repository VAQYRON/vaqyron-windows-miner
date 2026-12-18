
"""Canonical Hybrid configuration record path policy."""

from pathlib import PureWindowsPath

from config.hybrid_runtime import (
    HybridRuntimeConfiguration,
    build_hybrid_runtime_configuration,
)


class ConfigRecordPolicyError(RuntimeError):
    pass


_RECORD_NAMES = (
    "hybrid-runtime.json",
    "hybrid-runtime-manifest.json",
    "hybrid-installation-authorization.json",
    "hybrid-local-signing-trust.json",
    "pinned-msi-public-key.json",
)


def build_config_record_plan(configuration):
    if type(configuration) is not HybridRuntimeConfiguration:
        raise ConfigRecordPolicyError(
            "Invalid configuration type"
        )

    canonical = build_hybrid_runtime_configuration(
        "testnet",
        program_files_root=configuration.program_files_root,
        program_data_root=configuration.program_data_root,
    )

    if configuration != canonical:
        raise ConfigRecordPolicyError(
            "Canonical TESTNET configuration required"
        )

    parent = PureWindowsPath(
        canonical.storage.data_root
    ) / "config"

    from copy import deepcopy
    from miner.windows_hybrid_verification import (
        _MAX_AUTHORIZATION_BYTES,
        _MAX_RUNTIME_MANIFEST_BYTES,
        _descriptor_acl,
    )
    from installer.hybrid_sid_policy import validate_hybrid_descriptor
    from installer.hybrid_directory_plan import build_complete_directory_plan

    descriptor = _descriptor_acl(canonical)
    validate_hybrid_descriptor("testnet", descriptor)

    parents = [
        acl
        for _, path, acl in build_complete_directory_plan(
            "testnet",
            canonical.program_files_root,
            canonical.program_data_root,
        )
        if path == str(parent)
    ]

    if len(parents) != 1:
        raise ConfigRecordPolicyError(
            "Configuration parent ACL unavailable"
        )

    return {
        str(parent / name): {
            "parent": str(parent),
            "name": name,
            "descriptor": deepcopy(descriptor),
            "parent_descriptor": deepcopy(parents[0]),
            "max_bytes": (
                _MAX_RUNTIME_MANIFEST_BYTES
                if name == "hybrid-runtime-manifest.json"
                else _MAX_AUTHORIZATION_BYTES
                if name == "hybrid-installation-authorization.json"
                else 16384
            ),
        }
        for name in _RECORD_NAMES
    }


def authorize_config_record(
    configuration, target, *, authorization_receipt
):
    from installer.hybrid_msi_transaction import (
        require_verified_directory_scope,
    )

    plan = build_config_record_plan(configuration)
    if (
        (
            authorization_receipt.operation in {"upgrade", "rollback"}
            or (
                authorization_receipt.operation == "provision"
                and authorization_receipt.durable
            )
        )
        and target == str(configuration.resources["core_config"] / "vaqyron.conf")
    ):
        from installer.hybrid_credential_policy import build_protected_credential_plan
        plan[target] = dict(build_protected_credential_plan(configuration)[target],
                            name="vaqyron.conf", max_bytes=65536)

    if type(target) is not str or target not in plan:
        raise ConfigRecordPolicyError(
            "Unauthorized configuration record"
        )

    record = plan[target]

    if authorization_receipt.operation == "rollback":
        from installer.hybrid_msi_transaction import require_verified_msi_operation
        from provisioning.native_trial_activation import native_gate_enabled

        if not native_gate_enabled("hybrid_msi_rollback", False):
            raise ConfigRecordPolicyError("Native configuration rollback disabled")
        require_verified_msi_operation(
            authorization_receipt,
            network="testnet",
            installation_id=configuration.installation_id,
            transaction_id=authorization_receipt.transaction_id,
            operation="rollback",
            canonical_target=str(configuration.storage.state_root),
        )
    else:
        require_verified_directory_scope(
            authorization_receipt,
            network="testnet",
            program_files_root=configuration.program_files_root,
            program_data_root=configuration.program_data_root,
            target=record["parent"],
            operation="directory",
        )

    return {
        **record,
        "target": target,
    }


def build_native_config_record_descriptor(
    configuration,
    target,
    descriptor,
    *,
    api,
    authorization_receipt,
):
    from installer.hybrid_sid_policy import (
        validate_hybrid_descriptor,
    )

    record = authorize_config_record(
        configuration,
        target,
        authorization_receipt=authorization_receipt,
    )

    if descriptor != record["descriptor"]:
        raise ConfigRecordPolicyError(
            "Configuration record ACL mismatch"
        )

    owner, aces = validate_hybrid_descriptor(
        "testnet", record["descriptor"]
    )

    return api._allocate_security_descriptor_buffers(
        owner, aces
    )
