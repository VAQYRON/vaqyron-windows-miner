"""Authenticated handle-based security for the installed TESTNET payload."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import PurePosixPath, PureWindowsPath


class PayloadSecurityError(RuntimeError):
    pass


_PAYLOAD_CATEGORIES = frozenset({
    "core-bin",
    "miner-bin",
    "python",
    "miner-python",
    "licenses",
    "gui",
})
_MAX_FILE_BYTES = 64 * 1024 * 1024
_SHA256 = re.compile(r"[0-9a-f]{64}")
_FILE_ID = re.compile(r"[0-9a-f]{32}")
_SNAPSHOT_FIELDS = frozenset({
    "schema_version",
    "transaction_id",
    "installation_id",
    "network",
    "operation",
    "payload_sha256",
    "runtime_manifest_sha256",
    "binary_root",
    "targets",
    "snapshot_sha256",
})
_TARGET_FIELDS = frozenset({
    "relative_path",
    "path",
    "kind",
    "identity",
    "sha256",
    "original_descriptor",
    "target_descriptor",
})


@dataclass(frozen=True, slots=True)
class PayloadSecurityTarget:
    relative_path: str
    path: str
    kind: str
    sha256: str | None
    descriptor: dict


@dataclass(frozen=True, slots=True)
class _PayloadSecurityScope:
    configuration: object
    transaction_id: str
    installation_id: str
    operation: str
    payload_sha256: str
    runtime_manifest_sha256: str
    files: dict[str, str]


def _canonical(document: dict) -> bytes:
    return json.dumps(
        document,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _file_counts(files: dict[str, str]) -> dict[str, int]:
    counts = {category: 0 for category in _PAYLOAD_CATEGORIES}
    for path in files:
        parts = PurePosixPath(path).parts
        if not parts:
            raise PayloadSecurityError("Payload path is incomplete")
        category = parts[0]
        if category not in counts:
            raise PayloadSecurityError("Payload category is unauthorized")
        counts[category] += 1
    return counts


def _validate_files(configuration, files: dict[str, str]) -> dict[str, str]:
    from miner.windows_hybrid_verification import (
        _parse_runtime_manifest,
        _REQUIRED_PAYLOADS,
    )

    if type(files) is not dict or len(files) < len(_REQUIRED_PAYLOADS):
        raise PayloadSecurityError("Signed payload inventory has the wrong size")
    if (
        any(
            type(path) is not str
            or type(digest) is not str
            or _SHA256.fullmatch(digest) is None
            for path, digest in files.items()
        )
        or any(count == 0 for count in _file_counts(files).values())
        or not set(_REQUIRED_PAYLOADS).issubset(files)
    ):
        raise PayloadSecurityError(
            "Signed payload inventory does not match the canonical TESTNET payload"
        )
    document = {
        "schema_version": 1,
        "installation_id": configuration.installation_id,
        "network": "testnet",
        "genesis": configuration.network.genesis_hash,
        "files": files,
    }
    payload = _canonical(document)
    try:
        parsed = _parse_runtime_manifest(payload, configuration)
    except Exception as exc:
        raise PayloadSecurityError(
            "Signed runtime manifest path validation failed"
        ) from exc
    if parsed != files:
        raise PayloadSecurityError("Runtime manifest normalization changed")
    return dict(files)


def _expected_root_acl(configuration) -> dict:
    from provisioning.acl_policy import (
        ADMINISTRATORS_SID,
        SYSTEM_SID,
        AclRule,
        OfflineAclAdapter,
        ResourceAcl,
    )

    return OfflineAclAdapter._descriptor_for(ResourceAcl(
        "hybrid-payload-root",
        SYSTEM_SID,
        (
            AclRule(SYSTEM_SID, ("FULL_CONTROL",), "container_object"),
            AclRule(
                ADMINISTRATORS_SID,
                ("FULL_CONTROL",),
                "container_object",
            ),
            AclRule(
                configuration.core_service_sid,
                ("TRAVERSE",),
                "none",
            ),
            AclRule(
                configuration.miner_service_sid,
                ("TRAVERSE",),
                "none",
            ),
        ),
        resource_type="directory",
    ))


_CURRENT_DESCRIPTOR_POLICY = 3


def expected_payload_acl(
    configuration, relative_path: str, kind: str, *,
    _descriptor_policy=_CURRENT_DESCRIPTOR_POLICY,
) -> dict:
    from provisioning.acl_policy import (
        HYBRID_CORE_EXECUTABLE,
        hybrid_core_executable_miner_rule,
    )
    from miner.windows_hybrid_verification import (
        _expected_immutable_payload_acl,
        _expected_resource_acl,
    )

    if relative_path == "":
        if kind != "directory":
            raise PayloadSecurityError("Payload root must be a directory")
        return _expected_root_acl(configuration)

    category = PurePosixPath(relative_path).parts[0]
    resources = {
        "core-bin": "core_bin",
        "miner-bin": "miner_bin",
        "python": "python_runtime",
        "miner-python": "miner_python",
    }
    if category == "gui":
        from provisioning.acl_policy import (
            SYSTEM_SID, ADMINISTRATORS_SID, USERS_SID, OfflineAclAdapter, ResourceAcl, AclRule,
        )
        inherit = "container_object" if kind == "directory" else "none"
        return OfflineAclAdapter._descriptor_for(ResourceAcl(
            "dashboard", SYSTEM_SID, (
                AclRule(SYSTEM_SID, ("FULL_CONTROL",), inherit),
                AclRule(ADMINISTRATORS_SID, ("FULL_CONTROL",), inherit),
                AclRule(USERS_SID, ("READ_EXECUTE",), inherit),
            ), resource_type=kind))
    if category == "licenses":
        return _expected_immutable_payload_acl(
            is_directory=(kind == "directory")
        )
    resource = resources.get(category)
    if resource is None:
        raise PayloadSecurityError("Payload target category is unauthorized")
    extra_rules = ()
    if (
        kind == "file"
        and relative_path == HYBRID_CORE_EXECUTABLE
        and _descriptor_policy >= 2
    ):
        extra_rules = (
            hybrid_core_executable_miner_rule(configuration.miner_service_sid),
        )
    return _expected_resource_acl(
        configuration,
        resource,
        is_directory=(kind == "directory"),
        extra_rules=extra_rules,
        _core_bin_metadata=_descriptor_policy == _CURRENT_DESCRIPTOR_POLICY,
    )


def build_payload_targets(
    configuration,
    files: dict[str, str],
    *,
    _descriptor_policy=_CURRENT_DESCRIPTOR_POLICY,
) -> tuple[PayloadSecurityTarget, ...]:
    files = _validate_files(configuration, files)
    binary_root = PureWindowsPath(str(configuration.storage.binaries))
    directories = {""}
    targets = []

    for relative_path, digest in sorted(files.items()):
        parts = PurePosixPath(relative_path).parts
        if len(parts) < 2:
            raise PayloadSecurityError("Payload inventory path is incomplete")
        parent_parts = []
        for part in parts[:-1]:
            parent_parts.append(part)
            parent = "/".join(parent_parts)
            directories.add(parent)
        targets.append(PayloadSecurityTarget(
            relative_path=relative_path,
            path=str(binary_root.joinpath(*parts)),
            kind="file",
            sha256=digest,
            descriptor=expected_payload_acl(
                configuration,
                relative_path,
                "file",
                _descriptor_policy=_descriptor_policy,
            ),
        ))

    directory_targets = []
    for relative_path in directories:
        windows_relative = (
            PureWindowsPath(*PurePosixPath(relative_path).parts)
            if relative_path
            else PureWindowsPath()
        )
        directory_targets.append(PayloadSecurityTarget(
            relative_path=relative_path,
            path=(
                str(binary_root / windows_relative)
                if relative_path
                else str(binary_root)
            ),
            kind="directory",
            sha256=None,
            descriptor=expected_payload_acl(
                configuration,
                relative_path,
                "directory",
                _descriptor_policy=_descriptor_policy,
            ),
        ))

    return tuple(sorted(
        directory_targets + targets,
        key=lambda target: (
            0 if target.kind == "directory" else 1,
            len(PurePosixPath(target.relative_path).parts),
            target.relative_path.casefold(),
        ),
    ))


def _validate_original_descriptor(descriptor: object) -> None:
    from provisioning.acl_policy import _validate_sid

    if (
        type(descriptor) is not dict
        or set(descriptor) != {"owner", "protected", "inherited", "aces"}
        or not _validate_sid(descriptor["owner"])
        or type(descriptor["protected"]) is not bool
        or type(descriptor["inherited"]) is not bool
        or descriptor["aces"] is not None
        and type(descriptor["aces"]) is not list
    ):
        raise PayloadSecurityError("Original payload descriptor is unsupported")
    aces = descriptor["aces"]
    if aces is None:
        if descriptor["inherited"]:
            raise PayloadSecurityError(
                "Null original payload DACL has inherited ACEs"
            )
        return
    has_inherited_ace = False
    for ace in aces:
        if (
            type(ace) is not dict
            or set(ace) != {
                "type", "sid", "mask", "inherit", "inherit_only",
                "no_propagate", "inherited",
            }
            or ace["type"] != "allow"
            or not _validate_sid(ace["sid"])
            or type(ace["mask"]) is not int
            or not 0 <= ace["mask"] <= 0xFFFFFFFF
            or ace["inherit"] not in {
                "none", "container", "object", "container_object",
            }
            or any(
                type(ace[key]) is not bool
                for key in ("inherit_only", "no_propagate", "inherited")
            )
            or descriptor["protected"]
            and ace["inherited"]
        ):
            raise PayloadSecurityError(
                "Original payload descriptor cannot be restored exactly"
            )
        has_inherited_ace = has_inherited_ace or ace["inherited"]
    if has_inherited_ace != descriptor["inherited"]:
        raise PayloadSecurityError(
            "Original payload inheritance metadata is inconsistent"
        )


def _identity_record(identity: object) -> dict:
    object_id = identity.get("object_id") if type(identity) is dict else None
    if (
        type(object_id) is not tuple
        or len(object_id) != 2
        or type(object_id[0]) is not int
        or object_id[0] < 0
        or type(object_id[1]) is not str
        or _FILE_ID.fullmatch(object_id[1]) is None
        or identity.get("hard_link_count") != 1
        or identity.get("is_reparse") is not False
        or identity.get("delete_pending") is not False
        or identity.get("is_disk") is not True
    ):
        raise PayloadSecurityError("Native payload object identity is unsafe")
    return {
        "volume_serial": object_id[0],
        "file_id": object_id[1],
    }


def _validate_identity_record(identity: object) -> None:
    if (
        type(identity) is not dict
        or set(identity) != {"volume_serial", "file_id"}
        or type(identity["volume_serial"]) is not int
        or identity["volume_serial"] < 0
        or type(identity["file_id"]) is not str
        or _FILE_ID.fullmatch(identity["file_id"]) is None
    ):
        raise PayloadSecurityError("Stored payload identity is invalid")


def _open_target(api, target: PayloadSecurityTarget):
    access = (
        api.GENERIC_READ
        | api.READ_CONTROL
        | api.WRITE_DAC
        | api.WRITE_OWNER
        | api.FILE_READ_ATTRIBUTES
    )
    try:
        handle = api.open_handle(
            target.path,
            access,
            share_mode=api.FILE_SHARE_READ,
        )
    except Exception as exc:
        raise PayloadSecurityError(
            f"Open payload {target.kind} failed: {target.path}"
        ) from exc
    try:
        api.verify_exact_handle_path(handle, target.path)
        identity = api.identity(handle)
        if (
            identity.get("is_directory") is not (target.kind == "directory")
            or identity.get("hard_link_count") != 1
            or identity.get("is_reparse") is not False
            or identity.get("delete_pending") is not False
            or identity.get("is_disk") is not True
        ):
            raise PayloadSecurityError(
                f"Payload object type or identity is invalid: {target.path}"
            )
        descriptor = api.descriptor(handle)
        _validate_original_descriptor(descriptor)
        data_sha256 = None
        names = None
        if target.kind == "file":
            size = api.file_size(handle)
            if not 1 <= size <= _MAX_FILE_BYTES:
                raise PayloadSecurityError(
                    f"Payload file size is outside policy: {target.path}"
                )
            payload = api.read_file(handle)
            if len(payload) != size:
                raise PayloadSecurityError(
                    f"Payload file changed while reading: {target.path}"
                )
            data_sha256 = _sha256(payload)
            if data_sha256 != target.sha256:
                raise PayloadSecurityError(
                    f"Payload content hash mismatch: {target.relative_path}"
                )
        else:
            names = api.enumerate_directory_names(handle)
        api.verify_exact_handle_path(handle, target.path)
        if api.identity(handle) != identity or api.descriptor(handle) != descriptor:
            raise PayloadSecurityError(
                f"Payload object changed during inspection: {target.path}"
            )
        return {
            "handle": handle,
            "identity": _identity_record(identity),
            "descriptor": descriptor,
            "sha256": data_sha256,
            "names": names,
        }
    except Exception:
        api.close_handle(handle)
        raise


def _open_binary_root_ancestors(api, root: str) -> tuple:
    path = PureWindowsPath(root)
    if (
        not path.is_absolute()
        or re.fullmatch(r"[A-Za-z]:", path.drive) is None
        or str(path) != root
        or any(part in ("", ".", "..") for part in path.parts[1:])
    ):
        raise PayloadSecurityError("Payload binary root is not canonical")

    handles = []
    identities = set()
    try:
        for ancestor in reversed(path.parents):
            ancestor_path = str(ancestor)
            handle = api.open_handle(
                ancestor_path,
                api.FILE_READ_ATTRIBUTES | api.READ_CONTROL,
                share_mode=api.FILE_SHARE_READ,
            )
            try:
                api.verify_exact_handle_path(handle, ancestor_path)
                identity = api.identity(handle)
                if (
                    identity.get("is_directory") is not True
                    or identity.get("is_reparse") is not False
                    or identity.get("delete_pending") is not False
                    or identity.get("is_disk") is not True
                ):
                    raise PayloadSecurityError(
                        f"Payload binary root ancestor is unsafe: {ancestor_path}"
                    )
                identity_record = _identity_record(identity)
                identity_key = (
                    identity_record["volume_serial"],
                    identity_record["file_id"],
                )
                if identity_key in identities:
                    raise PayloadSecurityError(
                        "Payload binary root ancestors share an object identity"
                    )
                identities.add(identity_key)
            except Exception:
                api.close_handle(handle)
                raise
            handles.append((handle, ancestor_path, identity))
        return tuple(handles)
    except Exception:
        failure = None
        for handle, _, _ in reversed(handles):
            try:
                api.close_handle(handle)
            except Exception as exc:
                if failure is None:
                    failure = exc
        if failure is not None:
            raise PayloadSecurityError(
                "Closing payload binary root ancestor handles failed"
            ) from failure
        raise


def _verify_binary_root_ancestors(api, observations) -> None:
    root = observations.get("")
    ancestors = (
        root.get("_root_ancestor_handles")
        if type(root) is dict
        else None
    )
    if type(ancestors) is not tuple:
        raise PayloadSecurityError("Payload binary root traversal was not retained")

    identities = set()
    for handle, path, original_identity in ancestors:
        api.verify_exact_handle_path(handle, path)
        identity = api.identity(handle)
        if identity != original_identity:
            raise PayloadSecurityError(
                f"Payload binary root ancestor changed: {path}"
            )
        record = _identity_record(identity)
        identities.add((record["volume_serial"], record["file_id"]))
    root_identity = root["identity"]
    if (
        root_identity["volume_serial"],
        root_identity["file_id"],
    ) in identities:
        raise PayloadSecurityError(
            "Payload binary root aliases one of its ancestors"
        )


def _expected_children(targets: tuple[PayloadSecurityTarget, ...]) -> dict[str, set[str]]:
    children: dict[str, set[str]] = {"": set()}
    for target in targets:
        if not target.relative_path:
            continue
        parts = PurePosixPath(target.relative_path).parts
        parent = "/".join(parts[:-1])
        children.setdefault(parent, set()).add(parts[-1])
        if target.kind == "directory":
            children.setdefault(target.relative_path, set())
    return children


def _verify_tree_membership(
    targets: tuple[PayloadSecurityTarget, ...],
    observations: dict[str, dict],
) -> None:
    children = _expected_children(targets)
    for target in targets:
        if target.kind != "directory":
            continue
        actual = observations[target.relative_path]["names"]
        expected = children.get(target.relative_path, set())
        if (
            type(actual) is not tuple
            or len(actual) != len(expected)
            or set(actual) != expected
            or len({name.casefold() for name in actual}) != len(actual)
        ):
            raise PayloadSecurityError(
                f"Payload directory has missing, unknown, or case-colliding objects: "
                f"{target.path}"
            )


def _close_observations(api, observations: dict[str, dict]) -> None:
    failure = None
    handles = [
        observation["handle"]
        for observation in reversed(tuple(observations.values()))
        if "handle" in observation
    ]
    root = observations.get("")
    if type(root) is dict:
        handles.extend(
            handle
            for handle, _, _ in reversed(
                root.get("_root_ancestor_handles", ())
            )
        )
    for handle in handles:
        try:
            api.close_handle(handle)
        except Exception as exc:
            if failure is None:
                failure = exc
    if failure is not None:
        raise PayloadSecurityError("Closing payload verification handles failed") from failure


def _inspect_targets(api, targets):
    observations = {}
    ancestors = _open_binary_root_ancestors(
        api,
        targets[0].path,
    )
    try:
        for target in targets:
            observation = _open_target(api, target)
            if target.relative_path == "":
                observation["_root_ancestor_handles"] = ancestors
            observations[target.relative_path] = observation
        _verify_tree_membership(targets, observations)
        _verify_binary_root_ancestors(api, observations)
        return observations
    except Exception:
        if "" not in observations:
            for handle, _, _ in reversed(ancestors):
                api.close_handle(handle)
        else:
            _close_observations(api, observations)
        raise


def _target_documents(targets, observations):
    result = []
    for target in targets:
        observed = observations[target.relative_path]
        result.append({
            "relative_path": target.relative_path,
            "path": target.path,
            "kind": target.kind,
            "identity": observed["identity"],
            "sha256": observed["sha256"],
            "original_descriptor": observed["descriptor"],
            "target_descriptor": target.descriptor,
        })
    return result


def _snapshot_document(scope, targets, observations) -> dict:
    document = {
        "schema_version": _CURRENT_DESCRIPTOR_POLICY,
        "transaction_id": scope.transaction_id,
        "installation_id": scope.installation_id,
        "network": "testnet",
        "operation": scope.operation,
        "payload_sha256": scope.payload_sha256,
        "runtime_manifest_sha256": scope.runtime_manifest_sha256,
        "binary_root": str(scope.configuration.storage.binaries),
        "targets": _target_documents(targets, observations),
    }
    document["snapshot_sha256"] = _sha256(_canonical(document))
    return document


def build_verified_payload_scope(
    *,
    evidence,
    receipt,
    plan,
    transaction,
    configuration,
    operation: str,
) -> _PayloadSecurityScope:
    from config.hybrid_runtime import HybridRuntimeConfiguration
    from installer.hybrid_msi_authorization import require_verified_release
    from installer.hybrid_msi_transaction import (
        MsiInstallTransaction,
        MsiTransactionState,
        MsiTransactionError,
        VerifiedMsiAuthorizationReceipt,
        bind_verified_msi_operation,
        require_verified_msi_receipt,
    )
    from installer.hybrid_msi_provisioner import MsiProvisioningPlan
    from installer.hybrid_verified_manifest import (
        build_verified_manifest_document,
    )
    from installer.hybrid_trusted_roots import verify_windows_roots
    from miner.windows_hybrid_verification import _parse_runtime_manifest

    if (
        type(configuration) is not HybridRuntimeConfiguration
        or configuration.network.name != "testnet"
        or type(plan) is not MsiProvisioningPlan
        or type(transaction) is not MsiInstallTransaction
        or transaction.state is not MsiTransactionState.INTERRUPTED
        or type(receipt) is not VerifiedMsiAuthorizationReceipt
        or type(operation) is not str
        or operation not in {"provision", "repair", "upgrade"}
        or receipt.operation != operation
    ):
        raise PayloadSecurityError("Verified TESTNET provisioning scope required")
    try:
        verified_roots = verify_windows_roots(
            configuration.program_files_root,
            configuration.program_data_root,
        )
    except Exception as exc:
        raise PayloadSecurityError(
            "Canonical Windows installation roots are unavailable"
        ) from exc
    if tuple(item.casefold() for item in verified_roots) != tuple(
        item.casefold()
        for item in (
            configuration.program_files_root,
            configuration.program_data_root,
        )
    ):
        raise PayloadSecurityError(
            "Payload security roots are not canonical"
        )
    require_verified_release(evidence)
    require_verified_msi_receipt(receipt)
    try:
        bind_verified_msi_operation(
            receipt,
            network="testnet",
            installation_id=configuration.installation_id,
            transaction_id=transaction.transaction_id,
            operation=operation,
            canonical_target=str(configuration.storage.state_root),
        )
    except MsiTransactionError as exc:
        raise PayloadSecurityError(
            "Payload security transaction authorization is invalid"
        ) from exc
    manifest = build_verified_manifest_document(
        evidence, receipt, configuration, plan
    )
    if (
        transaction.transaction_id != receipt.transaction_id
        or transaction.installation_id != receipt.installation_id
        or transaction.payload_sha256 != receipt.payload_sha256
        or plan.installation_id != configuration.installation_id
        or plan.payload_sha256 != receipt.payload_sha256
        or plan.runtime_manifest_sha256
            != evidence.runtime_manifest_sha256
        or manifest["files"]
            != _parse_runtime_manifest(evidence.runtime_manifest, configuration)
    ):
        raise PayloadSecurityError(
            "Payload security evidence does not bind the transaction"
        )
    files = _validate_files(configuration, manifest["files"])
    return _PayloadSecurityScope(
        configuration=configuration,
        transaction_id=transaction.transaction_id,
        installation_id=transaction.installation_id,
        operation=operation,
        payload_sha256=transaction.payload_sha256,
        runtime_manifest_sha256=evidence.runtime_manifest_sha256,
        files=files,
    )


def capture_payload_security_snapshot(api, scope) -> dict:
    if type(scope) is not _PayloadSecurityScope:
        raise PayloadSecurityError("Verified payload security scope required")
    targets = build_payload_targets(scope.configuration, scope.files)
    observations = _inspect_targets(api, targets)
    try:
        return _snapshot_document(scope, targets, observations)
    finally:
        _close_observations(api, observations)


def validate_payload_security_snapshot(
    snapshot: object,
    *,
    configuration,
    transaction=None,
    receipt=None,
    _historical_journal=False,
) -> tuple[PayloadSecurityTarget, ...]:
    if (
        type(snapshot) is not dict
        or set(snapshot) != _SNAPSHOT_FIELDS
        or type(snapshot["schema_version"]) is not int
        or snapshot["schema_version"] not in (1, 2, _CURRENT_DESCRIPTOR_POLICY)
        or snapshot["network"] != "testnet"
        or type(snapshot["operation"]) is not str
        or snapshot["operation"] not in {"provision", "repair", "upgrade"}
        or snapshot["binary_root"]
            != str(configuration.storage.binaries)
        or type(snapshot["targets"]) is not list
        or type(snapshot["transaction_id"]) is not str
        or type(snapshot["installation_id"]) is not str
        or type(snapshot["payload_sha256"]) is not str
        or _SHA256.fullmatch(snapshot["payload_sha256"]) is None
        or type(snapshot["runtime_manifest_sha256"]) is not str
        or _SHA256.fullmatch(snapshot["runtime_manifest_sha256"]) is None
    ):
        raise PayloadSecurityError("Payload security snapshot schema is invalid")
    # Historical policies retain their exact leaf and directory ACEs.
    # Only the journal reader may inspect them without rollback authorization.
    descriptor_policy = snapshot["schema_version"]
    if descriptor_policy != _CURRENT_DESCRIPTOR_POLICY and not _historical_journal:
        from installer.hybrid_msi_transaction import require_verified_msi_operation

        if transaction is None or receipt is None:
            raise PayloadSecurityError("Legacy payload policy requires authenticated rollback")
        require_verified_msi_operation(
            receipt,
            network="testnet",
            installation_id=configuration.installation_id,
            transaction_id=transaction.transaction_id,
            operation="rollback",
            canonical_target=str(configuration.storage.state_root),
        )
    if transaction is not None and (
        snapshot["transaction_id"] != transaction.transaction_id
        or snapshot["installation_id"] != transaction.installation_id
        or snapshot["payload_sha256"] != transaction.payload_sha256
    ):
        raise PayloadSecurityError("Payload security transaction binding mismatch")
    if receipt is not None and (
        receipt.transaction_id != snapshot["transaction_id"]
        or receipt.installation_id != snapshot["installation_id"]
        or receipt.payload_sha256 != snapshot["payload_sha256"]
        or receipt.network != "testnet"
        or receipt.operation not in {"rollback", snapshot["operation"]}
    ):
        raise PayloadSecurityError("Payload security receipt binding mismatch")

    file_records = {}
    for record in snapshot["targets"]:
        if type(record) is not dict or set(record) != _TARGET_FIELDS:
            raise PayloadSecurityError("Payload security target schema is invalid")
        relative = record["relative_path"]
        if record["kind"] == "file":
            if (
                type(relative) is not str
                or type(record["sha256"]) is not str
                or _SHA256.fullmatch(record["sha256"]) is None
                or relative in file_records
            ):
                raise PayloadSecurityError("Payload file snapshot is invalid")
            file_records[relative] = record["sha256"]
        elif record["kind"] != "directory" or record["sha256"] is not None:
            raise PayloadSecurityError("Payload directory snapshot is invalid")

    targets = build_payload_targets(
        configuration, file_records, _descriptor_policy=descriptor_policy,
    )
    if len(snapshot["targets"]) != len(targets):
        raise PayloadSecurityError("Payload security target count mismatch")
    identities = set()
    for target, record in zip(targets, snapshot["targets"]):
        if (
            record["relative_path"] != target.relative_path
            or record["path"] != target.path
            or record["kind"] != target.kind
            or record["sha256"] != target.sha256
            or record["target_descriptor"] != target.descriptor
        ):
            raise PayloadSecurityError("Payload security target binding mismatch")
        _validate_identity_record(record["identity"])
        identity = (
            record["identity"]["volume_serial"],
            record["identity"]["file_id"],
        )
        if identity in identities:
            raise PayloadSecurityError("Payload targets share an object identity")
        identities.add(identity)
        _validate_original_descriptor(record["original_descriptor"])

    material = dict(snapshot)
    recorded_digest = material.pop("snapshot_sha256")
    if (
        type(recorded_digest) is not str
        or _SHA256.fullmatch(recorded_digest) is None
        or recorded_digest != _sha256(_canonical(material))
    ):
        raise PayloadSecurityError("Payload security snapshot digest mismatch")
    return targets


def _verify_observation(target, record, observed, *, allow_original=True):
    if observed["identity"] != record["identity"]:
        raise PayloadSecurityError(
            f"Payload object identity changed: {target.path}"
        )
    if target.kind == "file" and observed["sha256"] != target.sha256:
        raise PayloadSecurityError(
            f"Payload content changed: {target.relative_path}"
        )
    if allow_original and observed["descriptor"] not in (
        record["original_descriptor"],
        record["target_descriptor"],
    ):
        raise PayloadSecurityError(
            f"Payload descriptor ownership mismatch: {target.path}"
        )


def _apply_payload_descriptors(api, targets, records, observations):
    ordered = sorted(
        targets,
        key=lambda target: (
            0 if target.kind == "file" else 1,
            -len(PurePosixPath(target.relative_path).parts),
            target.relative_path.casefold(),
        ),
    )
    for target in ordered:
        observation = observations[target.relative_path]
        record = records[target.relative_path]
        if (
            observation["descriptor"]
            not in (record["original_descriptor"], target.descriptor)
        ):
            raise PayloadSecurityError(
                f"Payload descriptor changed before mutation: {target.path}"
            )
        if observation["descriptor"] != target.descriptor:
            api._apply_hybrid_payload_descriptor(
                observation["handle"],
                target.descriptor,
                restore=False,
            )
        api.verify_exact_handle_path(observation["handle"], target.path)
        if (
            _identity_record(api.identity(observation["handle"]))
                != record["identity"]
            or api.descriptor(observation["handle"]) != target.descriptor
            or target.kind == "file"
            and _sha256(api.read_file(observation["handle"]))
                != target.sha256
        ):
            raise PayloadSecurityError(
                f"Payload ACL mutation verification failed: {target.path}"
            )
    for target in targets:
        if target.kind == "directory":
            observations[target.relative_path]["names"] = (
                api.enumerate_directory_names(
                    observations[target.relative_path]["handle"]
                )
            )
    _verify_tree_membership(targets, observations)
    _verify_binary_root_ancestors(api, observations)


def _restore_payload_descriptors(api, targets, records, observations):
    ordered = sorted(
        targets,
        key=lambda target: (
            0 if target.kind == "directory" else 1,
            len(PurePosixPath(target.relative_path).parts),
            target.relative_path.casefold(),
        ),
    )
    for target in ordered:
        observation = observations[target.relative_path]
        record = records[target.relative_path]
        descriptor = api.descriptor(observation["handle"])
        if descriptor == record["original_descriptor"]:
            continue
        if descriptor != target.descriptor:
            raise PayloadSecurityError(
                f"Refusing to overwrite an unknown payload descriptor: {target.path}"
            )
        api._apply_hybrid_payload_descriptor(
            observation["handle"],
            record["original_descriptor"],
            restore=True,
        )
        api.verify_exact_handle_path(observation["handle"], target.path)
        if api.descriptor(observation["handle"]) != record[
            "original_descriptor"
        ]:
            raise PayloadSecurityError(
                f"Payload descriptor restoration failed: {target.path}"
            )
    _verify_binary_root_ancestors(api, observations)


def verify_payload_security_restoration(
    api,
    configuration,
    snapshot,
    *,
    transaction=None,
    receipt=None,
):
    targets = validate_payload_security_snapshot(
        snapshot,
        configuration=configuration,
        transaction=transaction,
        receipt=receipt,
    )
    records = {item["relative_path"]: item for item in snapshot["targets"]}
    observations = _inspect_targets(api, targets)
    try:
        states = []
        for target in targets:
            record = records[target.relative_path]
            observed = observations[target.relative_path]
            _verify_observation(
                target,
                record,
                observed,
                allow_original=False,
            )
            if observed["descriptor"] != record["original_descriptor"]:
                raise PayloadSecurityError(
                    f"Payload descriptor was not restored: {target.path}"
                )
            states.append((
                target.relative_path,
                observed["identity"]["volume_serial"],
                observed["identity"]["file_id"],
                observed["sha256"],
                observed["descriptor"],
            ))
        return tuple(states)
    finally:
        _close_observations(api, observations)


def apply_payload_security(api, scope, snapshot: dict) -> None:
    if type(scope) is not _PayloadSecurityScope:
        raise PayloadSecurityError("Verified payload security scope required")
    targets = validate_payload_security_snapshot(
        snapshot,
        configuration=scope.configuration,
    )
    if (
        snapshot["transaction_id"] != scope.transaction_id
        or snapshot["installation_id"] != scope.installation_id
        or snapshot["operation"] != scope.operation
        or snapshot["payload_sha256"] != scope.payload_sha256
        or snapshot["runtime_manifest_sha256"]
            != scope.runtime_manifest_sha256
        or {
            item["relative_path"]: item["sha256"]
            for item in snapshot["targets"]
            if item["kind"] == "file"
        } != scope.files
    ):
        raise PayloadSecurityError("Payload mutation scope mismatch")
    records = {item["relative_path"]: item for item in snapshot["targets"]}
    observations = _inspect_targets(api, targets)
    try:
        for target in targets:
            _verify_observation(
                target,
                records[target.relative_path],
                observations[target.relative_path],
            )
        try:
            _apply_payload_descriptors(api, targets, records, observations)
            for target in targets:
                if api.descriptor(
                    observations[target.relative_path]["handle"]
                ) != target.descriptor:
                    raise PayloadSecurityError(
                        f"Payload ACL readback mismatch: {target.path}"
                    )
        except Exception as mutation_error:
            try:
                for target in targets:
                    api.verify_exact_handle_path(
                        observations[target.relative_path]["handle"],
                        target.path,
                    )
                    _verify_observation(
                        target,
                        records[target.relative_path],
                        observations[target.relative_path],
                        allow_original=False,
                    )
                _restore_payload_descriptors(
                    api,
                    targets,
                    records,
                    observations,
                )
                if any(
                    api.descriptor(
                        observations[target.relative_path]["handle"]
                    ) != records[target.relative_path]["original_descriptor"]
                    for target in targets
                ):
                    raise PayloadSecurityError(
                        "Immediate payload descriptor restoration mismatch"
                    )
            except Exception as restore_error:
                close_error = None
                try:
                    _close_observations(api, observations)
                    observations = {}
                except Exception as exc:
                    observations = {}
                    close_error = exc
                try:
                    restore_payload_security(
                        api,
                        scope.configuration,
                        snapshot,
                    )
                except Exception as retry_error:
                    failures = [mutation_error, restore_error, retry_error]
                    if close_error is not None:
                        failures.append(close_error)
                    raise PayloadSecurityError(
                        "Payload ACL mutation failed and restoration "
                        "could not be verified"
                    ) from ExceptionGroup(
                        "Payload mutation and restoration failures",
                        failures,
                    )
            else:
                raise PayloadSecurityError(
                    "Payload ACL mutation failed; original descriptors restored"
                ) from mutation_error
            raise PayloadSecurityError(
                "Payload ACL mutation failed; original descriptors restored"
            ) from mutation_error
    finally:
        if observations:
            _close_observations(api, observations)


def restore_payload_security(
    api, configuration, snapshot: dict, *, transaction=None, receipt=None,
) -> None:
    targets = validate_payload_security_snapshot(
        snapshot,
        configuration=configuration,
        transaction=transaction,
        receipt=receipt,
    )
    records = {item["relative_path"]: item for item in snapshot["targets"]}
    observations = _inspect_targets(api, targets)
    try:
        for target in targets:
            _verify_observation(
                target,
                records[target.relative_path],
                observations[target.relative_path],
                allow_original=False,
            )
        _restore_payload_descriptors(api, targets, records, observations)
        for target in targets:
            if api.descriptor(
                observations[target.relative_path]["handle"]
            ) != records[target.relative_path]["original_descriptor"]:
                raise PayloadSecurityError(
                    f"Payload restoration postcondition failed: {target.path}"
                )
    finally:
        _close_observations(api, observations)


def validate_authorized_snapshot(snapshot, configuration, transaction, receipt):
    return validate_payload_security_snapshot(
        snapshot,
        configuration=configuration,
        transaction=transaction,
        receipt=receipt,
    )
