"""Authenticated native restoration for interrupted Hybrid MSI actions."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

from pathlib import PureWindowsPath


class NativeMsiRollbackError(RuntimeError):
    pass


def _resource_contract(configuration):
    from installer.hybrid_directory_plan import (
        build_complete_directory_plan,
    )
    from installer.hybrid_config_record_policy import (
        build_config_record_plan,
    )
    from installer.hybrid_credential_policy import (
        build_protected_credential_plan,
    )

    directories = {
        path: descriptor
        for _, path, descriptor in build_complete_directory_plan(
            "testnet",
            configuration.program_files_root,
            configuration.program_data_root,
        )
    }
    files = {
        **{
            path: record["descriptor"]
            for path, record in build_config_record_plan(
                configuration
            ).items()
        },
        **{
            path: record["descriptor"]
            for path, record in build_protected_credential_plan(
                configuration
            ).items()
        },
    }
    from wallet.hybrid_wallet_backup_policy import (
        _backup_lock_path,
        _backup_lock_descriptor,
    )
    files[_backup_lock_path(configuration)] = (
        _backup_lock_descriptor(configuration)
    )
    return directories, files


def canonical_snapshot_resources(configuration):
    storage = configuration.storage
    files = (
        configuration.core_rpc_credentials,
        configuration.miner_rpc_credentials,
        configuration.resources["core_config"] / "vaqyron.conf",
        storage.config_root / "hybrid-runtime.json",
        storage.config_root / "hybrid-runtime-manifest.json",
        storage.config_root / "hybrid-installation-authorization.json",
        storage.config_root / "hybrid-local-signing-trust.json",
        storage.config_root / "pinned-msi-public-key.json",
        configuration.resources["core_credentials"] / "wallet-backup.lock",
    )
    directories = (
        storage.data_root,
        storage.core_data,
        storage.wallet_root,
        storage.config_root,
        storage.credentials_root,
        storage.state_root,
        storage.logs_root,
        storage.backup_root,
    )
    return tuple(str(path) for path in (*directories, *files))


def _snapshot_resources_for_protocol(configuration, protocol):
    resources = set(canonical_snapshot_resources(configuration))
    anchor = str(
        configuration.storage.config_root / "pinned-msi-public-key.json"
    )
    if protocol in {1, 2}:
        resources.discard(anchor)
    elif protocol not in {3, 4}:
        raise NativeMsiRollbackError(
            "Unsupported rollback snapshot protocol"
        )
    return resources


def _snapshot_resources_for_history(configuration, history):
    protocol = (
        history.get("snapshot_protocol", 1)
        if type(history) is dict
        else 0
    )
    if type(protocol) is not int or protocol not in {1, 2, 3, 4}:
        return set()
    if (
        protocol == 1
        and type(history.get("resources")) is dict
        and str(
            configuration.storage.config_root / "pinned-msi-public-key.json"
        ) in history["resources"]
    ):
        protocol = 3
    return _snapshot_resources_for_protocol(configuration, protocol)


def _identity_token(identity):
    object_id = identity.get("object_id")
    if (
        type(object_id) is not tuple
        or len(object_id) != 2
        or type(object_id[0]) is not int
        or type(object_id[1]) is not str
        or not object_id[1]
    ):
        raise NativeMsiRollbackError(
            "Native resource identity is invalid"
        )
    return f"{object_id[0]}:{object_id[1]}"


def _identity_from_token(value):
    if type(value) is not str or value.count(":") != 1:
        raise NativeMsiRollbackError(
            "Recorded native resource identity is invalid"
        )
    volume, file_id = value.split(":", 1)
    if not volume.isdecimal() or not file_id:
        raise NativeMsiRollbackError(
            "Recorded native resource identity is invalid"
        )
    return int(volume), file_id


def _native_missing_error(exc):
    from provisioning.acl_policy import AclPolicyError

    return isinstance(exc, AclPolicyError) and exc.winerror in (2, 3)


def _open_optional(api, path, *, access=None, share_mode=None):
    if access is None:
        access = (
            api.GENERIC_READ
            | api.READ_CONTROL
            | api.FILE_READ_ATTRIBUTES
        )
    if share_mode is None:
        share_mode = api.FILE_SHARE_READ
    try:
        return api.open_handle(
            path,
            access,
            share_mode=share_mode,
        )
    except Exception as exc:
        if _native_missing_error(exc):
            return None
        raise


def capture_native_snapshot_metadata(backend, path, record):
    """Capture pre-mutation native identity and ACL in the protected journal."""
    directories, files = _resource_contract(backend.configuration)
    expected_descriptor = directories.get(path)
    kind = "directory"
    if path in files:
        expected_descriptor = files[path]
        kind = "file"
    if expected_descriptor is None or record.get("kind") != (
        "absent" if record.get("existed") is False else kind
    ):
        raise NativeMsiRollbackError(
            "Resource snapshot is outside the canonical rollback contract"
        )

    from wallet.hybrid_wallet_backup_policy import _backup_lock_path

    is_backup_lock = path == _backup_lock_path(
        backend.configuration
    )
    parent_handle = None
    parent_identity = None
    parent_path = str(PureWindowsPath(path).parent)
    if is_backup_lock and record.get("existed") is True:
        parent_descriptor = directories.get(parent_path)
        if parent_descriptor is None:
            raise NativeMsiRollbackError(
                "Backup lock parent is outside the canonical directory plan"
            )
        parent_handle, parent_identity = _verify_parent(
            backend.api,
            parent_path,
            parent_descriptor,
        )

    handle = None
    try:
        handle = _open_optional(
            backend.api,
            path,
            share_mode=(
                backend.api.FILE_SHARE_READ_WRITE
                if kind == "directory"
                else backend.api.FILE_SHARE_READ
            ),
        )
        if handle is None:
            if record.get("existed") is not False:
                raise NativeMsiRollbackError(
                    "Resource disappeared during native snapshot"
                )
            return {"exists": False}

        backend.api.verify_exact_handle_path(handle, path)
        identity = backend.api.identity(handle)
        if (
            identity.get("is_disk") is not True
            or identity.get("is_directory") is not (kind == "directory")
            or identity.get("is_reparse") is not False
            or identity.get("delete_pending") is not False
            or identity.get("hard_link_count") != 1
            or backend.api.descriptor(handle) != expected_descriptor
            or record.get("existed") is not True
        ):
            raise NativeMsiRollbackError(
                "Resource identity or security descriptor changed"
            )

        payload_digest = ""
        if kind == "file":
            payload = backend.api.read_file(handle)
            expected_payload = base64.b64decode(
                record["payload"], validate=True
            )
            payload_digest = hashlib.sha256(payload).hexdigest()
            if (
                type(payload) is not bytes
                or not hmac.compare_digest(payload, expected_payload)
                or payload_digest != record["payload_sha256"]
            ):
                raise NativeMsiRollbackError(
                    "Resource content changed during native snapshot"
                )

        if (
            backend.api.identity(handle) != identity
            or backend.api.descriptor(handle) != expected_descriptor
        ):
            raise NativeMsiRollbackError(
                "Resource changed during native snapshot"
            )
        backend.api.verify_exact_handle_path(handle, path)
        native = {
            "exists": True,
            "identity": _identity_token(identity),
            "descriptor": expected_descriptor,
            "sha256": payload_digest,
        }
        if parent_handle is not None:
            parent_descriptor = directories[parent_path]
            backend.api.verify_exact_handle_path(
                parent_handle, parent_path
            )
            if (
                backend.api.identity(parent_handle) != parent_identity
                or backend.api.descriptor(parent_handle)
                    != parent_descriptor
            ):
                raise NativeMsiRollbackError(
                    "Backup lock parent changed during snapshot"
                )
            native["parent_identity"] = _identity_token(
                parent_identity
            )
        return native
    finally:
        if handle is not None:
            backend.api.close_handle(handle)
        if parent_handle is not None:
            backend.api.close_handle(parent_handle)


def _validate_history(configuration, transaction, history):
    directories, files = _resource_contract(configuration)
    base_fields = {
        "transaction_id", "resources", "snapshots_complete",
    }
    fields = set(history) if type(history) is dict else set()
    protocol = history.get("snapshot_protocol", 1) if type(history) is dict else 0
    allowed = _snapshot_resources_for_history(configuration, history)
    if (
        type(history) is not dict
        or frozenset(fields) not in {
            frozenset(base_fields),
            frozenset(base_fields | {"snapshot_protocol"}),
            frozenset(base_fields | {
                "snapshot_protocol", "payload_security_snapshot",
            }),
        }
        or type(protocol) is not int
        or protocol not in {1, 2, 3, 4}
        or protocol == 1 and fields != base_fields
        or protocol in {2, 3, 4} and "snapshot_protocol" not in fields
        or history["transaction_id"] != transaction.transaction_id
        or type(history["resources"]) is not dict
        or type(history["snapshots_complete"]) is not bool
        or set(history["resources"]).difference(allowed)
        or "payload_security_snapshot" in history
        and (
            protocol not in {2, 3, 4}
            or type(history["payload_security_snapshot"]) is not dict
        )
        or protocol in {2, 3, 4}
        and history["snapshots_complete"] is True
        and "payload_security_snapshot" not in history
    ):
        raise NativeMsiRollbackError(
            "Authenticated rollback history is incomplete or mismatched"
        )

    for path, record in history["resources"].items():
        if (
            type(record) is not dict
            or set(record) != {
                "path",
                "existed",
                "kind",
                "payload_sha256",
                "payload",
                "native",
            }
            or record["path"] != path
            or type(record["existed"]) is not bool
            or type(record["payload_sha256"]) is not str
            or type(record["payload"]) is not str
            or type(record["native"]) is not dict
        ):
            raise NativeMsiRollbackError(
                "Rollback resource snapshot schema is invalid"
            )
        expected_kind = (
            "directory" if path in directories else "file"
        )
        if record["kind"] != (
            "absent" if not record["existed"] else expected_kind
        ):
            raise NativeMsiRollbackError(
                "Rollback resource kind is invalid"
            )
        native = record["native"]
        if not record["existed"]:
            if native != {"exists": False}:
                raise NativeMsiRollbackError(
                    "Absent resource snapshot identity is invalid"
                )
        else:
            expected_descriptor = (
                directories.get(path)
                if expected_kind == "directory"
                else files.get(path)
            )
            expected_digest = (
                record["payload_sha256"]
                if expected_kind == "file"
                else ""
            )
            from wallet.hybrid_wallet_backup_policy import (
                _backup_lock_path,
            )

            expected_native_fields = {
                "exists", "identity", "descriptor", "sha256",
            }
            if (
                protocol == 4
                and path == _backup_lock_path(configuration)
            ):
                expected_native_fields.add("parent_identity")
            if (
                set(native) != expected_native_fields
                or native["exists"] is not True
                or native["descriptor"] != expected_descriptor
                or native["sha256"] != expected_digest
            ):
                raise NativeMsiRollbackError(
                    "Recorded native resource evidence is invalid"
                )
            _identity_from_token(native["identity"])
            if "parent_identity" in native:
                _identity_from_token(native["parent_identity"])
            if expected_kind == "file":
                try:
                    payload = base64.b64decode(
                        record["payload"], validate=True
                    )
                except (ValueError, TypeError) as exc:
                    raise NativeMsiRollbackError(
                        "Rollback snapshot payload is invalid"
                    ) from exc
                if hashlib.sha256(payload).hexdigest() != record[
                    "payload_sha256"
                ]:
                    raise NativeMsiRollbackError(
                        "Rollback snapshot digest mismatch"
                    )
    payload_snapshot = history.get("payload_security_snapshot")
    if payload_snapshot is not None:
        try:
            from installer.hybrid_payload_security import (
                validate_payload_security_snapshot,
            )

            validate_payload_security_snapshot(
                payload_snapshot,
                configuration=configuration,
                transaction=transaction,
                _historical_journal=True,
            )
        except Exception as exc:
            raise NativeMsiRollbackError(
                "Authenticated payload security snapshot is invalid"
            ) from exc
    return directories, files


def _verify_parent(api, parent_path, expected_descriptor):
    from installer.hybrid_native_directory import (
        open_parent_directory_handle,
    )

    handle = open_parent_directory_handle(
        api,
        parent_path,
        api.GENERIC_READ
        | api.READ_CONTROL
        | api.FILE_READ_ATTRIBUTES,
    )
    try:
        api.verify_exact_handle_path(handle, parent_path)
        identity = api.identity(handle)
        if (
            identity.get("is_disk") is not True
            or identity.get("is_directory") is not True
            or identity.get("is_reparse") is not False
            or identity.get("delete_pending") is not False
            or identity.get("hard_link_count") != 1
            or not identity.get("object_id")
            or api.descriptor(handle) != expected_descriptor
        ):
            raise NativeMsiRollbackError(
                "Rollback resource parent identity or ACL mismatch"
            )
        return handle, identity
    except Exception:
        api.close_handle(handle)
        raise


def _read_file(api, path, expected_descriptor):
    handle = _open_optional(api, path)
    if handle is None:
        return None
    try:
        api.verify_exact_handle_path(handle, path)
        identity = api.identity(handle)
        if (
            identity.get("is_disk") is not True
            or identity.get("is_directory") is not False
            or identity.get("is_reparse") is not False
            or identity.get("delete_pending") is not False
            or identity.get("hard_link_count") != 1
            or api.descriptor(handle) != expected_descriptor
        ):
            raise NativeMsiRollbackError(
                "Rollback file identity or ACL mismatch"
            )
        size = api.file_size(handle)
        if not 0 <= size <= 1024 * 1024:
            raise NativeMsiRollbackError(
                "Rollback file size exceeds its bound"
            )
        payload = api.read_file(handle)
        if (
            type(payload) is not bytes
            or len(payload) != size
            or api.identity(handle) != identity
            or api.descriptor(handle) != expected_descriptor
        ):
            raise NativeMsiRollbackError(
                "Rollback file changed during verification"
            )
        api.verify_exact_handle_path(handle, path)
        return {
            "identity": identity,
            "sha256": hashlib.sha256(payload).hexdigest(),
            "size": size,
        }
    finally:
        api.close_handle(handle)


def _is_backup_lock(configuration, path):
    from wallet.hybrid_wallet_backup_policy import _backup_lock_path

    return path == _backup_lock_path(configuration)


def _require_preexisting_backup_lock_identity(record, actual, protocol):
    if type(record) is not dict or record.get("existed") is not True:
        raise NativeMsiRollbackError(
            "Pre-existing backup lock evidence is required"
        )
    try:
        payload = base64.b64decode(
            record["payload"],
            validate=True,
        )
    except (KeyError, ValueError, TypeError) as exc:
        raise NativeMsiRollbackError(
            "Pre-existing backup lock payload is invalid"
        ) from exc
    if (
        actual is None
        or actual["sha256"] != hashlib.sha256(payload).hexdigest()
        or actual["sha256"] != record["payload_sha256"]
        or _identity_token(actual["identity"])
            != record["native"]["identity"]
        or protocol == 4
        and type(record["native"].get("parent_identity")) is not str
    ):
        raise NativeMsiRollbackError(
            "Refusing to replace a pre-existing backup lock"
        )


def _verify_backup_lock_parent(backend, record):
    from wallet.hybrid_wallet_backup_policy import _backup_lock_path

    path = str(
        PureWindowsPath(
            _backup_lock_path(backend.configuration)
        ).parent
    )
    directories, _ = _resource_contract(backend.configuration)
    descriptor = directories.get(path)
    if descriptor is None:
        raise NativeMsiRollbackError(
            "Backup lock parent is outside the canonical directory plan"
        )
    handle, identity = _verify_parent(
        backend.api,
        path,
        descriptor,
    )
    try:
        if (
            _identity_token(identity)
            != record["native"]["parent_identity"]
        ):
            raise NativeMsiRollbackError(
                "Backup lock parent identity changed"
            )
    finally:
        backend.api.close_handle(handle)


def _verify_retained_backup_lock(backend, history):
    from wallet.hybrid_wallet_backup_policy import (
        _authenticated_native_backup_lock,
        _backup_lock_path,
    )
    from miner.windows_hybrid_verification import (
        Win32HybridVerificationApi,
    )

    path = _backup_lock_path(backend.configuration)
    record = history["resources"].get(path)
    if type(record) is not dict or record.get("existed") is not True:
        return
    expected_identity = _identity_from_token(
        record["native"]["identity"]
    )
    expected_parent_identity = None
    if "parent_identity" in record["native"]:
        expected_parent_identity = _identity_from_token(
            record["native"]["parent_identity"]
        )
    try:
        with _authenticated_native_backup_lock(
            backend.configuration,
            Win32HybridVerificationApi(),
            backend.api,
            expected_identity=expected_identity,
            expected_parent_identity=expected_parent_identity,
        ):
            pass
    except Exception as exc:
        raise NativeMsiRollbackError(
            "Pre-existing backup lock could not be authenticated"
        ) from exc


def _restore_existing_file(
    backend, path, payload, expected_descriptor, mutation,
):
    api = backend.api
    recovery = backend._bootstrap_recovery
    parent_path = str(PureWindowsPath(path).parent)
    parent_descriptor = (
        _resource_contract(backend.configuration)[0].get(parent_path)
    )
    if parent_descriptor is None:
        raise NativeMsiRollbackError(
            "Rollback file parent is outside the canonical directory plan"
        )
    parent, parent_identity = _verify_parent(
        api, parent_path, parent_descriptor
    )
    try:
        current = api.inspect_authenticated_payload(
            parent,
            expected_parent_identity=parent_identity["object_id"],
            expected_parent_descriptor=parent_descriptor,
            relative_name=PureWindowsPath(path).name,
            file_descriptor=expected_descriptor,
        )
        expected_digest = hashlib.sha256(payload).hexdigest().upper()
        if (
            current is not None and current["size"] == len(payload)
            and hmac.compare_digest(
                current["sha256"], expected_digest
            )
        ):
            return current["identity"]

        if (
            current is None
            or current["identity"] != _identity_from_token(mutation["identity"])
            or current["sha256"].lower() != mutation["sha256"]
        ):
            raise NativeMsiRollbackError("Provisioning replacement changed before restoration")

        staged_name = ".vaqyron-migrate-" + hashlib.sha256(
            (
                backend.receipt.transaction_id
                + "\0"
                + path.casefold()
            ).encode("utf-8")
        ).hexdigest()[:32]
        staged = api.inspect_authenticated_payload(
            parent,
            expected_parent_identity=parent_identity["object_id"],
            expected_parent_descriptor=parent_descriptor,
            relative_name=staged_name,
            file_descriptor=expected_descriptor,
            staging=True,
        )
        recorded_stage = recovery.rollback_file_stages().get(path)
        if staged is not None:
            if (
                recorded_stage is None
                or staged["identity"] != _identity_from_token(recorded_stage["identity"])
                or recorded_stage["sha256"] != expected_digest.lower()
                or staged["size"] != len(payload)
                or staged["sha256"].lower() != recorded_stage["sha256"]
            ):
                raise NativeMsiRollbackError("Existing rollback staging ownership is unverified")
        elif recorded_stage is not None:
            raise NativeMsiRollbackError("Recorded rollback staging object disappeared")
        if staged is None:
            staged = api.stage_authenticated_payload(
                parent,
                expected_parent_identity=parent_identity["object_id"],
                expected_parent_descriptor=parent_descriptor,
                staging_name=staged_name,
                payload=payload,
                expected_sha256=expected_digest,
                file_descriptor=expected_descriptor,
                hybrid_config_scope=(backend.configuration, path, backend.receipt),
            )
            recovery.record_rollback_file_stage(path, staged["identity"], expected_digest.lower())
        result = api.replace_authenticated_payload(
            parent,
            expected_parent_identity=parent_identity["object_id"],
            expected_parent_descriptor=parent_descriptor,
            destination_name=PureWindowsPath(path).name,
            expected_old_identity=current["identity"],
            expected_old_sha256=current["sha256"],
            expected_old_size=current["size"],
            staging_name=staged_name,
            expected_staging_identity=staged["identity"],
            expected_new_sha256=expected_digest,
            expected_new_size=len(payload),
            file_descriptor=expected_descriptor,
        )
        verified = api.inspect_authenticated_payload(
            parent,
            expected_parent_identity=parent_identity["object_id"],
            expected_parent_descriptor=parent_descriptor,
            relative_name=PureWindowsPath(path).name,
            file_descriptor=expected_descriptor,
        )
        if (
            verified is None or verified["identity"] != result["identity"]
            or verified["size"] != len(payload)
            or not hmac.compare_digest(
                verified["sha256"], expected_digest
            )
        ):
            raise NativeMsiRollbackError(
                "Restored file failed native verification"
            )
        return verified["identity"]
    finally:
        api.close_handle(parent)


def _remove_created_file(backend, path, expected_descriptor, creation):
    api = backend.api
    current = _read_file(api, path, expected_descriptor)
    if current is None:
        return
    if (
        creation is None or creation["kind"] != "resource-file-created"
        or _identity_token(current["identity"]) != creation["identity"]
        or not hmac.compare_digest(current["sha256"], creation["sha256"])
    ):
        raise NativeMsiRollbackError("File creation ownership is unavailable or changed")
    if api.delete_if_identity(
        path,
        _identity_from_token(creation["identity"]),
        expected_sha256=creation["sha256"],
        expected_descriptor=expected_descriptor,
    ) is not True:
        raise NativeMsiRollbackError(
            "Native rollback refused changed file identity"
        )
    if _read_file(api, path, expected_descriptor) is not None:
        raise NativeMsiRollbackError(
            "Native rollback file remained after deletion"
        )


def _inspect_directory(api, path, descriptor):
    handle = _open_optional(
        api,
        path,
        share_mode=api.FILE_SHARE_READ_WRITE,
    )
    if handle is None:
        return None
    try:
        api.verify_exact_handle_path(handle, path)
        identity = api.identity(handle)
        if (
            identity.get("is_disk") is not True
            or identity.get("is_directory") is not True
            or identity.get("is_reparse") is not False
            or identity.get("delete_pending") is not False
            or identity.get("hard_link_count") != 1
            or api.descriptor(handle) != descriptor
        ):
            raise NativeMsiRollbackError(
                "Rollback directory identity or ACL mismatch"
            )
        names = api.enumerate_directory_names(handle)
        if (
            api.identity(handle) != identity
            or api.descriptor(handle) != descriptor
        ):
            raise NativeMsiRollbackError(
                "Rollback directory changed during inspection"
            )
        api.verify_exact_handle_path(handle, path)
        return {
            "identity": identity,
            "empty": not names,
        }
    finally:
        api.close_handle(handle)


def _postconditions(backend, history, transaction):
    directories, files = _validate_history(
        backend.configuration, transaction, history
    )
    api = backend.api
    recovery = getattr(backend, "_bootstrap_recovery", None)
    stages = recovery.rollback_file_stages() if recovery is not None else {}
    result = []
    for path, record in reversed(
        list(history["resources"].items())
    ):
        expected_kind = (
            "directory" if path in directories else "file"
        )
        if expected_kind == "file":
            expected_descriptor = files[path]
            actual = _read_file(api, path, expected_descriptor)
            if record["existed"]:
                payload = base64.b64decode(
                    record["payload"], validate=True
                )
                digest = hashlib.sha256(payload).hexdigest()
                if actual is None or actual["sha256"] != digest:
                    raise NativeMsiRollbackError(
                        "Restored file hash verification failed"
                    )
                actual_token = _identity_token(actual["identity"])
                stage = stages.get(path)
                if actual_token != record["native"]["identity"] and (
                    stage is None or stage["identity"] != actual_token or stage["sha256"] != digest
                ):
                    raise NativeMsiRollbackError("Restored file identity has no verified provenance")
                if _is_backup_lock(backend.configuration, path):
                    protocol = history.get("snapshot_protocol", 1)
                    _require_preexisting_backup_lock_identity(
                        record, actual, protocol
                    )
                    if "parent_identity" in record["native"]:
                        _verify_backup_lock_parent(
                            backend, record
                        )
                state = (
                    "file",
                    actual["identity"]["object_id"],
                    actual["sha256"],
                    expected_descriptor,
                )
            else:
                if actual is not None:
                    raise NativeMsiRollbackError(
                        "New transaction file remains after rollback"
                    )
                state = ("absent",)
        else:
            expected_descriptor = directories[path]
            actual = _inspect_directory(
                api, path, expected_descriptor
            )
            native = record["native"]
            if record["existed"]:
                if (
                    actual is None
                    or _identity_token(actual["identity"])
                        != native["identity"]
                ):
                    raise NativeMsiRollbackError(
                        "Pre-existing directory identity changed"
                    )
                state = (
                    "directory",
                    native["identity"],
                    expected_descriptor,
                )
            elif actual is None:
                state = ("absent",)
            elif actual["empty"]:
                raise NativeMsiRollbackError(
                    "New empty directory remains after rollback"
                )
            else:
                state = (
                    "preserved-nonempty-directory",
                    actual["identity"]["object_id"],
                    expected_descriptor,
                )
        result.append((path, state))

    payload_states = None
    payload_snapshot = history.get("payload_security_snapshot")
    if payload_snapshot is not None:
        try:
            from installer.hybrid_payload_security import (
                verify_payload_security_restoration,
            )

            payload_states = verify_payload_security_restoration(
                api,
                backend.configuration,
                payload_snapshot,
                transaction=transaction,
                receipt=backend.receipt,
            )
        except Exception as exc:
            raise NativeMsiRollbackError(
                "Restored payload ACL verification failed"
            ) from exc

    if not result:
        backend._verify_parent()
        state_path = str(backend.paths.directory)
        state_identity = backend.parent_identity
        result.append((
            state_path,
            (
                "directory",
                f"{state_identity[0]}:{state_identity[1]}",
                backend.api.descriptor(backend.parent_handle),
            ),
        ))

    postconditions = (
        result
        if payload_states is None
        else {
            "resources": result,
            "payload_security": payload_states,
        }
    )
    material = json.dumps(
        postconditions,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")
    return tuple(path for path, _ in result), hashlib.sha256(
        material
    ).hexdigest(), material


def _snapshot_phase_evidence(backend, history):
    recovery = getattr(backend, "_bootstrap_recovery", None)
    if recovery is None:
        raise NativeMsiRollbackError(
            "Authenticated bootstrap snapshot phase is required"
        )
    if backend.inspect_resource_history_staging():
        raise NativeMsiRollbackError(
            "Unpublished resource history prevents rollback"
        )
    try:
        return recovery.verify_snapshot_recovery_state(history)
    except Exception as exc:
        raise NativeMsiRollbackError(
            "Durable snapshot phase does not prove rollback eligibility"
        ) from exc


def _verify_incomplete_history_unchanged(
    backend, transaction, history,
):
    directories, files = _validate_history(
        backend.configuration, transaction, history
    )
    for path, record in history["resources"].items():
        if path in files:
            actual = _read_file(backend.api, path, files[path])
            if record["existed"]:
                payload = base64.b64decode(
                    record["payload"], validate=True
                )
                if (
                    actual is None
                    or actual["sha256"]
                        != hashlib.sha256(payload).hexdigest()
                ):
                    raise NativeMsiRollbackError(
                        "Resource changed before snapshot completion"
                    )
                if _is_backup_lock(backend.configuration, path):
                    protocol = history.get("snapshot_protocol", 1)
                    _require_preexisting_backup_lock_identity(
                        record, actual, protocol
                    )
                    if "parent_identity" in record["native"]:
                        _verify_backup_lock_parent(
                            backend, record
                        )
            elif actual is not None:
                raise NativeMsiRollbackError(
                    "Resource appeared before snapshot completion"
                )
            continue

        actual = _inspect_directory(
            backend.api, path, directories[path]
        )
        if record["existed"]:
            if (
                actual is None
                or _identity_token(actual["identity"])
                    != record["native"]["identity"]
            ):
                raise NativeMsiRollbackError(
                    "Directory changed before snapshot completion"
                )
        elif actual is not None:
            raise NativeMsiRollbackError(
                "Directory appeared before snapshot completion"
            )
    payload_snapshot = history.get("payload_security_snapshot")
    if payload_snapshot is not None:
        try:
            from installer.hybrid_payload_security import (
                verify_payload_security_restoration,
            )

            verify_payload_security_restoration(
                backend.api,
                backend.configuration,
                payload_snapshot,
                transaction=transaction,
                receipt=backend.receipt,
            )
        except Exception as exc:
            raise NativeMsiRollbackError(
                "Payload changed before resource snapshots completed"
            ) from exc


def _bound_restoration_digest(
    transaction, postcondition_digest, snapshot_proof,
):
    return hashlib.sha256(json.dumps(
        {
            "transaction_id": transaction.transaction_id,
            "installation_id": transaction.installation_id,
            "payload_sha256": transaction.payload_sha256,
            "postcondition_digest": postcondition_digest,
            "snapshot_phase_proof": snapshot_proof,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")).hexdigest()


def _verify_no_snapshot_restoration(backend, transaction):
    state, proof = _snapshot_phase_evidence(backend, None)
    if state != "no-mutations":
        raise NativeMsiRollbackError(
            "No-snapshot recovery lacks a no-mutation proof"
        )
    backend._verify_parent()
    empty_digest = hashlib.sha256(json.dumps(
        {
            "kind": "verified-no-resource-mutations",
            "transaction_id": transaction.transaction_id,
            "parent_identity": backend.parent_identity,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")).hexdigest()
    return (), _bound_restoration_digest(
        transaction, empty_digest, proof
    )


def _verify_partial_snapshot_restoration(
    backend, transaction, history,
):
    phase, proof = _snapshot_phase_evidence(backend, history)
    if phase not in {"partial-no-mutations", "complete-no-mutations"}:
        raise NativeMsiRollbackError(
            "Incomplete snapshots do not prove provisioning was untouched"
        )
    if history["snapshots_complete"]:
        expected = _snapshot_resources_for_history(
            backend.configuration,
            history,
        )
        if set(history["resources"]) != expected:
            raise NativeMsiRollbackError(
                "Complete resource snapshot set is not canonical"
            )
    _verify_incomplete_history_unchanged(
        backend, transaction, history
    )
    resources, digest, _ = _postconditions(
        backend, history, transaction
    )
    return resources, _bound_restoration_digest(
        transaction, digest, proof
    )


def verify_native_msi_restoration(
    backend, transaction, history,
):
    if history is None:
        return _verify_no_snapshot_restoration(
            backend, transaction
        )
    _validate_history(backend.configuration, transaction, history)
    if history["snapshots_complete"] is not True:
        return _verify_partial_snapshot_restoration(
            backend, transaction, history
        )
    phase, proof = _snapshot_phase_evidence(backend, history)
    if phase not in {
        "legacy-complete",
        "complete-no-mutations",
        "snapshots-sealed",
        "mutations-started",
    }:
        raise NativeMsiRollbackError(
            "Complete snapshots lack durable phase evidence"
        )
    resources, digest, _ = _postconditions(
        backend, history, transaction
    )
    return resources, _bound_restoration_digest(
        transaction, digest, proof
    )


def restore_native_msi_resources(
    store, transaction, configuration, api, receipt,
):
    from installer.hybrid_msi_transaction import (
        MsiInstallTransaction,
        MsiTransactionStore,
        MsiTransactionState,
        MsiTransactionError,
        VerifiedMsiAuthorizationReceipt,
        VerifiedRollbackRestoration,
        _register_verified_rollback_restoration,
        require_verified_msi_operation,
    )
    from installer.hybrid_native_journal import ProtectedJournalBackend
    from config.hybrid_runtime import HybridRuntimeConfiguration

    if (
        type(store) is not MsiTransactionStore
        or type(transaction) is not MsiInstallTransaction
        or transaction.state not in {
            MsiTransactionState.INTERRUPTED,
            MsiTransactionState.COMMITTED,
        }
        or type(configuration) is not HybridRuntimeConfiguration
        or type(receipt) is not VerifiedMsiAuthorizationReceipt
        or receipt.operation != "rollback"
        or receipt.transaction_id != transaction.transaction_id
        or receipt.installation_id != transaction.installation_id
        or receipt.payload_sha256 != transaction.payload_sha256
        or configuration.installation_id != transaction.installation_id
        or api is not getattr(
            getattr(store, "_protected_backend", None), "api", None
        )
    ):
        raise NativeMsiRollbackError(
            "Authenticated rollback transaction binding required"
        )

    state_root = str(configuration.storage.state_root)
    require_verified_msi_operation(
        receipt,
        network="testnet",
        installation_id=configuration.installation_id,
        transaction_id=transaction.transaction_id,
        operation="rollback",
        canonical_target=state_root,
    )
    backend = getattr(store, "_protected_backend", None)
    if (
        type(backend) is not ProtectedJournalBackend
        or backend.receipt is not receipt
        or backend.configuration != configuration
    ):
        raise NativeMsiRollbackError(
            "Protected native rollback journal required"
        )

    try:
        history = store.load_optional_resource_history(transaction)
        if history is None:
            resources, digest = verify_native_msi_restoration(
                backend, transaction, None
            )
        elif history["snapshots_complete"] is not True:
            resources, digest = verify_native_msi_restoration(
                backend, transaction, history
            )
        else:
            directories, files = _validate_history(
                configuration, transaction, history
            )
            expected_resources = _snapshot_resources_for_history(
                configuration,
                history,
            )
            if set(history["resources"]) != expected_resources:
                raise NativeMsiRollbackError(
                    "Complete rollback snapshot set is required"
                )
            phase, _ = _snapshot_phase_evidence(backend, history)
            if phase not in {
                "legacy-complete",
                "complete-no-mutations",
                "snapshots-sealed",
                "mutations-started",
            }:
                raise NativeMsiRollbackError(
                    "Complete snapshots lack durable phase evidence"
                )
            _verify_retained_backup_lock(backend, history)
            creations = backend._bootstrap_recovery.created_file_records()
            payload_snapshot = history.get("payload_security_snapshot")
            if payload_snapshot is not None:
                from installer.hybrid_payload_security import (
                    restore_payload_security,
                )

                restore_payload_security(
                    api,
                    configuration,
                    payload_snapshot,
                    transaction=transaction,
                    receipt=receipt,
                )
            for path, record in reversed(
                list(history["resources"].items())
            ):
                if path in files:
                    if record["existed"]:
                        payload = base64.b64decode(
                            record["payload"], validate=True
                        )
                        current = _read_file(api, path, files[path])
                        if current is None:
                            raise NativeMsiRollbackError(
                                "Previously existing resource is missing"
                            )
                        if _is_backup_lock(configuration, path):
                            protocol = history.get(
                                "snapshot_protocol", 1
                            )
                            _require_preexisting_backup_lock_identity(
                                record,
                                current,
                                protocol,
                            )
                            if "parent_identity" in record["native"]:
                                _verify_backup_lock_parent(
                                    backend, record
                                )
                            continue
                        if current["sha256"] != hashlib.sha256(
                            payload
                        ).hexdigest():
                            mutation = creations.get(path)
                            if (mutation is None or mutation["kind"] != "resource-file-replaced"
                                    or mutation["previous_identity"] != record["native"]["identity"]):
                                raise NativeMsiRollbackError("Provisioning replacement ownership is unverified")
                            _restore_existing_file(backend, path, payload, files[path], mutation)
                    else:
                        _remove_created_file(
                            backend, path, files[path], creations.get(path)
                        )
                else:
                    if record["existed"]:
                        current = _inspect_directory(
                            api, path, directories[path]
                        )
                        if (
                            current is None
                            or _identity_token(current["identity"])
                                != record["native"]["identity"]
                        ):
                            raise NativeMsiRollbackError(
                                "Pre-existing directory identity changed"
                            )
                    # Only bootstrap may remove a directory by its creation identity.
            resources, digest = verify_native_msi_restoration(
                backend, transaction, history
            )

        evidence = VerifiedRollbackRestoration(
            transaction_id=transaction.transaction_id,
            installation_id=transaction.installation_id,
            payload_sha256=transaction.payload_sha256,
            restoration_sha256=digest,
            wallet_preserved=True,
            persistent_data_preserved=True,
            postconditions_verified=True,
            rollback_complete=True,
            restored_resources=resources,
            postcondition_digest=digest,
            failed_step="native-resource-restoration",
        )
        return _register_verified_rollback_restoration(evidence)
    except (MsiTransactionError, NativeMsiRollbackError):
        raise
    except Exception as exc:
        raise NativeMsiRollbackError(
            "Native MSI rollback restoration failed"
        ) from exc
