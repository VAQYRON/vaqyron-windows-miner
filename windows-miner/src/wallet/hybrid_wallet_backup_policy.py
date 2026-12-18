
"""Canonical Hybrid wallet backup destination policy."""

import re
from dataclasses import replace
from pathlib import PureWindowsPath

from config.hybrid_runtime import (
    HybridRuntimeConfiguration,
    is_supported_runtime_configuration,
)
from wallet.windows_wallet_rpc import WalletRpcFailure
from provisioning.native_trial_activation import native_gate_enabled


def wallet_backup_base(configuration):
    if not is_supported_runtime_configuration(configuration):
        raise WalletRpcFailure(
            "Validated Hybrid configuration required"
        )

    return str(
        configuration.resources["core_backups"]
        / "wallet-backup.dat"
    )


def validate_wallet_backup_destination(
    configuration, destination
):
    base = PureWindowsPath(
        wallet_backup_base(configuration)
    )

    if (
        type(destination) is not str
        or not destination.isascii()
        or len(destination) > 260
        or any(ord(ch) < 32 for ch in destination)
    ):
        raise WalletRpcFailure(
            "Invalid wallet backup destination"
        )

    target = PureWindowsPath(destination)

    if (
        not target.is_absolute()
        or target.drive.startswith("\\\\")
        or target.parent != base.parent
        or destination != str(target)
        or ".." in target.parts
        or re.fullmatch(
            r"wallet-backup-[0-9a-f]{32}\.dat",
            target.name,
        ) is None
    ):
        raise WalletRpcFailure(
            "Unauthorized wallet backup destination"
        )

    return str(target)


def verify_protected_backup_directory(
    configuration, verifier, pre_start
):
    from miner import windows_hybrid_verification as native

    if (
        type(configuration) is not HybridRuntimeConfiguration
        or type(verifier) is not native.WindowsHybridRuntimeVerifier
        or type(verifier._api) is not native.Win32HybridVerificationApi
        or type(pre_start) is not native.HybridPreStartEvidence
        or verifier._provenance != "win32"
        or pre_start.provenance != "win32"
        or pre_start._verification_token
           is not verifier._verification_token
        or pre_start.installation_id != configuration.installation_id
        or pre_start.network != configuration.network.name
    ):
        raise WalletRpcFailure(
            "Authenticated backup configuration required"
        )

    native.require_activation_allowed(
        configuration.network.name
    )

    directory = str(
        configuration.resources["core_backups"]
    )

    expected_acl = native._expected_resource_acl(
        configuration,
        "core_backups",
        is_directory=True,
    )

    matches = [
        item for item in pre_start.verified_paths
        if type(item) is native.NativePathSnapshot
        and item.path == directory
    ]

    if len(matches) != 1:
        raise WalletRpcFailure(
            "Unique authenticated backup directory evidence required"
        )

    expected = matches[0]

    if (
        expected.is_directory is not True
        or expected.is_reparse is not False
        or expected.delete_pending is not False
        or expected.owner_sid != "S-1-5-18"
        or expected.security_descriptor != expected_acl
        or type(expected.identity) is not tuple
        or len(expected.identity) != 2
        or type(expected.identity[0]) is not int
        or type(expected.identity[1]) is not str
        or re.fullmatch(
            r"[0-9a-fA-F]{32}", expected.identity[1]
        ) is None
    ):
        raise WalletRpcFailure(
            "Authenticated backup directory evidence is invalid"
        )

    def inspect():
        snapshot = verifier._api.inspect_path(directory)

        if (
            type(snapshot) is not native.NativePathSnapshot
            or snapshot.path != directory
            or snapshot.identity != expected.identity
            or snapshot.is_directory is not True
            or snapshot.is_reparse is not False
            or snapshot.delete_pending is not False
            or type(snapshot.identity) is not tuple
            or len(snapshot.identity) != 2
            or snapshot.owner_sid != "S-1-5-18"
            or snapshot.security_descriptor != expected_acl
        ):
            raise WalletRpcFailure(
                "Protected backup directory verification failed"
            )

        return snapshot

    try:
        before = inspect()
        after = inspect()

        if before != after:
            raise WalletRpcFailure(
                "Protected backup directory changed"
            )

        return after

    except WalletRpcFailure:
        raise

    except (RuntimeError, OSError, ValueError, TypeError):
        raise WalletRpcFailure(
            "Protected backup directory unavailable"
        ) from None


def require_backup_destination_absent(
    configuration, verifier, pre_start, destination
):
    from provisioning.acl_policy import (
        AclPolicyError,
        _WindowsNativeApi,
    )

    target = validate_wallet_backup_destination(
        configuration, destination
    )

    before = verify_protected_backup_directory(
        configuration, verifier, pre_start
    )

    api = _WindowsNativeApi()
    handle = None

    try:
        try:
            handle = api.open_handle(
                target,
                128 | 131072,
                share_mode=1,
            )

        except AclPolicyError as exc:
            if getattr(exc, "winerror", None) != 2:
                raise WalletRpcFailure(
                    "Backup destination absence cannot be established"
                ) from None

        else:
            raise WalletRpcFailure(
                "Backup destination already exists"
            )

        after = verify_protected_backup_directory(
            configuration, verifier, pre_start
        )

        if before != after:
            raise WalletRpcFailure(
                "Backup directory changed during absence verification"
            )

        return target

    except WalletRpcFailure:
        raise

    except (RuntimeError, OSError, ValueError, TypeError):
        raise WalletRpcFailure(
            "Native backup destination verification failed"
        ) from None

    finally:
        if handle is not None:
            api.close_handle(handle)


from contextlib import contextmanager


@contextmanager
def protected_backup_directory(
    configuration, verifier, pre_start
):
    from provisioning.acl_policy import _WindowsNativeApi

    expected = verify_protected_backup_directory(
        configuration, verifier, pre_start
    )

    directory = PureWindowsPath(expected.path)
    api = _WindowsNativeApi()
    handles = []

    def verify_handles():
        for handle, path, identity in handles:
            api.verify_exact_handle_path(handle, path)

            if api.identity(handle) != identity:
                raise WalletRpcFailure(
                    "Retained backup path identity changed"
                )

        if api.descriptor(handles[-1][0]) != (
            expected.security_descriptor
        ):
            raise WalletRpcFailure(
                "Retained backup directory ACL changed"
            )

    try:
        paths = list(reversed(directory.parents))
        paths.append(directory)

        for item in paths:
            canonical = str(item)

            handle = api.open_handle(
                canonical,
                128 | 131072,
                share_mode=3,
            )

            handles.append((handle, canonical, None))

            api.verify_exact_handle_path(handle, canonical)
            identity = api.identity(handle)

            if (
                type(identity) is not dict
                or identity.get("is_disk") is not True
                or identity.get("is_directory") is not True
                or identity.get("is_reparse") is not False
                or identity.get("delete_pending") is not False
                or not identity.get("object_id")
            ):
                raise WalletRpcFailure(
                    "Unsafe retained backup directory"
                )

            handles[-1] = (handle, canonical, identity)

        if handles[-1][2]["object_id"] != expected.identity:
            raise WalletRpcFailure(
                "Authenticated backup directory replaced"
            )

        verify_handles()

        yield expected

        verify_handles()

        current = verify_protected_backup_directory(
            configuration, verifier, pre_start
        )

        # Publishing a backup can grow the NTFS directory index.
        if replace(current, size=expected.size) != expected:
            raise WalletRpcFailure(
                "Protected backup directory changed"
            )

    except WalletRpcFailure:
        raise

    except (RuntimeError, OSError, ValueError, TypeError):
        raise WalletRpcFailure(
            "Retained backup directory protection failed"
        ) from None

    finally:
        cleanup_failed = False

        for handle, _, _ in reversed(handles):
            try:
                api.close_handle(handle)
            except Exception:
                cleanup_failed = True

        if cleanup_failed:
            raise WalletRpcFailure(
                "Backup directory handle cleanup failed"
            )


MAX_BACKUP_BYTES = 64 * 1024 * 1024


def verify_generated_backup(
    configuration, verifier, pre_start, destination
):
    import hashlib
    from miner import windows_hybrid_verification as native
    from wallet.windows_wallet_rpc import WalletBackupResult

    target = validate_wallet_backup_destination(
        configuration, destination
    )

    try:
        with protected_backup_directory(
            configuration, verifier, pre_start
        ) as directory:

            parent_acl = directory.security_descriptor
            parent_aces = parent_acl["aces"]

            allowed_owners = {
                ace["sid"] for ace in parent_aces
            }

            inherited_aces = [
                dict(
                    ace,
                    inherit="none",
                    inherit_only=False,
                    no_propagate=False,
                    inherited=True,
                )
                for ace in parent_aces
                if ace["inherit"] == "container_object"
            ]

            if len(inherited_aces) != len(parent_aces):
                raise WalletRpcFailure(
                    "Unsupported backup ACL inheritance"
                )

            def inspect_backup():
                item = verifier._api.inspect_path(
                    target,
                    read_content=True,
                    max_bytes=MAX_BACKUP_BYTES,
                )

                if (
                    type(item) is not native.NativePathSnapshot
                    or item.path != target
                    or item.is_directory is not False
                    or item.is_reparse is not False
                    or item.delete_pending is not False
                    or type(item.hard_link_count) is not int
                    or item.hard_link_count != 1
                    or type(item.identity) is not tuple
                    or len(item.identity) != 2
                    or type(item.identity[0]) is not int
                    or item.identity[0] != directory.identity[0]
                    or type(item.identity[1]) is not str
                    or re.fullmatch(
                        r"[0-9a-f]{32}", item.identity[1]
                    ) is None
                    or type(item.size) is not int
                    or not 0 < item.size <= MAX_BACKUP_BYTES
                    or item.owner_sid not in allowed_owners
                    or type(item.content) is not bytes
                    or len(item.content) != item.size
                    or type(item.sha256) is not str
                    or hashlib.sha256(
                        item.content
                    ).hexdigest() != item.sha256.lower()
                ):
                    raise WalletRpcFailure(
                        "Generated backup identity or content invalid"
                    )

                expected_acl = {
                    "owner": item.owner_sid,
                    "protected": False,
                    "inherited": True,
                    "aces": inherited_aces,
                }

                if item.security_descriptor != expected_acl:
                    raise WalletRpcFailure(
                        "Generated backup inherited ACL invalid"
                    )

                return item

            first = inspect_backup()
            second = inspect_backup()

            if first != second:
                raise WalletRpcFailure(
                    "Generated backup changed during verification"
                )

            result = WalletBackupResult(
                destination=target,
                sha256=second.sha256.lower(),
                size_bytes=second.size,
                verified=True,
            )

        return result

    except WalletRpcFailure:
        raise

    except (
        RuntimeError, OSError, ValueError,
        TypeError, KeyError, AttributeError,
    ):
        raise WalletRpcFailure(
            "Generated backup verification failed"
        ) from None


def validate_core_backup_response(result):
    if result is not None:
        raise WalletRpcFailure(
            "Unexpected Core backupwallet RPC response"
        )


def _publish_backup_handle(
    api, parent_handle, staging_handle,
    destination_name, *, parent_path
):
    import ctypes

    if (
        type(destination_name) is not str
        or re.fullmatch(
            r"wallet-backup-[0-9a-f]{32}\.dat",
            destination_name,
        ) is None
    ):
        raise WalletRpcFailure(
            "Invalid backup publication name"
        )

    if type(parent_path) is not str:
        raise WalletRpcFailure("Invalid backup parent")

    parent = PureWindowsPath(parent_path)

    if (
        not parent.is_absolute()
        or parent.drive.startswith("\\\\")
        or ".." in parent.parts
        or str(parent) != parent_path
    ):
        raise WalletRpcFailure("Unsafe backup parent")

    destination = str(parent / destination_name)

    api.verify_exact_handle_path(
        parent_handle, parent_path
    )

    parent_identity = api.identity(parent_handle)
    source_identity = api.identity(staging_handle)

    if (
        parent_identity.get("is_disk") is not True
        or parent_identity.get("is_directory") is not True
        or parent_identity.get("is_reparse") is not False
        or parent_identity.get("delete_pending") is not False
        or source_identity.get("is_disk") is not True
        or source_identity.get("is_directory") is not False
        or source_identity.get("is_reparse") is not False
        or source_identity.get("delete_pending") is not False
        or source_identity.get("hard_link_count") != 1
        or not parent_identity.get("object_id")
        or not source_identity.get("object_id")
        or parent_identity["object_id"][0]
            != source_identity["object_id"][0]
    ):
        raise WalletRpcFailure(
            "Unsafe backup publication identity"
        )

    class RenameInfo(ctypes.Structure):
        _fields_ = (
            ("replace_if_exists", ctypes.c_ubyte),
            ("root_directory", ctypes.c_void_p),
            ("file_name_length", ctypes.c_uint32),
            ("file_name", ctypes.c_wchar * 1),
        )

    encoded = destination.encode("utf-16-le")
    offset = RenameInfo.file_name.offset

    buffer = ctypes.create_string_buffer(
        max(
            ctypes.sizeof(RenameInfo),
            offset + len(encoded) + 2,
        )
    )

    info = ctypes.cast(
        buffer, ctypes.POINTER(RenameInfo)
    ).contents

    info.replace_if_exists = 0
    info.root_directory = None
    info.file_name_length = len(encoded)

    ctypes.memmove(
        ctypes.addressof(info) + offset,
        encoded,
        len(encoded),
    )

    api.verify_exact_handle_path(
        parent_handle, parent_path
    )

    if api.identity(parent_handle) != parent_identity:
        raise WalletRpcFailure("Backup parent changed")

    if api.identity(staging_handle) != source_identity:
        raise WalletRpcFailure("Backup source changed")

    if not api._kernel32.SetFileInformationByHandle(
        staging_handle,
        api.FILE_RENAME_INFO_CLASS,
        buffer,
        len(buffer),
    ):
        error = ctypes.get_last_error()
        raise WalletRpcFailure(
            f"Backup publication failed: Windows error {error}"
        )

    api.verify_exact_handle_path(
        parent_handle, parent_path
    )

    api.verify_exact_handle_path(
        staging_handle, destination
    )

    if api.identity(parent_handle) != parent_identity:
        raise WalletRpcFailure("Backup parent changed")

    if api.identity(staging_handle) != source_identity:
        raise WalletRpcFailure("Backup source changed")



def _expected_staging_descriptor(parent_descriptor, expected_owner):
    expected_aces = []

    for ace in parent_descriptor["aces"]:
        if (
            ace["type"] != "allow"
            or ace["inherit"] != "container_object"
            or ace["inherit_only"] is not False
            or ace["no_propagate"] is not False
        ):
            raise WalletRpcFailure(
                "Unexpected staging inheritance policy"
            )

        inherited = dict(ace)
        inherited["inherited"] = True
        expected_aces.append(inherited)

    expected = {
        "owner": expected_owner,
        "protected": False,
        "inherited": True,
        "aces": expected_aces,
    }
    return expected

def _validate_staging_directory(
    api, handle, path, parent_identity,
    parent_descriptor, expected_owner
):
    api.verify_exact_handle_path(handle, path)

    identity = api.identity(handle)
    descriptor = api.descriptor(handle)

    if (
        type(identity) is not dict
        or identity.get("is_disk") is not True
        or identity.get("is_directory") is not True
        or identity.get("is_reparse") is not False
        or identity.get("delete_pending") is not False
        or not identity.get("object_id")
        or identity["object_id"][0] != parent_identity[0]
        or identity["object_id"] == parent_identity
    ):
        raise WalletRpcFailure(
            "Unsafe staging directory identity"
        )

    expected = _expected_staging_descriptor(
        parent_descriptor, expected_owner
    )

    if descriptor != expected:
        raise WalletRpcFailure(
            "Staging directory ACL mismatch"
        )

    api.verify_exact_handle_path(handle, path)

    if (
        api.identity(handle) != identity
        or api.descriptor(handle) != descriptor
    ):
        raise WalletRpcFailure(
            "Staging directory changed"
        )

    return identity["object_id"]


def _execute_backup_transaction(boundary):
    from wallet.wallet_contract import WalletBackupResult

    with boundary.exclusive_transaction():
        with boundary.protected_parent():
            with boundary.create_staging() as staging:
                boundary.verify_staging(staging)
                boundary.require_source_absent(staging)

                response = boundary.request_backup(staging)
                validate_core_backup_response(response)

                boundary.verify_staging(staging)

                with boundary.retain_generated_file(staging) as generated:
                    evidence = boundary.verify_generated_file(
                        staging, generated
                    )

                    boundary.verify_staging(staging)

                    boundary.publish_no_overwrite(
                        staging, generated, evidence
                    )

                    result = boundary.verify_published_file(
                        generated, evidence
                    )

                    if (
                        type(result) is not WalletBackupResult
                        or result.verified is not True
                    ):
                        raise WalletRpcFailure(
                            "Published backup verification failed"
                        )

            boundary.remove_empty_staging(staging)

            boundary.verify_parent()

    return result


from threading import Lock

_BACKUP_TRANSACTION_LOCK = Lock()


@contextmanager
def _exclusive_backup_transaction():
    if not _BACKUP_TRANSACTION_LOCK.acquire(blocking=False):
        raise WalletRpcFailure(
            "Another backup transaction is active"
        )

    try:
        yield
    finally:
        _BACKUP_TRANSACTION_LOCK.release()


@contextmanager
def _create_backup_staging(
    api, parent_handle, parent_path, expected_owner
):
    import os
    import uuid

    api.verify_exact_handle_path(
        parent_handle, parent_path
    )

    parent_identity = api.identity(parent_handle)
    parent_descriptor = api.descriptor(parent_handle)

    if (
        parent_identity.get("is_disk") is not True
        or parent_identity.get("is_directory") is not True
        or parent_identity.get("is_reparse") is not False
        or parent_identity.get("delete_pending") is not False
        or not parent_identity.get("object_id")
    ):
        raise WalletRpcFailure("Unsafe staging parent")

    def verify_parent():
        api.verify_exact_handle_path(
            parent_handle, parent_path
        )
        if (
            api.identity(parent_handle) != parent_identity
            or api.descriptor(parent_handle)
                != parent_descriptor
        ):
            raise WalletRpcFailure(
                "Staging parent changed"
            )

    name = "transaction-" + uuid.uuid4().hex
    staging_path = str(PureWindowsPath(parent_path) / name)

    verify_parent()

    handle = None

    try:
        os.mkdir(staging_path)

        handle = api.open_handle(
            staging_path,
            0x20000 | 0x80,
            share_mode=3,
        )

        identity = _validate_staging_directory(
            api,
            handle,
            staging_path,
            parent_identity["object_id"],
            parent_descriptor,
            expected_owner,
        )

        verify_parent()

        if os.listdir(staging_path):
            raise WalletRpcFailure(
                "New staging directory is not empty"
            )

        yield staging_path, handle, identity

        verify_parent()

        if _validate_staging_directory(
            api,
            handle,
            staging_path,
            parent_identity["object_id"],
            parent_descriptor,
            expected_owner,
        ) != identity:
            raise WalletRpcFailure(
                "Staging identity changed"
            )

    except WalletRpcFailure:
        raise
    except (OSError, RuntimeError, ValueError, TypeError):
        raise WalletRpcFailure(
            "Secure staging operation failed"
        ) from None
    finally:
        if handle is not None:
            api.close_handle(handle)


@contextmanager
def _retain_generated_backup(
    api, source_path, expected_volume
):
    handle = None

    try:
        handle = api.open_handle(
            source_path,
            0x80000000 | 0x10000 | 0x20000 | 0x80,
            share_mode=1,
        )

        api.verify_exact_handle_path(handle, source_path)
        identity = api.identity(handle)

        if (
            type(identity) is not dict
            or identity.get("is_disk") is not True
            or identity.get("is_directory") is not False
            or identity.get("is_reparse") is not False
            or identity.get("delete_pending") is not False
            or identity.get("hard_link_count") != 1
            or not identity.get("object_id")
            or identity["object_id"][0] != expected_volume
        ):
            raise WalletRpcFailure(
                "Unsafe generated backup identity"
            )

        yield handle, identity

        if api.identity(handle) != identity:
            raise WalletRpcFailure(
                "Generated backup identity changed"
            )

    except WalletRpcFailure:
        raise
    except (OSError, RuntimeError, ValueError, TypeError):
        raise WalletRpcFailure(
            "Generated backup retention failed"
        ) from None
    finally:
        if handle is not None:
            api.close_handle(handle)


def _verify_retained_backup(
    api, handle, path, expected_identity,
    expected_descriptor
):
    import hashlib

    api.verify_exact_handle_path(handle, path)

    if api.identity(handle) != expected_identity:
        raise WalletRpcFailure("Backup identity mismatch")

    if api.descriptor(handle) != expected_descriptor:
        raise WalletRpcFailure("Backup ACL mismatch")

    size = api.file_size(handle)

    if type(size) is not int or not 0 < size <= MAX_BACKUP_BYTES:
        raise WalletRpcFailure("Invalid backup size")

    content = api.read_file(handle)

    if type(content) is not bytes or len(content) != size:
        raise WalletRpcFailure("Backup content size mismatch")

    digest = hashlib.sha256(content).hexdigest()

    api.verify_exact_handle_path(handle, path)

    if (
        api.identity(handle) != expected_identity
        or api.descriptor(handle) != expected_descriptor
        or api.file_size(handle) != size
    ):
        raise WalletRpcFailure("Backup evidence changed")

    return {
        "identity": expected_identity["object_id"],
        "size": size,
        "sha256": digest,
    }


@contextmanager
def _exclusive_native_backup_lock(
    api, lock_path, expected_identity,
    expected_descriptor, *, expected_content=None
):
    handle = None

    def verify():
        api.verify_exact_handle_path(handle, lock_path)
        identity = api.identity(handle)

        if (
            type(identity) is not dict
            or identity.get("is_disk") is not True
            or identity.get("is_directory") is not False
            or identity.get("is_reparse") is not False
            or identity.get("delete_pending") is not False
            or identity.get("hard_link_count") != 1
            or identity.get("object_id") != expected_identity
            or api.descriptor(handle) != expected_descriptor
        ):
            raise WalletRpcFailure(
                "Backup transaction lock verification failed"
            )

        if expected_content is not None:
            if (
                type(expected_content) is not bytes
                or not 0 < len(expected_content) <= 1024
                or api.file_size(handle) != len(expected_content)
                or api.read_file(handle) != expected_content
                or api.file_size(handle) != len(expected_content)
            ):
                raise WalletRpcFailure(
                    "Backup lock content mismatch"
                )

    with _exclusive_backup_transaction():
        try:
            handle = api.open_handle(
                lock_path,
                0x80000000 | 0x20000 | 0x80,
                share_mode=0,
            )

            verify()
        except WalletRpcFailure:
            if handle is not None:
                api.close_handle(handle)
            raise
        except (OSError, RuntimeError, ValueError, TypeError):
            if handle is not None:
                api.close_handle(handle)
            raise WalletRpcFailure(
                "Exclusive native backup lock unavailable"
            ) from None

        try:
            yield
        except Exception as operation_error:
            try:
                verify()
            except Exception as verification_error:
                raise WalletRpcFailure(
                    "Backup lock changed during failed transaction"
                ) from ExceptionGroup(
                    "Backup operation and lock verification failed",
                    [operation_error, verification_error],
                )
            raise
        else:
            try:
                verify()
            except WalletRpcFailure:
                raise
            except (OSError, RuntimeError, ValueError, TypeError):
                raise WalletRpcFailure(
                    "Backup lock verification unavailable"
                ) from None
        finally:
            if handle is not None:
                api.close_handle(handle)


class _NativeBackupTransactionBoundary:

    def __init__(
        self, *, api, parent_path, parent_scope,
        lock_scope, expected_owner, destination,
        request_rpc, cleanup_staging
    ):
        self.api = api
        self.parent_path = parent_path
        self.parent_scope = parent_scope
        self.lock_scope = lock_scope
        self.expected_owner = expected_owner
        self.destination = destination
        self.request_rpc = request_rpc
        self.cleanup_staging = cleanup_staging
        self.parent_handle = None

        target = PureWindowsPath(destination)

        if target.parent != PureWindowsPath(parent_path):
            raise WalletRpcFailure("Backup parent mismatch")

        import re
        if not re.fullmatch(
            r"wallet-backup-[0-9a-f]{32}\.dat",
            target.name
        ):
            raise WalletRpcFailure("Invalid backup filename")

    def exclusive_transaction(self):
        return self.lock_scope()

    @contextmanager
    def protected_parent(self):
        with self.parent_scope() as handle:
            self.parent_handle = handle
            try:
                self.parent_identity = self.api.identity(handle)
                self.parent_descriptor = self.api.descriptor(handle)
                self.verify_parent()
                yield
                self.verify_parent()
            finally:
                self.parent_handle = None

    def verify_parent(self):
        self.api.verify_exact_handle_path(
            self.parent_handle, self.parent_path
        )

        if (
            self.api.identity(self.parent_handle)
                != self.parent_identity
            or self.api.descriptor(self.parent_handle)
                != self.parent_descriptor
        ):
            raise WalletRpcFailure("Backup parent changed")

    def create_staging(self):
        self.verify_parent()

        return _create_backup_staging(
            self.api,
            self.parent_handle,
            self.parent_path,
            self.expected_owner,
        )

    def verify_staging(self, staging):
        self.verify_parent()

        path, handle, identity = staging

        actual = _validate_staging_directory(
            self.api, handle, path,
            self.parent_identity["object_id"],
            self.parent_descriptor,
            self.expected_owner,
        )

        if actual != identity:
            raise WalletRpcFailure("Staging identity changed")

    def source_path(self, staging):
        return str(
            PureWindowsPath(staging[0]) / "backup.dat"
        )

    def require_source_absent(self, staging):
        import os

        self.verify_staging(staging)

        if os.listdir(staging[0]):
            raise WalletRpcFailure("Staging is not empty")

        self.verify_staging(staging)

    def request_backup(self, staging):
        self.verify_staging(staging)
        return self.request_rpc(self.source_path(staging))

    def retain_generated_file(self, staging):
        self.verify_staging(staging)

        return _retain_generated_backup(
            self.api,
            self.source_path(staging),
            self.parent_identity["object_id"][0],
        )

    def verify_generated_file(self, staging, generated):
        self.verify_staging(staging)

        handle, identity = generated
        descriptor = self.api.descriptor(handle)

        expected_aces = []

        for ace in self.parent_descriptor["aces"]:
            inherited = dict(ace)
            inherited["inherit"] = "none"
            inherited["inherit_only"] = False
            inherited["no_propagate"] = False
            inherited["inherited"] = True
            expected_aces.append(inherited)

        expected = {
            "owner": self.expected_owner,
            "protected": False,
            "inherited": True,
            "aces": expected_aces,
        }

        if descriptor != expected:
            raise WalletRpcFailure("Generated backup ACL mismatch")

        evidence = _verify_retained_backup(
            self.api, handle,
            self.source_path(staging),
            identity, expected,
        )

        return evidence, expected

    def publish_no_overwrite(
        self, staging, generated, evidence
    ):
        self.verify_staging(staging)

        if self.verify_generated_file(
            staging, generated
        ) != evidence:
            raise WalletRpcFailure("Backup evidence changed")

        _publish_backup_handle(
            self.api,
            self.parent_handle,
            generated[0],
            PureWindowsPath(self.destination).name,
            parent_path=self.parent_path,
        )

    def verify_published_file(self, generated, evidence):
        from wallet.wallet_contract import WalletBackupResult

        self.verify_parent()

        handle, identity = generated
        expected, descriptor = evidence

        actual = _verify_retained_backup(
            self.api, handle, self.destination,
            identity, descriptor,
        )

        if actual != expected:
            raise WalletRpcFailure("Published backup mismatch")

        return WalletBackupResult(
            destination=self.destination,
            sha256=actual["sha256"],
            size_bytes=actual["size"],
            verified=True,
        )

    def remove_empty_staging(self, staging):
        self.verify_parent()
        self.cleanup_staging(staging[0], staging[2])
        self.verify_parent()


def _remove_empty_backup_staging(
    api, parent_handle, parent_path,
    staging_path, expected_identity,
    expected_descriptor
):
    import ctypes
    import re
    import os

    from provisioning.acl_policy import (
        _FileDispositionInfo,
        AclPolicyError,
    )

    target = PureWindowsPath(staging_path)
    parent = PureWindowsPath(parent_path)

    if (
        target.parent != parent
        or not re.fullmatch(
            r"transaction-[0-9a-f]{32}", target.name
        )
        or str(target) != staging_path
    ):
        raise WalletRpcFailure("Invalid staging cleanup path")

    api.verify_exact_handle_path(
        parent_handle, parent_path
    )

    parent_identity = api.identity(parent_handle)
    parent_descriptor = api.descriptor(parent_handle)

    handle = None

    try:
        handle = api.open_handle(
            staging_path,
            0x10000 | 0x20000 | 0x80,
            share_mode=0,
        )

        def verify():
            api.verify_exact_handle_path(
                handle, staging_path
            )

            identity = api.identity(handle)

            if (
                identity.get("object_id") != expected_identity
                or identity.get("is_disk") is not True
                or identity.get("is_directory") is not True
                or identity.get("is_reparse") is not False
                or identity.get("delete_pending") is not False
                or identity["object_id"][0]
                    != parent_identity["object_id"][0]
                or api.descriptor(handle) != expected_descriptor
            ):
                raise WalletRpcFailure(
                    "Unsafe staging cleanup identity"
                )

            api.verify_exact_handle_path(
                parent_handle, parent_path
            )

            if (
                api.identity(parent_handle) != parent_identity
                or api.descriptor(parent_handle)
                    != parent_descriptor
            ):
                raise WalletRpcFailure("Cleanup parent changed")

        verify()

        disposition = _FileDispositionInfo(1)

        if not api._kernel32.SetFileInformationByHandle(
            handle,
            api.FILE_DISPOSITION_INFO_CLASS,
            ctypes.byref(disposition),
            ctypes.sizeof(disposition),
        ):
            raise api._last_error(
                "SetFileInformationByHandle"
            )

    except WalletRpcFailure:
        raise
    except (RuntimeError, OSError, ValueError, TypeError):
        raise WalletRpcFailure(
            "Native staging cleanup failed"
        ) from None
    finally:
        if handle is not None:
            api.close_handle(handle)

    try:
        existing = api.open_handle(
            staging_path, 0x80
        )
    except AclPolicyError as exc:
        if exc.winerror != 2:
            raise WalletRpcFailure(
                "Staging removal not confirmed"
            ) from None
    else:
        api.close_handle(existing)
        raise WalletRpcFailure(
            "Staging directory remains"
        )

    api.verify_exact_handle_path(
        parent_handle, parent_path
    )

    if (
        api.identity(parent_handle) != parent_identity
        or api.descriptor(parent_handle) != parent_descriptor
    ):
        raise WalletRpcFailure("Cleanup parent changed")


@contextmanager
def _authenticated_backup_parent(
    configuration, verifier, pre_start, api
):
    with protected_backup_directory(
        configuration, verifier, pre_start
    ) as expected:

        handle = None

        try:
            handle = api.open_handle(
                expected.path,
                0x20000 | 0x80 | 0x02,
                share_mode=3,
            )

            def verify():
                api.verify_exact_handle_path(
                    handle, expected.path
                )

                identity = api.identity(handle)

                if (
                    type(identity) is not dict
                    or identity.get("object_id")
                        != expected.identity
                    or identity.get("is_disk") is not True
                    or identity.get("is_directory") is not True
                    or identity.get("is_reparse") is not False
                    or identity.get("delete_pending") is not False
                    or api.descriptor(handle)
                        != expected.security_descriptor
                ):
                    raise WalletRpcFailure(
                        "Authenticated backup parent mismatch"
                    )

            verify()
            yield handle
            verify()

        except WalletRpcFailure:
            raise
        except (RuntimeError, OSError, ValueError, TypeError):
            raise WalletRpcFailure(
                "Authenticated backup parent unavailable"
            ) from None
        finally:
            if handle is not None:
                api.close_handle(handle)


BACKUP_LOCK_FILENAME = "wallet-backup.lock"
BACKUP_LOCK_CONTENT = b"VAQYRON-HYBRID-BACKUP-LOCK-V1\n"


def _backup_lock_path(configuration):
    from config.hybrid_runtime import HybridRuntimeConfiguration

    if type(configuration) is not HybridRuntimeConfiguration:
        raise WalletRpcFailure("Canonical configuration required")

    return str(
        configuration.resources["core_credentials"]
        / BACKUP_LOCK_FILENAME
    )


def _backup_lock_descriptor(configuration):
    from miner.windows_hybrid_verification import (
        _expected_resource_acl,
    )

    _backup_lock_path(configuration)

    return _expected_resource_acl(
        configuration,
        "core_credentials",
        is_directory=False,
    )


def _verify_backup_lock_snapshot(configuration, api):
    import hashlib
    import re

    from miner.windows_hybrid_verification import (
        NativePathSnapshot,
    )
    from config.network_profiles import (
        require_activation_allowed,
    )

    target = _backup_lock_path(configuration)
    require_activation_allowed(configuration.network.name)

    expected_descriptor = _backup_lock_descriptor(configuration)
    expected_digest = hashlib.sha256(
        BACKUP_LOCK_CONTENT
    ).hexdigest()

    def inspect():
        item = api.inspect_path(
            target,
            read_content=True,
            max_bytes=1024,
        )

        if (
            type(item) is not NativePathSnapshot
            or item.path != target
            or item.is_directory is not False
            or item.is_reparse is not False
            or item.delete_pending is not False
            or item.hard_link_count != 1
            or type(item.identity) is not tuple
            or len(item.identity) != 2
            or type(item.identity[0]) is not int
            or item.identity[0] < 0
            or type(item.identity[1]) is not str
            or not re.fullmatch(
                r"[0-9a-f]{32}", item.identity[1]
            )
            or item.owner_sid != "S-1-5-18"
            or item.security_descriptor != expected_descriptor
            or item.size != len(BACKUP_LOCK_CONTENT)
            or item.content != BACKUP_LOCK_CONTENT
            or item.sha256 != expected_digest
        ):
            raise WalletRpcFailure(
                "Backup lock authentication failed"
            )

        return item

    try:
        first = inspect()
        second = inspect()

        if first != second:
            raise WalletRpcFailure(
                "Backup lock changed during authentication"
            )

        return second

    except WalletRpcFailure:
        raise
    except (RuntimeError, OSError, ValueError, TypeError):
        raise WalletRpcFailure(
            "Backup lock authentication unavailable"
        ) from None


@contextmanager
def _authenticated_native_backup_lock(
    configuration,
    verification_api,
    native_api,
    *,
    expected_identity=None,
    expected_parent_identity=None,
):
    from installer.hybrid_native_directory import (
        open_parent_directory_handle,
    )
    from miner.windows_hybrid_verification import (
        Win32HybridVerificationApi,
        _expected_resource_acl,
    )
    from provisioning.acl_policy import _WindowsNativeApi

    if (
        type(verification_api) is not Win32HybridVerificationApi
        or type(native_api) is not _WindowsNativeApi
    ):
        raise WalletRpcFailure(
            "Native backup lock verification APIs are required"
        )

    snapshot = _verify_backup_lock_snapshot(
        configuration, verification_api
    )
    if (
        expected_identity is not None
        and snapshot.identity != expected_identity
    ):
        raise WalletRpcFailure(
            "Backup lock identity differs from retained transaction evidence"
        )

    target = _backup_lock_path(configuration)
    parent_path = str(PureWindowsPath(target).parent)
    parent_descriptor = _expected_resource_acl(
        configuration,
        "core_credentials",
        is_directory=True,
    )
    parent_handle = open_parent_directory_handle(
        native_api,
        parent_path,
        native_api.GENERIC_READ
        | native_api.READ_CONTROL
        | native_api.FILE_READ_ATTRIBUTES,
    )

    def verify_parent():
        native_api.verify_exact_handle_path(
            parent_handle, parent_path
        )
        identity = native_api.identity(parent_handle)
        if (
            identity.get("is_disk") is not True
            or identity.get("is_directory") is not True
            or identity.get("is_reparse") is not False
            or identity.get("delete_pending") is not False
            or identity.get("hard_link_count") != 1
            or not identity.get("object_id")
            or native_api.descriptor(parent_handle)
                != parent_descriptor
            or expected_parent_identity is not None
            and identity.get("object_id") != expected_parent_identity
        ):
            raise WalletRpcFailure(
                "Backup lock parent identity or ACL mismatch"
            )
        return identity

    try:
        parent_identity = verify_parent()
        with _exclusive_native_backup_lock(
            native_api,
            snapshot.path,
            snapshot.identity,
            _backup_lock_descriptor(configuration),
            expected_content=BACKUP_LOCK_CONTENT,
        ):
            try:
                yield snapshot
            finally:
                if (
                    verify_parent() != parent_identity
                    or native_api.descriptor(parent_handle)
                        != parent_descriptor
                ):
                    raise WalletRpcFailure(
                        "Backup lock parent changed during authenticated use"
                    )
    finally:
        native_api.close_handle(parent_handle)


def _persist_backup_lock(
    configuration, api, parent_handle, create_file
):
    from config.network_profiles import require_activation_allowed
    from miner.windows_hybrid_verification import (
        _expected_resource_acl,
    )

    target = _backup_lock_path(configuration)
    require_activation_allowed(configuration.network.name)

    parent_path = str(PureWindowsPath(target).parent)
    parent_acl = _expected_resource_acl(
        configuration, "core_credentials",
        is_directory=True,
    )
    descriptor = _backup_lock_descriptor(configuration)

    api.verify_exact_handle_path(parent_handle, parent_path)
    parent_identity = api.identity(parent_handle)

    def verify_parent():
        api.verify_exact_handle_path(parent_handle, parent_path)

        if (
            parent_identity.get("is_disk") is not True
            or parent_identity.get("is_directory") is not True
            or parent_identity.get("is_reparse") is not False
            or parent_identity.get("delete_pending") is not False
            or not parent_identity.get("object_id")
            or api.identity(parent_handle) != parent_identity
            or api.descriptor(parent_handle) != parent_acl
        ):
            raise WalletRpcFailure("Unsafe lock parent")

    handle = None

    try:
        verify_parent()

        handle, object_id = create_file(
            parent_handle,
            parent_identity["object_id"],
            parent_acl,
            BACKUP_LOCK_FILENAME,
            descriptor,
        )

        def verify_file():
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
                or object_id[0] != parent_identity["object_id"][0]
                or api.descriptor(handle) != descriptor
            ):
                raise WalletRpcFailure("Unsafe created lock")

        verify_parent()
        verify_file()

        if api.file_size(handle) != 0:
            raise WalletRpcFailure("New lock is not empty")

        if api.write_file(handle, BACKUP_LOCK_CONTENT) != len(
            BACKUP_LOCK_CONTENT
        ):
            raise WalletRpcFailure("Incomplete lock write")

        api.flush_file(handle)

        verify_file()

        if (
            api.file_size(handle) != len(BACKUP_LOCK_CONTENT)
            or api.read_file(handle) != BACKUP_LOCK_CONTENT
        ):
            raise WalletRpcFailure("Persisted lock mismatch")

        verify_file()
        verify_parent()

        return object_id

    except WalletRpcFailure:
        raise
    except (RuntimeError, OSError, ValueError, TypeError):
        raise WalletRpcFailure(
            "Backup lock persistence failed"
        ) from None
    finally:
        if handle is not None:
            api.close_handle(handle)


_NATIVE_BACKUP_LOCK_CREATION_ENABLED = False
_NATIVE_BACKUP_LOCK_VERIFICATION_ENABLED = False


def _authorize_native_backup_lock_creation(
    configuration, target, relative_name,
    descriptor, parent_descriptor, receipt
):
    from installer.hybrid_local_cng import (
        _require_system_execution_identity,
    )
    from installer.hybrid_msi_transaction import (
        require_verified_directory_scope,
    )
    from miner.windows_hybrid_verification import (
        _expected_resource_acl,
    )
    from installer.hybrid_sid_policy import (
        validate_hybrid_descriptor,
    )

    canonical = _backup_lock_path(configuration)

    if configuration.network.name != "testnet":
        raise WalletRpcFailure(
            "Backup lock provisioning restricted to TESTNET"
        )

    if (
        type(target) is not str
        or target != canonical
        or relative_name != BACKUP_LOCK_FILENAME
        or descriptor != _backup_lock_descriptor(configuration)
        or parent_descriptor != _expected_resource_acl(
            configuration, "core_credentials",
            is_directory=True,
        )
    ):
        raise WalletRpcFailure(
            "Noncanonical backup lock provisioning policy"
        )

    if not native_gate_enabled(
        "hybrid_backup_lock_creation",
        _NATIVE_BACKUP_LOCK_CREATION_ENABLED,
    ):
        raise WalletRpcFailure(
            "Native backup lock creation disabled"
        )

    _require_system_execution_identity()

    require_verified_directory_scope(
        receipt,
        network="testnet",
        program_files_root=configuration.program_files_root,
        program_data_root=configuration.program_data_root,
        target=str(PureWindowsPath(canonical).parent),
        operation="directory",
    )

    if receipt.operation != "provision":
        raise WalletRpcFailure(
            "Fresh backup lock provisioning required"
        )

    return validate_hybrid_descriptor(
        "testnet", descriptor
    )


def _create_native_backup_lock(
    api, parent_handle, expected_parent_identity,
    expected_parent_descriptor, relative_name,
    descriptor, *, configuration, receipt
):
    import ctypes

    from provisioning.acl_policy import (
        _WindowsNativeApi,
        _UnicodeString,
        _ObjectAttributes,
        _IoStatusBlock,
    )

    target = _backup_lock_path(configuration)
    parent_path = str(PureWindowsPath(target).parent)

    owner, aces = _authorize_native_backup_lock_creation(
        configuration, target, relative_name,
        descriptor, expected_parent_descriptor, receipt,
    )

    if type(api) is not _WindowsNativeApi:
        raise WalletRpcFailure("Native Windows API required")

    parent = api.identity(parent_handle)

    def verify_parent():
        api.verify_exact_handle_path(
            parent_handle, parent_path
        )

        if (
            not expected_parent_identity
            or parent.get("object_id") != expected_parent_identity
            or parent.get("is_disk") is not True
            or parent.get("is_directory") is not True
            or parent.get("is_reparse") is not False
            or parent.get("delete_pending") is not False
            or api.identity(parent_handle) != parent
            or api.descriptor(parent_handle)
                != expected_parent_descriptor
        ):
            raise WalletRpcFailure("Backup lock parent changed")

    verify_parent()

    name_buffer = ctypes.create_unicode_buffer(relative_name)
    name_bytes = len(relative_name.encode("utf-16-le"))

    unicode_name = _UnicodeString(
        name_bytes,
        name_bytes + 2,
        ctypes.cast(name_buffer, ctypes.c_wchar_p),
    )

    handle = ctypes.c_void_p()
    transferred = False

    sd, acl, owner_sid, allocations = (
        api._allocate_security_descriptor_buffers(owner, aces)
    )

    try:
        attributes = _ObjectAttributes(
            ctypes.sizeof(_ObjectAttributes),
            parent_handle,
            ctypes.pointer(unicode_name),
            api.OBJ_CASE_INSENSITIVE | api.OBJ_DONT_REPARSE,
            ctypes.cast(sd, ctypes.c_void_p),
            None,
        )

        io_status = _IoStatusBlock()

        verify_parent()

        with api._enable_restore_privilege():
            status = api._ntdll.NtCreateFile(
                ctypes.byref(handle),
                api.SYNCHRONIZE
                | api.GENERIC_READ
                | api.GENERIC_WRITE
                | api.READ_CONTROL
                | api.FILE_READ_ATTRIBUTES,
                ctypes.byref(attributes),
                ctypes.byref(io_status),
                None,
                api.FILE_ATTRIBUTE_NORMAL,
                api.FILE_SHARE_NONE,
                2,
                api.FILE_NON_DIRECTORY_FILE
                | api.FILE_SYNCHRONOUS_IO_NON_ALERT
                | api.FILE_OPEN_REPARSE_POINT
                | api.FILE_WRITE_THROUGH,
                None,
                0,
            )

        if status != 0:
            if (status & 0xFFFFFFFF) == 0xC0000035:
                raise FileExistsError(
                    "Backup lock already exists"
                )

            raise WalletRpcFailure(
                "Native backup lock creation failed: "
                f"0x{status & 0xFFFFFFFF:08X}"
            )

        if not handle.value or io_status.information != 2:
            raise WalletRpcFailure(
                "Unexpected lock creation disposition"
            )

        api.verify_exact_handle_path(handle, target)
        identity = api.identity(handle)

        if (
            identity.get("is_disk") is not True
            or identity.get("is_directory") is not False
            or identity.get("is_reparse") is not False
            or identity.get("delete_pending") is not False
            or identity.get("hard_link_count") != 1
            or not identity.get("object_id")
            or identity["object_id"][0]
                != expected_parent_identity[0]
            or api.descriptor(handle) != descriptor
            or api.file_size(handle) != 0
        ):
            raise WalletRpcFailure(
                "Created backup lock is unsafe"
            )

        verify_parent()
        api.verify_exact_handle_path(handle, target)

        if api.identity(handle) != identity:
            raise WalletRpcFailure("Created lock changed")

        transferred = True
        return handle, identity["object_id"]

    finally:
        try:
            if handle.value and not transferred:
                api.close_handle(handle)
        finally:
            for sid in reversed(allocations):
                api._kernel32.LocalFree(sid)


_NATIVE_BACKUP_TRANSACTION_ENABLED = False


def _build_authenticated_backup_boundary(
    configuration, verifier, pre_start,
    destination, request_rpc,
    activation_evidence=None,
):
    from functools import partial
    from provisioning.acl_policy import _WindowsNativeApi
    from miner.windows_hybrid_verification import (
        WindowsHybridRuntimeVerifier,
        Win32HybridVerificationApi,
    )

    if not native_gate_enabled(
        "hybrid_backup_transaction",
        _NATIVE_BACKUP_TRANSACTION_ENABLED,
    ):
        raise WalletRpcFailure(
            "Native backup transaction disabled"
        )

    if activation_evidence is None:
        raise WalletRpcFailure(
            "Wallet backup activation evidence required"
        )
    from provisioning.native_trial_activation import (
        NativeTrialActivationError,
        require_active_hybrid_wallet_backup_gate,
    )
    try:
        require_active_hybrid_wallet_backup_gate(
            activation_evidence
        )
    except NativeTrialActivationError as exc:
        raise WalletRpcFailure(
            "Authenticated wallet backup transaction scope required"
        ) from exc

    if (
        activation_evidence.configuration is not configuration
        or activation_evidence.operation != "wallet-backup"
        or activation_evidence.canonical_target.casefold()
        != wallet_backup_base(configuration).casefold()
    ):
        raise WalletRpcFailure(
            "Wallet backup activation evidence binding mismatch"
        )

    if (
        type(verifier) is not WindowsHybridRuntimeVerifier
        or type(verifier._api) is not Win32HybridVerificationApi
        or not callable(request_rpc)
    ):
        raise WalletRpcFailure(
            "Authenticated backup boundary required"
        )

    validate_wallet_backup_destination(
        configuration, destination
    )

    verified_parent = verify_protected_backup_directory(
        configuration, verifier, pre_start
    )

    expected_owner = _resolve_authenticated_backup_owner(
        configuration, verifier, pre_start
    )

    api = _WindowsNativeApi()
    parent_path = verified_parent.path

    parent_scope = partial(
        _authenticated_backup_parent,
        configuration, verifier, pre_start, api,
    )

    lock_scope = partial(
        _authenticated_native_backup_lock,
        configuration, verifier._api, api,
    )

    def cleanup(path, identity):
        boundary.verify_parent()

        expected = _expected_staging_descriptor(
            boundary.parent_descriptor,
            expected_owner,
        )

        _remove_empty_backup_staging(
            api,
            boundary.parent_handle,
            parent_path,
            path,
            identity,
            expected,
        )

    boundary = _NativeBackupTransactionBoundary(
        api=api,
        parent_path=parent_path,
        parent_scope=parent_scope,
        lock_scope=lock_scope,
        expected_owner=expected_owner,
        destination=destination,
        request_rpc=request_rpc,
        cleanup_staging=cleanup,
    )

    return boundary


def _resolve_authenticated_backup_owner(
    configuration, verifier, pre_start
):
    import os
    from miner.windows_hybrid_verification import (
        NativeProcessIdentity,
    )

    host = verifier.verify_service_host_process(
        configuration, pre_start,
        role="core", process_id=os.getpid(),
    )

    managed = verifier._require_managed_core_identity(
        configuration, host, pre_start
    )

    expected = configuration.core_service_sid

    if (
        type(expected) is not str
        or not expected.startswith("S-1-5-80-")
        or type(host) is not NativeProcessIdentity
        or type(managed) is not NativeProcessIdentity
        or host.process_id != os.getpid()
        or managed.parent_process_id != host.process_id
        or type(host.user_sid) is not str
        or type(managed.user_sid) is not str
        or host.user_sid != expected
        or managed.user_sid != expected
        or type(host.restricted_sids) is not tuple
        or any(type(sid) is not str for sid in host.restricted_sids)
        or type(managed.restricted_sids) is not tuple
        or any(type(sid) is not str for sid in managed.restricted_sids)
        or expected.casefold()
        not in {sid.casefold() for sid in host.restricted_sids}
        or expected.casefold()
        not in {sid.casefold() for sid in managed.restricted_sids}
    ):
        raise WalletRpcFailure(
            "Authenticated backup owner mismatch"
        )

    return expected
