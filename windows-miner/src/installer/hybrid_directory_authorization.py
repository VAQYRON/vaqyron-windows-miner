"""Canonical directory request validation; no native mutations."""

from pathlib import PureWindowsPath
from installer.hybrid_directory_plan import build_complete_directory_plan


class DirectoryAuthorizationError(RuntimeError):
    pass


def validate_directory_request(
    network,
    program_files_root,
    program_data_root,
    target,
):
    if network != "testnet":
        raise DirectoryAuthorizationError("Network activation blocked")

    if type(target) is not str:
        raise DirectoryAuthorizationError("Invalid directory path")

    requested = PureWindowsPath(target)

    if target != str(requested) or ".." in requested.parts:
        raise DirectoryAuthorizationError("Noncanonical directory path")

    plan = build_complete_directory_plan(
        network, program_files_root, program_data_root
    )

    for resource, path, descriptor in plan:
        if target == path:
            return resource, path, descriptor

    raise DirectoryAuthorizationError("Directory outside canonical plan")


def validate_windows_directory_request(
    network,
    program_files_root,
    program_data_root,
    target,
):
    from installer.hybrid_trusted_roots import verify_windows_roots

    pf, pd = verify_windows_roots(
        program_files_root, program_data_root
    )

    return validate_directory_request(
        network, pf, pd, target
    )


def verify_protected_creation_parent(
    api, network, program_files_root, program_data_root,
    target, parent_handle, expected_parent_identity,
):
    from pathlib import PureWindowsPath
    from installer.hybrid_directory_plan import (
        build_complete_directory_plan,
    )

    _, target_path, descriptor = validate_windows_directory_request(
        network, program_files_root, program_data_root, target
    )

    parent = str(PureWindowsPath(target_path).parent)

    parents = {
        str(path): acl
        for _, path, acl in build_complete_directory_plan(
            network, program_files_root, program_data_root
        )
    }

    if parent not in parents:
        raise RuntimeError("Trusted root requires separate authorization")

    if parent_handle is None or not expected_parent_identity:
        raise RuntimeError("Missing parent identity binding")

    expected_acl = parents[parent]

    api.verify_exact_handle_path(parent_handle, parent)
    identity = api.identity(parent_handle)

    if (
        identity.get("object_id") != expected_parent_identity
        or identity.get("is_disk") is not True
        or identity.get("is_directory") is not True
        or identity.get("hard_link_count") != 1
        or identity.get("is_reparse") is not False
        or identity.get("delete_pending") is not False
        or api.descriptor(parent_handle) != expected_acl
    ):
        raise RuntimeError("Unsafe protected creation parent")

    api.verify_exact_handle_path(parent_handle, parent)

    if (
        api.identity(parent_handle) != identity
        or api.descriptor(parent_handle) != expected_acl
    ):
        raise RuntimeError("Protected parent changed")

    return parent, identity, expected_acl, descriptor


def verify_hybrid_creation_parent(
    api, network, program_files_root, program_data_root,
    target, parent_handle, expected_parent_identity,
):
    from pathlib import PureWindowsPath
    from provisioning.acl_policy import INSTALLER_CONTAINER_ROOT

    _, target_path, descriptor = validate_windows_directory_request(
        network, program_files_root, program_data_root, target
    )

    parent = str(PureWindowsPath(target_path).parent)

    if parent != str(program_data_root):
        return verify_protected_creation_parent(
            api, network, program_files_root, program_data_root,
            target, parent_handle, expected_parent_identity,
        )

    if parent.casefold() != INSTALLER_CONTAINER_ROOT.casefold():
        raise RuntimeError("Unsupported Windows container root")

    if parent_handle is None or not expected_parent_identity:
        raise RuntimeError("Missing trusted root binding")

    object_id, parent_acl = api.verify_installer_container_parent(
        parent_handle, parent
    )

    identity = api.identity(parent_handle)

    if (
        object_id != expected_parent_identity
        or identity.get("object_id") != object_id
        or identity.get("is_disk") is not True
        or identity.get("is_directory") is not True
        or identity.get("hard_link_count") != 1
        or identity.get("is_reparse") is not False
        or identity.get("delete_pending") is not False
        or api.descriptor(parent_handle) != parent_acl
    ):
        raise RuntimeError("Trusted root binding mismatch")

    api.verify_exact_handle_path(parent_handle, parent)

    if (
        api.identity(parent_handle) != identity
        or api.descriptor(parent_handle) != parent_acl
    ):
        raise RuntimeError("Trusted root changed")

    return parent, identity, parent_acl, descriptor
