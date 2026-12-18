"""Canonical hybrid directory provisioning plan."""

from config.hybrid_runtime import build_hybrid_runtime_configuration
from miner.windows_hybrid_verification import _expected_resource_acl


def legacy_shared_root_descriptor():
    return {
        "owner": "S-1-5-18",
        "protected": True,
        "inherited": False,
        "aces": [
            {
                "sid": "S-1-5-18",
                "mask": 0x001F01FF,
                "inherit": "container_object",
                "inherit_only": False,
                "no_propagate": False,
                "inherited": False,
                "type": "allow",
            },
            {
                "sid": "S-1-5-32-544",
                "mask": 0x001F01FF,
                "inherit": "container_object",
                "inherit_only": False,
                "no_propagate": False,
                "inherited": False,
                "type": "allow",
            },
        ],
    }


def build_directory_plan(network, program_files_root, program_data_root):
    c = build_hybrid_runtime_configuration(
        network,
        program_files_root=program_files_root,
        program_data_root=program_data_root,
    )

    result = []

    for resource, path in c.resources.items():
        if path.is_relative_to(c.storage.data_root):
            result.append((
                resource,
                str(path),
                _expected_resource_acl(
                    c, resource, is_directory=True
                ),
            ))

    return tuple(sorted(
        result,
        key=lambda item: (
            item[1].count(chr(92)),
            item[1].casefold(),
        ),
    ))


def _build_complete_directory_plan_base(network, program_files_root, program_data_root):
    from pathlib import PureWindowsPath
    from provisioning.acl_policy import _WindowsNativeApi

    resources = build_directory_plan(
        network, program_files_root, program_data_root
    )

    base = PureWindowsPath(program_data_root)
    entries = {
        PureWindowsPath(path): (name, path, acl)
        for name, path, acl in resources
    }

    for path in tuple(entries):
        for parent in path.parents:
            if parent == base:
                break
            if not parent.is_relative_to(base):
                raise ValueError("Directory outside approved data root")

            if parent not in entries:
                entries[parent] = (
                    "protected_parent",
                    str(parent),
                    _WindowsNativeApi.restricted_staging_descriptor(),
                )

    return tuple(sorted(
        entries.values(),
        key=lambda item: (
            len(PureWindowsPath(item[1]).parts),
            item[1].casefold(),
        ),
    ))


def build_complete_directory_plan(
    network, program_files_root, program_data_root
):
    from pathlib import PureWindowsPath
    from copy import deepcopy

    rows = _build_complete_directory_plan_base(
        network, program_files_root, program_data_root
    )

    core_rows = [
        (path, descriptor)
        for name, path, descriptor in rows
        if name == "core_data"
    ]

    if len(core_rows) != 1:
        raise RuntimeError("Invalid Core data directory plan")

    core_path, core_descriptor = core_rows[0]

    target = (
        PureWindowsPath(core_path) / "vaqyron-testnet"
    )

    corrected = []
    count = 0

    for name, path, descriptor in rows:
        if (
            network == "testnet"
            and PureWindowsPath(path) == target
        ):
            if name != "protected_parent":
                raise RuntimeError("Unexpected Core parent resource")

            descriptor = deepcopy(core_descriptor)
            count += 1

        corrected.append((name, path, descriptor))

    if count != (1 if network == "testnet" else 0):
        raise RuntimeError("Core parent policy correction mismatch")


    if network == "testnet":
        from config.service_sid import get_network_service_sids

        service_sids = get_network_service_sids(network)
        shared = PureWindowsPath(program_data_root) / "VAQYRON"
        network_root = shared / "testnet"

        targets = {
            shared,
            network_root,
            *(network_root / name for name in (
                "backups", "config", "credentials", "logs", "state"
            )),
        }

        updated = []
        seen = set()

        for name, path, descriptor in corrected:
            current = PureWindowsPath(path)

            if current in targets:
                if name != "protected_parent":
                    raise RuntimeError("Unexpected shared parent")

                descriptor = deepcopy(descriptor)

                for sid in service_sids:
                    if any(a["sid"] == sid for a in descriptor["aces"]):
                        raise RuntimeError("Unexpected existing service ACE")

                    descriptor["aces"].append({
                        "sid": sid,
                        "mask": 0x001200A0,
                        "inherit": "none",
                        "inherit_only": False,
                        "no_propagate": False,
                        "inherited": False,
                        "type": "allow",
                    })

                seen.add(current)

            updated.append((name, path, descriptor))

        if seen != targets:
            raise RuntimeError("Shared parent policy mismatch")

        corrected = updated

    return type(rows)(corrected)
