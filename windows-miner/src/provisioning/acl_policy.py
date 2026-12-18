from __future__ import annotations

import os
import re
import stat
import struct
import tempfile
import ctypes
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Protocol
from provisioning.native_trial_activation import (
    INSTALLER_CONTAINER_ROOT,
    native_gate_enabled,
    require_active_payload_acl_test_target,
)


class AclPolicyError(RuntimeError):
    def __init__(
        self,
        message: str,
        *,
        native_status: int | None = None,
        winerror: int | None = None,
        native_api: str | None = None,
        operation: str | None = None,
    ):
        super().__init__(message)
        self.native_status = native_status
        self.winerror = winerror
        self.native_api = native_api
        self.operation = operation


_TRANSACTION_LOCK_OWNER_EA = b"VAQYRON_LOCK_OWNER"


def _encode_full_ea_information(name: bytes, value: bytes) -> bytes:
    if (
        type(name) is not bytes
        or not name
        or len(name) > 255
        or b"\0" in name
        or type(value) is not bytes
        or not value
        or len(value) > 65535
    ):
        raise AclPolicyError("Transaction lock EA data is invalid")
    return (
        struct.pack("<IBBH", 0, 0, len(name), len(value))
        + name
        + b"\0"
        + value
    )


def _parse_full_ea_information(buffer: bytes):
    if type(buffer) is not bytes:
        raise AclPolicyError("Transaction lock EA response is invalid")
    entries = []
    offset = 0
    while offset + 8 <= len(buffer):
        next_offset, flags, name_length, value_length = struct.unpack_from(
            "<IBBH", buffer, offset
        )
        if not name_length and not value_length and not next_offset:
            break
        end = offset + 8 + name_length + 1 + value_length
        if (
            flags != 0
            or name_length == 0
            or end > len(buffer)
            or buffer[end - value_length - 1] != 0
        ):
            raise AclPolicyError(
                "Transaction lock EA response is malformed"
            )
        name = buffer[offset + 8:offset + 8 + name_length]
        value = buffer[offset + 9 + name_length:end]
        entries.append((name, value))
        if next_offset == 0:
            break
        if (
            next_offset < end - offset
            or next_offset % 4 != 0
            or offset + next_offset > len(buffer)
        ):
            raise AclPolicyError(
                "Transaction lock EA chain is malformed"
            )
        offset += next_offset
    return tuple(entries)


@dataclass(frozen=True)
class AclRule:
    identity: str
    rights: tuple[str, ...]
    inherit: str
    explicit: bool = True
    ace_type: str = "allow"


@dataclass(frozen=True)
class ResourceAcl:
    resource: str
    owner: str
    rules: tuple[AclRule, ...]
    path: str = ""
    protected: bool = True
    resource_type: str = "file"


ACCESS_MASKS = {
    "FULL_CONTROL": 0x001F01FF,
    "READ": 0x00120089,
    "READ_EXECUTE": 0x001200A9,
    "MODIFY": 0x001301BF,
    "TRAVERSE": 0x001200A0,
    "DIRECTORY_TRAVERSE": 0x001200A0,
    "DIRECTORY_LIST": 0x001200A9,
    "DIRECTORY_READ_EXECUTE": 0x001200A9,
    "FILE_READ": 0x00120089,
    "DIRECTORY_METADATA_READ": 0x00120080,
}

HYBRID_CORE_DIRECTORY = "core-bin"
HYBRID_CORE_EXECUTABLE = HYBRID_CORE_DIRECTORY + "/bitcoind.exe"


def hybrid_core_directory_miner_rule(miner_sid: str) -> AclRule:
    return AclRule(miner_sid, ("DIRECTORY_METADATA_READ",), "none")


def hybrid_core_executable_miner_rule(miner_sid: str) -> AclRule:
    return AclRule(miner_sid, ("FILE_READ",), "none")


SYSTEM_SID = "S-1-5-18"
ADMINISTRATORS_SID = "S-1-5-32-544"
USERS_SID = "S-1-5-32-545"
CREATOR_OWNER_SID = "S-1-3-0"
_PROGRAMDATA_USERS_WRITE_MASK = 0x00000116

_LOCAL_ACCOUNT_SID = re.compile(
    r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+"
)
_BUILTIN_SIDS = frozenset({SYSTEM_SID, ADMINISTRATORS_SID, USERS_SID})
_DIRECTORIES = frozenset({
    "runtime-root",
    "core-bin",
    "miner-bin",
    "miner-python",
    "python-runtime",
    "testnet-data",
    "testnet-chain",
    "wallet",
    "protected-config",
    "installation-state",
    "logs",
    "core-logs",
    "miner-logs",
    "evidence",
    "licenses",
})
_CREDENTIAL_RESOURCES = frozenset({
    "miner-rpc.credentials",
    "core-rpc.credentials",
    "rpc-authentication.conf",
})
_FUTURE_RESOURCES = frozenset({"testnet-chain", "wallet", "cookie"})
_PAYLOAD_REQUIRED = frozenset({
    "runtime-root",
    "core-bin",
    "core-binary",
    "core-dll-event-core",
    "core-dll-event-extra",
    "core-dll-sqlite",
    "core-dll-msvcp140",
    "core-dll-msvcp140-atomic-wait",
    "core-dll-vcruntime140",
    "core-dll-vcruntime140-1",
    "miner-bin",
    "miner-python",
    "python-runtime",
    "testnet-data",
    "logs",
    "core-logs",
    "miner-logs",
    "installation-state",
    "evidence",
    "licenses",
    "protected-config",
})
_RESOURCE_PARTS = {
    "runtime-root": (),
    "core-bin": ("core-bin",),
    "core-binary": ("core-bin", "bitcoind.exe"),
    "core-dll-event-core": ("core-bin", "event_core.dll"),
    "core-dll-event-extra": ("core-bin", "event_extra.dll"),
    "core-dll-sqlite": ("core-bin", "sqlite3.dll"),
    "core-dll-msvcp140": ("core-bin", "msvcp140.dll"),
    "core-dll-msvcp140-atomic-wait": (
        "core-bin",
        "msvcp140_atomic_wait.dll",
    ),
    "core-dll-vcruntime140": ("core-bin", "vcruntime140.dll"),
    "core-dll-vcruntime140-1": ("core-bin", "vcruntime140_1.dll"),
    "miner-bin": ("miner-bin",),
    "miner-python": ("miner-python",),
    "python-runtime": ("python-runtime",),
    "testnet-data": ("testnet-data",),
    "testnet-chain": ("testnet-data", "vaqyron-testnet"),
    "wallet": ("testnet-data", "vaqyron-testnet", "wallets"),
    "cookie": ("testnet-data", "vaqyron-testnet", ".cookie"),
    "miner-rpc.credentials": ("testnet-data", "miner-rpc.credentials"),
    "core-rpc.credentials": ("testnet-data", "core-rpc.credentials"),
    "rpc-authentication.conf": ("protected-config", "rpc-authentication.conf"),
    "protected-config": ("protected-config",),
    "installation-state": ("installation-state",),
    "logs": ("logs",),
    "core-logs": ("logs", "core"),
    "miner-logs": ("logs", "miner"),
    "evidence": ("evidence",),
    "licenses": ("licenses",),
}
_RESOURCE_TYPES = {
    name: ("directory" if name in _DIRECTORIES else "file")
    for name in _RESOURCE_PARTS
}
_NATIVE_MUTATION_ENABLED = False
# Path-based CreateFileW cannot bind creation atomically to the verified parent handle.
_NATIVE_CREDENTIAL_CREATION_ENABLED = False
_NATIVE_CREDENTIAL_MUTATION_ENABLED = False


def _validate_sid(sid: str) -> bool:
    if not isinstance(sid, str):
        return False
    components = sid.split("-")
    if (
        len(components) < 3
        or components[0] != "S"
        or components[1] != "1"
        or len(components) - 3 > 15
    ):
        return False

    authority_text = components[2]
    try:
        if authority_text.startswith("0x"):
            authority = int(authority_text[2:], 16)
            if (
                authority_text != f"0x{authority:012x}"
                or authority <= 0xFFFFFFFF
            ):
                return False
        else:
            authority = int(authority_text)
            if str(authority) != authority_text or authority > 0xFFFFFFFF:
                return False
    except ValueError:
        return False
    if not 0 <= authority <= 0xFFFFFFFFFFFF:
        return False

    for subauthority in components[3:]:
        try:
            value = int(subauthority)
        except ValueError:
            return False
        if str(value) != subauthority or not 0 <= value <= 0xFFFFFFFF:
            return False
    return True


def _validate_acl_sid(sid: str) -> bool:
    return _validate_sid(sid) and (
        sid in _BUILTIN_SIDS or _LOCAL_ACCOUNT_SID.fullmatch(sid) is not None
    )


def _canonical_root(runtime_root: str) -> PureWindowsPath:
    if not isinstance(runtime_root, str) or not runtime_root:
        raise AclPolicyError("runtime root is required")
    root = PureWindowsPath(runtime_root)
    if (
        not root.is_absolute()
        or root.drive.startswith("\\\\")
        or not re.fullmatch(r"[A-Za-z]:", root.drive)
        or any(part in (".", "..") for part in root.parts)
        or any(part.endswith((" ", ".")) for part in root.parts[1:])
        or any(
            ":" in part
            or re.fullmatch(
                r"(?i)(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?",
                part,
            )
            for part in root.parts[1:]
        )
    ):
        raise AclPolicyError("runtime root is not a canonical local path")
    return root


def _canonical_relative_credential_name(path: str) -> str:
    if not isinstance(path, str) or not path:
        raise AclPolicyError("credential filename is required")
    name = PureWindowsPath(path).name
    if name != path or PureWindowsPath(path).is_absolute():
        raise AclPolicyError("credential filename must be a single relative name")
    if (
        any(separator in path for separator in ("\\", "/", ":"))
        or "." in path and path.startswith(".")
        or ".." in path
        or ":" in path
        or path.endswith((" ", "."))
        or re.fullmatch(
            r"(?i)(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?",
            path,
        )
    ):
        raise AclPolicyError("credential filename is reserved or ambiguous")
    if path not in _CREDENTIAL_RESOURCES:
        raise AclPolicyError("credential filename is not canonical")
    return path


def resource_path_map(runtime_root: str) -> dict[str, str]:
    root = _canonical_root(runtime_root)
    return {
        name: str(root.joinpath(*parts))
        for name, parts in _RESOURCE_PARTS.items()
    }


def _mask_for_rule(rule: AclRule) -> int:
    if not isinstance(rule.rights, tuple) or not rule.rights:
        raise AclPolicyError("ACL rule rights are incomplete")
    mask = 0
    for right in rule.rights:
        if not isinstance(right, str) or right not in ACCESS_MASKS:
            raise AclPolicyError("unsupported ACL right")
        mask |= ACCESS_MASKS[right]
    return mask


def validate_resource_acl_policy(
    policy: tuple[ResourceAcl, ...],
    runtime_root: str | None = None,
    *,
    allow_subset: bool = False,
) -> None:
    if not isinstance(policy, tuple) or not policy:
        raise AclPolicyError("ACL policy must be a non-empty tuple")
    if runtime_root is not None:
        mapping = resource_path_map(runtime_root)
    else:
        mapping = None

    seen_resources = set()
    for resource in policy:
        if not isinstance(resource, ResourceAcl):
            raise AclPolicyError("invalid ACL resource")
        if not isinstance(resource.resource, str):
            raise AclPolicyError("invalid ACL resource name")
        if resource.resource in seen_resources:
            raise AclPolicyError("duplicate ACL resource")
        seen_resources.add(resource.resource)
        if resource.resource not in _RESOURCE_TYPES:
            raise AclPolicyError("unknown ACL resource")
        if resource.resource_type != _RESOURCE_TYPES[resource.resource]:
            raise AclPolicyError("ACL resource type mismatch")
        if not _validate_acl_sid(resource.owner):
            raise AclPolicyError("invalid ACL owner SID")
        if resource.protected is not True:
            raise AclPolicyError("resource DACL must be protected")
        if not isinstance(resource.rules, tuple) or not resource.rules:
            raise AclPolicyError("ACL resource has no explicit rules")
        if mapping is not None and resource.path:
            expected_path = mapping[resource.resource]
            if PureWindowsPath(resource.path) != PureWindowsPath(expected_path):
                raise AclPolicyError("resource path does not match canonical mapping")

        seen_identities = set()
        for rule in resource.rules:
            if not isinstance(rule, AclRule):
                raise AclPolicyError("invalid ACL rule")
            if not _validate_acl_sid(rule.identity):
                raise AclPolicyError("invalid ACL principal SID")
            if rule.identity in seen_identities:
                raise AclPolicyError("duplicate ACL principal")
            seen_identities.add(rule.identity)
            if rule.explicit is not True or rule.ace_type != "allow":
                raise AclPolicyError("unsupported or non-explicit ACL rule")
            if rule.inherit not in ("none", "object", "container", "container_object"):
                raise AclPolicyError("invalid ACL inheritance flags")
            if resource.resource_type == "file" and rule.inherit != "none":
                raise AclPolicyError("file ACL cannot propagate inheritance")
            _mask_for_rule(rule)
    if not allow_subset and seen_resources != set(_RESOURCE_TYPES):
        raise AclPolicyError("ACL policy does not contain the complete resource matrix")
    if not allow_subset:
        by_name = {item.resource: item for item in policy}
        core_sid = by_name["testnet-data"].owner
        miner_sids = {
            rule.identity
            for rule in by_name["testnet-data"].rules
            if rule.identity not in _BUILTIN_SIDS
            and rule.identity != core_sid
        }
        if len(miner_sids) != 1:
            raise AclPolicyError("ACL policy account identities are incomplete")
        expected = build_resource_acl(
            core_sid,
            next(iter(miner_sids)),
            _validate=False,
        )
        if policy != expected:
            raise AclPolicyError("ACL policy does not match the dedicated account policy")


def build_resource_acl(
    core_sid: str,
    miner_sid: str,
    *,
    _validate: bool = True,
) -> tuple[ResourceAcl, ...]:
    if (
        not isinstance(core_sid, str)
        or not isinstance(miner_sid, str)
        or not _validate_sid(core_sid)
        or not _validate_sid(miner_sid)
        or not _LOCAL_ACCOUNT_SID.fullmatch(core_sid)
        or not _LOCAL_ACCOUNT_SID.fullmatch(miner_sid)
        or core_sid == miner_sid
    ):
        raise AclPolicyError("distinct valid local account SIDs required")

    full = "FULL_CONTROL"
    policies = (
        ResourceAcl("runtime-root", SYSTEM_SID, (
            AclRule(SYSTEM_SID, (full,), "container_object"),
            AclRule(ADMINISTRATORS_SID, (full,), "container_object"),
            AclRule(core_sid, ("TRAVERSE",), "none"),
            AclRule(miner_sid, ("TRAVERSE",), "none"),
        ), resource_type="directory"),
        ResourceAcl("core-bin", SYSTEM_SID, (
            AclRule(SYSTEM_SID, (full,), "container_object"),
            AclRule(ADMINISTRATORS_SID, (full,), "container_object"),
            AclRule(core_sid, ("READ_EXECUTE",), "container_object"),
            AclRule(miner_sid, ("TRAVERSE",), "none"),
        ), resource_type="directory"),
        ResourceAcl("core-binary", SYSTEM_SID, (
            AclRule(SYSTEM_SID, (full,), "none"),
            AclRule(ADMINISTRATORS_SID, (full,), "none"),
            AclRule(core_sid, ("READ_EXECUTE",), "none"),
        )),
        ResourceAcl("core-dll-event-core", SYSTEM_SID, (
            AclRule(SYSTEM_SID, (full,), "none"),
            AclRule(ADMINISTRATORS_SID, (full,), "none"),
            AclRule(core_sid, ("READ_EXECUTE",), "none"),
        )),
        ResourceAcl("core-dll-event-extra", SYSTEM_SID, (
            AclRule(SYSTEM_SID, (full,), "none"),
            AclRule(ADMINISTRATORS_SID, (full,), "none"),
            AclRule(core_sid, ("READ_EXECUTE",), "none"),
        )),
        ResourceAcl("core-dll-sqlite", SYSTEM_SID, (
            AclRule(SYSTEM_SID, (full,), "none"),
            AclRule(ADMINISTRATORS_SID, (full,), "none"),
            AclRule(core_sid, ("READ_EXECUTE",), "none"),
        )),
        ResourceAcl("core-dll-msvcp140", SYSTEM_SID, (
            AclRule(SYSTEM_SID, (full,), "none"),
            AclRule(ADMINISTRATORS_SID, (full,), "none"),
            AclRule(core_sid, ("READ_EXECUTE",), "none"),
        )),
        ResourceAcl("core-dll-msvcp140-atomic-wait", SYSTEM_SID, (
            AclRule(SYSTEM_SID, (full,), "none"),
            AclRule(ADMINISTRATORS_SID, (full,), "none"),
            AclRule(core_sid, ("READ_EXECUTE",), "none"),
        )),
        ResourceAcl("core-dll-vcruntime140", SYSTEM_SID, (
            AclRule(SYSTEM_SID, (full,), "none"),
            AclRule(ADMINISTRATORS_SID, (full,), "none"),
            AclRule(core_sid, ("READ_EXECUTE",), "none"),
        )),
        ResourceAcl("core-dll-vcruntime140-1", SYSTEM_SID, (
            AclRule(SYSTEM_SID, (full,), "none"),
            AclRule(ADMINISTRATORS_SID, (full,), "none"),
            AclRule(core_sid, ("READ_EXECUTE",), "none"),
        )),
        ResourceAcl("miner-bin", SYSTEM_SID, (
            AclRule(SYSTEM_SID, (full,), "container_object"),
            AclRule(ADMINISTRATORS_SID, (full,), "container_object"),
            AclRule(miner_sid, ("READ_EXECUTE",), "container_object"),
        ), resource_type="directory"),
        ResourceAcl("miner-python", SYSTEM_SID, (
            AclRule(SYSTEM_SID, (full,), "container_object"),
            AclRule(ADMINISTRATORS_SID, (full,), "container_object"),
            AclRule(miner_sid, ("READ_EXECUTE",), "container_object"),
        ), resource_type="directory"),
        ResourceAcl("python-runtime", SYSTEM_SID, (
            AclRule(SYSTEM_SID, (full,), "container_object"),
            AclRule(ADMINISTRATORS_SID, (full,), "container_object"),
            AclRule(core_sid, ("READ_EXECUTE",), "container_object"),
            AclRule(miner_sid, ("READ_EXECUTE",), "container_object"),
        ), resource_type="directory"),
        ResourceAcl("testnet-data", core_sid, (
            AclRule(SYSTEM_SID, (full,), "container_object"),
            AclRule(ADMINISTRATORS_SID, (full,), "container_object"),
            AclRule(core_sid, ("MODIFY",), "container_object"),
            AclRule(miner_sid, ("TRAVERSE",), "none"),
        ), resource_type="directory"),
        ResourceAcl("testnet-chain", core_sid, (
            AclRule(SYSTEM_SID, (full,), "container_object"),
            AclRule(ADMINISTRATORS_SID, (full,), "container_object"),
            AclRule(core_sid, ("MODIFY",), "container_object"),
            AclRule(miner_sid, ("TRAVERSE",), "none"),
        ), resource_type="directory"),
        ResourceAcl("wallet", core_sid, (
            AclRule(SYSTEM_SID, (full,), "container_object"),
            AclRule(ADMINISTRATORS_SID, (full,), "container_object"),
            AclRule(core_sid, ("MODIFY",), "container_object"),
        ), resource_type="directory"),
        ResourceAcl("cookie", core_sid, (
            AclRule(SYSTEM_SID, (full,), "none"),
            AclRule(ADMINISTRATORS_SID, (full,), "none"),
            AclRule(core_sid, ("READ", "MODIFY"), "none"),
        )),
        ResourceAcl("miner-rpc.credentials", core_sid, (
            AclRule(SYSTEM_SID, (full,), "none"),
            AclRule(ADMINISTRATORS_SID, (full,), "none"),
            AclRule(core_sid, ("READ", "MODIFY"), "none"),
            AclRule(miner_sid, ("READ",), "none"),
        )),
        ResourceAcl("core-rpc.credentials", core_sid, (
            AclRule(SYSTEM_SID, (full,), "none"),
            AclRule(ADMINISTRATORS_SID, (full,), "none"),
            AclRule(core_sid, ("READ", "MODIFY"), "none"),
        )),
        ResourceAcl("rpc-authentication.conf", core_sid, (
            AclRule(SYSTEM_SID, (full,), "none"),
            AclRule(ADMINISTRATORS_SID, (full,), "none"),
            AclRule(core_sid, ("READ", "MODIFY"), "none"),
        )),
        ResourceAcl("protected-config", SYSTEM_SID, (
            AclRule(SYSTEM_SID, (full,), "container_object"),
            AclRule(ADMINISTRATORS_SID, (full,), "container_object"),
            AclRule(core_sid, ("TRAVERSE",), "none"),
        ), resource_type="directory"),
        ResourceAcl("installation-state", SYSTEM_SID, (
            AclRule(SYSTEM_SID, (full,), "container_object"),
            AclRule(ADMINISTRATORS_SID, (full,), "container_object"),
        ), resource_type="directory"),
        ResourceAcl("logs", SYSTEM_SID, (
            AclRule(SYSTEM_SID, (full,), "container_object"),
            AclRule(ADMINISTRATORS_SID, (full,), "container_object"),
            AclRule(core_sid, ("TRAVERSE",), "none"),
            AclRule(miner_sid, ("TRAVERSE",), "none"),
        ), resource_type="directory"),
        ResourceAcl("core-logs", SYSTEM_SID, (
            AclRule(SYSTEM_SID, (full,), "container_object"),
            AclRule(ADMINISTRATORS_SID, (full,), "container_object"),
            AclRule(core_sid, ("MODIFY",), "container_object"),
        ), resource_type="directory"),
        ResourceAcl("miner-logs", SYSTEM_SID, (
            AclRule(SYSTEM_SID, (full,), "container_object"),
            AclRule(ADMINISTRATORS_SID, (full,), "container_object"),
            AclRule(miner_sid, ("MODIFY",), "container_object"),
        ), resource_type="directory"),
        ResourceAcl("evidence", SYSTEM_SID, (
            AclRule(SYSTEM_SID, (full,), "container_object"),
            AclRule(ADMINISTRATORS_SID, (full,), "container_object"),
        ), resource_type="directory"),
        ResourceAcl("licenses", SYSTEM_SID, (
            AclRule(SYSTEM_SID, (full,), "container_object"),
            AclRule(ADMINISTRATORS_SID, (full,), "container_object"),
            AclRule(core_sid, ("READ_EXECUTE",), "container_object"),
            AclRule(miner_sid, ("READ_EXECUTE",), "container_object"),
        ), resource_type="directory"),
    )
    if _validate:
        validate_resource_acl_policy(policies)
    return policies


def build_installed_runtime_descriptor_acl(
    core_sid: str,
    miner_sid: str,
) -> dict:
    if (
        not isinstance(core_sid, str)
        or not isinstance(miner_sid, str)
        or not _LOCAL_ACCOUNT_SID.fullmatch(core_sid)
        or not _LOCAL_ACCOUNT_SID.fullmatch(miner_sid)
        or core_sid == miner_sid
    ):
        raise AclPolicyError(
            "distinct local account SIDs are required for the runtime descriptor"
        )
    descriptor = OfflineAclAdapter._descriptor_for(
        ResourceAcl(
            "installed-runtime-descriptor",
            SYSTEM_SID,
            (
                AclRule(SYSTEM_SID, ("FULL_CONTROL",), "none"),
                AclRule(ADMINISTRATORS_SID, ("FULL_CONTROL",), "none"),
                AclRule(USERS_SID, ("FILE_READ",), "none"),
                AclRule(miner_sid, ("FILE_READ",), "none"),
            ),
        )
    )
    _native_acl_entries(descriptor)
    return descriptor


def read_verified_descriptor_snapshot(
    path: str,
    *,
    max_bytes: int = 16 * 1024,
    api_factory=None,
) -> dict | None:
    if (
        type(path) is not str
        or type(max_bytes) is not int
        or not 1 <= max_bytes <= 16 * 1024
        or (api_factory is not None and not callable(api_factory))
    ):
        raise AclPolicyError("installed runtime descriptor path is invalid")
    api = _WindowsNativeApi() if api_factory is None else api_factory()
    try:
        handle = api.open_handle(
            path,
            api.GENERIC_READ
            | api.READ_CONTROL
            | api.FILE_READ_ATTRIBUTES,
            share_mode=api.FILE_SHARE_READ,
        )
    except AclPolicyError as exc:
        if getattr(exc, "winerror", None) in (2, 3):
            return None
        raise

    try:
        api.verify_exact_handle_path(handle, path)
        identity = api.identity(handle)
        size = api.file_size(handle)
        if (
            type(identity) is not dict
            or identity.get("is_disk") is not True
            or identity.get("is_directory") is not False
            or identity.get("is_reparse") is not False
            or identity.get("delete_pending") is not False
            or type(identity.get("hard_link_count")) is not int
            or identity["hard_link_count"] != 1
            or type(size) is not int
            or not 1 <= size <= max_bytes
        ):
            raise AclPolicyError(
                "installed runtime descriptor file identity is unsafe"
            )
        payload = api.read_file(handle)
        current_identity = api.identity(handle)
        api.verify_exact_handle_path(handle, path)
        current_size = api.file_size(handle)
        descriptor = api.descriptor(handle)
        if (
            type(payload) is not bytes
            or len(payload) != size
            or current_size != size
            or current_identity != identity
            or type(descriptor) is not dict
        ):
            raise AclPolicyError(
                "installed runtime descriptor changed while being read"
            )
        object_id = identity.get("object_id")
        if (
            type(object_id) not in (tuple, list)
            or len(object_id) != 2
            or type(object_id[0]) is not int
            or type(object_id[1]) is not str
        ):
            raise AclPolicyError(
                "installed runtime descriptor identity is invalid"
            )
        return {
            "path": path,
            "payload": payload,
            "descriptor": descriptor,
            "identity": (object_id[0], object_id[1]),
            "size": size,
            "is_disk": True,
            "is_directory": False,
            "is_reparse": False,
            "delete_pending": False,
            "hard_link_count": 1,
        }
    finally:
        api.close_handle(handle)


def build_hybrid_runtime_descriptor_acl(network: str) -> dict:
    from config.service_sid import get_network_service_sids

    try:
        core_sid, miner_sid = get_network_service_sids(network)
    except ValueError as exc:
        raise AclPolicyError(
            "canonical hybrid service identities are required"
        ) from exc
    descriptor = OfflineAclAdapter._descriptor_for(
        ResourceAcl(
            "hybrid-runtime-descriptor",
            SYSTEM_SID,
            (
                AclRule(SYSTEM_SID, ("FULL_CONTROL",), "none"),
                AclRule(ADMINISTRATORS_SID, ("FULL_CONTROL",), "none"),
                AclRule(core_sid, ("FILE_READ",), "none"),
                AclRule(miner_sid, ("FILE_READ",), "none"),
            ),
        )
    )
    _native_acl_entries(descriptor)
    return descriptor


def inspect_security_descriptor(
    descriptor: dict,
    expected_owner: str,
    expected_rules: tuple[AclRule, ...],
) -> dict:
    if not isinstance(descriptor, dict):
        return {"verified": False, "reason": "descriptor is malformed"}
    if not _validate_acl_sid(expected_owner) or descriptor.get("owner") != expected_owner:
        return {"verified": False, "reason": "owner mismatch"}
    if descriptor.get("protected") is not True:
        return {"verified": False, "reason": "DACL is not protected"}
    if descriptor.get("inherited") is not False:
        return {"verified": False, "reason": "unexpected inherited DACL state"}
    aces = descriptor.get("aces")
    if aces is None:
        return {"verified": False, "reason": "null or missing DACL"}
    if not isinstance(aces, (tuple, list)):
        return {"verified": False, "reason": "malformed ACE inventory"}
    if not isinstance(expected_rules, (tuple, list)):
        return {"verified": False, "reason": "invalid expected ACL policy"}

    expected = {}
    expected_identities = set()
    try:
        for index, rule in enumerate(expected_rules):
            if (
                not isinstance(rule, AclRule)
                or not _validate_acl_sid(rule.identity)
                or rule.identity in expected_identities
                or rule.explicit is not True
                or rule.ace_type != "allow"
                or rule.inherit not in (
                    "none",
                    "object",
                    "container",
                    "container_object",
                )
            ):
                return {"verified": False, "reason": "invalid expected ACL policy"}
            expected_identities.add(rule.identity)
            expected[(rule.identity, rule.inherit, _mask_for_rule(rule))] = index
    except AclPolicyError:
        return {"verified": False, "reason": "invalid expected ACL policy"}

    matched = set()
    for ace in aces:
        if not isinstance(ace, dict):
            return {"verified": False, "reason": "malformed ACE"}
        sid = ace.get("sid")
        mask = ace.get("mask")
        inherit = ace.get("inherit")
        if (
            ace.get("type") != "allow"
            or ace.get("inherited") is not False
            or ace.get("inherit_only", False) is not False
            or ace.get("no_propagate", False) is not False
            or not _validate_sid(sid)
            or type(mask) is not int
            or not 0 <= mask <= 0xFFFFFFFF
            or inherit not in (
                "none",
                "object",
                "container",
                "container_object",
            )
        ):
            return {"verified": False, "reason": "unsupported or inherited ACE"}
        key = (sid, inherit, mask)
        index = expected.get(key)
        if index is None:
            return {"verified": False, "reason": "unexpected ACE"}
        if index in matched:
            return {"verified": False, "reason": "duplicate ACE"}
        matched.add(index)
    if len(matched) != len(expected):
        return {"verified": False, "reason": "missing ACE"}
    return {
        "verified": True,
        "effective_access": "unverified",
    }


class NativeAclBoundary(Protocol):
    def apply_descriptor(self, path: str, descriptor: dict) -> None: ...
    def inspect_resource(self, path: str) -> dict: ...


class _FileIdInfo(ctypes.Structure):
    _fields_ = (
        ("volume_serial_number", ctypes.c_uint64),
        ("file_id", ctypes.c_ubyte * 16),
    )


class _FileStandardInfo(ctypes.Structure):
    _fields_ = (
        ("allocation_size", ctypes.c_int64),
        ("end_of_file", ctypes.c_int64),
        ("number_of_links", ctypes.c_uint32),
        ("delete_pending", ctypes.c_ubyte),
        ("directory", ctypes.c_ubyte),
    )


class _FileAttributeTagInfo(ctypes.Structure):
    _fields_ = (
        ("file_attributes", ctypes.c_uint32),
        ("reparse_tag", ctypes.c_uint32),
    )


class _FileIdBothDirectoryInfo(ctypes.Structure):
    _fields_ = (
        ("next_entry_offset", ctypes.c_uint32),
        ("file_index", ctypes.c_uint32),
        ("creation_time", ctypes.c_int64),
        ("last_access_time", ctypes.c_int64),
        ("last_write_time", ctypes.c_int64),
        ("change_time", ctypes.c_int64),
        ("end_of_file", ctypes.c_int64),
        ("allocation_size", ctypes.c_int64),
        ("file_attributes", ctypes.c_uint32),
        ("file_name_length", ctypes.c_uint32),
        ("ea_size", ctypes.c_uint32),
        ("short_name_length", ctypes.c_ubyte),
        ("short_name", ctypes.c_wchar * 12),
        ("file_id", ctypes.c_int64),
        ("file_name", ctypes.c_wchar * 1),
    )


class _AclSizeInformation(ctypes.Structure):
    _fields_ = (
        ("ace_count", ctypes.c_uint32),
        ("acl_bytes_in_use", ctypes.c_uint32),
        ("acl_bytes_free", ctypes.c_uint32),
    )


class _AceHeader(ctypes.Structure):
    _fields_ = (
        ("ace_type", ctypes.c_ubyte),
        ("ace_flags", ctypes.c_ubyte),
        ("ace_size", ctypes.c_uint16),
    )


class _SecurityAttributes(ctypes.Structure):
    _fields_ = (
        ("length", ctypes.c_uint32),
        ("security_descriptor", ctypes.c_void_p),
        ("inherit_handle", ctypes.c_int32),
    )


class _UnicodeString(ctypes.Structure):
    _fields_ = (
        ("length", ctypes.c_uint16),
        ("maximum_length", ctypes.c_uint16),
        ("buffer", ctypes.c_wchar_p),
    )


class _ObjectAttributes(ctypes.Structure):
    _fields_ = (
        ("length", ctypes.c_uint32),
        ("root_directory", ctypes.c_void_p),
        ("object_name", ctypes.POINTER(_UnicodeString)),
        ("attributes", ctypes.c_uint32),
        ("security_descriptor", ctypes.c_void_p),
        ("security_quality_of_service", ctypes.c_void_p),
    )


class _IoStatusBlock(ctypes.Structure):
    _fields_ = (
        ("status_or_pointer", ctypes.c_uint64),
        ("information", ctypes.c_uint64),
    )


class _Luid(ctypes.Structure):
    _fields_ = (
        ("low_part", ctypes.c_uint32),
        ("high_part", ctypes.c_int32),
    )


class _LuidAndAttributes(ctypes.Structure):
    _fields_ = (
        ("luid", _Luid),
        ("attributes", ctypes.c_uint32),
    )


class _TokenPrivileges(ctypes.Structure):
    _fields_ = (
        ("privilege_count", ctypes.c_uint32),
        ("privileges", _LuidAndAttributes * 1),
    )


class _FileDispositionInfo(ctypes.Structure):
    _fields_ = (("delete_file", ctypes.c_ubyte),)


class _WindowsNativeApi:
    SYNCHRONIZE = 0x00100000
    FILE_READ_ATTRIBUTES = 0x0080
    FILE_READ_EA = 0x0008
    FILE_WRITE_EA = 0x0010
    FILE_WRITE_ATTRIBUTES = 0x0100
    READ_CONTROL = 0x00020000
    WRITE_DAC = 0x00040000
    WRITE_OWNER = 0x00080000
    FILE_SHARE_ALL = 0x00000007
    FILE_SHARE_NONE = 0
    FILE_SHARE_READ = 1
    FILE_SHARE_READ_WRITE = 3
    FILE_ID_BOTH_DIRECTORY_INFO_CLASS = 10
    FILE_ID_BOTH_DIRECTORY_RESTART_INFO_CLASS = 11
    ERROR_NO_MORE_FILES = 18
    MAX_DIRECTORY_ENTRY_COUNT = 1024
    FILE_DIRECTORY_FILE = 0x00000001
    FILE_OPEN_REPARSE_POINT = 0x00200000
    OBJ_DONT_REPARSE = 0x00001000
    FILE_ATTRIBUTE_DIRECTORY = 0x00000010
    _PASSWORD_DIRECTORY_CREATION_ENABLED = False
    CREATE_NEW = 1
    OPEN_EXISTING = 3
    FILE_ATTRIBUTE_NORMAL = 0x00000080
    FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
    FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    FILE_NON_DIRECTORY_FILE = 0x00000040
    FILE_SYNCHRONOUS_IO_NON_ALERT = 0x00000020
    FILE_WRITE_THROUGH = 0x00000002
    FILE_CREATE = 2
    OBJ_INHERIT = 0x00000002
    OBJ_CASE_INSENSITIVE = 0x00000040
    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    GENERIC_EXECUTE = 0x20000000
    GENERIC_ALL = 0x10000000
    DELETE = 0x00010000
    FILE_DISPOSITION_INFO_CLASS = 4
    FILE_ID_INFO_CLASS = 18
    FILE_STANDARD_INFO_CLASS = 1
    FILE_ATTRIBUTE_TAG_INFO_CLASS = 9
    SE_FILE_OBJECT = 1
    OWNER_SECURITY_INFORMATION = 0x00000001
    DACL_SECURITY_INFORMATION = 0x00000004
    PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
    UNPROTECTED_DACL_SECURITY_INFORMATION = 0x20000000
    SE_DACL_PROTECTED = 0x1000
    SE_DACL_AUTO_INHERITED = 0x0400
    OBJECT_INHERIT_ACE = 0x01
    CONTAINER_INHERIT_ACE = 0x02
    NO_PROPAGATE_INHERIT_ACE = 0x04
    INHERIT_ONLY_ACE = 0x08
    INHERITED_ACE = 0x10
    ACCESS_ALLOWED_ACE_TYPE = 0
    TOKEN_QUERY = 0x0008
    TOKEN_ADJUST_PRIVILEGES = 0x0020
    SE_PRIVILEGE_ENABLED = 0x0002
    SECURITY_IMPERSONATION = 2
    ERROR_NO_TOKEN = 1008
    ERROR_NOT_ALL_ASSIGNED = 1300

    def __init__(self):
        if os.name != "nt" or ctypes.sizeof(ctypes.c_void_p) != 8:
            raise AclPolicyError("native Windows ACL provider requires Windows x64")
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        self._ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
        self._configure_functions()

    def _configure_functions(self) -> None:
        kernel = self._kernel32
        advapi = self._advapi32
        ntdll = self._ntdll
        ntdll.NtCreateFile.argtypes = (
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_uint32,
            ctypes.POINTER(_ObjectAttributes),
            ctypes.POINTER(_IoStatusBlock),
            ctypes.POINTER(ctypes.c_int64),
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
        )
        ntdll.NtCreateFile.restype = ctypes.c_int32
        ntdll.NtQueryEaFile.argtypes = (
            ctypes.c_void_p,
            ctypes.POINTER(_IoStatusBlock),
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_ubyte,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_ubyte,
        )
        ntdll.NtQueryEaFile.restype = ctypes.c_int32
        ntdll.RtlNtStatusToDosError.argtypes = (ctypes.c_uint32,)
        ntdll.RtlNtStatusToDosError.restype = ctypes.c_uint32
        kernel.CreateFileW.argtypes = (
            ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32,
            ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
            ctypes.c_void_p,
        )
        kernel.CreateFileW.restype = ctypes.c_void_p
        kernel.CloseHandle.argtypes = (ctypes.c_void_p,)
        kernel.CloseHandle.restype = ctypes.c_int32
        kernel.GetCurrentThread.argtypes = ()
        kernel.GetCurrentThread.restype = ctypes.c_void_p
        kernel.GetFileType.argtypes = (ctypes.c_void_p,)
        kernel.GetFileType.restype = ctypes.c_uint32
        kernel.GetFileInformationByHandleEx.argtypes = (
            ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32,
        )
        kernel.GetFileInformationByHandleEx.restype = ctypes.c_int32
        kernel.LocalFree.argtypes = (ctypes.c_void_p,)
        kernel.LocalFree.restype = ctypes.c_void_p
        kernel.WriteFile.argtypes = (
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_void_p,
        )
        kernel.WriteFile.restype = ctypes.c_int32
        kernel.ReadFile.argtypes = (
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_void_p,
        )
        kernel.ReadFile.restype = ctypes.c_int32
        kernel.FlushFileBuffers.argtypes = (ctypes.c_void_p,)
        kernel.FlushFileBuffers.restype = ctypes.c_int32
        kernel.SetFilePointerEx.argtypes = (
            ctypes.c_void_p,
            ctypes.c_int64,
            ctypes.POINTER(ctypes.c_int64),
            ctypes.c_uint32,
        )
        kernel.SetFilePointerEx.restype = ctypes.c_int32
        kernel.SetFileInformationByHandle.argtypes = (
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_uint32,
        )
        kernel.SetFileInformationByHandle.restype = ctypes.c_int32

        advapi.GetSecurityInfo.argtypes = (
            ctypes.c_void_p, ctypes.c_int, ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
        )
        advapi.GetSecurityInfo.restype = ctypes.c_uint32
        advapi.GetSecurityDescriptorControl.argtypes = (
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint16),
            ctypes.POINTER(ctypes.c_uint32),
        )
        advapi.GetSecurityDescriptorControl.restype = ctypes.c_int32
        advapi.GetAclInformation.argtypes = (
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int,
        )
        advapi.GetAclInformation.restype = ctypes.c_int32
        advapi.GetAce.argtypes = (
            ctypes.c_void_p, ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_void_p),
        )
        advapi.GetAce.restype = ctypes.c_int32
        advapi.GetLengthSid.argtypes = (ctypes.c_void_p,)
        advapi.GetLengthSid.restype = ctypes.c_uint32
        advapi.IsValidSid.argtypes = (ctypes.c_void_p,)
        advapi.IsValidSid.restype = ctypes.c_int32
        advapi.ConvertSidToStringSidW.argtypes = (
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_wchar_p),
        )
        advapi.ConvertSidToStringSidW.restype = ctypes.c_int32
        advapi.ConvertStringSidToSidW.argtypes = (
            ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_void_p),
        )
        advapi.ConvertStringSidToSidW.restype = ctypes.c_int32
        advapi.InitializeAcl.argtypes = (ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32)
        advapi.InitializeAcl.restype = ctypes.c_int32
        advapi.AddAccessAllowedAceEx.argtypes = (
            ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
            ctypes.c_uint32, ctypes.c_void_p,
        )
        advapi.AddAccessAllowedAceEx.restype = ctypes.c_int32
        advapi.InitializeSecurityDescriptor.argtypes = (ctypes.c_void_p, ctypes.c_uint32)
        advapi.InitializeSecurityDescriptor.restype = ctypes.c_int32
        advapi.SetSecurityDescriptorOwner.argtypes = (
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int32,
        )
        advapi.SetSecurityDescriptorOwner.restype = ctypes.c_int32
        advapi.SetSecurityDescriptorDacl.argtypes = (
            ctypes.c_void_p, ctypes.c_int32, ctypes.c_void_p, ctypes.c_int32,
        )
        advapi.SetSecurityDescriptorDacl.restype = ctypes.c_int32
        advapi.SetSecurityDescriptorControl.argtypes = (
            ctypes.c_void_p, ctypes.c_uint16, ctypes.c_uint16,
        )
        advapi.SetSecurityDescriptorControl.restype = ctypes.c_int32
        advapi.SetSecurityInfo.argtypes = (
            ctypes.c_void_p, ctypes.c_int, ctypes.c_uint32,
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
            ctypes.c_void_p,
        )
        advapi.SetSecurityInfo.restype = ctypes.c_uint32
        advapi.OpenThreadToken.argtypes = (
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_int32,
            ctypes.POINTER(ctypes.c_void_p),
        )
        advapi.OpenThreadToken.restype = ctypes.c_int32
        advapi.ImpersonateSelf.argtypes = (ctypes.c_int32,)
        advapi.ImpersonateSelf.restype = ctypes.c_int32
        advapi.RevertToSelf.argtypes = ()
        advapi.RevertToSelf.restype = ctypes.c_int32
        advapi.LookupPrivilegeValueW.argtypes = (
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.POINTER(_Luid),
        )
        advapi.LookupPrivilegeValueW.restype = ctypes.c_int32
        advapi.AdjustTokenPrivileges.argtypes = (
            ctypes.c_void_p,
            ctypes.c_int32,
            ctypes.POINTER(_TokenPrivileges),
            ctypes.c_uint32,
            ctypes.POINTER(_TokenPrivileges),
            ctypes.POINTER(ctypes.c_uint32),
        )
        advapi.AdjustTokenPrivileges.restype = ctypes.c_int32

    @staticmethod
    def _last_error(operation: str) -> AclPolicyError:
        error = ctypes.get_last_error()
        return AclPolicyError(
            f"{operation} failed with Windows error {error}",
            winerror=error,
            native_api=operation.split(" ", 1)[0],
            operation=operation,
        )

    @contextmanager
    def _enable_restore_privilege(self):
        token = ctypes.c_void_p()
        impersonated = False
        previous_state = _TokenPrivileges()
        privilege_adjusted = False
        try:
            if not self._advapi32.OpenThreadToken(
                self._kernel32.GetCurrentThread(),
                self.TOKEN_ADJUST_PRIVILEGES | self.TOKEN_QUERY,
                True,
                ctypes.byref(token),
            ):
                error = ctypes.get_last_error()
                if error != self.ERROR_NO_TOKEN:
                    raise AclPolicyError(
                        f"OpenThreadToken failed with Windows error {error}",
                        winerror=error,
                        native_api="OpenThreadToken",
                        operation="open thread token for SeRestorePrivilege",
                    )
                if not self._advapi32.ImpersonateSelf(
                    self.SECURITY_IMPERSONATION
                ):
                    raise self._last_error("ImpersonateSelf")
                impersonated = True
                if not self._advapi32.OpenThreadToken(
                    self._kernel32.GetCurrentThread(),
                    self.TOKEN_ADJUST_PRIVILEGES | self.TOKEN_QUERY,
                    True,
                    ctypes.byref(token),
                ):
                    raise self._last_error("OpenThreadToken")

            luid = _Luid()
            if not self._advapi32.LookupPrivilegeValueW(
                None,
                "SeRestorePrivilege",
                ctypes.byref(luid),
            ):
                raise self._last_error("LookupPrivilegeValueW")

            enabled_state = _TokenPrivileges()
            enabled_state.privilege_count = 1
            enabled_state.privileges[0].luid = luid
            enabled_state.privileges[0].attributes = (
                self.SE_PRIVILEGE_ENABLED
            )
            returned_length = ctypes.c_uint32()
            ctypes.set_last_error(0)
            adjusted = self._advapi32.AdjustTokenPrivileges(
                token,
                False,
                ctypes.byref(enabled_state),
                ctypes.sizeof(previous_state),
                ctypes.byref(previous_state),
                ctypes.byref(returned_length),
            )
            error = ctypes.get_last_error()
            if not adjusted:
                raise AclPolicyError(
                    f"AdjustTokenPrivileges failed with Windows error {error}",
                    winerror=error,
                    native_api="AdjustTokenPrivileges",
                    operation="enable SeRestorePrivilege",
                )
            privilege_adjusted = True
            if error == self.ERROR_NOT_ALL_ASSIGNED:
                raise AclPolicyError(
                    "SeRestorePrivilege is not available in the current token",
                    winerror=error,
                    native_api="AdjustTokenPrivileges",
                    operation="enable SeRestorePrivilege",
                )
            if error:
                raise AclPolicyError(
                    f"AdjustTokenPrivileges failed with Windows error {error}",
                    winerror=error,
                    native_api="AdjustTokenPrivileges",
                    operation="enable SeRestorePrivilege",
                )
            if (
                previous_state.privilege_count != 1
                or returned_length.value != ctypes.sizeof(previous_state)
                or previous_state.privileges[0].luid.low_part
                    != luid.low_part
                or previous_state.privileges[0].luid.high_part
                    != luid.high_part
            ):
                raise AclPolicyError(
                    "SeRestorePrivilege prior state is malformed"
                )

            yield
        finally:
            try:
                if (
                    privilege_adjusted
                    and previous_state.privilege_count
                ):
                    ctypes.set_last_error(0)
                    restored = self._advapi32.AdjustTokenPrivileges(
                        token,
                        False,
                        ctypes.byref(previous_state),
                        0,
                        None,
                        None,
                    )
                    error = ctypes.get_last_error()
                    if not restored or error:
                        raise AclPolicyError(
                            "failed to restore SeRestorePrivilege "
                            f"(Windows error {error})",
                            winerror=error,
                            native_api="AdjustTokenPrivileges",
                            operation="restore SeRestorePrivilege",
                        )
            finally:
                try:
                    if token.value and not self._kernel32.CloseHandle(token):
                        raise self._last_error("CloseHandle token")
                finally:
                    if impersonated and not self._advapi32.RevertToSelf():
                        raise self._last_error("RevertToSelf")

    def open_handle(
        self, path: str, desired_access: int, share_mode=None
    ):
        handle = self._kernel32.CreateFileW(
            path,
            desired_access,
            self.FILE_SHARE_ALL if share_mode is None else share_mode,
            None,
            self.OPEN_EXISTING,
            self.FILE_FLAG_BACKUP_SEMANTICS | self.FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        if handle == ctypes.c_void_p(-1).value:
            raise self._last_error("CreateFileW")
        return handle

    def close_handle(self, handle) -> None:
        if not self._kernel32.CloseHandle(handle):
            raise self._last_error("CloseHandle")

    def _file_information(self, handle, structure, information_class):
        value = structure()
        if not self._kernel32.GetFileInformationByHandleEx(
            handle,
            information_class,
            ctypes.byref(value),
            ctypes.sizeof(value),
        ):
            raise self._last_error("GetFileInformationByHandleEx")
        return value

    def identity(self, handle) -> dict:
        if self._kernel32.GetFileType(handle) != 1:
            raise AclPolicyError("native ACL target is not a disk filesystem object")
        file_id = self._file_information(
            handle, _FileIdInfo, self.FILE_ID_INFO_CLASS
        )
        standard = self._file_information(
            handle, _FileStandardInfo, self.FILE_STANDARD_INFO_CLASS
        )
        attributes = self._file_information(
            handle, _FileAttributeTagInfo, self.FILE_ATTRIBUTE_TAG_INFO_CLASS
        )
        return {
            "object_id": (
                int(file_id.volume_serial_number),
                bytes(file_id.file_id).hex(),
            ),
            "is_directory": bool(standard.directory),
            "hard_link_count": int(standard.number_of_links),
            "is_reparse": bool(attributes.file_attributes & 0x400),
            "delete_pending": bool(standard.delete_pending),
            "is_disk": True,
        }

    def enumerate_directory_names(self, handle) -> tuple[str, ...]:
        before = self.identity(handle)
        if (
            before.get("is_directory") is not True
            or before.get("is_reparse") is not False
            or before.get("delete_pending") is not False
        ):
            raise AclPolicyError(
                "directory enumeration handle is unsafe"
            )

        names = []
        seen = set()
        information_class = (
            self.FILE_ID_BOTH_DIRECTORY_RESTART_INFO_CLASS
        )
        while True:
            buffer = ctypes.create_string_buffer(64 * 1024)
            ctypes.set_last_error(0)
            success = self._kernel32.GetFileInformationByHandleEx(
                handle,
                information_class,
                buffer,
                len(buffer),
            )
            information_class = self.FILE_ID_BOTH_DIRECTORY_INFO_CLASS
            if not success:
                error = ctypes.get_last_error()
                if error == self.ERROR_NO_MORE_FILES:
                    break
                raise AclPolicyError(
                    "handle-bound directory enumeration failed",
                    winerror=error,
                )

            base = ctypes.addressof(buffer)
            offset = 0
            while True:
                if (
                    offset + ctypes.sizeof(_FileIdBothDirectoryInfo)
                    > len(buffer)
                ):
                    raise AclPolicyError(
                        "directory enumeration record is truncated"
                    )
                item = ctypes.cast(
                    base + offset,
                    ctypes.POINTER(_FileIdBothDirectoryInfo),
                ).contents
                name_length = int(item.file_name_length)
                name_offset = _FileIdBothDirectoryInfo.file_name.offset
                if (
                    name_length <= 0
                    or name_length % 2
                    or offset + name_offset + name_length > len(buffer)
                ):
                    raise AclPolicyError(
                        "directory enumeration name is malformed"
                    )
                raw_name = ctypes.string_at(
                    base + offset + name_offset,
                    name_length,
                )
                try:
                    name = raw_name.decode("utf-16-le")
                except UnicodeDecodeError as exc:
                    raise AclPolicyError(
                        "directory enumeration name is invalid"
                    ) from exc
                if (
                    "\x00" in name
                    or "\\" in name
                    or "/" in name
                ):
                    raise AclPolicyError(
                        "directory enumeration name is unsafe"
                    )
                if name not in (".", ".."):
                    folded = name.casefold()
                    if folded in seen:
                        raise AclPolicyError(
                            "duplicate directory entry name"
                        )
                    names.append(name)
                    seen.add(folded)
                    if len(names) > self.MAX_DIRECTORY_ENTRY_COUNT:
                        raise AclPolicyError(
                            "directory enumeration exceeds its entry limit"
                        )

                next_offset = int(item.next_entry_offset)
                if next_offset == 0:
                    break
                if (
                    next_offset < name_offset + name_length
                    or next_offset % 8
                    or offset + next_offset > len(buffer)
                ):
                    raise AclPolicyError(
                        "directory enumeration offset is invalid"
                    )
                offset += next_offset

        if self.identity(handle) != before:
            raise AclPolicyError(
                "directory identity changed during enumeration"
            )
        return tuple(names)

    def file_size(self, handle) -> int:
        standard = self._file_information(
            handle,
            _FileStandardInfo,
            self.FILE_STANDARD_INFO_CLASS,
        )
        return int(standard.end_of_file)

    def _sid_string(self, sid_pointer) -> str:
        text = ctypes.c_wchar_p()
        if not self._advapi32.ConvertSidToStringSidW(
            sid_pointer, ctypes.byref(text)
        ):
            raise self._last_error("ConvertSidToStringSidW")
        try:
            value = text.value
            if not isinstance(value, str) or not _validate_sid(value):
                raise AclPolicyError("native SID conversion returned invalid data")
            return value
        finally:
            self._kernel32.LocalFree(ctypes.cast(text, ctypes.c_void_p))

    def _parse_native_aces(
        self,
        dacl_pointer,
        acl_bytes: int,
        ace_count: int,
    ) -> list[dict]:
        if (
            type(acl_bytes) is not int
            or acl_bytes < 8
            or acl_bytes > 0xFFFF
            or type(ace_count) is not int
            or ace_count < 0
        ):
            raise AclPolicyError("native ACL metadata is malformed")
        if not dacl_pointer or not dacl_pointer.value:
            raise AclPolicyError("native DACL pointer is absent")

        acl_address = dacl_pointer.value
        revision = ctypes.c_ubyte.from_address(acl_address).value
        sbz1 = ctypes.c_ubyte.from_address(acl_address + 1).value
        declared_size = ctypes.c_uint16.from_address(acl_address + 2).value
        if (
            revision != 2
            or sbz1 != 0
            or declared_size < 8
            or declared_size > acl_bytes
            or declared_size != acl_bytes
        ):
            raise AclPolicyError("native ACL header or declared size is malformed")
        ace_start = acl_address + 8
        if ace_count > (declared_size - 8) // 4:
            raise AclPolicyError("native ACL ACE count is malformed")

        native_aces = []
        for index in range(ace_count):
            ace_pointer = ctypes.c_void_p()
            if not self._advapi32.GetAce(
                dacl_pointer,
                index,
                ctypes.byref(ace_pointer),
            ):
                raise self._last_error("GetAce")
            if not ace_pointer.value:
                raise AclPolicyError("native ACE pointer is absent")

            ace_address = ace_pointer.value
            if ace_address < ace_start:
                raise AclPolicyError("native ACE starts before the ACL header")
            if ace_address + ctypes.sizeof(_AceHeader) > acl_address + declared_size:
                raise AclPolicyError("native ACE header is outside the ACL buffer")

            header = ctypes.cast(
                ace_pointer,
                ctypes.POINTER(_AceHeader),
            ).contents
            ace_size = int(header.ace_size)
            ace_end = ace_address + ace_size
            if (
                header.ace_type != self.ACCESS_ALLOWED_ACE_TYPE
                or ace_size < 16
                or ace_size % 4
                or ace_end > acl_address + declared_size
            ):
                raise AclPolicyError("native ACE size or type is malformed")

            mask = ctypes.c_uint32.from_address(ace_address + 4).value
            sid_address = ace_address + 8
            sid_header_end = sid_address + 8
            if sid_header_end > ace_end:
                raise AclPolicyError("native SID header is outside the ACE")

            sid_revision = ctypes.c_ubyte.from_address(sid_address).value
            sid_subauthority_count = ctypes.c_ubyte.from_address(
                sid_address + 1
            ).value
            if sid_revision != 1 or sid_subauthority_count > 15:
                raise AclPolicyError("native SID header is malformed")

            sid_length = 8 + 4 * sid_subauthority_count
            if (
                sid_length < 8
                or sid_length > 68
                or sid_address + sid_length > ace_end
                or ace_size != 8 + sid_length
            ):
                raise AclPolicyError("native SID exceeds its ACE bounds")

            sid_pointer = ctypes.c_void_p(sid_address)
            if not self._advapi32.IsValidSid(sid_pointer):
                raise AclPolicyError("native SID is structurally invalid")
            reported_sid_length = self._advapi32.GetLengthSid(sid_pointer)
            if reported_sid_length != sid_length:
                raise AclPolicyError("native SID length is inconsistent")

            sid = self._sid_string(sid_pointer)
            native_aces.append({
                "type": int(header.ace_type),
                "sid": sid,
                "mask": int(mask),
                "flags": int(header.ace_flags),
            })
        return native_aces

    def descriptor(self, handle) -> dict:
        owner = ctypes.c_void_p()
        dacl = ctypes.c_void_p()
        descriptor = ctypes.c_void_p()
        error = self._advapi32.GetSecurityInfo(
            handle,
            self.SE_FILE_OBJECT,
            self.OWNER_SECURITY_INFORMATION | self.DACL_SECURITY_INFORMATION,
            ctypes.byref(owner),
            None,
            ctypes.byref(dacl),
            None,
            ctypes.byref(descriptor),
        )
        if error:
            raise AclPolicyError(f"GetSecurityInfo failed with Windows error {error}")
        if not descriptor:
            raise AclPolicyError("GetSecurityInfo returned no security descriptor")
        try:
            control = ctypes.c_uint16()
            revision = ctypes.c_uint32()
            if not self._advapi32.GetSecurityDescriptorControl(
                descriptor, ctypes.byref(control), ctypes.byref(revision)
            ):
                raise self._last_error("GetSecurityDescriptorControl")
            if not owner:
                raise AclPolicyError("security descriptor owner is absent")
            if not dacl:
                native_aces = None
            else:
                acl_info = _AclSizeInformation()
                if not self._advapi32.GetAclInformation(
                    dacl,
                    ctypes.byref(acl_info),
                    ctypes.sizeof(acl_info),
                    2,
                ):
                    raise self._last_error("GetAclInformation")
                native_aces = self._parse_native_aces(
                    dacl,
                    int(acl_info.acl_bytes_in_use),
                    int(acl_info.ace_count),
                )
            return _normalize_native_descriptor(
                self._sid_string(owner),
                int(control.value),
                native_aces,
            )
        finally:
            self._kernel32.LocalFree(descriptor)

    def _build_security_descriptor_buffers(self, descriptor: dict):
        owner_text, aces = _native_acl_entries(descriptor)
        if not _validate_acl_sid(owner_text) or any(
            not _validate_acl_sid(ace["sid"]) for ace in aces
        ):
            raise AclPolicyError("native ACL contains an unauthorized SID")

        return self._allocate_security_descriptor_buffers(owner_text, aces)

    def _build_hybrid_security_descriptor_buffers(
        self, network, program_files_root, program_data_root,
        target, descriptor,
    ):
        from installer.hybrid_directory_authorization import (
            validate_windows_directory_request,
        )
        from installer.hybrid_sid_policy import validate_hybrid_descriptor

        _, _, expected = validate_windows_directory_request(
            network, program_files_root, program_data_root, target
        )

        if descriptor != expected:
            raise AclPolicyError("Noncanonical hybrid ACL rejected")

        owner_text, aces = validate_hybrid_descriptor(
            network, expected
        )

        return self._allocate_security_descriptor_buffers(owner_text, aces)

    def _allocate_security_descriptor_buffers(self, owner_text, aces):
        sid_allocations = []
        owner_sid = ctypes.c_void_p()
        try:
            if not self._advapi32.ConvertStringSidToSidW(
                owner_text, ctypes.byref(owner_sid)
            ):
                raise self._last_error("ConvertStringSidToSidW")
            sid_allocations.append(owner_sid)
            resolved_aces = []
            acl_size = 8
            for ace in aces:
                sid = ctypes.c_void_p()
                if not self._advapi32.ConvertStringSidToSidW(
                    ace["sid"], ctypes.byref(sid)
                ):
                    raise self._last_error("ConvertStringSidToSidW")
                sid_allocations.append(sid)
                sid_length = self._advapi32.GetLengthSid(sid)
                ace_size = 8 + int(sid_length)
                if not sid_length or ace_size % 4:
                    raise AclPolicyError("native SID has an invalid ACL size")
                if sid_length > 68 or ace_size > 0xFFFF:
                    raise AclPolicyError("native SID exceeds the structural ACL limit")
                if acl_size > 0xFFFF - ace_size:
                    raise AclPolicyError("native DACL exceeds the Windows ACL size limit")
                acl_size += ace_size
                resolved_aces.append((ace, sid))
            if acl_size > 0xFFFF:
                raise AclPolicyError("native DACL exceeds the Windows ACL size limit")
            acl_buffer = ctypes.create_string_buffer(acl_size)
            if not self._advapi32.InitializeAcl(
                acl_buffer, acl_size, 2
            ):
                raise self._last_error("InitializeAcl")
            for ace, sid in resolved_aces:
                if not self._advapi32.AddAccessAllowedAceEx(
                    acl_buffer, 2, ace["flags"], ace["mask"], sid
                ):
                    raise self._last_error("AddAccessAllowedAceEx")
            sd_buffer = ctypes.create_string_buffer(64)
            if not self._advapi32.InitializeSecurityDescriptor(sd_buffer, 1):
                raise self._last_error("InitializeSecurityDescriptor")
            if not self._advapi32.SetSecurityDescriptorOwner(
                sd_buffer, owner_sid, False
            ):
                raise self._last_error("SetSecurityDescriptorOwner")
            if not self._advapi32.SetSecurityDescriptorDacl(
                sd_buffer, True, acl_buffer, False
            ):
                raise self._last_error("SetSecurityDescriptorDacl")
            if not self._advapi32.SetSecurityDescriptorControl(
                sd_buffer, self.SE_DACL_PROTECTED, self.SE_DACL_PROTECTED
            ):
                raise self._last_error("SetSecurityDescriptorControl")
            return sd_buffer, acl_buffer, owner_sid, sid_allocations
        except Exception:
            for sid in reversed(sid_allocations):
                self._kernel32.LocalFree(sid)
            raise

    def apply_descriptor(self, handle, descriptor: dict) -> None:
        sd_buffer, acl_buffer, owner_sid, sid_allocations = (
            self._build_security_descriptor_buffers(descriptor)
        )
        try:
            if not native_gate_enabled(
                "acl_mutation",
                _NATIVE_MUTATION_ENABLED,
            ):
                raise AclPolicyError("native ACL mutation is disabled")
            result = self._advapi32.SetSecurityInfo(
                handle,
                self.SE_FILE_OBJECT,
                self.OWNER_SECURITY_INFORMATION
                | self.DACL_SECURITY_INFORMATION
                | self.PROTECTED_DACL_SECURITY_INFORMATION,
                owner_sid,
                None,
                ctypes.cast(acl_buffer, ctypes.c_void_p),
                None,
            )
            if result:
                raise AclPolicyError(
                    f"SetSecurityInfo failed with Windows error {result}"
                )
        finally:
            for sid in reversed(sid_allocations):
                self._kernel32.LocalFree(sid)

    def apply_hybrid_directory_descriptor(
        self,
        handle,
        network,
        program_files_root,
        program_data_root,
        target,
        descriptor: dict,
    ) -> None:
        from installer.hybrid_directory_authorization import (
            validate_windows_directory_request,
        )

        if not native_gate_enabled(
            "acl_mutation",
            _NATIVE_MUTATION_ENABLED,
        ):
            raise AclPolicyError("native ACL mutation is disabled")

        _, canonical_target, expected = (
            validate_windows_directory_request(
                network,
                program_files_root,
                program_data_root,
                target,
            )
        )

        if descriptor != expected:
            raise AclPolicyError("Noncanonical hybrid ACL rejected")

        sd_buffer, acl_buffer, owner_sid, sid_allocations = (
            self._build_hybrid_security_descriptor_buffers(
                network,
                program_files_root,
                program_data_root,
                canonical_target,
                descriptor,
            )
        )
        try:
            self.verify_exact_handle_path(handle, canonical_target)
            identity = self.identity(handle)
            if (
                identity.get("is_disk") is not True
                or identity.get("is_directory") is not True
                or identity.get("is_reparse") is not False
                or identity.get("delete_pending") is not False
                or identity.get("hard_link_count") != 1
                or not identity.get("object_id")
            ):
                raise AclPolicyError(
                    "Hybrid directory ACL handle identity is unsafe"
                )

            result = self._advapi32.SetSecurityInfo(
                handle,
                self.SE_FILE_OBJECT,
                self.OWNER_SECURITY_INFORMATION
                | self.DACL_SECURITY_INFORMATION
                | self.PROTECTED_DACL_SECURITY_INFORMATION,
                owner_sid,
                None,
                ctypes.cast(acl_buffer, ctypes.c_void_p),
                None,
            )
            if result:
                raise AclPolicyError(
                    f"SetSecurityInfo failed with Windows error {result}"
                )

            self.verify_exact_handle_path(handle, canonical_target)
            if (
                self.identity(handle) != identity
                or self.descriptor(handle) != expected
            ):
                raise AclPolicyError(
                    "Hybrid directory ACL application verification failed"
                )
        finally:
            for sid in reversed(sid_allocations):
                self._kernel32.LocalFree(sid)

    def _apply_hybrid_payload_descriptor(
        self,
        handle,
        descriptor: dict,
        *,
        restore: bool,
    ) -> None:
        if type(restore) is not bool:
            raise AclPolicyError("payload descriptor mode is invalid")
        if not native_gate_enabled("acl_mutation", _NATIVE_MUTATION_ENABLED):
            raise AclPolicyError("native ACL mutation is disabled")
        require_active_payload_acl_test_target(
            self.final_handle_path(handle)
        )
        if (
            type(descriptor) is not dict
            or set(descriptor) != {
                "owner", "protected", "inherited", "aces",
            }
            or not _validate_sid(descriptor.get("owner"))
            or type(descriptor.get("protected")) is not bool
            or type(descriptor.get("inherited")) is not bool
        ):
            raise AclPolicyError("payload security descriptor is malformed")

        aces = descriptor["aces"]
        if aces is not None and type(aces) is not list:
            raise AclPolicyError("payload DACL is malformed")
        if not restore and aces is None:
            raise AclPolicyError(
                "Null payload DACL is forbidden by the security policy"
            )
        entries = []
        inherited = False
        if aces is not None:
            for ace in aces:
                if (
                    type(ace) is not dict
                    or set(ace) != {
                        "type", "sid", "mask", "inherit",
                        "inherit_only", "no_propagate", "inherited",
                    }
                    or ace.get("type") != "allow"
                    or not _validate_sid(ace.get("sid"))
                    or type(ace.get("mask")) is not int
                    or not 0 <= ace["mask"] <= 0xFFFFFFFF
                    or ace.get("inherit") not in {
                        "none", "container", "object", "container_object",
                    }
                    or type(ace.get("inherit_only")) is not bool
                    or type(ace.get("no_propagate")) is not bool
                    or type(ace.get("inherited")) is not bool
                ):
                    raise AclPolicyError("payload DACL ACE is malformed")
                inherited = inherited or ace["inherited"]
                if ace["inherited"]:
                    if not restore or descriptor["protected"]:
                        raise AclPolicyError(
                            "protected payload DACL has inherited ACEs"
                        )
                    continue
                flags = _inherit_to_ace_flags(ace["inherit"])
                if ace["inherit_only"]:
                    flags |= self.INHERIT_ONLY_ACE
                if ace["no_propagate"]:
                    flags |= self.NO_PROPAGATE_INHERIT_ACE
                entries.append({
                    "sid": ace["sid"],
                    "mask": ace["mask"],
                    "flags": flags,
                })
        if (
            inherited != descriptor["inherited"]
            or not restore
            and (
                descriptor["owner"] != "S-1-5-18"
                or descriptor["protected"] is not True
                or descriptor["inherited"] is not False
            )
        ):
            raise AclPolicyError(
                "payload descriptor is outside the authorized policy"
            )

        owner_sid = ctypes.c_void_p()
        sid_allocations = []
        if aces is None:
            if not self._advapi32.ConvertStringSidToSidW(
                descriptor["owner"], ctypes.byref(owner_sid)
            ):
                raise self._last_error("ConvertStringSidToSidW")
            sid_allocations.append(owner_sid)
            acl_buffer = None
        else:
            _, acl_buffer, owner_sid, sid_allocations = (
                self._allocate_security_descriptor_buffers(
                    descriptor["owner"],
                    entries,
                )
            )
        try:
            information = (
                self.OWNER_SECURITY_INFORMATION
                | self.DACL_SECURITY_INFORMATION
                | (
                    self.PROTECTED_DACL_SECURITY_INFORMATION
                    if descriptor["protected"]
                    else self.UNPROTECTED_DACL_SECURITY_INFORMATION
                )
            )
            result = self._advapi32.SetSecurityInfo(
                handle,
                self.SE_FILE_OBJECT,
                information,
                owner_sid,
                None,
                (
                    ctypes.cast(acl_buffer, ctypes.c_void_p)
                    if acl_buffer is not None
                    else None
                ),
                None,
            )
            if result:
                raise AclPolicyError(
                    "SetSecurityInfo failed while applying payload descriptor "
                    f"(Windows error {result})"
                )
        finally:
            for sid in reversed(sid_allocations):
                self._kernel32.LocalFree(sid)

    def verify_installer_volume_parent(
        self,
        handle,
        expected_path: str,
    ):
        import re

        if (
            type(expected_path) is not str
            or not re.fullmatch(r"[A-Za-z]:\\", expected_path)
        ):
            raise AclPolicyError(
                "canonical drive root required"
            )

        self.verify_exact_handle_path(
            handle, expected_path
        )

        identity = self.identity(handle)

        if (
            not isinstance(identity, dict)
            or identity.get("is_disk") is not True
            or identity.get("is_directory") is not True
            or identity.get("hard_link_count") != 1
        ):
            raise AclPolicyError(
                "volume parent must be a directory"
            )

        descriptor = self.descriptor(handle)

        trusted = {
            "S-1-5-18",
            "S-1-5-32-544",
        }

        if (
            not isinstance(descriptor, dict)
            or type(descriptor.get("owner")) is not str
            or descriptor.get("owner") not in trusted
            or type(descriptor.get("protected")) is not bool
            or type(descriptor.get("inherited")) is not bool
        ):
            raise AclPolicyError(
                "untrusted volume parent owner"
            )

        aces = descriptor.get("aces")

        if not isinstance(aces, list) or not aces:
            raise AclPolicyError(
                "volume parent DACL unavailable"
            )

        dangerous = (
            0x00000002
            | 0x00000004
            | 0x00000010
            | 0x00000040
            | 0x00000100
            | 0x00010000
            | 0x00040000
            | 0x00080000
        )

        for ace in aces:

            if (
                not isinstance(ace, dict)
                or ace.get("type") != "allow"
                or not _validate_sid(ace.get("sid"))
                or type(ace.get("inherited")) is not bool
                or type(ace.get("inherit_only", False)) is not bool
                or type(ace.get("no_propagate", False)) is not bool
            ):
                raise AclPolicyError(
                    "unsupported volume parent ACE"
                )

            mask = ace.get("mask")

            if type(mask) is not int or not 0 <= mask <= 0xFFFFFFFF:
                raise AclPolicyError(
                    "invalid volume parent access mask"
                )

            _descriptor_ace_flags(ace)

            effective_mask = _expand_generic_access_mask(mask)

            if (
                ace.get("sid") not in trusted
                and effective_mask & dangerous
            ):
                raise AclPolicyError(
                    "unsafe volume parent permission"
                )

        self.verify_exact_handle_path(
            handle, expected_path
        )

        if (
            self.identity(handle) != identity
            or self.descriptor(handle) != descriptor
        ):
            raise AclPolicyError(
                "volume parent binding changed"
            )

        return identity["object_id"], descriptor

    def verify_installer_container_parent(
        self,
        handle,
        expected_path: str,
    ):
        from pathlib import PureWindowsPath

        if (
            type(expected_path) is not str
            or str(PureWindowsPath(expected_path)).casefold()
            != INSTALLER_CONTAINER_ROOT.casefold()
        ):
            raise AclPolicyError(
                "canonical installer container path required"
            )

        self.verify_exact_handle_path(handle, INSTALLER_CONTAINER_ROOT)
        identity = self.identity(handle)
        if (
            not isinstance(identity, dict)
            or identity.get("is_disk") is not True
            or identity.get("is_directory") is not True
            or identity.get("hard_link_count") != 1
            or identity.get("is_reparse") is not False
            or identity.get("delete_pending") is not False
            or not identity.get("object_id")
        ):
            raise AclPolicyError(
                "installer container must be a stable directory"
            )

        descriptor = self.descriptor(handle)
        if (
            not isinstance(descriptor, dict)
            or descriptor.get("owner") != SYSTEM_SID
            or descriptor.get("protected") is not True
            or type(descriptor.get("inherited")) is not bool
        ):
            raise AclPolicyError(
                "installer container security descriptor is unsafe"
            )

        aces = descriptor.get("aces")
        if not isinstance(aces, list) or len(aces) != 5:
            raise AclPolicyError(
                "unsupported installer container DACL"
            )

        seen = set()
        for ace in aces:
            if (
                not isinstance(ace, dict)
                or ace.get("type") != "allow"
                or not _validate_sid(ace.get("sid"))
                or type(ace.get("mask")) is not int
                or not 0 <= ace["mask"] <= 0xFFFFFFFF
                or type(ace.get("inherited")) is not bool
            ):
                raise AclPolicyError(
                    "unsupported installer container ACE"
                )

            _descriptor_ace_flags(ace)
            sid = ace["sid"]
            mask = ace["mask"]
            effective_mask = _expand_generic_access_mask(mask)
            key = (sid, effective_mask)
            if key in seen:
                raise AclPolicyError(
                    "duplicate installer container ACE"
                )
            seen.add(key)

            if sid in (SYSTEM_SID, ADMINISTRATORS_SID):
                if (
                    mask != ACCESS_MASKS["FULL_CONTROL"]
                    or ace.get("inherit_only") is True
                    or ace.get("no_propagate") is True
                ):
                    raise AclPolicyError(
                        "unsupported trusted installer container ACE"
                    )
            elif sid == USERS_SID:
                if mask == ACCESS_MASKS["READ_EXECUTE"]:
                    pass
                elif (
                    mask == _PROGRAMDATA_USERS_WRITE_MASK
                    and ace.get("inherit") != "none"
                ):
                    pass
                else:
                    raise AclPolicyError(
                        "unsupported Users installer container rights"
                    )
            elif sid == CREATOR_OWNER_SID:
                if (
                    mask not in (
                        ACCESS_MASKS["FULL_CONTROL"],
                        self.GENERIC_ALL,
                    )
                    or effective_mask != ACCESS_MASKS["FULL_CONTROL"]
                    or _descriptor_ace_flags(ace)
                    != (
                        self.OBJECT_INHERIT_ACE
                        | self.CONTAINER_INHERIT_ACE
                        | self.INHERIT_ONLY_ACE
                    )
                ):
                    raise AclPolicyError(
                        "unsafe Creator Owner installer container ACE"
                    )
            else:
                raise AclPolicyError(
                    "unsupported installer container principal"
                )

        expected_aces = {
            (SYSTEM_SID, ACCESS_MASKS["FULL_CONTROL"]),
            (ADMINISTRATORS_SID, ACCESS_MASKS["FULL_CONTROL"]),
            (USERS_SID, ACCESS_MASKS["READ_EXECUTE"]),
            (USERS_SID, _PROGRAMDATA_USERS_WRITE_MASK),
            (CREATOR_OWNER_SID, ACCESS_MASKS["FULL_CONTROL"]),
        }
        if seen != expected_aces:
            raise AclPolicyError(
                "installer container DACL does not match supported profile"
            )

        self.verify_exact_handle_path(handle, INSTALLER_CONTAINER_ROOT)
        if (
            self.identity(handle) != identity
            or self.descriptor(handle) != descriptor
        ):
            raise AclPolicyError(
                "installer container binding changed"
            )

        return identity["object_id"], descriptor

    def final_handle_path(self, handle) -> str:
        if not handle:
            raise AclPolicyError("valid filesystem handle required")

        query = self._kernel32.GetFinalPathNameByHandleW
        query.argtypes = (
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
        )
        query.restype = ctypes.c_uint32

        capacity = query(handle, None, 0, 0)

        if not capacity or capacity > 32768:
            raise AclPolicyError("native handle path query failed")

        buffer = ctypes.create_unicode_buffer(capacity + 1)

        length = query(
            handle,
            buffer,
            len(buffer),
            0,
        )

        if not length or length >= len(buffer):
            raise AclPolicyError("native handle path readback failed")

        value = buffer.value

        if len(value) != length:
            raise AclPolicyError("native handle path length mismatch")

        return value

    def verify_exact_handle_path(
        self,
        handle,
        expected_path: str,
    ) -> bool:
        import re
        from pathlib import PureWindowsPath

        if (
            type(expected_path) is not str
            or re.match(r"^[A-Za-z]:\\", expected_path) is None
        ):
            raise AclPolicyError("canonical local path required")

        expected = PureWindowsPath(expected_path)

        if (
            not expected.is_absolute()
            or ".." in expected.parts
            or str(expected).casefold()
                != expected_path.casefold()
        ):
            raise AclPolicyError("noncanonical expected path")

        before = self.identity(handle)

        if (
            before.get("is_disk") is not True
            or before.get("is_reparse") is not False
            or before.get("delete_pending") is not False
            or not before.get("object_id")
        ):
            raise AclPolicyError("unsafe filesystem handle")

        actual = self.final_handle_path(handle)

        prefix = "\\\\?\\"

        if not actual.startswith(prefix):
            raise AclPolicyError("unexpected native path namespace")

        actual = actual[len(prefix):]

        if re.match(r"^[A-Za-z]:\\", actual) is None:
            raise AclPolicyError("nonlocal native path rejected")

        if actual.casefold() != expected_path.casefold():
            raise AclPolicyError("native handle path mismatch")

        if self.identity(handle) != before:
            raise AclPolicyError("native handle identity changed")

        return True

    def retain_verified_directory(
        self,
        path: str,
        expected_identity,
        expected_descriptor: dict,
    ):
        if expected_identity in (None, ""):
            raise AclPolicyError("trusted directory identity required")

        _native_acl_entries(expected_descriptor)

        if not expected_descriptor["aces"]:
            raise AclPolicyError("directory DACL cannot be empty")

        handle = self.open_handle(
            path,
            self.GENERIC_READ
            | self.GENERIC_WRITE
            | self.READ_CONTROL
            | self.FILE_READ_ATTRIBUTES,
            share_mode=self.FILE_SHARE_READ_WRITE,
        )
        try:
            identity = self.identity(handle)
            if (
                identity.get("is_disk") is not True
                or identity.get("is_directory") is not True
                or identity.get("is_reparse") is not False
                or identity.get("delete_pending") is not False
                or identity.get("object_id") != expected_identity
            ):
                raise AclPolicyError("protected directory identity mismatch")

            if self.descriptor(handle) != expected_descriptor:
                raise AclPolicyError("protected directory DACL mismatch")

            return handle
        except BaseException:
            self.close_handle(handle)
            raise


    _NATIVE_RUNTIME_ROOT_CREATION_ENABLED = False
    _INSTALLER_PARENT_CREATION_ENABLED = False

    @staticmethod
    def restricted_staging_descriptor():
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

    def create_protected_installer_parent(
        self,
        container_handle,
        expected_container_identity,
        expected_container_descriptor,
        container_path: str,
        descriptor: dict,
        parent_name: str = "VAQYRON-PUBLIC-INSTALLER",
    ):
        from provisioning.installation_profiles import (
            installation_profile_for_parent,
        )
        expected_profile_parent = str(
            PureWindowsPath(container_path) / parent_name
        )
        if parent_name not in (
            "VAQYRON-PUBLIC-INSTALLER",
            "VAQYRON-PUBLIC-TRIAL02",
        ) or installation_profile_for_parent(expected_profile_parent) is None:
            raise AclPolicyError("installer parent profile is not approved")
        if not native_gate_enabled(
            "installer_parent_creation",
            self._INSTALLER_PARENT_CREATION_ENABLED,
        ):
            raise AclPolicyError(
                "native installer parent creation is disabled"
            )

        identity, current_descriptor = (
            self.verify_installer_container_parent(
                container_handle,
                container_path,
            )
        )
        if (
            identity != expected_container_identity
            or current_descriptor != expected_container_descriptor
        ):
            raise AclPolicyError("installer container binding changed")

        if descriptor != self.restricted_staging_descriptor():
            raise AclPolicyError(
                "installer parent ACL must match canonical policy"
            )

        path = str(
            PureWindowsPath(container_path)
            / parent_name
        )
        handle, created_identity = self._create_protected_child_directory(
            container_handle,
            expected_container_identity,
            expected_container_descriptor,
            descriptor,
            relative_name=parent_name,
            expected_parent_path=container_path,
        )
        try:
            self.verify_exact_handle_path(handle, path)
            child_identity = self.identity(handle)
            child_descriptor = self.descriptor(handle)
            current_identity, current_descriptor = (
                self.verify_installer_container_parent(
                    container_handle,
                    container_path,
                )
            )
            if (
                child_identity.get("object_id") != created_identity
                or child_identity.get("is_disk") is not True
                or child_identity.get("is_directory") is not True
                or child_identity.get("is_reparse") is not False
                or child_identity.get("delete_pending") is not False
                or child_identity.get("hard_link_count") != 1
                or child_descriptor != descriptor
                or current_identity != expected_container_identity
                or current_descriptor != expected_container_descriptor
            ):
                raise AclPolicyError(
                    "created installer parent binding changed"
                )
            return handle, created_identity
        except BaseException:
            self.close_handle(handle)
            raise

    def open_or_create_protected_installer_parent(
        self,
        container_handle,
        expected_container_identity,
        expected_container_descriptor,
        container_path: str,
        parent_name: str = "VAQYRON-PUBLIC-INSTALLER",
    ):
        import re
        from pathlib import PureWindowsPath

        if (
            type(container_path) is not str
            or str(PureWindowsPath(container_path)).casefold()
            != INSTALLER_CONTAINER_ROOT.casefold()
        ):
            raise AclPolicyError(
                "canonical installer container path required"
            )
        if parent_name not in (
            "VAQYRON-PUBLIC-INSTALLER",
            "VAQYRON-PUBLIC-TRIAL02",
        ):
            raise AclPolicyError("installer parent profile is not approved")

        identity, descriptor = self.verify_installer_container_parent(
            container_handle,
            container_path,
        )
        if (
            identity != expected_container_identity
            or descriptor != expected_container_descriptor
        ):
            raise AclPolicyError("installer container binding changed")

        path = str(
            PureWindowsPath(container_path)
            / parent_name
        )
        try:
            handle = self.open_handle(
                path,
                self.GENERIC_READ
                | self.GENERIC_WRITE
                | self.READ_CONTROL
                | self.FILE_READ_ATTRIBUTES,
                share_mode=self.FILE_SHARE_READ_WRITE,
            )
        except AclPolicyError as exc:
            missing = re.search(r"Windows error ([0-9]+)", str(exc))
            if missing is None or int(missing.group(1)) not in (2, 3):
                raise
            return self.create_protected_installer_parent(
                container_handle,
                expected_container_identity,
                expected_container_descriptor,
                container_path,
                self.restricted_staging_descriptor(),
                parent_name=parent_name,
            )

        try:
            self.verify_exact_handle_path(handle, path)
            parent_identity = self.identity(handle)
            parent_descriptor = self.descriptor(handle)
            if (
                parent_identity.get("is_disk") is not True
                or parent_identity.get("is_directory") is not True
                or parent_identity.get("hard_link_count") != 1
                or parent_identity.get("is_reparse") is not False
                or parent_identity.get("delete_pending") is not False
                or not parent_identity.get("object_id")
                or parent_descriptor != self.restricted_staging_descriptor()
            ):
                raise AclPolicyError(
                    "existing installer parent is not protected"
                )
            self.verify_exact_handle_path(handle, path)
            if (
                self.identity(handle) != parent_identity
                or self.descriptor(handle) != parent_descriptor
            ):
                raise AclPolicyError(
                    "installer parent binding changed"
                )
            current_identity, current_descriptor = (
                self.verify_installer_container_parent(
                    container_handle,
                    container_path,
                )
            )
            if (
                current_identity != expected_container_identity
                or current_descriptor != expected_container_descriptor
            ):
                raise AclPolicyError("installer container binding changed")
            return handle, parent_identity["object_id"]
        except BaseException:
            self.close_handle(handle)
            raise

    def create_protected_runtime_root(
        self,
        parent_handle,
        expected_parent_identity,
        expected_parent_descriptor,
        descriptor,
        *,
        expected_parent_path: str | None = None,
    ):
        if not native_gate_enabled(
            "runtime_root_creation",
            self._NATIVE_RUNTIME_ROOT_CREATION_ENABLED,
        ):
            raise AclPolicyError(
                "native runtime root creation disabled"
            )
        if expected_parent_path is None:
            raise AclPolicyError(
                "verified installer parent path required"
            )
        from provisioning.installation_profiles import (
            installation_profile_for_parent,
        )
        profile = installation_profile_for_parent(expected_parent_path)
        if profile is None:
            raise AclPolicyError("runtime profile is not approved")

        parent = self.identity(parent_handle)

        if (
            parent.get("object_id") != expected_parent_identity
            or parent.get("is_disk") is not True
            or parent.get("is_directory") is not True
            or parent.get("is_reparse") is not False
            or parent.get("delete_pending") is not False
            or self.descriptor(parent_handle)
                != expected_parent_descriptor
        ):
            raise AclPolicyError(
                "runtime parent verification failed"
            )

        _native_acl_entries(descriptor)

        expected = self.restricted_staging_descriptor()

        if descriptor != expected:
            raise AclPolicyError(
                "runtime staging ACL must match canonical policy"
            )

        return self._create_protected_child_directory(
            parent_handle,
            expected_parent_identity,
            expected_parent_descriptor,
            descriptor,
            relative_name=PureWindowsPath(profile.runtime_root).name,
            expected_parent_path=expected_parent_path,
        )

    def create_protected_password_directory(
        self,
        parent_handle,
        expected_parent_identity,
        expected_parent_descriptor: dict,
        descriptor: dict,
    ):
        return self._create_protected_child_directory(
            parent_handle,
            expected_parent_identity,
            expected_parent_descriptor,
            descriptor,
            relative_name="protected-passwords",
        )

    def _create_protected_child_directory(
        self,
        parent_handle,
        expected_parent_identity,
        expected_parent_descriptor: dict,
        descriptor: dict,
        *,
        relative_name: str,
        expected_parent_path: str | None = None,
    ):
        if parent_handle is None or expected_parent_identity in (None, ""):
            raise AclPolicyError("trusted parent binding required")

        from provisioning.installation_profiles import (
            installation_profile_for_parent,
        )
        installer_profile = (
            installation_profile_for_parent(
                str(PureWindowsPath(expected_parent_path) / relative_name)
            )
            if expected_parent_path is not None
            else None
        )
        runtime_profile = (
            installation_profile_for_parent(expected_parent_path)
            if expected_parent_path is not None
            else None
        )
        is_installer_parent = (
            installer_profile is not None
            and expected_parent_path == INSTALLER_CONTAINER_ROOT
            and installer_profile.installer_parent
                == str(PureWindowsPath(expected_parent_path) / relative_name)
        )
        is_runtime_root = (
            runtime_profile is not None
            and PureWindowsPath(runtime_profile.runtime_root).name
                == relative_name
        )

        if is_installer_parent:
            if expected_parent_path is None:
                raise AclPolicyError(
                    "verified installer container path required"
                )
            container_identity, container_descriptor = (
                self.verify_installer_container_parent(
                    parent_handle, expected_parent_path
                )
            )
            if (
                container_identity != expected_parent_identity
                or container_descriptor != expected_parent_descriptor
            ):
                raise AclPolicyError(
                    "installer container binding changed"
                )
        elif is_runtime_root:
            if expected_parent_path is None:
                raise AclPolicyError(
                    "verified installer parent path required"
                )
            self.verify_exact_handle_path(
                parent_handle, expected_parent_path
            )
        else:
            _native_acl_entries(expected_parent_descriptor)
        _native_acl_entries(descriptor)

        if not descriptor["aces"] or (
            not is_installer_parent
            and not expected_parent_descriptor["aces"]
        ):
            raise AclPolicyError("empty directory DACL rejected")

        identity = self.identity(parent_handle)
        if (
            identity.get("object_id") != expected_parent_identity
            or identity.get("is_disk") is not True
            or identity.get("is_directory") is not True
            or identity.get("hard_link_count") != 1
            or identity.get("is_reparse") is not False
            or identity.get("delete_pending") is not False
            or self.descriptor(parent_handle) != expected_parent_descriptor
        ):
            raise AclPolicyError(
                "protected directory parent verification failed"
            )

        if expected_parent_path is not None:
            self.verify_exact_handle_path(
                parent_handle, expected_parent_path
            )

        if is_installer_parent:
            creation_enabled = self._INSTALLER_PARENT_CREATION_ENABLED
            creation_gate = "installer_parent_creation"
        elif is_runtime_root:
            creation_enabled = self._NATIVE_RUNTIME_ROOT_CREATION_ENABLED
            creation_gate = "runtime_root_creation"
        elif relative_name == "protected-passwords":
            creation_enabled = self._PASSWORD_DIRECTORY_CREATION_ENABLED
            creation_gate = "password_directory_creation"
        elif relative_name == "installation-state":
            from provisioning import native_payload_installer

            creation_enabled = (
                native_payload_installer
                ._NATIVE_INSTALLER_ORCHESTRATION_ENABLED
            )
            creation_gate = "native_installer_orchestration"
        else:
            creation_enabled = self._PAYLOAD_CREATION_ENABLED
            creation_gate = "payload_creation"
        if not native_gate_enabled(creation_gate, creation_enabled):
            raise AclPolicyError(
                "native protected directory creation is disabled"
            )

        allowed_names = {
            "protected-passwords",
            "VAQYRON-PUBLIC-INSTALLER",
            "VAQYRON-PUBLIC-TRIAL02",
            "VAQYRON-PUBLIC-TRIAL",
            "runtime",
            "core-bin",
            "miner-bin",
            "miner-python",
            "python-runtime",
            "testnet-data",
            "protected-config",
            "installation-state",
            "logs",
            "licenses",
            "evidence",
            "miner",
            "config",
            "core",
            "supervisor",
            "wallet",
            "provisioning",
        }

        if (
            type(relative_name) is not str
            or relative_name not in allowed_names
        ):
            raise AclPolicyError(
                "unsupported protected directory name"
            )

        return self._create_directory_native(
            parent_handle,
            identity,
            expected_parent_descriptor,
            descriptor,
            relative_name=relative_name,
            expected_parent_path=expected_parent_path,
            is_runtime_root=is_runtime_root,
            descriptor_builder=self._build_security_descriptor_buffers,
        )

    def _create_directory_native(
        self,
        parent_handle,
        identity,
        expected_parent_descriptor,
        descriptor,
        *,
        relative_name,
        expected_parent_path,
        is_runtime_root,
        descriptor_builder,
    ):
        name_buffer = ctypes.create_unicode_buffer(relative_name)
        unicode_name = _UnicodeString(
            len(relative_name.encode("utf-16-le")),
            len(relative_name.encode("utf-16-le")) + 2,
            ctypes.cast(name_buffer, ctypes.c_wchar_p),
        )

        sd_buffer, acl_buffer, owner_sid, sid_allocations = (
            descriptor_builder(descriptor)
        )

        handle = ctypes.c_void_p()
        transferred = False

        try:
            attributes = _ObjectAttributes(
                ctypes.sizeof(_ObjectAttributes),
                parent_handle,
                ctypes.pointer(unicode_name),
                self.OBJ_CASE_INSENSITIVE | self.OBJ_DONT_REPARSE,
                ctypes.cast(sd_buffer, ctypes.c_void_p),
                None,
            )

            io_status = _IoStatusBlock()

            with self._enable_restore_privilege():
                status = self._ntdll.NtCreateFile(
                    ctypes.byref(handle),
                    self.SYNCHRONIZE
                    | self.GENERIC_READ
                    | self.GENERIC_WRITE
                    | self.READ_CONTROL
                    | (
                        self.WRITE_DAC | self.WRITE_OWNER
                        if is_runtime_root
                        else 0
                    )
                    | self.FILE_READ_ATTRIBUTES,
                    ctypes.byref(attributes),
                    ctypes.byref(io_status),
                    None,
                    self.FILE_ATTRIBUTE_DIRECTORY,
                    self.FILE_SHARE_READ_WRITE,
                    2,  # NT FILE_CREATE
                    self.FILE_DIRECTORY_FILE
                    | self.FILE_SYNCHRONOUS_IO_NON_ALERT
                    | self.FILE_OPEN_REPARSE_POINT,
                    None,
                    0,
                )

            if status != 0:
                native_status = status & 0xFFFFFFFF
                winerror = int(
                    self._ntdll.RtlNtStatusToDosError(native_status)
                )
                if native_status == 0xC0000035:
                    error = FileExistsError(
                        winerror,
                        "protected directory already exists",
                    )
                    error.native_status = native_status
                    error.winerror = winerror
                    error.native_api = "NtCreateFile"
                    error.operation = "FILE_CREATE protected directory"
                    raise error
                raise AclPolicyError(
                    "NtCreateFile failed for FILE_CREATE protected "
                    f"directory: NTSTATUS 0x{native_status:08X}, "
                    f"Windows error {winerror}",
                    native_status=native_status,
                    winerror=winerror,
                    native_api="NtCreateFile",
                    operation="FILE_CREATE protected directory",
                )

            if not handle.value or io_status.information != 2:
                raise AclPolicyError(
                    "unexpected directory creation result"
                )

            created = self.identity(handle)

            if (
                created.get("is_disk") is not True
                or created.get("is_directory") is not True
                or created.get("hard_link_count") != 1
                or created.get("is_reparse") is not False
                or created.get("delete_pending") is not False
                or not created.get("object_id")
            ):
                raise AclPolicyError(
                    "created directory identity is unsafe"
                )

            if self.descriptor(handle) != descriptor:
                raise AclPolicyError(
                    "created directory DACL mismatch"
                )

            if (
                self.identity(parent_handle) != identity
                or self.descriptor(parent_handle)
                != expected_parent_descriptor
            ):
                raise AclPolicyError(
                    "protected directory parent changed"
                )

            if expected_parent_path is not None:
                self.verify_exact_handle_path(
                    parent_handle, expected_parent_path
                )

            transferred = True
            return handle, created["object_id"]

        finally:
            try:
                if handle.value and not transferred:
                    self.close_handle(handle)
            finally:
                for sid in reversed(sid_allocations):
                    self._kernel32.LocalFree(sid)

    _PASSWORD_FILE_CREATION_ENABLED = False


    _PAYLOAD_CREATION_ENABLED = False
    _PAYLOAD_MUTATION_ENABLED = False
    _PAYLOAD_MIGRATION_ENABLED = False
    _PAYLOAD_MAX_BYTES = 512 * 1024 * 1024
    _PAYLOAD_CHUNK_BYTES = 1024 * 1024
    FILE_RENAME_INFO_CLASS = 3
    FILE_SHARE_DELETE = 4

    def create_protected_payload_file(
        self,
        parent_handle,
        expected_parent_identity,
        expected_parent_descriptor,
        relative_name,
        descriptor,
    ):
        import re

        if not native_gate_enabled(
            "payload_creation",
            self._PAYLOAD_CREATION_ENABLED,
        ):
            raise AclPolicyError("native payload file creation is disabled")

        if (
            type(relative_name) is not str
            or not re.fullmatch(
                r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,179}",
                relative_name,
            )
            or relative_name.endswith(".")
            or relative_name.split(".")[0].upper() in {
                "CON", "PRN", "AUX", "NUL",
                "COM1", "COM2", "COM3", "COM4",
                "COM5", "COM6", "COM7", "COM8", "COM9",
                "LPT1", "LPT2", "LPT3", "LPT4",
                "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
            }
        ):
            raise AclPolicyError("invalid payload filename")

        _native_acl_entries(expected_parent_descriptor)

        if not expected_parent_descriptor["aces"]:
            raise AclPolicyError("empty parent DACL rejected")

        parent = self.identity(parent_handle)

        if (
            not expected_parent_identity
            or parent.get("object_id") != expected_parent_identity
            or parent.get("is_disk") is not True
            or parent.get("is_directory") is not True
            or parent.get("is_reparse") is not False
            or parent.get("delete_pending") is not False
            or self.descriptor(parent_handle) != expected_parent_descriptor
        ):
            raise AclPolicyError("payload directory verification failed")

        _native_acl_entries(descriptor)

        if not descriptor["aces"]:
            raise AclPolicyError("empty payload file DACL rejected")

        name_buffer = ctypes.create_unicode_buffer(relative_name)
        name_bytes = len(relative_name.encode("utf-16-le"))

        unicode_name = _UnicodeString(
            name_bytes,
            name_bytes + 2,
            ctypes.cast(name_buffer, ctypes.c_wchar_p),
        )

        sd_buffer, acl_buffer, owner_sid, sid_allocations = (
            self._build_security_descriptor_buffers(descriptor)
        )

        handle = ctypes.c_void_p()
        transferred = False

        try:
            attributes = _ObjectAttributes(
                ctypes.sizeof(_ObjectAttributes),
                parent_handle,
                ctypes.pointer(unicode_name),
                self.OBJ_CASE_INSENSITIVE | self.OBJ_DONT_REPARSE,
                ctypes.cast(sd_buffer, ctypes.c_void_p),
                None,
            )

            io_status = _IoStatusBlock()

            with self._enable_restore_privilege():
                status = self._ntdll.NtCreateFile(
                    ctypes.byref(handle),
                    self.SYNCHRONIZE
                    | self.GENERIC_READ
                    | self.GENERIC_WRITE
                    | self.DELETE
                    | self.READ_CONTROL
                    | self.FILE_READ_ATTRIBUTES,
                    ctypes.byref(attributes),
                    ctypes.byref(io_status),
                    None,
                    self.FILE_ATTRIBUTE_NORMAL,
                    self.FILE_SHARE_NONE,
                    2,  # NT FILE_CREATE
                    self.FILE_NON_DIRECTORY_FILE
                    | self.FILE_SYNCHRONOUS_IO_NON_ALERT
                    | self.FILE_OPEN_REPARSE_POINT
                    | self.FILE_WRITE_THROUGH,
                    None,
                    0,
                )

            if status != 0:
                if (status & 0xFFFFFFFF) == 0xC0000035:
                    raise FileExistsError("payload record already exists")

                raise AclPolicyError(
                    f"payload file creation failed: "
                    f"NTSTATUS 0x{status & 0xFFFFFFFF:08X}",
                    native_status=status & 0xFFFFFFFF,
                )

            if not handle.value or io_status.information != 2:
                raise AclPolicyError("unexpected payload creation result")

            created = self.identity(handle)

            if (
                created.get("is_disk") is not True
                or created.get("is_directory") is not False
                or created.get("is_reparse") is not False
                or created.get("delete_pending") is not False
                or created.get("hard_link_count") != 1
                or not created.get("object_id")
            ):
                raise AclPolicyError("unsafe payload file identity")

            if self.descriptor(handle) != descriptor:
                raise AclPolicyError("payload file DACL mismatch")

            if (
                self.identity(parent_handle) != parent
                or self.descriptor(parent_handle)
                    != expected_parent_descriptor
            ):
                raise AclPolicyError("payload parent changed")

            transferred = True
            return handle, created["object_id"]

        finally:
            try:
                if handle.value and not transferred:
                    self.close_handle(handle)
            finally:
                for sid in reversed(sid_allocations):
                    self._kernel32.LocalFree(sid)

    _HYBRID_BOOTSTRAP_RECOVERY_ENABLED = False

    def create_hybrid_bootstrap_file(
        self,
        parent_handle,
        *,
        expected_parent_path,
        expected_parent_identity,
        configuration,
        authorization_receipt,
        target,
        descriptor,
    ):
        from copy import deepcopy
        from pathlib import PureWindowsPath

        from installer.hybrid_bootstrap_recovery import (
            recovery_file_descriptor,
            recovery_lock_path,
            recovery_record_path,
        )
        from installer.hybrid_msi_transaction import (
            require_verified_directory_scope,
        )
        from installer.hybrid_trusted_roots import verify_windows_roots
        from provisioning.native_trial_activation import (
            native_gate_enabled,
        )

        if not native_gate_enabled(
            "hybrid_journal_creation",
            self._HYBRID_BOOTSTRAP_RECOVERY_ENABLED,
        ):
            raise AclPolicyError(
                "Hybrid bootstrap recovery persistence is disabled"
            )
        expected_parent_path = str(
            PureWindowsPath(expected_parent_path)
        )
        if (
            expected_parent_path != configuration.program_data_root
            or target not in (
                recovery_record_path(
                    configuration, authorization_receipt.transaction_id
                ),
                recovery_lock_path(configuration),
            )
            or str(PureWindowsPath(target).parent)
                != expected_parent_path
            or descriptor != recovery_file_descriptor()
        ):
            raise AclPolicyError(
                "Hybrid bootstrap recovery target is not canonical"
            )
        if verify_windows_roots(
            configuration.program_files_root,
            configuration.program_data_root,
        ) != (
            configuration.program_files_root,
            configuration.program_data_root,
        ):
            raise AclPolicyError(
                "Hybrid bootstrap recovery roots are not canonical"
            )
        require_verified_directory_scope(
            authorization_receipt,
            network=configuration.network.name,
            program_files_root=configuration.program_files_root,
            program_data_root=configuration.program_data_root,
            target=str(
                configuration.storage.data_root / "state"
            ),
            operation="journal",
        )
        self.verify_exact_handle_path(
            parent_handle, expected_parent_path
        )
        parent_identity = self.identity(parent_handle)
        parent_descriptor = self.descriptor(parent_handle)
        if (
            parent_identity.get("object_id")
                != expected_parent_identity.get("object_id")
            or parent_identity.get("is_disk") is not True
            or parent_identity.get("is_directory") is not True
            or parent_identity.get("is_reparse") is not False
            or parent_identity.get("delete_pending") is not False
            or parent_identity.get("hard_link_count") != 1
        ):
            raise AclPolicyError(
                "Hybrid bootstrap persistence parent changed"
            )

        name = PureWindowsPath(target).name
        name_buffer = ctypes.create_unicode_buffer(name)
        name_bytes = len(name.encode("utf-16-le"))
        unicode_name = _UnicodeString(
            name_bytes,
            name_bytes + 2,
            ctypes.cast(name_buffer, ctypes.c_wchar_p),
        )
        sd_buffer, acl_buffer, owner_sid, sid_allocations = (
            self._build_security_descriptor_buffers(
                deepcopy(descriptor)
            )
        )
        handle = ctypes.c_void_p()
        transferred = False
        try:
            attributes = _ObjectAttributes(
                ctypes.sizeof(_ObjectAttributes),
                parent_handle,
                ctypes.pointer(unicode_name),
                self.OBJ_CASE_INSENSITIVE | self.OBJ_DONT_REPARSE,
                ctypes.cast(sd_buffer, ctypes.c_void_p),
                None,
            )
            io_status = _IoStatusBlock()
            status = self._ntdll.NtCreateFile(
                ctypes.byref(handle),
                self.SYNCHRONIZE
                | self.GENERIC_READ
                | self.GENERIC_WRITE
                | self.DELETE
                | self.READ_CONTROL
                | self.FILE_READ_ATTRIBUTES,
                ctypes.byref(attributes),
                ctypes.byref(io_status),
                None,
                self.FILE_ATTRIBUTE_NORMAL,
                self.FILE_SHARE_NONE,
                self.FILE_CREATE,
                self.FILE_NON_DIRECTORY_FILE
                | self.FILE_SYNCHRONOUS_IO_NON_ALERT
                | self.FILE_OPEN_REPARSE_POINT
                | self.FILE_WRITE_THROUGH,
                None,
                0,
            )
            if status != 0:
                status_code = status & 0xFFFFFFFF
                if status_code == 0xC0000035:
                    raise FileExistsError(
                        "bootstrap recovery record already exists"
                    )
                raise AclPolicyError(
                    "Hybrid bootstrap recovery creation failed "
                    f"with NTSTATUS 0x{status_code:08X}",
                    native_status=status_code,
                )
            if not handle.value or io_status.information != 2:
                raise AclPolicyError(
                    "Hybrid bootstrap recovery creation result is invalid"
                )
            identity = self.identity(handle)
            if (
                identity.get("is_disk") is not True
                or identity.get("is_directory") is not False
                or identity.get("is_reparse") is not False
                or identity.get("delete_pending") is not False
                or identity.get("hard_link_count") != 1
                or not identity.get("object_id")
                or self.descriptor(handle) != descriptor
            ):
                raise AclPolicyError(
                    "Hybrid bootstrap recovery file identity is unsafe"
                )
            self.verify_exact_handle_path(handle, target)
            if (
                self.identity(parent_handle) != parent_identity
                or self.descriptor(parent_handle) != parent_descriptor
            ):
                raise AclPolicyError(
                    "Hybrid bootstrap persistence parent changed"
                )
            transferred = True
            return handle, identity["object_id"]
        finally:
            try:
                if handle.value and not transferred:
                    self.close_handle(handle)
            finally:
                for sid in reversed(sid_allocations):
                    self._kernel32.LocalFree(sid)

    def append_hybrid_bootstrap_file(
        self,
        handle,
        *,
        expected_identity,
        expected_parent_identity,
        parent_handle,
        expected_parent_descriptor,
        descriptor,
        payload,
    ):
        from installer.hybrid_bootstrap_recovery import (
            _MAX_RECOVERY_BYTES,
            recovery_file_descriptor,
        )
        from provisioning.native_trial_activation import (
            native_gate_enabled,
        )

        if not native_gate_enabled(
            "hybrid_journal_persistence",
            self._HYBRID_BOOTSTRAP_RECOVERY_ENABLED,
        ):
            raise AclPolicyError(
                "Hybrid bootstrap recovery writes are disabled"
            )
        if (
            type(payload) is not bytes
            or not payload
            or self.file_size(handle) + len(payload) > _MAX_RECOVERY_BYTES
            or descriptor != recovery_file_descriptor()
            or type(expected_parent_descriptor) is not dict
            or self.identity(parent_handle) != expected_parent_identity
            or self.descriptor(parent_handle)
                != expected_parent_descriptor
        ):
            raise AclPolicyError(
                "Hybrid bootstrap recovery record size or ACL rejected"
            )
        identity = self.identity(handle)
        if (
            identity.get("object_id") != expected_identity
            or identity.get("is_disk") is not True
            or identity.get("is_directory") is not False
            or identity.get("is_reparse") is not False
            or identity.get("delete_pending") is not False
            or identity.get("hard_link_count") != 1
            or self.descriptor(handle) != descriptor
        ):
            raise AclPolicyError(
                "Hybrid bootstrap recovery file changed"
            )
        old_payload = self.read_file(handle)
        if not old_payload.endswith(b"\n") and old_payload:
            raise AclPolicyError(
                "Hybrid bootstrap recovery file has a partial record"
            )
        if not self._kernel32.SetFilePointerEx(
            handle, len(old_payload), None, 0
        ):
            raise self._last_error("SetFilePointerEx")
        total = 0
        while total < len(payload):
            part = payload[total:total + self._PAYLOAD_CHUNK_BYTES]
            buffer = ctypes.create_string_buffer(part)
            written = ctypes.c_uint32()
            if not self._kernel32.WriteFile(
                handle,
                buffer,
                len(part),
                ctypes.byref(written),
                None,
            ):
                raise self._last_error("WriteFile")
            if written.value <= 0 or written.value > len(part):
                raise AclPolicyError(
                    "Hybrid bootstrap recovery write made no progress"
                )
            total += int(written.value)
        if not self._kernel32.FlushFileBuffers(handle):
            raise self._last_error("FlushFileBuffers")
        actual = self.read_file(handle)
        if actual != old_payload + payload:
            raise AclPolicyError(
                "Hybrid bootstrap recovery readback mismatch"
            )
        if (
            self.identity(handle) != identity
            or self.descriptor(handle) != descriptor
            or self.identity(parent_handle) != expected_parent_identity
            or self.descriptor(parent_handle)
                != expected_parent_descriptor
        ):
            raise AclPolicyError(
                "Hybrid bootstrap recovery identity changed during write"
            )
        return total


    _HYBRID_JOURNAL_FILE_CREATION_ENABLED = False
    _HYBRID_ROLLBACK_LOCK_CREATION_ENABLED = False
    _HYBRID_ROLLBACK_JOURNAL_STAGING_CREATION_ENABLED = False

    _HYBRID_CONFIG_FILE_CREATION_ENABLED = False

    def create_hybrid_config_file(
        self,
        parent_handle,
        expected_parent_identity,
        expected_parent_descriptor,
        relative_name,
        descriptor,
        *,
        configuration,
        target,
        authorization_receipt,
    ):
        from pathlib import PureWindowsPath
        from installer.hybrid_config_record_policy import (
            authorize_config_record,
            build_native_config_record_descriptor,
        )

        if not native_gate_enabled("hybrid_config_persistence", self._HYBRID_CONFIG_FILE_CREATION_ENABLED):
            raise AclPolicyError(
                "Native configuration creation disabled"
            )

        policy = authorize_config_record(
            configuration,
            target,
            authorization_receipt=authorization_receipt,
        )

        if authorization_receipt.operation != "provision":
            raise AclPolicyError(
                "Configuration replacement requires verified maintenance"
            )

        if (
            descriptor != policy["descriptor"]
            or expected_parent_descriptor != policy["parent_descriptor"]
            or relative_name != policy["name"]
        ):
            raise AclPolicyError(
                "Configuration creation policy mismatch"
            )

        self.verify_exact_handle_path(
            parent_handle, policy["parent"]
        )

        builder = build_native_config_record_descriptor

        import re


        if not native_gate_enabled(

            "payload_creation",

            self._PAYLOAD_CREATION_ENABLED,

        ):

            raise AclPolicyError("native payload file creation is disabled")


        if (

            type(relative_name) is not str

            or not re.fullmatch(

                r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,179}",

                relative_name,

            )

            or relative_name.endswith(".")

            or relative_name.split(".")[0].upper() in {

                "CON", "PRN", "AUX", "NUL",

                "COM1", "COM2", "COM3", "COM4",

                "COM5", "COM6", "COM7", "COM8", "COM9",

                "LPT1", "LPT2", "LPT3", "LPT4",

                "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",

            }

        ):

            raise AclPolicyError("invalid payload filename")


        _native_acl_entries(expected_parent_descriptor)


        if not expected_parent_descriptor["aces"]:

            raise AclPolicyError("empty parent DACL rejected")


        parent = self.identity(parent_handle)


        if (

            not expected_parent_identity

            or parent.get("object_id") != expected_parent_identity

            or parent.get("is_disk") is not True

            or parent.get("is_directory") is not True

            or parent.get("is_reparse") is not False

            or parent.get("delete_pending") is not False

            or self.descriptor(parent_handle) != expected_parent_descriptor

        ):

            raise AclPolicyError("payload directory verification failed")


        _native_acl_entries(descriptor)


        if not descriptor["aces"]:

            raise AclPolicyError("empty payload file DACL rejected")


        name_buffer = ctypes.create_unicode_buffer(relative_name)

        name_bytes = len(relative_name.encode("utf-16-le"))


        unicode_name = _UnicodeString(

            name_bytes,

            name_bytes + 2,

            ctypes.cast(name_buffer, ctypes.c_wchar_p),

        )


        sd_buffer, acl_buffer, owner_sid, sid_allocations = (

            builder(configuration, target, descriptor, api=self, authorization_receipt=authorization_receipt)

        )


        handle = ctypes.c_void_p()

        transferred = False


        try:

            attributes = _ObjectAttributes(

                ctypes.sizeof(_ObjectAttributes),

                parent_handle,

                ctypes.pointer(unicode_name),

                self.OBJ_CASE_INSENSITIVE | self.OBJ_DONT_REPARSE,

                ctypes.cast(sd_buffer, ctypes.c_void_p),

                None,

            )


            io_status = _IoStatusBlock()


            with self._enable_restore_privilege():

                status = self._ntdll.NtCreateFile(

                    ctypes.byref(handle),

                    self.SYNCHRONIZE

                    | self.GENERIC_READ

                    | self.GENERIC_WRITE

                    | self.DELETE

                    | self.READ_CONTROL

                    | self.FILE_READ_ATTRIBUTES,

                    ctypes.byref(attributes),

                    ctypes.byref(io_status),

                    None,

                    self.FILE_ATTRIBUTE_NORMAL,

                    self.FILE_SHARE_NONE,

                    2,  # NT FILE_CREATE

                    self.FILE_NON_DIRECTORY_FILE

                    | self.FILE_SYNCHRONOUS_IO_NON_ALERT

                    | self.FILE_OPEN_REPARSE_POINT

                    | self.FILE_WRITE_THROUGH,

                    None,

                    0,

                )


            if status != 0:

                if (status & 0xFFFFFFFF) == 0xC0000035:

                    raise FileExistsError("payload record already exists")


                raise AclPolicyError(

                    f"payload file creation failed: "

                    f"NTSTATUS 0x{status & 0xFFFFFFFF:08X}",

                    native_status=status & 0xFFFFFFFF,

                )


            if not handle.value or io_status.information != 2:

                raise AclPolicyError("unexpected payload creation result")


            created = self.identity(handle)


            if (

                created.get("is_disk") is not True

                or created.get("is_directory") is not False

                or created.get("is_reparse") is not False

                or created.get("delete_pending") is not False

                or created.get("hard_link_count") != 1

                or not created.get("object_id")

            ):

                raise AclPolicyError("unsafe payload file identity")


            if self.descriptor(handle) != descriptor:

                raise AclPolicyError("payload file DACL mismatch")


            if (

                self.identity(parent_handle) != parent

                or self.descriptor(parent_handle)

                    != expected_parent_descriptor

            ):

                raise AclPolicyError("payload parent changed")


            self.verify_exact_handle_path(handle, target)
            self.verify_exact_handle_path(
                parent_handle, policy["parent"]
            )
            transferred = True

            return handle, created["object_id"]


        finally:

            try:

                if handle.value and not transferred:

                    self.close_handle(handle)

            finally:

                for sid in reversed(sid_allocations):

                    self._kernel32.LocalFree(sid)

    def create_hybrid_journal_file(
        self,
        parent_handle,
        expected_parent_identity,
        expected_parent_descriptor,
        relative_name,
        descriptor,
        *,
        configuration,
        target,
        authorization_receipt,
        transaction_lock_owner_proof=None,
    ):
        from pathlib import PureWindowsPath
        from installer.hybrid_journal_record_policy import (
            authorize_journal_record,
            authorize_journal_staging,
            journal_file_descriptor,
            build_native_journal_descriptor,
            build_native_journal_staging_descriptor,
        )

        from installer.hybrid_journal_bootstrap import build_journal_paths

        paths = build_journal_paths(configuration)
        transaction_lock_target = str(paths.lock)
        if (
            target == transaction_lock_target
            and (
                type(transaction_lock_owner_proof) is not bytes
                or not transaction_lock_owner_proof
            )
        ):
            raise AclPolicyError(
                "Transaction-bound lock owner proof is required"
            )
        if (
            target != transaction_lock_target
            and transaction_lock_owner_proof is not None
        ):
            raise AclPolicyError(
                "Transaction lock proof supplied for a non-lock target"
            )

        rollback_lock_target = (
            authorization_receipt.operation == "rollback"
            and target == transaction_lock_target
        )
        rollback_staging_target = (
            authorization_receipt.operation == "rollback"
            and target
            == (
                str(paths.journal)
                + "."
                + authorization_receipt.transaction_id
                + ".pending"
            )
        )
        if authorization_receipt.operation == "rollback":
            from provisioning.native_trial_activation import (
                require_active_hybrid_authorization,
            )
            require_active_hybrid_authorization(
                authorization_receipt,
                configuration,
                "rollback",
            )
        if rollback_lock_target:
            if not native_gate_enabled(
                "hybrid_rollback_lock_creation",
                self._HYBRID_ROLLBACK_LOCK_CREATION_ENABLED,
            ):
                raise AclPolicyError(
                    "Native rollback lock creation disabled"
                )
        elif rollback_staging_target:
            if not native_gate_enabled(
                "hybrid_rollback_journal_staging_creation",
                self._HYBRID_ROLLBACK_JOURNAL_STAGING_CREATION_ENABLED,
            ):
                raise AclPolicyError(
                    "Native rollback journal staging creation disabled"
                )
        else:
            if not native_gate_enabled(
                "hybrid_journal_creation",
                self._HYBRID_JOURNAL_FILE_CREATION_ENABLED,
            ):
                raise AclPolicyError("Native journal creation disabled")

        if (
            authorization_receipt.operation not in (
                "provision", "repair", "upgrade", "rollback",
            )
            or (
                authorization_receipt.operation == "rollback"
                and not (
                    rollback_lock_target or rollback_staging_target
                )
            )
        ):
            raise AclPolicyError("Journal creation operation rejected")

        if target.endswith(".pending"):
            policy = authorize_journal_staging(
                configuration,
                target,
                authorization_receipt=authorization_receipt,
            )
            builder = build_native_journal_staging_descriptor
        else:
            policy = authorize_journal_record(
                configuration,
                target,
                authorization_receipt=authorization_receipt,
            )
            builder = build_native_journal_descriptor

        if (
            descriptor != journal_file_descriptor()
            or expected_parent_descriptor != policy["parent_descriptor"]
            or relative_name != PureWindowsPath(target).name
        ):
            raise AclPolicyError("Journal creation policy mismatch")

        self.verify_exact_handle_path(
            parent_handle, policy["parent"]
        )

        import re

        if (
            not rollback_lock_target
            and not rollback_staging_target
            and not native_gate_enabled(
                "payload_creation",
                self._PAYLOAD_CREATION_ENABLED,
            )
        ):
            raise AclPolicyError("native payload file creation is disabled")

        if (
            type(relative_name) is not str
            or not re.fullmatch(
                r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,179}",
                relative_name,
            )
            or relative_name.endswith(".")
            or relative_name.split(".")[0].upper() in {
                "CON", "PRN", "AUX", "NUL",
                "COM1", "COM2", "COM3", "COM4",
                "COM5", "COM6", "COM7", "COM8", "COM9",
                "LPT1", "LPT2", "LPT3", "LPT4",
                "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
            }
        ):
            raise AclPolicyError("invalid payload filename")

        _native_acl_entries(expected_parent_descriptor)

        if not expected_parent_descriptor["aces"]:
            raise AclPolicyError("empty parent DACL rejected")

        parent = self.identity(parent_handle)

        if (
            not expected_parent_identity
            or parent.get("object_id") != expected_parent_identity
            or parent.get("is_disk") is not True
            or parent.get("is_directory") is not True
            or parent.get("is_reparse") is not False
            or parent.get("delete_pending") is not False
            or self.descriptor(parent_handle) != expected_parent_descriptor
        ):
            raise AclPolicyError("payload directory verification failed")

        _native_acl_entries(descriptor)

        if not descriptor["aces"]:
            raise AclPolicyError("empty payload file DACL rejected")

        name_buffer = ctypes.create_unicode_buffer(relative_name)
        name_bytes = len(relative_name.encode("utf-16-le"))

        unicode_name = _UnicodeString(
            name_bytes,
            name_bytes + 2,
            ctypes.cast(name_buffer, ctypes.c_wchar_p),
        )

        sd_buffer, acl_buffer, owner_sid, sid_allocations = (
            builder(configuration, target, descriptor, api=self, authorization_receipt=authorization_receipt)
        )

        ea_buffer = None
        ea_pointer = None
        ea_length = 0
        if transaction_lock_owner_proof is not None:
            ea_data = _encode_full_ea_information(
                _TRANSACTION_LOCK_OWNER_EA,
                transaction_lock_owner_proof,
            )
            ea_buffer = ctypes.create_string_buffer(
                ea_data, len(ea_data)
            )
            ea_pointer = ctypes.cast(ea_buffer, ctypes.c_void_p)
            ea_length = len(ea_data)

        handle = ctypes.c_void_p()
        transferred = False

        try:
            attributes = _ObjectAttributes(
                ctypes.sizeof(_ObjectAttributes),
                parent_handle,
                ctypes.pointer(unicode_name),
                self.OBJ_CASE_INSENSITIVE | self.OBJ_DONT_REPARSE,
                ctypes.cast(sd_buffer, ctypes.c_void_p),
                None,
            )

            io_status = _IoStatusBlock()

            with self._enable_restore_privilege():
                desired_access = (
                    self.SYNCHRONIZE
                    | self.GENERIC_READ
                    | self.GENERIC_WRITE
                    | self.DELETE
                    | self.READ_CONTROL
                    | self.FILE_READ_ATTRIBUTES
                )
                if transaction_lock_owner_proof is not None:
                    desired_access |= (
                        self.FILE_READ_EA | self.FILE_WRITE_EA
                    )
                status = self._ntdll.NtCreateFile(
                    ctypes.byref(handle),
                    desired_access,
                    ctypes.byref(attributes),
                    ctypes.byref(io_status),
                    None,
                    self.FILE_ATTRIBUTE_NORMAL,
                    self.FILE_SHARE_NONE,
                    2,  # NT FILE_CREATE
                    self.FILE_NON_DIRECTORY_FILE
                    | self.FILE_SYNCHRONOUS_IO_NON_ALERT
                    | self.FILE_OPEN_REPARSE_POINT
                    | self.FILE_WRITE_THROUGH,
                    ea_pointer,
                    ea_length,
                )

            if status != 0:
                if (status & 0xFFFFFFFF) == 0xC0000035:
                    raise FileExistsError("payload record already exists")

                raise AclPolicyError(
                    f"payload file creation failed: "
                    f"NTSTATUS 0x{status & 0xFFFFFFFF:08X}",
                    native_status=status & 0xFFFFFFFF,
                )

            if not handle.value or io_status.information != 2:
                raise AclPolicyError("unexpected payload creation result")

            created = self.identity(handle)

            if (
                created.get("is_disk") is not True
                or created.get("is_directory") is not False
                or created.get("is_reparse") is not False
                or created.get("delete_pending") is not False
                or created.get("hard_link_count") != 1
                or not created.get("object_id")
            ):
                raise AclPolicyError("unsafe payload file identity")

            if self.descriptor(handle) != descriptor:
                raise AclPolicyError("payload file DACL mismatch")

            if transaction_lock_owner_proof is not None:
                if not self._kernel32.FlushFileBuffers(handle):
                    raise self._last_error(
                        "FlushFileBuffers transaction lock EA"
                    )
                if (
                    self.read_transaction_lock_owner(handle)
                    != transaction_lock_owner_proof
                ):
                    raise AclPolicyError(
                        "Transaction lock owner proof was not persisted"
                    )

            if (
                self.identity(parent_handle) != parent
                or self.descriptor(parent_handle)
                    != expected_parent_descriptor
            ):
                raise AclPolicyError("payload parent changed")

            self.verify_exact_handle_path(handle, target)
            self.verify_exact_handle_path(
                parent_handle, policy["parent"]
            )
            transferred = True
            return handle, created["object_id"]

        finally:
            try:
                if handle.value and not transferred:
                    self.close_handle(handle)
            finally:
                for sid in reversed(sid_allocations):
                    self._kernel32.LocalFree(sid)




    def create_hybrid_credential_file(
        self,
        parent_handle,
        expected_parent_identity,
        expected_parent_descriptor,
        relative_name,
        descriptor,
        *,
        configuration,
        target,
        authorization_receipt,
    ):
        from pathlib import PureWindowsPath
        from installer.hybrid_credential_policy import (
            build_protected_credential_plan,
        )
        from installer.hybrid_native_credentials import (
            build_native_credential_descriptor,
            _NATIVE_HYBRID_CREDENTIALS_ENABLED,
        )
        from installer.hybrid_msi_transaction import (
            require_verified_directory_scope,
        )

        if not native_gate_enabled(
            "hybrid_credential_persistence",
            _NATIVE_HYBRID_CREDENTIALS_ENABLED,
        ):
            raise AclPolicyError("Hybrid credential creation disabled")

        plan = build_protected_credential_plan(configuration)

        if type(target) is not str or target not in plan:
            raise AclPolicyError("Unauthorized credential target")

        policy = plan[target]

        if (
            descriptor != policy["descriptor"]
            or expected_parent_descriptor != policy["parent_descriptor"]
            or relative_name != PureWindowsPath(target).name
        ):
            raise AclPolicyError("Credential policy mismatch")

        require_verified_directory_scope(
            authorization_receipt,
            network="testnet",
            program_files_root=configuration.program_files_root,
            program_data_root=configuration.program_data_root,
            target=policy["parent"],
            operation="directory",
        )

        if authorization_receipt.operation != "provision":
            raise AclPolicyError("Fresh provisioning required")

        self.verify_exact_handle_path(
            parent_handle, policy["parent"]
        )

        import re

        if not native_gate_enabled(
            "payload_creation",
            self._PAYLOAD_CREATION_ENABLED,
        ):
            raise AclPolicyError("native payload file creation is disabled")

        if (
            type(relative_name) is not str
            or not re.fullmatch(
                r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,179}",
                relative_name,
            )
            or relative_name.endswith(".")
            or relative_name.split(".")[0].upper() in {
                "CON", "PRN", "AUX", "NUL",
                "COM1", "COM2", "COM3", "COM4",
                "COM5", "COM6", "COM7", "COM8", "COM9",
                "LPT1", "LPT2", "LPT3", "LPT4",
                "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
            }
        ):
            raise AclPolicyError("invalid payload filename")

        _native_acl_entries(expected_parent_descriptor)

        if not expected_parent_descriptor["aces"]:
            raise AclPolicyError("empty parent DACL rejected")

        parent = self.identity(parent_handle)

        if (
            not expected_parent_identity
            or parent.get("object_id") != expected_parent_identity
            or parent.get("is_disk") is not True
            or parent.get("is_directory") is not True
            or parent.get("is_reparse") is not False
            or parent.get("delete_pending") is not False
            or self.descriptor(parent_handle) != expected_parent_descriptor
        ):
            raise AclPolicyError("payload directory verification failed")

        _native_acl_entries(descriptor)

        if not descriptor["aces"]:
            raise AclPolicyError("empty payload file DACL rejected")

        name_buffer = ctypes.create_unicode_buffer(relative_name)
        name_bytes = len(relative_name.encode("utf-16-le"))

        unicode_name = _UnicodeString(
            name_bytes,
            name_bytes + 2,
            ctypes.cast(name_buffer, ctypes.c_wchar_p),
        )

        sd_buffer, acl_buffer, owner_sid, sid_allocations = (
            build_native_credential_descriptor(configuration, target, descriptor, api=self)
        )

        handle = ctypes.c_void_p()
        transferred = False

        try:
            attributes = _ObjectAttributes(
                ctypes.sizeof(_ObjectAttributes),
                parent_handle,
                ctypes.pointer(unicode_name),
                self.OBJ_CASE_INSENSITIVE | self.OBJ_DONT_REPARSE,
                ctypes.cast(sd_buffer, ctypes.c_void_p),
                None,
            )

            io_status = _IoStatusBlock()

            with self._enable_restore_privilege():
                status = self._ntdll.NtCreateFile(
                    ctypes.byref(handle),
                    self.SYNCHRONIZE
                    | self.GENERIC_READ
                    | self.GENERIC_WRITE
                    | self.DELETE
                    | self.READ_CONTROL
                    | self.FILE_READ_ATTRIBUTES,
                    ctypes.byref(attributes),
                    ctypes.byref(io_status),
                    None,
                    self.FILE_ATTRIBUTE_NORMAL,
                    self.FILE_SHARE_NONE,
                    2,  # NT FILE_CREATE
                    self.FILE_NON_DIRECTORY_FILE
                    | self.FILE_SYNCHRONOUS_IO_NON_ALERT
                    | self.FILE_OPEN_REPARSE_POINT
                    | self.FILE_WRITE_THROUGH,
                    None,
                    0,
                )

            if status != 0:
                if (status & 0xFFFFFFFF) == 0xC0000035:
                    raise FileExistsError("payload record already exists")

                raise AclPolicyError(
                    f"payload file creation failed: "
                    f"NTSTATUS 0x{status & 0xFFFFFFFF:08X}",
                    native_status=status & 0xFFFFFFFF,
                )

            if not handle.value or io_status.information != 2:
                raise AclPolicyError("unexpected payload creation result")

            created = self.identity(handle)

            if (
                created.get("is_disk") is not True
                or created.get("is_directory") is not False
                or created.get("is_reparse") is not False
                or created.get("delete_pending") is not False
                or created.get("hard_link_count") != 1
                or not created.get("object_id")
            ):
                raise AclPolicyError("unsafe payload file identity")

            if self.descriptor(handle) != descriptor:
                raise AclPolicyError("payload file DACL mismatch")

            if (
                self.identity(parent_handle) != parent
                or self.descriptor(parent_handle)
                    != expected_parent_descriptor
            ):
                raise AclPolicyError("payload parent changed")

            self.verify_exact_handle_path(handle, target)
            self.verify_exact_handle_path(
                parent_handle, policy["parent"]
            )

            transferred = True
            return handle, created["object_id"]

        finally:
            try:
                if handle.value and not transferred:
                    self.close_handle(handle)
            finally:
                for sid in reversed(sid_allocations):
                    self._kernel32.LocalFree(sid)




    def write_verified_payload(
        self,
        handle,
        expected_identity,
        descriptor,
        payload,
        expected_sha256,
    ):
        import hashlib
        import re

        if not native_gate_enabled(
            "payload_mutation",
            self._PAYLOAD_MUTATION_ENABLED,
        ):
            raise AclPolicyError("native payload writes disabled")

        if (
            type(payload) is not bytes
            or len(payload) > self._PAYLOAD_MAX_BYTES
            or type(expected_sha256) is not str
            or not re.fullmatch(
                r"[0-9a-fA-F]{64}", expected_sha256
            )
        ):
            raise AclPolicyError("invalid payload input")

        expected_sha256 = expected_sha256.lower()

        if hashlib.sha256(payload).hexdigest() != expected_sha256:
            raise AclPolicyError("source payload digest mismatch")

        self.verify_password_file_handle(
            handle, expected_identity, descriptor
        )

        if not self._kernel32.SetFilePointerEx(handle, 0, None, 0):
            raise self._last_error("SetFilePointerEx")

        probe = ctypes.create_string_buffer(1)
        received = ctypes.c_uint32()

        if not self._kernel32.ReadFile(
            handle, probe, 1,
            ctypes.byref(received), None
        ):
            raise self._last_error("ReadFile")

        if received.value != 0:
            raise AclPolicyError("payload overwrite prohibited")

        if not self._kernel32.SetFilePointerEx(handle, 0, None, 0):
            raise self._last_error("SetFilePointerEx")

        total = 0

        while total < len(payload):
            chunk = payload[
                total:total + self._PAYLOAD_CHUNK_BYTES
            ]

            buffer = ctypes.create_string_buffer(chunk)
            written = ctypes.c_uint32()

            if not self._kernel32.WriteFile(
                handle, buffer, len(chunk),
                ctypes.byref(written), None
            ):
                raise self._last_error("WriteFile")

            count = int(written.value)

            if count <= 0 or count > len(chunk):
                raise AclPolicyError("invalid payload write length")

            total += count

        if not self._kernel32.FlushFileBuffers(handle):
            raise self._last_error("FlushFileBuffers")

        self.verify_payload_digest(
            handle,
            expected_identity,
            descriptor,
            len(payload),
            expected_sha256,
        )

        return total

    def append_verified_payload(
        self,
        handle,
        expected_identity,
        descriptor,
        payload,
        expected_sha256,
    ):
        import hashlib
        import re

        if not native_gate_enabled(
            "payload_mutation",
            self._PAYLOAD_MUTATION_ENABLED,
        ):
            raise AclPolicyError("native payload writes disabled")

        if (
            type(payload) is not bytes
            or len(payload) > self._PAYLOAD_MAX_BYTES
            or type(expected_sha256) is not str
            or not re.fullmatch(
                r"[0-9a-fA-F]{64}", expected_sha256
            )
        ):
            raise AclPolicyError("invalid payload input")

        expected_sha256 = expected_sha256.lower()
        if hashlib.sha256(payload).hexdigest() != expected_sha256:
            raise AclPolicyError("source payload digest mismatch")

        self.verify_password_file_handle(
            handle, expected_identity, descriptor
        )
        existing = self.read_file(handle)
        if (
            not existing
            or len(existing) >= len(payload)
            or not payload.startswith(existing)
        ):
            raise AclPolicyError(
                "existing payload is not an exact incomplete prefix"
            )
        if not self._kernel32.SetFilePointerEx(
            handle, len(existing), None, 0
        ):
            raise self._last_error("SetFilePointerEx")

        total = len(existing)
        while total < len(payload):
            chunk = payload[
                total:total + self._PAYLOAD_CHUNK_BYTES
            ]
            buffer = ctypes.create_string_buffer(chunk)
            written = ctypes.c_uint32()
            if not self._kernel32.WriteFile(
                handle, buffer, len(chunk),
                ctypes.byref(written), None
            ):
                raise self._last_error("WriteFile")
            count = int(written.value)
            if count <= 0 or count > len(chunk):
                raise AclPolicyError("invalid payload write length")
            total += count

        if not self._kernel32.FlushFileBuffers(handle):
            raise self._last_error("FlushFileBuffers")
        self.verify_payload_digest(
            handle,
            expected_identity,
            descriptor,
            len(payload),
            expected_sha256,
        )
        return total - len(existing)

    def verify_payload_digest(
        self,
        handle,
        expected_identity,
        descriptor,
        expected_size,
        expected_sha256,
    ):
        import hashlib
        import re

        if (
            type(expected_size) is not int
            or not 0 <= expected_size <= self._PAYLOAD_MAX_BYTES
            or type(expected_sha256) is not str
            or not re.fullmatch(
                r"[0-9a-fA-F]{64}", expected_sha256
            )
        ):
            raise AclPolicyError("invalid payload verification input")

        self.verify_password_file_handle(
            handle, expected_identity, descriptor
        )

        if not self._kernel32.SetFilePointerEx(handle, 0, None, 0):
            raise self._last_error("SetFilePointerEx")

        digest = hashlib.sha256()
        total = 0

        buffer = ctypes.create_string_buffer(
            self._PAYLOAD_CHUNK_BYTES
        )

        while True:
            received = ctypes.c_uint32()

            if not self._kernel32.ReadFile(
                handle, buffer, len(buffer),
                ctypes.byref(received), None
            ):
                raise self._last_error("ReadFile")

            count = int(received.value)

            if count == 0:
                break

            if count > len(buffer):
                raise AclPolicyError("invalid payload read length")

            total += count

            if total > expected_size:
                raise AclPolicyError("payload exceeds expected size")

            digest.update(buffer.raw[:count])

        if (
            total != expected_size
            or digest.hexdigest() != expected_sha256.lower()
        ):
            raise AclPolicyError("payload readback mismatch")

        self.verify_password_file_handle(
            handle, expected_identity, descriptor
        )

        return True

    def inspect_authenticated_payload(
        self,
        parent_handle,
        *,
        expected_parent_identity,
        expected_parent_descriptor,
        relative_name,
        file_descriptor,
        staging=False,
    ):
        import hashlib
        import re

        if not native_gate_enabled(
            "payload_migration",
            self._PAYLOAD_MIGRATION_ENABLED,
        ):
            raise AclPolicyError("authenticated payload migration is disabled")
        if (
            type(relative_name) is not str
            or not re.fullmatch(
                r"(?:[A-Za-z0-9_][A-Za-z0-9_.-]{0,179}|"
                r"\.vaqyron-migrate-[0-9a-f]{32})",
                relative_name,
            )
        ):
            raise AclPolicyError("invalid migration inspection name")
        parent_before = self.identity(parent_handle)
        if (
            parent_before.get("object_id") != expected_parent_identity
            or parent_before.get("is_disk") is not True
            or parent_before.get("is_directory") is not True
            or parent_before.get("is_reparse") is not False
            or parent_before.get("delete_pending") is not False
            or parent_before.get("hard_link_count") != 1
            or self.descriptor(parent_handle) != expected_parent_descriptor
        ):
            raise AclPolicyError("migration inspection parent changed")
        name_buffer = ctypes.create_unicode_buffer(relative_name)
        name_bytes = len(relative_name.encode("utf-16-le"))
        unicode_name = _UnicodeString(
            name_bytes,
            name_bytes + 2,
            ctypes.cast(name_buffer, ctypes.c_wchar_p),
        )
        attributes = _ObjectAttributes(
            ctypes.sizeof(_ObjectAttributes),
            parent_handle,
            ctypes.pointer(unicode_name),
            self.OBJ_CASE_INSENSITIVE | self.OBJ_DONT_REPARSE,
            None,
            None,
        )
        handle = ctypes.c_void_p()
        io_status = _IoStatusBlock()
        status = self._ntdll.NtCreateFile(
            ctypes.byref(handle),
            self.SYNCHRONIZE
            | self.GENERIC_READ
            | self.READ_CONTROL
            | self.FILE_READ_ATTRIBUTES,
            ctypes.byref(attributes),
            ctypes.byref(io_status),
            None,
            0,
            self.FILE_SHARE_NONE,
            1,
            self.FILE_NON_DIRECTORY_FILE
            | self.FILE_SYNCHRONOUS_IO_NON_ALERT
            | self.FILE_OPEN_REPARSE_POINT,
            None,
            0,
        )
        if (status & 0xFFFFFFFF) == 0xC0000034:
            return None
        if status != 0 or not handle.value or io_status.information != 1:
            raise AclPolicyError(
                "migration inspection open failed: "
                f"NTSTATUS 0x{status & 0xFFFFFFFF:08X}"
            )
        try:
            identity = self.identity(handle)
            if (
                identity.get("is_disk") is not True
                or identity.get("is_directory") is not False
                or identity.get("is_reparse") is not False
                or identity.get("delete_pending") is not False
                or identity.get("hard_link_count") != 1
                or self.descriptor(handle) != file_descriptor
            ):
                raise AclPolicyError("migration object identity or ACL mismatch")
            size = self.file_size(handle)
            if size > self._PAYLOAD_MAX_BYTES:
                raise AclPolicyError("migration object exceeds size limit")
            data = self.read_file(handle)
            after = self.identity(handle)
            if (
                after != identity
                or len(data) != size
                or self.descriptor(handle) != file_descriptor
                or self.identity(parent_handle) != parent_before
                or self.descriptor(parent_handle) != expected_parent_descriptor
            ):
                raise AclPolicyError("migration object changed during inspection")
            return {
                "identity": identity["object_id"],
                "size": size,
                "sha256": hashlib.sha256(data).hexdigest().upper(),
                "descriptor": file_descriptor,
                "parent_identity": parent_before["object_id"],
                "parent_descriptor": expected_parent_descriptor,
                "state": "staging" if staging else "present",
            }
        finally:
            self.close_handle(handle)

    def stage_authenticated_payload(
        self,
        parent_handle,
        *,
        expected_parent_identity,
        expected_parent_descriptor,
        staging_name,
        payload,
        expected_sha256,
        file_descriptor,
        hybrid_config_scope=None,
    ):
        import hashlib
        import re

        if not native_gate_enabled(
            "payload_migration",
            self._PAYLOAD_MIGRATION_ENABLED,
        ):
            raise AclPolicyError("authenticated payload migration is disabled")
        if (
            type(staging_name) is not str
            or not re.fullmatch(r"\.vaqyron-migrate-[0-9a-f]{32}", staging_name)
            or type(payload) is not bytes
            or not payload
            or len(payload) > self._PAYLOAD_MAX_BYTES
            or type(expected_sha256) is not str
            or not re.fullmatch(r"[0-9A-F]{64}", expected_sha256)
            or hashlib.sha256(payload).hexdigest().upper() != expected_sha256
        ):
            raise AclPolicyError("invalid authenticated migration payload")
        parent_before = self.identity(parent_handle)
        if (
            parent_before.get("object_id") != expected_parent_identity
            or parent_before.get("is_disk") is not True
            or parent_before.get("is_directory") is not True
            or parent_before.get("is_reparse") is not False
            or parent_before.get("delete_pending") is not False
            or parent_before.get("hard_link_count") != 1
            or self.descriptor(parent_handle) != expected_parent_descriptor
        ):
            raise AclPolicyError("migration parent identity or ACL mismatch")
        _native_acl_entries(file_descriptor)

        if hybrid_config_scope is None:
            buffers = self._build_security_descriptor_buffers(file_descriptor)
        else:
            configuration, target, receipt = hybrid_config_scope
            from installer.hybrid_config_record_policy import (
                authorize_config_record,
                build_native_config_record_descriptor,
            )

            policy = authorize_config_record(
                configuration, target, authorization_receipt=receipt,
            )
            if (
                (
                    receipt.operation not in {"repair", "upgrade", "rollback"}
                    and not (receipt.operation == "provision" and receipt.durable)
                )
                or expected_parent_descriptor != policy["parent_descriptor"]
            ):
                raise AclPolicyError("Invalid configuration staging scope")
            self.verify_exact_handle_path(parent_handle, policy["parent"])
            buffers = build_native_config_record_descriptor(
                configuration, target, file_descriptor, api=self,
                authorization_receipt=receipt,
            )

        sd_buffer, acl_buffer, owner_sid, sid_allocations = buffers
        name_buffer = ctypes.create_unicode_buffer(staging_name)
        name_bytes = len(staging_name.encode("utf-16-le"))
        unicode_name = _UnicodeString(
            name_bytes,
            name_bytes + 2,
            ctypes.cast(name_buffer, ctypes.c_wchar_p),
        )
        attributes = _ObjectAttributes(
            ctypes.sizeof(_ObjectAttributes),
            parent_handle,
            ctypes.pointer(unicode_name),
            self.OBJ_CASE_INSENSITIVE | self.OBJ_DONT_REPARSE,
            ctypes.cast(sd_buffer, ctypes.c_void_p),
            None,
        )
        handle = ctypes.c_void_p()
        io_status = _IoStatusBlock()
        try:
            with self._enable_restore_privilege():
                status = self._ntdll.NtCreateFile(
                    ctypes.byref(handle),
                    self.SYNCHRONIZE
                    | self.GENERIC_READ
                    | self.GENERIC_WRITE
                    | self.DELETE
                    | self.READ_CONTROL
                    | self.FILE_READ_ATTRIBUTES,
                    ctypes.byref(attributes),
                    ctypes.byref(io_status),
                    None,
                    self.FILE_ATTRIBUTE_NORMAL,
                    self.FILE_SHARE_NONE,
                    self.FILE_CREATE,
                    self.FILE_NON_DIRECTORY_FILE
                    | self.FILE_SYNCHRONOUS_IO_NON_ALERT
                    | self.FILE_OPEN_REPARSE_POINT
                    | self.FILE_WRITE_THROUGH,
                    None,
                    0,
                )
            if status != 0:
                raise AclPolicyError(
                    "migration staging creation failed: "
                    f"NTSTATUS 0x{status & 0xFFFFFFFF:08X}"
                )
            identity = self.identity(handle)
            if (
                io_status.information != 2
                or identity.get("is_disk") is not True
                or identity.get("is_directory") is not False
                or identity.get("is_reparse") is not False
                or identity.get("delete_pending") is not False
                or identity.get("hard_link_count") != 1
                or self.descriptor(handle) != file_descriptor
                or self.file_size(handle) != 0
            ):
                raise AclPolicyError("unsafe migration staging identity")
            total = 0
            while total < len(payload):
                chunk = payload[total:total + self._PAYLOAD_CHUNK_BYTES]
                buffer = ctypes.create_string_buffer(chunk)
                written = ctypes.c_uint32()
                if not self._kernel32.WriteFile(
                    handle, buffer, len(chunk), ctypes.byref(written), None
                ):
                    raise self._last_error("WriteFile")
                if written.value <= 0 or written.value > len(chunk):
                    raise AclPolicyError("invalid migration staging write")
                total += int(written.value)
            if not self._kernel32.FlushFileBuffers(handle):
                raise self._last_error("FlushFileBuffers")
            if self.verify_payload_digest(
                handle,
                identity["object_id"],
                file_descriptor,
                len(payload),
                expected_sha256,
            ) is not True:
                raise AclPolicyError("migration staging readback failed")
            if (
                self.identity(parent_handle) != parent_before
                or self.descriptor(parent_handle) != expected_parent_descriptor
            ):
                raise AclPolicyError("migration parent changed during staging")
            return {
                "name": staging_name,
                "identity": identity["object_id"],
                "size": len(payload),
                "sha256": expected_sha256,
            }
        finally:
            if handle.value:
                self.close_handle(handle)
            for sid in reversed(sid_allocations):
                self._kernel32.LocalFree(sid)

    def replace_authenticated_payload(
        self,
        parent_handle,
        *,
        expected_parent_identity,
        expected_parent_descriptor,
        destination_name,
        expected_old_identity,
        expected_old_sha256,
        expected_old_size,
        staging_name,
        expected_staging_identity,
        expected_new_sha256,
        expected_new_size,
        file_descriptor,
    ):
        import re

        if not native_gate_enabled(
            "payload_migration",
            self._PAYLOAD_MIGRATION_ENABLED,
        ):
            raise AclPolicyError("authenticated payload migration is disabled")
        if (
            type(destination_name) is not str
            or not re.fullmatch(
                r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,179}",
                destination_name,
            )
            or type(staging_name) is not str
            or not re.fullmatch(
                r"\.vaqyron-migrate-[0-9a-f]{32}", staging_name
            )
        ):
            raise AclPolicyError("invalid migration target name")
        parent_before = self.identity(parent_handle)
        if (
            parent_before.get("object_id") != expected_parent_identity
            or parent_before.get("is_disk") is not True
            or parent_before.get("is_directory") is not True
            or parent_before.get("is_reparse") is not False
            or parent_before.get("delete_pending") is not False
            or parent_before.get("hard_link_count") != 1
            or self.descriptor(parent_handle) != expected_parent_descriptor
        ):
            raise AclPolicyError("migration parent identity or ACL mismatch")

        def open_relative(name, access, share):
            name_buffer = ctypes.create_unicode_buffer(name)
            name_bytes = len(name.encode("utf-16-le"))
            unicode_name = _UnicodeString(
                name_bytes,
                name_bytes + 2,
                ctypes.cast(name_buffer, ctypes.c_wchar_p),
            )
            attributes = _ObjectAttributes(
                ctypes.sizeof(_ObjectAttributes),
                parent_handle,
                ctypes.pointer(unicode_name),
                self.OBJ_CASE_INSENSITIVE | self.OBJ_DONT_REPARSE,
                None,
                None,
            )
            opened = ctypes.c_void_p()
            io_status = _IoStatusBlock()
            status = self._ntdll.NtCreateFile(
                ctypes.byref(opened),
                access,
                ctypes.byref(attributes),
                ctypes.byref(io_status),
                None,
                0,
                share,
                1,
                self.FILE_NON_DIRECTORY_FILE
                | self.FILE_SYNCHRONOUS_IO_NON_ALERT
                | self.FILE_OPEN_REPARSE_POINT,
                None,
                0,
            )
            if status != 0 or not opened.value or io_status.information != 1:
                raise AclPolicyError(
                    "migration object open failed: "
                    f"NTSTATUS 0x{status & 0xFFFFFFFF:08X}"
                )
            return opened

        old_handle = None
        staging_handle = None
        rename_parent_handle = None
        try:
            old_handle = open_relative(
                destination_name,
                self.SYNCHRONIZE
                | self.GENERIC_READ
                | self.DELETE
                | self.READ_CONTROL
                | self.FILE_READ_ATTRIBUTES,
                self.FILE_SHARE_READ | self.FILE_SHARE_DELETE,
            )
            old_identity = self.identity(old_handle)
            if (
                old_identity.get("object_id") != expected_old_identity
                or old_identity.get("is_disk") is not True
                or old_identity.get("is_directory") is not False
                or old_identity.get("is_reparse") is not False
                or old_identity.get("delete_pending") is not False
                or old_identity.get("hard_link_count") != 1
                or self.descriptor(old_handle) != file_descriptor
                or self.file_size(old_handle) != expected_old_size
                or self.verify_payload_digest(
                    old_handle,
                    expected_old_identity,
                    file_descriptor,
                    expected_old_size,
                    expected_old_sha256,
                ) is not True
            ):
                raise AclPolicyError("old migration destination changed")
            staging_handle = open_relative(
                staging_name,
                self.SYNCHRONIZE
                | self.GENERIC_READ
                | self.DELETE
                | self.READ_CONTROL
                | self.FILE_READ_ATTRIBUTES,
                self.FILE_SHARE_NONE,
            )
            staging_identity = self.identity(staging_handle)
            if (
                staging_identity.get("object_id") != expected_staging_identity
                or staging_identity.get("is_disk") is not True
                or staging_identity.get("is_directory") is not False
                or staging_identity.get("is_reparse") is not False
                or staging_identity.get("delete_pending") is not False
                or staging_identity.get("hard_link_count") != 1
                or self.descriptor(staging_handle) != file_descriptor
                or self.file_size(staging_handle) != expected_new_size
                or self.verify_payload_digest(
                    staging_handle,
                    expected_staging_identity,
                    file_descriptor,
                    expected_new_size,
                    expected_new_sha256,
                ) is not True
            ):
                raise AclPolicyError("migration staging object changed")
            if self.identity(old_handle) != old_identity:
                raise AclPolicyError("old destination identity changed")

            class _RenameInfo(ctypes.Structure):
                _fields_ = (
                    ("flags", ctypes.c_uint32),
                    ("root_directory", ctypes.c_void_p),
                    ("file_name_length", ctypes.c_uint32),
                    ("file_name", ctypes.c_wchar * 1),
                )

            from pathlib import PureWindowsPath
            native_parent = self.final_handle_path(parent_handle)
            if not native_parent.startswith("\\\\?\\"):
                raise AclPolicyError("invalid migration parent namespace")
            parent_path = native_parent[4:]
            self.verify_exact_handle_path(parent_handle, parent_path)
            rename_parent_handle = self.open_handle(
                parent_path,
                self.GENERIC_READ
                | self.GENERIC_WRITE
                | self.READ_CONTROL
                | self.FILE_READ_ATTRIBUTES,
                share_mode=self.FILE_SHARE_READ_WRITE,
            )
            if (
                self.identity(rename_parent_handle) != parent_before
                or self.descriptor(rename_parent_handle)
                    != expected_parent_descriptor
            ):
                raise AclPolicyError(
                    "migration rename parent identity changed"
                )
            self.verify_exact_handle_path(
                rename_parent_handle, parent_path
            )
            destination_path = str(PureWindowsPath(parent_path) / destination_name)
            self.verify_exact_handle_path(old_handle, destination_path)
            self.verify_exact_handle_path(staging_handle, str(PureWindowsPath(parent_path) / staging_name))
            encoded = destination_path.encode("utf-16-le")
            offset = _RenameInfo.file_name.offset
            buffer = ctypes.create_string_buffer(max(ctypes.sizeof(_RenameInfo), offset + len(encoded) + 2))
            info = ctypes.cast(buffer, ctypes.POINTER(_RenameInfo)).contents
            info.flags = 0x01 | 0x02
            info.root_directory = None
            info.file_name_length = len(encoded)
            ctypes.memmove(ctypes.addressof(info) + offset, encoded, len(encoded))
            if not self._kernel32.SetFileInformationByHandle(
                staging_handle,
                22,  # FileRenameInfoEx
                buffer,
                len(buffer),
            ):
                raise self._last_error("SetFileInformationByHandle")
            if (
                self.identity(parent_handle) != parent_before
                or self.identity(rename_parent_handle) != parent_before
                or self.descriptor(parent_handle) != expected_parent_descriptor
                or self.descriptor(rename_parent_handle)
                    != expected_parent_descriptor
            ):
                raise AclPolicyError("migration parent changed during replace")
            self.verify_exact_handle_path(staging_handle, destination_path)
            self.verify_exact_handle_path(parent_handle, parent_path)
            self.verify_exact_handle_path(
                rename_parent_handle, parent_path
            )
            new_identity = self.identity(staging_handle)
            if (
                new_identity.get("object_id") != expected_staging_identity
                or new_identity.get("is_reparse") is not False
                or new_identity.get("is_directory") is not False
                or new_identity.get("hard_link_count") != 1
                or self.descriptor(staging_handle) != file_descriptor
                or self.file_size(staging_handle) != expected_new_size
                or self.verify_payload_digest(
                    staging_handle,
                    expected_staging_identity,
                    file_descriptor,
                    expected_new_size,
                    expected_new_sha256,
                ) is not True
            ):
                raise AclPolicyError("renamed migration payload did not verify")
            return {
                "identity": new_identity["object_id"],
                "size": expected_new_size,
                "sha256": expected_new_sha256,
            }
        finally:
            if staging_handle is not None:
                self.close_handle(staging_handle)
            if old_handle is not None:
                self.close_handle(old_handle)
            if rename_parent_handle is not None:
                self.close_handle(rename_parent_handle)

    def create_protected_password_file(
        self,
        parent_handle,
        expected_parent_identity,
        expected_parent_descriptor,
        relative_name,
        descriptor,
    ):
        import re

        if not native_gate_enabled(
            "password_file_creation",
            self._PASSWORD_FILE_CREATION_ENABLED,
        ):
            raise AclPolicyError("native password file creation is disabled")

        if not isinstance(relative_name, str) or not re.fullmatch(
            r"vaqyron-[0-9a-f]{32}[.]json", relative_name
        ):
            raise AclPolicyError("invalid password record filename")

        parent = self.identity(parent_handle)

        if (
            not expected_parent_identity
            or parent.get("object_id") != expected_parent_identity
            or parent.get("is_disk") is not True
            or parent.get("is_directory") is not True
            or parent.get("is_reparse") is not False
            or parent.get("delete_pending") is not False
            or self.descriptor(parent_handle) != expected_parent_descriptor
        ):
            raise AclPolicyError("password directory verification failed")

        _native_acl_entries(descriptor)

        if not descriptor["aces"]:
            raise AclPolicyError("empty password file DACL rejected")

        name_buffer = ctypes.create_unicode_buffer(relative_name)
        name_bytes = len(relative_name.encode("utf-16-le"))

        unicode_name = _UnicodeString(
            name_bytes,
            name_bytes + 2,
            ctypes.cast(name_buffer, ctypes.c_wchar_p),
        )

        sd_buffer, acl_buffer, owner_sid, sid_allocations = (
            self._build_security_descriptor_buffers(descriptor)
        )

        handle = ctypes.c_void_p()
        transferred = False

        try:
            attributes = _ObjectAttributes(
                ctypes.sizeof(_ObjectAttributes),
                parent_handle,
                ctypes.pointer(unicode_name),
                self.OBJ_CASE_INSENSITIVE | self.OBJ_DONT_REPARSE,
                ctypes.cast(sd_buffer, ctypes.c_void_p),
                None,
            )

            io_status = _IoStatusBlock()

            with self._enable_restore_privilege():
                status = self._ntdll.NtCreateFile(
                    ctypes.byref(handle),
                    self.SYNCHRONIZE
                    | self.GENERIC_READ
                    | self.GENERIC_WRITE
                    | self.DELETE
                    | self.READ_CONTROL
                    | self.FILE_READ_ATTRIBUTES,
                    ctypes.byref(attributes),
                    ctypes.byref(io_status),
                    None,
                    self.FILE_ATTRIBUTE_NORMAL,
                    self.FILE_SHARE_NONE,
                    2,  # NT FILE_CREATE
                    self.FILE_NON_DIRECTORY_FILE
                    | self.FILE_SYNCHRONOUS_IO_NON_ALERT
                    | self.FILE_OPEN_REPARSE_POINT
                    | self.FILE_WRITE_THROUGH,
                    None,
                    0,
                )

            if status != 0:
                status_code = status & 0xFFFFFFFF
                if status_code == 0xC0000035:
                    raise FileExistsError("password record already exists")

                raise AclPolicyError(
                    f"password file creation failed: "
                    f"NTSTATUS 0x{status_code:08X}",
                    native_status=status_code,
                )

            if not handle.value or io_status.information != 2:
                raise AclPolicyError("unexpected password creation result")

            created = self.identity(handle)

            if (
                created.get("is_disk") is not True
                or created.get("is_directory") is not False
                or created.get("is_reparse") is not False
                or created.get("delete_pending") is not False
                or created.get("hard_link_count") != 1
                or not created.get("object_id")
            ):
                raise AclPolicyError("unsafe password file identity")

            if self.descriptor(handle) != descriptor:
                raise AclPolicyError("password file DACL mismatch")

            transferred = True
            return handle, created["object_id"]

        finally:
            try:
                if handle.value and not transferred:
                    self.close_handle(handle)
            finally:
                for sid in reversed(sid_allocations):
                    self._kernel32.LocalFree(sid)

    def create_protected_file(
        self,
        path: str,
        descriptor: dict,
        expected_parent_identity,
    ):
        parent = str(PureWindowsPath(path).parent)
        relative_name = _canonical_relative_credential_name(
            str(PureWindowsPath(path).name)
        )
        parent_handle = self.open_handle(
            parent,
            self.FILE_READ_ATTRIBUTES | self.READ_CONTROL,
        )
        sd_buffer = acl_buffer = owner_sid = sid_allocations = None
        created_handle = None
        try:
            parent_identity = self.identity(parent_handle)
            if (
                parent_identity["is_reparse"] is not False
                or parent_identity["is_directory"] is not True
                or parent_identity.get("delete_pending") is not False
                or parent_identity["object_id"] != expected_parent_identity
            ):
                raise AclPolicyError("credential parent identity mismatch")
            (
                sd_buffer,
                acl_buffer,
                owner_sid,
                sid_allocations,
            ) = self._build_security_descriptor_buffers(descriptor)
            if not native_gate_enabled(
                "password_file_creation",
                _NATIVE_CREDENTIAL_CREATION_ENABLED,
            ):
                raise AclPolicyError("native credential creation is disabled")
            name_buffer = ctypes.create_unicode_buffer(relative_name)
            unicode_name = _UnicodeString(
                len(relative_name) * 2,
                (len(relative_name) + 1) * 2,
                ctypes.cast(name_buffer, ctypes.c_wchar_p),
            )
            object_attributes = _ObjectAttributes(
                ctypes.sizeof(_ObjectAttributes),
                parent_handle,
                ctypes.pointer(unicode_name),
                self.OBJ_CASE_INSENSITIVE | self.OBJ_DONT_REPARSE,
                ctypes.cast(sd_buffer, ctypes.c_void_p),
                None,
            )
            handle = ctypes.c_void_p()
            io_status = _IoStatusBlock()
            with self._enable_restore_privilege():
                status = self._ntdll.NtCreateFile(
                    ctypes.byref(handle),
                    self.SYNCHRONIZE
                    | self.GENERIC_READ
                    | self.GENERIC_WRITE
                    | self.DELETE
                    | self.READ_CONTROL
                    | self.FILE_READ_ATTRIBUTES,
                    ctypes.byref(object_attributes),
                    ctypes.byref(io_status),
                    None,
                    self.FILE_ATTRIBUTE_NORMAL,
                    self.FILE_SHARE_NONE,
                    self.FILE_CREATE,
                    self.FILE_NON_DIRECTORY_FILE
                    | self.FILE_SYNCHRONOUS_IO_NON_ALERT
                    | self.FILE_OPEN_REPARSE_POINT
                    | self.FILE_WRITE_THROUGH,
                    None,
                    0,
                )
            if status != 0:
                if status in (-1073741771, -1073741801, -1073741808):
                    raise FileExistsError("credential file already exists")
                raise AclPolicyError(
                    f"NtCreateFile failed with NTSTATUS 0x{status & 0xFFFFFFFF:08X}",
                    native_status=status & 0xFFFFFFFF,
                )
            if io_status.information != 2:
                self.close_handle(handle)
                raise AclPolicyError(
                    "NtCreateFile returned an unexpected creation disposition"
                )
            if not handle.value:
                raise AclPolicyError("NtCreateFile returned a null handle")
            try:
                identity = self.identity(handle)
            except Exception:
                self.close_handle(handle)
                raise
            if (
                identity["is_reparse"] is not False
                or identity["is_directory"] is not False
                or identity.get("delete_pending") is not False
                or identity["hard_link_count"] != 1
            ):
                self.close_handle(handle)
                raise AclPolicyError("created credential identity is unsafe")
            created_handle = handle
            return handle
        finally:
            if sid_allocations:
                for sid in reversed(sid_allocations):
                    self._kernel32.LocalFree(sid)
            try:
                self.close_handle(parent_handle)
            except Exception as parent_close_error:
                if created_handle is not None:
                    try:
                        self.close_handle(created_handle)
                    except Exception as target_close_error:
                        raise AclPolicyError(
                            "credential handles could not be closed safely"
                        ) from target_close_error
                raise parent_close_error

    _PASSWORD_FILE_MUTATION_ENABLED = False
    _PASSWORD_FILE_MAX_BYTES = 65536

    def verify_password_file_handle(
        self, handle, expected_identity, descriptor
    ):
        identity = self.identity(handle)

        if (
            not expected_identity
            or identity.get("object_id") != expected_identity
            or identity.get("is_disk") is not True
            or identity.get("is_directory") is not False
            or identity.get("is_reparse") is not False
            or identity.get("delete_pending") is not False
            or identity.get("hard_link_count") != 1
        ):
            raise AclPolicyError("password file identity mismatch")

        _native_acl_entries(descriptor)

        if not descriptor["aces"]:
            raise AclPolicyError("empty password file DACL")

        if self.descriptor(handle) != descriptor:
            raise AclPolicyError("password file descriptor mismatch")

    def read_password_file(
        self, handle, expected_identity, descriptor
    ):
        self.verify_password_file_handle(
            handle, expected_identity, descriptor
        )

        if not self._kernel32.SetFilePointerEx(handle, 0, None, 0):
            raise self._last_error("SetFilePointerEx")

        result = bytearray()

        while True:
            buffer = ctypes.create_string_buffer(4096)
            received = ctypes.c_uint32()

            if not self._kernel32.ReadFile(
                handle, buffer, len(buffer),
                ctypes.byref(received), None
            ):
                raise self._last_error("ReadFile")

            count = int(received.value)

            if count > len(buffer):
                raise AclPolicyError("invalid password read length")

            if count == 0:
                break

            result.extend(buffer.raw[:count])

            if len(result) > self._PASSWORD_FILE_MAX_BYTES:
                raise AclPolicyError("password record exceeds limit")

        self.verify_password_file_handle(
            handle, expected_identity, descriptor
        )

        return bytes(result)

    def write_password_file(
        self, handle, expected_identity, descriptor, payload
    ):
        if not native_gate_enabled(
            "password_file_mutation",
            self._PASSWORD_FILE_MUTATION_ENABLED,
        ):
            raise AclPolicyError("native password writes disabled")

        if (
            not isinstance(payload, bytes)
            or not payload
            or len(payload) > self._PASSWORD_FILE_MAX_BYTES
        ):
            raise AclPolicyError("invalid password record payload")

        existing = self.read_password_file(
            handle, expected_identity, descriptor
        )

        if existing:
            raise AclPolicyError("password record overwrite prohibited")

        if not self._kernel32.SetFilePointerEx(handle, 0, None, 0):
            raise self._last_error("SetFilePointerEx")

        total = 0

        while total < len(payload):
            remaining = payload[total:]
            buffer = ctypes.create_string_buffer(remaining)
            written = ctypes.c_uint32()

            if not self._kernel32.WriteFile(
                handle, buffer, len(remaining),
                ctypes.byref(written), None
            ):
                raise self._last_error("WriteFile")

            count = int(written.value)

            if count <= 0 or count > len(remaining):
                raise AclPolicyError("invalid password write length")

            total += count

        if not self._kernel32.FlushFileBuffers(handle):
            raise self._last_error("FlushFileBuffers")

        actual = self.read_password_file(
            handle, expected_identity, descriptor
        )

        if actual != payload:
            raise AclPolicyError("password record readback mismatch")

        return total

    _PASSWORD_RECORD_OPEN_ENABLED = False
    _PASSWORD_RECORD_DELETE_ENABLED = False

    def open_password_record(
        self,
        parent_handle,
        parent_identity,
        parent_descriptor,
        relative_name,
        file_identity,
        file_descriptor,
        delete_access=False,
    ):
        import re

        if not native_gate_enabled(
            "password_record_open",
            self._PASSWORD_RECORD_OPEN_ENABLED,
        ):
            raise AclPolicyError("password record opening disabled")

        if delete_access and not self._PASSWORD_RECORD_DELETE_ENABLED:
            raise AclPolicyError("password record deletion disabled")

        if not isinstance(relative_name, str) or not re.fullmatch(
            r"vaqyron-[0-9a-f]{32}[.]json", relative_name
        ):
            raise AclPolicyError("invalid password record filename")

        if not parent_identity or not file_identity:
            raise AclPolicyError("trusted object identities required")

        _native_acl_entries(parent_descriptor)
        _native_acl_entries(file_descriptor)

        parent = self.identity(parent_handle)

        if (
            parent.get("object_id") != parent_identity
            or parent.get("is_disk") is not True
            or parent.get("is_directory") is not True
            or parent.get("is_reparse") is not False
            or parent.get("delete_pending") is not False
            or self.descriptor(parent_handle) != parent_descriptor
            or not parent_descriptor["aces"]
        ):
            raise AclPolicyError("password parent verification failed")

        name_buffer = ctypes.create_unicode_buffer(relative_name)
        name_bytes = len(relative_name.encode("utf-16-le"))

        unicode_name = _UnicodeString(
            name_bytes,
            name_bytes + 2,
            ctypes.cast(name_buffer, ctypes.c_wchar_p),
        )

        attributes = _ObjectAttributes(
            ctypes.sizeof(_ObjectAttributes),
            parent_handle,
            ctypes.pointer(unicode_name),
            self.OBJ_CASE_INSENSITIVE | self.OBJ_DONT_REPARSE,
            None,
            None,
        )

        handle = ctypes.c_void_p()
        io_status = _IoStatusBlock()
        transferred = False

        access = (
            self.SYNCHRONIZE
            | self.GENERIC_READ
            | self.READ_CONTROL
            | self.FILE_READ_ATTRIBUTES
        )

        if delete_access:
            access |= self.DELETE

        try:
            status = self._ntdll.NtCreateFile(
                ctypes.byref(handle),
                access,
                ctypes.byref(attributes),
                ctypes.byref(io_status),
                None,
                0,
                self.FILE_SHARE_NONE,
                1,  # FILE_OPEN
                self.FILE_NON_DIRECTORY_FILE
                | self.FILE_SYNCHRONOUS_IO_NON_ALERT
                | self.FILE_OPEN_REPARSE_POINT,
                None,
                0,
            )

            if (status & 0xFFFFFFFF) == 0xC0000034:
                if (
                    self.identity(parent_handle) != parent
                    or self.descriptor(parent_handle) != parent_descriptor
                ):
                    raise AclPolicyError("password parent changed")
                return None

            if status != 0:
                raise AclPolicyError(
                    f"password record open failed: "
                    f"NTSTATUS 0x{status & 0xFFFFFFFF:08X}"
                )

            if not handle.value or io_status.information != 1:
                raise AclPolicyError("unexpected password open result")

            self.verify_password_file_handle(
                handle, file_identity, file_descriptor
            )

            if (
                self.identity(parent_handle) != parent
                or self.descriptor(parent_handle) != parent_descriptor
            ):
                raise AclPolicyError("password parent changed")

            transferred = True
            return handle

        finally:
            if handle.value and not transferred:
                self.close_handle(handle)

    def delete_password_record(
        self,
        parent_handle,
        parent_identity,
        parent_descriptor,
        relative_name,
        file_identity,
        file_descriptor,
        expected_payload,
    ):
        if not self._PASSWORD_RECORD_DELETE_ENABLED:
            raise AclPolicyError("password record deletion disabled")

        if not isinstance(expected_payload, bytes) or not expected_payload:
            raise AclPolicyError("trusted password record payload required")

        arguments = (
            parent_handle,
            parent_identity,
            parent_descriptor,
            relative_name,
            file_identity,
            file_descriptor,
        )

        handle = self.open_password_record(
            *arguments, delete_access=True
        )

        if handle is None:
            return False

        try:
            actual = self.read_password_file(
                handle, file_identity, file_descriptor
            )

            if actual != expected_payload:
                raise AclPolicyError("password deletion payload mismatch")

            self.verify_password_file_handle(
                handle, file_identity, file_descriptor
            )

            disposition = _FileDispositionInfo(1)

            if not self._kernel32.SetFileInformationByHandle(
                handle,
                self.FILE_DISPOSITION_INFO_CLASS,
                ctypes.byref(disposition),
                ctypes.sizeof(disposition),
            ):
                raise self._last_error("SetFileInformationByHandle")

        finally:
            self.close_handle(handle)

        remaining = self.open_password_record(*arguments)

        if remaining is not None:
            self.close_handle(remaining)
            raise AclPolicyError("password record remained after deletion")

        return True

    def write_file(self, handle, data: bytes) -> int:
        if not native_gate_enabled(
            "password_file_mutation",
            _NATIVE_CREDENTIAL_MUTATION_ENABLED,
        ):
            raise AclPolicyError("native credential writes are disabled")
        total = 0
        while total < len(data):
            remaining = data[total:]
            buffer = ctypes.create_string_buffer(remaining)
            written = ctypes.c_uint32()
            if not self._kernel32.WriteFile(
                handle,
                buffer,
                len(remaining),
                ctypes.byref(written),
                None,
            ):
                raise self._last_error("WriteFile")
            if written.value == 0:
                raise AclPolicyError("WriteFile made no progress")
            total += int(written.value)
        return total

    def flush_file(self, handle) -> None:
        if not native_gate_enabled(
            "password_file_mutation",
            _NATIVE_CREDENTIAL_MUTATION_ENABLED,
        ):
            raise AclPolicyError("native credential flush is disabled")
        if not self._kernel32.FlushFileBuffers(handle):
            raise self._last_error("FlushFileBuffers")

    def read_file(self, handle) -> bytes:
        if not self._kernel32.SetFilePointerEx(handle, 0, None, 0):
            raise self._last_error("SetFilePointerEx")
        chunks = []
        while True:
            buffer = ctypes.create_string_buffer(4096)
            received = ctypes.c_uint32()
            if not self._kernel32.ReadFile(
                handle,
                buffer,
                len(buffer),
                ctypes.byref(received),
                None,
            ):
                raise self._last_error("ReadFile")
            if received.value == 0:
                return b"".join(chunks)
            chunks.append(buffer.raw[:received.value])

    def read_transaction_lock_owner(self, handle) -> bytes | None:
        before = self.identity(handle)
        buffer = ctypes.create_string_buffer(64 * 1024)
        io_status = _IoStatusBlock()
        status = self._ntdll.NtQueryEaFile(
            handle,
            ctypes.byref(io_status),
            ctypes.cast(buffer, ctypes.c_void_p),
            len(buffer),
            0,
            None,
            0,
            None,
            1,
        )
        native_status = status & 0xFFFFFFFF
        if native_status in (0xC0000052, 0x80000012):
            return None
        if native_status != 0:
            winerror = int(
                self._ntdll.RtlNtStatusToDosError(native_status)
            )
            raise AclPolicyError(
                "NtQueryEaFile transaction lock owner failed: "
                f"NTSTATUS 0x{native_status:08X}, Windows error {winerror}",
                native_status=native_status,
                winerror=winerror,
                native_api="NtQueryEaFile",
                operation="query transaction lock EA",
            )
        returned = int(io_status.information)
        if not 0 <= returned <= len(buffer):
            raise AclPolicyError(
                "NtQueryEaFile returned an invalid buffer length"
            )
        entries = _parse_full_ea_information(buffer.raw[:returned])
        if not entries:
            owner_proof = None
        elif (
            len(entries) == 1
            and entries[0][0] == _TRANSACTION_LOCK_OWNER_EA
        ):
            owner_proof = entries[0][1]
        else:
            raise AclPolicyError(
                "Transaction lock contains unexpected extended attributes"
            )
        if self.identity(handle) != before:
            raise AclPolicyError(
                "Transaction lock identity changed during EA inspection"
            )
        return owner_proof

    def verify_file_descriptor(self, handle, expected: dict) -> bool:
        return self.descriptor(handle) == expected

    def delete_empty_directory_if_identity(
        self,
        path: str,
        expected_identity,
        expected_descriptor: dict,
        *,
        parent_path: str,
        expected_parent_identity,
        expected_parent_descriptor: dict,
    ) -> bool:
        if not native_gate_enabled(
            "hybrid_msi_rollback",
            False,
        ):
            raise AclPolicyError(
                "native Hybrid rollback directory removal is disabled"
            )
        parent = self.open_handle(
            parent_path,
            self.GENERIC_READ
            | self.READ_CONTROL
            | self.FILE_READ_ATTRIBUTES,
            share_mode=self.FILE_SHARE_READ_WRITE,
        )
        target = None
        try:
            self.verify_exact_handle_path(parent, parent_path)
            parent_identity = self.identity(parent)
            if (
                parent_identity.get("object_id")
                    != expected_parent_identity
                or parent_identity.get("is_directory") is not True
                or parent_identity.get("is_reparse") is not False
                or parent_identity.get("delete_pending") is not False
                or parent_identity.get("hard_link_count") != 1
                or self.descriptor(parent)
                    != expected_parent_descriptor
            ):
                raise AclPolicyError(
                    "rollback directory parent identity or ACL mismatch"
                )
            target = self.open_handle(
                path,
                self.DELETE
                | self.GENERIC_READ
                | self.READ_CONTROL
                | self.FILE_READ_ATTRIBUTES,
                share_mode=self.FILE_SHARE_READ_WRITE,
            )
            self.verify_exact_handle_path(target, path)
            identity = self.identity(target)
            if (
                identity.get("object_id") != expected_identity
                or identity.get("is_disk") is not True
                or identity.get("is_directory") is not True
                or identity.get("is_reparse") is not False
                or identity.get("delete_pending") is not False
                or identity.get("hard_link_count") != 1
                or self.descriptor(target) != expected_descriptor
            ):
                raise AclPolicyError(
                    "rollback directory identity or ACL mismatch"
                )
            if self.enumerate_directory_names(target):
                return False
            if (
                self.identity(target) != identity
                or self.descriptor(target) != expected_descriptor
                or self.identity(parent) != parent_identity
                or self.descriptor(parent) != expected_parent_descriptor
            ):
                raise AclPolicyError(
                    "rollback directory changed before removal"
                )
            self.verify_exact_handle_path(parent, parent_path)
            self.verify_exact_handle_path(target, path)
            disposition = _FileDispositionInfo(1)
            if not self._kernel32.SetFileInformationByHandle(
                target,
                self.FILE_DISPOSITION_INFO_CLASS,
                ctypes.byref(disposition),
                ctypes.sizeof(disposition),
            ):
                raise self._last_error("SetFileInformationByHandle")
        finally:
            if target is not None:
                self.close_handle(target)
            self.close_handle(parent)
        try:
            remaining = self.open_handle(
                path, self.FILE_READ_ATTRIBUTES
            )
        except AclPolicyError as exc:
            if exc.winerror in (2, 3):
                return True
            raise
        else:
            self.close_handle(remaining)
            raise AclPolicyError(
                "rollback directory remained after native removal"
            )

    def delete_if_identity(
        self,
        path: str,
        expected_identity,
        *,
        expected_sha256: str | None = None,
        expected_descriptor: dict | None = None,
    ) -> bool:
        if not native_gate_enabled(
            "password_file_mutation",
            _NATIVE_CREDENTIAL_MUTATION_ENABLED,
        ):
            raise AclPolicyError("native credential cleanup is disabled")
        return self._delete_if_identity_native(
            path,
            expected_identity,
            expected_sha256=expected_sha256,
            expected_descriptor=expected_descriptor,
        )

    def delete_hybrid_journal_if_identity(
        self,
        path: str,
        expected_identity,
        *,
        configuration,
        authorization_receipt,
        expected_sha256: str | None = None,
        expected_descriptor: dict | None = None,
    ) -> bool:
        if not native_gate_enabled("hybrid_msi_rollback", False):
            raise AclPolicyError(
                "Authenticated Hybrid journal cleanup is disabled"
            )
        from installer.hybrid_journal_record_policy import (
            authorize_journal_record,
            authorize_journal_staging,
            build_journal_record_plan,
            journal_file_descriptor,
        )
        from installer.hybrid_msi_transaction import (
            require_verified_msi_receipt,
        )

        require_verified_msi_receipt(authorization_receipt)
        if authorization_receipt.operation != "rollback":
            raise AclPolicyError(
                "Verified rollback authorization is required"
            )
        if (
            not expected_identity
            or type(expected_sha256) is not str
            or re.fullmatch(r"[0-9A-Fa-f]{64}", expected_sha256) is None
            or expected_descriptor != journal_file_descriptor()
        ):
            raise AclPolicyError(
                "Authenticated journal cleanup evidence is incomplete"
            )
        plan = build_journal_record_plan(
            configuration, authorization_receipt.transaction_id
        )
        target = str(path)
        if target in {plan["journal"], plan["resources"]}:
            authorize_journal_record(
                configuration,
                target,
                authorization_receipt=authorization_receipt,
            )
        else:
            staging = plan["journal"] + (
                "." + authorization_receipt.transaction_id + ".pending"
            )
            if target != staging:
                raise AclPolicyError(
                    "Hybrid journal cleanup target is not authorized"
                )
            authorize_journal_staging(
                configuration,
                target,
                authorization_receipt=authorization_receipt,
            )
        return self._delete_if_identity_native(
            target,
            expected_identity,
            expected_sha256=expected_sha256,
            expected_descriptor=expected_descriptor,
        )

    def delete_hybrid_transaction_lock_if_identity(
        self,
        path: str,
        expected_identity,
        *,
        configuration,
        authorization_receipt,
        recovery_journal,
        expected_sha256: str,
        expected_descriptor: dict,
        expected_owner_proof_sha256: str | None = None,
    ) -> bool:
        if not native_gate_enabled("hybrid_msi_rollback", False):
            raise AclPolicyError(
                "Authenticated Hybrid transaction-lock cleanup is disabled"
            )
        import hashlib
        from installer.hybrid_journal_bootstrap import (
            build_journal_paths,
            verify_journal_directory,
        )
        from installer.hybrid_journal_record_policy import (
            authorize_journal_record,
            journal_file_descriptor,
        )
        from installer.hybrid_msi_transaction import (
            VerifiedMsiAuthorizationReceipt,
            require_verified_msi_receipt,
        )
        from installer.hybrid_bootstrap_recovery import (
            BootstrapRecoveryJournal,
        )

        require_verified_msi_receipt(authorization_receipt)
        paths = build_journal_paths(configuration)
        target = str(path)
        descriptor = journal_file_descriptor()
        empty_sha256 = hashlib.sha256(b"").hexdigest()
        if (
            authorization_receipt.operation != "rollback"
            or type(recovery_journal) is not BootstrapRecoveryJournal
            or recovery_journal.receipt != authorization_receipt
            or recovery_journal.configuration != configuration
            or target != str(paths.lock)
            or expected_descriptor != descriptor
            or expected_sha256 != empty_sha256
            or type(expected_identity) is not tuple
            or len(expected_identity) != 2
            or (
                expected_owner_proof_sha256 is not None
                and (
                    type(expected_owner_proof_sha256) is not str
                    or re.fullmatch(
                        r"[0-9a-f]{64}",
                        expected_owner_proof_sha256,
                    ) is None
                )
            )
        ):
            raise AclPolicyError(
                "Authenticated transaction-lock cleanup binding mismatch"
            )
        authorize_journal_record(
            configuration,
            target,
            authorization_receipt=authorization_receipt,
        )
        recovery_journal.verify_transaction_lock_cleanup(
            target=target,
            expected_identity=expected_identity,
            expected_descriptor=descriptor,
            expected_sha256=empty_sha256,
            expected_owner_proof_sha256=(
                expected_owner_proof_sha256
            ),
        )

        parent_path = str(paths.directory)
        parent = self.open_handle(
            parent_path,
            self.GENERIC_READ
            | self.READ_CONTROL
            | self.FILE_READ_ATTRIBUTES,
            share_mode=self.FILE_SHARE_READ,
        )
        handle = None
        try:
            expected_parent_identity = verify_journal_directory(
                self, parent, paths, configuration
            )
            try:
                handle = self.open_handle(
                    target,
                    self.DELETE
                    | self.GENERIC_READ
                    | self.READ_CONTROL
                    | self.FILE_READ_ATTRIBUTES
                    | self.FILE_READ_EA,
                    share_mode=self.FILE_SHARE_NONE,
                )
            except AclPolicyError as exc:
                if getattr(exc, "winerror", None) not in (2, 3):
                    raise
                recovery_journal.verify_transaction_lock_cleanup(
                    target=target,
                    expected_identity=expected_identity,
                    expected_descriptor=descriptor,
                    expected_sha256=empty_sha256,
                    expected_owner_proof_sha256=(
                        expected_owner_proof_sha256
                    ),
                )
                return True

            self.verify_exact_handle_path(handle, target)
            identity = self.identity(handle)
            if (
                identity.get("object_id") != expected_identity
                or identity.get("is_disk") is not True
                or identity.get("is_directory") is not False
                or identity.get("is_reparse") is not False
                or identity.get("delete_pending") is not False
                or identity.get("hard_link_count") != 1
                or self.descriptor(handle) != descriptor
                or self.file_size(handle) != 0
                or self.read_file(handle) != b""
            ):
                raise AclPolicyError(
                    "Transaction lock identity, ACL, or content mismatch"
                )
            owner_proof = self.read_transaction_lock_owner(handle)
            if (
                (
                    expected_owner_proof_sha256 is None
                    and owner_proof is not None
                )
                or (
                    expected_owner_proof_sha256 is not None
                    and (
                    type(owner_proof) is not bytes
                    or hashlib.sha256(owner_proof).hexdigest()
                        != expected_owner_proof_sha256
                    )
                )
            ):
                raise AclPolicyError(
                    "Transaction lock ownership proof mismatch"
                )
            recovery_journal.verify_transaction_lock_cleanup(
                target=target,
                expected_identity=expected_identity,
                expected_descriptor=descriptor,
                expected_sha256=empty_sha256,
                expected_owner_proof_sha256=(
                    expected_owner_proof_sha256
                ),
            )
            if (
                verify_journal_directory(
                    self, parent, paths, configuration
                )
                    != expected_parent_identity
                or self.identity(handle) != identity
                or self.descriptor(handle) != descriptor
                or hashlib.sha256(self.read_file(handle)).hexdigest()
                    != empty_sha256
                or self.read_transaction_lock_owner(handle)
                    != owner_proof
            ):
                raise AclPolicyError(
                    "Transaction lock changed before deletion"
                )
            self.verify_exact_handle_path(parent, parent_path)
            self.verify_exact_handle_path(handle, target)
            disposition = _FileDispositionInfo(1)
            if not self._kernel32.SetFileInformationByHandle(
                handle,
                self.FILE_DISPOSITION_INFO_CLASS,
                ctypes.byref(disposition),
                ctypes.sizeof(disposition),
            ):
                raise self._last_error("SetFileInformationByHandle")
        finally:
            try:
                if handle is not None:
                    self.close_handle(handle)
            finally:
                self.close_handle(parent)

        try:
            remaining = self.open_handle(target, self.FILE_READ_ATTRIBUTES)
        except AclPolicyError as exc:
            if getattr(exc, "winerror", None) in (2, 3):
                return True
            raise
        else:
            self.close_handle(remaining)
            raise AclPolicyError(
                "Transaction lock remained after native deletion"
            )

    def _delete_if_identity_native(
        self,
        path: str,
        expected_identity,
        *,
        expected_sha256: str | None = None,
        expected_descriptor: dict | None = None,
    ) -> bool:
        import hashlib

        access = self.DELETE | self.FILE_READ_ATTRIBUTES
        if expected_sha256 is not None:
            if (
                type(expected_sha256) is not str
                or not re.fullmatch(r"[0-9A-Fa-f]{64}", expected_sha256)
            ):
                raise AclPolicyError("expected cleanup digest is invalid")
            access |= self.GENERIC_READ
        if expected_descriptor is not None:
            _native_acl_entries(expected_descriptor)
            access |= self.READ_CONTROL
        handle = self.open_handle(
            path,
            access,
        )
        try:
            identity = self.identity(handle)
            if (
                identity["object_id"] != expected_identity
                or identity["is_reparse"] is not False
                or identity["is_directory"] is not False
                or identity.get("delete_pending") is not False
                or identity["hard_link_count"] != 1
            ):
                return False
            if (
                expected_descriptor is not None
                and self.descriptor(handle) != expected_descriptor
            ):
                return False
            if (
                expected_sha256 is not None
                and hashlib.sha256(self.read_file(handle)).hexdigest().casefold()
                != expected_sha256.casefold()
            ):
                return False
            disposition = _FileDispositionInfo(1)
            if not self._kernel32.SetFileInformationByHandle(
                handle,
                self.FILE_DISPOSITION_INFO_CLASS,
                ctypes.byref(disposition),
                ctypes.sizeof(disposition),
            ):
                raise self._last_error("SetFileInformationByHandle")
        finally:
            self.close_handle(handle)
        try:
            existing = self.open_handle(path, self.FILE_READ_ATTRIBUTES)
        except AclPolicyError as exc:
            return "Windows error 2" in str(exc) or "Windows error 3" in str(exc)
        else:
            self.close_handle(existing)
            raise AclPolicyError("credential remained after native deletion")


    _HYBRID_JOURNAL_PUBLICATION_ENABLED = False

    def publish_hybrid_journal(
        self,
        parent_handle,
        staging_handle,
        *,
        configuration,
        staging_path,
        expected_parent_identity,
        expected_staging_identity,
        new_payload,
        authorization_receipt,
        old_handle=None,
        expected_old_identity=None,
        old_payload=None,
    ):
        import hmac
        import hashlib
        from pathlib import PureWindowsPath
        from installer.hybrid_journal_record_policy import (
            authorize_journal_staging,
        )
        from installer.hybrid_journal_bootstrap import (
            build_journal_paths,
            verify_journal_directory,
        )

        if not native_gate_enabled(
            "hybrid_journal_persistence",
            self._HYBRID_JOURNAL_PUBLICATION_ENABLED,
        ):
            raise AclPolicyError(
                "Native journal publication disabled"
            )

        policy = authorize_journal_staging(
            configuration,
            staging_path,
            authorization_receipt=authorization_receipt,
        )

        paths = build_journal_paths(configuration)
        descriptor = policy["descriptor"]
        destination = policy["destination"]

        def verify_parent():
            if (
                verify_journal_directory(
                    self, parent_handle, paths, configuration
                ) != expected_parent_identity
            ):
                raise AclPolicyError(
                    "Journal parent identity mismatch"
                )

        def verify_record(handle, identity, path, payload):
            if (
                type(payload) is not bytes
                or not 0 < len(payload) <= 65536
            ):
                raise AclPolicyError(
                    "Invalid journal payload size"
                )

            self.verify_exact_handle_path(handle, path)

            self.verify_password_file_handle(
                handle, identity, descriptor
            )

            if self.file_size(handle) != len(payload):
                raise AclPolicyError(
                    "Journal record size mismatch"
                )

            if not hmac.compare_digest(
                self.read_bounded_journal(handle), payload
            ):
                raise AclPolicyError(
                    "Journal record content mismatch"
                )

            self.verify_password_file_handle(
                handle, identity, descriptor
            )

            self.verify_exact_handle_path(handle, path)

        verify_parent()

        verify_record(
            staging_handle,
            expected_staging_identity,
            staging_path,
            new_payload,
        )

        replacing = old_handle is not None

        if replacing:
            if (
                not expected_old_identity
                or old_payload is None
                or expected_old_identity
                    == expected_staging_identity
            ):
                raise AclPolicyError(
                    "Invalid previous journal evidence"
                )

            verify_record(
                old_handle,
                expected_old_identity,
                destination,
                old_payload,
            )

        elif (
            expected_old_identity is not None
            or old_payload is not None
        ):
            raise AclPolicyError(
                "Unexpected previous journal evidence"
            )

        verify_parent()

        self.flush_file(staging_handle)

        verify_record(
            staging_handle,
            expected_staging_identity,
            staging_path,
            new_payload,
        )

        if replacing:
            verify_record(
                old_handle,
                expected_old_identity,
                destination,
                old_payload,
            )

        verify_parent()

        class _JournalRenameInfo(ctypes.Structure):
            _fields_ = (
                ("flags", ctypes.c_uint32),
                ("root_directory", ctypes.c_void_p),
                ("file_name_length", ctypes.c_uint32),
                ("file_name", ctypes.c_wchar * 1),
            )

        name = str(PureWindowsPath(destination))
        encoded = name.encode("utf-16-le")

        offset = _JournalRenameInfo.file_name.offset

        size = max(
            ctypes.sizeof(_JournalRenameInfo),
            offset + len(encoded) + 2,
        )

        buffer = ctypes.create_string_buffer(size)

        info = ctypes.cast(
            buffer,
            ctypes.POINTER(_JournalRenameInfo),
        ).contents

        info.flags = (0x01 | 0x02) if replacing else 0

        info.root_directory = None

        info.file_name_length = len(encoded)

        ctypes.memmove(
            ctypes.addressof(info) + offset,
            encoded,
            len(encoded),
        )

        if not self._kernel32.SetFileInformationByHandle(
            staging_handle,
            22,  # FileRenameInfoEx
            buffer,
            len(buffer),
        ):
            raise self._last_error(
                "Journal atomic publication"
            )

        verify_parent()

        verify_record(
            staging_handle,
            expected_staging_identity,
            destination,
            new_payload,
        )

        verify_parent()

        return {
            "identity": expected_staging_identity,
            "size": len(new_payload),
            "sha256": hashlib.sha256(
                new_payload
            ).hexdigest(),
        }


    def read_bounded_journal(self, handle, max_bytes=65536):
        if (
            type(max_bytes) is not int
            or not 0 <= max_bytes <= 65536
        ):
            raise AclPolicyError("Invalid journal read limit")

        if not self._kernel32.SetFilePointerEx(
            handle, 0, None, 0
        ):
            raise self._last_error("SetFilePointerEx")

        chunks = []
        total = 0

        while True:
            requested = min(4096, max_bytes - total + 1)
            buffer = ctypes.create_string_buffer(requested)
            received = ctypes.c_uint32()

            if not self._kernel32.ReadFile(
                handle,
                buffer,
                requested,
                ctypes.byref(received),
                None,
            ):
                raise self._last_error("ReadFile")

            count = received.value

            if count > requested:
                raise AclPolicyError(
                    "Invalid native journal read count"
                )

            if count == 0:
                return b"".join(chunks)

            total += count

            if total > max_bytes:
                raise AclPolicyError(
                    "Journal exceeds native read limit"
                )

            chunks.append(buffer.raw[:count])






def _ace_flags_to_inherit(flags: int) -> str:
    if type(flags) is not int or flags < 0 or flags & ~0x1F:
        raise AclPolicyError("unsupported native ACE inheritance flags")
    inheritance_flags = flags & 0x03
    if (
        flags & _WindowsNativeApi.NO_PROPAGATE_INHERIT_ACE
        or flags & _WindowsNativeApi.INHERIT_ONLY_ACE
    ) and not inheritance_flags:
        raise AclPolicyError("malformed native ACE inheritance flags")

    object_inherit = bool(
        inheritance_flags & _WindowsNativeApi.OBJECT_INHERIT_ACE
    )
    container_inherit = bool(
        inheritance_flags & _WindowsNativeApi.CONTAINER_INHERIT_ACE
    )
    if object_inherit and container_inherit:
        return "container_object"
    if container_inherit:
        return "container"
    if object_inherit:
        return "object"
    return "none"


def _inherit_to_ace_flags(inherit: str) -> int:
    flags = {
        "none": 0,
        "object": 0x01,
        "container": 0x02,
        "container_object": 0x03,
    }.get(inherit)
    if flags is None:
        raise AclPolicyError("invalid native ACL inheritance flags")
    return flags


def _expand_generic_access_mask(mask: int) -> int:
    if type(mask) is not int or not 0 <= mask <= 0xFFFFFFFF:
        raise AclPolicyError("invalid native access mask")

    generic_read = 0x80000000
    generic_write = 0x40000000
    generic_execute = 0x20000000
    generic_all = 0x10000000
    effective_mask = mask & ~(
        generic_read | generic_write | generic_execute | generic_all
    )
    if mask & generic_read:
        effective_mask |= 0x00120089
    if mask & generic_write:
        effective_mask |= 0x00120116
    if mask & generic_execute:
        effective_mask |= 0x001200A0
    if mask & generic_all:
        effective_mask |= ACCESS_MASKS["FULL_CONTROL"]
    return effective_mask


def _descriptor_ace_flags(ace: dict) -> int:
    if not isinstance(ace, dict):
        raise AclPolicyError("invalid native descriptor ACE")
    inherit_only = ace.get("inherit_only", False)
    no_propagate = ace.get("no_propagate", False)
    inherited = ace.get("inherited", False)
    if any(type(value) is not bool for value in (
        inherit_only,
        no_propagate,
        inherited,
    )):
        raise AclPolicyError("invalid native descriptor ACE flags")

    flags = _inherit_to_ace_flags(ace.get("inherit"))
    if inherit_only:
        flags |= _WindowsNativeApi.INHERIT_ONLY_ACE
    if no_propagate:
        flags |= _WindowsNativeApi.NO_PROPAGATE_INHERIT_ACE
    if inherited:
        flags |= _WindowsNativeApi.INHERITED_ACE
    _ace_flags_to_inherit(flags)
    return flags


def _normalize_native_descriptor(
    owner_sid: str,
    control_flags: int,
    native_aces: list[dict] | None,
) -> dict:
    if not _validate_sid(owner_sid):
        raise AclPolicyError("native descriptor owner SID is invalid")
    if type(control_flags) is not int or not 0 <= control_flags <= 0xFFFF:
        raise AclPolicyError("native descriptor control flags are invalid")
    if native_aces is None:
        aces = None
        inherited = False
    elif not isinstance(native_aces, list):
        raise AclPolicyError("native ACE inventory is malformed")
    else:
        aces = []
        inherited = False
        for ace in native_aces:
            if (
                not isinstance(ace, dict)
                or ace.get("type") != _WindowsNativeApi.ACCESS_ALLOWED_ACE_TYPE
                or type(ace.get("flags")) is not int
                or not 0 <= ace["flags"] <= 0xFF
                or not _validate_sid(ace.get("sid"))
                or type(ace.get("mask")) is not int
                or not 0 <= ace["mask"] <= 0xFFFFFFFF
            ):
                raise AclPolicyError("unsupported or malformed native ACE")
            inherit = _ace_flags_to_inherit(ace["flags"])
            ace_inherited = bool(ace["flags"] & _WindowsNativeApi.INHERITED_ACE)
            inherited = inherited or ace_inherited
            aces.append({
                "type": "allow",
                "sid": ace["sid"],
                "mask": ace["mask"],
                "inherit": inherit,
                "inherit_only": bool(
                    ace["flags"] & _WindowsNativeApi.INHERIT_ONLY_ACE
                ),
                "no_propagate": bool(
                    ace["flags"] & _WindowsNativeApi.NO_PROPAGATE_INHERIT_ACE
                ),
                "inherited": ace_inherited,
            })
    return {
        "owner": owner_sid,
        "protected": bool(control_flags & _WindowsNativeApi.SE_DACL_PROTECTED),
        "inherited": inherited,
        "aces": aces,
    }


def _native_acl_entries(descriptor: dict) -> tuple[str, tuple[dict, ...]]:
    if (
        not isinstance(descriptor, dict)
        or descriptor.get("protected") is not True
        or descriptor.get("inherited") is not False
        or not _validate_sid(descriptor.get("owner"))
        or not isinstance(descriptor.get("aces"), list)
    ):
        raise AclPolicyError("native ACL descriptor is malformed")
    entries = []
    for ace in descriptor["aces"]:
        if (
            not isinstance(ace, dict)
            or ace.get("type") != "allow"
            or ace.get("inherited") is not False
            or ace.get("inherit_only", False) is not False
            or ace.get("no_propagate", False) is not False
            or not _validate_sid(ace.get("sid"))
            or type(ace.get("mask")) is not int
            or not 0 <= ace["mask"] <= 0xFFFFFFFF
        ):
            raise AclPolicyError("native ACL contains an invalid ACE")
        entries.append({
            "sid": ace["sid"],
            "mask": ace["mask"],
            "flags": _inherit_to_ace_flags(ace.get("inherit")),
        })
    return descriptor["owner"], tuple(entries)


class WindowsAclProvider:
    def __init__(self, api=None):
        self._api = api if api is not None else _WindowsNativeApi()
        self._native_provenance = (
            type(self._api) is _WindowsNativeApi
            and os.name == "nt"
            and ctypes.sizeof(ctypes.c_void_p) == 8
        )

    @property
    def native_provenance(self) -> bool:
        return (
            type(self) is WindowsAclProvider
            and self._native_provenance
            and type(self._api) is _WindowsNativeApi
        )

    def _open_safe_ancestors(self, path: str) -> list:
        target = PureWindowsPath(path)
        if (
            not target.is_absolute()
            or not re.fullmatch(r"[A-Za-z]:", target.drive)
            or any(part in ("", ".", "..") for part in target.parts[1:])
        ):
            raise AclPolicyError("native ACL path is not canonical")
        handles = []
        try:
            for ancestor in reversed(target.parents):
                handle = self._api.open_handle(
                    str(ancestor),
                    _WindowsNativeApi.FILE_READ_ATTRIBUTES
                    | _WindowsNativeApi.READ_CONTROL,
                )
                handles.append(handle)
                identity = self._api.identity(handle)
                if (
                    not isinstance(identity, dict)
                    or identity.get("is_reparse") is not False
                    or identity.get("is_directory") is not True
                    or identity.get("is_disk") is not True
                    or identity.get("object_id") in (None, "")
                ):
                    raise AclPolicyError("native ACL ancestor is unsafe")
            return handles
        except Exception:
            for handle in reversed(handles):
                self._api.close_handle(handle)
            raise

    def inspect_resource(self, path: str) -> dict:
        ancestors = self._open_safe_ancestors(path)
        handle = None
        try:
            handle = self._api.open_handle(
                path,
                _WindowsNativeApi.FILE_READ_ATTRIBUTES
                | _WindowsNativeApi.READ_CONTROL,
            )
            identity = self._api.identity(handle)
            descriptor = self._api.descriptor(handle)
            return {
                **identity,
                "resource_type": (
                    "directory" if identity.get("is_directory") is True else "file"
                ),
                "descriptor": descriptor,
            }
        finally:
            if handle is not None:
                self._api.close_handle(handle)
            for ancestor in reversed(ancestors):
                self._api.close_handle(ancestor)

    def apply_descriptor(self, path: str, descriptor: dict) -> None:
        if not isinstance(descriptor, dict):
            raise AclPolicyError("native ACL descriptor is malformed")
        ancestors = self._open_safe_ancestors(path)
        handle = None
        try:
            handle = self._api.open_handle(
                path,
                _WindowsNativeApi.FILE_READ_ATTRIBUTES
                | _WindowsNativeApi.READ_CONTROL
                | _WindowsNativeApi.WRITE_DAC
                | _WindowsNativeApi.WRITE_OWNER,
            )
            identity = self._api.identity(handle)
            if identity.get("is_reparse") is not False:
                raise AclPolicyError("native ACL target is a reparse point")
            self._api.apply_descriptor(handle, descriptor)
        finally:
            if handle is not None:
                self._api.close_handle(handle)
            for ancestor in reversed(ancestors):
                self._api.close_handle(ancestor)


class FilesystemSafetyBoundary(Protocol):
    def inspect(self, path: str, resource_type: str) -> dict: ...


class LocalFilesystemSafetyBoundary:
    def inspect(self, path: str, resource_type: str) -> dict:
        target = Path(path)
        try:
            info = target.lstat()
        except FileNotFoundError:
            return {"exists": False}
        except OSError as exc:
            raise AclPolicyError("resource identity inspection failed") from exc

        attributes = getattr(info, "st_file_attributes", 0)
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        is_directory = stat.S_ISDIR(info.st_mode)
        return {
            "exists": True,
            "is_directory": is_directory,
            "is_reparse": bool(
                stat.S_ISLNK(info.st_mode)
                or attributes & reparse_flag
            ),
            "hard_link_count": int(info.st_nlink),
            "object_id": (int(info.st_dev), int(info.st_ino)),
        }


class RealWindowsAclAdapter:
    def __init__(
        self,
        allow_real_mutation: bool = False,
        native_boundary: NativeAclBoundary | None = None,
    ):
        self.allow_real_mutation = allow_real_mutation
        self.offline_mutation_authorized = False
        self.native_boundary = native_boundary

    def apply_resource_policy(
        self,
        root: str,
        policy: tuple[ResourceAcl, ...],
    ) -> dict:
        validate_resource_acl_policy(policy, root)
        return {
            "applied": False,
            "execution": "disabled",
            "synthetic_descriptor_applied": False,
            "native_descriptor_applied": False,
            "reason": "real ACL mutation disabled",
        }

    def set_owner(self, path: str, sid: str) -> None:
        raise AclPolicyError("real ownership change disabled")

    def verify_resource_policy(
        self,
        root: str,
        policy: tuple[ResourceAcl, ...],
    ) -> dict:
        try:
            validate_resource_acl_policy(policy, root)
            if (
                type(self.native_boundary) is not WindowsAclProvider
                or not self.native_boundary.native_provenance
            ):
                return {
                    "verified": False,
                    "native_descriptor_verified": False,
                    "synthetic_descriptor_verified": False,
                    "real_effective_access_verified": False,
                    "reason": "trusted native Windows ACL provider unavailable",
                }
            mapping = resource_path_map(root)
            results = []
            for resource in policy:
                snapshot = self.native_boundary.inspect_resource(
                    mapping[resource.resource]
                )
                if (
                    not isinstance(snapshot, dict)
                    or snapshot.get("is_reparse") is not False
                    or snapshot.get("is_disk") is not True
                    or snapshot.get("resource_type") != resource.resource_type
                    or snapshot.get("is_directory") is not (
                        resource.resource_type == "directory"
                    )
                    or type(snapshot.get("object_id")) is not tuple
                    or len(snapshot.get("object_id", ())) != 2
                    or type(snapshot["object_id"][0]) is not int
                    or not isinstance(snapshot["object_id"][1], str)
                    or not re.fullmatch(r"[0-9a-f]{32}", snapshot["object_id"][1])
                    or (
                        resource.resource_type == "file"
                        and (
                            type(snapshot.get("hard_link_count")) is not int
                            or snapshot.get("hard_link_count") != 1
                        )
                    )
                    or not isinstance(snapshot.get("descriptor"), dict)
                ):
                    return {
                        "verified": False,
                        "native_descriptor_verified": False,
                        "real_effective_access_verified": False,
                        "reason": "native resource identity or descriptor rejected",
                        "resource": resource.resource,
                    }
                result = inspect_security_descriptor(
                    snapshot["descriptor"],
                    resource.owner,
                    resource.rules,
                )
                if result.get("verified") is not True:
                    return {
                        "verified": False,
                        "native_descriptor_verified": False,
                        "real_effective_access_verified": False,
                        "reason": result.get("reason", "native descriptor rejected"),
                        "resource": resource.resource,
                    }
                results.append(resource.resource)
            return {
                "verified": True,
                "native_descriptor_verified": True,
                "synthetic_descriptor_verified": False,
                "real_effective_access_verified": False,
                "effective_access": "unverified",
                "verified_resources": tuple(results),
            }
        except Exception as exc:
            return {
                "verified": False,
                "native_descriptor_verified": False,
                "real_effective_access_verified": False,
                "reason": "native ACL inspection failed",
                "error_type": type(exc).__name__,
            }


class OfflineAclAdapter:
    _STAGE_ORDER = {"payload": 0, "credentials": 1, "future-resources": 2}
    _PREPARE_DIRECTORIES = frozenset({"core-logs", "miner-logs"})

    def __init__(
        self,
        filesystem_boundary: FilesystemSafetyBoundary | None = None,
    ):
        self.allow_real_mutation = False
        self.offline_mutation_authorized = True
        self.filesystem_boundary = filesystem_boundary or LocalFilesystemSafetyBoundary()
        self.stage = None
        self.inventory: dict[str, dict] = {}
        self.object_identities: dict[str, object] = {}
        self.applied_resources: set[str] = set()
        self._expected_policy: dict[str, ResourceAcl] = {}
        self._applied_policy: dict[str, ResourceAcl] = {}
        self._root: str | None = None
        self._future_resources_deferred = False

    def defer_future_resources(self) -> None:
        if self.stage != "credentials":
            raise AclPolicyError("future resources may be deferred only after credentials")
        if not (_PAYLOAD_REQUIRED | _CREDENTIAL_RESOURCES).issubset(
            self.applied_resources
        ):
            raise AclPolicyError("payload and credential ACL stages are incomplete")
        if self._root is None:
            raise AclPolicyError("ACL transaction runtime root is unavailable")
        mapping = resource_path_map(self._root)
        for name in _FUTURE_RESOURCES:
            observed = self._inspect_path(
                mapping[name],
                _RESOURCE_TYPES[name],
                allow_missing=True,
            )
            if observed.get("exists") is True:
                raise AclPolicyError("created future resources cannot be deferred")
        self._future_resources_deferred = True

    def begin_stage(self, stage: str) -> None:
        if stage not in self._STAGE_ORDER:
            raise AclPolicyError("unknown ACL provisioning stage")
        if self.stage is None:
            if stage != "payload":
                raise AclPolicyError("ACL stages cannot be skipped")
        elif self._STAGE_ORDER[stage] != self._STAGE_ORDER[self.stage] + 1:
            raise AclPolicyError("ACL stages cannot be skipped or repeated")
        if stage == "credentials" and not _PAYLOAD_REQUIRED.issubset(
            self.applied_resources
        ):
            raise AclPolicyError("payload ACL stage is incomplete")
        if stage == "future-resources":
            if not (_PAYLOAD_REQUIRED | _CREDENTIAL_RESOURCES).issubset(
                self.applied_resources
            ):
                raise AclPolicyError("credential ACL stage is incomplete")
            if not self._future_resources_deferred:
                mapping = resource_path_map(self._root) if self._root else {}
                for name in _FUTURE_RESOURCES:
                    observed = self._inspect_path(
                        mapping[name],
                        _RESOURCE_TYPES[name],
                        allow_missing=True,
                    )
                    if observed.get("exists") is not True:
                        raise AclPolicyError(
                            "future resource stage requires every created resource"
                        )
        self.stage = stage

    def _resources_for_stage(
        self,
        policy: tuple[ResourceAcl, ...],
    ) -> tuple[ResourceAcl, ...]:
        if self.stage == "payload":
            return tuple(
                item for item in policy
                if item.resource not in _CREDENTIAL_RESOURCES
                and item.resource not in _FUTURE_RESOURCES
            )
        if self.stage == "credentials":
            return tuple(
                item for item in policy
                if item.resource in _CREDENTIAL_RESOURCES
            )
        if self.stage == "future-resources":
            return () if self._future_resources_deferred else tuple(
                item for item in policy
                if item.resource in _FUTURE_RESOURCES
            )
        raise AclPolicyError("ACL provisioning stage was not selected")

    def _inspect_path(
        self,
        path: str,
        resource_type: str,
        *,
        allow_missing: bool = False,
    ) -> dict:
        try:
            result = self.filesystem_boundary.inspect(path, resource_type)
        except AclPolicyError:
            raise
        except Exception as exc:
            raise AclPolicyError("filesystem safety inspection failed") from exc
        if not isinstance(result, dict):
            raise AclPolicyError("filesystem safety boundary returned malformed data")
        if result.get("exists") is not True:
            if allow_missing:
                return result
            raise AclPolicyError("mandatory ACL resource is missing")
        if result.get("is_reparse") is not False:
            raise AclPolicyError("reparse-point ACL resource rejected")
        if result.get("is_directory") is not (resource_type == "directory"):
            raise AclPolicyError("ACL resource type does not match filesystem object")
        if resource_type == "file" and result.get("hard_link_count") != 1:
            raise AclPolicyError("hard-linked protected resource rejected")
        if result.get("object_id") is None:
            raise AclPolicyError("filesystem object identity unavailable")
        if self._root is not None:
            root = Path(self._root)
            target = Path(path)
            try:
                target.relative_to(root)
            except ValueError as exc:
                raise AclPolicyError("ACL path escapes the approved runtime root") from exc
            ancestor = target.parent
            while ancestor != root and root in ancestor.parents:
                try:
                    parent_result = self.filesystem_boundary.inspect(
                        str(ancestor), "directory"
                    )
                except Exception as exc:
                    raise AclPolicyError("ancestor path safety inspection failed") from exc
                if (
                    not isinstance(parent_result, dict)
                    or parent_result.get("exists") is not True
                    or parent_result.get("is_reparse") is not False
                    or parent_result.get("is_directory") is not True
                    or parent_result.get("object_id") is None
                ):
                    raise AclPolicyError("unsafe ACL ancestor path")
                ancestor = ancestor.parent
        return result

    @staticmethod
    def _descriptor_for(resource: ResourceAcl) -> dict:
        return {
            "owner": resource.owner,
            "protected": resource.protected,
            "inherited": False,
            "aces": [
                {
                    "type": rule.ace_type,
                    "sid": rule.identity,
                    "mask": _mask_for_rule(rule),
                    "inherit": rule.inherit,
                    "inherit_only": False,
                    "no_propagate": False,
                    "inherited": False,
                }
                for rule in resource.rules
            ],
        }

    @staticmethod
    def _require_temporary_root(root: str) -> None:
        temp_root = os.path.normcase(os.path.abspath(tempfile.gettempdir()))
        requested_root = os.path.normcase(os.path.abspath(root))
        try:
            common = os.path.commonpath((temp_root, requested_root))
        except (OSError, ValueError) as exc:
            raise AclPolicyError("offline ACL root is outside temporary storage") from exc
        if common != temp_root or requested_root == temp_root:
            raise AclPolicyError("offline ACL root is outside temporary storage")

    def _prepare_directory(self, path: str) -> None:
        parent = str(Path(path).parent)
        parent_info = self._inspect_path(parent, "directory")
        if parent_info.get("exists") is not True:
            raise AclPolicyError("directory parent is missing")
        try:
            Path(path).mkdir()
        except OSError as exc:
            raise AclPolicyError("protected directory preparation failed") from exc
        self._inspect_path(path, "directory")

    def apply_resource_policy(
        self,
        root: str,
        policy: tuple[ResourceAcl, ...],
    ) -> dict:
        validate_resource_acl_policy(
            policy,
            root,
            allow_subset=self.stage == "credentials",
        )
        self._require_temporary_root(root)
        current_root = str(_canonical_root(root))
        if self._root is not None and self._root != current_root:
            raise AclPolicyError("ACL transaction runtime root changed")
        self._root = current_root
        mapping = resource_path_map(root)
        selected = self._resources_for_stage(policy)
        if self.stage == "credentials" and {
            item.resource for item in policy
        } != _CREDENTIAL_RESOURCES:
            raise AclPolicyError("credential ACL stage is incomplete")
        for item in policy:
            previous = self._expected_policy.get(item.resource)
            if previous is not None and previous != item:
                raise AclPolicyError("ACL policy changed during the transaction")
            self._expected_policy[item.resource] = item

        if self.stage == "credentials":
            if not _PAYLOAD_REQUIRED.issubset(self.applied_resources):
                raise AclPolicyError("payload ACL stage is incomplete")

        for resource in selected:
            path = mapping[resource.resource]
            if (
                self.stage == "payload"
                and resource.resource in self._PREPARE_DIRECTORIES
            ):
                existing = self._inspect_path(
                    path,
                    resource.resource_type,
                    allow_missing=True,
                )
                if existing.get("exists") is not True:
                    self._prepare_directory(path)
            observed = self._inspect_path(path, resource.resource_type)
            identity = observed["object_id"]
            previous = self.object_identities.get(resource.resource)
            if previous is not None and previous != identity:
                raise AclPolicyError("resource object identity changed")
            self.object_identities[resource.resource] = identity
            self.inventory[resource.resource] = self._descriptor_for(resource)
            self.applied_resources.add(resource.resource)
            self._applied_policy[resource.resource] = resource

        return {
            "applied": True,
            "stage": self.stage,
            "synthetic": True,
            "synthetic_descriptor_applied": True,
            "native_descriptor_applied": False,
            "resource_count": len(selected),
            "applied_resources": tuple(item.resource for item in selected),
        }

    def verify_resource_policy(
        self,
        root: str,
        policy: tuple[ResourceAcl, ...],
    ) -> dict:
        validate_resource_acl_policy(
            policy,
            root,
            allow_subset=self.stage == "credentials",
        )
        self._require_temporary_root(root)
        current_root = str(_canonical_root(root))
        if self._root != current_root:
            raise AclPolicyError("ACL transaction runtime root mismatch")
        for item in policy:
            previous = self._expected_policy.get(item.resource)
            if previous is not None and previous != item:
                raise AclPolicyError("ACL policy changed during the transaction")
            self._expected_policy[item.resource] = item

        if self.stage == "payload":
            required = _PAYLOAD_REQUIRED
            verify_names = required
        elif self.stage == "credentials":
            if {item.resource for item in policy} != _CREDENTIAL_RESOURCES:
                raise AclPolicyError("credential ACL stage is incomplete")
            required = _PAYLOAD_REQUIRED | _CREDENTIAL_RESOURCES
            verify_names = required
        elif self.stage == "future-resources":
            required = _PAYLOAD_REQUIRED | _CREDENTIAL_RESOURCES
            if not self._future_resources_deferred:
                required |= _FUTURE_RESOURCES
            verify_names = required
        else:
            raise AclPolicyError("ACL provisioning stage was not selected")

        mapping = resource_path_map(root)
        missing = []
        mismatched = []
        for name in sorted(verify_names):
            expected = self._expected_policy.get(name)
            if expected is None or name not in self.applied_resources:
                missing.append(name)
                continue
            if self._applied_policy.get(name) != expected:
                mismatched.append(name)
                continue
            observed = self._inspect_path(
                mapping[name],
                expected.resource_type,
            )
            if observed["object_id"] != self.object_identities.get(name):
                raise AclPolicyError("resource object identity changed after ACL application")
            result = inspect_security_descriptor(
                self.inventory.get(name),
                expected.owner,
                expected.rules,
            )
            if result.get("verified") is not True:
                mismatched.append(name)

        deferred = sorted(
            item.resource
            for item in self._expected_policy.values()
            if item.resource not in self.applied_resources
        )
        verified = not missing and not mismatched
        credential_parents_verified = (
            self.stage == "payload"
            and verified
            and {"testnet-data", "protected-config"}.issubset(self.applied_resources)
        )
        return {
            "verified": verified,
            "stage": self.stage,
            "synthetic": True,
            "synthetic_descriptor_verified": verified,
            "native_descriptor_verified": False,
            "real_effective_access_verified": False,
            "effective_access": "unverified",
            "missing_resources": tuple(missing),
            "mismatched_resources": tuple(mismatched),
            "pending_resources": tuple(deferred),
            "future_resources_verified": (
                not self._future_resources_deferred
                and _FUTURE_RESOURCES.issubset(self.applied_resources)
                and not missing
                and not mismatched
            ),
            "future_resources_deferred": self._future_resources_deferred,
            "production_acl_complete": False,
            "credential_creation_parent_descriptors_verified": credential_parents_verified,
        }
