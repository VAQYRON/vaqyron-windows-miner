"""Read-only Windows verification boundaries for the hybrid runtime."""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes as wintypes
import hashlib
import hmac
import http.client
import json
import os
import re
import socket
import struct
import subprocess
import time
from dataclasses import dataclass, field, replace
from pathlib import PureWindowsPath, PurePosixPath
from typing import Protocol
from urllib.parse import quote

from config.hybrid_runtime import (
    HYBRID_RUNTIME_DESCRIPTOR_MAX_BYTES,
    HYBRID_RUNTIME_DESCRIPTOR_SCHEMA,
    HybridRuntimeConfiguration,
    HybridRuntimeDescriptor,
    is_supported_runtime_configuration,
)
from config.network_profiles import require_activation_allowed
from config.rpc_policy import (
    CORE_OWNER_BITCOIND_RPC_WHITELIST,
    MINER_RPC_METHODS,
)
from config.service_access_policy import AccessRule
from config.service_sid import calculate_service_sid
from miner.windows_descriptor_boundary import InstalledRuntimeDescriptorSnapshot
from miner.windows_process_command_line import (
    ProcessCommandLineError,
    command_line_to_arguments,
    query_process_command_line,
)


HYBRID_RUNTIME_MANIFEST_FILENAME = "hybrid-runtime-manifest.json"
HYBRID_INSTALLATION_AUTHORIZATION_FILENAME = (
    "hybrid-installation-authorization.json"
)
_MAX_AUTHORIZATION_BYTES = 64 * 1024
_MAX_RUNTIME_MANIFEST_BYTES = 64 * 1024
_MAX_VERIFIED_PAYLOAD_BYTES = 64 * 1024 * 1024
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_SID_RE = re.compile(r"S-1-[0-9]+(?:-[0-9]+)*", re.IGNORECASE)
_TOKEN_USER_CLASS = 1
_TOKEN_GROUPS_CLASS = 2
_TOKEN_RESTRICTED_SIDS_CLASS = 11
_ERROR_INSUFFICIENT_BUFFER = 122
_MAX_TOKEN_INFORMATION_BYTES = 1024 * 1024
_MAX_TOKEN_GROUPS = 4096
_MAX_SID_SUBAUTHORITIES = 15
_RPC_PASSWORD_RE = re.compile(r"[A-Za-z0-9_-]{43}")
_RPC_READ_METHODS = frozenset(
    {"getblockchaininfo", "getblockhash", "getwalletinfo", "listwallets"}
)
_REQUIRED_PAYLOADS = {
    "core-bin/bitcoind.exe": ("core_bin", "bitcoind.exe"),
    "core-bin/event_core.dll": ("core_bin", "event_core.dll"),
    "core-bin/event_extra.dll": ("core_bin", "event_extra.dll"),
    "core-bin/sqlite3.dll": ("core_bin", "sqlite3.dll"),
    "core-bin/msvcp140.dll": ("core_bin", "msvcp140.dll"),
    "core-bin/msvcp140_atomic_wait.dll": (
        "core_bin",
        "msvcp140_atomic_wait.dll",
    ),
    "core-bin/vcruntime140.dll": ("core_bin", "vcruntime140.dll"),
    "core-bin/vcruntime140_1.dll": ("core_bin", "vcruntime140_1.dll"),
    "miner-bin/vaqyron_mining_worker.dll": (
        "miner_bin",
        "vaqyron_mining_worker.dll",
    ),
    "miner-bin/vaqyron_yespower_bridge.dll": (
        "miner_bin",
        "vaqyron_yespower_bridge.dll",
    ),
    "miner-bin/vcruntime140.dll": ("miner_bin", "vcruntime140.dll"),
    "miner-bin/vcruntime140_1.dll": ("miner_bin", "vcruntime140_1.dll"),
    "miner-bin/msvcp140.dll": ("miner_bin", "msvcp140.dll"),
    "miner-bin/msvcp140_atomic_wait.dll": (
        "miner_bin",
        "msvcp140_atomic_wait.dll",
    ),
    "python/python.exe": ("python_runtime", "python.exe"),
    "python/python314.dll": ("python_runtime", "python314.dll"),
    "python/python3.dll": ("python_runtime", "python3.dll"),
}
_MANIFEST_FIELDS = frozenset(
    {"schema_version", "installation_id", "network", "genesis", "files"}
)
_AUTHORIZATION_V1_FIELDS = frozenset(
    {
        "schema_version",
        "authorization_id",
        "installation_id",
        "network",
        "genesis",
        "binary_root",
        "data_root",
        "descriptor_sha256",
        "descriptor_volume_serial",
        "descriptor_file_id",
        "runtime_manifest_sha256",
        "approved_peers_sha256",
        "core_service",
        "core_service_sid",
        "core_service_command_sha256",
        "miner_service",
        "miner_service_sid",
        "miner_service_command_sha256",
    }
)
_AUTHORIZATION_FIELDS = _AUTHORIZATION_V1_FIELDS | {
    "provisioning_evidence",
}
_PROVISIONING_EVIDENCE_FIELDS = frozenset({
    "schema_version",
    "installation_id",
    "network",
    "snapshots",
})
_PROVISIONING_SNAPSHOT_FIELDS = frozenset({
    "path",
    "identity",
    "size",
    "is_directory",
    "hard_link_count",
    "is_reparse",
    "delete_pending",
    "owner_sid",
    "security_descriptor",
    "sha256",
})


class HybridVerificationError(RuntimeError):
    pass


class HybridVerificationStageError(HybridVerificationError):
    def __init__(self, diagnostic_stage: str, message: str):
        self.diagnostic_stage = diagnostic_stage
        super().__init__(message)


def _native_verification_api_error(
    message: str,
    native_api: str,
    native_error_code: int,
) -> HybridVerificationError:
    error = HybridVerificationError(message)
    error.native_api = native_api
    error.native_error_code = native_error_code
    return error


@dataclass(frozen=True, slots=True)
class NativePathSnapshot:
    path: str
    identity: tuple[int, str]
    size: int
    is_directory: bool
    hard_link_count: int
    is_reparse: bool
    delete_pending: bool
    owner_sid: str
    security_descriptor: dict
    sha256: str | None = None
    content: bytes | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class NativeServiceConfiguration:
    service_name: str
    service_account: str
    executable_path: str
    arguments: tuple[str, ...]
    service_type: int
    start_type: int
    service_sid_type: int
    command_line: str = field(repr=False)
    dependencies: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class NativeServiceProcess:
    service_name: str
    state: str
    process_id: int


@dataclass(frozen=True, slots=True)
class NativeProcessIdentity:
    process_id: int
    creation_time: int
    user_sid: str
    enabled_sids: tuple[str, ...]
    executable_path: str
    executable_size: int
    executable_sha256: str
    parent_process_id: int | None = None
    command_line: tuple[str, ...] | None = field(default=None, repr=False)
    restricted_sids: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class NativePipeProcessIds:
    server_process_id: int
    client_process_id: int
    owner_sid: str
    security_descriptor: dict


@dataclass(frozen=True, slots=True)
class NativeRpcListener:
    local_address: str
    local_port: int
    process_id: int


@dataclass(frozen=True, slots=True)
class NativeTcpConnectionOwner:
    local_address: str
    local_port: int
    remote_address: str
    remote_port: int
    process_id: int
    process_creation_time: int | None = None


class HybridVerificationApi(Protocol):
    def inspect_path(
        self,
        path: str,
        *,
        read_content: bool = False,
        max_bytes: int = 0,
    ) -> NativePathSnapshot: ...

    def query_service_configuration(
        self,
        service_name: str,
    ) -> NativeServiceConfiguration: ...

    def query_service_process(self, service_name: str) -> NativeServiceProcess: ...

    def inspect_process(self, process_id: int) -> NativeProcessIdentity: ...

    def child_process_ids(self, parent_process_id: int) -> tuple[int, ...]: ...

    def pipe_process_ids(self, pipe_handle: int) -> NativePipeProcessIds: ...

    def rpc_listener(self, host: str, port: int) -> NativeRpcListener: ...
    def tcp_connection_owner(
        self,
        local_address: str,
        local_port: int,
        remote_address: str,
        remote_port: int,
    ) -> NativeTcpConnectionOwner: ...


class _QUERY_SERVICE_CONFIGW(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wintypes.DWORD),
        ("dwStartType", wintypes.DWORD),
        ("dwErrorControl", wintypes.DWORD),
        ("lpBinaryPathName", wintypes.LPWSTR),
        ("lpLoadOrderGroup", wintypes.LPWSTR),
        ("dwTagId", wintypes.DWORD),
        ("lpDependencies", ctypes.c_void_p),
        ("lpServiceStartName", wintypes.LPWSTR),
        ("lpDisplayName", wintypes.LPWSTR),
    ]


class _SERVICE_STATUS_PROCESS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wintypes.DWORD),
        ("dwCurrentState", wintypes.DWORD),
        ("dwControlsAccepted", wintypes.DWORD),
        ("dwWin32ExitCode", wintypes.DWORD),
        ("dwServiceSpecificExitCode", wintypes.DWORD),
        ("dwCheckPoint", wintypes.DWORD),
        ("dwWaitHint", wintypes.DWORD),
        ("dwProcessId", wintypes.DWORD),
        ("dwServiceFlags", wintypes.DWORD),
    ]


class _SERVICE_SID_INFO(ctypes.Structure):
    _fields_ = [("dwServiceSidType", wintypes.DWORD)]


class _FILETIME(ctypes.Structure):
    _fields_ = [
        ("dwLowDateTime", wintypes.DWORD),
        ("dwHighDateTime", wintypes.DWORD),
    ]


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]


class _TOKEN_USER(ctypes.Structure):
    _fields_ = [("User", _SID_AND_ATTRIBUTES)]


class _TOKEN_GROUPS_ONE(ctypes.Structure):
    _fields_ = [
        ("GroupCount", wintypes.DWORD),
        ("Groups", _SID_AND_ATTRIBUTES * 1),
    ]


def _sid_from_token_buffer(
    pointer: int,
    buffer: ctypes.Array,
    buffer_length: int,
    *,
    minimum_offset: int = 0,
) -> str:
    if (
        type(pointer) is not int
        or type(buffer_length) is not int
        or type(minimum_offset) is not int
        or buffer_length < 0
        or buffer_length > len(buffer)
        or minimum_offset < 0
        or minimum_offset > buffer_length
    ):
        raise HybridVerificationError("Hybrid token SID buffer bounds are invalid")
    base = ctypes.addressof(buffer)
    end = base + buffer_length
    if (
        pointer < base + minimum_offset
        or pointer + 8 > end
    ):
        raise HybridVerificationError("Hybrid token SID pointer is out of bounds")
    header = ctypes.string_at(pointer, 8)
    revision = header[0]
    subauthority_count = header[1]
    sid_length = 8 + subauthority_count * ctypes.sizeof(wintypes.DWORD)
    if (
        revision != 1
        or subauthority_count > _MAX_SID_SUBAUTHORITIES
        or pointer + sid_length > end
    ):
        raise HybridVerificationError("Hybrid token SID length is malformed")
    authority = int.from_bytes(header[2:8], "big")
    subauthorities = [
        int.from_bytes(
            ctypes.string_at(
                pointer + 8 + index * ctypes.sizeof(wintypes.DWORD),
                ctypes.sizeof(wintypes.DWORD),
            ),
            "little",
        )
        for index in range(subauthority_count)
    ]
    return "S-1-" + str(authority) + "".join(
        "-" + str(value) for value in subauthorities
    )


def _token_group_sids(
    buffer: ctypes.Array,
    buffer_length: int,
    *,
    enabled_only: bool,
) -> tuple[str, ...]:
    if type(enabled_only) is not bool:
        raise HybridVerificationError("Hybrid token SID selection is invalid")
    offset = _TOKEN_GROUPS_ONE.Groups.offset
    item_size = ctypes.sizeof(_SID_AND_ATTRIBUTES)
    if (
        type(buffer_length) is not int
        or buffer_length < offset
        or buffer_length > len(buffer)
    ):
        raise HybridVerificationError("Hybrid token group buffer is truncated")
    group_count = int(wintypes.DWORD.from_buffer(buffer).value)
    entries_end = offset + group_count * item_size
    if group_count > _MAX_TOKEN_GROUPS or entries_end > buffer_length:
        raise HybridVerificationError("Hybrid token group count exceeds its buffer")
    result = set()
    for index in range(group_count):
        entry = _SID_AND_ATTRIBUTES.from_buffer(
            buffer,
            offset + index * item_size,
        )
        pointer = int(entry.Sid or 0)
        sid = _sid_from_token_buffer(
            pointer,
            buffer,
            buffer_length,
            minimum_offset=entries_end,
        )
        if enabled_only and not int(entry.Attributes) & 0x00000004:
            continue
        result.add(sid)
    return tuple(sorted(result, key=str.casefold))


class _TCP_ROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("state", wintypes.DWORD),
        ("local_address", wintypes.DWORD),
        ("local_port", wintypes.DWORD),
        ("remote_address", wintypes.DWORD),
        ("remote_port", wintypes.DWORD),
        ("process_id", wintypes.DWORD),
    ]


def _read_service_dependencies(
    address: int | None,
    maximum_characters: int,
) -> tuple[str, ...]:
    if address is None or address == 0:
        return ()
    if (
        type(address) is not int
        or type(maximum_characters) is not int
        or maximum_characters < 2
    ):
        raise HybridVerificationError(
            "Hybrid service dependency buffer is invalid"
        )

    values = ctypes.cast(
        address,
        ctypes.POINTER(wintypes.WCHAR),
    )
    dependencies = []
    current = []
    for index in range(maximum_characters):
        character = values[index]
        if character != "\x00":
            current.append(character)
        elif current:
            dependencies.append("".join(current))
            current.clear()
        else:
            return tuple(dependencies)

    raise HybridVerificationError(
        "Hybrid service dependency list is unterminated"
    )


class Win32HybridVerificationApi:
    """Concrete, read-only Win32 inspection; no service or file mutation APIs."""

    _SC_MANAGER_CONNECT = 0x0001
    _SERVICE_QUERY_CONFIG = 0x0001
    _SERVICE_QUERY_STATUS = 0x0004
    _SERVICE_CONFIG_SERVICE_SID_INFO = 5
    _SERVICE_WIN32_OWN_PROCESS = 0x0010
    _SERVICE_AUTO_START = 2
    _SERVICE_SID_TYPES = frozenset({3})

    @staticmethod
    def _service_api_error(
        operation: str,
        service_name: str,
        phase: str,
        error_code: int | None = None,
    ) -> HybridVerificationError:
        if error_code is None:
            error_code = ctypes.get_last_error()
        return _native_verification_api_error(
            f"Windows service {service_name} operation {operation} failed "
            f"during {phase} (Win32 error {error_code})",
            operation,
            int(error_code),
        )

    def __init__(self) -> None:
        if os.name != "nt":
            raise HybridVerificationError(
                "Hybrid native verification requires Windows"
            )

    @staticmethod
    def _library(name: str):
        try:
            return ctypes.WinDLL(name, use_last_error=True)
        except OSError as exc:
            raise HybridVerificationError(
                f"Windows verification library is unavailable: {name}"
            ) from exc

    _CORE_STATE_LEDGER_FILES = frozenset(
        {
            "mining-authorizations.sqlite3",
            "mining-authorizations.checkpoint",
            "mining-authorizations.transition",
            "physical-mining-evidence.sqlite3",
        }
    )

    def inspect_path(
        self,
        path: str,
        *,
        read_content: bool = False,
        max_bytes: int = 0,
    ) -> NativePathSnapshot:
        return self._inspect_path(
            path,
            read_content=read_content,
            max_bytes=max_bytes,
            allow_zero_size=False,
            allow_shared_write=False,
        )

    def inspect_ledger_file(
        self,
        path: str,
    ) -> NativePathSnapshot:
        if (
            type(path) is not str
            or PureWindowsPath(path).name.casefold()
            not in self._CORE_STATE_LEDGER_FILES
        ):
            raise HybridVerificationError(
                "Native ledger inspection is restricted to Core-state ledger files"
            )
        return self._inspect_path(
            path,
            read_content=False,
            max_bytes=0,
            allow_zero_size=True,
            allow_shared_write=True,
        )

    def _inspect_path(
        self,
        path: str,
        *,
        read_content: bool = False,
        max_bytes: int = 0,
        allow_zero_size: bool = False,
        allow_shared_write: bool = False,
    ) -> NativePathSnapshot:
        if (
            type(path) is not str
            or type(read_content) is not bool
            or type(max_bytes) is not int
            or type(allow_zero_size) is not bool
            or type(allow_shared_write) is not bool
            or (read_content and (allow_zero_size or allow_shared_write))
            or (read_content and not 1 <= max_bytes <= _MAX_VERIFIED_PAYLOAD_BYTES)
            or (not read_content and max_bytes != 0)
        ):
            raise HybridVerificationError("Native path inspection request is invalid")
        from provisioning.acl_policy import (
            AclPolicyError,
            WindowsAclProvider,
            _WindowsNativeApi,
        )

        native = _WindowsNativeApi()
        acl_provider = WindowsAclProvider(api=native)
        ancestors = acl_provider._open_safe_ancestors(path)
        handle = None
        try:
            target = PureWindowsPath(path)
            core_parent = None
            if (
                read_content and target.name.casefold() == "bitcoind.exe"
                and target.parent.name.casefold() == "core-bin"
                and target.parent.parent.name.casefold() == "vaqyron"
            ):
                parent = ancestors[-1]
                native.verify_exact_handle_path(parent, str(target.parent))
                core_parent = (native.identity(parent), native.descriptor(parent))
            access = 0x00000080 | 0x00020000
            if read_content:
                access |= 0x80000000
            share_mode = (
                _WindowsNativeApi.FILE_SHARE_READ_WRITE
                if allow_shared_write
                else _WindowsNativeApi.FILE_SHARE_READ
            )
            handle = native.open_handle(
                path,
                access,
                share_mode=share_mode,
            )
            native.verify_exact_handle_path(handle, path)
            identity = native.identity(handle)
            size = native.file_size(handle)
            descriptor = native.descriptor(handle)
            content = None
            digest = None
            if identity.get("is_directory") is False and read_content:
                if type(size) is not int or not 1 <= size <= max_bytes:
                    raise HybridVerificationError("Native file size is outside bounds")
                content = native.read_file(handle)
                digest = hashlib.sha256(content).hexdigest()
            elif identity.get("is_directory") is False:
                min_size = 0 if allow_zero_size else 1
                if type(size) is not int or size < min_size:
                    raise HybridVerificationError("Native file size is invalid")
            elif read_content:
                raise HybridVerificationError("Directory content cannot be read")
            current_identity = native.identity(handle)
            current_size = native.file_size(handle)
            current_descriptor = native.descriptor(handle)
            native.verify_exact_handle_path(handle, path)
            if (
                current_identity != identity
                or current_size != size
                or current_descriptor != descriptor
                or (
                    content is not None
                    and (type(content) is not bytes or len(content) != size)
                )
            ):
                raise HybridVerificationError("Native path changed during inspection")
            if core_parent is not None:
                native.verify_exact_handle_path(parent, str(target.parent))
                if (native.identity(parent), native.descriptor(parent)) != core_parent:
                    raise HybridVerificationError("Hybrid Core parent changed during inspection")
            return NativePathSnapshot(
                path=path,
                identity=identity["object_id"],
                size=size,
                is_directory=identity["is_directory"],
                hard_link_count=identity["hard_link_count"],
                is_reparse=identity["is_reparse"],
                delete_pending=identity["delete_pending"],
                owner_sid=descriptor["owner"],
                security_descriptor=descriptor,
                sha256=digest,
                content=content,
            )
        except AclPolicyError as exc:
            raise HybridVerificationError(
                "Native path inspection failed"
            ) from exc
        finally:
            if handle is not None:
                native.close_handle(handle)
            for ancestor in reversed(ancestors):
                native.close_handle(ancestor)

    def query_service_configuration(
        self,
        service_name: str,
    ) -> NativeServiceConfiguration:
        if type(service_name) is not str or not re.fullmatch(
            r"[A-Za-z0-9-]{1,256}", service_name
        ):
            raise HybridVerificationError("Hybrid service name is invalid")
        advapi32 = self._library("advapi32")
        kernel32 = self._library("kernel32")
        advapi32.OpenSCManagerW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.DWORD,
        ]
        advapi32.OpenSCManagerW.restype = wintypes.HANDLE
        advapi32.OpenServiceW.argtypes = [
            wintypes.HANDLE,
            wintypes.LPCWSTR,
            wintypes.DWORD,
        ]
        advapi32.OpenServiceW.restype = wintypes.HANDLE
        advapi32.CloseServiceHandle.argtypes = [wintypes.HANDLE]
        advapi32.CloseServiceHandle.restype = wintypes.BOOL
        advapi32.QueryServiceConfigW.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.QueryServiceConfigW.restype = wintypes.BOOL
        advapi32.QueryServiceConfig2W.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.QueryServiceConfig2W.restype = wintypes.BOOL
        manager = advapi32.OpenSCManagerW(
            None,
            None,
            self._SC_MANAGER_CONNECT,
        )
        if not manager:
            raise self._service_api_error(
                "OpenSCManagerW",
                service_name,
                "service configuration query",
            )
        service = None
        try:
            service = advapi32.OpenServiceW(
                manager,
                service_name,
                self._SERVICE_QUERY_CONFIG,
            )
            if not service:
                raise self._service_api_error(
                    "OpenServiceW",
                    service_name,
                    "service configuration query",
                )
            needed = wintypes.DWORD()
            sized = advapi32.QueryServiceConfigW(
                service,
                None,
                0,
                ctypes.byref(needed),
            )
            if not sized and ctypes.get_last_error() != 122:
                raise self._service_api_error(
                    "QueryServiceConfigW",
                    service_name,
                    "service configuration sizing",
                )
            if not 1 <= needed.value <= 65536:
                raise self._service_api_error(
                    "QueryServiceConfigW buffer sizing",
                    service_name,
                    "service configuration query",
                )
            buffer = ctypes.create_string_buffer(needed.value)
            if not advapi32.QueryServiceConfigW(
                service,
                buffer,
                needed.value,
                ctypes.byref(needed),
            ):
                raise self._service_api_error(
                    "QueryServiceConfigW",
                    service_name,
                    "service configuration query",
                )
            config = ctypes.cast(
                buffer,
                ctypes.POINTER(_QUERY_SERVICE_CONFIGW),
            ).contents
            sid_info = _SERVICE_SID_INFO()
            needed_sid = wintypes.DWORD()
            if not advapi32.QueryServiceConfig2W(
                service,
                self._SERVICE_CONFIG_SERVICE_SID_INFO,
                ctypes.byref(sid_info),
                ctypes.sizeof(sid_info),
                ctypes.byref(needed_sid),
            ):
                raise self._service_api_error(
                    "QueryServiceConfig2W",
                    service_name,
                    "restricted service SID query",
                )
            dependencies = _read_service_dependencies(
                config.lpDependencies,
                needed.value // ctypes.sizeof(wintypes.WCHAR),
            )
            command_line = config.lpBinaryPathName
            account = config.lpServiceStartName
            if (
                type(command_line) is not str
                or not command_line
                or type(account) is not str
                or not account
            ):
                raise HybridVerificationError(
                    "Hybrid service configuration fields are missing"
                )
            arguments = self._command_line_arguments(command_line)
            if not arguments:
                raise HybridVerificationError(
                    "Hybrid service command line is malformed"
                )
            return NativeServiceConfiguration(
                service_name=service_name,
                service_account=account,
                executable_path=arguments[0],
                arguments=arguments[1:],
                service_type=int(config.dwServiceType),
                start_type=int(config.dwStartType),
                service_sid_type=int(sid_info.dwServiceSidType),
                command_line=command_line,
                dependencies=dependencies,
            )
        finally:
            if service:
                advapi32.CloseServiceHandle(service)
            advapi32.CloseServiceHandle(manager)

    def _command_line_arguments(self, command_line: str) -> tuple[str, ...]:
        try:
            return command_line_to_arguments(command_line)
        except ProcessCommandLineError as exc:
            raise HybridVerificationError(
                "Hybrid service command line is invalid"
            ) from exc

    def query_service_process(self, service_name: str) -> NativeServiceProcess:
        advapi32 = self._library("advapi32")
        advapi32.OpenSCManagerW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.DWORD,
        ]
        advapi32.OpenSCManagerW.restype = wintypes.HANDLE
        advapi32.OpenServiceW.argtypes = [
            wintypes.HANDLE,
            wintypes.LPCWSTR,
            wintypes.DWORD,
        ]
        advapi32.OpenServiceW.restype = wintypes.HANDLE
        advapi32.QueryServiceStatusEx.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.QueryServiceStatusEx.restype = wintypes.BOOL
        advapi32.CloseServiceHandle.argtypes = [wintypes.HANDLE]
        advapi32.CloseServiceHandle.restype = wintypes.BOOL
        manager = advapi32.OpenSCManagerW(
            None,
            None,
            self._SC_MANAGER_CONNECT,
        )
        if not manager:
            raise self._service_api_error(
                "OpenSCManagerW",
                service_name,
                "service status query",
            )
        service = None
        try:
            service = advapi32.OpenServiceW(
                manager,
                service_name,
                self._SERVICE_QUERY_STATUS,
            )
            if not service:
                raise self._service_api_error(
                    "OpenServiceW",
                    service_name,
                    "service status query",
                )
            status = _SERVICE_STATUS_PROCESS()
            needed = wintypes.DWORD()
            if not advapi32.QueryServiceStatusEx(
                service,
                0,
                ctypes.byref(status),
                ctypes.sizeof(status),
                ctypes.byref(needed),
            ):
                raise self._service_api_error(
                    "QueryServiceStatusEx",
                    service_name,
                    "service status query",
                )
            states = {
                1: "stopped",
                2: "start_pending",
                3: "stop_pending",
                4: "running",
                5: "continue_pending",
                6: "pause_pending",
                7: "paused",
            }
            state = states.get(int(status.dwCurrentState), "unknown")
            process_id = (
                int(status.dwProcessId)
                if state in {"running", "start_pending", "stop_pending"}
                else 0
            )
            return NativeServiceProcess(service_name, state, process_id)
        finally:
            if service:
                advapi32.CloseServiceHandle(service)
            advapi32.CloseServiceHandle(manager)

    @classmethod
    def release_pinned_handles(cls, process_id: int | None = None) -> int:
        cache_lock = getattr(cls, "_process_image_digest_lock", None)
        cache = getattr(cls, "_process_image_digest_cache", None)
        if cache_lock is None or cache is None:
            return 0
        from provisioning.acl_policy import _WindowsNativeApi

        native_api = _WindowsNativeApi()
        closed = 0
        with cache_lock:
            keys = [
                k for k in list(cache.keys())
                if process_id is None or k[0] == process_id
            ]
            for key in keys:
                entry = cache.pop(key, None)
                if entry is not None:
                    try:
                        native_api.close_handle(entry[3])
                    except Exception:
                        pass
                    closed += 1
        return closed

    def inspect_process(self, process_id: int) -> NativeProcessIdentity:
        if type(process_id) is not int or not 0 < process_id <= 0xFFFFFFFF:
            raise HybridVerificationError("Hybrid process ID is invalid")
        kernel32 = self._library("kernel32")
        advapi32 = self._library("advapi32")
        kernel32.OpenProcess.argtypes = [
            wintypes.DWORD,
            wintypes.BOOL,
            wintypes.DWORD,
        ]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        process = kernel32.OpenProcess(0x1000, False, process_id)
        if not process or process in (-1, ctypes.c_void_p(-1).value):
            type(self).release_pinned_handles(process_id)
            error_code = ctypes.get_last_error() if not process else 6
            raise _native_verification_api_error(
                "Hybrid process cannot be inspected",
                "OpenProcess",
                error_code,
            )
        try:
            created = _FILETIME()
            exited = _FILETIME()
            kernel_time = _FILETIME()
            user_time = _FILETIME()
            kernel32.GetProcessTimes.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(_FILETIME),
                ctypes.POINTER(_FILETIME),
                ctypes.POINTER(_FILETIME),
                ctypes.POINTER(_FILETIME),
            ]
            kernel32.GetProcessTimes.restype = wintypes.BOOL
            if not kernel32.GetProcessTimes(
                process,
                ctypes.byref(created),
                ctypes.byref(exited),
                ctypes.byref(kernel_time),
                ctypes.byref(user_time),
            ):
                error_code = ctypes.get_last_error()
                raise _native_verification_api_error(
                    "Hybrid process creation identity is unavailable",
                    "GetProcessTimes",
                    error_code,
                )
            creation_time = (int(created.dwHighDateTime) << 32) | int(
                created.dwLowDateTime
            )
            image_buffer = ctypes.create_unicode_buffer(32768)
            image_length = wintypes.DWORD(len(image_buffer))
            kernel32.QueryFullProcessImageNameW.argtypes = [
                wintypes.HANDLE,
                wintypes.DWORD,
                wintypes.LPWSTR,
                ctypes.POINTER(wintypes.DWORD),
            ]
            kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
            if not kernel32.QueryFullProcessImageNameW(
                process,
                0,
                image_buffer,
                ctypes.byref(image_length),
            ):
                error_code = ctypes.get_last_error()
                raise _native_verification_api_error(
                    "Hybrid process executable path is unavailable",
                    "QueryFullProcessImageNameW",
                    error_code,
                )
            token = wintypes.HANDLE()
            advapi32.OpenProcessToken.argtypes = [
                wintypes.HANDLE,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.HANDLE),
            ]
            advapi32.OpenProcessToken.restype = wintypes.BOOL
            if not advapi32.OpenProcessToken(
                process,
                0x0008,
                ctypes.byref(token),
            ):
                error_code = ctypes.get_last_error()
                raise _native_verification_api_error(
                    "Hybrid process token is unavailable",
                    "OpenProcessToken",
                    error_code,
                )
            try:
                user_sid, group_sids, restricted_sids = self._token_identities(
                    token,
                    advapi32,
                )
            finally:
                kernel32.CloseHandle(token)
            image = self.inspect_path(
                image_buffer.value,
                read_content=False,
                max_bytes=0,
            )
            if image.is_directory:
                raise HybridVerificationError(
                    "Hybrid process image is not a regular file"
                )
            image_digest = None
            cache_key = (
                process_id,
                creation_time,
                image.path.casefold(),
                image.identity,
                image.size,
            )
            from provisioning.acl_policy import _WindowsNativeApi

            now_mono = time.monotonic()
            cache_lock = getattr(type(self), "_process_image_digest_lock", None)
            if cache_lock is None:
                import atexit as _atexit
                import threading as _threading

                type(self)._process_image_digest_lock = _threading.Lock()
                type(self)._process_image_digest_cache = {}
                cache_lock = type(self)._process_image_digest_lock

                def _cleanup_pinned_handles():
                    with type(self)._process_image_digest_lock:
                        _n = _WindowsNativeApi()
                        for _entry in type(self)._process_image_digest_cache.values():
                            try:
                                _n.close_handle(_entry[3])
                            except Exception:
                                pass
                        type(self)._process_image_digest_cache.clear()

                _atexit.register(_cleanup_pinned_handles)
            native_api = _WindowsNativeApi()
            with cache_lock:
                cached = type(self)._process_image_digest_cache.get(cache_key)
                if (
                    cached is not None
                    and now_mono - cached[0] <= 30.0
                    and cached[2] == image.security_descriptor
                ):
                    pinned_handle = cached[3]
                    try:
                        native_api.verify_exact_handle_path(
                            pinned_handle, image.path
                        )
                        p_id = native_api.identity(pinned_handle)
                        if (
                            p_id.get("object_id") == image.identity
                            and native_api.file_size(pinned_handle) == image.size
                            and native_api.descriptor(pinned_handle)
                            == image.security_descriptor
                        ):
                            image_digest = cached[1]
                    except Exception:
                        image_digest = None
                if image_digest is None and cached is not None:
                    try:
                        native_api.close_handle(cached[3])
                    except Exception:
                        pass
                    type(self)._process_image_digest_cache.pop(cache_key, None)
            if image_digest is None:
                # Open with FILE_SHARE_READ ONLY (no write or delete sharing) so
                # in-place modification, restored-mtime tampering, replacement,
                # and concurrent writes are blocked by the NTFS kernel while pinned.
                pin_handle = native_api.open_handle(
                    image.path,
                    0x80000000 | 0x00020000 | 0x00000080,
                    share_mode=_WindowsNativeApi.FILE_SHARE_READ,
                )
                handed_off = False
                try:
                    native_api.verify_exact_handle_path(pin_handle, image.path)
                    p_id = native_api.identity(pin_handle)
                    p_size = native_api.file_size(pin_handle)
                    p_desc = native_api.descriptor(pin_handle)
                    if (
                        p_id.get("is_directory") is not False
                        or p_id.get("object_id") != image.identity
                        or type(p_size) is not int
                        or not 1 <= p_size <= _MAX_VERIFIED_PAYLOAD_BYTES
                        or p_size != image.size
                        or p_desc != image.security_descriptor
                    ):
                        raise HybridVerificationError(
                            "Hybrid process image changed before hashing"
                        )
                    content = native_api.read_file(pin_handle)
                    if type(content) is not bytes or len(content) != p_size:
                        raise HybridVerificationError(
                            "Hybrid process image read size mismatch"
                        )
                    image_digest = hashlib.sha256(content).hexdigest()
                    native_api.verify_exact_handle_path(pin_handle, image.path)
                    if (
                        native_api.identity(pin_handle) != p_id
                        or native_api.file_size(pin_handle) != p_size
                        or native_api.descriptor(pin_handle) != p_desc
                    ):
                        raise HybridVerificationError(
                            "Hybrid process image changed during hashing"
                        )
                    with cache_lock:
                        cache = type(self)._process_image_digest_cache
                        stale_keys = [
                            k for k, v in list(cache.items())
                            if now_mono - v[0] > 30.0
                            or (k[2] == image.path.casefold() and (k[0], k[1]) != (process_id, creation_time))
                        ]
                        for sk in stale_keys:
                            _stale = cache.pop(sk, None)
                            if _stale is not None:
                                try:
                                    native_api.close_handle(_stale[3])
                                except Exception:
                                    pass
                        if len(cache) >= 16:
                            for _old in cache.values():
                                try:
                                    native_api.close_handle(_old[3])
                                except Exception:
                                    pass
                            cache.clear()
                        old = cache.get(cache_key)
                        if old is not None:
                            try:
                                native_api.close_handle(old[3])
                            except Exception:
                                pass
                        cache[cache_key] = (
                            now_mono,
                            image_digest,
                            p_desc,
                            pin_handle,
                        )
                        handed_off = True
                finally:
                    if not handed_off:
                        try:
                            native_api.close_handle(pin_handle)
                        except Exception:
                            pass
            parent_process_id = self._parent_process_id_from_handle(
                process,
                process_id,
            )
            command_line = self._query_process_command_line(
                process_id,
                image.path,
                process,
                creation_time,
            )
            return NativeProcessIdentity(
                process_id=process_id,
                creation_time=creation_time,
                user_sid=user_sid,
                enabled_sids=group_sids,
                executable_path=image.path,
                executable_size=image.size,
                executable_sha256=image_digest,
                parent_process_id=parent_process_id,
                command_line=command_line,
                restricted_sids=restricted_sids,
            )
        except Exception:
            type(self).release_pinned_handles(process_id)
            raise
        finally:
            kernel32.CloseHandle(process)

    class _CreationFileTime(ctypes.Structure):
        _fields_ = [
            ("dwLowDateTime", wintypes.DWORD),
            ("dwHighDateTime", wintypes.DWORD),
        ]

    def query_process_creation_time(self, process_id: int) -> int:
        """Independently observe a live Windows process's creation time via OpenProcess + GetProcessTimes + GetExitCodeProcess."""
        if type(process_id) is not int or process_id <= 0:
            raise HybridVerificationError("Hybrid process ID is invalid")
        kernel32 = self._library("kernel32")
        kernel32.OpenProcess.argtypes = [
            wintypes.DWORD,
            wintypes.BOOL,
            wintypes.DWORD,
        ]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        process = kernel32.OpenProcess(0x1000, False, process_id)
        if not process:
            error_code = ctypes.get_last_error()
            raise _native_verification_api_error(
                "Hybrid process creation identity is unavailable",
                "OpenProcess",
                error_code,
            )
        try:
            ft = type(self)._CreationFileTime
            created = ft()
            exited = ft()
            kernel_time = ft()
            user_time = ft()
            exit_code = wintypes.DWORD(0)
            kernel32.GetProcessTimes.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(ft),
                ctypes.POINTER(ft),
                ctypes.POINTER(ft),
                ctypes.POINTER(ft),
            ]
            kernel32.GetProcessTimes.restype = wintypes.BOOL
            kernel32.GetExitCodeProcess.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(wintypes.DWORD),
            ]
            kernel32.GetExitCodeProcess.restype = wintypes.BOOL
            if (
                not kernel32.GetProcessTimes(
                    process,
                    ctypes.byref(created),
                    ctypes.byref(exited),
                    ctypes.byref(kernel_time),
                    ctypes.byref(user_time),
                )
                or not kernel32.GetExitCodeProcess(
                    process,
                    ctypes.byref(exit_code),
                )
                or int(exit_code.value) != 259
            ):
                raise HybridVerificationError(
                    "Hybrid process exited or creation time is unavailable"
                )
            creation_time = (int(created.dwHighDateTime) << 32) | int(
                created.dwLowDateTime
            )
            if creation_time <= 0:
                raise HybridVerificationError(
                    "Hybrid process creation time is invalid"
                )
            return creation_time
        finally:
            kernel32.CloseHandle(process)

    def _parent_process_id_from_handle(
        self,
        process_handle: wintypes.HANDLE,
        process_id: int,
    ) -> int:
        class _ProcessBasicInformation(ctypes.Structure):
            _fields_ = [
                ("Reserved1", ctypes.c_void_p),
                ("PebBaseAddress", ctypes.c_void_p),
                ("Reserved2", ctypes.c_void_p * 2),
                ("UniqueProcessId", ctypes.c_size_t),
                ("InheritedFromUniqueProcessId", ctypes.c_size_t),
            ]

        try:
            ntdll = self._library("ntdll")
            ntdll.NtQueryInformationProcess.argtypes = [
                wintypes.HANDLE,
                wintypes.ULONG,
                ctypes.c_void_p,
                wintypes.ULONG,
                ctypes.POINTER(wintypes.ULONG),
            ]
            ntdll.NtQueryInformationProcess.restype = wintypes.LONG
            info = _ProcessBasicInformation()
            returned = wintypes.ULONG(0)
            status = ntdll.NtQueryInformationProcess(
                process_handle,
                0,
                ctypes.byref(info),
                ctypes.sizeof(info),
                ctypes.byref(returned),
            )
            if (
                status == 0
                and int(info.UniqueProcessId) == process_id
                and int(info.InheritedFromUniqueProcessId) > 0
            ):
                return int(info.InheritedFromUniqueProcessId)
        except Exception:
            pass
        return self._parent_process_id(process_id)

    def _parent_process_id(self, process_id: int) -> int:
        class PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", wintypes.LONG),
                ("dwFlags", wintypes.DWORD),
                ("szExeFile", wintypes.WCHAR * 260),
            ]

        kernel32 = self._library("kernel32")
        kernel32.CreateToolhelp32Snapshot.argtypes = [
            wintypes.DWORD,
            wintypes.DWORD,
        ]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Process32FirstW.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(PROCESSENTRY32W),
        ]
        kernel32.Process32FirstW.restype = wintypes.BOOL
        kernel32.Process32NextW.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(PROCESSENTRY32W),
        ]
        kernel32.Process32NextW.restype = wintypes.BOOL
        snapshot = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
        if not snapshot or int(snapshot) == int(wintypes.HANDLE(-1).value):
            raise HybridVerificationError(
                "Hybrid process parent identity is unavailable"
            )
        try:
            entry = PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(entry)
            if not kernel32.Process32FirstW(snapshot, ctypes.byref(entry)):
                raise HybridVerificationError(
                    "Hybrid process parent identity is unavailable"
                )
            parents = []
            while True:
                if int(entry.th32ProcessID) == process_id:
                    parents.append(int(entry.th32ParentProcessID))
                if not kernel32.Process32NextW(snapshot, ctypes.byref(entry)):
                    break
            if len(parents) != 1 or parents[0] <= 0:
                raise HybridVerificationError(
                    "Hybrid process parent identity is ambiguous"
                )
            return parents[0]
        finally:
            kernel32.CloseHandle(snapshot)

    def child_process_ids(self, parent_process_id: int) -> tuple[int, ...]:
        if type(parent_process_id) is not int or parent_process_id <= 0:
            raise HybridVerificationError("Hybrid parent process ID is invalid")

        class PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", wintypes.LONG),
                ("dwFlags", wintypes.DWORD),
                ("szExeFile", wintypes.WCHAR * 260),
            ]

        kernel32 = self._library("kernel32")
        kernel32.CreateToolhelp32Snapshot.argtypes = [
            wintypes.DWORD,
            wintypes.DWORD,
        ]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Process32FirstW.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(PROCESSENTRY32W),
        ]
        kernel32.Process32FirstW.restype = wintypes.BOOL
        kernel32.Process32NextW.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(PROCESSENTRY32W),
        ]
        kernel32.Process32NextW.restype = wintypes.BOOL
        snapshot = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
        if not snapshot or int(snapshot) == int(wintypes.HANDLE(-1).value):
            raise HybridVerificationError(
                "Hybrid child process enumeration is unavailable"
            )
        try:
            entry = PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(entry)
            if not kernel32.Process32FirstW(snapshot, ctypes.byref(entry)):
                raise HybridVerificationError(
                    "Hybrid child process enumeration is unavailable"
                )
            result = []
            while True:
                if int(entry.th32ParentProcessID) == parent_process_id:
                    result.append(int(entry.th32ProcessID))
                if not kernel32.Process32NextW(snapshot, ctypes.byref(entry)):
                    break
            return tuple(sorted(result))
        finally:
            kernel32.CloseHandle(snapshot)

    def _query_process_command_line(
        self,
        process_id: int,
        executable_path: str,
        process_handle,
        creation_time: int,
    ) -> tuple[str, ...]:
        try:
            return query_process_command_line(
                process_handle,
                process_id=process_id,
                creation_time=creation_time,
                executable_path=executable_path,
            )
        except ProcessCommandLineError as exc:
            raise HybridVerificationError(
                "Hybrid process command line is unavailable"
            ) from exc

    def _token_identities(
        self,
        token,
        advapi32,
    ) -> tuple[str, tuple[str, ...], tuple[str, ...]]:
        advapi32.GetTokenInformation.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.GetTokenInformation.restype = wintypes.BOOL

        def token_buffer(kind: int) -> tuple[ctypes.Array, int]:
            needed = wintypes.DWORD()
            succeeded = advapi32.GetTokenInformation(
                token,
                kind,
                None,
                0,
                ctypes.byref(needed),
            )
            error_code = ctypes.get_last_error() if not succeeded else None
            if succeeded:
                raise HybridVerificationError(
                    "Hybrid token information size is invalid"
                )
            if error_code != _ERROR_INSUFFICIENT_BUFFER:
                raise _native_verification_api_error(
                    "Hybrid token information size is invalid",
                    "GetTokenInformation",
                    int(error_code),
                )
            if not 1 <= needed.value <= _MAX_TOKEN_INFORMATION_BYTES:
                raise HybridVerificationError(
                    "Hybrid token information size is invalid"
                )
            result = ctypes.create_string_buffer(needed.value)
            returned = wintypes.DWORD(needed.value)
            if not advapi32.GetTokenInformation(
                token,
                kind,
                result,
                needed.value,
                ctypes.byref(returned),
            ):
                error_code = ctypes.get_last_error()
                raise _native_verification_api_error(
                    "Hybrid token information is unavailable",
                    "GetTokenInformation",
                    error_code,
                )
            if not 1 <= returned.value <= len(result):
                raise HybridVerificationError(
                    "Hybrid token information length is malformed"
                )
            return result, int(returned.value)

        user_buffer, user_length = token_buffer(_TOKEN_USER_CLASS)
        if user_length < ctypes.sizeof(_TOKEN_USER):
            raise HybridVerificationError("Hybrid token user buffer is truncated")
        user = ctypes.cast(
            user_buffer,
            ctypes.POINTER(_TOKEN_USER),
        ).contents
        user_sid = _sid_from_token_buffer(
            int(user.User.Sid or 0),
            user_buffer,
            user_length,
            minimum_offset=ctypes.sizeof(_TOKEN_USER),
        )
        groups_buffer, groups_length = token_buffer(_TOKEN_GROUPS_CLASS)
        enabled = _token_group_sids(
            groups_buffer,
            groups_length,
            enabled_only=True,
        )
        restricted_buffer, restricted_length = token_buffer(
            _TOKEN_RESTRICTED_SIDS_CLASS
        )
        restricted = _token_group_sids(
            restricted_buffer,
            restricted_length,
            enabled_only=False,
        )
        return user_sid, enabled, restricted

    def pipe_process_ids(self, pipe_handle: int) -> NativePipeProcessIds:
        if type(pipe_handle) is not int or pipe_handle <= 0:
            raise HybridVerificationError("Hybrid broker pipe handle is invalid")
        kernel32 = self._library("kernel32")
        server_function = getattr(kernel32, "GetNamedPipeServerProcessId", None)
        client_function = getattr(kernel32, "GetNamedPipeClientProcessId", None)
        if not callable(server_function) or not callable(client_function):
            raise HybridVerificationError(
                "Named-pipe process identity APIs are unavailable"
            )
        server_function.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.ULONG),
        ]
        server_function.restype = wintypes.BOOL
        client_function.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.ULONG),
        ]
        client_function.restype = wintypes.BOOL
        server = wintypes.ULONG()
        client = wintypes.ULONG()
        if (
            not server_function(wintypes.HANDLE(pipe_handle), ctypes.byref(server))
            or not client_function(wintypes.HANDLE(pipe_handle), ctypes.byref(client))
            or not server.value
            or not client.value
        ):
            raise HybridVerificationError(
                "Hybrid broker endpoint process identities are unavailable"
            )
        from provisioning.acl_policy import (
            AclPolicyError,
            _AclSizeInformation,
            _WindowsNativeApi,
            _normalize_native_descriptor,
        )

        native = _WindowsNativeApi()
        owner = ctypes.c_void_p()
        dacl = ctypes.c_void_p()
        descriptor = ctypes.c_void_p()
        error = native._advapi32.GetSecurityInfo(
            wintypes.HANDLE(pipe_handle),
            native.SE_FILE_OBJECT,
            native.OWNER_SECURITY_INFORMATION | native.DACL_SECURITY_INFORMATION,
            ctypes.byref(owner),
            None,
            ctypes.byref(dacl),
            None,
            ctypes.byref(descriptor),
        )
        if error or not descriptor or not owner or not dacl:
            raise HybridVerificationError(
                "Hybrid broker pipe security descriptor is unavailable"
            )
        try:
            control = wintypes.WORD()
            revision = wintypes.DWORD()
            if not native._advapi32.GetSecurityDescriptorControl(
                descriptor,
                ctypes.byref(control),
                ctypes.byref(revision),
            ):
                raise HybridVerificationError(
                    "Hybrid broker pipe DACL control is unavailable"
                )
            acl_info = _AclSizeInformation()
            if not native._advapi32.GetAclInformation(
                dacl,
                ctypes.byref(acl_info),
                ctypes.sizeof(acl_info),
                2,
            ):
                raise HybridVerificationError(
                    "Hybrid broker pipe ACL inventory is unavailable"
                )
            aces = native._parse_native_aces(
                dacl,
                int(acl_info.acl_bytes_in_use),
                int(acl_info.ace_count),
            )
            owner_sid = native._sid_string(owner)
            security_descriptor = _normalize_native_descriptor(
                owner_sid,
                int(control.value),
                aces,
            )
        except AclPolicyError as exc:
            raise HybridVerificationError(
                "Hybrid broker pipe DACL is malformed"
            ) from exc
        finally:
            native._kernel32.LocalFree(descriptor)
        return NativePipeProcessIds(
            int(server.value),
            int(client.value),
            owner_sid,
            security_descriptor,
        )

    def rpc_listener(self, host: str, port: int) -> NativeRpcListener:
        if (
            type(host) is not str
            or host != "127.0.0.1"
            or type(port) is not int
            or not 1 <= port <= 65535
        ):
            raise HybridVerificationError("Hybrid RPC listener endpoint is invalid")
        iphlpapi = self._library("iphlpapi")
        iphlpapi.GetExtendedTcpTable.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.ULONG),
            wintypes.BOOL,
            wintypes.ULONG,
            wintypes.ULONG,
            wintypes.ULONG,
        ]
        iphlpapi.GetExtendedTcpTable.restype = wintypes.DWORD
        size = wintypes.ULONG()
        status = iphlpapi.GetExtendedTcpTable(
            None,
            ctypes.byref(size),
            False,
            2,
            5,
            0,
        )
        if status not in (0, 122) or not size.value:
            raise HybridVerificationError("TCP ownership table is unavailable")
        table = ctypes.create_string_buffer(size.value)
        status = iphlpapi.GetExtendedTcpTable(
            table,
            ctypes.byref(size),
            False,
            2,
            5,
            0,
        )
        if status != 0:
            raise HybridVerificationError("TCP ownership table query failed")
        count = wintypes.DWORD.from_buffer(table).value
        if count > 65536:
            raise HybridVerificationError("TCP ownership table is oversized")
        rows = ctypes.cast(
            ctypes.addressof(table) + ctypes.sizeof(wintypes.DWORD),
            ctypes.POINTER(_TCP_ROW_OWNER_PID),
        )
        matches = []
        for index in range(count):
            row = rows[index]
            local_address = socket.inet_ntoa(
                struct.pack("=I", int(row.local_address))
            )
            local_port = socket.ntohs(int(row.local_port) & 0xFFFF)
            if (
                int(row.state) == 2
                and local_address == host
                and local_port == port
                and int(row.process_id) > 0
            ):
                matches.append(int(row.process_id))
        if len(set(matches)) != 1:
            raise HybridVerificationError(
                "Hybrid RPC listener has no unique loopback owner"
            )
        return NativeRpcListener(host, port, matches[0])

    def rpc_port_is_unbound(self, port: int) -> bool:
        if type(port) is not int or not 1 <= port <= 65535:
            raise HybridVerificationError("Hybrid shutdown RPC port is invalid")
        query = self._library("iphlpapi").GetExtendedTcpTable
        query.argtypes = (
            ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG), wintypes.BOOL,
            wintypes.ULONG, wintypes.ULONG, wintypes.ULONG,
        )
        query.restype = wintypes.DWORD
        header_size = ctypes.sizeof(wintypes.DWORD)
        for family, row_size, port_offset in (
            (socket.AF_INET, 24, 8),
            (socket.AF_INET6, 56, 20),
        ):
            size = wintypes.ULONG()
            if query(None, ctypes.byref(size), False, family, 3, 0) not in (0, 122):
                raise HybridVerificationError("Hybrid shutdown listener table unavailable")
            capacity = size.value
            if not header_size <= capacity <= header_size + 65536 * row_size:
                raise HybridVerificationError("Hybrid shutdown listener table size invalid")
            table = ctypes.create_string_buffer(capacity)
            if query(table, ctypes.byref(size), False, family, 3, 0) != 0:
                raise HybridVerificationError("Hybrid shutdown listener table changed")
            if not header_size <= size.value <= capacity:
                raise HybridVerificationError("Hybrid shutdown listener table size changed")
            count = wintypes.DWORD.from_buffer(table).value
            if count > 65536 or header_size + count * row_size > size.value:
                raise HybridVerificationError("Hybrid shutdown listener table malformed")
            for index in range(count):
                field = header_size + index * row_size + port_offset
                network_port = struct.unpack_from("=I", table, field)[0]
                if socket.ntohs(network_port & 0xFFFF) == port:
                    return False
        return True

    def tcp_connection_owner(
        self,
        local_address: str,
        local_port: int,
        remote_address: str,
        remote_port: int,
    ) -> NativeTcpConnectionOwner:
        if (
            type(local_address) is not str
            or local_address != "127.0.0.1"
            or type(local_port) is not int
            or not 1 <= local_port <= 65535
            or type(remote_address) is not str
            or remote_address != "127.0.0.1"
            or type(remote_port) is not int
            or not 1 <= remote_port <= 65535
        ):
            raise HybridVerificationError(
                "Hybrid TCP connection endpoint tuple is invalid"
            )
        iphlpapi = self._library("iphlpapi")
        iphlpapi.GetExtendedTcpTable.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.ULONG),
            wintypes.BOOL,
            wintypes.ULONG,
            wintypes.ULONG,
            wintypes.ULONG,
        ]
        iphlpapi.GetExtendedTcpTable.restype = wintypes.DWORD
        size = wintypes.ULONG()
        status = iphlpapi.GetExtendedTcpTable(
            None,
            ctypes.byref(size),
            False,
            2,
            5,
            0,
        )
        if status not in (0, 122) or not size.value:
            raise HybridVerificationError(
                "TCP connection ownership table is unavailable"
            )
        header_size = ctypes.sizeof(wintypes.DWORD)
        row_size = ctypes.sizeof(_TCP_ROW_OWNER_PID)
        capacity = size.value

        if not header_size <= capacity <= header_size + 65536 * row_size:
            raise HybridVerificationError(
                "TCP ownership table buffer size is invalid"
            )

        table = ctypes.create_string_buffer(capacity)
        status = iphlpapi.GetExtendedTcpTable(
            table,
            ctypes.byref(size),
            False,
            2,
            5,
            0,
        )
        if status != 0:
            raise HybridVerificationError(
                "TCP connection ownership table query failed"
            )
        if not header_size <= size.value <= capacity:
            raise HybridVerificationError(
                "TCP ownership table returned invalid size"
            )

        count = wintypes.DWORD.from_buffer(table).value
        if (
            count > 65536
            or header_size + count * row_size > size.value
        ):
            raise HybridVerificationError(
                "TCP connection ownership table is oversized"
            )
        rows = ctypes.cast(
            ctypes.addressof(table) + ctypes.sizeof(wintypes.DWORD),
            ctypes.POINTER(_TCP_ROW_OWNER_PID),
        )
        matches = []
        for index in range(count):
            row = rows[index]
            row_local_address = socket.inet_ntoa(
                struct.pack("=I", int(row.local_address))
            )
            row_local_port = socket.ntohs(int(row.local_port) & 0xFFFF)
            row_remote_address = socket.inet_ntoa(
                struct.pack("=I", int(row.remote_address))
            )
            row_remote_port = socket.ntohs(int(row.remote_port) & 0xFFFF)
            if (
                int(row.state) == 5
                and row_local_address == local_address
                and row_local_port == local_port
                and row_remote_address == remote_address
                and row_remote_port == remote_port
                and int(row.process_id) > 0
            ):
                matches.append(int(row.process_id))
        if len(matches) != 1 or len(set(matches)) != 1:
            raise HybridVerificationError(
                "Hybrid TCP connection owner is missing or ambiguous"
            )
        return NativeTcpConnectionOwner(
            local_address,
            local_port,
            remote_address,
            remote_port,
            matches[0],
        )


@dataclass(frozen=True, slots=True)
class HybridPreStartEvidence:
    installation_id: str
    network: str
    authorization_id: str
    descriptor_identity: tuple[int, str]
    descriptor_sha256: str
    runtime_manifest_sha256: str
    authorization_sha256: str
    service_configurations: tuple[NativeServiceConfiguration, ...]
    verified_paths: tuple[NativePathSnapshot, ...]
    provenance: str
    _verification_token: object = field(repr=False, compare=False)
    role: str | None = None
    runtime_manifest_files: tuple[tuple[str, str], ...] = ()

    @property
    def binding_sha256(self) -> str:
        material = {
            "installation_id": self.installation_id,
            "network": self.network,
            "authorization_id": self.authorization_id,
            "descriptor_identity": list(self.descriptor_identity),
            "descriptor_sha256": self.descriptor_sha256,
            "runtime_manifest_sha256": self.runtime_manifest_sha256,
            "authorization_sha256": self.authorization_sha256,
            "role": self.role,
            "runtime_manifest_files": list(self.runtime_manifest_files),
            "service_commands": [
                hashlib.sha256(
                    item.command_line.encode("utf-8")
                ).hexdigest()
                for item in self.service_configurations
            ],
            "verified_paths": [
                {
                    "path": item.path,
                    "identity": list(item.identity),
                    "size": item.size,
                    "sha256": item.sha256,
                    "owner_sid": item.owner_sid,
                    "security_descriptor": item.security_descriptor,
                }
                for item in self.verified_paths
            ],
        }
        return hashlib.sha256(
            json.dumps(
                material,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()


@dataclass(frozen=True, slots=True)
class HybridPostStartEvidence:
    pre_start_binding_sha256: str
    core_process: NativeProcessIdentity
    core_service_process: NativeProcessIdentity
    miner_process: NativeProcessIdentity
    broker_process: NativeProcessIdentity
    broker_process_ids: NativePipeProcessIds
    rpc_listener: NativeRpcListener
    wallet_path_snapshot: NativePathSnapshot
    rpc_identities: tuple[str, ...]
    provenance: str


class WindowsHybridRuntimeVerifier:
    """Separate pre-start artifact checks from post-start identity checks."""

    def __init__(
        self,
        api: HybridVerificationApi | None = None,
        *,
        diagnostic_sink=None,
    ) -> None:
        if diagnostic_sink is not None and not (
            callable(diagnostic_sink)
            or callable(getattr(diagnostic_sink, "emit", None))
        ):
            raise HybridVerificationError("Hybrid diagnostic sink is invalid")
        self._api = Win32HybridVerificationApi() if api is None else api
        self._diagnostic_sink = diagnostic_sink
        self._verification_token = object()
        self._provenance = (
            "win32"
            if type(self._api) is Win32HybridVerificationApi and os.name == "nt"
            else "fixture"
        )
        import threading as _threading
        self._identity_diag_lock = _threading.Lock()
        self._identity_diag_seen: dict[tuple, str] = {}

    def _emit_identity_diagnostic(
        self,
        operation,
        outcome,
        *,
        run_id=None,
        details=None,
    ):
        if run_id is None:
            d = details if type(details) is dict else {}
            key = (
                operation,
                d.get("expected_service_pid"),
                d.get("observed_service_pid"),
                d.get("observed_service_state"),
            )
            with self._identity_diag_lock:
                if outcome == "verified":
                    if self._identity_diag_seen.get(key) == "verified":
                        return
                    if len(self._identity_diag_seen) >= 128:
                        self._identity_diag_seen.clear()
                    self._identity_diag_seen[key] = "verified"
                else:
                    # Always emit rejections/failures/state changes and reset steady-state cache.
                    self._identity_diag_seen.pop(key, None)
        try:
            from core.windows_service_host import emit_runtime_diagnostic

            emit_runtime_diagnostic(
                self._diagnostic_sink,
                component="windows_hybrid_verification",
                operation=operation,
                outcome=outcome,
                details=details,
                run_id=run_id,
            )
        except Exception as diagnostic_error:
            import sys

            print(
                "HYBRID_SERVICE_DIAGNOSTICS=UNAVAILABLE "
                "component=windows_hybrid_verification "
                f"error_type={type(diagnostic_error).__name__}",
                file=sys.stderr,
            )

    def verify_service_host_process(
        self,
        configuration: HybridRuntimeConfiguration,
        pre_start: HybridPreStartEvidence,
        *,
        role: str,
        process_id: int,
        allow_stop_pending: bool = False,
        run_id: str | None = None,
    ) -> NativeProcessIdentity:
        if (
            not is_supported_runtime_configuration(configuration)
            or type(pre_start) is not HybridPreStartEvidence
            or pre_start.installation_id != configuration.installation_id
            or pre_start.network != configuration.network.name
            or pre_start.provenance != "win32"
            or pre_start._verification_token is not self._verification_token
            or role not in {"core", "miner"}
            or type(process_id) is not int
            or process_id <= 0
            or type(allow_stop_pending) is not bool
            or (allow_stop_pending and role != "core")
        ):
            self._emit_identity_diagnostic(
                "service_host_inputs",
                "rejected",
                run_id=run_id,
                details={
                    "failure_predicate": "service_host.inputs_invalid",
                    "role": role if type(role) is str else type(role).__name__,
                    "expected_process_id": (
                        process_id if type(process_id) is int else None
                    ),
                },
            )
            raise HybridVerificationError(
                "Authenticated hybrid service-host inputs are required"
            )
        require_activation_allowed(configuration.network.name)
        if role == "core":
            service_name = configuration.services.core_service
            service_sid = configuration.core_service_sid
        else:
            service_name = configuration.services.miner_service
            service_sid = configuration.miner_service_sid
        try:
            service = self._api.query_service_process(service_name)
        except Exception as exc:
            self._emit_identity_diagnostic(
                "service_scm_state",
                "api_failed",
                run_id=run_id,
                details={
                    "failure_predicate": "service_host.scm_query_failed",
                    "native_api": getattr(exc, "native_api", None),
                    "native_error_code": getattr(
                        exc,
                        "native_error_code",
                        getattr(exc, "winerror", None),
                    ),
                    "exception_type": type(exc).__name__,
                },
            )
            raise
        allowed_states = {"running", "start_pending"}
        if allow_stop_pending:
            allowed_states.add("stop_pending")
        if (
            type(service) is not NativeServiceProcess
            or service.service_name != service_name
            or service.state not in allowed_states
            or service.process_id != process_id
        ):
            if type(service) is not NativeServiceProcess:
                failed_predicate = "service_host.scm_result_type"
            elif service.service_name != service_name:
                failed_predicate = "service_host.scm_service_name"
            elif service.state not in allowed_states:
                failed_predicate = "service_host.scm_state"
            else:
                failed_predicate = "service_host.scm_pid_mismatch"
            self._emit_identity_diagnostic(
                "service_scm_state",
                "rejected",
                run_id=run_id,
                details={
                    "failure_predicate": failed_predicate,
                    "service_name_match": (
                        type(service) is NativeServiceProcess
                        and service.service_name == service_name
                    ),
                    "observed_service_state": (
                        service.state
                        if type(service) is NativeServiceProcess
                        else None
                    ),
                    "allowed_service_states": sorted(allowed_states),
                    "expected_service_pid": process_id,
                    "observed_service_pid": (
                        service.process_id
                        if type(service) is NativeServiceProcess
                        else None
                    ),
                },
            )
            raise HybridVerificationStageError(
                "service_host_process_verification",
                "SCM process identity does not match the hybrid service host"
            )
        self._emit_identity_diagnostic(
            "service_scm_state",
            "verified",
            run_id=run_id,
            details={
                "service_name_match": True,
                "observed_service_state": service.state,
                "expected_service_pid": process_id,
                "observed_service_pid": service.process_id,
            },
        )
        return self._require_process_identity(
            configuration,
            service,
            service_sid,
            str(configuration.resources["python_runtime"] / "python.exe"),
            pre_start,
            allow_stop_pending=allow_stop_pending,
            run_id=run_id,
        )

    def verify_connected_rpc_peer(
        self,
        configuration: HybridRuntimeConfiguration,
        pre_start: HybridPreStartEvidence,
        *,
        local_address: str,
        local_port: int,
        remote_address: str,
        remote_port: int,
        allow_stop_pending: bool = False,
        verified_managed_core: NativeProcessIdentity | None = None,
    ) -> NativeTcpConnectionOwner:
        if (
            not is_supported_runtime_configuration(configuration)
            or type(pre_start) is not HybridPreStartEvidence
            or pre_start.installation_id != configuration.installation_id
            or pre_start.network != configuration.network.name
            or pre_start.provenance != "win32"
            or pre_start._verification_token
            is not self._verification_token
            or local_address != configuration.rpc_host
            or local_address != "127.0.0.1"
            or local_port != configuration.rpc_port
            or remote_address != "127.0.0.1"
            or type(remote_port) is not int
            or not 1 <= remote_port <= 65535
            or type(allow_stop_pending) is not bool
        ):
            raise HybridVerificationError(
                "Authenticated Hybrid RPC connection tuple is invalid"
            )
        require_activation_allowed(configuration.network.name)
        if not callable(getattr(self._api, "tcp_connection_owner", None)):
            raise HybridVerificationStageError(
                "connected_rpc_peer_owner",
                "Native TCP connection ownership evidence is unavailable"
            )
        owner = self._api.tcp_connection_owner(
            local_address,
            local_port,
            remote_address,
            remote_port,
        )
        if (
            type(owner) is not NativeTcpConnectionOwner
            or owner.local_address != local_address
            or owner.local_port != local_port
            or owner.remote_address != remote_address
            or owner.remote_port != remote_port
            or type(owner.process_id) is not int
            or owner.process_id <= 0
        ):
            raise HybridVerificationStageError(
                "connected_rpc_peer_owner",
                "Native TCP connection ownership evidence is malformed"
            )
        expected_core_sid = getattr(configuration, "core_service_sid", None)
        if (
            verified_managed_core is not None
            and type(verified_managed_core) is NativeProcessIdentity
            and type(verified_managed_core.process_id) is int
            and verified_managed_core.process_id > 0
            and type(verified_managed_core.creation_time) is int
            and verified_managed_core.creation_time > 0
            and type(expected_core_sid) is str
            and type(verified_managed_core.user_sid) is str
            and verified_managed_core.user_sid.casefold()
            == expected_core_sid.casefold()
            and type(verified_managed_core.restricted_sids) is tuple
            and expected_core_sid.casefold()
            in {
                sid.casefold()
                for sid in verified_managed_core.restricted_sids
                if type(sid) is str
            }
        ):
            managed_core = verified_managed_core
        else:
            service = self._api.query_service_process(
                configuration.services.core_service
            )
            if (
                type(service) is not NativeServiceProcess
                or service.service_name != configuration.services.core_service
                or type(service.process_id) is not int
                or service.process_id <= 0
            ):
                raise HybridVerificationStageError(
                    "service_host_process_verification",
                    "SCM Core service process identity is unavailable",
                )
            core_service = self.verify_service_host_process(
                configuration,
                pre_start,
                role="core",
                process_id=service.process_id,
                allow_stop_pending=allow_stop_pending,
            )
            managed_core = self._require_managed_core_identity(
                configuration,
                core_service,
                pre_start,
            )
        if (
            owner.process_id != managed_core.process_id
        ):
            raise HybridVerificationStageError(
                "connected_rpc_peer_owner",
                "RPC connection is not owned by the authenticated managed Core"
            )
        query_ctime = getattr(self._api, "query_process_creation_time", None)
        if callable(query_ctime):
            observed_creation_time = query_ctime(owner.process_id)
            if (
                type(observed_creation_time) is not int
                or observed_creation_time <= 0
                or observed_creation_time != managed_core.creation_time
            ):
                raise HybridVerificationError(
                    "RPC connection owner identity changed or creation-time mismatch detected"
                )
        else:
            observed = self._api.inspect_process(owner.process_id)
            if (
                type(observed) is not NativeProcessIdentity
                or observed.process_id != managed_core.process_id
                or observed.creation_time != managed_core.creation_time
                or observed.executable_sha256.casefold()
                != managed_core.executable_sha256.casefold()
                or observed.executable_size != managed_core.executable_size
            ):
                raise HybridVerificationError(
                    "RPC connection owner identity changed or creation-time mismatch detected"
                )
            observed_creation_time = observed.creation_time
        if self._api.tcp_connection_owner(
            local_address, local_port, remote_address, remote_port,
        ) != owner:
            raise HybridVerificationStageError(
                "connected_rpc_peer_owner",
                "RPC connection ownership changed during process verification",
            )
        if callable(query_ctime) and query_ctime(owner.process_id) != observed_creation_time:
            raise HybridVerificationError(
                "RPC connection owner creation time changed during verification"
            )
        return replace(owner, process_creation_time=observed_creation_time)

    def verify_pre_start(
        self,
        configuration: HybridRuntimeConfiguration,
        descriptor: HybridRuntimeDescriptor,
        snapshot: InstalledRuntimeDescriptorSnapshot,
        *,
        role: str | None = None,
        include_broker_peer: bool = False,
    ) -> HybridPreStartEvidence:
        if (
            type(include_broker_peer) is not bool
            or not is_supported_runtime_configuration(configuration)
            or type(descriptor) is not HybridRuntimeDescriptor
            or not descriptor.matches_configuration(configuration)
            or type(snapshot) is not InstalledRuntimeDescriptorSnapshot
            or role not in (None, "core", "miner")
        ):
            raise HybridVerificationError(
                "Authenticated hybrid pre-start inputs are required"
            )
        require_activation_allowed(configuration.network.name)
        descriptor_path = str(configuration.descriptor_path)
        if (
            type(snapshot.path) is not str
            or type(snapshot.payload) is not bytes
            or type(snapshot.size) is not int
            or snapshot.size != len(snapshot.payload)
            or type(snapshot.is_disk) is not bool
            or snapshot.is_disk is not True
            or type(snapshot.is_directory) is not bool
            or snapshot.is_directory
            or type(snapshot.is_reparse) is not bool
            or snapshot.is_reparse
            or type(snapshot.delete_pending) is not bool
            or snapshot.delete_pending
            or type(snapshot.hard_link_count) is not int
            or snapshot.hard_link_count != 1
            or type(snapshot.identity) is not tuple
            or len(snapshot.identity) != 2
            or type(snapshot.identity[0]) is not int
            or snapshot.identity[0] < 0
            or type(snapshot.identity[1]) is not str
            or re.fullmatch(r"[0-9a-f]{32}", snapshot.identity[1]) is None
        ):
            raise HybridVerificationError(
                "Hybrid descriptor snapshot is malformed"
            )
        try:
            snapshot_descriptor = HybridRuntimeDescriptor.from_json(
                snapshot.payload,
                configuration,
            )
        except ValueError as exc:
            raise HybridVerificationError(
                "Hybrid descriptor snapshot does not contain a valid descriptor"
            ) from exc
        if snapshot_descriptor != descriptor:
            raise HybridVerificationError(
                "Hybrid descriptor object differs from the physical snapshot"
            )
        native_descriptor = self._inspect_file(
            descriptor_path,
            max_bytes=HYBRID_RUNTIME_DESCRIPTOR_MAX_BYTES,
        )
        descriptor_digest = hashlib.sha256(snapshot.payload).hexdigest()
        if (
            not _same_path(native_descriptor.path, descriptor_path)
            or native_descriptor.identity != snapshot.identity
            or native_descriptor.content != snapshot.payload
            or native_descriptor.sha256 != descriptor_digest
            or native_descriptor.owner_sid != "S-1-5-18"
            or native_descriptor.security_descriptor
            != _descriptor_acl(configuration)
        ):
            raise HybridVerificationError(
                "Hybrid descriptor physical identity or ACL changed"
            )

        manifest_path = str(
            configuration.storage.config_root
            / HYBRID_RUNTIME_MANIFEST_FILENAME
        )
        authorization_path = str(
            configuration.storage.config_root
            / HYBRID_INSTALLATION_AUTHORIZATION_FILENAME
        )
        manifest_snapshot = self._inspect_file(
            manifest_path,
            max_bytes=_MAX_RUNTIME_MANIFEST_BYTES,
        )
        authorization_snapshot = self._inspect_file(
            authorization_path,
            max_bytes=_MAX_AUTHORIZATION_BYTES,
        )
        expected_binding_acl = _descriptor_acl(configuration)
        for file_snapshot in (manifest_snapshot, authorization_snapshot):
            if (
                file_snapshot.owner_sid != "S-1-5-18"
                or file_snapshot.security_descriptor != expected_binding_acl
            ):
                raise HybridVerificationError(
                    "Hybrid authorization files are not system-protected"
                )
        manifest_digest = manifest_snapshot.sha256
        authorization_digest = authorization_snapshot.sha256
        if (
            type(manifest_digest) is not str
            or descriptor.runtime_manifest_sha256 != manifest_digest
            or type(authorization_digest) is not str
            or _SHA256_RE.fullmatch(authorization_digest) is None
        ):
            raise HybridVerificationError(
                "Hybrid descriptor does not bind the installed authorization files"
            )
        manifest = _parse_runtime_manifest(
            manifest_snapshot.content,
            configuration,
        )
        import json
        from installer.hybrid_runtime_trust import (
            verify_runtime_authorization_signature,
        )

        try:
            signed_evidence = verify_runtime_authorization_signature(
                configuration,
                authorization_snapshot.content,
                manifest_digest,
                api=self._api,
                role=role,
            )
        except RuntimeError as exc:
            raise HybridVerificationError(
                "Protected runtime authorization verification failed"
            ) from exc

        authorization = _parse_installation_authorization(
            json.dumps(
                signed_evidence["native_fields"],
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            ).encode("ascii"),
            configuration,
            descriptor,
            descriptor_digest,
            snapshot.identity,
            manifest_digest,
            manifest=manifest,
            role=role,
        )

        verified_paths = [native_descriptor, manifest_snapshot, authorization_snapshot]
        artifacts = _verify_runtime_artifacts(
            self._api,
            configuration,
            manifest,
            role=role,
        )
        verified_paths.extend(artifacts)

        signed_fields = signed_evidence["signed_fields"]
        if role is not None and signed_fields["schema_version"] != 2:
            raise HybridVerificationError(
                "Role-specific bootstrap requires authenticated provisioning evidence"
            )
        core_path = str(
            configuration.resources["core_bin"] / "bitcoind.exe"
        )
        core_images = [
            item for item in artifacts
            if _same_path(item.path, core_path)
        ]

        if role != "miner" and len(core_images) != 1:
            raise HybridVerificationError(
                "Authorized Core image is missing or ambiguous"
            )

        import subprocess

        core_command = subprocess.list2cmdline([
            core_path,
            "-conf=" + str(
                configuration.resources["core_config"] / "vaqyron.conf"
            ),
            "-datadir=" + str(
                configuration.resources["core_data"]
            ),
            configuration.core_connect_argument,
        ])

        core_image = core_images[0] if core_images else None
        core_hash_matches = (
            signed_fields["core_process_sha256"]
            == core_image.sha256
            if core_image is not None
            else signed_fields["core_process_sha256"]
            == manifest.get("core-bin/bitcoind.exe")
        )
        if (
            not _same_path(signed_fields["core_process_path"], core_path)
            or (
                core_image is not None
                and signed_fields["core_process_size"] != core_image.size
            )
            or not core_hash_matches
            or signed_fields["core_process_command_sha256"]
            != hashlib.sha256(core_command.encode("utf-8")).hexdigest()
        ):
            raise HybridVerificationError(
                "Signed Core process identity does not match runtime"
            )
        # Both ends of the broker attest their peer against an earlier
        # signed SCM baseline. Only the SCM metadata has two-role scope.
        names = _service_names_for_role(
            configuration, None if include_broker_peer else role
        )
        try:
            service_configurations = tuple(
                self._api.query_service_configuration(name) for name in names
            )
            for name, service in zip(names, service_configurations):
                if type(service) is not NativeServiceConfiguration or service.service_name != name:
                    raise HybridVerificationError("SCM service identity mismatch")
                service_role = (
                    "core"
                    if service.service_name == configuration.services.core_service
                    else "miner"
                )
                command_hash_key = (
                    "core_service_command_sha256"
                    if service_role == "core"
                    else "miner_service_command_sha256"
                )
                command_digest = validate_hybrid_service_configuration(
                    configuration,
                    service,
                    role=service_role,
                )

                if authorization.get(command_hash_key) != command_digest:
                    raise HybridVerificationError(
                        "Hybrid Windows service configuration is not authorized"
                    )
        except (RuntimeError, OSError, ValueError):
            self._emit_identity_diagnostic(
                "scm_baseline", "rejected",
                details={"failure_predicate": "service_host.scm_baseline_rejected"},
            )
            raise

        resource_paths = _verify_resource_acls(
            self._api,
            configuration,
            role=role,
        )
        verified_paths.extend(resource_paths)
        core_config = None
        if role in (None, "core"):
            core_config = self._inspect_file(
                str(configuration.resources["core_config"] / "vaqyron.conf"),
                max_bytes=64 * 1024,
            )
            if (
                core_config.owner_sid != "S-1-5-18"
                or core_config.security_descriptor
                != _expected_resource_acl(
                    configuration,
                    "core_config",
                    is_directory=False,
                )
            ):
                raise HybridVerificationError(
                    "Hybrid Core RPC configuration ownership or ACL is invalid"
                )
            verified_paths.append(_without_content(core_config))
        credential_paths = _verify_credentials(
            self._api,
            configuration,
            role=role,
        )
        if role is None:
            if core_config is None or len(credential_paths) != 2:
                raise HybridVerificationError(
                    "Full privileged provisioning verification is incomplete"
                )
            credential_by_role = {
                "core": credential_paths[0].content,
                "miner": credential_paths[1].content,
            }
            _verify_core_rpc_configuration(
                core_config.content,
                configuration,
                credential_by_role["core"],
                credential_by_role["miner"],
            )
        provisioning_evidence = signed_fields.get("provisioning_evidence")
        if signed_fields["schema_version"] == 2:
            _verify_provisioning_evidence(
                provisioning_evidence,
                configuration,
                manifest,
                tuple(artifacts) + tuple(resource_paths)
                + (() if core_config is None else (core_config,))
                + tuple(credential_paths),
                role=role,
            )
        verified_paths.extend(
            _without_content(item) for item in credential_paths
        )
        return HybridPreStartEvidence(
            installation_id=configuration.installation_id,
            network=configuration.network.name,
            authorization_id=authorization["authorization_id"],
            descriptor_identity=snapshot.identity,
            descriptor_sha256=descriptor_digest,
            runtime_manifest_sha256=manifest_digest,
            authorization_sha256=authorization_digest,
            service_configurations=service_configurations,
            verified_paths=tuple(
                _without_content(item) for item in verified_paths
            ),
            provenance=self._provenance,
            _verification_token=self._verification_token,
            role=role,
            runtime_manifest_files=tuple(sorted(manifest.items())),
        )

    def verify_post_start(
        self,
        configuration: HybridRuntimeConfiguration,
        pre_start: HybridPreStartEvidence,
        *,
        broker_pipe_handle: int,
    ) -> HybridPostStartEvidence:
        if (
            not is_supported_runtime_configuration(configuration)
            or type(pre_start) is not HybridPreStartEvidence
            or pre_start.installation_id != configuration.installation_id
            or pre_start.network != configuration.network.name
            or pre_start.provenance != "win32"
            or pre_start._verification_token is not self._verification_token
            or type(broker_pipe_handle) is not int
            or broker_pipe_handle <= 0
        ):
            raise HybridVerificationError(
                "Native pre-start evidence and connected broker handle are required"
            )
        require_activation_allowed(configuration.network.name)
        core_service = self._api.query_service_process(
            configuration.services.core_service
        )
        miner_service = self._api.query_service_process(
            configuration.services.miner_service
        )
        core_process = self._require_process_identity(
            configuration,
            core_service,
            configuration.core_service_sid,
            str(configuration.resources["python_runtime"] / "python.exe"),
            pre_start,
        )
        miner_process = self._require_process_identity(
            configuration,
            miner_service,
            configuration.miner_service_sid,
            str(configuration.resources["python_runtime"] / "python.exe"),
            pre_start,
        )
        managed_core_process = self._require_managed_core_identity(
            configuration,
            core_process,
            pre_start,
        )
        pipe = self._api.pipe_process_ids(broker_pipe_handle)
        if (
            type(pipe) is not NativePipeProcessIds
            or type(pipe.server_process_id) is not int
            or pipe.server_process_id <= 0
            or type(pipe.client_process_id) is not int
            or pipe.client_process_id <= 0
            or type(pipe.owner_sid) is not str
            or pipe.owner_sid.casefold()
            != configuration.core_service_sid.casefold()
            or type(pipe.security_descriptor) is not dict
            or pipe.security_descriptor != _expected_broker_pipe_acl(configuration)
            or pipe.server_process_id != core_process.process_id
            or pipe.server_process_id == miner_process.process_id
            or pipe.client_process_id != miner_process.process_id
        ):
            raise HybridVerificationError(
                "Hybrid broker pipe is not bound to distinct CoreOwner and Miner identities"
            )
        broker_process = core_process
        listener = self._api.rpc_listener(
            configuration.rpc_host,
            configuration.rpc_port,
        )
        if (
            type(listener) is not NativeRpcListener
            or type(listener.local_address) is not str
            or listener.local_address != "127.0.0.1"
            or type(listener.local_port) is not int
            or listener.local_port != configuration.rpc_port
            or type(listener.process_id) is not int
            or listener.process_id != managed_core_process.process_id
        ):
            raise HybridVerificationError(
                "Hybrid RPC listener identity is not loopback-bound to Core"
            )
        wallet_path = self._api.inspect_path(
            str(configuration.core_wallet_path)
        )
        if (
            type(wallet_path) is not NativePathSnapshot
            or not _same_path(
                wallet_path.path,
                str(configuration.core_wallet_path),
            )
            or type(wallet_path.identity) is not tuple
            or len(wallet_path.identity) != 2
            or type(wallet_path.identity[0]) is not int
            or wallet_path.identity[0] < 0
            or type(wallet_path.identity[1]) is not str
            or re.fullmatch(r"[0-9a-f]{32}", wallet_path.identity[1]) is None
            or type(wallet_path.is_directory) is not bool
            or wallet_path.is_directory is not True
            or type(wallet_path.is_reparse) is not bool
            or wallet_path.is_reparse is not False
            or type(wallet_path.delete_pending) is not bool
            or wallet_path.delete_pending is not False
            or type(wallet_path.hard_link_count) is not int
            or wallet_path.hard_link_count < 1
            or type(wallet_path.owner_sid) is not str
            or wallet_path.owner_sid != "S-1-5-18"
            or type(wallet_path.security_descriptor) is not dict
            or wallet_path.security_descriptor
            != _expected_resource_acl(
                configuration,
                "wallet_root",
                is_directory=True,
            )
        ):
            raise HybridVerificationError(
                "Hybrid Core wallet ownership or ACL is invalid"
            )
        identities = self._verify_read_only_rpc(
            configuration,
            core_process,
            miner_process,
            pre_start,
        )
        return HybridPostStartEvidence(
            pre_start_binding_sha256=pre_start.binding_sha256,
            core_process=managed_core_process,
            core_service_process=core_process,
            miner_process=miner_process,
            broker_process=broker_process,
            broker_process_ids=pipe,
            rpc_listener=listener,
            wallet_path_snapshot=_without_content(wallet_path),
            rpc_identities=identities,
            provenance=self._provenance,
        )

    def _inspect_file(self, path: str, *, max_bytes: int) -> NativePathSnapshot:
        snapshot = self._api.inspect_path(
            path,
            read_content=True,
            max_bytes=max_bytes,
        )
        if (
            type(snapshot) is not NativePathSnapshot
            or not _same_path(snapshot.path, path)
            or type(snapshot.identity) is not tuple
            or len(snapshot.identity) != 2
            or type(snapshot.identity[0]) is not int
            or snapshot.identity[0] < 0
            or type(snapshot.identity[1]) is not str
            or re.fullmatch(r"[0-9a-f]{32}", snapshot.identity[1]) is None
            or type(snapshot.size) is not int
            or not 1 <= snapshot.size <= max_bytes
            or type(snapshot.is_directory) is not bool
            or snapshot.is_directory
            or type(snapshot.hard_link_count) is not int
            or snapshot.hard_link_count != 1
            or type(snapshot.is_reparse) is not bool
            or snapshot.is_reparse
            or type(snapshot.delete_pending) is not bool
            or snapshot.delete_pending
            or type(snapshot.owner_sid) is not str
            or type(snapshot.security_descriptor) is not dict
            or type(snapshot.sha256) is not str
            or _SHA256_RE.fullmatch(snapshot.sha256) is None
            or type(snapshot.content) is not bytes
            or len(snapshot.content) != snapshot.size
            or hashlib.sha256(snapshot.content).hexdigest() != snapshot.sha256
        ):
            raise HybridVerificationError("Hybrid file identity is unsafe")
        return snapshot

    def _require_process_identity(
        self,
        configuration: HybridRuntimeConfiguration,
        service: NativeServiceProcess,
        expected_sid: str,
        expected_executable: str,
        pre_start: HybridPreStartEvidence,
        *,
        allow_stop_pending: bool = False,
        run_id: str | None = None,
    ) -> NativeProcessIdentity:
        allowed_states = {"running", "start_pending"}
        if allow_stop_pending:
            allowed_states.add("stop_pending")
        if (
            type(service) is not NativeServiceProcess
            or type(service.service_name) is not str
            or type(allow_stop_pending) is not bool
            or service.state not in allowed_states
            or type(service.process_id) is not int
            or service.process_id <= 0
        ):
            if type(service) is not NativeServiceProcess:
                failure_predicate = "service_host.service_record_type"
            elif type(service.service_name) is not str:
                failure_predicate = "service_host.service_name_type"
            elif type(allow_stop_pending) is not bool:
                failure_predicate = "service_host.stop_pending_flag_type"
            elif service.state not in allowed_states:
                failure_predicate = "service_host.service_state"
            elif type(service.process_id) is not int:
                failure_predicate = "service_host.service_pid_type"
            else:
                failure_predicate = "service_host.service_pid_invalid"
            self._emit_identity_diagnostic(
                "service_process_identity",
                "rejected",
                run_id=run_id,
                details={
                    "failure_predicate": failure_predicate,
                    "observed_service_name": (
                        service.service_name
                        if type(service) is NativeServiceProcess
                        else None
                    ),
                    "observed_service_state": (
                        service.state
                        if type(service) is NativeServiceProcess
                        else None
                    ),
                    "expected_service_pid": (
                        service.process_id
                        if type(service) is NativeServiceProcess
                        else None
                    ),
                },
            )
            raise HybridVerificationStageError(
                "service_host_process_verification",
                "Hybrid service is not running",
            )
        try:
            process = self._api.inspect_process(service.process_id)
        except Exception as exc:
            self._emit_identity_diagnostic(
                "service_process_identity",
                "api_failed",
                run_id=run_id,
                details={
                    "failure_predicate": (
                        "service_host.open_process_access_denied"
                        if getattr(exc, "native_api", None) == "OpenProcess"
                        and getattr(exc, "native_error_code", None) == 5
                        else "service_host.process_inspection_failed"
                    ),
                    "expected_service_pid": service.process_id,
                    "native_api": getattr(exc, "native_api", None),
                    "native_error_code": getattr(
                        exc,
                        "native_error_code",
                        getattr(exc, "winerror", None),
                    ),
                    "exception_type": type(exc).__name__,
                },
            )
            raise
        if (
            type(process) is not NativeProcessIdentity
            or type(process.process_id) is not int
            or process.process_id != service.process_id
            or type(process.creation_time) is not int
            or process.creation_time <= 0
            or type(process.user_sid) is not str
            or process.user_sid.casefold() != expected_sid.casefold()
            or type(process.enabled_sids) is not tuple
            or any(type(sid) is not str for sid in process.enabled_sids)
            or type(process.command_line) is not tuple
            or not process.command_line
            or any(type(argument) is not str for argument in process.command_line)
        ):
            if type(process) is not NativeProcessIdentity:
                failed_predicate = "service_host.process_identity_type"
            elif type(process.process_id) is not int:
                failed_predicate = "service_host.process_pid_type"
            elif process.process_id != service.process_id:
                failed_predicate = "service_host.process_pid_mismatch"
            elif type(process.creation_time) is not int:
                failed_predicate = "service_host.creation_time_type"
            elif process.creation_time <= 0:
                failed_predicate = "service_host.creation_time_invalid"
            elif type(process.user_sid) is not str:
                failed_predicate = "service_host.service_sid_type"
            elif process.user_sid.casefold() != expected_sid.casefold():
                failed_predicate = "service_host.service_sid_mismatch"
            elif type(process.enabled_sids) is not tuple:
                failed_predicate = "service_host.enabled_sids_type"
            elif any(type(sid) is not str for sid in process.enabled_sids):
                failed_predicate = "service_host.enabled_sid_value_type"
            elif type(process.command_line) is not tuple:
                failed_predicate = "service_host.command_line_type"
            elif not process.command_line:
                failed_predicate = "service_host.command_line_empty"
            else:
                failed_predicate = "service_host.command_line_argument_type"
            self._emit_identity_diagnostic(
                "service_process_identity",
                "rejected",
                run_id=run_id,
                details={
                    "failure_predicate": failed_predicate,
                    "expected_service_pid": service.process_id,
                    "observed_process_pid": (
                        process.process_id
                        if type(process) is NativeProcessIdentity
                        and type(process.process_id) is int
                        else None
                    ),
                    "observed_creation_time": (
                        process.creation_time
                        if type(process) is NativeProcessIdentity
                        and type(process.creation_time) is int
                        else None
                    ),
                    "expected_service_sid": expected_sid,
                    "observed_service_sid": (
                        process.user_sid
                        if type(process) is NativeProcessIdentity
                        and type(process.user_sid) is str
                        else None
                    ),
                    "command_line_verified": False,
                },
            )
            raise HybridVerificationStageError(
                "service_host_identity",
                "Hybrid service process token or executable identity is invalid",
            )
        if (
            type(process.restricted_sids) is not tuple
            or any(
                type(sid) is not str or _SID_RE.fullmatch(sid) is None
                for sid in process.restricted_sids
            )
            or expected_sid.casefold()
            not in {sid.casefold() for sid in process.restricted_sids}
        ):
            if type(process.restricted_sids) is not tuple:
                failed_predicate = "service_host.restricted_sids_type"
            elif any(
                type(sid) is not str or _SID_RE.fullmatch(sid) is None
                for sid in process.restricted_sids
            ):
                failed_predicate = "service_host.restricted_sid_malformed"
            else:
                failed_predicate = "service_host.service_sid_not_restricted"
            self._emit_identity_diagnostic(
                "restricted_sid_verification",
                "rejected",
                run_id=run_id,
                details={
                    "failure_predicate": failed_predicate,
                    "expected_service_sid": expected_sid,
                    "observed_restricted_sids": list(process.restricted_sids)
                    if type(process.restricted_sids) is tuple
                    else None,
                },
            )
            raise HybridVerificationStageError(
                "restricted_sid_verification",
                "Hybrid service process token or executable identity is invalid",
            )
        if (
            type(process.executable_path) is not str
            or _normalized_path(process.executable_path)
            != _normalized_path(expected_executable)
        ):
            self._emit_identity_diagnostic(
                "executable_identity",
                "rejected",
                run_id=run_id,
                details={
                    "failure_predicate": "service_host.executable_path_mismatch",
                    "expected_executable": expected_executable,
                    "observed_executable": (
                        process.executable_path
                        if type(process.executable_path) is str
                        else None
                    ),
                },
            )
            raise HybridVerificationStageError(
                "executable_identity",
                "Hybrid service process token or executable identity is invalid",
            )
        if (
            type(process.executable_sha256) is not str
            or _SHA256_RE.fullmatch(process.executable_sha256) is None
            or type(process.executable_size) is not int
            or process.executable_size <= 0
        ):
            self._emit_identity_diagnostic(
                "executable_integrity",
                "rejected",
                run_id=run_id,
                details={
                    "failure_predicate": "service_host.executable_integrity_invalid",
                    "observed_executable_sha256": (
                        process.executable_sha256
                        if type(process.executable_sha256) is str
                        else None
                    ),
                    "observed_executable_size": (
                        process.executable_size
                        if type(process.executable_size) is int
                        else None
                    ),
                },
            )
            raise HybridVerificationStageError(
                "executable_integrity",
                "Hybrid service process token or executable identity is invalid",
            )
        expected_file = next(
            (
                item
                for item in pre_start.verified_paths
                if _normalized_path(item.path)
                == _normalized_path(expected_executable)
            ),
            None,
        )
        if (
            expected_file is None
            or process.executable_size != expected_file.size
            or process.executable_sha256 != expected_file.sha256
        ):
            self._emit_identity_diagnostic(
                "executable_integrity",
                "rejected",
                run_id=run_id,
                details={
                    "failure_predicate": "service_host.executable_prestart_mismatch",
                    "expected_executable_sha256": (
                        expected_file.sha256
                        if expected_file is not None
                        else None
                    ),
                    "observed_executable_sha256": process.executable_sha256,
                    "expected_executable_size": (
                        expected_file.size
                        if expected_file is not None
                        else None
                    ),
                    "observed_executable_size": process.executable_size,
                },
            )
            raise HybridVerificationStageError(
                "executable_integrity",
                "Hybrid service process token or executable identity is invalid",
            )
        try:
            service_config = self._api.query_service_configuration(
                service.service_name
            )
        except Exception as exc:
            self._emit_identity_diagnostic(
                "service_command_line",
                "api_failed",
                run_id=run_id,
                details={
                    "failure_predicate": "service_host.service_config_query_failed",
                    "native_api": getattr(exc, "native_api", None),
                    "native_error_code": getattr(
                        exc,
                        "native_error_code",
                        getattr(exc, "winerror", None),
                    ),
                    "exception_type": type(exc).__name__,
                },
            )
            raise
        previous_config = next(
            (
                item for item in pre_start.service_configurations
                if item.service_name == service.service_name
            ),
            None,
        )
        if (
            type(service_config) is not NativeServiceConfiguration
            or previous_config is None
            or service_config != previous_config
            or _normalized_path(process.command_line[0])
            != _normalized_path(service_config.executable_path)
            or process.command_line[1:] != service_config.arguments
        ):
            if previous_config is None:
                failed_predicate = "service_host.service_config_baseline_missing"
            elif (
                type(service_config) is not NativeServiceConfiguration
                or service_config != previous_config
            ):
                failed_predicate = "service_host.service_config_changed"
            elif (
                _normalized_path(process.command_line[0])
                != _normalized_path(service_config.executable_path)
            ):
                failed_predicate = "service_host.command_line_executable_mismatch"
            else:
                failed_predicate = "service_host.command_line_arguments_mismatch"
            self._emit_identity_diagnostic(
                "service_command_line",
                "rejected",
                run_id=run_id,
                details={
                    "failure_predicate": failed_predicate,
                    "command_line_verified": False,
                    "expected_process_id": service.process_id,
                },
            )
            raise HybridVerificationStageError(
                "service_host_identity",
                "Hybrid service identity changed after pre-start verification",
            )
        self._emit_identity_diagnostic(
            "service_process_identity",
            "verified",
            run_id=run_id,
            details={
                "expected_service_pid": service.process_id,
                "observed_process_pid": process.process_id,
                "observed_creation_time": process.creation_time,
                "expected_service_sid": expected_sid,
                "observed_service_sid": process.user_sid,
                "restricted_sid_verified": True,
                "executable_identity_verified": True,
                "command_line_verified": True,
            },
        )
        return process

    def _require_managed_core_identity(
        self,
        configuration: HybridRuntimeConfiguration,
        core_service_process: NativeProcessIdentity,
        pre_start: HybridPreStartEvidence,
    ) -> NativeProcessIdentity:
        child_process_ids = self._api.child_process_ids(
            core_service_process.process_id
        )
        if (
            type(child_process_ids) is not tuple
            or any(type(process_id) is not int or process_id <= 0
                   for process_id in child_process_ids)
            or len(child_process_ids) != 1
        ):
            raise HybridVerificationStageError(
                "managed_core_process_identity",
                "Hybrid Core service must own exactly one managed Core process"
            )
        process = self._api.inspect_process(child_process_ids[0])
        expected_path = str(
            configuration.resources["core_bin"] / "bitcoind.exe"
        )
        expected_arguments = (
            "-conf="
            + str(configuration.resources["core_config"] / "vaqyron.conf"),
            "-datadir=" + str(configuration.resources["core_data"]),
            configuration.core_connect_argument,
        )
        if type(process) is not NativeProcessIdentity:
            raise HybridVerificationStageError(
                "managed_core_process_identity",
                "Hybrid managed Core child identity is invalid",
            )
        if (
            type(process.process_id) is not int
            or process.process_id != child_process_ids[0]
            or type(process.creation_time) is not int
            or process.creation_time <= 0
        ):
            raise HybridVerificationStageError(
                "managed_core_pid_creation_time",
                "Hybrid managed Core process identity is invalid",
            )
        if (
            type(process.parent_process_id) is not int
            or process.parent_process_id
            != core_service_process.process_id
        ):
            raise HybridVerificationStageError(
                "managed_core_parent_identity",
                "Hybrid managed Core parent identity is invalid",
            )
        if (
            type(process.user_sid) is not str
            or process.user_sid.casefold()
            != configuration.core_service_sid.casefold()
            or type(process.enabled_sids) is not tuple
            or any(type(sid) is not str for sid in process.enabled_sids)
        ):
            raise HybridVerificationStageError(
                "managed_core_service_sid",
                "Hybrid managed Core service identity is invalid",
            )
        if (
            type(process.command_line) is not tuple
            or len(process.command_line) != len(expected_arguments) + 1
            or any(type(argument) is not str for argument in process.command_line)
            or _normalized_path(process.command_line[0])
            != _normalized_path(expected_path)
            or process.command_line[1:] != expected_arguments
        ):
            raise HybridVerificationStageError(
                "managed_core_command_line",
                "Hybrid managed Core command line is invalid",
            )
        if (
            type(process.restricted_sids) is not tuple
            or any(
                type(sid) is not str or _SID_RE.fullmatch(sid) is None
                for sid in process.restricted_sids
            )
            or configuration.core_service_sid.casefold()
            not in {sid.casefold() for sid in process.restricted_sids}
        ):
            raise HybridVerificationStageError(
                "restricted_sid_verification",
                "Hybrid managed Core child identity or command line is invalid",
            )
        if (
            type(process.executable_path) is not str
            or _normalized_path(process.executable_path)
            != _normalized_path(expected_path)
        ):
            raise HybridVerificationStageError(
                "executable_identity",
                "Hybrid managed Core child identity or command line is invalid",
            )
        if (
            type(process.executable_sha256) is not str
            or _SHA256_RE.fullmatch(process.executable_sha256) is None
            or type(process.executable_size) is not int
            or process.executable_size <= 0
            or not _process_image_matches(process, expected_path, pre_start)
        ):
            raise HybridVerificationStageError(
                "executable_integrity",
                "Hybrid managed Core child identity or command line is invalid",
            )
        return process

    def _verify_read_only_rpc(
        self,
        configuration: HybridRuntimeConfiguration,
        core_process: NativeProcessIdentity,
        miner_process: NativeProcessIdentity,
        pre_start: HybridPreStartEvidence,
    ) -> tuple[str, ...]:
        credentials = _read_rpc_credentials(
            self._api,
            configuration,
            pre_start,
        )
        verified = []
        for username, password in credentials:
            connection = http.client.HTTPConnection(
                configuration.rpc_host,
                configuration.rpc_port,
                timeout=3.0,
            )
            try:
                probes = [
                    (1, "getblockchaininfo", []),
                    (2, "getblockhash", [0]),
                    (3, "getwalletinfo", []),
                ]
                if username == configuration.core_rpc_identity:
                    probes.append((4, "listwallets", []))
                if any(method not in _RPC_READ_METHODS for _, method, _ in probes):
                    raise HybridVerificationError(
                        "Hybrid RPC identity probe is not read-only"
                    )
                for request_id, method, params in probes:
                    payload = json.dumps(
                        {
                            "jsonrpc": "1.0",
                            "id": request_id,
                            "method": method,
                            "params": params,
                        },
                        separators=(",", ":"),
                    ).encode("ascii")
                    token = base64.b64encode(
                        f"{username}:{password}".encode("ascii")
                    ).decode("ascii")
                    connection.request(
                        "POST",
                        (
                            "/wallet/" + quote(configuration.wallet_name, safe="")
                            if method == "getwalletinfo"
                            else "/"
                        ),
                        body=payload,
                        headers={
                            "Authorization": "Basic " + token,
                            "Content-Type": "application/json",
                            "Connection": "close",
                        },
                    )
                    response = connection.getresponse()
                    if (
                        response.status != 200
                        or response.getheader("Content-Length") is not None
                        and int(response.getheader("Content-Length")) > 1024 * 1024
                    ):
                        raise HybridVerificationError(
                            "Hybrid read-only RPC authentication failed"
                        )
                    body = response.read(1024 * 1024 + 1)
                    if len(body) > 1024 * 1024:
                        raise HybridVerificationError(
                            "Hybrid RPC identity response exceeds bounds"
                        )
                    result = _parse_rpc_result(body, request_id)
                    if method == "getblockchaininfo":
                        if (
                            type(result) is not dict
                            or result.get("chain")
                            != configuration.network.chain_id
                            or type(result.get("blocks")) is not int
                            or result["blocks"] < 0
                        ):
                            raise HybridVerificationError(
                                "Hybrid RPC chain response is invalid"
                            )
                    elif method == "getblockhash":
                        if result != configuration.network.genesis_hash:
                            raise HybridVerificationError(
                                "Hybrid RPC genesis identity is invalid"
                            )
                    elif method == "listwallets":
                        if result != [configuration.wallet_name]:
                            raise HybridVerificationError(
                                "Hybrid Core wallet set is not isolated"
                            )
                    elif (
                        type(result) is not dict
                        or result.get("walletname")
                        != configuration.wallet_name
                    ):
                        raise HybridVerificationError(
                            "Hybrid RPC wallet identity is invalid"
                        )
                    connection.close()
                    connection = http.client.HTTPConnection(
                        configuration.rpc_host,
                        configuration.rpc_port,
                        timeout=3.0,
                    )
                verified.append(username)
            except (OSError, http.client.HTTPException, ValueError) as exc:
                raise HybridVerificationError(
                    "Hybrid read-only RPC identity check failed"
                ) from exc
            finally:
                connection.close()
        expected_users = {
            configuration.core_rpc_identity,
            configuration.miner_rpc_identity,
        }
        if set(verified) != expected_users or len(verified) != len(expected_users):
            raise HybridVerificationError(
                "Hybrid Core and Miner RPC credential identities are incomplete"
            )
        if (
            core_process.process_id == miner_process.process_id
            or core_process.user_sid.casefold()
            == miner_process.user_sid.casefold()
        ):
            raise HybridVerificationError(
                "Hybrid Core and Miner process identities are not separate"
            )
        return tuple(sorted(verified))


def _normalized_path(value: str) -> str:
    return str(PureWindowsPath(value)).replace("/", "\\").casefold().rstrip("\\")


def _same_path(actual: str, expected: str) -> bool:
    return _normalized_path(actual) == _normalized_path(expected)


def _descriptor_acl(configuration: HybridRuntimeConfiguration) -> dict:
    from provisioning.acl_policy import build_hybrid_runtime_descriptor_acl

    return build_hybrid_runtime_descriptor_acl(configuration.network.name)


def _expected_broker_pipe_acl(
    configuration: HybridRuntimeConfiguration,
) -> dict:
    from provisioning.acl_policy import ADMINISTRATORS_SID, SYSTEM_SID

    def ace(sid: str, mask: int) -> dict:
        return {
            "type": "allow",
            "sid": sid,
            "mask": mask,
            "inherit": "none",
            "inherit_only": False,
            "no_propagate": False,
            "inherited": False,
        }

    # FILE_GENERIC_READ | FILE_GENERIC_WRITE; no generic-all grant to either role.
    role_pipe_access = 0x0012019F
    return {
        "owner": configuration.core_service_sid,
        "protected": True,
        "inherited": False,
        "aces": [
            ace(SYSTEM_SID, 0x001F01FF),
            ace(ADMINISTRATORS_SID, 0x001F01FF),
            ace(configuration.core_service_sid, role_pipe_access),
            ace(configuration.miner_service_sid, role_pipe_access),
        ],
    }


def _parse_json(payload: bytes | None, label: str, *, max_bytes: int = _MAX_AUTHORIZATION_BYTES) -> dict:
    if type(payload) is not bytes or not 1 <= len(payload) <= max_bytes:
        raise HybridVerificationError(f"{label} size is invalid")

    def reject_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise HybridVerificationError(f"{label} has duplicate fields")
            result[key] = value
        return result

    try:
        value = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=reject_duplicates,
            parse_constant=lambda value: (_ for _ in ()).throw(
                HybridVerificationError(f"{label} contains an invalid constant")
            ),
        )
    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
        RecursionError,
    ) as exc:
        raise HybridVerificationError(f"{label} JSON is invalid") from exc
    if type(value) is not dict:
        raise HybridVerificationError(f"{label} schema is invalid")
    return value


def _parse_runtime_manifest(
    payload: bytes | None,
    configuration: HybridRuntimeConfiguration,
) -> dict[str, str]:
    document = _parse_json(payload, "Hybrid runtime manifest", max_bytes=_MAX_RUNTIME_MANIFEST_BYTES)
    if (
        set(document) != _MANIFEST_FIELDS
        or type(document["schema_version"]) is not int
        or document["schema_version"] != 1
        or document["installation_id"] != configuration.installation_id
        or type(document["installation_id"]) is not str
        or document["network"] != configuration.network.name
        or type(document["network"]) is not str
        or document["genesis"] != configuration.network.genesis_hash
        or type(document["genesis"]) is not str
        or type(document["files"]) is not dict
        or len(document["files"]) < len(_REQUIRED_PAYLOADS)
    ):
        raise HybridVerificationError("Hybrid runtime manifest is not authorized")
    files = document["files"]
    normalized_paths = set()
    for path, digest in files.items():
        relative = PurePosixPath(path) if type(path) is str else None
        segments = relative.parts if relative is not None else ()
        if (
            relative is None
            or relative.is_absolute()
            or "\\" in path
            or len(relative.parts) < 2
            or any(part in ("", ".", "..") for part in relative.parts)
            or len(path) > 240
            or any(
                re.fullmatch(r"[A-Za-z0-9._-]{1,128}", part) is None
                or part.split(".", 1)[0].upper()
                in {
                    "CON",
                    "PRN",
                    "AUX",
                    "NUL",
                    *(f"COM{index}" for index in range(1, 10)),
                    *(f"LPT{index}" for index in range(1, 10)),
                }
                for part in segments
            )
            or relative.as_posix() != path
            or relative.parts[0]
            not in {"core-bin", "miner-bin", "python", "licenses", "miner-python", "gui"}
            or any(
                part.endswith(".")
                or part.casefold() == "__pycache__"
                for part in segments
            )
            or path.casefold().endswith((".pyc", ".pyo"))
            or path.casefold() in normalized_paths
            or type(digest) is not str
            or _SHA256_RE.fullmatch(digest) is None
        ):
            raise HybridVerificationError("Hybrid runtime manifest entry is invalid")
        normalized_paths.add(path.casefold())
    if not set(_REQUIRED_PAYLOADS) <= set(files):
        raise HybridVerificationError(
            "Hybrid runtime manifest omits required native payloads"
        )
    return files


def _parse_installation_authorization(
    payload: bytes | None,
    configuration: HybridRuntimeConfiguration,
    descriptor: HybridRuntimeDescriptor,
    descriptor_sha256: str,
    descriptor_identity: tuple[int, str],
    runtime_manifest_sha256: str,
    *,
    manifest: dict[str, str] | None = None,
    role: str | None = None,
) -> dict:
    authorization = _parse_json(payload, "Hybrid installation authorization")
    schema_version = authorization.get("schema_version")
    expected_fields = (
        _AUTHORIZATION_V1_FIELDS
        if schema_version == 1
        else _AUTHORIZATION_FIELDS
    )
    if (
        schema_version not in (1, 2)
        or set(authorization) != expected_fields
        or type(authorization["schema_version"]) is not int
        or type(authorization["authorization_id"]) is not str
        or re.fullmatch(r"[A-Za-z0-9._-]{1,128}", authorization["authorization_id"])
        is None
        or type(authorization["installation_id"]) is not str
        or authorization["installation_id"] != configuration.installation_id
        or type(authorization["network"]) is not str
        or authorization["network"] != configuration.network.name
        or type(authorization["genesis"]) is not str
        or authorization["genesis"] != configuration.network.genesis_hash
        or type(authorization["binary_root"]) is not str
        or _normalized_path(authorization["binary_root"])
        != _normalized_path(str(configuration.storage.binaries))
        or type(authorization["data_root"]) is not str
        or _normalized_path(authorization["data_root"])
        != _normalized_path(str(configuration.storage.data_root))
        or type(authorization["descriptor_sha256"]) is not str
        or authorization["descriptor_sha256"] != descriptor_sha256
        or type(authorization["descriptor_volume_serial"]) is not int
        or authorization["descriptor_volume_serial"] != descriptor_identity[0]
        or type(authorization["descriptor_file_id"]) is not str
        or authorization["descriptor_file_id"] != descriptor_identity[1]
        or type(authorization["runtime_manifest_sha256"]) is not str
        or authorization["runtime_manifest_sha256"] != runtime_manifest_sha256
        or type(authorization["authorization_id"]) is not str
        or authorization["authorization_id"]
        != descriptor.installation_authorization_id
        or authorization["core_service"] != configuration.services.core_service
        or type(authorization["core_service"]) is not str
        or authorization["core_service_sid"] != configuration.core_service_sid
        or type(authorization["core_service_sid"]) is not str
        or authorization["miner_service"] != configuration.services.miner_service
        or type(authorization["miner_service"]) is not str
        or authorization["miner_service_sid"] != configuration.miner_service_sid
        or type(authorization["miner_service_sid"]) is not str
    ):
        raise HybridVerificationError(
            "Hybrid installation authorization does not bind the descriptor"
        )
    for key in ("core_service_command_sha256", "miner_service_command_sha256"):
        if (
            type(authorization[key]) is not str
            or _SHA256_RE.fullmatch(authorization[key]) is None
        ):
            raise HybridVerificationError(
                "Hybrid authorized service command digest is invalid"
            )
    if (
        type(authorization["approved_peers_sha256"]) is not str
        or _SHA256_RE.fullmatch(authorization["approved_peers_sha256"]) is None
        or authorization["approved_peers_sha256"]
        != hashlib.sha256(
            json.dumps(
                list(configuration.approved_peers),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
            ).encode("ascii")
        ).hexdigest()
    ):
        raise HybridVerificationError(
            "Hybrid approved TESTNET peers do not match the authorized network"
        )
    if schema_version == 1:
        if role is not None:
            raise HybridVerificationError(
                "Role-specific bootstrap requires authenticated provisioning evidence"
            )
    else:
        if type(manifest) is not dict:
            raise HybridVerificationError(
                "Authenticated provisioning evidence requires the signed manifest"
            )
        _validate_provisioning_evidence(
            authorization["provisioning_evidence"],
            configuration,
            manifest,
        )
    return authorization


def _verify_runtime_artifacts(
    api: HybridVerificationApi,
    configuration: HybridRuntimeConfiguration,
    manifest: dict[str, str],
    *,
    role: str | None = None,
) -> tuple[NativePathSnapshot, ...]:
    verified = []
    if role not in (None, "core", "miner"):
        raise HybridVerificationError("Invalid hybrid runtime verification role")
    required_payloads = _required_payloads_for_role(role)
    if not required_payloads <= set(manifest):
        raise HybridVerificationError(
            "Hybrid runtime manifest omits required native payloads"
        )
    try:
        from installer.hybrid_payload_security import (
            PayloadSecurityError,
            build_payload_targets,
            expected_payload_acl,
        )

        payload_targets = build_payload_targets(configuration, manifest)
    except PayloadSecurityError as exc:
        raise HybridVerificationError(
            "Hybrid runtime payload inventory is not canonical"
        ) from exc

    directory_identities = set()
    for target in payload_targets:
        if target.kind != "directory":
            continue
        if role is not None and not _payload_category_visible_to_role(
            target.relative_path,
            role,
        ):
            continue
        directory = api.inspect_path(target.path)
        identity = (
            directory.identity
            if type(directory) is NativePathSnapshot
            else None
        )
        if (
            type(directory) is not NativePathSnapshot
            or not _same_path(directory.path, target.path)
            or directory.is_directory is not True
            or directory.is_reparse is not False
            or directory.delete_pending is not False
            or type(identity) is not tuple
            or len(identity) != 2
            or type(identity[0]) is not int
            or identity[0] < 0
            or type(identity[1]) is not str
            or re.fullmatch(r"[0-9a-f]{32}", identity[1]) is None
            or identity in directory_identities
            or type(directory.hard_link_count) is not int
            or directory.hard_link_count != 1
            or directory.owner_sid != "S-1-5-18"
            or directory.security_descriptor != target.descriptor
        ):
            raise HybridVerificationError(
                "Hybrid runtime payload directory ownership or ACL is invalid: "
                + target.path
            )
        directory_identities.add(identity)
        verified.append(directory)
    for inventory_path, digest in sorted(manifest.items()):
        relative = PurePosixPath(inventory_path)
        root_name = relative.parts[0]
        if role is not None and not _payload_category_visible_to_role(
            inventory_path,
            role,
        ):
            continue
        subpath = PureWindowsPath(*relative.parts[1:])
        if root_name == "core-bin":
            resource = "core_bin"
            path = configuration.resources[resource] / subpath
        elif root_name == "miner-bin":
            resource = "miner_bin"
            path = configuration.resources[resource] / subpath
        elif root_name == "python":
            resource = "python_runtime"
            path = configuration.resources[resource] / subpath
        elif root_name == "miner-python":
            resource = "miner_python"
            path = configuration.resources[resource] / subpath
        else:
            resource = None
            path = configuration.storage.binaries / PureWindowsPath(
                *relative.parts
            )
        path_text = str(path)
        snapshot = api.inspect_path(
            path_text,
            read_content=True,
            max_bytes=_MAX_VERIFIED_PAYLOAD_BYTES,
        )
        if (
            type(snapshot) is not NativePathSnapshot
            or not _same_path(snapshot.path, path_text)
            or type(snapshot.identity) is not tuple
            or len(snapshot.identity) != 2
            or type(snapshot.identity[0]) is not int
            or snapshot.identity[0] < 0
            or type(snapshot.identity[1]) is not str
            or re.fullmatch(r"[0-9a-f]{32}", snapshot.identity[1]) is None
            or type(snapshot.size) is not int
            or not 1 <= snapshot.size <= _MAX_VERIFIED_PAYLOAD_BYTES
            or snapshot.is_directory is not False
            or snapshot.is_reparse is not False
            or snapshot.delete_pending is not False
            or type(snapshot.hard_link_count) is not int
            or snapshot.hard_link_count != 1
            or type(snapshot.sha256) is not str
            or _SHA256_RE.fullmatch(snapshot.sha256) is None
            or snapshot.sha256 != digest
            or type(snapshot.content) is not bytes
            or len(snapshot.content) != snapshot.size
            or hashlib.sha256(snapshot.content).hexdigest() != snapshot.sha256
        ):
            raise HybridVerificationError(
                f"Hybrid runtime payload identity mismatch: {inventory_path}"
            )
        expected_acl = expected_payload_acl(configuration, inventory_path, "file")
        if (
            snapshot.owner_sid != "S-1-5-18"
            or type(snapshot.security_descriptor) is not dict
            or snapshot.security_descriptor != expected_acl
        ):
            raise HybridVerificationError(
                f"Hybrid runtime payload ACL is invalid: {inventory_path}"
            )
        verified.append(snapshot)
    return tuple(verified)


def _verify_resource_acls(
    api: HybridVerificationApi,
    configuration: HybridRuntimeConfiguration,
    *,
    role: str | None = None,
) -> tuple[NativePathSnapshot, ...]:
    if role not in (None, "core", "miner"):
        raise HybridVerificationError("Invalid hybrid resource verification role")
    allowed_resources = _resources_for_role(configuration, role)
    verified = []
    for resource, path in configuration.resources.items():
        if resource not in allowed_resources:
            continue
        snapshot = api.inspect_path(str(path))
        if (
            type(snapshot) is not NativePathSnapshot
            or not _same_path(snapshot.path, str(path))
            or snapshot.is_directory is not True
            or snapshot.is_reparse is not False
            or snapshot.delete_pending is not False
            or type(snapshot.identity) is not tuple
            or len(snapshot.identity) != 2
            or type(snapshot.identity[0]) is not int
            or snapshot.identity[0] < 0
            or type(snapshot.identity[1]) is not str
            or re.fullmatch(r"[0-9a-f]{32}", snapshot.identity[1]) is None
            or type(snapshot.hard_link_count) is not int
            or snapshot.hard_link_count < 1
            or type(snapshot.owner_sid) is not str
            or snapshot.owner_sid != "S-1-5-18"
            or type(snapshot.security_descriptor) is not dict
            or snapshot.security_descriptor
            != _expected_resource_acl(
                configuration,
                resource,
                is_directory=True,
            )
        ):
            raise HybridVerificationError(
                f"Hybrid resource ownership or ACL is invalid: {resource}"
            )
        verified.append(snapshot)
    return tuple(verified)


def _expected_resource_acl(
    configuration: HybridRuntimeConfiguration,
    resource: str,
    *,
    is_directory: bool,
    extra_rules=(),
    _core_bin_metadata=True,
) -> dict:
    from provisioning.acl_policy import (
        ADMINISTRATORS_SID,
        SYSTEM_SID,
        AclRule,
        OfflineAclAdapter,
        ResourceAcl,
        hybrid_core_directory_miner_rule,
    )

    permissions = {
        "read": "FILE_READ",
        "read_execute": "READ_EXECUTE",
        "modify": "MODIFY",
    }
    policies = tuple(
        rule for rule in configuration.access_rules
        if rule.resource == resource
    )
    if not policies:
        raise HybridVerificationError(
            f"Hybrid resource has no access policy: {resource}"
        )
    inherit = "container_object" if is_directory else "none"
    rules = [
        AclRule(SYSTEM_SID, ("FULL_CONTROL",), inherit),
        AclRule(ADMINISTRATORS_SID, ("FULL_CONTROL",), inherit),
    ]
    for policy in policies:
        right = permissions.get(policy.permission)
        if right is None:
            raise HybridVerificationError(
                f"Hybrid resource permission is unsupported: {resource}"
            )
        rules.append(AclRule(policy.principal_sid, (right,), inherit))
    if is_directory and resource == "core_bin" and _core_bin_metadata:
        rules.append(hybrid_core_directory_miner_rule(configuration.miner_service_sid))
    return OfflineAclAdapter._descriptor_for(
        ResourceAcl(
            resource,
            SYSTEM_SID,
            tuple(rules) + extra_rules,
            resource_type="directory" if is_directory else "file",
        )
    )


def _service_names_for_role(configuration, role):
    if role is None:
        return (
            configuration.services.core_service,
            configuration.services.miner_service,
        )
    if role == "core":
        return (configuration.services.core_service,)
    if role == "miner":
        return (configuration.services.miner_service,)
    raise HybridVerificationError("Invalid hybrid runtime verification role")


def _resources_for_role(configuration, role):
    if role is None:
        return frozenset(configuration.resources)
    if role not in ("core", "miner"):
        raise HybridVerificationError("Invalid hybrid runtime verification role")
    service_sid = (
        configuration.core_service_sid
        if role == "core"
        else configuration.miner_service_sid
    )
    resources = {
        rule.resource
        for rule in configuration.access_rules
        if rule.principal_sid == service_sid
    }
    if role == "miner":
        resources.add("core_bin")
    return frozenset(resources)


def _required_payloads_for_role(role):
    if role is None:
        return frozenset(_REQUIRED_PAYLOADS)
    return frozenset(
        path for path in _REQUIRED_PAYLOADS
        if _payload_category_visible_to_role(path, role)
    )


def _payload_category_visible_to_role(relative_path, role):
    from provisioning.acl_policy import HYBRID_CORE_DIRECTORY, HYBRID_CORE_EXECUTABLE

    if role == "miner" and relative_path in {HYBRID_CORE_DIRECTORY, HYBRID_CORE_EXECUTABLE}:
        return True
    if role is None:
        return True
    if not relative_path:
        return True
    category = PurePosixPath(relative_path).parts[0]
    return category in {"python", "miner-python"} or (
        category == "core-bin" if role == "core" else category == "miner-bin"
    )


def _expected_immutable_payload_acl(*, is_directory: bool) -> dict:
    from provisioning.acl_policy import (
        ADMINISTRATORS_SID,
        SYSTEM_SID,
        AclRule,
        OfflineAclAdapter,
        ResourceAcl,
    )

    inherit = "container_object" if is_directory else "none"
    return OfflineAclAdapter._descriptor_for(
        ResourceAcl(
            "hybrid-immutable-payload",
            SYSTEM_SID,
            (
                AclRule(SYSTEM_SID, ("FULL_CONTROL",), inherit),
                AclRule(ADMINISTRATORS_SID, ("FULL_CONTROL",), inherit),
            ),
            resource_type="directory" if is_directory else "file",
        )
    )


def build_installation_provisioning_evidence(
    api: HybridVerificationApi,
    configuration: HybridRuntimeConfiguration,
    manifest: dict[str, str],
) -> dict:
    """Verify all protected runtime resources and return signed snapshot claims."""
    resource_directories = _verify_resource_acls(api, configuration)
    payload_snapshots = _verify_runtime_artifacts(
        api,
        configuration,
        manifest,
    )
    credentials = _verify_credentials(api, configuration)
    core_config_path = str(
        configuration.resources["core_config"] / "vaqyron.conf"
    )
    core_config = api.inspect_path(
        core_config_path,
        read_content=True,
        max_bytes=64 * 1024,
    )
    if (
        type(core_config) is not NativePathSnapshot
        or not _same_path(core_config.path, core_config_path)
        or type(core_config.identity) is not tuple
        or len(core_config.identity) != 2
        or type(core_config.identity[0]) is not int
        or core_config.identity[0] < 0
        or type(core_config.identity[1]) is not str
        or re.fullmatch(r"[0-9a-f]{32}", core_config.identity[1]) is None
        or type(core_config.size) is not int
        or not 1 <= core_config.size <= 64 * 1024
        or core_config.is_directory is not False
        or core_config.is_reparse is not False
        or core_config.delete_pending is not False
        or core_config.hard_link_count != 1
        or core_config.owner_sid != "S-1-5-18"
        or core_config.security_descriptor
        != _expected_resource_acl(
            configuration,
            "core_config",
            is_directory=False,
        )
        or type(core_config.content) is not bytes
        or len(core_config.content) != core_config.size
        or core_config.sha256
        != hashlib.sha256(core_config.content).hexdigest()
    ):
        raise HybridVerificationError(
            "Hybrid Core configuration identity or ACL is invalid"
        )
    _verify_core_rpc_configuration(
        core_config.content,
        configuration,
        credentials[0].content,
        credentials[1].content,
    )

    snapshots = list(resource_directories)
    snapshots.extend(
        snapshot for snapshot in payload_snapshots
        if snapshot.is_directory
    )
    snapshots.extend((core_config, *credentials))
    by_path = {}
    for snapshot in snapshots:
        key = _normalized_path(snapshot.path)
        previous = by_path.get(key)
        if previous is not None and previous != snapshot:
            raise HybridVerificationError(
                "Provisioning resource snapshot is ambiguous"
            )
        by_path[key] = snapshot
    evidence = {
        "schema_version": 1,
        "installation_id": configuration.installation_id,
        "network": configuration.network.name,
        "snapshots": [
            _provisioning_snapshot_document(snapshot)
            for _, snapshot in sorted(by_path.items())
        ],
    }
    _validate_provisioning_evidence(
        evidence,
        configuration,
        manifest,
    )
    return evidence


def _normalize_provisioning_snapshot_for_comparison(entry):
    if type(entry) is not dict:
        raise HybridVerificationError("Provisioning snapshot entry is invalid")
    if entry.get("is_directory") is True:
        size = entry.get("size")
        if type(size) is not int or size < 0:
            raise HybridVerificationError(
                "Directory provisioning snapshot size is invalid"
            )
        return dict(entry, size=0)
    return entry


def _normalize_provisioning_evidence_for_comparison(evidence):
    if type(evidence) is not dict or type(evidence.get("snapshots")) is not list:
        raise HybridVerificationError("Provisioning evidence is invalid")
    return dict(
        evidence,
        snapshots=[
            _normalize_provisioning_snapshot_for_comparison(item)
            for item in evidence["snapshots"]
        ],
    )


def _provisioning_snapshot_document(snapshot):
    if snapshot.is_directory is True:
        if type(snapshot.size) is not int or snapshot.size < 0:
            raise HybridVerificationError(
                "Directory provisioning snapshot size is invalid"
            )
        normalized_size = 0
    else:
        normalized_size = snapshot.size
    return {
        "path": snapshot.path,
        "identity": list(snapshot.identity),
        "size": normalized_size,
        "is_directory": snapshot.is_directory,
        "hard_link_count": snapshot.hard_link_count,
        "is_reparse": snapshot.is_reparse,
        "delete_pending": snapshot.delete_pending,
        "owner_sid": snapshot.owner_sid,
        "security_descriptor": snapshot.security_descriptor,
        "sha256": snapshot.sha256,
    }


def _expected_provisioning_paths(configuration, manifest):
    from installer.hybrid_payload_security import (
        PayloadSecurityError,
        build_payload_targets,
    )

    expected = {}
    for resource, path in configuration.resources.items():
        target = str(path)
        expected[_normalized_path(target)] = (
            target,
            True,
            _expected_resource_acl(
                configuration,
                resource,
                is_directory=True,
            ),
        )
    try:
        payload_targets = build_payload_targets(configuration, manifest)
    except PayloadSecurityError as exc:
        raise HybridVerificationError(
            "Provisioning payload inventory is not canonical"
        ) from exc
    for payload_target in payload_targets:
        if payload_target.kind != "directory":
            continue
        key = _normalized_path(payload_target.path)
        current = expected.get(key)
        value = (payload_target.path, True, payload_target.descriptor)
        if current is not None and current != value:
            raise HybridVerificationError(
                "Provisioning payload directory policy is ambiguous"
            )
        expected[key] = value
    for resource, path in (
        (
            "core_config",
            configuration.resources["core_config"] / "vaqyron.conf",
        ),
        ("core_credentials", configuration.core_rpc_credentials),
        ("miner_credentials", configuration.miner_rpc_credentials),
    ):
        target = str(path)
        expected[_normalized_path(target)] = (
            target,
            False,
            _expected_resource_acl(
                configuration,
                resource,
                is_directory=False,
            ),
        )
    return expected


def _validate_provisioning_evidence(evidence, configuration, manifest):
    if (
        type(evidence) is not dict
        or set(evidence) != _PROVISIONING_EVIDENCE_FIELDS
        or type(evidence["schema_version"]) is not int
        or evidence["schema_version"] != 1
        or evidence["installation_id"] != configuration.installation_id
        or type(evidence["installation_id"]) is not str
        or evidence["network"] != configuration.network.name
        or type(evidence["network"]) is not str
        or type(evidence["snapshots"]) is not list
    ):
        raise HybridVerificationError(
            "Authenticated provisioning evidence is malformed"
        )
    expected = _expected_provisioning_paths(configuration, manifest)
    observed = {}
    for entry in evidence["snapshots"]:
        if (
            type(entry) is not dict
            or set(entry) != _PROVISIONING_SNAPSHOT_FIELDS
            or type(entry["path"]) is not str
            or type(entry["identity"]) is not list
            or len(entry["identity"]) != 2
            or type(entry["identity"][0]) is not int
            or entry["identity"][0] < 0
            or type(entry["identity"][1]) is not str
            or re.fullmatch(r"[0-9a-f]{32}", entry["identity"][1]) is None
            or type(entry["size"]) is not int
            or entry["size"] < 0
            or type(entry["is_directory"]) is not bool
            or type(entry["hard_link_count"]) is not int
            or entry["hard_link_count"] < 1
            or type(entry["is_reparse"]) is not bool
            or entry["is_reparse"] is not False
            or type(entry["delete_pending"]) is not bool
            or entry["delete_pending"] is not False
            or entry["owner_sid"] != "S-1-5-18"
            or type(entry["owner_sid"]) is not str
            or type(entry["security_descriptor"]) is not dict
        ):
            raise HybridVerificationError(
                "Authenticated provisioning snapshot is malformed"
            )
        key = _normalized_path(entry["path"])
        policy = expected.get(key)
        if (
            policy is None
            or not _same_path(entry["path"], policy[0])
            or entry["is_directory"] is not policy[1]
            or entry["security_descriptor"] != policy[2]
            or (
                policy[1]
                and entry["sha256"] is not None
            )
            or (
                not policy[1]
                and (
                    type(entry["sha256"]) is not str
                    or _SHA256_RE.fullmatch(entry["sha256"]) is None
                    or not 1 <= entry["size"] <= 64 * 1024 * 1024
                    or entry["hard_link_count"] != 1
                )
            )
        ):
            raise HybridVerificationError(
                "Authenticated provisioning snapshot does not match policy"
            )
        if key in observed:
            raise HybridVerificationError(
                "Authenticated provisioning snapshot is duplicated"
            )
        observed[key] = entry
    if set(observed) != set(expected):
        raise HybridVerificationError(
            "Authenticated provisioning evidence is incomplete"
        )
    return observed


def _role_provisioning_paths(configuration, manifest, role):
    if role is None:
        return None
    from installer.hybrid_payload_security import (
        PayloadSecurityError,
        build_payload_targets,
    )

    allowed_resources = _resources_for_role(configuration, role)
    paths = {
        _normalized_path(str(path))
        for resource, path in configuration.resources.items()
        if resource in allowed_resources
    }
    try:
        payload_targets = build_payload_targets(configuration, manifest)
    except PayloadSecurityError as exc:
        raise HybridVerificationError(
            "Role provisioning inventory is not canonical"
        ) from exc
    for target in payload_targets:
        if (
            target.kind == "directory"
            and _payload_category_visible_to_role(
                target.relative_path,
                role,
            )
        ):
            paths.add(_normalized_path(target.path))
    if role == "core":
        paths.update({
            _normalized_path(str(
                configuration.resources["core_config"] / "vaqyron.conf"
            )),
            _normalized_path(str(configuration.core_rpc_credentials)),
        })
    else:
        paths.add(_normalized_path(str(configuration.miner_rpc_credentials)))
    return paths


def _verify_provisioning_evidence(
    evidence,
    configuration,
    manifest,
    observed_snapshots,
    *,
    role,
):
    claims = _validate_provisioning_evidence(
        evidence,
        configuration,
        manifest,
    )
    observed = {}
    for snapshot in observed_snapshots:
        key = _normalized_path(snapshot.path)
        document = _provisioning_snapshot_document(snapshot)
        previous = observed.get(key)
        if previous is not None and previous != document:
            raise HybridVerificationError(
                "Observed provisioning resource identity is ambiguous"
            )
        observed[key] = document
    required = _role_provisioning_paths(
        configuration,
        manifest,
        role,
    )
    if required is None:
        required = set(claims)
    if not required <= set(observed):
        raise HybridVerificationError(
            "Role-specific provisioning snapshots are incomplete"
        )
    for key in required:
        if (
            _normalize_provisioning_snapshot_for_comparison(observed[key])
            != _normalize_provisioning_snapshot_for_comparison(claims[key])
        ):
            raise HybridVerificationError(
                "Runtime resource differs from authenticated provisioning evidence"
            )


def _verify_credentials(
    api: HybridVerificationApi,
    configuration: HybridRuntimeConfiguration,
    *,
    role: str | None = None,
) -> tuple[NativePathSnapshot, ...]:
    if role not in (None, "core", "miner"):
        raise HybridVerificationError("Invalid hybrid credential verification role")
    credentials = (
        (
            str(configuration.core_rpc_credentials),
            configuration.core_rpc_identity,
            "core_credentials",
        ),
        (
            str(configuration.miner_rpc_credentials),
            configuration.miner_rpc_identity,
            "miner_credentials",
        ),
    )
    verified = []
    seen = set()
    for path, expected_username, resource in credentials:
        if role == "core" and resource != "core_credentials":
            continue
        if role == "miner" and resource != "miner_credentials":
            continue
        snapshot = api.inspect_path(
            path,
            read_content=True,
            max_bytes=1024,
        )
        if (
            type(snapshot) is not NativePathSnapshot
            or not _same_path(snapshot.path, path)
            or type(snapshot.identity) is not tuple
            or len(snapshot.identity) != 2
            or type(snapshot.identity[0]) is not int
            or snapshot.identity[0] < 0
            or type(snapshot.identity[1]) is not str
            or re.fullmatch(r"[0-9a-f]{32}", snapshot.identity[1]) is None
            or type(snapshot.size) is not int
            or not 1 <= snapshot.size <= 1024
            or snapshot.is_directory is not False
            or snapshot.is_reparse is not False
            or snapshot.delete_pending is not False
            or type(snapshot.hard_link_count) is not int
            or snapshot.hard_link_count != 1
            or type(snapshot.owner_sid) is not str
            or snapshot.owner_sid != "S-1-5-18"
            or type(snapshot.security_descriptor) is not dict
            or snapshot.security_descriptor
            != _expected_resource_acl(
                configuration,
                resource,
                is_directory=False,
            )
            or type(snapshot.content) is not bytes
            or len(snapshot.content) != snapshot.size
            or snapshot.sha256
            != hashlib.sha256(snapshot.content).hexdigest()
            or snapshot.sha256 is None
            or type(snapshot.sha256) is not str
            or _SHA256_RE.fullmatch(snapshot.sha256) is None
        ):
            raise HybridVerificationError(
                "Hybrid RPC credential file identity or ACL is invalid"
            )
        try:
            text = snapshot.content.decode("ascii")
        except UnicodeDecodeError as exc:
            raise HybridVerificationError(
                "Hybrid RPC credential record is invalid"
            ) from exc
        username, separator, password = text.partition(":")
        if (
            not separator
            or username != expected_username
            or not _RPC_PASSWORD_RE.fullmatch(password)
            or username in seen
        ):
            raise HybridVerificationError(
                "Hybrid Core and Miner RPC credentials are not distinct"
            )
        seen.add(username)
        verified.append(snapshot)
    return tuple(verified)


def _without_content(snapshot: NativePathSnapshot) -> NativePathSnapshot:
    return NativePathSnapshot(
        path=snapshot.path,
        identity=snapshot.identity,
        size=snapshot.size,
        is_directory=snapshot.is_directory,
        hard_link_count=snapshot.hard_link_count,
        is_reparse=snapshot.is_reparse,
        delete_pending=snapshot.delete_pending,
        owner_sid=snapshot.owner_sid,
        security_descriptor=snapshot.security_descriptor,
        sha256=snapshot.sha256,
    )


def _parse_core_rpc_configuration_sections(
    payload: bytes,
) -> dict[str, dict[str, list[str]]]:
    if type(payload) is not bytes or not 1 <= len(payload) <= 64 * 1024:
        raise HybridVerificationError(
            "Hybrid Core RPC configuration is malformed"
        )
    try:
        text = payload.decode("ascii")
    except UnicodeDecodeError as exc:
        raise HybridVerificationError(
            "Hybrid Core RPC configuration is not ASCII"
        ) from exc

    sections: dict[str, dict[str, list[str]]] = {"": {}}
    current_section = ""
    seen_testnet_section = False
    for line in text.splitlines():
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        if entry.startswith("["):
            if not entry.endswith("]"):
                raise HybridVerificationError(
                    "Hybrid Core RPC configuration section header is malformed"
                )
            section = entry[1:-1]
            if section != "vaqyron-testnet":
                raise HybridVerificationError(
                    "Hybrid Core RPC configuration contains an unexpected section"
                )
            if seen_testnet_section:
                raise HybridVerificationError(
                    "Hybrid Core RPC configuration contains a duplicate TESTNET section"
                )
            seen_testnet_section = True
            current_section = section
            sections[section] = {}
            continue
        if "[" in entry or "]" in entry:
            raise HybridVerificationError(
                "Hybrid Core RPC configuration section header is malformed"
            )
        key, separator, value = entry.partition("=")
        key = key.strip()
        value = value.strip()
        if (
            not separator
            or not re.fullmatch(r"[a-z][a-z0-9_]*", key)
            or not value
        ):
            raise HybridVerificationError(
                "Hybrid Core RPC configuration directive is malformed"
            )
        sections[current_section].setdefault(key, []).append(value)

    if not seen_testnet_section:
        raise HybridVerificationError(
            "Hybrid Core RPC configuration is missing the TESTNET section"
        )

    global_directives = sections[""]
    if set(global_directives) != {"server", "chain"}:
        raise HybridVerificationError(
            "Hybrid Core RPC configuration has unexpected global directives"
        )
    if (
        global_directives.get("server") != ["1"]
        or len(global_directives.get("chain", ())) != 1
    ):
        raise HybridVerificationError(
            "Hybrid Core RPC configuration global TESTNET selection is invalid"
        )

    directives = sections["vaqyron-testnet"]
    if any(
        key in directives
        for key in (
            "rpcuser",
            "rpcpassword",
            "rpcconnect",
            "includeconf",
            "testnet",
            "regtest",
            "signet",
            "wallet",
        )
    ):
        raise HybridVerificationError(
            "Hybrid Core RPC configuration bypasses role credentials"
        )
    allowed_network_directives = {
        "rpcbind",
        "rpcallowip",
        "rpcport",
        "port",
        "walletdir",
        "debuglogfile",
        "rpcwhitelistdefault",
        "rpcauth",
        "rpcwhitelist",
    }
    if set(directives) != allowed_network_directives:
        raise HybridVerificationError(
            "Hybrid Core RPC configuration contains missing or unexpected TESTNET directives"
        )
    repeated = {
        key
        for key, values in directives.items()
        if len(values) > 1 and key not in {"rpcauth", "rpcwhitelist"}
    }
    if repeated:
        raise HybridVerificationError(
            "Hybrid Core RPC configuration contains duplicate directives"
        )
    return sections


def _verify_core_rpc_configuration(
    payload: bytes | None,
    configuration: HybridRuntimeConfiguration,
    core_credential: bytes | None,
    miner_credential: bytes | None,
) -> None:
    if (
        type(payload) is not bytes
        or not 1 <= len(payload) <= 64 * 1024
        or type(core_credential) is not bytes
        or type(miner_credential) is not bytes
    ):
        raise HybridVerificationError("Hybrid Core RPC configuration is malformed")
    try:
        credential_records = (
            core_credential.decode("ascii"),
            miner_credential.decode("ascii"),
        )
    except UnicodeDecodeError as exc:
        raise HybridVerificationError(
            "Hybrid Core RPC credentials are not ASCII"
        ) from exc

    sections = _parse_core_rpc_configuration_sections(payload)
    global_directives = sections[""]
    directives = sections["vaqyron-testnet"]
    if global_directives.get("chain") != [configuration.network.chain_id]:
        raise HybridVerificationError(
            "Hybrid Core RPC configuration has an unexpected global TESTNET chain"
        )
    expected_single_values = {
        "rpcbind": "127.0.0.1",
        "rpcallowip": "127.0.0.1",
        "rpcport": str(configuration.rpc_port),
        "port": str(configuration.p2p_port),
        "walletdir": f'{configuration.resources["wallet_root"]}',
        "debuglogfile": (
            f'{configuration.resources["core_logs"] / "debug.log"}'
        ),
        "rpcwhitelistdefault": "1",
    }
    if any(
        directives.get(key) != [value]
        for key, value in expected_single_values.items()
    ):
        raise HybridVerificationError(
            "Hybrid Core RPC listener or network configuration is unsafe"
        )
    if any(
        key in directives
        for key in (
            "rpcuser",
            "rpcpassword",
            "rpcconnect",
            "includeconf",
            "testnet",
            "regtest",
            "signet",
            "wallet",
        )
    ):
        raise HybridVerificationError(
            "Hybrid Core RPC configuration bypasses role credentials"
        )

    expected_users = (
        configuration.core_rpc_identity,
        configuration.miner_rpc_identity,
    )
    expected_methods = (CORE_OWNER_BITCOIND_RPC_WHITELIST, MINER_RPC_METHODS)
    if (
        len(directives.get("rpcauth", ())) != 2
        or len(directives.get("rpcwhitelist", ())) != 2
    ):
        raise HybridVerificationError(
            "Hybrid Core RPC role bindings are incomplete"
        )
    for username, credential, methods in zip(
        expected_users,
        credential_records,
        expected_methods,
    ):
        credential_user, separator, password = credential.partition(":")
        if (
            not separator
            or credential_user != username
            or not _RPC_PASSWORD_RE.fullmatch(password)
        ):
            raise HybridVerificationError(
                "Hybrid Core RPC credential binding is invalid"
            )
        matching_auth = [
            record for record in directives["rpcauth"]
            if record.startswith(username + ":")
        ]
        matching_whitelist = [
            record for record in directives["rpcwhitelist"]
            if record.startswith(username + ":")
        ]
        if len(matching_auth) != 1 or len(matching_whitelist) != 1:
            raise HybridVerificationError(
                "Hybrid Core RPC role binding is duplicated or missing"
            )
        auth_value = matching_auth[0][len(username) + 1:]
        match = re.fullmatch(r"([0-9a-f]{32})\$([0-9a-f]{64})", auth_value)
        if match is None:
            raise HybridVerificationError(
                "Hybrid Core RPC authentication digest is malformed"
            )
        expected_digest = hmac.new(
            match.group(1).encode("ascii"),
            password.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(match.group(2), expected_digest):
            raise HybridVerificationError(
                "Hybrid Core RPC authentication digest does not match credentials"
            )
        whitelist_value = matching_whitelist[0][len(username) + 1:]
        actual_methods = whitelist_value.split(",")
        if (
            any(not method for method in actual_methods)
            or len(actual_methods) != len(set(actual_methods))
            or frozenset(actual_methods) != methods
        ):
            raise HybridVerificationError(
                "Hybrid Core RPC method permissions do not match the service role"
            )

    all_auth_users = {
        record.split(":", 1)[0] for record in directives["rpcauth"]
    }
    all_whitelist_users = {
        record.split(":", 1)[0] for record in directives["rpcwhitelist"]
    }
    if (
        all_auth_users != set(expected_users)
        or all_whitelist_users != set(expected_users)
    ):
        raise HybridVerificationError(
            "Hybrid Core RPC configuration includes an unexpected identity"
        )


def _service_arguments_match(
    service: NativeServiceConfiguration,
    configuration: HybridRuntimeConfiguration,
    service_name: str,
) -> bool:
    if service_name == configuration.services.core_service:
        role = "core"
    elif service_name == configuration.services.miner_service:
        role = "miner"
    else:
        return False

    return service.arguments == (
        "-I",
        "-B",
        "-m",
        "miner.hybrid_service",
        "--role",
        role,
        "--descriptor-file",
        str(configuration.descriptor_path),
    )


def validate_hybrid_service_configuration(
    configuration: HybridRuntimeConfiguration,
    service: NativeServiceConfiguration,
    *,
    role: str,
) -> str:
    if not is_supported_runtime_configuration(configuration):
        raise HybridVerificationError(
            "Verified hybrid runtime configuration required"
        )
    if role == "core":
        name = configuration.services.core_service
        account = configuration.services.core_account
        sid = configuration.core_service_sid
    elif role == "miner":
        name = configuration.services.miner_service
        account = configuration.services.miner_account
        sid = configuration.miner_service_sid
    else:
        raise HybridVerificationError(
            "Invalid hybrid service role"
        )

    expected_dependencies = (
        ("RpcSs",)
        if role == "core"
        else (configuration.services.core_service,)
    )
    executable = str(
        configuration.resources["python_runtime"] / "python.exe"
    )

    if type(service) is not NativeServiceConfiguration:
        raise HybridVerificationError(
            "Invalid hybrid service configuration"
        )

    if (
        type(service.service_name) is not str
        or service.service_name != name
        or type(service.service_account) is not str
        or service.service_account.casefold() != account.casefold()
        or type(service.executable_path) is not str
        or _normalized_path(service.executable_path)
            != _normalized_path(executable)
        or type(service.arguments) is not tuple
        or any(type(arg) is not str for arg in service.arguments)
        or type(service.service_type) is not int
        or service.service_type != 0x10
        or type(service.start_type) is not int
        or service.start_type != 3
        or type(service.service_sid_type) is not int
        or service.service_sid_type
            not in Win32HybridVerificationApi._SERVICE_SID_TYPES
        or type(service.dependencies) is not tuple
        or any(type(item) is not str for item in service.dependencies)
        or tuple(item.casefold() for item in service.dependencies)
            != tuple(item.casefold() for item in expected_dependencies)
        or calculate_service_sid(name).casefold() != sid.casefold()
        or type(service.command_line) is not str
        or not service.command_line
        or not _service_arguments_match(
            service,
            configuration,
            name,
        )
    ):
        raise HybridVerificationError(
            "Hybrid Windows service configuration is not authorized"
        )

    try:
        parsed = command_line_to_arguments(service.command_line)
    except ProcessCommandLineError as exc:
        raise HybridVerificationError(
            "Hybrid service command line is malformed"
        ) from exc

    if (
        not parsed
        or _normalized_path(parsed[0])
            != _normalized_path(service.executable_path)
        or parsed[1:] != service.arguments
    ):
        raise HybridVerificationError(
            "Hybrid service command line is inconsistent"
        )

    return hashlib.sha256(
        service.command_line.encode("utf-8")
    ).hexdigest()



def _read_rpc_credentials(
    api: HybridVerificationApi,
    configuration: HybridRuntimeConfiguration,
    pre_start: HybridPreStartEvidence,
) -> tuple[tuple[str, str], ...]:
    records = (
        (str(configuration.core_rpc_credentials), configuration.core_rpc_identity),
        (str(configuration.miner_rpc_credentials), configuration.miner_rpc_identity),
    )
    result = []
    for path, expected_username in records:
        snapshot = api.inspect_path(
            path,
            read_content=True,
            max_bytes=1024,
        )
        if (
            type(snapshot) is not NativePathSnapshot
            or not _same_path(snapshot.path, path)
            or type(snapshot.identity) is not tuple
            or len(snapshot.identity) != 2
            or type(snapshot.identity[0]) is not int
            or snapshot.identity[0] < 0
            or type(snapshot.identity[1]) is not str
            or re.fullmatch(r"[0-9a-f]{32}", snapshot.identity[1]) is None
            or type(snapshot.size) is not int
            or not 1 <= snapshot.size <= 1024
            or snapshot.is_directory is not False
            or snapshot.is_reparse is not False
            or snapshot.delete_pending is not False
            or type(snapshot.hard_link_count) is not int
            or snapshot.hard_link_count != 1
            or type(snapshot.owner_sid) is not str
            or snapshot.owner_sid != "S-1-5-18"
            or type(snapshot.security_descriptor) is not dict
            or snapshot.security_descriptor
            != _expected_resource_acl(
                configuration,
                "core_credentials"
                if expected_username == configuration.core_rpc_identity
                else "miner_credentials",
                is_directory=False,
            )
            or type(snapshot.content) is not bytes
            or len(snapshot.content) != snapshot.size
            or type(snapshot.sha256) is not str
            or _SHA256_RE.fullmatch(snapshot.sha256) is None
            or hashlib.sha256(snapshot.content).hexdigest() != snapshot.sha256
        ):
            raise HybridVerificationError(
                "Hybrid RPC credential material is unavailable"
            )
        try:
            text = snapshot.content.decode("ascii")
        except UnicodeDecodeError as exc:
            raise HybridVerificationError(
                "Hybrid RPC credential material is malformed"
            ) from exc
        username, separator, password = text.partition(":")
        if (
            not separator
            or username != expected_username
            or not _RPC_PASSWORD_RE.fullmatch(password)
        ):
            raise HybridVerificationError(
                "Hybrid RPC credential identity is malformed"
            )
        previous = next(
            (
                item for item in pre_start.verified_paths
                if _same_path(item.path, path)
            ),
            None,
        )
        if (
            previous is None
            or snapshot.identity != previous.identity
            or snapshot.size != previous.size
            or snapshot.sha256 != previous.sha256
        ):
            raise HybridVerificationError(
                "Hybrid RPC credential changed after pre-start verification"
            )
        result.append((username, password))
    if len({item[0] for item in result}) != len(result):
        raise HybridVerificationError("Hybrid RPC identities are not distinct")
    return tuple(result)


def _process_image_matches(
    process: NativeProcessIdentity,
    expected_path: str,
    pre_start: HybridPreStartEvidence,
) -> bool:
    if (
        type(process.executable_path) is not str
        or _normalized_path(process.executable_path)
        != _normalized_path(expected_path)
        or type(process.executable_size) is not int
        or type(process.executable_sha256) is not str
        or _SHA256_RE.fullmatch(process.executable_sha256) is None
    ):
        return False
    expected_file = next(
        (
            item for item in pre_start.verified_paths
            if _normalized_path(item.path) == _normalized_path(expected_path)
        ),
        None,
    )
    return (
        expected_file is not None
        and process.executable_size == expected_file.size
        and process.executable_sha256 == expected_file.sha256
    )


def _parse_rpc_result(payload: bytes, request_id: int):
    def reject_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise HybridVerificationError("Hybrid RPC response has duplicate keys")
            result[key] = value
        return result

    try:
        document = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=reject_duplicates,
        )
    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
        RecursionError,
    ) as exc:
        raise HybridVerificationError("Hybrid RPC response JSON is invalid") from exc
    if (
        type(document) is not dict
        or set(document) != {"result", "error", "id"}
        or document["id"] != request_id
        or type(document["id"]) is not int
        or document["error"] is not None
    ):
        raise HybridVerificationError("Hybrid read-only RPC response is invalid")
    return document["result"]


def _extract_signed_authorization_fields(payload):
    import base64

    envelope = _parse_json(
        payload, "Hybrid signed authorization"
    )

    if set(envelope) != {
        "schema_magic", "authorization", "signature"
    }:
        raise RuntimeError("Invalid signed authorization envelope")

    if envelope["schema_magic"] != "VAQYRON-HYBRID-AUTHORIZATION":
        raise RuntimeError("Invalid authorization magic")

    fields = envelope["authorization"]

    extra_fields = {
        "core_process_path",
        "core_process_size",
        "core_process_sha256",
        "core_process_command_sha256",
        "signing_key_id",
        "signature_algorithm",
    }
    if type(fields) is not dict:
        raise RuntimeError("Invalid signed authorization fields")
    schema_version = fields.get("schema_version")
    native_field_names = (
        _AUTHORIZATION_V1_FIELDS
        if schema_version == 1
        else _AUTHORIZATION_FIELDS
    )

    if (
        type(schema_version) is not int
        or schema_version not in (1, 2)
        or set(fields) != set(native_field_names) | extra_fields
    ):
        raise RuntimeError("Invalid signed authorization fields")

    if fields["signature_algorithm"] != "ECDSA-P256-SHA256":
        raise RuntimeError("Invalid signature algorithm")

    if (
        type(fields["core_process_path"]) is not str
        or not fields["core_process_path"]
        or type(fields["core_process_size"]) is not int
        or fields["core_process_size"] <= 0
    ):
        raise RuntimeError("Invalid Core process identity")

    for name in (
        "core_process_sha256",
        "core_process_command_sha256",
        "signing_key_id",
    ):
        if (
            type(fields[name]) is not str
            or re.fullmatch(r"[0-9a-f]{64}", fields[name]) is None
        ):
            raise RuntimeError("Invalid authorization digest")

    encoded = envelope["signature"]

    if type(encoded) is not str or len(encoded) != 88:
        raise RuntimeError("Invalid signature encoding")

    try:
        signature = base64.b64decode(encoded, validate=True)
    except ValueError as exc:
        raise RuntimeError("Invalid signature encoding") from exc

    if (
        len(signature) != 64
        or base64.b64encode(signature).decode("ascii") != encoded
    ):
        raise RuntimeError("Invalid signature encoding")

    return {
        "native_fields": {
            name: fields[name] for name in native_field_names
        },
        "signed_fields": dict(fields),
        "signature": signature,
    }


def _read_role_rpc_credentials(
    api: HybridVerificationApi,
    configuration: HybridRuntimeConfiguration,
    pre_start: HybridPreStartEvidence,
    *,
    role: str,
) -> tuple[str, str]:
    """Read only the credential assigned to the requested service role."""
    if (
        not is_supported_runtime_configuration(configuration)
        or type(pre_start) is not HybridPreStartEvidence
        or pre_start.installation_id != configuration.installation_id
        or pre_start.network != configuration.network.name
        or pre_start.provenance != "win32"
        or type(role) is not str
        or role not in ("core", "miner")
    ):
        raise HybridVerificationError(
            "Hybrid RPC credential authorization is invalid"
        )

    require_activation_allowed(configuration.network.name)

    if role == "core":
        path = str(configuration.core_rpc_credentials)
        expected_username = configuration.core_rpc_identity
        resource = "core_credentials"
    else:
        path = str(configuration.miner_rpc_credentials)
        expected_username = configuration.miner_rpc_identity
        resource = "miner_credentials"

    matches = [
        item for item in pre_start.verified_paths
        if _same_path(item.path, path)
    ]

    if len(matches) != 1:
        raise HybridVerificationError(
            "Unique RPC credential evidence is required"
        )

    previous = matches[0]
    expected_acl = _expected_resource_acl(
        configuration, resource, is_directory=False
    )

    def read_verified():
        snapshot = api.inspect_path(
            path, read_content=True, max_bytes=1024
        )

        if (
            type(snapshot) is not NativePathSnapshot
            or not _same_path(snapshot.path, path)
            or type(snapshot.identity) is not tuple
            or len(snapshot.identity) != 2
            or type(snapshot.identity[0]) is not int
            or snapshot.identity[0] < 0
            or type(snapshot.identity[1]) is not str
            or re.fullmatch(
                "[0-9a-f]{32}", snapshot.identity[1]
            ) is None
            or type(snapshot.size) is not int
            or not 1 <= snapshot.size <= 1024
            or snapshot.is_directory is not False
            or snapshot.is_reparse is not False
            or snapshot.delete_pending is not False
            or type(snapshot.hard_link_count) is not int
            or snapshot.hard_link_count != 1
            or snapshot.owner_sid != "S-1-5-18"
            or snapshot.security_descriptor != expected_acl
            or type(snapshot.content) is not bytes
            or len(snapshot.content) != snapshot.size
            or type(snapshot.sha256) is not str
            or hashlib.sha256(snapshot.content).hexdigest()
                != snapshot.sha256
            or snapshot.identity != previous.identity
            or snapshot.size != previous.size
            or snapshot.sha256 != previous.sha256
            or snapshot.owner_sid != previous.owner_sid
            or snapshot.security_descriptor
                != previous.security_descriptor
        ):
            raise HybridVerificationError(
                "Hybrid RPC credential evidence mismatch"
            )

        return snapshot

    first = read_verified()

    try:
        username, separator, password = (
            first.content.decode("ascii").partition(":")
        )
    except UnicodeDecodeError:
        raise HybridVerificationError(
            "Hybrid RPC credential encoding is invalid"
        ) from None

    if (
        not separator
        or username != expected_username
        or _RPC_PASSWORD_RE.fullmatch(password) is None
    ):
        raise HybridVerificationError(
            "Hybrid RPC credential identity is invalid"
        )

    if read_verified() != first:
        raise HybridVerificationError(
            "Hybrid RPC credential changed during verification"
        )

    return username, password


def _read_authenticated_role_rpc_credentials(
    verifier: WindowsHybridRuntimeVerifier,
    configuration: HybridRuntimeConfiguration,
    pre_start: HybridPreStartEvidence,
    *,
    role: str,
) -> tuple[str, str]:
    """Bind role credentials to the verified current service process."""
    if (
        os.name != "nt"
        or type(verifier) is not WindowsHybridRuntimeVerifier
        or type(verifier._api) is not Win32HybridVerificationApi
        or verifier._provenance != "win32"
        or not is_supported_runtime_configuration(configuration)
        or type(pre_start) is not HybridPreStartEvidence
        or pre_start.provenance != "win32"
        or pre_start._verification_token
            is not verifier._verification_token
        or type(role) is not str
        or role not in ("core", "miner")
    ):
        raise HybridVerificationError(
            "Native authenticated RPC credential boundary required"
        )

    require_activation_allowed(configuration.network.name)

    process_id = os.getpid()

    before = verifier.verify_service_host_process(
        configuration,
        pre_start,
        role=role,
        process_id=process_id,
    )

    if (
        type(before) is not NativeProcessIdentity
        or before.process_id != process_id
    ):
        raise HybridVerificationError(
            "Invalid service process identity before credential access"
        )

    credentials = _read_role_rpc_credentials(
        verifier._api,
        configuration,
        pre_start,
        role=role,
    )

    after = verifier.verify_service_host_process(
        configuration,
        pre_start,
        role=role,
        process_id=process_id,
    )

    if (
        type(before) is not NativeProcessIdentity
        or type(after) is not NativeProcessIdentity
        or before.process_id != process_id
        or after != before
    ):
        raise HybridVerificationError(
            "Service process identity changed during credential verification"
        )

    return credentials
