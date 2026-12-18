from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import os
import re
import struct
from dataclasses import dataclass
from typing import Callable, Protocol


PROCESS_QUERY_LIMITED_INFORMATION = 0x00001000
TOKEN_QUERY = 0x0008
READ_CONTROL = 0x00020000
WRITE_DAC = 0x00040000
PROCESS_DACL_ACCESS = (
    PROCESS_QUERY_LIMITED_INFORMATION | READ_CONTROL | WRITE_DAC
)
TOKEN_DACL_ACCESS = TOKEN_QUERY | READ_CONTROL | WRITE_DAC

_OWNER_SECURITY_INFORMATION = 0x00000001
_GROUP_SECURITY_INFORMATION = 0x00000002
_DACL_SECURITY_INFORMATION = 0x00000004
_PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
_UNPROTECTED_DACL_SECURITY_INFORMATION = 0x20000000
_SE_DACL_DEFAULTED = 0x0008
_SE_DACL_AUTO_INHERIT_REQ = 0x0100
_SE_DACL_AUTO_INHERITED = 0x0400
_SE_DACL_PROTECTED = 0x1000
_SECURITY_DESCRIPTOR_REVISION = 1
_ACL_SIZE_INFORMATION_CLASS = 2
_ERROR_INSUFFICIENT_BUFFER = 122
_GENERIC_RIGHTS = 0xF0000000
_MAX_DESCRIPTOR_BYTES = 1024 * 1024
_MAX_ACES = 4096
_MAX_ACL_BYTES = 0xFFFF
_SERVICE_SID_RE = re.compile(
    r"^S-1-5-80-(0|[1-9][0-9]*)-(0|[1-9][0-9]*)-"
    r"(0|[1-9][0-9]*)-(0|[1-9][0-9]*)-(0|[1-9][0-9]*)$"
)
_ALLOW_ACE_TYPES = frozenset({0, 5, 9, 11})
_DENY_ACE_TYPES = frozenset({1, 6, 10, 12})
_OBJECT_ACE_TYPES = frozenset({5, 6, 7, 8, 11, 12})


class BrokerObjectAccessError(RuntimeError):
    def __init__(
        self,
        message: str,
        *,
        operation: str,
        native_api: str | None = None,
        win32_error: int | None = None,
        failed_predicate: str | None = None,
    ) -> None:
        self.operation = operation
        self.native_api = native_api
        self.win32_error = win32_error
        self.failed_predicate = failed_predicate
        super().__init__(message)

    def diagnostic_details(self) -> dict:
        return {
            "failure": True,
            "operation": self.operation,
            "native_api": self.native_api,
            "native_error_code": self.win32_error,
            "failed_predicate": self.failed_predicate,
        }


@dataclass(frozen=True, slots=True)
class SecurityAce:
    ace_type: int
    flags: int
    mask: int | None
    sid: str | None
    raw: bytes


@dataclass(frozen=True, slots=True)
class SecurityDescriptorSnapshot:
    owner_sid: str | None
    group_sid: str | None
    owner_defaulted: bool
    group_defaulted: bool
    dacl_present: bool
    dacl_is_null: bool
    dacl_defaulted: bool
    control: int
    acl_header: bytes
    acl_size: int
    aces: tuple[SecurityAce, ...]


class BrokerSecurityBackend(Protocol):
    def open_process(self, desired_access: int): ...
    def open_process_token(self, process_handle, desired_access: int): ...
    def read_descriptor(
        self,
        handle,
        object_kind: str,
    ) -> SecurityDescriptorSnapshot: ...
    def set_dacl(
        self,
        handle,
        object_kind: str,
        snapshot: SecurityDescriptorSnapshot,
        aces: tuple[SecurityAce, ...],
    ) -> None: ...
    def close_handle(self, handle) -> None: ...


def _service_sid_bytes(service_sid: str) -> bytes:
    if type(service_sid) is not str:
        raise BrokerObjectAccessError(
            "broker service SID is not canonical",
            operation="validate_service_identity",
            failed_predicate="service_sid_not_canonical",
        )
    match = _SERVICE_SID_RE.fullmatch(service_sid)
    if match is None:
        raise BrokerObjectAccessError(
            "broker service SID is not canonical",
            operation="validate_service_identity",
            failed_predicate="service_sid_not_canonical",
        )
    subauthorities = tuple(int(value) for value in match.groups())
    if any(value > 0xFFFFFFFF for value in subauthorities):
        raise BrokerObjectAccessError(
            "broker service SID is out of range",
            operation="validate_service_identity",
            failed_predicate="service_sid_subauthority_range",
        )
    return (
        bytes((1, 6))
        + (5).to_bytes(6, "big")
        + struct.pack("<6I", 80, *subauthorities)
    )


def build_access_allowed_ace(service_sid: str, mask: int) -> SecurityAce:
    if type(mask) is not int or not 0 < mask <= 0xFFFFFFFF:
        raise BrokerObjectAccessError(
            "broker object access mask is invalid",
            operation="validate_access_mask",
            failed_predicate="access_mask_invalid",
        )
    sid_bytes = _service_sid_bytes(service_sid)
    raw = (
        bytes((0, 0))
        + struct.pack("<H", 8 + len(sid_bytes))
        + struct.pack("<I", mask)
        + sid_bytes
    )
    return SecurityAce(0, 0, mask, service_sid, raw)


def _required_ace(
    snapshot: SecurityDescriptorSnapshot,
    service_sid: str,
    mask: int,
) -> tuple[SecurityAce, bool]:
    expected = build_access_allowed_ace(service_sid, mask)
    exact_count = 0
    for ace in snapshot.aces:
        if ace.ace_type in _DENY_ACE_TYPES and (
            ace.mask is None
            or ace.mask & (mask | _GENERIC_RIGHTS)
        ):
            raise BrokerObjectAccessError(
                "DACL denies or may deny the required query access",
                operation="inspect_object_dacl",
                failed_predicate="dacl_denies_required_access",
            )
        if ace.sid is None:
            if (
                ace.mask is None
                or ace.mask & (mask | _GENERIC_RIGHTS)
            ):
                raise BrokerObjectAccessError(
                    "DACL contains an ACE whose effect on the Miner SID "
                    "cannot be safely determined",
                    operation="inspect_object_dacl",
                    failed_predicate="unparsed_ace_affects_required_right",
                )
            continue
        if ace.sid.casefold() != service_sid.casefold():
            continue
        if ace.ace_type in _ALLOW_ACE_TYPES:
            if ace.mask is None or ace.mask & _GENERIC_RIGHTS:
                raise BrokerObjectAccessError(
                    "Miner service SID has an unsupported generic access ACE",
                    operation="inspect_object_dacl",
                    failed_predicate="miner_sid_generic_ace",
                )
            if ace.mask & ~mask:
                raise BrokerObjectAccessError(
                    "Miner service SID already has broader object access",
                    operation="inspect_object_dacl",
                    failed_predicate="miner_sid_overbroad_ace",
                )
            if ace.mask & mask and (
                ace.ace_type != 0
                or ace.flags != 0
                or ace.raw != expected.raw
            ):
                raise BrokerObjectAccessError(
                    "Miner service SID has a non-canonical access ACE",
                    operation="inspect_object_dacl",
                    failed_predicate="miner_sid_noncanonical_ace",
                )
            if ace.raw == expected.raw:
                exact_count += 1
            continue
        if ace.mask is None or ace.mask & mask:
            raise BrokerObjectAccessError(
                "Miner service SID has an unsupported DACL ACE",
                operation="inspect_object_dacl",
                failed_predicate="miner_sid_unsupported_ace",
            )
    if exact_count > 1:
        raise BrokerObjectAccessError(
            "Miner service SID has duplicate query access ACEs",
            operation="inspect_object_dacl",
            failed_predicate="miner_sid_duplicate_ace",
        )
    return expected, exact_count == 1


def _validate_snapshot(
    snapshot: SecurityDescriptorSnapshot,
    *,
    object_kind: str,
) -> None:
    if type(snapshot) is not SecurityDescriptorSnapshot:
        invalid = True
    else:
        invalid = (
            type(snapshot.dacl_present) is not bool
            or type(snapshot.dacl_is_null) is not bool
            or type(snapshot.dacl_defaulted) is not bool
            or type(snapshot.owner_defaulted) is not bool
            or type(snapshot.group_defaulted) is not bool
            or not snapshot.dacl_present
            or snapshot.dacl_is_null
            or type(snapshot.acl_header) is not bytes
            or len(snapshot.acl_header) != 8
            or type(snapshot.acl_size) is not int
            or not 8 <= snapshot.acl_size <= _MAX_ACL_BYTES
            or type(snapshot.aces) is not tuple
            or len(snapshot.aces) > _MAX_ACES
            or any(type(ace) is not SecurityAce for ace in snapshot.aces)
            or any(
                type(ace.raw) is not bytes
                or type(ace.ace_type) is not int
                or type(ace.flags) is not int
                or (
                    ace.mask is not None
                    and type(ace.mask) is not int
                )
                or (
                    ace.sid is not None
                    and type(ace.sid) is not str
                )
                for ace in snapshot.aces
            )
            or type(snapshot.control) is not int
            or not 0 <= snapshot.control <= 0xFFFF
        )
        if not invalid:
            header_revision = snapshot.acl_header[0]
            header_size, header_count = struct.unpack_from(
                "<HH",
                snapshot.acl_header,
                2,
            )
            invalid = (
                header_revision not in (2, 3, 4)
                or header_size != snapshot.acl_size
                or header_count != len(snapshot.aces)
                or snapshot.dacl_defaulted
                != bool(snapshot.control & _SE_DACL_DEFAULTED)
                or 8 + sum(len(ace.raw) for ace in snapshot.aces)
                > snapshot.acl_size
            )
            if not invalid:
                for ace in snapshot.aces:
                    try:
                        if _decode_ace(ace.raw) != ace:
                            invalid = True
                            break
                    except BrokerObjectAccessError:
                        invalid = True
                        break
    if invalid:
        raise BrokerObjectAccessError(
            f"{object_kind} security descriptor is absent or malformed",
            operation="validate_object_descriptor",
            failed_predicate=f"{object_kind}_descriptor_invalid",
        )


def _validate_transition(
    before: SecurityDescriptorSnapshot,
    after: SecurityDescriptorSnapshot,
    expected: SecurityAce,
    *,
    object_kind: str,
) -> None:
    expected_aces = tuple(ace.raw for ace in before.aces) + (expected.raw,)
    actual_aces = tuple(ace.raw for ace in after.aces)
    if (
        after.owner_sid != before.owner_sid
        or after.group_sid != before.group_sid
        or after.owner_defaulted != before.owner_defaulted
        or after.group_defaulted != before.group_defaulted
        or after.dacl_present != before.dacl_present
        or after.dacl_is_null != before.dacl_is_null
        or after.dacl_defaulted != before.dacl_defaulted
        or after.control != before.control
        or after.acl_header[0:2] != before.acl_header[0:2]
        or after.acl_header[6:8] != before.acl_header[6:8]
        or after.acl_size < 8 + sum(len(ace.raw) for ace in after.aces)
        or actual_aces != expected_aces
    ):
        raise BrokerObjectAccessError(
            f"{object_kind} DACL update changed unrelated security data",
            operation="verify_object_descriptor",
            failed_predicate=f"{object_kind}_descriptor_not_preserved",
        )


class BrokerObjectAccessProvisioner:
    def __init__(self, backend: BrokerSecurityBackend):
        required = (
            "open_process",
            "open_process_token",
            "read_descriptor",
            "set_dacl",
            "close_handle",
        )
        if any(not callable(getattr(backend, name, None)) for name in required):
            raise BrokerObjectAccessError(
                "broker security backend is incomplete",
                operation="validate_security_backend",
                failed_predicate="backend_incomplete",
            )
        self._backend = backend

    def ensure(
        self,
        core_service_sid: str,
        miner_service_sid: str,
        *,
        verify_core_identity: Callable[[], None],
    ) -> None:
        _service_sid_bytes(core_service_sid)
        _service_sid_bytes(miner_service_sid)
        if core_service_sid.casefold() == miner_service_sid.casefold():
            raise BrokerObjectAccessError(
                "Core and Miner service identities must be distinct",
                operation="validate_service_identity",
                failed_predicate="service_sids_not_distinct",
            )
        if not callable(verify_core_identity):
            raise BrokerObjectAccessError(
                "trusted Core service identity verification is required",
                operation="verify_core_identity",
                failed_predicate="identity_verifier_missing",
            )
        try:
            verify_core_identity()
        except BrokerObjectAccessError:
            raise
        except Exception as exc:
            raise BrokerObjectAccessError(
                "Core service identity verification failed",
                operation="verify_core_identity",
                native_api=getattr(exc, "native_api", None),
                win32_error=getattr(
                    exc,
                    "win32_error",
                    getattr(exc, "native_error_code", None),
                ),
                failed_predicate="core_identity_verification_failed",
            ) from exc

        opened_handles = []
        attempted_updates = []
        failure = None
        cleanup_errors = []
        try:
            process_handle = self._backend.open_process(PROCESS_DACL_ACCESS)
            opened_handles.append(process_handle)
            token_handle = self._backend.open_process_token(
                process_handle,
                TOKEN_DACL_ACCESS,
            )
            opened_handles.append(token_handle)

            plans = []
            for object_kind, handle, required_mask in (
                ("token", token_handle, TOKEN_QUERY),
                (
                    "process",
                    process_handle,
                    PROCESS_QUERY_LIMITED_INFORMATION,
                ),
            ):
                before = self._backend.read_descriptor(handle, object_kind)
                _validate_snapshot(before, object_kind=object_kind)
                expected, already_present = _required_ace(
                    before,
                    miner_service_sid,
                    required_mask,
                )
                if not already_present:
                    plans.append((object_kind, handle, before, expected))

            for object_kind, handle, before, expected in plans:
                attempted_updates.append((object_kind, handle, before))
                self._backend.set_dacl(
                    handle,
                    object_kind,
                    before,
                    before.aces + (expected,),
                )
                after = self._backend.read_descriptor(handle, object_kind)
                _validate_snapshot(after, object_kind=object_kind)
                _validate_transition(
                    before,
                    after,
                    expected,
                    object_kind=object_kind,
                )
        except Exception as exc:
            rollback_errors = []
            rollback_error_evidence = None
            for object_kind, handle, before in reversed(attempted_updates):
                try:
                    self._backend.set_dacl(
                        handle,
                        object_kind,
                        before,
                        before.aces,
                    )
                    restored = self._backend.read_descriptor(
                        handle,
                        object_kind,
                    )
                    if restored != before:
                        raise BrokerObjectAccessError(
                            f"{object_kind} DACL rollback did not restore "
                            "the original descriptor",
                            operation="rollback_object_descriptor",
                            failed_predicate=f"{object_kind}_rollback_mismatch",
                        )
                except Exception as rollback_error:
                    if rollback_error_evidence is None:
                        rollback_error_evidence = rollback_error
                    rollback_errors.append(
                        f"{object_kind}: {type(rollback_error).__name__}: "
                        f"{rollback_error}"
                    )
            if rollback_errors:
                failure = BrokerObjectAccessError(
                    "broker security update failed and rollback was "
                    "incomplete: " + "; ".join(rollback_errors),
                    operation="rollback_object_descriptor",
                    native_api=getattr(
                        rollback_error_evidence,
                        "native_api",
                        getattr(exc, "native_api", None),
                    ),
                    win32_error=getattr(
                        rollback_error_evidence,
                        "win32_error",
                        getattr(exc, "win32_error", None),
                    ),
                    failed_predicate="partial_security_update",
                )
                failure.__cause__ = exc
            elif isinstance(exc, BrokerObjectAccessError):
                failure = exc
            else:
                failure = BrokerObjectAccessError(
                    "broker process/token access provisioning failed",
                    operation="provision_object_access",
                    native_api=getattr(exc, "native_api", None),
                    win32_error=getattr(
                        exc,
                        "win32_error",
                        getattr(exc, "native_error_code", None),
                    ),
                    failed_predicate=type(exc).__name__,
                )
                failure.__cause__ = exc
        finally:
            for handle in reversed(opened_handles):
                try:
                    self._backend.close_handle(handle)
                except Exception as close_error:
                    cleanup_errors.append(
                        f"{type(close_error).__name__}: {close_error}"
                    )

        if cleanup_errors:
            cleanup_failure = BrokerObjectAccessError(
                "broker security handle cleanup failed: "
                + "; ".join(cleanup_errors),
                operation="close_security_handles",
                native_api="CloseHandle",
                failed_predicate="handle_cleanup_failed",
            )
            if failure is not None:
                cleanup_failure.__cause__ = failure
            raise cleanup_failure
        if failure is not None:
            raise failure


def ensure_current_core_broker_access(
    configuration,
    runtime_verifier,
    pre_start,
) -> None:
    _ensure_local_access(configuration, runtime_verifier, pre_start, "core")


def ensure_current_miner_broker_access(configuration, runtime_verifier, pre_start):
    _ensure_local_access(configuration, runtime_verifier, pre_start, "miner")


def ensure_managed_core_process_access(
    configuration,
    runtime_verifier,
    pre_start,
    *,
    process_id: int,
    process_creation_time: int | None = None,
) -> None:
    """Grant least-privilege Miner inspection ACEs on the managed bitcoind process and token."""
    from config.hybrid_runtime import is_supported_runtime_configuration
    from config.service_sid import get_network_service_sids
    from miner.windows_hybrid_verification import (
        HybridPreStartEvidence,
        NativeProcessIdentity,
        WindowsHybridRuntimeVerifier,
    )

    if (
        not is_supported_runtime_configuration(configuration)
        or type(runtime_verifier) is not WindowsHybridRuntimeVerifier
        or type(pre_start) is not HybridPreStartEvidence
    ):
        raise BrokerObjectAccessError(
            "trusted runtime identity evidence is required",
            operation="validate_managed_core_identity",
            failed_predicate="runtime_identity_inputs_invalid",
        )
    if (
        type(process_id) is not int
        or not 0 < process_id <= 0xFFFFFFFF
        or process_id == os.getpid()
        or (
            process_creation_time is not None
            and (type(process_creation_time) is not int or process_creation_time <= 0)
        )
    ):
        raise BrokerObjectAccessError(
            "managed Core child process identity is invalid",
            operation="validate_managed_core_identity",
            failed_predicate="managed_core_pid_invalid",
        )
    try:
        expected_core_sid, expected_miner_sid = get_network_service_sids(
            configuration.network.name
        )
    except (AttributeError, ValueError) as exc:
        raise BrokerObjectAccessError(
            "canonical broker service identities are unavailable",
            operation="validate_managed_core_identity",
            failed_predicate="runtime_network_identity",
        ) from exc
    if (
        type(configuration.core_service_sid) is not str
        or type(configuration.miner_service_sid) is not str
        or configuration.core_service_sid.casefold()
        != expected_core_sid.casefold()
        or configuration.miner_service_sid.casefold()
        != expected_miner_sid.casefold()
    ):
        raise BrokerObjectAccessError(
            "broker service SIDs do not match the canonical network identity",
            operation="validate_managed_core_identity",
            failed_predicate="runtime_service_sid_mismatch",
        )
    if os.name != "nt":
        raise BrokerObjectAccessError(
            "Windows broker object security APIs are unavailable",
            operation="initialize_windows_security_api",
            failed_predicate="windows_required",
        )

    def verify_managed_child() -> None:
        try:
            core_host = runtime_verifier.verify_service_host_process(
                configuration,
                pre_start,
                role="core",
                process_id=os.getpid(),
            )
            _require_verified_core_identity(
                core_host,
                expected_core_sid,
                os.getpid(),
            )
            managed = runtime_verifier._require_managed_core_identity(
                configuration,
                core_host,
                pre_start,
            )
        except BrokerObjectAccessError:
            raise
        except Exception as exc:
            raise BrokerObjectAccessError(
                "Managed Core child process identity verification failed",
                operation="verify_managed_core_identity",
                native_api=getattr(exc, "native_api", None),
                win32_error=getattr(
                    exc,
                    "win32_error",
                    getattr(exc, "native_error_code", None),
                ),
                failed_predicate="managed_core_identity_rejected",
            ) from exc
        if (
            type(managed) is not NativeProcessIdentity
            or managed.process_id != process_id
            or (
                process_creation_time is not None
                and managed.creation_time != process_creation_time
            )
        ):
            raise BrokerObjectAccessError(
                "Managed Core child process does not match spawned identity",
                operation="verify_managed_core_identity",
                failed_predicate="managed_core_pid_mismatch",
            )

    BrokerObjectAccessProvisioner(
        _WindowsNativeBrokerSecurityApi(process_id=process_id)
    ).ensure(
        expected_core_sid,
        expected_miner_sid,
        verify_core_identity=verify_managed_child,
    )


def _ensure_local_access(configuration, runtime_verifier, pre_start, role):
    from config.hybrid_runtime import (
        HybridRuntimeConfiguration,
        is_supported_runtime_configuration,
    )
    from config.service_sid import get_network_service_sids
    from miner.windows_hybrid_verification import (
        HybridPreStartEvidence,
        WindowsHybridRuntimeVerifier,
    )

    if (
        not is_supported_runtime_configuration(configuration)
        or type(runtime_verifier) is not WindowsHybridRuntimeVerifier
        or type(pre_start) is not HybridPreStartEvidence
    ):
        raise BrokerObjectAccessError(
            "trusted runtime identity evidence is required",
            operation="validate_service_identity",
            failed_predicate="runtime_identity_inputs_invalid",
        )
    try:
        expected_core_sid, expected_miner_sid = get_network_service_sids(
            configuration.network.name
        )
    except (AttributeError, ValueError) as exc:
        raise BrokerObjectAccessError(
            "canonical broker service identities are unavailable",
            operation="validate_service_identity",
            failed_predicate="runtime_network_identity",
        ) from exc
    if (
        type(configuration.core_service_sid) is not str
        or type(configuration.miner_service_sid) is not str
        or configuration.core_service_sid.casefold()
        != expected_core_sid.casefold()
        or configuration.miner_service_sid.casefold()
        != expected_miner_sid.casefold()
    ):
        raise BrokerObjectAccessError(
            "broker service SIDs do not match the canonical network identity",
            operation="validate_service_identity",
            failed_predicate="runtime_service_sid_mismatch",
        )
    if os.name != "nt":
        raise BrokerObjectAccessError(
            "Windows broker object security APIs are unavailable",
            operation="initialize_windows_security_api",
            failed_predicate="windows_required",
        )

    local_sid, peer_sid = expected_core_sid, expected_miner_sid
    if role == "miner":
        if (
            configuration.network.name != "testnet"
            or pre_start.role != role
            or len(pre_start.service_configurations) != 2
            or {item.service_name for item in pre_start.service_configurations}
            != {configuration.services.core_service, configuration.services.miner_service}
        ):
            raise BrokerObjectAccessError(
                "Miner broker baseline is incomplete",
                operation="validate_service_identity",
                failed_predicate="miner_broker_baseline_invalid",
            )
        local_sid, peer_sid = expected_miner_sid, expected_core_sid

    def verify_identity() -> None:
        try:
            identity = runtime_verifier.verify_service_host_process(
                configuration,
                pre_start,
                role=role,
                process_id=os.getpid(),
            )
        except Exception as exc:
            raise BrokerObjectAccessError(
                "Local process identity or restricted service SID is invalid",
                operation=f"verify_{role}_identity",
                native_api=getattr(exc, "native_api", None),
                win32_error=getattr(
                    exc,
                    "win32_error",
                    getattr(exc, "native_error_code", None),
                ),
                failed_predicate=f"{role}_runtime_identity_rejected",
            ) from exc
        _require_verified_core_identity(
            identity,
            local_sid,
            os.getpid(),
        )

    BrokerObjectAccessProvisioner(
        _WindowsNativeBrokerSecurityApi()
    ).ensure(
        local_sid,
        peer_sid,
        verify_core_identity=verify_identity,
    )


def _require_verified_core_identity(
    identity,
    core_service_sid: str,
    process_id: int,
) -> None:
    from miner.windows_hybrid_verification import NativeProcessIdentity

    if (
        type(identity) is not NativeProcessIdentity
        or identity.process_id != process_id
        or type(identity.restricted_sids) is not tuple
        or any(type(sid) is not str for sid in identity.restricted_sids)
        or core_service_sid.casefold()
        not in {sid.casefold() for sid in identity.restricted_sids}
    ):
        raise BrokerObjectAccessError(
            "Core process identity is not bound to its restricted service SID",
            operation="verify_core_identity",
            failed_predicate="core_restricted_identity_mismatch",
        )


class _ACL_SIZE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("AceCount", wintypes.DWORD),
        ("AclBytesInUse", wintypes.DWORD),
        ("AclBytesFree", wintypes.DWORD),
    ]


class _ACL_HEADER(ctypes.Structure):
    _fields_ = [
        ("AclRevision", ctypes.c_ubyte),
        ("Sbz1", ctypes.c_ubyte),
        ("AclSize", wintypes.WORD),
        ("AceCount", wintypes.WORD),
        ("Sbz2", wintypes.WORD),
    ]


class _SECURITY_DESCRIPTOR(ctypes.Structure):
    _fields_ = [
        ("Revision", ctypes.c_ubyte),
        ("Sbz1", ctypes.c_ubyte),
        ("Control", wintypes.WORD),
        ("Owner", ctypes.c_void_p),
        ("Group", ctypes.c_void_p),
        ("Sacl", ctypes.c_void_p),
        ("Dacl", ctypes.c_void_p),
    ]


class _WindowsNativeBrokerSecurityApi:
    def __init__(self, *, process_id: int | None = None) -> None:
        if process_id is not None and (
            type(process_id) is not int or not 0 < process_id <= 0xFFFFFFFF
        ):
            raise BrokerObjectAccessError(
                "target process identifier is invalid",
                operation="open_core_process",
                failed_predicate="target_process_id_invalid",
            )
        self._target_process_id = process_id
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        self._configure_apis()

    def _configure_apis(self) -> None:
        self._kernel32.GetCurrentProcessId.argtypes = []
        self._kernel32.GetCurrentProcessId.restype = wintypes.DWORD
        self._kernel32.OpenProcess.argtypes = [
            wintypes.DWORD,
            wintypes.BOOL,
            wintypes.DWORD,
        ]
        self._kernel32.OpenProcess.restype = wintypes.HANDLE
        self._kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        self._kernel32.CloseHandle.restype = wintypes.BOOL
        self._advapi32.GetKernelObjectSecurity.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        self._advapi32.GetKernelObjectSecurity.restype = wintypes.BOOL
        self._advapi32.SetKernelObjectSecurity.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.c_void_p,
        ]
        self._advapi32.SetKernelObjectSecurity.restype = wintypes.BOOL

        self._advapi32.OpenProcessToken.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.HANDLE),
        ]
        self._advapi32.OpenProcessToken.restype = wintypes.BOOL
        self._advapi32.GetSecurityDescriptorOwner.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.BOOL),
        ]
        self._advapi32.GetSecurityDescriptorOwner.restype = wintypes.BOOL
        self._advapi32.GetSecurityDescriptorGroup.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.BOOL),
        ]
        self._advapi32.GetSecurityDescriptorGroup.restype = wintypes.BOOL
        self._advapi32.GetSecurityDescriptorDacl.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.BOOL),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.BOOL),
        ]
        self._advapi32.GetSecurityDescriptorDacl.restype = wintypes.BOOL
        self._advapi32.GetSecurityDescriptorControl.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.WORD),
            ctypes.POINTER(wintypes.DWORD),
        ]
        self._advapi32.GetSecurityDescriptorControl.restype = wintypes.BOOL
        self._advapi32.GetAclInformation.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.c_int,
        ]
        self._advapi32.GetAclInformation.restype = wintypes.BOOL
        self._advapi32.GetAce.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        self._advapi32.GetAce.restype = wintypes.BOOL
        self._advapi32.IsValidSid.argtypes = [ctypes.c_void_p]
        self._advapi32.IsValidSid.restype = wintypes.BOOL
        self._advapi32.GetLengthSid.argtypes = [ctypes.c_void_p]
        self._advapi32.GetLengthSid.restype = wintypes.DWORD
        self._advapi32.InitializeSecurityDescriptor.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        self._advapi32.InitializeSecurityDescriptor.restype = wintypes.BOOL
        self._advapi32.SetSecurityDescriptorDacl.argtypes = [
            ctypes.c_void_p,
            wintypes.BOOL,
            ctypes.c_void_p,
            wintypes.BOOL,
        ]
        self._advapi32.SetSecurityDescriptorDacl.restype = wintypes.BOOL
        self._advapi32.SetSecurityDescriptorControl.argtypes = [
            ctypes.c_void_p,
            wintypes.WORD,
            wintypes.WORD,
        ]
        self._advapi32.SetSecurityDescriptorControl.restype = wintypes.BOOL

    @staticmethod
    def _handle_is_invalid(handle) -> bool:
        value = handle.value if isinstance(handle, ctypes.c_void_p) else handle
        return value in (None, 0, -1, ctypes.c_void_p(-1).value)

    @staticmethod
    def _raise_last_error(operation: str, api: str, message: str) -> None:
        error = ctypes.get_last_error()
        raise BrokerObjectAccessError(
            f"{message} (Win32 error {error})",
            operation=operation,
            native_api=api,
            win32_error=error,
        )

    def open_process(self, desired_access: int):
        if self._target_process_id is not None:
            process_id = self._target_process_id
        else:
            process_id = self._kernel32.GetCurrentProcessId()
            if not process_id:
                self._raise_last_error(
                    "open_core_process",
                    "GetCurrentProcessId",
                    "Core process identity is unavailable",
                )
        handle = self._kernel32.OpenProcess(
            desired_access,
            False,
            process_id,
        )
        if self._handle_is_invalid(handle):
            self._raise_last_error(
                "open_core_process",
                "OpenProcess",
                "Core process cannot obtain required self-security rights",
            )
        return handle

    def open_process_token(self, process_handle, desired_access: int):
        token = wintypes.HANDLE()
        if not self._advapi32.OpenProcessToken(
            process_handle,
            desired_access,
            ctypes.byref(token),
        ):
            self._raise_last_error(
                "open_core_primary_token",
                "OpenProcessToken",
                "Core primary token cannot obtain required self-security rights",
            )
        if self._handle_is_invalid(token):
            raise BrokerObjectAccessError(
                "OpenProcessToken returned an invalid token handle",
                operation="open_core_primary_token",
                native_api="OpenProcessToken",
                failed_predicate="token_handle_invalid",
            )
        return token

    def close_handle(self, handle) -> None:
        if not self._kernel32.CloseHandle(handle):
            self._raise_last_error(
                "close_security_handle",
                "CloseHandle",
                "broker security handle could not be closed",
            )

    def read_descriptor(
        self,
        handle,
        object_kind: str,
    ) -> SecurityDescriptorSnapshot:
        needed = wintypes.DWORD()
        succeeded = self._advapi32.GetKernelObjectSecurity(
            handle,
            _OWNER_SECURITY_INFORMATION
            | _GROUP_SECURITY_INFORMATION
            | _DACL_SECURITY_INFORMATION,
            None,
            0,
            ctypes.byref(needed),
        )
        error = ctypes.get_last_error() if not succeeded else None
        if succeeded or error != _ERROR_INSUFFICIENT_BUFFER:
            raise BrokerObjectAccessError(
                f"{object_kind} security descriptor size is unavailable",
                operation=f"read_{object_kind}_descriptor",
                native_api="GetKernelObjectSecurity",
                win32_error=error,
                failed_predicate="security_descriptor_size",
            )
        if not 1 <= needed.value <= _MAX_DESCRIPTOR_BYTES:
            raise BrokerObjectAccessError(
                f"{object_kind} security descriptor size is invalid",
                operation=f"read_{object_kind}_descriptor",
                native_api="GetKernelObjectSecurity",
                failed_predicate="security_descriptor_size_invalid",
            )
        buffer = ctypes.create_string_buffer(needed.value)
        returned = wintypes.DWORD(needed.value)
        if not self._advapi32.GetKernelObjectSecurity(
            handle,
            _OWNER_SECURITY_INFORMATION
            | _GROUP_SECURITY_INFORMATION
            | _DACL_SECURITY_INFORMATION,
            buffer,
            needed.value,
            ctypes.byref(returned),
        ):
            self._raise_last_error(
                f"read_{object_kind}_descriptor",
                "GetKernelObjectSecurity",
                f"{object_kind} security descriptor is unavailable",
            )
        if not 1 <= returned.value <= len(buffer):
            raise BrokerObjectAccessError(
                f"{object_kind} security descriptor length is malformed",
                operation=f"read_{object_kind}_descriptor",
                native_api="GetKernelObjectSecurity",
                failed_predicate="security_descriptor_length",
            )
        return self._snapshot_from_descriptor(
            ctypes.cast(buffer, ctypes.c_void_p),
            object_kind,
        )

    def _sid_string_from_pointer(self, sid_pointer) -> str | None:
        if not sid_pointer:
            return None
        if not self._advapi32.IsValidSid(sid_pointer):
            raise BrokerObjectAccessError(
                "security descriptor contains an invalid SID",
                operation="read_object_descriptor",
                native_api="IsValidSid",
                failed_predicate="descriptor_sid_invalid",
            )
        sid_length = self._advapi32.GetLengthSid(sid_pointer)
        if not 8 <= sid_length <= 8 + 15 * 4:
            raise BrokerObjectAccessError(
                "security descriptor SID length is invalid",
                operation="read_object_descriptor",
                native_api="GetLengthSid",
                failed_predicate="descriptor_sid_length",
            )
        sid = _sid_string_from_bytes(
            ctypes.string_at(sid_pointer, sid_length)
        )
        if sid is None:
            raise BrokerObjectAccessError(
                "security descriptor SID encoding is malformed",
                operation="read_object_descriptor",
                failed_predicate="descriptor_sid_encoding",
            )
        return sid

    def _snapshot_from_descriptor(
        self,
        descriptor,
        object_kind: str,
    ) -> SecurityDescriptorSnapshot:
        owner = ctypes.c_void_p()
        group = ctypes.c_void_p()
        dacl = ctypes.c_void_p()
        owner_defaulted = wintypes.BOOL()
        group_defaulted = wintypes.BOOL()
        dacl_present = wintypes.BOOL()
        dacl_defaulted = wintypes.BOOL()
        if not self._advapi32.GetSecurityDescriptorOwner(
            descriptor,
            ctypes.byref(owner),
            ctypes.byref(owner_defaulted),
        ):
            self._raise_last_error(
                f"read_{object_kind}_descriptor",
                "GetSecurityDescriptorOwner",
                f"{object_kind} security descriptor owner is unavailable",
            )
        if not self._advapi32.GetSecurityDescriptorGroup(
            descriptor,
            ctypes.byref(group),
            ctypes.byref(group_defaulted),
        ):
            self._raise_last_error(
                f"read_{object_kind}_descriptor",
                "GetSecurityDescriptorGroup",
                f"{object_kind} security descriptor group is unavailable",
            )
        if not self._advapi32.GetSecurityDescriptorDacl(
            descriptor,
            ctypes.byref(dacl_present),
            ctypes.byref(dacl),
            ctypes.byref(dacl_defaulted),
        ):
            self._raise_last_error(
                f"read_{object_kind}_descriptor",
                "GetSecurityDescriptorDacl",
                f"{object_kind} security descriptor DACL is unavailable",
            )
        control = wintypes.WORD()
        revision = wintypes.DWORD()
        if not self._advapi32.GetSecurityDescriptorControl(
            descriptor,
            ctypes.byref(control),
            ctypes.byref(revision),
        ):
            self._raise_last_error(
                f"read_{object_kind}_descriptor",
                "GetSecurityDescriptorControl",
                f"{object_kind} security descriptor control is unavailable",
            )
        owner_sid = self._sid_string_from_pointer(owner)
        group_sid = self._sid_string_from_pointer(group)
        if not dacl_present.value or not dacl.value:
            return SecurityDescriptorSnapshot(
                owner_sid,
                group_sid,
                bool(owner_defaulted.value),
                bool(group_defaulted.value),
                bool(dacl_present.value),
                bool(dacl_present.value),
                bool(dacl_defaulted.value),
                int(control.value),
                b"",
                0,
                (),
            )

        acl_header = ctypes.string_at(dacl.value, ctypes.sizeof(_ACL_HEADER))
        header = _ACL_HEADER.from_buffer_copy(acl_header)
        acl_size = int(header.AclSize)
        if (
            acl_size < ctypes.sizeof(_ACL_HEADER)
            or acl_size > _MAX_ACL_BYTES
            or header.AclRevision not in (2, 3, 4)
        ):
            raise BrokerObjectAccessError(
                f"{object_kind} DACL header is malformed",
                operation=f"read_{object_kind}_descriptor",
                failed_predicate="dacl_header_invalid",
            )
        information = _ACL_SIZE_INFORMATION()
        if not self._advapi32.GetAclInformation(
            dacl,
            ctypes.byref(information),
            ctypes.sizeof(information),
            _ACL_SIZE_INFORMATION_CLASS,
        ):
            self._raise_last_error(
                f"read_{object_kind}_descriptor",
                "GetAclInformation",
                f"{object_kind} DACL information is unavailable",
            )
        if (
            information.AceCount > _MAX_ACES
            or information.AclBytesInUse > acl_size
        ):
            raise BrokerObjectAccessError(
                f"{object_kind} DACL bounds are invalid",
                operation=f"read_{object_kind}_descriptor",
                failed_predicate="dacl_bounds_invalid",
            )
        acl_start = int(dacl.value)
        acl_end = acl_start + int(information.AclBytesInUse)
        aces = []
        for index in range(int(information.AceCount)):
            ace_pointer = ctypes.c_void_p()
            if not self._advapi32.GetAce(
                dacl,
                index,
                ctypes.byref(ace_pointer),
            ):
                self._raise_last_error(
                    f"read_{object_kind}_descriptor",
                    "GetAce",
                    f"{object_kind} DACL ACE is unavailable",
                )
            if (
                not ace_pointer.value
                or ace_pointer.value < acl_start + 8
                or ace_pointer.value + 4 > acl_end
            ):
                raise BrokerObjectAccessError(
                    f"{object_kind} DACL ACE pointer is out of bounds",
                    operation=f"read_{object_kind}_descriptor",
                    failed_predicate="ace_pointer_bounds",
                )
            ace_header = ctypes.string_at(ace_pointer.value, 4)
            ace_size = struct.unpack_from("<H", ace_header, 2)[0]
            if ace_size < 4 or ace_pointer.value + ace_size > acl_end:
                raise BrokerObjectAccessError(
                    f"{object_kind} DACL ACE size is invalid",
                    operation=f"read_{object_kind}_descriptor",
                    failed_predicate="ace_size_invalid",
                )
            aces.append(
                _decode_ace(
                    ctypes.string_at(ace_pointer.value, ace_size)
                )
            )

        return SecurityDescriptorSnapshot(
            owner_sid,
            group_sid,
            bool(owner_defaulted.value),
            bool(group_defaulted.value),
            True,
            False,
            bool(dacl_defaulted.value),
            int(control.value),
            acl_header,
            acl_size,
            tuple(aces),
        )

    def set_dacl(
        self,
        handle,
        object_kind: str,
        snapshot: SecurityDescriptorSnapshot,
        aces: tuple[SecurityAce, ...],
    ) -> None:
        if object_kind not in {"process", "token"}:
            raise BrokerObjectAccessError(
                "unsupported broker kernel object type",
                operation="set_object_dacl",
                failed_predicate="object_kind_invalid",
            )
        if not snapshot.dacl_present or snapshot.dacl_is_null:
            raise BrokerObjectAccessError(
                "cannot safely update an absent or null DACL",
                operation=f"set_{object_kind}_dacl",
                failed_predicate="dacl_absent_or_null",
            )
        acl_bytes = _serialize_acl(snapshot, aces)
        acl_buffer = ctypes.create_string_buffer(acl_bytes)
        descriptor = _SECURITY_DESCRIPTOR()
        if not self._advapi32.InitializeSecurityDescriptor(
            ctypes.byref(descriptor),
            _SECURITY_DESCRIPTOR_REVISION,
        ):
            self._raise_last_error(
                f"set_{object_kind}_dacl",
                "InitializeSecurityDescriptor",
                "broker security descriptor initialization failed",
            )
        if not self._advapi32.SetSecurityDescriptorDacl(
            ctypes.byref(descriptor),
            True,
            ctypes.cast(acl_buffer, ctypes.c_void_p),
            snapshot.dacl_defaulted,
        ):
            self._raise_last_error(
                f"set_{object_kind}_dacl",
                "SetSecurityDescriptorDacl",
                "broker DACL could not be attached to its descriptor",
            )
        control_mask = (
            _SE_DACL_AUTO_INHERIT_REQ
            | _SE_DACL_AUTO_INHERITED
            | _SE_DACL_PROTECTED
        )
        if not self._advapi32.SetSecurityDescriptorControl(
            ctypes.byref(descriptor),
            control_mask,
            snapshot.control & control_mask,
        ):
            self._raise_last_error(
                f"set_{object_kind}_dacl",
                "SetSecurityDescriptorControl",
                "broker DACL control flags could not be preserved",
            )
        security_information = _DACL_SECURITY_INFORMATION
        security_information |= (
            _PROTECTED_DACL_SECURITY_INFORMATION
            if snapshot.control & _SE_DACL_PROTECTED
            else _UNPROTECTED_DACL_SECURITY_INFORMATION
        )
        if not self._advapi32.SetKernelObjectSecurity(
            handle,
            security_information,
            ctypes.byref(descriptor),
        ):
            self._raise_last_error(
                f"set_{object_kind}_dacl",
                "SetKernelObjectSecurity",
                f"{object_kind} DACL could not be updated",
            )


def _sid_string_from_bytes(raw: bytes) -> str | None:
    if len(raw) < 8 or raw[0] != 1 or not 1 <= raw[1] <= 15:
        return None
    subauthority_count = raw[1]
    if len(raw) != 8 + subauthority_count * 4:
        return None
    authority = int.from_bytes(raw[2:8], "big")
    values = [
        struct.unpack_from("<I", raw, 8 + index * 4)[0]
        for index in range(subauthority_count)
    ]
    return "S-1-" + str(authority) + "".join(
        "-" + str(value) for value in values
    )


def _decode_ace(raw: bytes) -> SecurityAce:
    if len(raw) < 4 or struct.unpack_from("<H", raw, 2)[0] != len(raw):
        raise BrokerObjectAccessError(
            "DACL contains a malformed ACE",
            operation="parse_object_dacl",
            failed_predicate="ace_header_invalid",
        )
    ace_type = raw[0]
    flags = raw[1]
    mask = struct.unpack_from("<I", raw, 4)[0] if len(raw) >= 8 else None
    sid_offset = None
    if ace_type in {0, 1, 2, 3, 9, 10, 13, 14, 17, 18, 19, 20, 21}:
        sid_offset = 8
    elif ace_type in _OBJECT_ACE_TYPES:
        if len(raw) < 12:
            raise BrokerObjectAccessError(
                "object-specific DACL ACE is truncated",
                operation="parse_object_dacl",
                failed_predicate="object_ace_truncated",
            )
        object_flags = struct.unpack_from("<I", raw, 8)[0]
        if object_flags & ~0x3:
            raise BrokerObjectAccessError(
                "object-specific DACL ACE flags are invalid",
                operation="parse_object_dacl",
                failed_predicate="object_ace_flags",
            )
        sid_offset = 12 + (16 if object_flags & 0x1 else 0)
        sid_offset += 16 if object_flags & 0x2 else 0
    sid = None
    if sid_offset is not None and sid_offset + 8 <= len(raw):
        subauthority_count = raw[sid_offset + 1]
        sid_size = 8 + subauthority_count * 4
        if (
            raw[sid_offset] == 1
            and 1 <= subauthority_count <= 15
            and sid_offset + sid_size <= len(raw)
        ):
            sid = _sid_string_from_bytes(
                raw[sid_offset:sid_offset + sid_size]
            )
    return SecurityAce(ace_type, flags, mask, sid, raw)


def _serialize_acl(
    snapshot: SecurityDescriptorSnapshot,
    aces: tuple[SecurityAce, ...],
) -> bytes:
    if type(aces) is not tuple or any(type(ace) is not SecurityAce for ace in aces):
        raise BrokerObjectAccessError(
            "broker DACL ACE list is invalid",
            operation="serialize_object_dacl",
            failed_predicate="ace_list_invalid",
        )
    used = 8 + sum(len(ace.raw) for ace in aces)
    size = max(snapshot.acl_size, used)
    if (
        len(aces) > _MAX_ACES
        or used > _MAX_ACL_BYTES
        or size > _MAX_ACL_BYTES
        or any(
            len(ace.raw) < 4
            or struct.unpack_from("<H", ace.raw, 2)[0] != len(ace.raw)
            for ace in aces
        )
    ):
        raise BrokerObjectAccessError(
            "broker DACL exceeds native ACL bounds",
            operation="serialize_object_dacl",
            failed_predicate="acl_size_invalid",
        )
    header = bytearray(snapshot.acl_header)
    struct.pack_into("<H", header, 2, size)
    struct.pack_into("<H", header, 4, len(aces))
    return bytes(header) + b"".join(ace.raw for ace in aces) + bytes(
        size - used
    )
