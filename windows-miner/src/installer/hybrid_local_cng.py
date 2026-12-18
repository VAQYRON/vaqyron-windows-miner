"""Native Windows P-256 foundation for local installation authorization."""

import ctypes
import hashlib
import os
from ctypes import wintypes

from provisioning.native_trial_activation import native_gate_enabled

_NATIVE_LOCAL_KEY_CREATION_ENABLED = False
_NATIVE_LOCAL_SIGNING_ENABLED = False

_MACHINE_KEY_FLAG = 0x00000020
_SILENT_FLAG = 0x00000040
_SIGNING_ONLY = 0x00000002

_PUBLIC_BLOB_HEADER = bytes.fromhex("4543533120000000")
_MAX_PAYLOAD_BYTES = 64 * 1024
_LOCAL_SYSTEM_SID = bytes.fromhex("010100000000000512000000")
_SECURITY_DESCRIPTOR_HEADER_SIZE = 20
_SE_DACL_PRESENT = 0x0004
_SE_DACL_PROTECTED = 0x1000
_SE_SELF_RELATIVE = 0x8000
_GENERIC_ALL_ACCESS = 0x10000000
_SOFTWARE_KSP_NORMALIZED_ALL_ACCESS = 0xD01F01FF
_SECURITY_DESCRIPTOR_SUPPORT_PROPERTY = "Security Descr Support"


def _normalize_local_key_access_mask(access_mask: int) -> int:
    if type(access_mask) is not int or not 0 <= access_mask <= 0xFFFFFFFF:
        raise _InvalidLocalKeyDescriptor("access-mask")
    if access_mask == _SOFTWARE_KSP_NORMALIZED_ALL_ACCESS:
        return _GENERIC_ALL_ACCESS
    return access_mask


class HybridLocalCngError(RuntimeError):
    pass


class _InvalidLocalKeyDescriptor(ValueError):
    pass


def validate_public_blob(blob: bytes) -> str:
    if (
        type(blob) is not bytes
        or len(blob) != 72
        or blob[:8] != _PUBLIC_BLOB_HEADER
    ):
        raise HybridLocalCngError("Invalid P-256 public key blob")

    prime = int(
        "FFFFFFFF000000010000000000000000"
        "00000000FFFFFFFFFFFFFFFFFFFFFFFF", 16
    )

    b = int(
        "5AC635D8AA3A93E7B3EBBD55769886BC"
        "651D06B0CC53B0F63BCE3C3E27D2604B", 16
    )

    x = int.from_bytes(blob[8:40], "big")
    y = int.from_bytes(blob[40:72], "big")

    if not (0 <= x < prime and 0 <= y < prime):
        raise HybridLocalCngError("Public coordinates out of range")

    if (y * y - (x * x * x - 3 * x + b)) % prime:
        raise HybridLocalCngError("Public key is not on P-256 curve")

    return hashlib.sha256(blob).hexdigest()


def authorization_digest(payload: bytes) -> bytes:
    if (
        type(payload) is not bytes
        or not 1 <= len(payload) <= _MAX_PAYLOAD_BYTES
    ):
        raise HybridLocalCngError("Invalid authorization payload")

    return hashlib.sha256(payload).digest()


def validate_signature(signature: bytes) -> bytes:
    if type(signature) is not bytes or len(signature) != 64:
        raise HybridLocalCngError("Invalid P-256 signature format")

    order = int(
        "FFFFFFFF00000000FFFFFFFFFFFFFFFF"
        "BCE6FAADA7179E84F3B9CAC2FC632551",
        16,
    )

    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")

    if not (0 < r < order and 0 < s < order):
        raise HybridLocalCngError("Invalid P-256 signature scalars")

    return signature


class WindowsLocalCngApi:
    def __init__(self):
        if os.name != "nt" or ctypes.sizeof(ctypes.c_void_p) != 8:
            raise HybridLocalCngError("Windows x64 is required")

        self._api = ctypes.WinDLL(
            "ncrypt.dll",
            use_last_error=True,
            winmode=0x800,
        )

        H = ctypes.c_void_p
        D = wintypes.DWORD
        W = wintypes.LPCWSTR
        P = ctypes.c_void_p

        declarations = {
            "NCryptOpenStorageProvider": [
                ctypes.POINTER(H), W, D
            ],
            "NCryptCreatePersistedKey": [
                H, ctypes.POINTER(H), W, W, D, D
            ],
            "NCryptOpenKey": [
                H, ctypes.POINTER(H), W, D, D
            ],
            "NCryptSetProperty": [
                H, W, P, D, D
            ],
            "NCryptGetProperty": [
                H, W, P, D, ctypes.POINTER(D), D
            ],
            "NCryptFinalizeKey": [
                H, D
            ],
            "NCryptExportKey": [
                H, H, W, P, P, D, ctypes.POINTER(D), D
            ],
            "NCryptSignHash": [
                H, P, P, D, P, D, ctypes.POINTER(D), D
            ],
            "NCryptFreeObject": [
                H
            ],
            "NCryptDeleteKey": [
                H, D
            ],
        }

        for name, arguments in declarations.items():
            function = getattr(self._api, name)
            function.argtypes = arguments
            function.restype = ctypes.c_long

    @staticmethod
    def require_success(status: int, operation: str):
        if status != 0:
            raise HybridLocalCngError(
                f"{operation} failed: 0x{status & 0xFFFFFFFF:08X}"
            )


    def read_property(
        self,
        handle,
        name: str,
        *,
        maximum: int = 4096,
        flags: int = 0,
    ) -> bytes:
        if (
            not handle
            or type(name) is not str
            or not name
            or type(maximum) is not int
            or not 1 <= maximum <= 65536
        ):
            raise HybridLocalCngError("Invalid property request")

        size = wintypes.DWORD()

        self.require_success(
            self._api.NCryptGetProperty(
                handle, name, None, 0,
                ctypes.byref(size), flags,
            ),
            "Query CNG property size",
        )

        if not 1 <= size.value <= maximum:
            raise HybridLocalCngError("Invalid key property size")

        expected = size.value
        buffer = ctypes.create_string_buffer(expected)

        self.require_success(
            self._api.NCryptGetProperty(
                handle, name, buffer, expected,
                ctypes.byref(size), flags,
            ),
            "Read CNG property",
        )

        if size.value != expected:
            raise HybridLocalCngError("Key property size changed")

        return buffer.raw

    def read_dword_property(self, handle, name: str) -> int:
        data = self.read_property(handle, name, maximum=4)

        if len(data) != 4:
            raise HybridLocalCngError("Invalid DWORD property")

        return int.from_bytes(data, "little")

    def export_public_blob(self, key) -> bytes:
        if not key:
            raise HybridLocalCngError("Invalid key handle")

        size = wintypes.DWORD()

        self.require_success(
            self._api.NCryptExportKey(
                key, None, "ECCPUBLICBLOB",
                None, None, 0, ctypes.byref(size), 0,
            ),
            "Query public key size",
        )

        if size.value != 72:
            raise HybridLocalCngError("Unexpected public key size")

        buffer = ctypes.create_string_buffer(72)

        self.require_success(
            self._api.NCryptExportKey(
                key, None, "ECCPUBLICBLOB",
                None, buffer, 72, ctypes.byref(size), 0,
            ),
            "Export public key",
        )

        if size.value != 72:
            raise HybridLocalCngError("Public key size changed")

        blob = buffer.raw
        validate_public_blob(blob)
        return blob

    def verify_key_properties(self, key) -> str:
        if self.read_dword_property(key, "Length") != 256:
            raise HybridLocalCngError("Unexpected key length")

        if self.read_dword_property(key, "Export Policy") != 0:
            raise HybridLocalCngError("Exportable key rejected")

        if self.read_dword_property(key, "Key Usage") != _SIGNING_ONLY:
            raise HybridLocalCngError("Unexpected key usage")

        if not (
            self.read_dword_property(key, "Key Type")
            & _MACHINE_KEY_FLAG
        ):
            raise HybridLocalCngError("Machine key required")

        algorithm = self.read_property(
            key, "Algorithm Name", maximum=128
        )

        if algorithm != "ECDSA_P256".encode("utf-16-le") + bytes(2):
            raise HybridLocalCngError("Unexpected key algorithm")

        return validate_public_blob(self.export_public_blob(key))


    def _set_creation_property(
        self, key, name: str, data: bytes
    ) -> None:
        if not native_gate_enabled(
            "hybrid_local_key_creation",
            _NATIVE_LOCAL_KEY_CREATION_ENABLED,
        ):
            raise HybridLocalCngError("Local key creation disabled")

        if not key or type(data) is not bytes:
            raise HybridLocalCngError("Invalid property input")

        expected = {
            "Export Policy": bytes(4),
            "Key Usage": (2).to_bytes(4, "little"),
        }

        if name not in expected or data != expected[name]:
            raise HybridLocalCngError("Unauthorized key property")

        buffer = ctypes.create_string_buffer(data, len(data))

        self.require_success(
            self._api.NCryptSetProperty(
                key, name, buffer, len(data), 0x80000000,
            ),
            "Set protected key property",
        )

    def _sign_verified_handle(
        self, key, payload: bytes, expected_key_id: str
    ) -> bytes:
        if not native_gate_enabled(
            "hybrid_local_signing",
            _NATIVE_LOCAL_SIGNING_ENABLED,
        ):
            raise HybridLocalCngError("Local signing disabled")

        _require_system_execution_identity()

        if not key:
            raise HybridLocalCngError("Invalid signing key handle")

        digest = authorization_digest(payload)

        if self.verify_key_properties(key) != expected_key_id:
            raise HybridLocalCngError("Signing key identity mismatch")

        digest_buffer = ctypes.create_string_buffer(digest, 32)
        signature_buffer = ctypes.create_string_buffer(64)
        size = wintypes.DWORD()

        self.require_success(
            self._api.NCryptSignHash(
                key, None,
                digest_buffer, 32,
                signature_buffer, 64,
                ctypes.byref(size),
                _SILENT_FLAG,
            ),
            "Sign installation authorization",
        )

        if size.value != 64:
            raise HybridLocalCngError("Unexpected signature size")

        signature = validate_signature(signature_buffer.raw)

        if self.verify_key_properties(key) != expected_key_id:
            raise HybridLocalCngError("Signing key identity changed")

        return signature


_LOCAL_SECURITY_SDDL = "O:SYG:SYD:P(A;;GA;;;SY)"
_SECURITY_INFORMATION = 0x00000007
_PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000


class WindowsLocalKeySecurity:
    def __init__(self):
        if os.name != "nt":
            raise HybridLocalCngError("Windows required")

        self._advapi = ctypes.WinDLL(
            "advapi32.dll", use_last_error=True, winmode=0x800
        )

        self._kernel = ctypes.WinDLL(
            "kernel32.dll", use_last_error=True, winmode=0x800
        )

        P = ctypes.c_void_p
        D = wintypes.DWORD

        self._advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR, D,
            ctypes.POINTER(P), ctypes.POINTER(D)
        ]
        self._advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL

        self._advapi.IsValidSecurityDescriptor.argtypes = [P]
        self._advapi.IsValidSecurityDescriptor.restype = wintypes.BOOL

        self._kernel.LocalFree.argtypes = [P]
        self._kernel.LocalFree.restype = P

    def build_descriptor(self) -> bytes:
        pointer = ctypes.c_void_p()
        size = wintypes.DWORD()

        try:
            ok = self._advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                _LOCAL_SECURITY_SDDL,
                1,
                ctypes.byref(pointer),
                ctypes.byref(size),
            )

            if not ok or not pointer.value:
                raise HybridLocalCngError(
                    "Security descriptor conversion failed"
                )

            if not 1 <= size.value <= 4096:
                raise HybridLocalCngError(
                    "Invalid security descriptor size"
                )

            if not self._advapi.IsValidSecurityDescriptor(pointer):
                raise HybridLocalCngError(
                    "Invalid native security descriptor"
                )

            return ctypes.string_at(pointer, size.value)

        finally:
            if pointer.value:
                self._kernel.LocalFree(pointer)

    @staticmethod
    def _read_descriptor_sid(descriptor, offset):
        if (
            offset < _SECURITY_DESCRIPTOR_HEADER_SIZE
            or offset % 4
            or offset + 8 > len(descriptor)
        ):
            raise _InvalidLocalKeyDescriptor("sid-offset")
        if descriptor[offset] != 1:
            raise _InvalidLocalKeyDescriptor("sid-revision")
        subauthority_count = descriptor[offset + 1]
        if subauthority_count > 15:
            raise _InvalidLocalKeyDescriptor("sid-count")
        size = 8 + (subauthority_count * 4)
        end = offset + size
        if end > len(descriptor):
            raise _InvalidLocalKeyDescriptor("sid-size")
        return descriptor[offset:end], end

    @staticmethod
    def _read_descriptor_acl(descriptor, offset):
        if (
            offset < _SECURITY_DESCRIPTOR_HEADER_SIZE
            or offset % 4
            or offset + 8 > len(descriptor)
        ):
            raise _InvalidLocalKeyDescriptor("dacl-offset")
        revision, reserved, size, ace_count, reserved2 = (
            descriptor[offset],
            descriptor[offset + 1],
            int.from_bytes(descriptor[offset + 2:offset + 4], "little"),
            int.from_bytes(descriptor[offset + 4:offset + 6], "little"),
            int.from_bytes(descriptor[offset + 6:offset + 8], "little"),
        )
        end = offset + size
        if revision not in (2, 4):
            raise _InvalidLocalKeyDescriptor("dacl-revision")
        if reserved != 0 or reserved2 != 0:
            raise _InvalidLocalKeyDescriptor("dacl-reserved")
        if size < 8 or end > len(descriptor):
            raise _InvalidLocalKeyDescriptor("dacl-layout")
        if ace_count != 1:
            raise _InvalidLocalKeyDescriptor(
                f"dacl-ace-count-{ace_count}"
            )

        ace_offset = offset + 8
        if ace_offset + 4 > end:
            raise _InvalidLocalKeyDescriptor("ace-header")
        ace_type = descriptor[ace_offset]
        ace_flags = descriptor[ace_offset + 1]
        ace_size = int.from_bytes(
            descriptor[ace_offset + 2:ace_offset + 4], "little"
        )
        if (
            ace_type != 0
            or ace_flags != 0
            or ace_size != 20
            or ace_offset + ace_size > end
        ):
            raise _InvalidLocalKeyDescriptor("ace-policy")

        access_mask = int.from_bytes(
            descriptor[ace_offset + 4:ace_offset + 8], "little"
        )
        trustee, trustee_end = WindowsLocalKeySecurity._read_descriptor_sid(
            descriptor, ace_offset + 8
        )
        if trustee_end != ace_offset + ace_size:
            raise _InvalidLocalKeyDescriptor("ace-sid-size")
        if any(descriptor[trustee_end:end]):
            raise _InvalidLocalKeyDescriptor("dacl-trailing-data")
        return access_mask, trustee, end

    def _descriptor_semantics(self, descriptor):
        summary = {
            "size": len(descriptor) if type(descriptor) is bytes else None,
            "sha256": (
                hashlib.sha256(descriptor).hexdigest()
                if type(descriptor) is bytes
                else None
            ),
            "valid": False,
            "reason": "invalid-input",
        }
        if (
            type(descriptor) is not bytes
            or not _SECURITY_DESCRIPTOR_HEADER_SIZE <= len(descriptor) <= 4096
        ):
            return None, summary

        try:
            if descriptor[0] != 1 or descriptor[1] != 0:
                raise _InvalidLocalKeyDescriptor("revision")
            control = int.from_bytes(descriptor[2:4], "little")
            summary["control"] = f"0x{control:04x}"
            summary["dacl_protected"] = bool(
                control & _SE_DACL_PROTECTED
            )
            owner_offset, group_offset, sacl_offset, dacl_offset = (
                int.from_bytes(descriptor[offset:offset + 4], "little")
                for offset in (4, 8, 12, 16)
            )
            if (
                not control & _SE_SELF_RELATIVE
                or not control & _SE_DACL_PRESENT
                or sacl_offset != 0
                or not dacl_offset
            ):
                raise _InvalidLocalKeyDescriptor("descriptor-control")

            owner_sid, owner_end = self._read_descriptor_sid(
                descriptor, owner_offset
            )
            summary["owner"] = (
                "SYSTEM" if owner_sid == _LOCAL_SYSTEM_SID
                else "other:" + hashlib.sha256(owner_sid).hexdigest()[:12]
            )
            group_sid, group_end = self._read_descriptor_sid(
                descriptor, group_offset
            )
            summary["group"] = (
                "SYSTEM" if group_sid == _LOCAL_SYSTEM_SID
                else "other:" + hashlib.sha256(group_sid).hexdigest()[:12]
            )
            access_mask, trustee_sid, dacl_end = (
                self._read_descriptor_acl(descriptor, dacl_offset)
            )
            normalized_access_mask = _normalize_local_key_access_mask(
                access_mask
            )
            ranges = sorted({
                (owner_offset, owner_end),
                (group_offset, group_end),
                (dacl_offset, dacl_end),
            })
            cursor = _SECURITY_DESCRIPTOR_HEADER_SIZE
            for start, end in ranges:
                if start < cursor or any(descriptor[cursor:start]):
                    raise _InvalidLocalKeyDescriptor(
                        "component-overlap-or-gap"
                    )
                cursor = end
            if any(descriptor[cursor:]):
                raise _InvalidLocalKeyDescriptor("trailing-data")

            native_buffer = ctypes.create_string_buffer(
                descriptor, len(descriptor)
            )
            if not self._advapi.IsValidSecurityDescriptor(
                ctypes.cast(native_buffer, ctypes.c_void_p)
            ):
                raise _InvalidLocalKeyDescriptor("native-validation")

            summary.update({
                "valid": True,
                "reason": None,
                "control": f"0x{control:04x}",
                "owner": (
                    "SYSTEM" if owner_sid == _LOCAL_SYSTEM_SID
                    else "other:" + hashlib.sha256(owner_sid).hexdigest()[:12]
                ),
                "group": (
                    "SYSTEM" if group_sid == _LOCAL_SYSTEM_SID
                    else "other:" + hashlib.sha256(group_sid).hexdigest()[:12]
                ),
                "dacl_protected": bool(control & _SE_DACL_PROTECTED),
                "ace_count": 1,
                "ace_type": "allow",
                "ace_flags": 0,
                "access_mask": f"0x{access_mask:08x}",
                "normalized_access_mask": (
                    f"0x{normalized_access_mask:08x}"
                ),
                "trustee": (
                    "SYSTEM" if trustee_sid == _LOCAL_SYSTEM_SID
                    else "other:" + hashlib.sha256(trustee_sid).hexdigest()[:12]
                ),
            })
            return (
                (
                    control,
                    owner_sid,
                    group_sid,
                    normalized_access_mask,
                    trustee_sid,
                ),
                summary,
            )
        except _InvalidLocalKeyDescriptor as exc:
            summary["reason"] = str(exc)
            return None, summary

    def require_expected_descriptor(self, descriptor: bytes):
        expected = self.build_descriptor()
        expected_semantics, _ = self._descriptor_semantics(expected)
        actual_semantics, summary = self._descriptor_semantics(descriptor)

        if (
            expected_semantics is None
            or actual_semantics is None
            or actual_semantics != expected_semantics
        ):
            diagnostic = "; ".join(
                f"{name}={summary.get(name)}"
                for name in (
                    "sha256", "size", "reason", "control",
                    "owner", "group", "dacl_protected", "ace_count",
                    "ace_type", "ace_flags", "access_mask", "trustee",
                )
                if summary.get(name) is not None
            )
            raise HybridLocalCngError(
                "Unexpected local key security descriptor ("
                + diagnostic
                + ")"
            )

    def verify_key_security(self, api, key, provider):
        if type(api) is not WindowsLocalCngApi or not provider:
            raise HybridLocalCngError("Invalid CNG API")

        if api.read_dword_property(
            provider,
            _SECURITY_DESCRIPTOR_SUPPORT_PROPERTY,
        ) != 1:
            raise HybridLocalCngError(
                "CNG provider does not support security descriptors"
            )

        descriptor = api.read_property(
            key,
            "Security Descr",
            maximum=4096,
            flags=_SECURITY_INFORMATION,
        )

        self.require_expected_descriptor(descriptor)


def _create_protected_local_key(
    configuration,
    *,
    api,
    security,
    release_evidence=None,
    receipt=None,
    transaction_store=None,
):
    from installer.hybrid_local_signing_policy import (
        build_protected_key_creation_parameters,
        transaction_key_name,
    )

    if not native_gate_enabled(
        "hybrid_local_key_creation",
        _NATIVE_LOCAL_KEY_CREATION_ENABLED,
    ):
        raise HybridLocalCngError("Local key creation disabled")

    _require_system_execution_identity()

    if type(api) is not WindowsLocalCngApi:
        raise HybridLocalCngError("Invalid native CNG API")

    if type(security) is not WindowsLocalKeySecurity:
        raise HybridLocalCngError("Invalid key security provider")

    params = build_protected_key_creation_parameters(
        configuration
    )

    transaction = require_local_key_transaction(
        configuration,
        release_evidence,
        receipt,
        transaction_store,
    )

    descriptor = security.build_descriptor()
    security.require_expected_descriptor(descriptor)

    journal = transaction_store._bootstrap_recovery
    if journal is None or journal.receipt is not receipt or journal.configuration != configuration:
        raise HybridLocalCngError("Protected key creation journal is required")
    params["key_name"] = transaction_key_name(configuration, transaction.transaction_id)
    intent, _ = journal.local_key_lifecycle()
    if intent is not None:
        raise HybridLocalCngError("Prior key attempt is retained; a new authorized transaction is required")

    provider = ctypes.c_void_p()
    key = ctypes.c_void_p()
    key_created = False
    creation_completed = False

    try:
        api.require_success(
            api._api.NCryptOpenStorageProvider(
                ctypes.byref(provider),
                params["provider"],
                0,
            ),
            "Open local key provider",
        )

        if not provider.value:
            raise HybridLocalCngError("Missing provider handle")

        if api.read_dword_property(
            provider,
            _SECURITY_DESCRIPTOR_SUPPORT_PROPERTY,
        ) != 1:
            raise HybridLocalCngError(
                "CNG provider does not support security descriptors"
            )

        journal.record_local_key_lifecycle(params["key_name"])
        status = api._api.NCryptCreatePersistedKey(
            provider,
            ctypes.byref(key),
            params["algorithm"],
            params["key_name"],
            0,
            params["creation_flags"],
        )
        if status & 0xFFFFFFFF == 0x8009000F:
            raise HybridLocalCngError("Transaction key slot is occupied (NTE_EXISTS); existing key retained")
        api.require_success(status, "Create dedicated installation key")

        if not key.value:
            raise HybridLocalCngError("Missing key handle")
        key_created = True

        api._set_creation_property(
            key, "Export Policy", params["export_policy"]
        )

        api._set_creation_property(
            key, "Key Usage", params["key_usage"]
        )

        buffer = ctypes.create_string_buffer(
            descriptor, len(descriptor)
        )

        api.require_success(
            api._api.NCryptSetProperty(
                key,
                "Security Descr",
                buffer,
                len(descriptor),
                _SECURITY_INFORMATION
                | _PROTECTED_DACL_SECURITY_INFORMATION,
            ),
            "Apply protected key security",
        )

        api.require_success(
            api._api.NCryptFinalizeKey(
                key, params["finalize_flags"]
            ),
            "Finalize protected local key",
        )

        security.verify_key_security(api, key, provider)

        key_id = api.verify_key_properties(key)
        public_blob = api.export_public_blob(key)

        if validate_public_blob(public_blob) != key_id:
            raise HybridLocalCngError(
                "Public key identity mismatch"
            )

        security.verify_key_security(api, key, provider)

        if require_local_key_transaction(
            configuration,
            release_evidence,
            receipt,
            transaction_store,
        ) != transaction:
            raise HybridLocalCngError(
                "Key creation transaction changed"
            )

        result = {
            "transaction_id": transaction.transaction_id,
            "installation_id": params["installation_id"],
            "network": params["network"],
            "key_name": params["key_name"],
            "key_id": key_id,
            "public_blob": public_blob,
        }
        # After finalization and native verification this slot is retained.
        # Even failed journal publication may have reached durable storage.
        creation_completed = True
        journal.record_local_key_lifecycle(params["key_name"], fingerprint=key_id)
        return result

    finally:
        try:
            cleanup_errors = []
            if key.value:
                if key_created and not creation_completed:
                    try:
                        api.require_success(
                            api._api.NCryptDeleteKey(key, 0),
                            "Delete newly created local key after failure",
                        )
                    except HybridLocalCngError as exc:
                        cleanup_errors.append(exc)
                    else:
                        key.value = None
                if key.value:
                    try:
                        api.require_success(
                            api._api.NCryptFreeObject(key),
                            "Close local key",
                        )
                    except HybridLocalCngError as exc:
                        cleanup_errors.append(exc)
                    else:
                        key.value = None
            if cleanup_errors:
                details = "; ".join(str(error) for error in cleanup_errors)
                raise HybridLocalCngError(
                    "Local key cleanup failed; recovery is required: "
                    + details
                ) from cleanup_errors[0]
        finally:
            if provider.value:
                api.require_success(
                    api._api.NCryptFreeObject(provider),
                    "Close key provider",
                )


def _require_system_execution_identity():

    if os.name != "nt":
        raise HybridLocalCngError("Windows required")

    advapi = ctypes.WinDLL(
        "advapi32.dll", use_last_error=True, winmode=0x800
    )
    kernel = ctypes.WinDLL(
        "kernel32.dll", use_last_error=True, winmode=0x800
    )

    H = ctypes.c_void_p
    D = wintypes.DWORD
    P = ctypes.c_void_p

    kernel.GetCurrentProcess.argtypes = []
    kernel.GetCurrentProcess.restype = H

    kernel.GetCurrentThread.argtypes = []
    kernel.GetCurrentThread.restype = H

    kernel.CloseHandle.argtypes = [H]
    kernel.CloseHandle.restype = wintypes.BOOL

    advapi.OpenProcessToken.argtypes = [
        H, D, ctypes.POINTER(H)
    ]
    advapi.OpenProcessToken.restype = wintypes.BOOL

    advapi.OpenThreadToken.argtypes = [
        H, D, wintypes.BOOL, ctypes.POINTER(H)
    ]
    advapi.OpenThreadToken.restype = wintypes.BOOL

    advapi.GetTokenInformation.argtypes = [
        H, D, P, D, ctypes.POINTER(D)
    ]
    advapi.GetTokenInformation.restype = wintypes.BOOL

    advapi.IsWellKnownSid.argtypes = [P, D]
    advapi.IsWellKnownSid.restype = wintypes.BOOL

    thread_token = H()

    if advapi.OpenThreadToken(
        kernel.GetCurrentThread(),
        0x0008,
        True,
        ctypes.byref(thread_token),
    ):
        kernel.CloseHandle(thread_token)
        raise HybridLocalCngError(
            "Impersonated execution rejected"
        )

    if ctypes.get_last_error() != 1008:
        raise HybridLocalCngError(
            "Unable to verify thread identity"
        )

    token = H()

    if not advapi.OpenProcessToken(
        kernel.GetCurrentProcess(),
        0x0008,
        ctypes.byref(token),
    ):
        raise HybridLocalCngError(
            "Unable to inspect process identity"
        )

    try:
        size = D()

        ok = advapi.GetTokenInformation(
            token, 1, None, 0, ctypes.byref(size)
        )

        if ok or ctypes.get_last_error() != 122:
            raise HybridLocalCngError(
                "Unexpected token size query result"
            )

        if not ctypes.sizeof(P) <= size.value <= 65536:
            raise HybridLocalCngError(
                "Invalid token information size"
            )

        capacity = size.value
        buffer = ctypes.create_string_buffer(capacity)

        if not advapi.GetTokenInformation(
            token, 1, buffer, capacity,
            ctypes.byref(size),
        ):
            raise HybridLocalCngError(
                "Unable to read process identity"
            )

        if not ctypes.sizeof(P) <= size.value <= capacity:
            raise HybridLocalCngError(
                "Invalid token information result"
            )

        sid = ctypes.cast(
            buffer, ctypes.POINTER(P)
        ).contents.value

        if not sid or not advapi.IsWellKnownSid(sid, 22):
            raise HybridLocalCngError(
                "Local SYSTEM execution required"
            )

    finally:
        kernel.CloseHandle(token)


def require_local_key_transaction(
    configuration,
    release_evidence,
    receipt,
    transaction_store,
):
    return _require_local_transaction(
        configuration,
        release_evidence,
        receipt,
        transaction_store,
        permitted_operations=frozenset({"provision"}),
    )


def require_local_signing_transaction(
    configuration,
    release_evidence,
    receipt,
    transaction_store,
):
    return _require_local_transaction(
        configuration,
        release_evidence,
        receipt,
        transaction_store,
        permitted_operations=frozenset({
            "provision", "repair", "upgrade",
        }),
    )


def _require_local_transaction(
    configuration,
    release_evidence,
    receipt,
    transaction_store,
    *,
    permitted_operations,
):
    from installer.hybrid_local_signing_policy import (
        build_local_signing_policy,
    )
    from installer.hybrid_trusted_roots import (
        verify_windows_roots,
    )
    from installer.hybrid_msi_authorization import (
        require_verified_release,
    )
    from installer.hybrid_msi_transaction import (
        MsiTransactionStore,
        MsiTransactionState,
        require_verified_msi_receipt,
        require_verified_msi_operation,
    )
    from installer.hybrid_native_journal import (
        ProtectedJournalBackend,
    )

    policy = build_local_signing_policy(configuration)

    verify_windows_roots(
        configuration.program_files_root,
        configuration.program_data_root,
    )

    require_verified_release(release_evidence)
    require_verified_msi_receipt(receipt)

    if (
        receipt.network != "testnet"
        or receipt.operation not in permitted_operations
        or receipt.installation_id != policy.installation_id
        or release_evidence.installation_id != policy.installation_id
        or release_evidence.network != receipt.network
        or release_evidence.operation != receipt.operation
        or release_evidence.transaction_id != receipt.transaction_id
        or release_evidence.release_id != receipt.release_id
        or release_evidence.inventory_sha256 != receipt.payload_sha256
        or release_evidence.signature_sha256 != receipt.signature_sha256
        or release_evidence.canonical_target != receipt.canonical_target
        or release_evidence.issued_at != receipt.issued_at
        or release_evidence.expires_at != receipt.expires_at
        or type(release_evidence.runtime_manifest) is not bytes
        or hashlib.sha256(
            release_evidence.runtime_manifest
        ).hexdigest() != release_evidence.runtime_manifest_sha256
    ):
        raise HybridLocalCngError(
            "Local key release binding mismatch"
        )

    require_verified_msi_operation(
        receipt,
        network="testnet",
        installation_id=policy.installation_id,
        transaction_id=receipt.transaction_id,
        operation=receipt.operation,
        canonical_target=str(configuration.storage.state_root),
    )

    if type(transaction_store) is not MsiTransactionStore:
        raise HybridLocalCngError(
            "Protected transaction store required"
        )

    transaction_store._require_exclusive_session()

    backend = getattr(
        transaction_store, "_protected_backend", None
    )

    if type(backend) is not ProtectedJournalBackend:
        raise HybridLocalCngError(
            "Native protected journal required"
        )

    if backend.receipt is not receipt:
        raise HybridLocalCngError(
            "Protected journal receipt mismatch"
        )

    expected_path = str(
        configuration.storage.state_root
        / "msi-transaction.json"
    )

    if (
        str(transaction_store.path) != expected_path
        or str(backend.paths.journal) != expected_path
    ):
        raise HybridLocalCngError(
            "Protected journal path mismatch"
        )

    backend._require_active_lock()

    transaction = transaction_store.recover()

    if (
        transaction.state is not MsiTransactionState.INTERRUPTED
        or transaction.network != "testnet"
        or transaction.installation_id != policy.installation_id
        or transaction.transaction_id != receipt.transaction_id
        or transaction.payload_sha256 != receipt.payload_sha256
    ):
        raise HybridLocalCngError(
            "Active local authorization transaction mismatch"
        )

    backend._require_active_lock()
    require_verified_msi_receipt(receipt)
    require_verified_release(release_evidence)

    return transaction


def _sign_with_existing_local_key(
    configuration,
    payload,
    *,
    expected_key_id,
    key_origin_transaction_id=None,
    api,
    security,
    release_evidence,
    receipt,
    transaction_store,
):
    from installer.hybrid_local_signing_policy import (
        build_protected_key_creation_parameters,
        transaction_key_name,
    )
    import re

    if not native_gate_enabled(
        "hybrid_local_signing",
        _NATIVE_LOCAL_SIGNING_ENABLED,
    ):
        raise HybridLocalCngError("Local signing disabled")

    _require_system_execution_identity()

    if type(api) is not WindowsLocalCngApi:
        raise HybridLocalCngError("Invalid native CNG API")

    if type(security) is not WindowsLocalKeySecurity:
        raise HybridLocalCngError("Invalid key security provider")

    if (
        type(expected_key_id) is not str
        or re.fullmatch("[0-9a-f]{64}", expected_key_id) is None
    ):
        raise HybridLocalCngError("Invalid trusted key fingerprint")

    authorization_digest(payload)

    transaction = require_local_signing_transaction(
        configuration,
        release_evidence,
        receipt,
        transaction_store,
    )

    params = build_protected_key_creation_parameters(
        configuration
    )

    if key_origin_transaction_id is not None:
        params["key_name"] = transaction_key_name(configuration, key_origin_transaction_id)
    durable_reinstall_reuse = (
        receipt.operation == "provision"
        and receipt.durable
        and getattr(transaction_store, "_protected_previous_payload", None)
        is not None
    )
    if receipt.operation == "provision" and not durable_reinstall_reuse:
        journal = transaction_store._bootstrap_recovery
        if (key_origin_transaction_id != transaction.transaction_id or journal is None
                or journal.receipt is not receipt or journal.configuration != configuration):
            raise HybridLocalCngError("Provisioning cannot sign with a predecessor key")
        _, ready = journal.local_key_lifecycle()
        if ready is None or ready["fingerprint"] != expected_key_id or ready["name"] != params["key_name"]:
            raise HybridLocalCngError("New key has no durable enrollment proof")

    provider = ctypes.c_void_p()
    key = ctypes.c_void_p()

    try:
        api.require_success(
            api._api.NCryptOpenStorageProvider(
                ctypes.byref(provider),
                params["provider"],
                0,
            ),
            "Open local signing provider",
        )

        if not provider.value:
            raise HybridLocalCngError("Missing provider handle")

        api.require_success(
            api._api.NCryptOpenKey(
                provider,
                ctypes.byref(key),
                params["key_name"],
                0,
                params["open_flags"],
            ),
            "Open existing installation key",
        )

        if not key.value:
            raise HybridLocalCngError("Missing key handle")

        security.verify_key_security(api, key, provider)

        if api.verify_key_properties(key) != expected_key_id:
            raise HybridLocalCngError("Trusted key mismatch")

        if require_local_signing_transaction(
            configuration,
            release_evidence,
            receipt,
            transaction_store,
        ) != transaction:
            raise HybridLocalCngError("Signing transaction changed")

        public_blob = api.export_public_blob(key)

        if validate_public_blob(public_blob) != expected_key_id:
            raise HybridLocalCngError("Public key identity mismatch")

        signature = api._sign_verified_handle(
            key, payload, expected_key_id
        )

        verify_local_signature(
            public_blob,
            payload,
            signature,
            expected_key_id=expected_key_id,
        )

        security.verify_key_security(api, key, provider)

        if api.verify_key_properties(key) != expected_key_id:
            raise HybridLocalCngError("Signing key changed")

        if require_local_signing_transaction(
            configuration,
            release_evidence,
            receipt,
            transaction_store,
        ) != transaction:
            raise HybridLocalCngError("Signing transaction changed")

        return signature

    finally:
        try:
            if key.value:
                api.require_success(
                    api._api.NCryptFreeObject(key),
                    "Close existing signing key",
                )
        finally:
            if provider.value:
                api.require_success(
                    api._api.NCryptFreeObject(provider),
                    "Close signing provider",
                )


def verify_local_signature(
    public_blob: bytes,
    payload: bytes,
    signature: bytes,
    *,
    expected_key_id: str,
) -> None:

    if os.name != "nt":
        raise HybridLocalCngError("Windows required")

    if validate_public_blob(public_blob) != expected_key_id:
        raise HybridLocalCngError("Public key fingerprint mismatch")

    digest = authorization_digest(payload)
    validate_signature(signature)

    bcrypt = ctypes.WinDLL(
        "bcrypt.dll", use_last_error=True, winmode=0x800
    )

    H = ctypes.c_void_p
    P = ctypes.c_void_p
    D = wintypes.DWORD

    bindings = {
        "BCryptOpenAlgorithmProvider": [
            ctypes.POINTER(H), wintypes.LPCWSTR,
            wintypes.LPCWSTR, D
        ],
        "BCryptImportKeyPair": [
            H, H, wintypes.LPCWSTR,
            ctypes.POINTER(H), P, D, D
        ],
        "BCryptVerifySignature": [
            H, P, P, D, P, D, D
        ],
        "BCryptDestroyKey": [H],
        "BCryptCloseAlgorithmProvider": [H, D],
    }

    for name, arguments in bindings.items():
        function = getattr(bcrypt, name)
        function.argtypes = arguments
        function.restype = ctypes.c_long

    algorithm = H()
    key = H()

    def require_success(status, operation):
        if status != 0:
            raise HybridLocalCngError(
                operation + " failed"
            )

    try:
        require_success(
            bcrypt.BCryptOpenAlgorithmProvider(
                ctypes.byref(algorithm),
                "ECDSA_P256", None, 0,
            ),
            "Open signature verification provider",
        )

        if not algorithm.value:
            raise HybridLocalCngError(
                "Missing verification provider"
            )

        public_buffer = ctypes.create_string_buffer(
            public_blob, len(public_blob)
        )

        require_success(
            bcrypt.BCryptImportKeyPair(
                algorithm, None, "ECCPUBLICBLOB",
                ctypes.byref(key),
                public_buffer, len(public_blob), 0,
            ),
            "Import verification public key",
        )

        if not key.value:
            raise HybridLocalCngError(
                "Missing verification key"
            )

        digest_buffer = ctypes.create_string_buffer(
            digest, len(digest)
        )

        signature_buffer = ctypes.create_string_buffer(
            signature, len(signature)
        )

        require_success(
            bcrypt.BCryptVerifySignature(
                key, None,
                digest_buffer, len(digest),
                signature_buffer, len(signature), 0,
            ),
            "Cryptographic signature verification",
        )

    finally:
        try:
            if key.value:
                require_success(
                    bcrypt.BCryptDestroyKey(key),
                    "Close verification key",
                )
        finally:
            if algorithm.value:
                require_success(
                    bcrypt.BCryptCloseAlgorithmProvider(
                        algorithm, 0
                    ),
                    "Close verification provider",
                )
