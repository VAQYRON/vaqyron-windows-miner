"""Installer-side authorization interface for HYBRID-04 TESTNET MSI."""

from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import os
import re
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from pathlib import PureWindowsPath


class MsiAuthorizationError(RuntimeError):
    pass


_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,128}")
_SHA_RE = re.compile(r"[0-9a-f]{64}")
_VERIFIED_RELEASE_REGISTRY = {}
_LIFECYCLE_OPERATIONS = frozenset({
    "provision", "repair", "upgrade", "rollback", "uninstall",
})
_DURABLE_RELEASE_OPERATIONS = frozenset({
    "provision", "upgrade", "rollback",
})
_OPERATIONAL_RELEASE_PURPOSE = "vaqyron-public-miner-release"
_DURABLE_RELEASE_PURPOSE = "vaqyron-public-testnet-durable-release"
_MAX_AUTHORIZATION_LIFETIME_SECONDS = 24 * 60 * 60


def _canonical_windows_target(value):
    if type(value) is not str or not value or len(value) > 1024:
        raise MsiAuthorizationError("Invalid canonical installation target")
    target = PureWindowsPath(value)
    if (
        not target.is_absolute()
        or not re.fullmatch(r"[A-Za-z]:", target.drive)
        or str(target) != value
        or any(part in (".", "..") for part in target.parts[1:])
    ):
        raise MsiAuthorizationError("Invalid canonical installation target")
    return str(target)


def _release_fingerprint(evidence):
    if type(evidence) is not VerifiedReleaseEvidence:
        raise MsiAuthorizationError("Verified release evidence type required")
    parts = [
        evidence.release_id,
        evidence.installation_id,
        evidence.inventory_sha256,
        evidence.runtime_manifest_sha256,
        evidence.signature_sha256,
        evidence.key_id,
        str(evidence.file_count),
        evidence.network,
        evidence.transaction_id,
        evidence.operation,
        evidence.canonical_target.casefold(),
        str(evidence.issued_at),
        str(evidence.expires_at),
        getattr(evidence, "_verification_nonce", ""),
    ]
    if evidence.durable:
        parts.append("durable:1")
        if evidence.release_authorization_id:
            parts.append("release_auth:" + evidence.release_authorization_id)
    material = "\0".join(parts)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def require_verified_release(evidence):
    if type(evidence) is not VerifiedReleaseEvidence:
        raise MsiAuthorizationError("Verified release evidence required")
    nonce = getattr(evidence, "_verification_nonce", "")
    registered = _VERIFIED_RELEASE_REGISTRY.get(nonce)
    if (
        registered is None
        or registered[0] is not evidence
        or registered[1] != _release_fingerprint(evidence)
    ):
        raise MsiAuthorizationError(
            "Release evidence was not cryptographically verified"
        )
    if evidence.durable:
        if (
            evidence.network != "testnet"
            or evidence.operation not in _DURABLE_RELEASE_OPERATIONS
            or evidence.issued_at <= 0
            or evidence.issued_at > int(time.time())
            or evidence.expires_at != 0
        ):
            raise MsiAuthorizationError(
                "Durable public TESTNET release authorization is invalid"
            )
    elif evidence.expires_at and evidence.expires_at <= int(time.time()):
        raise MsiAuthorizationError("Release authorization has expired")
    return evidence


@dataclass(frozen=True, slots=True)
class MsiAuthorizationRequest:
    installation_id: str
    network: str
    payload_sha256: str
    msi_sha256: str

    def __post_init__(self) -> None:
        if (
            type(self.installation_id) is not str
            or _ID_RE.fullmatch(self.installation_id) is None
            or self.network != "testnet"
            or type(self.payload_sha256) is not str
            or _SHA_RE.fullmatch(self.payload_sha256) is None
            or type(self.msi_sha256) is not str
            or _SHA_RE.fullmatch(self.msi_sha256) is None
        ):
            raise MsiAuthorizationError("invalid MSI authorization request")


_PINNED_RELEASE_KEY_SHA256 = "4d81d0ba080a7f32b45f291a7033632c4a56f1ee4004eafc5a523c66cd0e0ded"


class MsiSignatureTrustBoundary:
    def __init__(
        self,
        public_key_path: str | Path | None = None,
        *,
        public_anchor_bytes: bytes | None = None,
    ):
        if (
            public_key_path is not None
            and public_anchor_bytes is not None
        ) or (
            public_anchor_bytes is not None
            and type(public_anchor_bytes) is not bytes
        ):
            raise MsiAuthorizationError(
                "production public signing trust anchor is invalid"
            )
        self._public_key_path = (
            None if public_key_path is None else Path(public_key_path)
        )
        self._public_anchor_bytes = public_anchor_bytes

    @staticmethod
    def _reject_duplicate_anchor_fields(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate public trust anchor field")
            result[key] = value
        return result

    def verify_public_anchor_bytes(self, payload: bytes) -> tuple[str, str]:
        if type(payload) is not bytes or not 1 <= len(payload) <= 16 * 1024:
            raise MsiAuthorizationError(
                "production public signing trust anchor is invalid"
            )

        anchor_key_id = None
        try:
            if payload.lstrip().startswith(b"{"):
                document = json.loads(
                    payload.decode("ascii"),
                    object_pairs_hook=self._reject_duplicate_anchor_fields,
                )
                if (
                    type(document) is not dict
                    or set(document) != {
                        "schema_version",
                        "purpose",
                        "key_id",
                        "public_key_b64",
                    }
                    or type(document["schema_version"]) is not int
                    or document["schema_version"] != 1
                    or document["purpose"] != "hybrid-msi-release-verification"
                    or type(document["key_id"]) is not str
                    or _SHA_RE.fullmatch(document["key_id"]) is None
                    or type(document["public_key_b64"]) is not str
                ):
                    raise ValueError("invalid public trust anchor document")
                anchor_key_id = document["key_id"]
                encoded_key = document["public_key_b64"].encode("ascii")
            else:
                encoded_key = payload
            blob = base64.b64decode(encoded_key, validate=True)
        except (
            UnicodeEncodeError,
            UnicodeDecodeError,
            json.JSONDecodeError,
            ValueError,
            TypeError,
        ) as exc:
            raise MsiAuthorizationError(
                "production public signing trust anchor is invalid"
            ) from exc

        if len(blob) != 72:
            raise MsiAuthorizationError(
                "production public signing trust anchor is not P-256"
            )
        if blob[:8] != bytes.fromhex("4543533120000000"):
            raise MsiAuthorizationError(
                "invalid P-256 public key blob header"
            )
        key_id = hashlib.sha256(blob).hexdigest()
        if (
            type(_PINNED_RELEASE_KEY_SHA256) is not str
            or _SHA_RE.fullmatch(_PINNED_RELEASE_KEY_SHA256) is None
            or key_id != _PINNED_RELEASE_KEY_SHA256
            or anchor_key_id is not None
            and anchor_key_id != key_id
        ):
            raise MsiAuthorizationError(
                "public key does not match independent release trust anchor"
            )
        return key_id, base64.b64encode(blob).decode("ascii")

    @classmethod
    def build_public_anchor_document(
        cls,
        key_id: str,
        public_key_b64: str,
    ) -> dict:
        document = {
            "schema_version": 1,
            "purpose": "hybrid-msi-release-verification",
            "key_id": key_id,
            "public_key_b64": public_key_b64,
        }
        try:
            payload = json.dumps(
                document,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            ).encode("ascii")
            cls().verify_public_anchor_bytes(payload)
        except (MsiAuthorizationError, UnicodeEncodeError, ValueError) as exc:
            raise MsiAuthorizationError(
                "verified production public trust anchor is required"
            ) from exc
        return document

    def verify_public_anchor(self) -> tuple[str, str]:
        if self._public_anchor_bytes is not None:
            return self.verify_public_anchor_bytes(self._public_anchor_bytes)
        if (
            self._public_key_path is None
            or not self._public_key_path.is_absolute()
            or not self._public_key_path.is_file()
        ):
            raise MsiAuthorizationError(
                "production public signing trust anchor is unavailable"
            )
        try:
            blob = base64.b64decode(
                self._public_key_path.read_bytes(),
                validate=True,
            )
        except (OSError, ValueError, TypeError) as exc:
            raise MsiAuthorizationError(
                "production public signing trust anchor is invalid"
            ) from exc
        if len(blob) != 72:
            raise MsiAuthorizationError(
                "production public signing trust anchor is not P-256"
            )
        if blob[:8] != bytes.fromhex("4543533120000000"):
            raise MsiAuthorizationError(
                "invalid P-256 public key blob header"
            )

        key_id = hashlib.sha256(blob).hexdigest()

        if (
            type(_PINNED_RELEASE_KEY_SHA256) is not str
            or _SHA_RE.fullmatch(_PINNED_RELEASE_KEY_SHA256) is None
        ):
            raise MsiAuthorizationError(
                "independent release trust anchor is not configured"
            )

        if key_id != _PINNED_RELEASE_KEY_SHA256:
            raise MsiAuthorizationError(
                "public key does not match independent release trust anchor"
            )

        return key_id, base64.b64encode(blob).decode("ascii")

    def verify(
        self,
        payload: bytes,
        *,
        key_id: str,
        algorithm: str,
        signature: bytes,
    ) -> dict:
        pinned_key_id, key_blob = self.verify_public_anchor()
        if (
            type(key_id) is not str
            or not re.fullmatch(r"[0-9a-f]{64}", key_id)
            or key_id != pinned_key_id
        ):
            raise MsiAuthorizationError("authorization key is not the pinned trust key")
        if type(payload) is not bytes or len(payload) > 16 * 1024:
            raise MsiAuthorizationError("invalid MSI authorization payload")
        if type(signature) is not bytes or len(signature) != 64:
            raise MsiAuthorizationError("invalid P-256 authorization signature")
        if algorithm != "ECDSA-P256-SHA256":
            raise MsiAuthorizationError("unsupported MSI authorization algorithm")
        if os.name != "nt":
            raise MsiAuthorizationError(
                "production cryptographic trust verification requires Windows"
            )
        bcrypt = ctypes.WinDLL("bcrypt", use_last_error=True)
        bcrypt.BCryptOpenAlgorithmProvider.argtypes = [
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_uint32,
        ]
        bcrypt.BCryptOpenAlgorithmProvider.restype = ctypes.c_long
        bcrypt.BCryptSetProperty.argtypes = [
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
        ]
        bcrypt.BCryptSetProperty.restype = ctypes.c_long
        bcrypt.BCryptImportKeyPair.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
        ]
        bcrypt.BCryptImportKeyPair.restype = ctypes.c_long
        bcrypt.BCryptVerifySignature.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
        ]
        bcrypt.BCryptVerifySignature.restype = ctypes.c_long
        bcrypt.BCryptDestroyKey.argtypes = [ctypes.c_void_p]
        bcrypt.BCryptDestroyKey.restype = ctypes.c_long
        bcrypt.BCryptCloseAlgorithmProvider.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
        ]
        bcrypt.BCryptCloseAlgorithmProvider.restype = ctypes.c_long

        provider = ctypes.c_void_p()
        key = ctypes.c_void_p()
        status = bcrypt.BCryptOpenAlgorithmProvider(
            ctypes.byref(provider),
            "ECDSA_P256",
            None,
            0,
        )
        if status != 0:
            raise MsiAuthorizationError("pinned P-256 provider unavailable")
        try:
            blob = base64.b64decode(key_blob, validate=True)
            blob_buffer = ctypes.create_string_buffer(blob, len(blob))
            digest = hashlib.sha256(payload).digest()
            digest_buffer = ctypes.create_string_buffer(digest)
            signature_buffer = ctypes.create_string_buffer(signature)
            status = bcrypt.BCryptImportKeyPair(
                provider,
                None,
                "ECCPUBLICBLOB",
                ctypes.byref(key),
                blob_buffer,
                len(blob_buffer),
                0,
            )
            if status != 0:
                raise MsiAuthorizationError(
                    f"pinned P-256 public key rejected: "
                    f"NTSTATUS=0x{status & 0xFFFFFFFF:08X}"
                )
            status = bcrypt.BCryptVerifySignature(
                key,
                None,
                digest_buffer,
                len(digest),
                signature_buffer,
                len(signature),
                0,
            )
            if status != 0:
                raise MsiAuthorizationError(
                    f"MSI authorization signature rejected: "
                    f"NTSTATUS=0x{status & 0xFFFFFFFF:08X}"
                )
        finally:
            if key.value:
                bcrypt.BCryptDestroyKey(key)
            bcrypt.BCryptCloseAlgorithmProvider(provider, 0)
        return {
            "key_id": key_id,
            "payload_sha256": hashlib.sha256(payload).hexdigest(),
            "signature_sha256": hashlib.sha256(signature).hexdigest(),
        }


    def verify_signature(
        self,
        payload: bytes,
        *,
        key_id: str,
        algorithm: str,
        signature: bytes,
    ):
        from config.hybrid_install_authorization import (
            TrustedSignatureReceipt,
        )

        evidence = self.verify(
            payload,
            key_id=key_id,
            algorithm=algorithm,
            signature=signature,
        )

        expected = {
            "key_id": key_id,
            "payload_sha256": hashlib.sha256(payload).hexdigest(),
            "signature_sha256": hashlib.sha256(signature).hexdigest(),
        }

        if type(evidence) is not dict or evidence != expected:
            raise MsiAuthorizationError(
                "Signature verification receipt mismatch"
            )

        return TrustedSignatureReceipt(
            key_id=key_id,
            algorithm=algorithm,
            payload_sha256=expected["payload_sha256"],
            signature_sha256=expected["signature_sha256"],
        )


def validate_release_document(
    payload,
    *,
    payload_sha256,
    manifest_sha256,
    key_id,
    installation_id=None,
    transaction_id=None,
):
    import json

    def unique_fields(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise MsiAuthorizationError(
                    "Duplicate authorization field"
                )
            result[key] = value
        return result

    if type(payload) is not bytes or not 0 < len(payload) <= 16384:
        raise MsiAuthorizationError("Invalid release document")

    try:
        document = json.loads(
            payload.decode("ascii"),
            object_pairs_hook=unique_fields,
        )
    except (UnicodeError, ValueError) as exc:
        raise MsiAuthorizationError(
            "Invalid release JSON"
        ) from exc

    expected_fields = {
        "schema_version", "purpose", "release_id",
        "network", "architecture", "payload_sha256",
        "runtime_manifest_sha256", "key_id",
        "installation_id", "transaction_id",
    }

    if type(document) is not dict or set(document) != expected_fields:
        raise MsiAuthorizationError("Invalid release schema")

    if (
        type(document["schema_version"]) is not int
        or document["schema_version"] != 1
        or document["purpose"] != "vaqyron-public-miner-release"
        or document["network"] != "testnet"
        or document["architecture"] != "windows-x64"
        or type(document["release_id"]) is not str
        or _ID_RE.fullmatch(document["release_id"]) is None
    ):
        raise MsiAuthorizationError("Invalid release identity")

    for field, expected in (
        ("payload_sha256", payload_sha256),
        ("runtime_manifest_sha256", manifest_sha256),
        ("key_id", key_id),
    ):
        if (
            type(expected) is not str
            or _SHA_RE.fullmatch(expected) is None
            or document[field] != expected
        ):
            raise MsiAuthorizationError(
                "Release binding mismatch: " + field
            )

    if (
        installation_id is not None
        and document["installation_id"] != installation_id
        or transaction_id is not None
        and document["transaction_id"] != transaction_id
        or not re.fullmatch(
            r"[A-Za-z0-9._-]{1,128}",
            document["installation_id"],
        )
        or not re.fullmatch(
            r"[A-Za-z0-9._-]{1,128}",
            document["transaction_id"],
        )
    ):
        raise MsiAuthorizationError(
            "Release installation or transaction binding mismatch"
        )

    return document


def validate_release_inventory_document(
    payload, *, inventory_sha256, key_id,
    installation_id=None, transaction_id=None,
    expected_operation=None, expected_target=None, now=None,
):
    """Validate the machine-independent signed release schema."""
    import json

    def unique_fields(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise MsiAuthorizationError("Duplicate release field")
            result[key] = value
        return result

    if type(payload) is not bytes or not 0 < len(payload) <= 16384:
        raise MsiAuthorizationError("Invalid release payload")

    try:
        document = json.loads(
            payload.decode("ascii"),
            object_pairs_hook=unique_fields,
        )
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise MsiAuthorizationError("Invalid release JSON") from exc

    legacy_fields = {
        "schema_version", "purpose", "release_id",
        "network", "architecture",
        "release_inventory_sha256", "key_id",
        "installation_id", "transaction_id",
    }
    scoped_fields = legacy_fields | {
        "operation", "canonical_target", "issued_at", "expires_at",
    }

    if (
        type(document) is not dict
        or "schema_version" not in document
        or type(document["schema_version"]) is not int
    ):
        raise MsiAuthorizationError("Invalid release inventory schema")

    schema_version = document["schema_version"]
    if schema_version == 4:
        expected_purpose = _DURABLE_RELEASE_PURPOSE
        expected_fields = scoped_fields
    elif schema_version == 3:
        expected_purpose = _OPERATIONAL_RELEASE_PURPOSE
        expected_fields = scoped_fields
    elif schema_version == 2:
        expected_purpose = _OPERATIONAL_RELEASE_PURPOSE
        expected_fields = legacy_fields
    else:
        raise MsiAuthorizationError("Invalid release identity")

    if (
        set(document) != expected_fields
        or document["purpose"] != expected_purpose
        or document["network"] != "testnet"
        or document["architecture"] != "windows-x64"
        or type(document["release_id"]) is not str
        or _ID_RE.fullmatch(document["release_id"]) is None
    ):
        raise MsiAuthorizationError("Invalid release identity")

    for field, expected in (
        ("release_inventory_sha256", inventory_sha256),
        ("key_id", key_id),
    ):
        if (
            type(expected) is not str
            or _SHA_RE.fullmatch(expected) is None
            or document[field] != expected
        ):
            raise MsiAuthorizationError("Release binding mismatch: " + field)

    if (
        installation_id is not None
        and document["installation_id"] != installation_id
    ):
        raise MsiAuthorizationError(
            "Release installation binding mismatch"
        )
    if transaction_id is not None:
        if schema_version == 4:
            # Durable public TESTNET release authorization: separate signed
            # release_authorization_id (document["transaction_id"]) from the
            # unique per-attempt installation transaction_id.
            if (
                type(transaction_id) is not str
                or not re.fullmatch(r"[0-9a-f]{32}", transaction_id)
                or transaction_id == "0" * 32
                or type(document["transaction_id"]) is not str
                or not re.fullmatch(r"[0-9a-f]{32}", document["transaction_id"])
            ):
                raise MsiAuthorizationError(
                    "Release transaction binding mismatch"
                )
        elif document["transaction_id"] != transaction_id:
            raise MsiAuthorizationError(
                "Release transaction binding mismatch"
            )
    if (
        not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", document["installation_id"])
        or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", document["transaction_id"])
    ):
        raise MsiAuthorizationError(
            "Release binding identity is invalid"
        )

    allowed_ops = (
        _DURABLE_RELEASE_OPERATIONS
        if schema_version == 4
        else _LIFECYCLE_OPERATIONS
    )

    if expected_operation is not None or expected_target is not None:
        if schema_version not in (3, 4):
            raise MsiAuthorizationError(
                "Lifecycle authorization scope is missing"
            )
        if (
            type(expected_operation) is not str
            or expected_operation not in allowed_ops
            or type(document["operation"]) is not str
            or document["operation"] not in allowed_ops
            or document["operation"] != expected_operation
        ):
            raise MsiAuthorizationError(
                "Release lifecycle operation mismatch"
            )
        signed_target = _canonical_windows_target(
            document["canonical_target"]
        )
        requested_target = _canonical_windows_target(expected_target)
        if signed_target.casefold() != requested_target.casefold():
            raise MsiAuthorizationError(
                "Release canonical target mismatch"
            )
        issued_at = document["issued_at"]
        expires_at = document["expires_at"]
        current_time = int(time.time()) if now is None else now
        if schema_version == 4:
            if (
                type(issued_at) is not int
                or issued_at <= 0
                or type(current_time) is not int
                or issued_at > current_time
                or expires_at is not None
            ):
                raise MsiAuthorizationError(
                    "Durable release authorization has an invalid lifetime"
                )
        elif (
            type(issued_at) is not int
            or type(expires_at) is not int
            or type(current_time) is not int
            or issued_at > current_time
            or expires_at <= current_time
            or expires_at <= issued_at
            or expires_at - issued_at
            > _MAX_AUTHORIZATION_LIFETIME_SECONDS
        ):
            raise MsiAuthorizationError(
                "Release authorization is expired or has an invalid lifetime"
            )
    elif schema_version in (3, 4):
        signed_target = _canonical_windows_target(
            document["canonical_target"]
        )
        issued_at = document["issued_at"]
        expires_at = document["expires_at"]
        current_time = int(time.time()) if now is None else now
        if schema_version == 4:
            if (
                type(document["operation"]) is not str
                or document["operation"] not in allowed_ops
                or type(issued_at) is not int
                or issued_at <= 0
                or type(current_time) is not int
                or issued_at > current_time
                or expires_at is not None
            ):
                raise MsiAuthorizationError(
                    "Durable release authorization has an invalid lifetime"
                )
        elif (
            type(document["operation"]) is not str
            or document["operation"] not in allowed_ops
            or type(issued_at) is not int
            or type(expires_at) is not int
            or type(current_time) is not int
            or issued_at > current_time
            or expires_at <= current_time
            or expires_at <= issued_at
            or expires_at - issued_at
            > _MAX_AUTHORIZATION_LIFETIME_SECONDS
        ):
            raise MsiAuthorizationError(
                "Release authorization is expired or has an invalid lifetime"
            )

    return document


@dataclass(frozen=True, slots=True)
class VerifiedReleaseEvidence:
    release_id: str
    installation_id: str
    inventory_sha256: str
    runtime_manifest: bytes
    runtime_manifest_sha256: str
    signature_sha256: str
    key_id: str
    file_count: int
    network: str = "testnet"
    transaction_id: str = ""
    operation: str = ""
    canonical_target: str = ""
    issued_at: int = 0
    expires_at: int = 0
    durable: bool = False
    release_authorization_id: str = ""
    _verification_nonce: str = field(default="", repr=False, compare=False)

    def __post_init__(self) -> None:
        if (
            type(self.release_id) is not str
            or not _ID_RE.fullmatch(self.release_id)
            or type(self.installation_id) is not str
            or not _ID_RE.fullmatch(self.installation_id)
            or type(self.inventory_sha256) is not str
            or not _SHA_RE.fullmatch(self.inventory_sha256)
            or type(self.runtime_manifest_sha256) is not str
            or not _SHA_RE.fullmatch(self.runtime_manifest_sha256)
            or type(self.signature_sha256) is not str
            or not _SHA_RE.fullmatch(self.signature_sha256)
            or type(self.key_id) is not str
            or not _SHA_RE.fullmatch(self.key_id)
            or type(self.file_count) is not int
            or self.file_count < 1
            or self.network != "testnet"
            or type(self.transaction_id) is not str
            or not _ID_RE.fullmatch(self.transaction_id)
            or type(self.operation) is not str
            or type(self.canonical_target) is not str
            or type(self.issued_at) is not int
            or type(self.expires_at) is not int
            or type(self.durable) is not bool
            or (
                self.durable
                and (
                    self.network != "testnet"
                    or self.operation not in _DURABLE_RELEASE_OPERATIONS
                    or not self.canonical_target
                    or _canonical_windows_target(self.canonical_target)
                    != self.canonical_target
                    or self.issued_at <= 0
                    or self.expires_at != 0
                )
            )
            or (
                not self.durable
                and any((
                    self.operation,
                    self.canonical_target,
                    self.issued_at,
                    self.expires_at,
                ))
                and not all((
                    self.operation,
                    self.canonical_target,
                    self.issued_at,
                    self.expires_at,
                ))
            )
            or (
                not self.durable
                and self.operation
                and (
                    self.operation not in _LIFECYCLE_OPERATIONS
                    or _canonical_windows_target(self.canonical_target)
                    != self.canonical_target
                    or self.issued_at <= 0
                    or self.expires_at <= self.issued_at
                )
            )
            or type(self._verification_nonce) is not str
            or not re.fullmatch(r"[0-9a-f]{64}", self._verification_nonce)
        ):
            raise MsiAuthorizationError(
                "invalid verified release evidence fields"
            )


def verify_signed_release_payload(
    *,
    authorization_payload,
    signature,
    public_key_path,
    inventory_payload,
    configuration,
    payload_root,
    transaction_id=None,
    expected_operation=None,
    expected_target=None,
):
    import json

    from config.hybrid_runtime import HybridRuntimeConfiguration
    from config.network_profiles import require_activation_allowed
    from installer.hybrid_release_inventory import (
        parse_release_inventory,
        verify_exact_release_tree,
        verify_release_file_contents,
        build_runtime_manifest,
    )

    if type(configuration) is not HybridRuntimeConfiguration:
        raise MsiAuthorizationError("Invalid runtime configuration")

    require_activation_allowed(configuration.network.name)

    if (
        type(authorization_payload) is not bytes
        or not 0 < len(authorization_payload) <= 16384
        or type(inventory_payload) is not bytes
        or not 0 < len(inventory_payload) <= 1024 * 1024
    ):
        raise MsiAuthorizationError("Invalid release evidence")

    try:
        candidate = json.loads(
            authorization_payload.decode("ascii")
        )
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise MsiAuthorizationError("Invalid release JSON") from exc

    if type(candidate) is not dict:
        raise MsiAuthorizationError("Invalid release document")

    key_id = candidate.get("key_id")

    trust = MsiSignatureTrustBoundary(public_key_path)

    receipt = trust.verify(
        authorization_payload,
        key_id=key_id,
        algorithm="ECDSA-P256-SHA256",
        signature=signature,
    )

    if (
        type(transaction_id) is not str
        or _ID_RE.fullmatch(transaction_id) is None
    ):
        raise MsiAuthorizationError(
            "transaction identity is required for release authorization"
        )
    if (expected_operation is None) != (expected_target is None):
        raise MsiAuthorizationError(
            "Lifecycle operation and canonical target must be bound together"
        )

    inventory_digest = hashlib.sha256(
        inventory_payload
    ).hexdigest()

    signature_digest = hashlib.sha256(signature).hexdigest()

    if (
        receipt["payload_sha256"]
        != hashlib.sha256(authorization_payload).hexdigest()
        or receipt["signature_sha256"] != signature_digest
    ):
        raise MsiAuthorizationError("Signature receipt mismatch")

    files = parse_release_inventory(
        inventory_payload,
        expected_sha256=inventory_digest,
    )

    count = verify_exact_release_tree(
        payload_root,
        inventory_payload,
        expected_inventory_sha256=inventory_digest,
    )

    native_count = verify_release_file_contents(
        payload_root,
        inventory_payload,
        expected_inventory_sha256=inventory_digest,
    )

    if count != len(files) or native_count != len(files):
        raise MsiAuthorizationError("Payload inventory count mismatch")

    manifest = build_runtime_manifest(
        inventory_payload,
        expected_inventory_sha256=inventory_digest,
        configuration=configuration,
    )

    def unique_fields(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise MsiAuthorizationError(
                    "Duplicate release evidence field"
                )
            result[key] = value
        return result

    try:
        candidate = json.loads(
            authorization_payload.decode("ascii"),
            object_pairs_hook=unique_fields,
        )
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise MsiAuthorizationError(
            "Invalid release evidence JSON"
        ) from exc

    if candidate.get("schema_version") in (2, 3, 4):
        release = validate_release_inventory_document(
            authorization_payload,
            inventory_sha256=inventory_digest,
            key_id=receipt["key_id"],
            installation_id=configuration.installation_id,
            transaction_id=transaction_id,
            expected_operation=expected_operation,
            expected_target=expected_target,
        )
        release = dict(release)
        release["payload_sha256"] = inventory_digest
        release["runtime_manifest_sha256"] = hashlib.sha256(
            manifest
        ).hexdigest()
        release["installation_id"] = configuration.installation_id
        is_durable = candidate.get("schema_version") == 4
        release["release_authorization_id"] = (
            release["transaction_id"] if is_durable else ""
        )
        release["transaction_id"] = transaction_id
        release["durable"] = is_durable
        release.setdefault("operation", "")
        release.setdefault("canonical_target", "")
        release.setdefault("issued_at", 0)
        if is_durable or release.get("expires_at") is None:
            release["expires_at"] = 0
    else:
        if expected_operation is not None:
            raise MsiAuthorizationError(
                "Lifecycle authorization requires a scoped release inventory"
            )
        release = validate_release_document(
            authorization_payload,
            payload_sha256=inventory_digest,
            manifest_sha256=hashlib.sha256(manifest).hexdigest(),
            key_id=receipt["key_id"],
            installation_id=configuration.installation_id,
            transaction_id=transaction_id,
        )

    release.setdefault("operation", "")
    release.setdefault("canonical_target", "")
    release.setdefault("issued_at", 0)
    release.setdefault("expires_at", 0)
    release.setdefault("durable", False)
    release.setdefault("release_authorization_id", "")

    evidence = VerifiedReleaseEvidence(
        release_id=release["release_id"],
        installation_id=configuration.installation_id,
        network=configuration.network.name,
        transaction_id=transaction_id,
        inventory_sha256=inventory_digest,
        runtime_manifest=manifest,
        runtime_manifest_sha256=hashlib.sha256(manifest).hexdigest(),
        signature_sha256=signature_digest,
        key_id=receipt["key_id"],
        file_count=count,
        operation=release["operation"],
        canonical_target=release["canonical_target"],
        issued_at=release["issued_at"],
        expires_at=release["expires_at"],
        durable=bool(release["durable"]),
        release_authorization_id=release["release_authorization_id"],
        _verification_nonce=secrets.token_hex(32),
    )
    nonce = evidence._verification_nonce
    _VERIFIED_RELEASE_REGISTRY[nonce] = (
        evidence,
        _release_fingerprint(evidence),
    )
    return evidence


def issue_verified_msi_receipt(
    *,
    verified_release_evidence,
    transaction_id: str,
    installation_id: str,
    payload_sha256: str,
):
    from installer.hybrid_msi_transaction import (
        VerifiedMsiAuthorizationReceipt,
    )

    return VerifiedMsiAuthorizationReceipt.issue_verified(
        transaction_id=transaction_id,
        installation_id=installation_id,
        payload_sha256=payload_sha256,
        signature_sha256=(
            verified_release_evidence.signature_sha256
            if type(verified_release_evidence)
            is VerifiedReleaseEvidence
            else ""
        ),
        verified_release_evidence=verified_release_evidence,
    )
