"""Strict, signed authorization contract for a committed hybrid install."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import subprocess
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from pathlib import PureWindowsPath
from typing import Protocol

from config.hybrid_runtime import HybridRuntimeConfiguration
from miner.windows_hybrid_verification import HybridPreStartEvidence


_MAX_AUTHORIZATION_BYTES = 64 * 1024
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,128}")
_FIELDS_V1 = frozenset(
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
        "core_process_path",
        "core_process_size",
        "core_process_sha256",
        "core_process_command_sha256",
        "signing_key_id",
        "signature_algorithm",
        "signature",
    }
)
_FIELDS_V2 = _FIELDS_V1 | {"provisioning_evidence"}


class HybridAuthorizationError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class HybridInstallationAuthorization:
    schema_version: int
    authorization_id: str
    installation_id: str
    network: str
    genesis: str
    binary_root: str
    data_root: str
    descriptor_sha256: str
    descriptor_volume_serial: int
    descriptor_file_id: str
    runtime_manifest_sha256: str
    approved_peers_sha256: str
    core_service: str
    core_service_sid: str
    core_service_command_sha256: str
    miner_service: str
    miner_service_sid: str
    miner_service_command_sha256: str
    core_process_path: str
    core_process_size: int
    core_process_sha256: str
    core_process_command_sha256: str
    signing_key_id: str
    signature_algorithm: str
    signature: bytes = field(repr=False)
    canonical_payload: bytes = field(repr=False)
    payload_sha256: str
    provisioning_evidence: dict | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class TrustedSignatureReceipt:
    key_id: str
    algorithm: str
    payload_sha256: str
    signature_sha256: str


class HybridSignatureTrustBoundary(Protocol):
    def verify_signature(
        self,
        payload: bytes,
        *,
        key_id: str,
        algorithm: str,
        signature: bytes,
    ) -> TrustedSignatureReceipt: ...


@dataclass(frozen=True, slots=True)
class VerifiedHybridInstallationAuthorization:
    authorization: HybridInstallationAuthorization
    pre_start_binding_sha256: str
    _verification_token: object = field(repr=False, compare=False)


class HybridAuthorizationPersistenceError(HybridAuthorizationError):
    pass


@dataclass(frozen=True, slots=True)
class HybridAuthorizationCommitReceipt:
    path: str
    payload_sha256: str
    state: str


class HybridAuthorizationStore:
    """Installer-side atomic persistence for a runtime-verified authorization."""

    _SCHEMA_MAGIC = "VAQYRON-HYBRID-AUTHORIZATION"

    def __init__(self, storage_path: str | Path):
        path = Path(storage_path)
        if (
            type(storage_path) not in (str, Path)
            or not path.is_absolute()
            or path.suffix.casefold() != ".json"
        ):
            raise HybridAuthorizationPersistenceError(
                "hybrid authorization storage path is invalid"
            )
        self._path = path

    @property
    def path(self) -> str:
        return str(self._path)

    def commit_verified(
        self,
        evidence: VerifiedHybridInstallationAuthorization,
    ) -> HybridAuthorizationCommitReceipt:
        if type(evidence) is not VerifiedHybridInstallationAuthorization:
            raise HybridAuthorizationPersistenceError(
                "only a verified hybrid authorization may be committed"
            )
        authorization = evidence.authorization
        document = {
            "schema_magic": self._SCHEMA_MAGIC,
            "authorization": {
                key: (
                    base64.b64encode(getattr(authorization, "signature")).decode("ascii")
                    if key == "signature"
                    else getattr(authorization, key)
                )
                for key in (
                    _FIELDS_V2
                    if authorization.schema_version == 2
                    else _FIELDS_V1
                )
                if key != "signature"
            },
            "signature": base64.b64encode(authorization.signature).decode("ascii"),
        }
        payload = json.dumps(
            document,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
        self._atomic_write(payload)
        return HybridAuthorizationCommitReceipt(
            path=str(self._path),
            payload_sha256=hashlib.sha256(payload).hexdigest(),
            state="committed",
        )

    def load_and_verify(
        self,
        verifier: "HybridInstallationAuthorizationVerifier",
        configuration: HybridRuntimeConfiguration,
        pre_start: HybridPreStartEvidence,
    ) -> VerifiedHybridInstallationAuthorization:
        if (
            type(configuration) is not HybridRuntimeConfiguration
            or type(pre_start) is not HybridPreStartEvidence
        ):
            raise HybridAuthorizationPersistenceError(
                "Invalid authorization reading context"
            )

        native = pre_start.provenance == "win32"

        if pre_start.provenance not in ("win32", "fixture"):
            raise HybridAuthorizationPersistenceError(
                "Unknown authorization evidence provenance"
            )

        def read_protected():
            from installer.hybrid_runtime_journal import (
                _verify_snapshot,
            )

            parent = str(policy["parent"])

            parent_snapshot = _verify_snapshot(
                api.inspect_path(parent),
                parent,
                policy["parent_descriptor"],
                directory=True,
            )

            snapshot = _verify_snapshot(
                api.inspect_path(
                    target,
                    read_content=True,
                    max_bytes=policy["max_bytes"],
                ),
                target,
                policy["descriptor"],
                directory=False,
            )

            if (
                type(snapshot.content) is not bytes
                or type(snapshot.size) is not int
                or not 1 <= snapshot.size <= policy["max_bytes"]
                or snapshot.size != len(snapshot.content)
                or snapshot.identity != expected.identity
                or snapshot.size != expected.size
                or snapshot.sha256 != expected.sha256
                or snapshot.sha256 != pre_start.authorization_sha256
                or hashlib.sha256(snapshot.content).hexdigest()
                != snapshot.sha256
            ):
                raise HybridAuthorizationPersistenceError(
                    "Protected authorization evidence changed"
                )

            if _verify_snapshot(
                api.inspect_path(parent),
                parent,
                policy["parent_descriptor"],
                directory=True,
            ) != parent_snapshot:
                raise HybridAuthorizationPersistenceError(
                    "Authorization parent changed"
                )

            return parent_snapshot, snapshot

        try:
            if native:
                from installer.hybrid_config_record_policy import (
                    build_config_record_plan,
                )
                from installer.hybrid_trusted_roots import (
                    verify_windows_roots,
                )
                from miner.windows_hybrid_verification import (
                    Win32HybridVerificationApi,
                    NativePathSnapshot,
                )

                verify_windows_roots(
                    configuration.program_files_root,
                    configuration.program_data_root,
                )

                target = str(
                    configuration.storage.config_root
                    / "hybrid-installation-authorization.json"
                )

                if _normalized_path(str(self._path)) != _normalized_path(target):
                    raise HybridAuthorizationPersistenceError(
                        "Noncanonical authorization storage path"
                    )

                policy = build_config_record_plan(configuration)[target]

                matches = [
                    item for item in pre_start.verified_paths
                    if _normalized_path(item.path) == _normalized_path(target)
                ]

                if (
                    len(matches) != 1
                    or type(matches[0]) is not NativePathSnapshot
                ):
                    raise HybridAuthorizationPersistenceError(
                        "Unique authorization snapshot required"
                    )

                expected = matches[0]

                if (
                    expected.owner_sid != "S-1-5-18"
                    or expected.security_descriptor != policy["descriptor"]
                    or expected.sha256 != pre_start.authorization_sha256
                ):
                    raise HybridAuthorizationPersistenceError(
                        "Invalid pre-start authorization evidence"
                    )

                api = Win32HybridVerificationApi()
                before = read_protected()
                raw = before[1].content

            else:
                with self._path.open("rb") as stream:
                    raw = stream.read(_MAX_AUTHORIZATION_BYTES + 1)

            if not 1 <= len(raw) <= _MAX_AUTHORIZATION_BYTES:
                raise HybridAuthorizationPersistenceError(
                    "Committed authorization size is invalid"
                )

            envelope = json.loads(
                raw.decode("ascii" if native else "utf-8"),
                object_pairs_hook=_reject_duplicate_keys,
            )

            authorization_fields = (
                envelope.get("authorization")
                if type(envelope) is dict
                else None
            )
            schema_version = (
                authorization_fields.get("schema_version")
                if type(authorization_fields) is dict
                else None
            )
            signed_fields = (
                _FIELDS_V1
                if schema_version == 1
                else _FIELDS_V2
            )
            if (
                type(envelope) is not dict
                or set(envelope) != {
                    "schema_magic", "authorization", "signature"
                }
                or envelope["schema_magic"] != self._SCHEMA_MAGIC
                or type(envelope["authorization"]) is not dict
                or set(envelope["authorization"])
                != signed_fields - {"signature"}
            ):
                raise HybridAuthorizationPersistenceError(
                    "Committed authorization envelope is invalid"
                )

            if native and json.dumps(
                envelope,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            ).encode("ascii") != raw:
                raise HybridAuthorizationPersistenceError(
                    "Noncanonical protected authorization envelope"
                )

            document = dict(envelope["authorization"])
            document["signature"] = envelope["signature"]

            payload = json.dumps(
                document,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            ).encode("ascii")

            verified = verifier.verify(
                payload, configuration, pre_start
            )

            if native and read_protected() != before:
                raise HybridAuthorizationPersistenceError(
                    "Authorization changed during verification"
                )

            return verified

        except HybridAuthorizationPersistenceError:
            raise
        except (RuntimeError, OSError, ValueError, TypeError) as exc:
            raise HybridAuthorizationPersistenceError(
                "Committed authorization verification failed"
            ) from exc

    def _atomic_write(self, payload: bytes) -> None:
        parent = self._path.parent
        parent.mkdir(parents=True, exist_ok=True)
        if len(payload) > _MAX_AUTHORIZATION_BYTES:
            raise HybridAuthorizationPersistenceError(
                "hybrid authorization envelope is oversized"
            )
        descriptor = None
        temporary = None
        try:
            descriptor, temporary = tempfile.mkstemp(
                prefix=self._path.name + ".",
                suffix=".pending",
                dir=str(parent),
            )
            with os.fdopen(descriptor, "wb", closefd=True) as stream:
                descriptor = None
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, 0o600)
            os.replace(temporary, self._path)
            temporary = None
        except (OSError, ValueError) as exc:
            raise HybridAuthorizationPersistenceError(
                "atomic hybrid authorization commit failed"
            ) from exc
        finally:
            if descriptor is not None:
                os.close(descriptor)
            if temporary is not None:
                try:
                    os.unlink(temporary)
                except FileNotFoundError:
                    pass


def _normalized_path(value: str) -> str:
    return PureWindowsPath(value).as_posix().casefold()


def approved_peers_sha256(peers: tuple[str, ...]) -> str:
    if type(peers) is not tuple or not peers:
        raise HybridAuthorizationError(
            "approved TESTNET peers are missing"
        )
    payload = json.dumps(
        list(peers),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise HybridAuthorizationError(
                "duplicate hybrid authorization field"
            )
        result[key] = value
    return result


def _parse(payload: bytes) -> HybridInstallationAuthorization:
    if type(payload) is not bytes or not 1 <= len(payload) <= _MAX_AUTHORIZATION_BYTES:
        raise HybridAuthorizationError("hybrid authorization size is invalid")
    try:
        document = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
        )
    except HybridAuthorizationError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HybridAuthorizationError(
            "hybrid authorization JSON is invalid"
        ) from exc
    if type(document) is not dict:
        raise HybridAuthorizationError(
            "hybrid authorization schema is not exact"
        )
    schema_version = document.get("schema_version")
    fields = _FIELDS_V1 if schema_version == 1 else _FIELDS_V2
    if set(document) != fields:
        raise HybridAuthorizationError(
            "hybrid authorization schema is not exact"
        )
    integer_fields = (
        "schema_version",
        "descriptor_volume_serial",
        "core_process_size",
    )
    if any(type(document[name]) is not int for name in integer_fields):
        raise HybridAuthorizationError(
            "hybrid authorization integer fields are invalid"
        )
    string_fields = fields - set(integer_fields) - {
        "signature",
        "provisioning_evidence",
    }
    if any(type(document[name]) is not str for name in string_fields):
        raise HybridAuthorizationError(
            "hybrid authorization string fields are invalid"
        )
    if (
        type(document["schema_version"]) is not int
        or document["schema_version"] not in (1, 2)
        or document["descriptor_volume_serial"] < 0
        or document["core_process_size"] <= 0
        or any(
            _ID_RE.fullmatch(document[name]) is None
            for name in (
                "authorization_id",
                "installation_id",
                "signing_key_id",
            )
        )
        or any(
            _SHA256_RE.fullmatch(document[name]) is None
            for name in (
                "descriptor_sha256",
                "runtime_manifest_sha256",
                "approved_peers_sha256",
                "core_service_command_sha256",
                "miner_service_command_sha256",
                "core_process_sha256",
                "core_process_command_sha256",
            )
        )
        or re.fullmatch(r"[0-9a-f]{32}", document["descriptor_file_id"]) is None
        or document["signature_algorithm"] != "ECDSA-P256-SHA256"
        or type(document["signature"]) is not str
        or (
            schema_version == 2
            and type(document["provisioning_evidence"]) is not dict
        )
    ):
        raise HybridAuthorizationError(
            "hybrid authorization field values are invalid"
        )
    try:
        signature = base64.b64decode(document["signature"], validate=True)
    except (ValueError, TypeError) as exc:
        raise HybridAuthorizationError(
            "hybrid authorization signature encoding is invalid"
        ) from exc
    if not 64 <= len(signature) <= 144:
        raise HybridAuthorizationError(
            "hybrid authorization signature size is invalid"
        )
    signed_document = {
        key: document[key]
        for key in fields - {"signature"}
    }
    canonical_payload = json.dumps(
        signed_document,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")
    return HybridInstallationAuthorization(
        **{
            key: value
            for key, value in document.items()
            if key not in {"signature"}
        },
        signature=signature,
        canonical_payload=canonical_payload,
        payload_sha256=hashlib.sha256(canonical_payload).hexdigest(),
    )


class HybridInstallationAuthorizationVerifier:
    def __init__(self, trust_boundary: HybridSignatureTrustBoundary):
        if not callable(getattr(trust_boundary, "verify_signature", None)):
            raise HybridAuthorizationError(
                "hybrid authorization signature trust boundary is unavailable"
            )
        self._trust_boundary = trust_boundary
        self._verification_token = object()

    def verify(
        self,
        payload: bytes,
        configuration: HybridRuntimeConfiguration,
        pre_start: HybridPreStartEvidence,
    ) -> VerifiedHybridInstallationAuthorization:
        if (
            type(configuration) is not HybridRuntimeConfiguration
            or type(pre_start) is not HybridPreStartEvidence
            or pre_start.installation_id != configuration.installation_id
            or pre_start.network != configuration.network.name
        ):
            raise HybridAuthorizationError(
                "hybrid authorization inputs are not bound to pre-start evidence"
            )
        authorization = _parse(payload)
        if not self._matches(authorization, configuration, pre_start):
            raise HybridAuthorizationError(
                "hybrid authorization does not bind the verified installation"
            )
        receipt = self._trust_boundary.verify_signature(
            authorization.canonical_payload,
            key_id=authorization.signing_key_id,
            algorithm=authorization.signature_algorithm,
            signature=authorization.signature,
        )
        if (
            type(receipt) is not TrustedSignatureReceipt
            or receipt.key_id != authorization.signing_key_id
            or receipt.algorithm != authorization.signature_algorithm
            or receipt.payload_sha256 != authorization.payload_sha256
            or receipt.signature_sha256
            != hashlib.sha256(authorization.signature).hexdigest()
        ):
            raise HybridAuthorizationError(
                "hybrid authorization signature evidence is invalid"
            )
        return VerifiedHybridInstallationAuthorization(
            authorization=authorization,
            pre_start_binding_sha256=pre_start.binding_sha256,
            _verification_token=self._verification_token,
        )

    def require_verified(
        self,
        evidence: VerifiedHybridInstallationAuthorization,
        configuration: HybridRuntimeConfiguration,
        pre_start: HybridPreStartEvidence,
    ) -> HybridInstallationAuthorization:
        if (
            type(evidence) is not VerifiedHybridInstallationAuthorization
            or evidence._verification_token is not self._verification_token
            or type(configuration) is not HybridRuntimeConfiguration
            or type(pre_start) is not HybridPreStartEvidence
            or evidence.pre_start_binding_sha256 != pre_start.binding_sha256
            or not self._matches(
                evidence.authorization,
                configuration,
                pre_start,
            )
        ):
            raise HybridAuthorizationError(
                "verified hybrid installation authorization is required"
            )
        return evidence.authorization

    @staticmethod
    def _matches(
        authorization: HybridInstallationAuthorization,
        configuration: HybridRuntimeConfiguration,
        pre_start: HybridPreStartEvidence,
    ) -> bool:
        service_configurations = {
            item.service_name: item
            for item in pre_start.service_configurations
        }
        if pre_start.role not in (None, "core", "miner"):
            return False
        core_service = service_configurations.get(
            configuration.services.core_service
        )
        miner_service = service_configurations.get(
            configuration.services.miner_service
        )
        if pre_start.role == "core":
            miner_service = None
        elif pre_start.role == "miner":
            core_service = None
        core_path = str(
            configuration.resources["core_bin"] / "bitcoind.exe"
        )
        core_arguments = (
            "-conf="
            + str(configuration.resources["core_config"] / "vaqyron.conf"),
            "-datadir=" + str(configuration.resources["core_data"]),
            configuration.core_connect_argument,
        )
        core_command = subprocess.list2cmdline(
            [core_path, *core_arguments]
        ).encode("utf-8")
        core_image = next(
            (
                item
                for item in pre_start.verified_paths
                if _normalized_path(item.path) == _normalized_path(core_path)
            ),
            None,
        )
        if (
            authorization.schema_version == 1
            and pre_start.role is not None
        ):
            return False
        if authorization.schema_version == 2:
            from miner.windows_hybrid_verification import (
                HybridVerificationError,
                _verify_provisioning_evidence,
            )

            try:
                _verify_provisioning_evidence(
                    authorization.provisioning_evidence,
                    configuration,
                    dict(pre_start.runtime_manifest_files),
                    pre_start.verified_paths,
                    role=pre_start.role,
                )
            except (HybridVerificationError, TypeError, ValueError):
                return False
        if pre_start.role == "miner":
            core_manifest_digest = dict(
                pre_start.runtime_manifest_files
            ).get("core-bin/bitcoind.exe")
            core_image_matches = (
                core_manifest_digest is not None
                and authorization.core_process_sha256
                == core_manifest_digest
            )
        else:
            core_image_matches = (
                core_image is not None
                and authorization.core_process_size == core_image.size
                and authorization.core_process_sha256 == core_image.sha256
            )
        return (
            authorization.schema_version in (1, 2)
            and authorization.authorization_id == pre_start.authorization_id
            and authorization.installation_id
            == configuration.installation_id
            and authorization.network == configuration.network.name
            and authorization.genesis == configuration.network.genesis_hash
            and _normalized_path(authorization.binary_root)
            == _normalized_path(str(configuration.storage.binaries))
            and _normalized_path(authorization.data_root)
            == _normalized_path(str(configuration.storage.data_root))
            and authorization.descriptor_sha256
            == pre_start.descriptor_sha256
            and authorization.descriptor_volume_serial
            == pre_start.descriptor_identity[0]
            and authorization.descriptor_file_id
            == pre_start.descriptor_identity[1]
            and authorization.runtime_manifest_sha256
            == pre_start.runtime_manifest_sha256
            and authorization.approved_peers_sha256
            == approved_peers_sha256(configuration.approved_peers)
            and authorization.core_service
            == configuration.services.core_service
            and authorization.core_service_sid
            == configuration.core_service_sid
            and authorization.miner_service
            == configuration.services.miner_service
            and authorization.miner_service_sid
            == configuration.miner_service_sid
            and (pre_start.role == "miner" or core_service is not None)
            and (pre_start.role == "core" or miner_service is not None)
            and (
                core_service is None
                or authorization.core_service_command_sha256
                == hashlib.sha256(
                    core_service.command_line.encode("utf-8")
                ).hexdigest()
            )
            and (
                miner_service is None
                or authorization.miner_service_command_sha256
                == hashlib.sha256(
                    miner_service.command_line.encode("utf-8")
                ).hexdigest()
            )
            and _normalized_path(authorization.core_process_path)
            == _normalized_path(core_path)
            and core_image_matches
            and authorization.core_process_command_sha256
            == hashlib.sha256(core_command).hexdigest()
        )
