"""Offline transaction and interrupted-install recovery contract for the HYBRID MSI."""

from __future__ import annotations

import hashlib
import threading
from contextlib import contextmanager
import json
import os
import re
import stat
import tempfile
import secrets
import time
import base64
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path, PureWindowsPath


class MsiTransactionError(RuntimeError):
    pass


VAQYRON_TESTNET_MSI_UPGRADE_CODE = "{4C7F26E1-1766-4B71-AE5B-6DE776C1AFB7}"
_MSI_ERROR_SUCCESS = 0
_MSI_ERROR_NO_MORE_ITEMS = 259
_SCM_MANAGER_CONNECT = 0x0001
_SCM_SERVICE_QUERY_STATUS = 0x0004
_SCM_SERVICE_STOPPED = 1
_SCM_ERROR_SERVICE_DOES_NOT_EXIST = 1060


def _query_active_msi_related_products(
    upgrade_code: str = VAQYRON_TESTNET_MSI_UPGRADE_CODE,
) -> tuple[str, ...]:
    """Query Windows Installer for any actively installed product sharing UpgradeCode."""
    if os.name != "nt":
        raise MsiTransactionError(
            "Windows Installer state verification is required for durable reinstall"
        )
    import ctypes
    from ctypes import wintypes

    try:
        msi = ctypes.WinDLL("msi")
        msi.MsiEnumRelatedProductsW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.LPWSTR,
        ]
        msi.MsiEnumRelatedProductsW.restype = wintypes.UINT
    except OSError as exc:
        raise MsiTransactionError(
            "Unable to load Windows Installer API for durable reinstall check"
        ) from exc

    products: list[str] = []
    index = 0
    while True:
        buf = ctypes.create_unicode_buffer(39)
        rc = int(msi.MsiEnumRelatedProductsW(upgrade_code, 0, index, buf))
        if rc == _MSI_ERROR_NO_MORE_ITEMS:
            return tuple(products)
        if rc == _MSI_ERROR_SUCCESS:
            products.append(buf.value)
            index += 1
            if index > 64:
                raise MsiTransactionError(
                    "Excessive related MSI products encountered"
                )
            continue
        raise MsiTransactionError(
            f"Unable to verify MSI uninstall state (code={rc})"
        )


def _query_windows_service_running_states(
    service_names: tuple[str, ...],
) -> dict[str, int | None]:
    """Query Windows SCM for each service's current state (None if absent)."""
    if os.name != "nt":
        raise MsiTransactionError(
            "Windows SCM verification is required for durable reinstall"
        )
    import ctypes
    from ctypes import wintypes

    class _SERVICE_STATUS(ctypes.Structure):
        _fields_ = [
            ("dwServiceType", wintypes.DWORD),
            ("dwCurrentState", wintypes.DWORD),
            ("dwControlsAccepted", wintypes.DWORD),
            ("dwWin32ExitCode", wintypes.DWORD),
            ("dwServiceSpecificExitCode", wintypes.DWORD),
            ("dwCheckPoint", wintypes.DWORD),
            ("dwWaitHint", wintypes.DWORD),
        ]

    try:
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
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
        advapi32.QueryServiceStatus.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_SERVICE_STATUS),
        ]
        advapi32.QueryServiceStatus.restype = wintypes.BOOL
        advapi32.CloseServiceHandle.argtypes = [wintypes.HANDLE]
        advapi32.CloseServiceHandle.restype = wintypes.BOOL
    except OSError as exc:
        raise MsiTransactionError(
            "Unable to load Windows SCM API for durable reinstall check"
        ) from exc

    scm = advapi32.OpenSCManagerW(None, None, _SCM_MANAGER_CONNECT)
    if not scm:
        err = ctypes.get_last_error()
        raise MsiTransactionError(
            f"Unable to open Windows SCM for durable reinstall check (err={err})"
        )
    states: dict[str, int | None] = {}
    try:
        for name in service_names:
            svc = advapi32.OpenServiceW(scm, name, _SCM_SERVICE_QUERY_STATUS)
            if not svc:
                err = ctypes.get_last_error()
                if err == _SCM_ERROR_SERVICE_DOES_NOT_EXIST:
                    states[name] = None
                    continue
                raise MsiTransactionError(
                    f"Unable to query Windows service {name!r} (err={err})"
                )
            try:
                status = _SERVICE_STATUS()
                if not advapi32.QueryServiceStatus(svc, ctypes.byref(status)):
                    err = ctypes.get_last_error()
                    raise MsiTransactionError(
                        f"Unable to read status for Windows service {name!r} (err={err})"
                    )
                states[name] = int(status.dwCurrentState)
            finally:
                advapi32.CloseServiceHandle(svc)
    finally:
        advapi32.CloseServiceHandle(scm)
    return states


def verify_predecessor_uninstalled_for_durable_reinstall(
    configuration=None,
) -> None:
    """Verify no active VAQYRON TESTNET MSI product or running service exists.

    Fail closed on any active product registration, active/running service, or
    Win32 query failure so an active installation can never be overwritten or
    downgraded through the durable provision path.
    """
    active_products = _query_active_msi_related_products(
        VAQYRON_TESTNET_MSI_UPGRADE_CODE
    )
    if active_products:
        raise MsiTransactionError(
            "Active MSI installation detected; durable reinstall requires "
            "verified uninstall or upgrade"
        )

    service_names = ("VAQYRON-Testnet-Core", "VAQYRON-Testnet-Miner")
    if configuration is not None:
        services_cfg = getattr(configuration, "services", None)
        core_name = getattr(services_cfg, "core_service_name", None)
        miner_name = getattr(services_cfg, "miner_service_name", None)
        if core_name and miner_name:
            service_names = (str(core_name), str(miner_name))

    states = _query_windows_service_running_states(service_names)
    for name, state in states.items():
        if state is not None and state != _SCM_SERVICE_STOPPED:
            raise MsiTransactionError(
                f"Active VAQYRON service detected ({name}, state={state}); "
                "durable reinstall rejected"
            )


class MsiTransactionState(str, Enum):
    PENDING = "pending"
    INTERRUPTED = "interrupted"
    COMMITTED = "committed"
    ROLLED_BACK = "rolled_back"


@dataclass(frozen=True, slots=True)
class VerifiedRollbackRestoration:
    transaction_id: str
    installation_id: str
    payload_sha256: str
    restoration_sha256: str
    wallet_preserved: bool = True
    persistent_data_preserved: bool = True
    postconditions_verified: bool = False
    rollback_complete: bool = False
    restored_resources: tuple = field(default_factory=tuple)
    postcondition_digest: str = ""
    failed_step: str = ""
    _verification_nonce: str = field(
        default="",
        repr=False,
        compare=False,
    )

    def __post_init__(self) -> None:
        if (
            type(self.transaction_id) is not str
            or _ID_RE.fullmatch(self.transaction_id) is None
            or type(self.installation_id) is not str
            or _ID_RE.fullmatch(self.installation_id) is None
            or type(self.payload_sha256) is not str
            or _SHA_RE.fullmatch(self.payload_sha256) is None
            or type(self.restoration_sha256) is not str
            or _SHA_RE.fullmatch(self.restoration_sha256) is None
            or type(self.wallet_preserved) is not bool
            or type(self.persistent_data_preserved) is not bool
            or type(self.postconditions_verified) is not bool
            or type(self.rollback_complete) is not bool
            or type(self.restored_resources) is not tuple
            or type(self.postcondition_digest) is not str
            or (
                self.postcondition_digest
                and not _SHA_RE.fullmatch(self.postcondition_digest)
            )
            or type(self.failed_step) is not str
            or type(self._verification_nonce) is not str
            or (
                self._verification_nonce
                and re.fullmatch(r"[0-9a-f]{64}", self._verification_nonce)
                is None
            )
        ):
            raise MsiTransactionError(
                "Invalid verified rollback restoration evidence"
            )


_MAX_TRANSACTION_JOURNAL_BYTES = 16 * 1024
_MAX_RESOURCE_HISTORY_BYTES = 8 * 1024 * 1024
_VERIFIED_RECEIPT_REGISTRY = {}
_RECEIPT_OPERATION_REGISTRY = {}
_USED_RELEASE_EVIDENCE_NONCES = set()
_VERIFIED_ROLLBACK_REGISTRY = {}


def _rollback_restoration_fingerprint(evidence):
    return hashlib.sha256("\0".join((
        evidence.transaction_id,
        evidence.installation_id,
        evidence.payload_sha256,
        evidence.restoration_sha256,
        str(evidence.wallet_preserved),
        str(evidence.persistent_data_preserved),
        str(evidence.postconditions_verified),
        str(evidence.rollback_complete),
        "|".join(evidence.restored_resources),
        evidence.postcondition_digest,
        evidence.failed_step,
        evidence._verification_nonce,
    )).encode("utf-8")).hexdigest()


def _register_verified_rollback_restoration(evidence):
    if (
        type(evidence) is not VerifiedRollbackRestoration
        or not evidence.postconditions_verified
        or not evidence.rollback_complete
        or not evidence.wallet_preserved
        or not evidence.persistent_data_preserved
        or evidence._verification_nonce
    ):
        raise MsiTransactionError(
            "Completed rollback postconditions are required"
        )
    nonce = secrets.token_hex(32)
    object.__setattr__(evidence, "_verification_nonce", nonce)
    _VERIFIED_ROLLBACK_REGISTRY[nonce] = (
        evidence,
        _rollback_restoration_fingerprint(evidence),
    )
    return evidence


def require_verified_msi_receipt(receipt):
    if type(receipt) is not VerifiedMsiAuthorizationReceipt:
        raise MsiTransactionError("Verified MSI authorization receipt required")
    nonce = getattr(receipt, "_verification_nonce", "")
    registered = _VERIFIED_RECEIPT_REGISTRY.get(nonce)
    parts = [
        receipt.transaction_id,
        receipt.installation_id,
        receipt.payload_sha256,
        receipt.signature_sha256,
        receipt.network,
        receipt.release_id,
        receipt.operation,
        receipt.canonical_target.casefold(),
        str(receipt.issued_at),
        str(receipt.expires_at),
    ]
    if receipt.durable:
        parts.append("durable:1")
    material = "\0".join(parts)
    if (
        registered is None
        or registered[0] is not receipt
        or registered[1] != hashlib.sha256(material.encode("utf-8")).hexdigest()
    ):
        raise MsiTransactionError(
            "MSI authorization receipt was not cryptographically verified"
        )
    if receipt.durable:
        if (
            receipt.network != "testnet"
            or receipt.operation not in {"provision", "upgrade", "rollback"}
            or receipt.expires_at != 0
            or receipt.issued_at <= 0
            or receipt.issued_at > int(time.time())
            or not receipt.canonical_target
        ):
            raise MsiTransactionError(
                "Durable MSI authorization receipt scope is invalid"
            )
    else:
        if receipt.expires_at and receipt.expires_at <= int(time.time()):
            raise MsiTransactionError("MSI authorization receipt has expired")
        if (
            receipt.issued_at > int(time.time())
            or receipt.operation not in {
                "provision", "repair", "upgrade", "rollback", "uninstall",
            }
            or not receipt.canonical_target
        ):
            raise MsiTransactionError(
                "MSI authorization receipt scope is invalid"
            )
    return receipt


def bind_verified_msi_operation(
    receipt,
    *,
    network,
    installation_id,
    transaction_id,
    operation,
    canonical_target,
):
    require_verified_msi_receipt(receipt)
    if (
        receipt.network != network
        or receipt.installation_id != installation_id
        or receipt.transaction_id != transaction_id
        or type(operation) is not str
        or operation not in {
            "provision", "repair", "upgrade", "rollback", "uninstall",
        }
        or type(canonical_target) is not str
        or receipt.operation != operation
        or receipt.canonical_target.casefold()
        != canonical_target.casefold()
        or (
            receipt.durable
            and (
                receipt.operation not in {"provision", "upgrade", "rollback"}
                or receipt.expires_at != 0
                or receipt.issued_at > int(time.time())
            )
        )
        or (
            not receipt.durable
            and (
                not receipt.expires_at
                or receipt.expires_at <= int(time.time())
            )
        )
    ):
        raise MsiTransactionError(
            "Verified MSI receipt operation binding mismatch"
        )
    digest = hashlib.sha256(
        "\0".join((
            network,
            installation_id,
            transaction_id,
            operation,
            canonical_target.casefold(),
        )).encode("utf-8")
    ).hexdigest()
    nonce = getattr(receipt, "_verification_nonce", "")
    _RECEIPT_OPERATION_REGISTRY[nonce] = digest
    return digest


def require_verified_directory_scope(
    receipt,
    *,
    network,
    program_files_root,
    program_data_root,
    target,
    operation,
):
    from installer.hybrid_trusted_roots import verify_windows_roots
    from installer.hybrid_directory_plan import build_complete_directory_plan
    from config.hybrid_runtime import build_hybrid_runtime_configuration

    require_verified_msi_receipt(receipt)

    if network != "testnet" or receipt.network != network:
        raise MsiTransactionError("Network authorization mismatch")

    pf, pd = verify_windows_roots(
        program_files_root, program_data_root
    )

    configuration = build_hybrid_runtime_configuration(
        network,
        program_files_root=pf,
        program_data_root=pd,
    )

    state_root = str(configuration.storage.data_root / "state")

    if receipt.installation_id != configuration.installation_id:
        raise MsiTransactionError("Installation identity mismatch")

    if (
        receipt.operation not in {"provision", "repair", "upgrade"}
        and not (
            receipt.operation == "rollback"
            and operation == "journal"
        )
    ):
        raise MsiTransactionError("Directory operation not authorized")

    require_verified_msi_operation(
        receipt,
        network=network,
        installation_id=configuration.installation_id,
        transaction_id=receipt.transaction_id,
        operation=receipt.operation,
        canonical_target=state_root,
    )

    if type(target) is not str or target != str(PureWindowsPath(target)):
        raise MsiTransactionError("Noncanonical directory target")

    if ".." in PureWindowsPath(target).parts:
        raise MsiTransactionError("Invalid directory traversal")

    if operation == "journal":
        if target != state_root:
            raise MsiTransactionError("Invalid journal target")
    elif operation == "directory":
        allowed = {
            path for _, path, _ in
            build_complete_directory_plan(network, pf, pd)
        }
        if target not in allowed:
            raise MsiTransactionError("Directory outside approved plan")
    else:
        raise MsiTransactionError("Unsupported directory operation")

    return receipt


def require_verified_msi_operation(
    receipt,
    *,
    network,
    installation_id,
    transaction_id,
    operation,
    canonical_target,
):
    require_verified_msi_receipt(receipt)
    digest = hashlib.sha256(
        "\0".join((
            network,
            installation_id,
            transaction_id,
            operation,
            canonical_target.casefold(),
        )).encode("utf-8")
    ).hexdigest()
    nonce = getattr(receipt, "_verification_nonce", "")
    if _RECEIPT_OPERATION_REGISTRY.get(nonce) != digest:
        raise MsiTransactionError(
            "Verified MSI receipt has no exact operation binding"
        )
    if (
        receipt.operation != operation
        or receipt.canonical_target.casefold()
        != canonical_target.casefold()
        or (
            receipt.durable
            and (
                receipt.operation not in {"provision", "upgrade", "rollback"}
                or receipt.expires_at != 0
                or receipt.issued_at > int(time.time())
            )
        )
        or (
            not receipt.durable
            and (
                not receipt.expires_at
                or receipt.expires_at <= int(time.time())
            )
        )
    ):
        raise MsiTransactionError(
            "Verified MSI receipt scope or expiry mismatch"
        )


@dataclass(frozen=True, slots=True)
class VerifiedMsiAuthorizationReceipt:
    transaction_id: str
    installation_id: str
    payload_sha256: str
    signature_sha256: str
    network: str = "testnet"
    release_id: str = ""
    operation: str = ""
    canonical_target: str = ""
    issued_at: int = 0
    expires_at: int = 0
    durable: bool = False
    _verification_nonce: str = field(
        default="",
        repr=False,
        compare=False,
    )

    @classmethod
    def issue_verified(
        cls,
        *,
        transaction_id: str,
        installation_id: str,
        payload_sha256: str,
        signature_sha256: str,
        verified_release_evidence,
        network: str = "testnet",
        release_id: str | None = None,
    ):
        from installer.hybrid_msi_authorization import (
            VerifiedReleaseEvidence,
            require_verified_release,
        )

        if (
            type(verified_release_evidence)
            is not VerifiedReleaseEvidence
        ):
            raise MsiTransactionError(
                "verified release evidence required"
            )
        require_verified_release(verified_release_evidence)
        evidence_nonce = (
            verified_release_evidence._verification_nonce
        )
        if evidence_nonce in _USED_RELEASE_EVIDENCE_NONCES:
            raise MsiTransactionError(
                "Verified release evidence replay was rejected"
            )
        _USED_RELEASE_EVIDENCE_NONCES.add(evidence_nonce)
        if (
            verified_release_evidence.installation_id != installation_id
            or verified_release_evidence.inventory_sha256 != payload_sha256
        ):
            raise MsiTransactionError(
                "authorization evidence binding mismatch"
            )
        if (
            verified_release_evidence.signature_sha256
            != signature_sha256
        ):
            raise MsiTransactionError(
                "signature evidence mismatch"
            )
        if (
            type(verified_release_evidence.network) is not str
            or verified_release_evidence.network != "testnet"
        ):
            raise MsiTransactionError(
                "MAINNET authorization evidence is disabled"
            )
        if (
            type(verified_release_evidence.transaction_id) is not str
            or verified_release_evidence.transaction_id
            != transaction_id
        ):
            raise MsiTransactionError(
                "release evidence transaction mismatch"
            )
        if network != "testnet":
            raise MsiTransactionError(
                "MAINNET MSI authorization is disabled"
            )
        actual_release_id = (
            verified_release_evidence.release_id
        )
        if (
            type(actual_release_id) is not str
            or not actual_release_id
        ):
            raise MsiTransactionError(
                "verified release identity missing"
            )
        if release_id is not None and release_id != actual_release_id:
            raise MsiTransactionError(
                "release identity mismatch"
            )
        receipt = cls(
            transaction_id=transaction_id,
            installation_id=installation_id,
            payload_sha256=payload_sha256,
            signature_sha256=signature_sha256,
            network=network,
            release_id=actual_release_id,
            operation=verified_release_evidence.operation,
            canonical_target=verified_release_evidence.canonical_target,
            issued_at=verified_release_evidence.issued_at,
            expires_at=verified_release_evidence.expires_at,
            durable=bool(getattr(verified_release_evidence, "durable", False)),
            _verification_nonce=secrets.token_hex(32),
        )
        parts = [
            receipt.transaction_id,
            receipt.installation_id,
            receipt.payload_sha256,
            receipt.signature_sha256,
            receipt.network,
            receipt.release_id,
            receipt.operation,
            receipt.canonical_target.casefold(),
            str(receipt.issued_at),
            str(receipt.expires_at),
        ]
        if receipt.durable:
            parts.append("durable:1")
        material = "\0".join(parts)
        nonce = receipt._verification_nonce
        _VERIFIED_RECEIPT_REGISTRY[nonce] = (
            receipt,
            hashlib.sha256(material.encode("utf-8")).hexdigest(),
        )
        return receipt

    def __post_init__(self) -> None:
        if (
            type(self.transaction_id) is not str
            or _ID_RE.fullmatch(self.transaction_id) is None
            or type(self.installation_id) is not str
            or _ID_RE.fullmatch(self.installation_id) is None
            or type(self.payload_sha256) is not str
            or _SHA_RE.fullmatch(self.payload_sha256) is None
            or type(self.signature_sha256) is not str
            or _SHA_RE.fullmatch(self.signature_sha256) is None
            or self.network != "testnet"
            or type(self.release_id) is not str
            or not self.release_id
            or type(self.operation) is not str
            or type(self.canonical_target) is not str
            or type(self.issued_at) is not int
            or type(self.expires_at) is not int
            or type(self.durable) is not bool
            or self.operation not in (
                {"provision", "upgrade", "rollback"}
                if self.durable
                else {"provision", "repair", "upgrade", "rollback", "uninstall"}
            )
            or not self.canonical_target
            or self.issued_at <= 0
            or self.issued_at > int(time.time())
            or (
                self.durable
                and self.expires_at != 0
            )
            or (
                not self.durable
                and (
                    self.expires_at <= int(time.time())
                    or self.expires_at <= self.issued_at
                    or self.expires_at - self.issued_at > 24 * 60 * 60
                )
            )
            or not PureWindowsPath(self.canonical_target).is_absolute()
            or not re.fullmatch(
                r"[A-Za-z]:",
                PureWindowsPath(self.canonical_target).drive,
            )
            or str(PureWindowsPath(self.canonical_target))
            != self.canonical_target
            or type(self._verification_nonce) is not str
            or not re.fullmatch(r"[0-9a-f]{64}", self._verification_nonce)
        ):
            raise MsiTransactionError("invalid verified MSI authorization receipt")


_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,128}")
_SHA_RE = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True, slots=True)
class MsiInstallTransaction:
    transaction_id: str
    installation_id: str
    network: str
    payload_sha256: str
    state: MsiTransactionState

    def __post_init__(self) -> None:
        if (
            type(self.transaction_id) is not str
            or _ID_RE.fullmatch(self.transaction_id) is None
            or type(self.installation_id) is not str
            or _ID_RE.fullmatch(self.installation_id) is None
            or self.network != "testnet"
            or type(self.payload_sha256) is not str
            or _SHA_RE.fullmatch(self.payload_sha256) is None
            or type(self.state) is not MsiTransactionState
        ):
            raise MsiTransactionError("invalid MSI transaction")


class MsiTransactionStore:
    def __init__(self, state_path: str | Path):
        path = Path(state_path)
        if (
            not isinstance(state_path, (str, os.PathLike))
            or not path.is_absolute()
        ):
            raise MsiTransactionError("MSI transaction state path is invalid")
        self._path = path
        self._resource_transaction_id = None
        self._bootstrap_recovery = None

    def attach_bootstrap_recovery(self, recovery_journal) -> None:
        from installer.hybrid_bootstrap_recovery import (
            BootstrapRecoveryJournal,
        )

        if (
            type(recovery_journal) is not BootstrapRecoveryJournal
            or recovery_journal._closed
            or str(recovery_journal.paths.journal).casefold()
                != str(self._path).casefold()
        ):
            raise MsiTransactionError(
                "Bootstrap recovery transaction binding mismatch"
            )
        current = getattr(self, "_bootstrap_recovery", None)
        if current is not None and current is not recovery_journal:
            raise MsiTransactionError(
                "Bootstrap recovery journal already bound"
            )
        backend = getattr(self, "_protected_backend", None)
        if backend is not None:
            backend.attach_bootstrap_recovery(recovery_journal)
        self._bootstrap_recovery = recovery_journal

    @property
    def path(self) -> Path:
        return self._path

    def _resource_history_path(self) -> Path:
        transaction_id = self._resource_transaction_id
        if transaction_id is not None:
            return self._path.with_name(
                self._path.name + "." + transaction_id + ".resources.json"
            )
        return self._path.with_name(
            self._path.name + ".resources.json"
        )

    def snapshot_resource(self, resource: str) -> None:
        self._require_exclusive_session()
        path = Path(resource)
        if not path.is_absolute():
            raise MsiTransactionError("Resource snapshot path is invalid")
        recovery = getattr(self, "_bootstrap_recovery", None)
        if recovery is not None:
            recovery.verify_snapshot(str(path))
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            record = {
                "path": str(path),
                "existed": False,
                "kind": "absent",
                "payload_sha256": "",
                "payload": "",
            }
        except OSError as exc:
            raise MsiTransactionError(
                "Resource snapshot failed"
            ) from exc
        else:
            if stat.S_ISLNK(info.st_mode):
                raise MsiTransactionError(
                    "Resource snapshot rejects reparse links"
                )
            if stat.S_ISDIR(info.st_mode):
                record = {
                    "path": str(path),
                    "existed": True,
                    "kind": "directory",
                    "payload_sha256": "",
                    "payload": "",
                }
            elif stat.S_ISREG(info.st_mode):
                payload = path.read_bytes()
                record = {
                    "path": str(path),
                    "existed": True,
                    "kind": "file",
                    "payload_sha256": hashlib.sha256(payload).hexdigest(),
                    "payload": base64.b64encode(payload).decode("ascii"),
                }
            else:
                raise MsiTransactionError(
                    "Unsupported resource snapshot type"
                )

        backend = getattr(self, "_protected_backend", None)
        if backend is not None:
            from installer.hybrid_native_rollback import (
                capture_native_snapshot_metadata,
            )

            record["native"] = capture_native_snapshot_metadata(
                backend,
                str(path),
                record,
            )

        history = self._load_resource_history()

        if history["transaction_id"] not in (
            "",
            self._resource_transaction_id,
        ):
            raise MsiTransactionError(
                "Resource rollback history transaction mismatch"
            )
        history["transaction_id"] = self._resource_transaction_id or ""
        history["resources"].pop(str(path), None)
        history["resources"][str(path)] = record
        history["resources"] = dict(reversed(list(history["resources"].items())))
        history["snapshots_complete"] = False
        self._write_resource_history(history)

    def _load_resource_history(self) -> dict:
        path = self._resource_history_path()
        backend = getattr(self, "_protected_backend", None)
        if backend is not None:
            raw = backend.read_resource_history()
            if raw is None:
                return {
                    "transaction_id": "",
                    "resources": {},
                    "snapshots_complete": False,
                }
        else:
            if not path.is_file():
                return {
                    "transaction_id": "",
                    "resources": {},
                    "snapshots_complete": False,
                }
            try:
                raw = path.read_bytes()
            except OSError as exc:
                raise MsiTransactionError(
                    "Resource rollback history is invalid"
                ) from exc
        try:
            document = json.loads(raw.decode("ascii"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise MsiTransactionError(
                "Resource rollback history is invalid"
            ) from exc
        if type(document) is not dict:
            raise MsiTransactionError("Resource rollback history schema invalid")
        base_fields = {
            "transaction_id", "resources", "snapshots_complete",
        }
        fields = set(document)
        protocol = document.get("snapshot_protocol", 1)
        if (
            frozenset(fields) not in {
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
            or (
                "payload_security_snapshot" in fields
                and (
                    protocol not in {2, 3, 4}
                    or type(document["payload_security_snapshot"]) is not dict
                )
            )
        ):
            raise MsiTransactionError("Resource rollback history schema invalid")
        if (
            type(document["resources"]) is not dict
            or type(document["snapshots_complete"]) is not bool
        ):
            raise MsiTransactionError("Resource rollback ownership invalid")
        return document

    def bind_resource_history(self, transaction: MsiInstallTransaction) -> None:
        self._require_exclusive_session()
        if type(transaction) is not MsiInstallTransaction:
            raise MsiTransactionError("Resource rollback transaction invalid")
        self._resource_transaction_id = transaction.transaction_id
        backend = getattr(self, "_protected_backend", None)
        if backend is not None:
            if backend.read_resource_history() is not None:
                raise MsiTransactionError(
                    "Existing resource rollback history requires recovery"
                )
        else:
            path = self._resource_history_path()
            try:
                path.lstat()
            except FileNotFoundError:
                pass
            except OSError as exc:
                raise MsiTransactionError(
                    "Resource rollback history cannot be inspected"
                ) from exc
            else:
                raise MsiTransactionError(
                    "Existing resource rollback history requires recovery"
                )
        history = self._load_resource_history()
        if (
            history["transaction_id"] != ""
            or history["resources"]
            or history["snapshots_complete"]
            or "snapshot_protocol" in history
            or "payload_security_snapshot" in history
        ):
            raise MsiTransactionError(
                "Existing resource rollback history requires recovery"
            )
        history["transaction_id"] = transaction.transaction_id
        if backend is not None:
            history["snapshot_protocol"] = 4
        recovery = getattr(self, "_bootstrap_recovery", None)
        if recovery is not None:
            recovery.record_resource_snapshots_started()
        elif getattr(self, "_protected_backend", None) is not None:
            raise MsiTransactionError(
                "Authenticated snapshot phase journal is required"
            )
        self._write_resource_history(history)

    def require_maintenance_predecessor(
        self,
        transaction: MsiInstallTransaction,
        receipt: "VerifiedMsiAuthorizationReceipt",
    ) -> MsiInstallTransaction:
        self._require_exclusive_session()
        from installer.hybrid_native_journal import ProtectedJournalBackend

        backend = getattr(self, "_protected_backend", None)
        if (
            type(transaction) is not MsiInstallTransaction
            or transaction.state is not MsiTransactionState.INTERRUPTED
            or type(receipt) is not VerifiedMsiAuthorizationReceipt
            or type(backend) is not ProtectedJournalBackend
            or backend.receipt is not receipt
            or (
                receipt.operation not in {"repair", "upgrade"}
                and not (receipt.operation == "provision" and receipt.durable)
            )
            or backend.configuration.installation_id
                != transaction.installation_id
            or self.recover() != transaction
        ):
            raise MsiTransactionError(
                "Authenticated maintenance predecessor required"
            )
        require_verified_msi_receipt(receipt)
        require_verified_msi_operation(
            receipt,
            network="testnet",
            installation_id=transaction.installation_id,
            transaction_id=transaction.transaction_id,
            operation=receipt.operation,
            canonical_target=str(
                backend.configuration.storage.state_root
            ),
        )
        raw = backend.read_history_record()
        if (
            type(raw) is not bytes
            or not 1 <= len(raw) <= _MAX_TRANSACTION_JOURNAL_BYTES
        ):
            raise MsiTransactionError(
                "Maintenance predecessor journal is invalid"
            )

        def reject_duplicate_fields(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise MsiTransactionError(
                        "Duplicate maintenance history field"
                    )
                result[key] = value
            return result

        try:
            history = json.loads(
                raw.decode("ascii"),
                object_pairs_hook=reject_duplicate_fields,
            )
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise MsiTransactionError(
                "Maintenance predecessor journal is invalid"
            ) from exc
        if (
            type(history) is not dict
            or set(history) != {
                "operation",
                "next_transaction_id",
                "next_payload_sha256",
                "previous",
            }
            or type(history.get("previous")) is not dict
            or set(history["previous"]) != {
                "transaction_id",
                "installation_id",
                "network",
                "payload_sha256",
                "state",
            }
        ):
            raise MsiTransactionError(
                "Maintenance predecessor journal is invalid"
            )
        previous = history["previous"]
        try:
            predecessor_state = MsiTransactionState(previous["state"])
        except ValueError as exc:
            raise MsiTransactionError(
                "Maintenance predecessor state is invalid"
            ) from exc
        predecessor = MsiInstallTransaction(
            previous["transaction_id"],
            previous["installation_id"],
            previous["network"],
            previous["payload_sha256"],
            predecessor_state,
        )
        expected_history_op = (
            "upgrade"
            if (receipt.operation == "provision" and receipt.durable)
            else receipt.operation
        )
        if (
            history["operation"] != expected_history_op
            or history["next_transaction_id"] != transaction.transaction_id
            or history["next_payload_sha256"] != transaction.payload_sha256
            or predecessor.state is not MsiTransactionState.COMMITTED
            or predecessor.installation_id != transaction.installation_id
            or predecessor.network != transaction.network
            or predecessor.transaction_id == transaction.transaction_id
            or receipt.operation == "repair"
            and predecessor.payload_sha256 != transaction.payload_sha256
        ):
            raise MsiTransactionError(
                "Authenticated maintenance predecessor binding mismatch"
            )
        return predecessor

    def require_resource_history(
        self, transaction: MsiInstallTransaction
    ) -> dict:
        self._require_exclusive_session()
        if type(transaction) is not MsiInstallTransaction:
            raise MsiTransactionError(
                "Resource rollback transaction invalid"
            )
        self._resource_transaction_id = transaction.transaction_id
        history = self._load_resource_history()
        if history["transaction_id"] != transaction.transaction_id:
            raise MsiTransactionError(
                "Authenticated resource rollback history is missing"
            )
        return history

    def require_maintenance_snapshot_history(self, transaction, receipt):
        """Read the sealed resources of the active repair or upgrade."""
        from installer.hybrid_bootstrap_recovery import BootstrapRecoveryJournal
        from installer.hybrid_native_rollback import (
            _snapshot_resources_for_history,
            _validate_history,
        )

        self.require_maintenance_predecessor(transaction, receipt)
        backend = self._protected_backend
        recovery = backend._bootstrap_recovery
        if (
            type(recovery) is not BootstrapRecoveryJournal
            or recovery.receipt is not receipt
            or recovery.configuration != backend.configuration
        ):
            raise MsiTransactionError("Authenticated maintenance snapshot journal is required")
        history = self.require_resource_history(transaction)
        if (
            history.get("snapshot_protocol") != 4
            or history.get("snapshots_complete") is not True
            or type(history.get("payload_security_snapshot")) is not dict
            or set(history["resources"]) != _snapshot_resources_for_history(
                backend.configuration, history
            )
        ):
            raise MsiTransactionError("Sealed maintenance resource evidence is required")
        _validate_history(backend.configuration, transaction, history)
        recovery.verify_maintenance_snapshot_state(
            history, staging_present=backend.inspect_resource_history_staging(),
        )
        return history

    def load_optional_resource_history(
        self, transaction: MsiInstallTransaction,
    ) -> dict | None:
        self._require_exclusive_session()
        if type(transaction) is not MsiInstallTransaction:
            raise MsiTransactionError(
                "Resource rollback transaction invalid"
            )
        self._resource_transaction_id = transaction.transaction_id
        backend = getattr(self, "_protected_backend", None)
        if backend is not None:
            if backend.read_resource_history() is None:
                return None
        elif not self._resource_history_path().is_file():
            return None
        history = self._load_resource_history()
        if history["transaction_id"] != transaction.transaction_id:
            raise MsiTransactionError(
                "Resource rollback history transaction mismatch"
            )
        return history

    def record_payload_security_snapshot(
            self,
            transaction: MsiInstallTransaction,
            snapshot: dict,
            receipt: VerifiedMsiAuthorizationReceipt,
    ) -> None:
            self._require_exclusive_session()
            from installer.hybrid_native_journal import ProtectedJournalBackend

            backend = getattr(self, "_protected_backend", None)
            recovery = getattr(self, "_bootstrap_recovery", None)
            if (
                type(transaction) is not MsiInstallTransaction
                or transaction.state is not MsiTransactionState.INTERRUPTED
                or type(receipt) is not VerifiedMsiAuthorizationReceipt
                or type(backend) is not ProtectedJournalBackend
                or backend.receipt is not receipt
                or recovery is None
            ):
                raise MsiTransactionError(
                    "Protected payload security snapshot authorization required"
                )
            try:
                require_verified_msi_receipt(receipt)
                from installer.hybrid_payload_security import (
                    validate_payload_security_snapshot,
                )

                validate_payload_security_snapshot(
                    snapshot,
                    configuration=recovery.configuration,
                    transaction=transaction,
                    receipt=receipt,
                )
                require_verified_msi_operation(
                    receipt,
                    network="testnet",
                    installation_id=transaction.installation_id,
                    transaction_id=transaction.transaction_id,
                    operation=snapshot["operation"],
                    canonical_target=str(
                        recovery.configuration.storage.state_root
                    ),
                )
            except Exception as exc:
                raise MsiTransactionError(
                    "Authenticated payload security snapshot is invalid"
                ) from exc

            history = self.require_resource_history(transaction)
            if history.get("snapshot_protocol") not in {2, 3, 4} or (
                "payload_security_snapshot" in history
            ):
                raise MsiTransactionError(
                    "Payload security snapshot phase is invalid"
                )
            history["payload_security_snapshot"] = snapshot
            self._write_resource_history(history)
            payload = backend.read_resource_history()
            expected = json.dumps(
                history,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
            ).encode("ascii")
            if payload != expected:
                raise MsiTransactionError(
                    "Durable payload security snapshot verification failed"
                )

    def seal_resource_history(
        self,
        transaction: MsiInstallTransaction,
        resources,
    ) -> None:
        self._require_exclusive_session()
        if (
            type(transaction) is not MsiInstallTransaction
            or transaction.state is not MsiTransactionState.INTERRUPTED
            or type(resources) is not tuple
            or any(type(resource) is not str for resource in resources)
        ):
            raise MsiTransactionError(
                "Resource rollback snapshot seal is invalid"
            )
        history = self._load_resource_history()
        if (
            history["transaction_id"] != transaction.transaction_id
            or set(history["resources"]) != set(resources)
            or len(history["resources"]) != len(resources)
        ):
            raise MsiTransactionError(
                "Resource rollback snapshot set is incomplete"
            )
        if history.get("snapshot_protocol", 1) in {2, 3, 4}:
            snapshot = history.get("payload_security_snapshot")
            recovery = getattr(self, "_bootstrap_recovery", None)
            if recovery is None or type(snapshot) is not dict:
                raise MsiTransactionError(
                    "Authenticated payload security snapshot is required"
                )
            try:
                from installer.hybrid_payload_security import (
                    validate_payload_security_snapshot,
                )

                validate_payload_security_snapshot(
                    snapshot,
                    configuration=recovery.configuration,
                    transaction=transaction,
                )
            except Exception as exc:
                raise MsiTransactionError(
                    "Payload security snapshot failed transaction validation"
                ) from exc
        history["snapshots_complete"] = True
        self._write_resource_history(history)
        recovery = getattr(self, "_bootstrap_recovery", None)
        if recovery is not None:
            backend = getattr(self, "_protected_backend", None)
            payload = (
                backend.read_resource_history()
                if backend is not None
                else self._resource_history_path().read_bytes()
            )
            expected = json.dumps(
                history,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
            ).encode("ascii")
            if payload != expected:
                raise MsiTransactionError(
                    "Durable resource snapshot seal verification failed"
                )
            recovery.record_resource_snapshots_sealed(
                hashlib.sha256(payload).hexdigest()
            )

    def record_provisioning_mutations_started(
        self, transaction: MsiInstallTransaction,
    ) -> None:
        self._require_exclusive_session()
        if type(transaction) is not MsiInstallTransaction:
            raise MsiTransactionError(
                "Provisioning mutation transaction is invalid"
            )
        recovery = getattr(self, "_bootstrap_recovery", None)
        backend = getattr(self, "_protected_backend", None)
        if recovery is None:
            if backend is not None:
                raise MsiTransactionError(
                    "Authenticated snapshot phase journal is required"
                )
            return
        history = self.require_resource_history(transaction)
        from installer.hybrid_native_rollback import (
            canonical_snapshot_resources,
        )

        if (
            history["snapshots_complete"] is not True
            or set(history["resources"])
                != set(canonical_snapshot_resources(
                    recovery.configuration
                ))
            or history.get("snapshot_protocol", 1) in {2, 3, 4}
            and type(history.get("payload_security_snapshot")) is not dict
        ):
            raise MsiTransactionError(
                "Complete resource snapshots are required before mutation"
            )
        payload = (
            backend.read_resource_history()
            if backend is not None
            else self._resource_history_path().read_bytes()
        )
        expected = json.dumps(
            history,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("ascii")
        if payload != expected:
            raise MsiTransactionError(
                "Resource snapshots changed before mutation"
            )
        recovery.record_provisioning_mutations_started(
            hashlib.sha256(payload).hexdigest()
        )

    def _write_resource_history(self, history: dict) -> None:
        path = self._resource_history_path()
        payload = json.dumps(
            history,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("ascii")
        if not 0 < len(payload) <= _MAX_RESOURCE_HISTORY_BYTES:
            raise MsiTransactionError(
                "Resource rollback history size rejected"
            )
        temporary = path.with_name(path.name + ".tmp")
        with temporary.open("xb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        backend = getattr(self, "_protected_backend", None)
        if backend is not None:
            backend.secure_resource_history(temporary, payload)
        os.replace(temporary, path)
        if backend is not None:
            backend.verify_resource_history(payload)

    def restore_resources(self, transaction: MsiInstallTransaction) -> tuple[str, ...]:
        self._require_exclusive_session()
        if type(transaction) is not MsiInstallTransaction:
            raise MsiTransactionError("Rollback transaction invalid")
        history = self._load_resource_history()
        if history["transaction_id"] != transaction.transaction_id:
            raise MsiTransactionError("Rollback resource history is mismatched")

        restored = []
        for resource, record in reversed(list(history["resources"].items())):
            path = Path(resource)
            if record["kind"] == "absent":
                if path.is_symlink():
                    raise MsiTransactionError("Rollback refuses reparse removal")
                if path.is_file():
                    path.unlink()
                elif path.is_dir():
                    path.rmdir()
            elif record["kind"] == "directory":
                if path.is_symlink():
                    raise MsiTransactionError("Rollback refuses reparse restoration")
                if path.is_file():
                    path.unlink()
                path.mkdir(parents=False, exist_ok=True)
            elif record["kind"] == "file":
                payload = base64.b64decode(record["payload"], validate=True)
                if hashlib.sha256(payload).hexdigest() != record["payload_sha256"]:
                    raise MsiTransactionError("Rollback snapshot digest mismatch")
                path.parent.mkdir(parents=False, exist_ok=True)
                if path.is_symlink():
                    raise MsiTransactionError("Rollback refuses reparse restoration")
                if path.is_file():
                    path.unlink()
                with path.open("xb") as stream:
                    stream.write(payload)
                    stream.flush()
                    os.fsync(stream.fileno())
            else:
                raise MsiTransactionError("Unsupported rollback snapshot")
            restored.append(resource)
        return tuple(restored)


    @contextmanager
    def exclusive_session(self):
        """Hold the transaction lock for the calling thread."""
        from installer.hybrid_transaction_lock import (
            exclusive_transaction_lock,
        )

        if getattr(self, "_session_owner", None) is not None:
            raise MsiTransactionError("Transaction session already active")

        with (
            self._protected_backend.exclusive_lock()
            if getattr(self, "_protected_backend", None) is not None
            else exclusive_transaction_lock(self._path)
        ):
            self._session_owner = threading.get_ident()
            self._protected_previous_payload = None
            try:
                yield self
            finally:
                self._protected_previous_payload = None
                self._session_owner = None

    def _require_exclusive_session(self):
        if getattr(self, "_session_owner", None) != threading.get_ident():
            raise MsiTransactionError(
                "Active exclusive transaction session required"
            )

    def begin(self, transaction: MsiInstallTransaction) -> MsiInstallTransaction:
        self._require_exclusive_session()
        if type(transaction) is not MsiInstallTransaction:
            raise MsiTransactionError("MSI transaction evidence is invalid")
        if transaction.state is not MsiTransactionState.PENDING:
            raise MsiTransactionError("a transaction can begin only while pending")
        backend = getattr(self, "_protected_backend", None)

        if backend is None:
            try:
                self._path.lstat()
            except FileNotFoundError:
                pass
            else:
                raise MsiTransactionError(
                    "Existing transaction requires explicit recovery or transition"
                )
        else:
            backend._require_active_lock()

            if backend.receipt.operation != "provision":
                raise MsiTransactionError(
                    "Fresh transaction authorization required"
                )

            if self._protected_previous_payload is not None:
                raise MsiTransactionError(
                    "Existing protected transaction evidence"
                )
        pending = MsiInstallTransaction(
            transaction.transaction_id,
            transaction.installation_id,
            transaction.network,
            transaction.payload_sha256,
            MsiTransactionState.INTERRUPTED,
        )
        self._atomic_write(pending)
        recovery = getattr(self, "_bootstrap_recovery", None)
        if recovery is not None:
            recovery.record_transaction_initialized(pending)
        return pending

    def commit(
        self,
        transaction: MsiInstallTransaction,
        *,
        receipt: "VerifiedMsiAuthorizationReceipt",
    ) -> MsiInstallTransaction:
        self._require_exclusive_session()
        require_verified_msi_receipt(receipt)
        if (
            type(transaction) is not MsiInstallTransaction
            or transaction.state is not MsiTransactionState.INTERRUPTED
        ):
            raise MsiTransactionError("only interrupted MSI transactions may be committed")
        if (
            type(receipt) is not VerifiedMsiAuthorizationReceipt
            or receipt.transaction_id != transaction.transaction_id
            or receipt.installation_id != transaction.installation_id
            or receipt.payload_sha256 != transaction.payload_sha256
            or receipt.network != transaction.network
            or receipt.operation not in {"provision", "repair", "upgrade"}
            or transaction.network != "testnet"
        ):
            raise MsiTransactionError(
                "verified MSI authorization is not bound to transaction"
            )
        if self.recover() != transaction:
            raise MsiTransactionError(
                "Persisted transaction binding mismatch"
            )
        backend = getattr(self, "_protected_backend", None)
        if backend is not None:
            if backend.receipt is not receipt:
                raise MsiTransactionError("Protected commit receipt does not match the journal")
            require_verified_msi_operation(
                receipt,
                network=transaction.network,
                installation_id=transaction.installation_id,
                transaction_id=transaction.transaction_id,
                operation=receipt.operation,
                canonical_target=str(backend.configuration.storage.state_root),
            )
            if receipt.operation in {"repair", "upgrade"} or (
                receipt.operation == "provision"
                and receipt.durable
                and self._protected_previous_payload is not None
            ):
                self.require_maintenance_snapshot_history(transaction, receipt)
        committed = MsiInstallTransaction(
            transaction.transaction_id,
            transaction.installation_id,
            transaction.network,
            transaction.payload_sha256,
            MsiTransactionState.COMMITTED,
        )
        self._atomic_write(committed)
        return committed

    def rollback(
        self,
        transaction: MsiInstallTransaction,
        *,
        restorer=None,
        verifier=None,
    ) -> MsiInstallTransaction:
        self._require_exclusive_session()
        if (
            type(transaction) is not MsiInstallTransaction
            or transaction.state not in {
                MsiTransactionState.INTERRUPTED,
                MsiTransactionState.COMMITTED,
            }
        ):
            raise MsiTransactionError("Invalid rollback transaction")

        persisted = (
            self.recover()
            if transaction.state is MsiTransactionState.INTERRUPTED
            else self.read_committed()
        )
        if persisted != transaction:
            raise MsiTransactionError("Rollback transaction binding mismatch")

        if not callable(restorer):
            raise MsiTransactionError(
                "verified rollback restorer required"
            )
        if not callable(verifier):
            raise MsiTransactionError(
                "independent rollback restoration verifier required"
            )

        try:
            maintenance_previous = None
            backend = getattr(self, "_protected_backend", None)
            history_payload = None
            if backend is not None:
                receipt = backend.receipt
                require_verified_msi_operation(
                    receipt,
                    network=transaction.network,
                    installation_id=transaction.installation_id,
                    transaction_id=transaction.transaction_id,
                    operation="rollback",
                    canonical_target=str(backend.configuration.storage.state_root),
                )
                if receipt.payload_sha256 != transaction.payload_sha256:
                    raise MsiTransactionError("Protected rollback payload binding mismatch")
                history_payload = backend.read_history_record()
            else:
                history_path = self._path.with_name(
                    self._path.name
                    + "."
                    + transaction.transaction_id
                    + ".previous"
                )
                try:
                    identity = history_path.stat(follow_symlinks=False)
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    raise MsiTransactionError(
                        "Maintenance rollback history is unavailable"
                    ) from exc
                else:
                    if (
                        identity.st_nlink != 1
                        or stat.S_ISLNK(identity.st_mode)
                        or not stat.S_ISREG(identity.st_mode)
                        or identity.st_size > _MAX_TRANSACTION_JOURNAL_BYTES
                    ):
                        raise MsiTransactionError(
                            "Maintenance rollback history identity is invalid"
                        )
                    try:
                        history_payload = history_path.read_bytes()
                    except OSError as exc:
                        raise MsiTransactionError(
                            "Maintenance rollback history is unavailable"
                        ) from exc
                    if (
                        not history_payload
                        or len(history_payload)
                            != identity.st_size
                        or len(history_payload)
                            > _MAX_TRANSACTION_JOURNAL_BYTES
                    ):
                        raise MsiTransactionError(
                            "Maintenance rollback history is invalid"
                        )
            if history_payload is not None:
                try:
                    history = json.loads(
                        history_payload.decode("ascii")
                    )
                    previous = history["previous"]
                    maintenance_previous = MsiInstallTransaction(
                        previous["transaction_id"],
                        previous["installation_id"],
                        previous["network"],
                        previous["payload_sha256"],
                        MsiTransactionState(previous["state"]),
                    )
                except (
                    UnicodeDecodeError,
                    json.JSONDecodeError,
                    KeyError,
                    TypeError,
                    ValueError,
                ) as exc:
                    raise MsiTransactionError(
                        "Maintenance rollback history is invalid"
                    ) from exc
                if (
                    type(history) is not dict
                    or set(history) != {
                        "operation",
                        "next_transaction_id",
                        "next_payload_sha256",
                        "previous",
                    }
                    or history["operation"] not in {
                        "repair", "upgrade",
                    }
                    or history["next_transaction_id"]
                        != transaction.transaction_id
                    or history["next_payload_sha256"]
                        != transaction.payload_sha256
                    or set(previous) != {
                        "transaction_id",
                        "installation_id",
                        "network",
                        "payload_sha256",
                        "state",
                    }
                    or maintenance_previous.state
                        is not MsiTransactionState.COMMITTED
                    or maintenance_previous.installation_id
                        != transaction.installation_id
                    or maintenance_previous.network
                        != transaction.network
                    or maintenance_previous.transaction_id
                        == transaction.transaction_id
                ):
                    raise MsiTransactionError(
                        "Maintenance rollback history binding mismatch"
                    )

            restored = restorer(transaction)
            if type(restored) is not VerifiedRollbackRestoration:
                raise MsiTransactionError(
                    "Rollback restoration evidence is required"
                )
            restoration_nonce = restored._verification_nonce
            registered_restoration = _VERIFIED_ROLLBACK_REGISTRY.get(
                restoration_nonce
            )
            if (
                registered_restoration is None
                or registered_restoration[0] is not restored
                or registered_restoration[1]
                != _rollback_restoration_fingerprint(restored)
            ):
                raise MsiTransactionError(
                    "Rollback evidence was not produced by a verified restorer"
                )
            if (
                restored.transaction_id != transaction.transaction_id
                or restored.installation_id != transaction.installation_id
                or restored.payload_sha256 != transaction.payload_sha256
                or not restored.wallet_preserved
                or not restored.persistent_data_preserved
                or not restored.postconditions_verified
                or not restored.rollback_complete
            ):
                raise MsiTransactionError(
                    "Rollback restoration evidence binding mismatch"
                )
            if verifier(transaction, restored) is not True:
                raise MsiTransactionError(
                    "Independent rollback restoration verification failed"
                )

            rolled_back = MsiInstallTransaction(
                transaction.transaction_id,
                transaction.installation_id,
                transaction.network,
                transaction.payload_sha256,
                MsiTransactionState.ROLLED_BACK,
            )
            final_transaction = maintenance_previous or rolled_back
            self._atomic_write(final_transaction)

            document = json.loads(
                backend.read_current_record().decode("ascii")
                if backend is not None
                else self._path.read_text(encoding="ascii")
            )
            if (
                document["state"] != final_transaction.state.value
                or document["transaction_id"]
                != final_transaction.transaction_id
                or document["installation_id"]
                != final_transaction.installation_id
                or document["network"] != final_transaction.network
                or document["payload_sha256"] != final_transaction.payload_sha256
            ):
                raise MsiTransactionError(
                    "Rollback state verification failed"
                )
            _VERIFIED_ROLLBACK_REGISTRY.pop(restoration_nonce, None)
            return final_transaction
        except MsiTransactionError:
            raise
        except Exception as exc:
            raise MsiTransactionError(
                "Rollback restoration failed; transaction journal remains recoverable"
            ) from exc

    def read_committed(self) -> MsiInstallTransaction:
        if getattr(self, "_protected_backend", None) is not None:
            return self._read_protected_transaction(
                MsiTransactionState.COMMITTED
            )

        def unique_fields(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise MsiTransactionError(
                        "Duplicate MSI transaction journal field"
                    )
                result[key] = value
            return result
        try:
            raw = self._path.read_bytes()
            if len(raw) > _MAX_TRANSACTION_JOURNAL_BYTES:
                raise MsiTransactionError(
                    "MSI transaction journal is oversized"
                )
            identity = self._path.stat(follow_symlinks=False)
            if (
                identity.st_nlink != 1
                or stat.S_ISLNK(identity.st_mode)
                or not stat.S_ISREG(identity.st_mode)
            ):
                raise MsiTransactionError(
                    "Unsafe MSI transaction journal identity"
                )
            document = json.loads(
                raw.decode("ascii"),
                object_pairs_hook=unique_fields,
            )

            if type(document) is not dict or set(document) != {
                "transaction_id", "installation_id",
                "network", "payload_sha256", "state"
            }:
                raise MsiTransactionError("Invalid transaction schema")

            transaction = MsiInstallTransaction(
                document["transaction_id"],
                document["installation_id"],
                document["network"],
                document["payload_sha256"],
                MsiTransactionState(document["state"]),
            )

        except (OSError, ValueError, TypeError, KeyError) as exc:
            raise MsiTransactionError(
                "Committed transaction evidence unavailable"
            ) from exc

        if transaction.state is not MsiTransactionState.COMMITTED:
            raise MsiTransactionError(
                "Maintenance requires committed installation"
            )

        return transaction

    def validate_maintenance_transition(
        self, transaction, *, repair=False, upgrade=False
    ):
        if (
            type(repair) is not bool
            or type(upgrade) is not bool
            or repair == upgrade
        ):
            raise MsiTransactionError("Invalid maintenance mode")

        if (
            type(transaction) is not MsiInstallTransaction
            or transaction.state is not MsiTransactionState.PENDING
        ):
            raise MsiTransactionError("Invalid maintenance transaction")

        previous = self.read_committed()

        if (
            transaction.installation_id != previous.installation_id
            or transaction.network != previous.network
            or transaction.transaction_id == previous.transaction_id
        ):
            raise MsiTransactionError("Maintenance identity mismatch")

        if repair and transaction.payload_sha256 != previous.payload_sha256:
            raise MsiTransactionError("Repair payload mismatch")

        return previous

    def begin_maintenance(
        self, transaction, *, receipt,
        repair=False, upgrade=False, durable_reinstall=False,
    ):
        self._require_exclusive_session()
        require_verified_msi_receipt(receipt)
        previous = self.validate_maintenance_transition(
            transaction, repair=repair, upgrade=upgrade
        )

        expected_receipt_op = (
            "provision"
            if (durable_reinstall and receipt.durable and upgrade and not repair)
            else ("repair" if repair else "upgrade")
        )
        if durable_reinstall:
            if (
                not receipt.durable
                or receipt.operation != "provision"
                or not upgrade
                or repair
                or previous.transaction_id == transaction.transaction_id
            ):
                raise MsiTransactionError(
                    "Durable reinstall maintenance transition is not authorized"
                )
            backend_for_check = getattr(self, "_protected_backend", None)
            verify_predecessor_uninstalled_for_durable_reinstall(
                backend_for_check.configuration
                if backend_for_check is not None
                else None
            )
        if (
            type(receipt) is not VerifiedMsiAuthorizationReceipt
            or receipt.transaction_id != transaction.transaction_id
            or receipt.installation_id != transaction.installation_id
            or receipt.payload_sha256 != transaction.payload_sha256
            or receipt.network != transaction.network
            or receipt.operation != expected_receipt_op
        ):
            raise MsiTransactionError(
                "Maintenance authorization binding mismatch"
            )

        backend = getattr(self, "_protected_backend", None)
        if backend is not None:
            if backend.receipt is not receipt:
                raise MsiTransactionError("Protected maintenance receipt does not match the journal")
            require_verified_msi_operation(
                receipt,
                network=transaction.network,
                installation_id=transaction.installation_id,
                transaction_id=transaction.transaction_id,
                operation=expected_receipt_op,
                canonical_target=str(backend.configuration.storage.state_root),
            )

        history_path = self._path.with_name(
            self._path.name + "." +
            transaction.transaction_id + ".previous"
        )

        document = {
            "operation": "repair" if repair else "upgrade",
            "next_transaction_id": transaction.transaction_id,
            "next_payload_sha256": transaction.payload_sha256,
            "previous": {
                "transaction_id": previous.transaction_id,
                "installation_id": previous.installation_id,
                "network": previous.network,
                "payload_sha256": previous.payload_sha256,
                "state": previous.state.value,
            },
        }

        payload = json.dumps(
            document, sort_keys=True,
            separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")

        try:
            if backend is not None:
                backend.create_history_record(payload)
                history_bytes = backend.read_history_record()
            else:
                with history_path.open("xb") as stream:
                    stream.write(payload)
                    stream.flush()
                    os.fsync(stream.fileno())

                history_bytes = history_path.read_bytes()
            if history_bytes != payload:
                raise MsiTransactionError(
                    "Previous transaction evidence mismatch"
                )

        except OSError as exc:
            raise MsiTransactionError(
                "Maintenance history persistence failed"
            ) from exc

        if self.read_committed() != previous:
            raise MsiTransactionError(
                "Previous committed transaction changed"
            )

        interrupted = MsiInstallTransaction(
            transaction.transaction_id,
            transaction.installation_id,
            transaction.network,
            transaction.payload_sha256,
            MsiTransactionState.INTERRUPTED,
        )

        self._atomic_write(interrupted)

        if self.recover() != interrupted:
            raise MsiTransactionError(
                "Maintenance journal verification failed"
            )

        recovery = getattr(self, "_bootstrap_recovery", None)
        if recovery is not None:
            recovery.record_transaction_initialized(interrupted)

        return interrupted

    def recover(self) -> MsiInstallTransaction:
        if getattr(self, "_protected_backend", None) is not None:
            return self._read_protected_transaction(
                MsiTransactionState.INTERRUPTED
            )

        if not self._path.is_file():
            raise MsiTransactionError("MSI transaction state is missing")
        if self._path.stat().st_size > _MAX_TRANSACTION_JOURNAL_BYTES:
            raise MsiTransactionError("MSI transaction journal is oversized")
        identity = self._path.stat(follow_symlinks=False)
        if (
            identity.st_nlink != 1
            or stat.S_ISLNK(identity.st_mode)
            or not stat.S_ISREG(identity.st_mode)
        ):
            raise MsiTransactionError(
                "Unsafe MSI transaction journal identity"
            )
        def unique_fields(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise MsiTransactionError(
                        "Duplicate MSI transaction journal field"
                    )
                result[key] = value
            return result
        try:
            document = json.loads(
                self._path.read_text(encoding="ascii"),
                object_pairs_hook=unique_fields,
            )
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise MsiTransactionError("MSI transaction state is invalid") from exc
        try:
            transaction = MsiInstallTransaction(
                document["transaction_id"],
                document["installation_id"],
                document["network"],
                document["payload_sha256"],
                MsiTransactionState(document["state"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise MsiTransactionError("MSI transaction state schema is invalid") from exc
        if transaction.state is not MsiTransactionState.INTERRUPTED:
            raise MsiTransactionError("only interrupted MSI transactions are recoverable")
        return transaction

    def _atomic_write(self, transaction: MsiInstallTransaction) -> None:
        self._require_exclusive_session()

        if getattr(self, "_protected_backend", None) is not None:
            self._write_protected_transaction(transaction)
            return

        parent = self._path.parent
        if not parent.is_dir():
            raise MsiTransactionError(
                "Protected transaction journal parent is missing"
            )
        if self._path.is_symlink():
            raise MsiTransactionError(
                "MSI transaction journal reparse point rejected"
            )
        if self._path.exists():
            identity = self._path.stat(follow_symlinks=False)
            if (
                identity.st_nlink != 1
                or stat.S_ISLNK(identity.st_mode)
                or not stat.S_ISREG(identity.st_mode)
            ):
                raise MsiTransactionError(
                    "Unsafe MSI transaction journal identity"
                )
        document = {
            "transaction_id": transaction.transaction_id,
            "installation_id": transaction.installation_id,
            "network": transaction.network,
            "payload_sha256": transaction.payload_sha256,
            "state": transaction.state.value,
        }
        payload = json.dumps(
            document,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("ascii")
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
            os.replace(temporary, self._path)
            temporary = None
            try:
                directory = os.open(
                    str(parent),
                    os.O_RDONLY,
                )
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
            except (AttributeError, OSError, PermissionError):
                pass
        except (OSError, ValueError) as exc:
            raise MsiTransactionError("atomic MSI state write failed") from exc
        finally:
            if descriptor is not None:
                os.close(descriptor)
            if temporary is not None:
                try:
                    os.unlink(temporary)
                except FileNotFoundError:
                    pass


    def attach_protected_backend(self, backend):
        if getattr(self, "_session_owner", None) is not None:
            raise MsiTransactionError(
                "Backend binding during active session rejected"
            )

        from installer.hybrid_native_journal import (
            ProtectedJournalBackend,
        )

        if type(backend) is not ProtectedJournalBackend:
            raise MsiTransactionError(
                "Protected journal backend required"
            )

        if getattr(self, "_protected_backend", None) is not None:
            raise MsiTransactionError(
                "Journal backend already bound"
            )

        if str(self._path) != str(backend.paths.journal):
            raise MsiTransactionError(
                "Protected journal path mismatch"
            )

        recovery = getattr(self, "_bootstrap_recovery", None)
        if recovery is not None:
            backend.attach_bootstrap_recovery(recovery)
        self._protected_backend = backend
        self._protected_previous_payload = None

    def _read_protected_transaction(self, expected_state):
        self._require_exclusive_session()
        self._protected_previous_payload = None

        backend = self._protected_backend
        raw = backend.read_current_record()

        if (
            type(raw) is not bytes
            or not 0 < len(raw) <= _MAX_TRANSACTION_JOURNAL_BYTES
        ):
            raise MsiTransactionError(
                "Invalid protected journal size"
            )

        def unique_fields(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise MsiTransactionError(
                        "Duplicate journal field"
                    )
                result[key] = value
            return result

        try:
            document = json.loads(
                raw.decode("ascii"),
                object_pairs_hook=unique_fields,
            )

            if type(document) is not dict or set(document) != {
                "transaction_id",
                "installation_id",
                "network",
                "payload_sha256",
                "state",
            }:
                raise MsiTransactionError(
                    "Invalid protected journal schema"
                )

            transaction = MsiInstallTransaction(
                document["transaction_id"],
                document["installation_id"],
                document["network"],
                document["payload_sha256"],
                MsiTransactionState(document["state"]),
            )

        except (ValueError, TypeError, KeyError) as exc:
            raise MsiTransactionError(
                "Invalid protected journal record"
            ) from exc

        if (
            expected_state is not None
            and transaction.state is not expected_state
        ):
            raise MsiTransactionError(
                "Unexpected protected journal state"
            )

        if (
            transaction.installation_id
                != backend.receipt.installation_id
            or transaction.network != "testnet"
        ):
            raise MsiTransactionError(
                "Protected journal installation mismatch"
            )

        self._protected_previous_payload = raw

        return transaction

    def read_current(self) -> MsiInstallTransaction:
        self._require_exclusive_session()
        if getattr(self, "_protected_backend", None) is None:
            raise MsiTransactionError(
                "Protected transaction journal required"
            )
        return self._read_protected_transaction(None)

    def read_optional_current(self) -> MsiInstallTransaction | None:
        self._require_exclusive_session()
        backend = getattr(self, "_protected_backend", None)
        if backend is not None:
            if backend.read_current_record() is None:
                return None
            return self._read_protected_transaction(None)
        if not self._path.is_file():
            return None
        if self._path.stat().st_size > _MAX_TRANSACTION_JOURNAL_BYTES:
            raise MsiTransactionError("MSI transaction journal is oversized")
        identity = self._path.stat(follow_symlinks=False)
        if (
            identity.st_nlink != 1
            or stat.S_ISLNK(identity.st_mode)
            or not stat.S_ISREG(identity.st_mode)
        ):
            raise MsiTransactionError("Unsafe MSI transaction journal identity")

        def unique_fields(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise MsiTransactionError("Duplicate MSI transaction journal field")
                result[key] = value
            return result

        try:
            document = json.loads(
                self._path.read_text(encoding="ascii"),
                object_pairs_hook=unique_fields,
            )
            return MsiInstallTransaction(
                document["transaction_id"],
                document["installation_id"],
                document["network"],
                document["payload_sha256"],
                MsiTransactionState(document["state"]),
            )
        except (OSError, UnicodeDecodeError, ValueError, KeyError, TypeError) as exc:
            raise MsiTransactionError("MSI transaction state is invalid") from exc

    def _write_protected_transaction(self, transaction):
        self._require_exclusive_session()

        backend = self._protected_backend
        receipt = backend.receipt

        rollback_receipt = receipt.operation == "rollback"
        same_transaction = (
            transaction.transaction_id == receipt.transaction_id
            and transaction.installation_id == receipt.installation_id
            and transaction.payload_sha256 == receipt.payload_sha256
        )
        if (
            (not rollback_receipt and not same_transaction)
            or transaction.installation_id != receipt.installation_id
            or transaction.network != "testnet"
        ):
            raise MsiTransactionError(
                "Protected journal authorization mismatch"
            )

        payload = json.dumps(
            {
                "transaction_id": transaction.transaction_id,
                "installation_id": transaction.installation_id,
                "network": transaction.network,
                "payload_sha256": transaction.payload_sha256,
                "state": transaction.state.value,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("ascii")

        previous = self._protected_previous_payload

        if previous is None:
            if (
                receipt.operation != "provision"
                or transaction.state
                    is not MsiTransactionState.INTERRUPTED
            ):
                raise MsiTransactionError(
                    "Initial journal transition rejected"
                )

            backend.create_current_record(payload)

        else:
            if rollback_receipt:
                try:
                    prior = json.loads(previous.decode("ascii"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise MsiTransactionError(
                        "Rollback journal predecessor is invalid"
                    ) from exc
                if (
                    type(prior) is not dict
                    or prior.get("transaction_id")
                        != receipt.transaction_id
                    or prior.get("installation_id")
                        != receipt.installation_id
                    or prior.get("network") != "testnet"
                    or prior.get("payload_sha256")
                        != receipt.payload_sha256
                    or prior.get("state") not in {
                        MsiTransactionState.INTERRUPTED.value,
                        MsiTransactionState.COMMITTED.value,
                    }
                ):
                    raise MsiTransactionError(
                        "Rollback journal transition is not transaction-bound"
                    )
                maintenance = backend.read_history_record()
                if transaction.state is MsiTransactionState.ROLLED_BACK:
                    if not same_transaction or maintenance is not None:
                        raise MsiTransactionError(
                            "Fresh rollback journal transition is invalid"
                        )
                elif transaction.state is MsiTransactionState.COMMITTED:
                    if maintenance is None:
                        raise MsiTransactionError(
                            "Maintenance rollback history is missing"
                        )
                    try:
                        history = json.loads(maintenance.decode("ascii"))
                        previous_transaction = history["previous"]
                    except (
                        UnicodeDecodeError,
                        json.JSONDecodeError,
                        KeyError,
                        TypeError,
                    ) as exc:
                        raise MsiTransactionError(
                            "Maintenance rollback history is invalid"
                        ) from exc
                    if (
                        type(history) is not dict
                        or history.get("operation")
                            not in {"repair", "upgrade"}
                        or history.get("next_transaction_id")
                            != receipt.transaction_id
                        or history.get("next_payload_sha256")
                            != receipt.payload_sha256
                        or type(previous_transaction) is not dict
                        or previous_transaction.get("transaction_id")
                            != transaction.transaction_id
                        or previous_transaction.get("installation_id")
                            != transaction.installation_id
                        or previous_transaction.get("network")
                            != transaction.network
                        or previous_transaction.get("payload_sha256")
                            != transaction.payload_sha256
                        or previous_transaction.get("state")
                            != MsiTransactionState.COMMITTED.value
                    ):
                        raise MsiTransactionError(
                            "Maintenance rollback journal binding mismatch"
                        )
                else:
                    raise MsiTransactionError(
                        "Rollback journal state is invalid"
                    )
            elif transaction.state is MsiTransactionState.ROLLED_BACK:
                raise MsiTransactionError(
                    "Rollback state requires rollback authorization"
                )
            backend.replace_current_record(
                previous, payload
            )

        if backend.read_current_record() != payload:
            raise MsiTransactionError(
                "Protected journal write verification failed"
            )

        self._protected_previous_payload = payload

