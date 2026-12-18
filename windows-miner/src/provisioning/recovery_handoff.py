from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes as wintypes
import hashlib
import json
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from typing import Mapping, Protocol

from provisioning import acl_policy, account_provisioning
from provisioning.install_state import (
    InstallationStateError,
    InstallationStateStore,
    InstallationStatus,
)
from provisioning.native_trial_activation import (
    INSTALLER_PARENT_ROOT,
    TRIAL_RUNTIME_ROOT,
)
from provisioning.recovery_workflow import (
    AccountAbsenceEvidence,
    AccountAbsenceReconciliationAuthorization,
    AccountEvidence,
    RECONCILIATION_CORE_SID,
    RECOVERY_LOG_NAME,
    SYSTEM_SID,
    RecoveryAuditLog,
    RecoveryError,
    account_absence_confirmation,
    account_absence_evidence_sha256,
    account_evidence_sha256,
    account_observation_sha256,
    locked_journal_snapshot,
    validate_account_absence_evidence,
    validate_attempt7_readiness_snapshot,
)


ATTEMPT7_JOURNAL_NAME = "installation-state.attempt7.json"
ATTEMPT7_LOCK_NAME = ATTEMPT7_JOURNAL_NAME + ".lock"
ATTEMPT6_JOURNAL_SHA256 = (
    "D20EC835917952249EB016A76B90E4FAABBBCE88CE929E1431C15AEFC60F56E1"
)
HANDOFF_LOG_NAME = "recovery-handoff.jsonl"
RESERVATION_PREFIX = ".attempt7-handoff-"
VERIFICATION_RECORD_NAME = "recovery-verification.ps1"
REVIEW_EVIDENCE_NAME = "recovery-review-evidence.json"
VERIFICATION_SCHEMA = "vaqyron-recovery-verification-v1"
_HANDOFF_FIELDS = frozenset({
    "sequence",
    "handoff_id",
    "recovery_id",
    "journal_sha256",
    "status",
    "detail",
    "evidence",
    "previous_hash",
    "record_hash",
})
_PROOF_TOKEN = object()
_ATTESTATION_TOKEN = object()
_THUMBPRINT = re.compile(r"[0-9A-F]{40}")
_HEX_DIGEST = re.compile(r"[0-9A-F]{64}")
_OBJECT_ID = re.compile(r"[0-9a-f]{32}")
_ACCOUNT_SID = re.compile(r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+")


class RecoveryHandoffError(RecoveryError):
    pass


@dataclass(frozen=True)
class VerifiedSigner:
    thumbprint: str
    subject: str
    trusted_machine_certificate: bool
    code_signing_eku: bool


@dataclass(frozen=True)
class VerifiedRecoveryStatement:
    payload: Mapping
    record_sha256: str
    signer: VerifiedSigner
    _verification_token: object = field(repr=False, compare=False)

    @property
    def authenticated(self) -> bool:
        return (
            self._verification_token is _ATTESTATION_TOKEN
            and self.signer.trusted_machine_certificate is True
            and self.signer.code_signing_eku is True
        )


@dataclass(frozen=True)
class Attempt7HandoffProof:
    handoff_id: str
    recovery_id: str
    journal_sha256: str
    verification_record_sha256: str
    parent_identity: tuple[int, str]
    target_journal_path: str
    _proof_token: object = field(repr=False, compare=False)
    _validation_context: object | None = field(
        default=None,
        repr=False,
        compare=False,
    )

    @property
    def authenticated(self) -> bool:
        return self._proof_token is _PROOF_TOKEN


@dataclass(frozen=True)
class HandoffObservation:
    parent_identity: tuple[int, str]
    parent_descriptor_sha256: str
    accounts_absent: tuple[str, ...]
    accounts_preserved: tuple[tuple[str, str, str], ...]
    runtime_root_absent: bool
    password_state: str
    unexpected_entries: tuple[str, ...]
    attempt7_journal_state: str
    reservation_state: str
    attempt7_lock_present: bool
    blockers: tuple[str, ...] = ()


@dataclass(frozen=True)
class RecoveryHandoffPlan:
    handoff_id: str
    recovery_id: str
    journal_sha256: str
    verification_record_sha256: str
    parent_identity: tuple[int, str]
    target_journal_path: str
    blockers: tuple[str, ...]
    observation: HandoffObservation
    handoff_records: tuple[dict, ...]
    identity_evidence: Mapping

    @property
    def eligible(self) -> bool:
        return not self.blockers

    @property
    def confirmation(self) -> str:
        return f"HANDOFF-ATTEMPT7|{self.handoff_id}"


class StatementVerifier(Protocol):
    def verify(
        self,
        record_path: str,
        record_bytes: bytes,
    ) -> VerifiedSigner: ...


def verify_recovery_statement_bytes(
    record_path: str,
    record_bytes: bytes,
    verifier: StatementVerifier,
) -> VerifiedRecoveryStatement:
    payload = _decode_signed_payload(record_bytes)
    signer = verifier.verify(record_path, record_bytes)
    if (
        type(signer) is not VerifiedSigner
        or signer.trusted_machine_certificate is not True
        or signer.code_signing_eku is not True
        or not _THUMBPRINT.fullmatch(signer.thumbprint or "")
        or not signer.subject
        or payload.get("reviewer_certificate_thumbprint")
            != signer.thumbprint
        or payload.get("reviewer_subject") != signer.subject
    ):
        raise RecoveryHandoffError(
            "reviewer signature provenance is not trusted"
        )
    return VerifiedRecoveryStatement(
        payload=payload,
        record_sha256=_sha256(record_bytes),
        signer=signer,
        _verification_token=_ATTESTATION_TOKEN,
    )


class HandoffAdapter(Protocol):
    def load_statement(self) -> VerifiedRecoveryStatement: ...

    def inspect(
        self,
        journal: Mapping,
        journal_sha256: str,
        audit_records: tuple[dict, ...],
        statement: VerifiedRecoveryStatement,
        handoff_records: tuple[dict, ...],
        handoff_id: str,
    ) -> HandoffObservation: ...

    def create_reservation(self, plan: RecoveryHandoffPlan) -> str: ...

    def create_or_verify_fresh_journal(
        self,
        plan: RecoveryHandoffPlan,
        proof: Attempt7HandoffProof,
        *,
        allow_existing: bool,
        require_existing: bool = False,
    ) -> tuple[tuple[int, str], str]: ...

    def verify_completed_handoff(
        self,
        plan: RecoveryHandoffPlan,
        proof: Attempt7HandoffProof,
    ) -> bool: ...


class RecoveryHandoffLog:
    def __init__(self, path: str, parent_verifier=None):
        self.path = Path(path)
        self.parent_verifier = parent_verifier

    @classmethod
    def for_journal(cls, journal_store):
        return cls(
            str(Path(journal_store.path).with_name(HANDOFF_LOG_NAME))
        )

    def _read_bytes(self) -> bytes:
        return _read_regular_file(self.path, missing=b"")

    def exists(self) -> bool:
        try:
            info = os.lstat(self.path)
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise RecoveryHandoffError(
                "handoff log cannot be inspected"
            ) from exc
        if not _safe_file(info):
            raise RecoveryHandoffError("handoff log identity is unsafe")
        return True

    def read(self) -> tuple[dict, ...]:
        payload = self._read_bytes()
        if not payload:
            return ()
        if not payload.endswith(b"\n"):
            raise RecoveryHandoffError("handoff log is incomplete")
        try:
            records = [
                json.loads(line)
                for line in payload.decode("ascii").splitlines()
            ]
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RecoveryHandoffError("handoff log is corrupt") from exc
        previous_hash = ""
        previous_status = None
        seen_statuses = set()
        for sequence, record in enumerate(records, start=1):
            if type(record) is not dict or set(record) != _HANDOFF_FIELDS:
                raise RecoveryHandoffError("handoff log schema is invalid")
            body = {
                key: value
                for key, value in record.items()
                if key != "record_hash"
            }
            expected_hash = _sha256(_canonical_json(body))
            if (
                type(record["sequence"]) is not int
                or record["sequence"] != sequence
                or not _is_digest(record["handoff_id"])
                or not _is_digest(record["recovery_id"])
                or not _is_digest(record["journal_sha256"])
                or type(record["status"]) is not str
                or type(record["detail"]) is not str
                or len(record["detail"]) > 256
                or record["previous_hash"] != previous_hash
                or record["record_hash"] != expected_hash
                or (
                    record["status"] == "journal-created"
                    and not _valid_journal_identity_detail(
                        record["detail"]
                    )
                )
                or (
                    record["status"] == "reservation-created"
                    and record["detail"] not in (
                        "revalidated-existing-reservation",
                    )
                    and not _is_digest(record["detail"])
                )
                or record["status"] not in (
                    "started",
                    "reservation-created",
                    "journal-created",
                    "interrupted",
                    "complete",
                )
                or (
                    sequence == 1
                    and (
                        record["status"] != "started"
                        or type(record["evidence"]) is not dict
                        or _sha256(_canonical_json(record["evidence"]))
                            != record["handoff_id"]
                    )
                )
                or (sequence > 1 and record["evidence"] is not None)
            ):
                raise RecoveryHandoffError("handoff log hash chain is invalid")
            status = record["status"]
            invalid_transition = previous_status == "complete"
            if sequence == 1:
                invalid_transition = invalid_transition or status != "started"
            elif status == "started":
                invalid_transition = (
                    invalid_transition or previous_status != "interrupted"
                )
            elif status == "reservation-created":
                invalid_transition = (
                    invalid_transition
                    or previous_status != "started"
                    or status in seen_statuses
                )
            elif status == "journal-created":
                invalid_transition = (
                    invalid_transition
                    or previous_status not in (
                        "started",
                        "reservation-created",
                    )
                    or status in seen_statuses
                )
            elif status == "complete":
                invalid_transition = (
                    invalid_transition
                    or previous_status != "journal-created"
                    or "journal-created" not in seen_statuses
                )
            elif status == "interrupted":
                invalid_transition = (
                    invalid_transition
                    or previous_status not in (
                        "started",
                        "reservation-created",
                        "journal-created",
                    )
                    or not record["detail"]
                )
            if invalid_transition:
                raise RecoveryHandoffError(
                    "handoff log transitions are invalid"
                )
            if status == "started" and previous_status == "interrupted":
                seen_statuses.clear()
            if status in ("reservation-created", "journal-created"):
                seen_statuses.add(status)
            previous_hash = record["record_hash"]
            previous_status = status
        first = records[0]
        if any(
            item["handoff_id"] != first["handoff_id"]
            or item["recovery_id"] != first["recovery_id"]
            or item["journal_sha256"] != first["journal_sha256"]
            for item in records
        ):
            raise RecoveryHandoffError("handoff log identity changed")
        return tuple(records)

    def append(
        self,
        plan: RecoveryHandoffPlan,
        status: str,
        *,
        detail: str = "",
        evidence: Mapping | None = None,
    ) -> dict:
        if status not in (
            "started",
            "reservation-created",
            "journal-created",
            "interrupted",
            "complete",
        ):
            raise RecoveryHandoffError("invalid handoff status")
        records = self.read()
        previous = records[-1] if records else None
        if previous is not None and (
            previous["handoff_id"] != plan.handoff_id
            or previous["recovery_id"] != plan.recovery_id
            or previous["journal_sha256"] != plan.journal_sha256
        ):
            raise RecoveryHandoffError(
                "handoff log belongs to different evidence"
            )
        if previous is not None and previous["status"] == "complete":
            raise RecoveryHandoffError("completed handoff log is immutable")
        if status == "started" and previous is None:
            if (
                type(evidence) is not dict
                or _sha256(_canonical_json(evidence)) != plan.handoff_id
            ):
                raise RecoveryHandoffError("initial handoff evidence mismatch")
        elif status == "started" and previous["status"] == "interrupted":
            if evidence is not None:
                raise RecoveryHandoffError(
                    "resumed handoff cannot replace initial evidence"
                )
        elif evidence is not None:
            raise RecoveryHandoffError(
                "handoff evidence is allowed only at transaction start"
            )
        if (
            status == "started"
            and previous is not None
            and previous["status"] != "interrupted"
        ):
            raise RecoveryHandoffError(
                "handoff can resume only after an interruption"
            )
        current_start = max(
            (
                index
                for index, item in enumerate(records)
                if item["status"] == "started"
            ),
            default=0,
        )
        current_statuses = {
            item["status"] for item in records[current_start:]
        }
        if status == "reservation-created" and (
            previous is None
            or previous["status"] != "started"
            or status in current_statuses
        ):
            raise RecoveryHandoffError("handoff has not been started")
        if status == "journal-created" and (
            previous is None
            or previous["status"] not in (
                "started",
                "reservation-created",
            )
            or status in current_statuses
        ):
            raise RecoveryHandoffError("handoff reservation is incomplete")
        if status == "complete" and (
            previous is None
            or previous["status"] != "journal-created"
        ):
            raise RecoveryHandoffError("fresh journal is not recorded")
        if status == "interrupted" and (
            previous is None
            or previous["status"] not in (
                "started",
                "reservation-created",
                "journal-created",
            )
            or not detail
        ):
            raise RecoveryHandoffError("handoff interruption is invalid")
        if type(detail) is not str or len(detail) > 256:
            raise RecoveryHandoffError("handoff detail is invalid")
        record = {
            "sequence": len(records) + 1,
            "handoff_id": plan.handoff_id,
            "recovery_id": plan.recovery_id,
            "journal_sha256": plan.journal_sha256,
            "status": status,
            "detail": detail,
            "evidence": evidence,
            "previous_hash": previous["record_hash"] if previous else "",
        }
        record["record_hash"] = _sha256(_canonical_json(record))
        self._append_bytes(_canonical_json(record) + b"\n")
        return record

    def _append_bytes(self, payload: bytes) -> None:
        if not self.path.parent.is_dir():
            raise RecoveryHandoffError("installer parent is unavailable")
        if self.parent_verifier is not None:
            self.parent_verifier()
        try:
            before = os.lstat(self.path)
        except FileNotFoundError:
            before = None
        except OSError as exc:
            raise RecoveryHandoffError(
                "handoff log cannot be inspected"
            ) from exc
        if before is not None and not _safe_file(before):
            raise RecoveryHandoffError("handoff log identity is unsafe")
        flags = os.O_WRONLY | os.O_APPEND | getattr(os, "O_BINARY", 0)
        if before is None:
            flags |= os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(self.path, flags, 0o600)
        except OSError as exc:
            raise RecoveryHandoffError("handoff log append failed") from exc
        try:
            opened = os.fstat(descriptor)
            current = os.lstat(self.path)
            if (
                not _safe_file(opened)
                or not _safe_file(current)
                or _file_identity(opened) != _file_identity(current)
                or (
                    before is not None
                    and _file_identity(before) != _file_identity(opened)
                )
            ):
                raise RecoveryHandoffError(
                    "handoff log path substitution detected"
                )
            written = os.write(descriptor, payload)
            if written != len(payload):
                raise RecoveryHandoffError("handoff log short write")
            os.fsync(descriptor)
            after = os.lstat(self.path)
            if (
                not _safe_file(after)
                or _file_identity(opened) != _file_identity(after)
            ):
                raise RecoveryHandoffError("handoff log changed during append")
            if self.parent_verifier is not None:
                self.parent_verifier()
        finally:
            os.close(descriptor)


class WindowsAuthenticodeVerifier:
    _COMMAND = (
        "$ErrorActionPreference='Stop';"
        "$p=$env:VAQYRON_RECOVERY_RECORD;"
        "$s=Get-AuthenticodeSignature -LiteralPath $p;"
        "$c=$s.SignerCertificate;"
        "if($null -eq $c){throw 'missing signer certificate'};"
        "$t=@(Get-ChildItem Cert:\\LocalMachine\\TrustedPeople "
        "| Where-Object {$_.Thumbprint -eq $c.Thumbprint});"
        "$e=@($c.EnhancedKeyUsageList "
        "| Where-Object {$_.ObjectId.Value -eq '1.3.6.1.5.5.7.3.3'});"
        "[ordered]@{status=[string]$s.Status;"
        "thumbprint=$c.Thumbprint.ToUpperInvariant();"
        "subject=$c.Subject;trusted=($t.Count -gt 0);"
        "code_signing=($e.Count -gt 0)} "
        "| ConvertTo-Json -Compress"
    )

    def verify(self, record_path: str, record_bytes: bytes) -> VerifiedSigner:
        if os.name != "nt":
            raise RecoveryHandoffError(
                "Windows Authenticode verification is unavailable"
            )
        windows_root = os.environ.get("SystemRoot")
        if not isinstance(windows_root, str) or not windows_root:
            raise RecoveryHandoffError(
                "Windows system directory is unavailable"
            )
        powershell = Path(windows_root) / (
            r"System32\WindowsPowerShell\v1.0\powershell.exe"
        )
        if not powershell.is_file():
            raise RecoveryHandoffError(
                "Windows PowerShell signature verifier is unavailable"
            )
        environment = os.environ.copy()
        environment["VAQYRON_RECOVERY_RECORD"] = record_path
        try:
            result = subprocess.run(
                [
                    str(powershell),
                    "-NoLogo",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    self._COMMAND,
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
                env=environment,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise RecoveryHandoffError(
                "Authenticode verification failed to run"
            ) from exc
        if result.returncode != 0:
            raise RecoveryHandoffError(
                "recovery verification signature is invalid or untrusted"
            )
        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise RecoveryHandoffError(
                "Authenticode verifier response is invalid"
            ) from exc
        if (
            type(data) is not dict
            or data.get("status") != "Valid"
            or data.get("trusted") is not True
            or data.get("code_signing") is not True
            or type(data.get("thumbprint")) is not str
            or not _THUMBPRINT.fullmatch(data["thumbprint"])
            or type(data.get("subject")) is not str
            or not data["subject"].strip()
        ):
            raise RecoveryHandoffError(
                "recovery signer is not an explicitly trusted code signer"
            )
        return VerifiedSigner(
            thumbprint=data["thumbprint"],
            subject=data["subject"],
            trusted_machine_certificate=True,
            code_signing_eku=True,
        )


class RecoveryHandoffCoordinator:
    def __init__(
        self,
        journal_store,
        audit_log: RecoveryAuditLog,
        adapter: HandoffAdapter,
        *,
        expected_journal_sha256: str,
        handoff_log: RecoveryHandoffLog | None = None,
    ):
        self.journal_store = journal_store
        self.audit_log = audit_log
        self.adapter = adapter
        self.expected_journal_sha256 = expected_journal_sha256
        self.handoff_log = handoff_log or RecoveryHandoffLog.for_journal(
            journal_store
        )
        if hasattr(adapter, "verify_parent_binding"):
            self.handoff_log.parent_verifier = adapter.verify_parent_binding
        expected_audit = RecoveryAuditLog.for_journal(journal_store).path
        expected_handoff = RecoveryHandoffLog.for_journal(journal_store).path
        if (
            self.audit_log.path.resolve() != expected_audit.resolve()
            or self.handoff_log.path.resolve() != expected_handoff.resolve()
        ):
            raise RecoveryHandoffError(
                "recovery logs must be adjacent to Attempt #6 journal"
            )

    def plan(self) -> RecoveryHandoffPlan:
        _require_existing_journal_lock(self.journal_store)
        with locked_journal_snapshot(self.journal_store) as (
            journal,
            journal_sha256,
        ):
            return self._plan_locked(journal, journal_sha256)

    def run(
        self,
        *,
        apply: bool = False,
        confirmation: str | None = None,
    ) -> RecoveryHandoffPlan:
        if type(apply) is not bool:
            raise RecoveryHandoffError("handoff apply selection is invalid")
        _require_existing_journal_lock(self.journal_store)
        with locked_journal_snapshot(self.journal_store) as (
            journal,
            journal_sha256,
        ):
            plan = self._plan_locked(journal, journal_sha256)
            if not apply:
                return plan
            if not plan.eligible:
                raise RecoveryHandoffError(
                    "blocked recovery handoff cannot be executed"
                )
            if confirmation != plan.confirmation:
                raise RecoveryHandoffError(
                    "explicit handoff confirmation does not match this plan"
                )
            records = self.handoff_log.read()
            if records and records[-1]["status"] == "complete":
                proof = _proof_for_plan(plan)
                if not self.adapter.verify_completed_handoff(plan, proof):
                    raise RecoveryHandoffError(
                        "completed handoff postconditions no longer verify"
                    )
                return plan
            self._execute_locked(plan, records)
            return plan

    def _plan_locked(
        self,
        journal: Mapping,
        journal_sha256: str,
    ) -> RecoveryHandoffPlan:
        if journal_sha256 != self.expected_journal_sha256:
            raise RecoveryHandoffError(
                "Attempt #6 journal digest mismatch"
            )
        audit_records = self.audit_log.read()
        statement = self.adapter.load_statement()
        validate_attempt7_readiness_snapshot(
            statement,
            journal=journal,
            journal_sha256=journal_sha256,
            audit_records=audit_records,
        )
        handoff_records = self.handoff_log.read()
        if not handoff_records and self.handoff_log.exists():
            raise RecoveryHandoffError(
                "empty handoff log is ambiguous and cannot be resumed"
            )
        handoff_id, evidence = _handoff_identity(
            statement,
            audit_records,
        )
        if handoff_records and (
            handoff_records[0]["handoff_id"] != handoff_id
            or handoff_records[0]["recovery_id"]
                != statement.payload["recovery_id"]
            or handoff_records[0]["journal_sha256"] != journal_sha256
        ):
            raise RecoveryHandoffError(
                "an unrelated or conflicting handoff transaction exists"
            )
        observation = self.adapter.inspect(
            journal,
            journal_sha256,
            audit_records,
            statement,
            handoff_records,
            handoff_id,
        )
        blockers = list(observation.blockers)
        already_complete = bool(
            handoff_records
            and handoff_records[-1]["status"] == "complete"
        )
        if (
            observation.parent_identity
                != _payload_parent_identity(statement.payload)
            or observation.parent_descriptor_sha256
                != statement.payload["native_postconditions"][
                    "installer_parent"
                ]["descriptor_sha256"]
        ):
            blockers.append("installer parent identity or ACL mismatch")
        preserved_account = _preserved_core_account_binding(
            audit_records[0]["evidence"],
            journal_sha256,
        )
        expected_absent = (
            ("VAQYRON-MinerReader",)
            if preserved_account is not None
            else ("VAQYRON-CoreOwner", "VAQYRON-MinerReader")
        )
        expected_preserved = (
            (preserved_account,)
            if preserved_account is not None
            else ()
        )
        if (
            observation.accounts_absent != expected_absent
            or observation.accounts_preserved != expected_preserved
        ):
            blockers.append(
                "trial account postconditions do not match recovery evidence"
            )
        if not already_complete:
            if observation.runtime_root_absent is not True:
                blockers.append(
                    "trial runtime directory is not verified absent"
                )
        if observation.password_state != "absent-verified":
            blockers.append("password uncertainty is unresolved")
        if observation.unexpected_entries:
            blockers.append("installer parent contains unexpected objects")
        if observation.attempt7_journal_state not in (
            "absent",
            "fresh",
            "complete",
        ):
            blockers.append("Attempt #7 journal conflicts with handoff")
        if (
            handoff_records
            and handoff_records[-1]["status"] == "complete"
            and observation.attempt7_journal_state != "complete"
        ):
            blockers.append(
                "completed handoff journal no longer verifies"
            )
        if (
            handoff_records
            and observation.attempt7_journal_state in ("fresh", "complete")
            and not observation.attempt7_lock_present
        ):
            blockers.append("Attempt #7 journal lock is missing")
        if observation.reservation_state not in (
            "absent",
            "matching",
        ):
            blockers.append("handoff reservation conflicts")
        return RecoveryHandoffPlan(
            handoff_id=handoff_id,
            recovery_id=statement.payload["recovery_id"],
            journal_sha256=journal_sha256,
            verification_record_sha256=statement.record_sha256,
            parent_identity=observation.parent_identity,
            target_journal_path=str(
                Path(self.journal_store.path).with_name(
                    ATTEMPT7_JOURNAL_NAME
                )
            ),
            blockers=tuple(dict.fromkeys(blockers)),
            observation=observation,
            handoff_records=handoff_records,
            identity_evidence=evidence,
        )

    def _execute_locked(
        self,
        plan: RecoveryHandoffPlan,
        existing_records: tuple[dict, ...],
    ) -> None:
        latest_status = existing_records[-1]["status"] if existing_records else None
        if not existing_records:
            self.handoff_log.append(
                plan,
                "started",
                evidence=plan.identity_evidence,
            )
            latest_status = "started"
        elif latest_status == "interrupted":
            self.handoff_log.append(plan, "started")
            latest_status = "started"
        try:
            current_raw = RecoveryAuditLog(
                str(self.journal_store.path)
            )._read_bytes()
            if _sha256(current_raw) != self.expected_journal_sha256:
                raise RecoveryHandoffError(
                    "Attempt #6 journal changed before journal creation"
                )
            refreshed = self._plan_locked(
                self.journal_store.load(),
                self.expected_journal_sha256,
            )
            if (
                refreshed.handoff_id != plan.handoff_id
                or not refreshed.eligible
            ):
                raise RecoveryHandoffError(
                    "handoff evidence changed before journal creation"
                )
            proof = _proof_for_plan(plan)
            if latest_status == "started":
                reservation = (
                    self.adapter.create_reservation(plan)
                    if plan.observation.reservation_state == "absent"
                    else "revalidated-existing-reservation"
                )
                self.handoff_log.append(
                    plan,
                    "reservation-created",
                    detail=reservation,
                )
                latest_status = "reservation-created"
            allow_existing = latest_status in (
                "reservation-created",
                "journal-created",
                "interrupted",
            )
            object_identity, journal_sha256 = (
                self.adapter.create_or_verify_fresh_journal(
                    plan,
                    proof,
                    allow_existing=allow_existing,
                    require_existing=latest_status == "journal-created",
                )
            )
            journal_detail = _journal_identity_detail(
                object_identity,
                journal_sha256,
            )
            if latest_status == "journal-created":
                previous_journal_record = next(
                    item
                    for item in reversed(existing_records)
                    if item["status"] == "journal-created"
                )
                if previous_journal_record["detail"] != journal_detail:
                    raise RecoveryHandoffError(
                        "Attempt #7 journal identity changed during resume"
                    )
            else:
                self.handoff_log.append(
                    plan,
                    "journal-created",
                    detail=journal_detail,
                )
            final_check = self._plan_locked(
                self.journal_store.load(),
                self.expected_journal_sha256,
            )
            if (
                final_check.handoff_id != plan.handoff_id
                or not final_check.eligible
                or not final_check.handoff_records
                or final_check.handoff_records[-1]["status"]
                    != "journal-created"
            ):
                raise RecoveryHandoffError(
                    "handoff postconditions changed before completion"
                )
            self.handoff_log.append(plan, "complete")
        except (
            RecoveryHandoffError,
            RecoveryError,
            InstallationStateError,
            acl_policy.AclPolicyError,
            account_provisioning.AccountProvisioningError,
            OSError,
        ) as exc:
            try:
                self.handoff_log.append(
                    plan,
                    "interrupted",
                    detail="handoff operation failed",
                )
            except RecoveryError as log_error:
                raise RecoveryHandoffError(
                    "handoff failed and interruption could not be recorded"
                ) from log_error
            raise RecoveryHandoffError(
                str(exc) or "handoff operation failed"
            ) from exc

class WindowsHandoffAdapter:
    def __init__(
        self,
        *,
        api,
        native_api,
        parent_handle,
        parent_identity: tuple[int, str],
        parent_descriptor: Mapping,
        journal_store,
        statement_verifier: StatementVerifier | None = None,
        account_adapter=None,
    ):
        self.api = api
        self.native_api = native_api
        self.parent_handle = parent_handle
        self.parent_identity = parent_identity
        self.parent_descriptor = dict(parent_descriptor)
        self.journal_store = journal_store
        self.statement_verifier = (
            statement_verifier or WindowsAuthenticodeVerifier()
        )
        self.account_adapter = account_adapter or (
            account_provisioning.RealWindowsAccountAdapter()
        )

    def verify_parent_binding(self) -> None:
        self.native_api.verify_exact_handle_path(
            self.parent_handle,
            INSTALLER_PARENT_ROOT,
        )
        identity = self.native_api.identity(self.parent_handle)
        descriptor = self.native_api.descriptor(self.parent_handle)
        if (
            identity.get("object_id") != self.parent_identity
            or identity.get("is_directory") is not True
            or identity.get("is_reparse") is not False
            or identity.get("delete_pending") is not False
            or descriptor != self.parent_descriptor
            or descriptor != self.native_api.restricted_staging_descriptor()
        ):
            raise RecoveryHandoffError(
                "installer parent identity or ACL changed"
            )

    def load_statement(self) -> VerifiedRecoveryStatement:
        record_path = str(
            PureWindowsPath(INSTALLER_PARENT_ROOT)
            .joinpath(VERIFICATION_RECORD_NAME)
        )
        handle = self.native_api.open_relative(
            self.parent_handle,
            VERIFICATION_RECORD_NAME,
            directory_only=False,
            desired_access=(
                self.native_api.GENERIC_READ
                | self.native_api.READ_CONTROL
                | self.native_api.FILE_READ_ATTRIBUTES
            ),
            share_mode=self.native_api.FILE_SHARE_READ,
        )
        try:
            identity = self.native_api.identity(handle)
            if (
                identity.get("is_directory") is not False
                or identity.get("is_reparse") is not False
                or identity.get("delete_pending") is not False
                or identity.get("hard_link_count") != 1
            ):
                raise RecoveryHandoffError(
                    "verification record identity is unsafe"
                )
            self.native_api.verify_exact_handle_path(handle, record_path)
            raw = self._read_handle(handle)
            statement = verify_recovery_statement_bytes(
                record_path,
                raw,
                self.statement_verifier,
            )
            if (
                self.native_api.identity(handle) != identity
                or self._read_handle(handle) != raw
            ):
                raise RecoveryHandoffError(
                    "verification record changed during authentication"
                )
            self.native_api.verify_exact_handle_path(handle, record_path)
            return statement
        finally:
            self.native_api.close_handle(handle)

    def inspect(
        self,
        journal: Mapping,
        journal_sha256: str,
        audit_records: tuple[dict, ...],
        statement: VerifiedRecoveryStatement,
        handoff_records: tuple[dict, ...],
        handoff_id: str,
    ) -> HandoffObservation:
        parent_identity = self.native_api.identity(self.parent_handle)
        descriptor = self.native_api.descriptor(self.parent_handle)
        self.native_api.verify_exact_handle_path(
            self.parent_handle,
            INSTALLER_PARENT_ROOT,
        )
        blockers = []
        if (
            parent_identity.get("object_id") != self.parent_identity
            or parent_identity.get("is_directory") is not True
            or parent_identity.get("is_reparse") is not False
            or parent_identity.get("delete_pending") is not False
            or descriptor != self.parent_descriptor
            or descriptor != self.native_api.restricted_staging_descriptor()
        ):
            blockers.append("installer parent native binding changed")

        core_status = self.account_adapter.account_status(
            "VAQYRON-CoreOwner"
        )
        reader_status = self.account_adapter.account_status(
            "VAQYRON-MinerReader"
        )
        core_sid = _confirmed_sid(journal, "VAQYRON-CoreOwner")
        core_sid_exists = self._sid_is_mapped(core_sid)
        preserved_binding = _preserved_core_account_binding(
            audit_records[0]["evidence"],
            journal_sha256,
        )
        accounts_preserved = ()
        if preserved_binding is not None:
            if core_status == "exists" and core_sid_exists:
                snapshot = self.account_adapter._query_account_snapshot(
                    "VAQYRON-CoreOwner"
                )
                observed = AccountEvidence(
                    name=snapshot.get("name"),
                    sid=snapshot.get("sid"),
                    enabled=not bool(snapshot.get("flags", 0) & 0x0002),
                    standard_privilege=snapshot.get("privilege") == 1,
                    groups=tuple(sorted(
                        snapshot.get("group_memberships", ())
                    )),
                    external_use=None,
                    changed_since_attempt=True,
                )
                if (
                    snapshot.get("name") == preserved_binding[0]
                    and snapshot.get("sid") == preserved_binding[1]
                    and self.account_adapter.resolve_sid(
                        "VAQYRON-CoreOwner"
                    ) == preserved_binding[1]
                    and account_observation_sha256(observed)
                        == preserved_binding[2]
                ):
                    accounts_preserved = (preserved_binding,)
                else:
                    blockers.append(
                        "preserved CoreOwner identity or state changed"
                    )
            else:
                blockers.append(
                    "preserved CoreOwner account or SID is unavailable"
                )
        accounts_absent = tuple(
            name
            for name, status in (
                ("VAQYRON-CoreOwner", core_status),
                ("VAQYRON-MinerReader", reader_status),
            )
            if status == "not-found"
            and not (
                name == "VAQYRON-CoreOwner" and core_sid_exists
            )
        )
        if core_status not in ("not-found", "exists") or reader_status not in (
            "not-found",
            "exists",
        ):
            blockers.append("trial account status is ambiguous")
        if core_status == "not-found" and core_sid_exists:
            blockers.append(
                "recorded CoreOwner SID still resolves to an account"
            )
        if (
            preserved_binding is not None
            and core_status == "exists"
            and not core_sid_exists
        ):
            blockers.append(
                "preserved CoreOwner SID does not resolve to an account"
            )

        runtime_root_absent = self._runtime_root_absent()
        password_state = self._verified_password_state(
            journal,
            audit_records,
            statement,
        )
        names = self.native_api.enumerate_directory_names(
            self.parent_handle
        )
        allowed = {
            "installation-state.json",
            "installation-state.json.lock",
            RECOVERY_LOG_NAME,
            VERIFICATION_RECORD_NAME,
            REVIEW_EVIDENCE_NAME,
            HANDOFF_LOG_NAME,
            ATTEMPT7_JOURNAL_NAME,
            ATTEMPT7_LOCK_NAME,
            _reservation_name(handoff_id),
        }
        unexpected = tuple(sorted(
            name for name in names
            if name.casefold() not in {
                value.casefold() for value in allowed
            }
        ))
        for name in names:
            if name.casefold() not in {value.casefold() for value in allowed}:
                continue
            child = self.native_api.open_relative(
                self.parent_handle,
                name,
            )
            try:
                child_identity = self.native_api.identity(child)
                if (
                    child_identity.get("is_directory") is not False
                    or child_identity.get("is_reparse") is not False
                    or child_identity.get("delete_pending") is not False
                    or child_identity.get("hard_link_count") != 1
                ):
                    unexpected += (name,)
                self.native_api.verify_exact_handle_path(
                    child,
                    str(PureWindowsPath(INSTALLER_PARENT_ROOT).joinpath(name)),
                )
            finally:
                self.native_api.close_handle(child)
        if (
            self._read_child(INSTALLER_PARENT_ROOT, RECOVERY_LOG_NAME)
                is None
            or self._read_child(
                INSTALLER_PARENT_ROOT, "installation-state.json"
            ) is None
            or self._read_child(
                INSTALLER_PARENT_ROOT, "installation-state.json.lock"
            ) is None
        ):
            blockers.append(
                "original journal, recovery log, or lock is missing"
            )
        statement_payload = statement.payload
        evidence_bytes = self._read_child(
            INSTALLER_PARENT_ROOT,
            REVIEW_EVIDENCE_NAME,
        )
        if (
            evidence_bytes is None
            or _sha256(evidence_bytes)
                != statement_payload["review_evidence_sha256"]
        ):
            blockers.append("review evidence file digest mismatch")
        journal_bytes = self._read_child(
            INSTALLER_PARENT_ROOT,
            "installation-state.json",
        )
        if (
            journal_bytes is None
            or _sha256(journal_bytes) != journal_sha256
        ):
            blockers.append("original journal bytes changed")
        handoff_bytes = self._read_child(
            INSTALLER_PARENT_ROOT,
            HANDOFF_LOG_NAME,
        )
        if handoff_records and handoff_bytes is None:
            blockers.append("handoff log disappeared")
        elif handoff_records and handoff_bytes != b"".join(
            _canonical_json(record) + b"\n"
            for record in handoff_records
        ):
            blockers.append("handoff log bytes changed")
        recovery_bytes = self._read_child(
            INSTALLER_PARENT_ROOT,
            RECOVERY_LOG_NAME,
        )
        if (
            recovery_bytes is None
            or recovery_bytes != b"".join(
                _canonical_json(record) + b"\n"
                for record in audit_records
            )
        ):
            blockers.append("recovery audit bytes changed")
        verification_bytes = self._read_child(
            INSTALLER_PARENT_ROOT,
            VERIFICATION_RECORD_NAME,
        )
        if (
            verification_bytes is None
            or _sha256(verification_bytes) != statement.record_sha256
        ):
            blockers.append("signed verification record changed")

        target_state, reservation_state, attempt7_lock_present = (
            self._attempt7_artifacts(
            handoff_id,
            handoff_records,
            )
        )
        return HandoffObservation(
            parent_identity=parent_identity["object_id"],
            parent_descriptor_sha256=_sha256(_canonical_json(descriptor)),
            accounts_absent=accounts_absent,
            accounts_preserved=accounts_preserved,
            runtime_root_absent=runtime_root_absent,
            password_state=password_state,
            unexpected_entries=unexpected,
            attempt7_journal_state=target_state,
            reservation_state=reservation_state,
            attempt7_lock_present=attempt7_lock_present,
            blockers=tuple(blockers),
        )

    def create_reservation(self, plan: RecoveryHandoffPlan) -> str:
        name = _reservation_name(plan.handoff_id)
        payload = (
            f"VAQYRON-ATTEMPT7-HANDOFF-V1\n{plan.handoff_id}\n"
        ).encode("ascii")
        self._create_relative_file(name, payload)
        return _sha256(payload)

    def create_or_verify_fresh_journal(
        self,
        plan: RecoveryHandoffPlan,
        proof: Attempt7HandoffProof,
        *,
        allow_existing: bool,
        require_existing: bool = False,
    ) -> tuple[tuple[int, str], str]:
        target_path = Path(plan.target_journal_path)
        store = InstallationStateStore(str(target_path))
        store.bind_native_parent(
            api=self.api,
            handle=self.parent_handle,
            expected_identity=self.parent_identity,
            expected_descriptor=self.parent_descriptor,
            expected_path=INSTALLER_PARENT_ROOT,
            attempt7_handoff_proof=proof,
        )
        reservation = self._read_child(
            INSTALLER_PARENT_ROOT,
            _reservation_name(plan.handoff_id),
        )
        expected_reservation = (
            f"VAQYRON-ATTEMPT7-HANDOFF-V1\n{plan.handoff_id}\n"
        ).encode("ascii")
        if reservation != expected_reservation:
            raise RecoveryHandoffError(
                "handoff reservation is missing or altered"
            )
        with store.exclusive_lock():
            journal_bytes = self._read_child(
                INSTALLER_PARENT_ROOT,
                ATTEMPT7_JOURNAL_NAME,
            )
            if journal_bytes is None:
                if require_existing:
                    raise RecoveryHandoffError(
                        "journal creation record exists but target is absent"
                    )
                self._create_relative_file(
                    ATTEMPT7_JOURNAL_NAME,
                    _initial_journal_bytes(),
                )
                journal_bytes = self._read_child(
                    INSTALLER_PARENT_ROOT,
                    ATTEMPT7_JOURNAL_NAME,
                )
            elif not allow_existing:
                raise RecoveryHandoffError(
                    "Attempt #7 journal collision"
                )
            if journal_bytes != _initial_journal_bytes():
                raise RecoveryHandoffError(
                    "Attempt #7 journal is not an untouched fresh journal"
                )
            current = store.load()
            if current != _initial_journal():
                raise RecoveryHandoffError(
                    "Attempt #7 journal schema is not fresh"
                )
            journal_handle = self.native_api.open_relative(
                self.parent_handle,
                ATTEMPT7_JOURNAL_NAME,
                directory_only=False,
                desired_access=(
                    self.native_api.GENERIC_READ
                    | self.native_api.READ_CONTROL
                    | self.native_api.FILE_READ_ATTRIBUTES
                ),
                share_mode=self.native_api.FILE_SHARE_READ,
            )
            try:
                identity = self.native_api.identity(journal_handle)
                if (
                    identity.get("is_directory") is not False
                    or identity.get("is_reparse") is not False
                    or identity.get("hard_link_count") != 1
                    or self._read_handle(journal_handle)
                        != journal_bytes
                ):
                    raise RecoveryHandoffError(
                        "Attempt #7 journal identity or bytes are unsafe"
                    )
                self.native_api.verify_exact_handle_path(
                    journal_handle,
                    plan.target_journal_path,
                )
                return identity["object_id"], _sha256(journal_bytes)
            finally:
                self.native_api.close_handle(journal_handle)

    def verify_completed_handoff(
        self,
        plan: RecoveryHandoffPlan,
        proof: Attempt7HandoffProof,
    ) -> bool:
        records = RecoveryHandoffLog.for_journal(
            self.journal_store
        ).read()
        if (
            not records
            or records[-1]["status"] != "complete"
            or records[-1]["handoff_id"] != plan.handoff_id
        ):
            return False
        try:
            if self._read_child(
                INSTALLER_PARENT_ROOT,
                ATTEMPT7_LOCK_NAME,
            ) is None:
                return False
            store = InstallationStateStore(plan.target_journal_path)
            store.bind_native_parent(
                api=self.api,
                handle=self.parent_handle,
                expected_identity=self.parent_identity,
                expected_descriptor=self.parent_descriptor,
                expected_path=INSTALLER_PARENT_ROOT,
                attempt7_handoff_proof=proof,
            )
            current = store.load()
            target = self.native_api.open_relative(
                self.parent_handle,
                ATTEMPT7_JOURNAL_NAME,
                directory_only=False,
                desired_access=(
                    self.native_api.GENERIC_READ
                    | self.native_api.READ_CONTROL
                    | self.native_api.FILE_READ_ATTRIBUTES
                ),
                share_mode=self.native_api.FILE_SHARE_READ,
            )
            try:
                identity = self.native_api.identity(target)
                if not (
                    identity.get("is_directory") is False
                    and identity.get("is_reparse") is False
                    and identity.get("delete_pending") is False
                    and identity.get("hard_link_count") == 1
                ):
                    return False
                self.native_api.verify_exact_handle_path(
                    target,
                    plan.target_journal_path,
                )
                if current == _initial_journal():
                    actual = self._read_handle(target)
                    expected_detail = _journal_identity_detail(
                        identity["object_id"],
                        _sha256(actual),
                    )
                    creation = next(
                        item
                        for item in reversed(records)
                        if item["status"] == "journal-created"
                    )
                    if (
                        actual != _initial_journal_bytes()
                        or creation["detail"] != expected_detail
                    ):
                        return False
                return True
            finally:
                self.native_api.close_handle(target)
        except (
            RecoveryHandoffError,
            InstallationStateError,
            OSError,
        ):
            return False
        return False

    def _runtime_root_absent(self) -> bool:
        try:
            root = self.native_api.open_relative(
                self.parent_handle,
                PureWindowsPath(TRIAL_RUNTIME_ROOT).name,
                directory_only=True,
            )
        except acl_policy.AclPolicyError as exc:
            if exc.native_status in (
                self.native_api.STATUS_OBJECT_NAME_NOT_FOUND,
                self.native_api.STATUS_OBJECT_PATH_NOT_FOUND,
            ):
                return True
            return False
        else:
            self.native_api.close_handle(root)
            return False

    def _verified_password_state(
        self,
        journal,
        audit_records,
        statement,
    ) -> str:
        evidence = audit_records[0]["evidence"]
        password = evidence.get("password_record")
        record = _single_uncertain_password_record(journal)
        signed = statement.payload["native_postconditions"][
            "password_record"
        ]
        completed = {
            item["action_id"]
            for item in audit_records
            if item["status"] == "step-complete"
        }
        if (
            evidence.get("password_resolution") != "absent-verified"
            or evidence.get("password_file_present") is not False
            or type(password) is not dict
            or password.get("file_identity") is not None
            or password.get("key") != signed.get("reference")
            or record[0] != signed.get("reference")
            or record[1].get("file_identity") is not None
            or signed.get("resolution") != "absent-verified"
            or signed.get("file_identity") is not None
            or signed.get("directory_identity")
                != record[1].get("directory_identity")
            or "password:absent-verified" not in completed
        ):
            return "unverified"
        return "absent-verified"

    def _attempt7_artifacts(
        self,
        handoff_id: str,
        handoff_records: tuple[dict, ...],
    ) -> tuple[str, str, bool]:
        names = {
            item.casefold()
            for item in self.native_api.enumerate_directory_names(
                self.parent_handle
            )
        }
        has_target = ATTEMPT7_JOURNAL_NAME.casefold() in names
        has_reservation = _reservation_name(handoff_id).casefold() in names
        has_attempt7_lock = ATTEMPT7_LOCK_NAME.casefold() in names
        transaction_started = bool(
            handoff_records
            and handoff_records[0]["handoff_id"] == handoff_id
        )
        transaction_complete = bool(
            handoff_records
            and handoff_records[-1]["status"] == "complete"
        )
        if not has_target:
            target_state = "absent"
        elif not transaction_started or not has_reservation:
            target_state = "conflict"
        elif transaction_complete:
            try:
                InstallationStateStore(
                    str(
                        Path(self.journal_store.path).with_name(
                            ATTEMPT7_JOURNAL_NAME
                        )
                    )
                ).load()
            except InstallationStateError:
                target_state = "conflict"
            else:
                target_state = "complete"
        else:
            target_bytes = self._read_child(
                INSTALLER_PARENT_ROOT,
                ATTEMPT7_JOURNAL_NAME,
            )
            target_state = (
                "fresh"
                if target_bytes == _initial_journal_bytes()
                else "conflict"
            )
        if has_reservation == transaction_started:
            reservation_state = "matching" if has_reservation else "absent"
        else:
            reservation_state = "conflict"
        if has_reservation:
            expected_reservation = (
                f"VAQYRON-ATTEMPT7-HANDOFF-V1\n{handoff_id}\n"
            ).encode("ascii")
            if self._read_child(
                INSTALLER_PARENT_ROOT,
                _reservation_name(handoff_id),
            ) != expected_reservation:
                reservation_state = "conflict"
        if has_attempt7_lock and not transaction_started:
            target_state = "conflict"
        return target_state, reservation_state, has_attempt7_lock

    def _read_child(self, parent_path: str, name: str) -> bytes | None:
        try:
            handle = self.native_api.open_relative(
                self.parent_handle,
                name,
                directory_only=False,
                desired_access=(
                    self.native_api.GENERIC_READ
                    | self.native_api.READ_CONTROL
                    | self.native_api.FILE_READ_ATTRIBUTES
                ),
                share_mode=self.native_api.FILE_SHARE_READ,
            )
        except acl_policy.AclPolicyError as exc:
            if exc.native_status in (
                self.native_api.STATUS_OBJECT_NAME_NOT_FOUND,
                self.native_api.STATUS_OBJECT_PATH_NOT_FOUND,
            ):
                return None
            raise RecoveryHandoffError(
                f"installer parent entry {name} cannot be inspected"
            ) from exc
        try:
            identity = self.native_api.identity(handle)
            if (
                identity.get("is_directory") is not False
                or identity.get("is_reparse") is not False
                or identity.get("delete_pending") is not False
                or identity.get("hard_link_count") != 1
            ):
                raise RecoveryHandoffError(
                    f"installer parent entry {name} is unsafe"
                )
            expected = str(PureWindowsPath(parent_path).joinpath(name))
            self.native_api.verify_exact_handle_path(handle, expected)
            return self._read_handle(handle)
        finally:
            self.native_api.close_handle(handle)

    def _read_handle(self, handle) -> bytes:
        position = ctypes.c_int64()
        if not self.native_api._kernel32.SetFilePointerEx(
            handle,
            0,
            ctypes.byref(position),
            0,
        ):
            raise self.native_api._last_error("SetFilePointerEx")
        chunks = []
        total = 0
        while True:
            buffer = ctypes.create_string_buffer(1024 * 1024)
            count = wintypes.DWORD()
            if not self.native_api._kernel32.ReadFile(
                handle,
                buffer,
                len(buffer),
                ctypes.byref(count),
                None,
            ):
                raise self.native_api._last_error("ReadFile")
            if not count.value:
                return b"".join(chunks)
            total += count.value
            if total > 16 * 1024 * 1024:
                raise RecoveryHandoffError(
                    "installer evidence file exceeds the read limit"
                )
            chunks.append(buffer.raw[:count.value])

    def _sid_is_mapped(self, sid: str) -> bool:
        advapi = self.native_api._advapi32
        advapi.LookupAccountSidW.argtypes = (
            wintypes.LPCWSTR,
            ctypes.c_void_p,
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
        )
        advapi.LookupAccountSidW.restype = wintypes.BOOL
        sid_pointer = ctypes.c_void_p()
        if not advapi.ConvertStringSidToSidW(
            sid,
            ctypes.byref(sid_pointer),
        ):
            raise self.native_api._last_error("ConvertStringSidToSidW")
        try:
            name_length = wintypes.DWORD(0)
            domain_length = wintypes.DWORD(0)
            use = wintypes.DWORD()
            found = advapi.LookupAccountSidW(
                None,
                sid_pointer,
                None,
                ctypes.byref(name_length),
                None,
                ctypes.byref(domain_length),
                ctypes.byref(use),
            )
            if found:
                return True
            error = ctypes.get_last_error()
            if error == 1332:
                return False
            if error == 122:
                return True
            raise self.native_api._last_error("LookupAccountSidW")
        finally:
            self.native_api._kernel32.LocalFree(sid_pointer)

    def _create_relative_file(self, name: str, payload: bytes) -> None:
        if (
            not isinstance(payload, bytes)
            or not payload
            or not isinstance(name, str)
            or name in ("", ".", "..")
            or any(character in name for character in "\\/:")
        ):
            raise RecoveryHandoffError("unsafe handoff file creation request")
        self.verify_parent_binding()
        name_buffer = ctypes.create_unicode_buffer(name)
        name_length = len(name.encode("utf-16-le"))
        unicode_name = acl_policy._UnicodeString(
            name_length,
            name_length + 2,
            ctypes.cast(name_buffer, ctypes.c_wchar_p),
        )
        attributes = acl_policy._ObjectAttributes(
            ctypes.sizeof(acl_policy._ObjectAttributes),
            self.parent_handle,
            ctypes.pointer(unicode_name),
            self.native_api.OBJ_CASE_INSENSITIVE
            | self.native_api.OBJ_DONT_REPARSE,
            None,
            None,
        )
        handle = ctypes.c_void_p()
        io_status = acl_policy._IoStatusBlock()
        status = self.native_api._ntdll.NtCreateFile(
            ctypes.byref(handle),
            self.native_api.GENERIC_WRITE
            | self.native_api.GENERIC_READ
            | self.native_api.READ_CONTROL
            | self.native_api.FILE_READ_ATTRIBUTES
            | self.native_api.SYNCHRONIZE,
            ctypes.byref(attributes),
            ctypes.byref(io_status),
            None,
            self.native_api.FILE_ATTRIBUTE_NORMAL,
            self.native_api.FILE_SHARE_READ,
            self.native_api.FILE_CREATE,
            self.native_api.FILE_NON_DIRECTORY_FILE
            | self.native_api.FILE_SYNCHRONOUS_IO_NON_ALERT
            | self.native_api.FILE_OPEN_REPARSE_POINT
            | self.native_api.FILE_WRITE_THROUGH,
            None,
            0,
        )
        if status != 0:
            raise RecoveryHandoffError(
                f"exclusive handoff file creation failed: "
                f"NTSTATUS 0x{status & 0xFFFFFFFF:08X}"
            )
        if not handle.value or io_status.information != self.native_api.FILE_CREATE:
            if handle.value:
                self.native_api.close_handle(handle)
            raise RecoveryHandoffError(
                "handoff file creation returned an unexpected result"
            )
        try:
            total = 0
            while total < len(payload):
                remaining = payload[total:]
                buffer = ctypes.create_string_buffer(remaining)
                written = wintypes.DWORD()
                if not self.native_api._kernel32.WriteFile(
                    handle,
                    buffer,
                    len(remaining),
                    ctypes.byref(written),
                    None,
                ):
                    raise self.native_api._last_error("WriteFile")
                if not written.value:
                    raise RecoveryHandoffError(
                        "handoff file write made no progress"
                    )
                total += written.value
            if not self.native_api._kernel32.FlushFileBuffers(handle):
                raise self.native_api._last_error("FlushFileBuffers")
            identity = self.native_api.identity(handle)
            if (
                identity.get("is_directory") is not False
                or identity.get("is_reparse") is not False
                or identity.get("hard_link_count") != 1
                or self._read_handle(handle) != payload
            ):
                raise RecoveryHandoffError(
                    "handoff file readback or identity mismatch"
                )
            self.native_api.verify_exact_handle_path(
                handle,
                str(
                    PureWindowsPath(INSTALLER_PARENT_ROOT).joinpath(name)
                ),
            )
            self.verify_parent_binding()
        finally:
            self.native_api.close_handle(handle)


def load_attempt7_proof(
    *,
    journal_store,
    audit_log: RecoveryAuditLog,
    handoff_log: RecoveryHandoffLog,
    adapter: HandoffAdapter,
    expected_journal_sha256: str,
) -> Attempt7HandoffProof:
    coordinator = RecoveryHandoffCoordinator(
        journal_store,
        audit_log,
        adapter,
        expected_journal_sha256=expected_journal_sha256,
        handoff_log=handoff_log,
    )
    plan = coordinator.plan()
    if (
        not plan.eligible
        or not plan.handoff_records
        or plan.handoff_records[-1]["status"] != "complete"
    ):
        raise RecoveryHandoffError(
            "Attempt #7 handoff is incomplete or its postconditions changed"
        )
    proof = _proof_for_plan(
        plan,
        validation_context=_Attempt7ProofContext(coordinator),
    )
    if not adapter.verify_completed_handoff(plan, proof):
        raise RecoveryHandoffError(
            "Attempt #7 handoff postconditions are not verified"
        )
    return proof


def validate_attempt7_proof(
    journal_store,
    proof: Attempt7HandoffProof | None,
    *,
    expected_parent_identity: tuple[int, str] | None = None,
    revalidate_context: bool = True,
) -> bool:
    if (
        type(proof) is not Attempt7HandoffProof
        or proof.authenticated is not True
        or Path(journal_store.path).name != ATTEMPT7_JOURNAL_NAME
        or os.path.normcase(os.path.abspath(journal_store.path))
            != os.path.normcase(os.path.abspath(proof.target_journal_path))
        or not _is_digest(proof.handoff_id)
        or not _is_digest(proof.recovery_id)
        or not _is_digest(proof.journal_sha256)
        or not _is_digest(proof.verification_record_sha256)
        or (
            expected_parent_identity is not None
            and proof.parent_identity != expected_parent_identity
        )
    ):
        return False
    if revalidate_context and proof._validation_context is not None:
        try:
            current = journal_store.load()
        except InstallationStateError:
            return False
        if current["status"] != InstallationStatus.NOT_INSTALLED.value:
            return True
        try:
            return proof._validation_context.validate(proof)
        except (
            RecoveryHandoffError,
            RecoveryError,
            InstallationStateError,
            OSError,
        ):
            return False
    return True


def validate_attempt7_journal_path(
    journal_store,
    expected_parent_path: str,
) -> bool:
    parent = Path(expected_parent_path)
    if (
        os.path.normcase(os.path.abspath(journal_store.path))
        == os.path.normcase(
            os.path.abspath(parent / "installation-state.json")
        )
    ):
        return True
    if (
        os.path.normcase(os.path.abspath(journal_store.path))
        != os.path.normcase(
            os.path.abspath(parent / ATTEMPT7_JOURNAL_NAME)
        )
    ):
        return False
    binding = getattr(journal_store, "_native_parent_binding", None)
    expected_identity = binding[2] if binding is not None else None
    return validate_attempt7_proof(
        journal_store,
        getattr(journal_store, "_attempt7_handoff_proof", None),
        expected_parent_identity=expected_identity,
    )


def _validate_readiness(
    statement: VerifiedRecoveryStatement,
    journal: Mapping,
    journal_sha256: str,
    audit_records: tuple[dict, ...],
) -> None:
    if (
        type(statement) is not VerifiedRecoveryStatement
        or statement.authenticated is not True
    ):
        raise RecoveryHandoffError(
            "authenticated independent recovery verification is required"
        )
    payload = statement.payload
    expected_fields = {
        "schema",
        "recovery_status",
        "recovery_id",
        "journal_sha256",
        "audit_head_sha256",
        "reviewer",
        "reviewer_subject",
        "reviewer_certificate_thumbprint",
        "review_evidence_sha256",
        "native_postconditions",
    }
    if (
        type(payload) is not dict
        or set(payload) != expected_fields
        or payload.get("schema") != VERIFICATION_SCHEMA
        or payload.get("recovery_status") != "complete"
        or not _is_digest(statement.record_sha256)
        or payload.get("journal_sha256") != journal_sha256
        or not audit_records
        or audit_records[-1]["status"] != "complete"
        or audit_records[-1]["journal_sha256"] != journal_sha256
        or payload.get("recovery_id") != audit_records[-1]["recovery_id"]
        or payload.get("audit_head_sha256")
            != audit_records[-1]["record_hash"]
        or payload.get("reviewer_certificate_thumbprint")
            != statement.signer.thumbprint
        or payload.get("reviewer_subject") != statement.signer.subject
        or not _valid_text(payload.get("reviewer"))
        or not _valid_text(payload.get("reviewer_subject"))
        or not _THUMBPRINT.fullmatch(
            payload.get("reviewer_certificate_thumbprint", "")
        )
        or not _is_digest(payload.get("review_evidence_sha256"))
    ):
        raise RecoveryHandoffError(
            "signed verification does not bind to completed recovery evidence"
        )
    _validate_native_postconditions(payload, journal, audit_records)


def _validate_native_postconditions(payload, journal, audit_records):
    required = {
        "accounts_absent",
        "accounts_preserved",
        "trial_runtime_absent",
        "password_record",
        "directories_absent",
        "installer_parent",
        "completed_action_ids",
    }
    native = payload.get("native_postconditions")
    if type(native) is not dict or set(native) != required:
        raise RecoveryHandoffError(
            "signed native postcondition inventory is invalid"
        )
    core_sid = _confirmed_sid(journal, "VAQYRON-CoreOwner")
    expected_accounts = [
        {"name": "VAQYRON-CoreOwner", "sid": core_sid},
        {"name": "VAQYRON-MinerReader", "sid": None},
    ]
    if native["trial_runtime_absent"] is not True:
        raise RecoveryHandoffError(
            "signed account or runtime postconditions are incomplete"
        )
    key, record = _single_uncertain_password_record(journal)
    password = native["password_record"]
    if (
        type(password) is not dict
        or set(password) != {
            "reference",
            "file_identity",
            "resolution",
            "directory_identity",
        }
        or password.get("reference") != key
        or password.get("file_identity") is not None
        or password.get("resolution") != "absent-verified"
        or password.get("directory_identity")
            != record.get("directory_identity")
    ):
        raise RecoveryHandoffError(
            "signed password postcondition is incomplete"
        )
    parent = native["installer_parent"]
    if (
        type(parent) is not dict
        or set(parent) != {
            "identity",
            "owner_sid",
            "descriptor_sha256",
        }
        or _identity_from_value(parent["identity"]) is None
        or parent.get("owner_sid") != SYSTEM_SID
        or not _is_digest(parent.get("descriptor_sha256"))
    ):
        raise RecoveryHandoffError(
            "signed installer parent evidence is invalid"
        )
    expected_directories = _validate_recovery_directory_evidence(
        journal,
        audit_records[0]["evidence"],
        _identity_from_value(parent["identity"]),
    )
    if native.get("directories_absent") != expected_directories:
        raise RecoveryHandoffError(
            "signed native directory postconditions are incomplete"
        )
    expected_action_ids = _expected_action_ids(audit_records[0]["evidence"])
    audit_evidence = audit_records[0]["evidence"]
    core_evidence = audit_evidence.get("account_evidence", {}).get(
        "VAQYRON-CoreOwner"
    )
    adjudications = audit_evidence.get("adjudications")
    core_adjudications = [
        item
        for item in adjudications if type(item) is dict
        and item.get("account_name") == "VAQYRON-CoreOwner"
        and item.get("account_sid") == core_sid
    ] if type(adjudications) is list else []
    account_actions = audit_evidence.get("account_actions")
    preservation_action = [
        ["preserve-account-with-authorization", "VAQYRON-CoreOwner"]
    ]
    deletion_action = [
        ["delete-account-after-adjudication", "VAQYRON-CoreOwner"]
    ]
    reconciliation_action = [
        ["reconcile-manually-deleted-account", "VAQYRON-CoreOwner"]
    ]
    if account_actions == preservation_action:
        preserved = _validate_preservation_evidence(
            audit_evidence,
            core_evidence,
            core_adjudications,
            core_sid,
            audit_records[0]["journal_sha256"],
            payload.get("reviewer"),
        )
        expected_accounts_absent = [
            {"name": "VAQYRON-MinerReader", "sid": None},
        ]
        expected_accounts_preserved = [preserved]
    elif account_actions == deletion_action:
        if (
            type(core_evidence) is not dict
            or core_evidence.get("sid") != core_sid
            or core_evidence.get("standard_privilege") is not False
            or type(core_evidence.get("groups")) is not list
            or not core_evidence["groups"]
            or core_evidence.get("external_use") is not False
            or core_evidence.get("changed_since_attempt") is not True
            or len(core_adjudications) != 1
            or core_adjudications[0].get("decision") != "delete"
            or not _valid_text(core_adjudications[0].get("reviewer"))
            or not _is_digest(core_adjudications[0].get("evidence_sha256"))
        ):
            raise RecoveryHandoffError(
                "CoreOwner recovery lacks exact manual adjudication evidence"
            )
        expected_accounts_absent = expected_accounts
        expected_accounts_preserved = []
    elif account_actions == reconciliation_action:
        _validate_absence_reconciliation_evidence(
            audit_evidence,
            core_sid,
            audit_records[0]["journal_sha256"],
            payload.get("reviewer"),
        )
        if core_evidence is not None or core_adjudications:
            raise RecoveryHandoffError(
                "manual-deletion reconciliation conflicts with account-state evidence"
            )
        expected_accounts_absent = expected_accounts
        expected_accounts_preserved = []
    else:
        raise RecoveryHandoffError(
            "CoreOwner recovery action is not exactly authorized"
        )
    if (
        native["accounts_absent"] != expected_accounts_absent
        or native["accounts_preserved"] != expected_accounts_preserved
    ):
        raise RecoveryHandoffError(
            "signed account postconditions do not match the recovery action"
        )
    completed = [
        item["action_id"]
        for item in audit_records
        if item["status"] == "step-complete"
    ]
    if (
        type(native["completed_action_ids"]) is not list
        or native["completed_action_ids"] != expected_action_ids
        or completed != expected_action_ids
    ):
        raise RecoveryHandoffError(
            "signed action history does not match the recovery audit"
        )


def _validate_absence_reconciliation_evidence(
    audit_evidence,
    core_sid,
    journal_sha256,
    signed_reviewer,
):
    absence = audit_evidence.get("absence_evidence")
    authorization = audit_evidence.get("absence_authorization")
    evidence_fields = {
        "account_name",
        "account_sid",
        "journal_sha256",
        "observed_at",
        "name_lookup_result",
        "sid_lookup_result",
    }
    authorization_fields = {
        "account_name",
        "account_sid",
        "journal_sha256",
        "absence_evidence_sha256",
        "reviewer",
        "review_evidence_sha256",
        "deletion_authorizer",
        "deletion_evidence_sha256",
        "confirmation",
    }
    if (
        type(absence) is not dict
        or set(absence) != evidence_fields
        or type(authorization) is not dict
        or set(authorization) != authorization_fields
    ):
        raise RecoveryHandoffError(
            "manual-deletion reconciliation evidence is incomplete"
        )
    evidence = AccountAbsenceEvidence(
        account_name=absence["account_name"],
        account_sid=absence["account_sid"],
        journal_sha256=absence["journal_sha256"],
        observed_at=absence["observed_at"],
        name_lookup_result=absence["name_lookup_result"],
        sid_lookup_result=absence["sid_lookup_result"],
    )
    reviewed = AccountAbsenceReconciliationAuthorization(
        account_name=authorization["account_name"],
        account_sid=authorization["account_sid"],
        journal_sha256=authorization["journal_sha256"],
        absence_evidence_sha256=authorization[
            "absence_evidence_sha256"
        ],
        reviewer=authorization["reviewer"],
        review_evidence_sha256=authorization["review_evidence_sha256"],
        deletion_authorizer=authorization["deletion_authorizer"],
        deletion_evidence_sha256=authorization[
            "deletion_evidence_sha256"
        ],
        confirmation=authorization["confirmation"],
    )
    if (
        core_sid != RECONCILIATION_CORE_SID
        or not validate_account_absence_evidence(
            evidence,
            journal_sha256=journal_sha256,
            require_fresh=False,
        )
        or reviewed.account_name != evidence.account_name
        or reviewed.account_sid != core_sid
        or reviewed.journal_sha256 != journal_sha256
        or reviewed.absence_evidence_sha256
            != account_absence_evidence_sha256(evidence)
        or not _valid_text(reviewed.reviewer)
        or not _valid_text(reviewed.deletion_authorizer)
        or reviewed.reviewer == reviewed.deletion_authorizer
        or reviewed.reviewer == signed_reviewer
        or reviewed.deletion_authorizer == signed_reviewer
        or not _is_digest(reviewed.review_evidence_sha256)
        or not _is_digest(reviewed.deletion_evidence_sha256)
        or reviewed.confirmation
            != account_absence_confirmation(evidence, reviewed)
    ):
        raise RecoveryHandoffError(
            "manual-deletion reconciliation binding is invalid"
        )


def _validate_preservation_evidence(
    audit_evidence,
    core_evidence,
    core_adjudications,
    core_sid,
    journal_sha256,
    signed_reviewer,
):
    if (
        type(core_evidence) is not dict
        or core_evidence.get("name") != "VAQYRON-CoreOwner"
        or core_evidence.get("sid") != core_sid
        or type(core_evidence.get("enabled")) is not bool
        or type(core_evidence.get("standard_privilege")) is not bool
        or type(core_evidence.get("groups")) is not list
        or any(type(group) is not str for group in core_evidence["groups"])
        or (
            core_evidence.get("external_use") is not None
            and type(core_evidence.get("external_use")) is not bool
        )
        or type(core_evidence.get("changed_since_attempt")) is not bool
    ):
        raise RecoveryHandoffError(
            "preserved CoreOwner state evidence is invalid"
        )
    account = AccountEvidence(
        name=core_evidence["name"],
        sid=core_evidence["sid"],
        enabled=core_evidence["enabled"],
        standard_privilege=core_evidence["standard_privilege"],
        groups=tuple(core_evidence["groups"]),
        external_use=core_evidence["external_use"],
        changed_since_attempt=core_evidence["changed_since_attempt"],
    )
    observed_state_sha256 = account_observation_sha256(account)
    evidence_sha256 = account_evidence_sha256(account)
    if (
        type(core_adjudications) is not list
        or len(core_adjudications) != 1
        or core_adjudications[0].get("decision") != "preserve"
        or not _valid_text(core_adjudications[0].get("reviewer"))
        or core_adjudications[0].get("evidence_sha256") != evidence_sha256
    ):
        raise RecoveryHandoffError(
            "preserved CoreOwner lacks matching manual adjudication"
        )
    authorization = audit_evidence.get("preservation_authorization")
    auth_fields = {
        "account_name",
        "account_sid",
        "journal_sha256",
        "observed_state_sha256",
        "evidence_sha256",
        "authorizer",
        "confirmation",
    }
    expected_confirmation = (
        f"PRESERVE|VAQYRON-CoreOwner|{core_sid}|{journal_sha256}|"
        f"{observed_state_sha256}"
    )
    if (
        type(authorization) is not dict
        or set(authorization) != auth_fields
        or authorization.get("account_name") != "VAQYRON-CoreOwner"
        or authorization.get("account_sid") != core_sid
        or authorization.get("journal_sha256") != journal_sha256
        or authorization.get("observed_state_sha256")
            != observed_state_sha256
        or authorization.get("evidence_sha256") != evidence_sha256
        or not _valid_text(authorization.get("authorizer"))
        or authorization.get("confirmation") != expected_confirmation
    ):
        raise RecoveryHandoffError(
            "preserved CoreOwner authorization is invalid"
        )
    reviews = audit_evidence.get("account_reviews")
    core_reviews = [
        item for item in reviews
        if type(item) is dict
        and item.get("account_name") == "VAQYRON-CoreOwner"
        and item.get("account_sid") == core_sid
    ] if type(reviews) is list else []
    review_fields = {
        "account_name",
        "account_sid",
        "observed_state_sha256",
        "external_use",
        "changed_since_attempt",
        "reviewer",
        "evidence_sha256",
    }
    if (
        len(core_reviews) != 1
        or set(core_reviews[0]) != review_fields
        or core_reviews[0].get("observed_state_sha256")
            != observed_state_sha256
        or core_reviews[0].get("external_use")
            is not core_evidence.get("external_use")
        or core_reviews[0].get("changed_since_attempt")
            is not core_evidence.get("changed_since_attempt")
        or not _valid_text(core_reviews[0].get("reviewer"))
        or not _is_digest(core_reviews[0].get("evidence_sha256"))
        or authorization["authorizer"] in (
            core_reviews[0]["reviewer"],
            core_adjudications[0]["reviewer"],
            signed_reviewer,
        )
        or core_reviews[0]["reviewer"]
            == core_adjudications[0]["reviewer"]
    ):
        raise RecoveryHandoffError(
            "preserved CoreOwner review does not match observed state"
        )
    return {
        "name": "VAQYRON-CoreOwner",
        "sid": core_sid,
        "observed_state_sha256": observed_state_sha256,
        "journal_sha256": journal_sha256,
    }


def _validate_recovery_directory_evidence(
    journal,
    audit_evidence,
    installer_parent_identity,
):
    transaction = journal.get("native_payload_transaction")
    records = (
        transaction.get("records")
        if type(transaction) is dict
        else None
    )
    directory_evidence = audit_evidence.get("directory_evidence")
    if (
        type(records) is not dict
        or type(directory_evidence) is not dict
        or set(directory_evidence) != {
            "",
            "installation-state",
            "installation-state/protected-passwords",
        }
    ):
        raise RecoveryHandoffError(
            "recorded native directory inventory is incomplete"
        )
    root_identity = _identity_from_value(
        transaction.get("root_identity")
    )
    installation = records.get("installation-state")
    protected = records.get("installation-state/protected-passwords")
    if type(installation) is not dict or type(protected) is not dict:
        raise RecoveryHandoffError(
            "recorded native directory identities are incomplete"
        )
    installation_identity = _identity_from_value(
        installation.get("identity")
    )
    protected_identity = _identity_from_value(
        protected.get("identity")
    )
    expected = {
        "": (
            root_identity,
            installer_parent_identity,
            TRIAL_RUNTIME_ROOT,
            [["installation-state", list(installation_identity or ()), True, False]],
        ),
        "installation-state": (
            installation_identity,
            root_identity,
            TRIAL_RUNTIME_ROOT + r"\installation-state",
            [[
                "protected-passwords",
                list(protected_identity or ()),
                True,
                False,
            ]],
        ),
        "installation-state/protected-passwords": (
            protected_identity,
            installation_identity,
            TRIAL_RUNTIME_ROOT
            + r"\installation-state\protected-passwords",
            [],
        ),
    }
    if any(
        item[0] is None or item[1] is None
        for item in expected.values()
    ):
        raise RecoveryHandoffError(
            "recorded native directory identity is malformed"
        )
    expected_descriptor = (
        acl_policy._WindowsNativeApi.restricted_staging_descriptor()
    )
    for relative, (identity, parent_identity, path, children) in expected.items():
        item = directory_evidence[relative]
        if (
            type(item) is not dict
            or set(item) != {
                "path",
                "identity",
                "parent_identity",
                "handle_bound",
                "handle_path_matches",
                "is_directory",
                "is_reparse",
                "owner_sid",
                "descriptor",
                "children",
            }
            or item.get("path") != path
            or _identity_from_value(item.get("identity")) != identity
            or _identity_from_value(item.get("parent_identity"))
                != parent_identity
            or item.get("handle_bound") is not True
            or item.get("handle_path_matches") is not True
            or item.get("is_directory") is not True
            or item.get("is_reparse") is not False
            or item.get("owner_sid") != SYSTEM_SID
            or _canonical_json(item.get("descriptor"))
                != _canonical_json(expected_descriptor)
            or item.get("children") != children
        ):
            raise RecoveryHandoffError(
                f"recorded native directory evidence mismatch: {relative or '.'}"
            )
    action_evidence = audit_evidence.get("directory_actions")
    expected_actions = [
        [
            "remove-empty-directory-by-handle",
            relative,
            list(identity),
            list(parent_identity),
        ]
        for relative, (identity, parent_identity, _, _) in (
            (
                "installation-state/protected-passwords",
                expected["installation-state/protected-passwords"],
            ),
            ("installation-state", expected["installation-state"]),
            (".", expected[""]),
        )
    ]
    if action_evidence != expected_actions:
        raise RecoveryHandoffError(
            "recorded directory cleanup actions are inconsistent"
        )
    return [
        {
            "relative_path": relative,
            "identity": list(identity),
            "parent_identity": list(parent_identity),
            "result": "absent-verified",
        }
        for relative, (identity, parent_identity, _, _) in (
            (
                "installation-state/protected-passwords",
                expected["installation-state/protected-passwords"],
            ),
            ("installation-state", expected["installation-state"]),
            (".", expected[""]),
        )
    ]


def _expected_action_ids(evidence: Mapping) -> list[str]:
    result = []
    resolution = evidence.get("password_resolution")
    if resolution is not None:
        result.append("password:" + resolution)
    result.extend(
        "account:" + item[1]
        for item in evidence.get("account_actions", [])
        if type(item) is list and len(item) == 2
    )
    result.extend(
        "directory:" + item[1]
        for item in evidence.get("directory_actions", [])
        if type(item) is list and len(item) == 4
    )
    return result


def _preserved_core_account_binding(evidence, journal_sha256):
    if evidence.get("account_actions") != [
        ["preserve-account-with-authorization", "VAQYRON-CoreOwner"]
    ]:
        return None
    authorization = evidence.get("preservation_authorization")
    if (
        type(authorization) is not dict
        or authorization.get("account_name") != "VAQYRON-CoreOwner"
        or authorization.get("journal_sha256") != journal_sha256
    ):
        raise RecoveryHandoffError(
            "preserved CoreOwner binding is unavailable"
        )
    return (
        authorization.get("account_name"),
        authorization.get("account_sid"),
        authorization.get("observed_state_sha256"),
    )


def _confirmed_sid(journal, account_name):
    accounts = journal.get("accounts")
    if type(accounts) is not dict:
        raise RecoveryHandoffError("account journal is missing")
    entries = [
        item for item in accounts.get("confirmed", [])
        if type(item) is dict
        and item.get("name") == account_name
        and item.get("status") == "confirmed"
    ]
    if len(entries) != 1 or not _ACCOUNT_SID.fullmatch(
        entries[0].get("sid", "")
    ):
        raise RecoveryHandoffError(
            "exact confirmed account SID is unavailable"
        )
    return entries[0]["sid"]


def _single_uncertain_password_record(journal):
    records = journal.get("native_password_records")
    if type(records) is not dict:
        raise RecoveryHandoffError("password journal is missing")
    entries = [
        (key, value)
        for key, value in records.items()
        if type(value) is dict and value.get("status") == "uncertain"
    ]
    if len(entries) != 1:
        raise RecoveryHandoffError(
            "exactly one uncertain password record is required"
        )
    key, record = entries[0]
    if (
        type(key) is not str
        or not re.fullmatch(r"vaqyron-[0-9a-f]{32}", key)
        or record.get("file_identity") is not None
    ):
        raise RecoveryHandoffError(
            "uncertain password record identity is inconsistent"
        )
    return key, record


def _payload_parent_identity(payload):
    native = payload["native_postconditions"]["installer_parent"]
    identity = _identity_from_value(native["identity"])
    if identity is None:
        raise RecoveryHandoffError("signed parent identity is invalid")
    return identity


def _handoff_identity(statement, audit_records):
    evidence = {
        "recovery_id": statement.payload["recovery_id"],
        "journal_sha256": statement.payload["journal_sha256"],
        "audit_head_sha256": audit_records[-1]["record_hash"],
        "verification_record_sha256": statement.record_sha256,
        "review_evidence_sha256":
            statement.payload["review_evidence_sha256"],
        "parent_identity": _payload_parent_identity(statement.payload),
        "target_journal_name": ATTEMPT7_JOURNAL_NAME,
    }
    return _sha256(_canonical_json(evidence)), evidence


def _proof_for_plan(
    plan: RecoveryHandoffPlan,
    *,
    validation_context=None,
) -> Attempt7HandoffProof:
    return Attempt7HandoffProof(
        handoff_id=plan.handoff_id,
        recovery_id=plan.recovery_id,
        journal_sha256=plan.journal_sha256,
        verification_record_sha256=plan.verification_record_sha256,
        parent_identity=plan.parent_identity,
        target_journal_path=plan.target_journal_path,
        _proof_token=_PROOF_TOKEN,
        _validation_context=validation_context,
    )


class _Attempt7ProofContext:
    def __init__(self, coordinator: RecoveryHandoffCoordinator):
        self.coordinator = coordinator

    def validate(self, proof: Attempt7HandoffProof) -> bool:
        plan = self.coordinator.plan()
        if (
            not plan.eligible
            or not plan.handoff_records
            or plan.handoff_records[-1]["status"] != "complete"
            or plan.handoff_id != proof.handoff_id
        ):
            return False
        return self.coordinator.adapter.verify_completed_handoff(
            plan,
            _proof_for_plan(plan),
        )


def _proof_for_statement(
    statement: VerifiedRecoveryStatement,
    handoff_id: str,
) -> Attempt7HandoffProof:
    return Attempt7HandoffProof(
        handoff_id=handoff_id,
        recovery_id=statement.payload["recovery_id"],
        journal_sha256=statement.payload["journal_sha256"],
        verification_record_sha256=statement.record_sha256,
        parent_identity=_payload_parent_identity(statement.payload),
        target_journal_path=str(
            Path(INSTALLER_PARENT_ROOT) / ATTEMPT7_JOURNAL_NAME
        ),
        _proof_token=_PROOF_TOKEN,
    )


def _require_existing_journal_lock(journal_store) -> None:
    lock_path = Path(journal_store.path).with_name(
        Path(journal_store.path).name + ".lock"
    )
    try:
        info = os.lstat(lock_path)
    except OSError as exc:
        raise RecoveryHandoffError(
            "preserved Attempt #6 journal lock is required"
        ) from exc
    if not _safe_file(info) or info.st_size < 1:
        raise RecoveryHandoffError(
            "Attempt #6 journal lock is unsafe or uninitialized"
        )


def _journal_identity_detail(
    identity: tuple[int, str],
    journal_sha256: str,
) -> str:
    if (
        type(identity) not in (tuple, list)
        or len(identity) != 2
        or type(identity[0]) is not int
        or identity[0] < 0
        or type(identity[1]) is not str
        or not _OBJECT_ID.fullmatch(identity[1])
        or not _is_digest(journal_sha256)
    ):
        raise RecoveryHandoffError(
            "Attempt #7 journal identity is invalid"
        )
    return f"{identity[0]}:{identity[1]}:{journal_sha256}"


def _valid_journal_identity_detail(value) -> bool:
    if type(value) is not str:
        return False
    parts = value.split(":")
    return (
        len(parts) == 3
        and parts[0].isdigit()
        and parts[1] == parts[1].lower()
        and bool(_OBJECT_ID.fullmatch(parts[1]))
        and _is_digest(parts[2])
    )


def _reservation_name(handoff_id: str) -> str:
    if not _is_digest(handoff_id):
        raise RecoveryHandoffError("handoff identity is invalid")
    return f"{RESERVATION_PREFIX}{handoff_id}.reserve"


def _decode_signed_payload(raw: bytes) -> dict:
    if type(raw) is not bytes or not raw or len(raw) > 1024 * 1024:
        raise RecoveryHandoffError(
            "signed recovery verification record size is invalid"
        )
    try:
        lines = raw.decode("ascii").splitlines()
    except UnicodeDecodeError as exc:
        raise RecoveryHandoffError(
            "signed recovery verification record is not ASCII"
        ) from exc
    if (
        len(lines) < 3
        or lines[0] != "# VAQYRON-RECOVERY-VERIFICATION-V1"
        or not lines[1].startswith("# Payload-Base64: ")
        or "# SIG # Begin signature block" not in lines
        or "# SIG # End signature block" not in lines
    ):
        raise RecoveryHandoffError(
            "signed recovery verification record format is invalid"
        )
    encoded = lines[1].partition(": ")[2]
    try:
        content = base64.b64decode(encoded, validate=True)
        payload = json.loads(content.decode("ascii"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RecoveryHandoffError(
            "signed recovery verification payload is invalid"
        ) from exc
    if type(payload) is not dict or _canonical_json(payload) != content:
        raise RecoveryHandoffError(
            "signed recovery verification payload is not canonical"
        )
    signature_start = lines.index("# SIG # Begin signature block")
    if (
        any(
            line and not line.startswith("#")
            for line in lines[2:signature_start]
        )
        or any(
            line and not line.startswith("#")
            for line in lines[signature_start:]
        )
        or sum(
            line.startswith("# Payload-Base64: ") for line in lines
        ) != 1
    ):
        raise RecoveryHandoffError(
            "verification record contains executable or duplicate content"
        )
    return payload


def _initial_journal():
    return {
        "status": InstallationStatus.NOT_INSTALLED.value,
        "created": [],
        "accounts": {
            "intents": [],
            "confirmed": [],
            "uncertain": [],
            "rollback": [],
        },
        "protected_refs": [],
        "native_password_records": {},
        "native_payload_transaction": {},
        "core_owner_service_transaction": {},
        "installed_runtime_descriptor_transaction": {},
        "failure_diagnostic_history": [],
    }


def _initial_journal_bytes() -> bytes:
    return _canonical_json(_initial_journal())


def _identity_from_value(value):
    if (
        type(value) not in (list, tuple)
        or len(value) != 2
        or type(value[0]) is not int
        or value[0] < 0
        or type(value[1]) is not str
        or not _OBJECT_ID.fullmatch(value[1])
    ):
        return None
    return tuple(value)


def _valid_text(value) -> bool:
    return type(value) is str and bool(value.strip()) and len(value) <= 256


def _is_digest(value) -> bool:
    return type(value) is str and bool(_HEX_DIGEST.fullmatch(value))


def _canonical_json(value) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest().upper()


def _safe_file(info) -> bool:
    import stat

    return (
        stat.S_ISREG(info.st_mode)
        and not stat.S_ISLNK(info.st_mode)
        and not bool(getattr(info, "st_file_attributes", 0) & 0x400)
        and info.st_nlink == 1
    )


def _file_identity(info):
    return int(info.st_dev), int(info.st_ino)


def _read_regular_file(path: Path, *, missing: bytes | None = None):
    try:
        before = os.lstat(path)
    except FileNotFoundError:
        if missing is not None:
            return missing
        raise RecoveryHandoffError("required file is missing")
    except OSError as exc:
        raise RecoveryHandoffError("file cannot be inspected") from exc
    if not _safe_file(before):
        raise RecoveryHandoffError("file identity is unsafe")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise RecoveryHandoffError("file changed during open") from exc
    try:
        opened = os.fstat(descriptor)
        current = os.lstat(path)
        if (
            not _safe_file(opened)
            or not _safe_file(current)
            or _file_identity(before) != _file_identity(opened)
            or _file_identity(opened) != _file_identity(current)
        ):
            raise RecoveryHandoffError("file path substitution detected")
        chunks = []
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        after = os.lstat(path)
        if (
            not _safe_file(after)
            or _file_identity(opened) != _file_identity(after)
        ):
            raise RecoveryHandoffError("file changed during read")
        return b"".join(chunks)
    finally:
        os.close(descriptor)
