from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from pathlib import PureWindowsPath
from typing import Mapping

from provisioning.install_state import InstallationStateError
from provisioning.native_trial_activation import (
    TRIAL_RUNTIME_ROOT,
)


TRIAL_ACCOUNTS = frozenset({
    "VAQYRON-CoreOwner",
    "VAQYRON-MinerReader",
})
PROTECTED_LEGACY_ACCOUNTS = frozenset({
    "VaqyronCoreOwner",
    "VaqyronMinerReader",
})
RECONCILIATION_CORE_SID = (
    "S-1-5-21-1054046153-3216043561-937275172-1011"
)
ABSENCE_OBSERVATION_MAX_AGE_SECONDS = 300
SYSTEM_SID = "S-1-5-18"
USERS_SID = "S-1-5-32-545"
RECOVERY_LOG_NAME = "recovery-transaction.jsonl"


class RecoveryError(RuntimeError):
    pass


@dataclass(frozen=True)
class AccountEvidence:
    name: str
    sid: str
    enabled: bool
    standard_privilege: bool
    groups: tuple[str, ...]
    external_use: bool | None
    changed_since_attempt: bool


@dataclass(frozen=True)
class ManualAdjudication:
    account_name: str
    account_sid: str
    decision: str
    reviewer: str
    evidence_sha256: str


@dataclass(frozen=True)
class AccountPreservationAuthorization:
    account_name: str
    account_sid: str
    journal_sha256: str
    observed_state_sha256: str
    evidence_sha256: str
    authorizer: str
    confirmation: str


@dataclass(frozen=True)
class AccountAbsenceEvidence:
    account_name: str
    account_sid: str
    journal_sha256: str
    observed_at: str
    name_lookup_result: int
    sid_lookup_result: int


@dataclass(frozen=True)
class AccountAbsenceReconciliationAuthorization:
    account_name: str
    account_sid: str
    journal_sha256: str
    absence_evidence_sha256: str
    reviewer: str
    review_evidence_sha256: str
    deletion_authorizer: str
    deletion_evidence_sha256: str
    confirmation: str


@dataclass(frozen=True)
class DirectoryChild:
    name: str
    identity: tuple[int, str]
    is_directory: bool
    is_reparse: bool


@dataclass(frozen=True)
class DirectoryEvidence:
    relative_path: str
    path: str
    identity: tuple[int, str]
    parent_identity: tuple[int, str]
    handle_bound: bool
    handle_path_matches: bool
    is_directory: bool
    is_reparse: bool
    owner_sid: str
    descriptor: Mapping
    children: tuple[DirectoryChild, ...]


@dataclass(frozen=True)
class RecoveryAction:
    kind: str
    target: str
    identity: tuple[int, str] | None = None
    parent_identity: tuple[int, str] | None = None


@dataclass(frozen=True)
class RecoveryPlan:
    journal_sha256: str
    recovery_id: str
    password_resolution: str | None
    directory_actions: tuple[RecoveryAction, ...]
    account_actions: tuple[RecoveryAction, ...]
    blockers: tuple[str, ...]
    audit_evidence: Mapping | None = None

    @property
    def eligible_for_execution(self) -> bool:
        return not self.blockers


class RecoveryAuditLog:
    _FIELDS = frozenset({
        "sequence",
        "recovery_id",
        "journal_sha256",
        "status",
        "action_id",
        "detail",
        "evidence",
        "previous_hash",
        "record_hash",
    })

    def __init__(self, path: str):
        self.path = Path(path)

    @classmethod
    def for_journal(cls, journal_store):
        return cls(
            str(Path(journal_store.path).with_name(RECOVERY_LOG_NAME))
        )

    @staticmethod
    def _identity(info) -> tuple[int, int]:
        return int(info.st_dev), int(info.st_ino)

    @staticmethod
    def _safe_file(info) -> bool:
        return (
            stat.S_ISREG(info.st_mode)
            and not stat.S_ISLNK(info.st_mode)
            and not bool(
                getattr(info, "st_file_attributes", 0) & 0x400
            )
            and info.st_nlink == 1
        )

    def _read_bytes(self) -> bytes:
        try:
            before = os.lstat(self.path)
        except FileNotFoundError:
            return b""
        except OSError as exc:
            raise RecoveryError("recovery transaction log cannot be inspected") from exc
        if not self._safe_file(before):
            raise RecoveryError("recovery transaction log identity is unsafe")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(self.path, flags)
        except OSError as exc:
            raise RecoveryError("recovery transaction log changed during read") from exc
        try:
            opened = os.fstat(descriptor)
            current = os.lstat(self.path)
            if (
                not self._safe_file(opened)
                or not self._safe_file(current)
                or self._identity(before) != self._identity(opened)
                or self._identity(opened) != self._identity(current)
            ):
                raise RecoveryError("recovery transaction log path substitution detected")
            chunks = []
            while True:
                chunk = os.read(descriptor, 1024 * 1024)
                if not chunk:
                    break
                chunks.append(chunk)
            after = os.lstat(self.path)
            if (
                not self._safe_file(after)
                or self._identity(opened) != self._identity(after)
            ):
                raise RecoveryError("recovery transaction log changed during read")
            return b"".join(chunks)
        finally:
            os.close(descriptor)

    def read(self) -> tuple[dict, ...]:
        payload = self._read_bytes()
        if not payload:
            return ()
        if not payload.endswith(b"\n"):
            raise RecoveryError("recovery transaction log is incomplete")
        try:
            lines = payload.decode("ascii").splitlines()
            records = [json.loads(line) for line in lines]
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RecoveryError("recovery transaction log is corrupt") from exc
        if not lines or len(lines) != len(records):
            raise RecoveryError("recovery transaction log is incomplete")
        previous_hash = ""
        previous_status = None
        completed_actions = set()
        for sequence, record in enumerate(records, start=1):
            if type(record) is not dict or set(record) != self._FIELDS:
                raise RecoveryError("recovery transaction record schema is invalid")
            unhashed = {key: value for key, value in record.items()
                        if key != "record_hash"}
            expected_hash = hashlib.sha256(_canonical_json(unhashed)).hexdigest().upper()
            if (
                type(record["sequence"]) is not int
                or record["sequence"] != sequence
                or type(record["recovery_id"]) is not str
                or type(record["journal_sha256"]) is not str
                or type(record["record_hash"]) is not str
                or type(record["previous_hash"]) is not str
                or type(record["status"]) is not str
                or type(record["detail"]) is not str
                or len(record["detail"]) > 256
                or (
                    record["action_id"] is not None
                    and type(record["action_id"]) is not str
                )
                or record["previous_hash"] != previous_hash
                or record["record_hash"] != expected_hash
                or record["status"] not in (
                    "started", "step-complete", "interrupted", "complete"
                )
                or not re.fullmatch(r"[0-9A-F]{64}", record["journal_sha256"] or "")
                or not re.fullmatch(r"[0-9A-F]{64}", record["recovery_id"] or "")
            ):
                raise RecoveryError("recovery transaction hash chain is invalid")
            status = record["status"]
            if (
                (sequence == 1 and status != "started")
                or (previous_status == "complete")
                or (
                    status == "started"
                    and sequence != 1
                    and previous_status != "interrupted"
                )
                or (
                    status in ("step-complete", "interrupted", "complete")
                    and previous_status not in ("started", "step-complete")
                )
                or (
                    status == "step-complete"
                    and (
                        not isinstance(record["action_id"], str)
                        or record["action_id"] in completed_actions
                    )
                )
                or (
                    status != "step-complete"
                    and record["action_id"] is not None
                )
                or (
                    status == "interrupted"
                    and (
                        not isinstance(record["detail"], str)
                        or not record["detail"]
                    )
                )
                or (
                    sequence == 1
                    and (
                        type(record["evidence"]) is not dict
                        or hashlib.sha256(
                            _canonical_json(record["evidence"])
                        ).hexdigest().upper() != record["recovery_id"]
                    )
                )
                or (
                    sequence != 1
                    and record["evidence"] is not None
                )
            ):
                raise RecoveryError("recovery transaction transitions are invalid")
            if status == "step-complete":
                completed_actions.add(record["action_id"])
            previous_hash = record["record_hash"]
            previous_status = status
        first_id = records[0]["recovery_id"]
        first_journal_hash = records[0]["journal_sha256"]
        if any(
            record["recovery_id"] != first_id
            or record["journal_sha256"] != first_journal_hash
            for record in records
        ):
            raise RecoveryError("recovery transaction identity changed")
        return tuple(records)

    def _append(
        self,
        plan: RecoveryPlan,
        status: str,
        *,
        action_id: str | None = None,
        detail: str = "",
        evidence: Mapping | None = None,
    ) -> dict:
        if status not in ("started", "step-complete", "interrupted", "complete"):
            raise RecoveryError("invalid recovery transaction status")
        records = self.read()
        previous = records[-1] if records else None
        if previous is not None and (
            previous["recovery_id"] != plan.recovery_id
            or previous["journal_sha256"] != plan.journal_sha256
        ):
            raise RecoveryError("recovery transaction belongs to different evidence")
        if previous is not None and previous["status"] == "complete":
            raise RecoveryError("completed recovery transaction is immutable")
        if type(detail) is not str or len(detail) > 256:
            raise RecoveryError("recovery transaction detail is too long")
        if status == "started" and not records:
            if (
                type(evidence) is not dict
                or hashlib.sha256(_canonical_json(evidence)).hexdigest().upper()
                    != plan.recovery_id
            ):
                raise RecoveryError("initial recovery evidence is invalid")
        if records and evidence is not None:
            raise RecoveryError("recovery evidence can only be recorded at start")
        if status == "step-complete" and action_id not in _plan_action_ids(plan):
            raise RecoveryError("unplanned recovery action cannot be recorded")
        if status == "complete":
            completed = {
                item["action_id"]
                for item in records
                if item["status"] == "step-complete"
            }
            if not plan.eligible_for_execution or not set(
                _plan_action_ids(plan)
            ).issubset(completed):
                raise RecoveryError("recovery transaction has unresolved actions")
        if status == "started" and previous is not None and previous["status"] not in (
            "interrupted", "started", "step-complete"
        ):
            raise RecoveryError("invalid recovery transaction transition")
        if status in ("step-complete", "interrupted", "complete") and (
            previous is None
            or previous["status"] not in ("started", "step-complete")
        ):
            raise RecoveryError("recovery transaction has not been started")
        if status == "interrupted" and not detail:
            raise RecoveryError("interruption reason is required")
        if status == "step-complete" and action_id in {
            item["action_id"]
            for item in records
            if item["status"] == "step-complete"
        }:
            return next(
                item for item in records
                if item["status"] == "step-complete"
                and item["action_id"] == action_id
            )
        record = {
            "sequence": len(records) + 1,
            "recovery_id": plan.recovery_id,
            "journal_sha256": plan.journal_sha256,
            "status": status,
            "action_id": action_id,
            "detail": detail,
            "evidence": evidence,
            "previous_hash": previous["record_hash"] if previous else "",
        }
        record["record_hash"] = hashlib.sha256(
            _canonical_json(record)
        ).hexdigest().upper()
        encoded = _canonical_json(record) + b"\n"
        self.path.parent.mkdir(parents=False, exist_ok=True)
        try:
            before = os.lstat(self.path)
        except FileNotFoundError:
            before = None
        except OSError as exc:
            raise RecoveryError("recovery transaction log cannot be inspected") from exc
        if before is not None and not self._safe_file(before):
            raise RecoveryError("recovery transaction log identity is unsafe")
        flags = os.O_WRONLY | os.O_APPEND | getattr(os, "O_BINARY", 0)
        if before is None:
            flags |= os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(self.path, flags, 0o600)
        except OSError as exc:
            raise RecoveryError("recovery transaction log append failed") from exc
        try:
            opened = os.fstat(descriptor)
            current = os.lstat(self.path)
            if (
                not self._safe_file(opened)
                or not self._safe_file(current)
                or self._identity(opened) != self._identity(current)
                or (
                    before is not None
                    and self._identity(before) != self._identity(opened)
                )
            ):
                raise RecoveryError("recovery transaction log path substitution detected")
            written = os.write(descriptor, encoded)
            if written != len(encoded):
                raise RecoveryError("recovery transaction log short write")
            os.fsync(descriptor)
            after = os.lstat(self.path)
            if (
                not self._safe_file(after)
                or self._identity(opened) != self._identity(after)
            ):
                raise RecoveryError("recovery transaction log changed during append")
        finally:
            os.close(descriptor)
        return record

    def begin(self, plan: RecoveryPlan) -> bool:
        if not plan.eligible_for_execution:
            raise RecoveryError("blocked recovery plan cannot be started")
        records = self.read()
        if records and records[-1]["status"] == "complete":
            if (
                records[-1]["recovery_id"] != plan.recovery_id
                or records[-1]["journal_sha256"] != plan.journal_sha256
            ):
                raise RecoveryError("completed transaction does not match recovery plan")
            return False
        if records and records[-1]["status"] in ("started", "step-complete"):
            if (
                records[-1]["recovery_id"] != plan.recovery_id
                or records[-1]["journal_sha256"] != plan.journal_sha256
            ):
                raise RecoveryError("in-progress transaction does not match recovery plan")
            return True
        self._append(
            plan,
            "started",
            evidence=(
                dict(plan.audit_evidence)
                if not records and plan.audit_evidence is not None
                else None
            ),
        )
        return True

    def record_step(self, plan: RecoveryPlan, action_id: str) -> dict:
        return self._append(plan, "step-complete", action_id=action_id)

    def interrupt(self, plan: RecoveryPlan, reason: str) -> dict:
        return self._append(plan, "interrupted", detail=reason)

    def complete(self, plan: RecoveryPlan) -> dict:
        return self._append(plan, "complete")


@contextmanager
def locked_journal_snapshot(journal_store):
    with journal_store.exclusive_lock():
        path = Path(journal_store.path)
        journal_store._verify_native_parent_binding()
        try:
            before = os.lstat(path)
        except OSError as exc:
            raise RecoveryError("original installation journal is unavailable") from exc
        if not RecoveryAuditLog._safe_file(before):
            raise RecoveryError("original installation journal identity is unsafe")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(path, flags)
        except OSError as exc:
            raise RecoveryError("original installation journal changed during read") from exc
        try:
            opened = os.fstat(descriptor)
            current = os.lstat(path)
            if (
                not RecoveryAuditLog._safe_file(opened)
                or not RecoveryAuditLog._safe_file(current)
                or RecoveryAuditLog._identity(before)
                    != RecoveryAuditLog._identity(opened)
                or RecoveryAuditLog._identity(opened)
                    != RecoveryAuditLog._identity(current)
            ):
                raise RecoveryError("original installation journal path substitution detected")
            chunks = []
            while True:
                chunk = os.read(descriptor, 1024 * 1024)
                if not chunk:
                    break
                chunks.append(chunk)
            raw = b"".join(chunks)
            after = os.lstat(path)
            opened_after = os.fstat(descriptor)
            if (
                not RecoveryAuditLog._safe_file(after)
                or RecoveryAuditLog._identity(opened)
                    != RecoveryAuditLog._identity(after)
                or opened.st_size != opened_after.st_size
                or opened.st_mtime_ns != opened_after.st_mtime_ns
                or len(raw) != opened.st_size
            ):
                raise RecoveryError("original installation journal changed during read")
            try:
                validated = journal_store.load_serialized_bytes(raw)
            except InstallationStateError as exc:
                raise RecoveryError(
                    "original installation journal is corrupt or unsupported"
                ) from exc
            final = os.lstat(path)
            if (
                not RecoveryAuditLog._safe_file(final)
                or RecoveryAuditLog._identity(opened) != RecoveryAuditLog._identity(final)
                or opened.st_size != final.st_size
                or opened.st_mtime_ns != final.st_mtime_ns
            ):
                raise RecoveryError("original installation journal changed during recovery")
            journal_store._verify_native_parent_binding()
            yield validated, hashlib.sha256(raw).hexdigest().upper()
        finally:
            os.close(descriptor)


def account_evidence_sha256(evidence: AccountEvidence) -> str:
    payload = {
        "name": evidence.name,
        "sid": evidence.sid,
        "enabled": evidence.enabled,
        "standard_privilege": evidence.standard_privilege,
        "groups": sorted(evidence.groups),
        "external_use": evidence.external_use,
        "changed_since_attempt": evidence.changed_since_attempt,
    }
    return hashlib.sha256(_canonical_json(payload)).hexdigest().upper()


def account_observation_sha256(evidence: AccountEvidence) -> str:
    payload = {
        "name": evidence.name,
        "sid": evidence.sid,
        "enabled": evidence.enabled,
        "standard_privilege": evidence.standard_privilege,
        "groups": sorted(evidence.groups),
    }
    return hashlib.sha256(_canonical_json(payload)).hexdigest().upper()


def account_absence_evidence_sha256(
    evidence: AccountAbsenceEvidence,
) -> str:
    return hashlib.sha256(_canonical_json({
        "account_name": evidence.account_name,
        "account_sid": evidence.account_sid,
        "journal_sha256": evidence.journal_sha256,
        "observed_at": evidence.observed_at,
        "name_lookup_result": evidence.name_lookup_result,
        "sid_lookup_result": evidence.sid_lookup_result,
    })).hexdigest().upper()


def account_absence_confirmation(
    evidence: AccountAbsenceEvidence,
    authorization: AccountAbsenceReconciliationAuthorization,
) -> str:
    return (
        f"RECONCILE-MANUAL-DELETION|{evidence.account_name}|"
        f"{evidence.account_sid}|{evidence.journal_sha256}|"
        f"{account_absence_evidence_sha256(evidence)}|"
        f"{authorization.reviewer}|{authorization.review_evidence_sha256}|"
        f"{authorization.deletion_authorizer}|"
        f"{authorization.deletion_evidence_sha256}"
    )


def validate_account_absence_evidence(
    evidence: AccountAbsenceEvidence,
    *,
    journal_sha256: str,
    require_fresh: bool = True,
) -> bool:
    if (
        type(evidence) is not AccountAbsenceEvidence
        or evidence.account_name != "VAQYRON-CoreOwner"
        or evidence.account_sid != RECONCILIATION_CORE_SID
        or evidence.journal_sha256 != journal_sha256
        or type(evidence.observed_at) is not str
        or not evidence.observed_at.endswith("Z")
        or type(evidence.name_lookup_result) is not int
        or evidence.name_lookup_result != 2221
        or type(evidence.sid_lookup_result) is not int
        or evidence.sid_lookup_result != 1332
    ):
        return False
    try:
        observed_at = datetime.fromisoformat(
            evidence.observed_at.replace("Z", "+00:00")
        )
    except ValueError:
        return False
    if observed_at.tzinfo is None or observed_at.utcoffset() is None:
        return False
    if require_fresh:
        age = (
            datetime.now(timezone.utc) - observed_at.astimezone(timezone.utc)
        ).total_seconds()
        if age < 0 or age > ABSENCE_OBSERVATION_MAX_AGE_SECONDS:
            return False
    return True


def require_attempt7_ready(
    attestation: object | None,
    *,
    audit_log: RecoveryAuditLog,
    journal_store,
) -> None:
    from provisioning.install_state import InstallationStateStore

    if (
        type(audit_log) is not RecoveryAuditLog
        or type(journal_store) is not InstallationStateStore
    ):
        raise RecoveryError("Attempt #7 blocked: verified recovery log is required")
    expected_log = Path(journal_store.path).with_name(RECOVERY_LOG_NAME)
    if os.path.normcase(os.path.abspath(audit_log.path)) != os.path.normcase(
        os.path.abspath(expected_log)
    ):
        raise RecoveryError("Attempt #7 blocked: recovery log is not journal-adjacent")
    with locked_journal_snapshot(journal_store) as (journal, journal_sha256):
        audit_records = audit_log.read()
        validate_attempt7_readiness_snapshot(
            attestation,
            journal=journal,
            journal_sha256=journal_sha256,
            audit_records=audit_records,
        )


def validate_attempt7_readiness_snapshot(
    attestation: object | None,
    *,
    journal: Mapping,
    journal_sha256: str,
    audit_records: tuple[dict, ...],
) -> None:
    if journal.get("status") != "recovery-required":
        raise RecoveryError(
            "Attempt #7 blocked: original recovery journal state changed"
        )
    if (
        not audit_records
        or audit_records[-1]["status"] != "complete"
        or audit_records[-1]["journal_sha256"] != journal_sha256
    ):
        raise RecoveryError(
            "Attempt #7 blocked: recovery transaction is incomplete or journal changed"
        )
    try:
        from provisioning.recovery_handoff import (
            RecoveryHandoffError,
            _validate_readiness,
        )

        _validate_readiness(
            attestation,
            journal,
            journal_sha256,
            audit_records,
        )
    except RecoveryHandoffError as exc:
        raise RecoveryError(
            "Attempt #7 blocked: signed independent native verification is incomplete"
        ) from exc


def build_recovery_plan(
    journal: Mapping,
    *,
    journal_sha256: str,
    accounts: Mapping[str, AccountEvidence | None],
    directories: Mapping[str, DirectoryEvidence],
    password_file_present: bool,
    installer_parent_identity: tuple[int, str],
    adjudications: tuple[ManualAdjudication, ...] = (),
    preservation_authorization: AccountPreservationAuthorization | None = None,
    absence_evidence: AccountAbsenceEvidence | None = None,
    absence_authorization: (
        AccountAbsenceReconciliationAuthorization | None
    ) = None,
) -> RecoveryPlan:
    if (
        not isinstance(journal, Mapping)
        or type(accounts) is not dict
        or type(directories) is not dict
        or type(password_file_present) is not bool
    ):
        raise RecoveryError("recovery evidence is incomplete")
    if (
        type(journal_sha256) is not str
        or not re.fullmatch(r"[0-9A-F]{64}", journal_sha256)
    ):
        raise RecoveryError("original journal digest is invalid")
    if journal.get("status") != "recovery-required":
        raise RecoveryError("journal is not in recovery-required state")
    transaction = journal.get("native_payload_transaction")
    if (
        type(transaction) is not dict
        or transaction.get("phase") != "recovery-required"
        or transaction.get("runtime_root") != TRIAL_RUNTIME_ROOT
    ):
        raise RecoveryError("native recovery intent is missing or inconsistent")
    if (
        type(installer_parent_identity) is not tuple
        or len(installer_parent_identity) != 2
        or type(installer_parent_identity[0]) is not int
        or installer_parent_identity[0] < 0
        or type(installer_parent_identity[1]) is not str
        or not re.fullmatch(r"[0-9a-f]{32}", installer_parent_identity[1])
    ):
        raise RecoveryError("installer parent identity is unavailable")

    blockers: list[str] = []
    account_actions: list[RecoveryAction] = []
    directory_actions: list[RecoveryAction] = []
    password_resolution = None
    identity_regex = re.compile(r"[0-9a-f]{32}")

    account_journal = journal.get("accounts")
    if type(account_journal) is not dict:
        raise RecoveryError("account journal is missing")

    intents = account_journal.get("intents", [])
    confirmed = account_journal.get("confirmed", [])
    if type(intents) is not list or type(confirmed) is not list:
        raise RecoveryError("account intent or confirmation inventory is invalid")

    if set(accounts) - TRIAL_ACCOUNTS:
        raise RecoveryError("non-allowlisted account inspection requested")
    if (
        preservation_authorization is not None
        and type(preservation_authorization)
            is not AccountPreservationAuthorization
    ):
        raise RecoveryError("account preservation authorization is invalid")
    if preservation_authorization is not None and any(
        type(value) is not str
        for value in (
            preservation_authorization.account_name,
            preservation_authorization.account_sid,
            preservation_authorization.journal_sha256,
            preservation_authorization.observed_state_sha256,
            preservation_authorization.evidence_sha256,
            preservation_authorization.authorizer,
            preservation_authorization.confirmation,
        )
    ):
        raise RecoveryError(
            "account preservation authorization fields are invalid"
        )
    if (
        absence_evidence is not None
        and type(absence_evidence) is not AccountAbsenceEvidence
    ):
        raise RecoveryError("account absence evidence is invalid")
    if (
        absence_authorization is not None
        and type(absence_authorization)
            is not AccountAbsenceReconciliationAuthorization
    ):
        raise RecoveryError("account absence reconciliation authorization is invalid")

    adjudication_by_identity = {}
    for item in adjudications:
        if type(item) is not ManualAdjudication:
            raise RecoveryError("manual account adjudication is invalid")
        if (
            type(item.account_name) is not str
            or type(item.account_sid) is not str
            or type(item.decision) is not str
            or type(item.reviewer) is not str
            or type(item.evidence_sha256) is not str
        ):
            raise RecoveryError("manual account adjudication is incomplete")
        key = (item.account_name, item.account_sid)
        if key in adjudication_by_identity:
            raise RecoveryError("duplicate account adjudication")
        adjudication_by_identity[key] = item

    preservation_authorization_used = False
    absence_reconciliation_used = False
    for name in sorted(TRIAL_ACCOUNTS):
        evidence = accounts.get(name)
        intent_exists = any(
            type(item) is dict
            and item.get("name") == name
            and item.get("status") == "intent"
            for item in intents
        )
        matching_confirmations = [
            item for item in confirmed
            if type(item) is dict
            and item.get("name") == name
            and item.get("status") == "confirmed"
        ]
        if evidence is None:
            if matching_confirmations:
                if (
                    name != "VAQYRON-CoreOwner"
                    or not intent_exists
                    or len(matching_confirmations) != 1
                    or matching_confirmations[0].get("sid")
                        != RECONCILIATION_CORE_SID
                ):
                    blockers.append(
                        f"{name}: absent account is not the exact "
                        "journal-confirmed reconciliation target"
                    )
                    continue
                if not validate_account_absence_evidence(
                    absence_evidence,
                    journal_sha256=journal_sha256,
                ):
                    blockers.append(
                        f"{name}: fresh native account-name and SID absence "
                        "evidence is missing, stale, or mismatched"
                    )
                    continue
                if not _valid_absence_reconciliation_authorization(
                    absence_authorization,
                    absence_evidence,
                    journal_sha256,
                ):
                    blockers.append(
                        f"{name}: independent reviewer/deletion authorization "
                        "evidence or hash-bound confirmation is missing or mismatched"
                    )
                    continue
                absence_reconciliation_used = True
                account_actions.append(
                    RecoveryAction(
                        "reconcile-manually-deleted-account",
                        name,
                    )
                )
            continue
        if type(evidence) is not AccountEvidence:
            blockers.append(f"{name}: live account evidence is invalid")
            continue
        if (
            evidence.name != name
            or name not in TRIAL_ACCOUNTS
            or name in PROTECTED_LEGACY_ACCOUNTS
        ):
            raise RecoveryError("account name is not an exact trial allowlist match")
        if not re.fullmatch(
            r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+",
            evidence.sid or "",
        ):
            blockers.append(f"{name}: live SID is invalid")
            continue
        if (
            type(evidence.enabled) is not bool
            or type(evidence.standard_privilege) is not bool
            or type(evidence.groups) is not tuple
            or any(type(group) is not str for group in evidence.groups)
            or (
                evidence.external_use is not None
                and type(evidence.external_use) is not bool
            )
            or type(evidence.changed_since_attempt) is not bool
        ):
            blockers.append(f"{name}: live account policy evidence is incomplete")
            continue
        if not intent_exists or not any(
            item.get("sid") == evidence.sid
            for item in matching_confirmations
        ):
            blockers.append(f"{name}: journal intent/confirmation mismatch")
            continue
        adjudication = adjudication_by_identity.get((name, evidence.sid))
        if adjudication is not None and adjudication.decision not in (
            "delete",
            "preserve",
        ):
            blockers.append(f"{name}: manual account decision is invalid")
            continue

        if adjudication is not None and adjudication.decision == "preserve":
            authorization = preservation_authorization
            expected_confirmation = (
                f"PRESERVE|{name}|{evidence.sid}|{journal_sha256}|"
                f"{account_observation_sha256(evidence)}"
            )
            if (
                name != "VAQYRON-CoreOwner"
                or authorization is None
                or authorization.account_name != name
                or authorization.account_sid != evidence.sid
                or authorization.journal_sha256 != journal_sha256
                or authorization.observed_state_sha256
                    != account_observation_sha256(evidence)
                or authorization.evidence_sha256
                    != account_evidence_sha256(evidence)
                or type(authorization.evidence_sha256) is not str
                or not re.fullmatch(
                    r"[0-9A-F]{64}", authorization.evidence_sha256 or ""
                )
                or type(authorization.authorizer) is not str
                or not authorization.authorizer.strip()
                or len(authorization.authorizer) > 128
                or type(adjudication.reviewer) is not str
                or not adjudication.reviewer.strip()
                or len(adjudication.reviewer) > 128
                or authorization.authorizer == adjudication.reviewer
                or authorization.confirmation != expected_confirmation
            ):
                blockers.append(
                    f"{name}: account preservation authorization is missing "
                    "or does not match observed evidence"
                )
                continue
            preservation_authorization_used = True
            account_actions.append(
                RecoveryAction(
                    "preserve-account-with-authorization",
                    name,
                )
            )
            continue

        if evidence.external_use is not False:
            blockers.append(f"{name}: external use is unknown or detected")
            continue

        expected_configuration = (
            evidence.enabled is True
            and evidence.standard_privilege is True
            and tuple(sorted(evidence.groups)) == (USERS_SID,)
            and evidence.changed_since_attempt is False
        )
        if not expected_configuration:
            if (
                adjudication is None
                or adjudication.decision != "delete"
                or not isinstance(adjudication.reviewer, str)
                or not adjudication.reviewer.strip()
                or type(adjudication.evidence_sha256) is not str
                or not re.fullmatch(
                    r"[0-9A-F]{64}",
                    adjudication.evidence_sha256 or "",
                )
                or adjudication.evidence_sha256
                    != account_evidence_sha256(evidence)
            ):
                blockers.append(
                    f"{name}: unexpected account state requires manual adjudication"
                )
                continue
        elif not matching_confirmations:
            blockers.append(f"{name}: confirmed account identity is missing")
            continue
        account_actions.append(
            RecoveryAction("delete-account-after-adjudication", name)
        )

    if (
        preservation_authorization is not None
        and not preservation_authorization_used
    ):
        blockers.append(
            "account preservation authorization has no matching preserve decision"
        )
    if (
        absence_authorization is not None
        and not absence_reconciliation_used
    ):
        blockers.append(
            "account absence reconciliation authorization has no matching "
            "confirmed CoreOwner absence"
        )
    if absence_evidence is not None and not absence_reconciliation_used:
        blockers.append(
            "account absence evidence has no matching reconciliation decision"
        )

    password_records = journal.get("native_password_records")
    protected_refs = journal.get("protected_refs")
    if type(password_records) is not dict or type(protected_refs) is not list:
        raise RecoveryError("password recovery inventory is invalid")
    uncertain_records = [
        (key, value)
        for key, value in password_records.items()
        if type(value) is dict and value.get("status") == "uncertain"
    ]
    uncertain_record = None
    if len(uncertain_records) != 1:
        blockers.append("password record: expected exactly one uncertain record")
    elif password_file_present:
        blockers.append("password record: unexpected referenced file is present")
    else:
        key, record = uncertain_records[0]
        uncertain_record = record
        if (
            type(key) is not str
            or not re.fullmatch(r"vaqyron-[0-9a-f]{32}", key)
            or record.get("name") not in TRIAL_ACCOUNTS
            or record.get("file_identity") is not None
            or record.get("directory_identity") is None
            or type(record.get("directory_identity")) not in (list, tuple)
            or len(record["directory_identity"]) != 2
            or type(record["directory_identity"][0]) is not int
            or record["directory_identity"][0] < 0
            or not isinstance(record["directory_identity"][1], str)
            or not identity_regex.fullmatch(record["directory_identity"][1])
        ):
            blockers.append(
                "password record: missing identity or journal metadata is inconsistent"
            )
        elif not any(
            type(item) is dict
            and item.get("name") == record["name"]
            and item.get("sid") == record.get("sid")
            and item.get("reference") == key
            and item.get("status") in ("intent", "uncertain")
            for item in protected_refs
        ):
            blockers.append("password record: matching journal intent is missing")
        else:
            password_resolution = "absent-verified"

    directory_records = transaction.get("records")
    root_identity = transaction.get("root_identity")
    if type(directory_records) is not dict or type(root_identity) not in (list, tuple):
        raise RecoveryError("native directory identity inventory is invalid")
    directory_blocker_start = len(blockers)
    expected_relative_paths = (
        "",
        "installation-state",
        "installation-state/protected-passwords",
    )
    expected_identities: dict[str, tuple[int, str]] = {
        "": tuple(root_identity),
    }
    if (
        len(root_identity) != 2
        or type(root_identity[0]) is not int
        or root_identity[0] < 0
        or type(root_identity[1]) is not str
        or not identity_regex.fullmatch(root_identity[1])
    ):
        raise RecoveryError("runtime-root identity is invalid")
    expected_parents: dict[str, tuple[int, str]] = {
        "": installer_parent_identity,
    }
    for relative in expected_relative_paths[1:]:
        record = directory_records.get(relative)
        if (
            type(record) is not dict
            or record.get("operation") != "directory"
            or record.get("status") not in ("created", "verified")
            or type(record.get("identity")) not in (list, tuple)
            or len(record["identity"]) != 2
            or type(record["identity"][0]) is not int
            or not isinstance(record["identity"][1], str)
            or not identity_regex.fullmatch(record["identity"][1])
        ):
            blockers.append(f"{relative}: recorded directory identity is missing")
            continue
        expected_identities[relative] = tuple(record["identity"])
        parent_relative = relative.rpartition("/")[0]
        expected_parents[relative] = expected_identities.get(
            parent_relative, tuple(root_identity)
        )
        if record.get("parent_identity") != list(expected_parents[relative]):
            blockers.append(f"{relative}: journal parent identity mismatch")
    if (
        password_resolution is not None
        and tuple(uncertain_record["directory_identity"])
            != expected_identities.get(
                "installation-state/protected-passwords"
            )
    ):
        blockers.append("password record: directory identity mismatch")
        password_resolution = None

    unexpected_directory_records = {
        name for name, record in directory_records.items()
        if type(record) is dict
        and record.get("operation") == "directory"
        and name not in expected_relative_paths[1:]
    }
    if unexpected_directory_records:
        blockers.append("native directory inventory contains unexpected targets")

    from provisioning.acl_policy import _WindowsNativeApi
    expected_descriptor = _WindowsNativeApi.restricted_staging_descriptor()
    expected_children = {
        "": {"installation-state": expected_identities.get("installation-state")},
        "installation-state": {
            "protected-passwords":
                expected_identities.get("installation-state/protected-passwords")
        },
        "installation-state/protected-passwords": {},
    }
    if set(directories) != set(expected_relative_paths):
        blockers.append("native directory observation inventory is incomplete")
    if any(type(name) is not str for name in directories):
        blockers.append("native directory observation names are invalid")

    for relative in expected_relative_paths:
        evidence = directories.get(relative)
        if evidence is None or relative not in expected_identities:
            continue
        if (
            type(evidence) is not DirectoryEvidence
            or type(evidence.descriptor) is not dict
            or type(evidence.children) is not tuple
            or any(type(child) is not DirectoryChild for child in evidence.children)
        ):
            blockers.append(f"{relative or 'runtime-root'}: directory evidence is invalid")
            continue
        expected_path = str(
            PureWindowsPath(TRIAL_RUNTIME_ROOT)
            .joinpath(*relative.split("/"))
        ) if relative else TRIAL_RUNTIME_ROOT
        expected_child_map = expected_children[relative]
        actual_children = {
            child.name: child
            for child in evidence.children
        }
        if (
            evidence.relative_path != relative
            or evidence.path != expected_path
            or evidence.identity != expected_identities[relative]
            or evidence.parent_identity != expected_parents.get(relative)
            or evidence.handle_bound is not True
            or evidence.handle_path_matches is not True
            or evidence.is_directory is not True
            or evidence.is_reparse is not False
            or evidence.owner_sid != SYSTEM_SID
            or dict(evidence.descriptor) != expected_descriptor
            or len(actual_children) != len(evidence.children)
        ):
            blockers.append(f"{relative or 'runtime-root'}: directory identity/security mismatch")
            continue
        if set(actual_children) != set(expected_child_map):
            blockers.append(f"{relative or 'runtime-root'}: unexpected directory contents")
            continue
        for child_name, child_identity in expected_child_map.items():
            child = actual_children[child_name]
            if (
                child_identity is None
                or child.identity != child_identity
                or child.is_directory is not True
                or child.is_reparse is not False
            ):
                blockers.append(f"{relative or 'runtime-root'}: child identity mismatch")
                break

    if (
        password_resolution is not None
        and len(blockers) == directory_blocker_start
    ):
        for relative in reversed(expected_relative_paths):
            if relative in expected_identities:
                directory_actions.append(
                    RecoveryAction(
                        "remove-empty-directory-by-handle",
                        relative or ".",
                        expected_identities[relative],
                        expected_parents[relative],
                    )
                )

    digest_payload = {
        "journal_sha256": journal_sha256,
        "account_evidence": {
            name: (
                None if evidence is None else {
                    "name": evidence.name,
                    "sid": evidence.sid,
                    "enabled": evidence.enabled,
                    "standard_privilege": evidence.standard_privilege,
                    "groups": list(evidence.groups),
                    "external_use": evidence.external_use,
                    "changed_since_attempt": evidence.changed_since_attempt,
                } if type(evidence) is AccountEvidence else {"invalid": True}
            )
            for name, evidence in sorted(accounts.items())
        },
        "directory_evidence": {
            name: ({
                "path": evidence.path,
                "identity": evidence.identity,
                "parent_identity": evidence.parent_identity,
                "handle_bound": evidence.handle_bound,
                "handle_path_matches": evidence.handle_path_matches,
                "is_directory": evidence.is_directory,
                "is_reparse": evidence.is_reparse,
                "owner_sid": evidence.owner_sid,
                "descriptor": dict(evidence.descriptor),
                "children": [
                    [
                        child.name,
                        child.identity,
                        child.is_directory,
                        child.is_reparse,
                    ]
                    for child in evidence.children
                ],
            } if type(evidence) is DirectoryEvidence else {"invalid": True})
            for name, evidence in sorted(directories.items())
        },
        "password_file_present": password_file_present,
        "installer_parent_identity": installer_parent_identity,
        "password_record": (
            None if uncertain_record is None else {
                "key": next(
                    key for key, value in uncertain_records
                    if value is uncertain_record
                ),
                "name": uncertain_record.get("name"),
                "sid": uncertain_record.get("sid"),
                "status": uncertain_record.get("status"),
                "file_identity": uncertain_record.get("file_identity"),
                "directory_identity":
                    uncertain_record.get("directory_identity"),
                "password_file_present": password_file_present,
            }
        ),
        "adjudications": [
            {
                "account_name": item.account_name,
                "account_sid": item.account_sid,
                "decision": item.decision,
                "reviewer": item.reviewer,
                "evidence_sha256": item.evidence_sha256,
            }
            for item in adjudications
        ],
        "preservation_authorization": (
            None if preservation_authorization is None else {
                "account_name": preservation_authorization.account_name,
                "account_sid": preservation_authorization.account_sid,
                "journal_sha256": preservation_authorization.journal_sha256,
                "observed_state_sha256":
                    preservation_authorization.observed_state_sha256,
                "evidence_sha256":
                    preservation_authorization.evidence_sha256,
                "authorizer": preservation_authorization.authorizer,
                "confirmation": preservation_authorization.confirmation,
            }
        ),
        "absence_evidence": (
            None if absence_evidence is None else {
                "account_name": absence_evidence.account_name,
                "account_sid": absence_evidence.account_sid,
                "journal_sha256": absence_evidence.journal_sha256,
                "observed_at": absence_evidence.observed_at,
                "name_lookup_result": absence_evidence.name_lookup_result,
                "sid_lookup_result": absence_evidence.sid_lookup_result,
            }
        ),
        "absence_authorization": (
            None if absence_authorization is None else {
                "account_name": absence_authorization.account_name,
                "account_sid": absence_authorization.account_sid,
                "journal_sha256": absence_authorization.journal_sha256,
                "absence_evidence_sha256":
                    absence_authorization.absence_evidence_sha256,
                "reviewer": absence_authorization.reviewer,
                "review_evidence_sha256":
                    absence_authorization.review_evidence_sha256,
                "deletion_authorizer":
                    absence_authorization.deletion_authorizer,
                "deletion_evidence_sha256":
                    absence_authorization.deletion_evidence_sha256,
                "confirmation": absence_authorization.confirmation,
            }
        ),
        "password_resolution": password_resolution,
        "directory_actions": [
            [item.kind, item.target, item.identity, item.parent_identity]
            for item in directory_actions
        ],
        "account_actions": [
            [item.kind, item.target]
            for item in account_actions
        ],
        "blockers": blockers,
    }
    recovery_id = hashlib.sha256(_canonical_json(digest_payload)).hexdigest().upper()
    return RecoveryPlan(
        journal_sha256=journal_sha256,
        recovery_id=recovery_id,
        password_resolution=password_resolution,
        directory_actions=tuple(directory_actions),
        account_actions=tuple(account_actions),
        blockers=tuple(blockers),
        audit_evidence=digest_payload,
    )


def _canonical_json(value) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")


def _valid_absence_reconciliation_authorization(
    authorization,
    evidence,
    journal_sha256,
) -> bool:
    if (
        type(authorization)
            is not AccountAbsenceReconciliationAuthorization
        or not validate_account_absence_evidence(
            evidence,
            journal_sha256=journal_sha256,
        )
    ):
        return False
    digest = account_absence_evidence_sha256(evidence)
    if (
        authorization.account_name != evidence.account_name
        or authorization.account_sid != evidence.account_sid
        or authorization.journal_sha256 != journal_sha256
        or authorization.absence_evidence_sha256 != digest
        or not _valid_reviewer_name(authorization.reviewer)
        or not _valid_reviewer_name(authorization.deletion_authorizer)
        or type(authorization.review_evidence_sha256) is not str
        or authorization.reviewer == authorization.deletion_authorizer
        or not re.fullmatch(
            r"[0-9A-F]{64}", authorization.review_evidence_sha256 or ""
        )
        or type(authorization.deletion_evidence_sha256) is not str
        or not re.fullmatch(
            r"[0-9A-F]{64}", authorization.deletion_evidence_sha256 or ""
        )
        or type(authorization.confirmation) is not str
    ):
        return False
    return authorization.confirmation == account_absence_confirmation(
        evidence,
        authorization,
    )


def _valid_reviewer_name(value) -> bool:
    return type(value) is str and bool(value.strip()) and len(value) <= 128


def _plan_action_ids(plan: RecoveryPlan) -> tuple[str, ...]:
    actions = []
    if plan.password_resolution is not None:
        actions.append("password:" + plan.password_resolution)
    actions.extend(
        "account:" + action.target
        for action in plan.account_actions
    )
    actions.extend(
        "directory:" + action.target
        for action in plan.directory_actions
    )
    return tuple(actions)
