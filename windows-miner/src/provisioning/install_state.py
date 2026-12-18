from __future__ import annotations

import json
import hashlib
import os
import re
import stat
import tempfile
import threading
from contextlib import contextmanager
from enum import Enum
from pathlib import Path, PureWindowsPath
from provisioning.native_trial_activation import (
    TRIAL_RUNTIME_ROOT,
    native_gate_enabled,
)
from provisioning.installation_profiles import (
    PUBLIC_TRIAL_PROFILE,
    HP_TRIAL_02_PROFILE,
    installation_profile_for_runtime,
    installation_profile_for_journal,
)


_APPROVED_PROFILE_ACCOUNTS = frozenset(
    PUBLIC_TRIAL_PROFILE.account_names + HP_TRIAL_02_PROFILE.account_names
)
_APPROVED_CORE_OWNER_ACCOUNTS = frozenset(
    (
        PUBLIC_TRIAL_PROFILE.core_owner_account,
        HP_TRIAL_02_PROFILE.core_owner_account,
    )
)
from provisioning.installation_planner import (
    CANONICAL_PLAN_OPERATION_COUNT,
    CANONICAL_PLAN_OPERATION_COUNTS,
    PRODUCTION_PLAN_OPERATION_COUNT,
    PRODUCTION_PLAN_OPERATION_COUNTS,
    NATIVE_ADDITIONAL_RESOURCE_OPERATIONS,
    NATIVE_RESOURCE_COUNT,
)


class InstallationStateError(RuntimeError):
    pass


class InstallationStatus(Enum):
    NOT_INSTALLED = "not-installed"
    INSTALLING = "installing"
    INSTALLED = "installed"
    INTERRUPTED = "interrupted"
    FAILED = "failed"
    RECOVERY_REQUIRED = "recovery-required"


_HP_TRIAL_02_LEGACY_MANIFESTS = {
    "BASELINE-SHA256.txt":
        "D8144F7A1F289115F7703092048A2BBADC8273F931CCC13B62F90F68E901C713",
    "INSTALLER-SHA256.txt":
        "AE90BF4EA1F849ECCF09C9EFCC7CAA5599C22B461AE5DDEC61D62DF4DB12A766",
}


def hp_trial_02_recovery_confirmation(
    *,
    journal_sha256,
    previous_manifest_sha256,
    corrected_manifest_sha256,
    manifest_name,
):
    import re

    if (
        type(journal_sha256) is not str
        or not re.fullmatch(r"[0-9A-F]{64}", journal_sha256)
        or type(previous_manifest_sha256) is not str
        or not re.fullmatch(r"[0-9A-F]{64}", previous_manifest_sha256)
        or type(corrected_manifest_sha256) is not str
        or not re.fullmatch(r"[0-9A-F]{64}", corrected_manifest_sha256)
        or type(manifest_name) is not str
        or manifest_name not in _HP_TRIAL_02_LEGACY_MANIFESTS
    ):
        raise InstallationStateError(
            "profile recovery confirmation inputs are invalid"
        )
    return "|".join((
        "M26G18C7A",
        "HP-TRIAL-02",
        journal_sha256,
        previous_manifest_sha256,
        corrected_manifest_sha256,
        manifest_name,
    ))


def hp_trial_02_manifest_migration_confirmation(
    *,
    journal_sha256,
    previous_manifest_sha256,
    corrected_manifest_sha256,
    manifest_name,
):
    import re

    if (
        type(journal_sha256) is not str
        or not re.fullmatch(r"[0-9A-F]{64}", journal_sha256)
        or type(previous_manifest_sha256) is not str
        or not re.fullmatch(r"[0-9A-F]{64}", previous_manifest_sha256)
        or type(corrected_manifest_sha256) is not str
        or not re.fullmatch(r"[0-9A-F]{64}", corrected_manifest_sha256)
        or previous_manifest_sha256 == corrected_manifest_sha256
        or type(manifest_name) is not str
        or manifest_name not in _HP_TRIAL_02_LEGACY_MANIFESTS
    ):
        raise InstallationStateError(
            "profile manifest migration inputs are invalid"
        )
    return "|".join((
        "M26G18C8E-MANIFEST-MIGRATION",
        "HP-TRIAL-02",
        journal_sha256,
        previous_manifest_sha256,
        corrected_manifest_sha256,
        manifest_name,
    ))


class RecoveryConfirmationRequired(InstallationStateError):
    def __init__(self, confirmation):
        super().__init__("explicit manifest-transition confirmation required")
        self.confirmation = confirmation


_PROCESS_LOCKS_GUARD = threading.Lock()
_PROCESS_LOCKS: dict[str, threading.Lock] = {}
_FAILURE_DIAGNOSTIC_STAGES = frozenset({
    "native-installation",
    "journal-start",
    "runtime-root-create",
    "installation-state-create",
    "password-directory-create",
    "account-provisioning",
    "payload-installation",
    "rpc-credential-persistence",
    "password-verification",
    "account-policy-verification",
    "final-resource-verification",
    "core-owner-service-preparation",
    "root-acl-finalization",
    "resource-cleanup",
    "native-commit",
    "payload-recovery-preparation",
    "payload-recovery-route-revalidation",
    "password-journal-intent",
    "password-file-create",
    "password-journal-created",
    "password-file-write",
    "password-directory-verify",
    "password-file-close",
    "password-journal-commit",
})
_FAILURE_DIAGNOSTIC_EXCEPTION_CLASSES = frozenset({
    "AclPolicyError",
    "AccountProvisioningError",
    "PasswordStorageError",
    "InstallationStateError",
    "NativePayloadInstallerError",
    "OSError",
    "PermissionError",
    "FileNotFoundError",
    "FileExistsError",
    "RuntimeError",
    "ValueError",
    "TypeError",
    "NameError",
    "TimeoutError",
    "MemoryError",
    "Other",
})
_FAILURE_DIAGNOSTIC_STAGE_IDS = {
    stage: (
        "INSTALLATION_"
        + stage.upper().replace("-", "_")
        + "_FAILED"
    )
    for stage in _FAILURE_DIAGNOSTIC_STAGES
}


def _failure_diagnostic_identifier(stage, exception_class):
    if (
        stage == "payload-installation"
        and exception_class == "NameError"
    ):
        return "NATIVE_PAYLOAD_NAME_ERROR"
    return _FAILURE_DIAGNOSTIC_STAGE_IDS[stage]


class InstallationStateStore:
    _FAILURE_DIAGNOSTIC_HISTORY_LIMIT = 16
    _JOURNAL_FIELDS = frozenset({
        "status",
        "created",
        "accounts",
        "protected_refs",
        "native_password_records",
        "native_payload_transaction",
        "core_owner_service_transaction",
        "installed_runtime_descriptor_transaction",
        "failure_diagnostic",
        "failure_diagnostic_history",
    })
    _LEGACY_JOURNAL_DEFAULTS = frozenset({
        "accounts",
        "protected_refs",
        "native_password_records",
        "native_payload_transaction",
        "core_owner_service_transaction",
        "installed_runtime_descriptor_transaction",
        "failure_diagnostic_history",
    })

    def __init__(self, path: str):
        self.path = Path(path)
        self._native_parent_binding = None
        self._attempt7_handoff_proof = None

    def installation_profile(self):
        return installation_profile_for_journal(str(self.path))

    @staticmethod
    def _stat_identity(info) -> tuple[int, int]:
        return int(info.st_dev), int(info.st_ino)

    @staticmethod
    def _is_reparse_point(info) -> bool:
        return bool(
            getattr(info, "st_file_attributes", 0) & 0x400
        )

    @classmethod
    def _require_regular_file(cls, info) -> None:
        if (
            not stat.S_ISREG(info.st_mode)
            or stat.S_ISLNK(info.st_mode)
            or cls._is_reparse_point(info)
            or info.st_nlink != 1
        ):
            raise InstallationStateError(
                "installation journal file identity is unsafe"
            )

    def _verify_parent_directory(self) -> None:
        try:
            info = os.lstat(self.path.parent)
        except OSError as exc:
            raise InstallationStateError(
                "installation journal parent is unavailable"
            ) from exc
        if (
            not stat.S_ISDIR(info.st_mode)
            or stat.S_ISLNK(info.st_mode)
            or self._is_reparse_point(info)
        ):
            raise InstallationStateError(
                "installation journal parent identity is unsafe"
            )

    def _verify_native_parent_binding(self) -> None:
        binding = self._native_parent_binding
        if binding is None:
            return
        api, handle, expected_identity, expected_descriptor, expected_path = (
            binding
        )
        api.verify_exact_handle_path(handle, expected_path)
        identity = api.identity(handle)
        journal_path = PureWindowsPath(str(self.path))
        canonical_path = PureWindowsPath(expected_path) / (
            "installation-state.json"
        )
        attempt7_path = PureWindowsPath(expected_path) / (
            "installation-state.attempt7.json"
        )
        from provisioning.recovery_handoff import (
            validate_attempt7_proof,
        )

        if str(journal_path).casefold() == str(attempt7_path).casefold():
            if not validate_attempt7_proof(
                self,
                self._attempt7_handoff_proof,
                expected_parent_identity=expected_identity,
                revalidate_context=False,
            ):
                raise InstallationStateError(
                    "Attempt #7 journal lacks verified recovery handoff"
                )
        elif (
            str(journal_path).casefold()
                != str(canonical_path).casefold()
            or self._attempt7_handoff_proof is not None
        ):
            raise InstallationStateError(
                "installation journal path is not canonically authorized"
            )
        if (
            identity.get("object_id") != expected_identity
            or identity.get("is_disk") is not True
            or identity.get("is_directory") is not True
            or identity.get("is_reparse") is not False
            or identity.get("delete_pending") is not False
            or api.descriptor(handle) != expected_descriptor
        ):
            raise InstallationStateError(
                "installation journal parent binding changed"
            )

    def bind_native_parent(
        self,
        *,
        api,
        handle,
        expected_identity,
        expected_descriptor: dict,
        expected_path: str,
        attempt7_handoff_proof=None,
    ) -> None:
        from provisioning.acl_policy import _WindowsNativeApi

        if type(api) is not _WindowsNativeApi:
            raise InstallationStateError(
                "native installation journal requires the canonical API"
            )
        parent = PureWindowsPath(expected_path)
        journal = PureWindowsPath(str(self.path))
        canonical_journal = parent / "installation-state.json"
        attempt7_journal = parent / "installation-state.attempt7.json"
        from provisioning.recovery_handoff import (
            validate_attempt7_proof,
        )

        is_attempt7 = (
            str(journal).casefold() == str(attempt7_journal).casefold()
        )
        if (
            not parent.is_absolute()
            or parent.drive.startswith("\\\\")
            or str(parent).casefold() != expected_path.casefold()
            or (
                str(journal).casefold()
                != str(canonical_journal).casefold()
                and not is_attempt7
            )
            or expected_descriptor != api.restricted_staging_descriptor()
        ):
            raise InstallationStateError(
                "noncanonical external installation journal path"
            )
        if expected_identity in (None, ""):
            raise InstallationStateError(
                "trusted installation parent identity required"
            )
        if is_attempt7:
            if not validate_attempt7_proof(
                self,
                attempt7_handoff_proof,
                expected_parent_identity=expected_identity,
            ):
                raise InstallationStateError(
                    "Attempt #7 journal lacks verified recovery handoff"
                )
        elif attempt7_handoff_proof is not None:
            raise InstallationStateError(
                "recovery handoff proof cannot authorize the original journal"
            )
        api.verify_exact_handle_path(handle, expected_path)
        identity = api.identity(handle)
        if (
            identity.get("object_id") != expected_identity
            or identity.get("is_disk") is not True
            or identity.get("is_directory") is not True
            or identity.get("is_reparse") is not False
            or identity.get("delete_pending") is not False
            or api.descriptor(handle) != expected_descriptor
        ):
            raise InstallationStateError(
                "installation journal parent verification failed"
            )
        self._native_parent_binding = (
            api,
            handle,
            expected_identity,
            expected_descriptor,
            expected_path,
        )
        self._attempt7_handoff_proof = attempt7_handoff_proof

    @contextmanager
    def exclusive_lock(self):
        self._verify_parent_directory()
        self._verify_native_parent_binding()
        lock_path = self.path.with_name(self.path.name + ".lock")
        key = os.path.normcase(os.path.abspath(str(lock_path)))
        with _PROCESS_LOCKS_GUARD:
            process_lock = _PROCESS_LOCKS.setdefault(
                key, threading.Lock()
            )
        if not process_lock.acquire(blocking=False):
            raise InstallationStateError(
                "another installation transaction is active"
            )

        descriptor = None
        os_locked = False
        try:
            flags = os.O_RDWR | getattr(os, "O_BINARY", 0)
            try:
                descriptor = os.open(
                    lock_path,
                    flags | os.O_CREAT | os.O_EXCL,
                    0o600,
                )
            except FileExistsError:
                descriptor = os.open(lock_path, flags)

            before = os.lstat(lock_path)
            opened = os.fstat(descriptor)
            self._require_regular_file(before)
            self._require_regular_file(opened)
            if self._stat_identity(before) != self._stat_identity(opened):
                raise InstallationStateError(
                    "installation lock path substitution detected"
                )

            if opened.st_size == 0:
                os.lseek(descriptor, 0, os.SEEK_SET)
                os.write(descriptor, b"\0")
                os.fsync(descriptor)

            os.lseek(descriptor, 0, os.SEEK_SET)
            if os.name == "nt":
                import msvcrt

                try:
                    msvcrt.locking(
                        descriptor, msvcrt.LK_NBLCK, 1
                    )
                except OSError as exc:
                    raise InstallationStateError(
                        "another installation transaction is active"
                    ) from exc
                os_locked = True
            else:
                import fcntl

                try:
                    fcntl.flock(
                        descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB
                    )
                except OSError as exc:
                    raise InstallationStateError(
                        "another installation transaction is active"
                    ) from exc
                os_locked = True

            current = os.lstat(lock_path)
            self._require_regular_file(current)
            if (
                self._stat_identity(current)
                != self._stat_identity(os.fstat(descriptor))
            ):
                raise InstallationStateError(
                    "installation lock path substitution detected"
                )
            self._verify_native_parent_binding()
            yield self
        finally:
            try:
                if os_locked:
                    os.lseek(descriptor, 0, os.SEEK_SET)
                    if os.name == "nt":
                        import msvcrt

                        msvcrt.locking(
                            descriptor, msvcrt.LK_UNLCK, 1
                        )
                    else:
                        import fcntl

                        fcntl.flock(descriptor, fcntl.LOCK_UN)
            except OSError as exc:
                raise InstallationStateError(
                    "installation lock release failed"
                ) from exc
            finally:
                try:
                    if descriptor is not None:
                        os.close(descriptor)
                finally:
                    process_lock.release()

    def _read_existing_state(self) -> str | None:
        try:
            self._verify_parent_directory()
        except InstallationStateError:
            if (
                self._native_parent_binding is None
                and not os.path.lexists(self.path.parent)
            ):
                return None
            raise
        self._verify_native_parent_binding()
        try:
            before = os.lstat(self.path)
        except FileNotFoundError:
            self._verify_native_parent_binding()
            return None
        except OSError as exc:
            raise InstallationStateError(
                "installation journal cannot be inspected"
            ) from exc
        self._require_regular_file(before)
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(self.path, flags)
        except OSError as exc:
            raise InstallationStateError(
                "installation journal changed during read"
            ) from exc
        try:
            opened = os.fstat(descriptor)
            current = os.lstat(self.path)
            self._require_regular_file(opened)
            self._require_regular_file(current)
            if (
                self._stat_identity(before) != self._stat_identity(opened)
                or self._stat_identity(opened) != self._stat_identity(current)
            ):
                raise InstallationStateError(
                    "installation journal path substitution detected"
                )
            with os.fdopen(
                descriptor,
                "r",
                encoding="utf-8",
                errors="strict",
            ) as handle:
                descriptor = -1
                payload = handle.read()
            after = os.lstat(self.path)
            self._require_regular_file(after)
            if self._stat_identity(opened) != self._stat_identity(after):
                raise InstallationStateError(
                    "installation journal changed during read"
                )
            self._verify_native_parent_binding()
            return payload
        except OSError as exc:
            raise InstallationStateError(
                "installation journal changed during read"
            ) from exc
        finally:
            if descriptor >= 0:
                os.close(descriptor)

    @staticmethod
    def _validate_account_inventory(accounts: dict) -> dict:
        import re

        if type(accounts) is not dict:
            raise InstallationStateError("account recovery inventory is invalid")
        allowed = ("intents", "confirmed", "uncertain", "rollback")
        if set(accounts) - set(allowed):
            raise InstallationStateError("unexpected account journal field")
        normalized = {key: [] for key in allowed}
        for key in allowed:
            values = accounts.get(key, [])
            if type(values) is not list:
                raise InstallationStateError("account recovery inventory is invalid")
            for entry in values:
                if type(entry) is not dict:
                    raise InstallationStateError("malformed account journal entry")
                if set(entry) != {"name", "sid", "status"}:
                    raise InstallationStateError("malformed account journal entry")
                name = entry["name"]
                sid = entry["sid"]
                status = entry["status"]
                if not isinstance(name, str) or not name:
                    raise InstallationStateError("malformed account journal name")
                if not isinstance(sid, str):
                    raise InstallationStateError("malformed account journal SID")
                if sid and not re.fullmatch(
                    r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+",
                    sid,
                ):
                    raise InstallationStateError("malformed account journal SID")
                if status not in (
                    "intent",
                    "confirmed",
                    "uncertain",
                    "rollback-verified",
                    "rollback-uncertain",
                ):
                    raise InstallationStateError("malformed account journal status")
                if key == "intents" and status != "intent":
                    raise InstallationStateError("malformed intent journal entry")
                if key == "confirmed" and status != "confirmed":
                    raise InstallationStateError("malformed confirmed journal entry")
                if key == "uncertain" and status != "uncertain":
                    raise InstallationStateError("malformed uncertain journal entry")
                if key == "rollback" and status not in (
                    "rollback-verified",
                    "rollback-uncertain",
                ):
                    raise InstallationStateError("malformed rollback journal entry")
                normalized[key].append(dict(entry))
        return normalized

    @staticmethod
    def _validate_failure_diagnostic(value):
        base_fields = {
            "stage",
            "exception_class",
            "code_kind",
            "code",
            "recovery_required",
        }
        if type(value) is not dict or set(value) not in (
            base_fields,
            base_fields | {"failure_id"},
        ):
            raise InstallationStateError(
                "failure diagnostic schema is invalid"
            )

        if (
            type(value["stage"]) is not str
            or value["stage"] not in _FAILURE_DIAGNOSTIC_STAGES
        ):
            raise InstallationStateError(
                "failure diagnostic stage is invalid"
            )
        if (
            type(value["exception_class"]) is not str
            or value["exception_class"] not in _FAILURE_DIAGNOSTIC_EXCEPTION_CLASSES
        ):
            raise InstallationStateError(
                "failure diagnostic exception class is invalid"
            )
        if "failure_id" in value and (
            type(value["failure_id"]) is not str
            or value["failure_id"]
                != _failure_diagnostic_identifier(
                    value["stage"],
                    value["exception_class"],
                )
        ):
            raise InstallationStateError(
                "failure diagnostic identifier is invalid"
            )

        code_kind = value["code_kind"]
        code = value["code"]
        if (
            ((code_kind is None) != (code is None))
            or (
                code_kind is not None
                and type(code_kind) is not str
            )
            or (
                code_kind not in (None, "ntstatus", "winerror")
            )
            or (
                code is not None
                and (
                    type(code) is not int
                    or not 0 <= code <= 0xFFFFFFFF
                )
            )
            or value["recovery_required"] is not True
        ):
            raise InstallationStateError(
                "failure diagnostic code or status is invalid"
            )

        return dict(value)

    @staticmethod
    def _validate_core_owner_service_transaction(value):
        import re

        if value in (None, {}):
            return {}
        if type(value) is not dict or set(value) != {
            "schema_version", "installation_id", "core_owner_sid",
            "service_name", "phase", "configuration", "permission",
            "service", "events", "recovery_required", "reason",
        }:
            raise InstallationStateError(
                "CoreOwner service transaction schema is invalid"
            )
        if (
            type(value["schema_version"]) is not int
            or value["schema_version"] != 1
            or type(value["installation_id"]) is not str
            or not re.fullmatch(
                r"independent-[0-9a-f]{32}", value["installation_id"]
            )
            or type(value["core_owner_sid"]) is not str
            or not re.fullmatch(
                r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+",
                value["core_owner_sid"],
            )
            or type(value["service_name"]) is not str
            or not re.fullmatch(
                r"VAQYRON-CoreOwner-[A-Za-z0-9_-]{1,96}",
                value["service_name"],
            )
            or type(value["phase"]) is not str
            or value["phase"] not in {
                "configuration-intent", "configuration-created",
                "configuration-verified", "permission-intent",
                "permission-preexisting-verified",
                "permission-verified", "service-intent",
                "service-created", "service-verified",
                "rollback-service-intent", "rollback-service-verified",
                "rollback-permission-intent",
                "rollback-permission-verified",
                "rollback-configuration-intent",
                "rollback-configuration-verified",
                "recovery-required", "committed", "rolled-back",
            }
            or type(value["recovery_required"]) is not bool
            or type(value["reason"]) is not str
            or len(value["reason"]) > 256
        ):
            raise InstallationStateError(
                "CoreOwner service transaction identity is invalid"
            )

        configuration = value["configuration"]
        if (
            type(configuration) is not dict
            or set(configuration) != {"path", "sha256", "identity", "status"}
            or type(configuration["path"]) is not str
            or not PureWindowsPath(configuration["path"]).is_absolute()
            or type(configuration["sha256"]) is not str
            or (
                configuration["sha256"]
                and not re.fullmatch(r"[0-9A-F]{64}", configuration["sha256"])
            )
            or configuration["status"] not in (
                "not-started", "intent", "created", "verified",
                "rollback-verified", "rollback-uncertain",
            )
        ):
            raise InstallationStateError(
                "CoreOwner configuration recovery evidence is invalid"
            )
        if configuration["identity"] is not None:
            configuration["identity"] = (
                InstallationStateStore._payload_object_identity(
                    configuration["identity"]
                )
            )

        permission = value["permission"]
        if (
            type(permission) is not dict
            or set(permission) != {
                "right", "status", "preexisting", "baseline_sha256"
            }
            or permission["right"] != "SeServiceLogonRight"
            or permission["status"] not in (
                "not-started", "intent", "verified",
                "preexisting-verified", "rollback-verified",
                "rollback-uncertain", "committed",
            )
            or (
                permission["preexisting"] is not None
                and type(permission["preexisting"]) is not bool
            )
            or type(permission["baseline_sha256"]) is not str
            or (
                permission["baseline_sha256"]
                and not re.fullmatch(
                    r"[0-9A-F]{64}", permission["baseline_sha256"]
                )
            )
        ):
            raise InstallationStateError(
                "CoreOwner service permission evidence is invalid"
            )

        service = value["service"]
        if (
            type(service) is not dict
            or set(service) != {
                "account", "account_sid", "command_sha256", "status"
            }
            or service["account"] not in (
                "",
                *(
                    ".\\" + account
                    for account in _APPROVED_CORE_OWNER_ACCOUNTS
                ),
            )
            or service["account_sid"] not in (
                "", value["core_owner_sid"]
            )
            or type(service["command_sha256"]) is not str
            or (
                service["command_sha256"]
                and not re.fullmatch(
                    r"[0-9A-F]{64}", service["command_sha256"]
                )
            )
            or service["status"] not in (
                "not-started", "intent", "created", "verified",
                "rollback-verified", "rollback-uncertain", "committed",
            )
        ):
            raise InstallationStateError(
                "CoreOwner service recovery evidence is invalid"
            )

        events = value["events"]
        if type(events) is not list or len(events) > 64:
            raise InstallationStateError(
                "CoreOwner service recovery events are invalid"
            )
        for event in events:
            if (
                type(event) is not dict
                or set(event) != {"stage", "evidence"}
                or type(event["stage"]) is not str
                or event["stage"] not in {
                    "configuration-intent", "configuration-created",
                    "configuration-verified", "permission-intent",
                    "permission-preexisting-verified",
                    "permission-verified", "permission-uncertain",
                    "permission-commit-intent",
                    "rollback-permission-intent",
                    "rollback-permission-verified",
                    "rollback-permission-uncertain", "service-intent",
                    "service-created", "service-verified",
                    "rollback-service-intent",
                    "rollback-service-verified",
                    "rollback-service-uncertain",
                    "rollback-configuration-intent",
                    "rollback-configuration-verified",
                    "rollback-configuration-uncertain",
                    "recovery-required", "committed",
                    "commit-reconciled", "rolled-back",
                    "startup-intent", "startup-failed",
                    "startup-ready",
                }
                or type(event["evidence"]) is not dict
                or len(event["evidence"]) > 16
                or any(
                    not isinstance(key, str)
                    or re.search(
                        r"password|secret|credential|token",
                        key,
                        re.IGNORECASE,
                    )
                    for key in event["evidence"]
                )
                or any(
                    type(item) not in (
                        str, int, bool, list, type(None)
                    )
                    for item in event["evidence"].values()
                )
            ):
                raise InstallationStateError(
                    "CoreOwner service recovery event is invalid"
                )
            if event["stage"] in {
                "startup-intent",
                "startup-failed",
                "startup-ready",
            }:
                evidence = event["evidence"]
                expected_fields = (
                    {"attempt", "error_code"}
                    if event["stage"] == "startup-failed"
                    else {"attempt"}
                )
                if (
                    set(evidence) != expected_fields
                    or type(evidence["attempt"]) is not int
                    or not 1 <= evidence["attempt"] <= 1_000_000
                    or (
                        event["stage"] == "startup-failed"
                        and (
                            type(evidence["error_code"]) is not str
                            or not re.fullmatch(
                                r"[A-Za-z][A-Za-z0-9_-]{0,63}",
                                evidence["error_code"],
                            )
                        )
                    )
                ):
                    raise InstallationStateError(
                        "CoreOwner startup recovery event is invalid"
                    )
            if event["stage"] in {
                "permission-intent",
                "permission-preexisting-verified",
                "permission-verified",
                "permission-uncertain",
                "permission-commit-intent",
                "rollback-permission-intent",
                "rollback-permission-verified",
                "rollback-permission-uncertain",
            }:
                evidence = event["evidence"]
                legacy_permission_evidence = {
                    "sid",
                    "right",
                    "preexisting",
                    "baseline_sha256",
                }
                full_permission_evidence = legacy_permission_evidence | {
                    "baseline_direct_rights",
                    "baseline_group_rights",
                }
                if set(evidence) not in (
                    legacy_permission_evidence,
                    full_permission_evidence,
                ):
                    raise InstallationStateError(
                        "CoreOwner permission recovery evidence is incomplete"
                    )
                if (
                    evidence["sid"] != value["core_owner_sid"]
                    or evidence["right"] != "SeServiceLogonRight"
                    or type(evidence["preexisting"]) is not bool
                    or type(evidence["baseline_sha256"]) is not str
                    or not re.fullmatch(
                        r"[0-9A-F]{64}", evidence["baseline_sha256"]
                    )
                ):
                    raise InstallationStateError(
                        "CoreOwner permission recovery evidence is invalid"
                    )
                if set(evidence) == legacy_permission_evidence:
                    continue
                direct = evidence["baseline_direct_rights"]
                groups = evidence["baseline_group_rights"]
                if (
                    type(direct) is not list
                    or any(type(right) is not str or not right for right in direct)
                    or direct != sorted(set(direct))
                    or type(groups) is not list
                ):
                    raise InstallationStateError(
                        "CoreOwner permission recovery evidence is invalid"
                    )
                previous_group_sid = ""
                for group in groups:
                    if (
                        type(group) is not list
                        or len(group) != 2
                        or type(group[0]) is not str
                        or not re.fullmatch(
                            r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+",
                            group[0],
                        )
                        or group[0] <= previous_group_sid
                        or type(group[1]) is not list
                        or any(
                            type(right) is not str or not right
                            for right in group[1]
                        )
                        or group[1] != sorted(set(group[1]))
                    ):
                        raise InstallationStateError(
                            "CoreOwner group permission baseline is invalid"
                        )
                    previous_group_sid = group[0]
                baseline = json.dumps(
                    [direct, groups],
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
                if (
                    hashlib.sha256(baseline).hexdigest().upper()
                    != evidence["baseline_sha256"]
                ):
                    raise InstallationStateError(
                        "CoreOwner permission baseline digest mismatch"
                    )
        startup_attempt = 0
        pending_startup_attempt = None
        for event in events:
            if event["stage"] == "startup-intent":
                attempt = event["evidence"]["attempt"]
                if attempt != startup_attempt + 1:
                    raise InstallationStateError(
                        "CoreOwner startup attempt sequence is invalid"
                    )
                startup_attempt = attempt
                pending_startup_attempt = attempt
            elif event["stage"] in ("startup-failed", "startup-ready"):
                if event["evidence"]["attempt"] != pending_startup_attempt:
                    raise InstallationStateError(
                        "CoreOwner startup result has no matching intent"
                    )
                pending_startup_attempt = None
        if startup_attempt and value["phase"] != "committed":
            raise InstallationStateError(
                "CoreOwner startup evidence requires a committed service"
            )
        if (
            value["phase"] == "committed"
            and (
                configuration["status"] != "verified"
                or permission["status"] not in (
                    "verified", "preexisting-verified"
                )
                or service["status"] != "verified"
            )
        ):
            raise InstallationStateError(
                "incomplete CoreOwner service transaction cannot be committed"
            )
        if (
            value["phase"] == "recovery-required"
            and not value["recovery_required"]
        ) or (
            value["phase"] == "rolled-back"
            and value["recovery_required"]
        ):
            raise InstallationStateError(
                "CoreOwner service recovery status is inconsistent"
            )
        return value

    @classmethod
    def validate_failure_diagnostic(cls, value):
        return cls._validate_failure_diagnostic(value)

    @classmethod
    def build_failure_diagnostic(cls, stage, exception):
        if stage not in _FAILURE_DIAGNOSTIC_STAGES:
            raise InstallationStateError(
                "failure diagnostic stage is invalid"
            )
        if not isinstance(exception, BaseException):
            raise InstallationStateError(
                "failure diagnostic exception is invalid"
            )

        exception_class = type(exception).__name__
        if exception_class not in _FAILURE_DIAGNOSTIC_EXCEPTION_CLASSES:
            exception_class = "Other"

        code_kind, code = None, None
        current = exception
        seen = set()

        for _ in range(8):
            if not isinstance(current, BaseException):
                break
            if id(current) in seen:
                break
            seen.add(id(current))

            native_status = getattr(current, "native_status", None)
            winerror = getattr(current, "winerror", None)

            if type(native_status) is int:
                code_kind = "ntstatus"
                code = native_status & 0xFFFFFFFF
                break

            if type(winerror) is int:
                code_kind = "winerror"
                code = winerror & 0xFFFFFFFF
                break

            current = current.__cause__

        return cls._validate_failure_diagnostic({
            "stage": stage,
            "exception_class": exception_class,
            "failure_id": _failure_diagnostic_identifier(
                stage,
                exception_class,
            ),
            "code_kind": code_kind,
            "code": code,
            "recovery_required": True,
        })

    def record_failure_diagnostic(
        self,
        stage=None,
        exception=None,
        *,
        diagnostic=None,
        replace_existing=False,
    ):
        if type(replace_existing) is not bool:
            raise InstallationStateError(
                "failure diagnostic replacement option is invalid"
            )
        if diagnostic is None:
            diagnostic = self.build_failure_diagnostic(
                stage, exception
            )
        else:
            diagnostic = self._validate_failure_diagnostic(
                diagnostic
            )

        current = self.load()
        if (
            current.get("failure_diagnostic") is not None
            and not replace_existing
        ):
            diagnostic = current["failure_diagnostic"]

        transaction = current["native_payload_transaction"]
        if transaction:
            if transaction["phase"] not in ("commit-pending", "committed"):
                transaction["phase"] = "recovery-required"
            if (
                transaction["phase"] not in (
                    "commit-pending",
                    "committed",
                )
                and not transaction["reason"]
            ):
                transaction["reason"] = (
                    "native failure diagnostic recorded"
                )
        service_transaction = current[
            "core_owner_service_transaction"
        ]
        if (
            service_transaction
            and service_transaction["phase"] != "rolled-back"
        ):
            if service_transaction["phase"] != "committed":
                service_transaction["phase"] = "recovery-required"
            service_transaction["recovery_required"] = True
            if not service_transaction["reason"]:
                service_transaction["reason"] = (
                    "service failure diagnostic recorded"
                )

        recorded = self.save(
            InstallationStatus.RECOVERY_REQUIRED,
            native_payload_transaction=transaction,
            core_owner_service_transaction=service_transaction,
            failure_diagnostic=diagnostic,
        )
        return recorded["failure_diagnostic"]

    @staticmethod
    def _validate_native_password_records(records):
        import re

        if type(records) is not dict:
            raise InstallationStateError(
                "native password inventory is invalid"
            )

        normalized = {}

        for key, entry in records.items():
            if not isinstance(key, str) or not re.fullmatch(
                r"vaqyron-[0-9a-f]{32}", key
            ):
                raise InstallationStateError(
                    "invalid native password record key"
                )

            if type(entry) is not dict or set(entry) != {
                "name", "sid", "directory_identity",
                "file_identity", "payload_sha256", "status"
            }:
                raise InstallationStateError(
                    "invalid native password record metadata"
                )

            if entry["name"] not in _APPROVED_PROFILE_ACCOUNTS:
                raise InstallationStateError(
                    "invalid native password account"
                )

            sid = entry["sid"]

            if not isinstance(sid, str) or not re.fullmatch(
                r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+", sid
            ):
                raise InstallationStateError(
                    "invalid native password SID"
                )

            if entry["status"] not in (
                "intent", "created", "committed",
                "removal-intent", "removed", "uncertain"
            ):
                raise InstallationStateError(
                    "invalid native password transaction status"
                )

            digest = entry["payload_sha256"]

            if not isinstance(digest, str) or not re.fullmatch(
                r"[0-9a-f]{64}", digest
            ):
                raise InstallationStateError(
                    "invalid native password payload digest"
                )

            item = dict(entry)

            for field in (
                "directory_identity", "file_identity"
            ):
                value = item[field]

                if (
                    field == "file_identity"
                    and value is None
                    and entry["status"] in ("intent", "uncertain")
                ):
                    continue

                if (
                    type(value) not in (list, tuple)
                    or len(value) != 2
                    or type(value[0]) is not int
                    or not 0 <= value[0] < 2**64
                    or not isinstance(value[1], str)
                    or not re.fullmatch(r"[0-9a-f]{32}", value[1])
                ):
                    raise InstallationStateError(
                        "invalid native object identity"
                    )

                item[field] = list(value)

            normalized[key] = item

        return normalized

    @staticmethod
    def _validate_installed_runtime_descriptor_transaction(value):
        if type(value) is not dict:
            raise InstallationStateError(
                "installed runtime descriptor transaction is invalid"
            )
        if not value:
            return {}
        if set(value) != {"path", "sha256", "identity", "status"}:
            raise InstallationStateError(
                "installed runtime descriptor transaction schema is invalid"
            )
        if type(value["path"]) is not str:
            raise InstallationStateError(
                "installed runtime descriptor path is invalid"
            )
        runtime = str(PureWindowsPath(value["path"]).parent)
        profile = installation_profile_for_runtime(runtime)
        expected_path = (
            str(PureWindowsPath(runtime) / "installed-runtime.json")
            if profile is not None
            else ""
        )
        if (
            type(value["path"]) is not str
            or value["path"] != expected_path
            or type(value["sha256"]) is not str
            or not re.fullmatch(r"[0-9A-F]{64}", value["sha256"])
            or value["status"] not in (
                "intent", "created", "verified", "rolled-back"
            )
        ):
            raise InstallationStateError(
                "installed runtime descriptor transaction identity is invalid"
            )
        if value["status"] == "intent":
            if value["identity"] is not None:
                raise InstallationStateError(
                    "runtime descriptor intent has premature identity"
                )
        else:
            value["identity"] = (
                InstallationStateStore._payload_object_identity(
                    value["identity"]
                )
            )
        return value

    @staticmethod
    def _reject_duplicate_journal_keys(pairs):
        payload = {}
        for key, value in pairs:
            if key in payload:
                raise InstallationStateError(
                    "duplicate installation journal key"
                )
            payload[key] = value
        return payload

    def load_serialized_bytes(self, raw: bytes) -> dict:
        """Validate one exact journal snapshot and documented legacy defaults."""
        if type(raw) is not bytes:
            raise InstallationStateError(
                "installation journal bytes are invalid"
            )
        try:
            payload = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=self._reject_duplicate_journal_keys,
            )
        except InstallationStateError:
            raise
        except (
            UnicodeDecodeError,
            json.JSONDecodeError,
            RecursionError,
            ValueError,
        ) as exc:
            raise InstallationStateError(
                "installation state is corrupt"
            ) from exc
        if type(payload) is not dict:
            raise InstallationStateError(
                "installation state schema is invalid"
            )
        if set(payload) - self._JOURNAL_FIELDS:
            raise InstallationStateError(
                "unexpected installation journal field"
            )
        if not {"status", "created"}.issubset(payload):
            raise InstallationStateError(
                "required installation journal field is missing"
            )
        missing = self._JOURNAL_FIELDS - set(payload)
        if missing - self._LEGACY_JOURNAL_DEFAULTS - {"failure_diagnostic"}:
            raise InstallationStateError(
                "required installation journal field is missing"
            )
        if payload.get("status") not in {item.value for item in InstallationStatus}:
            raise InstallationStateError("unknown installation status")
        if type(payload.get("created")) is not list:
            raise InstallationStateError("created-resource inventory is invalid")

        if "accounts" not in payload:
            accounts = {
                "intents": [],
                "confirmed": [],
                "uncertain": [],
                "rollback": [],
            }
        else:
            accounts = payload["accounts"]
            if (
                type(accounts) is not dict
                or set(accounts)
                != {"intents", "confirmed", "uncertain", "rollback"}
            ):
                raise InstallationStateError(
                    "account recovery inventory is invalid"
                )
        payload["accounts"] = self._validate_account_inventory(accounts)

        if "protected_refs" not in payload:
            password_refs = []
        else:
            password_refs = payload["protected_refs"]
        if type(password_refs) is not list:
            raise InstallationStateError("password recovery inventory is invalid")
        for entry in password_refs:
            if type(entry) is not dict:
                raise InstallationStateError("malformed password recovery entry")
            if set(entry) != {"name", "sid", "reference", "status"}:
                raise InstallationStateError("malformed password recovery entry")
        payload["protected_refs"] = password_refs

        if "native_password_records" not in payload:
            payload["native_password_records"] = {}
        payload["native_password_records"] = (
            self._validate_native_password_records(
                payload["native_password_records"]
            )
        )
        if "native_payload_transaction" not in payload:
            payload["native_payload_transaction"] = {}
        payload["native_payload_transaction"] = (
            self._validate_native_payload_transaction(
                payload["native_payload_transaction"]
            )
        )
        if "core_owner_service_transaction" not in payload:
            payload["core_owner_service_transaction"] = {}
        payload["core_owner_service_transaction"] = (
            self._validate_core_owner_service_transaction(
                payload["core_owner_service_transaction"]
            )
        )
        history = payload.get("failure_diagnostic_history", [])
        if (
            type(history) is not list
            or len(history) > self._FAILURE_DIAGNOSTIC_HISTORY_LIMIT
        ):
            raise InstallationStateError(
                "failure diagnostic history is invalid"
            )
        payload["failure_diagnostic_history"] = [
            self._validate_failure_diagnostic(item)
            for item in history
        ]
        if "failure_diagnostic" in payload:
            payload["failure_diagnostic"] = (
                self._validate_failure_diagnostic(
                    payload["failure_diagnostic"]
                )
            )
            if (
                payload["status"]
                != InstallationStatus.RECOVERY_REQUIRED.value
                or (
                    payload["core_owner_service_transaction"]
                    and not payload["core_owner_service_transaction"][
                        "recovery_required"
                    ]
                    and payload["core_owner_service_transaction"]["phase"]
                    != "rolled-back"
                )
            ):
                raise InstallationStateError(
                    "failure diagnostic requires recovery state"
                )

        transaction = payload["native_payload_transaction"]
        if transaction:
            phase = transaction["phase"]
            expected_status = (
                payload["status"]
                if payload["status"]
                == InstallationStatus.RECOVERY_REQUIRED.value
                else InstallationStatus.INSTALLED.value
                if phase == "committed"
                else InstallationStatus.RECOVERY_REQUIRED.value
                if phase == "recovery-required"
                else InstallationStatus.INSTALLING.value
            )
            if payload["status"] != expected_status:
                raise InstallationStateError(
                    "native journal phase/status mismatch"
                )
        service_transaction = payload["core_owner_service_transaction"]
        if "installed_runtime_descriptor_transaction" not in payload:
            payload["installed_runtime_descriptor_transaction"] = {}
        descriptor_transaction = (
            self._validate_installed_runtime_descriptor_transaction(
                payload["installed_runtime_descriptor_transaction"]
            )
        )
        payload["installed_runtime_descriptor_transaction"] = (
            descriptor_transaction
        )
        if service_transaction:
            service_phase = service_transaction["phase"]
            if (
                service_phase == "recovery-required"
                and payload["status"]
                != InstallationStatus.RECOVERY_REQUIRED.value
            ):
                raise InstallationStateError(
                    "CoreOwner journal phase/status mismatch"
                )
            if (
                service_transaction["recovery_required"]
                and payload["status"]
                != InstallationStatus.RECOVERY_REQUIRED.value
            ):
                raise InstallationStateError(
                    "CoreOwner recovery diagnostic is inconsistent"
                )
        if (
            payload["status"] == InstallationStatus.INSTALLED.value
            and (transaction or service_transaction or descriptor_transaction)
            and (
                transaction.get("phase") != "committed"
                or not service_transaction
                or service_transaction["phase"] != "committed"
                or service_transaction["recovery_required"]
            )
        ):
            raise InstallationStateError(
                "installation cannot be complete without verified durable transactions"
            )
        if descriptor_transaction and (
            payload["status"] != InstallationStatus.INSTALLED.value
            or transaction.get("phase") != "committed"
            or not service_transaction
            or service_transaction["phase"] != "committed"
        ):
            raise InstallationStateError(
                "runtime descriptor evidence requires a durable installation commit"
            )
        return payload

    def load(self) -> dict:
        try:
            payload_text = self._read_existing_state()
        except UnicodeDecodeError as exc:
            raise InstallationStateError(
                "installation state is corrupt"
            ) from exc
        if payload_text is None:
            return {
                "status": InstallationStatus.NOT_INSTALLED.value,
                "created": [],
                "protected_refs": [],
                "native_password_records": {},
                "native_payload_transaction": {},
                "core_owner_service_transaction": {},
                "installed_runtime_descriptor_transaction": {},
                "failure_diagnostic_history": [],
                "accounts": {
                    "intents": [],
                    "confirmed": [],
                    "uncertain": [],
                    "rollback": [],
                },
            }
        return self.load_serialized_bytes(
            payload_text.encode("utf-8")
        )

    def load_stable_snapshot(self) -> tuple[dict, str]:
        self._verify_parent_directory()
        self._verify_native_parent_binding()
        try:
            before = os.lstat(self.path)
        except OSError as exc:
            raise InstallationStateError(
                "installation journal is unavailable"
            ) from exc
        self._require_regular_file(before)
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(self.path, flags)
        except OSError as exc:
            raise InstallationStateError(
                "installation journal changed during snapshot"
            ) from exc
        try:
            opened = os.fstat(descriptor)
            current = os.lstat(self.path)
            self._require_regular_file(opened)
            self._require_regular_file(current)
            if (
                self._stat_identity(before) != self._stat_identity(opened)
                or self._stat_identity(opened) != self._stat_identity(current)
            ):
                raise InstallationStateError(
                    "installation journal path substitution detected"
                )
            chunks = []
            while True:
                chunk = os.read(descriptor, 1024 * 1024)
                if not chunk:
                    break
                chunks.append(chunk)
            raw = b"".join(chunks)
            after = os.fstat(descriptor)
            final = os.lstat(self.path)
            self._require_regular_file(after)
            self._require_regular_file(final)
            if (
                self._stat_identity(opened) != self._stat_identity(after)
                or self._stat_identity(opened) != self._stat_identity(final)
                or opened.st_size != after.st_size
                or opened.st_mtime_ns != after.st_mtime_ns
                or len(raw) != opened.st_size
            ):
                raise InstallationStateError(
                    "installation journal changed during snapshot"
                )
            state = self.load_serialized_bytes(raw)
            self._verify_native_parent_binding()
            return state, hashlib.sha256(raw).hexdigest().upper()
        except OSError as exc:
            raise InstallationStateError(
                "installation journal changed during snapshot"
            ) from exc
        finally:
            os.close(descriptor)

    def save(
        self,
        status: InstallationStatus,
        created: list[str] | None = None,
        accounts: dict | None = None,
        *,
        protected_refs: list | None = None,
        native_password_records: dict | None = None,
        native_payload_transaction: dict | None = None,
        core_owner_service_transaction: dict | None = None,
        installed_runtime_descriptor_transaction: dict | None = None,
        failure_diagnostic: dict | None = None,
        failure_diagnostic_history: list | None = None,
        _native_commit_expected=None,
        _recovery_transition_expected=None,
        _manifest_migration_expected=None,
        _payload_migration_expected=None,
        _clear_failure_diagnostic=False,
    ) -> dict:
        if type(status) is not InstallationStatus:
            raise InstallationStateError("installation status is invalid")
        existing = None
        if os.path.lexists(self.path):
            existing = self.load()
        preserved_created = existing["created"] if created is None and existing else []
        if created is not None:
            if type(created) is not list or any(type(item) is not str for item in created):
                raise InstallationStateError("created-resource inventory is invalid")
            preserved_created = created
        account_inventory = {
            "intents": [],
            "confirmed": [],
            "uncertain": [],
            "rollback": [],
        }
        if existing is not None:
            account_inventory = existing["accounts"]
        if accounts is not None:
            if type(accounts) is not dict:
                raise InstallationStateError("account recovery inventory is invalid")
            for key in account_inventory:
                values = accounts.get(key)
                if values is not None:
                    if type(values) is not list:
                        raise InstallationStateError("account recovery inventory is invalid")
                    account_inventory[key] = values
            account_inventory = self._validate_account_inventory(account_inventory)
        password_inventory = (
            existing["protected_refs"]
            if existing is not None else []
        )

        if protected_refs is not None:
            if type(protected_refs) is not list:
                raise InstallationStateError(
                    "password inventory is invalid"
                )
            for entry in protected_refs:
                if (
                    type(entry) is not dict
                    or set(entry) != {"name", "sid", "reference", "status"}
                ):
                    raise InstallationStateError(
                        "password journal entry is invalid"
                    )
            password_inventory = protected_refs

        native_inventory = (
            existing["native_password_records"]
            if existing is not None else {}
        )

        if native_password_records is not None:
            native_inventory = native_password_records

        native_inventory = self._validate_native_password_records(
            native_inventory
        )
        payload_transaction = (
            existing["native_payload_transaction"]
            if existing is not None else {}
        )

        if native_payload_transaction is not None:
            payload_transaction = native_payload_transaction

        payload_transaction = (
            self._validate_native_payload_transaction(
                payload_transaction
            )
        )
        service_transaction = (
            existing["core_owner_service_transaction"]
            if existing is not None else {}
        )
        if core_owner_service_transaction is not None:
            service_transaction = core_owner_service_transaction
        service_transaction = (
            self._validate_core_owner_service_transaction(
                service_transaction
            )
        )
        descriptor_transaction = (
            existing["installed_runtime_descriptor_transaction"]
            if existing is not None else {}
        )
        if installed_runtime_descriptor_transaction is not None:
            descriptor_transaction = (
                installed_runtime_descriptor_transaction
            )
        descriptor_transaction = (
            self._validate_installed_runtime_descriptor_transaction(
                descriptor_transaction
            )
        )
        if descriptor_transaction and (
            status is not InstallationStatus.INSTALLED
            or payload_transaction.get("phase") != "committed"
            or service_transaction.get("phase") != "committed"
        ):
            raise InstallationStateError(
                "runtime descriptor can only be recorded after durable commit"
            )
        diagnostic_history = (
            list(existing.get("failure_diagnostic_history", []))
            if existing is not None
            else []
        )
        if failure_diagnostic_history is not None:
            if type(failure_diagnostic_history) is not list:
                raise InstallationStateError(
                    "failure diagnostic history is invalid"
                )
            diagnostic_history = [
                self._validate_failure_diagnostic(item)
                for item in failure_diagnostic_history
            ]
        diagnostic = (
            existing.get("failure_diagnostic")
            if existing is not None
            else None
        )

        def preserve_diagnostic(item):
            if item is None or (
                diagnostic_history and diagnostic_history[-1] == item
            ):
                return
            if len(diagnostic_history) >= (
                self._FAILURE_DIAGNOSTIC_HISTORY_LIMIT
            ):
                raise InstallationStateError(
                    "failure diagnostic history limit reached"
                )
            diagnostic_history.append(item)

        if _clear_failure_diagnostic:
            preserve_diagnostic(diagnostic)
            diagnostic = None
        if _clear_failure_diagnostic and failure_diagnostic is not None:
            raise InstallationStateError(
                "failure diagnostic cannot be set and cleared together"
            )
        if failure_diagnostic is not None:
            next_diagnostic = self._validate_failure_diagnostic(
                failure_diagnostic
            )
            if diagnostic != next_diagnostic:
                preserve_diagnostic(diagnostic)
            diagnostic = next_diagnostic
        if (
            diagnostic is not None
            and status is not InstallationStatus.RECOVERY_REQUIRED
        ):
            raise InstallationStateError(
                "failure diagnostic requires recovery state"
            )

        previous_transaction = (
            existing["native_payload_transaction"]
            if existing is not None else {}
        )

        previous_phase = previous_transaction.get("phase")
        phase = payload_transaction.get("phase")
        recovery_resume = False
        manifest_migration = False
        payload_migration_update = False

        if previous_transaction and not payload_transaction:
            raise InstallationStateError(
                "native transaction cannot be discarded"
            )

        if (
            previous_phase == "recovery-required"
            and phase == "installing"
        ):
            recovery_resume = (
                type(_recovery_transition_expected) is dict
                and existing == _recovery_transition_expected
                and existing["status"]
                    == InstallationStatus.RECOVERY_REQUIRED.value
                and status is InstallationStatus.INSTALLING
            )
            if not recovery_resume:
                raise InstallationStateError(
                    "profile recovery transition is not authenticated"
                )
            from copy import deepcopy

            expected_transaction = deepcopy(previous_transaction)
            expected_transaction["phase"] = "installing"
            expected_transaction["reason"] = ""
            expected_transaction["manifest_sha256"] = (
                payload_transaction["manifest_sha256"]
            )
            previous_transition = previous_transaction.get(
                "manifest_transition"
            )
            if previous_transition is not None:
                expected_transaction["manifest_transition_history"] = (
                    previous_transaction.get(
                        "manifest_transition_history",
                        [],
                    )
                    + [previous_transition]
                )
            expected_transaction["manifest_transition"] = (
                payload_transaction.get("manifest_transition")
            )
            expected_transaction["recovery_authorization"] = (
                payload_transaction.get("recovery_authorization")
            )
            if payload_transaction != expected_transaction:
                raise InstallationStateError(
                    "profile recovery changed protected transaction evidence"
                )
        elif _payload_migration_expected is not None:
            from copy import deepcopy
            from provisioning.payload_migration import (
                validate_transaction_transition,
            )

            payload_migration_update = (
                type(_payload_migration_expected) is dict
                and existing == _payload_migration_expected
                and existing is not None
                and existing["status"] == InstallationStatus.INSTALLING.value
                and previous_phase == "installing"
                and phase == "installing"
                and status is InstallationStatus.INSTALLING
            )
            if not payload_migration_update:
                raise InstallationStateError(
                    "payload migration journal update is not authenticated"
                )
            previous_migration = previous_transaction.get(
                "payload_migration"
            )
            next_migration = payload_transaction.get("payload_migration")
            try:
                validate_transaction_transition(
                    previous_migration,
                    next_migration,
                )
            except Exception as exc:
                raise InstallationStateError(
                    "payload migration state transition is invalid"
                ) from exc
            expected_transaction = deepcopy(previous_transaction)
            expected_transaction["payload_migration"] = next_migration
            if next_migration["phase"] == "committed":
                destination = next_migration["destination"]
                prior_record = previous_transaction["records"].get(destination)
                if (
                    prior_record is None
                    or prior_record["status"] != "verified"
                    or prior_record["operation"] != "copy"
                    or prior_record["sha256"] != next_migration["old_sha256"]
                    or prior_record["bytes"] != next_migration["old_size"]
                    or tuple(prior_record["identity"])
                        != tuple(next_migration["old_identity"])
                    or tuple(prior_record["parent_identity"])
                        != tuple(next_migration["parent_identity"])
                    or tuple(next_migration["new_identity"])
                        == tuple(next_migration["old_identity"])
                ):
                    raise InstallationStateError(
                        "payload migration commit lacks verified replacement evidence"
                    )
                updated_record = deepcopy(prior_record)
                updated_record["sha256"] = next_migration["new_sha256"]
                updated_record["bytes"] = next_migration["new_size"]
                updated_record["identity"] = next_migration["new_identity"]
                expected_transaction["records"][destination] = updated_record
            if payload_transaction != expected_transaction:
                raise InstallationStateError(
                    "payload migration changed unrelated installation evidence"
                )
        elif _manifest_migration_expected is not None:
            from copy import deepcopy

            manifest_migration = (
                type(_manifest_migration_expected) is dict
                and existing == _manifest_migration_expected
                and existing is not None
                and existing["status"]
                    == InstallationStatus.INSTALLING.value
                and previous_phase == "installing"
                and phase == "installing"
                and status is InstallationStatus.INSTALLING
            )
            if not manifest_migration:
                raise InstallationStateError(
                    "profile manifest migration is not authenticated"
                )
            previous_transition = previous_transaction.get(
                "manifest_transition"
            )
            if previous_transition is None:
                raise InstallationStateError(
                    "profile manifest migration lacks prior evidence"
                )
            expected_transaction = deepcopy(previous_transaction)
            expected_transaction["manifest_transition_history"] = (
                previous_transaction.get(
                    "manifest_transition_history",
                    [],
                )
                + [previous_transition]
            )
            expected_transaction["manifest_transition"] = (
                payload_transaction.get("manifest_transition")
            )
            expected_transaction["recovery_authorization"] = (
                payload_transaction.get("recovery_authorization")
            )
            expected_transaction["manifest_sha256"] = (
                payload_transaction["manifest_sha256"]
            )
            if payload_transaction != expected_transaction:
                raise InstallationStateError(
                    "profile manifest migration changed protected evidence"
                )
        elif _recovery_transition_expected is not None:
            raise InstallationStateError(
                "unexpected profile recovery transition evidence"
            )
        if existing is not None and (
            previous_transaction.get("manifest_transition")
            != payload_transaction.get("manifest_transition")
            or previous_transaction.get("manifest_transition_history", [])
            != payload_transaction.get("manifest_transition_history", [])
            or previous_transaction.get("recovery_authorization")
            != payload_transaction.get("recovery_authorization")
        ) and not (
            recovery_resume
            or manifest_migration
            or payload_migration_update
        ):
            raise InstallationStateError(
                "profile recovery authorization evidence cannot be replaced"
            )

        allowed_transitions = {
            "installing": {
                "installing", "payload-complete",
                "recovery-required",
            },
            "payload-complete": {
                "payload-complete", "commit-pending",
                "recovery-required",
            },
            "commit-pending": {
                "commit-pending", "committed", "recovery-required",
            },
            "committed": {
                "committed", "recovery-required",
            },
            "recovery-required": {
                "recovery-required",
            },
        }

        if previous_phase is not None:
            if (
                not recovery_resume
                and phase not in allowed_transitions[previous_phase]
            ):
                raise InstallationStateError(
                    "invalid native transaction phase transition"
                )
        elif payload_transaction and phase != "installing":
            raise InstallationStateError(
                "native transaction must begin in installing phase"
            )

        if payload_transaction:
            expected_status = (
                InstallationStatus.INSTALLED
                if phase == "committed"
                else InstallationStatus.RECOVERY_REQUIRED
                if phase == "recovery-required"
                else InstallationStatus.INSTALLING
            )
            status_matches = (
                status is expected_status
                or status is InstallationStatus.RECOVERY_REQUIRED
            )
            if not status_matches:
                raise InstallationStateError(
                    "native phase and installation status mismatch"
                )
        if (
            phase == "committed"
            and service_transaction
            and service_transaction["phase"] != "committed"
        ):
            raise InstallationStateError(
                "installation cannot commit before CoreOwner service preparation"
            )
        if (
            status is InstallationStatus.INSTALLED
            and service_transaction
            and service_transaction["phase"] != "committed"
        ):
            raise InstallationStateError(
                "installation cannot be marked installed before CoreOwner service commit"
            )

        if phase == "committed" and previous_phase == "commit-pending":
            from copy import deepcopy
            from provisioning import native_payload_installer

            if (
                not native_gate_enabled(
                    "native_installer_orchestration",
                    native_payload_installer
                    ._NATIVE_INSTALLER_ORCHESTRATION_ENABLED,
                )
                or _native_commit_expected is None
                or existing != _native_commit_expected
                or previous_phase != "commit-pending"
                or existing["status"]
                    != InstallationStatus.INSTALLING.value
            ):
                raise InstallationStateError(
                    "native installed transition requires verified commit"
                )

            expected_transaction = deepcopy(previous_transaction)
            expected_transaction["phase"] = "committed"

            if payload_transaction != expected_transaction:
                raise InstallationStateError(
                    "native commit inventory changed"
                )

            if any(
                item is not None
                for item in (
                    created, accounts, protected_refs,
                    native_password_records,
                )
            ):
                raise InstallationStateError(
                    "native commit cannot replace journal inventory"
                )

        elif phase == "committed" and previous_phase == "committed":
            if (
                _native_commit_expected is not None
                or payload_transaction != previous_transaction
                or any(
                    item is not None
                    for item in (
                        created, accounts, protected_refs,
                        native_password_records,
                    )
                )
            ):
                raise InstallationStateError(
                    "durable native commit evidence cannot be replaced"
                )
        elif _native_commit_expected is not None:
            raise InstallationStateError(
                "unexpected native commit argument"
            )

        if (
            status is InstallationStatus.INSTALLED
            and service_transaction
            and service_transaction["recovery_required"]
        ):
            raise InstallationStateError(
                "installation cannot complete while recovery is required"
            )

        payload = {
            "status": status.value,
            "created": preserved_created,
            "accounts": account_inventory,
            "protected_refs": password_inventory,
            "native_password_records": native_inventory,
            "native_payload_transaction": payload_transaction,
            "core_owner_service_transaction": service_transaction,
            "installed_runtime_descriptor_transaction": (
                descriptor_transaction
            ),
            "failure_diagnostic_history": diagnostic_history,
        }
        if diagnostic is not None:
            payload["failure_diagnostic"] = diagnostic
        if self._native_parent_binding is None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._verify_parent_directory()
        self._verify_native_parent_binding()
        fd, temporary = tempfile.mkstemp(prefix=".install-state-", dir=str(self.path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                json.dump(payload, handle, sort_keys=True, separators=(",", ":"))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.path)
            self._verify_native_parent_binding()
            readback = self.load()
            if readback != payload:
                raise InstallationStateError("installation journal readback mismatch")
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
        return payload

    def record_account_intent(self, name: str) -> dict:
        if not isinstance(name, str) or not name:
            raise InstallationStateError("account intent name is invalid")
        current = self.load()
        accounts = current["accounts"]
        entry = {"name": name, "sid": "", "status": "intent"}
        if entry not in accounts["intents"]:
            accounts["intents"].append(entry)
        return self.save(
            InstallationStatus(current["status"]),
            current["created"],
            accounts,
        )

    def record_confirmed_account(self, name: str, sid: str) -> dict:
        import re
        if not re.fullmatch(r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+", sid or ""):
            raise InstallationStateError("confirmed account SID is invalid")
        current = self.load()
        accounts = current["accounts"]
        entry = {"name": name, "sid": sid, "status": "confirmed"}
        matching_intent = any(
            item.get("name") == name
            and item.get("status") == "intent"
            for item in accounts["intents"]
        )
        if not matching_intent:
            raise InstallationStateError("confirmed account has no matching intent")
        duplicate = [
            item for item in accounts["confirmed"]
            if item.get("name") == name
        ]
        if duplicate:
            if duplicate[0] != entry:
                raise InstallationStateError("duplicate confirmation mismatch")
            return current
        accounts["confirmed"].append(entry)
        return self.save(
            InstallationStatus(current["status"]),
            current["created"],
            accounts,
        )

    def record_uncertain_account(
        self,
        name: str,
        sid: str = "",
    ) -> dict:
        import re
        from provisioning.account_provisioning import LocalAccountSpec

        LocalAccountSpec(name)

        if sid and not re.fullmatch(
            r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+", sid
        ):
            raise InstallationStateError("uncertain account SID is invalid")

        current = self.load()
        accounts = current["accounts"]

        entry = {
            "name": name,
            "sid": sid,
            "status": "uncertain",
        }

        if entry not in accounts["uncertain"]:
            accounts["uncertain"].append(entry)

        return self.save(
            InstallationStatus.RECOVERY_REQUIRED,
            current["created"],
            accounts,
        )

    def record_account_rollback(
        self,
        name: str,
        sid: str,
        outcome: str,
    ) -> dict:
        if outcome not in ("verified", "uncertain"):
            raise InstallationStateError("account rollback outcome is invalid")
        import re
        if not re.fullmatch(r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+", sid or ""):
            raise InstallationStateError("rollback account SID is invalid")
        current = self.load()
        accounts = current["accounts"]
        confirmed = [
            item for item in accounts["confirmed"]
            if item.get("name") == name and item.get("sid") == sid
        ]
        if not confirmed:
            raise InstallationStateError("rollback has no matching confirmed identity")
        entry = {"name": name, "sid": sid, "status": "rollback-" + outcome}
        if entry not in accounts["rollback"]:
            accounts["rollback"].append(entry)
        if outcome == "uncertain":
            uncertain = {"name": name, "sid": sid, "status": "uncertain"}
            if uncertain not in accounts["uncertain"]:
                accounts["uncertain"].append(uncertain)
        return self.save(
            InstallationStatus(current["status"]),
            current["created"],
            accounts,
        )

    def record_native_password_transaction(
        self,
        reference,
        metadata,
    ):
        normalized = self._validate_native_password_records(
            {reference: metadata}
        )
        entry = normalized[reference]

        current = self.load()
        records = dict(current["native_password_records"])
        previous = records.get(reference)

        transitions = {
            None: {"intent"},
            "intent": {"created", "uncertain"},
            "created": {"committed", "uncertain"},
            "committed": {"removal-intent", "uncertain"},
            "removal-intent": {"removed", "uncertain"},
            "removed": set(),
            "uncertain": set(),
        }

        if previous == entry:
            return current

        old_status = (
            previous["status"]
            if previous is not None else None
        )

        new_status = entry["status"]

        if new_status not in transitions[old_status]:
            raise InstallationStateError(
                "invalid native password transaction transition"
            )

        matching_intent = any(
            item.get("reference") == reference
            and item.get("name") == entry["name"]
            and item.get("sid") == entry["sid"]
            and item.get("status") == "intent"
            for item in current["protected_refs"]
        )

        if not matching_intent:
            raise InstallationStateError(
                "native transaction has no matching password intent"
            )

        if previous is not None:
            for field in (
                "name",
                "sid",
                "directory_identity",
                "payload_sha256",
            ):
                if previous[field] != entry[field]:
                    raise InstallationStateError(
                        "native transaction metadata changed"
                    )

            if (
                previous["file_identity"] is not None
                and previous["file_identity"]
                != entry["file_identity"]
            ):
                raise InstallationStateError(
                    "native password file identity changed"
                )

        if (
            new_status == "intent"
            and entry["file_identity"] is not None
        ):
            raise InstallationStateError(
                "unexpected file identity before creation"
            )

        records[reference] = entry

        status = InstallationStatus(current["status"])
        transaction = current["native_payload_transaction"]

        if new_status == "uncertain":
            status = InstallationStatus.RECOVERY_REQUIRED

            if transaction:
                transaction["phase"] = "recovery-required"
                if not transaction["reason"]:
                    transaction["reason"] = (
                        "native password transaction uncertain"
                    )

        return self.save(
            status,
            current["created"],
            current["accounts"],
            native_password_records=records,
            native_payload_transaction=transaction,
        )

    def get_native_password_recovery_inventory(self):
        current = self.load()
        records = current["native_password_records"]

        incomplete = {
            key: dict(entry)
            for key, entry in records.items()
            if entry["status"] in (
                "intent", "created",
                "removal-intent", "uncertain"
            )
        }

        committed = {
            key: dict(entry)
            for key, entry in records.items()
            if entry["status"] == "committed"
        }

        return {
            "committed": committed,
            "incomplete": incomplete,
            "recovery_required": bool(incomplete)
                or current["status"]
                == InstallationStatus.RECOVERY_REQUIRED.value,
        }

    def record_password_intent(
        self,
        name: str,
        sid: str,
        reference: str,
    ) -> dict:
        import re
        if not re.fullmatch(r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+", sid or ""):
            raise InstallationStateError("password intent SID is invalid")
        if not re.fullmatch(r"synthetic-[0-9a-f]{32}|vaqyron-[0-9a-f]{32}", reference or ""):
            raise InstallationStateError("password reference key is invalid")
        current = self.load()
        entry = {
            "name": name,
            "sid": sid,
            "reference": reference,
            "status": "intent",
        }
        password_refs = list(current["protected_refs"])
        if entry not in password_refs:
            password_refs.append(entry)
        return self._save_with_passwords(current, password_refs)

    def record_password_confirmed(
        self,
        name: str,
        sid: str,
        reference: str,
    ) -> dict:
        current = self.load()
        entry = {
            "name": name,
            "sid": sid,
            "reference": reference,
            "status": "confirmed",
        }
        password_refs = list(current["protected_refs"])
        matching = any(
            item.get("name") == name
            and item.get("sid") == sid
            and item.get("reference") == reference
            and item.get("status") == "intent"
            for item in password_refs
        )
        if not matching:
            raise InstallationStateError("password confirmation has no matching intent")
        if entry not in password_refs:
            password_refs.append(entry)
        return self._save_with_passwords(current, password_refs)

    def record_password_removed(
        self,
        name: str,
        sid: str,
        reference: str,
        uncertain: bool = False,
    ) -> dict:
        current = self.load()
        entry = {
            "name": name,
            "sid": sid,
            "reference": reference,
            "status": "removed-uncertain" if uncertain else "removed",
        }
        password_refs = list(current["protected_refs"])
        if entry not in password_refs:
            password_refs.append(entry)
        if uncertain:
            status = InstallationStatus.RECOVERY_REQUIRED
        else:
            status = InstallationStatus(current["status"])
        return self._save_with_passwords(current, password_refs, status)

    def _save_with_passwords(
        self,
        current: dict,
        password_refs: list,
        status: InstallationStatus | None = None,
    ) -> dict:
        return self.save(
            status if status is not None
            else InstallationStatus(current["status"]),
            current["created"],
            current["accounts"],
            protected_refs=password_refs,
        )


    @staticmethod
    def _payload_object_identity(value):
        import re

        if (
            type(value) not in (tuple, list)
            or len(value) != 2
            or type(value[0]) is not int
            or not 0 <= value[0] < 2**64
            or type(value[1]) is not str
            or not re.fullmatch(r"[0-9a-f]{32}", value[1])
        ):
            raise InstallationStateError(
                "invalid payload object identity"
            )

        return list(value)

    @staticmethod
    def _validate_native_payload_transaction(value):
        import re
        from copy import deepcopy
        from pathlib import PureWindowsPath

        if type(value) is not dict:
            raise InstallationStateError(
                "invalid native payload transaction"
            )

        if not value:
            return {}

        base_fields = {
            "runtime_root", "manifest_sha256",
            "root_identity", "phase", "records", "reason",
        }
        recovery_fields = {
            "manifest_transition",
            "recovery_authorization",
        }
        transition_history_field = {"manifest_transition_history"}
        migration_field = {"payload_migration"}
        valid_schemas = (
            base_fields,
            base_fields | migration_field,
            base_fields | recovery_fields,
            base_fields | recovery_fields | transition_history_field,
            base_fields | recovery_fields | migration_field,
            base_fields | recovery_fields | transition_history_field
            | migration_field,
        )
        if set(value) not in valid_schemas:
            raise InstallationStateError(
                "invalid payload transaction schema"
            )

        result = deepcopy(value)
        if "payload_migration" in result:
            from provisioning.payload_migration import (
                _validate_transaction,
                is_legacy_migration_marker,
            )
            try:
                migration = result["payload_migration"]
                if is_legacy_migration_marker(migration):
                    if (
                        result.get("phase")
                            not in ("installing", "recovery-required")
                        or type(result.get("manifest_transition"))
                            is not dict
                    ):
                        raise ValueError(
                            "Legacy migration marker lacks recovery binding"
                        )
                else:
                    _validate_transaction(migration)
            except Exception as exc:
                raise InstallationStateError(
                    "invalid payload migration evidence"
                ) from exc

        root = result["runtime_root"]

        if (
            type(root) is not str
            or not PureWindowsPath(root).is_absolute()
            or not re.fullmatch(
                r"[A-Za-z]:", PureWindowsPath(root).drive
            )
            or installation_profile_for_runtime(root) is None
            or str(PureWindowsPath(root)) != root
        ):
            raise InstallationStateError("invalid runtime root")

        if (
            type(result["manifest_sha256"]) is not str
            or not re.fullmatch(
                r"[0-9A-F]{64}",
                result["manifest_sha256"]
            )
        ):
            raise InstallationStateError("invalid manifest digest")

        result["root_identity"] = (
            InstallationStateStore._payload_object_identity(
                result["root_identity"]
            )
        )

        if result["phase"] not in (
            "installing", "payload-complete",
            "commit-pending", "committed",
            "recovery-required"
        ):
            raise InstallationStateError("invalid payload phase")

        if (
            type(result["reason"]) is not str
            or len(result["reason"]) > 256
        ):
            raise InstallationStateError("invalid recovery reason")

        if recovery_fields.issubset(result):
            transition = result["manifest_transition"]
            authorization = result["recovery_authorization"]
            history = result.get("manifest_transition_history", [])
            transitions = history + [transition] if type(history) is list else []
            seen_authorizations = set()
            seen_targets = set()
            prior = None
            valid_chain = type(history) is list and len(history) <= 16
            for item in transitions:
                if (
                    type(item) is not dict
                    or set(item) != {
                        "profile_id",
                        "manifest_name",
                        "from_sha256",
                        "to_sha256",
                        "source_journal_sha256",
                        "authorization_sha256",
                    }
                    or item["profile_id"] != "HP-TRIAL-02"
                    or type(item["manifest_name"]) is not str
                    or item["manifest_name"]
                        not in _HP_TRIAL_02_LEGACY_MANIFESTS
                    or any(
                        type(item[field]) is not str
                        or not re.fullmatch(r"[0-9A-F]{64}", item[field])
                        for field in (
                            "from_sha256",
                            "to_sha256",
                            "source_journal_sha256",
                            "authorization_sha256",
                        )
                    )
                ):
                    valid_chain = False
                    break
                if (
                    prior is None
                    and item["from_sha256"]
                        != _HP_TRIAL_02_LEGACY_MANIFESTS[
                            item["manifest_name"]
                        ]
                ):
                    valid_chain = False
                    break
                if prior is not None:
                    same_transition = (
                        item["from_sha256"] == prior["from_sha256"]
                        and item["to_sha256"] == prior["to_sha256"]
                    )
                    next_transition = (
                        item["from_sha256"] == prior["to_sha256"]
                        and item["to_sha256"] != prior["to_sha256"]
                    )
                    if (
                        not (same_transition or next_transition)
                        or (
                            next_transition
                            and item["to_sha256"] in seen_targets
                        )
                    ):
                        valid_chain = False
                        break
                authorization_key = (
                    item["source_journal_sha256"],
                    item["authorization_sha256"],
                )
                if (
                    item["manifest_name"]
                        != transitions[0]["manifest_name"]
                    or authorization_key in seen_authorizations
                ):
                    valid_chain = False
                    break
                seen_authorizations.add(authorization_key)
                seen_targets.add(item["to_sha256"])
                prior = item
            if (
                not valid_chain
                or not transitions
                or prior["to_sha256"] != result["manifest_sha256"]
                or type(authorization) is not dict
                or set(authorization) != {
                    "profile_id",
                    "journal_sha256",
                    "manifest_sha256",
                    "authorization_sha256",
                }
                or authorization["profile_id"] != "HP-TRIAL-02"
                or authorization["manifest_sha256"]
                    != result["manifest_sha256"]
                or authorization["journal_sha256"]
                    != transition["source_journal_sha256"]
                or authorization["authorization_sha256"]
                    != transition["authorization_sha256"]
                or any(
                    type(authorization[field]) is not str
                    or not re.fullmatch(r"[0-9A-F]{64}", authorization[field])
                    for field in (
                        "journal_sha256",
                        "manifest_sha256",
                        "authorization_sha256",
                    )
                )
            ):
                raise InstallationStateError(
                    "profile recovery transition evidence is invalid"
                )

        records = result["records"]

        if type(records) is not dict or len(records) > NATIVE_RESOURCE_COUNT:
            raise InstallationStateError("invalid payload inventory")

        identities = {tuple(result["root_identity"])}
        destinations = set()

        for destination, record in records.items():
            if (
                type(destination) is not str
                or not re.fullmatch(
                    r"[A-Za-z0-9_.-]+"
                    r"(?:/[A-Za-z0-9_.-]+)*",
                    destination
                )
                or any(
                    part in (".", "..")
                    or part.endswith(".")
                    for part in destination.split("/")
                )
                or destination.casefold() in destinations
            ):
                raise InstallationStateError(
                    "invalid payload destination"
                )

            destinations.add(destination.casefold())

            if type(record) is not dict or set(record) != {
                "operation", "parent_identity", "identity",
                "sha256", "bytes", "status"
            }:
                raise InstallationStateError(
                    "invalid payload record"
                )

            operation = record["operation"]
            status = record["status"]

            additional_resources = dict(
                NATIVE_ADDITIONAL_RESOURCE_OPERATIONS
            )

            if destination in additional_resources:
                if operation != additional_resources[destination]:
                    raise InstallationStateError(
                        "additional resource type mismatch"
                    )
                if (
                    result["phase"] == "installing"
                    and destination !=
                        "installation-state/protected-passwords"
                ):
                    raise InstallationStateError(
                        "premature additional resource"
                    )
            elif operation == "credential":
                raise InstallationStateError(
                    "unknown credential destination"
                )

            if operation not in (
                "directory", "copy", "extract", "credential"
            ):
                raise InstallationStateError(
                    "invalid payload operation"
                )

            if status not in (
                "intent", "created", "verified"
            ):
                raise InstallationStateError(
                    "invalid payload record status"
                )

            record["parent_identity"] = (
                InstallationStateStore._payload_object_identity(
                    record["parent_identity"]
                )
            )

            if status == "intent":
                if record["identity"] is not None:
                    raise InstallationStateError(
                        "premature object identity"
                    )
            else:
                record["identity"] = (
                    InstallationStateStore._payload_object_identity(
                        record["identity"]
                    )
                )

                identity = tuple(record["identity"])

                if identity in identities:
                    raise InstallationStateError(
                        "duplicate filesystem identity"
                    )

                identities.add(identity)

            if type(record["sha256"]) is not str:
                raise InstallationStateError("invalid digest")

            if operation == "directory":
                if record["sha256"] != "":
                    raise InstallationStateError(
                        "unexpected directory digest"
                    )
            elif not re.fullmatch(
                r"[0-9A-F]{64}", record["sha256"]
            ):
                raise InstallationStateError(
                    "invalid payload digest"
                )

            size = record["bytes"]

            if status == "verified":
                if (
                    type(size) is not int
                    or not 0 <= size <= 512 * 1024 * 1024
                    or (operation == "directory" and size != 0)
                ):
                    raise InstallationStateError(
                        "invalid verified payload size"
                    )
            elif size is not None:
                raise InstallationStateError(
                    "premature payload size"
                )

        for destination, record in records.items():
            parent = destination.rpartition("/")[0]

            if not parent:
                expected_parent = result["root_identity"]
            else:
                binding = records.get(parent)

                if (
                    binding is None
                    or binding["operation"] != "directory"
                    or binding["status"] != "verified"
                ):
                    raise InstallationStateError(
                        "unverified journal parent"
                    )

                expected_parent = binding["identity"]

            if record["parent_identity"] != expected_parent:
                raise InstallationStateError(
                    "journal parent identity mismatch"
                )

        if result["phase"] in (
            "payload-complete",
            "commit-pending",
            "committed",
        ):
            extra_paths = {
                name for name, _ in NATIVE_ADDITIONAL_RESOURCE_OPERATIONS
            }

            base_records = {
                name: record
                for name, record in records.items()
                if name not in extra_paths
            }

            counts = {
                kind: sum(
                    record["operation"] == kind
                    for record in base_records.values()
                )
                for kind in ("directory", "copy", "extract")
            }

            if (
                len(base_records) != PRODUCTION_PLAN_OPERATION_COUNT
                or counts != dict(PRODUCTION_PLAN_OPERATION_COUNTS)
                or any(
                    record["status"] != "verified"
                    for record in base_records.values()
                )
            ):
                raise InstallationStateError(
                    "incomplete base payload transaction"
                )

            additional = [
                record for name, record in records.items()
                if name in extra_paths
            ]

            if sum(
                item["status"] != "verified"
                for item in additional
            ) > 1:
                raise InstallationStateError(
                    "multiple incomplete additional resources"
                )

        if result["phase"] in ("commit-pending", "committed"):
            if (
                len(records) != NATIVE_RESOURCE_COUNT
                or not extra_paths.issubset(records)
                or any(
                    item["status"] != "verified"
                    for item in records.values()
                )
                or result["reason"] != ""
            ):
                raise InstallationStateError(
                    "incomplete native commit inventory"
                )

        return result

    def _active_native_payload(self):
        current = self.load()
        transaction = current["native_payload_transaction"]

        if (
            not transaction
            or transaction["phase"] != "installing"
            or current["status"]
                != InstallationStatus.INSTALLING.value
        ):
            raise InstallationStateError(
                "no active native payload transaction"
            )

        return current, transaction

    def begin_hp_trial_02_payload_recovery(
        self,
        *,
        expected_journal_sha256,
        corrected_manifest_sha256,
        manifest_name,
        expected_operations,
        confirmation,
        payload_migration=None,
    ):
        import hmac

        from copy import deepcopy
        from provisioning.installation_profiles import HP_TRIAL_02_PROFILE

        if (
            self.installation_profile() != HP_TRIAL_02_PROFILE
            or type(expected_journal_sha256) is not str
            or not re.fullmatch(r"[0-9A-F]{64}", expected_journal_sha256)
            or type(corrected_manifest_sha256) is not str
            or not re.fullmatch(r"[0-9A-F]{64}", corrected_manifest_sha256)
            or type(manifest_name) is not str
            or manifest_name not in _HP_TRIAL_02_LEGACY_MANIFESTS
            or type(expected_operations) is not dict
            or type(confirmation) is not str
        ):
            raise InstallationStateError(
                "HP-TRIAL-02 recovery inputs are invalid"
            )

        current, journal_sha256 = self.load_stable_snapshot()
        if journal_sha256 != expected_journal_sha256:
            raise InstallationStateError(
                "installation journal changed before profile recovery"
            )

        transaction = current["native_payload_transaction"]
        records = transaction["records"]
        recovering_required = (
            current["status"] == InstallationStatus.RECOVERY_REQUIRED.value
            and transaction.get("phase") == "recovery-required"
        )
        previous_manifest_sha256 = transaction.get("manifest_sha256")
        previous_operations = {}
        if payload_migration is not None:
            from provisioning.payload_migration import (
                VerifiedMigration,
                RUNTIME_DESTINATION,
            )
            if (
                type(payload_migration) is not VerifiedMigration
                or payload_migration.runtime_destination
                    != RUNTIME_DESTINATION
                or payload_migration.previous_manifest_sha256
                    != previous_manifest_sha256
                or payload_migration.corrected_manifest_sha256
                    != corrected_manifest_sha256
                or payload_migration.journal_sha256
                    != expected_journal_sha256
            ):
                raise InstallationStateError(
                    "payload migration is not bound to journal manifests"
                )
            for binding in payload_migration.previous_operations:
                if (
                    type(binding) not in (tuple, list)
                    or len(binding) != 3
                    or type(binding[0]) is not str
                    or type(binding[1]) is not str
                    or type(binding[2]) is not str
                    or binding[0] in previous_operations
                    or binding[1] not in ("directory", "copy", "extract")
                    or (
                        binding[1] == "directory"
                        and binding[2] != ""
                    )
                    or (
                        binding[1] != "directory"
                        and not re.fullmatch(r"[0-9A-F]{64}", binding[2])
                    )
                ):
                    raise InstallationStateError(
                        "payload migration plan binding is invalid"
                    )
                previous_operations[binding[0]] = (
                    binding[1],
                    binding[2].upper(),
                )
            target_previous = previous_operations.get(
                RUNTIME_DESTINATION
            )
            target_expected = expected_operations.get(
                RUNTIME_DESTINATION
            )
            if (
                set(previous_operations) != set(expected_operations)
                or type(target_expected) is not tuple
                or target_expected
                    != ("copy", payload_migration.new_sha256)
                or target_previous
                    != ("copy", payload_migration.old_sha256)
                or records.get(RUNTIME_DESTINATION) is None
                or records[RUNTIME_DESTINATION]["status"] != "verified"
                or records[RUNTIME_DESTINATION]["sha256"].upper()
                    != payload_migration.old_sha256
                or records[RUNTIME_DESTINATION]["bytes"]
                    != len(payload_migration.old_bytes)
                or records[RUNTIME_DESTINATION]["identity"] is None
            ):
                raise InstallationStateError(
                    "payload migration operation inventory is inconsistent"
                )
        manifest_migration = (
            current["status"] == InstallationStatus.INSTALLING.value
            and transaction.get("phase") == "installing"
            and type(previous_manifest_sha256) is str
            and previous_manifest_sha256 != corrected_manifest_sha256
            and type(transaction.get("manifest_transition")) is dict
        )
        if (
            (not recovering_required and not manifest_migration)
            or transaction.get("runtime_root")
                != HP_TRIAL_02_PROFILE.runtime_root
            or current["created"]
            or current["core_owner_service_transaction"]
            or current["installed_runtime_descriptor_transaction"]
        ):
            raise InstallationStateError(
                "journal is not eligible for HP-TRIAL-02 recovery transition"
            )

        accounts = current["accounts"]
        account_names = set(HP_TRIAL_02_PROFILE.account_names)
        confirmed = {}
        for item in accounts["confirmed"]:
            if item["name"] in confirmed:
                raise InstallationStateError(
                    "HP-TRIAL-02 account evidence is ambiguous"
                )
            confirmed[item["name"]] = item["sid"]
        if (
            accounts["uncertain"]
            or accounts["rollback"]
            or len(accounts["intents"]) != 2
            or {item["name"] for item in accounts["intents"]}
                != account_names
            or set(confirmed) != account_names
            or len(set(confirmed.values())) != 2
        ):
            raise InstallationStateError(
                "HP-TRIAL-02 account evidence is incomplete"
            )

        early_destinations = {
            "installation-state",
            "installation-state/protected-passwords",
        }
        if (
            not early_destinations.issubset(records)
            or not set(records).issubset(
                set(expected_operations) | early_destinations
            )
        ):
            raise InstallationStateError(
                "HP-TRIAL-02 payload inventory is unexpected"
            )

        root_identity = tuple(transaction["root_identity"])
        state_record = records["installation-state"]
        password_directory = records[
            "installation-state/protected-passwords"
        ]
        if (
            state_record["operation"] != "directory"
            or state_record["status"] != "verified"
            or state_record["sha256"] != ""
            or state_record["bytes"] != 0
            or tuple(state_record["parent_identity"]) != root_identity
            or password_directory["operation"] != "directory"
            or password_directory["status"] != "verified"
            or password_directory["sha256"] != ""
            or password_directory["bytes"] != 0
            or tuple(password_directory["parent_identity"])
                != tuple(state_record["identity"])
        ):
            raise InstallationStateError(
                "HP-TRIAL-02 prepared directory evidence is invalid"
            )

        for destination, record in records.items():
            if destination in early_destinations:
                continue
            expected = expected_operations.get(destination)
            parent = destination.rpartition("/")[0]
            parent_record = records.get(parent)
            expected_parent_identity = (
                root_identity
                if not parent
                else (
                    tuple(parent_record["identity"])
                    if parent_record is not None
                    and parent_record["identity"] is not None
                    else None
                )
            )
            if (
                type(expected) is not tuple
                or len(expected) != 2
                or type(expected[0]) is not str
                or type(expected[1]) is not str
            ):
                raise InstallationStateError(
                    "HP-TRIAL-02 payload operation is invalid"
                )
            accepted = {
                (expected[0], expected[1].upper()),
            }
            prior = previous_operations.get(destination)
            if prior is not None:
                if prior[0] != expected[0]:
                    raise InstallationStateError(
                        "payload migration operation type changed"
                    )
                accepted.add(prior)
            record_binding = (
                record["operation"],
                record["sha256"].upper(),
            )
            if (
                record_binding not in accepted
                or expected_parent_identity is None
                or tuple(record["parent_identity"])
                    != expected_parent_identity
            ):
                raise InstallationStateError(
                    "HP-TRIAL-02 payload intent does not match the plan"
                )

        password_records = current["native_password_records"]
        if (
            len(password_records) != 2
            or any(
                item["status"] != "committed"
                or item["name"] not in account_names
                or confirmed.get(item["name"]) != item["sid"]
                or tuple(item["directory_identity"])
                    != tuple(password_directory["identity"])
                for item in password_records.values()
            )
            or {
                (item["name"], item["sid"])
                for item in password_records.values()
            } != set(confirmed.items())
        ):
            raise InstallationStateError(
                "HP-TRIAL-02 protected password evidence is incomplete"
            )

        expected_refs = {
            (item["name"], item["sid"], key, status)
            for key, item in password_records.items()
            for status in ("intent", "confirmed")
        }
        actual_refs = {
            (
                item["name"],
                item["sid"],
                item["reference"],
                item["status"],
            )
            for item in current["protected_refs"]
        }
        if (
            len(current["protected_refs"]) != 4
            or actual_refs != expected_refs
        ):
            raise InstallationStateError(
                "HP-TRIAL-02 protected password references are incomplete"
            )

        previous_manifest_sha256 = transaction["manifest_sha256"]
        original_transition = transaction.get("manifest_transition")
        if original_transition is None:
            if (
                manifest_migration
                or previous_manifest_sha256
                    != _HP_TRIAL_02_LEGACY_MANIFESTS[manifest_name]
            ):
                raise InstallationStateError(
                    "original HP-TRIAL-02 manifest identity is not approved"
                )
        elif (
            original_transition["manifest_name"] != manifest_name
            or original_transition["to_sha256"]
                != previous_manifest_sha256
        ):
            raise InstallationStateError(
                "HP-TRIAL-02 prior manifest evidence is inconsistent"
            )

        transition_history = list(
            transaction.get("manifest_transition_history", [])
        )
        if (
            original_transition is not None
            and len(transition_history) >= 16
        ):
            raise InstallationStateError(
                "HP-TRIAL-02 manifest transition history is full"
            )

        migrating_manifest = (
            previous_manifest_sha256 != corrected_manifest_sha256
        )
        expected_confirmation = (
            hp_trial_02_manifest_migration_confirmation(
                journal_sha256=journal_sha256,
                previous_manifest_sha256=previous_manifest_sha256,
                corrected_manifest_sha256=corrected_manifest_sha256,
                manifest_name=manifest_name,
            )
            if migrating_manifest
            else hp_trial_02_recovery_confirmation(
                journal_sha256=journal_sha256,
                previous_manifest_sha256=previous_manifest_sha256,
                corrected_manifest_sha256=corrected_manifest_sha256,
                manifest_name=manifest_name,
            )
        )
        if not hmac.compare_digest(
            confirmation,
            expected_confirmation,
        ):
            raise RecoveryConfirmationRequired(expected_confirmation)

        authorization_sha256 = hashlib.sha256(
            confirmation.encode("ascii")
        ).hexdigest().upper()
        if original_transition is None:
            transition = {
                "profile_id": "HP-TRIAL-02",
                "manifest_name": manifest_name,
                "from_sha256": previous_manifest_sha256,
                "to_sha256": corrected_manifest_sha256,
                "source_journal_sha256": journal_sha256,
                "authorization_sha256": authorization_sha256,
            }
        elif migrating_manifest:
            transition_history.append(dict(original_transition))
            transition = {
                "profile_id": "HP-TRIAL-02",
                "manifest_name": manifest_name,
                "from_sha256": previous_manifest_sha256,
                "to_sha256": corrected_manifest_sha256,
                "source_journal_sha256": journal_sha256,
                "authorization_sha256": authorization_sha256,
            }
        else:
            transition_history.append(dict(original_transition))
            transition = dict(original_transition)
            transition["source_journal_sha256"] = journal_sha256
            transition["authorization_sha256"] = authorization_sha256

        transaction = deepcopy(transaction)
        if transition_history:
            transaction["manifest_transition_history"] = (
                transition_history
            )
        transaction["manifest_transition"] = transition
        transaction["manifest_sha256"] = corrected_manifest_sha256
        if recovering_required:
            transaction["phase"] = "installing"
            transaction["reason"] = ""
        transaction["recovery_authorization"] = {
            "profile_id": "HP-TRIAL-02",
            "journal_sha256": journal_sha256,
            "manifest_sha256": corrected_manifest_sha256,
            "authorization_sha256": authorization_sha256,
        }
        return self.save(
            InstallationStatus.INSTALLING,
            native_payload_transaction=transaction,
            _recovery_transition_expected=(
                current if recovering_required else None
            ),
            _manifest_migration_expected=(
                current if manifest_migration else None
            ),
            _clear_failure_diagnostic=True,
        )

    def begin_payload(
        self,
        runtime_root,
        manifest_sha256,
        root_identity,
    ):
        current = self.load()

        if current["native_payload_transaction"]:
            raise InstallationStateError(
                "existing transaction requires reconciliation"
            )

        if current["status"] not in (
            InstallationStatus.NOT_INSTALLED.value,
            InstallationStatus.INSTALLING.value,
        ) or current["created"]:
            raise InstallationStateError(
                "installation state not eligible"
            )

        transaction = {
            "runtime_root": runtime_root,
            "manifest_sha256": manifest_sha256.upper(),
            "root_identity": root_identity,
            "phase": "installing",
            "records": {},
            "reason": "",
        }

        return self.save(
            InstallationStatus.INSTALLING,
            native_payload_transaction=transaction,
        )

    def record_intent(
        self,
        destination,
        operation,
        parent_identity,
        sha256,
    ):
        current, transaction = self._active_native_payload()
        records = transaction["records"]

        if destination in records:
            raise InstallationStateError(
                "duplicate payload intent"
            )

        if any(
            item["status"] != "verified"
            for item in records.values()
        ):
            raise InstallationStateError(
                "previous operation incomplete"
            )

        records[destination] = {
            "operation": operation,
            "parent_identity": parent_identity,
            "identity": None,
            "sha256": sha256.upper(),
            "bytes": None,
            "status": "intent",
        }

        return self.save(
            InstallationStatus.INSTALLING,
            native_payload_transaction=transaction,
        )

    def record_created(self, destination, identity):
        additional_destinations = {
            "installation-state/protected-passwords",
            "testnet-data/miner-rpc.credentials",
            "testnet-data/core-rpc.credentials",
            "protected-config/rpc-authentication.conf",
        }

        if destination in additional_destinations:
            current, transaction = (
                self._active_native_additional_resources(
                    destination
                )
            )
        else:
            current, transaction = self._active_native_payload()
        record = transaction["records"].get(destination)

        if record is None or record["status"] != "intent":
            raise InstallationStateError(
                "creation without matching intent"
            )

        record["identity"] = identity
        record["status"] = "created"

        return self.save(
            InstallationStatus.INSTALLING,
            native_payload_transaction=transaction,
        )

    def record_verified(
        self, destination, identity, sha256, size
    ):
        additional_destinations = {
            "installation-state/protected-passwords",
            "testnet-data/miner-rpc.credentials",
            "testnet-data/core-rpc.credentials",
            "protected-config/rpc-authentication.conf",
        }

        if destination in additional_destinations:
            current, transaction = (
                self._active_native_additional_resources(
                    destination
                )
            )
        else:
            current, transaction = self._active_native_payload()
        record = transaction["records"].get(destination)

        if (
            record is None
            or record["status"] != "created"
            or record["identity"]
                != self._payload_object_identity(identity)
            or record["sha256"] != sha256.upper()
        ):
            raise InstallationStateError(
                "payload confirmation mismatch"
            )

        record["bytes"] = size
        record["status"] = "verified"

        return self.save(
            InstallationStatus.INSTALLING,
            native_payload_transaction=transaction,
        )

    def complete_payload(self, created):
        current, transaction = self._active_native_payload()

        if (
            len(created) != PRODUCTION_PLAN_OPERATION_COUNT
            or len(set(created)) != PRODUCTION_PLAN_OPERATION_COUNT
            or set(created) != (
                set(transaction["records"])
                - {"installation-state/protected-passwords"}
            )
            or any(
                item["status"] != "verified"
                for item in transaction["records"].values()
            )
        ):
            raise InstallationStateError(
                "incomplete payload inventory"
            )

        transaction["phase"] = "payload-complete"

        return self.save(
            InstallationStatus.INSTALLING,
            native_payload_transaction=transaction,
        )


    def _active_native_additional_resources(
        self, destination
    ):
        current = self.load()
        transaction = current["native_payload_transaction"]

        if (
            current["status"] != InstallationStatus.INSTALLING.value
            or (
                transaction.get("phase") != "payload-complete"
                and not (
                    transaction.get("phase") == "installing"
                    and destination ==
                        "installation-state/protected-passwords"
                )
            )
        ):
            raise InstallationStateError(
                "additional resource transaction unavailable"
            )

        return current, transaction

    def record_additional_intent(
        self, destination, operation, parent_identity, sha256
    ):
        current, transaction = (
            self._active_native_additional_resources(destination)
        )

        allowed = {
            "installation-state/protected-passwords":
                "directory",
            "testnet-data/miner-rpc.credentials":
                "credential",
            "testnet-data/core-rpc.credentials":
                "credential",
            "protected-config/rpc-authentication.conf":
                "credential",
        }

        if allowed.get(destination) != operation:
            raise InstallationStateError(
                "unsupported additional resource"
            )

        records = transaction["records"]

        if destination in records:
            raise InstallationStateError(
                "duplicate additional resource intent"
            )

        if any(
            item["status"] != "verified"
            for item in records.values()
        ):
            raise InstallationStateError(
                "previous resource incomplete"
            )

        records[destination] = {
            "operation": operation,
            "parent_identity": parent_identity,
            "identity": None,
            "sha256": sha256.upper(),
            "bytes": None,
            "status": "intent",
        }

        return self.save(
            InstallationStatus.INSTALLING,
            native_payload_transaction=transaction,
        )

    def record_additional_created(self, destination, identity):
        current, transaction = (
            self._active_native_additional_resources(destination)
        )

        record = transaction["records"].get(destination)

        if record is None or record["status"] != "intent":
            raise InstallationStateError(
                "additional resource creation without intent"
            )

        record["identity"] = identity
        record["status"] = "created"

        return self.save(
            InstallationStatus.INSTALLING,
            native_payload_transaction=transaction,
        )

    def record_additional_verified(
        self, destination, identity, sha256, size
    ):
        current, transaction = (
            self._active_native_additional_resources(destination)
        )

        record = transaction["records"].get(destination)

        if (
            record is None
            or record["status"] != "created"
            or record["identity"]
                != self._payload_object_identity(identity)
            or record["sha256"] != sha256.upper()
        ):
            raise InstallationStateError(
                "additional resource confirmation mismatch"
            )

        record["bytes"] = size
        record["status"] = "verified"

        return self.save(
            InstallationStatus.INSTALLING,
            native_payload_transaction=transaction,
        )


    def begin_native_commit(self):
        current = self.load()
        transaction = current["native_payload_transaction"]

        if (
            current["status"] != InstallationStatus.INSTALLING.value
            or transaction.get("phase") != "payload-complete"
        ):
            raise InstallationStateError(
                "native commit prerequisite missing"
            )

        records = transaction["records"]

        if len(records) != NATIVE_RESOURCE_COUNT or any(
            item["status"] != "verified"
            for item in records.values()
        ):
            raise InstallationStateError(
                "native commit inventory incomplete"
            )

        accounts = current["accounts"]
        confirmed = accounts["confirmed"]

        if (
            len(confirmed) != 2
            or len(accounts["intents"]) != 2
            or accounts["uncertain"]
            or accounts["rollback"]
        ):
            raise InstallationStateError(
                "native account inventory incomplete"
            )

        account_pairs = {
            (item["name"], item["sid"])
            for item in confirmed
        }
        profile = installation_profile_for_runtime(
            transaction["runtime_root"]
        )

        if (
            profile is None
            or {name for name, sid in account_pairs}
                != set(profile.account_names)
            or len({sid for name, sid in account_pairs}) != 2
        ):
            raise InstallationStateError(
                "native account identity mismatch"
            )

        inventory = self.get_native_password_recovery_inventory()
        committed = inventory["committed"]

        if (
            inventory["recovery_required"]
            or inventory["incomplete"]
            or len(committed) != 2
        ):
            raise InstallationStateError(
                "native password inventory incomplete"
            )

        password_directory = records[
            "installation-state/protected-passwords"
        ]

        password_pairs = {
            (entry["name"], entry["sid"])
            for entry in committed.values()
        }

        if password_pairs != account_pairs:
            raise InstallationStateError(
                "native password identity mismatch"
            )

        if any(
            tuple(entry["directory_identity"])
            != tuple(password_directory["identity"])
            for entry in committed.values()
        ):
            raise InstallationStateError(
                "native password directory mismatch"
            )

        references = current["protected_refs"]

        expected_refs = {
            (entry["name"], entry["sid"], reference, status)
            for reference, entry in committed.items()
            for status in ("intent", "confirmed")
        }

        if (
            len(references) != 4
            or {
                (
                    item["name"],
                    item["sid"],
                    item["reference"],
                    item["status"],
                )
                for item in references
            } != expected_refs
        ):
            raise InstallationStateError(
                "native password reference mismatch"
            )

        service_transaction = current[
            "core_owner_service_transaction"
        ]
        if (
            not service_transaction
            or service_transaction["phase"] != "service-verified"
            or service_transaction["configuration"]["status"]
                != "verified"
            or service_transaction["permission"]["status"]
                not in ("verified", "preexisting-verified")
            or service_transaction["service"]["status"] != "verified"
            or service_transaction["recovery_required"]
        ):
            raise InstallationStateError(
                "verified CoreOwner service transaction is required"
            )

        transaction["phase"] = "commit-pending"

        return self.save(
            InstallationStatus.INSTALLING,
            native_payload_transaction=transaction,
        )

    @staticmethod
    def _expected_native_commit(expected_pending):
        from copy import deepcopy

        if type(expected_pending) is not dict:
            raise InstallationStateError(
                "native commit journal snapshot is invalid"
            )
        current = deepcopy(expected_pending)
        transaction = current.get("native_payload_transaction")
        service_transaction = current.get(
            "core_owner_service_transaction"
        )
        if type(transaction) is not dict or type(service_transaction) is not dict:
            raise InstallationStateError(
                "native commit journal snapshot is incomplete"
            )
        transaction["phase"] = "committed"
        if len(service_transaction.get("events", [])) >= 64:
            raise InstallationStateError(
                "CoreOwner service transaction event limit reached"
            )
        service_transaction["phase"] = "committed"
        service_transaction["events"].append({
            "stage": "committed",
            "evidence": {
                "service_name": service_transaction["service_name"],
            },
        })
        current["status"] = InstallationStatus.INSTALLED.value
        current["native_payload_transaction"] = transaction
        current["core_owner_service_transaction"] = (
            InstallationStateStore._validate_core_owner_service_transaction(
                service_transaction
            )
        )
        return current

    def classify_native_commit(self, expected_pending):
        try:
            current = self.load()
        except Exception:
            return "unknown"
        if current == expected_pending:
            return "not-persisted"
        try:
            expected_committed = self._expected_native_commit(
                expected_pending
            )
        except InstallationStateError:
            return "ambiguous"
        if current == expected_committed:
            return "persisted"
        return "ambiguous"

    def complete_native_commit(self, expected_pending):
        from provisioning import native_payload_installer

        if not native_gate_enabled(
            "native_installer_orchestration",
            native_payload_installer
            ._NATIVE_INSTALLER_ORCHESTRATION_ENABLED,
        ):
            raise InstallationStateError(
                "native commit execution disabled"
            )

        current = self.load()

        if current != expected_pending:
            raise InstallationStateError(
                "native commit journal changed"
            )

        transaction = current["native_payload_transaction"]
        service_transaction = current[
            "core_owner_service_transaction"
        ]

        if (
            current["status"] != InstallationStatus.INSTALLING.value
            or transaction.get("phase") != "commit-pending"
            or len(transaction["records"]) != NATIVE_RESOURCE_COUNT
            or any(
                record["status"] != "verified"
                for record in transaction["records"].values()
            )
            or not service_transaction
            or service_transaction["phase"] != "service-verified"
            or service_transaction["recovery_required"]
        ):
            raise InstallationStateError(
                "native commit prerequisite missing"
            )

        expected_committed = self._expected_native_commit(
            expected_pending
        )
        transaction = expected_committed["native_payload_transaction"]
        service_transaction = expected_committed[
            "core_owner_service_transaction"
        ]
        try:
            result = self.save(
                InstallationStatus.INSTALLED,
                native_payload_transaction=transaction,
                core_owner_service_transaction=service_transaction,
                _native_commit_expected=expected_pending,
            )
            if self.load() != result:
                raise InstallationStateError(
                    "native commit readback mismatch"
                )
            return result
        except BaseException as exc:
            try:
                exc.native_commit_outcome = self.classify_native_commit(
                    expected_pending
                )
            except Exception:
                pass
            raise

    def require_recovery(self, reason):
        current = self.load()
        transaction = current["native_payload_transaction"]
        service_transaction = current[
            "core_owner_service_transaction"
        ]

        if transaction:
            if transaction["phase"] not in ("commit-pending", "committed"):
                transaction["phase"] = "recovery-required"
            if (
                transaction["phase"] not in (
                    "commit-pending",
                    "committed",
                )
                and not transaction["reason"]
            ):
                transaction["reason"] = reason
        if (
            service_transaction
            and service_transaction["phase"] != "rolled-back"
        ):
            if (
                service_transaction["phase"] != "committed"
            ):
                service_transaction["phase"] = "recovery-required"
            service_transaction["recovery_required"] = True
            if not service_transaction["reason"]:
                service_transaction["reason"] = reason

        return self.save(
            InstallationStatus.RECOVERY_REQUIRED,
            native_payload_transaction=transaction,
            core_owner_service_transaction=service_transaction,
        )

    def confirm_native_commit_recovery(self, expected_state):
        current = self.load()
        transaction = current["native_payload_transaction"]
        service_transaction = current[
            "core_owner_service_transaction"
        ]
        if (
            current != expected_state
            or current["status"]
                != InstallationStatus.RECOVERY_REQUIRED.value
            or not transaction
            or transaction["phase"] != "committed"
            or not service_transaction
            or service_transaction["phase"] != "committed"
            or not service_transaction["recovery_required"]
            or len(service_transaction["events"]) >= 64
        ):
            raise InstallationStateError(
                "durable commit recovery evidence is incomplete"
            )
        service_transaction["recovery_required"] = False
        service_transaction["reason"] = ""
        service_transaction["events"].append({
            "stage": "commit-reconciled",
            "evidence": {
                "service_name": service_transaction["service_name"],
            },
        })
        return self.save(
            InstallationStatus.INSTALLED,
            native_payload_transaction=transaction,
            core_owner_service_transaction=service_transaction,
            _clear_failure_diagnostic=True,
        )

    def begin_core_owner_service_transaction(
        self,
        *,
        installation_id,
        core_owner_sid,
        service_name,
        configuration_path,
    ):
        current = self.load()
        if (
            current["status"] != InstallationStatus.INSTALLING.value
            or current["core_owner_service_transaction"]
        ):
            raise InstallationStateError(
                "CoreOwner service transaction cannot begin in this journal state"
            )
        transaction = self._validate_core_owner_service_transaction({
            "schema_version": 1,
            "installation_id": installation_id,
            "core_owner_sid": core_owner_sid,
            "service_name": service_name,
            "phase": "configuration-intent",
            "configuration": {
                "path": configuration_path,
                "sha256": "",
                "identity": None,
                "status": "intent",
            },
            "permission": {
                "right": "SeServiceLogonRight",
                "status": "not-started",
                "preexisting": None,
                "baseline_sha256": "",
            },
            "service": {
                "account": "",
                "account_sid": "",
                "command_sha256": "",
                "status": "not-started",
            },
            "events": [{
                "stage": "configuration-intent",
                "evidence": {"path": configuration_path},
            }],
            "recovery_required": False,
            "reason": "",
        })
        return self.save(
            InstallationStatus.INSTALLING,
            core_owner_service_transaction=transaction,
        )

    def _record_core_owner_service_event(self, stage, evidence):
        current = self.load()
        transaction = current["core_owner_service_transaction"]
        if not transaction:
            raise InstallationStateError(
                "CoreOwner service transaction intent is missing"
            )
        rollback_stages = {
            "rollback-service-intent",
            "rollback-service-verified",
            "rollback-service-uncertain",
            "rollback-permission-intent",
            "rollback-permission-verified",
            "rollback-permission-uncertain",
            "rollback-configuration-intent",
            "rollback-configuration-verified",
            "rollback-configuration-uncertain",
            "rolled-back",
        }
        recovery_retry = (
            transaction["recovery_required"]
            and stage in rollback_stages
        )
        if transaction["recovery_required"] and not recovery_retry:
            raise InstallationStateError(
                "CoreOwner service transaction requires recovery"
            )
        if type(evidence) is not dict or any(
            type(key) is not str
            or re.search(
                r"password|secret|credential|token",
                key,
                re.IGNORECASE,
            )
            or type(value) not in (
                str, int, bool, list, type(None)
            )
            for key, value in evidence.items()
        ):
            raise InstallationStateError(
                "CoreOwner service event contains unsupported evidence"
            )
        event = {"stage": stage, "evidence": evidence}
        if event in transaction["events"]:
            return current
        if len(transaction["events"]) >= 64:
            raise InstallationStateError(
                "CoreOwner service transaction event limit reached"
            )
        transaction["events"].append(event)

        if stage == "configuration-created":
            transaction["configuration"]["status"] = "created"
            transaction["configuration"]["identity"] = evidence.get(
                "identity"
            )
        elif stage == "configuration-verified":
            transaction["configuration"]["status"] = "verified"
            transaction["configuration"]["identity"] = evidence.get(
                "identity"
            )
            transaction["configuration"]["sha256"] = evidence.get(
                "sha256", ""
            )
        elif stage in (
            "permission-intent",
            "permission-preexisting-verified",
            "permission-verified",
            "permission-uncertain",
            "permission-commit-intent",
            "rollback-permission-intent",
            "rollback-permission-verified",
            "rollback-permission-uncertain",
        ):
            statuses = {
                "permission-intent": "intent",
                "permission-preexisting-verified": "preexisting-verified",
                "permission-verified": "verified",
                "permission-uncertain": "rollback-uncertain",
                "permission-commit-intent": transaction[
                    "permission"
                ]["status"],
                "rollback-permission-intent": transaction[
                    "permission"
                ]["status"],
                "rollback-permission-verified": "rollback-verified",
                "rollback-permission-uncertain": "rollback-uncertain",
            }
            if stage not in (
                "permission-commit-intent",
                "rollback-permission-intent",
            ):
                transaction["permission"]["status"] = statuses[stage]
            transaction["permission"]["preexisting"] = evidence.get(
                "preexisting"
            )
            transaction["permission"]["baseline_sha256"] = evidence.get(
                "baseline_sha256", ""
            )
        elif stage in (
            "service-intent",
            "service-created",
            "service-verified",
            "rollback-service-intent",
            "rollback-service-verified",
            "rollback-service-uncertain",
        ):
            statuses = {
                "service-intent": "intent",
                "service-created": "created",
                "service-verified": "verified",
                "rollback-service-intent": transaction[
                    "service"
                ]["status"],
                "rollback-service-verified": "rollback-verified",
                "rollback-service-uncertain": "rollback-uncertain",
            }
            if stage != "rollback-service-intent":
                transaction["service"]["status"] = statuses[stage]
            transaction["service"]["account"] = evidence.get(
                "account", transaction["service"]["account"]
            )
            transaction["service"]["account_sid"] = evidence.get(
                "account_sid", transaction["service"]["account_sid"]
            )
            transaction["service"]["command_sha256"] = evidence.get(
                "command_sha256",
                transaction["service"]["command_sha256"],
            )
        elif stage in (
            "rollback-configuration-intent",
            "rollback-configuration-verified",
            "rollback-configuration-uncertain",
        ):
            if stage != "rollback-configuration-intent":
                transaction["configuration"]["status"] = (
                    "rollback-verified"
                    if stage == "rollback-configuration-verified"
                    else "rollback-uncertain"
                )
        elif stage == "recovery-required":
            transaction["phase"] = "recovery-required"
            transaction["recovery_required"] = True
            transaction["reason"] = str(
                evidence.get("reason", "service recovery required")
            )[:256]
        elif stage == "committed":
            transaction["phase"] = "committed"
        elif stage == "rolled-back":
            transaction["phase"] = "rolled-back"
            transaction["recovery_required"] = False
        else:
            raise InstallationStateError(
                "unknown CoreOwner service transaction stage"
            )

        phase_stages = {
            "configuration-intent",
            "configuration-created",
            "configuration-verified",
            "permission-intent",
            "permission-preexisting-verified",
            "permission-verified",
            "service-intent",
            "service-created",
            "service-verified",
            "rollback-service-intent",
            "rollback-service-verified",
            "rollback-permission-intent",
            "rollback-permission-verified",
            "rollback-configuration-intent",
            "rollback-configuration-verified",
        }
        if stage in phase_stages and not recovery_retry:
            transaction["phase"] = stage
        if stage in (
            "permission-uncertain",
            "rollback-permission-uncertain",
            "rollback-service-uncertain",
            "rollback-configuration-uncertain",
        ):
            transaction["phase"] = "recovery-required"
            transaction["recovery_required"] = True
            if not transaction["reason"]:
                transaction["reason"] = (
                    "CoreOwner rollback outcome is uncertain"
                )

        transaction = self._validate_core_owner_service_transaction(
            transaction
        )
        status = (
            InstallationStatus.RECOVERY_REQUIRED
            if transaction["recovery_required"]
            else InstallationStatus(current["status"])
        )
        return self.save(
            status,
            core_owner_service_transaction=transaction,
        )

    def record_core_owner_service_configuration(
        self,
        stage,
        *,
        path,
        sha256="",
        identity=None,
    ):
        if stage not in (
            "configuration-created",
            "configuration-verified",
            "rollback-configuration-intent",
            "rollback-configuration-verified",
            "rollback-configuration-uncertain",
        ):
            raise InstallationStateError(
                "invalid CoreOwner configuration stage"
            )
        transaction = self.load()["core_owner_service_transaction"]
        if (
            not transaction
            or path != transaction["configuration"]["path"]
            or type(sha256) is not str
            or (
                sha256
                and not re.fullmatch(r"[0-9A-F]{64}", sha256)
            )
        ):
            raise InstallationStateError(
                "CoreOwner configuration evidence is not installation-bound"
            )
        if identity is not None:
            identity = self._payload_object_identity(identity)
        evidence = {
            "path": path,
            "sha256": sha256,
            "identity": identity,
        }
        return self._record_core_owner_service_event(stage, evidence)

    def record_core_owner_service_permission(
        self,
        *,
        installation_id,
        sid,
        account_name,
        right,
        stage,
        preexisting,
        baseline_direct_rights,
        baseline_group_rights,
    ):
        current = self.load()
        transaction = current["core_owner_service_transaction"]
        profile = self.installation_profile() or PUBLIC_TRIAL_PROFILE
        if (
            not transaction
            or transaction["installation_id"] != installation_id
            or transaction["core_owner_sid"] != sid
            or account_name != profile.core_owner_account
            or right != "SeServiceLogonRight"
        ):
            raise InstallationStateError(
                "CoreOwner permission evidence is not installation-bound"
            )
        baseline = json.dumps(
            [baseline_direct_rights, baseline_group_rights],
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        digest = hashlib.sha256(baseline).hexdigest().upper()
        if (
            type(preexisting) is not bool
            or type(baseline_direct_rights) is not list
            or baseline_direct_rights
                != sorted(set(baseline_direct_rights))
            or type(baseline_group_rights) is not list
        ):
            raise InstallationStateError(
                "CoreOwner service permission baseline is invalid"
            )
        stages = {
            "intent": "permission-intent",
            "preexisting-verified": "permission-preexisting-verified",
            "verified": "permission-verified",
            "mutation-uncertain": "permission-uncertain",
            "rollback-intent": "rollback-permission-intent",
            "rollback-verified": "rollback-permission-verified",
            "rollback-uncertain": "rollback-permission-uncertain",
            "commit-intent": "permission-commit-intent",
        }
        mapped = stages.get(stage)
        if mapped is None:
            raise InstallationStateError(
                "unknown CoreOwner service permission stage"
            )
        return self._record_core_owner_service_event(
            mapped,
            {
                "sid": sid,
                "right": right,
                "preexisting": preexisting,
                "baseline_sha256": digest,
                "baseline_direct_rights": baseline_direct_rights,
                "baseline_group_rights": baseline_group_rights,
            },
        )

    def record_core_owner_service_registration(
        self,
        stage,
        *,
        service_name,
        account,
        account_sid,
        command_sha256,
    ):
        current = self.load()
        transaction = current["core_owner_service_transaction"]
        profile = self.installation_profile() or PUBLIC_TRIAL_PROFILE
        if (
            not transaction
            or transaction["service_name"] != service_name
            or account != ".\\" + profile.core_owner_account
            or account_sid != transaction["core_owner_sid"]
            or type(command_sha256) is not str
            or not re.fullmatch(r"[0-9A-F]{64}", command_sha256)
        ):
            raise InstallationStateError(
                "CoreOwner service registration evidence is invalid"
            )
        return self._record_core_owner_service_event(
            stage,
            {
                "account": account,
                "account_sid": account_sid,
                "command_sha256": command_sha256,
            },
        )

    def record_core_owner_service_startup(
        self,
        stage,
        *,
        attempt,
        error_code=None,
    ):
        if stage not in ("startup-intent", "startup-failed", "startup-ready"):
            raise InstallationStateError(
                "invalid CoreOwner startup stage"
            )
        current = self.load()
        transaction = current["core_owner_service_transaction"]
        if (
            current["status"] != InstallationStatus.INSTALLED.value
            or not transaction
            or transaction["phase"] != "committed"
            or transaction["recovery_required"]
            or transaction["configuration"]["status"] != "verified"
            or transaction["service"]["status"] != "verified"
            or type(attempt) is not int
            or not 1 <= attempt <= 1_000_000
        ):
            raise InstallationStateError(
                "CoreOwner startup evidence requires a durable installation commit"
            )
        startup_events = [
            item for item in transaction["events"]
            if item["stage"] in (
                "startup-intent",
                "startup-failed",
                "startup-ready",
            )
        ]
        latest_intent = next(
            (
                item for item in reversed(startup_events)
                if item["stage"] == "startup-intent"
            ),
            None,
        )
        latest_result = next(
            (
                item for item in reversed(startup_events)
                if item["stage"] in ("startup-failed", "startup-ready")
            ),
            None,
        )
        if stage == "startup-intent":
            previous_attempt = (
                latest_intent["evidence"]["attempt"]
                if latest_intent is not None
                else 0
            )
            if attempt != previous_attempt + 1:
                raise InstallationStateError(
                    "CoreOwner startup attempt is not monotonic"
                )
            evidence = {"attempt": attempt}
        else:
            if (
                latest_intent is None
                or latest_intent["evidence"]["attempt"] != attempt
                or (
                    latest_result is not None
                    and latest_result["evidence"]["attempt"] == attempt
                )
            ):
                raise InstallationStateError(
                    "CoreOwner startup result does not match an open attempt"
                )
            evidence = {"attempt": attempt}
            if stage == "startup-failed":
                if (
                    type(error_code) is not str
                    or not re.fullmatch(
                        r"[A-Za-z][A-Za-z0-9_-]{0,63}",
                        error_code,
                    )
                ):
                    raise InstallationStateError(
                        "CoreOwner startup failure code is invalid"
                    )
                evidence["error_code"] = error_code
        return self._record_core_owner_service_event(stage, evidence)

    def complete_core_owner_service_transaction(self):
        current = self.load()
        transaction = current["core_owner_service_transaction"]
        if (
            not transaction
            or transaction["configuration"]["status"] != "verified"
            or transaction["permission"]["status"] not in (
                "verified", "preexisting-verified"
            )
            or transaction["service"]["status"] != "verified"
            or transaction["recovery_required"]
        ):
            raise InstallationStateError(
                "CoreOwner service preparation is incomplete"
            )
        return self._record_core_owner_service_event(
            "committed",
            {"service_name": transaction["service_name"]},
        )

    def complete_core_owner_service_rollback(self):
        current = self.load()
        transaction = current["core_owner_service_transaction"]
        if (
            not transaction
            or transaction["service"]["status"] != "rollback-verified"
            or transaction["permission"]["status"] not in (
                "rollback-verified", "preexisting-verified", "not-started"
            )
            or transaction["configuration"]["status"] not in (
                "rollback-verified", "intent"
            )
            or transaction["phase"] not in (
                "recovery-required",
                "rollback-service-verified",
                "rollback-permission-verified",
                "rollback-configuration-verified",
            )
        ):
            raise InstallationStateError(
                "CoreOwner service rollback is incomplete"
            )
        return self._record_core_owner_service_event(
            "rolled-back",
            {"service_name": transaction["service_name"]},
        )

    def retry_core_owner_service_rollback(self):
        current = self.load()
        transaction = current["core_owner_service_transaction"]
        owner = getattr(
            self,
            "_core_owner_service_transaction_owner",
            None,
        )
        if (
            current["status"] != InstallationStatus.RECOVERY_REQUIRED.value
            or not transaction
            or transaction["phase"] != "recovery-required"
            or not callable(getattr(owner, "rollback", None))
        ):
            raise InstallationStateError(
                "in-memory CoreOwner cleanup ownership is unavailable"
            )
        return owner.rollback()

    def get_core_owner_service_recovery_inventory(self):
        transaction = self.load()["core_owner_service_transaction"]
        if not transaction:
            return {
                "phase": "not-started",
                "recovery_required": False,
                "transaction": {},
            }
        return {
            "phase": transaction["phase"],
            "recovery_required": (
                transaction["recovery_required"]
                or transaction["phase"] not in ("committed", "rolled-back")
            ),
            "transaction": transaction,
        }

    def record_installed_runtime_descriptor(
        self,
        stage,
        *,
        path,
        sha256,
        identity=None,
    ):
        if stage not in ("intent", "created", "verified", "rolled-back"):
            raise InstallationStateError(
                "unknown installed runtime descriptor stage"
            )
        current = self.load()
        payload_transaction = current["native_payload_transaction"]
        service_transaction = current["core_owner_service_transaction"]
        runtime_root = payload_transaction.get(
            "runtime_root",
            TRIAL_RUNTIME_ROOT,
        )
        expected_path = str(
            PureWindowsPath(runtime_root) / "installed-runtime.json"
        )
        if (
            current["status"] != InstallationStatus.INSTALLED.value
            or payload_transaction.get("phase") != "committed"
            or not service_transaction
            or service_transaction["phase"] != "committed"
            or service_transaction["recovery_required"]
            or path != expected_path
            or type(sha256) is not str
            or not re.fullmatch(r"[0-9A-F]{64}", sha256)
        ):
            raise InstallationStateError(
                "runtime descriptor evidence is not bound to a durable installation"
            )
        previous = current["installed_runtime_descriptor_transaction"]
        if previous and (
            previous["path"] != path
            or previous["sha256"] != sha256
        ):
            raise InstallationStateError(
                "runtime descriptor intent conflicts with persisted evidence"
            )
        if stage == "intent":
            if identity is not None:
                raise InstallationStateError(
                    "runtime descriptor intent cannot contain an identity"
                )
            if previous:
                if previous["status"] == "intent":
                    return current
                if previous["status"] == "rolled-back":
                    transaction = {
                        "path": path,
                        "sha256": sha256,
                        "identity": None,
                        "status": "intent",
                    }
                    return self.save(
                        InstallationStatus.INSTALLED,
                        installed_runtime_descriptor_transaction=transaction,
                    )
                raise InstallationStateError(
                    "runtime descriptor intent cannot replace later evidence"
                )
            transaction = {
                "path": path,
                "sha256": sha256,
                "identity": None,
                "status": "intent",
            }
        else:
            identity = self._payload_object_identity(identity)
            if stage == "created":
                if previous and previous["status"] == "created":
                    if previous["identity"] == identity:
                        return current
                    raise InstallationStateError(
                        "runtime descriptor creation identity changed"
                    )
                if not previous or previous["status"] != "intent":
                    raise InstallationStateError(
                        "runtime descriptor creation lacks durable intent"
                    )
                transaction = {
                    "path": path,
                    "sha256": sha256,
                    "identity": identity,
                    "status": "created",
                }
            elif stage == "verified":
                if previous and previous["status"] == "verified":
                    if previous["identity"] == identity:
                        return current
                    raise InstallationStateError(
                        "verified runtime descriptor identity changed"
                    )
                if (
                    not previous
                    or previous["status"] != "created"
                    or previous["identity"] != identity
                ):
                    raise InstallationStateError(
                        "runtime descriptor verification lacks matching creation evidence"
                    )
                transaction = {
                    "path": path,
                    "sha256": sha256,
                    "identity": identity,
                    "status": "verified",
                }
            else:
                if (
                    not previous
                    or previous["status"] not in ("created", "verified")
                    or previous["identity"] != identity
                ):
                    raise InstallationStateError(
                        "runtime descriptor rollback lacks matching identity evidence"
                    )
                transaction = {
                    "path": path,
                    "sha256": sha256,
                    "identity": identity,
                    "status": "rolled-back",
                }
        return self.save(
            InstallationStatus.INSTALLED,
            installed_runtime_descriptor_transaction=transaction,
        )

    def get_native_payload_recovery_inventory(self):
        current = self.load()
        transaction = current["native_payload_transaction"]

        records = transaction.get("records", {})

        return {
            "phase": transaction.get("phase", "not-started"),
            "records": records,
            "incomplete": {
                name: record
                for name, record in records.items()
                if record["status"] != "verified"
            },
            "recovery_required": (
                transaction.get("phase") in (
                    "installing", "commit-pending",
                    "recovery-required"
                )
                or any(
                    record["status"] != "verified"
                    for record in records.values()
                )
                or current["status"] in (
                    InstallationStatus.INSTALLING.value,
                    InstallationStatus.RECOVERY_REQUIRED.value,
                )
            ),
            "production_ready": False,
        }
