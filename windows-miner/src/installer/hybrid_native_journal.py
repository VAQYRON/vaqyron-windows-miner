
"""Protected native TESTNET journal persistence."""

import hashlib
import hmac
import threading
from pathlib import PureWindowsPath

from installer.hybrid_journal_bootstrap import (
    build_journal_paths,
    verify_journal_directory,
)
from installer.hybrid_journal_record_policy import (
    authorize_journal_record,
    authorize_journal_staging,
    journal_file_descriptor,
)
from provisioning.native_trial_activation import native_gate_enabled


_NATIVE_JOURNAL_PERSISTENCE_ENABLED = False
_MAX_JOURNAL_BYTES = 65536
_MAX_RESOURCE_HISTORY_BYTES = 8 * 1024 * 1024


class NativeJournalError(RuntimeError):
    pass


class ProtectedJournalBackend:

    def __init__(
        self, configuration, *,
        api, parent_handle, parent_identity,
        authorization_receipt,
    ):
        self.configuration = configuration
        self.api = api
        self.paths = build_journal_paths(configuration)
        self.parent_handle = parent_handle
        self.parent_identity = parent_identity
        self.receipt = authorization_receipt
        self._active_lock = None
        self._lock_owner = None
        self._lock_identity = None
        self._lock_owner_proof = None
        self._session_guard = threading.Lock()
        self._bootstrap_recovery = None

        self._authorize()
        self._verify_parent()

    def _authorize(self):
        return authorize_journal_record(
            self.configuration,
            str(self.paths.journal),
            authorization_receipt=self.receipt,
        )

    def attach_bootstrap_recovery(self, recovery_journal):
        from installer.hybrid_bootstrap_recovery import (
            BootstrapRecoveryJournal,
        )

        if (
            type(recovery_journal) is not BootstrapRecoveryJournal
            or recovery_journal.configuration != self.configuration
            or recovery_journal.receipt.transaction_id
                != self.receipt.transaction_id
            or recovery_journal.receipt.installation_id
                != self.receipt.installation_id
            or recovery_journal.receipt.network != self.receipt.network
            or recovery_journal.receipt.payload_sha256
                != self.receipt.payload_sha256
            or recovery_journal._closed
        ):
            raise NativeJournalError(
                "Transaction lock recovery binding mismatch"
            )
        if self._bootstrap_recovery not in (None, recovery_journal):
            raise NativeJournalError(
                "Transaction lock recovery journal already bound"
            )
        self._bootstrap_recovery = recovery_journal

    def _verify_parent(self):
        actual = verify_journal_directory(
            self.api,
            self.parent_handle,
            self.paths,
            self.configuration,
        )

        if actual != self.parent_identity:
            raise NativeJournalError(
                "Journal parent binding changed"
            )

    def _require_enabled(self):
        if not native_gate_enabled(
            "hybrid_journal_persistence",
            _NATIVE_JOURNAL_PERSISTENCE_ENABLED,
        ):
            raise NativeJournalError(
                "Native journal persistence disabled"
            )

        self._authorize()
        self._verify_parent()

    def _require_active_lock(self):
        self._require_enabled()

        if (
            self._active_lock is None
            or self._lock_owner != threading.get_ident()
            or not self._lock_identity
        ):
            raise NativeJournalError(
                "Active transaction lock required"
            )

        if self._read_verified(
            self._active_lock,
            str(self.paths.lock),
            self._lock_identity,
        ) != b"":
            raise NativeJournalError(
                "Transaction lock content changed"
            )
        if (
            self.api.read_transaction_lock_owner(self._active_lock)
            != self._lock_owner_proof
        ):
            raise NativeJournalError(
                "Transaction lock ownership proof changed"
            )

        self._verify_parent()

    def _read_verified(self, handle, target, identity):
        api = self.api
        descriptor = journal_file_descriptor()

        api.verify_exact_handle_path(handle, target)
        api.verify_password_file_handle(
            handle, identity, descriptor
        )

        size = api.file_size(handle)

        if not 0 <= size <= _MAX_JOURNAL_BYTES:
            raise NativeJournalError(
                "Journal size rejected"
            )

        data = api.read_bounded_journal(handle)

        if type(data) is not bytes or len(data) != size:
            raise NativeJournalError(
                "Journal readback size mismatch"
            )

        api.verify_password_file_handle(
            handle, identity, descriptor
        )

        api.verify_exact_handle_path(handle, target)

        return data

    def _resource_history_target(self):
        from installer.hybrid_journal_record_policy import (
            build_journal_record_plan,
        )

        return build_journal_record_plan(
            self.configuration,
            self.receipt.transaction_id,
        )["resources"]

    def _verify_resource_history_handle(
        self, handle, target, payload=None,
    ):
        api = self.api
        api.verify_exact_handle_path(handle, target)
        identity = api.identity(handle)
        descriptor = journal_file_descriptor()

        if (
            identity.get("is_disk") is not True
            or identity.get("is_directory") is not False
            or identity.get("is_reparse") is not False
            or identity.get("delete_pending") is not False
            or identity.get("hard_link_count") != 1
            or not identity.get("object_id")
            or api.descriptor(handle) != descriptor
        ):
            raise NativeJournalError(
                "Resource rollback history identity or ACL mismatch"
            )

        size = api.file_size(handle)
        if not 0 < size <= _MAX_RESOURCE_HISTORY_BYTES:
            raise NativeJournalError(
                "Resource rollback history size rejected"
            )
        data = api.read_file(handle)
        if type(data) is not bytes or len(data) != size:
            raise NativeJournalError(
                "Resource rollback history readback mismatch"
            )
        if payload is not None and not hmac.compare_digest(data, payload):
            raise NativeJournalError(
                "Resource rollback history payload mismatch"
            )
        if (
            api.identity(handle) != identity
            or api.descriptor(handle) != descriptor
        ):
            raise NativeJournalError(
                "Resource rollback history changed during verification"
            )
        api.verify_exact_handle_path(handle, target)
        return data

    def read_resource_history(self):
        record = self.inspect_resource_history_record()
        return None if record is None else record[1]

    def inspect_resource_history_record(self):
        self._require_active_lock()
        from installer.hybrid_journal_record_policy import (
            authorize_journal_record,
        )

        target = self._resource_history_target()
        authorize_journal_record(
            self.configuration,
            target,
            authorization_receipt=self.receipt,
        )
        handle = None
        try:
            from provisioning.acl_policy import AclPolicyError

            try:
                handle = self.api.open_handle(
                    target,
                    self.api.GENERIC_READ
                    | self.api.READ_CONTROL
                    | self.api.FILE_READ_ATTRIBUTES,
                    share_mode=self.api.FILE_SHARE_READ,
                )
            except AclPolicyError as exc:
                if exc.winerror in (2, 3):
                    return None
                raise
            result = self._verify_resource_history_handle(
                handle, target
            )
            identity = self.api.identity(handle)["object_id"]
            self._verify_parent()
            return identity, result
        finally:
            if handle is not None:
                self.api.close_handle(handle)

    def secure_resource_history(self, temporary_path, payload):
        self._require_active_lock()
        target = self._resource_history_target()
        expected = target + ".tmp"
        if (
            not isinstance(temporary_path, (str, bytes))
            and not hasattr(temporary_path, "__fspath__")
            or str(temporary_path) != expected
            or type(payload) is not bytes
            or not 0 < len(payload) <= _MAX_RESOURCE_HISTORY_BYTES
        ):
            raise NativeJournalError(
                "Resource rollback history staging binding mismatch"
            )
        handle = self.api.open_handle(
            expected,
            self.api.GENERIC_READ
            | self.api.GENERIC_WRITE
            | self.api.READ_CONTROL
            | self.api.WRITE_DAC
            | self.api.WRITE_OWNER
            | self.api.FILE_READ_ATTRIBUTES,
            share_mode=self.api.FILE_SHARE_NONE,
        )
        try:
            self.api.verify_exact_handle_path(handle, expected)
            identity = self.api.identity(handle)
            if (
                identity.get("is_disk") is not True
                or identity.get("is_directory") is not False
                or identity.get("is_reparse") is not False
                or identity.get("delete_pending") is not False
                or identity.get("hard_link_count") != 1
                or not identity.get("object_id")
            ):
                raise NativeJournalError(
                    "Resource rollback history staging object is unsafe"
                )
            self.api.apply_descriptor(
                handle, journal_file_descriptor()
            )
            self._verify_resource_history_handle(
                handle, expected, payload
            )
            self._verify_parent()
        finally:
            self.api.close_handle(handle)

    def verify_resource_history(self, payload):
        self._require_active_lock()
        actual = self.read_resource_history()
        if actual is None or not hmac.compare_digest(actual, payload):
            raise NativeJournalError(
                "Resource rollback history publication failed"
            )

    def publish(
        self, payload, *,
        old_handle=None,
        expected_old_identity=None,
        old_payload=None,
    ):
        self._require_active_lock()

        if (
            type(payload) is not bytes
            or not 0 < len(payload) <= _MAX_JOURNAL_BYTES
        ):
            raise NativeJournalError(
                "Invalid journal payload"
            )

        if old_handle is None:
            if (
                expected_old_identity is not None
                or old_payload is not None
            ):
                raise NativeJournalError(
                    "Unexpected old journal evidence"
                )
        else:
            actual = self._read_verified(
                old_handle,
                str(self.paths.journal),
                expected_old_identity,
            )

            if (
                type(old_payload) is not bytes
                or not hmac.compare_digest(
                    actual, old_payload
                )
            ):
                raise NativeJournalError(
                    "Previous journal mismatch"
                )

        staging = str(self.paths.journal) + (
            "." + self.receipt.transaction_id + ".pending"
        )

        policy = authorize_journal_staging(
            self.configuration,
            staging,
            authorization_receipt=self.receipt,
        )

        api = self.api
        handle = None

        try:
            self._verify_parent()

            handle, identity = api.create_hybrid_journal_file(
                self.parent_handle,
                self.parent_identity,
                policy["parent_descriptor"],
                PureWindowsPath(staging).name,
                policy["descriptor"],
                configuration=self.configuration,
                target=staging,
                authorization_receipt=self.receipt,
            )

            if self._read_verified(
                handle, staging, identity
            ) != b"":
                raise NativeJournalError(
                    "Staging file is not empty"
                )

            written = api.write_file(handle, payload)

            if type(written) is not int or written != len(payload):
                raise NativeJournalError(
                    "Incomplete journal write"
                )

            api.flush_file(handle)

            if not hmac.compare_digest(
                self._read_verified(
                    handle, staging, identity
                ),
                payload,
            ):
                raise NativeJournalError(
                    "Journal staging verification failed"
                )

            self._verify_parent()

            self._require_active_lock()

            result = api.publish_hybrid_journal(
                self.parent_handle,
                handle,
                configuration=self.configuration,
                staging_path=staging,
                expected_parent_identity=self.parent_identity,
                expected_staging_identity=identity,
                new_payload=payload,
                authorization_receipt=self.receipt,
                old_handle=old_handle,
                expected_old_identity=expected_old_identity,
                old_payload=old_payload,
            )

            self._require_active_lock()
            return result

        finally:
            if handle is not None:
                api.close_handle(handle)


    from contextlib import contextmanager

    @contextmanager
    def exclusive_lock(self):
        self._require_enabled()

        if not self._session_guard.acquire(blocking=False):
            raise NativeJournalError(
                "Concurrent journal session rejected"
            )

        try:
            with self._exclusive_native_lock():
                yield self
        finally:
            self._session_guard.release()

    @contextmanager
    def _exclusive_native_lock(self):
        from provisioning.acl_policy import AclPolicyError
        from installer.hybrid_bootstrap_recovery import (
            _identity_from_token,
        )

        self._require_enabled()

        if getattr(self, "_active_lock", None) is not None:
            raise NativeJournalError(
                "Journal lock already active"
            )
        if self._bootstrap_recovery is None:
            raise NativeJournalError(
                "Durable transaction lock ownership journal required"
            )

        target = str(self.paths.lock)

        policy = authorize_journal_record(
            self.configuration,
            target,
            authorization_receipt=self.receipt,
        )

        api = self.api
        descriptor = journal_file_descriptor()
        handle = None
        created = False
        owner_proof = None
        historical_provenance = None
        recovery = self._bootstrap_recovery
        state = recovery._transaction_lock_state()
        if (
            state["delete_intent"] is not None
            or state["removed"] is not None
            or state["terminal"]
        ):
            raise NativeJournalError(
                "Transaction lock lifecycle does not permit acquisition"
            )

        try:
            self._verify_parent()
            access = (
                api.GENERIC_READ
                | api.GENERIC_WRITE
                | api.READ_CONTROL
                | api.FILE_READ_ATTRIBUTES
                | api.FILE_READ_EA
            )

            def open_existing():
                try:
                    return api.open_handle(
                        target,
                        access,
                        share_mode=api.FILE_SHARE_NONE,
                    )
                except FileNotFoundError:
                    return None
                except AclPolicyError as exc:
                    if getattr(exc, "winerror", None) in (2, 3):
                        return None
                    raise

            def create_owned(proof):
                return api.create_hybrid_journal_file(
                    self.parent_handle,
                    self.parent_identity,
                    policy["parent_descriptor"],
                    PureWindowsPath(target).name,
                    descriptor,
                    configuration=self.configuration,
                    target=target,
                    authorization_receipt=self.receipt,
                    transaction_lock_owner_proof=proof,
                )

            record = state["record"]
            intent = state["creation_intent"]
            if record is not None:
                handle = open_existing()
                if handle is None:
                    raise NativeJournalError(
                        "Durably recorded transaction lock is missing"
                    )
                created = record["created"]
                if record.get("historical") is True:
                    owner_proof = api.read_transaction_lock_owner(handle)
                    historical_provenance = (
                        recovery.verify_historical_transaction_lock_owner(
                            handle,
                            expected_provenance=record,
                        )
                    )
                elif created and record.get("owner_proof_sha256") is not None:
                    owner_proof = recovery.transaction_lock_owner_proof()
            elif intent is not None:
                owner_proof = recovery.transaction_lock_owner_proof()
                handle = open_existing()
                if handle is not None:
                    if api.read_transaction_lock_owner(handle) != owner_proof:
                        raise NativeJournalError(
                            "Unrecorded transaction lock has no matching owner proof"
                        )
                    created = True
                else:
                    try:
                        handle, _ = create_owned(owner_proof)
                        created = True
                    except FileExistsError:
                        handle = open_existing()
                        if (
                            handle is None
                            or api.read_transaction_lock_owner(handle)
                                != owner_proof
                        ):
                            raise NativeJournalError(
                                "Concurrent transaction lock creation is unverified"
                            )
                        created = True
            else:
                handle = open_existing()
                if handle is not None:
                    owner_proof = api.read_transaction_lock_owner(handle)
                    created = False
                    if owner_proof is not None:
                        historical_provenance = (
                            recovery.verify_historical_transaction_lock_owner(
                                handle
                            )
                        )
                else:
                    owner_proof = (
                        recovery.prepare_transaction_lock_creation()
                    )
                    try:
                        handle, _ = create_owned(owner_proof)
                        created = True
                    except FileExistsError:
                        handle = open_existing()
                        if handle is None:
                            raise NativeJournalError(
                                "Concurrent transaction lock is unavailable"
                            )
                        if api.read_transaction_lock_owner(handle) is not None:
                            raise NativeJournalError(
                                "Concurrent transaction lock ownership is unverified"
                            )
                        created = False

            if handle is None:
                raise NativeJournalError(
                    "Transaction lock handle is unavailable"
                )

            identity = api.identity(handle).get("object_id")
            if not identity:
                raise NativeJournalError(
                    "Lock identity unavailable"
                )

            if record is not None and (
                identity
                != _identity_from_token(record["identity"])
            ):
                raise NativeJournalError(
                    "Durably recorded transaction lock identity changed"
                )

            native_identity = api.identity(handle)
            actual_owner_proof = api.read_transaction_lock_owner(handle)
            if actual_owner_proof != owner_proof:
                raise NativeJournalError(
                    "Transaction lock owner proof mismatch"
                )
            if created and owner_proof is None:
                raise NativeJournalError(
                    "New transaction lock lacks ownership proof"
                )
            if (
                not created
                and owner_proof is not None
                and historical_provenance is None
            ):
                raise NativeJournalError(
                    "Preexisting transaction lock lacks authenticated history"
                )
            if created and historical_provenance is not None:
                raise NativeJournalError(
                    "New transaction lock cannot use historical ownership"
                )

            if self._read_verified(
                handle, target, identity
            ) != b"":
                raise NativeJournalError(
                    "Unexpected lock file content"
                )

            self._verify_parent()
            if record is None:
                recovery.record_transaction_lock(
                    target=target,
                    identity=native_identity,
                    created=created,
                    descriptor=api.descriptor(handle),
                    content=api.read_file(handle),
                    owner_proof=owner_proof,
                    historical_provenance=historical_provenance,
                    lock_handle=(
                        handle
                        if historical_provenance is not None
                        else None
                    ),
                )
            elif (
                record["created"]
                and record.get("owner_proof_sha256") is not None
                and hashlib.sha256(owner_proof).hexdigest()
                    != record["owner_proof_sha256"]
            ):
                raise NativeJournalError(
                    "Recorded transaction lock proof changed"
                )

            self._active_lock = handle
            self._lock_identity = identity
            self._lock_owner = threading.get_ident()
            self._lock_owner_proof = owner_proof

            self._require_active_lock()

            yield self

            self._require_enabled()

            if self._read_verified(
                handle, target, identity
            ) != b"":
                raise NativeJournalError(
                    "Lock file changed"
                )

            self._verify_parent()

        finally:
            self._active_lock = None
            self._lock_identity = None
            self._lock_owner = None
            self._lock_owner_proof = None

            if handle is not None:
                api.close_handle(handle)


    @contextmanager
    def retain_current_record(self):
        self._require_active_lock()

        api = self.api
        target = str(self.paths.journal)
        handle = None

        try:
            handle = api.open_handle(
                target,
                api.GENERIC_READ
                | api.READ_CONTROL
                | api.FILE_READ_ATTRIBUTES,
                share_mode=(
                    api.FILE_SHARE_READ
                    | api.FILE_SHARE_DELETE
                ),
            )

            identity = api.identity(handle).get(
                "object_id"
            )

            if not identity:
                raise NativeJournalError(
                    "Journal identity unavailable"
                )

            payload = self._read_verified(
                handle, target, identity
            )

            if not payload:
                raise NativeJournalError(
                    "Empty journal record rejected"
                )

            self._require_active_lock()

            yield handle, identity, payload

            self._require_active_lock()

        finally:
            if handle is not None:
                api.close_handle(handle)

    def read_current_record(self):
        self._require_active_lock()

        with self.retain_current_record() as record:
            handle, identity, payload = record

            if self._read_verified(
                handle,
                str(self.paths.journal),
                identity,
            ) != payload:
                raise NativeJournalError(
                    "Journal changed during read"
                )

            return payload

    def inspect_optional_current_record(self):
        self._require_active_lock()

        from provisioning.acl_policy import AclPolicyError

        try:
            with self.retain_current_record() as record:
                _, identity, payload = record
                return identity, payload
        except AclPolicyError as exc:
            if exc.winerror not in (2, 3):
                raise
            self._require_active_lock()
            return None

    def inspect_pending_record(self):
        self._require_active_lock()

        from provisioning.acl_policy import AclPolicyError
        from installer.hybrid_journal_record_policy import (
            authorize_journal_staging,
            journal_file_descriptor,
        )

        target = str(self.paths.journal) + (
            "." + self.receipt.transaction_id + ".pending"
        )
        policy = authorize_journal_staging(
            self.configuration,
            target,
            authorization_receipt=self.receipt,
        )
        handle = None
        try:
            try:
                handle = self.api.open_handle(
                    target,
                    self.api.GENERIC_READ
                    | self.api.READ_CONTROL
                    | self.api.FILE_READ_ATTRIBUTES,
                    share_mode=self.api.FILE_SHARE_READ,
                )
            except AclPolicyError as exc:
                if exc.winerror in (2, 3):
                    self._require_active_lock()
                    return None
                raise

            self.api.verify_exact_handle_path(handle, target)
            identity = self.api.identity(handle)
            descriptor = journal_file_descriptor()
            size = self.api.file_size(handle)
            if (
                identity.get("is_disk") is not True
                or identity.get("is_directory") is not False
                or identity.get("is_reparse") is not False
                or identity.get("delete_pending") is not False
                or identity.get("hard_link_count") != 1
                or not identity.get("object_id")
                or self.api.descriptor(handle) != policy["descriptor"]
                or not 0 <= size <= _MAX_JOURNAL_BYTES
            ):
                raise NativeJournalError(
                    "Pending journal identity, ACL, or size is invalid"
                )
            payload = self.api.read_bounded_journal(
                handle, _MAX_JOURNAL_BYTES
            )
            if type(payload) is not bytes or len(payload) != size:
                raise NativeJournalError(
                    "Pending journal readback size mismatch"
                )
            if (
                self.api.identity(handle) != identity
                or self.api.descriptor(handle) != policy["descriptor"]
            ):
                raise NativeJournalError(
                    "Pending journal changed during inspection"
                )
            self.api.verify_exact_handle_path(handle, target)
            self._require_active_lock()
            return identity["object_id"], payload
        finally:
            if handle is not None:
                self.api.close_handle(handle)

    def inspect_resource_history_staging(self):
        self._require_active_lock()

        from provisioning.acl_policy import AclPolicyError
        from installer.hybrid_journal_record_policy import (
            build_journal_record_plan,
        )

        resource_target = build_journal_record_plan(
            self.configuration,
            self.receipt.transaction_id,
        )["resources"]
        authorize_journal_record(
            self.configuration,
            resource_target,
            authorization_receipt=self.receipt,
        )
        target = resource_target + ".tmp"
        handle = None
        try:
            try:
                handle = self.api.open_handle(
                    target,
                    self.api.GENERIC_READ
                    | self.api.READ_CONTROL
                    | self.api.FILE_READ_ATTRIBUTES,
                    share_mode=self.api.FILE_SHARE_READ,
                )
            except AclPolicyError as exc:
                if exc.winerror in (2, 3):
                    self._require_active_lock()
                    return False
                raise

            self.api.verify_exact_handle_path(handle, target)
            identity = self.api.identity(handle)
            size = self.api.file_size(handle)
            descriptor = journal_file_descriptor()
            if (
                identity.get("is_disk") is not True
                or identity.get("is_directory") is not False
                or identity.get("is_reparse") is not False
                or identity.get("delete_pending") is not False
                or identity.get("hard_link_count") != 1
                or not identity.get("object_id")
                or self.api.descriptor(handle) != descriptor
                or not 0 <= size <= _MAX_RESOURCE_HISTORY_BYTES
            ):
                raise NativeJournalError(
                    "Resource history staging identity is invalid"
                )
            payload = self.api.read_file(handle)
            if type(payload) is not bytes or len(payload) != size:
                raise NativeJournalError(
                    "Resource history staging readback mismatch"
                )
            if (
                self.api.identity(handle) != identity
                or self.api.descriptor(handle) != descriptor
            ):
                raise NativeJournalError(
                    "Resource history staging changed during inspection"
                )
            self.api.verify_exact_handle_path(handle, target)
            self._require_active_lock()
            return True
        finally:
            if handle is not None:
                self.api.close_handle(handle)

    def create_current_record(self, payload):
        self._require_active_lock()

        return self.publish(payload)

    def replace_current_record(
        self, expected_payload, new_payload,
    ):
        self._require_active_lock()

        if (
            type(expected_payload) is not bytes
            or not 0 < len(expected_payload)
                <= _MAX_JOURNAL_BYTES
        ):
            raise NativeJournalError(
                "Invalid expected journal payload"
            )

        with self.retain_current_record() as record:
            handle, identity, payload = record

            if not hmac.compare_digest(
                payload, expected_payload
            ):
                raise NativeJournalError(
                    "Journal replacement conflict"
                )

            return self.publish(
                new_payload,
                old_handle=handle,
                expected_old_identity=identity,
                old_payload=payload,
            )


    def create_history_record(self, payload):
        self._require_active_lock()

        durable_reinstall_provision = (
            self.receipt.operation == "provision"
            and self.receipt.durable
        )
        if (
            self.receipt.operation not in ("repair", "upgrade")
            and not durable_reinstall_provision
        ):
            raise NativeJournalError(
                "History creation not authorized"
            )
        if durable_reinstall_provision:
            from installer.hybrid_msi_transaction import (
                MsiTransactionError,
                verify_predecessor_uninstalled_for_durable_reinstall,
            )
            try:
                verify_predecessor_uninstalled_for_durable_reinstall(
                    self.configuration
                )
            except MsiTransactionError as exc:
                raise NativeJournalError(
                    "History creation not authorized for active installation"
                ) from exc

        if (
            type(payload) is not bytes
            or not 0 < len(payload) <= _MAX_JOURNAL_BYTES
        ):
            raise NativeJournalError(
                "Invalid history payload"
            )

        from installer.hybrid_journal_record_policy import (
            build_journal_record_plan,
        )

        plan = build_journal_record_plan(
            self.configuration,
            self.receipt.transaction_id,
        )

        target = plan["history"]

        policy = authorize_journal_record(
            self.configuration,
            target,
            authorization_receipt=self.receipt,
        )

        api = self.api
        descriptor = journal_file_descriptor()
        handle = None

        try:
            self._require_active_lock()

            handle, identity = api.create_hybrid_journal_file(
                self.parent_handle,
                self.parent_identity,
                policy["parent_descriptor"],
                PureWindowsPath(target).name,
                descriptor,
                configuration=self.configuration,
                target=target,
                authorization_receipt=self.receipt,
            )

            if self._read_verified(
                handle, target, identity
            ) != b"":
                raise NativeJournalError(
                    "History record is not empty"
                )

            written = api.write_file(handle, payload)

            if (
                type(written) is not int
                or written != len(payload)
            ):
                raise NativeJournalError(
                    "Incomplete history write"
                )

            api.flush_file(handle)

            if not hmac.compare_digest(
                self._read_verified(
                    handle, target, identity
                ),
                payload,
            ):
                raise NativeJournalError(
                    "History readback mismatch"
                )

            self._require_active_lock()

            return {
                "target": target,
                "identity": identity,
                "size": len(payload),
            }

        finally:
            if handle is not None:
                api.close_handle(handle)

    def read_history_record(self):
        self._require_active_lock()

        from installer.hybrid_journal_record_policy import (
            build_journal_record_plan,
        )

        target = build_journal_record_plan(
            self.configuration,
            self.receipt.transaction_id,
        )["history"]

        authorize_journal_record(
            self.configuration,
            target,
            authorization_receipt=self.receipt,
        )

        api = self.api
        handle = None

        try:
            try:
                handle = api.open_handle(
                    target,
                    api.GENERIC_READ
                    | api.READ_CONTROL
                    | api.FILE_READ_ATTRIBUTES,
                    share_mode=api.FILE_SHARE_READ,
                )
            except Exception as exc:
                from provisioning.acl_policy import AclPolicyError

                if (
                    isinstance(exc, AclPolicyError)
                    and exc.winerror in (2, 3)
                ):
                    return None
                raise

            identity = api.identity(handle).get(
                "object_id"
            )

            if not identity:
                raise NativeJournalError(
                    "History identity unavailable"
                )

            payload = self._read_verified(
                handle, target, identity
            )

            if not payload:
                raise NativeJournalError(
                    "Empty history record rejected"
                )

            self._require_active_lock()

            return payload

        finally:
            if handle is not None:
                api.close_handle(handle)
