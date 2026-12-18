"""Durable, transaction-bound recovery state for Hybrid directory bootstrap."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from copy import deepcopy
from pathlib import PureWindowsPath


_MAX_RECOVERY_BYTES = 8 * 1024 * 1024
_MAX_RETRY_ATTEMPTS = 8
_ROLLBACK_VERIFIED_KINDS = frozenset({"restored", "no-side-effects-verified"})
_ID = re.compile(r"[A-Za-z0-9._-]{1,128}")


class BootstrapRecoveryError(RuntimeError):
    pass


def recovery_file_descriptor():
    from installer.hybrid_journal_record_policy import (
        journal_file_descriptor,
    )

    return deepcopy(journal_file_descriptor())


def recovery_record_path(configuration, transaction_id):
    installation_id = configuration.installation_id
    if (
        type(installation_id) is not str
        or not _ID.fullmatch(installation_id)
        or type(transaction_id) is not str
        or not _ID.fullmatch(transaction_id)
    ):
        raise BootstrapRecoveryError("Invalid bootstrap record identity")
    return str(
        PureWindowsPath(configuration.program_data_root)
        / (
            ".vaqyron-bootstrap-" + installation_id + "-"
            + hashlib.sha256(transaction_id.encode("ascii")).hexdigest()
            + ".journal"
        )
    )


def recovery_lock_path(configuration):
    installation_id = configuration.installation_id
    if (
        type(installation_id) is not str
        or not _ID.fullmatch(installation_id)
    ):
        raise BootstrapRecoveryError("Invalid installation identity")
    return str(
        PureWindowsPath(configuration.program_data_root)
        / (".vaqyron-bootstrap-" + installation_id + ".lock")
    )


def _canonical(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")


def _unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise BootstrapRecoveryError(
                "Recovery journal contains duplicate fields"
            )
        result[key] = value
    return result


def _decode_recovery_events(payload):
    if (
        type(payload) is not bytes
        or not payload
        or len(payload) > _MAX_RECOVERY_BYTES
        or not payload.endswith(b"\n")
    ):
        raise BootstrapRecoveryError("Recovery journal is incomplete")

    events = []
    previous = "0" * 64
    for line in payload.splitlines():
        try:
            envelope = json.loads(
                line.decode("ascii"),
                object_pairs_hook=_unique_json_object,
            )
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise BootstrapRecoveryError(
                "Recovery journal encoding is invalid"
            ) from exc
        if (
            type(envelope) is not dict
            or set(envelope) != {"event", "previous", "digest"}
            or type(envelope["event"]) is not dict
            or envelope["previous"] != previous
            or type(envelope["digest"]) is not str
            or re.fullmatch(r"[0-9a-f]{64}", envelope["digest"]) is None
        ):
            raise BootstrapRecoveryError(
                "Recovery journal chain is invalid"
            )
        digest = hashlib.sha256(
            bytes.fromhex(previous) + _canonical(envelope["event"])
        ).hexdigest()
        if envelope["digest"] != digest:
            raise BootstrapRecoveryError(
                "Recovery journal digest mismatch"
            )
        events.append(envelope["event"])
        previous = digest
    return events


def _snapshot_resource_set(configuration, protocol=3):
    from installer.hybrid_native_rollback import (
        _snapshot_resources_for_protocol,
    )

    resources = sorted(
        _snapshot_resources_for_protocol(configuration, protocol),
        key=str.casefold,
    )
    return (
        hashlib.sha256(_canonical(resources)).hexdigest(),
        len(resources),
        set(resources),
    )


def _transaction_lock_owner_proof(intent):
    return _canonical({
        "kind": "vaqyron-transaction-lock-owner",
        "schema": 1,
        "installation_id": intent["installation_id"],
        "transaction_id": intent["transaction_id"],
        "network": intent["network"],
        "payload_sha256": intent["payload_sha256"],
        "signature_sha256": intent["signature_sha256"],
        "nonce": intent["nonce"],
    })


def _validate_transaction_lock_authorization_binding(intent, receipt):
    if any(
        intent[field] != expected
        for field, expected in (
            ("installation_id", receipt.installation_id),
            ("transaction_id", receipt.transaction_id),
            ("network", receipt.network),
            ("payload_sha256", receipt.payload_sha256),
        )
    ):
        raise BootstrapRecoveryError(
            "Transaction lock proof does not match verified authorization"
        )


def _transaction_lock_state(
    events,
    expected_path,
    descriptor_sha256,
    *,
    allow_after_initialization=False,
):
    record = None
    creation_intent = None
    delete_intent = None
    removed = None
    initialized = False
    native_restored = False
    empty_sha256 = hashlib.sha256(b"").hexdigest()

    for event in events[1:]:
        kind = event.get("kind")
        if kind == "transaction-initialized":
            if (
                set(event) not in (
                    {"kind"},
                    {"kind", "snapshot_protocol"},
                )
                or (
                    "snapshot_protocol" in event
                    and (
                        type(event["snapshot_protocol"]) is not int
                        or event["snapshot_protocol"] != 1
                    )
                )
                or initialized
            ):
                raise BootstrapRecoveryError(
                    "Transaction initialization evidence is invalid"
                )
            initialized = True
        elif kind == "native-restored":
            if (
                not initialized
                or native_restored
                or set(event) != {"kind", "digest"}
                or type(event.get("digest")) is not str
                or re.fullmatch(r"[0-9a-f]{64}", event["digest"])
                    is None
            ):
                raise BootstrapRecoveryError(
                    "Native restoration evidence is invalid"
                )
            native_restored = True
        elif kind == "transaction-lock-create-intent":
            required = {
                "kind", "path", "installation_id", "transaction_id",
                "network", "payload_sha256", "signature_sha256",
                "nonce", "owner_proof_sha256",
            }
            if (
                creation_intent is not None
                or record is not None
                or delete_intent is not None
                or removed is not None
                or native_restored
                or initialized and not allow_after_initialization
                or set(event) != required
                or event.get("path") != expected_path
                or event.get("network") != "testnet"
                or type(event.get("installation_id")) is not str
                or _ID.fullmatch(event["installation_id"]) is None
                or type(event.get("transaction_id")) is not str
                or _ID.fullmatch(event["transaction_id"]) is None
                or type(event.get("payload_sha256")) is not str
                or re.fullmatch(r"[0-9a-f]{64}", event["payload_sha256"])
                    is None
                or type(event.get("signature_sha256")) is not str
                or re.fullmatch(
                    r"[0-9a-f]{64}", event["signature_sha256"]
                ) is None
                or type(event.get("nonce")) is not str
                or re.fullmatch(r"[0-9a-f]{64}", event["nonce"]) is None
            ):
                raise BootstrapRecoveryError(
                    "Transaction lock creation intent is invalid"
                )
            header = events[0]
            if any(
                event[field] != header[header_field]
                for field, header_field in (
                    ("installation_id", "installation_id"),
                    ("transaction_id", "transaction_id"),
                    ("network", "network"),
                    ("payload_sha256", "payload_sha256"),
                )
            ):
                raise BootstrapRecoveryError(
                    "Transaction lock creation binding is invalid"
                )
            expected_proof_sha256 = hashlib.sha256(
                _transaction_lock_owner_proof(event)
            ).hexdigest()
            if event["owner_proof_sha256"] != expected_proof_sha256:
                raise BootstrapRecoveryError(
                    "Transaction lock creation proof digest is invalid"
                )
            creation_intent = event
        elif kind == "transaction-lock":
            base_fields = {
                "kind", "path", "identity", "created",
                "descriptor_sha256", "content_sha256",
            }
            proof_field_present = "owner_proof_sha256" in event
            if (
                record is not None
                or initialized and not allow_after_initialization
                or set(event) not in (
                    base_fields,
                    base_fields | {"owner_proof_sha256"},
                )
                or event.get("path") != expected_path
                or type(event.get("created")) is not bool
                or event.get("descriptor_sha256")
                    != descriptor_sha256
                or event.get("content_sha256") != empty_sha256
            ):
                raise BootstrapRecoveryError(
                    "Transaction lock ownership evidence is invalid"
                )
            _identity_from_token(event["identity"])
            proof_sha256 = event.get("owner_proof_sha256")
            if event["created"]:
                if proof_field_present:
                    if (
                        creation_intent is None
                        or type(proof_sha256) is not str
                        or proof_sha256
                            != creation_intent["owner_proof_sha256"]
                    ):
                        raise BootstrapRecoveryError(
                            "Transaction lock owner proof is invalid"
                        )
                elif creation_intent is not None:
                    raise BootstrapRecoveryError(
                        "Transaction lock creation proof is missing"
                    )
            elif (
                creation_intent is not None
                or proof_field_present and proof_sha256 is not None
            ):
                raise BootstrapRecoveryError(
                    "Transaction lock classification conflicts with intent"
                )
            record = event
        elif kind == "transaction-lock-historical":
            required = {
                "kind", "path", "identity", "descriptor_sha256",
                "content_sha256", "owner_proof_sha256",
                "owner_transaction_id", "owner_payload_sha256",
                "previous_transaction_id", "previous_payload_sha256",
                "previous_transaction_sha256", "historical_record_path",
                "historical_record_sha256",
            }
            if (
                record is not None
                or creation_intent is not None
                or delete_intent is not None
                or removed is not None
                or native_restored
                or initialized and not allow_after_initialization
                or set(event) != required
                or event.get("path") != expected_path
                or event.get("descriptor_sha256") != descriptor_sha256
                or event.get("content_sha256") != empty_sha256
                or type(event.get("owner_transaction_id")) is not str
                or _ID.fullmatch(event["owner_transaction_id"]) is None
                or type(event.get("previous_transaction_id")) is not str
                or _ID.fullmatch(event["previous_transaction_id"]) is None
                or event["previous_transaction_id"] == events[0].get(
                    "transaction_id"
                )
                or any(
                    type(event.get(field)) is not str
                    or re.fullmatch(r"[0-9a-f]{64}", event[field])
                        is None
                    for field in (
                        "owner_proof_sha256",
                        "owner_payload_sha256",
                        "previous_payload_sha256",
                        "previous_transaction_sha256",
                        "historical_record_sha256",
                    )
                )
                or type(event.get("historical_record_path")) is not str
                or not event["historical_record_path"]
            ):
                raise BootstrapRecoveryError(
                    "Historical transaction lock evidence is invalid"
                )
            _identity_from_token(event["identity"])
            record = {
                **event,
                "created": False,
                "historical": True,
            }
        elif kind == "transaction-lock-delete-intent":
            if (
                record is None
                or not record["created"]
                or delete_intent is not None
                or removed is not None
                or set(event) != {
                    "kind", "path", "identity",
                    "descriptor_sha256", "content_sha256",
                }
                or any(
                    event.get(field) != record.get(field)
                    for field in (
                        "path", "identity", "descriptor_sha256",
                        "content_sha256",
                    )
                )
                or initialized and not native_restored
            ):
                raise BootstrapRecoveryError(
                    "Transaction lock deletion intent is invalid"
                )
            delete_intent = event
        elif kind == "transaction-lock-removed":
            if (
                delete_intent is None
                or removed is not None
                or set(event) != {"kind", "path", "identity"}
                or event.get("path") != record["path"]
                or event.get("identity") != record["identity"]
            ):
                raise BootstrapRecoveryError(
                    "Transaction lock removal evidence is invalid"
                )
            removed = event

    return {
        "record": record,
        "creation_intent": creation_intent,
        "delete_intent": delete_intent,
        "removed": removed,
        "terminal": events[-1].get("kind") in {"committed", "restored"},
    }


def _object_id(identity):
    value = identity.get("object_id") if type(identity) is dict else None
    if (
        type(value) is not tuple
        or len(value) != 2
        or type(value[0]) is not int
        or type(value[1]) is not str
        or not value[1]
    ):
        raise BootstrapRecoveryError("Native directory identity is invalid")
    return f"{value[0]}:{value[1]}"


def _verify_binding(configuration, receipt):
    from installer.hybrid_journal_bootstrap import build_journal_paths
    from installer.hybrid_msi_transaction import (
        VerifiedMsiAuthorizationReceipt,
        require_verified_directory_scope,
    )

    if type(receipt) is not VerifiedMsiAuthorizationReceipt:
        raise BootstrapRecoveryError("Verified authorization is required")
    paths = build_journal_paths(configuration)
    if (
        receipt.network != paths.network
        or receipt.installation_id != paths.installation_id
        or not _ID.fullmatch(receipt.transaction_id)
        or not re.fullmatch(r"[0-9a-f]{64}", receipt.payload_sha256)
        or receipt.operation not in {
            "provision", "repair", "upgrade", "rollback",
        }
    ):
        raise BootstrapRecoveryError("Recovery authorization binding mismatch")
    require_verified_directory_scope(
        receipt,
        network=paths.network,
        program_files_root=configuration.program_files_root,
        program_data_root=configuration.program_data_root,
        target=str(paths.directory),
        operation="journal",
    )
    return paths


class BootstrapRecoveryJournal:
    """Append-only recovery evidence held open with native exclusive sharing."""

    def __init__(
        self, configuration, *, api, authorization_receipt,
        handle, identity, parent_handle, parent_identity,
    ):
        self.configuration = configuration
        self.api = api
        self.receipt = authorization_receipt
        self.paths = _verify_binding(configuration, authorization_receipt)
        self.path = recovery_record_path(
            configuration, authorization_receipt.transaction_id
        )
        self.handle = handle
        self.identity = identity
        self.lock_handle = None
        self.lock_identity = None
        self.parent_handle = parent_handle
        self.parent_identity = parent_identity
        self.descriptor = recovery_file_descriptor()
        from installer.hybrid_directory_plan import (
            build_complete_directory_plan,
        )
        self.directory_descriptors = {
            path: descriptor
            for _, path, descriptor in build_complete_directory_plan(
                configuration.network.name,
                configuration.program_files_root,
                configuration.program_data_root,
            )
        }
        self._closed = False

    @classmethod
    def create(cls, configuration, *, api, authorization_receipt):
        from installer.hybrid_native_directory import (
            open_parent_directory_handle,
        )

        paths = _verify_binding(configuration, authorization_receipt)
        record_path = recovery_record_path(
            configuration, authorization_receipt.transaction_id
        )
        parent_path = str(PureWindowsPath(record_path).parent)
        access = (
            api.GENERIC_READ
            | api.GENERIC_WRITE
            | api.READ_CONTROL
            | api.FILE_READ_ATTRIBUTES
        )
        parent = None
        handle = None
        lock_handle = None
        try:
            parent = open_parent_directory_handle(
                api, parent_path, access
            )
            api.verify_exact_handle_path(parent, parent_path)
            parent_identity = api.identity(parent)
            if (
                parent_identity.get("is_disk") is not True
                or parent_identity.get("is_directory") is not True
                or parent_identity.get("is_reparse") is not False
                or parent_identity.get("delete_pending") is not False
                or parent_identity.get("hard_link_count") != 1
                or not parent_identity.get("object_id")
            ):
                raise BootstrapRecoveryError(
                    "Recovery persistence parent is unsafe"
                )
            lock_path = recovery_lock_path(configuration)
            try:
                lock_handle = api.open_handle(
                    lock_path, access, share_mode=api.FILE_SHARE_NONE
                )
            except Exception as exc:
                if getattr(exc, "winerror", None) not in (2, 3):
                    raise
                try:
                    lock_handle, _ = api.create_hybrid_bootstrap_file(
                        parent,
                        expected_parent_path=parent_path,
                        expected_parent_identity=parent_identity,
                        configuration=configuration,
                        authorization_receipt=authorization_receipt,
                        target=lock_path,
                        descriptor=recovery_file_descriptor(),
                    )
                except FileExistsError:
                    lock_handle = api.open_handle(
                        lock_path,
                        access,
                        share_mode=api.FILE_SHARE_NONE,
                    )
            api.verify_exact_handle_path(lock_handle, lock_path)
            lock_identity = api.identity(lock_handle)
            if (
                lock_identity.get("is_disk") is not True
                or lock_identity.get("is_directory") is not False
                or lock_identity.get("is_reparse") is not False
                or lock_identity.get("delete_pending") is not False
                or lock_identity.get("hard_link_count") != 1
                or api.descriptor(lock_handle)
                    != recovery_file_descriptor()
            ):
                raise BootstrapRecoveryError(
                    "Bootstrap exclusive lock identity or ACL mismatch"
                )
            try:
                handle, identity = api.create_hybrid_bootstrap_file(
                    parent,
                    expected_parent_path=parent_path,
                    expected_parent_identity=parent_identity,
                    configuration=configuration,
                    authorization_receipt=authorization_receipt,
                    target=record_path,
                    descriptor=recovery_file_descriptor(),
                )
            except FileExistsError:
                api.close_handle(lock_handle)
                lock_handle = None
                api.close_handle(parent)
                parent = None
                return cls._open_for_verified_retry(
                    configuration,
                    api=api,
                    authorization_receipt=authorization_receipt,
                )
            journal = cls(
                configuration,
                api=api,
                authorization_receipt=authorization_receipt,
                handle=handle,
                identity=identity,
                parent_handle=parent,
                parent_identity=parent_identity,
            )
            journal.lock_handle = lock_handle
            journal.lock_identity = lock_identity["object_id"]
            handle = None
            lock_handle = None
            parent = None
            try:
                journal._append({
                    "kind": "header",
                    "schema": 1,
                    "installation_id": configuration.installation_id,
                    "transaction_id": authorization_receipt.transaction_id,
                    "network": configuration.network.name,
                    "payload_sha256": authorization_receipt.payload_sha256,
                    "canonical_target": str(paths.directory),
                    "program_files_root": configuration.program_files_root,
                    "program_data_root": configuration.program_data_root,
                    "record_path": record_path,
                    "record_identity": _object_id(
                        {"object_id": identity}
                    ),
                    "lock_identity": _object_id(
                        {"object_id": lock_identity["object_id"]}
                    ),
                    "parent_identity": _object_id(parent_identity),
                    "targets": [
                        [
                            path,
                            hashlib.sha256(
                                _canonical(descriptor)
                            ).hexdigest(),
                        ]
                        for path, descriptor
                        in sorted(
                            journal.directory_descriptors.items(),
                            key=lambda item: item[0].casefold(),
                        )
                    ],
                })
                return journal
            except Exception:
                journal.close()
                raise
        except Exception:
            if handle is not None:
                api.close_handle(handle)
            if lock_handle is not None:
                api.close_handle(lock_handle)
            if parent is not None:
                api.close_handle(parent)
            raise

    @classmethod
    def _open_for_verified_retry(
        cls, configuration, *, api, authorization_receipt,
    ):
        if authorization_receipt.operation not in {
            "provision", "repair", "upgrade",
        }:
            raise BootstrapRecoveryError(
                "Retry recovery is only permitted for install operations"
            )
        journal = cls.open_existing(
            configuration,
            api=api,
            authorization_receipt=authorization_receipt,
        )
        try:
            all_events = journal._all_events()
            if any(
                event.get("kind") in {"committed", "provisioning-complete"}
                for event in all_events
            ):
                raise BootstrapRecoveryError(
                    "Committed transaction cannot be retried"
                )
            retry_count = sum(
                1 for event in all_events
                if event.get("kind") == "retry-started"
            )
            next_attempt = retry_count + 2
            if next_attempt > _MAX_RETRY_ATTEMPTS:
                raise BootstrapRecoveryError(
                    "Maximum verified retry attempts exceeded"
                )
            active_events = journal._events()
            if (
                len(active_events) < 2
                or active_events[-1].get("kind")
                    not in _ROLLBACK_VERIFIED_KINDS
            ):
                raise BootstrapRecoveryError(
                    "Prior installation attempt did not complete verified rollback"
                )
            outcome = journal.recover_directories()
            if outcome not in {"RESTORED", "NO-SIDE-EFFECTS"}:
                raise BootstrapRecoveryError(
                    "Prior rollback postconditions are not verified for retry"
                )
            journal._append(
                {"kind": "retry-started", "attempt": next_attempt},
                _allow_retry_transition=True,
            )
            return journal
        except Exception:
            journal.close()
            raise

    @classmethod
    def open_existing(cls, configuration, *, api, authorization_receipt):
        from installer.hybrid_native_directory import (
            open_parent_directory_handle,
        )

        paths = _verify_binding(configuration, authorization_receipt)
        target = recovery_record_path(
            configuration, authorization_receipt.transaction_id
        )
        parent_path = str(PureWindowsPath(target).parent)
        access = (
            api.GENERIC_READ
            | api.GENERIC_WRITE
            | api.READ_CONTROL
            | api.FILE_READ_ATTRIBUTES
        )
        parent = open_parent_directory_handle(
            api, parent_path, access
        )
        handle = None
        lock_handle = None
        journal = None
        try:
            api.verify_exact_handle_path(parent, parent_path)
            parent_identity = api.identity(parent)
            if (
                parent_identity.get("is_disk") is not True
                or parent_identity.get("is_directory") is not True
                or parent_identity.get("is_reparse") is not False
                or parent_identity.get("delete_pending") is not False
                or parent_identity.get("hard_link_count") != 1
                or not parent_identity.get("object_id")
            ):
                raise BootstrapRecoveryError(
                    "Recovery persistence parent is unsafe"
                )
            lock_handle = api.open_handle(
                recovery_lock_path(configuration),
                access,
                share_mode=api.FILE_SHARE_NONE,
            )
            api.verify_exact_handle_path(
                lock_handle, recovery_lock_path(configuration)
            )
            lock_identity = api.identity(lock_handle)
            if (
                lock_identity.get("is_disk") is not True
                or lock_identity.get("is_directory") is not False
                or lock_identity.get("is_reparse") is not False
                or lock_identity.get("delete_pending") is not False
                or lock_identity.get("hard_link_count") != 1
                or api.descriptor(lock_handle)
                    != recovery_file_descriptor()
            ):
                raise BootstrapRecoveryError(
                    "Bootstrap exclusive lock identity or ACL mismatch"
                )
            handle = api.open_handle(
                target, access, share_mode=api.FILE_SHARE_NONE
            )
            api.verify_exact_handle_path(handle, target)
            identity = api.identity(handle)
            descriptor = recovery_file_descriptor()
            if (
                identity.get("is_disk") is not True
                or identity.get("is_directory") is not False
                or identity.get("is_reparse") is not False
                or identity.get("delete_pending") is not False
                or identity.get("hard_link_count") != 1
                or not identity.get("object_id")
                or api.descriptor(handle) != descriptor
            ):
                raise BootstrapRecoveryError(
                    "Recovery persistence identity or ACL mismatch"
                )
            journal = cls(
                configuration,
                api=api,
                authorization_receipt=authorization_receipt,
                handle=handle,
                identity=identity["object_id"],
                parent_handle=parent,
                parent_identity=parent_identity,
            )
            journal.lock_handle = lock_handle
            journal.lock_identity = lock_identity["object_id"]
            handle = None
            lock_handle = None
            parent = None
            journal._events()
            return journal
        except Exception:
            if journal is not None:
                journal.close()
            else:
                if handle is not None:
                    api.close_handle(handle)
                if lock_handle is not None:
                    api.close_handle(lock_handle)
                if parent is not None:
                    api.close_handle(parent)
            raise

    @classmethod
    def open_optional(cls, configuration, *, api, authorization_receipt):
        from provisioning.acl_policy import AclPolicyError

        try:
            return cls.open_existing(
                configuration,
                api=api,
                authorization_receipt=authorization_receipt,
            )
        except AclPolicyError as exc:
            if getattr(exc, "winerror", None) in (2, 3):
                return None
            raise

    def _require_open(self):
        if self._closed:
            raise BootstrapRecoveryError("Recovery journal is closed")
        self.api.verify_exact_handle_path(self.handle, self.path)
        self.api.verify_exact_handle_path(
            self.parent_handle,
            str(PureWindowsPath(self.path).parent),
        )
        self.api.verify_exact_handle_path(
            self.lock_handle,
            recovery_lock_path(self.configuration),
        )
        current_parent = self.api.identity(self.parent_handle)
        if (
            current_parent != self.parent_identity
            or self.api.identity(self.handle).get("object_id")
                != self.identity
            or self.api.descriptor(self.handle) != self.descriptor
            or self.api.identity(self.lock_handle).get("object_id")
                != self.lock_identity
            or self.api.descriptor(self.lock_handle) != self.descriptor
        ):
            raise BootstrapRecoveryError(
                "Recovery journal native identity changed"
            )

    def _all_events(self):
        self._require_open()
        payload = self.api.read_file(self.handle)
        if (
            type(payload) is not bytes
            or not payload
            or len(payload) > _MAX_RECOVERY_BYTES
            or not payload.endswith(b"\n")
        ):
            raise BootstrapRecoveryError("Recovery journal is incomplete")
        events = []
        previous = "0" * 64
        expected_retry_attempt = 2
        seen_committed = False
        for index, line in enumerate(payload.splitlines()):
            try:
                envelope = json.loads(
                    line.decode("ascii"),
                    object_pairs_hook=_unique_json_object,
                )
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise BootstrapRecoveryError(
                    "Recovery journal encoding is invalid"
                ) from exc
            if (
                type(envelope) is not dict
                or set(envelope) != {"event", "previous", "digest"}
                or type(envelope["event"]) is not dict
                or envelope["previous"] != previous
            ):
                raise BootstrapRecoveryError(
                    "Recovery journal chain is invalid"
                )
            digest = hashlib.sha256(
                bytes.fromhex(previous) + _canonical(envelope["event"])
            ).hexdigest()
            if envelope["digest"] != digest:
                raise BootstrapRecoveryError(
                    "Recovery journal digest mismatch"
                )
            event = envelope["event"]
            if index == 0:
                if (
                    set(event) != {
                        "kind", "schema", "installation_id",
                        "transaction_id", "network", "payload_sha256",
                        "canonical_target", "program_files_root",
                        "program_data_root", "record_path",
                        "record_identity", "lock_identity",
                        "parent_identity", "targets",
                    }
                    or event["kind"] != "header"
                    or event["schema"] != 1
                    or event["installation_id"]
                        != self.configuration.installation_id
                    or event["transaction_id"]
                        != self.receipt.transaction_id
                    or event["network"] != self.configuration.network.name
                    or event["payload_sha256"] != self.receipt.payload_sha256
                    or event["record_path"] != self.path
                    or event["canonical_target"]
                        != str(self.paths.directory)
                    or event["program_files_root"]
                        != self.configuration.program_files_root
                    or event["program_data_root"]
                        != self.configuration.program_data_root
                    or event["record_identity"] != _object_id(
                        {"object_id": self.identity}
                    )
                    or event["lock_identity"] != _object_id(
                        {
                            "object_id": self.api.identity(
                                self.lock_handle
                            ).get("object_id")
                        }
                    )
                    or event["parent_identity"]
                        != _object_id(self.parent_identity)
                    or event["targets"] != [
                        [
                            path,
                            hashlib.sha256(
                                _canonical(descriptor)
                            ).hexdigest(),
                        ]
                        for path, descriptor
                        in sorted(
                            self.directory_descriptors.items(),
                            key=lambda item: item[0].casefold(),
                        )
                    ]
                ):
                    raise BootstrapRecoveryError(
                        "Recovery journal authorization binding mismatch"
                    )
            else:
                kind = event.get("kind")
                if seen_committed:
                    raise BootstrapRecoveryError(
                        "Recovery journal contains events after commit"
                    )
                if kind in {"committed", "provisioning-complete"}:
                    seen_committed = True
                elif kind == "retry-started":
                    if (
                        set(event) != {"kind", "attempt"}
                        or type(event.get("attempt")) is not int
                        or event["attempt"] != expected_retry_attempt
                        or event["attempt"] > _MAX_RETRY_ATTEMPTS
                        or events[-1].get("kind")
                            not in _ROLLBACK_VERIFIED_KINDS
                    ):
                        raise BootstrapRecoveryError(
                            "Recovery journal retry boundary is invalid"
                        )
                    expected_retry_attempt += 1
            events.append(event)
            previous = digest
        return events

    def _events(self):
        all_events = self._all_events()
        last_retry = None
        for index, event in enumerate(all_events):
            if event.get("kind") == "retry-started":
                last_retry = index
        events = (
            all_events
            if last_retry is None
            else [all_events[0]] + all_events[last_retry + 1:]
        )
        from installer.hybrid_journal_bootstrap import (
            build_journal_paths,
        )
        from installer.hybrid_journal_record_policy import (
            journal_file_descriptor,
        )
        lock_state = _transaction_lock_state(
            events,
            str(build_journal_paths(self.configuration).lock),
            hashlib.sha256(
                _canonical(journal_file_descriptor())
            ).hexdigest(),
            allow_after_initialization=(
                getattr(self.receipt, "operation", None) == "rollback"
                or (
                    len(events) >= 2
                    and events[-1].get("kind") in _ROLLBACK_VERIFIED_KINDS
                )
            ),
        )
        intent = lock_state["creation_intent"]
        if intent is not None:
            _validate_transaction_lock_authorization_binding(
                intent, self.receipt
            )
        self._validate_resource_snapshot_events(events)
        self.rollback_archive(events)
        self.created_file_records(events)
        self.rollback_file_stages(events)
        self.local_key_lifecycle(events)
        return events

    def _validate_resource_snapshot_events(self, events):
        initialized = [
            (index, event)
            for index, event in enumerate(events)
            if event.get("kind") == "transaction-initialized"
        ]
        phase_kinds = {
            "resource-snapshots-started",
            "resource-snapshots-sealed",
            "provisioning-mutations-started",
        }
        phase_events = [
            (index, event)
            for index, event in enumerate(events)
            if event.get("kind") in phase_kinds
        ]
        if not initialized:
            if phase_events:
                raise BootstrapRecoveryError(
                    "Resource snapshot phase lacks transaction initialization"
                )
            return {
                "protocol": None,
                "started": None,
                "sealed": None,
                "mutations_started": None,
            }
        if len(initialized) != 1:
            raise BootstrapRecoveryError(
                "Transaction initialization evidence is duplicated"
            )
        initialized_index, initialized_event = initialized[0]
        protocol = initialized_event.get("snapshot_protocol")
        if protocol is None:
            if phase_events:
                raise BootstrapRecoveryError(
                    "Legacy transaction contains unbound snapshot phase evidence"
                )
            return {
                "protocol": None,
                "started": None,
                "sealed": None,
                "mutations_started": None,
            }
        if (
            set(initialized_event) != {"kind", "snapshot_protocol"}
            or type(protocol) is not int
            or protocol != 1
        ):
            raise BootstrapRecoveryError(
                "Resource snapshot protocol is invalid"
            )

        from installer.hybrid_native_rollback import (
            _snapshot_resources_for_protocol,
        )
        expected_sets = {}
        for resource_protocol in (2, 3):
            resources = sorted(
                _snapshot_resources_for_protocol(
                    self.configuration,
                    resource_protocol,
                ),
                key=str.casefold,
            )
            expected_sets[
                hashlib.sha256(_canonical(resources)).hexdigest()
            ] = len(resources)
        grouped = {
            kind: [
                (index, event)
                for index, event in phase_events
                if event.get("kind") == kind
            ]
            for kind in phase_kinds
        }
        if any(len(grouped[kind]) > 1 for kind in phase_kinds):
            raise BootstrapRecoveryError(
                "Resource snapshot phase evidence is duplicated"
            )
        started = grouped["resource-snapshots-started"]
        sealed = grouped["resource-snapshots-sealed"]
        mutations_started = grouped["provisioning-mutations-started"]
        if started:
            index, event = started[0]
            if (
                index <= initialized_index
                or set(event) != {
                    "kind", "snapshot_set_sha256", "resource_count",
                }
                or event["snapshot_set_sha256"] not in expected_sets
                or type(event["resource_count"]) is not int
                or event["resource_count"]
                    != expected_sets[event["snapshot_set_sha256"]]
            ):
                raise BootstrapRecoveryError(
                    "Resource snapshot start binding is invalid"
                )
        if sealed:
            index, event = sealed[0]
            if (
                not started
                or index <= started[0][0]
                or set(event) != {
                    "kind", "snapshot_set_sha256",
                    "resource_history_sha256",
                }
                or event["snapshot_set_sha256"]
                    != started[0][1]["snapshot_set_sha256"]
                or type(event["resource_history_sha256"]) is not str
                or re.fullmatch(
                    r"[0-9a-f]{64}",
                    event["resource_history_sha256"],
                ) is None
            ):
                raise BootstrapRecoveryError(
                    "Resource snapshot seal binding is invalid"
                )
        if mutations_started:
            index, event = mutations_started[0]
            if (
                not sealed
                or index <= sealed[0][0]
                or set(event) != {
                    "kind", "snapshot_set_sha256",
                    "resource_history_sha256",
                }
                or event["snapshot_set_sha256"]
                    != sealed[0][1]["snapshot_set_sha256"]
                or event["resource_history_sha256"]
                    != sealed[0][1]["resource_history_sha256"]
            ):
                raise BootstrapRecoveryError(
                    "Provisioning mutation phase lacks complete snapshots"
                )
        return {
            "protocol": protocol,
            "started": started[0][1] if started else None,
            "sealed": sealed[0][1] if sealed else None,
            "mutations_started": (
                mutations_started[0][1] if mutations_started else None
            ),
        }

    def verify_snapshot_recovery_state(
        self, history, *, staging_present=False,
    ):
        if self.receipt.operation != "rollback":
            raise BootstrapRecoveryError(
                "Verified rollback authorization is required"
            )
        return self._verify_snapshot_phase(self._events(), history, staging_present)

    def verify_maintenance_snapshot_state(self, history, *, staging_present):
        _verify_binding(self.configuration, self.receipt)
        if self.receipt.operation not in {"repair", "upgrade"} and not (
            self.receipt.operation == "provision" and self.receipt.durable
        ):
            raise BootstrapRecoveryError("Verified maintenance authorization is required")
        if type(history) is not dict or history.get("snapshot_protocol") != 4:
            raise BootstrapRecoveryError("Sealed maintenance resource history is required")
        events = self._events()
        if any(event["kind"] in {
            "provisioning-complete", "native-restored", "committed", "restored",
        } for event in events):
            raise BootstrapRecoveryError("Maintenance snapshot phase is already closed")
        state, proof = self._verify_snapshot_phase(events, history, staging_present)
        if state != "mutations-started":
            raise BootstrapRecoveryError("Maintenance mutations have not been authenticated")
        return state, proof

    def _verify_snapshot_phase(self, events, history, staging_present):
        if staging_present:
            raise BootstrapRecoveryError(
                "Unpublished resource history prevents recovery"
            )
        phase = self._validate_resource_snapshot_events(events)
        from installer.hybrid_native_rollback import (
            _snapshot_resources_for_protocol,
        )
        resource_protocol = (
            history.get("snapshot_protocol", 1)
            if type(history) is dict
            else 1
        )
        if (
            resource_protocol == 1
            and phase["started"] is not None
            and phase["started"]["snapshot_set_sha256"]
                == _snapshot_resource_set(self.configuration, 3)[0]
        ):
            resource_protocol = 3
        elif (
            resource_protocol == 1
            and type(history) is dict
            and type(history.get("resources")) is dict
            and str(
                self.configuration.storage.config_root
                / "pinned-msi-public-key.json"
            ) in history["resources"]
        ):
            resource_protocol = 3
        if (
            type(resource_protocol) is not int
            or resource_protocol not in {1, 2, 3, 4}
        ):
            resource_protocol = 3
        expected_resources = _snapshot_resources_for_protocol(
            self.configuration,
            resource_protocol,
        )
        expected_set_sha256 = _snapshot_resource_set(
            self.configuration,
            resource_protocol,
        )[0]
        if (
            phase["started"] is not None
            and phase["started"]["snapshot_set_sha256"]
                != expected_set_sha256
        ):
            raise BootstrapRecoveryError(
                "Resource history protocol does not match snapshot phase"
            )
        if phase["protocol"] is None:
            if (
                type(history) is dict
                and set(history) == {
                    "transaction_id", "resources", "snapshots_complete",
                }
                and history.get("snapshots_complete") is True
                and history.get("transaction_id")
                    == self.receipt.transaction_id
                and set(history.get("resources", {}))
                    == expected_resources
            ):
                state = "legacy-complete"
            else:
                raise BootstrapRecoveryError(
                    "Incomplete snapshots lack authenticated phase evidence"
                )
        else:
            if history is None:
                if phase["sealed"] is not None:
                    raise BootstrapRecoveryError(
                        "Sealed resource history is missing"
                    )
                if phase["mutations_started"] is not None:
                    raise BootstrapRecoveryError(
                        "Provisioning mutations lack resource history"
                    )
                state = "no-mutations"
            else:
                base_fields = {
                    "transaction_id", "resources", "snapshots_complete",
                }
                fields = set(history) if type(history) is dict else set()
                protocol = (
                    history.get("snapshot_protocol", 1)
                    if type(history) is dict
                    else 0
                )
                if (
                    type(history) is not dict
                    or frozenset(fields) not in {
                        frozenset(base_fields),
                        frozenset(base_fields | {"snapshot_protocol"}),
                        frozenset(base_fields | {
                            "snapshot_protocol",
                            "payload_security_snapshot",
                        }),
                    }
                    or type(protocol) is not int
                    or protocol not in {1, 2, 3, 4}
                    or protocol == 1 and fields != base_fields
                    or protocol in {2, 3, 4} and "snapshot_protocol" not in fields
                    or history["transaction_id"]
                        != self.receipt.transaction_id
                    or type(history["resources"]) is not dict
                    or type(history["snapshots_complete"]) is not bool
                    or protocol in {2, 3, 4}
                    and history["snapshots_complete"] is True
                    and "payload_security_snapshot" not in history
                    or "payload_security_snapshot" in history
                    and (
                        protocol not in {2, 3, 4}
                        or type(history["payload_security_snapshot"])
                            is not dict
                    )
                    or set(history["resources"]).difference(
                        expected_resources
                    )
                ):
                    raise BootstrapRecoveryError(
                        "Resource history is not bound to this transaction"
                    )
                if phase["started"] is None:
                    raise BootstrapRecoveryError(
                        "Resource history lacks a durable snapshot start"
                    )
                if phase["sealed"] is None:
                    if phase["mutations_started"] is not None:
                        raise BootstrapRecoveryError(
                            "Incomplete snapshots conflict with provisioning phase"
                        )
                    if history["snapshots_complete"]:
                        if set(history["resources"]) != expected_resources:
                            raise BootstrapRecoveryError(
                                "Complete snapshot set is not canonical"
                            )
                        state = "complete-no-mutations"
                    else:
                        state = "partial-no-mutations"
                else:
                    history_sha256 = hashlib.sha256(
                        _canonical(history)
                    ).hexdigest()
                    if (
                        history["snapshots_complete"] is not True
                        or set(history["resources"]) != expected_resources
                        or protocol in {2, 3, 4}
                        and "payload_security_snapshot" not in history
                        or history_sha256
                            != phase["sealed"]["resource_history_sha256"]
                    ):
                        raise BootstrapRecoveryError(
                            "Sealed resource history binding is invalid"
                        )
                    state = (
                        "mutations-started"
                        if phase["mutations_started"] is not None
                        else "snapshots-sealed"
                    )
        phase_events = [
            event
            for event in events
            if event.get("kind") in {
                "header",
                "transaction-initialized",
                "resource-snapshots-started",
                "resource-snapshots-sealed",
                "provisioning-mutations-started",
            }
        ]
        phase_digest = hashlib.sha256(
            _canonical(phase_events)
        ).hexdigest()
        history_sha256 = (
            hashlib.sha256(_canonical(history)).hexdigest()
            if history is not None
            else None
        )
        proof_sha256 = hashlib.sha256(_canonical({
            "transaction_id": self.receipt.transaction_id,
            "snapshot_set_sha256": expected_set_sha256,
            "snapshot_phase_sha256": phase_digest,
            "history_sha256": history_sha256,
            "state": state,
        })).hexdigest()
        return state, proof_sha256

    def _transaction_lock_state(self, events=None):
        from installer.hybrid_journal_bootstrap import (
            build_journal_paths,
        )
        from installer.hybrid_journal_record_policy import (
            journal_file_descriptor,
        )

        if events is None:
            events = self._events()
        return _transaction_lock_state(
            events,
            str(build_journal_paths(self.configuration).lock),
            hashlib.sha256(
                _canonical(journal_file_descriptor())
            ).hexdigest(),
            allow_after_initialization=(
                getattr(self.receipt, "operation", None) == "rollback"
            ),
        )

    def _read_native_evidence_file(
        self, target, descriptor, *, max_bytes, optional=False,
        journal_record=True, historical_history_tx=None,
    ):
        from provisioning.acl_policy import AclPolicyError
        from installer.hybrid_journal_record_policy import (
            authorize_historical_journal_history,
            authorize_journal_record,
        )

        if historical_history_tx is not None:
            if journal_record:
                raise BootstrapRecoveryError(
                    "Conflicting journal record authorization mode"
                )
            authorize_historical_journal_history(
                self.configuration,
                target,
                historical_history_tx,
                authorization_receipt=self.receipt,
            )
        elif journal_record:
            authorize_journal_record(
                self.configuration,
                target,
                authorization_receipt=self.receipt,
            )

        api = self.api
        access = (
            api.GENERIC_READ
            | api.READ_CONTROL
            | api.FILE_READ_ATTRIBUTES
            | api.FILE_READ_EA
        )
        try:
            handle = api.open_handle(
                target,
                access,
                share_mode=api.FILE_SHARE_READ,
            )
        except FileNotFoundError:
            if optional:
                return None
            raise BootstrapRecoveryError(
                "Protected historical evidence is missing"
            )
        except AclPolicyError as exc:
            if optional and getattr(exc, "winerror", None) in (2, 3):
                return None
            if getattr(exc, "winerror", None) in (2, 3):
                raise BootstrapRecoveryError(
                    "Protected historical evidence is missing"
                ) from exc
            raise

        try:
            api.verify_exact_handle_path(handle, target)
            identity = api.identity(handle)
            if (
                identity.get("is_disk") is not True
                or identity.get("is_directory") is not False
                or identity.get("is_reparse") is not False
                or identity.get("delete_pending") is not False
                or identity.get("hard_link_count") != 1
                or not identity.get("object_id")
                or api.descriptor(handle) != descriptor
            ):
                raise BootstrapRecoveryError(
                    "Protected historical evidence identity or ACL is invalid"
                )
            size = api.file_size(handle)
            if type(size) is not int or not 0 <= size <= max_bytes:
                raise BootstrapRecoveryError(
                    "Protected historical evidence size is invalid"
                )
            payload = api.read_file(handle)
            if type(payload) is not bytes or len(payload) != size:
                raise BootstrapRecoveryError(
                    "Protected historical evidence readback is invalid"
                )
            if (
                api.identity(handle) != identity
                or api.descriptor(handle) != descriptor
                or api.file_size(handle) != size
            ):
                raise BootstrapRecoveryError(
                    "Protected historical evidence changed during verification"
                )
            api.verify_exact_handle_path(handle, target)
            return payload, identity
        finally:
            api.close_handle(handle)

    @staticmethod
    def _parse_canonical_object(payload, description):
        try:
            document = json.loads(
                payload.decode("ascii"),
                object_pairs_hook=_unique_json_object,
            )
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise BootstrapRecoveryError(
                description + " encoding is invalid"
            ) from exc
        if (
            type(document) is not dict
            or _canonical(document) != payload
        ):
            raise BootstrapRecoveryError(
                description + " format is invalid"
            )
        return document

    def _verify_transaction_journal_directory(self):
        from installer.hybrid_journal_bootstrap import (
            build_journal_paths,
            verify_journal_directory,
        )

        paths = build_journal_paths(self.configuration)
        handle = self.api.open_handle(
            str(paths.directory),
            self.api.GENERIC_READ
            | self.api.READ_CONTROL
            | self.api.FILE_READ_ATTRIBUTES,
            share_mode=self.api.FILE_SHARE_READ_WRITE,
        )
        try:
            return verify_journal_directory(
                self.api,
                handle,
                paths,
                self.configuration,
            )
        finally:
            self.api.close_handle(handle)

    def _read_previous_committed_transaction(self, *, recorded_provenance=None):
        from installer.hybrid_journal_record_policy import (
            build_journal_record_plan,
            journal_file_descriptor,
        )

        if self.receipt.operation not in {"repair", "upgrade", "rollback"} and not (
            self.receipt.operation == "provision" and self.receipt.durable
        ):
            raise BootstrapRecoveryError(
                "Authenticated maintenance authorization is required"
            )
        plan = build_journal_record_plan(
            self.configuration,
            self.receipt.transaction_id,
        )
        descriptor = journal_file_descriptor()
        history_result = self._read_native_evidence_file(
            plan["history"],
            descriptor,
            max_bytes=65536,
            optional=True,
        )
        transaction_result = self._read_native_evidence_file(
            plan["journal"],
            descriptor,
            max_bytes=65536,
        )
        current = self._parse_canonical_object(
            transaction_result[0],
            "Protected transaction record",
        )
        transaction_fields = {
            "transaction_id", "installation_id", "network",
            "payload_sha256", "state",
        }

        def validate_transaction(document):
            if (
                type(document) is not dict
                or set(document) != transaction_fields
                or type(document.get("transaction_id")) is not str
                or _ID.fullmatch(document["transaction_id"]) is None
                or document.get("installation_id")
                    != self.configuration.installation_id
                or document.get("network") != "testnet"
                or type(document.get("payload_sha256")) is not str
                or re.fullmatch(
                    r"[0-9a-f]{64}", document["payload_sha256"]
                ) is None
                or document.get("state") not in {
                    "committed", "interrupted", "rolled_back",
                }
            ):
                raise BootstrapRecoveryError(
                    "Protected transaction binding is invalid"
                )
            return document

        validate_transaction(current)
        if history_result is None:
            rollback_pre_init_ok = (
                self.receipt.operation == "rollback"
                and self.verify_uninitialized_recovery_state()
                and (
                    recorded_provenance is not None
                    or self._transaction_lock_state()["record"] is None
                )
            )
            if (
                (self.receipt.operation == "rollback" and not rollback_pre_init_ok)
                or current["state"] != "committed"
                or current["transaction_id"] == self.receipt.transaction_id
            ):
                raise BootstrapRecoveryError(
                    "Committed maintenance predecessor is unavailable"
                )
            return current, hashlib.sha256(transaction_result[0]).hexdigest()

        history = self._parse_canonical_object(
            history_result[0],
            "Protected maintenance history",
        )
        if (
            set(history) != {
                "operation", "next_transaction_id",
                "next_payload_sha256", "previous",
            }
            or history.get("operation") not in {"repair", "upgrade"}
            or self.receipt.operation in {"repair", "upgrade"}
            and history["operation"] != self.receipt.operation
            or history.get("next_transaction_id")
                != self.receipt.transaction_id
            or history.get("next_payload_sha256")
                != self.receipt.payload_sha256
            or type(history.get("previous")) is not dict
            or set(history["previous"]) != transaction_fields
        ):
            raise BootstrapRecoveryError(
                "Protected maintenance history binding is invalid"
            )
        previous = validate_transaction(history["previous"])
        if previous["state"] != "committed":
            raise BootstrapRecoveryError(
                "Maintenance predecessor was not committed"
            )
        if (
            current["transaction_id"] == previous["transaction_id"]
            and current["payload_sha256"] == previous["payload_sha256"]
            and current["state"] == "committed"
        ):
            pass
        elif (
            current["transaction_id"] == self.receipt.transaction_id
            and current["payload_sha256"] == self.receipt.payload_sha256
            and current["state"] in {
                "interrupted", "committed", "rolled_back",
            }
        ):
            pass
        else:
            raise BootstrapRecoveryError(
                "Maintenance transaction does not preserve its committed predecessor"
            )
        return previous, hashlib.sha256(
            _canonical(previous)
        ).hexdigest()

    def verify_historical_transaction_lock_owner(
        self, lock_handle, *, expected_provenance=None,
    ):
        from installer.hybrid_journal_bootstrap import (
            build_journal_paths,
        )
        from installer.hybrid_journal_record_policy import (
            journal_file_descriptor,
        )
        from installer.hybrid_msi_transaction import (
            MsiTransactionError,
            require_verified_msi_operation,
            require_verified_msi_receipt,
        )

        self._require_open()
        receipt = self.receipt
        if (
            (
                receipt.operation not in {"repair", "upgrade", "rollback"}
                and not (receipt.operation == "provision" and receipt.durable)
            )
            or self.configuration.network.name != "testnet"
            or receipt.network != "testnet"
            or receipt.installation_id
                != self.configuration.installation_id
            or type(receipt.transaction_id) is not str
            or _ID.fullmatch(receipt.transaction_id) is None
            or type(receipt.payload_sha256) is not str
            or re.fullmatch(r"[0-9a-f]{64}", receipt.payload_sha256)
                is None
        ):
            raise BootstrapRecoveryError(
                "Authenticated TESTNET maintenance authorization is required"
            )
        try:
            require_verified_msi_receipt(receipt)
            require_verified_msi_operation(
                receipt,
                network="testnet",
                installation_id=self.configuration.installation_id,
                transaction_id=receipt.transaction_id,
                operation=receipt.operation,
                canonical_target=str(self.paths.directory),
            )
        except MsiTransactionError as exc:
            raise BootstrapRecoveryError(
                "Verified maintenance authorization is unavailable"
            ) from exc

        transaction_directory_identity = (
            self._verify_transaction_journal_directory()
        )
        api = self.api
        lock_path = str(build_journal_paths(self.configuration).lock)
        api.verify_exact_handle_path(lock_handle, lock_path)
        lock_identity = api.identity(lock_handle)
        descriptor = journal_file_descriptor()
        lock_size = api.file_size(lock_handle)
        lock_content = api.read_file(lock_handle)
        owner_proof = api.read_transaction_lock_owner(lock_handle)
        if (
            lock_identity.get("is_disk") is not True
            or lock_identity.get("is_directory") is not False
            or lock_identity.get("is_reparse") is not False
            or lock_identity.get("delete_pending") is not False
            or lock_identity.get("hard_link_count") != 1
            or not lock_identity.get("object_id")
            or api.descriptor(lock_handle) != descriptor
            or type(lock_size) is not int
            or lock_size != 0
            or lock_content != b""
            or type(owner_proof) is not bytes
            or not owner_proof
            or len(owner_proof) > 4096
        ):
            raise BootstrapRecoveryError(
                "Historical transaction lock identity or ownership is invalid"
            )
        proof = self._parse_canonical_object(
            owner_proof,
            "Transaction lock owner proof",
        )
        if (
            set(proof) != {
                "kind", "schema", "installation_id", "transaction_id",
                "network", "payload_sha256", "signature_sha256", "nonce",
            }
            or proof.get("kind") != "vaqyron-transaction-lock-owner"
            or type(proof.get("schema")) is not int
            or proof["schema"] != 1
            or proof.get("installation_id")
                != self.configuration.installation_id
            or proof.get("network") != "testnet"
            or type(proof.get("transaction_id")) is not str
            or _ID.fullmatch(proof["transaction_id"]) is None
            or any(
                type(proof.get(field)) is not str
                or re.fullmatch(r"[0-9a-f]{64}", proof[field]) is None
                for field in (
                    "payload_sha256", "signature_sha256", "nonce",
                )
            )
        ):
            raise BootstrapRecoveryError(
                "Historical transaction lock owner proof is invalid"
            )

        previous, previous_transaction_sha256 = (
            self._read_previous_committed_transaction(
                recorded_provenance=expected_provenance,
            )
        )
        if (
            previous["transaction_id"] == receipt.transaction_id
            or previous["transaction_id"] == proof["transaction_id"]
            and previous["payload_sha256"] != proof["payload_sha256"]
        ):
            raise BootstrapRecoveryError(
                "Historical lock predecessor binding is invalid"
            )

        expected_targets = [
            [
                path,
                hashlib.sha256(_canonical(target_descriptor)).hexdigest(),
            ]
            for path, target_descriptor in sorted(
                self.directory_descriptors.items(),
                key=lambda item: item[0].casefold(),
            )
        ]
        descriptor_sha256 = hashlib.sha256(_canonical(descriptor)).hexdigest()
        proof_sha256 = hashlib.sha256(owner_proof).hexdigest()
        lock_token = _object_id(lock_identity)

        historical_path = None
        historical_payload = None
        cur_tx = previous["transaction_id"]
        cur_payload = previous["payload_sha256"]
        expected_hop_path = None
        expected_hop_sha256 = None
        visited_txs = set()
        authenticated_root = False

        while len(visited_txs) < 32:
            if cur_tx in visited_txs:
                raise BootstrapRecoveryError(
                    "Historical predecessor chain contains a cycle"
                )
            visited_txs.add(cur_tx)
            hop_path = recovery_record_path(self.configuration, cur_tx)
            if expected_hop_path is not None and hop_path != expected_hop_path:
                raise BootstrapRecoveryError(
                    "Historical predecessor journal path mismatch"
                )
            hop_payload, hop_identity = self._read_native_evidence_file(
                hop_path,
                recovery_file_descriptor(),
                max_bytes=_MAX_RECOVERY_BYTES,
                journal_record=False,
            )
            if (
                expected_hop_sha256 is not None
                and hashlib.sha256(hop_payload).hexdigest()
                    != expected_hop_sha256
            ):
                raise BootstrapRecoveryError(
                    "Historical predecessor journal hash mismatch"
                )
            if historical_path is None:
                historical_path = hop_path
                historical_payload = hop_payload

            events = _decode_recovery_events(hop_payload)
            header = events[0]
            if (
                set(header) != {
                    "kind", "schema", "installation_id", "transaction_id",
                    "network", "payload_sha256", "canonical_target",
                    "program_files_root", "program_data_root", "record_path",
                    "record_identity", "lock_identity", "parent_identity",
                    "targets",
                }
                or header.get("kind") != "header"
                or type(header.get("schema")) is not int
                or header["schema"] != 1
                or header.get("installation_id")
                    != self.configuration.installation_id
                or header.get("transaction_id") != cur_tx
                or header.get("network") != "testnet"
                or header.get("payload_sha256") != cur_payload
                or header.get("canonical_target") != str(self.paths.directory)
                or header.get("program_files_root")
                    != self.configuration.program_files_root
                or header.get("program_data_root")
                    != self.configuration.program_data_root
                or header.get("record_path") != hop_path
                or header.get("record_identity")
                    != _object_id(hop_identity)
                or header.get("lock_identity")
                    != _object_id({"object_id": self.lock_identity})
                or header.get("parent_identity")
                    != _object_id(self.parent_identity)
                or header.get("targets") != expected_targets
            ):
                raise BootstrapRecoveryError(
                    "Historical bootstrap journal binding is invalid"
                )

            if any(
                event.get("kind") in {
                    "transaction-lock-delete-intent",
                    "transaction-lock-removed",
                    "restored",
                    "native-restored",
                }
                for event in events
            ):
                raise BootstrapRecoveryError(
                    "Historical bootstrap journal is not a committed predecessor"
                )

            lock_state = _transaction_lock_state(
                events,
                lock_path,
                descriptor_sha256,
                allow_after_initialization=True,
            )
            historical_record = lock_state["record"]
            if (
                historical_record is None
                or historical_record.get("identity") != lock_token
                or historical_record.get("owner_proof_sha256") != proof_sha256
                or (
                    historical_record.get("created") is not True
                    and historical_record.get("historical") is not True
                )
            ):
                raise BootstrapRecoveryError(
                    "Committed predecessor does not authenticate the retained lock"
                )

            if historical_record.get("created") is True:
                if (
                    events[-1].get("kind") != "provisioning-complete"
                    or any(event.get("kind") == "committed" for event in events)
                ):
                    raise BootstrapRecoveryError(
                        "Historical bootstrap journal is not a committed predecessor"
                    )
                intent = lock_state["creation_intent"]
                if (
                    intent is None
                    or _transaction_lock_owner_proof(intent) != owner_proof
                    or intent["transaction_id"] != proof["transaction_id"]
                    or intent["payload_sha256"] != proof["payload_sha256"]
                    or cur_tx != proof["transaction_id"]
                    or cur_payload != proof["payload_sha256"]
                ):
                    raise BootstrapRecoveryError(
                        "Historical lock creation proof does not match its journal"
                    )
                authenticated_root = True
                break

            # Intermediate committed upgrade hop: verify full journal integrity,
            # strictly-ordered terminal completion, inheritance, and native .previous record.
            last_kind = events[-1].get("kind")
            lock_indices = [
                idx for idx, ev in enumerate(events)
                if ev.get("kind") == "transaction-lock-historical"
            ]
            if (
                len(lock_indices) != 1
                or last_kind not in {
                    "transaction-lock-historical",
                    "committed",
                    "provisioning-complete",
                }
            ):
                raise BootstrapRecoveryError(
                    "Historical upgrade bootstrap journal is incomplete"
                )
            if last_kind in {"committed", "provisioning-complete"}:
                if (
                    len(events) - 1 <= lock_indices[0]
                    or any(
                        ev.get("kind") in {
                            "committed",
                            "provisioning-complete",
                            "transaction-lock-create-intent",
                            "removal-intent",
                            "removed",
                        }
                        for ev in events[:-1]
                    )
                ):
                    raise BootstrapRecoveryError(
                        "Historical upgrade bootstrap journal is incomplete"
                    )
            if (
                historical_record.get("owner_transaction_id")
                    != proof["transaction_id"]
                or historical_record.get("owner_payload_sha256")
                    != proof["payload_sha256"]
            ):
                raise BootstrapRecoveryError(
                    "Historical lock inheritance proof does not match its journal"
                )
            prev_tx_id = historical_record.get("previous_transaction_id")
            prev_payload_sha = historical_record.get("previous_payload_sha256")
            next_hop_path = historical_record.get("historical_record_path")
            next_hop_sha = historical_record.get("historical_record_sha256")
            if (
                type(prev_tx_id) is not str
                or _ID.fullmatch(prev_tx_id) is None
                or type(prev_payload_sha) is not str
                or re.fullmatch(r"[0-9a-f]{64}", prev_payload_sha) is None
                or type(next_hop_path) is not str
                or not next_hop_path
                or type(next_hop_sha) is not str
                or re.fullmatch(r"[0-9a-f]{64}", next_hop_sha) is None
            ):
                raise BootstrapRecoveryError(
                    "Historical upgrade lock inheritance linkage is invalid"
                )
            from installer.hybrid_journal_record_policy import (
                build_journal_record_plan,
            )
            prev_history_path = build_journal_record_plan(
                self.configuration,
                cur_tx,
            )["history"]
            prev_history_raw, _ = self._read_native_evidence_file(
                prev_history_path,
                descriptor,
                max_bytes=65536,
                journal_record=False,
                historical_history_tx=cur_tx,
            )
            prev_history = self._parse_canonical_object(
                prev_history_raw,
                "Historical upgrade predecessor record",
            )
            prev_inner = prev_history.get("previous")
            if (
                set(prev_history) != {
                    "operation", "next_transaction_id",
                    "next_payload_sha256", "previous",
                }
                or prev_history.get("operation") not in {"repair", "upgrade"}
                or prev_history.get("next_transaction_id") != cur_tx
                or prev_history.get("next_payload_sha256") != cur_payload
                or type(prev_inner) is not dict
                or set(prev_inner) != {
                    "transaction_id", "installation_id", "network",
                    "payload_sha256", "state",
                }
                or prev_inner.get("installation_id")
                    != self.configuration.installation_id
                or prev_inner.get("network") != "testnet"
                or prev_inner.get("state") != "committed"
                or prev_inner.get("transaction_id") != prev_tx_id
                or prev_inner.get("payload_sha256") != prev_payload_sha
            ):
                raise BootstrapRecoveryError(
                    "Historical upgrade predecessor linkage mismatch"
                )
            cur_tx = prev_tx_id
            cur_payload = prev_payload_sha
            expected_hop_path = next_hop_path
            expected_hop_sha256 = next_hop_sha

        if not authenticated_root:
            raise BootstrapRecoveryError(
                "Historical predecessor chain exceeded maximum depth without reaching provisioning root"
            )

        if (
            api.identity(lock_handle) != lock_identity
            or api.descriptor(lock_handle) != descriptor
            or api.file_size(lock_handle) != 0
            or api.read_file(lock_handle) != b""
            or api.read_transaction_lock_owner(lock_handle) != owner_proof
        ):
            raise BootstrapRecoveryError(
                "Historical transaction lock changed during verification"
            )
        api.verify_exact_handle_path(lock_handle, lock_path)
        if (
            self._verify_transaction_journal_directory()
            != transaction_directory_identity
        ):
            raise BootstrapRecoveryError(
                "Transaction journal directory changed during verification"
            )
        provenance = {
            "owner_proof_sha256": proof_sha256,
            "owner_transaction_id": proof["transaction_id"],
            "owner_payload_sha256": proof["payload_sha256"],
            "previous_transaction_id": previous["transaction_id"],
            "previous_payload_sha256": previous["payload_sha256"],
            "previous_transaction_sha256": previous_transaction_sha256,
            "historical_record_path": historical_path,
            "historical_record_sha256": hashlib.sha256(
                historical_payload
            ).hexdigest(),
        }
        if (
            expected_provenance is not None
            and (
                type(expected_provenance) is not dict
                or {
                    key: expected_provenance.get(key)
                    for key in provenance
                } != provenance
            )
        ):
            raise BootstrapRecoveryError(
                "Historical lock provenance changed"
            )
        return provenance

    def _append(self, event, *, _allow_retry_transition=False):
        self._require_open()
        events = self._events() if self.api.file_size(self.handle) else []
        if len(events) >= 1:
            last_kind = events[-1].get("kind")
            if last_kind in {"committed", "provisioning-complete"}:
                raise BootstrapRecoveryError("Recovery journal is terminal")
            if last_kind in _ROLLBACK_VERIFIED_KINDS and not (
                _allow_retry_transition and event.get("kind") == "retry-started"
            ):
                raise BootstrapRecoveryError("Recovery journal is terminal")
        previous = "0" * 64
        if events:
            payload = self.api.read_file(self.handle)
            previous = json.loads(
                payload.splitlines()[-1].decode("ascii")
            )["digest"]
        digest = hashlib.sha256(
            bytes.fromhex(previous) + _canonical(event)
        ).hexdigest()
        encoded = _canonical({
            "event": event,
            "previous": previous,
            "digest": digest,
        }) + b"\n"
        if (
            self.api.append_hybrid_bootstrap_file(
                self.handle,
                expected_identity=self.identity,
                expected_parent_identity=self.parent_identity,
                parent_handle=self.parent_handle,
                expected_parent_descriptor=self.api.descriptor(
                    self.parent_handle
                ),
                descriptor=self.descriptor,
                payload=encoded,
            )
            != len(encoded)
        ):
            raise BootstrapRecoveryError(
                "Recovery journal durable append failed"
            )
        self._events()

    def _shared_root_path(self):
        return str(
            PureWindowsPath(self.configuration.program_data_root)
            / "VAQYRON"
        )

    def _shared_root_migration_state(self, events):
        from installer.hybrid_directory_plan import (
            legacy_shared_root_descriptor,
        )

        root = self._shared_root_path()
        intent_events = [
            event for event in events
            if event.get("kind") == "intent"
            and event.get("target") == root
        ]
        restored_events = [
            event for event in events
            if event.get("kind") == "shared-root-restored"
        ]
        if len(intent_events) > 1 or len(restored_events) > 1:
            raise BootstrapRecoveryError(
                "Shared-root migration evidence is duplicated"
            )
        if not intent_events:
            if restored_events:
                raise BootstrapRecoveryError(
                    "Shared-root restoration lacks migration intent"
                )
            return None, None

        intent = intent_events[0]
        base_fields = {
            "kind", "target", "descriptor_sha256", "parent_identity",
        }
        migration_fields = {
            "prior_descriptor_sha256", "target_identity",
        }
        if set(intent) == base_fields:
            if restored_events:
                raise BootstrapRecoveryError(
                    "Shared-root restoration lacks migration intent"
                )
            return None, None
        if (
            set(intent) != base_fields | migration_fields
            or self.configuration.network.name != "testnet"
            or intent.get("prior_descriptor_sha256")
                != hashlib.sha256(_canonical(
                    legacy_shared_root_descriptor()
                )).hexdigest()
        ):
            raise BootstrapRecoveryError(
                "Shared-root migration intent is invalid"
            )
        _identity_from_token(intent["target_identity"])

        restored = restored_events[0] if restored_events else None
        if restored is not None and (
            set(restored) != {
                "kind", "target", "identity",
                "prior_descriptor_sha256",
            }
            or restored.get("target") != root
            or restored.get("identity") != intent["target_identity"]
            or restored.get("prior_descriptor_sha256")
                != intent["prior_descriptor_sha256"]
        ):
            raise BootstrapRecoveryError(
                "Shared-root restoration evidence is invalid"
            )
        return intent, restored

    def _verify_directory_for_recovery(
        self, path, expected_identity, descriptor, migration_intent,
    ):
        if (
            migration_intent is not None
            and path == self._shared_root_path()
        ):
            from installer.hybrid_directory_plan import (
                legacy_shared_root_descriptor,
            )
            legacy = legacy_shared_root_descriptor()
            return (
                descriptor == self.directory_descriptors[path]
                and (
                    self._verify_directory(
                        path, expected_identity, descriptor
                    )
                    or self._verify_directory(
                        path, expected_identity, legacy
                    )
                )
            )
        if self.directory_descriptors.get(path) != descriptor:
            return False
        return self._verify_directory(path, expected_identity, descriptor)

    def _directory_descriptor_matches_recovery(
        self, path, descriptor, migration_intent,
    ):
        planned = self.directory_descriptors.get(path)
        if planned is None:
            return False
        if (
            migration_intent is not None
            and path == self._shared_root_path()
        ):
            from installer.hybrid_directory_plan import (
                legacy_shared_root_descriptor,
            )
            return descriptor in (
                planned,
                legacy_shared_root_descriptor(),
            )
        return descriptor == planned

    def _inspect_migrating_shared_root(
        self, target, expected_identity,
    ):
        from installer.hybrid_directory_plan import (
            legacy_shared_root_descriptor,
        )

        descriptor = self.directory_descriptors.get(target)
        legacy = legacy_shared_root_descriptor()
        if descriptor is None or target != self._shared_root_path():
            return None
        handle = self.api.open_handle(
            target,
            self.api.GENERIC_READ
            | self.api.READ_CONTROL
            | self.api.FILE_READ_ATTRIBUTES,
            share_mode=self.api.FILE_SHARE_READ_WRITE,
        )
        try:
            self.api.verify_exact_handle_path(handle, target)
            identity = self.api.identity(handle)
            actual_descriptor = self.api.descriptor(handle)
            if (
                identity.get("is_disk") is not True
                or identity.get("is_directory") is not True
                or identity.get("is_reparse") is not False
                or identity.get("delete_pending") is not False
                or identity.get("hard_link_count") != 1
                or identity.get("object_id") != expected_identity
                or actual_descriptor not in (descriptor, legacy)
                or self.api.identity(handle) != identity
                or self.api.descriptor(handle) != actual_descriptor
            ):
                return None
            self.api.verify_exact_handle_path(handle, target)
            return {
                "identity": identity,
                "descriptor": actual_descriptor,
            }
        finally:
            self.api.close_handle(handle)

    def _restore_shared_root_policy(self, migration_intent):
        from installer.hybrid_directory_plan import (
            legacy_shared_root_descriptor,
        )

        target = self._shared_root_path()
        expected_identity = _identity_from_token(
            migration_intent["target_identity"]
        )
        legacy = legacy_shared_root_descriptor()
        handle = self.api.open_handle(
            target,
            self.api.GENERIC_READ
            | self.api.GENERIC_WRITE
            | self.api.READ_CONTROL
            | self.api.FILE_READ_ATTRIBUTES
            | self.api.WRITE_DAC
            | self.api.WRITE_OWNER,
            share_mode=self.api.FILE_SHARE_READ_WRITE,
        )
        try:
            self.api.verify_exact_handle_path(handle, target)
            identity = self.api.identity(handle)
            descriptor = self.api.descriptor(handle)
            if (
                identity.get("is_disk") is not True
                or identity.get("is_directory") is not True
                or identity.get("is_reparse") is not False
                or identity.get("delete_pending") is not False
                or identity.get("hard_link_count") != 1
                or identity.get("object_id") != expected_identity
                or descriptor not in (
                    self.directory_descriptors[target],
                    legacy,
                )
            ):
                return False
            if descriptor != legacy:
                self.api.apply_descriptor(handle, legacy)
            self.api.verify_exact_handle_path(handle, target)
            if (
                self.api.identity(handle) != identity
                or self.api.descriptor(handle) != legacy
            ):
                return False
            self._append({
                "kind": "shared-root-restored",
                "target": target,
                "identity": migration_intent["target_identity"],
                "prior_descriptor_sha256": migration_intent[
                    "prior_descriptor_sha256"
                ],
            })
            return True
        finally:
            self.api.close_handle(handle)

    def verify_recorded_directory(self, target):
        """Reuse a completed bootstrap result without changing ownership."""
        events = self._events()
        if self.receipt.operation != "provision" or any(
            event["kind"] == "transaction-initialized" for event in events
        ):
            raise BootstrapRecoveryError("Directory ownership phase is closed")
        intents = [event for event in events
                   if event.get("target") == target and event["kind"] == "intent"]
        results = {event["target"]: event for event in events
                   if event["kind"] in {"created", "preexisting"}}
        related = [event for event in events if event.get("target") == target]
        if not related:
            return False
        result = results.get(target)
        descriptor = self.directory_descriptors.get(target)
        if len(related) != 2 or len(intents) != 1 or result is None or descriptor is None:
            raise BootstrapRecoveryError("Existing directory intent has no unique result")
        digest = hashlib.sha256(_canonical(descriptor)).hexdigest()
        if (
            related != [intents[0], result]
            or intents[0].get("descriptor_sha256") != digest
            or result.get("descriptor_sha256") != digest
            or not self._verify_intent_parent(target, intents[0], results)
            or not self._verify_directory(target, _identity_from_token(result["identity"]), descriptor)
        ):
            raise BootstrapRecoveryError("Recorded directory no longer verifies")
        return True

    def created_file_records(self, events=None):
        if events is None:
            events = self._events()
        if not any(event["kind"] in {"resource-file-created", "resource-file-replaced"} for event in events):
            return {}
        from installer.hybrid_native_rollback import _resource_contract, canonical_snapshot_resources

        _, files = _resource_contract(self.configuration)
        targets = set(canonical_snapshot_resources(self.configuration))
        records = {}
        writing = False
        for event in events:
            kind = event["kind"]
            if kind == "provisioning-mutations-started":
                writing = True
            elif kind in {"native-restored", "provisioning-complete", "committed", "restored"}:
                writing = False
            elif kind in {"resource-file-created", "resource-file-replaced"}:
                target = event.get("target")
                fields = {"kind", "target", "identity", "sha256"}
                if kind == "resource-file-replaced":
                    fields.add("previous_identity")
                if (
                    not writing or set(event) != fields
                    or type(target) is not str or target not in targets or target not in files
                    or target in records or type(event["sha256"]) is not str
                    or re.fullmatch(r"[0-9a-f]{64}", event["sha256"]) is None
                ):
                    raise BootstrapRecoveryError("Resource file creation evidence is invalid")
                _identity_from_token(event["identity"])
                if kind == "resource-file-replaced":
                    _identity_from_token(event["previous_identity"])
                records[target] = event
        return records

    def record_created_file(self, target, identity, sha256, *, previous_identity=None):
        if self.receipt.operation not in {"provision", "repair", "upgrade"}:
            raise BootstrapRecoveryError("File creation requires a provisioning receipt")
        event = {"kind": "resource-file-created", "target": target,
                 "identity": _object_id({"object_id": identity}), "sha256": sha256}
        if previous_identity is not None:
            event["kind"] = "resource-file-replaced"
            event["previous_identity"] = _object_id({"object_id": previous_identity})
        self.created_file_records([*self._events(), event])
        self._append(event)

    def rollback_file_stages(self, events=None):
        if events is None:
            events = self._events()
        if not any(event["kind"] == "rollback-file-stage" for event in events):
            return {}
        writes = self.created_file_records(events)
        stages = {}
        restored = False
        for event in events:
            if event["kind"] in {"native-restored", "committed", "restored"}:
                restored = True
            if event["kind"] != "rollback-file-stage":
                continue
            target = event.get("target")
            if (
                restored or set(event) != {"kind", "target", "identity", "sha256"}
                or type(target) is not str or target in stages
                or writes.get(target, {}).get("kind") != "resource-file-replaced"
                or type(event["sha256"]) is not str or re.fullmatch(r"[0-9a-f]{64}", event["sha256"]) is None
            ):
                raise BootstrapRecoveryError("Rollback file staging evidence is invalid")
            _identity_from_token(event["identity"])
            stages[target] = event
        return stages

    def record_rollback_file_stage(self, target, identity, sha256):
        if self.receipt.operation != "rollback":
            raise BootstrapRecoveryError("Verified rollback receipt required for file staging")
        event = {"kind": "rollback-file-stage", "target": target,
                 "identity": _object_id({"object_id": identity}), "sha256": sha256}
        self.rollback_file_stages([*self._events(), event])
        self._append(event)

    def local_key_lifecycle(self, events=None):
        if events is None:
            events = self._events()
        if not any(event["kind"] in {"local-key-create-intent", "local-key-ready"} for event in events):
            return None, None

        from installer.hybrid_local_signing_policy import transaction_key_name
        expected = transaction_key_name(self.configuration, self.receipt.transaction_id)
        intent = ready = None
        writing = False
        for event in events:
            kind = event["kind"]
            if kind == "provisioning-mutations-started":
                writing = True
            elif kind in {"provisioning-complete", "native-restored", "committed", "restored"}:
                writing = False
            elif kind == "local-key-create-intent":
                if not writing or intent is not None or event != {"kind": kind, "name": expected}:
                    raise BootstrapRecoveryError("Invalid local key creation intent")
                intent = event
            elif kind == "local-key-ready":
                if (not writing or intent is None or ready is not None
                        or set(event) != {"kind", "name", "fingerprint"}
                        or event["name"] != expected or type(event["fingerprint"]) is not str
                        or re.fullmatch(r"[0-9a-f]{64}", event["fingerprint"]) is None):
                    raise BootstrapRecoveryError("Invalid local key ready record")
                ready = event
        return intent, ready

    def record_local_key_lifecycle(self, name, *, fingerprint=None):
        if self.receipt.operation != "provision":
            raise BootstrapRecoveryError("Local key creation requires a provisioning receipt")
        if fingerprint is None:
            event = {"kind": "local-key-create-intent", "name": name}
        else:
            event = {"kind": "local-key-ready", "name": name, "fingerprint": fingerprint}
        self.local_key_lifecycle([*self._events(), event])
        self._append(event)

    def rollback_archive(self, events=None):
        """Read the transaction's protected, seal-bound retirement evidence."""
        if events is None:
            events = self._events()
        archives = [(index, event) for index, event in enumerate(events)
                    if event["kind"] == "rollback-archive"]
        if not archives:
            return None
        if len(archives) != 1:
            raise BootstrapRecoveryError("Duplicate rollback archive")
        index, event = archives[0]
        if set(event) != {"kind", "primary", "resources", "restoration"}:
            raise BootstrapRecoveryError("Rollback archive schema differs")
        digests = [item["digest"] for item in events[:index] if item["kind"] == "native-restored"]
        if digests != [event["restoration"]] or any(
            item["kind"] in {"transaction-lock-delete-intent", "committed", "restored"}
            for item in events[:index]
        ):
            raise BootstrapRecoveryError("Rollback archive is out of order")
        from installer.hybrid_msi_transaction import MsiTransactionState
        phase = self._validate_resource_snapshot_events(events)
        for label in ("primary", "resources"):
            saved = event[label]
            if saved is None and label == "resources" and phase["sealed"] is None:
                continue
            if type(saved) is not dict or set(saved) != {"identity", "payload"}:
                raise BootstrapRecoveryError("Missing rollback archive artifact")
            _identity_from_token(saved["identity"])
            if type(saved["payload"]) is not str:
                raise BootstrapRecoveryError("Invalid rollback archive payload")
            try:
                document = json.loads(saved["payload"], object_pairs_hook=_unique_json_object)
            except ValueError as exc:
                raise BootstrapRecoveryError("Invalid rollback archive JSON") from exc
            if type(document) is not dict or document.get("transaction_id") != self.receipt.transaction_id:
                raise BootstrapRecoveryError("Rollback archive transaction differs")
            if label == "primary":
                if document != {
                    "transaction_id": self.receipt.transaction_id,
                    "installation_id": self.receipt.installation_id,
                    "network": self.receipt.network,
                    "payload_sha256": self.receipt.payload_sha256,
                    "state": MsiTransactionState.ROLLED_BACK.value,
                }:
                    raise BootstrapRecoveryError("Archived primary record is not rolled back")
            elif phase["sealed"] is not None and hashlib.sha256(_canonical(document)).hexdigest() != (
                phase["sealed"]["resource_history_sha256"]
            ):
                raise BootstrapRecoveryError("Archived resource seal differs")
        return event

    def archive_rollback_records(self, primary, resources):
        if self.rollback_archive() is not None:
            raise BootstrapRecoveryError("Rollback records were already archived")
        def pack(record):
            if record is None:
                return None
            identity, payload = record
            return {"identity": _object_id({"object_id": identity}), "payload": payload.decode("ascii")}
        digest = self.verified_native_restoration_digest()
        event = {"kind": "rollback-archive", "primary": pack(primary),
                 "resources": pack(resources), "restoration": digest}
        self.rollback_archive([*self._events(), event])
        self._append(event)  # The native append enforces its size cap and flushes before retirement.
        return self.rollback_archive()

    def record_intent(
        self, target, descriptor, parent_identity, *,
        prior_descriptor=None, target_identity=None,
    ):
        target = str(target)
        expected = self.directory_descriptors.get(target)
        if (
            expected is None
            or descriptor != expected
            or type(parent_identity) is not dict
        ):
            raise BootstrapRecoveryError(
                "Bootstrap target is outside the authorized directory plan"
            )
        event = {
            "kind": "intent",
            "target": target,
            "descriptor_sha256": hashlib.sha256(
                _canonical(descriptor)
            ).hexdigest(),
            "parent_identity": _object_id(parent_identity),
        }
        if prior_descriptor is not None or target_identity is not None:
            from installer.hybrid_directory_plan import (
                legacy_shared_root_descriptor,
            )

            if (
                target != self._shared_root_path()
                or self.configuration.network.name != "testnet"
                or prior_descriptor != legacy_shared_root_descriptor()
                or type(target_identity) is not dict
            ):
                raise BootstrapRecoveryError(
                    "Shared-root migration evidence is invalid"
                )
            event["prior_descriptor_sha256"] = hashlib.sha256(
                _canonical(prior_descriptor)
            ).hexdigest()
            event["target_identity"] = _object_id(target_identity)
        self._append(event)

    def record_result(self, target, *, created, identity, descriptor):
        target = str(target)
        if (
            type(created) is not bool
            or self.directory_descriptors.get(target) != descriptor
        ):
            raise BootstrapRecoveryError(
                "Bootstrap result is outside the authorized directory plan"
            )
        self._append({
            "kind": "created" if created else "preexisting",
            "target": target,
            "identity": _object_id(identity),
            "descriptor_sha256": hashlib.sha256(
                _canonical(descriptor)
            ).hexdigest(),
        })

    def prepare_transaction_lock_creation(self):
        if self.receipt.operation not in {
            "provision", "repair", "upgrade", "rollback",
        }:
            raise BootstrapRecoveryError(
                "Verified transaction authorization is required"
            )
        signature_sha256 = self.receipt.signature_sha256
        if (
            type(signature_sha256) is not str
            or re.fullmatch(r"[0-9a-f]{64}", signature_sha256) is None
        ):
            raise BootstrapRecoveryError(
                "Verified release signature binding is unavailable"
            )
        state = self._transaction_lock_state()
        if (
            state["record"] is not None
            or state["delete_intent"] is not None
            or state["removed"] is not None
            or state["terminal"]
        ):
            raise BootstrapRecoveryError(
                "Transaction lock lifecycle does not permit creation"
            )
        intent = state["creation_intent"]
        if intent is None:
            from installer.hybrid_journal_bootstrap import (
                build_journal_paths,
            )

            event = {
                "kind": "transaction-lock-create-intent",
                "path": str(build_journal_paths(self.configuration).lock),
                "installation_id": self.receipt.installation_id,
                "transaction_id": self.receipt.transaction_id,
                "network": self.receipt.network,
                "payload_sha256": self.receipt.payload_sha256,
                "signature_sha256": signature_sha256,
                "nonce": secrets.token_hex(32),
            }
            event["owner_proof_sha256"] = hashlib.sha256(
                _transaction_lock_owner_proof(event)
            ).hexdigest()
            self._append(event)
            state = self._transaction_lock_state()
            intent = state["creation_intent"]
        if intent is None:
            raise BootstrapRecoveryError(
                "Durable transaction lock creation intent is unavailable"
            )
        return _transaction_lock_owner_proof(intent)

    def transaction_lock_owner_proof(self):
        state = self._transaction_lock_state()
        if (
            state["record"] is not None
            and not state["record"]["created"]
        ):
            return None
        intent = state["creation_intent"]
        if intent is None:
            return None
        return _transaction_lock_owner_proof(intent)

    def record_transaction_lock(
        self, *, target, identity, created, descriptor, content,
        owner_proof=None, historical_provenance=None, lock_handle=None,
    ):
        from installer.hybrid_journal_bootstrap import (
            build_journal_paths,
        )
        from installer.hybrid_journal_record_policy import (
            journal_file_descriptor,
        )

        paths = build_journal_paths(self.configuration)
        expected_descriptor = journal_file_descriptor()
        if (
            target != str(paths.lock)
            or type(identity) is not dict
            or identity.get("is_disk") is not True
            or identity.get("is_directory") is not False
            or identity.get("is_reparse") is not False
            or identity.get("delete_pending") is not False
            or identity.get("hard_link_count") != 1
            or not identity.get("object_id")
            or type(created) is not bool
            or descriptor != expected_descriptor
            or content != b""
        ):
            raise BootstrapRecoveryError(
                "Transaction lock native evidence is invalid"
            )
        token = _object_id(identity)
        descriptor_sha256 = hashlib.sha256(
            _canonical(expected_descriptor)
        ).hexdigest()
        content_sha256 = hashlib.sha256(b"").hexdigest()
        events = self._events()
        state = self._transaction_lock_state(events)
        previous = state["record"]
        intent = state["creation_intent"]
        if created:
            if (
                type(owner_proof) is not bytes
                or intent is None
                or owner_proof != _transaction_lock_owner_proof(intent)
            ):
                raise BootstrapRecoveryError(
                    "Transaction lock has no transaction-bound owner proof"
                )
            owner_proof_sha256 = hashlib.sha256(
                owner_proof
            ).hexdigest()
            if (
                owner_proof_sha256
                != intent["owner_proof_sha256"]
            ):
                raise BootstrapRecoveryError(
                    "Transaction lock owner proof digest mismatch"
                )
            event_kind = "transaction-lock"
            provenance = None
        elif owner_proof is not None:
            if (
                type(owner_proof) is not bytes
                or lock_handle is None
                or self.api.identity(lock_handle) != identity
                or self.api.read_transaction_lock_owner(lock_handle)
                    != owner_proof
            ):
                raise BootstrapRecoveryError(
                    "Historical lock handle binding is invalid"
                )
            provenance = self.verify_historical_transaction_lock_owner(
                lock_handle,
                expected_provenance=historical_provenance,
            )
            owner_proof_sha256 = provenance["owner_proof_sha256"]
            event_kind = "transaction-lock-historical"
        else:
            if historical_provenance is not None or lock_handle is not None:
                raise BootstrapRecoveryError(
                    "Unowned transaction lock has historical evidence"
                )
            owner_proof_sha256 = None
            event_kind = "transaction-lock"
            provenance = None
        if previous is not None:
            if (
                previous["identity"] != token
                or (not previous["created"] and created)
                or previous.get("owner_proof_sha256")
                    != owner_proof_sha256
                or bool(previous.get("historical"))
                    != (provenance is not None)
                or state["delete_intent"] is not None
            ):
                raise BootstrapRecoveryError(
                    "Transaction lock ownership changed"
                )
            return
        event = {
            "kind": event_kind,
            "path": str(paths.lock),
            "identity": token,
            "descriptor_sha256": descriptor_sha256,
            "content_sha256": content_sha256,
            "owner_proof_sha256": owner_proof_sha256,
        }
        if event_kind == "transaction-lock":
            event["created"] = created
        else:
            event.update(provenance)
        self._append(event)

    def record_transaction_lock_delete_intent(self):
        if self.receipt.operation != "rollback":
            raise BootstrapRecoveryError(
                "Verified rollback authorization is required"
            )
        state = self._transaction_lock_state()
        record = state["record"]
        if record is None or not record["created"]:
            raise BootstrapRecoveryError(
                "Transaction lock ownership does not permit deletion"
            )
        if state["delete_intent"] is not None:
            return
        self._append({
            "kind": "transaction-lock-delete-intent",
            "path": record["path"],
            "identity": record["identity"],
            "descriptor_sha256": record["descriptor_sha256"],
            "content_sha256": record["content_sha256"],
        })

    def verify_transaction_lock_cleanup(
        self, *, target, expected_identity, expected_descriptor,
        expected_sha256, expected_owner_proof_sha256=None,
    ):
        if self.receipt.operation != "rollback":
            raise BootstrapRecoveryError(
                "Verified rollback authorization is required"
            )
        from installer.hybrid_journal_bootstrap import (
            build_journal_paths,
        )
        from installer.hybrid_journal_record_policy import (
            journal_file_descriptor,
        )

        paths = build_journal_paths(self.configuration)
        descriptor = journal_file_descriptor()
        if (
            target != str(paths.lock)
            or expected_descriptor != descriptor
            or expected_sha256 != hashlib.sha256(b"").hexdigest()
        ):
            raise BootstrapRecoveryError(
                "Transaction lock cleanup binding mismatch"
            )
        state = self._transaction_lock_state()
        record = state["record"]
        if (
            record is None
            or not record["created"]
            or state["delete_intent"] is None
            or record["identity"] != _object_id(
                {"object_id": expected_identity}
            )
            or record.get("owner_proof_sha256")
                != expected_owner_proof_sha256
            or (
                expected_owner_proof_sha256 is not None
                and (
                    state["creation_intent"] is None
                    or state["creation_intent"][
                        "owner_proof_sha256"
                    ] != expected_owner_proof_sha256
                )
            )
        ):
            raise BootstrapRecoveryError(
                "Durable transaction lock ownership is unavailable"
            )
        return True

    def _transaction_lock_exists(self, target):
        from provisioning.acl_policy import AclPolicyError

        try:
            handle = self.api.open_handle(
                target,
                self.api.FILE_READ_ATTRIBUTES | self.api.READ_CONTROL,
                share_mode=self.api.FILE_SHARE_READ,
            )
        except FileNotFoundError:
            return False
        except AclPolicyError as exc:
            if getattr(exc, "winerror", None) in (2, 3):
                return False
            raise
        try:
            self.api.verify_exact_handle_path(handle, target)
            return True
        finally:
            self.api.close_handle(handle)

    def _verify_transaction_lock(self, record, target):
        from provisioning.acl_policy import AclPolicyError
        from installer.hybrid_journal_record_policy import (
            journal_file_descriptor,
        )

        expected_identity = _identity_from_token(record["identity"])
        try:
            handle = self.api.open_handle(
                target,
                self.api.GENERIC_READ
                | self.api.READ_CONTROL
                | self.api.FILE_READ_ATTRIBUTES
                | self.api.FILE_READ_EA,
                share_mode=self.api.FILE_SHARE_READ,
            )
        except FileNotFoundError:
            return False
        except AclPolicyError as exc:
            if getattr(exc, "winerror", None) in (2, 3):
                return False
            raise
        try:
            self.api.verify_exact_handle_path(handle, target)
            identity = self.api.identity(handle)
            descriptor = journal_file_descriptor()
            payload = self.api.read_file(handle)
            owner_proof = self.api.read_transaction_lock_owner(handle)
            expected_owner_proof_sha256 = record.get(
                "owner_proof_sha256"
            )
            if (
                identity.get("object_id") == expected_identity
                and identity.get("is_disk") is True
                and identity.get("is_directory") is False
                and identity.get("is_reparse") is False
                and identity.get("delete_pending") is False
                and identity.get("hard_link_count") == 1
                and self.api.descriptor(handle) == descriptor
                and payload == b""
                and (
                    owner_proof is None
                    if expected_owner_proof_sha256 is None
                    else (
                        type(owner_proof) is bytes
                        and hashlib.sha256(owner_proof).hexdigest()
                            == expected_owner_proof_sha256
                    )
                )
                and self.api.identity(handle) == identity
                and self.api.descriptor(handle) == descriptor
            ):
                if record.get("historical") is True:
                    self.verify_historical_transaction_lock_owner(
                        handle,
                        expected_provenance=record,
                    )
                return True
            return False
        finally:
            self.api.close_handle(handle)

    def _verify_unowned_transaction_lock(self, target):
        from provisioning.acl_policy import AclPolicyError
        from installer.hybrid_journal_record_policy import (
            journal_file_descriptor,
        )

        try:
            handle = self.api.open_handle(
                target,
                self.api.GENERIC_READ
                | self.api.READ_CONTROL
                | self.api.FILE_READ_ATTRIBUTES
                | self.api.FILE_READ_EA,
                share_mode=self.api.FILE_SHARE_READ,
            )
        except FileNotFoundError:
            return False
        except AclPolicyError as exc:
            if getattr(exc, "winerror", None) in (2, 3):
                return False
            raise
        try:
            self.api.verify_exact_handle_path(handle, target)
            identity = self.api.identity(handle)
            descriptor = journal_file_descriptor()
            payload = self.api.read_file(handle)
            owner_proof = self.api.read_transaction_lock_owner(handle)
            return (
                identity.get("is_disk") is True
                and identity.get("is_directory") is False
                and identity.get("is_reparse") is False
                and identity.get("delete_pending") is False
                and identity.get("hard_link_count") == 1
                and bool(identity.get("object_id"))
                and self.api.descriptor(handle) == descriptor
                and payload == b""
                and owner_proof is None
                and self.api.identity(handle) == identity
                and self.api.descriptor(handle) == descriptor
            )
        finally:
            self.api.close_handle(handle)

    def _verify_retained_historical_transaction_lock(self, target):
        from provisioning.acl_policy import AclPolicyError
        from installer.hybrid_journal_record_policy import (
            journal_file_descriptor,
        )

        try:
            handle = self.api.open_handle(
                target,
                self.api.GENERIC_READ
                | self.api.READ_CONTROL
                | self.api.FILE_READ_ATTRIBUTES
                | self.api.FILE_READ_EA,
                share_mode=self.api.FILE_SHARE_READ,
            )
        except FileNotFoundError:
            return False
        except AclPolicyError as exc:
            if getattr(exc, "winerror", None) in (2, 3):
                return False
            raise
        try:
            self.api.verify_exact_handle_path(handle, target)
            identity = self.api.identity(handle)
            descriptor = journal_file_descriptor()
            payload = self.api.read_file(handle)
            owner_proof = self.api.read_transaction_lock_owner(handle)
            if not (
                identity.get("is_disk") is True
                and identity.get("is_directory") is False
                and identity.get("is_reparse") is False
                and identity.get("delete_pending") is False
                and identity.get("hard_link_count") == 1
                and bool(identity.get("object_id"))
                and self.api.descriptor(handle) == descriptor
                and payload == b""
                and type(owner_proof) is bytes
                and bool(owner_proof)
                and self.api.identity(handle) == identity
                and self.api.descriptor(handle) == descriptor
            ):
                return False
            try:
                self.verify_historical_transaction_lock_owner(handle)
            except BootstrapRecoveryError:
                return False
            return True
        finally:
            self.api.close_handle(handle)

    def _recover_transaction_lock(self, state, results):
        from installer.hybrid_journal_bootstrap import (
            build_journal_paths,
        )
        from installer.hybrid_journal_record_policy import (
            journal_file_descriptor,
        )

        target = str(build_journal_paths(self.configuration).lock)
        record = state["record"]
        if record is None and state["creation_intent"] is not None:
            if not self._transaction_lock_exists(target):
                return True
            from provisioning.acl_policy import _WindowsNativeApi
            if type(self.api) is not _WindowsNativeApi:
                return False
            from installer.hybrid_journal_record_policy import (
                journal_file_descriptor,
            )

            handle = self.api.open_handle(
                target,
                self.api.GENERIC_READ
                | self.api.READ_CONTROL
                | self.api.FILE_READ_ATTRIBUTES
                | self.api.FILE_READ_EA,
                share_mode=self.api.FILE_SHARE_READ,
            )
            try:
                self.api.verify_exact_handle_path(handle, target)
                identity = self.api.identity(handle)
                descriptor = journal_file_descriptor()
                content = self.api.read_file(handle)
                owner_proof = self.api.read_transaction_lock_owner(handle)
                expected_proof = _transaction_lock_owner_proof(
                    state["creation_intent"]
                )
                if (
                    identity.get("is_disk") is not True
                    or identity.get("is_directory") is not False
                    or identity.get("is_reparse") is not False
                    or identity.get("delete_pending") is not False
                    or identity.get("hard_link_count") != 1
                    or identity.get("object_id") is None
                    or self.api.descriptor(handle) != descriptor
                    or content != b""
                    or owner_proof != expected_proof
                    or hashlib.sha256(owner_proof).hexdigest()
                        != state["creation_intent"][
                            "owner_proof_sha256"
                        ]
                    or self.api.identity(handle) != identity
                    or self.api.descriptor(handle) != descriptor
                    or self.api.read_transaction_lock_owner(handle)
                        != owner_proof
                ):
                    return False
                self.record_transaction_lock(
                    target=target,
                    identity=identity,
                    created=True,
                    descriptor=descriptor,
                    content=content,
                    owner_proof=owner_proof,
                )
            finally:
                self.api.close_handle(handle)
            state = self._transaction_lock_state()
            record = state["record"]
        if record is None:
            if not self._transaction_lock_exists(target):
                return True
            directory = results.get(str(self.paths.directory))
            return (
                directory is not None
                and directory.get("kind") == "preexisting"
                and (
                    self._verify_unowned_transaction_lock(target)
                    or self._verify_retained_historical_transaction_lock(target)
                )
            )
        if state["removed"] is not None:
            return not self._transaction_lock_exists(target)
        if not self._verify_transaction_lock(record, target):
            if record["created"] and state["delete_intent"] is not None:
                if self._transaction_lock_exists(target):
                    return False
                self._append({
                    "kind": "transaction-lock-removed",
                    "path": record["path"],
                    "identity": record["identity"],
                })
                return True
            return False
        if not record["created"]:
            return state["delete_intent"] is None and state["removed"] is None
        if state["removed"] is not None:
            return False
        if state["delete_intent"] is None:
            self.record_transaction_lock_delete_intent()
        descriptor = journal_file_descriptor()
        expected_identity = _identity_from_token(record["identity"])
        from provisioning.acl_policy import _WindowsNativeApi
        if type(self.api) is not _WindowsNativeApi:
            raise BootstrapRecoveryError(
                "Native transaction lock cleanup API is required"
            )
        if self.api.delete_hybrid_transaction_lock_if_identity(
            target,
            expected_identity,
            configuration=self.configuration,
            authorization_receipt=self.receipt,
            recovery_journal=self,
            expected_sha256=hashlib.sha256(b"").hexdigest(),
            expected_descriptor=descriptor,
            expected_owner_proof_sha256=record.get(
                "owner_proof_sha256"
            ),
        ) is not True:
            return False
        if self._transaction_lock_exists(target):
            return False
        self._append({
            "kind": "transaction-lock-removed",
            "path": record["path"],
            "identity": record["identity"],
        })
        return True

    def _verify_cleanup_preconditions(
        self, intents, results, identities, absent, removed,
        removal_intents, plan, lock_state, migration_intent,
    ):
        from installer.hybrid_journal_bootstrap import (
            build_journal_paths,
        )

        paths = build_journal_paths(self.configuration)
        lock_record = lock_state["record"]
        allowed_lock_name = PureWindowsPath(str(paths.lock)).name.casefold()
        for target, result in results.items():
            identity = identities[target]
            descriptor = plan[target]
            if result["kind"] == "preexisting":
                if not self._verify_directory_for_recovery(
                    target,
                    identity,
                    descriptor,
                    migration_intent,
                ):
                    return "UNKNOWN"
                continue
            if target in removed:
                if self._directory_exists(target):
                    return "UNKNOWN"
                continue
            if (
                target in removal_intents
                and not self._directory_exists(target)
            ):
                continue
            if (
                not self._verify_directory_for_recovery(
                    target,
                    identity,
                    descriptor,
                    migration_intent,
                )
                or not self._verify_intent_parent(
                    target, intents[target], results
                )
            ):
                return "UNKNOWN"
            handle = self.api.open_handle(
                target,
                self.api.GENERIC_READ
                | self.api.READ_CONTROL
                | self.api.FILE_READ_ATTRIBUTES,
                share_mode=self.api.FILE_SHARE_READ_WRITE,
            )
            try:
                names = self.api.enumerate_directory_names(handle)
                allowed_names = {
                    PureWindowsPath(child).name.casefold()
                    for child, child_result in results.items()
                    if child_result["kind"] == "created"
                    and child not in removed
                    and str(PureWindowsPath(child).parent).casefold()
                        == target.casefold()
                }
                if (
                    target.casefold() == str(paths.directory).casefold()
                    and lock_record is not None
                    and lock_record["created"]
                    and lock_state["removed"] is None
                ):
                    allowed_names.add(allowed_lock_name)
                if any(
                    name.casefold() not in allowed_names
                    for name in names
                ):
                    return "INCOMPLETE"
            finally:
                self.api.close_handle(handle)
        for target in absent:
            if not self._verify_absent_intent(
                target, intents[target], results, removed
            ):
                return "UNKNOWN"
        return "READY"

    def verify_snapshot(self, target) -> bool | None:
        target = str(target)
        from installer.hybrid_native_rollback import (
            canonical_snapshot_resources,
        )

        if target not in canonical_snapshot_resources(
            self.configuration
        ):
            return False
        events = self._events()
        try:
            migration_intent, _ = (
                self._shared_root_migration_state(events)
            )
        except BootstrapRecoveryError:
            raise
        self._active_shared_root_migration_intent = migration_intent
        from pathlib import PureWindowsPath

        path = PureWindowsPath(target)
        ancestors = {str(path), *(str(parent) for parent in path.parents)}
        intents = {
            event["target"]
            for event in events
            if event.get("kind") == "intent"
            and type(event.get("target")) is str
            and event.get("target") in ancestors
        }
        intent_events = {
            event["target"]: (index, event)
            for index, event in enumerate(events)
            if event.get("kind") == "intent"
            and type(event.get("target")) is str
            and event.get("target") in ancestors
        }
        result_events = [
            (index, event)
            for index, event in enumerate(events)
            if event.get("kind") in {"created", "preexisting"}
            and type(event.get("target")) is str
            and event.get("target") in ancestors
        ]
        results = {
            event["target"]: event for _, event in result_events
        }
        if (
            len(intents) != len(intent_events)
            or len(results) != len(result_events)
            or intents.difference(results)
            or set(results).difference(intents)
            or not results
        ):
            raise BootstrapRecoveryError(
                "Bootstrap directory snapshot evidence is incomplete"
            )
        initialized = [
            index
            for index, event in enumerate(events)
            if event.get("kind") == "transaction-initialized"
        ]
        initialization_index = min(initialized) if initialized else None
        result_positions = dict(
            (event["target"], index)
            for index, event in result_events
        )
        for directory, result in results.items():
            descriptor = self.directory_descriptors.get(directory)
            intent_index, intent = intent_events[directory]
            if descriptor is None:
                raise BootstrapRecoveryError(
                    "Bootstrap snapshot directory is unauthorized"
                )
            descriptor_digest = hashlib.sha256(
                _canonical(descriptor)
            ).hexdigest()
            expected_intent_fields = {
                "kind", "target", "descriptor_sha256",
                "parent_identity",
            }
            if (
                migration_intent is not None
                and directory == self._shared_root_path()
            ):
                expected_intent_fields.update({
                    "prior_descriptor_sha256", "target_identity",
                })
            if (
                set(intent) != expected_intent_fields
                or intent["descriptor_sha256"] != descriptor_digest
                or set(result) != {
                    "kind", "target", "identity",
                    "descriptor_sha256",
                }
                or result["descriptor_sha256"] != descriptor_digest
                or intent_index >= result_positions[directory]
                or (
                    initialization_index is not None
                    and result_positions[directory] >= initialization_index
                )
            ):
                raise BootstrapRecoveryError(
                    "Bootstrap directory snapshot binding is invalid"
                )
            if (
                migration_intent is not None
                and directory == self._shared_root_path()
                and result["identity"]
                    != migration_intent["target_identity"]
            ):
                raise BootstrapRecoveryError(
                    "Shared-root snapshot identity binding is invalid"
                )
            expected = _identity_from_token(result["identity"])
            if not self._verify_directory(directory, expected, descriptor):
                raise BootstrapRecoveryError(
                    "Bootstrap directory verification failed before "
                    "resource snapshot: "
                    + (
                        self._last_directory_verification_failure
                        or "verification-failed"
                    )
                )
            if not self._verify_intent_parent(
                directory, intent, results
            ):
                raise BootstrapRecoveryError(
                    "Bootstrap directory parent verification failed "
                    "before resource snapshot: "
                    + (
                        self._last_parent_verification_failure
                        or "verification-failed"
                    )
                )
        direct_result = results.get(target)
        if direct_result is None:
            return None
        return direct_result["kind"] == "created"

    def finalize_commit(self):
        self._append({"kind": "provisioning-complete"})

    def record_transaction_initialized(self, transaction):
        from installer.hybrid_msi_transaction import (
            MsiInstallTransaction,
            MsiTransactionState,
        )

        if (
            type(transaction) is not MsiInstallTransaction
            or self.receipt.operation not in {
                "provision", "repair", "upgrade",
            }
            or transaction.state is not MsiTransactionState.INTERRUPTED
            or transaction.transaction_id != self.receipt.transaction_id
            or transaction.installation_id != self.receipt.installation_id
            or transaction.payload_sha256 != self.receipt.payload_sha256
            or transaction.network != self.configuration.network.name
        ):
            raise BootstrapRecoveryError(
                "Transaction initialization binding mismatch"
            )
        events = self._events()
        if any(
            event.get("kind") == "transaction-initialized"
            for event in events
        ):
            raise BootstrapRecoveryError(
                "Transaction initialization was already recorded"
            )
        self._append({
            "kind": "transaction-initialized",
            "snapshot_protocol": 1,
        })

    def record_resource_snapshots_started(self):
        events = self._events()
        phase = self._validate_resource_snapshot_events(events)
        if (
            self.receipt.operation not in {"provision", "repair", "upgrade"}
            or phase["protocol"] != 1
            or phase["started"] is not None
        ):
            raise BootstrapRecoveryError(
                "Resource snapshot phase cannot be started"
            )
        snapshot_set_sha256, resource_count, _ = (
            _snapshot_resource_set(self.configuration)
        )
        self._append({
            "kind": "resource-snapshots-started",
            "snapshot_set_sha256": snapshot_set_sha256,
            "resource_count": resource_count,
        })

    def record_resource_snapshots_sealed(self, resource_history_sha256):
        events = self._events()
        phase = self._validate_resource_snapshot_events(events)
        snapshot_set_sha256, _, _ = _snapshot_resource_set(
            self.configuration
        )
        if (
            self.receipt.operation not in {"provision", "repair", "upgrade"}
            or phase["protocol"] != 1
            or phase["started"] is None
            or phase["sealed"] is not None
            or type(resource_history_sha256) is not str
            or re.fullmatch(r"[0-9a-f]{64}", resource_history_sha256)
                is None
        ):
            raise BootstrapRecoveryError(
                "Resource snapshot seal is invalid"
            )
        self._append({
            "kind": "resource-snapshots-sealed",
            "snapshot_set_sha256": snapshot_set_sha256,
            "resource_history_sha256": resource_history_sha256,
        })

    def record_provisioning_mutations_started(
        self, resource_history_sha256,
    ):
        events = self._events()
        phase = self._validate_resource_snapshot_events(events)
        snapshot_set_sha256, _, _ = _snapshot_resource_set(
            self.configuration
        )
        if (
            self.receipt.operation not in {"provision", "repair", "upgrade"}
            or phase["protocol"] != 1
            or phase["sealed"] is None
            or phase["mutations_started"] is not None
            or type(resource_history_sha256) is not str
            or resource_history_sha256
                != phase["sealed"]["resource_history_sha256"]
        ):
            raise BootstrapRecoveryError(
                "Provisioning mutation authorization is invalid"
            )
        self._append({
            "kind": "provisioning-mutations-started",
            "snapshot_set_sha256": snapshot_set_sha256,
            "resource_history_sha256": resource_history_sha256,
        })

    def record_native_restored(self, restoration_digest):
        if (
            type(restoration_digest) is not str
            or re.fullmatch(r"[0-9a-f]{64}", restoration_digest) is None
        ):
            raise BootstrapRecoveryError(
                "Native restoration verification digest is invalid"
            )
        events = self._events()
        previous = [
            event for event in events
            if event.get("kind") == "native-restored"
        ]
        if previous:
            if (
                len(previous) == 1
                and previous[0].get("digest") == restoration_digest
            ):
                return
            raise BootstrapRecoveryError(
                "Native restoration evidence conflicts"
            )
        self._append({
            "kind": "native-restored",
            "digest": restoration_digest,
        })

    def verified_native_restoration_digest(self):
        if self.receipt.operation != "rollback":
            raise BootstrapRecoveryError(
                "Verified rollback authorization is required"
            )
        events = self._events()
        initialized = [
            index for index, event in enumerate(events)
            if event.get("kind") == "transaction-initialized"
            and (
                set(event) == {"kind"}
                or (
                    set(event) == {"kind", "snapshot_protocol"}
                    and type(event["snapshot_protocol"]) is int
                    and event["snapshot_protocol"] == 1
                )
            )
        ]
        restored = [
            (index, event)
            for index, event in enumerate(events)
            if event.get("kind") == "native-restored"
        ]
        if (
            len(initialized) != 1
            or len(restored) != 1
            or restored[0][0] <= initialized[0]
            or set(restored[0][1]) != {"kind", "digest"}
            or type(restored[0][1].get("digest")) is not str
            or re.fullmatch(r"[0-9a-f]{64}", restored[0][1]["digest"])
                is None
            or any(
                event.get("kind") in {"committed", "restored"}
                for event in events
            )
        ):
            raise BootstrapRecoveryError(
                "Durable native restoration evidence is unavailable"
            )
        return restored[0][1]["digest"]

    def optional_verified_native_restoration_digest(self):
        events = self._events()
        if not any(
            event.get("kind") == "native-restored"
            for event in events
        ):
            return None
        return self.verified_native_restoration_digest()

    def finalize_restoration(self):
        events = self._events()
        if any(
            event.get("kind") == "transaction-initialized"
            for event in events
        ) and not any(
            event.get("kind") == "native-restored"
            for event in events
        ):
            raise BootstrapRecoveryError(
                "Native restoration has not been durably verified"
            )
        self._append({"kind": "restored"})

    def verify_uninitialized_recovery_state(self):
        events = self._events()
        if not events or events[0].get("kind") != "header":
            return False
        try:
            migration_intent, migration_restored = (
                self._shared_root_migration_state(events)
            )
        except BootstrapRecoveryError:
            return False
        self._active_shared_root_migration_intent = migration_intent
        if any(
            event.get("kind") == "transaction-initialized"
            for event in events
        ):
            return False
        lock_events = {
            "transaction-lock-create-intent",
            "transaction-lock",
            "transaction-lock-historical",
            "transaction-lock-delete-intent",
            "transaction-lock-removed",
            "removal-intent",
            "removed",
            "shared-root-restored",
        }
        directory_events = [events[0]] + [
            event for event in events[1:]
            if event.get("kind") not in lock_events
        ]

        intents = {}
        results = {}
        index = 1
        while index < len(directory_events):
            intent = directory_events[index]
            expected_intent_fields = {
                "kind", "target", "descriptor_sha256",
                "parent_identity",
            }
            if (
                migration_intent is not None
                and intent.get("target") == self._shared_root_path()
            ):
                expected_intent_fields.update({
                    "prior_descriptor_sha256", "target_identity",
                })
            if (
                intent.get("kind") != "intent"
                or set(intent) != expected_intent_fields
            ):
                return False
            target = intent["target"]
            descriptor = self.directory_descriptors.get(target)
            if (
                descriptor is None
                or target in intents
                or intent["descriptor_sha256"]
                    != hashlib.sha256(_canonical(descriptor)).hexdigest()
            ):
                return False
            try:
                _identity_from_token(intent["parent_identity"])
            except BootstrapRecoveryError:
                return False
            intents[target] = intent
            index += 1
            if index >= len(directory_events):
                return False

            result = directory_events[index]
            if (
                result.get("kind") not in {"created", "preexisting"}
                or set(result) != {
                    "kind", "target", "identity",
                    "descriptor_sha256",
                }
                or result.get("target") != target
                or result.get("descriptor_sha256")
                    != intent["descriptor_sha256"]
            ):
                return False
            try:
                _identity_from_token(result["identity"])
            except BootstrapRecoveryError:
                return False
            results[target] = result
            if (
                migration_intent is not None
                and target == self._shared_root_path()
                and result["identity"]
                    != migration_intent["target_identity"]
            ):
                return False
            index += 1

        if set(intents) != set(results):
            return False
        for target, result in results.items():
            identity = _identity_from_token(result["identity"])
            if (
                not self._verify_directory_for_recovery(
                    target,
                    identity,
                    self.directory_descriptors[target],
                    migration_intent,
                )
                or not self._verify_intent_parent(
                    target,
                    intents[target],
                    results,
                )
            ):
                return False
        if migration_restored is not None:
            from installer.hybrid_directory_plan import (
                legacy_shared_root_descriptor,
            )
            root_identity = _identity_from_token(
                migration_intent["target_identity"]
            )
            if not self._verify_directory(
                self._shared_root_path(),
                root_identity,
                legacy_shared_root_descriptor(),
            ):
                return False
        return True

    def recover_directories(self):
        events = self._events()
        lock_state = self._transaction_lock_state(events)
        if len(events) == 1:
            from installer.hybrid_journal_bootstrap import (
                build_journal_paths,
            )
            if self._transaction_lock_exists(
                str(build_journal_paths(self.configuration).lock)
            ):
                return "UNKNOWN"
            self._append({"kind": "no-side-effects-verified"})
            return "NO-SIDE-EFFECTS"
        if (
            len(events) == 2
            and events[1] == {"kind": "no-side-effects-verified"}
        ):
            from installer.hybrid_journal_bootstrap import (
                build_journal_paths,
            )
            if self._transaction_lock_exists(
                str(build_journal_paths(self.configuration).lock)
            ):
                return "UNKNOWN"
            return "NO-SIDE-EFFECTS"

        try:
            migration_intent, migration_restored = (
                self._shared_root_migration_state(events)
            )
        except BootstrapRecoveryError:
            return "UNKNOWN"
        self._active_shared_root_migration_intent = migration_intent

        intents = {}
        results = {}
        absent = set()
        removed = set()
        transaction_initialized = False
        native_restored = False
        removal_intents = {}
        for event in events[1:]:
            kind = event.get("kind")
            if kind == "intent":
                target = event.get("target")
                descriptor = self.directory_descriptors.get(target)
                expected_fields = {
                    "kind", "target", "descriptor_sha256",
                    "parent_identity",
                }
                if (
                    migration_intent is not None
                    and target == self._shared_root_path()
                ):
                    expected_fields.update({
                        "prior_descriptor_sha256", "target_identity",
                    })
                if (
                    descriptor is None
                    or target in intents
                    or set(event) != expected_fields
                    or event.get("descriptor_sha256")
                        != hashlib.sha256(
                            _canonical(descriptor)
                        ).hexdigest()
                ):
                    return "UNKNOWN"
                try:
                    _identity_from_token(event["parent_identity"])
                except BootstrapRecoveryError:
                    return "UNKNOWN"
                intents[target] = event
            elif kind in {"created", "preexisting"}:
                target = event.get("target")
                descriptor = self.directory_descriptors.get(target)
                if (
                    descriptor is None
                    or target not in intents
                    or target in results
                    or target in absent
                    or set(event) != {
                        "kind", "target", "identity",
                        "descriptor_sha256",
                    }
                    or event.get("descriptor_sha256")
                        != hashlib.sha256(
                            _canonical(descriptor)
                        ).hexdigest()
                ):
                    return "UNKNOWN"
                try:
                    _identity_from_token(event["identity"])
                except BootstrapRecoveryError:
                    return "UNKNOWN"
                if (
                    migration_intent is not None
                    and target == self._shared_root_path()
                    and event["identity"]
                        != migration_intent["target_identity"]
                ):
                    return "UNKNOWN"
                results[target] = event
            elif kind == "absent":
                target = event.get("target")
                descriptor = self.directory_descriptors.get(target)
                if (
                    migration_intent is not None
                    and target == self._shared_root_path()
                ):
                    return "UNKNOWN"
                if (
                    descriptor is None
                    or target not in intents
                    or target in results
                    or target in absent
                    or set(event) != {
                        "kind", "target", "descriptor_sha256",
                        "parent_identity",
                    }
                    or event.get("descriptor_sha256")
                        != hashlib.sha256(
                            _canonical(descriptor)
                        ).hexdigest()
                    or event.get("parent_identity")
                        != intents[target].get("parent_identity")
                ):
                    return "UNKNOWN"
                try:
                    _identity_from_token(event["parent_identity"])
                except BootstrapRecoveryError:
                    return "UNKNOWN"
                absent.add(target)
            elif kind == "removed":
                target = event.get("target")
                if (
                    set(event) != {"kind", "target"}
                    or target not in results
                    or results[target].get("kind") != "created"
                    or target in removed
                ):
                    return "UNKNOWN"
                removed.add(target)
            elif kind == "removal-intent":
                target = event.get("target")
                if (
                    set(event) != {"kind", "target", "identity"}
                    or target not in results
                    or results[target].get("kind") != "created"
                    or target in removal_intents
                    or target in removed
                    or event.get("identity")
                        != results[target].get("identity")
                ):
                    return "UNKNOWN"
                removal_intents[target] = event
            elif kind in {"committed"}:
                return "UNKNOWN"
            elif kind in {
                "provisioning-complete", "rollback-archive", "resource-file-created",
                "resource-file-replaced", "rollback-file-stage",
                "local-key-create-intent", "local-key-ready",
            }:
                continue
            elif kind == "transaction-initialized":
                if (
                    set(event) not in (
                        {"kind"},
                        {"kind", "snapshot_protocol"},
                    )
                    or (
                        "snapshot_protocol" in event
                        and event["snapshot_protocol"] != 1
                    )
                    or transaction_initialized
                ):
                    return "UNKNOWN"
                transaction_initialized = True
            elif kind in {
                "resource-snapshots-started",
                "resource-snapshots-sealed",
                "provisioning-mutations-started",
            }:
                continue
            elif kind == "native-restored":
                if (
                    set(event) != {"kind", "digest"}
                    or native_restored
                    or type(event.get("digest")) is not str
                    or re.fullmatch(r"[0-9a-f]{64}", event["digest"])
                        is None
                ):
                    return "UNKNOWN"
                native_restored = True
            elif kind in {
                "transaction-lock-create-intent",
                "transaction-lock",
                "transaction-lock-historical",
                "transaction-lock-delete-intent",
                "transaction-lock-removed",
            }:
                continue
            elif kind == "shared-root-restored":
                if (
                    migration_intent is None
                    or migration_restored is None
                    or self._shared_root_path() not in results
                ):
                    return "UNKNOWN"
                continue
            elif kind == "restored":
                if (
                    set(event) != {"kind"}
                    or event is not events[-1]
                ):
                    return "UNKNOWN"
            else:
                return "UNKNOWN"
        if transaction_initialized and not native_restored:
            return "UNKNOWN"

        identities = {
            path: _identity_from_token(result["identity"])
            for path, result in results.items()
        }
        pending = set(intents) - set(results) - absent
        if pending:
            if len(pending) != 1 or events[-1].get("kind") == "restored":
                return "UNKNOWN"
            target = next(iter(pending))
            if (
                migration_intent is not None
                and target == self._shared_root_path()
            ):
                expected_identity = _identity_from_token(
                    migration_intent["target_identity"]
                )
                current = self._inspect_migrating_shared_root(
                    target, expected_identity
                )
                if (
                    current is None
                    or not self._verify_intent_parent(
                        target, intents[target], results
                    )
                ):
                    return "UNKNOWN"
                result = {
                    "kind": "preexisting",
                    "target": target,
                    "identity": migration_intent["target_identity"],
                    "descriptor_sha256": intents[target][
                        "descriptor_sha256"
                    ],
                }
                self._append(result)
                results[target] = result
                identities[target] = expected_identity
            else:
                if not self._verify_absent_intent(
                    target, intents[target], results, removed
                ):
                    return "UNKNOWN"
                self._append({
                    "kind": "absent",
                    "target": target,
                    "descriptor_sha256": intents[target][
                        "descriptor_sha256"
                    ],
                    "parent_identity": intents[target]["parent_identity"],
                })
                absent.add(target)

        if set(intents) != set(results) | absent:
            return "UNKNOWN"
        for target in absent:
            if not self._verify_absent_intent(
                target, intents[target], results, removed
            ):
                return "UNKNOWN"

        from installer.hybrid_directory_plan import (
            build_complete_directory_plan,
        )
        plan = {
            path: descriptor
            for _, path, descriptor in build_complete_directory_plan(
                self.configuration.network.name,
                self.configuration.program_files_root,
                self.configuration.program_data_root,
            )
        }
        preconditions = self._verify_cleanup_preconditions(
            intents,
            results,
            identities,
            absent,
            removed,
            removal_intents,
            plan,
            lock_state,
            migration_intent,
        )
        if preconditions != "READY":
            return preconditions
        if not self._recover_transaction_lock(lock_state, results):
            return "UNKNOWN"

        if events[-1].get("kind") == "restored":
            for target, result in results.items():
                identity = _identity_from_token(result["identity"])
                if result["kind"] == "preexisting":
                    if not self._verify_directory_for_recovery(
                        target,
                        identity,
                        self.directory_descriptors[target],
                        migration_intent,
                    ):
                        return "UNKNOWN"
                elif target not in removed or self._directory_exists(target):
                    return "UNKNOWN"
            if migration_intent is not None:
                if migration_restored is None:
                    return "UNKNOWN"
                from installer.hybrid_directory_plan import (
                    legacy_shared_root_descriptor,
                )
                if not self._verify_directory(
                    self._shared_root_path(),
                    _identity_from_token(
                        migration_intent["target_identity"]
                    ),
                    legacy_shared_root_descriptor(),
                ):
                    return "UNKNOWN"
            return "RESTORED"

        by_depth = sorted(
            results,
            key=lambda path: (
                len(PureWindowsPath(path).parts),
                path.casefold(),
            ),
            reverse=True,
        )
        for target in by_depth:
            result = results[target]
            expected_descriptor = plan[target]
            if result["kind"] == "preexisting":
                if not self._verify_directory_for_recovery(
                    target,
                    identities[target],
                    expected_descriptor,
                    migration_intent,
                ):
                    return "UNKNOWN"
                continue
            if target in removed:
                if self._directory_exists(target):
                    return "UNKNOWN"
                continue
            if (
                target in removal_intents
                and not self._directory_exists(target)
            ):
                self._append({"kind": "removed", "target": target})
                removed.add(target)
                continue
            if not self._verify_directory(
                target,
                identities[target],
                expected_descriptor,
            ):
                return "UNKNOWN"
            expected_parent_identity = _identity_from_token(
                intents[target]["parent_identity"]
            )
            parent_path = str(PureWindowsPath(target).parent)
            parent_result = results.get(parent_path)
            actual_parent_identity = (
                identities[parent_path]
                if parent_result is not None
                else self.parent_identity.get("object_id")
                if parent_path == self.configuration.program_data_root
                else None
            )
            if actual_parent_identity != expected_parent_identity:
                return "UNKNOWN"
            handle = self.api.open_handle(
                target,
                self.api.GENERIC_READ
                | self.api.READ_CONTROL
                | self.api.FILE_READ_ATTRIBUTES,
                share_mode=self.api.FILE_SHARE_READ,
            )
            try:
                if self.api.enumerate_directory_names(handle):
                    return "INCOMPLETE"
            finally:
                self.api.close_handle(handle)

            if parent_result is None:
                parent_handle = self.parent_handle
                parent_identity = self.parent_identity
                if parent_path != self.configuration.program_data_root:
                    return "UNKNOWN"
                close_parent = False
            else:
                from installer.hybrid_native_directory import (
                    open_parent_directory_handle,
                )

                parent_handle = open_parent_directory_handle(
                    self.api,
                    parent_path,
                    self.api.GENERIC_READ
                    | self.api.READ_CONTROL
                    | self.api.FILE_READ_ATTRIBUTES,
                )
                parent_identity = self.api.identity(parent_handle)
                close_parent = True
                if (
                    parent_identity.get("object_id")
                        != identities[parent_path]
                    or parent_identity.get("is_reparse") is not False
                    or not self._directory_descriptor_matches_recovery(
                        parent_path,
                        self.api.descriptor(parent_handle),
                        migration_intent,
                    )
                ):
                    self.api.close_handle(parent_handle)
                    return "UNKNOWN"
            try:
                if target not in removal_intents:
                    self._append({
                        "kind": "removal-intent",
                        "target": target,
                        "identity": _object_id(
                            {"object_id": identities[target]}
                        ),
                    })
                removed_ok = self.api.delete_empty_directory_if_identity(
                    target,
                    identities[target],
                    expected_descriptor,
                    parent_path=parent_path,
                    expected_parent_identity=parent_identity.get(
                        "object_id"
                    ),
                    expected_parent_descriptor=(
                        self.api.descriptor(parent_handle)
                    ),
                )
            except Exception:
                if close_parent:
                    self.api.close_handle(parent_handle)
                return "UNKNOWN"
            if close_parent:
                self.api.close_handle(parent_handle)
            if removed_ok is not True:
                return "INCOMPLETE"
            self._append({"kind": "removed", "target": target})
            removed.add(target)
        if migration_intent is not None:
            if migration_restored is None:
                try:
                    if not self._restore_shared_root_policy(
                        migration_intent
                    ):
                        return "UNKNOWN"
                except Exception:
                    return "UNKNOWN"
            else:
                from installer.hybrid_directory_plan import (
                    legacy_shared_root_descriptor,
                )
                if not self._verify_directory(
                    self._shared_root_path(),
                    _identity_from_token(
                        migration_intent["target_identity"]
                    ),
                    legacy_shared_root_descriptor(),
                ):
                    return "UNKNOWN"
        self.finalize_restoration()
        return "RESTORED"

    def _directory_exists(self, path):
        try:
            handle = self.api.open_handle(
                path,
                self.api.FILE_READ_ATTRIBUTES | self.api.READ_CONTROL,
                share_mode=self.api.FILE_SHARE_READ_WRITE,
            )
        except Exception as exc:
            if getattr(exc, "winerror", None) in (2, 3):
                return False
            raise
        self.api.close_handle(handle)
        return True

    def _verify_intent_parent(self, target, intent, results):
        self._last_parent_verification_failure = None
        try:
            expected_parent_identity = _identity_from_token(
                intent["parent_identity"]
            )
        except (KeyError, BootstrapRecoveryError):
            self._last_parent_verification_failure = (
                "recorded-parent-identity-invalid"
            )
            return False

        parent_path = str(PureWindowsPath(target).parent)
        if parent_path == self.configuration.program_data_root:
            handle = self.parent_handle
            expected_descriptor = None
            close_handle = False
            if (
                self.parent_identity.get("object_id")
                != expected_parent_identity
            ):
                self._last_parent_verification_failure = (
                    "retained-parent-identity-mismatch"
                )
                return False
        else:
            parent_result = results.get(parent_path)
            expected_descriptor = self.directory_descriptors.get(
                parent_path
            )
            if parent_result is None or expected_descriptor is None:
                self._last_parent_verification_failure = (
                    "durable-parent-result-missing"
                )
                return False
            try:
                if _identity_from_token(parent_result["identity"]) != (
                    expected_parent_identity
                ):
                    self._last_parent_verification_failure = (
                        "recorded-parent-result-mismatch"
                    )
                    return False
                handle = self.api.open_handle(
                    parent_path,
                    self.api.GENERIC_READ
                    | self.api.READ_CONTROL
                    | self.api.FILE_READ_ATTRIBUTES,
                    share_mode=self.api.FILE_SHARE_READ_WRITE,
                )
            except Exception as exc:
                self._last_parent_verification_failure = (
                    self._verification_exception_reason("open", exc)
                )
                return False
            close_handle = True

        try:
            try:
                self.api.verify_exact_handle_path(handle, parent_path)
            except Exception as exc:
                self._last_parent_verification_failure = (
                    self._verification_exception_reason("handle-path", exc)
                )
                return False
            try:
                identity = self.api.identity(handle)
            except Exception as exc:
                self._last_parent_verification_failure = (
                    self._verification_exception_reason("identity", exc)
                )
                return False
            try:
                descriptor = self.api.descriptor(handle)
            except Exception as exc:
                self._last_parent_verification_failure = (
                    self._verification_exception_reason("descriptor", exc)
                )
                return False
            if identity.get("object_id") != expected_parent_identity:
                self._last_parent_verification_failure = (
                    "native-identity-mismatch"
                )
                return False
            if (
                identity.get("is_disk") is not True
                or identity.get("is_directory") is not True
                or identity.get("is_reparse") is not False
                or identity.get("delete_pending") is not False
                or identity.get("hard_link_count") != 1
            ):
                self._last_parent_verification_failure = (
                    "native-identity-unsafe"
                )
                return False
            if expected_descriptor is not None and not (
                self._directory_descriptor_matches_recovery(
                    parent_path,
                    descriptor,
                    getattr(
                        self,
                        "_active_shared_root_migration_intent",
                        None,
                    ),
                )
            ):
                self._last_parent_verification_failure = (
                    "security-descriptor-mismatch"
                )
                return False
            if (
                handle == self.parent_handle
                and identity != self.parent_identity
            ):
                self._last_parent_verification_failure = (
                    "retained-parent-identity-changed"
                )
                return False
            try:
                self.api.verify_exact_handle_path(handle, parent_path)
                final_identity = self.api.identity(handle)
                final_descriptor = self.api.descriptor(handle)
            except Exception as exc:
                self._last_parent_verification_failure = (
                    self._verification_exception_reason(
                        "final-native-query", exc
                    )
                )
                return False
            if final_identity != identity or final_descriptor != descriptor:
                self._last_parent_verification_failure = (
                    "parent-changed-during-verification"
                )
                return False
            return True
        except Exception as exc:
            self._last_parent_verification_failure = (
                self._verification_exception_reason("native-query", exc)
            )
            return False
        finally:
            if close_handle:
                self.api.close_handle(handle)

    def _verify_absent_intent(self, target, intent, results, removed):
        parent_path = str(PureWindowsPath(target).parent)
        parent_result = results.get(parent_path)
        if (
            parent_result is not None
            and parent_result.get("kind") == "created"
            and parent_path in removed
        ):
            try:
                return (
                    not self._directory_exists(parent_path)
                    and not self._directory_exists(target)
                )
            except Exception:
                return False

        for _ in range(2):
            if not self._verify_intent_parent(
                target, intent, results
            ):
                return False
            try:
                if self._directory_exists(target):
                    return False
            except Exception:
                return False
        return self._verify_intent_parent(target, intent, results)

    def _verify_directory(self, path, expected_identity, descriptor):
        self._last_directory_verification_failure = None
        try:
            handle = self.api.open_handle(
                path,
                self.api.GENERIC_READ
                | self.api.READ_CONTROL
                | self.api.FILE_READ_ATTRIBUTES,
                share_mode=self.api.FILE_SHARE_READ_WRITE,
            )
        except Exception as exc:
            self._last_directory_verification_failure = (
                self._verification_exception_reason("open", exc)
            )
            return False
        try:
            try:
                self.api.verify_exact_handle_path(handle, path)
            except Exception as exc:
                self._last_directory_verification_failure = (
                    self._verification_exception_reason(
                        "handle-path", exc
                    )
                )
                return False
            try:
                identity = self.api.identity(handle)
            except Exception as exc:
                self._last_directory_verification_failure = (
                    self._verification_exception_reason("identity", exc)
                )
                return False
            if identity.get("object_id") != expected_identity:
                self._last_directory_verification_failure = (
                    "native-identity-mismatch"
                )
                return False
            if (
                identity.get("is_disk") is not True
                or identity.get("is_directory") is not True
                or identity.get("is_reparse") is not False
                or identity.get("delete_pending") is not False
                or identity.get("hard_link_count") != 1
            ):
                self._last_directory_verification_failure = (
                    "native-identity-unsafe"
                )
                return False
            try:
                actual_descriptor = self.api.descriptor(handle)
            except Exception as exc:
                self._last_directory_verification_failure = (
                    self._verification_exception_reason("descriptor", exc)
                )
                return False
            if actual_descriptor != descriptor:
                self._last_directory_verification_failure = (
                    "security-descriptor-mismatch"
                )
                return False
            try:
                self.api.verify_exact_handle_path(handle, path)
                final_identity = self.api.identity(handle)
                final_descriptor = self.api.descriptor(handle)
            except Exception as exc:
                self._last_directory_verification_failure = (
                    self._verification_exception_reason(
                        "final-native-query", exc
                    )
                )
                return False
            if (
                final_identity != identity
                or final_descriptor != actual_descriptor
            ):
                self._last_directory_verification_failure = (
                    "directory-changed-during-verification"
                )
                return False
            return True
        except Exception as exc:
            self._last_directory_verification_failure = (
                self._verification_exception_reason("native-query", exc)
            )
            return False
        finally:
            self.api.close_handle(handle)

    @staticmethod
    def _verification_exception_reason(operation, exc):
        error = getattr(exc, "winerror", None)
        if type(error) is not int:
            error = getattr(exc, "errno", None)
        if type(error) is int:
            return f"{operation}-failed:winerror={error}"
        return f"{operation}-failed"

    def close(self):
        if self._closed:
            return
        self._closed = True
        try:
            self.api.close_handle(self.handle)
        finally:
            try:
                self.api.close_handle(self.lock_handle)
            finally:
                self.api.close_handle(self.parent_handle)


def _identity_from_token(value):
    if type(value) is not str or value.count(":") != 1:
        raise BootstrapRecoveryError("Recorded directory identity is invalid")
    volume, object_id = value.split(":", 1)
    if not volume.isdecimal() or not object_id:
        raise BootstrapRecoveryError("Recorded directory identity is invalid")
    return int(volume), object_id

