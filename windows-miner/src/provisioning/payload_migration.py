from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
import re
import secrets
import tempfile
from pathlib import Path, PureWindowsPath


class PayloadMigrationError(RuntimeError):
    pass


_HEX = re.compile(r"[0-9A-F]{64}")
_SAFE_PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,179}")
SOURCE_DESTINATION = "src/provisioning/rpc_credentials.py"
RUNTIME_DESTINATION = "miner-python/src/provisioning/rpc_credentials.py"
TRUSTED_MIGRATION_BACKUP = "M26G18C13D-pre-20261127-041703"


@dataclass(frozen=True)
class VerifiedMigration:
    source_destination: str
    runtime_destination: str
    old_sha256: str
    new_sha256: str
    old_bytes: bytes
    new_bytes: bytes
    previous_manifest_sha256: str
    corrected_manifest_sha256: str
    inventory_count: int
    previous_operations: tuple[tuple[str, str, str], ...]


@dataclass(frozen=True)
class MigrationAuthorization:
    profile_id: str
    journal_sha256: str
    previous_manifest_sha256: str
    corrected_manifest_sha256: str
    destination: str
    old_sha256: str
    new_sha256: str
    confirmation_sha256: str


def _digest(value, description):
    if type(value) is not str or not _HEX.fullmatch(value):
        raise PayloadMigrationError(f"Invalid {description}")
    return value


def _hash(data):
    return hashlib.sha256(data).hexdigest().upper()


def read_verified_file(path, expected_sha256):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise PayloadMigrationError("Invalid migration source")
    data = path.read_bytes()
    if _hash(data) != _digest(expected_sha256, "payload digest"):
        raise PayloadMigrationError("Migration hash mismatch")
    return data


def parse_manifest(path, *, expected_count=None):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise PayloadMigrationError("Invalid manifest")
    if expected_count is not None and (
        type(expected_count) is not int or expected_count <= 0
    ):
        raise PayloadMigrationError("Invalid expected manifest inventory")
    inventory = {}
    normalized_destinations = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        if not re.fullmatch(r"[0-9A-Fa-f]{64}  [^\r\n]+", raw):
            raise PayloadMigrationError("Malformed manifest entry")
        digest, destination = raw.split("  ", 1)
        parts = destination.split("/")
        if (
            not destination
            or "\\" in destination
            or destination.startswith("/")
            or any(
                not _SAFE_PART.fullmatch(part)
                or part in (".", "..")
                or part.endswith(".")
                for part in parts
            )
        ):
            raise PayloadMigrationError("Unsafe manifest destination")
        normalized_destination = destination.casefold()
        if normalized_destination in normalized_destinations:
            raise PayloadMigrationError("Duplicate manifest destination")
        normalized_destinations.add(normalized_destination)
        inventory[destination] = digest.upper()
    if expected_count is not None and len(inventory) != expected_count:
        raise PayloadMigrationError("Manifest inventory differs from plan")
    return inventory


def _safe_destination(value):
    if type(value) is not str:
        return False
    parts = value.split("/")
    return bool(parts) and all(
        _SAFE_PART.fullmatch(part)
        and part not in (".", "..")
        and not part.endswith(".")
        for part in parts
    )


def _plan_source_path(source, root):
    if type(source) is not str or not source:
        raise PayloadMigrationError("Invalid authenticated plan source")
    source_path = Path(source)
    if not source_path.is_absolute():
        source_path = root / Path(*source.replace("\\", "/").split("/"))
    try:
        relative = source_path.resolve(strict=True).relative_to(
            root.resolve(strict=True)
        )
    except (OSError, ValueError) as exc:
        raise PayloadMigrationError(
            "Authenticated plan source escapes payload root"
        ) from exc
    value = relative.as_posix()
    if not _safe_destination(value):
        raise PayloadMigrationError("Unsafe authenticated plan source")
    return value


def _previous_plan_operations(
    *,
    repo,
    plan,
    previous_inventory,
    corrected_inventory,
):
    if (
        type(getattr(plan, "operations", None)) not in (tuple, list)
        or type(getattr(plan, "source_inventory", None)) not in (tuple, list)
        or Path(getattr(plan, "payload_root", "")).resolve()
            != repo.resolve()
    ):
        raise PayloadMigrationError("Authenticated installation plan required")

    plan_inventory = {}
    for entry in plan.source_inventory:
        if (
            type(entry) not in (tuple, list)
            or len(entry) != 2
            or type(entry[0]) is not str
            or type(entry[1]) is not str
            or entry[0] in plan_inventory
        ):
            raise PayloadMigrationError("Invalid installation plan inventory")
        plan_inventory[entry[0]] = entry[1].upper()
    if plan_inventory != corrected_inventory:
        raise PayloadMigrationError(
            "Corrected manifest differs from authenticated plan"
        )

    previous_operations = {}
    referenced_sources = set()
    seen_destinations = set()
    destination_sources = {}
    direct_source_destinations = {}
    for operation in plan.operations:
        destination = getattr(operation, "destination", None)
        operation_type = getattr(operation, "operation", None)
        digest = getattr(operation, "sha256", None)
        source = getattr(operation, "source", None)
        if (
            not _safe_destination(destination)
            or destination.casefold() in seen_destinations
            or operation_type not in ("directory", "copy", "extract")
            or type(digest) is not str
        ):
            raise PayloadMigrationError(
                "Ambiguous authenticated installation operation"
            )
        seen_destinations.add(destination.casefold())
        if operation_type == "directory":
            if digest != "":
                raise PayloadMigrationError(
                    "Invalid authenticated directory operation"
                )
            previous_digest = ""
        else:
            source_path = _plan_source_path(source, repo)
            referenced_sources.add(source_path)
            destination_sources[destination] = source_path
            previous_digest = previous_inventory.get(source_path)
            corrected_digest = corrected_inventory.get(source_path)
            if corrected_digest is None:
                raise PayloadMigrationError(
                    "Installation operation lacks manifest source"
                )
            if previous_digest is None:
                if operation_type != "copy":
                    raise PayloadMigrationError(
                        "Added extraction operation is not authenticated"
                    )
                if corrected_digest != digest.upper():
                    raise PayloadMigrationError(
                        "Corrected operation differs from manifest"
                    )
                previous_operations[destination] = (
                    operation_type,
                    "",
                )
                continue
            if operation_type == "copy":
                previous_destination = direct_source_destinations.get(
                    source_path
                )
                if (
                    previous_destination is not None
                    and previous_destination != destination
                ):
                    raise PayloadMigrationError(
                        "Ambiguous source-to-runtime mapping"
                    )
                direct_source_destinations[source_path] = destination
                if corrected_digest != digest.upper():
                    raise PayloadMigrationError(
                        "Corrected operation differs from manifest"
                    )
            elif previous_digest != corrected_digest:
                raise PayloadMigrationError(
                    "Changed archive cannot authenticate old extraction"
                )
        previous_operations[destination] = (
            operation_type,
            previous_digest,
        )

    if (
        destination_sources.get(RUNTIME_DESTINATION)
            != SOURCE_DESTINATION
        or previous_operations.get(RUNTIME_DESTINATION)
            != ("copy", previous_inventory.get(SOURCE_DESTINATION))
    ):
        raise PayloadMigrationError(
            "RPC credentials source-to-runtime mapping is invalid"
        )
    return tuple(
        (destination, operation_type, digest)
        for destination, (operation_type, digest) in sorted(
            previous_operations.items()
        )
    )


def authorization_digest(authorization):
    values = (
        authorization.profile_id,
        authorization.journal_sha256,
        authorization.previous_manifest_sha256,
        authorization.corrected_manifest_sha256,
        authorization.destination,
        authorization.old_sha256,
        authorization.new_sha256,
        authorization.confirmation_sha256,
    )
    return _hash("|".join(values).encode("ascii"))


def authorize_migration(
    *,
    profile_id,
    journal_sha256,
    previous_manifest_sha256,
    corrected_manifest_sha256,
    destination,
    old_sha256,
    new_sha256,
    confirmation,
):
    if type(profile_id) is not str or profile_id != "HP-TRIAL-02":
        raise PayloadMigrationError("Unauthorized migration profile")
    if type(confirmation) is not str or not confirmation:
        raise PayloadMigrationError("Explicit migration authorization required")
    journal_sha256 = _digest(journal_sha256, "journal binding")
    previous_manifest_sha256 = _digest(
        previous_manifest_sha256, "previous manifest binding"
    )
    corrected_manifest_sha256 = _digest(
        corrected_manifest_sha256, "corrected manifest binding"
    )
    old_sha256 = _digest(old_sha256, "old payload digest")
    new_sha256 = _digest(new_sha256, "new payload digest")
    if (
        previous_manifest_sha256 == corrected_manifest_sha256
        or destination != RUNTIME_DESTINATION
        or old_sha256 == new_sha256
    ):
        raise PayloadMigrationError("Stale or unauthorized migration")
    return MigrationAuthorization(
        profile_id,
        journal_sha256,
        previous_manifest_sha256,
        corrected_manifest_sha256,
        destination,
        old_sha256,
        new_sha256,
        _hash(confirmation.encode("ascii")),
    )


def prepare_hp_trial02_migration(
    repo,
    *,
    plan,
    expected_manifest_sha256,
    previous_manifest_sha256,
    journal_sha256,
    confirmation,
    manifest_path,
):
    repo = Path(repo)
    _digest(expected_manifest_sha256, "corrected manifest digest")
    _digest(previous_manifest_sha256, "previous manifest digest")
    _digest(journal_sha256, "journal binding")
    if type(confirmation) is not str or not confirmation:
        raise PayloadMigrationError("Explicit migration authorization required")
    manifest_path = Path(manifest_path)
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise PayloadMigrationError("Corrected manifest unavailable")
    corrected_raw = manifest_path.read_bytes()
    if _hash(corrected_raw) != expected_manifest_sha256:
        raise PayloadMigrationError("Corrected manifest binding mismatch")

    backup = repo / "source-backups" / TRUSTED_MIGRATION_BACKUP
    old_manifest = backup / manifest_path.name
    old_raw = read_verified_file(
        old_manifest,
        previous_manifest_sha256,
    )
    old_inventory = parse_manifest(old_manifest)
    new_inventory = parse_manifest(manifest_path)
    previous_operations = _previous_plan_operations(
        repo=repo,
        plan=plan,
        previous_inventory=old_inventory,
        corrected_inventory=new_inventory,
    )
    if (
        Path(plan.payload_manifest).resolve(strict=True)
            != manifest_path.resolve(strict=True)
        or plan.manifest_sha256.upper() != expected_manifest_sha256
    ):
        raise PayloadMigrationError(
            "Corrected manifest is not the selected plan"
        )

    old_sha = old_inventory[SOURCE_DESTINATION]
    new_sha = new_inventory[SOURCE_DESTINATION]
    old_bytes = read_verified_file(backup / SOURCE_DESTINATION, old_sha)
    new_bytes = read_verified_file(repo / SOURCE_DESTINATION, new_sha)
    for destination, expected in new_inventory.items():
        if destination == SOURCE_DESTINATION:
            continue
        read_verified_file(repo / destination, expected)
    if old_bytes == new_bytes:
        raise PayloadMigrationError("No payload change")
    authorize_migration(
        profile_id="HP-TRIAL-02",
        journal_sha256=journal_sha256,
        previous_manifest_sha256=_hash(old_raw),
        corrected_manifest_sha256=expected_manifest_sha256,
        destination=RUNTIME_DESTINATION,
        old_sha256=old_sha,
        new_sha256=new_sha,
        confirmation=confirmation,
    )
    return VerifiedMigration(
        SOURCE_DESTINATION,
        RUNTIME_DESTINATION,
        old_sha,
        new_sha,
        old_bytes,
        new_bytes,
        _hash(old_raw),
        expected_manifest_sha256,
        len(new_inventory),
        previous_operations,
    )


_PHASES = (
    "intent-persisted",
    "staging",
    "staging-verified",
    "replacing",
    "replacement-verified",
    "committed",
)
_NEXT = {
    "intent-persisted": {"staging"},
    "staging": {"staging", "staging-verified"},
    "staging-verified": {"replacing"},
    "replacing": {"replacing", "replacement-verified"},
    "replacement-verified": {"committed"},
    "committed": set(),
}
_TX_FIELDS = {
    "phase", "profile_id", "journal_sha256",
    "previous_manifest_sha256", "corrected_manifest_sha256",
    "destination", "old_sha256", "new_sha256", "old_size",
    "new_size", "authorization_sha256", "confirmation_sha256",
    "old_identity", "parent_identity", "staging_name",
    "staging_identity", "new_identity", "file_descriptor",
    "parent_descriptor",
}
_LEGACY_TX_FIELDS = {"phase", "old_sha256", "new_sha256"}


def is_legacy_migration_marker(tx):
    return (
        type(tx) is dict
        and set(tx) == _LEGACY_TX_FIELDS
        and tx["phase"] in ("staging", "replacing")
        and type(tx["old_sha256"]) is str
        and _HEX.fullmatch(tx["old_sha256"]) is not None
        and type(tx["new_sha256"]) is str
        and _HEX.fullmatch(tx["new_sha256"]) is not None
    )


def _validate_transaction(tx):
    if type(tx) is not dict or set(tx) != _TX_FIELDS:
        raise PayloadMigrationError("Invalid migration transaction schema")
    if tx["phase"] not in _PHASES or tx["profile_id"] != "HP-TRIAL-02":
        raise PayloadMigrationError("Invalid migration transaction state")
    for field in (
        "journal_sha256", "previous_manifest_sha256",
        "corrected_manifest_sha256", "old_sha256", "new_sha256",
        "authorization_sha256", "confirmation_sha256",
    ):
        _digest(tx[field], field)
    if (
        tx["destination"] != RUNTIME_DESTINATION
        or type(tx["old_size"]) is not int
        or type(tx["new_size"]) is not int
        or tx["old_size"] <= 0
        or tx["new_size"] <= 0
    ):
        raise PayloadMigrationError("Invalid migration transaction binding")
    auth = MigrationAuthorization(
        tx["profile_id"], tx["journal_sha256"],
        tx["previous_manifest_sha256"], tx["corrected_manifest_sha256"],
        tx["destination"], tx["old_sha256"], tx["new_sha256"],
        tx["confirmation_sha256"],
    )
    if authorization_digest(auth) != tx["authorization_sha256"]:
        raise PayloadMigrationError("Migration authorization digest mismatch")
    for field in ("old_identity", "parent_identity", "staging_identity", "new_identity"):
        value = tx[field]
        if value is not None and (
            type(value) not in (tuple, list)
            or len(value) != 2
            or type(value[0]) is not int
            or type(value[1]) is not str
        ):
            raise PayloadMigrationError("Invalid migration object identity")
    for field in ("file_descriptor", "parent_descriptor"):
        if tx[field] is not None and type(tx[field]) is not dict:
            raise PayloadMigrationError("Invalid migration security descriptor")
    if tx["staging_name"] is not None and (
        type(tx["staging_name"]) is not str
        or not re.fullmatch(r"\.vaqyron-migrate-[0-9a-f]{32}", tx["staging_name"])
    ):
        raise PayloadMigrationError("Invalid staging name")
    if tx["phase"] != "intent-persisted" and tx["staging_name"] is None:
        raise PayloadMigrationError("Migration phase lacks staging name")
    if tx["phase"] in (
        "staging-verified",
        "replacing",
        "replacement-verified",
        "committed",
    ) and tx["staging_identity"] is None:
        raise PayloadMigrationError("Migration phase lacks staging identity")
    if tx["phase"] in ("replacement-verified", "committed"):
        if (
            tx["new_identity"] is None
            or tx["new_identity"] != tx["staging_identity"]
        ):
            raise PayloadMigrationError(
                "Verified replacement identity is not bound to staging"
            )
    elif tx["new_identity"] is not None:
        raise PayloadMigrationError(
            "Unverified migration phase contains replacement identity"
        )


def validate_transaction_transition(previous, transaction):
    _validate_transaction(transaction)
    if previous is None:
        if transaction["phase"] != "intent-persisted":
            raise PayloadMigrationError("Migration intent must be persisted first")
        return
    if is_legacy_migration_marker(previous):
        if (
            transaction["phase"] != "intent-persisted"
            or previous["old_sha256"] != transaction["old_sha256"]
            or previous["new_sha256"] != transaction["new_sha256"]
        ):
            raise PayloadMigrationError(
                "Legacy migration marker does not bind to authenticated intent"
            )
        return
    _validate_transaction(previous)
    if (
        previous["authorization_sha256"]
        != transaction["authorization_sha256"]
    ):
        raise PayloadMigrationError("Unexpected duplicate migration")
    if transaction["phase"] not in _NEXT[previous["phase"]]:
        raise PayloadMigrationError("Illegal migration state transition")
    for key in (
        "profile_id", "journal_sha256", "previous_manifest_sha256",
        "corrected_manifest_sha256", "destination", "old_sha256",
        "new_sha256", "old_size", "new_size",
        "authorization_sha256", "confirmation_sha256",
        "old_identity", "parent_identity", "file_descriptor",
        "parent_descriptor",
    ):
        if previous[key] is not None and transaction[key] != previous[key]:
            raise PayloadMigrationError("Migration evidence changed")
    for key in ("staging_name", "staging_identity", "new_identity"):
        if previous[key] is not None and transaction[key] != previous[key]:
            raise PayloadMigrationError("Migration object identity changed")


class DurableMigrationJournal:
    def __init__(self, path):
        self.path = Path(path)

    def load(self):
        if not self.path.is_file() or self.path.is_symlink():
            raise PayloadMigrationError("Missing migration transaction")
        tx = json.loads(self.path.read_text(encoding="utf-8"))
        _validate_transaction(tx)
        return tx

    def exists(self):
        return self.path.exists()

    def persist(self, transaction):
        _validate_transaction(transaction)
        previous = None
        if self.path.exists():
            previous = self.load()
        validate_transaction_transition(previous, transaction)

        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(
            prefix=".migration-", suffix=".tmp", dir=str(self.path.parent)
        )
        try:
            data = json.dumps(
                transaction, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
            with os.fdopen(fd, "wb", closefd=True) as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp_name, self.path)
        except BaseException:
            try:
                os.unlink(temp_name)
            except FileNotFoundError:
                pass
            raise


class InstallationMigrationJournal:
    def __init__(self, installation_state_store):
        self.store = installation_state_store

    def load(self):
        current = self.store.load()
        transaction = current["native_payload_transaction"].get(
            "payload_migration"
        )
        if transaction is None:
            raise PayloadMigrationError("Missing migration transaction")
        _validate_transaction(transaction)
        return transaction

    def exists(self):
        try:
            transaction = self.store.load()["native_payload_transaction"].get(
                "payload_migration"
            )
            return (
                transaction is not None
                and not is_legacy_migration_marker(transaction)
            )
        except Exception as exc:
            if type(exc).__name__ == "FileNotFoundError":
                return False
            raise

    def persist(self, transaction):
        current, _ = self.store.load_stable_snapshot()
        native_transaction = dict(current["native_payload_transaction"])
        transition = native_transaction.get("manifest_transition")
        if (
            type(transition) is not dict
            or transition.get("profile_id") != transaction["profile_id"]
            or transition.get("source_journal_sha256")
                != transaction["journal_sha256"]
            or transition.get("from_sha256")
                != transaction["previous_manifest_sha256"]
            or transition.get("to_sha256")
                != transaction["corrected_manifest_sha256"]
            or transition.get("authorization_sha256")
                != transaction["confirmation_sha256"]
        ):
            raise PayloadMigrationError(
                "Migration journal is not bound to manifest transition"
            )
        previous = native_transaction.get("payload_migration")
        validate_transaction_transition(previous, transaction)
        native_transaction["payload_migration"] = transaction
        if transaction["phase"] == "committed":
            destination = transaction["destination"]
            record = native_transaction["records"].get(destination)
            if (
                record is None
                or record["status"] != "verified"
                or record["operation"] != "copy"
                or record["sha256"] != transaction["old_sha256"]
                or record["bytes"] != transaction["old_size"]
                or tuple(record["identity"]) != tuple(transaction["old_identity"])
                or tuple(record["parent_identity"])
                    != tuple(transaction["parent_identity"])
            ):
                raise PayloadMigrationError(
                    "Committed migration does not match old journal record"
                )
            updated = dict(record)
            updated["sha256"] = transaction["new_sha256"]
            updated["bytes"] = transaction["new_size"]
            updated["identity"] = transaction["new_identity"]
            updated["status"] = "verified"
            native_transaction["records"] = dict(native_transaction["records"])
            native_transaction["records"][destination] = updated
        from provisioning.install_state import InstallationStatus
        self.store.save(
            InstallationStatus(current["status"]),
            native_payload_transaction=native_transaction,
            _payload_migration_expected=current,
        )


def _initial_transaction(migration, authorization, old_proof, parent_proof,
                         file_descriptor, parent_descriptor):
    return {
        "phase": "intent-persisted",
        "profile_id": authorization.profile_id,
        "journal_sha256": authorization.journal_sha256,
        "previous_manifest_sha256": authorization.previous_manifest_sha256,
        "corrected_manifest_sha256": authorization.corrected_manifest_sha256,
        "destination": authorization.destination,
        "old_sha256": authorization.old_sha256,
        "new_sha256": authorization.new_sha256,
        "old_size": len(migration.old_bytes),
        "new_size": len(migration.new_bytes),
        "authorization_sha256": authorization_digest(authorization),
        "confirmation_sha256": authorization.confirmation_sha256,
        "old_identity": list(old_proof["identity"]),
        "parent_identity": list(parent_proof["identity"]),
        "staging_name": None,
        "staging_identity": None,
        "new_identity": None,
        "file_descriptor": file_descriptor,
        "parent_descriptor": parent_descriptor,
    }


class WindowsNativeMigrationBoundary:
    def __init__(
        self,
        api,
        *,
        parent_handle,
        parent_identity,
        parent_descriptor,
        file_descriptor,
        destination_name,
        old_sha256,
        new_sha256,
        old_size,
        new_size,
    ):
        self.api = api
        self.parent_handle = parent_handle
        self.parent_identity = parent_identity
        self.parent_descriptor = parent_descriptor
        self.file_descriptor = file_descriptor
        self.destination_name = destination_name
        self.old_sha256 = old_sha256
        self.new_sha256 = new_sha256
        self.old_size = old_size
        self.new_size = new_size

    def inspect_destination(self, destination):
        if destination != RUNTIME_DESTINATION:
            raise PayloadMigrationError("Unexpected native migration destination")
        proof = self.api.inspect_authenticated_payload(
            self.parent_handle,
            expected_parent_identity=self.parent_identity,
            expected_parent_descriptor=self.parent_descriptor,
            relative_name=self.destination_name,
            file_descriptor=self.file_descriptor,
            staging=False,
        )
        if proof is None:
            return {"state": "missing"}
        digest = proof.get("sha256")
        size = proof.get("size")
        if digest == self.old_sha256 and size == self.old_size:
            proof["state"] = "old"
        elif digest == self.new_sha256 and size == self.new_size:
            proof["state"] = "new"
        else:
            proof["state"] = "unexpected"
        return proof

    def stage_payload(
        self,
        destination,
        payload,
        digest,
        size,
        parent_proof,
        file_descriptor,
        staging_name,
    ):
        if (
            destination != RUNTIME_DESTINATION
            or tuple(parent_proof["identity"]) != tuple(self.parent_identity)
            or file_descriptor != self.file_descriptor
            or size != len(payload)
        ):
            raise PayloadMigrationError("Native migration staging binding mismatch")
        return self.api.stage_authenticated_payload(
            self.parent_handle,
            expected_parent_identity=self.parent_identity,
            expected_parent_descriptor=self.parent_descriptor,
            staging_name=staging_name,
            payload=payload,
            expected_sha256=digest,
            file_descriptor=self.file_descriptor,
        )

    def inspect_staging(self, destination, staging_name):
        if destination != RUNTIME_DESTINATION:
            raise PayloadMigrationError("Unexpected staging destination")
        return self.api.inspect_authenticated_payload(
            self.parent_handle,
            expected_parent_identity=self.parent_identity,
            expected_parent_descriptor=self.parent_descriptor,
            relative_name=staging_name,
            file_descriptor=self.file_descriptor,
            staging=True,
        )

    def replace_payload(self, destination, transaction):
        if destination != RUNTIME_DESTINATION:
            raise PayloadMigrationError("Unexpected replacement destination")
        return self.api.replace_authenticated_payload(
            self.parent_handle,
            expected_parent_identity=self.parent_identity,
            expected_parent_descriptor=self.parent_descriptor,
            destination_name=self.destination_name,
            expected_old_identity=tuple(transaction["old_identity"]),
            expected_old_sha256=transaction["old_sha256"],
            expected_old_size=transaction["old_size"],
            staging_name=transaction["staging_name"],
            expected_staging_identity=tuple(transaction["staging_identity"]),
            expected_new_sha256=transaction["new_sha256"],
            expected_new_size=transaction["new_size"],
            file_descriptor=self.file_descriptor,
        )


def execute_authenticated_migration(
    *,
    migration,
    authorization,
    journal,
    native_boundary,
    old_proof,
    parent_proof,
    file_descriptor,
    parent_descriptor,
    interruption=None,
):
    if type(migration) is not VerifiedMigration:
        raise PayloadMigrationError("Verified migration required")
    if type(authorization) is not MigrationAuthorization:
        raise PayloadMigrationError("Authenticated migration authorization required")
    if (
        authorization.destination != migration.runtime_destination
        or authorization.old_sha256 != migration.old_sha256
        or authorization.new_sha256 != migration.new_sha256
        or authorization.previous_manifest_sha256
            != migration.previous_manifest_sha256
        or authorization.corrected_manifest_sha256
            != migration.corrected_manifest_sha256
    ):
        raise PayloadMigrationError("Migration authorization mismatch")
    expected_authorization = authorization_digest(authorization)
    if journal.exists():
        tx = journal.load()
        if (
            tx["authorization_sha256"] != expected_authorization
            or tx["journal_sha256"] != authorization.journal_sha256
            or tx["old_sha256"] != migration.old_sha256
            or tx["new_sha256"] != migration.new_sha256
            or tx["old_size"] != len(migration.old_bytes)
            or tx["new_size"] != len(migration.new_bytes)
            or tx["old_identity"] != list(old_proof["identity"])
            or tx["parent_identity"] != list(parent_proof["identity"])
            or tx["file_descriptor"] != file_descriptor
            or tx["parent_descriptor"] != parent_descriptor
        ):
            raise PayloadMigrationError("Stale migration authorization")
    else:
        if interruption == "before-intent":
            raise PayloadMigrationError("Interrupted before migration intent")
        observed = native_boundary.inspect_destination(
            migration.runtime_destination
        )
        if (
            type(observed) is not dict
            or observed.get("state") != "old"
            or observed.get("sha256") != migration.old_sha256
            or observed.get("size") != len(migration.old_bytes)
            or tuple(observed.get("identity", ()))
                != tuple(old_proof["identity"])
            or tuple(observed.get("parent_identity", ()))
                != tuple(parent_proof["identity"])
            or observed.get("descriptor") != file_descriptor
            or observed.get("parent_descriptor") != parent_descriptor
        ):
            raise PayloadMigrationError(
                "Old destination identity is not authenticated"
            )
        tx = _initial_transaction(
            migration, authorization, old_proof, parent_proof,
            file_descriptor, parent_descriptor,
        )
        journal.persist(tx)
        if interruption == "after-intent":
            raise PayloadMigrationError("Interrupted after migration intent")

    current = native_boundary.inspect_destination(
        migration.runtime_destination
    )
    if current.get("state") == "new":
        if (
            current.get("sha256") != migration.new_sha256
            or current.get("size") != len(migration.new_bytes)
            or current.get("descriptor") != file_descriptor
            or tx["staging_identity"] is None
            or tuple(current.get("identity", ()))
                != tuple(tx["staging_identity"])
            or tuple(current.get("parent_identity", ()))
                != tuple(parent_proof["identity"])
            or current.get("parent_descriptor") != parent_descriptor
            or (
                tx["phase"] == "replacement-verified"
                and tx["new_identity"] != list(current["identity"])
            )
        ):
            raise PayloadMigrationError("Unexpected replacement state")
        if tx["phase"] == "committed":
            return tx
        if tx["phase"] != "replacing" and tx["phase"] != "replacement-verified":
            raise PayloadMigrationError(
                "Physical replacement occurred in an invalid transaction phase"
            )
        tx["new_identity"] = list(current["identity"])
        if tx["phase"] == "replacing":
            tx["phase"] = "replacement-verified"
            journal.persist(tx)
    elif (
        current.get("state") != "old"
        or current.get("sha256") != migration.old_sha256
        or current.get("size") != len(migration.old_bytes)
        or tuple(current.get("identity", ())) != tuple(tx["old_identity"])
        or current.get("descriptor") != file_descriptor
        or tuple(current.get("parent_identity", ()))
            != tuple(parent_proof["identity"])
        or current.get("parent_descriptor") != parent_descriptor
    ):
        raise PayloadMigrationError("Unexpected or ambiguous destination state")

    if tx["phase"] == "intent-persisted":
        tx["phase"] = "staging"
        tx["staging_name"] = ".vaqyron-migrate-" + secrets.token_hex(16)
        journal.persist(tx)
    if tx["phase"] == "staging":
        stage_proof = None
        if tx["staging_name"] is not None:
            stage_proof = native_boundary.inspect_staging(
                migration.runtime_destination,
                tx["staging_name"],
            )
        if tx["staging_identity"] is None:
            if stage_proof is None:
                stage = native_boundary.stage_payload(
                    migration.runtime_destination,
                    migration.new_bytes,
                    migration.new_sha256,
                    len(migration.new_bytes),
                    parent_proof,
                    file_descriptor,
                    staging_name=tx["staging_name"],
                )
                stage_proof = native_boundary.inspect_staging(
                    migration.runtime_destination,
                    tx["staging_name"],
                )
                if (
                    type(stage) is not dict
                    or stage_proof is None
                    or tuple(stage.get("identity", ()))
                        != tuple(stage_proof.get("identity", ()))
                ):
                    raise PayloadMigrationError(
                        "Staging creation identity is ambiguous"
                    )
            if (
                type(stage_proof) is not dict
                or stage_proof.get("sha256") != migration.new_sha256
                or stage_proof.get("size") != len(migration.new_bytes)
                or stage_proof.get("descriptor") != file_descriptor
                or tuple(stage_proof.get("parent_identity", ()))
                    != tuple(parent_proof["identity"])
                or stage_proof.get("parent_descriptor") != parent_descriptor
            ):
                raise PayloadMigrationError("Untrusted staging object")
            tx["staging_identity"] = list(stage_proof["identity"])
            journal.persist(tx)
        if interruption == "during-staging":
            raise PayloadMigrationError("Interrupted during protected staging")
        stage_proof = native_boundary.inspect_staging(
            migration.runtime_destination,
            tx["staging_name"],
        )
        if (
            type(stage_proof) is not dict
            or tuple(stage_proof.get("identity", ()))
                != tuple(tx["staging_identity"])
            or stage_proof.get("sha256") != migration.new_sha256
            or stage_proof.get("size") != len(migration.new_bytes)
            or stage_proof.get("descriptor") != file_descriptor
            or tuple(stage_proof.get("parent_identity", ()))
                != tuple(parent_proof["identity"])
            or stage_proof.get("parent_descriptor") != parent_descriptor
        ):
            raise PayloadMigrationError("Protected staging verification failed")
        tx["phase"] = "staging-verified"
        journal.persist(tx)
    if interruption == "after-staging":
        raise PayloadMigrationError("Interrupted after staging verification")

    if tx["phase"] == "staging-verified":
        tx["phase"] = "replacing"
        journal.persist(tx)
    if tx["phase"] == "replacing" and current.get("state") == "old":
        stage_proof = native_boundary.inspect_staging(
            migration.runtime_destination,
            tx["staging_name"],
        )
        if (
            type(stage_proof) is not dict
            or tuple(stage_proof.get("identity", ()))
                != tuple(tx["staging_identity"])
            or stage_proof.get("sha256") != migration.new_sha256
            or stage_proof.get("size") != len(migration.new_bytes)
            or stage_proof.get("descriptor") != file_descriptor
        ):
            raise PayloadMigrationError("Staging changed before replacement")
        replacement_proof = native_boundary.replace_payload(
            migration.runtime_destination,
            tx,
        )
        if interruption == "during-replacement":
            raise PayloadMigrationError("Interrupted during replacement")
        if (
            type(replacement_proof) is not dict
            or tuple(replacement_proof.get("identity", ()))
                != tuple(tx["staging_identity"])
        ):
            raise PayloadMigrationError("Native replacement failure")
        tx["new_identity"] = list(replacement_proof["identity"])
        tx["phase"] = "replacement-verified"
        journal.persist(tx)

    actual = native_boundary.inspect_destination(
        migration.runtime_destination
    )
    if (
        actual.get("state") != "new"
        or tuple(actual.get("identity", ())) != tuple(tx["new_identity"])
        or actual.get("sha256") != migration.new_sha256
        or actual.get("size") != len(migration.new_bytes)
        or actual.get("descriptor") != file_descriptor
        or tuple(actual.get("parent_identity", ()))
            != tuple(parent_proof["identity"])
        or actual.get("parent_descriptor") != parent_descriptor
    ):
        raise PayloadMigrationError("Physical replacement readback failed")
    if interruption == "before-commit":
        raise PayloadMigrationError("Interrupted before migration commit")
    if tx["phase"] == "replacement-verified":
        tx["phase"] = "committed"
        journal.persist(tx)
    return tx


def reconcile_interrupted_migration(*, journal, native_boundary, migration):
    tx = journal.load()
    if (
        tx["destination"] != migration.runtime_destination
        or tx["old_sha256"] != migration.old_sha256
        or tx["new_sha256"] != migration.new_sha256
        or tx["previous_manifest_sha256"]
            != migration.previous_manifest_sha256
        or tx["corrected_manifest_sha256"]
            != migration.corrected_manifest_sha256
    ):
        raise PayloadMigrationError("Stale migration transaction")
    destination = native_boundary.inspect_destination(tx["destination"])
    if (
        type(destination) is not dict
        or tuple(destination.get("parent_identity", ()))
            != tuple(tx["parent_identity"])
        or destination.get("parent_descriptor") != tx["parent_descriptor"]
    ):
        raise PayloadMigrationError("Unexpected migration parent")
    if (
        destination.get("state") == "old"
        and tuple(destination.get("identity", ())) == tuple(tx["old_identity"])
        and destination.get("sha256") == tx["old_sha256"]
        and destination.get("size") == tx["old_size"]
        and destination.get("descriptor") == tx["file_descriptor"]
    ):
        if tx["phase"] in ("replacement-verified", "committed"):
            raise PayloadMigrationError("Journal claims unobserved replacement")
        if tx["staging_name"] is not None:
            stage = native_boundary.inspect_staging(
                tx["destination"], tx["staging_name"]
            )
            if stage is not None and (
                tuple(stage.get("identity", ())) != tuple(tx["staging_identity"])
                or stage.get("sha256") != tx["new_sha256"]
                or stage.get("size") != tx["new_size"]
                or stage.get("descriptor") != tx["file_descriptor"]
            ):
                raise PayloadMigrationError("Unexpected staging object")
        return "authenticated-old-state"
    if (
        destination.get("state") == "new"
        and tx["phase"] in ("replacing", "replacement-verified")
        and tx["staging_identity"] is not None
        and tuple(destination.get("identity", ())) == tuple(tx["staging_identity"])
        and destination.get("sha256") == tx["new_sha256"]
        and destination.get("size") == tx["new_size"]
        and destination.get("descriptor") == tx["file_descriptor"]
        and (
            tx["new_identity"] is None
            if tx["phase"] == "replacing"
            else tx["new_identity"] == list(destination["identity"])
        )
    ):
        return "authenticated-new-state"
    raise PayloadMigrationError("Unexpected migration state; failed closed")
