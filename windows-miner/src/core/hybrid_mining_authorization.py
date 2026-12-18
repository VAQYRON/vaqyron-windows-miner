"""Local, installation-bound TESTNET mining authorization and replay ledger."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sqlite3
import stat
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from config.hybrid_install_authorization import (
    HybridInstallationAuthorizationVerifier,
    VerifiedHybridInstallationAuthorization,
)
from config.hybrid_runtime import (
    HybridRuntimeConfiguration,
    is_supported_runtime_configuration,
)
from miner.foundation import GENESIS_HASH
from miner.windows_hybrid_verification import (
    HybridPreStartEvidence,
    NativeProcessIdentity,
)


_AUTHORIZATION_ID_RE = re.compile(r"[0-9a-f]{32}\Z")
_INSTALLATION_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,128}\Z")
_SID_RE = re.compile(r"S-\d-\d+(?:-\d+)+\Z", re.IGNORECASE)
_LEDGER_APPLICATION_ID = 0x564D4131
_LEDGER_SCHEMA_VERSION = 1
_MAX_LEDGER_BYTES = 16 * 1024 * 1024
_MAX_LEDGER_ROWS = 100_000
_LEDGER_FILENAME = "mining-authorizations.sqlite3"
_CHECKPOINT_FILENAME = "mining-authorizations.checkpoint"
_TRANSITION_FILENAME = "mining-authorizations.transition"
_MAX_CHECKPOINT_BYTES = 256
_MAX_TRANSITION_BYTES = 384
_UNINITIALIZED_LEDGER_STATE_SHA256 = hashlib.sha256(
    b"vaqyron-empty-mining-ledger-v1"
).hexdigest()
_OPERATION = "testnet-mining-submit-block"
_MAX_ATTEMPTS = 65_536
_MAX_RUNTIME_SECONDS = 60.0
_SYSTEM_SID = "S-1-5-18"
_ADMINISTRATORS_SID = "S-1-5-32-544"


class HybridMiningAuthorizationError(RuntimeError):
    pass


class HybridMiningAuthorizationExpired(HybridMiningAuthorizationError):
    """Discard this grant. Only a newly issued session can proceed."""


class HybridMiningAuthorizationReplayError(HybridMiningAuthorizationError):
    pass


class HybridMiningAuthorizationRollbackError(HybridMiningAuthorizationError):
    pass


@dataclass(frozen=True, slots=True)
class HybridMiningAuthorization:
    authorization_id: str
    session_id: str
    installation_id: str
    network: str
    genesis: str
    service_sid: str
    process_id: int
    process_creation_time: int
    operation: str
    issued_at: float
    expires_at: float
    max_total_attempts: int
    max_runtime_seconds: float

    def __post_init__(self) -> None:
        if (
            type(self.authorization_id) is not str
            or _AUTHORIZATION_ID_RE.fullmatch(self.authorization_id) is None
            or type(self.session_id) is not str
            or _AUTHORIZATION_ID_RE.fullmatch(self.session_id) is None
            or type(self.installation_id) is not str
            or _INSTALLATION_ID_RE.fullmatch(self.installation_id) is None
            or self.network != "testnet"
            or type(self.genesis) is not str
            or self.genesis.casefold() != GENESIS_HASH.casefold()
            or type(self.service_sid) is not str
            or _SID_RE.fullmatch(self.service_sid) is None
            or type(self.process_id) is not int
            or self.process_id <= 0
            or type(self.process_creation_time) is not int
            or self.process_creation_time <= 0
            or self.operation != _OPERATION
            or type(self.issued_at) not in (int, float)
            or not math.isfinite(float(self.issued_at))
            or type(self.expires_at) not in (int, float)
            or not math.isfinite(float(self.expires_at))
            or not self.issued_at < self.expires_at
            or self.expires_at - self.issued_at > _MAX_RUNTIME_SECONDS
            or type(self.max_total_attempts) is not int
            or not 1 <= self.max_total_attempts <= _MAX_ATTEMPTS
            or type(self.max_runtime_seconds) not in (int, float)
            or not math.isfinite(float(self.max_runtime_seconds))
            or not 0 < self.max_runtime_seconds <= _MAX_RUNTIME_SECONDS
            or (
                self.expires_at - self.issued_at
                + math.ulp(float(self.expires_at))
                < self.max_runtime_seconds
            )
        ):
            raise HybridMiningAuthorizationError(
                "local TESTNET mining authorization claims are invalid"
            )

    def to_document(self) -> dict[str, object]:
        return {
            "authorization_id": self.authorization_id,
            "session_id": self.session_id,
            "installation_id": self.installation_id,
            "network": self.network,
            "genesis": self.genesis,
            "service_sid": self.service_sid,
            "process_id": self.process_id,
            "process_creation_time": self.process_creation_time,
            "operation": self.operation,
            "issued_at": float(self.issued_at),
            "expires_at": float(self.expires_at),
            "max_total_attempts": self.max_total_attempts,
            "max_runtime_seconds": float(self.max_runtime_seconds),
        }

    @classmethod
    def from_document(cls, document: object) -> HybridMiningAuthorization:
        fields = {
            "authorization_id",
            "session_id",
            "installation_id",
            "network",
            "genesis",
            "service_sid",
            "process_id",
            "process_creation_time",
            "operation",
            "issued_at",
            "expires_at",
            "max_total_attempts",
            "max_runtime_seconds",
        }
        if type(document) is not dict or set(document) != fields:
            raise HybridMiningAuthorizationError(
                "local mining authorization document is malformed"
            )
        return cls(**document)


def _canonical_claims(authorization: HybridMiningAuthorization) -> bytes:
    return json.dumps(
        authorization.to_document(),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def _ledger_state_sha256(connection: sqlite3.Connection) -> str:
    application_id = connection.execute("PRAGMA application_id").fetchone()[0]
    schema_version = connection.execute("PRAGMA user_version").fetchone()[0]
    schema = connection.execute(
        """
        SELECT type, name, tbl_name, sql
        FROM sqlite_master
        ORDER BY type, name, tbl_name
        """
    ).fetchall()
    rows = connection.execute(
        """
        SELECT authorization_id, session_id, claims_json, claims_sha256, consumed_at
        FROM mining_authorizations
        ORDER BY authorization_id, session_id
        LIMIT ?
        """,
        (_MAX_LEDGER_ROWS + 1,),
    ).fetchall()
    if (
        type(application_id) is not int
        or type(schema_version) is not int
        or len(rows) > _MAX_LEDGER_ROWS
    ):
        raise HybridMiningAuthorizationRollbackError(
            "protected mining ledger state is outside its supported bounds"
        )
    authorizations = []
    for row in rows:
        authorization_id, session_id, claims_json, claims_sha256, consumed_at = row
        if (
            type(authorization_id) is not str
            or type(session_id) is not str
            or type(claims_json) is not str
            or type(claims_sha256) is not str
            or (
                consumed_at is not None
                and (
                    type(consumed_at) not in (int, float)
                    or not math.isfinite(float(consumed_at))
                )
            )
        ):
            raise HybridMiningAuthorizationRollbackError(
                "protected mining ledger contains malformed state"
            )
        authorizations.append(
            [
                authorization_id,
                session_id,
                claims_json,
                claims_sha256,
                None if consumed_at is None else float(consumed_at),
            ]
        )
    state = {
        "application_id": application_id,
        "schema_version": schema_version,
        "schema": schema,
        "authorizations": authorizations,
    }
    return hashlib.sha256(
        json.dumps(
            state,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    ).hexdigest()


def _reject_reparse_or_link(path: Path, *, directory: bool) -> None:
    try:
        info = path.lstat()
    except OSError as exc:
        raise HybridMiningAuthorizationError(
            "protected mining ledger path is unavailable"
        ) from exc
    attributes = getattr(info, "st_file_attributes", 0)
    if (
        stat.S_ISLNK(info.st_mode)
        or attributes & 0x400
        or (directory and not stat.S_ISDIR(info.st_mode))
        or (not directory and not stat.S_ISREG(info.st_mode))
        or (not directory and getattr(info, "st_nlink", 1) != 1)
    ):
        raise HybridMiningAuthorizationError(
            "protected mining ledger path contains a link or reparse point"
        )


class HybridMiningAuthorizationLedger:
    """Atomic one-use ledger stored only in the signed Core service state area."""

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        installation_id: str,
        service_sid: str,
        storage_guard: Callable[[Path], None],
        clock: Callable[[], float] = time.time,
    ) -> None:
        ledger_path = Path(path)
        if (
            not isinstance(path, (str, os.PathLike))
            or not ledger_path.is_absolute()
            or ledger_path.name != _LEDGER_FILENAME
            or not _INSTALLATION_ID_RE.fullmatch(installation_id)
            or not _SID_RE.fullmatch(service_sid)
            or not callable(storage_guard)
            or not callable(clock)
        ):
            raise HybridMiningAuthorizationError(
                "protected mining ledger configuration is invalid"
            )
        self._path = ledger_path
        self._checkpoint_path = ledger_path.with_name(_CHECKPOINT_FILENAME)
        self._transition_path = ledger_path.with_name(_TRANSITION_FILENAME)
        self._installation_id = installation_id
        self._service_sid = service_sid
        self._storage_guard = storage_guard
        self._clock = clock

    @property
    def path(self) -> Path:
        return self._path

    @property
    def checkpoint_path(self) -> Path:
        return self._checkpoint_path

    def _validate_path(self) -> None:
        if not self._path.parent.is_absolute():
            raise HybridMiningAuthorizationError(
                "protected mining ledger root must be absolute"
            )
        _reject_reparse_or_link(self._path.parent, directory=True)
        for parent in self._path.parent.parents:
            _reject_reparse_or_link(parent, directory=True)
        for path, maximum_size in (
            (self._path, _MAX_LEDGER_BYTES),
            (self._checkpoint_path, _MAX_CHECKPOINT_BYTES),
            (self._transition_path, _MAX_TRANSITION_BYTES),
        ):
            try:
                path.lstat()
            except FileNotFoundError:
                continue
            _reject_reparse_or_link(path, directory=False)
            if path.stat().st_size > maximum_size:
                raise HybridMiningAuthorizationError(
                    "protected mining authorization state exceeds its storage bound"
                )
        if (
            (self._checkpoint_path.exists() or self._transition_path.exists())
            and not self._path.exists()
        ):
            raise HybridMiningAuthorizationRollbackError(
                "mining ledger recovery state exists without its database"
            )
        self._storage_guard(self._path)
        self._storage_guard(self._checkpoint_path)
        self._storage_guard(self._transition_path)

    def _read_checkpoint(self) -> str:
        try:
            raw = self._checkpoint_path.read_bytes()
        except OSError as exc:
            raise HybridMiningAuthorizationRollbackError(
                "mining ledger rollback checkpoint is unavailable"
            ) from exc
        if len(raw) > _MAX_CHECKPOINT_BYTES:
            raise HybridMiningAuthorizationRollbackError(
                "mining ledger rollback checkpoint exceeds its storage bound"
            )

        def reject_duplicate_keys(pairs):
            document = {}
            for key, value in pairs:
                if key in document:
                    raise ValueError("duplicate checkpoint field")
                document[key] = value
            return document

        try:
            document = json.loads(
                raw.decode("ascii"),
                object_pairs_hook=reject_duplicate_keys,
            )
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise HybridMiningAuthorizationRollbackError(
                "mining ledger rollback checkpoint is malformed"
            ) from exc
        if (
            type(document) is not dict
            or set(document) != {"schema_version", "state_sha256"}
            or type(document["schema_version"]) is not int
            or document["schema_version"] != 1
            or type(document["state_sha256"]) is not str
            or re.fullmatch(r"[0-9a-f]{64}", document["state_sha256"]) is None
            or raw
            != (
                json.dumps(
                    document,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=True,
                    allow_nan=False,
                )
                + "\n"
            ).encode("ascii")
        ):
            raise HybridMiningAuthorizationRollbackError(
                "mining ledger rollback checkpoint is invalid"
            )
        return document["state_sha256"]

    def _write_checkpoint(self, connection: sqlite3.Connection) -> None:
        document = {
            "schema_version": 1,
            "state_sha256": _ledger_state_sha256(connection),
        }
        payload = (
            json.dumps(
                document,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            )
            + "\n"
        ).encode("ascii")
        temporary_path = self._path.parent / (
            f".{_CHECKPOINT_FILENAME}.{uuid.uuid4().hex}.tmp"
        )
        try:
            descriptor = os.open(
                temporary_path,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o600,
            )
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary_path, self._checkpoint_path)
            self._validate_path()
        except OSError as exc:
            raise HybridMiningAuthorizationError(
                "mining ledger rollback checkpoint could not be persisted"
            ) from exc
        finally:
            try:
                temporary_path.unlink()
            except FileNotFoundError:
                pass

    def _write_transition(
        self,
        connection: sqlite3.Connection,
        old_state_sha256: str,
        *,
        allow_initialization: bool = False,
    ) -> None:
        new_state_sha256 = _ledger_state_sha256(connection)
        if (
            type(old_state_sha256) is not str
            or re.fullmatch(r"[0-9a-f]{64}", old_state_sha256) is None
            or old_state_sha256 == new_state_sha256
            or (
                allow_initialization
                and old_state_sha256 != _UNINITIALIZED_LEDGER_STATE_SHA256
            )
        ):
            raise HybridMiningAuthorizationRollbackError(
                "mining ledger transaction has an invalid recovery transition"
            )
        document = {
            "new_state_sha256": new_state_sha256,
            "old_state_sha256": old_state_sha256,
            "schema_version": 1,
        }
        payload = (
            json.dumps(
                document,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            )
            + "\n"
        ).encode("ascii")
        temporary_path = self._path.parent / (
            f".{_TRANSITION_FILENAME}.{uuid.uuid4().hex}.tmp"
        )
        try:
            descriptor = os.open(
                temporary_path,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o600,
            )
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary_path, self._transition_path)
            self._validate_path()
        except OSError as exc:
            raise HybridMiningAuthorizationError(
                "mining ledger recovery transition could not be persisted"
            ) from exc
        finally:
            try:
                temporary_path.unlink()
            except FileNotFoundError:
                pass

    def _read_transition(self) -> tuple[str, str]:
        try:
            raw = self._transition_path.read_bytes()
        except OSError as exc:
            raise HybridMiningAuthorizationRollbackError(
                "mining ledger recovery transition is unavailable"
            ) from exc
        if len(raw) > _MAX_TRANSITION_BYTES:
            raise HybridMiningAuthorizationRollbackError(
                "mining ledger recovery transition exceeds its storage bound"
            )

        def reject_duplicate_keys(pairs):
            document = {}
            for key, value in pairs:
                if key in document:
                    raise ValueError("duplicate transition field")
                document[key] = value
            return document

        try:
            document = json.loads(
                raw.decode("ascii"),
                object_pairs_hook=reject_duplicate_keys,
            )
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise HybridMiningAuthorizationRollbackError(
                "mining ledger recovery transition is malformed"
            ) from exc
        if (
            type(document) is not dict
            or set(document)
            != {"schema_version", "old_state_sha256", "new_state_sha256"}
            or type(document["schema_version"]) is not int
            or document["schema_version"] != 1
            or type(document["old_state_sha256"]) is not str
            or re.fullmatch(r"[0-9a-f]{64}", document["old_state_sha256"])
            is None
            or type(document["new_state_sha256"]) is not str
            or re.fullmatch(r"[0-9a-f]{64}", document["new_state_sha256"])
            is None
            or document["old_state_sha256"] == document["new_state_sha256"]
            or raw
            != (
                json.dumps(
                    document,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=True,
                    allow_nan=False,
                )
                + "\n"
            ).encode("ascii")
        ):
            raise HybridMiningAuthorizationRollbackError(
                "mining ledger recovery transition is invalid"
            )
        return document["old_state_sha256"], document["new_state_sha256"]

    def _remove_transition(self) -> None:
        try:
            self._transition_path.unlink()
        except FileNotFoundError:
            return
        except OSError as exc:
            raise HybridMiningAuthorizationError(
                "mining ledger recovery transition could not be retired"
            ) from exc

    def _remove_checkpoint(self) -> None:
        try:
            self._checkpoint_path.unlink()
        except FileNotFoundError:
            return
        except OSError as exc:
            raise HybridMiningAuthorizationError(
                "mining ledger initialization checkpoint could not be reset"
            ) from exc

    def _recover_transition(self, connection: sqlite3.Connection) -> None:
        old_state_sha256, new_state_sha256 = self._read_transition()
        checkpoint_sha256 = self._read_checkpoint()
        current_state_sha256 = _ledger_state_sha256(connection)

        if (
            current_state_sha256 == old_state_sha256
            and checkpoint_sha256 in (old_state_sha256, new_state_sha256)
        ):
            if checkpoint_sha256 != old_state_sha256:
                self._write_checkpoint(connection)
            self._remove_transition()
            return
        if (
            current_state_sha256 == new_state_sha256
            and checkpoint_sha256 == new_state_sha256
        ):
            self._remove_transition()
            return
        raise HybridMiningAuthorizationRollbackError(
            "mining ledger recovery transition does not match protected state"
        )

    def _connect(self) -> sqlite3.Connection:
        self._validate_path()
        try:
            connection = sqlite3.connect(
                str(self._path),
                timeout=10.0,
                isolation_level=None,
            )
            connection.execute("PRAGMA busy_timeout = 10000")
            connection.execute("PRAGMA journal_mode = DELETE")
            connection.execute("PRAGMA synchronous = FULL")
            connection.execute("BEGIN IMMEDIATE")
            application_id = connection.execute(
                "PRAGMA application_id"
            ).fetchone()[0]
            schema_version = connection.execute(
                "PRAGMA user_version"
            ).fetchone()[0]
            schema_objects = connection.execute(
                """
                SELECT name
                FROM sqlite_master
                WHERE type IN ('table', 'index', 'view', 'trigger')
                ORDER BY type, name
                """
            ).fetchall()
            database_uninitialized = (
                application_id == 0
                and schema_version == 0
                and not schema_objects
            )
            if (
                not self._checkpoint_path.exists()
                and not database_uninitialized
                and (
                    application_id != _LEDGER_APPLICATION_ID
                    or schema_version != _LEDGER_SCHEMA_VERSION
                )
            ):
                raise HybridMiningAuthorizationRollbackError(
                    "uncheckpointed mining ledger has incomplete identity metadata"
                )
            if self._transition_path.exists():
                transition_old_sha256, transition_new_sha256 = (
                    self._read_transition()
                )
                if transition_old_sha256 == _UNINITIALIZED_LEDGER_STATE_SHA256:
                    checkpoint_sha256 = (
                        self._read_checkpoint()
                        if self._checkpoint_path.exists()
                        else None
                    )
                    if (
                        not database_uninitialized
                        or checkpoint_sha256
                        not in (None, transition_new_sha256)
                    ):
                        if not self._checkpoint_path.exists():
                            raise HybridMiningAuthorizationRollbackError(
                                "mining ledger initialization recovery state is incomplete"
                            )
                    else:
                        self._remove_checkpoint()
                        self._remove_transition()
                elif not self._checkpoint_path.exists():
                    raise HybridMiningAuthorizationRollbackError(
                        "mining ledger recovery transition is missing its checkpoint"
                    )
            if application_id not in (0, _LEDGER_APPLICATION_ID) or schema_version not in (
                0,
                _LEDGER_SCHEMA_VERSION,
            ):
                raise HybridMiningAuthorizationError(
                    "protected mining ledger identity is unsupported"
                )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS mining_authorizations (
                    authorization_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL UNIQUE,
                    claims_json TEXT NOT NULL,
                    claims_sha256 TEXT NOT NULL,
                    consumed_at REAL
                ) WITHOUT ROWID
                """
            )
            if application_id == 0:
                connection.execute(
                    f"PRAGMA application_id = {_LEDGER_APPLICATION_ID}"
                )
            if schema_version == 0:
                connection.execute(
                    f"PRAGMA user_version = {_LEDGER_SCHEMA_VERSION}"
                )
            if self._checkpoint_path.exists():
                if self._transition_path.exists():
                    self._recover_transition(connection)
                if self._read_checkpoint() != _ledger_state_sha256(connection):
                    raise HybridMiningAuthorizationRollbackError(
                        "mining ledger state does not match its rollback checkpoint"
                    )
            else:
                if self._transition_path.exists():
                    raise HybridMiningAuthorizationRollbackError(
                        "mining ledger recovery transition is missing its checkpoint"
                    )
                if connection.execute(
                    "SELECT 1 FROM mining_authorizations LIMIT 1"
                ).fetchone() is not None:
                    raise HybridMiningAuthorizationRollbackError(
                        "nonempty mining ledger is missing its rollback checkpoint"
                    )
                if database_uninitialized:
                    self._write_transition(
                        connection,
                        _UNINITIALIZED_LEDGER_STATE_SHA256,
                        allow_initialization=True,
                    )
                self._write_checkpoint(connection)
                connection.execute("COMMIT")
                if self._transition_path.exists():
                    self._remove_transition()
                connection.execute("BEGIN IMMEDIATE")
                if self._read_checkpoint() != _ledger_state_sha256(connection):
                    raise HybridMiningAuthorizationRollbackError(
                        "empty mining ledger initialization did not persist consistently"
                    )
            return connection
        except HybridMiningAuthorizationError:
            if "connection" in locals():
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                connection.close()
            raise
        except sqlite3.Error as exc:
            if "connection" in locals():
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                connection.close()
            raise HybridMiningAuthorizationError(
                "protected mining ledger could not be opened safely"
            ) from exc
        except OSError as exc:
            if "connection" in locals():
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                connection.close()
            raise HybridMiningAuthorizationRollbackError(
                "protected mining ledger rollback state could not be verified"
            ) from exc

    def issue(
        self,
        authorization: HybridMiningAuthorization,
    ) -> None:
        if type(authorization) is not HybridMiningAuthorization:
            raise HybridMiningAuthorizationError(
                "a locally issued mining authorization is required"
            )
        self._validate_claims(authorization)
        claims = _canonical_claims(authorization)
        claims_sha256 = hashlib.sha256(claims).hexdigest()
        connection = self._connect()
        try:
            old_state_sha256 = _ledger_state_sha256(connection)
            count = connection.execute(
                "SELECT COUNT(*) FROM mining_authorizations"
            ).fetchone()[0]
            if type(count) is not int or count >= _MAX_LEDGER_ROWS:
                raise HybridMiningAuthorizationError(
                    "protected mining ledger row limit was reached"
                )
            connection.execute(
                """
                INSERT INTO mining_authorizations (
                    authorization_id,
                    session_id,
                    claims_json,
                    claims_sha256,
                    consumed_at
                ) VALUES (?, ?, ?, ?, NULL)
                """,
                (
                    authorization.authorization_id,
                    authorization.session_id,
                    claims.decode("ascii"),
                    claims_sha256,
                ),
            )
            self._write_transition(connection, old_state_sha256)
            self._write_checkpoint(connection)
            connection.execute("COMMIT")
            self._remove_transition()
        except HybridMiningAuthorizationError:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise
        except sqlite3.IntegrityError as exc:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise HybridMiningAuthorizationReplayError(
                "mining authorization or session identifier already exists"
            ) from exc
        except sqlite3.Error as exc:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise HybridMiningAuthorizationError(
                "mining authorization issuance could not be persisted"
            ) from exc
        finally:
            connection.close()
        self._validate_path()

    def consume(
        self,
        authorization: HybridMiningAuthorization,
        process: NativeProcessIdentity,
    ) -> None:
        if (
            type(authorization) is not HybridMiningAuthorization
            or type(process) is not NativeProcessIdentity
        ):
            raise HybridMiningAuthorizationError(
                "verified mining authorization and process identity are required"
            )
        self._validate_claims(authorization)
        if (
            process.process_id != authorization.process_id
            or process.creation_time != authorization.process_creation_time
            or process.user_sid.casefold() != authorization.service_sid.casefold()
            or process.user_sid.casefold() != self._service_sid.casefold()
        ):
            raise HybridMiningAuthorizationError(
                "mining authorization belongs to another service process"
            )
        now = self._clock()
        if (
            type(now) not in (int, float)
            or not math.isfinite(float(now))
            or now < authorization.issued_at
        ):
            raise HybridMiningAuthorizationError("mining authorization is not yet valid")
        claims = _canonical_claims(authorization)
        connection = self._connect()
        try:
            old_state_sha256 = _ledger_state_sha256(connection)
            row = connection.execute(
                """
                SELECT claims_json, claims_sha256, consumed_at
                FROM mining_authorizations
                WHERE authorization_id = ? AND session_id = ?
                """,
                (authorization.authorization_id, authorization.session_id),
            ).fetchone()
            if row is None:
                raise HybridMiningAuthorizationError(
                    "mining authorization was not issued by this Core service"
                )
            if (
                row[0] != claims.decode("ascii")
                or row[1] != hashlib.sha256(claims).hexdigest()
            ):
                raise HybridMiningAuthorizationError(
                    "mining authorization ledger claims were modified"
                )
            if row[2] is not None:
                raise HybridMiningAuthorizationReplayError(
                    "mining authorization was already consumed"
                )
            # Verify the exact issued, unused row before classifying expiry.
            # Recheck wall time after any DB lock wait or VM suspension.
            checked = self._clock()
            if type(checked) not in (float, int) or not math.isfinite(checked) or checked < now:
                raise HybridMiningAuthorizationError("invalid authorization clock")
            if checked >= authorization.expires_at:
                raise HybridMiningAuthorizationExpired("mining authorization expired")
            now = checked
            result = connection.execute(
                """
                UPDATE mining_authorizations
                SET consumed_at = ?
                WHERE authorization_id = ? AND session_id = ?
                  AND consumed_at IS NULL
                """,
                (
                    float(now),
                    authorization.authorization_id,
                    authorization.session_id,
                ),
            )
            if result.rowcount != 1:
                raise HybridMiningAuthorizationReplayError(
                    "mining authorization was already consumed"
                )
            self._write_transition(connection, old_state_sha256)
            self._write_checkpoint(connection)
            connection.execute("COMMIT")
            self._remove_transition()
        except HybridMiningAuthorizationError:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise
        except sqlite3.Error as exc:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise HybridMiningAuthorizationError(
                "atomic mining authorization consumption failed"
            ) from exc
        finally:
            connection.close()
        self._validate_path()

    def require_consumed(
        self,
        authorization: HybridMiningAuthorization,
        process: NativeProcessIdentity,
    ) -> None:
        """Core-side prerequisite only; not proof of mining or acceptance."""
        if type(authorization) is not HybridMiningAuthorization or type(process) is not NativeProcessIdentity:
            raise HybridMiningAuthorizationError("verified authorization and process required")
        self._validate_claims(authorization)
        if (process.process_id != authorization.process_id
                or process.creation_time != authorization.process_creation_time
                or process.user_sid.casefold() != authorization.service_sid.casefold()):
            raise HybridMiningAuthorizationError("consumed authorization process mismatch")
        claims = _canonical_claims(authorization)
        connection = self._connect()
        try:
            row = connection.execute(
                "SELECT claims_json, claims_sha256, consumed_at FROM mining_authorizations "
                "WHERE authorization_id = ? AND session_id = ?",
                (authorization.authorization_id, authorization.session_id),
            ).fetchone()
            now = self._clock()
            if (row is None or row[0] != claims.decode("ascii")
                    or row[1] != hashlib.sha256(claims).hexdigest()
                    or type(row[2]) not in (int, float)
                    or type(now) not in (int, float)
                    or not math.isfinite(now) or not math.isfinite(row[2])
                    or not authorization.issued_at <= row[2] < authorization.expires_at
                    or now < row[2]):
                raise HybridMiningAuthorizationError("current consumed authorization is unverified")
            if now >= authorization.expires_at:
                raise HybridMiningAuthorizationExpired("consumed authorization expired")
        finally:
            try:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
            finally:
                connection.close()
        self._validate_path()
        now = self._clock()
        if (type(now) not in (int, float) or not math.isfinite(now)
                or now < row[2]):
            raise HybridMiningAuthorizationError("invalid consumption clock")
        if now >= authorization.expires_at:
            raise HybridMiningAuthorizationExpired("consumed authorization expired during verification")

    def _validate_claims(
        self,
        authorization: HybridMiningAuthorization,
    ) -> None:
        if (
            authorization.installation_id != self._installation_id
            or authorization.network != "testnet"
            or authorization.genesis.casefold() != GENESIS_HASH.casefold()
            or authorization.service_sid.casefold() != self._service_sid.casefold()
        ):
            raise HybridMiningAuthorizationError(
                "mining authorization belongs to another installation or service"
            )


class HybridMiningAuthorizationIssuer:
    """Permissionless local issuer anchored to the verified signed installation."""

    def __init__(
        self,
        configuration: HybridRuntimeConfiguration,
        verifier: HybridInstallationAuthorizationVerifier,
        installation_authorization: VerifiedHybridInstallationAuthorization,
        pre_start: HybridPreStartEvidence,
        ledger: HybridMiningAuthorizationLedger,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if (
            not is_supported_runtime_configuration(configuration)
            or type(verifier) is not HybridInstallationAuthorizationVerifier
            or type(installation_authorization)
            is not VerifiedHybridInstallationAuthorization
            or type(pre_start) is not HybridPreStartEvidence
            or type(ledger) is not HybridMiningAuthorizationLedger
            or not callable(clock)
            or configuration.network.name != "testnet"
            or ledger._installation_id != configuration.installation_id
            or ledger._service_sid.casefold()
            != configuration.miner_service_sid.casefold()
        ):
            raise HybridMiningAuthorizationError(
                "local mining authorization issuer context is invalid"
            )
        try:
            signed = verifier.require_verified(
                installation_authorization,
                configuration,
                pre_start,
            )
        except RuntimeError as exc:
            raise HybridMiningAuthorizationError(
                "verified signed installation authorization is required"
            ) from exc
        if (
            signed.installation_id != configuration.installation_id
            or signed.network != configuration.network.name
            or signed.genesis != configuration.network.genesis_hash
            or signed.miner_service_sid.casefold()
            != configuration.miner_service_sid.casefold()
            or signed.core_service_sid.casefold()
            != configuration.core_service_sid.casefold()
        ):
            raise HybridMiningAuthorizationError(
                "signed installation authorization does not permit this Miner"
            )
        self._configuration = configuration
        self._ledger = ledger
        self._clock = clock

    def issue(
        self,
        process: NativeProcessIdentity,
        *,
        max_total_attempts: int,
        max_runtime_seconds: float,
    ) -> HybridMiningAuthorization:
        if (
            type(process) is not NativeProcessIdentity
            or process.user_sid.casefold()
            != self._configuration.miner_service_sid.casefold()
            or type(max_total_attempts) is not int
            or not 1 <= max_total_attempts <= _MAX_ATTEMPTS
            or type(max_runtime_seconds) not in (int, float)
            or not math.isfinite(float(max_runtime_seconds))
            or not 0 < max_runtime_seconds <= _MAX_RUNTIME_SECONDS
        ):
            raise HybridMiningAuthorizationError(
                "verified Miner identity or bounded mining budget is invalid"
            )
        issued_at = self._clock()
        if type(issued_at) not in (int, float) or not math.isfinite(float(issued_at)):
            raise HybridMiningAuthorizationError(
                "local mining authorization clock is invalid"
            )
        issued = float(issued_at)
        requested_runtime = float(max_runtime_seconds)
        expires = issued + requested_runtime
        if (
            expires - issued > requested_runtime
            or expires - issued > _MAX_RUNTIME_SECONDS
        ):
            expires = math.nextafter(expires, -math.inf)
        authorization = HybridMiningAuthorization(
            authorization_id=uuid.uuid4().hex,
            session_id=uuid.uuid4().hex,
            installation_id=self._configuration.installation_id,
            network=self._configuration.network.name,
            genesis=self._configuration.network.genesis_hash,
            service_sid=self._configuration.miner_service_sid,
            process_id=process.process_id,
            process_creation_time=process.creation_time,
            operation=_OPERATION,
            issued_at=issued,
            expires_at=expires,
            max_total_attempts=max_total_attempts,
            max_runtime_seconds=requested_runtime,
        )
        self._ledger.issue(authorization)
        return authorization

    def consume(
        self,
        authorization: HybridMiningAuthorization,
        process: NativeProcessIdentity,
    ) -> None:
        self._ledger.consume(authorization, process)
        # A broker success response requires a current, durable consumption record.
        self._ledger.require_consumed(authorization, process)


def require_protected_core_state(
    configuration: HybridRuntimeConfiguration,
    runtime_verifier,
    pre_start: HybridPreStartEvidence,
    *,
    process_id: int,
    ledger_path: Path,
) -> None:
    """Recheck the signed Core-state resource before opening the replay ledger."""
    if (
        not is_supported_runtime_configuration(configuration)
        or type(pre_start) is not HybridPreStartEvidence
        or type(process_id) is not int
        or process_id <= 0
        or not callable(getattr(runtime_verifier, "verify_service_host_process", None))
        or not callable(getattr(getattr(runtime_verifier, "_api", None), "inspect_path", None))
        or ledger_path.parent != Path(
            str(configuration.resources["core_state"])
        )
        or ledger_path.name
        not in {
            _LEDGER_FILENAME,
            _CHECKPOINT_FILENAME,
            _TRANSITION_FILENAME,
            "physical-mining-evidence.sqlite3",
        }
    ):
        raise HybridMiningAuthorizationError(
            "protected Core-state ledger context is incomplete"
        )
    try:
        process = runtime_verifier.verify_service_host_process(
            configuration,
            pre_start,
            role="core",
            process_id=process_id,
        )
        snapshot = runtime_verifier._api.inspect_path(
            str(ledger_path.parent),
            read_content=False,
        )
    except (OSError, RuntimeError) as exc:
        raise HybridMiningAuthorizationError(
            "protected Core-state storage could not be verified"
        ) from exc
    if (
        type(process) is not NativeProcessIdentity
        or process.user_sid.casefold()
        != configuration.core_service_sid.casefold()
        or type(getattr(snapshot, "path", None)) is not str
        or snapshot.path.casefold()
        != str(ledger_path.parent).casefold()
        or getattr(snapshot, "is_directory", None) is not True
        or getattr(snapshot, "is_reparse", None) is not False
        or getattr(snapshot, "delete_pending", None) is not False
        or getattr(snapshot, "hard_link_count", None) != 1
        or type(getattr(snapshot, "owner_sid", None)) is not str
        or snapshot.owner_sid.casefold()
        not in {
            _SYSTEM_SID.casefold(),
            configuration.core_service_sid.casefold(),
        }
        or not _is_protected_core_state_acl(
            getattr(snapshot, "security_descriptor", None),
            configuration.core_service_sid,
        )
    ):
        raise HybridMiningAuthorizationError(
            "Core-state ledger directory ACL or identity is not protected"
        )
    if ledger_path.exists():
        inspect_ledger = getattr(runtime_verifier._api, "inspect_ledger_file", None)
        try:
            if callable(inspect_ledger):
                file_snapshot = inspect_ledger(str(ledger_path))
            else:
                file_snapshot = runtime_verifier._api.inspect_path(
                    str(ledger_path),
                    read_content=False,
                )
        except (OSError, RuntimeError) as exc:
            raise HybridMiningAuthorizationError(
                "protected Core-state ledger file could not be verified"
            ) from exc
        if (
            getattr(file_snapshot, "is_directory", None) is not False
            or getattr(file_snapshot, "is_reparse", None) is not False
            or getattr(file_snapshot, "delete_pending", None) is not False
            or getattr(file_snapshot, "hard_link_count", None) != 1
            or type(getattr(file_snapshot, "owner_sid", None)) is not str
            or file_snapshot.owner_sid.casefold()
            not in {
                _SYSTEM_SID.casefold(),
                configuration.core_service_sid.casefold(),
            }
            or not _is_core_state_file_acl(
                getattr(file_snapshot, "security_descriptor", None),
                configuration.core_service_sid,
            )
        ):
            raise HybridMiningAuthorizationError(
                "Core-state mining ledger file ACL or identity is not protected"
            )


def _is_protected_core_state_acl(
    descriptor: object,
    core_sid: str,
) -> bool:
    return _descriptor_has_exact_aces(
        descriptor,
        core_sid,
        {0x001F01FF: (_SYSTEM_SID, _ADMINISTRATORS_SID), 0x001301BF: (core_sid,)},
        directory=True,
    )


def _is_core_state_file_acl(descriptor: object, core_sid: str) -> bool:
    if type(descriptor) is not dict:
        return False
    aces = descriptor.get("aces")
    if type(aces) is not list or not aces:
        return False
    allowed = {
        _SYSTEM_SID.casefold(),
        _ADMINISTRATORS_SID.casefold(),
        core_sid.casefold(),
    }
    return all(
        type(ace) is dict
        and type(ace.get("sid")) is str
        and ace["sid"].casefold() in allowed
        and ace.get("type") == "allow"
        and type(ace.get("mask")) is int
        and ace["mask"] & ~0x001F01FF == 0
        for ace in aces
    )


def _descriptor_has_exact_aces(
    descriptor: object,
    core_sid: str,
    masks: dict[int, tuple[str, ...]],
    *,
    directory: bool,
) -> bool:
    if (
        type(descriptor) is not dict
        or descriptor.get("protected") is not True
        or descriptor.get("inherited") is not False
        or type(descriptor.get("aces")) is not list
    ):
        return False
    expected = {
        (sid.casefold(), mask)
        for mask, sids in masks.items()
        for sid in sids
    }
    actual = set()
    for ace in descriptor["aces"]:
        if (
            type(ace) is not dict
            or ace.get("type") != "allow"
            or type(ace.get("sid")) is not str
            or type(ace.get("mask")) is not int
            or ace.get("inherit") != ("container_object" if directory else "none")
            or ace.get("inherit_only") is not False
            or ace.get("no_propagate") is not False
            or ace.get("inherited") is not False
        ):
            return False
        actual.add((ace["sid"].casefold(), ace["mask"]))
    return actual == expected and core_sid.casefold() in {
        sid for sid, _ in actual
    }
