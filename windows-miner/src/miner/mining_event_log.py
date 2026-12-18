"""Bounded JSONL event history for the Windows TESTNET miner."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import math
import os
from pathlib import Path
import re
import stat
import threading
from typing import Callable

from miner.foundation import CHAIN_TYPE
from miner.rpc_client import (
    CHAIN_IDENTITY_DIAGNOSTIC_MESSAGES,
    CHAIN_IDENTITY_DIAGNOSTIC_METHODS,
    CHAIN_IDENTITY_DIAGNOSTIC_STAGES,
)


DEFAULT_MAX_BYTES = 1_048_576
DEFAULT_BACKUP_COUNT = 3
MAX_EVENT_BYTES = 4096
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_RELEASE_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_EVENT_FIELDS = {
    "session_start": {"profile", "rpc_host", "rpc_port", "worker_release"},
    "session_stop": {"outcome", "attempts_used"},
    "template_changed": {"height", "job_id", "parent_hash"},
    "worker_scan": {"status", "attempts", "hashes_per_second"},
    "rpc_disconnect": {"error_code", "retry", "delay_seconds"},
    "rpc_reconnect": {"retry"},
    "candidate_found": {"height", "nonce"},
    "block_submission": {"height", "block_hash"},
    "block_result": {"height", "block_hash", "result", "response"},
    "recovery": {"action", "retry", "delay_seconds"},
    "error": {"error_code"},
    "testnet_identity_failure": {
        "rpc_method",
        "failure_stage",
        "exception_category",
        "exception_message",
        "chain_name",
        "blockchain_height",
        "best_block_hash",
        "template_height",
        "template_previousblockhash",
    },
}
_OUTCOMES = frozenset(
    {
        "confirmed",
        "submitted_unconfirmed",
        "submission_inconclusive",
        "submission_rejected",
        "invalid_candidate",
        "nonce_batch_exhausted",
        "range_exhausted",
        "budget_exhausted",
        "rpc_retry_exhausted",
        "rpc_authentication_failed",
        "rpc_identity_failed",
        "testnet_identity_failed",
        "rpc_protocol_failed",
        "rpc_failed",
        "cancelled",
        "stale_generation",
        "error",
    }
)
_WORKER_STATUSES = frozenset(
    {"found", "range_exhausted", "cancelled", "stale_generation"}
)
_RPC_ERROR_CODES = frozenset(
    {
        "transport",
        "authentication",
        "listener_identity",
        "testnet_identity",
        "protocol",
        "worker_image",
        "authorization",
        "session",
        "log_write",
    }
)
_BLOCK_RESPONSES = frozenset(
    {
        "accepted",
        "duplicate",
        "rejected",
        "transport_unknown",
        "stale",
        "authentication_failed",
        "inconclusive",
    }
)
_RECOVERY_ACTIONS = frozenset(
    {"retry_rpc", "refresh_template", "stop_requested", "inspect_history"}
)


class MiningEventLogError(ValueError):
    """The event record or log file does not meet its bounded schema."""


def default_event_log_path(
    environment: dict[str, str] | None = None,
) -> Path:
    values = os.environ if environment is None else environment
    local_app_data = values.get("LOCALAPPDATA")
    if not isinstance(local_app_data, str) or not local_app_data:
        raise MiningEventLogError("LOCALAPPDATA is unavailable for the miner event log")
    return Path(local_app_data) / "VAQYRON" / "miner" / "events.jsonl"


def _validate_event(event_type: object, fields: dict[str, object]) -> None:
    if not isinstance(event_type, str) or event_type not in _EVENT_FIELDS:
        raise MiningEventLogError("unknown miner event type")
    if type(fields) is not dict or set(fields) != _EVENT_FIELDS[event_type]:
        raise MiningEventLogError("miner event fields do not match the event schema")

    if event_type == "session_start":
        if (
            fields["profile"] != CHAIN_TYPE
            or fields["rpc_host"] != "127.0.0.1"
            or type(fields["rpc_port"]) is not int
            or not 1 <= fields["rpc_port"] <= 65535
            or not isinstance(fields["worker_release"], str)
            or _RELEASE_RE.fullmatch(fields["worker_release"]) is None
        ):
            raise MiningEventLogError("session start event is invalid")
    elif event_type == "session_stop":
        if (
            not isinstance(fields["outcome"], str)
            or fields["outcome"] not in _OUTCOMES
            or type(fields["attempts_used"]) is not int
            or not 0 <= fields["attempts_used"] <= 65_536
        ):
            raise MiningEventLogError("session stop event is invalid")
    elif event_type == "template_changed":
        if (
            type(fields["height"]) is not int
            or not 1 <= fields["height"] <= 0x7FFFFFFF
            or not isinstance(fields["job_id"], str)
            or _HASH_RE.fullmatch(fields["job_id"]) is None
            or not isinstance(fields["parent_hash"], str)
            or _HASH_RE.fullmatch(fields["parent_hash"]) is None
        ):
            raise MiningEventLogError("template event is invalid")
    elif event_type == "worker_scan":
        rate = fields["hashes_per_second"]
        if (
            not isinstance(fields["status"], str)
            or fields["status"] not in _WORKER_STATUSES
            or type(fields["attempts"]) is not int
            or not 0 <= fields["attempts"] <= 4096
            or type(rate) not in (int, float)
            or not math.isfinite(float(rate))
            or not 0 <= rate <= 1_000_000_000_000
        ):
            raise MiningEventLogError("worker scan event is invalid")
    elif event_type in ("rpc_disconnect", "recovery"):
        error_or_action = (
            fields["error_code"] if event_type == "rpc_disconnect" else fields["action"]
        )
        allowed_values = (
            _RPC_ERROR_CODES if event_type == "rpc_disconnect" else _RECOVERY_ACTIONS
        )
        delay = fields["delay_seconds"]
        if (
            not isinstance(error_or_action, str)
            or error_or_action not in allowed_values
            or type(fields["retry"]) is not int
            or not 0 <= fields["retry"] <= 10
            or type(delay) not in (int, float)
            or not math.isfinite(float(delay))
            or not 0 <= delay <= 30
        ):
            raise MiningEventLogError("recovery event is invalid")
    elif event_type == "rpc_reconnect":
        if type(fields["retry"]) is not int or not 0 <= fields["retry"] <= 10:
            raise MiningEventLogError("RPC reconnect event is invalid")
    elif event_type == "candidate_found":
        if (
            type(fields["height"]) is not int
            or not 1 <= fields["height"] <= 0x7FFFFFFF
            or type(fields["nonce"]) is not int
            or not 0 <= fields["nonce"] <= 0xFFFFFFFF
        ):
            raise MiningEventLogError("candidate event is invalid")
    elif event_type == "block_submission":
        if (
            type(fields["height"]) is not int
            or not 1 <= fields["height"] <= 0x7FFFFFFF
            or not isinstance(fields["block_hash"], str)
            or _HASH_RE.fullmatch(fields["block_hash"]) is None
        ):
            raise MiningEventLogError("block submission event is invalid")
    elif event_type == "block_result":
        if (
            type(fields["height"]) is not int
            or not 1 <= fields["height"] <= 0x7FFFFFFF
            or not isinstance(fields["block_hash"], str)
            or _HASH_RE.fullmatch(fields["block_hash"]) is None
            or not isinstance(fields["result"], str)
            or fields["result"] not in _OUTCOMES
            or not isinstance(fields["response"], str)
            or fields["response"] not in _BLOCK_RESPONSES
        ):
            raise MiningEventLogError("block result event is invalid")
    elif event_type == "error":
        if (
            not isinstance(fields["error_code"], str)
            or fields["error_code"] not in _RPC_ERROR_CODES
        ):
            raise MiningEventLogError("error event is invalid")
    elif event_type == "testnet_identity_failure":
        rpc_method = fields["rpc_method"]
        if (
            rpc_method is not None
            and (
                type(rpc_method) is not str
                or rpc_method not in CHAIN_IDENTITY_DIAGNOSTIC_METHODS
            )
        ):
            raise MiningEventLogError("identity diagnostic RPC method is invalid")
        failure_stage = fields["failure_stage"]
        if (
            failure_stage is not None
            and (
                type(failure_stage) is not str
                or failure_stage not in CHAIN_IDENTITY_DIAGNOSTIC_STAGES
            )
        ):
            raise MiningEventLogError("identity diagnostic stage is invalid")
        if (
            type(fields["exception_category"]) is not str
            or fields["exception_category"] != "testnet_identity"
        ):
            raise MiningEventLogError("identity diagnostic category is invalid")
        exception_message = fields["exception_message"]
        if (
            type(exception_message) is not str
            or exception_message
            not in (CHAIN_IDENTITY_DIAGNOSTIC_MESSAGES | {"node identity validation failed"})
        ):
            raise MiningEventLogError("identity diagnostic message is invalid")
        chain_name = fields["chain_name"]
        if chain_name is not None and (
            type(chain_name) is not str
            or not chain_name.isascii()
            or re.fullmatch(r"[A-Za-z0-9._-]{1,64}", chain_name) is None
        ):
            raise MiningEventLogError("identity diagnostic chain name is invalid")
        for field_name in ("blockchain_height", "template_height"):
            height = fields[field_name]
            lower_bound = 0 if field_name == "blockchain_height" else 1
            if height is not None and (
                type(height) is not int or not lower_bound <= height <= 0x7FFFFFFF
            ):
                raise MiningEventLogError("identity diagnostic height is invalid")
        for field_name in ("best_block_hash", "template_previousblockhash"):
            block_hash = fields[field_name]
            if block_hash is not None and (
                type(block_hash) is not str or _HASH_RE.fullmatch(block_hash) is None
            ):
                raise MiningEventLogError("identity diagnostic block hash is invalid")


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise MiningEventLogError("miner event record contains duplicate keys")
        result[key] = value
    return result


class MiningEventLog:
    def __init__(
        self,
        path: str | os.PathLike[str] | None = None,
        *,
        max_bytes: int = DEFAULT_MAX_BYTES,
        backup_count: int = DEFAULT_BACKUP_COUNT,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if (
            type(max_bytes) is not int
            or not 1024 <= max_bytes <= 16 * 1024 * 1024
            or type(backup_count) is not int
            or not 1 <= backup_count <= 10
            or (clock is not None and not callable(clock))
        ):
            raise ValueError("miner event log bounds or clock are invalid")
        self.path = default_event_log_path() if path is None else Path(path)
        if not self.path.is_absolute():
            raise ValueError("miner event log path must be absolute")
        self._max_bytes = max_bytes
        self._backup_count = backup_count
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = threading.Lock()
        self._last_error: str | None = None

    @property
    def last_error(self) -> str | None:
        with self._lock:
            return self._last_error

    def emit(self, event_type: str, fields: dict[str, object]) -> bool:
        _validate_event(event_type, fields)
        timestamp = self._clock()
        if not isinstance(timestamp, datetime) or timestamp.tzinfo is None:
            raise MiningEventLogError("event log clock must return a timezone-aware datetime")
        record = {
            "timestamp": timestamp.astimezone(timezone.utc).isoformat(
                timespec="milliseconds"
            ),
            "event": event_type,
            **fields,
        }
        line = (
            json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
            + "\n"
        ).encode("ascii")
        if len(line) > min(MAX_EVENT_BYTES, self._max_bytes):
            raise MiningEventLogError("miner event exceeds the configured record bound")
        with self._lock:
            try:
                self._append(line)
            except OSError as exc:
                self._last_error = type(exc).__name__
                return False
            self._last_error = None
        return True

    def _append(self, line: bytes) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._reject_reparse_point(self.path)
        current_size = self.path.stat().st_size if self.path.exists() else 0
        if current_size + len(line) > self._max_bytes and current_size:
            self._rotate()
        with self.path.open("ab") as stream:
            stream.write(line)
            stream.flush()

    def _rotate(self) -> None:
        oldest = self.path.with_name(self.path.name + f".{self._backup_count}")
        self._reject_reparse_point(oldest)
        if oldest.exists():
            oldest.unlink()
        for index in range(self._backup_count - 1, 0, -1):
            source = self.path.with_name(self.path.name + f".{index}")
            destination = self.path.with_name(self.path.name + f".{index + 1}")
            self._reject_reparse_point(source)
            if source.exists():
                source.replace(destination)
        if self.path.exists():
            self.path.replace(self.path.with_name(self.path.name + ".1"))

    @staticmethod
    def _reject_reparse_point(path: Path) -> None:
        try:
            info = path.lstat()
        except FileNotFoundError:
            return
        if (
            stat.S_ISLNK(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & 0x0400
        ):
            raise OSError("miner event log path is a reparse point")


def read_event_history(
    path: str | os.PathLike[str] | None = None,
    *,
    limit: int = 100,
    backup_count: int = DEFAULT_BACKUP_COUNT,
) -> list[dict[str, object]]:
    if (
        type(limit) is not int
        or not 1 <= limit <= 1000
        or type(backup_count) is not int
        or not 1 <= backup_count <= 10
    ):
        raise ValueError("miner event history bounds are invalid")
    current = default_event_log_path() if path is None else Path(path)
    if not current.is_absolute():
        raise ValueError("miner event log path must be absolute")
    records: list[dict[str, object]] = []
    sources = [
        current.with_name(current.name + f".{index}")
        for index in range(backup_count, 0, -1)
    ] + [current]
    for source in sources:
        MiningEventLog._reject_reparse_point(source)
        if not source.exists():
            continue
        if source.stat().st_size > DEFAULT_MAX_BYTES:
            raise MiningEventLogError("miner event log exceeds its configured bound")
        try:
            with source.open("rb") as stream:
                for line in stream:
                    if len(line) > MAX_EVENT_BYTES or not line.endswith(b"\n"):
                        raise MiningEventLogError("miner event record is truncated or oversized")
                    document = json.loads(
                        line.decode("ascii"),
                        object_pairs_hook=_unique_object,
                    )
                    event_type = document.get("event") if type(document) is dict else None
                    expected_fields = (
                        _EVENT_FIELDS.get(event_type)
                        if isinstance(event_type, str)
                        else None
                    )
                    if (
                        type(document) is not dict
                        or expected_fields is None
                        or set(document) != {"timestamp", "event"} | expected_fields
                    ):
                        raise MiningEventLogError("miner event record schema is invalid")
                    event_type = document.pop("event")
                    timestamp = document.pop("timestamp")
                    if not isinstance(timestamp, str) or not timestamp.endswith("+00:00"):
                        raise MiningEventLogError("miner event timestamp is invalid")
                    try:
                        parsed_timestamp = datetime.fromisoformat(timestamp)
                    except ValueError as exc:
                        raise MiningEventLogError("miner event timestamp is invalid") from exc
                    if (
                        parsed_timestamp.tzinfo is None
                        or parsed_timestamp.utcoffset() != timedelta(0)
                    ):
                        raise MiningEventLogError("miner event timestamp is invalid")
                    _validate_event(event_type, document)
                    records.append({"timestamp": timestamp, "event": event_type, **document})
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise MiningEventLogError("miner event history could not be read") from exc
    return records[-limit:]
