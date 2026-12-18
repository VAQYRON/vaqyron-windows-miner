"""Durable, secret-minimized diagnostics for elevated MSI custom actions."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import traceback


_TRANSACTION_ID = re.compile(r"[A-Za-z0-9._-]{1,128}")
_LABEL = re.compile(r"[A-Za-z0-9._-]{1,64}")
_SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(password|passphrase|secret|credential|private[_ -]?key|"
    r"authorization[_ -]?(?:signature|token)|(?:release[_ -]?)?signature|bearer)"
    r"\b\s*(?:=|:)\s*[^\s,;]+"
)
_PEM_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?"
    r"(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)",
    re.DOTALL,
)
_LONG_HEX = re.compile(r"(?i)(?<![0-9a-f])[0-9a-f]{40,}(?![0-9a-f])")
_LONG_TOKEN = re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9+/=_-]{80,}")


def _safe_text(value: object, maximum: int = 512) -> str:
    text = str(value)
    text = _PEM_PRIVATE_KEY.sub("[REDACTED PRIVATE KEY]", text)
    text = _SECRET_ASSIGNMENT.sub(r"\1=[REDACTED]", text)
    text = _LONG_HEX.sub("[REDACTED]", text)
    text = _LONG_TOKEN.sub("[REDACTED]", text)
    text = "".join(
        character if character.isprintable() else " "
        for character in text
    )
    return text[:maximum]


def _traceback_frames(error: BaseException) -> list[dict[str, object]]:
    return [
        {
            "file": Path(frame.filename).name,
            "line": frame.lineno,
            "function": _safe_text(frame.name, 96),
        }
        for frame in traceback.extract_tb(error.__traceback__, limit=32)
    ]


def _exception_causes(error: BaseException) -> list[dict[str, object]]:
    causes = []
    pending = []
    if error.__cause__ is not None:
        pending.append(error.__cause__)
    elif not error.__suppress_context__ and error.__context__ is not None:
        pending.append(error.__context__)

    seen = {id(error)}
    while pending and len(causes) < 8:
        current = pending.pop(0)
        if id(current) in seen:
            continue
        seen.add(id(current))
        entry: dict[str, object] = {
            "exception_type": _safe_text(type(current).__name__, 96),
            "reason": _safe_text(current),
            "traceback": _traceback_frames(current),
        }
        for attribute in ("native_api", "operation"):
            value = getattr(current, attribute, None)
            if type(value) is str:
                entry[attribute] = _safe_text(value, 96)
        for attribute in ("native_status", "winerror"):
            value = getattr(current, attribute, None)
            if type(value) is int:
                entry[attribute] = value & 0xFFFFFFFF
        causes.append(entry)

        nested = getattr(current, "exceptions", ())
        if type(nested) is tuple and nested:
            pending[0:0] = [
                item for item in nested if isinstance(item, BaseException)
            ]
        elif current.__cause__ is not None:
            pending.append(current.__cause__)
        elif (
            not current.__suppress_context__
            and current.__context__ is not None
        ):
            pending.append(current.__context__)
    return causes


class MsiDiagnosticLog:
    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        transaction_id: str,
        operation: str,
    ) -> None:
        if (
            not isinstance(path, (str, os.PathLike))
            or type(transaction_id) is not str
            or _TRANSACTION_ID.fullmatch(transaction_id) is None
            or type(operation) is not str
            or _LABEL.fullmatch(operation) is None
        ):
            raise ValueError("Invalid MSI diagnostic identity")

        self.path = Path(path)
        if not self.path.is_absolute():
            raise ValueError("MSI diagnostic path must be absolute")
        self.transaction_id = transaction_id
        self.operation = operation

    @classmethod
    def for_windows_installation(
        cls,
        transaction_id: str,
        operation: str,
    ) -> MsiDiagnosticLog:
        if os.name != "nt":
            raise RuntimeError("Windows diagnostic root is required")
        from installer.hybrid_trusted_roots import resolve_windows_roots

        program_data = resolve_windows_roots()[1]
        identity = (
            transaction_id
            if type(transaction_id) is str
            and _TRANSACTION_ID.fullmatch(transaction_id)
            else "invalid-" + str(os.getpid())
        )
        return cls(
            Path(program_data)
            / ("VAQYRON-HYBRID-MSI-" + identity + ".log"),
            transaction_id=identity,
            operation=operation,
        )

    def record(
        self,
        stage: str,
        outcome: str,
        *,
        reason: str | None = None,
        exit_code: int | None = None,
    ) -> None:
        if (
            type(stage) is not str
            or _LABEL.fullmatch(stage) is None
            or type(outcome) is not str
            or _LABEL.fullmatch(outcome) is None
            or (
                exit_code is not None
                and type(exit_code) is not int
            )
        ):
            raise ValueError("Invalid MSI diagnostic record")

        entry = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(
                timespec="milliseconds"
            ),
            "process_id": os.getpid(),
            "transaction_id": self.transaction_id,
            "operation": self.operation,
            "stage": stage,
            "outcome": outcome,
        }
        if reason is not None:
            entry["reason"] = _safe_text(reason)
        if exit_code is not None:
            entry["exit_code"] = exit_code

        self._append(entry)

    def exception(
        self,
        stage: str,
        error: Exception,
        *,
        exit_code: int,
    ) -> None:
        if not isinstance(error, Exception):
            raise TypeError("MSI diagnostic exception is invalid")
        entry = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(
                timespec="milliseconds"
            ),
            "process_id": os.getpid(),
            "transaction_id": self.transaction_id,
            "operation": self.operation,
            "stage": stage,
            "outcome": "failed",
            "exception_type": _safe_text(type(error).__name__, 96),
            "reason": _safe_text(error),
            "traceback": _traceback_frames(error),
            "causes": _exception_causes(error),
            "exit_code": exit_code,
        }
        if _LABEL.fullmatch(stage) is None:
            raise ValueError("Invalid MSI diagnostic stage")
        self._append(entry)

    def _append(self, entry: dict[str, object]) -> None:
        payload = (
            json.dumps(
                entry,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
            )
            + "\n"
        ).encode("ascii")
        flags = os.O_APPEND | os.O_CREAT | os.O_WRONLY
        flags |= getattr(os, "O_BINARY", 0)
        descriptor = os.open(self.path, flags, 0o600)
        try:
            offset = 0
            while offset < len(payload):
                written = os.write(descriptor, payload[offset:])
                if written <= 0:
                    raise OSError("MSI diagnostic write was incomplete")
                offset += written
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
