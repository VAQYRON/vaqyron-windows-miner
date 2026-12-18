"""Standard-library-only wrapper that records failures before action imports."""

from __future__ import annotations

import ctypes
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
import traceback


_TRANSACTION_ID = re.compile(r"[A-Za-z0-9._-]{1,128}")
_OPERATIONS = frozenset({
    "provision",
    "rollback",
    "repair",
    "upgrade",
    "uninstall",
})
_SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(password|passphrase|secret|credential|private[_ -]?key)"
    r"\b\s*(?:=|:)\s*[^\s,;]+"
)
_LONG_HEX = re.compile(r"(?i)(?<![0-9a-f])[0-9a-f]{40,}(?![0-9a-f])")
_LONG_TOKEN = re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9+/=_-]{80,}")


def _safe_text(value: object) -> str:
    text = str(value)
    text = _SECRET_ASSIGNMENT.sub(r"\1=[REDACTED]", text)
    text = _LONG_HEX.sub("[REDACTED]", text)
    text = _LONG_TOKEN.sub("[REDACTED]", text)
    return "".join(
        character if character.isprintable() else " "
        for character in text
    )[:512]


def _common_appdata() -> Path:
    if os.name != "nt":
        raise RuntimeError("Windows is required for MSI execution")
    resolve = ctypes.WinDLL("shell32").SHGetFolderPathW
    resolve.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_uint,
        ctypes.c_wchar_p,
    ]
    resolve.restype = ctypes.c_long
    buffer = ctypes.create_unicode_buffer(32768)
    result = resolve(None, 0x0023, None, 0, buffer)
    if result != 0 or not buffer.value:
        raise OSError("Windows ProgramData resolution failed")
    return Path(buffer.value)


def _identity(arguments: list[str]) -> tuple[str, str]:
    operation = arguments[0] if arguments and arguments[0] in _OPERATIONS else "unknown"
    transaction_id = ""
    try:
        index = arguments.index("--transaction-id")
    except ValueError:
        pass
    else:
        if index + 1 < len(arguments):
            candidate = arguments[index + 1]
            if _TRANSACTION_ID.fullmatch(candidate):
                transaction_id = candidate
    if not transaction_id:
        transaction_id = "unbound-" + str(os.getpid())
    return operation, transaction_id


def _append_bootstrap_record(
    path: Path,
    *,
    transaction_id: str,
    operation: str,
    stage: str,
    outcome: str,
    error: Exception | None = None,
    exit_code: int | None = None,
) -> None:
    entry: dict[str, object] = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(
            timespec="milliseconds"
        ),
        "process_id": os.getpid(),
        "transaction_id": transaction_id,
        "operation": operation,
        "stage": stage,
        "outcome": outcome,
    }
    if error is not None:
        entry["exception_type"] = type(error).__name__[:96]
        entry["reason"] = _safe_text(error)
        entry["traceback"] = [
            {
                "file": Path(frame.filename).name,
                "line": frame.lineno,
                "function": frame.name[:96],
            }
            for frame in traceback.extract_tb(error.__traceback__, limit=32)
        ]
    if exit_code is not None:
        entry["exit_code"] = exit_code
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
    descriptor = os.open(path, flags, 0o600)
    try:
        offset = 0
        while offset < len(payload):
            written = os.write(descriptor, payload[offset:])
            if written <= 0:
                raise OSError("MSI bootstrap diagnostic write was incomplete")
            offset += written
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def run_custom_action(
    arguments: list[str],
    diagnostic_path: str | os.PathLike[str],
) -> int:
    operation, transaction_id = _identity(arguments)
    path = Path(diagnostic_path)
    _append_bootstrap_record(
        path,
        transaction_id=transaction_id,
        operation=operation,
        stage="python-startup",
        outcome="started",
    )
    _append_bootstrap_record(
        path,
        transaction_id=transaction_id,
        operation=operation,
        stage="module-loading",
        outcome="started",
    )
    try:
        from installer.hybrid_msi_diagnostics import MsiDiagnosticLog
        from installer.hybrid_msi_custom_action import (
            CustomActionArgumentError,
            main as action_main,
        )
    except Exception as exc:
        _append_bootstrap_record(
            path,
            transaction_id=transaction_id,
            operation=operation,
            stage="module-loading",
            outcome="failed",
            error=exc,
            exit_code=1,
        )
        print(
            "HYBRID_MSI_BOOTSTRAP=MODULE_LOAD_FAILED:"
            + type(exc).__name__,
            file=sys.stderr,
        )
        return 1

    diagnostics = MsiDiagnosticLog(
        path,
        transaction_id=transaction_id,
        operation=operation,
    )
    diagnostics.record("module-loading", "completed")

    # Diagnostic fixture hooks only attach to the executing custom action.
    preflight = "--preflight" in arguments
    fixture_failure_reached = False
    if not preflight and (operation, transaction_id) in {
        ("provision", "19e2a70d211f4fef970dc61469a99650"),
        ("rollback", "b6d69359b2d84f359ae23fc1f2f01ade"),
    }:
        from installer.hybrid_bootstrap_recovery import BootstrapRecoveryJournal

        append_event = BootstrapRecoveryJournal._append

        def interrupt_once_at_fixture_boundary(journal, event):
            kind = event.get("kind")
            if kind == "local-key-ready" and operation == "provision":
                diagnostics.record("fixture-key-ready-interruption", "started", exit_code=72)
                os._exit(72)
            append_event(journal, event)
            if (kind == "removal-intent" and operation == "rollback"
                    and str(event.get("target", "")).lower().endswith(r"state\miner")):
                diagnostics.record("fixture-directory-cleanup-interruption", "started", exit_code=73)
                os._exit(73)

        BootstrapRecoveryJournal._append = interrupt_once_at_fixture_boundary
    if not preflight and operation == "provision" and transaction_id in {
        "9292515bb9314e52a246d787ea6db3e8", "b6d69359b2d84f359ae23fc1f2f01ade",
    }:
        from installer.hybrid_msi_transaction import MsiTransactionStore

        def fail_before_commit(store, transaction, *, receipt):
            nonlocal fixture_failure_reached
            fixture_failure_reached = True
            diagnostics.record("fixture-provision-failure", "failed", exit_code=71)
            raise RuntimeError("PHYSICAL-614 fixture interruption before transaction commit")

        MsiTransactionStore.commit = fail_before_commit
    try:
        result = action_main(arguments, diagnostic_log=diagnostics)
    except CustomActionArgumentError as exc:
        diagnostics.record(
            "argument-parsing",
            "failed",
            reason=str(exc),
            exit_code=2,
        )
        return 2
    except SystemExit as exc:
        exit_code = exc.code if type(exc.code) is int else 1
        diagnostics.record(
            "argument-parsing",
            "failed",
            reason="Custom action exited while parsing its arguments.",
            exit_code=exit_code,
        )
        return exit_code
    except Exception as exc:
        diagnostics.exception(
            "custom-action-unhandled",
            exc,
            exit_code=1,
        )
        print(
            "HYBRID_MSI_BOOTSTRAP=CUSTOM_ACTION_FAILED:"
            + type(exc).__name__,
            file=sys.stderr,
        )
        return 1

    if fixture_failure_reached and result != 0:
        return 71

    diagnostics.record(
        "custom-action",
        "completed" if result == 0 else "failed",
        exit_code=result,
    )
    return result


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    operation, transaction_id = _identity(arguments)
    filename = "VAQYRON-HYBRID-MSI-" + transaction_id + ".log"
    diagnostic_path = _common_appdata() / filename
    return run_custom_action(arguments, diagnostic_path)


if __name__ == "__main__":
    raise SystemExit(main())
