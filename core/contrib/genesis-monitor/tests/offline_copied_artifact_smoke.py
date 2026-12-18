"""Read-only pilot for operator-supplied Genesis log and Checkpoint V2 copies."""

from __future__ import annotations

import hashlib
import json
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


sys.dont_write_bytecode = True

STAGING_DIRECTORY = Path(
    r"C:\Users\hp\AppData\Local\VAQYRON\genesis-monitor-pilot\operator-copies"
)
LOG_PATH = STAGING_DIRECTORY / "search.log"
CHECKPOINT_PATH = STAGING_DIRECTORY / "search.chk"
EXPECTED_SHA256 = {
    "search.log": "665984BE97AFABBA20B66D5AFAA4501DBCF1F06C7B0324F05D11BD3EB964577D",
    "search.chk": "B0A157C4A8DD99F138D070625A5579230C210613BC5ECAABFE2BDF33256BE457",
}


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest().upper()


def _read_only_regular_file(path: Path) -> None:
    if path.is_symlink():
        raise ValueError(f"refusing symbolic-link input: {path}")
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"required staging file is missing or not regular: {path}")


def _report(observations: dict[str, Any], started: datetime, finished: datetime) -> dict[str, Any]:
    log = observations["log"]
    checkpoint = observations["checkpoint"]
    configuration = checkpoint["configuration"]
    checkpoint_workers = checkpoint["workers"]

    configuration_match: dict[str, bool] | None = None
    if configuration is not None:
        nonce_count = configuration["end_nonce"] - configuration["start_nonce"] + 1
        expected_worker_count = min(
            nonce_count,
            configuration["requested_worker_count"],
        )
        configuration_match = {
            "search_time": log["search_time"] == configuration["time"],
            "search_range": (
                log["range_start"] == configuration["start_nonce"]
                and log["range_end"] == configuration["end_nonce"]
            ),
            "effective_worker_count": log["worker_count"] == expected_worker_count,
            "worker_ranges_match_checkpoint": (
                len(log["workers"]) == len(checkpoint_workers)
                and all(
                    observed["worker_index"] == durable["worker_index"]
                    and observed["range_start"] == durable["start_nonce"]
                    and observed["range_end"] == durable["end_nonce"]
                    for observed, durable in zip(log["workers"], checkpoint_workers)
                )
            ),
        }

    timestamp_delta_seconds: float | None = None
    if log["source_mtime"] is not None and checkpoint["observed_at"] is not None:
        log_mtime = datetime.fromisoformat(log["source_mtime"].replace("Z", "+00:00"))
        checkpoint_mtime = datetime.fromisoformat(
            checkpoint["observed_at"].replace("Z", "+00:00")
        )
        timestamp_delta_seconds = abs((log_mtime - checkpoint_mtime).total_seconds())

    return {
        "collection_started_at": started.isoformat(),
        "collection_finished_at": finished.isoformat(),
        "snapshot_is_atomic": False,
        "log": {
            "status": log["status"],
            "source_mtime": log["source_mtime"],
            "search_time": log["search_time"],
            "range_start": log["range_start"],
            "range_end": log["range_end"],
            "worker_count": log["worker_count"],
            "worker_ranges_status": log["worker_ranges_status"],
            "parse_errors": log["parse_errors"],
            "result": log["result"],
            "workers": [
                {
                    "worker_index": worker["worker_index"],
                    "range_start": worker["range_start"],
                    "range_end": worker["range_end"],
                    "current_nonce_observed": worker["current_nonce"],
                    "progress_timestamp": worker["progress_timestamp"],
                    "shared_candidates_at_observation": (
                        worker["shared_candidates_at_observation"]
                    ),
                }
                for worker in log["workers"]
            ],
        },
        "checkpoint": {
            "status": checkpoint["status"],
            "error": checkpoint["error"],
            "observed_at_file_mtime": checkpoint["observed_at"],
            "format_version": checkpoint["format_version"],
            "checksum_valid": checkpoint["status"] == "valid",
            "configuration": configuration,
            "workers": [
                {
                    "worker_index": worker["worker_index"],
                    "start_nonce": worker["start_nonce"],
                    "end_nonce": worker["end_nonce"],
                    "last_completed_nonce_durable": worker["last_completed_nonce"],
                }
                for worker in checkpoint_workers
            ],
            "found": checkpoint["found"],
        },
        "log_checkpoint_configuration_match": configuration_match,
        "absolute_log_checkpoint_mtime_delta_seconds": timestamp_delta_seconds,
        "timestamp_note": (
            "File timestamps are observations, not an atomic cross-file snapshot; "
            "a difference may reflect copy timing or search progress."
        ),
    }


def main() -> int:
    before: dict[str, str] = {}
    after: dict[str, str] = {}
    pilot_report: dict[str, Any] | None = None
    errors: list[str] = []
    collection_started = datetime.now(timezone.utc)

    try:
        _read_only_regular_file(LOG_PATH)
        _read_only_regular_file(CHECKPOINT_PATH)
        before = {
            "search.log": _sha256(LOG_PATH),
            "search.chk": _sha256(CHECKPOINT_PATH),
        }
        for name, expected in EXPECTED_SHA256.items():
            if before[name] != expected:
                errors.append(
                    f"{name} SHA256 mismatch: expected {expected}, got {before[name]}"
                )

        if not errors:
            from genesis_monitor.collector import LogCollector

            observations = LogCollector().collect(
                LOG_PATH,
                CHECKPOINT_PATH,
                observed_at=collection_started,
            )
            pilot_report = _report(
                observations,
                collection_started,
                datetime.now(timezone.utc),
            )

            log = observations["log"]
            checkpoint = observations["checkpoint"]
            if log["status"] != "available":
                errors.append(f"log status is {log['status']!r}, expected 'available'")
            if log["worker_ranges_status"] != "valid":
                errors.append(
                    "worker partition status is "
                    f"{log['worker_ranges_status']!r}, expected 'valid'"
                )
            if log["parse_errors"] != 0:
                errors.append(f"log parser reported {log['parse_errors']} parse error(s)")
            if checkpoint["status"] != "valid":
                errors.append(
                    "checkpoint status is "
                    f"{checkpoint['status']!r}: {checkpoint['error']!r}"
                )

            matches = pilot_report["log_checkpoint_configuration_match"]
            if matches is None:
                errors.append("valid checkpoint configuration is unavailable")
            else:
                failed_fields = [name for name, matched in matches.items() if not matched]
                if failed_fields:
                    errors.append(
                        "log/checkpoint configuration mismatch: "
                        + ", ".join(failed_fields)
                    )
    except Exception as error:
        errors.append(f"{type(error).__name__}: {error}")
        traceback.print_exc()
    finally:
        for name, path in (("search.log", LOG_PATH), ("search.chk", CHECKPOINT_PATH)):
            try:
                if path.is_file() and not path.is_symlink():
                    after[name] = _sha256(path)
                elif name in before:
                    errors.append(f"{name} became unavailable or changed file type after collection")
            except OSError as error:
                errors.append(f"cannot compute post-collection SHA256 for {name}: {error}")

    for name, expected in EXPECTED_SHA256.items():
        if name in after and after[name] != expected:
            errors.append(
                f"{name} post-collection SHA256 mismatch: expected {expected}, got {after[name]}"
            )
        if name in before and name in after and before[name] != after[name]:
            errors.append(f"{name} SHA256 changed during collection")

    result = {
        "pilot_report": pilot_report,
        "sha256_before": before,
        "sha256_after": after,
        "errors": errors,
    }
    print(json.dumps(result, indent=2, sort_keys=True))
    if errors:
        print("OFFLINE_COPIED_ARTIFACT_PILOT=FAIL", file=sys.stderr)
        return 1
    print("OFFLINE_COPIED_ARTIFACT_PILOT=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
