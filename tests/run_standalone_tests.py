"""Run standalone regression tests directly from the VAQYRON public source repository."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SUITES = [
    "test_gui09o_targeted_hardening.py",
    "test_gui09n_broker_reliability.py",
    "test_gui09h_native_history_auth.py",
    "test_gui09g_reinstall_and_rollback.py",
    "test_gui09e_durable_release_authorization.py",
    "test_gui09e_lifecycle_compat.py",
    "test_gui09b_maintenance_recovery.py",
    "test_gui09b_custom_action_rollback.py",
]


def main() -> int:
    failed = []
    for name in SUITES:
        print(f"=== {name} ===", flush=True)
        res = subprocess.run([sys.executable, "-I", "-B", str(TESTS_DIR / name)], check=False)
        print(f"{name} EXIT={res.returncode}", flush=True)
        if res.returncode != 0:
            failed.append(name)
    if failed:
        print(f"FAILED_SUITES={failed}", file=sys.stderr)
        return 1
    print(f"STANDALONE_PUBLIC_TESTS_ALL_PASS={len(SUITES)}/{len(SUITES)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
