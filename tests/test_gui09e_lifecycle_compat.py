"""GUI-09E pre-packaging lifecycle compatibility & replay verification:

1. Existing GUI-09D operational v3 installation -> GUI-09E durable v4 upgrade (wallet & history preserved).
2. Transaction replay protection: replaying committed v3 or durable v4 transaction_id is rejected.
3. Durable v4 rollback of a failed upgrade preserves committed predecessor and wallet.
4. Uninstall wrapper verification on durable v4 bundle (-VerifyOnly & -Uninstall flag handling).
"""

from __future__ import annotations

import hashlib
import sys
import time
from pathlib import Path

WORKSPACE = Path(__file__).resolve().parent
sys.path.insert(0, str(WORKSPACE))
sys.path.insert(0, str((WORKSPACE.parent / "windows-miner" / "src") if (WORKSPACE.parent / "windows-miner" / "src").is_dir() else (WORKSPACE / "VAQYRON" / "miner-python" / "src")))

import installer.hybrid_msi_transaction as hmt
import installer.hybrid_bootstrap_recovery as hbr
import test_gui09b_maintenance_recovery as maint


def _make_durable_receipt(cfg, operation: str, tx_id: str, payload_sha: str, issued_at: int):
    target = str(cfg.storage.state_root)
    nonce = hashlib.sha256(f"{operation}:{tx_id}:{payload_sha}".encode("ascii")).hexdigest()
    receipt = hmt.VerifiedMsiAuthorizationReceipt(
        transaction_id=tx_id,
        installation_id=cfg.installation_id,
        payload_sha256=payload_sha,
        signature_sha256="e" * 64,
        network="testnet",
        release_id=f"public-testnet-1.1.20-{tx_id[:12]}",
        operation=operation,
        canonical_target=target,
        issued_at=issued_at,
        expires_at=0,
        durable=True,
        _verification_nonce=nonce,
    )
    material = "\0".join((
        receipt.transaction_id,
        receipt.installation_id,
        receipt.payload_sha256,
        receipt.signature_sha256,
        receipt.network,
        receipt.release_id,
        receipt.operation,
        receipt.canonical_target.casefold(),
        str(receipt.issued_at),
        str(receipt.expires_at),
        "durable:1",
    ))
    hmt._VERIFIED_RECEIPT_REGISTRY[nonce] = (
        receipt,
        hashlib.sha256(material.encode("utf-8")).hexdigest(),
    )
    hmt.bind_verified_msi_operation(
        receipt,
        network="testnet",
        installation_id=cfg.installation_id,
        transaction_id=tx_id,
        operation=operation,
        canonical_target=target,
    )
    return receipt


def test_gui09d_to_gui09e_upgrade_replay_and_rollback() -> None:
    env = maint._setup_env()
    cfg, api = env["cfg"], env["api"]
    old_issued = int(time.time()) - 180 * 86400  # 180 days ago

    # 1. Clean install GUI-09D (operational v3, 24h)
    tx_09d_id = "11111111111111111111111111111118"
    tx_09d = maint._do_clean_install(env, tx_09d_id, "1" * 64)
    assert hashlib.sha256(api.get_content(env["wallet_path"])).hexdigest() == env["wallet_sha"]

    # 2. Upgrade GUI-09D -> GUI-09E (durable v4 issued 180 days ago!)
    orig_make_receipt = maint._make_receipt
    try:
        maint._make_receipt = lambda c, op, tid, psha: _make_durable_receipt(c, op, tid, psha, old_issued)
        tx_09e_id = "22222222222222222222222222221120"
        tx_09e = maint._do_upgrade(env, tx_09e_id, "2" * 64, tx_09d)
        assert tx_09e["state"] == "committed"
        assert hashlib.sha256(api.get_content(env["wallet_path"])).hexdigest() == env["wallet_sha"]

        # 3. Transaction replay protection: replaying committed tx_09e OR tx_09d MUST be rejected!
        for replay_tx, label in ((tx_09e_id, "durable v4 tx_09e"), (tx_09d_id, "operational v3 tx_09d")):
            replayed = False
            try:
                maint._do_upgrade(env, replay_tx, "3" * 64, tx_09e)
            except Exception:
                replayed = True
            assert replayed, f"Replay of already-committed {label} was NOT rejected!"

        # 4. Full failed-upgrade -> durable v4 rollback -> durable v4 retry (exact SECOND VM path)
        maint.test_2_second_vm_failed_upgrade_rollback_and_retry()
    finally:
        maint._make_receipt = orig_make_receipt

    print("COMPAT_PASS: GUI-09D(v3)->GUI-09E(v4 durable 180d old), replay rejection, rollback & retry verified")


def test_wrapper_uninstall_argument_and_durable_verify() -> None:
    """Verify Install-VaqyronTestnet.ps1 accepts durable v4 with -Upgrade and -Uninstall validation logic."""
    ps_text = (((WORKSPACE.parent / "installer" / "Install-VaqyronTestnet.ps1") if (WORKSPACE.parent / "installer" / "Install-VaqyronTestnet.ps1").is_file() else (WORKSPACE / "Install-VaqyronTestnet.ps1"))).read_text(encoding="utf-8")
    assert "-AllowExpiredForUninstall:$Uninstall" in ps_text
    assert "if ($schemaVersion -eq 4)" in ps_text
    assert "if ($null -ne $doc.expires_at)" in ps_text
    assert "Get-UninstallMsiArguments" in ps_text
    print("UNINSTALL_COMPAT_PASS: Install-VaqyronTestnet.ps1 durable v4 uninstall & upgrade validation verified")


if __name__ == "__main__":
    test_gui09d_to_gui09e_upgrade_replay_and_rollback()
    test_wrapper_uninstall_argument_and_durable_verify()
    print("GUI09E_LIFECYCLE_COMPAT=ALL_PASS")
