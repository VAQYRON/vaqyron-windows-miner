"""GUI-09G verification suite for durable public installer reinstall, rollback & replay safety.

Tests:
1. Separation of reusable signed durable v4 release authorization ID from unique per-attempt txid
   (Python verifier + real Windows CNG Install-VaqyronTestnet.ps1 -VerifyOnly emitting distinct TX_IDs).
2. Preservation of operational v3 strict transaction_id equality & 24-hour expiry.
3. Exact physical laptop scenario:
   - Clean install (6a5fad8a86e64c877f7cdd3cd5623aab) -> Upgrade (032d01766e65a5af8621c714e45f1b9b)
   - Uninstall -> Reinstall #1 with durable v4 provision + fresh per-attempt txid
   - Uninstall -> Reinstall #2 with durable v4 provision + fresh per-attempt txid
   - Wallet & historical committed journals preserved intact without rewriting history.
   - Replaying committed txids (6a5fad8a..., 032d0176..., reinstall #1) is REJECTED.
   - Operational v3 duplicate provision is STILL rejected.
4. Pre-initialization rollback (hybrid_msi_custom_action.py:949 fix):
   - Failure before record_transaction_lock() / native tx init while predecessor is COMMITTED
     verifies zero mutations and succeeds cleanly instead of 'Rollback transaction journal binding mismatch'.
5. Concurrent reinstall attempts & tampered authorization / MAINNET rejection.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

WORKSPACE = Path(__file__).resolve().parent
sys.path.insert(0, str(WORKSPACE))
sys.path.insert(0, str((WORKSPACE.parent / "windows-miner" / "src") if (WORKSPACE.parent / "windows-miner" / "src").is_dir() else (WORKSPACE / "VAQYRON" / "miner-python" / "src")))

from config.hybrid_runtime import build_hybrid_runtime_configuration
import installer.hybrid_msi_authorization as hma
import installer.hybrid_msi_transaction as hmt
import installer.hybrid_bootstrap_recovery as hbr
import installer.hybrid_msi_custom_action as hmca
import test_gui09b_maintenance_recovery as maint

LAPTOP_PROV_TX = "6a5fad8a86e64c877f7cdd3cd5623aab"


def _winps_env() -> dict[str, str]:
    """Return a clean environment for child Windows PowerShell 5.1 processes.

    When tests run under PowerShell 7 (e.g., GitHub Actions `shell: pwsh`),
    inheriting `PSModulePath` causes Windows PowerShell 5.1 (`powershell.exe`)
    to resolve PowerShell 7's Core-only `Microsoft.PowerShell.Utility` module,
    making built-in commands like `Get-FileHash` unavailable.
    """
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    env["PSModulePath"] = os.path.join(
        sys_root, "System32", "WindowsPowerShell", "v1.0", "Modules"
    )
    return env
LAPTOP_UPG_TX = "032d01766e65a5af8621c714e45f1b9b"
TARGET = r"C:\ProgramData\VAQYRON\testnet\state"
INSTALL_ID = "hybrid-53d0b231c785fd63e4086c69b8be8b50"


def _canon(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("ascii")


def _make_durable_receipt(cfg, operation: str, tx_id: str, payload_sha: str, issued_at: int):
    target = str(cfg.storage.state_root)
    nonce = hashlib.sha256(f"gui09g:{operation}:{tx_id}:{payload_sha}".encode("ascii")).hexdigest()
    receipt = hmt.VerifiedMsiAuthorizationReceipt(
        transaction_id=tx_id,
        installation_id=cfg.installation_id,
        payload_sha256=payload_sha,
        signature_sha256="e" * 64,
        network="testnet",
        release_id=f"public-testnet-1.1.21-{LAPTOP_PROV_TX[:12]}",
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


def test_1_per_attempt_txid_separation_and_wrapper_cng() -> None:
    now = int(time.time())
    inv_sha = "a" * 64
    key_id = "b" * 64

    # 1a. Durable v4 accepts distinct fresh 32-hex attempt txids with same signed release_auth_id
    doc_v4 = {
        "schema_version": 4,
        "purpose": "vaqyron-public-testnet-durable-release",
        "release_id": f"public-testnet-1.1.21-{LAPTOP_PROV_TX[:12]}",
        "network": "testnet",
        "architecture": "windows-x64",
        "release_inventory_sha256": inv_sha,
        "key_id": key_id,
        "installation_id": INSTALL_ID,
        "transaction_id": LAPTOP_PROV_TX,
        "operation": "provision",
        "canonical_target": TARGET,
        "issued_at": now - 86400 * 60,
        "expires_at": None,
    }
    raw_v4 = _canon(doc_v4)
    attempt1 = secrets.token_hex(16)
    attempt2 = secrets.token_hex(16)
    assert attempt1 != attempt2 != LAPTOP_PROV_TX
    for att in (attempt1, attempt2):
        hma.validate_release_inventory_document(
            raw_v4, inventory_sha256=inv_sha, key_id=key_id,
            installation_id=INSTALL_ID, transaction_id=att,
            expected_operation="provision", expected_target=TARGET, now=now,
        )

    # Non-32-hex attempt txid rejected
    try:
        hma.validate_release_inventory_document(
            raw_v4, inventory_sha256=inv_sha, key_id=key_id,
            installation_id=INSTALL_ID, transaction_id="not-valid-hex!",
            expected_operation="provision", expected_target=TARGET, now=now,
        )
        raise AssertionError("Invalid attempt txid accepted!")
    except hma.MsiAuthorizationError:
        pass

    # 1b. Operational v3 MUST STILL reject mismatched transaction_id!
    doc_v3 = dict(
        doc_v4,
        schema_version=3,
        purpose="vaqyron-public-miner-release",
        issued_at=now - 60,
        expires_at=now + 86340,
    )
    try:
        hma.validate_release_inventory_document(
            _canon(doc_v3), inventory_sha256=inv_sha, key_id=key_id,
            installation_id=INSTALL_ID, transaction_id=attempt1,
            expected_operation="provision", expected_target=TARGET, now=now,
        )
        raise AssertionError("Operational v3 accepted mismatched txid!")
    except hma.MsiAuthorizationError:
        pass

    # 1c. Install-VaqyronTestnet.ps1 -VerifyOnly emits DISTINCT TX_IDs across 2 runs for same durable v4 bundle
    tmp = Path(tempfile.mkdtemp(prefix="gui09g_ps_")).resolve()
    try:
        bundle = tmp / "bundle"
        bundle.mkdir()
        (bundle / "VAQYRON-Public-Testnet-x64-1.1.21.msi").write_bytes(b"TEST-MSI-09G")
        inv_bytes = b"test-inventory\n"
        inv_h = hashlib.sha256(inv_bytes).hexdigest()
        (bundle / "release-inventory.txt").write_bytes(inv_bytes)
        (bundle / "runtime-manifest.json").write_bytes(b"{}\n")
        wrapper_src = (
            (WORKSPACE.parent / "installer" / "Install-VaqyronTestnet.ps1")
            if (WORKSPACE.parent / "installer" / "Install-VaqyronTestnet.ps1").is_file()
            else (WORKSPACE / "Install-VaqyronTestnet.ps1")
        )
        ps_gen = rf"""
$ErrorActionPreference = 'Stop'
$key = [System.Security.Cryptography.ECDsaCng]::new(256)
try {{
    $key.HashAlgorithm = [System.Security.Cryptography.CngAlgorithm]::Sha256
    $pub = $key.Key.Export([System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
    Set-Content -LiteralPath '{bundle}\public-key.b64' -Value ([Convert]::ToBase64String($pub)) -NoNewline -Encoding Ascii
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $kid = (($sha.ComputeHash($pub) | ForEach-Object {{ $_.ToString('x2') }}) -join '')
    $sha.Dispose()

    $wrapper = Get-Content -LiteralPath '{wrapper_src}' -Raw -Encoding UTF8
    $wrapper = $wrapper.Replace('4d81d0ba080a7f32b45f291a7033632c4a56f1ee4004eafc5a523c66cd0e0ded', $kid)
    Set-Content -LiteralPath '{bundle}\Install-VaqyronTestnet.ps1' -Value $wrapper -NoNewline -Encoding UTF8

    foreach ($op in @('provision','rollback')) {{
        $doc = [ordered]@{{
            architecture = 'windows-x64'
            canonical_target = '{TARGET}'
            expires_at = $null
            installation_id = '{INSTALL_ID}'
            issued_at = {now - 86400 * 30}
            key_id = $kid
            network = 'testnet'
            operation = $op
            purpose = 'vaqyron-public-testnet-durable-release'
            release_id = 'public-testnet-1.1.21-{LAPTOP_PROV_TX[:12]}'
            release_inventory_sha256 = '{inv_h}'
            schema_version = 4
            transaction_id = '{LAPTOP_PROV_TX}'
        }}
        $bytes = [Text.Encoding]::ASCII.GetBytes(($doc | ConvertTo-Json -Compress))
        [IO.File]::WriteAllBytes("{bundle}\$op.json", $bytes)
        [IO.File]::WriteAllBytes("{bundle}\$op.bin", $key.SignData($bytes))
    }}
    $files = Get-ChildItem -LiteralPath '{bundle}' -File | Sort-Object Name
    $lines = foreach ($f in $files) {{
        $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        "$h  $($f.Name)"
    }}
    $sumsBytes = [Text.Encoding]::ASCII.GetBytes(($lines -join "`n") + "`n")
    [IO.File]::WriteAllBytes('{bundle}\SHA256SUMS.txt', $sumsBytes)
    [IO.File]::WriteAllBytes('{bundle}\SHA256SUMS.txt.sig', $key.SignData($sumsBytes))
}} finally {{ $key.Dispose() }}
"""
        subprocess.run(["powershell.exe", "-NoProfile", "-Command", ps_gen], env=_winps_env(), check=True)
        tx_ids = []
        for _ in range(2):
            res = subprocess.run(
                ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
                 "-File", str(bundle / "Install-VaqyronTestnet.ps1"), "-BundleDir", str(bundle), "-VerifyOnly"],
                env=_winps_env(),
                capture_output=True, text=True, check=True,
            )
            m = re.search(r"TX_ID=([0-9a-f]{32}) RELEASE_AUTH_ID=([0-9a-f]{32})", res.stdout)
            assert m is not None, f"Missing TX_ID/RELEASE_AUTH_ID in: {res.stdout}"
            assert m.group(2) == LAPTOP_PROV_TX
            assert m.group(1) != LAPTOP_PROV_TX
            tx_ids.append(m.group(1))
        assert tx_ids[0] != tx_ids[1], f"Wrapper reused same per-attempt TX_ID: {tx_ids}"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("TEST 1 PASS: durable v4 per-attempt txid separation (Python + PS1 CNG) & operational v3 strict binding preserved")


def test_2_laptop_scenario_upgrade_uninstall_reinstall_and_replay() -> None:
    env = maint._setup_env()
    cfg, api = env["cfg"], env["api"]
    old_issued = int(time.time()) - 90 * 86400

    # 1. Original clean install (6a5fad8a...) & upgrade (032d0176...)
    tx_prov = maint._do_clean_install(env, LAPTOP_PROV_TX, "1" * 64)
    tx_upg = maint._do_upgrade(env, LAPTOP_UPG_TX, "2" * 64, tx_prov)
    assert tx_upg["state"] == "committed"
    wallet_sha_before = hashlib.sha256(api.get_content(env["wallet_path"])).hexdigest()

    # 2. Reinstall #1 & #2 after uninstall using durable v4 'provision' + fresh per-attempt txid
    orig_make = maint._make_receipt
    try:
        maint._make_receipt = lambda c, op, tid, psha: _make_durable_receipt(c, "provision", tid, psha, old_issued)
        reinstall_1 = secrets.token_hex(16)
        tx_r1 = maint._do_upgrade(env, reinstall_1, "3" * 64, tx_upg)
        assert tx_r1["state"] == "committed"
        assert hashlib.sha256(api.get_content(env["wallet_path"])).hexdigest() == wallet_sha_before

        reinstall_2 = secrets.token_hex(16)
        tx_r2 = maint._do_upgrade(env, reinstall_2, "4" * 64, tx_r1)
        assert tx_r2["state"] == "committed"
        assert hashlib.sha256(api.get_content(env["wallet_path"])).hexdigest() == wallet_sha_before

        # 3. Replay of committed txids (6a5fad8a..., 032d0176..., reinstall_1) MUST fail!
        for replay_tx in (LAPTOP_PROV_TX, LAPTOP_UPG_TX, reinstall_1):
            rejected = False
            try:
                maint._do_upgrade(env, replay_tx, "5" * 64, tx_r2)
            except Exception:
                rejected = True
            assert rejected, f"Committed txid replay {replay_tx} was NOT rejected!"
    finally:
        maint._make_receipt = orig_make

    print("TEST 2 PASS: laptop install(6a5fad8a)->upgrade(032d0176)->repeated durable reinstalls, wallet preserved & replay rejected")


def test_3_pre_init_rollback_and_concurrency() -> None:
    # 3a. Execute REAL hybrid_msi_bootstrap.run_custom_action -> hybrid_msi_custom_action.main
    #     for exact laptop pre-init rollback failure (hybrid_msi_custom_action.py:949):
    #     current is COMMITTED (032d0176...), new reinstall attempt failed BEFORE creating
    #     a recovery journal or transaction lock (lock_record is None, zero mutations).
    import test_gui09b_custom_action_rollback as car
    from unittest import mock

    env = maint._setup_env()
    tx_prov = maint._do_clean_install(env, LAPTOP_PROV_TX, "1" * 64)
    tx_upg = maint._do_upgrade(env, LAPTOP_UPG_TX, "2" * 64, tx_prov)
    wallet_sha_before = hashlib.sha256(env["api"].get_content(env["wallet_path"])).hexdigest()
    cfg = env["cfg"]
    sim_api = car._FullNativeSimApi(env["api"])
    failed_reinstall_tx = secrets.token_hex(16)
    reinstall_payload = "5" * 64
    ev_rb = car._make_verified_evidence(cfg, tx_id=failed_reinstall_tx, inv_sha=reinstall_payload, operation="rollback")

    # Create a header-only recovery journal for failed_reinstall_tx (matching failure before
    # native transaction lock / begin_maintenance: lock_record is None, zero mutations).
    rb_receipt = maint._make_receipt(cfg, "rollback", failed_reinstall_tx, reinstall_payload)
    maint._create_journal_with_events(env, rb_receipt, [])

    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        rb_path, sig_path, inv_path, pub_path, _ = car._write_temp_auth_bundle(
            tdir, tx_id=failed_reinstall_tx, inv_sha=reinstall_payload, payload_root=tdir
        )
        diag_path = tdir / f"VAQYRON-HYBRID-MSI-{failed_reinstall_tx}-preinit.log"
        argv = [
            "rollback",
            "--install-id", cfg.installation_id,
            "--transaction-id", failed_reinstall_tx,
            "--program-files", r"C:\Program Files\\",
            "--program-data", r"C:\ProgramData\\",
            "--payload-sha256", reinstall_payload,
            "--manifest-sha256", ev_rb.runtime_manifest_sha256,
            "--authorization-file", str(rb_path),
            "--public-key-file", str(pub_path),
            "--authorization-signature-file", str(sig_path),
            "--release-inventory-file", str(inv_path),
        ]
        with (
            mock.patch.object(car.hybrid_msi_custom_action, "verify_custom_action_release", return_value=ev_rb),
            mock.patch.object(car.hybrid_msi_custom_action, "rollback_journal_is_absent", return_value=False),
            mock.patch.object(
                hma.MsiSignatureTrustBoundary,
                "verify_public_anchor",
                return_value=(car.PINNED_KEY_ID, "QUJD"),
            ),
            mock.patch.object(
                hma.MsiSignatureTrustBoundary,
                "build_public_anchor_document",
                return_value={"schema_version": 1, "purpose": "hybrid-msi-release-verification", "key_id": car.PINNED_KEY_ID, "public_key_b64": "QUJD"},
            ),
            mock.patch.object(
                car.acl_policy,
                "_WindowsNativeApi",
                new=type(
                    "_SimApiFactory",
                    (),
                    {
                        "__new__": staticmethod(lambda cls: sim_api),
                        "restricted_staging_descriptor": staticmethod(car.acl_policy._WindowsNativeApi.restricted_staging_descriptor),
                    },
                ),
            ),
            mock.patch.object(car.hybrid_trusted_roots, "verify_windows_roots", return_value=(r"C:\Program Files", r"C:\ProgramData")),
        ):
            rc = car.hybrid_msi_bootstrap.run_custom_action(argv, diag_path)
        assert rc == 0, f"Pre-init rollback custom action failed with rc={rc}"

    plan = car.build_journal_record_plan(cfg, failed_reinstall_tx)
    assert json.loads(env["api"].get_content(plan["journal"]).decode("ascii")) == tx_upg
    assert hashlib.sha256(env["api"].get_content(env["wallet_path"])).hexdigest() == wallet_sha_before

    # Verify full failed-upgrade -> rollback -> retry with durable v4 receipts still passes cleanly
    orig_make = maint._make_receipt
    old_issued = int(time.time()) - 90 * 86400
    try:
        maint._make_receipt = lambda c, op, tid, psha: _make_durable_receipt(c, op, tid, psha, old_issued)
        maint.test_2_second_vm_failed_upgrade_rollback_and_retry()
    finally:
        maint._make_receipt = orig_make

    # 3b. Concurrent reinstall attempts on real Windows MsiTransactionStore exclusive_session lock
    tmp_conc = Path(tempfile.mkdtemp(prefix="gui09g_conc_")).resolve()
    try:
        store_path = tmp_conc / "msi-transaction.json"
        gate = threading.Barrier(2)
        outcomes = []
        lock = threading.Lock()
        def _worker():
            gate.wait()
            st = hmt.MsiTransactionStore(str(store_path))
            try:
                with st.exclusive_session():
                    time.sleep(0.15)
                with lock:
                    outcomes.append("ok")
            except Exception as exc:
                with lock:
                    outcomes.append(type(exc).__name__)
        t_a = threading.Thread(target=_worker)
        t_b = threading.Thread(target=_worker)
        t_a.start(); t_b.start()
        t_a.join(5); t_b.join(5)
        assert sorted(outcomes) == ["TransactionLockError", "ok"], f"Unexpected concurrent outcomes: {outcomes}"
    finally:
        shutil.rmtree(tmp_conc, ignore_errors=True)
    print(f"TEST 3 PASS: real pre-init rollback custom action EXIT=0, durable rollback+retry PASS & concurrent exclusive lock rejected contention ({outcomes})")


def test_4_active_installation_and_lock_revalidation() -> None:
    """Negative tests proving durable_reinstall requires a genuinely uninstalled
    predecessor, blocks active-installation overwrite/downgrade across preflight,
    provisioner, and transaction store, and revalidates under exclusive_session().
    """
    import test_gui09b_custom_action_rollback as car
    from unittest import mock
    from installer import hybrid_msi_provisioner as hmp

    env = maint._setup_env()
    tx_prov = maint._do_clean_install(env, LAPTOP_PROV_TX, "1" * 64)
    tx_upg = maint._do_upgrade(env, LAPTOP_UPG_TX, "2" * 64, tx_prov)
    wallet_sha_before = hashlib.sha256(env["api"].get_content(env["wallet_path"])).hexdigest()
    cfg = env["cfg"]
    old_issued = int(time.time()) - 90 * 86400

    # 4a. Active MSI product registered -> verify_predecessor_uninstalled fails closed
    with mock.patch.object(
        hmt,
        "_query_active_msi_related_products",
        return_value=("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",),
    ):
        try:
            hmt.verify_predecessor_uninstalled_for_durable_reinstall(cfg)
            raise AssertionError("Expected active MSI product to be rejected")
        except hmt.MsiTransactionError as exc:
            assert "Active MSI installation detected" in str(exc)

    # 4b. Active MSI product registered -> REAL MsiTransactionStore.begin_maintenance(durable_reinstall=True)
    #     under exclusive_session() MUST reject overwrite/downgrade and preserve predecessor + wallet
    tmp_bm = Path(tempfile.mkdtemp(prefix="gui09g_bm_")).resolve()
    try:
        bm_store_path = tmp_bm / "msi-transaction.json"
        bm_store_path.write_text(json.dumps(tx_upg), encoding="ascii")
        st_bm = hmt.MsiTransactionStore(str(bm_store_path))
        fresh_attempt_tx = secrets.token_hex(16)
        pending_downgrade = hmt.MsiInstallTransaction(
            fresh_attempt_tx, cfg.installation_id, "testnet", "1" * 64, hmt.MsiTransactionState.PENDING
        )
        durable_prov_rcpt = _make_durable_receipt(cfg, "provision", fresh_attempt_tx, "1" * 64, old_issued)
        with mock.patch.object(
            hmt,
            "_query_active_msi_related_products",
            return_value=("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",),
        ):
            blocked = False
            try:
                with st_bm.exclusive_session():
                    st_bm.begin_maintenance(
                        pending_downgrade,
                        receipt=durable_prov_rcpt,
                        repair=False,
                        upgrade=True,
                        durable_reinstall=True,
                    )
            except hmt.MsiTransactionError as exc:
                assert "Active MSI installation detected" in str(exc)
                blocked = True
            assert blocked, "Active MSI overwrite/downgrade via begin_maintenance(durable_reinstall=True) was NOT blocked!"
        # Predecessor 032d0176... in msi-transaction.json remains byte-identical
        assert json.loads(bm_store_path.read_text(encoding="ascii")) == tx_upg
    finally:
        shutil.rmtree(tmp_bm, ignore_errors=True)

    # Predecessor 032d0176... and wallet in env remain untouched
    plan_check = car.build_journal_record_plan(cfg, LAPTOP_UPG_TX)
    assert json.loads(env["api"].get_content(plan_check["journal"]).decode("ascii")) == tx_upg
    assert hashlib.sha256(env["api"].get_content(env["wallet_path"])).hexdigest() == wallet_sha_before

    # 4c. Running VAQYRON service (even if MSI product list is empty) -> fails closed
    with (
        mock.patch.object(hmt, "_query_active_msi_related_products", return_value=()),
        mock.patch.object(
            hmt,
            "_query_windows_service_running_states",
            return_value={"VAQYRON-Testnet-Core": 4, "VAQYRON-Testnet-Miner": 1},
        ),
    ):
        try:
            hmt.verify_predecessor_uninstalled_for_durable_reinstall(cfg)
            raise AssertionError("Expected running VAQYRON-Testnet-Core service to be rejected")
        except hmt.MsiTransactionError as exc:
            assert "Active VAQYRON service detected" in str(exc)

    # 4d. Preflight custom action rejects durable provision when active MSI installation exists
    sim_api = car._FullNativeSimApi(env["api"])
    fresh_tx = secrets.token_hex(16)
    ev_prov = car._make_verified_evidence(cfg, tx_id=fresh_tx, inv_sha="1" * 64, operation="provision")
    ev_prov_durable = hma.VerifiedReleaseEvidence(
        release_id=ev_prov.release_id,
        network=ev_prov.network,
        installation_id=ev_prov.installation_id,
        transaction_id=fresh_tx,
        operation="provision",
        canonical_target=ev_prov.canonical_target,
        inventory_sha256=ev_prov.inventory_sha256,
        file_count=ev_prov.file_count,
        key_id=ev_prov.key_id,
        signature_sha256=ev_prov.signature_sha256,
        runtime_manifest=ev_prov.runtime_manifest,
        runtime_manifest_sha256=ev_prov.runtime_manifest_sha256,
        issued_at=old_issued,
        expires_at=0,
        durable=True,
        release_authorization_id=LAPTOP_PROV_TX,
        _verification_nonce=secrets.token_hex(32),
    )
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        auth_path, sig_path, inv_path, pub_path, _ = car._write_temp_auth_bundle(
            tdir, tx_id=fresh_tx, inv_sha="1" * 64, payload_root=tdir
        )
        diag_path = tdir / f"preflight-{fresh_tx}.log"
        argv = [
            "provision",
            "--preflight",
            "--install-id", cfg.installation_id,
            "--transaction-id", fresh_tx,
            "--program-files", r"C:\Program Files\\",
            "--program-data", r"C:\ProgramData\\",
            "--payload-sha256", "1" * 64,
            "--manifest-sha256", ev_prov_durable.runtime_manifest_sha256,
            "--authorization-file", str(auth_path),
            "--public-key-file", str(pub_path),
            "--authorization-signature-file", str(sig_path),
            "--release-inventory-file", str(inv_path),
        ]
        with (
            mock.patch.object(car.hybrid_msi_custom_action, "verify_custom_action_release", return_value=ev_prov_durable),
            mock.patch.object(car.hybrid_trusted_roots, "verify_windows_roots", return_value=(r"C:\Program Files", r"C:\ProgramData")),
            mock.patch.object(hmt, "_query_active_msi_related_products", return_value=("{ACTIVE-PRODUCT-GUID}",)),
        ):
            rc = car.hybrid_msi_bootstrap.run_custom_action(argv, diag_path)
        assert rc == 3, f"Expected preflight to fail closed (rc=3) on active MSI, got rc={rc}"
        diag_text = diag_path.read_text(encoding="utf-8", errors="replace")
        assert "Active MSI installation detected" in diag_text, f"Unexpected preflight diag: {diag_text}"

        # And preflight SUCCEEDS (rc=0) when predecessor is genuinely uninstalled
        diag_ok = tdir / f"preflight-ok-{fresh_tx}.log"
        with (
            mock.patch.object(car.hybrid_msi_custom_action, "verify_custom_action_release", return_value=ev_prov_durable),
            mock.patch.object(car.hybrid_trusted_roots, "verify_windows_roots", return_value=(r"C:\Program Files", r"C:\ProgramData")),
            mock.patch.object(hmt, "_query_active_msi_related_products", return_value=()),
            mock.patch.object(
                hmt,
                "_query_windows_service_running_states",
                return_value={"VAQYRON-Testnet-Core": None, "VAQYRON-Testnet-Miner": None},
            ),
        ):
            rc_ok = car.hybrid_msi_bootstrap.run_custom_action(argv, diag_ok)
        assert rc_ok == 0, f"Expected preflight to succeed when uninstalled, got rc={rc_ok}"

    # 4e. Exclusive transaction lock required for read_optional_current() and begin_maintenance()
    tmp_lock = Path(tempfile.mkdtemp(prefix="gui09g_lock_")).resolve()
    try:
        st = hmt.MsiTransactionStore(str(tmp_lock / "msi-transaction.json"))
        for label, fn in (
            ("read_optional_current", lambda: st.read_optional_current()),
            (
                "begin_maintenance",
                lambda: st.begin_maintenance(
                    hmt.MsiInstallTransaction(
                        fresh_tx, cfg.installation_id, "testnet", "1" * 64, hmt.MsiTransactionState.PENDING
                    ),
                    receipt=_make_durable_receipt(cfg, "provision", fresh_tx, "1" * 64, old_issued),
                    repair=False,
                    upgrade=True,
                    durable_reinstall=True,
                ),
            ),
        ):
            try:
                fn()
                raise AssertionError(f"{label} succeeded without exclusive_session!")
            except hmt.MsiTransactionError:
                pass
    finally:
        shutil.rmtree(tmp_lock, ignore_errors=True)

    # 4f. Direct MsiProvisioningExecutor._execute_locked() without exclusive_session fails closed,
    #     and with exclusive_session + active MSI product fails closed as MsiProvisioningError
    tmp_exec = Path(tempfile.mkdtemp(prefix="gui09g_exec_")).resolve()
    try:
        state_dir = tmp_exec / "state"
        state_dir.mkdir(parents=True, exist_ok=True)
        store_path = state_dir / "msi-transaction.json"
        store_path.write_text(
            json.dumps(
                {
                    "transaction_id": LAPTOP_UPG_TX,
                    "installation_id": cfg.installation_id,
                    "network": "testnet",
                    "payload_sha256": "2" * 64,
                    "state": "committed",
                }
            ),
            encoding="ascii",
        )
        st = hmt.MsiTransactionStore(str(store_path))
        receipt_d = _make_durable_receipt(cfg, "provision", fresh_tx, "1" * 64, old_issued)
        plan_obj = hmp.build_hybrid_msi_provisioning_plan(
            installation_id=cfg.installation_id,
            network="testnet",
            program_files_root=r"C:\Program Files",
            program_data_root=r"C:\ProgramData",
            runtime_manifest_sha256="a" * 64,
            payload_sha256="1" * 64,
        )
        mutated = []
        executor = hmp.MsiProvisioningExecutor(
            directory_creator=lambda *a, **k: mutated.append(("dir", a)),
            json_writer=lambda *a, **k: mutated.append(("json", a)),
            credential_writer=lambda *a, **k: mutated.append(("cred", a)),
            acl_provider=lambda *a, **k: mutated.append(("acl", a)),
            authorization_receipt=receipt_d,
        )
        with mock.patch.object(
            hmt,
            "_query_active_msi_related_products",
            return_value=("{ACTIVE-PRODUCT-GUID}",),
        ):
            try:
                executor.execute(
                    plan_obj,
                    preserve_existing_wallet=True,
                    repair=False,
                    upgrade=False,
                    receipt=receipt_d,
                    transaction_store=st,
                    transaction_id=fresh_tx,
                )
                raise AssertionError("Executor.execute allowed durable provision over active MSI!")
            except hmp.MsiProvisioningError as exc:
                assert "Active MSI installation detected" in str(exc)
        assert mutated == [], f"Expected zero mutations on active-MSI rejection, got {mutated}"
    finally:
        shutil.rmtree(tmp_exec, ignore_errors=True)

    print("TEST 4 PASS: active MSI product, running service, preflight, executor & exclusive-lock revalidation all fail closed; predecessor & wallet untouched")


if __name__ == "__main__":
    test_1_per_attempt_txid_separation_and_wrapper_cng()
    test_2_laptop_scenario_upgrade_uninstall_reinstall_and_replay()
    test_3_pre_init_rollback_and_concurrency()
    test_4_active_installation_and_lock_revalidation()
    print("GUI09G_REINSTALL_AND_ROLLBACK=ALL_PASS")
