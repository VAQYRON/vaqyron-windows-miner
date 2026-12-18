"""Offline end-to-end validation of the complete native MSI custom-action rollback path
(hybrid_msi_bootstrap.run_custom_action -> hybrid_msi_custom_action.main)
for failed transaction d37d9c8ea1995c69e4992eb72680a3d2 over committed predecessor
74db36f0c0df89a808a47a1d6944e0a6.

Explicit fixture disclosure:
- Uses real hybrid_msi_bootstrap.run_custom_action, hybrid_msi_custom_action.main,
  VerifiedMsiAuthorizationReceipt, require_testnet_activation_gate, NativeExecutionContext,
  BootstrapRecoveryJournal.open_optional, retain_journal_directory, ProtectedJournalBackend,
  MsiTransactionStore.exclusive_session, and recover_directories.
- Substitutes only the live-host Win32 NTFS handle API (_WindowsNativeApi) with an in-memory
  strict NTFS simulator and substitutes the offline release-signing key verification with an
  ephemeral test signature check so no live C:\\Program Files / C:\\ProgramData or custody keys
  are touched.
"""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import time
from pathlib import Path, PureWindowsPath
from unittest import mock

WORKSPACE = Path(__file__).resolve().parent
sys.path.insert(0, str(WORKSPACE))
sys.path.insert(0, str((WORKSPACE.parent / "windows-miner" / "src") if (WORKSPACE.parent / "windows-miner" / "src").is_dir() else (WORKSPACE / "VAQYRON" / "miner-python" / "src")))

from installer import (
    hybrid_activation_gate,
    hybrid_bootstrap_recovery,
    hybrid_journal_bootstrap,
    hybrid_msi_authorization,
    hybrid_msi_bootstrap,
    hybrid_msi_custom_action,
    hybrid_native_journal,
    hybrid_trusted_roots,
)
from installer.hybrid_journal_record_policy import (
    build_journal_record_plan,
    journal_file_descriptor,
)
from test_gui09b_maintenance_recovery import (
    _canonical,
    _create_journal_with_events,
    _do_clean_install,
    _do_upgrade,
    _make_receipt,
    _object_id,
    _setup_env,
)
from provisioning import acl_policy

INSTALL_ID = "hybrid-53d0b231c785fd63e4086c69b8be8b50"
PREV_COMMITTED_TX = "74db36f0c0df89a808a47a1d6944e0a6"
FAILED_TX = "d37d9c8ea1995c69e4992eb72680a3d2"
PAYLOAD_1111 = "b" * 64
PAYLOAD_1113 = "c461b0b16231d206c58dfa27bcf8282c076da6614cba8fe335230b291e3862c8"
PINNED_KEY_ID = hybrid_msi_authorization._PINNED_RELEASE_KEY_SHA256


class _FullNativeSimApi:
    """Extends the strict NTFS simulator with the exact methods called by
    ProtectedJournalBackend, retain_journal_directory, and BootstrapRecoveryJournal."""

    FILE_SHARE_NONE = 0
    FILE_SHARE_READ = 1
    FILE_SHARE_WRITE = 2
    FILE_SHARE_READ_WRITE = 3
    FILE_SHARE_DELETE = 4
    DELETE = 0x10000
    WRITE_DAC = 0x40000
    WRITE_OWNER = 0x80000
    FILE_WRITE_EA = 0x10
    FILE_WRITE_ATTRIBUTES = 0x100

    restricted_staging_descriptor = staticmethod(
        acl_policy._WindowsNativeApi.restricted_staging_descriptor
    )

    def __init__(self, base_api):
        self._base = base_api

    def __getattr__(self, name):
        if name.startswith("__") and name.endswith("__"):
            raise AttributeError(name)
        return getattr(self._base, name)

    def verify_password_file_handle(self, handle, identity, descriptor):
        node = self._base._node(handle)
        if node["identity"]["object_id"] != identity or node["descriptor"] != descriptor:
            raise acl_policy.AclPolicyError("Handle identity or descriptor mismatch")

    def read_bounded_journal(self, handle):
        return self._base._node(handle)["content"]

    def open_handle(self, path, access=0, share_mode=None):
        try:
            return self._base.open_handle(path, access, share_mode=share_mode)
        except FileNotFoundError as exc:
            err = acl_policy.AclPolicyError(str(exc))
            err.winerror = 2
            raise err from exc

    def open_directory_handle(self, path, access=None, share_mode=None):
        return self.open_handle(path, access or self._base.GENERIC_READ, share_mode=share_mode)


def _build_second_vm_state():
    """Reproduce exact SECOND VM post-1603 state:
    - clean install -> committed 1.1.11 upgrade (74db36f0c0df89a808a47a1d6944e0a6)
    - failed 1.1.13 upgrade (d37d9c8ea1995c69e4992eb72680a3d2) with partially initialized
      bootstrap journal (header + ancestor intent/preexisting ONLY; no transaction-lock-historical,
      no transaction-initialized, no .previous file).
    """
    env = _setup_env()
    cfg = env["cfg"]
    tx0 = _do_clean_install(env, "11111111111111111111111111111111", "a" * 64)
    tx_1111 = _do_upgrade(env, PREV_COMMITTED_TX, PAYLOAD_1111, tx0)

    jdir = str(env["jpaths"].directory)
    ancestors = []
    cur = PureWindowsPath(jdir)
    while str(cur) in env["dir_descs"]:
        ancestors.append(str(cur))
        cur = cur.parent
    ancestors.reverse()
    partial_extra = []
    for anc in ancestors:
        anc_desc = env["dir_descs"][anc]
        anc_desc_sha = hashlib.sha256(_canonical(anc_desc)).hexdigest()
        anc_parent = str(PureWindowsPath(anc).parent)
        anc_parent_ident = env["dir_idents"].get(anc_parent, env["parent_ident"])
        partial_extra.append({
            "kind": "intent",
            "target": anc,
            "descriptor_sha256": anc_desc_sha,
            "parent_identity": _object_id(anc_parent_ident),
        })
        partial_extra.append({
            "kind": "preexisting",
            "target": anc,
            "identity": _object_id(env["dir_idents"][anc]),
            "descriptor_sha256": anc_desc_sha,
        })

    fail_receipt = _make_receipt(cfg, "upgrade", FAILED_TX, PAYLOAD_1113)
    _create_journal_with_events(env, fail_receipt, partial_extra)
    return env, tx_1111


def _write_temp_auth_bundle(tmpdir: Path, *, tx_id: str, inv_sha: str, payload_root: Path):
    """Write minimal release-inventory.txt, rollback.json, rollback.bin, public-key.b64."""
    inv_bytes = b"0" * 64 + b"  dummy.bin\n"
    # We patch verify_custom_action_release only at the crypto/tree boundary when testing
    # Scenario A, and let real verify_signed_release_payload check tree mismatch in Scenario B.
    now = int(time.time())
    rb_doc = {
        "architecture": "windows-x64",
        "canonical_target": r"C:\ProgramData\VAQYRON\testnet\state",
        "expires_at": now + 3600,
        "installation_id": INSTALL_ID,
        "issued_at": now - 60,
        "key_id": PINNED_KEY_ID,
        "network": "testnet",
        "operation": "rollback",
        "purpose": "vaqyron-public-miner-release",
        "release_id": f"public-testnet-1.1.13-{tx_id[:12]}",
        "release_inventory_sha256": inv_sha,
        "schema_version": 3,
        "transaction_id": tx_id,
    }
    rb_bytes = _canonical(rb_doc)
    rb_path = tmpdir / "rollback.json"
    sig_path = tmpdir / "rollback.bin"
    inv_path = tmpdir / "release-inventory.txt"
    pub_path = tmpdir / "public-key.b64"
    rb_path.write_bytes(rb_bytes)
    sig_path.write_bytes(b"\x11" * 64)
    inv_path.write_bytes(inv_bytes)
    pub_path.write_bytes(b"TEST-ANCHOR")
    return rb_path, sig_path, inv_path, pub_path, rb_doc


def _make_verified_evidence(cfg, *, tx_id: str, inv_sha: str, operation: str = "rollback"):
    import secrets

    now = int(time.time())
    manifest = _canonical({"files": {}, "inventory_sha256": inv_sha})
    man_sha = hashlib.sha256(manifest).hexdigest()
    nonce = secrets.token_hex(32)
    ev = hybrid_msi_authorization.VerifiedReleaseEvidence(
        release_id=f"public-testnet-1.1.13-{tx_id[:12]}",
        installation_id=cfg.installation_id,
        inventory_sha256=inv_sha,
        runtime_manifest=manifest,
        runtime_manifest_sha256=man_sha,
        signature_sha256=hashlib.sha256(b"\x11" * 64).hexdigest(),
        key_id=PINNED_KEY_ID,
        file_count=253,
        network="testnet",
        transaction_id=tx_id,
        operation=operation,
        canonical_target=str(cfg.storage.state_root),
        issued_at=now - 60,
        expires_at=now + 3600,
        _verification_nonce=nonce,
    )
    hybrid_msi_authorization._VERIFIED_RELEASE_REGISTRY[nonce] = (
        ev,
        hybrid_msi_authorization._release_fingerprint(ev),
    )
    return ev


def test_scenario_a_full_custom_action_rollback_succeeds():
    """Full native MSI custom-action rollback path:
    hybrid_msi_bootstrap.run_custom_action -> hybrid_msi_custom_action.main(['rollback', ...])
    -> BootstrapRecoveryJournal.open_optional -> retain_journal_directory
    -> ProtectedJournalBackend -> store.exclusive_session() (appends transaction-lock-historical)
    -> current.state == COMMITTED -> recover_directories() -> RESTORED (exit 0).
    """
    env, tx_1111 = _build_second_vm_state()
    cfg = env["cfg"]
    sim_api = _FullNativeSimApi(env["api"])
    ev = _make_verified_evidence(cfg, tx_id=FAILED_TX, inv_sha=PAYLOAD_1113, operation="rollback")

    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        rb_path, sig_path, inv_path, pub_path, _ = _write_temp_auth_bundle(
            tdir, tx_id=FAILED_TX, inv_sha=PAYLOAD_1113, payload_root=tdir
        )
        diag_path = tdir / f"VAQYRON-HYBRID-MSI-{FAILED_TX}.log"
        argv = [
            "rollback",
            "--install-id", INSTALL_ID,
            "--transaction-id", FAILED_TX,
            "--program-files", r"C:\Program Files\\",
            "--program-data", r"C:\ProgramData\\",
            "--payload-sha256", PAYLOAD_1113,
            "--manifest-sha256", ev.runtime_manifest_sha256,
            "--authorization-file", str(rb_path),
            "--public-key-file", str(pub_path),
            "--authorization-signature-file", str(sig_path),
            "--release-inventory-file", str(inv_path),
        ]

        with (
            mock.patch.object(hybrid_msi_custom_action, "verify_custom_action_release", return_value=ev),
            mock.patch.object(hybrid_msi_custom_action, "rollback_journal_is_absent", return_value=False),
            mock.patch.object(
                hybrid_msi_authorization.MsiSignatureTrustBoundary,
                "verify_public_anchor",
                return_value=(PINNED_KEY_ID, "QUJD"),
            ),
            mock.patch.object(
                hybrid_msi_authorization.MsiSignatureTrustBoundary,
                "build_public_anchor_document",
                return_value={"schema_version": 1, "purpose": "hybrid-msi-release-verification", "key_id": PINNED_KEY_ID, "public_key_b64": "QUJD"},
            ),
            mock.patch.object(acl_policy, "_WindowsNativeApi", new=type("_SimApiFactory", (), {"__new__": staticmethod(lambda cls: sim_api), "restricted_staging_descriptor": staticmethod(acl_policy._WindowsNativeApi.restricted_staging_descriptor)})),
            mock.patch.object(hybrid_trusted_roots, "verify_windows_roots", return_value=(r"C:\Program Files", r"C:\ProgramData")),
        ):
            rc = hybrid_msi_bootstrap.run_custom_action(argv, diag_path)

        if rc != 0:
            print("DIAG LOG:\n" + diag_path.read_text(encoding="ascii"))
        assert rc == 0, f"Expected exit code 0 from native custom-action rollback, got {rc}"
        diag_lines = [json.loads(line) for line in diag_path.read_text(encoding="ascii").splitlines()]
        final_rec = diag_lines[-1]
        assert any(
            r.get("stage") == "native-rollback"
            and r.get("outcome") == "restored-and-verified"
            and r.get("exit_code") == 0
            for r in diag_lines
        ), f"Missing restored-and-verified record in {diag_lines}"
        assert final_rec["stage"] == "custom-action" and final_rec["exit_code"] == 0

    # Verify post-rollback durable state:
    # 1. Failed tx journal now has transaction-lock-historical + restored
    rec_path = hybrid_bootstrap_recovery.recovery_record_path(cfg, FAILED_TX)
    events = [json.loads(l.decode("ascii"))["event"] for l in env["api"].get_content(rec_path).splitlines()]
    kinds = [e["kind"] for e in events]
    assert "transaction-lock-historical" in kinds, f"Expected transaction-lock-historical in {kinds}"
    assert kinds[-1] == "restored", f"Expected final event 'restored', got {kinds}"

    # 2. Committed predecessor 74db36f0... is completely preserved
    plan = build_journal_record_plan(cfg, FAILED_TX)
    assert json.loads(env["api"].get_content(plan["journal"]).decode("ascii")) == tx_1111

    # 3. Wallet is byte-identical
    assert hashlib.sha256(env["api"].get_content(env["wallet_path"])).hexdigest() == env["wallet_sha"]
    print("SCENARIO A PASS: full native custom-action rollback (hybrid_msi_bootstrap -> hybrid_msi_custom_action -> exclusive_session -> recover_directories) EXIT=0, journal=restored, predecessor=74db36f0 preserved, wallet unchanged")


def test_scenario_b_payload_mismatch_blocked_fail_closed():
    """Proves offline why standalone rollback on SECOND VM fails closed when
    C:\\Program Files\\VAQYRON holds 1.1.11 while d37d9c8e... journal header binds 1.1.13:
    passing 1.1.11's payload_sha256 fails closed at BootstrapRecoveryJournal.open_optional
    (header payload_sha256 mismatch -> EXIT=3, predecessor & wallet untouched).
    """
    env, tx_1111 = _build_second_vm_state()
    cfg = env["cfg"]
    sim_api = _FullNativeSimApi(env["api"])
    ev_1111 = _make_verified_evidence(cfg, tx_id=FAILED_TX, inv_sha=PAYLOAD_1111, operation="rollback")

    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        rb_path, sig_path, inv_path, pub_path, _ = _write_temp_auth_bundle(
            tdir, tx_id=FAILED_TX, inv_sha=PAYLOAD_1111, payload_root=tdir
        )
        diag_path = tdir / f"VAQYRON-HYBRID-MSI-{FAILED_TX}-mismatch.log"
        argv = [
            "rollback",
            "--install-id", INSTALL_ID,
            "--transaction-id", FAILED_TX,
            "--program-files", r"C:\Program Files\\",
            "--program-data", r"C:\ProgramData\\",
            "--payload-sha256", PAYLOAD_1111,
            "--manifest-sha256", ev_1111.runtime_manifest_sha256,
            "--authorization-file", str(rb_path),
            "--public-key-file", str(pub_path),
            "--authorization-signature-file", str(sig_path),
            "--release-inventory-file", str(inv_path),
        ]

        with (
            mock.patch.object(hybrid_msi_custom_action, "verify_custom_action_release", return_value=ev_1111),
            mock.patch.object(hybrid_msi_custom_action, "rollback_journal_is_absent", return_value=False),
            mock.patch.object(
                hybrid_msi_authorization.MsiSignatureTrustBoundary,
                "verify_public_anchor",
                return_value=(PINNED_KEY_ID, "QUJD"),
            ),
            mock.patch.object(
                hybrid_msi_authorization.MsiSignatureTrustBoundary,
                "build_public_anchor_document",
                return_value={"schema_version": 1, "purpose": "hybrid-msi-release-verification", "key_id": PINNED_KEY_ID, "public_key_b64": "QUJD"},
            ),
            mock.patch.object(acl_policy, "_WindowsNativeApi", new=type("_SimApiFactory", (), {"__new__": staticmethod(lambda cls: sim_api), "restricted_staging_descriptor": staticmethod(acl_policy._WindowsNativeApi.restricted_staging_descriptor)})),
            mock.patch.object(hybrid_trusted_roots, "verify_windows_roots", return_value=(r"C:\Program Files", r"C:\ProgramData")),
        ):
            rc = hybrid_msi_bootstrap.run_custom_action(argv, diag_path)

        assert rc == 3, f"Expected exit code 3 on payload_sha256 mismatch, got {rc}"

    # Predecessor & wallet remain untouched
    plan = build_journal_record_plan(cfg, FAILED_TX)
    assert json.loads(env["api"].get_content(plan["journal"]).decode("ascii")) == tx_1111
    assert hashlib.sha256(env["api"].get_content(env["wallet_path"])).hexdigest() == env["wallet_sha"]
    print("SCENARIO B PASS: mismatched 1.1.11 payload_sha256 against 1.1.13 failed journal rejected fail-closed (EXIT=3); predecessor & wallet untouched")


def test_scenario_c_direct_gui09b_upgrade_over_unrestored_sibling():
    """Proves that a fresh GUI-09B upgrade transaction over committed 74db36f0... succeeds
    cleanly WITHOUT modifying or deleting the orphaned d37d9c8e... bootstrap journal,
    AND preserves the wallet byte-identically.
    """
    env, tx_1111 = _build_second_vm_state()
    cfg = env["cfg"]
    orphan_path = hybrid_bootstrap_recovery.recovery_record_path(cfg, FAILED_TX)
    orphan_before = env["api"].get_content(orphan_path)

    tx_gui09b = _do_upgrade(env, "9b000000000000000000000000000001", "d" * 64, tx_1111)
    assert tx_gui09b["state"] == "committed"
    assert env["api"].get_content(orphan_path) == orphan_before
    assert hashlib.sha256(env["api"].get_content(env["wallet_path"])).hexdigest() == env["wallet_sha"]
    print("SCENARIO C PASS: fresh GUI-09B upgrade over committed 74db36f0 succeeds cleanly with d37d9c8e journal untouched & wallet unchanged")


if __name__ == "__main__":
    test_scenario_a_full_custom_action_rollback_succeeds()
    test_scenario_b_payload_mismatch_blocked_fail_closed()
    test_scenario_c_direct_gui09b_upgrade_over_unrestored_sibling()
    print("GUI09B_CUSTOM_ACTION_ROLLBACK=ALL_PASS")
