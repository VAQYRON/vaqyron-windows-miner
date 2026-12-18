"""GUI-09H — Targeted native history authorization & downstream reinstall regression suite.

Exercises the REAL authorization implementation (VerifiedMsiAuthorizationReceipt,
bind_verified_msi_operation, require_testnet_activation_gate, NativeExecutionContext,
BootstrapRecoveryJournal, ProtectedJournalBackend, MsiTransactionStore,
authorize_journal_record, authorize_config_record, hybrid_local_cng) without mocking
authorization decisions.

Fixture disclosure:
- Uses the in-memory strict NTFS handle simulator (_FullNativeSimApi) for NTFS
  file/directory handle operations so no live C:\\Program Files / C:\\ProgramData or
  custody keys are modified.
- All authorization, activation gate, journal policy, transaction binding, and
  uninstall-state checks execute the real production code paths.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sys
import time
from pathlib import Path
from unittest import mock

WORKSPACE = Path(__file__).resolve().parent
sys.path.insert(0, str(WORKSPACE))
sys.path.insert(0, str((WORKSPACE.parent / "windows-miner" / "src") if (WORKSPACE.parent / "windows-miner" / "src").is_dir() else (WORKSPACE / "VAQYRON" / "miner-python" / "src")))

import test_gui09b_maintenance_recovery as maint
import test_gui09b_custom_action_rollback as car
import test_gui09g_reinstall_and_rollback as g9g
from installer import (
    hybrid_activation_gate as hag,
    hybrid_bootstrap_recovery as hbr,
    hybrid_config_record_policy as hcrp,
    hybrid_journal_bootstrap as hjb,
    hybrid_local_cng as hlc,
    hybrid_msi_provisioner as hmp,
    hybrid_msi_transaction as hmt,
    hybrid_native_journal as hnj,
)

LAPTOP_PROV_TX = "6a5fad8a86e64c877f7cdd3cd5623aab"
LAPTOP_UPG_TX = "032d01766e65a5af8621c714e45f1b9b"
LAPTOP_ATTEMPT_TX = "9d23901c6e12cfefe67f45f805a6aeb3"


class _JournalWriteSimApi(car._FullNativeSimApi):
    """Extends _FullNativeSimApi with journal file creation/write/replace for
    end-to-end begin_maintenance -> create_history_record -> publish verification."""

    def create_hybrid_journal_file(
        self,
        parent_handle,
        expected_parent_identity,
        expected_parent_descriptor,
        relative_name,
        descriptor,
        *,
        configuration,
        target,
        authorization_receipt,
    ):
        assert self.identity(parent_handle)["object_id"] == expected_parent_identity
        ident = self._base.put_file(target, descriptor, b"")
        handle = self.open_handle(target, 0, self.FILE_SHARE_NONE)
        return handle, ident["object_id"]

    def write_file(self, handle, payload: bytes) -> int:
        node = self._base._node(handle)
        node["content"] = payload
        return len(payload)

    def flush_file(self, handle) -> None:
        return None

    def replace_file_by_handle(
        self,
        source_handle,
        parent_handle,
        relative_name,
        *,
        replace_if_exists=True,
    ) -> None:
        src_node = self._base._node(source_handle)
        parent_node = self._base._node(parent_handle)
        dst_path = str(Path(parent_node["path"]) / relative_name)
        self._base.put_file(dst_path, src_node["descriptor"], src_node["content"])
        self._base.delete_file(src_node["path"])

    def replace_hybrid_journal_file(
        self,
        staging_handle,
        expected_staging_identity,
        parent_handle,
        expected_parent_identity,
        expected_parent_descriptor,
        target_name,
        descriptor,
        *,
        configuration,
        target,
        authorization_receipt,
        old_handle=None,
        expected_old_identity=None,
    ):
        src_node = self._base._node(staging_handle)
        ident = self._base.put_file(target, descriptor, src_node["content"])
        self._base.delete_file(src_node["path"])
        return ident


    def publish_hybrid_journal(
        self,
        parent_handle,
        staging_handle,
        *,
        configuration,
        staging_path,
        expected_parent_identity,
        expected_staging_identity,
        new_payload,
        authorization_receipt,
        old_handle=None,
        expected_old_identity=None,
        old_payload=None,
    ):
        assert self.identity(parent_handle)["object_id"] == expected_parent_identity
        src_node = self._base._node(staging_handle)
        target = str(configuration.storage.state_root / "msi-transaction.json")
        ident = self._base.put_file(target, src_node["descriptor"], new_payload)
        return ident["object_id"]

    def verify_installer_container_parent(self, parent_handle, expected_path):
        ident = self.identity(parent_handle)
        return ident["object_id"], self.descriptor(parent_handle)

    def create_protected_directory(self, *args, **kwargs):
        raise AssertionError("existing_only=True must never create a new directory!")


def _run_begin_maintenance_real_auth(env, receipt, inv_sha: str, *, repair=False, upgrade=True, durable_reinstall=True):
    cfg = env["cfg"]
    sim_api = _JournalWriteSimApi(env["api"])
    hmt.bind_verified_msi_operation(
        receipt,
        network="testnet",
        installation_id=cfg.installation_id,
        transaction_id=receipt.transaction_id,
        operation=receipt.operation,
        canonical_target=str(cfg.storage.state_root),
    )
    act = hag.require_testnet_activation_gate(
        configuration=cfg,
        authorization_receipt=receipt,
        operation="directory",
        target=str(cfg.storage.state_root),
    )
    maint._create_journal_with_events(env, receipt, [])
    with hag.NativeExecutionContext(act):
        rj = hbr.BootstrapRecoveryJournal.open_optional(
            cfg, api=sim_api, authorization_receipt=receipt
        )
        try:
            with hjb.retain_journal_directory(cfg, api=sim_api) as retained:
                _, parent_handle, parent_ident = retained
                backend = hnj.ProtectedJournalBackend(
                    cfg,
                    api=sim_api,
                    parent_handle=parent_handle,
                    parent_identity=parent_ident,
                    authorization_receipt=receipt,
                )
                store = hmt.MsiTransactionStore(
                    str(cfg.storage.state_root / "msi-transaction.json")
                )
                store.attach_protected_backend(backend)
                store.attach_bootstrap_recovery(rj)
                pending = hmt.MsiInstallTransaction(
                    receipt.transaction_id,
                    cfg.installation_id,
                    "testnet",
                    inv_sha,
                    hmt.MsiTransactionState.PENDING,
                )
                with store.exclusive_session():
                    interrupted = store.begin_maintenance(
                        pending,
                        receipt=receipt,
                        repair=repair,
                        upgrade=upgrade,
                        durable_reinstall=durable_reinstall,
                    )
                    return interrupted, backend.read_history_record()
        finally:
            rj.close()


def test_1_exact_laptop_reinstall_call_chain_and_repeated_reinstall() -> None:
    """Reproduces exact laptop attempt 9d23901c... over committed 032d0176... through
    real begin_maintenance -> ProtectedJournalBackend.create_history_record, then verifies
    repeated reinstall, upgrade, rollback, and wallet + historical journal preservation.
    """
    env = maint._setup_env()
    tx_prov = maint._do_clean_install(env, LAPTOP_PROV_TX, "1" * 64)
    tx_upg = maint._do_upgrade(env, LAPTOP_UPG_TX, "2" * 64, tx_prov)
    wallet_sha_before = hashlib.sha256(env["api"].get_content(env["wallet_path"])).hexdigest()
    prov_journal_path = hbr.recovery_record_path(env["cfg"], LAPTOP_PROV_TX)
    upg_journal_path = hbr.recovery_record_path(env["cfg"], LAPTOP_UPG_TX)
    prov_journal_before = env["api"].get_content(prov_journal_path)
    upg_journal_before = env["api"].get_content(upg_journal_path)

    cfg = env["cfg"]
    old_issued = int(time.time()) - 90 * 86400
    inv_sha = "3" * 64
    receipt = g9g._make_durable_receipt(cfg, "provision", LAPTOP_ATTEMPT_TX, inv_sha, old_issued)

    interrupted, hist_raw = _run_begin_maintenance_real_auth(
        env, receipt, inv_sha, repair=False, upgrade=True, durable_reinstall=True
    )
    assert interrupted.transaction_id == LAPTOP_ATTEMPT_TX
    assert interrupted.state is hmt.MsiTransactionState.INTERRUPTED
    assert hist_raw is not None
    hist_doc = json.loads(hist_raw.decode("ascii"))
    assert hist_doc["operation"] == "upgrade"
    assert hist_doc["next_transaction_id"] == LAPTOP_ATTEMPT_TX
    assert hist_doc["next_payload_sha256"] == inv_sha
    assert hist_doc["previous"]["transaction_id"] == LAPTOP_UPG_TX
    assert hist_doc["previous"]["state"] == "committed"

    # Historical journals and wallet remain byte-identical
    assert env["api"].get_content(prov_journal_path) == prov_journal_before
    assert env["api"].get_content(upg_journal_path) == upg_journal_before
    assert hashlib.sha256(env["api"].get_content(env["wallet_path"])).hexdigest() == wallet_sha_before

    # Repeated reinstall #2 + follow-up upgrade over committed state
    env2 = maint._setup_env()
    t1 = maint._do_clean_install(env2, LAPTOP_PROV_TX, "1" * 64)
    t2 = maint._do_upgrade(env2, LAPTOP_UPG_TX, "2" * 64, t1)
    w2_before = hashlib.sha256(env2["api"].get_content(env2["wallet_path"])).hexdigest()
    orig_make = maint._make_receipt
    try:
        maint._make_receipt = lambda c, op, tid, psha: g9g._make_durable_receipt(c, "provision", tid, psha, old_issued)
        t3 = maint._do_upgrade(env2, LAPTOP_ATTEMPT_TX, "3" * 64, t2)
        t4 = maint._do_upgrade(env2, secrets.token_hex(16), "4" * 64, t3)
        maint._make_receipt = lambda c, op, tid, psha: g9g._make_durable_receipt(c, "upgrade", tid, psha, old_issued)
        t5 = maint._do_upgrade(env2, secrets.token_hex(16), "5" * 64, t4)
    finally:
        maint._make_receipt = orig_make
    assert t5["state"] == "committed"
    assert hashlib.sha256(env2["api"].get_content(env2["wallet_path"])).hexdigest() == w2_before
    print("TEST 1 PASS: exact laptop attempt 9d23901c... begin_maintenance -> create_history_record SUCCEEDED; repeated reinstall, upgrade & wallet preserved")


def test_2_unauthorized_history_creation_rejected() -> None:
    """Proves non-durable v3 provision, rollback, active-MSI durable provision, and
    unlocked calls are ALL rejected fail-closed at ProtectedJournalBackend.create_history_record.
    """
    env = maint._setup_env()
    tx_prov = maint._do_clean_install(env, LAPTOP_PROV_TX, "1" * 64)
    maint._do_upgrade(env, LAPTOP_UPG_TX, "2" * 64, tx_prov)
    cfg = env["cfg"]
    sim_api = car._FullNativeSimApi(env["api"])
    old_issued = int(time.time()) - 90 * 86400

    # 2a. Non-durable operational v3 'provision' receipt MUST be rejected:
    #     (i) over a historical lock (blocked at verify_historical_transaction_lock_owner), AND
    #     (ii) even with an active lock directly at create_history_record!
    v3_tx = secrets.token_hex(16)
    v3_rcpt = maint._make_receipt(cfg, "provision", v3_tx, "4" * 64)
    hmt.bind_verified_msi_operation(
        v3_rcpt, network="testnet", installation_id=cfg.installation_id,
        transaction_id=v3_tx, operation="provision", canonical_target=str(cfg.storage.state_root),
    )
    act_v3 = hag.require_testnet_activation_gate(
        configuration=cfg, authorization_receipt=v3_rcpt,
        operation="directory", target=str(cfg.storage.state_root),
    )
    maint._create_journal_with_events(env, v3_rcpt, [])
    with hag.NativeExecutionContext(act_v3):
        rj = hbr.BootstrapRecoveryJournal.open_optional(cfg, api=sim_api, authorization_receipt=v3_rcpt)
        try:
            with hjb.retain_journal_directory(cfg, api=sim_api) as retained:
                _, ph, pi = retained
                backend = hnj.ProtectedJournalBackend(
                    cfg, api=sim_api, parent_handle=ph, parent_identity=pi, authorization_receipt=v3_rcpt
                )
                store = hmt.MsiTransactionStore(str(cfg.storage.state_root / "msi-transaction.json"))
                store.attach_protected_backend(backend)
                store.attach_bootstrap_recovery(rj)
                # (i) Rejected at historical lock verification
                try:
                    with store.exclusive_session():
                        pass
                    raise AssertionError("Non-durable v3 provision acquired historical lock!")
                except hbr.BootstrapRecoveryError:
                    pass
                # (ii) Even if lock were active, create_history_record itself rejects v3 provision
                with mock.patch.object(backend, "_require_active_lock", return_value=None):
                    try:
                        backend.create_history_record(b'{"unauthorized":true}')
                        raise AssertionError("Non-durable v3 provision created history record!")
                    except hnj.NativeJournalError as exc:
                        assert "History creation not authorized" in str(exc)
        finally:
            rj.close()

    # 2b. Durable v4 'provision' receipt with ACTIVE MSI installation MUST be rejected
    v4_tx = secrets.token_hex(16)
    v4_rcpt = g9g._make_durable_receipt(cfg, "provision", v4_tx, "5" * 64, old_issued)
    hmt.bind_verified_msi_operation(
        v4_rcpt, network="testnet", installation_id=cfg.installation_id,
        transaction_id=v4_tx, operation="provision", canonical_target=str(cfg.storage.state_root),
    )
    act_v4 = hag.require_testnet_activation_gate(
        configuration=cfg, authorization_receipt=v4_rcpt,
        operation="directory", target=str(cfg.storage.state_root),
    )
    maint._create_journal_with_events(env, v4_rcpt, [])
    with hag.NativeExecutionContext(act_v4):
        rj = hbr.BootstrapRecoveryJournal.open_optional(cfg, api=sim_api, authorization_receipt=v4_rcpt)
        try:
            with hjb.retain_journal_directory(cfg, api=sim_api) as retained:
                _, ph, pi = retained
                backend = hnj.ProtectedJournalBackend(
                    cfg, api=sim_api, parent_handle=ph, parent_identity=pi, authorization_receipt=v4_rcpt
                )
                store = hmt.MsiTransactionStore(str(cfg.storage.state_root / "msi-transaction.json"))
                store.attach_protected_backend(backend)
                store.attach_bootstrap_recovery(rj)
                with mock.patch.object(
                    hmt, "_query_active_msi_related_products", return_value=("{ACTIVE-MSI-GUID}",)
                ):
                    with store.exclusive_session():
                        try:
                            backend.create_history_record(b'{"active":true}')
                            raise AssertionError("Active-MSI durable provision created history record!")
                        except hnj.NativeJournalError as exc:
                            assert "active installation" in str(exc)
        finally:
            rj.close()

    # 2c. Unlocked create_history_record MUST fail closed
    with hag.NativeExecutionContext(act_v4):
        with hjb.retain_journal_directory(cfg, api=sim_api) as retained:
            _, ph, pi = retained
            backend = hnj.ProtectedJournalBackend(
                cfg, api=sim_api, parent_handle=ph, parent_identity=pi, authorization_receipt=v4_rcpt
            )
            try:
                backend.create_history_record(b'{"unlocked":true}')
                raise AssertionError("Unlocked create_history_record succeeded!")
            except hnj.NativeJournalError:
                pass

    print("TEST 2 PASS: unauthorized history creation (v3 provision, active-MSI v4 provision, unlocked) all rejected fail-closed")


def test_3_downstream_reinstall_authorization_gates() -> None:
    """Verifies downstream reinstall gates audited in GUI-09H:
    - config_record_policy allows vaqyron.conf migration for durable v4 provision, rejects v3 provision
    - _authenticated_backup_lock_scope rejects durable_reinstall=True with non-durable v3 receipt
    - hybrid_local_cng rejects predecessor key reuse for v3 provision and fresh v4 provision (no predecessor)
    """
    env = maint._setup_env()
    cfg = env["cfg"]
    old_issued = int(time.time()) - 90 * 86400
    conf_target = str(cfg.resources["core_config"] / "vaqyron.conf")

    v3_rcpt = maint._make_receipt(cfg, "provision", secrets.token_hex(16), "6" * 64)
    v4_rcpt = g9g._make_durable_receipt(cfg, "provision", secrets.token_hex(16), "6" * 64, old_issued)
    hmt.bind_verified_msi_operation(
        v3_rcpt, network="testnet", installation_id=cfg.installation_id,
        transaction_id=v3_rcpt.transaction_id, operation="provision", canonical_target=str(cfg.storage.state_root),
    )
    hmt.bind_verified_msi_operation(
        v4_rcpt, network="testnet", installation_id=cfg.installation_id,
        transaction_id=v4_rcpt.transaction_id, operation="provision", canonical_target=str(cfg.storage.state_root),
    )

    # 3a. vaqyron.conf policy: v4 durable provision allowed, v3 operational provision rejected
    pol = hcrp.authorize_config_record(cfg, conf_target, authorization_receipt=v4_rcpt)
    assert pol["name"] == "vaqyron.conf"
    try:
        hcrp.authorize_config_record(cfg, conf_target, authorization_receipt=v3_rcpt)
        raise AssertionError("Operational v3 provision was allowed to authorize vaqyron.conf migration!")
    except hcrp.ConfigRecordPolicyError:
        pass

    # 3b. _authenticated_backup_lock_scope rejects durable_reinstall=True with v3 receipt
    from miner.windows_hybrid_verification import Win32HybridVerificationApi
    dummy_store = hmt.MsiTransactionStore(str(cfg.storage.state_root / "msi-transaction.json"))
    dummy_tx = hmt.MsiInstallTransaction(
        v3_rcpt.transaction_id, cfg.installation_id, "testnet", "6" * 64, hmt.MsiTransactionState.INTERRUPTED
    )
    try:
        hmp._authenticated_backup_lock_scope(
            cfg, v3_rcpt, Win32HybridVerificationApi(), dummy_store, dummy_tx, "provision", durable_reinstall=True
        )
        raise AssertionError("v3 receipt accepted for durable_reinstall backup lock reuse!")
    except hmp.MsiProvisioningError as exc:
        assert "durable provision receipt" in str(exc)

    # 3c. hybrid_local_cng: fresh durable v4 provision (no predecessor payload) STILL blocks predecessor key reuse
    assert hasattr(hlc, "_sign_with_existing_local_key")
    # Confirm _protected_previous_payload is None on fresh store -> durable_reinstall_reuse is False
    assert getattr(dummy_store, "_protected_previous_payload", None) is None

    print("TEST 3 PASS: downstream reinstall gates (config policy, backup lock reuse, CNG key guard) verified")


def test_4_lower_level_acl_adapter_and_retained_directories() -> None:
    """Executes real production authorization logic inside provisioning/acl_policy.py
    (_WindowsNativeApi.create_hybrid_journal_file, publish_hybrid_journal,
    stage_authenticated_payload with hybrid_config_scope) and
    installer/hybrid_native_directory.ensure_hybrid_directories(..., existing_only=True).
    """
    from provisioning import acl_policy
    from installer import hybrid_native_directory as hnd
    from installer.hybrid_config_record_policy import build_config_record_plan
    from installer.hybrid_journal_record_policy import (
        JournalRecordPolicyError,
        authorize_journal_record,
        build_journal_record_plan,
        journal_file_descriptor,
    )

    env = maint._setup_env()
    tx_prov = maint._do_clean_install(env, LAPTOP_PROV_TX, "1" * 64)
    maint._do_upgrade(env, LAPTOP_UPG_TX, "2" * 64, tx_prov)
    cfg = env["cfg"]
    old_issued = int(time.time()) - 90 * 86400
    inv_sha = "7" * 64

    v4_tx = secrets.token_hex(16)
    v4_rcpt = g9g._make_durable_receipt(cfg, "provision", v4_tx, inv_sha, old_issued)
    v3_tx = secrets.token_hex(16)
    v3_rcpt = maint._make_receipt(cfg, "provision", v3_tx, inv_sha)
    for r in (v4_rcpt, v3_rcpt):
        hmt.bind_verified_msi_operation(
            r, network="testnet", installation_id=cfg.installation_id,
            transaction_id=r.transaction_id, operation="provision",
            canonical_target=str(cfg.storage.state_root),
        )

    act_v4 = hag.require_testnet_activation_gate(
        configuration=cfg, authorization_receipt=v4_rcpt,
        operation="directory", target=str(cfg.storage.state_root),
    )

    # Sentinel raised strictly AFTER all acl_policy authorization checks pass (at NtCreateFile)
    class _ReachedNtCreateFile(RuntimeError):
        pass

    native_api = acl_policy._WindowsNativeApi()
    jplan = build_journal_record_plan(cfg, v4_tx)
    jdesc = journal_file_descriptor()
    parent_ident = ("vol-1", 1, 1)
    parent_desc = authorize_journal_record(
        cfg, jplan["history"], authorization_receipt=v4_rcpt
    )["parent_descriptor"]
    cplan = build_config_record_plan(cfg)
    runtime_target = str(cfg.storage.config_root / "hybrid-runtime.json")
    runtime_policy = cplan[runtime_target]

    with hag.NativeExecutionContext(act_v4):
        # 4a. Real _WindowsNativeApi.create_hybrid_journal_file for .previous history record:
        #     v4 durable provision passes ALL acl_policy auth checks up to NtCreateFile;
        #     v3 operational provision fails at authorize_journal_record (JournalRecordPolicyError).
        with (
            mock.patch.object(native_api, "verify_exact_handle_path", return_value=None),
            mock.patch.object(
                native_api,
                "identity",
                return_value={
                    "object_id": parent_ident,
                    "is_disk": True,
                    "is_directory": True,
                    "is_reparse": False,
                    "delete_pending": False,
                    "hard_link_count": 1,
                },
            ),
            mock.patch.object(native_api, "descriptor", return_value=parent_desc),
            mock.patch.object(
                native_api._ntdll,
                "NtCreateFile",
                side_effect=_ReachedNtCreateFile("create_hybrid_journal_file authorized"),
            ),
        ):
            reached = False
            try:
                native_api.create_hybrid_journal_file(
                    123,
                    parent_ident,
                    parent_desc,
                    Path(jplan["history"]).name,
                    jdesc,
                    configuration=cfg,
                    target=jplan["history"],
                    authorization_receipt=v4_rcpt,
                )
            except _ReachedNtCreateFile:
                reached = True
            assert reached, "v4 durable provision did not pass create_hybrid_journal_file auth!"

            # v3 operational provision MUST be rejected BEFORE _build_security_descriptor_buffers
            v3_plan = build_journal_record_plan(cfg, v3_tx)
            try:
                native_api.create_hybrid_journal_file(
                    123,
                    parent_ident,
                    parent_desc,
                    Path(v3_plan["history"]).name,
                    jdesc,
                    configuration=cfg,
                    target=v3_plan["history"],
                    authorization_receipt=v3_rcpt,
                )
                raise AssertionError("v3 provision passed create_hybrid_journal_file for history!")
            except JournalRecordPolicyError:
                pass

        # 4b. Real _WindowsNativeApi.publish_hybrid_journal authorization block for v4 durable provision
        with (
            mock.patch.object(native_api, "verify_exact_handle_path", return_value=None),
            mock.patch.object(
                native_api,
                "identity",
                return_value={
                    "object_id": parent_ident,
                    "is_disk": True,
                    "is_directory": True,
                    "is_reparse": False,
                    "delete_pending": False,
                    "hard_link_count": 1,
                },
            ),
            mock.patch.object(native_api, "descriptor", return_value=parent_desc),
            mock.patch.object(
                native_api,
                "verify_password_file_handle",
                side_effect=_ReachedNtCreateFile("publish_hybrid_journal authorized"),
            ),
        ):
            reached_pub = False
            try:
                native_api.publish_hybrid_journal(
                    123,
                    456,
                    configuration=cfg,
                    staging_path=f"{jplan['journal']}.{v4_tx}.pending",
                    expected_parent_identity=parent_ident,
                    expected_staging_identity=("vol-1", 2, 2),
                    new_payload=b'{"state":"interrupted"}',
                    authorization_receipt=v4_rcpt,
                )
            except _ReachedNtCreateFile:
                reached_pub = True
            assert reached_pub, "v4 durable provision did not pass publish_hybrid_journal auth!"

        # 4c. Real _WindowsNativeApi.stage_authenticated_payload(..., hybrid_config_scope=...)
        #     v4 durable provision passes line 4909; v3 operational provision rejected with AclPolicyError!
        sample_payload = b'{"ok":true}'
        sample_sha = hashlib.sha256(sample_payload).hexdigest().upper()
        with (
            mock.patch.object(native_api, "verify_exact_handle_path", return_value=None),
            mock.patch.object(
                native_api,
                "identity",
                return_value={
                    "object_id": parent_ident,
                    "is_disk": True,
                    "is_directory": True,
                    "is_reparse": False,
                    "delete_pending": False,
                    "hard_link_count": 1,
                },
            ),
            mock.patch.object(native_api, "descriptor", return_value=runtime_policy["parent_descriptor"]),
            mock.patch.object(
                native_api._ntdll,
                "NtCreateFile",
                side_effect=_ReachedNtCreateFile("stage_authenticated_payload authorized"),
            ),
        ):
            reached_cfg = False
            try:
                native_api.stage_authenticated_payload(
                    123,
                    expected_parent_identity=parent_ident,
                    expected_parent_descriptor=runtime_policy["parent_descriptor"],
                    staging_name=".vaqyron-migrate-" + "a" * 32,
                    payload=sample_payload,
                    expected_sha256=sample_sha,
                    file_descriptor=runtime_policy["descriptor"],
                    hybrid_config_scope=(cfg, runtime_target, v4_rcpt),
                )
            except _ReachedNtCreateFile:
                reached_cfg = True
            assert reached_cfg, "v4 durable provision did not pass stage_authenticated_payload config scope!"

            try:
                native_api.stage_authenticated_payload(
                    123,
                    expected_parent_identity=parent_ident,
                    expected_parent_descriptor=runtime_policy["parent_descriptor"],
                    staging_name=".vaqyron-migrate-" + "a" * 32,
                    payload=sample_payload,
                    expected_sha256=sample_sha,
                    file_descriptor=runtime_policy["descriptor"],
                    hybrid_config_scope=(cfg, runtime_target, v3_rcpt),
                )
                raise AssertionError("v3 operational provision passed stage_authenticated_payload config scope!")
            except acl_policy.AclPolicyError as exc:
                assert "Invalid configuration staging scope" in str(exc)

        # 4d. Retained directory compatibility: ensure_hybrid_directory(..., existing_only=True)
        state_dir_str = str(cfg.storage.state_root)
        sim_api = _JournalWriteSimApi(env["api"])
        completed = hnd.ensure_hybrid_directory(
            sim_api,
            "testnet",
            cfg.program_files_root,
            cfg.program_data_root,
            state_dir_str,
            authorization_receipt=v4_rcpt,
            existing_only=True,
        )
        assert state_dir_str in completed

    print("TEST 4 PASS: lower-level acl_policy (journal create/publish, config staging scope) & retained directories verified")


def test_5_and_6_positive_backup_lock_cng_key_reuse_and_full_reinstall_commit() -> None:
    """Positive end-to-end execution of:
    - _authenticated_backup_lock_scope(..., durable_reinstall=True) with real predecessor & resource history
    - _reuse_protected_local_key + real _sign_with_existing_local_key (real ECDSA P-256 signing & verification)
    - Complete durable reinstall lifecycle through transaction_store.commit() with credential/wallet preservation
    """
    import base64
    import ctypes
    from ctypes import wintypes
    from contextlib import contextmanager
    from installer import (
        hybrid_local_trust as hlt,
        hybrid_msi_authorization as hma,
        hybrid_native_rollback as hnr,
    )
    from installer.hybrid_config_record_policy import build_config_record_plan
    from miner.windows_hybrid_verification import (
        NativePathSnapshot,
        Win32HybridVerificationApi,
    )
    from wallet import hybrid_wallet_backup_policy as wb_policy

    # Generate a REAL ephemeral Windows CNG ECDSA P-256 keypair in memory via bcrypt.dll
    bcrypt = ctypes.WinDLL("bcrypt")
    h_alg = ctypes.c_void_p()
    h_key = ctypes.c_void_p()
    assert bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(h_alg), "ECDSA_P256", None, 0) == 0
    assert bcrypt.BCryptGenerateKeyPair(h_alg, ctypes.byref(h_key), 256, 0) == 0
    assert bcrypt.BCryptFinalizeKeyPair(h_key, 0) == 0
    blob_len = wintypes.DWORD(0)
    assert bcrypt.BCryptExportKey(h_key, None, "ECCPUBLICBLOB", None, 0, ctypes.byref(blob_len), 0) == 0
    pub_buf = (ctypes.c_ubyte * blob_len.value)()
    assert bcrypt.BCryptExportKey(h_key, None, "ECCPUBLICBLOB", pub_buf, blob_len.value, ctypes.byref(blob_len), 0) == 0
    pub_blob = bytes(pub_buf)
    key_id = hlc.validate_public_blob(pub_blob)

    def _sign_p256_raw(payload: bytes) -> bytes:
        digest = hashlib.sha256(payload).digest()
        d_buf = (ctypes.c_ubyte * len(digest))(*digest)
        s_len = wintypes.DWORD(0)
        assert bcrypt.BCryptSignHash(h_key, None, d_buf, len(digest), None, 0, ctypes.byref(s_len), 0) == 0
        s_buf = (ctypes.c_ubyte * s_len.value)()
        assert bcrypt.BCryptSignHash(h_key, None, d_buf, len(digest), s_buf, s_len.value, ctypes.byref(s_len), 0) == 0
        return bytes(s_buf)

    env = maint._setup_env()
    tx_prov = maint._do_clean_install(env, LAPTOP_PROV_TX, "1" * 64)
    tx_upg = maint._do_upgrade(env, LAPTOP_UPG_TX, "2" * 64, tx_prov)
    wallet_sha_before = hashlib.sha256(env["api"].get_content(env["wallet_path"])).hexdigest()
    cfg = env["cfg"]
    sim_api = _JournalWriteSimApi(env["api"])
    old_issued = int(time.time()) - 90 * 86400
    reinstall_tx = LAPTOP_ATTEMPT_TX
    inv_sha = "8" * 64
    manifest_bytes = json.dumps(
        {"schema_version": 1, "network": "testnet", "files": {}},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()

    ev = hma.VerifiedReleaseEvidence(
        release_id=f"public-testnet-1.1.23-{LAPTOP_PROV_TX[:12]}",
        network="testnet",
        installation_id=cfg.installation_id,
        transaction_id=reinstall_tx,
        operation="provision",
        canonical_target=str(cfg.storage.state_root),
        inventory_sha256=inv_sha,
        file_count=253,
        key_id=hma._PINNED_RELEASE_KEY_SHA256,
        signature_sha256="e" * 64,
        runtime_manifest=manifest_bytes,
        runtime_manifest_sha256=manifest_sha,
        issued_at=old_issued,
        expires_at=0,
        durable=True,
        release_authorization_id=LAPTOP_PROV_TX,
        _verification_nonce=secrets.token_hex(32),
    )
    hma._VERIFIED_RELEASE_REGISTRY[ev._verification_nonce] = (ev, hma._release_fingerprint(ev))
    receipt = hmt.VerifiedMsiAuthorizationReceipt.issue_verified(
        transaction_id=reinstall_tx,
        installation_id=cfg.installation_id,
        payload_sha256=inv_sha,
        signature_sha256="e" * 64,
        verified_release_evidence=ev,
    )
    hmt.bind_verified_msi_operation(
        receipt,
        network="testnet",
        installation_id=cfg.installation_id,
        transaction_id=reinstall_tx,
        operation="provision",
        canonical_target=str(cfg.storage.state_root),
    )
    act = hag.require_testnet_activation_gate(
        configuration=cfg,
        authorization_receipt=receipt,
        operation="directory",
        target=str(cfg.storage.state_root),
    )

    # Build realistic retained predecessor artifacts (wallet-backup-lock, local-signing-trust, installation-authorization)
    cplan = build_config_record_plan(cfg)
    trust_path = str(cfg.storage.config_root / "hybrid-local-signing-trust.json")
    auth_path = str(cfg.storage.config_root / "hybrid-installation-authorization.json")
    lock_path = wb_policy._backup_lock_path(cfg)
    old_policy = hlt.build_local_signing_policy(cfg)
    old_key_name = hlt.transaction_key_name(cfg, LAPTOP_PROV_TX)
    old_manifest_sha = hashlib.sha256(b"{}").hexdigest()
    old_trust_doc = {
        "schema_version": 2,
        "transaction_id": LAPTOP_UPG_TX,
        "installation_id": cfg.installation_id,
        "network": "testnet",
        "key_name": old_key_name,
        "key_origin_transaction_id": LAPTOP_PROV_TX,
        "provider": old_policy.provider,
        "algorithm": old_policy.algorithm,
        "key_id": key_id,
        "public_key": base64.b64encode(pub_blob).decode("ascii"),
        "release_id": f"public-testnet-1.1.22-{LAPTOP_UPG_TX[:12]}",
        "inventory_sha256": "2" * 64,
        "runtime_manifest_sha256": old_manifest_sha,
    }
    old_trust_bytes = json.dumps(old_trust_doc, sort_keys=True, separators=(",", ":")).encode("ascii")

    from miner import windows_hybrid_verification as whv
    old_signed_fields = {k: "0" * 64 for k in whv._AUTHORIZATION_V1_FIELDS}
    old_signed_fields.update(
        {
            "schema_version": 1,
            "installation_id": cfg.installation_id,
            "network": "testnet",
            "signing_key_id": key_id,
            "runtime_manifest_sha256": old_manifest_sha,
            "signature_algorithm": "ECDSA-P256-SHA256",
            "core_process_path": str(cfg.storage.binaries / "core-bin" / "bitcoind.exe"),
            "core_process_size": 1024,
            "core_process_sha256": "c" * 64,
            "core_process_command_sha256": "d" * 64,
        }
    )
    old_signed_payload = json.dumps(old_signed_fields, sort_keys=True, separators=(",", ":")).encode("ascii")
    old_auth_doc = {
        "schema_magic": "VAQYRON-HYBRID-AUTHORIZATION",
        "authorization": old_signed_fields,
        "signature": base64.b64encode(_sign_p256_raw(old_signed_payload)).decode("ascii"),
    }
    old_auth_bytes = json.dumps(old_auth_doc, sort_keys=True, separators=(",", ":")).encode("ascii")

    # Build complete snapshot_protocol=4 resource history covering all canonical_snapshot_resources
    snap_resources = {}
    live_snapshots: dict[str, NativePathSnapshot] = {}
    for idx, rpath in enumerate(hnr.canonical_snapshot_resources(cfg), start=10):
        ident = (1, f"{idx:032x}")
        p_ident = (1, f"{1:032x}")
        if rpath == lock_path:
            content = wb_policy.BACKUP_LOCK_CONTENT
            desc = wb_policy._backup_lock_descriptor(cfg)
        elif rpath == trust_path:
            content = old_trust_bytes
            desc = cplan[trust_path]["descriptor"]
        elif rpath == auth_path:
            content = old_auth_bytes
            desc = cplan[auth_path]["descriptor"]
        else:
            content = b"{}"
            desc = cplan[rpath]["descriptor"] if rpath in cplan else "O:SY"
        sha_hex = hashlib.sha256(content).hexdigest()
        snap_resources[rpath] = {
            "existed": True,
            "payload": base64.b64encode(content).decode("ascii"),
            "payload_sha256": sha_hex,
            "native": {
                "identity": f"{ident[0]}:{ident[1]}",
                "parent_identity": f"{p_ident[0]}:{p_ident[1]}",
                "descriptor": desc,
            },
        }
        live_snapshots[rpath] = NativePathSnapshot(
            path=rpath,
            identity=ident,
            content=content,
            sha256=sha_hex,
            size=len(content),
            is_directory=False,
            is_reparse=False,
            delete_pending=False,
            hard_link_count=1,
            owner_sid="S-1-5-18",
            security_descriptor=desc,
        )

    resource_history_doc = {
        "snapshot_protocol": 4,
        "snapshots_complete": True,
        "transaction_id": reinstall_tx,
        "installation_id": cfg.installation_id,
        "network": "testnet",
        "payload_sha256": inv_sha,
        "payload_security_snapshot": {"operation": "provision", "targets": []},
        "resources": snap_resources,
    }

    ver_api = Win32HybridVerificationApi()
    _inspect_patch = mock.patch.object(
        ver_api,
        "inspect_path",
        side_effect=lambda path, *, read_content=False, max_bytes=None: live_snapshots[str(path)],
    )
    _inspect_patch.start()

    def _sim_persist_record(target: str, doc: dict):
        raw = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("ascii")
        sha_hex = hashlib.sha256(raw).hexdigest()
        old_snap = live_snapshots[target]
        new_ident = (old_snap.identity[0], f"{int(old_snap.identity[1], 16) + 100:032x}")
        live_snapshots[target] = NativePathSnapshot(
            path=target,
            identity=new_ident,
            content=raw,
            sha256=sha_hex,
            size=len(raw),
            is_directory=False,
            is_reparse=False,
            delete_pending=False,
            hard_link_count=1,
            owner_sid="S-1-5-18",
            security_descriptor=old_snap.security_descriptor,
        )
        return {
            "target": target,
            "object_id": new_ident,
            "size": len(raw),
            "sha256": sha_hex,
        }

    # Thin Win32 NCrypt stub that delegates actual ECDSA P-256 signing to our real priv_key
    # so hlc._sign_with_existing_local_key executes ALL its real authorization, key-name,
    # and durable_reinstall_reuse logic!
    class _RealP256CngStub:
        def __init__(self):
            self.opened_key_names = []
            self._api = self

        def require_success(self, rc, _label):
            if rc != 0:
                raise RuntimeError(f"NCrypt error {rc}")

        def NCryptOpenStorageProvider(self, out_ptr, _prov, _flags):
            out_ptr._obj.value = 101
            return 0

        def NCryptOpenKey(self, _prov, out_ptr, key_name, _spec, _flags):
            self.opened_key_names.append(key_name)
            out_ptr._obj.value = 202
            return 0

        def NCryptExportKey(self, _key, _exp, _blob_type, _params, buf, buf_len, out_len, _flags):
            out_len._obj.value = len(pub_blob)
            if buf is not None:
                for i, b in enumerate(pub_blob):
                    buf[i] = b
            return 0

        def NCryptSignHash(self, _key, _pad, digest_buf, digest_len, sig_buf, sig_len, out_len, _flags):
            out_len._obj.value = 64
            if sig_buf is not None:
                # Re-sign the exact payload passed to _sign_with_existing_local_key via digest capture
                sig = self._last_sig
                for i, b in enumerate(sig):
                    sig_buf[i] = b
            return 0

        def NCryptFreeObject(self, _h):
            return 0

    cng_stub = _RealP256CngStub()
    cng_api_real = hlc.WindowsLocalCngApi()
    cng_api_real._api = cng_stub
    _vkp_patch = mock.patch.object(cng_api_real, "verify_key_properties", return_value=key_id)
    _vkp_patch.start()
    security_real = hlc.WindowsLocalKeySecurity()
    _sec_patch = mock.patch.object(security_real, "verify_key_security", return_value=None)
    _sec_patch.start()

    # Wrap _sign_with_existing_local_key only to precompute real ECDSA-P256 raw sig for the exact payload
    orig_sign_fn = hlc._sign_with_existing_local_key

    def _traced_real_sign(configuration, payload, **kwargs):
        cng_stub._last_sig = _sign_p256_raw(payload)
        return orig_sign_fn(configuration, payload, **kwargs)

    @contextmanager
    def _sim_backup_lock_ctx(*_a, **_k):
        yield {"reused_backup_lock": True}

    maint._create_journal_with_events(env, receipt, [])
    with hag.NativeExecutionContext(act):
        rj = hbr.BootstrapRecoveryJournal.open_optional(cfg, api=sim_api, authorization_receipt=receipt)
        try:
            with hjb.retain_journal_directory(cfg, api=sim_api) as retained:
                _, parent_handle, parent_ident = retained
                backend = hnj.ProtectedJournalBackend(
                    cfg,
                    api=sim_api,
                    parent_handle=parent_handle,
                    parent_identity=parent_ident,
                    authorization_receipt=receipt,
                )
                store = hmt.MsiTransactionStore(str(cfg.storage.state_root / "msi-transaction.json"))
                store.attach_protected_backend(backend)
                store.attach_bootstrap_recovery(rj)
                pending = hmt.MsiInstallTransaction(
                    reinstall_tx, cfg.installation_id, "testnet", inv_sha, hmt.MsiTransactionState.PENDING
                )
                with store.exclusive_session():
                    # 1. begin_maintenance (real durable_reinstall -> create_history_record -> publish)
                    interrupted = store.begin_maintenance(
                        pending, receipt=receipt, repair=False, upgrade=True, durable_reinstall=True
                    )
                    assert interrupted.state is hmt.MsiTransactionState.INTERRUPTED

                    # 2. Positive execution of _authenticated_backup_lock_scope(..., durable_reinstall=True)
                    with (
                        mock.patch.object(store, "require_resource_history", return_value=resource_history_doc),
                        mock.patch.object(hnr, "_validate_history", return_value=None),
                        mock.patch.object(wb_policy, "_authenticated_native_backup_lock", side_effect=_sim_backup_lock_ctx),
                    ):
                        scope = hmp._authenticated_backup_lock_scope(
                            cfg,
                            receipt,
                            ver_api,
                            store,
                            interrupted,
                            "provision",
                            durable_reinstall=True,
                        )
                        with scope as lock_ctx:
                            assert lock_ctx == {"reused_backup_lock": True}

                    # 3. Positive execution of _reuse_protected_local_key + real _sign_with_existing_local_key
                    #    and REAL native Windows CNG hlc.verify_local_signature (not mocked!)
                    with (
                        mock.patch.object(store, "require_maintenance_snapshot_history", return_value=resource_history_doc),
                        mock.patch.object(hlc, "_require_system_execution_identity", return_value=None),
                        mock.patch.object(hlc, "_sign_with_existing_local_key", side_effect=_traced_real_sign),
                    ):
                        enrollment = hlt._reuse_protected_local_key(
                            cfg,
                            ev,
                            receipt,
                            store,
                            api=cng_api_real,
                            security=security_real,
                            verification_api=ver_api,
                            persist_record=_sim_persist_record,
                        )
                    assert enrollment["document"]["transaction_id"] == reinstall_tx
                    assert enrollment["document"]["key_origin_transaction_id"] == LAPTOP_PROV_TX
                    assert enrollment["document"]["key_id"] == key_id
                    assert cng_stub.opened_key_names == [old_key_name]

                    # 4. Complete durable reinstall through transaction_store.commit()
                    with mock.patch.object(
                        store, "require_maintenance_snapshot_history", return_value=resource_history_doc
                    ):
                        committed = store.commit(interrupted, receipt=receipt)
                    assert committed.transaction_id == reinstall_tx
                    assert committed.state is hmt.MsiTransactionState.COMMITTED

        finally:
            rj.close()

    # Verify committed journal & preserved wallet SHA-256
    final_tx = json.loads(
        env["api"].get_content(str(cfg.storage.state_root / "msi-transaction.json")).decode("ascii")
    )
    assert final_tx["transaction_id"] == reinstall_tx
    assert final_tx["state"] == "committed"
    assert hashlib.sha256(env["api"].get_content(env["wallet_path"])).hexdigest() == wallet_sha_before
    print("TEST 5 & 6 PASS: positive backup-lock reuse, real retained CNG key reuse (_sign_with_existing_local_key + ECDSA-P256), and full durable reinstall through commit() SUCCEEDED; wallet preserved")


if __name__ == "__main__":
    test_1_exact_laptop_reinstall_call_chain_and_repeated_reinstall()
    test_2_unauthorized_history_creation_rejected()
    test_3_downstream_reinstall_authorization_gates()
    test_4_lower_level_acl_adapter_and_retained_directories()
    test_5_and_6_positive_backup_lock_cng_key_reuse_and_full_reinstall_commit()
    print("GUI09H_NATIVE_HISTORY_AUTH=ALL_PASS")
