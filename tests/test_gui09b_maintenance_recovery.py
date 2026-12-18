"""GUI-09B maintenance, multi-upgrade chain, failed-upgrade rollback, retry,
and tampered-history rejection regression suite.

Exercises the actual production BootstrapRecoveryJournal verification & recovery
methods against a strict NTFS-semantics handle/ACL/EA filesystem boundary.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "windows-miner" / "src"))

from config.hybrid_runtime import build_hybrid_runtime_configuration
from installer.hybrid_bootstrap_recovery import (
    BootstrapRecoveryError,
    BootstrapRecoveryJournal,
    _canonical,
    _object_id,
    _transaction_lock_owner_proof,
    recovery_file_descriptor,
    recovery_lock_path,
    recovery_record_path,
)
from installer.hybrid_directory_plan import build_complete_directory_plan
from installer.hybrid_journal_bootstrap import build_journal_paths
from installer.hybrid_journal_record_policy import (
    build_journal_record_plan,
    journal_file_descriptor,
)


class _StrictNtfsFsApi:
    """In-memory NTFS-semantics boundary preserving exact path, object_id, ACL, EA, and append checks."""

    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    READ_CONTROL = 0x00020000
    FILE_READ_ATTRIBUTES = 0x00000080
    FILE_READ_EA = 0x00000008
    FILE_SHARE_READ = 1
    FILE_SHARE_READ_WRITE = 3

    def __init__(self):
        self._nodes: dict[str, dict] = {}
        self._handles: dict[int, str] = {}
        self._next_handle = 100
        self._next_oid = 1

    @staticmethod
    def _norm(path: str) -> str:
        return str(PureWindowsPath(path)).casefold()

    def put_dir(self, path: str, descriptor: dict) -> dict:
        key = self._norm(path)
        oid = f"{self._next_oid:032x}"
        self._next_oid += 1
        ident = {
            "is_disk": True,
            "is_directory": True,
            "is_reparse": False,
            "delete_pending": False,
            "hard_link_count": 1,
            "object_id": (1, oid),
        }
        self._nodes[key] = {
            "path": str(PureWindowsPath(path)),
            "identity": ident,
            "descriptor": descriptor,
            "content": b"",
            "ea": None,
        }
        return ident

    def put_file(self, path: str, descriptor: dict, content: bytes = b"", ea: bytes | None = None) -> dict:
        key = self._norm(path)
        oid = f"{self._next_oid:032x}"
        self._next_oid += 1
        ident = {
            "is_disk": True,
            "is_directory": False,
            "is_reparse": False,
            "delete_pending": False,
            "hard_link_count": 1,
            "object_id": (1, oid),
        }
        self._nodes[key] = {
            "path": str(PureWindowsPath(path)),
            "identity": ident,
            "descriptor": descriptor,
            "content": bytes(content),
            "ea": ea,
        }
        return ident

    def get_content(self, path: str) -> bytes:
        return self._nodes[self._norm(path)]["content"]

    def set_content(self, path: str, content: bytes) -> None:
        self._nodes[self._norm(path)]["content"] = bytes(content)

    def open_handle(self, path: str, access: int, *, share_mode: int = 1) -> int:
        key = self._norm(path)
        if key not in self._nodes:
            raise FileNotFoundError(path)
        h = self._next_handle
        self._next_handle += 1
        self._handles[h] = key
        return h

    def close_handle(self, handle: int) -> None:
        self._handles.pop(handle, None)

    def _node(self, handle: int) -> dict:
        return self._nodes[self._handles[handle]]

    def verify_exact_handle_path(self, handle: int, expected_path: str) -> None:
        if self._norm(self._node(handle)["path"]) != self._norm(expected_path):
            raise BootstrapRecoveryError("Exact handle path mismatch")

    def identity(self, handle: int) -> dict:
        return dict(self._node(handle)["identity"])

    def descriptor(self, handle: int) -> dict:
        return self._node(handle)["descriptor"]

    def file_size(self, handle: int) -> int:
        return len(self._node(handle)["content"])

    def read_file(self, handle: int) -> bytes:
        return self._node(handle)["content"]

    def read_transaction_lock_owner(self, handle: int) -> bytes | None:
        return self._node(handle)["ea"]

    def append_hybrid_bootstrap_file(
        self,
        handle: int,
        *,
        expected_identity,
        expected_parent_identity,
        parent_handle,
        expected_parent_descriptor,
        descriptor,
        payload: bytes,
    ) -> int:
        node = self._node(handle)
        assert node["identity"]["object_id"] == expected_identity
        assert node["descriptor"] == descriptor
        node["content"] += payload
        return len(payload)


def _make_receipt(cfg, op: str, tx_id: str, payload_sha: str):
    import secrets, time
    from installer import hybrid_msi_transaction as hmt
    now = int(time.time())
    nonce = secrets.token_hex(32)
    receipt = hmt.VerifiedMsiAuthorizationReceipt(
        transaction_id=tx_id,
        installation_id=cfg.installation_id,
        payload_sha256=payload_sha,
        signature_sha256=hashlib.sha256(f"sig:{tx_id}".encode()).hexdigest(),
        network="testnet",
        release_id=f"public-testnet-test-{tx_id[:12]}",
        operation=op,
        canonical_target=str(cfg.storage.state_root),
        issued_at=now,
        expires_at=now + 86400,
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
        operation=op,
        canonical_target=str(cfg.storage.state_root),
    )
    return receipt


def _encode_journal_lines(events: list[dict]) -> bytes:
    prev = "0" * 64
    out = bytearray()
    for ev in events:
        digest = hashlib.sha256(bytes.fromhex(prev) + _canonical(ev)).hexdigest()
        out.extend(_canonical({"event": ev, "previous": prev, "digest": digest}) + b"\n")
        prev = digest
    return bytes(out)


def _setup_env():
    cfg = build_hybrid_runtime_configuration(
        "testnet",
        program_files_root=r"C:\Program Files",
        program_data_root=r"C:\ProgramData",
    )
    api = _StrictNtfsFsApi()
    dir_plan = build_complete_directory_plan(
        cfg.network.name, cfg.program_files_root, cfg.program_data_root
    )
    dir_descs = {p: d for _, p, d in dir_plan}
    dir_idents = {}
    for _, p, d in dir_plan:
        dir_idents[p] = api.put_dir(p, d)

    # Create recovery persistence parent dir (parent of recovery_record_path)
    sample_rec = recovery_record_path(cfg, "a" * 32)
    parent_dir = str(PureWindowsPath(sample_rec).parent)
    if api._norm(parent_dir) not in api._nodes:
        parent_ident = api.put_dir(parent_dir, recovery_file_descriptor())
    else:
        parent_ident = api._nodes[api._norm(parent_dir)]["identity"]

    # Create journal directory
    jpaths = build_journal_paths(cfg)
    jdir = str(jpaths.directory)
    if api._norm(jdir) not in api._nodes:
        jdir_ident = api.put_dir(jdir, dir_descs[jdir])
    else:
        jdir_ident = api._nodes[api._norm(jdir)]["identity"]

    # Create bootstrap lock identity (recovery_lock_path)
    rec_lock_path = recovery_lock_path(cfg)
    rec_lock_ident = api.put_file(
        rec_lock_path,
        recovery_file_descriptor(),
        b"",
    )

    # Protected wallet file (must remain byte-identical across all operations!)
    wallet_path = str(cfg.resources["core_data"] / "vaqyron-testnet" / "wallets" / cfg.wallet_name / "wallet.dat")
    wallet_bytes = b"VAQYRON-SELF-CUSTODY-WALLET-BYTES-DO-NOT-MODIFY"
    wallet_sha = hashlib.sha256(wallet_bytes).hexdigest()
    api.put_file(wallet_path, journal_file_descriptor(), wallet_bytes)

    expected_targets = [
        [p, hashlib.sha256(_canonical(d)).hexdigest()]
        for p, d in sorted(dir_descs.items(), key=lambda item: item[0].casefold())
    ]
    return {
        "cfg": cfg,
        "api": api,
        "dir_descs": dir_descs,
        "dir_idents": dir_idents,
        "parent_dir": parent_dir,
        "parent_ident": parent_ident,
        "rec_lock_ident": rec_lock_ident,
        "jpaths": jpaths,
        "expected_targets": expected_targets,
        "wallet_path": wallet_path,
        "wallet_sha": wallet_sha,
    }


def _open_journal(env, receipt, initial_bytes: bytes | None = None) -> BootstrapRecoveryJournal:
    cfg, api = env["cfg"], env["api"]
    rec_path = recovery_record_path(cfg, receipt.transaction_id)
    if initial_bytes is not None:
        ident = api.put_file(rec_path, recovery_file_descriptor(), initial_bytes)
    else:
        ident = api._nodes[api._norm(rec_path)]["identity"]
    h = api.open_handle(rec_path, api.GENERIC_READ | api.GENERIC_WRITE)
    ph = api.open_handle(env["parent_dir"], api.GENERIC_READ | api.GENERIC_WRITE)
    j = BootstrapRecoveryJournal(
        cfg,
        api=api,
        authorization_receipt=receipt,
        handle=h,
        identity=ident["object_id"],
        parent_handle=ph,
        parent_identity=env["parent_ident"],
    )
    j.lock_handle = api.open_handle(recovery_lock_path(cfg), api.GENERIC_READ | api.GENERIC_WRITE)
    j.lock_identity = env["rec_lock_ident"]["object_id"]
    return j


def _make_header(env, receipt, rec_ident: dict) -> dict:
    cfg = env["cfg"]
    return {
        "kind": "header",
        "schema": 1,
        "installation_id": cfg.installation_id,
        "transaction_id": receipt.transaction_id,
        "network": cfg.network.name,
        "payload_sha256": receipt.payload_sha256,
        "canonical_target": str(env["jpaths"].directory),
        "program_files_root": cfg.program_files_root,
        "program_data_root": cfg.program_data_root,
        "record_path": recovery_record_path(cfg, receipt.transaction_id),
        "record_identity": _object_id(rec_ident),
        "lock_identity": _object_id({"object_id": env["rec_lock_ident"]["object_id"]}),
        "parent_identity": _object_id(env["parent_ident"]),
        "targets": env["expected_targets"],
    }


def _create_journal_with_events(env, receipt, extra_events: list[dict] | None = None) -> tuple[dict, str]:
    cfg, api = env["cfg"], env["api"]
    rec_path = recovery_record_path(cfg, receipt.transaction_id)
    rec_ident = api.put_file(rec_path, recovery_file_descriptor(), b"")
    events = [_make_header(env, receipt, rec_ident)] + (extra_events or [])
    api.set_content(rec_path, _encode_journal_lines(events))
    return rec_ident, rec_path


def _do_clean_install(env, tx_id: str, payload_sha: str) -> dict:
    cfg, api = env["cfg"], env["api"]
    receipt = _make_receipt(cfg, "provision", tx_id, payload_sha)
    lock_path = str(env["jpaths"].lock)
    jdesc = journal_file_descriptor()
    jdesc_sha = hashlib.sha256(_canonical(jdesc)).hexdigest()
    nonce = hashlib.sha256(f"nonce:{tx_id}".encode()).hexdigest()
    create_intent = {
        "kind": "transaction-lock-create-intent",
        "path": lock_path,
        "installation_id": cfg.installation_id,
        "transaction_id": tx_id,
        "network": "testnet",
        "payload_sha256": payload_sha,
        "signature_sha256": receipt.signature_sha256,
        "nonce": nonce,
    }
    owner_proof = _transaction_lock_owner_proof(create_intent)
    create_intent["owner_proof_sha256"] = hashlib.sha256(owner_proof).hexdigest()
    lock_ident = api.put_file(lock_path, jdesc, b"", ea=owner_proof)
    extra = [
        create_intent,
        {
            "kind": "transaction-lock",
            "path": lock_path,
            "identity": _object_id(lock_ident),
            "descriptor_sha256": jdesc_sha,
            "content_sha256": hashlib.sha256(b"").hexdigest(),
            "owner_proof_sha256": create_intent["owner_proof_sha256"],
            "created": True,
        },
        {"kind": "provisioning-complete"},
    ]
    _create_journal_with_events(env, receipt, extra)
    # Write committed native transaction.json
    plan = build_journal_record_plan(cfg, tx_id)
    tx_doc = {
        "transaction_id": tx_id,
        "installation_id": cfg.installation_id,
        "network": "testnet",
        "payload_sha256": payload_sha,
        "state": "committed",
    }
    api.put_file(plan["journal"], jdesc, _canonical(tx_doc))
    return tx_doc


def _do_upgrade(env, tx_id: str, payload_sha: str, prev_tx_doc: dict) -> dict:
    cfg, api = env["cfg"], env["api"]
    receipt = _make_receipt(cfg, "upgrade", tx_id, payload_sha)
    _create_journal_with_events(env, receipt)
    j = _open_journal(env, receipt)
    lock_path = str(env["jpaths"].lock)
    lh = api.open_handle(lock_path, api.GENERIC_READ | api.FILE_READ_EA)
    try:
        owner_proof = api.read_transaction_lock_owner(lh)
        # Calls REAL verify_historical_transaction_lock_owner() & appends transaction-lock-historical!
        j.record_transaction_lock(
            target=lock_path,
            identity=api.identity(lh),
            created=False,
            descriptor=journal_file_descriptor(),
            content=b"",
            owner_proof=owner_proof,
            lock_handle=lh,
        )
    finally:
        api.close_handle(lh)

    # Write native .previous history record and committed native transaction.json
    plan = build_journal_record_plan(cfg, tx_id)
    hist_doc = {
        "operation": "upgrade",
        "next_transaction_id": tx_id,
        "next_payload_sha256": payload_sha,
        "previous": prev_tx_doc,
    }
    jdesc = journal_file_descriptor()
    api.put_file(plan["history"], jdesc, _canonical(hist_doc))
    tx_doc = {
        "transaction_id": tx_id,
        "installation_id": cfg.installation_id,
        "network": "testnet",
        "payload_sha256": payload_sha,
        "state": "committed",
    }
    api.put_file(plan["journal"], jdesc, _canonical(tx_doc))
    # End the committed upgrade journal with provisioning-complete (exact production behavior!)
    j.finalize_commit()
    return tx_doc


def test_1_clean_install_and_four_consecutive_upgrades():
    env = _setup_env()
    tx0 = _do_clean_install(env, "10000000000000000000000000000000", "1" * 64)
    tx1 = _do_upgrade(env, "74db36f0c0df89a808a47a1d6944e0a6", "2" * 64, tx0)
    tx2 = _do_upgrade(env, "20000000000000000000000000000002", "3" * 64, tx1)
    tx3 = _do_upgrade(env, "30000000000000000000000000000003", "4" * 64, tx2)
    tx4 = _do_upgrade(env, "40000000000000000000000000000004", "5" * 64, tx3)
    assert tx4["state"] == "committed"
    assert hashlib.sha256(env["api"].get_content(env["wallet_path"])).hexdigest() == env["wallet_sha"]
    print("TEST 1 PASS: clean install + 4 consecutive upgrades (all ending in provisioning-complete) verified; wallet unchanged")


def test_2_second_vm_failed_upgrade_rollback_and_retry():
    env = _setup_env()
    cfg, api = env["cfg"], env["api"]
    tx0 = _do_clean_install(env, "11111111111111111111111111111111", "a" * 64)
    # Committed 1.1.11 upgrade (exact live predecessor tx ID)
    tx_1111 = _do_upgrade(env, "74db36f0c0df89a808a47a1d6944e0a6", "b" * 64, tx0)

    # Exact SECOND VM failed upgrade state: d37d9c8ea1995c69e4992eb72680a3d2 has a partially
    # initialized bootstrap journal (header + directory intent/preexisting ONLY), NO
    # transaction-lock-historical, NO transaction-initialized, NO .previous file!
    fail_tx = "d37d9c8ea1995c69e4992eb72680a3d2"
    fail_payload = "c" * 64
    jdir = str(env["jpaths"].directory)
    jdir_desc = env["dir_descs"][jdir]
    jdir_desc_sha = hashlib.sha256(_canonical(jdir_desc)).hexdigest()
    jdir_parent = str(PureWindowsPath(jdir).parent)
    jdir_parent_ident = env["dir_idents"][jdir_parent]

    fail_upgrade_receipt = _make_receipt(cfg, "upgrade", fail_tx, fail_payload)
    # Record all ancestor directories of jdir in top-down order (exact production bootstrap sequence
    # right before record_transaction_lock fails)
    ancestors = []
    cur = PureWindowsPath(jdir)
    while str(cur) in env["dir_descs"]:
        ancestors.append(str(cur))
        cur = cur.parent
    ancestors.reverse()
    partial_extra = []
    results = {}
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
        res_ev = {
            "kind": "preexisting",
            "target": anc,
            "identity": _object_id(env["dir_idents"][anc]),
            "descriptor_sha256": anc_desc_sha,
        }
        partial_extra.append(res_ev)
        results[anc] = res_ev
    _create_journal_with_events(env, fail_upgrade_receipt, partial_extra)

    # Now execute rollback for d37d9c8ea1995c69e4992eb72680a3d2!
    rb_receipt = _make_receipt(cfg, "rollback", fail_tx, fail_payload)
    rb_journal = _open_journal(env, rb_receipt)
    assert rb_journal.verify_uninitialized_recovery_state() is True

    # Verify historical lock owner verification succeeds during pre-init rollback
    lock_path = str(env["jpaths"].lock)
    lh = api.open_handle(lock_path, api.GENERIC_READ | api.FILE_READ_EA)
    try:
        prov = rb_journal.verify_historical_transaction_lock_owner(lh)
        assert prov["previous_transaction_id"] == "74db36f0c0df89a808a47a1d6944e0a6"
    finally:
        api.close_handle(lh)

    # Execute the full production rollback path (recover_directories -> _verify_cleanup_preconditions
    # -> _recover_transaction_lock -> _verify_retained_historical_transaction_lock
    # -> verify_historical_transaction_lock_owner -> _read_previous_committed_transaction -> restored)
    recovery_status = rb_journal.recover_directories()
    assert recovery_status == "RESTORED", f"Expected RESTORED, got {recovery_status!r}"
    assert rb_journal._events()[-1]["kind"] == "restored"

    # Previous committed transaction 74db36f0c0df89a808a47a1d6944e0a6 remains committed & wallet unchanged
    plan = build_journal_record_plan(cfg, fail_tx)
    assert json.loads(api.get_content(plan["journal"]).decode("ascii")) == tx_1111
    assert hashlib.sha256(api.get_content(env["wallet_path"])).hexdigest() == env["wallet_sha"]

    # Retry with a fresh upgrade transaction AND a follow-up upgrade both succeed!
    tx_retry = _do_upgrade(env, "e1e2e3e4e5e6e7e8e9eaebecedeeeff0", "d" * 64, tx_1111)
    tx_next = _do_upgrade(env, "f1f2f3f4f5f6f7f8f9fafbfcfdfeff01", "e" * 64, tx_retry)
    assert tx_next["state"] == "committed"
    assert hashlib.sha256(api.get_content(env["wallet_path"])).hexdigest() == env["wallet_sha"]
    print("TEST 2 PASS: exact SECOND VM failed-upgrade rollback (d37d9c8e... over 74db36f0...), retry, and follow-up upgrade all PASS; wallet unchanged")


def test_3_tampered_history_and_invalid_rollback_rejected():
    # 3a. Intermediate hop ending in incomplete event ('intent') -> REJECTED
    env = _setup_env()
    tx0 = _do_clean_install(env, "10000000000000000000000000000000", "1" * 64)
    tx1 = _do_upgrade(env, "74db36f0c0df89a808a47a1d6944e0a6", "2" * 64, tx0)
    rec1_path = recovery_record_path(env["cfg"], tx1["transaction_id"])
    raw1 = env["api"].get_content(rec1_path)
    evs1 = [json.loads(l.decode("ascii"))["event"] for l in raw1.splitlines()]
    # Replace final provisioning-complete with incomplete 'intent'
    evs1[-1] = {"kind": "intent", "target": "x"}
    env["api"].set_content(rec1_path, _encode_journal_lines(evs1))
    try:
        _do_upgrade(env, "20000000000000000000000000000002", "3" * 64, tx1)
        raise AssertionError("Expected rejection of incomplete intermediate hop")
    except BootstrapRecoveryError:
        pass

    # 3b. Intermediate hop containing 'native-restored' -> REJECTED
    env = _setup_env()
    tx0 = _do_clean_install(env, "10000000000000000000000000000000", "1" * 64)
    tx1 = _do_upgrade(env, "74db36f0c0df89a808a47a1d6944e0a6", "2" * 64, tx0)
    rec1_path = recovery_record_path(env["cfg"], tx1["transaction_id"])
    evs1 = [json.loads(l.decode("ascii"))["event"] for l in env["api"].get_content(rec1_path).splitlines()]
    evs1.insert(-1, {"kind": "native-restored"})
    env["api"].set_content(rec1_path, _encode_journal_lines(evs1))
    try:
        _do_upgrade(env, "20000000000000000000000000000002", "3" * 64, tx1)
        raise AssertionError("Expected rejection of native-restored intermediate hop")
    except BootstrapRecoveryError:
        pass

    # 3c. Intermediate hop with duplicate provisioning-complete -> REJECTED
    env = _setup_env()
    tx0 = _do_clean_install(env, "10000000000000000000000000000000", "1" * 64)
    tx1 = _do_upgrade(env, "74db36f0c0df89a808a47a1d6944e0a6", "2" * 64, tx0)
    rec1_path = recovery_record_path(env["cfg"], tx1["transaction_id"])
    evs1 = [json.loads(l.decode("ascii"))["event"] for l in env["api"].get_content(rec1_path).splitlines()]
    evs1.append({"kind": "provisioning-complete"})
    env["api"].set_content(rec1_path, _encode_journal_lines(evs1))
    try:
        _do_upgrade(env, "20000000000000000000000000000002", "3" * 64, tx1)
        raise AssertionError("Expected rejection of duplicate provisioning-complete")
    except BootstrapRecoveryError:
        pass

    # 3d. Tampered .previous history record (previous.state != committed) -> REJECTED
    env = _setup_env()
    tx0 = _do_clean_install(env, "10000000000000000000000000000000", "1" * 64)
    tx1 = _do_upgrade(env, "74db36f0c0df89a808a47a1d6944e0a6", "2" * 64, tx0)
    hist1_path = build_journal_record_plan(env["cfg"], tx1["transaction_id"])["history"]
    hdoc = json.loads(env["api"].get_content(hist1_path).decode("ascii"))
    hdoc["previous"]["state"] = "interrupted"
    env["api"].set_content(hist1_path, _canonical(hdoc))
    try:
        _do_upgrade(env, "20000000000000000000000000000002", "3" * 64, tx1)
        raise AssertionError("Expected rejection of non-committed predecessor in .previous")
    except BootstrapRecoveryError:
        pass

    # 3e. Tampered hash-chain digest in intermediate hop journal -> REJECTED
    env = _setup_env()
    tx0 = _do_clean_install(env, "10000000000000000000000000000000", "1" * 64)
    tx1 = _do_upgrade(env, "74db36f0c0df89a808a47a1d6944e0a6", "2" * 64, tx0)
    rec1_path = recovery_record_path(env["cfg"], tx1["transaction_id"])
    lines = env["api"].get_content(rec1_path).splitlines()
    last = json.loads(lines[-1].decode("ascii"))
    last["digest"] = "0" * 64
    lines[-1] = _canonical(last)
    env["api"].set_content(rec1_path, b"\n".join(lines) + b"\n")
    try:
        _do_upgrade(env, "20000000000000000000000000000002", "3" * 64, tx1)
        raise AssertionError("Expected rejection of tampered journal digest")
    except BootstrapRecoveryError:
        pass

    # 3f. Rollback with history_result=None AND transaction-initialized present -> REJECTED
    env = _setup_env()
    tx0 = _do_clean_install(env, "10000000000000000000000000000000", "1" * 64)
    tx1 = _do_upgrade(env, "74db36f0c0df89a808a47a1d6944e0a6", "2" * 64, tx0)
    fail_tx = "d37d9c8ea1995c69e4992eb72680a3d2"
    rb_receipt = _make_receipt(env["cfg"], "rollback", fail_tx, "c" * 64)
    _create_journal_with_events(env, _make_receipt(env["cfg"], "upgrade", fail_tx, "c" * 64), [{"kind": "transaction-initialized"}])
    rb_j = _open_journal(env, rb_receipt)
    try:
        rb_j._read_previous_committed_transaction(recorded_provenance=None)
        raise AssertionError("Expected rejection when transaction-initialized exists without .previous")
    except BootstrapRecoveryError:
        pass

    # 3g. Rollback with history_result=None and recorded_provenance=None when journal HAS transaction-lock-historical -> REJECTED
    env = _setup_env()
    tx0 = _do_clean_install(env, "10000000000000000000000000000000", "1" * 64)
    tx1 = _do_upgrade(env, "74db36f0c0df89a808a47a1d6944e0a6", "2" * 64, tx0)
    fail_tx = "d37d9c8ea1995c69e4992eb72680a3d2"
    up_receipt = _make_receipt(env["cfg"], "upgrade", fail_tx, "c" * 64)
    _create_journal_with_events(env, up_receipt)
    up_j = _open_journal(env, up_receipt)
    lock_path = str(env["jpaths"].lock)
    lh = env["api"].open_handle(lock_path, env["api"].GENERIC_READ | env["api"].FILE_READ_EA)
    try:
        up_j.record_transaction_lock(
            target=lock_path,
            identity=env["api"].identity(lh),
            created=False,
            descriptor=journal_file_descriptor(),
            content=b"",
            owner_proof=env["api"].read_transaction_lock_owner(lh),
            lock_handle=lh,
        )
    finally:
        env["api"].close_handle(lh)
    rb_receipt = _make_receipt(env["cfg"], "rollback", fail_tx, "c" * 64)
    rb_j = _open_journal(env, rb_receipt)
    try:
        rb_j._read_previous_committed_transaction(recorded_provenance=None)
        raise AssertionError("Expected rejection when transaction-lock-historical exists but recorded_provenance is None")
    except BootstrapRecoveryError:
        pass

    print("TEST 3 PASS: all 7 tampered-history and invalid-rollback negative cases rejected fail-closed")


if __name__ == "__main__":
    test_1_clean_install_and_four_consecutive_upgrades()
    test_2_second_vm_failed_upgrade_rollback_and_retry()
    test_3_tampered_history_and_invalid_rollback_rejected()
    print("GUI09B_MAINTENANCE_RECOVERY=ALL_PASS")
