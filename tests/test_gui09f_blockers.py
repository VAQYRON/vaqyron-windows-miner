"""GUI-09F verification suite (clearly distinguishing SIMULATED tests from NATIVE bitcoind.exe evidence).

Part A [SIMULATED]: createwallet/backupwallet bounded retry, safe reconciliation (never blindly
  repeating wallet mutations), collision-safe backup retry, and immediate cancellation.
Part B [SIMULATED]: GuiMinerService one-click Start Mining auto-sync transition, battery
  protection preservation, and graceful shutdown during sync and active mining.
Part C [SIMULATED + NEGATIVE SECURITY]: hybrid_shutdown._parse_core_rpc_configuration() with
  canonical CORE_OWNER_BITCOIND_RPC_WHITELIST (including CORE_CUSTODY_RPC_METHODS) and negative
  rejections (unauthorized RPC method, Miner privilege escalation, MAINNET, malformed rpcauth).
Part D [NATIVE bitcoind.exe]: Real VAQYRON TESTNET bitcoind.exe fresh empty-chain startup,
  createwallet + backupwallet + payout verification, graceful stop (exit 0), and existing-wallet
  restart verifying payout preservation and clean shutdown.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace

WORKSPACE = Path(__file__).resolve().parent
sys.path.insert(0, str((WORKSPACE.parent / "windows-miner" / "src") if (WORKSPACE.parent / "windows-miner" / "src").is_dir() else (WORKSPACE / "VAQYRON" / "miner-python" / "src")))

from config.hybrid_runtime import build_hybrid_runtime_configuration
from config.rpc_policy import CORE_OWNER_BITCOIND_RPC_WHITELIST, MINER_RPC_METHODS
from core.core_lifecycle_contract import CoreProcessState, CoreStatus
from core.hybrid_service_broker import HybridBrokerStatus
from gui_backend.gui_lifecycle import GuiLifecycleCoordinator
from miner.backend_status import MiningBackendState, MiningBackendStatus
from miner.hybrid_shutdown import HybridShutdownError, _parse_core_rpc_configuration
from service_integration.tx17_service_integrated_host import GuiMinerService
from wallet.wallet_contract import (
    WalletBackupResult,
    WalletCreationAuthorization,
    WalletError,
    WalletInspection,
    WalletPlan,
    WalletPayoutVerification,
    WalletPresence,
    WalletRpcTimeout,
)
from wallet.windows_wallet_lifecycle import CHAIN_TYPE, GENESIS_HASH, WindowsWalletLifecycleAdapter
from wallet.windows_wallet_rpc import WindowsWalletRpcAdapter

BITCOIND = WORKSPACE / "VAQYRON" / "core-bin" / "bitcoind.exe"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _rpcauth(user: str, password: str) -> str:
    salt = secrets.token_hex(16)
    h = hmac.new(salt.encode("ascii"), password.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{user}:{salt}${h}"


class _RunningCoreLifecycle:
    def __init__(self, pid_fn=None):
        self._pid_fn = pid_fn or os.getpid

    def status(self) -> CoreStatus:
        return CoreStatus(
            process_running=True,
            rpc_available=True,
            chain_identity_verified=True,
            genesis_verified=True,
            synchronized=False,
            pid=self._pid_fn(),
            creation_time=123456789012345678,
            process_state=CoreProcessState.RUNNING,
        )


def _make_plan(backup_required: bool = True, payout_address: str = "") -> WalletPlan:
    return WalletPlan(
        wallet_name="vaqyron-testnet-miner",
        payout_address=payout_address,
        backup_required=backup_required,
    )


def _write_verified_backup(dest: str, content: bytes = b"VAQYRON-SQLITE-WALLET-BACKUP-OK") -> WalletBackupResult:
    p = Path(dest)
    p.write_bytes(content)
    return WalletBackupResult(dest, hashlib.sha256(content).hexdigest(), len(content), True)


def test_part_a_simulated_wallet_retry_reconciliation_and_cancel() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="gui09f_part_a_"))
    try:
        auth = WalletCreationAuthorization(wallet_name="vaqyron-testnet-miner", authorization_id="auth-09f-1")
        plan = _make_plan()
        bdest = str(tmp / "wallet-backup.dat")

        # A1: createwallet times out AFTER Core actually created wallet on disk -> MUST reconcile, NOT call createwallet twice!
        class _RpcCreateAlreadyCommitted:
            def __init__(self):
                self.create_calls = 0
                self.load_calls = 0
                self.created = False
                self.loaded = False

            def inspect_wallet(self, name, deadline=None, clock=None):
                pres = WalletPresence.LOADED if self.loaded else (WalletPresence.UNLOADED if self.created else WalletPresence.ABSENT)
                return WalletInspection(wallet_name=name, presence=pres, chain=CHAIN_TYPE, genesis=GENESIS_HASH)

            def create_wallet(self, name, authorization, deadline=None, clock=None):
                self.create_calls += 1
                self.created = True  # Core committed on disk before socket timed out!
                raise WalletRpcTimeout("createwallet RPC timed out during IBD")

            def load_wallet(self, name, deadline=None, clock=None):
                self.load_calls += 1
                self.loaded = True
                return WalletInspection(wallet_name=name, presence=WalletPresence.LOADED, chain=CHAIN_TYPE, genesis=GENESIS_HASH)

            def create_or_select_payout_address(self, name, deadline=None, clock=None):
                return "tvqrn1qreconciledpayout000000000000000000"

            def backup_wallet(self, name, dest, deadline=None, clock=None):
                return _write_verified_backup(dest)

            def verify_payout_ownership(self, name, addr, deadline=None, clock=None):
                return WalletPayoutVerification(name, addr, CHAIN_TYPE, GENESIS_HASH, True)

        rpc1 = _RpcCreateAlreadyCommitted()
        mgr1 = WindowsWalletLifecycleAdapter(
            plan,
            backup_destination=bdest,
            core=_RunningCoreLifecycle(),
            rpc=rpc1,
            creation_authorization_verifier=lambda a: True,
            readiness_retry_timeout_seconds=10.0,
            readiness_retry_interval_seconds=0.02,
            sleep=lambda _s: None,
        )
        res1 = mgr1.ensure_wallet(auth)
        assert res1.payout_verified is True
        assert rpc1.create_calls == 1, f"Blindly repeated createwallet! calls={rpc1.create_calls}"
        assert rpc1.load_calls == 1

        # A1b (Finding 1): Uncertain in-flight createwallet timeout where wallet never appears -> NEVER retries createwallet!
        class _RpcUncertainInflightCreate:
            def __init__(self):
                self.create_calls = 0

            def inspect_wallet(self, name, deadline=None, clock=None):
                return WalletInspection(wallet_name=name, presence=WalletPresence.ABSENT, chain=CHAIN_TYPE, genesis=GENESIS_HASH)

            def create_wallet(self, name, authorization, deadline=None, clock=None):
                self.create_calls += 1
                raise WalletRpcTimeout("uncertain post-dispatch timeout")

        rpc1b = _RpcUncertainInflightCreate()
        now_box = [0.0]
        def _adv_sleep(s): now_box[0] += max(0.05, s)
        mgr1b = WindowsWalletLifecycleAdapter(
            plan,
            backup_destination=bdest,
            core=_RunningCoreLifecycle(),
            rpc=rpc1b,
            creation_authorization_verifier=lambda a: True,
            clock=lambda: now_box[0],
            sleep=_adv_sleep,
            readiness_retry_timeout_seconds=0.3,
            readiness_retry_interval_seconds=0.05,
        )
        try:
            mgr1b.ensure_wallet(auth)
            raise AssertionError("Expected WalletRpcTimeout on uncertain in-flight createwallet")
        except WalletRpcTimeout:
            assert rpc1b.create_calls == 1, f"Retried uncertain in-flight createwallet! calls={rpc1b.create_calls}"

        # A1c (Finding 1): Pre-dispatch createwallet failure + INCONCLUSIVE reconciliation -> NEVER retries createwallet!
        class _RpcInconclusiveReconcile:
            def __init__(self):
                self.create_calls = 0
                self.inspect_calls = 0

            def inspect_wallet(self, name, deadline=None, clock=None):
                self.inspect_calls += 1
                if self.inspect_calls == 1:
                    return WalletInspection(wallet_name=name, presence=WalletPresence.ABSENT, chain=CHAIN_TYPE, genesis=GENESIS_HASH)
                raise WalletRpcTimeout("reconciliation inspect timed out")

            def create_wallet(self, name, authorization, deadline=None, clock=None):
                self.create_calls += 1
                err = WalletRpcTimeout("pre-dispatch transient")
                err.before_dispatch = True
                raise err

        rpc1c = _RpcInconclusiveReconcile()
        mgr1c = WindowsWalletLifecycleAdapter(
            plan,
            backup_destination=bdest,
            core=_RunningCoreLifecycle(),
            rpc=rpc1c,
            creation_authorization_verifier=lambda a: True,
            readiness_retry_timeout_seconds=10.0,
            readiness_retry_interval_seconds=0.02,
            sleep=lambda _s: None,
        )
        try:
            mgr1c.ensure_wallet(auth)
            raise AssertionError("Expected WalletRpcTimeout on inconclusive reconciliation")
        except WalletRpcTimeout:
            assert rpc1c.create_calls == 1, f"Retried createwallet after inconclusive reconciliation! calls={rpc1c.create_calls}"

        # A2 (Findings 1 & 2): Verified pre-dispatch createwallet failure + verified ABSENT reconciliation retries safely;
        #    AND backupwallet retry destination is STRICTLY DISTINCT even when attempt 1 wrote NO file to disk
        #    and even if UUID generator collides!
        class _RpcTransientCreateAndBackup:
            def __init__(self):
                self.create_calls = 0
                self.backup_calls = 0
                self.backup_dests = []
                self.loaded = False

            def inspect_wallet(self, name, deadline=None, clock=None):
                return WalletInspection(wallet_name=name, presence=WalletPresence.LOADED if self.loaded else WalletPresence.ABSENT, chain=CHAIN_TYPE, genesis=GENESIS_HASH)

            def create_wallet(self, name, authorization, deadline=None, clock=None):
                self.create_calls += 1
                if self.create_calls == 1:
                    err = WalletRpcTimeout("pre-dispatch transient timeout before create")
                    err.before_dispatch = True
                    raise err
                self.loaded = True
                return WalletInspection(wallet_name=name, presence=WalletPresence.LOADED, chain=CHAIN_TYPE, genesis=GENESIS_HASH)

            def create_or_select_payout_address(self, name, deadline=None, clock=None):
                return "tvqrn1qretrybackup00000000000000000000000"

            def backup_wallet(self, name, dest, deadline=None, clock=None):
                self.backup_calls += 1
                self.backup_dests.append(dest)
                if self.backup_calls == 1:
                    # Deliberately do NOT write any file to disk yet (in-flight write not yet visible!)
                    raise WalletRpcTimeout("backupwallet timed out before file appeared on disk")
                return _write_verified_backup(dest)

            def verify_payout_ownership(self, name, addr, deadline=None, clock=None):
                return WalletPayoutVerification(name, addr, CHAIN_TYPE, GENESIS_HASH, True)

        import wallet.windows_wallet_lifecycle as wwl
        orig_uuid4 = wwl.uuid.uuid4
        seq_uuids = iter([
            SimpleNamespace(hex="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            SimpleNamespace(hex="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),  # Forced collision while file not yet on disk!
            SimpleNamespace(hex="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        ])
        wwl.uuid.uuid4 = lambda: next(seq_uuids)
        try:
            rpc2 = _RpcTransientCreateAndBackup()
            mgr2 = WindowsWalletLifecycleAdapter(
                plan,
                backup_destination=bdest,
                core=_RunningCoreLifecycle(),
                rpc=rpc2,
                creation_authorization_verifier=lambda a: True,
                readiness_retry_timeout_seconds=10.0,
                readiness_retry_interval_seconds=0.02,
                sleep=lambda _s: None,
            )
            res2 = mgr2.ensure_wallet(auth)
        finally:
            wwl.uuid.uuid4 = orig_uuid4
        assert res2.payout_verified is True
        assert rpc2.create_calls == 2
        assert rpc2.backup_calls == 2
        assert rpc2.backup_dests[0] != rpc2.backup_dests[1], "Must pick distinct destination even when attempt 1 not yet on disk"
        assert "aaaa" in rpc2.backup_dests[0] and "bbbb" in rpc2.backup_dests[1]
        assert res2.backup.destination == rpc2.backup_dests[1]

        # A3: Bounded backupwallet retry exhaustion -> fails closed with WalletRpcTimeout after 3 attempts
        class _RpcBackupAlwaysTimeout(_RpcTransientCreateAndBackup):
            def create_wallet(self, name, authorization, deadline=None, clock=None):
                self.loaded = True
                return WalletInspection(wallet_name=name, presence=WalletPresence.LOADED, chain=CHAIN_TYPE, genesis=GENESIS_HASH)

            def backup_wallet(self, name, dest, deadline=None, clock=None):
                self.backup_calls += 1
                raise WalletRpcTimeout("persistent backup timeout")

        rpc3 = _RpcBackupAlwaysTimeout()
        mgr3 = WindowsWalletLifecycleAdapter(
            plan,
            backup_destination=bdest,
            core=_RunningCoreLifecycle(),
            rpc=rpc3,
            creation_authorization_verifier=lambda a: True,
            readiness_retry_timeout_seconds=10.0,
            readiness_retry_interval_seconds=0.02,
            sleep=lambda _s: None,
        )
        try:
            mgr3.ensure_wallet(auth)
            raise AssertionError("Expected WalletRpcTimeout on backup exhaustion")
        except WalletRpcTimeout:
            assert rpc3.backup_calls == 3

        # A4: Immediate cancellation during wallet retry sleep
        cancel = threading.Event()
        rpc4 = _RpcBackupAlwaysTimeout()
        mgr4 = WindowsWalletLifecycleAdapter(
            plan,
            backup_destination=bdest,
            core=_RunningCoreLifecycle(),
            rpc=rpc4,
            creation_authorization_verifier=lambda a: True,
            readiness_retry_timeout_seconds=10.0,
            readiness_retry_interval_seconds=2.0,  # Long interval to prove immediate interrupt!
        )
        t0 = time.monotonic()
        threading.Timer(0.1, cancel.set).start()
        try:
            mgr4.ensure_wallet(auth, cancellation=cancel)
            raise AssertionError("Expected cancellation WalletError")
        except WalletError as exc:
            assert "cancelled" in str(exc).lower()
            assert (time.monotonic() - t0) < 1.0, "Cancellation was not immediate!"

        print("PART A [SIMULATED] PASS: createwallet reconciliation (no duplicate mutation), backupwallet collision-safe retry, bounded exhaustion & immediate cancellation")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_part_b_simulated_start_mining_auto_sync_and_graceful_shutdown() -> None:
    cfg = build_hybrid_runtime_configuration(
        "testnet",
        program_files_root=r"C:\Program Files",
        program_data_root=r"C:\ProgramData",
    )

    # B1: GuiLifecycleCoordinator Start Mining during synchronizing preserves intent & battery protection
    class _StubController:
        def __init__(self):
            self.synced = False
            self.running = False
            self.start_calls = 0
            self.stop_calls = 0

        def start(self, worker_count=1):
            self.start_calls += 1
            if not self.synced:
                return False
            self.running = True
            return True

        def stop(self):
            self.stop_calls += 1
            self.running = False
            return True

        def status(self):
            return MiningBackendStatus(
                state=MiningBackendState.RUNNING if self.running else MiningBackendState.STOPPED,
                core_ready=True,
                wallet_ready=self.synced,
                synchronized=self.synced,
                payout_address=None,
                hashrate=None,
                uptime_seconds=None,
                worker_count=1 if self.running else 0,
                accepted_blocks=0,
            )

    ctrl = _StubController()
    lc = GuiLifecycleCoordinator(miner_controller=ctrl, on_battery=False)
    r_sync = lc.start_mining()
    assert r_sync["accepted"] is True and r_sync.get("pending_readiness") is True
    assert r_sync["runtime_state"] == "synchronizing"
    assert lc._mining_desired is True and lc._manual_stop_active is False

    # Battery protection still enforced during sync
    lc_bat = GuiLifecycleCoordinator(miner_controller=ctrl, on_battery=True, pause_on_battery=True)
    r_bat = lc_bat.start_mining()
    assert r_bat["accepted"] is False and r_bat["reason"] == "battery_protection_active"

    # B2: GuiMinerService readiness loop transitions automatically from synchronizing -> mining after one Start click,
    #     AND stop_server() shuts down gracefully both during sync and during active mining.
    class _FakeComponent:
        def __init__(self):
            self.server_running = False
            self.started_count = 0
            self.stopped_count = 0

        def start_server(self):
            self.server_running = True
            self.started_count += 1
            return True

        def stop_server(self):
            self.server_running = False
            self.stopped_count += 1
            return True

        def readiness_probe(self):
            return self.server_running

        def cleanup_recovery_probe(self):
            return not self.server_running

    class _SyncingBroker:
        def __init__(self, polls_until_ready: int):
            self._polls = 0
            self._target = polls_until_ready

        def status(self, deadline=None):
            self._polls += 1
            ready = self._polls >= self._target
            return HybridBrokerStatus(
                installation_id=cfg.installation_id,
                network="testnet",
                genesis=GENESIS_HASH,
                core_ready=True,
                wallet_ready=ready,
                synchronized=ready,
                payout_ready=ready,
                payout_address="tvqrn1qautosync00000000000000000000000000" if ready else None,
                observed_at=time.time(),
            )

    # Test auto-transition from sync -> mining
    comp = _FakeComponent()
    session = SimpleNamespace(total_attempts=0, history=())
    broker = _SyncingBroker(polls_until_ready=3)
    svc = GuiMinerService(
        None,
        None,
        broker,
        configuration=cfg,
        session_composer=lambda _c, _cb: (comp, SimpleNamespace(session=session, telemetry_call=None)),
        readiness_poll_interval_seconds=0.05,
    )
    svc.lifecycle = GuiLifecycleCoordinator(miner_controller=svc.controller, on_battery=False)
    # Simulate user clicking Start Mining once while synchronizing
    svc._ensure_readiness_loop_running()
    click_res = svc.lifecycle.start_mining()
    assert click_res["accepted"] is True and click_res.get("pending_readiness") is True

    # Wait up to 3s for automatic sync -> compose -> start mining transition (no restart, no second click!)
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline and not comp.server_running:
        time.sleep(0.05)
    assert comp.server_running is True, "Miner did not automatically start after sync!"
    assert svc.lifecycle.current_runtime_state() == "mining"

    # Graceful shutdown during active mining
    t_stop = time.monotonic()
    assert svc.stop_server() is True
    assert comp.server_running is False and comp.stopped_count >= 1
    assert (time.monotonic() - t_stop) < 2.0

    # Graceful shutdown DURING prolonged synchronization (never reaches ready)
    broker_slow = _SyncingBroker(polls_until_ready=999999)
    svc_slow = GuiMinerService(
        None,
        None,
        broker_slow,
        configuration=cfg,
        readiness_poll_interval_seconds=0.05,
    )
    svc_slow.lifecycle = GuiLifecycleCoordinator(miner_controller=svc_slow.controller, on_battery=False)
    svc_slow._ensure_readiness_loop_running()
    time.sleep(0.12)
    t_stop2 = time.monotonic()
    assert svc_slow.stop_server() is True
    assert (time.monotonic() - t_stop2) < 2.0

    # B3 (Finding 3): Concurrent Start/Stop and readiness-thread cancellation races
    # 3a. Manual stop_mining() racing right as _readiness_loop completes -> automatic=True MUST NOT override manual stop!
    comp_race = _FakeComponent()
    compose_entered = threading.Event()
    compose_release = threading.Event()
    def _gated_composer(_c, _cb):
        compose_entered.set()
        compose_release.wait(2.0)
        return comp_race, SimpleNamespace(session=session, telemetry_call=None)

    svc_race = GuiMinerService(
        None, None, _SyncingBroker(polls_until_ready=1),
        configuration=cfg,
        session_composer=_gated_composer,
        readiness_poll_interval_seconds=0.02,
    )
    svc_race.lifecycle = GuiLifecycleCoordinator(miner_controller=svc_race.controller, on_battery=False)
    svc_race._ensure_readiness_loop_running()
    assert compose_entered.wait(2.0)
    # User clicks Stop while readiness loop is inside composition
    stop_res = svc_race.lifecycle.stop_mining()
    assert stop_res["accepted"] is True
    compose_release.set()
    for t in list(svc_race.threads):
        t.join(2.0)
    assert comp_race.server_running is False, "Readiness auto-start overrode concurrent manual Stop!"
    assert svc_race.stop_server() is True

    # 3b. Concurrent Start/Stop storm + stop_server() cancellation race
    comp_storm = _FakeComponent()
    svc_storm = GuiMinerService(
        None, None, _SyncingBroker(polls_until_ready=2),
        configuration=cfg,
        session_composer=lambda _c, _cb: (comp_storm, SimpleNamespace(session=session, telemetry_call=None)),
        readiness_poll_interval_seconds=0.01,
    )
    svc_storm.lifecycle = GuiLifecycleCoordinator(miner_controller=svc_storm.controller, on_battery=False)
    svc_storm._ensure_readiness_loop_running()
    errors = []
    def _hammer(op):
        try:
            for _ in range(15):
                if op == "start":
                    svc_storm.lifecycle.start_mining()
                else:
                    svc_storm.lifecycle.stop_mining()
                time.sleep(0.005)
        except Exception as exc:
            errors.append(exc)
    t1 = threading.Thread(target=_hammer, args=("start",))
    t2 = threading.Thread(target=_hammer, args=("stop",))
    t1.start(); t2.start()
    time.sleep(0.04)
    stopped_ok = svc_storm.stop_server()
    t1.join(2.0); t2.join(2.0)
    assert not errors, f"Concurrent Start/Stop raised errors: {errors}"
    assert stopped_ok is True
    assert comp_storm.server_running is False, "Worker still running after stop_server() race!"

    print("PART B [SIMULATED] PASS: one-click Start Mining auto-sync transition, battery protection, concurrent Start/Stop & cancellation races & graceful shutdown")


def test_part_c_hybrid_shutdown_rpc_policy_and_negatives() -> None:
    cfg = build_hybrid_runtime_configuration(
        "testnet",
        program_files_root=r"C:\Program Files",
        program_data_root=r"C:\ProgramData",
    )

    def _make_conf(
        *,
        core_methods=CORE_OWNER_BITCOIND_RPC_WHITELIST,
        miner_methods=MINER_RPC_METHODS,
        chain=cfg.network.chain_id,
        whitelist_default="1",
        auth_lines=None,
    ) -> bytes:
        if auth_lines is None:
            auth_lines = [
                f"rpcauth={_rpcauth(cfg.core_rpc_identity, 'corepass123')}",
                f"rpcauth={_rpcauth(cfg.miner_rpc_identity, 'minerpass123')}",
            ]
        lines = [
            "server=1",
            f"chain={chain}",
            "[vaqyron-testnet]",
            "rpcbind=127.0.0.1",
            "rpcallowip=127.0.0.1",
            f"rpcport={cfg.rpc_port}",
            f"port={cfg.p2p_port}",
            f'walletdir={cfg.resources["wallet_root"]}',
            f'debuglogfile={cfg.resources["core_logs"] / "debug.log"}',
            f"rpcwhitelistdefault={whitelist_default}",
            f"rpcwhitelist={cfg.core_rpc_identity}:{','.join(sorted(core_methods))}",
            f"rpcwhitelist={cfg.miner_rpc_identity}:{','.join(sorted(miner_methods))}",
            *auth_lines,
        ]
        return ("\n".join(lines) + "\n").encode("ascii")

    # C1: Canonical CoreOwner whitelist (including CORE_CUSTODY_RPC_METHODS) PASSES
    core_auth = _parse_core_rpc_configuration(cfg, _make_conf())
    assert core_auth.startswith(f"rpcauth={cfg.core_rpc_identity}:")

    # C2-C5: Negative security tests MUST reject
    negatives = [
        ("unauthorized Core RPC method (dumpprivkey)", _make_conf(core_methods=CORE_OWNER_BITCOIND_RPC_WHITELIST | {"dumpprivkey"})),
        ("Miner escalated with createwallet", _make_conf(miner_methods=MINER_RPC_METHODS | {"createwallet"})),
        ("MAINNET chain", _make_conf(chain="main")),
        ("rpcwhitelistdefault=0", _make_conf(whitelist_default="0")),
        ("missing miner rpcauth", _make_conf(auth_lines=[f"rpcauth={_rpcauth(cfg.core_rpc_identity, 'corepass123')}"])),
    ]
    for label, conf_bytes in negatives:
        try:
            _parse_core_rpc_configuration(cfg, conf_bytes)
            raise AssertionError(f"Negative security check FAILED to reject: {label}")
        except (ValueError, HybridShutdownError):
            pass

    print("PART C [SIMULATED + NEGATIVE SECURITY] PASS: hybrid_shutdown canonical CoreOwner whitelist accepted; unauthorized RPC, Miner escalation, MAINNET & malformed auth rejected")


def test_part_d_native_bitcoind_fresh_wallet_backup_stop_and_restart() -> None:
    assert BITCOIND.is_file(), f"Missing native {BITCOIND}"
    tmp = Path(tempfile.mkdtemp(prefix="gui09f_native_"))
    proc = None
    try:
        port = _free_port()
        user = "vaqyron-core-owner"
        pw = secrets.token_hex(16)
        wdir = tmp / "wallets"
        bdir = tmp / "backups"
        wdir.mkdir()
        bdir.mkdir()
        conf = tmp / "vaqyron.conf"
        conf.write_text(
            "\n".join([
                "server=1",
                "chain=vaqyron-testnet",
                "[vaqyron-testnet]",
                "rpcbind=127.0.0.1",
                "rpcallowip=127.0.0.1",
                f"rpcport={port}",
                f"walletdir={wdir}",
                f"rpcauth={_rpcauth(user, pw)}",
                "rpcwhitelistdefault=1",
                f"rpcwhitelist={user}:{','.join(sorted(CORE_OWNER_BITCOIND_RPC_WHITELIST))}",
                "listen=0",
                "connect=0",
                "dnsseed=0",
                "discover=0",
            ]) + "\n",
            encoding="ascii",
        )
        auth_hdr = "Basic " + base64.b64encode(f"{user}:{pw}".encode("ascii")).decode("ascii")

        def _raw_rpc(method: str, params=None, wallet: str | None = None):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
            try:
                path = f"/wallet/{wallet}" if wallet else "/"
                body = json.dumps({"jsonrpc": "1.0", "id": "gui09f", "method": method, "params": params or []}).encode()
                conn.request("POST", path, body=body, headers={"Authorization": auth_hdr, "Content-Type": "text/plain"})
                resp = conn.getresponse()
                data = json.loads(resp.read().decode("utf-8"))
                if data.get("error"):
                    raise RuntimeError(f"RPC {method} error: {data['error']}")
                return data["result"]
            finally:
                conn.close()

        class _NativeTransport:
            def call(self, method, params=None, *, wallet=None, timeout_seconds=None, deadline=None, clock=None):
                wname = wallet if isinstance(wallet, str) else ("vaqyron-testnet-miner" if wallet else None)
                res = _raw_rpc(method, params, wallet=wname)
                if method == "backupwallet" and res is None and params:
                    return params[0]
                return res

        def _start_core() -> subprocess.Popen:
            p = subprocess.Popen(
                [str(BITCOIND), f"-datadir={tmp}", f"-conf={conf}"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            dl = time.monotonic() + 20.0
            while time.monotonic() < dl:
                try:
                    info = _raw_rpc("getblockchaininfo")
                    if info.get("chain") == "vaqyron-testnet":
                        return p
                except Exception:
                    time.sleep(0.2)
            raise RuntimeError("Native bitcoind.exe failed to start")

        # 1. Fresh empty-chain startup -> createwallet + getnewaddress + backupwallet + verify_payout_ownership
        proc = _start_core()
        plan = WalletPlan(
            wallet_name="vaqyron-testnet-miner",
            payout_address="",
            backup_required=True,
        )
        auth = WalletCreationAuthorization(wallet_name="vaqyron-testnet-miner", authorization_id="native-09f")
        adapter = WindowsWalletRpcAdapter(transport=_NativeTransport(), wallet_name="vaqyron-testnet-miner")
        mgr = WindowsWalletLifecycleAdapter(
            plan,
            backup_destination=str(bdir / "wallet-backup.dat"),
            core=_RunningCoreLifecycle(lambda: proc.pid),
            rpc=adapter,
            creation_authorization_verifier=lambda a: True,
        )
        res_fresh = mgr.ensure_wallet(auth)
        assert res_fresh.payout_verified is True
        assert res_fresh.payout_address.startswith("tvqrn1")
        assert res_fresh.backup is not None and res_fresh.backup.verified is True and res_fresh.backup.size_bytes > 0

        # 2. Graceful stop of native bitcoind.exe -> exit code 0
        _raw_rpc("stop")
        rc_stop = proc.wait(timeout=20)
        assert rc_stop == 0, f"Native bitcoind.exe stop exit={rc_stop}"
        proc = None

        # 3. Existing-wallet restart -> loads existing wallet without re-creating, preserves payout address!
        proc = _start_core()
        plan_restart = WalletPlan(
            wallet_name="vaqyron-testnet-miner",
            payout_address=res_fresh.payout_address,
            backup_required=False,
        )
        mgr_restart = WindowsWalletLifecycleAdapter(
            plan_restart,
            backup_destination=str(bdir / "wallet-backup.dat"),
            core=_RunningCoreLifecycle(lambda: proc.pid),
            rpc=adapter,
            creation_authorization_verifier=lambda a: False,  # Proves createwallet is NOT called on existing wallet!
        )
        res_restart = mgr_restart.ensure_wallet(None)
        assert res_restart.payout_verified is True
        assert res_restart.payout_address == res_fresh.payout_address

        _raw_rpc("stop")
        rc_stop2 = proc.wait(timeout=20)
        assert rc_stop2 == 0
        proc = None

        print(f"PART D [NATIVE bitcoind.exe] PASS: fresh empty-chain createwallet + backupwallet ({res_fresh.backup.size_bytes}B), graceful stop (exit=0), existing-wallet restart & payout preserved")
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    test_part_a_simulated_wallet_retry_reconciliation_and_cancel()
    test_part_b_simulated_start_mining_auto_sync_and_graceful_shutdown()
    test_part_c_hybrid_shutdown_rpc_policy_and_negatives()
    test_part_d_native_bitcoind_fresh_wallet_backup_stop_and_restart()
    print("GUI09F_ALL_BLOCKERS=ALL_PASS")
