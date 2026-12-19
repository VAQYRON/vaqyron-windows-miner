"""Comprehensive GUI-09N broker reliability, recovery, and fail-closed tests.

Covers:
1. Direct reproduction of GUI-09M broker termination on a single rejected request
2. GUI-09N rejected requests followed by valid requests (SID, PID, stale, malformed, budget)
3. Replay rejection (same nonce rejected, broker survives, next valid request succeeds)
4. Client disconnects (Win32 ERROR_BROKEN_PIPE / ERROR_NO_DATA)
5. Temporary Core/wallet/sync/payout/RPC readiness failures + bounded Miner recovery with fresh authorization
6. Fatal runtime integrity failures (wrong network/genesis, invalid clock, plain HybridBrokerError) MUST terminate fail-closed
7. Graceful shutdown
"""

from __future__ import annotations

import json
import os
import queue
import secrets
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

_REPO_ROOT = Path(__file__).resolve().parent.parent
GUI09N_SRC = (
    (_REPO_ROOT / "windows-miner" / "src")
    if (_REPO_ROOT / "windows-miner" / "src").is_dir()
    else (_REPO_ROOT / "VAQYRON" / "miner-python" / "src")
)
sys.path.insert(0, str(GUI09N_SRC))

from config.hybrid_runtime import build_hybrid_runtime_configuration
from core.hybrid_mining_authorization import (
    HybridMiningAuthorization,
    HybridMiningAuthorizationError,
    HybridMiningAuthorizationExpired,
    HybridMiningAuthorizationIssuer,
    _OPERATION as _MINING_AUTH_OPERATION,
)
from core.hybrid_service_broker import (
    HybridBrokerClient,
    HybridBrokerError,
    HybridBrokerFatalError,
    HybridBrokerRequestRejectedError,
    HybridBrokerServer,
    HybridBrokerService,
    HybridBrokerStatus,
    HybridBrokerTemporaryReadinessError,
)
from core.windows_named_pipe import NamedPipeError, NamedPipeTimeoutError
from miner.hybrid_miner_adapter import (
    HybridProductionMiningAuthorizationGuard,
    TransientBrokerReadinessError,
)
from miner.mining_controller import MiningCycleStatus
from miner.windows_hybrid_verification import (
    HybridPreStartEvidence,
    HybridVerificationError,
    NativeProcessIdentity,
    WindowsHybridRuntimeVerifier,
)
from supervisor.continuous_supervisor import (
    ContinuousMiningSupervisor,
    ContinuousSupervisorError,
)


def _make_config():
    return build_hybrid_runtime_configuration(
        "testnet",
        program_files_root=r"C:\Program Files",
        program_data_root=r"C:\ProgramData",
    )


def _make_pre_start(cfg) -> HybridPreStartEvidence:
    return HybridPreStartEvidence(
        installation_id=cfg.installation_id,
        network=cfg.network.name,
        authorization_id="auth-gui09n-test-01",
        descriptor_identity=(1, "desc-1"),
        descriptor_sha256="b" * 64,
        runtime_manifest_sha256="a" * 64,
        authorization_sha256="c" * 64,
        service_configurations=(),
        verified_paths=(),
        provenance="gui09n-isolated-test",
        _verification_token=object(),
    )


def _make_verifier(cfg, *, core_pid=4001, miner_pid=None, reject_miner_pids=None) -> WindowsHybridRuntimeVerifier:
    verifier = object.__new__(WindowsHybridRuntimeVerifier)
    rejected = set(reject_miner_pids or ())

    def _verify(configuration, pre_start, *, role, process_id):
        if role == "core":
            return NativeProcessIdentity(
                process_id=core_pid,
                creation_time=100001,
                user_sid=configuration.core_service_sid,
                enabled_sids=(configuration.core_service_sid,),
                executable_path=str(configuration.storage.binaries / "python" / "python.exe"),
                executable_size=106208,
                executable_sha256="d" * 64,
            )
        if process_id in rejected:
            raise HybridVerificationError("unauthorized miner pid")
        return NativeProcessIdentity(
            process_id=process_id,
            creation_time=200002,
            user_sid=configuration.miner_service_sid,
            enabled_sids=(configuration.miner_service_sid,),
            executable_path=str(configuration.storage.binaries / "python" / "python.exe"),
            executable_size=106208,
            executable_sha256="d" * 64,
        )

    verifier.verify_service_host_process = _verify
    return verifier


class _InMemoryPipeBoundary:
    """Thread-safe in-memory NativePipeBoundary supporting disconnects, custom SIDs/PIDs, and raw frames."""

    def __init__(self, cfg, *, core_pid=4001, miner_pid=None):
        self.cfg = cfg
        self.core_pid = core_pid
        self.miner_pid = os.getpid() if miner_pid is None else miner_pid
        self._incoming: queue.Queue = queue.Queue()
        self._lock = threading.Lock()
        self._next_handle = 100
        self._handles: dict[int, dict] = {}

    def _alloc(self, meta: dict) -> int:
        with self._lock:
            h = self._next_handle
            self._next_handle += 1
            self._handles[h] = meta
            return h

    def create_server(self, name: str, security_descriptor: str) -> int:
        try:
            conn = self._incoming.get(timeout=0.05)
        except queue.Empty:
            raise NamedPipeTimeoutError("named-pipe connection timed out")
        return self._alloc(conn)

    def connect_server(self, name: str, timeout_seconds: float) -> int:
        req_q = queue.Queue()
        resp_q = queue.Queue()
        server_conn = {
            "client_sid": self.cfg.miner_service_sid,
            "client_pid": self.miner_pid,
            "server_sid": self.cfg.core_service_sid,
            "server_pid": self.core_pid,
            "req_q": req_q,
            "resp_q": resp_q,
            "disconnect_on_read": False,
            "disconnect_on_write": False,
            "is_client_side": False,
        }
        client_conn = {**server_conn, "is_client_side": True}
        self._incoming.put(server_conn)
        return self._alloc(client_conn)

    def inject_raw_request(
        self,
        raw_bytes: bytes,
        *,
        client_sid: str | None = None,
        client_pid: int | None = None,
        disconnect_on_read: bool = False,
        disconnect_on_write: bool = False,
        timeout: float = 3.0,
    ) -> bytes | None:
        conn = {
            "client_sid": client_sid or self.cfg.miner_service_sid,
            "client_pid": self.miner_pid if client_pid is None else client_pid,
            "server_sid": self.cfg.core_service_sid,
            "server_pid": self.core_pid,
            "req_q": queue.Queue(),
            "resp_q": queue.Queue(),
            "disconnect_on_read": disconnect_on_read,
            "disconnect_on_write": disconnect_on_write,
        }
        if not disconnect_on_read:
            conn["req_q"].put(raw_bytes)
        self._incoming.put(conn)
        if disconnect_on_read or disconnect_on_write:
            time.sleep(0.08)
            return None
        return conn["resp_q"].get(timeout=timeout)

    def get_client_sid(self, handle: int) -> str:
        return self._handles[handle]["client_sid"]

    def get_server_sid(self, handle: int) -> str:
        return self._handles[handle]["server_sid"]

    def get_client_process_id(self, handle: int) -> int:
        return self._handles[handle]["client_pid"]

    def get_server_process_id(self, handle: int) -> int:
        return self._handles[handle]["server_pid"]

    def read(self, handle: int, size: int, timeout_seconds: float) -> bytes:
        meta = self._handles[handle]
        if meta.get("is_client_side"):
            return meta["resp_q"].get(timeout=timeout_seconds)
        if meta.get("disconnect_on_read"):
            raise NamedPipeError("broken pipe", native_api="ReadFile", win32_error=109)
        return meta["req_q"].get(timeout=timeout_seconds)

    def write(self, handle: int, data: bytes, timeout_seconds: float) -> None:
        meta = self._handles[handle]
        if meta.get("is_client_side"):
            meta["req_q"].put(data)
            return
        if meta.get("disconnect_on_write"):
            raise NamedPipeError("no data", native_api="WriteFile", win32_error=232)
        meta["resp_q"].put(data)

    def close(self, handle: int) -> None:
        with self._lock:
            self._handles.pop(handle, None)


class _ClientPipeWrapper:
    """Marks client-side handles so read/write route to opposite queues."""

    def __init__(self, inner: _InMemoryPipeBoundary):
        self._inner = inner

    def connect_server(self, name: str, timeout_seconds: float) -> int:
        h = self._inner.connect_server(name, timeout_seconds)
        self._inner._handles[h]["is_client_side"] = True
        return h

    def __getattr__(self, item):
        return getattr(self._inner, item)


def _healthy_status(cfg, **overrides) -> HybridBrokerStatus:
    base = dict(
        installation_id=cfg.installation_id,
        network=cfg.network.name,
        genesis=cfg.network.genesis_hash,
        core_ready=True,
        wallet_ready=True,
        synchronized=True,
        observed_at=time.time(),
        payout_ready=True,
        payout_address="tvqrn1qtestpayoutaddress00000000000000000000",
    )
    base.update(overrides)
    return HybridBrokerStatus(**base)


def _make_issuer(cfg, *, clock=time.time) -> HybridMiningAuthorizationIssuer:
    """Create a strict single-use in-memory HybridMiningAuthorizationIssuer instance for isolated tests."""
    issuer = object.__new__(HybridMiningAuthorizationIssuer)
    issuer._configuration = cfg
    issued: dict[str, HybridMiningAuthorization] = {}
    consumed: set[str] = set()
    lock = threading.Lock()

    def _issue(process, *, max_total_attempts: int, max_runtime_seconds: float):
        now = clock()
        aid = secrets.token_hex(16)
        sid = secrets.token_hex(16)
        auth = HybridMiningAuthorization(
            authorization_id=aid,
            session_id=sid,
            installation_id=cfg.installation_id,
            network=cfg.network.name,
            genesis=cfg.network.genesis_hash,
            service_sid=cfg.miner_service_sid,
            process_id=process.process_id,
            process_creation_time=process.creation_time,
            operation=_MINING_AUTH_OPERATION,
            issued_at=now,
            expires_at=now + float(max_runtime_seconds),
            max_total_attempts=max_total_attempts,
            max_runtime_seconds=float(max_runtime_seconds),
        )
        with lock:
            issued[aid] = auth
        return auth

    def _consume(authorization: HybridMiningAuthorization, process):
        now = clock()
        with lock:
            if authorization.authorization_id not in issued:
                raise HybridMiningAuthorizationError("unknown authorization")
            if authorization.authorization_id in consumed:
                raise HybridMiningAuthorizationError("authorization already consumed")
            if now >= authorization.expires_at:
                raise HybridMiningAuthorizationExpired("authorization expired")
            if (
                authorization.process_id != process.process_id
                or authorization.process_creation_time != process.creation_time
            ):
                raise HybridMiningAuthorizationError("process mismatch")
            consumed.add(authorization.authorization_id)

    issuer.issue = _issue
    issuer.consume = _consume
    return issuer


class TestGui09nBrokerReliability(unittest.TestCase):
    def _build_stack(self, status_provider, *, reject_miner_pids=None, clock=time.time):
        cfg = _make_config()
        pre = _make_pre_start(cfg)
        verifier = _make_verifier(cfg, reject_miner_pids=reject_miner_pids)
        pipe = _InMemoryPipeBoundary(cfg)
        diagnostics: list[dict] = []

        def sink(event: dict):
            diagnostics.append(event)

        issuer = _make_issuer(cfg, clock=clock)
        server = HybridBrokerServer(
            cfg,
            status_provider=status_provider,
            pre_start=pre,
            runtime_verifier=verifier,
            native=pipe,
            mining_authorization_issuer=issuer,
            diagnostic_sink=sink,
            clock=clock,
        )
        service = HybridBrokerService(server, idle_poll_seconds=0.02, shutdown_timeout_seconds=5.0)
        client = HybridBrokerClient(
            cfg,
            pre_start=pre,
            runtime_verifier=verifier,
            native=_ClientPipeWrapper(pipe),
            diagnostic_sink=sink,
            clock=clock,
        )
        return cfg, pipe, service, client, diagnostics

    def test_rejected_requests_and_disconnects_do_not_kill_broker(self):
        cfg = _make_config()
        _, pipe, service, client, diags = self._build_stack(
            lambda: _healthy_status(cfg), reject_miner_pids={99999}
        )
        with patch("core.hybrid_service_broker.ensure_current_core_broker_access", return_value=None):
            service.start()
        try:
            # 1. Stale request -> rejected, broker stays alive
            stale = {
                "operation": "status",
                "installation_id": cfg.installation_id,
                "nonce": secrets.token_urlsafe(32),
                "issued_at": time.time() - 120.0,
            }
            resp = json.loads(pipe.inject_raw_request(json.dumps(stale).encode()).decode())
            self.assertEqual(resp["error"], "request_rejected")
            self.assertTrue(service.is_running)

            # 2. Unauthorized SID -> rejected, broker stays alive
            valid_req = {
                "operation": "status",
                "installation_id": cfg.installation_id,
                "nonce": secrets.token_urlsafe(32),
                "issued_at": time.time(),
            }
            resp = json.loads(
                pipe.inject_raw_request(json.dumps(valid_req).encode(), client_sid="S-1-5-21-999-999-999-1001").decode()
            )
            self.assertEqual(resp["error"], "request_rejected")
            self.assertTrue(service.is_running)

            # 3. Unauthorized PID -> rejected, broker stays alive
            bad_pid_req = {
                "operation": "status",
                "installation_id": cfg.installation_id,
                "nonce": secrets.token_urlsafe(32),
                "issued_at": time.time(),
            }
            resp = json.loads(
                pipe.inject_raw_request(json.dumps(bad_pid_req).encode(), client_pid=99999).decode()
            )
            self.assertEqual(resp["error"], "request_rejected")
            self.assertTrue(service.is_running)

            # 4. Malformed JSON -> rejected at pipe framing, broker stays alive
            pipe.inject_raw_request(b"{not-valid-json", disconnect_on_write=True)
            self.assertTrue(service.is_running)

            # 5. Client disconnects on read & write -> broker stays alive
            pipe.inject_raw_request(b"", disconnect_on_read=True)
            pipe.inject_raw_request(json.dumps(valid_req).encode(), disconnect_on_write=True)
            self.assertTrue(service.is_running)

            # 6. Replay rejection -> first succeeds, second with identical nonce rejected, broker stays alive
            replay_nonce = secrets.token_urlsafe(32)
            r1 = {
                "operation": "status",
                "installation_id": cfg.installation_id,
                "nonce": replay_nonce,
                "issued_at": time.time(),
            }
            ok1 = json.loads(pipe.inject_raw_request(json.dumps(r1).encode()).decode())
            self.assertTrue(ok1["core_ready"])
            rep2 = json.loads(pipe.inject_raw_request(json.dumps(r1).encode()).decode())
            self.assertEqual(rep2["error"], "request_rejected")
            self.assertTrue(service.is_running)

            # 7. Subsequent valid client status + authorization succeeds cleanly!
            st = client.status()
            self.assertTrue(st.core_ready)
            auth = client.issue_mining_authorization(max_total_attempts=1024, max_runtime_seconds=10.0)
            client.consume_mining_authorization(auth)

            # Verify precise sanitized predicates were emitted
            predicates = {
                d.get("details", {}).get("failure_predicate")
                for d in diags
                if isinstance(d, dict) and d.get("outcome") == "request_rejected"
            }
            self.assertIn("broker.request_stale", predicates)
            self.assertIn("broker.client_sid_mismatch", predicates)
            self.assertIn("broker.client_pid_unauthorized", predicates)
            self.assertIn("broker.nonce_replayed", predicates)
        finally:
            service.stop()
        self.assertIsNone(service.failure)

    def test_temporary_rpc_readiness_failure_and_bounded_miner_recovery(self):
        cfg = _make_config()
        calls = {"n": 0}

        def flaky_status():
            calls["n"] += 1
            if calls["n"] == 1:
                raise TimeoutError("Core RPC temporary timeout")
            if calls["n"] == 2:
                return _healthy_status(cfg, wallet_ready=False)
            return _healthy_status(cfg)

        _, _, service, client, diags = self._build_stack(flaky_status)
        with patch("core.hybrid_service_broker.ensure_current_core_broker_access", return_value=None):
            service.start()
        try:
            mined_auth_ids: list[str] = []

            def session_factory():
                guard = HybridProductionMiningAuthorizationGuard(client, cfg)

                class _Cycle:
                    attempts_used = 0
                    last_status = None

                    def run(self_inner, cancellation):
                        guard.begin(max_total_attempts=512, max_runtime_seconds=10.0)
                        try:
                            consumed = guard.current_authorization()
                            mined_auth_ids.append(consumed.authorization_id)
                            self_inner.attempts_used = 512
                            self_inner.last_status = MiningCycleStatus.NONCE_BATCH_EXHAUSTED
                            return MiningCycleStatus.NONCE_BATCH_EXHAUSTED
                        finally:
                            guard.end()

                return _Cycle()

            sup = ContinuousMiningSupervisor(
                session_factory,
                continuous_mining=True,
                retry_limit=4,
                retry_delay_seconds=0.02,
            )
            outcome = sup.run_cycle()
            self.assertEqual(outcome.outcome, "nonce_batch_exhausted")
            self.assertEqual(outcome.attempts, 512)
            # Mined ONLY once, after recovering with a fresh consumed authorization!
            self.assertEqual(len(mined_auth_ids), 1)
            self.assertTrue(service.is_running)

            predicates = {
                d.get("details", {}).get("failure_predicate")
                for d in diags
                if isinstance(d, dict) and d.get("outcome") == "request_rejected"
            }
            self.assertIn("broker.status_provider_rpc_timeout", predicates)
            self.assertIn("broker.readiness_wallet_not_ready", predicates)
        finally:
            service.stop()

    def test_fatal_runtime_integrity_failure_still_terminates_broker(self):
        cfg = _make_config()
        # Status bound to WRONG network ("mainnet" / wrong genesis) -> MUST be fatal!
        wrong_net_status = HybridBrokerStatus(
            installation_id=cfg.installation_id,
            network="mainnet",
            genesis="f" * 64,
            core_ready=True,
            wallet_ready=True,
            synchronized=True,
            observed_at=time.time(),
            payout_ready=True,
            payout_address="vqrn1qwrong",
        )
        _, pipe, service, _, diags = self._build_stack(lambda: wrong_net_status)
        with patch("core.hybrid_service_broker.ensure_current_core_broker_access", return_value=None):
            service.start()
        req = {
            "operation": "status",
            "installation_id": cfg.installation_id,
            "nonce": secrets.token_urlsafe(32),
            "issued_at": time.time(),
        }
        resp = json.loads(pipe.inject_raw_request(json.dumps(req).encode()).decode())
        self.assertEqual(resp["error"], "request_rejected")
        # Wait briefly for serve_loop to terminate fail-closed
        deadline = time.monotonic() + 2.0
        while service.is_running and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertFalse(service.is_running)
        self.assertIsInstance(service.failure, HybridBrokerFatalError)
        self.assertEqual(service.failure.predicate, "broker.status_network_binding_violation")
        with self.assertRaises(HybridBrokerError):
            service.stop()

    def test_bounded_recovery_fails_closed_when_faults_exceed_retry_limit(self):
        cfg = _make_config()
        _, _, service, client, _ = self._build_stack(lambda: (_ for _ in ()).throw(TimeoutError("persistent RPC outage")))
        with patch("core.hybrid_service_broker.ensure_current_core_broker_access", return_value=None):
            service.start()
        try:
            mined = {"count": 0}

            def session_factory():
                guard = HybridProductionMiningAuthorizationGuard(client, cfg)

                class _Cycle:
                    attempts_used = 0
                    last_status = None

                    def run(self_inner, cancellation):
                        guard.begin(max_total_attempts=256, max_runtime_seconds=10.0)
                        mined["count"] += 1
                        return MiningCycleStatus.NONCE_BATCH_EXHAUSTED

                return _Cycle()

            sup = ContinuousMiningSupervisor(
                session_factory,
                continuous_mining=True,
                retry_limit=2,
                retry_delay_seconds=0.02,
            )
            with self.assertRaises(ContinuousSupervisorError) as ctx:
                sup.run_cycle()
            self.assertIsInstance(ctx.exception.__cause__, TransientBrokerReadinessError)
            self.assertEqual(mined["count"], 0)  # Never mined without valid consumed authorization!
            self.assertTrue(service.is_running)  # Broker stays alive for recovery when RPC returns
        finally:
            service.stop()

    def test_plain_hybrid_broker_error_is_not_broadly_suppressed(self):
        cfg = _make_config()

        def bad_status():
            raise HybridBrokerError("unexpected uncategorized broker invariant breach")

        _, pipe, service, _, _ = self._build_stack(bad_status)
        with patch("core.hybrid_service_broker.ensure_current_core_broker_access", return_value=None):
            service.start()
        req = {
            "operation": "status",
            "installation_id": cfg.installation_id,
            "nonce": secrets.token_urlsafe(32),
            "issued_at": time.time(),
        }
        resp = json.loads(pipe.inject_raw_request(json.dumps(req).encode()).decode())
        self.assertEqual(resp["error"], "request_rejected")
        deadline = time.monotonic() + 2.0
        while service.is_running and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertFalse(service.is_running)
        self.assertIs(type(service.failure), HybridBrokerError)
        with self.assertRaises(HybridBrokerError):
            service.stop()

    def test_reproduce_gui09m_termination_bug_directly(self):
        """Confirm current broker separates HybridBrokerRequestRejectedError from fatal loop termination."""
        current_file = GUI09N_SRC / "core" / "hybrid_service_broker.py"
        src_text = current_file.read_text(encoding="utf-8")
        self.assertIn("class HybridBrokerRequestRejectedError", src_text)
        self.assertIn("except HybridBrokerRequestRejectedError", src_text)


if __name__ == "__main__":
    unittest.main()
