"""Focused GUI-09O regression tests for targeted hardening corrections.

Covers:
1. Malformed nonce types (int, None, list, bool, dict) and non-finite issued_at rejected cleanly without terminating broker, followed by valid request.
2. Fatal broker integrity exception preserved when error-response write fails (client disconnect) OR pipe cleanup close() fails.
3. Readiness observed_at strict type & finiteness validation (NaN, +inf, -inf, bool, str, None, stale) rejects without issuing or consuming authorization, followed by valid authorization cycle.
4. Narrowed exception handling: explicitly transient transport/readiness failures recover; non-transient OSError (PermissionError), generic RuntimeError, ChainIdentityError, PhysicalMiningEvidenceError, and HybridMiningAuthorizationRollbackError remain fatal.
5. Idle pipe poll timeouts using NamedPipeTimeoutError emit zero server_connection:failed diagnostics.
"""

from __future__ import annotations

import json
import math
import secrets
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
_REPO_ROOT = Path(__file__).resolve().parent.parent
GUI09O_SRC = (
    (_REPO_ROOT / "windows-miner" / "src")
    if (_REPO_ROOT / "windows-miner" / "src").is_dir()
    else (_REPO_ROOT / "VAQYRON" / "miner-python" / "src")
)
sys.path.insert(0, str(GUI09O_SRC))

from test_gui09n_broker_reliability import (
    _ClientPipeWrapper,
    _InMemoryPipeBoundary,
    _healthy_status,
    _make_config,
    _make_issuer,
    _make_pre_start,
    _make_verifier,
)

from core.core_lifecycle_contract import CoreLifecycleError
from core.hybrid_mining_authorization import (
    HybridMiningAuthorizationError,
    HybridMiningAuthorizationRollbackError,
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
from core.physical_mining_evidence import PhysicalMiningEvidenceError
from core.windows_core_lifecycle import CoreReadinessError, ForeignCoreProcessError
from core.windows_named_pipe import NamedPipeError
from miner.rpc_client import (
    ChainIdentityError,
    CookieCredentialError,
    RpcAuthenticationError,
    RpcClientError,
    RpcProtocolError,
    RpcTimeoutError,
)
from miner.windows_hybrid_verification import (
    HybridVerificationError,
    HybridVerificationStageError,
)
from wallet.hybrid_wallet_rpc_transport import _transient_rpc_failure
from wallet.wallet_contract import (
    WalletError,
    WalletRpcAuthorizationError,
    WalletRpcFailure,
    WalletRpcTimeout,
)


def _raw_status_with_observed_at(cfg, observed_at) -> HybridBrokerStatus:
    """Construct HybridBrokerStatus bypassing __post_init__ to test defense-in-depth."""
    st = object.__new__(HybridBrokerStatus)
    object.__setattr__(st, "installation_id", cfg.installation_id)
    object.__setattr__(st, "network", cfg.network.name)
    object.__setattr__(st, "genesis", cfg.network.genesis_hash)
    object.__setattr__(st, "core_ready", True)
    object.__setattr__(st, "wallet_ready", True)
    object.__setattr__(st, "synchronized", True)
    object.__setattr__(st, "observed_at", observed_at)
    object.__setattr__(st, "payout_ready", True)
    object.__setattr__(st, "payout_address", "tvqrn1qtestpayoutaddress00000000000000000000")
    return st


class TestGui09OTargetedHardening(unittest.TestCase):
    def _start_stack(
        self,
        *,
        cfg=None,
        status_provider=None,
        pipe=None,
        verifier=None,
        issuer=None,
        evidence_store=None,
    ):
        cfg = cfg or _make_config()
        pre = _make_pre_start(cfg)
        ver = verifier or _make_verifier(cfg)
        p = pipe or _InMemoryPipeBoundary(cfg)
        events: list[dict] = []

        def sink(ev: dict):
            events.append(ev)

        iss = issuer or _make_issuer(cfg)
        sp = status_provider or (lambda: _healthy_status(cfg))
        server = HybridBrokerServer(
            cfg,
            status_provider=sp,
            pre_start=pre,
            runtime_verifier=ver,
            native=p,
            mining_authorization_issuer=iss,
            diagnostic_sink=sink,
        )
        if evidence_store is not None:
            server._physical_mining_evidence_store = evidence_store
        service = HybridBrokerService(server, idle_poll_seconds=0.02, shutdown_timeout_seconds=5.0)
        client = HybridBrokerClient(
            cfg,
            pre_start=pre,
            runtime_verifier=ver,
            native=_ClientPipeWrapper(p),
            diagnostic_sink=sink,
        )
        with patch("core.hybrid_service_broker.ensure_current_core_broker_access", return_value=None):
            service.start()
        return cfg, p, server, service, client, iss, events

    def test_01_malformed_nonce_types_and_non_finite_issued_at_rejected_without_killing_broker(self):
        cfg, pipe, _, service, client, _, events = self._start_stack()
        try:
            bad_payloads = [
                {"operation": "status", "installation_id": cfg.installation_id, "nonce": 1234567890123456, "issued_at": time.time()},
                {"operation": "status", "installation_id": cfg.installation_id, "nonce": None, "issued_at": time.time()},
                {"operation": "status", "installation_id": cfg.installation_id, "nonce": ["not", "a", "str"], "issued_at": time.time()},
                {"operation": "status", "installation_id": cfg.installation_id, "nonce": True, "issued_at": time.time()},
                {"operation": "status", "installation_id": cfg.installation_id, "nonce": {"nested": "bad"}, "issued_at": time.time()},
                {"operation": "status", "installation_id": cfg.installation_id, "nonce": "short", "issued_at": time.time()},
                {"operation": "status", "installation_id": 99999, "nonce": secrets.token_urlsafe(32), "issued_at": time.time()},
                {"operation": "status", "installation_id": cfg.installation_id, "nonce": secrets.token_urlsafe(32), "issued_at": True},
            ]
            for payload in bad_payloads:
                pipe.inject_raw_request(json.dumps(payload).encode("utf-8"), disconnect_on_write=True)
                self.assertTrue(service.is_running, f"Broker terminated on malformed payload: {payload!r}")

            # Raw JSON with NaN / Infinity issued_at
            for raw_val in ("NaN", "Infinity", "-Infinity"):
                raw = (
                    f'{{"operation":"status","installation_id":"{cfg.installation_id}",'
                    f'"nonce":"{secrets.token_urlsafe(32)}","issued_at":{raw_val}}}'
                ).encode("utf-8")
                pipe.inject_raw_request(raw, disconnect_on_write=True)
                self.assertTrue(service.is_running, f"Broker terminated on issued_at={raw_val}")

            # Subsequent valid request must still succeed cleanly
            st = client.status()
            self.assertTrue(st.core_ready)
            self.assertTrue(service.is_running)

            predicates = [
                e.get("details", {}).get("failure_predicate")
                for e in events
                if e.get("outcome") == "request_rejected"
            ]
            self.assertGreaterEqual(predicates.count("pipe.request_fields_invalid"), len(bad_payloads) + 3)

            # Verify zero idle-poll server_connection:failed diagnostics
            conn_failed = [
                e for e in events
                if e.get("operation") == "server_connection" and e.get("outcome") == "failed"
            ]
            self.assertEqual(conn_failed, [])
        finally:
            service.stop()

    def test_02_fatal_error_preserved_on_error_response_disconnect(self):
        cfg = _make_config()

        def wrong_network_status():
            return _healthy_status(cfg, network="mainnet", genesis="f" * 64)

        _, pipe, _, service, _, _, _ = self._start_stack(cfg=cfg, status_provider=wrong_network_status)
        try:
            req = {
                "operation": "status",
                "installation_id": cfg.installation_id,
                "nonce": secrets.token_urlsafe(32),
                "issued_at": time.time(),
            }
            # Client disconnects before server writes error response (ERROR_NO_DATA = 232)
            pipe.inject_raw_request(json.dumps(req).encode("utf-8"), disconnect_on_write=True)

            deadline = time.monotonic() + 2.0
            while service.is_running and time.monotonic() < deadline:
                time.sleep(0.02)

            self.assertFalse(service.is_running, "Client disconnect masked fatal broker integrity error!")
            self.assertIsInstance(service.failure, HybridBrokerFatalError)
            self.assertEqual(service.failure.predicate, "broker.status_network_binding_violation")
        finally:
            with self.assertRaises(Exception):
                service.stop()

    def test_03_fatal_error_preserved_on_pipe_cleanup_failure(self):
        cfg = _make_config()

        close_calls = {"n": 0}

        class _CloseFailingPipe(_InMemoryPipeBoundary):
            def close(self, handle: int) -> None:
                close_calls["n"] += 1
                super().close(handle)
                raise NamedPipeError("close failed", native_api="CloseHandle", win32_error=6)

        pipe = _CloseFailingPipe(cfg)

        def wrong_network_status():
            return _healthy_status(cfg, network="mainnet", genesis="f" * 64)

        _, _, _, service, _, _, _ = self._start_stack(
            cfg=cfg, status_provider=wrong_network_status, pipe=pipe
        )
        try:
            req = {
                "operation": "status",
                "installation_id": cfg.installation_id,
                "nonce": secrets.token_urlsafe(32),
                "issued_at": time.time(),
            }
            pipe.inject_raw_request(json.dumps(req).encode("utf-8"), disconnect_on_write=True)

            deadline = time.monotonic() + 2.0
            while service.is_running and time.monotonic() < deadline:
                time.sleep(0.02)

            self.assertFalse(service.is_running, "Pipe cleanup failure masked fatal broker integrity error!")
            self.assertIsInstance(service.failure, HybridBrokerFatalError)
            self.assertEqual(service.failure.predicate, "broker.status_network_binding_violation")
            self.assertGreaterEqual(close_calls["n"], 1)
        finally:
            with self.assertRaises(Exception):
                service.stop()

    def test_04_readiness_observed_at_strict_validation_and_recovery(self):
        cfg = _make_config()
        state = {"observed_at": float("nan")}
        issued_count = {"n": 0}
        consumed_count = {"n": 0}

        issuer = _make_issuer(cfg)
        orig_issue = issuer.issue
        orig_consume = issuer.consume

        def tracked_issue(*args, **kwargs):
            issued_count["n"] += 1
            return orig_issue(*args, **kwargs)

        def tracked_consume(*args, **kwargs):
            consumed_count["n"] += 1
            return orig_consume(*args, **kwargs)

        issuer.issue = tracked_issue
        issuer.consume = tracked_consume

        def dynamic_status():
            return _raw_status_with_observed_at(cfg, state["observed_at"])

        _, _, _, service, client, _, events = self._start_stack(
            cfg=cfg, status_provider=dynamic_status, issuer=issuer
        )
        try:
            bad_values = [
                float("nan"),
                float("inf"),
                float("-inf"),
                True,
                False,
                "1700000000.0",
                None,
                time.time() - 90.0,  # stale
            ]
            for val in bad_values:
                state["observed_at"] = val
                with self.assertRaises(HybridBrokerTemporaryReadinessError):
                    client.issue_mining_authorization(max_total_attempts=128, max_runtime_seconds=10.0)
                self.assertTrue(service.is_running, f"Broker terminated on observed_at={val!r}")

            # Zero authorizations issued or consumed during all invalid/stale timestamps
            self.assertEqual(issued_count["n"], 0)
            self.assertEqual(consumed_count["n"], 0)

            # Now restore valid fresh timestamp: issue + consume must succeed
            state["observed_at"] = time.time()
            auth = client.issue_mining_authorization(max_total_attempts=128, max_runtime_seconds=10.0)
            client.consume_mining_authorization(auth)
            self.assertEqual(issued_count["n"], 1)
            self.assertEqual(consumed_count["n"], 1)
            self.assertTrue(service.is_running)

            # Verify consume_mining_authorization also rejects NaN observed_at without consuming
            auth2 = client.issue_mining_authorization(max_total_attempts=128, max_runtime_seconds=10.0)
            state["observed_at"] = float("nan")
            with self.assertRaises(HybridBrokerTemporaryReadinessError):
                client.consume_mining_authorization(auth2)
            self.assertEqual(consumed_count["n"], 1)
            self.assertTrue(service.is_running)
        finally:
            service.stop()

    def test_05_narrowed_exception_handling_transient_vs_fatal(self):
        cfg = _make_config()

        # 5a. Explicitly identified transient errors recover cleanly
        transient_queue = [
            TimeoutError("rpc timeout"),
            ConnectionResetError("peer reset"),
            RpcTimeoutError("rpc client timed out"),
            CoreReadinessError("core warming up"),
        ]

        def transient_status():
            if transient_queue:
                raise transient_queue.pop(0)
            return _healthy_status(cfg)

        _, _, _, service, client, _, _ = self._start_stack(cfg=cfg, status_provider=transient_status)
        try:
            for _ in range(4):
                with self.assertRaises(HybridBrokerTemporaryReadinessError):
                    client.status()
                self.assertTrue(service.is_running)
            st = client.status()
            self.assertTrue(st.core_ready)
        finally:
            service.stop()

        # 5b. Non-transient OSError (PermissionError), generic RuntimeError, ChainIdentityError MUST be fatal
        fatal_provider_errors = [
            PermissionError("ACL denied on cookie file"),
            RuntimeError("unexpected internal integrity error"),
            ChainIdentityError("wrong chain genesis"),
        ]
        for err in fatal_provider_errors:
            with self.subTest(fatal_status_error=type(err).__name__):
                def failing_status(e=err):
                    raise e

                _, pipe, _, svc, _, _, _ = self._start_stack(cfg=cfg, status_provider=failing_status)
                try:
                    req = {
                        "operation": "status",
                        "installation_id": cfg.installation_id,
                        "nonce": secrets.token_urlsafe(32),
                        "issued_at": time.time(),
                    }
                    pipe.inject_raw_request(json.dumps(req).encode("utf-8"))
                    deadline = time.monotonic() + 2.0
                    while svc.is_running and time.monotonic() < deadline:
                        time.sleep(0.02)
                    self.assertFalse(svc.is_running, f"{type(err).__name__} was swallowed instead of terminating broker!")
                    self.assertIsInstance(svc.failure, type(err))
                finally:
                    with self.assertRaises(Exception):
                        svc.stop()

        # 5c. PhysicalMiningEvidenceError in capture_authorized_baseline MUST be fatal
        class _FailingEvidenceStore:
            def require_execution_profile(self):
                return None

            def capture_authorized_baseline(self, authorization):
                raise PhysicalMiningEvidenceError("restart profile cannot authorize mining")

        _, _, _, svc, cli, _, _ = self._start_stack(cfg=cfg, evidence_store=_FailingEvidenceStore())
        try:
            auth = cli.issue_mining_authorization(max_total_attempts=128, max_runtime_seconds=10.0)
            with self.assertRaises(Exception):
                cli.consume_mining_authorization(auth)
            deadline = time.monotonic() + 2.0
            while svc.is_running and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertFalse(svc.is_running, "PhysicalMiningEvidenceError was swallowed instead of fatal!")
            self.assertIsInstance(svc.failure, HybridBrokerFatalError)
            self.assertEqual(svc.failure.predicate, "broker.physical_evidence_integrity_error")
        finally:
            with self.assertRaises(Exception):
                svc.stop()

        # 5d. HybridMiningAuthorizationRollbackError MUST be fatal
        issuer_rb = _make_issuer(cfg)

        def rollback_consume(authorization, process):
            raise HybridMiningAuthorizationRollbackError("ledger rollback detected")

        issuer_rb.consume = rollback_consume
        _, _, _, svc, cli, _, _ = self._start_stack(cfg=cfg, issuer=issuer_rb)
        try:
            auth = cli.issue_mining_authorization(max_total_attempts=128, max_runtime_seconds=10.0)
            with self.assertRaises(Exception):
                cli.consume_mining_authorization(auth)
            deadline = time.monotonic() + 2.0
            while svc.is_running and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertFalse(svc.is_running, "Authorization rollback error was swallowed instead of fatal!")
            self.assertIsInstance(svc.failure, HybridBrokerFatalError)
            self.assertEqual(svc.failure.predicate, "broker.mining_authorization_rollback")
        finally:
            with self.assertRaises(Exception):
                svc.stop()

    def test_06_oversized_integer_timestamps_rejected_without_overflow_error(self):
        cfg = _make_config()
        huge_pos = 10**400
        huge_neg = -(10**400)

        # 6a. HybridBrokerStatus constructor rejects oversized integer observed_at without OverflowError
        for bad_obs in (huge_pos, huge_neg):
            with self.assertRaises(HybridBrokerError):
                _healthy_status(cfg, observed_at=bad_obs)

        # 6b. Named-pipe framing rejects oversized integer issued_at (both <=4300 and >4300 digits)
        state = {"observed_at": time.time()}
        issued_count = {"n": 0}
        issuer = _make_issuer(cfg)
        orig_issue = issuer.issue

        def tracked_issue(*args, **kwargs):
            issued_count["n"] += 1
            return orig_issue(*args, **kwargs)

        issuer.issue = tracked_issue

        def dynamic_status():
            return _raw_status_with_observed_at(cfg, state["observed_at"])

        _, pipe, server, service, client, _, events = self._start_stack(
            cfg=cfg, status_provider=dynamic_status, issuer=issuer
        )
        try:
            for raw_ts in (str(huge_pos), str(huge_neg)):
                raw = (
                    f'{{"operation":"status","installation_id":"{cfg.installation_id}",'
                    f'"nonce":"{secrets.token_urlsafe(32)}","issued_at":{raw_ts}}}'
                ).encode("utf-8")
                pipe.inject_raw_request(raw, disconnect_on_write=True)
                self.assertTrue(service.is_running, f"Broker terminated on oversized issued_at ({len(raw_ts)} digits)")

            # >4300-digit integer triggers ValueError inside json.loads on Python 3.11+
            raw_5000 = (
                f'{{"operation":"status","installation_id":"{cfg.installation_id}",'
                f'"nonce":"{secrets.token_urlsafe(32)}","issued_at":{"9" * 5000}}}'
            ).encode("utf-8")
            pipe.inject_raw_request(raw_5000, disconnect_on_write=True)
            self.assertTrue(service.is_running, "Broker terminated on 5000-digit issued_at")

            # 6c. Direct broker _handle_request defense-in-depth rejects oversized issued_at and max_runtime_seconds
            for bad_ts in (huge_pos, huge_neg):
                with self.assertRaises(HybridBrokerRequestRejectedError) as ctx:
                    server._handle_request(
                        {
                            "operation": "status",
                            "installation_id": cfg.installation_id,
                            "nonce": secrets.token_urlsafe(32),
                            "issued_at": bad_ts,
                        },
                        cfg.miner_service_sid,
                    )
                self.assertEqual(ctx.exception.predicate, "broker.issued_at_invalid")

            # 6d. Readiness observed_at with oversized int rejected cleanly without issuing authorization
            for bad_obs in (huge_pos, huge_neg):
                state["observed_at"] = bad_obs
                with self.assertRaises(HybridBrokerTemporaryReadinessError):
                    client.status()
                self.assertTrue(service.is_running)
                with self.assertRaises(HybridBrokerTemporaryReadinessError):
                    client.issue_mining_authorization(max_total_attempts=128, max_runtime_seconds=10.0)
                self.assertTrue(service.is_running)
            self.assertEqual(issued_count["n"], 0)

            # 6e. Oversized max_runtime_seconds rejected via pipe without OverflowError
            raw_budget = (
                f'{{"operation":"issue_mining_authorization","installation_id":"{cfg.installation_id}",'
                f'"nonce":"{secrets.token_urlsafe(32)}","issued_at":{time.time()},'
                f'"max_total_attempts":128,"max_runtime_seconds":{huge_pos}}}'
            ).encode("utf-8")
            state["observed_at"] = time.time()
            resp = json.loads(pipe.inject_raw_request(raw_budget).decode("utf-8"))
            self.assertEqual(resp["error"], "request_rejected")
            self.assertTrue(service.is_running)
            self.assertEqual(issued_count["n"], 0)

            # Subsequent valid status + authorization cycle succeeds cleanly
            st = client.status()
            self.assertTrue(st.core_ready)
            auth = client.issue_mining_authorization(max_total_attempts=128, max_runtime_seconds=10.0)
            client.consume_mining_authorization(auth)
            self.assertEqual(issued_count["n"], 1)
            self.assertTrue(service.is_running)
        finally:
            service.stop()

    def test_07_unexpected_write_and_cleanup_failures_not_suppressed_behind_recoverable_errors(self):
        cfg = _make_config()

        # 7a. Recoverable request rejection + unexpected WriteFile failure (win32_error=5) MUST terminate broker
        class _UnexpectedWriteFailPipe(_InMemoryPipeBoundary):
            def write(self, handle: int, data: bytes, timeout_seconds: float) -> None:
                if not self._handles[handle].get("is_client_side"):
                    raise NamedPipeError("access denied", native_api="WriteFile", win32_error=5)
                super().write(handle, data, timeout_seconds)

        pipe_w = _UnexpectedWriteFailPipe(cfg)
        _, _, _, svc, _, _, _ = self._start_stack(cfg=cfg, pipe=pipe_w)
        try:
            stale = {
                "operation": "status",
                "installation_id": cfg.installation_id,
                "nonce": secrets.token_urlsafe(32),
                "issued_at": time.time() - 120.0,
            }
            pipe_w.inject_raw_request(json.dumps(stale).encode("utf-8"), disconnect_on_write=True)
            deadline = time.monotonic() + 2.0
            while svc.is_running and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertFalse(svc.is_running, "Unexpected WriteFile error was suppressed behind recoverable rejection!")
            self.assertIsInstance(svc.failure, NamedPipeError)
            self.assertEqual(svc.failure.native_api, "WriteFile")
            self.assertEqual(svc.failure.win32_error, 5)
        finally:
            with self.assertRaises(Exception):
                svc.stop()

        # 7b. Recoverable request rejection + benign client disconnect (ERROR_NO_DATA=232) keeps broker alive
        _, pipe_d, _, svc, client, _, _ = self._start_stack(cfg=cfg)
        try:
            stale = {
                "operation": "status",
                "installation_id": cfg.installation_id,
                "nonce": secrets.token_urlsafe(32),
                "issued_at": time.time() - 120.0,
            }
            pipe_d.inject_raw_request(json.dumps(stale).encode("utf-8"), disconnect_on_write=True)
            self.assertTrue(svc.is_running)
            st = client.status()
            self.assertTrue(st.core_ready)
        finally:
            svc.stop()

        # 7c. Recoverable broker rejection + unexpected close() failure MUST terminate broker
        class _CloseFailPipe(_InMemoryPipeBoundary):
            def close(self, handle: int) -> None:
                super().close(handle)
                raise NamedPipeError("close failed", native_api="CloseHandle", win32_error=6)

        for label, raw_bytes, disc_read in (
            (
                "broker_recoverable_rejection",
                json.dumps(
                    {
                        "operation": "status",
                        "installation_id": cfg.installation_id,
                        "nonce": secrets.token_urlsafe(32),
                        "issued_at": time.time() - 120.0,
                    }
                ).encode("utf-8"),
                False,
            ),
            ("pipe_malformed_json_rejection", b"{not-json", False),
            ("client_disconnect_on_read", b"", True),
        ):
            with self.subTest(cleanup_failure_case=label):
                pipe_c = _CloseFailPipe(cfg)
                _, _, _, svc, _, _, _ = self._start_stack(cfg=cfg, pipe=pipe_c)
                try:
                    pipe_c.inject_raw_request(
                        raw_bytes,
                        disconnect_on_read=disc_read,
                        disconnect_on_write=not disc_read,
                    )
                    deadline = time.monotonic() + 2.0
                    while svc.is_running and time.monotonic() < deadline:
                        time.sleep(0.02)
                    self.assertFalse(
                        svc.is_running,
                        f"Unexpected CloseHandle failure was suppressed behind {label}!",
                    )
                    self.assertIsInstance(svc.failure, NamedPipeError)
                    self.assertEqual(svc.failure.native_api, "CloseHandle")
                    self.assertEqual(svc.failure.win32_error, 6)
                finally:
                    with self.assertRaises(Exception):
                        svc.stop()

        # 7d. Fatal integrity error STILL preserved even when BOTH WriteFile(5) and CloseHandle(6) fail
        class _BothWriteAndCloseFailPipe(_InMemoryPipeBoundary):
            def write(self, handle: int, data: bytes, timeout_seconds: float) -> None:
                if not self._handles[handle].get("is_client_side"):
                    raise NamedPipeError("access denied", native_api="WriteFile", win32_error=5)
                super().write(handle, data, timeout_seconds)

            def close(self, handle: int) -> None:
                super().close(handle)
                raise NamedPipeError("close failed", native_api="CloseHandle", win32_error=6)

        pipe_f = _BothWriteAndCloseFailPipe(cfg)
        _, _, _, svc, _, _, _ = self._start_stack(
            cfg=cfg,
            status_provider=lambda: _healthy_status(cfg, network="mainnet", genesis="f" * 64),
            pipe=pipe_f,
        )
        try:
            req = {
                "operation": "status",
                "installation_id": cfg.installation_id,
                "nonce": secrets.token_urlsafe(32),
                "issued_at": time.time(),
            }
            pipe_f.inject_raw_request(json.dumps(req).encode("utf-8"), disconnect_on_write=True)
            deadline = time.monotonic() + 2.0
            while svc.is_running and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertFalse(svc.is_running)
            self.assertIsInstance(svc.failure, HybridBrokerFatalError)
            self.assertEqual(svc.failure.predicate, "broker.status_network_binding_violation")
        finally:
            with self.assertRaises(Exception):
                svc.stop()

    def test_08_production_provider_exception_classification_and_inheritance(self):
        cfg = _make_config()

        # 8a. Verify actual production exception inheritance chains
        self.assertTrue(issubclass(WalletRpcTimeout, WalletRpcFailure))
        self.assertTrue(issubclass(WalletRpcFailure, WalletError))
        self.assertFalse(issubclass(WalletRpcTimeout, TimeoutError))
        self.assertFalse(issubclass(WalletRpcAuthorizationError, WalletRpcFailure))
        self.assertTrue(issubclass(CoreReadinessError, CoreLifecycleError))
        self.assertTrue(issubclass(ForeignCoreProcessError, CoreLifecycleError))
        self.assertFalse(issubclass(ForeignCoreProcessError, CoreReadinessError))
        self.assertTrue(issubclass(RpcTimeoutError, RpcClientError))
        self.assertTrue(issubclass(ChainIdentityError, RpcClientError))
        self.assertFalse(issubclass(ChainIdentityError, RpcTimeoutError))
        self.assertFalse(issubclass(RpcAuthenticationError, RpcTimeoutError))
        self.assertFalse(issubclass(RpcProtocolError, RpcTimeoutError))
        self.assertFalse(issubclass(CookieCredentialError, RpcTimeoutError))
        self.assertTrue(issubclass(HybridMiningAuthorizationRollbackError, HybridMiningAuthorizationError))
        self.assertTrue(issubclass(HybridVerificationStageError, HybridVerificationError))

        # 8b. Transient production wallet RPC exceptions in status_provider recover cleanly
        transient_wallet_queue = [
            WalletRpcTimeout("Authenticated Hybrid wallet RPC timed out"),
            _transient_rpc_failure("Hybrid RPC temporarily unavailable during Core startup/IBD"),
        ]

        def transient_wallet_status():
            if transient_wallet_queue:
                raise transient_wallet_queue.pop(0)
            return _healthy_status(cfg)

        _, _, _, svc, client, _, _ = self._start_stack(cfg=cfg, status_provider=transient_wallet_status)
        try:
            for _ in range(2):
                with self.assertRaises(HybridBrokerTemporaryReadinessError):
                    client.status()
                self.assertTrue(svc.is_running)
            self.assertTrue(client.status().core_ready)
        finally:
            svc.stop()

        # 8c. Transient production wallet RPC exceptions in capture_authorized_baseline recover cleanly
        baseline_queue = [
            WalletRpcTimeout("Authenticated Hybrid wallet RPC timed out"),
            _transient_rpc_failure("Authenticated Hybrid wallet RPC transiently unavailable"),
        ]

        class _FlakyBaselineStore:
            def require_execution_profile(self):
                return None

            def capture_authorized_baseline(self, authorization):
                if baseline_queue:
                    raise baseline_queue.pop(0)

        _, _, _, svc, client, _, _ = self._start_stack(cfg=cfg, evidence_store=_FlakyBaselineStore())
        try:
            for _ in range(2):
                auth = client.issue_mining_authorization(max_total_attempts=128, max_runtime_seconds=10.0)
                with self.assertRaises(HybridBrokerTemporaryReadinessError):
                    client.consume_mining_authorization(auth)
                self.assertTrue(svc.is_running)
            auth_ok = client.issue_mining_authorization(max_total_attempts=128, max_runtime_seconds=10.0)
            client.consume_mining_authorization(auth_ok)
            self.assertTrue(svc.is_running)
        finally:
            svc.stop()

        # 8d. Non-transient production provider exceptions remain fatal
        fatal_production_errors = [
            WalletRpcFailure("Wallet identity mismatch"),
            WalletRpcAuthorizationError("wallet rpc authorization denied"),
            ForeignCoreProcessError("Core process does not match authorized TESTNET identity"),
            CoreLifecycleError("Core lifecycle trust verification failed"),
            RpcAuthenticationError("RPC authentication failed"),
            RpcProtocolError("RPC protocol mismatch"),
            CookieCredentialError("unreadable"),
        ]
        for err in fatal_production_errors:
            with self.subTest(fatal_production_error=type(err).__name__):
                _, pipe, _, svc, _, _, _ = self._start_stack(
                    cfg=cfg,
                    status_provider=lambda e=err: (_ for _ in ()).throw(e),
                )
                try:
                    req = {
                        "operation": "status",
                        "installation_id": cfg.installation_id,
                        "nonce": secrets.token_urlsafe(32),
                        "issued_at": time.time(),
                    }
                    pipe.inject_raw_request(json.dumps(req).encode("utf-8"))
                    deadline = time.monotonic() + 2.0
                    while svc.is_running and time.monotonic() < deadline:
                        time.sleep(0.02)
                    self.assertFalse(svc.is_running, f"{type(err).__name__} was swallowed instead of fatal!")
                    self.assertIsInstance(svc.failure, type(err))
                finally:
                    with self.assertRaises(Exception):
                        svc.stop()

        # 8e. Non-transient WalletRpcFailure in capture_authorized_baseline remains fatal
        class _FatalBaselineStore:
            def require_execution_profile(self):
                return None

            def capture_authorized_baseline(self, authorization):
                raise WalletRpcFailure("Wallet identity mismatch")

        _, _, _, svc, client, _, _ = self._start_stack(cfg=cfg, evidence_store=_FatalBaselineStore())
        try:
            auth = client.issue_mining_authorization(max_total_attempts=128, max_runtime_seconds=10.0)
            with self.assertRaises(Exception):
                client.consume_mining_authorization(auth)
            deadline = time.monotonic() + 2.0
            while svc.is_running and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertFalse(svc.is_running, "Non-transient WalletRpcFailure in baseline was swallowed!")
            self.assertIsInstance(svc.failure, WalletRpcFailure)
        finally:
            with self.assertRaises(Exception):
                svc.stop()

        # 8f. HybridVerificationStageError (subclass of HybridVerificationError) rejects client PID cleanly
        ver = _make_verifier(cfg)
        orig_verify = ver.verify_service_host_process

        def stage_failing_verify(configuration, pre_start, *, role, process_id):
            if role == "miner" and process_id == 77777:
                raise HybridVerificationStageError("miner_image", "stage failure")
            return orig_verify(configuration, pre_start, role=role, process_id=process_id)

        ver.verify_service_host_process = stage_failing_verify
        _, pipe, _, svc, client, _, _ = self._start_stack(cfg=cfg, verifier=ver)
        try:
            req = {
                "operation": "status",
                "installation_id": cfg.installation_id,
                "nonce": secrets.token_urlsafe(32),
                "issued_at": time.time(),
            }
            resp = json.loads(pipe.inject_raw_request(json.dumps(req).encode("utf-8"), client_pid=77777).decode("utf-8"))
            self.assertEqual(resp["error"], "request_rejected")
            self.assertTrue(svc.is_running)
            self.assertTrue(client.status().core_ready)
        finally:
            svc.stop()


if __name__ == "__main__":
    unittest.main()
