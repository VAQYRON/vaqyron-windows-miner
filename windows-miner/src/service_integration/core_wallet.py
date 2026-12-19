"""CoreOwner-only dashboard endpoint. Never accepts an RPC name or backup path."""
import copy
import os
import re
import secrets
import threading
import time
from datetime import datetime, timezone
from decimal import Decimal

from gui_backend.gui_broker import (
    GUI_BROKER_PIPE_NAME, GuiBrokerServer, GuiBrokerError, GuiSnapshotFailure, Win32GuiNamedPipeBoundary,
)
from gui_backend.gui_telemetry import parse_wallet_balances, parse_recent_transactions
from gui_host.win32_host_telemetry import (
    Win32ProcessResourceTracker,
    current_process_creation_time,
    query_process_identity_and_metrics,
)
from service_integration.tx17_service_integrated_host import operator_sids
from wallet.wallet_contract import WalletBackupResult, WalletRpcTimeout
from wallet.hybrid_wallet_rpc_transport import HybridWalletRpcTransport
from wallet.wallet_self_custody import (
    CUSTODY_PIPE_NAME,
    CoreOwnerCustodyServer,
    CoreWalletSelfCustodyService,
)


class _CoreOwnerCustodyRpcAdapter:
    """Bridges CoreWalletSelfCustodyService onto CoreOwner's authenticated RPC transport."""

    def __init__(self, transport, invalidate):
        self._transport = transport
        self._invalidate = invalidate

    def call(self, method, params=None, *, wallet=None):
        changed = method in {"getnewaddress", "importdescriptors", "restorewallet", "sendrawtransaction"}
        if changed:
            self._invalidate()
        try:
            return self._call(method, params, wallet)
        finally:
            if changed:
                self._invalidate()  # Also invalidate ambiguous broadcasts.

    def _call(self, method, params, wallet):
        call_custody = getattr(self._transport, "call_custody", None)
        if callable(call_custody):
            return call_custody(method, params or [], wallet_name=wallet)
        return self._transport.call(method, params or [], wallet=bool(wallet))


class CoreWalletBroker:
    def __init__(
        self,
        internal,
        cfg,
        transport,
        adapter,
        status,
        *,
        snapshot_cache_ttl_seconds: float = 1.5,
        clock=time.monotonic,
    ):
        self.internal, self.cfg, self.transport = internal, cfg, transport
        self.adapter, self.status = adapter, status
        self.stop_event = threading.Event()
        self.listening = threading.Event()
        self.custody_listening = threading.Event()
        self.thread = None
        self.custody_thread = None
        self.custody_server = None
        self.cache = None
        # Immutable transactional ledger snapshot committed only under _snapshot_lock
        # after full snapshot validation & generation check:
        # (core_identity, tip, height, anchor_key, outputs, blocks, known_orphans)
        self._ledger_state = None
        self._snapshot_cache_ttl = max(0.0, min(2.0, float(snapshot_cache_ttl_seconds)))
        self._clock = clock
        self._snapshot_lock = threading.Lock()
        self._cache_generation = 0
        self._snapshot_cache = None  # (observed_mono, core_identity, payload)
        self._snapshot_inflight = None
        self._core_resource_tracker = Win32ProcessResourceTracker()
        self._self_creation_time = current_process_creation_time()

    def _sample_core_resources(self, core_identity) -> dict:
        """Sample verified Core (CoreOwner + verified managed bitcoind.exe) without double counting."""
        if (
            not isinstance(core_identity, tuple)
            or len(core_identity) != 2
            or type(core_identity[0]) is not int
            or core_identity[0] <= 0
            or type(core_identity[1]) is not int
            or core_identity[1] <= 0
        ):
            return {"core_cpu_percent": None, "core_memory_mb": None}
        if query_process_identity_and_metrics(
            core_identity[0], expected_creation_time=core_identity[1]
        ) is None:
            self._core_resource_tracker.reset()
            return {"core_cpu_percent": None, "core_memory_mb": None}
        roots = []
        if self._self_creation_time is not None:
            roots.append((os.getpid(), self._self_creation_time))
        roots.append((core_identity[0], core_identity[1]))
        try:
            res = self._core_resource_tracker.sample(roots, include_children=True)
            return {
                "core_cpu_percent": res.get("cpu_percent"),
                "core_memory_mb": res.get("memory_mb"),
            }
        except Exception:
            return {"core_cpu_percent": None, "core_memory_mb": None}

    def invalidate_snapshot_cache(self) -> None:
        with self._snapshot_lock:
            self._cache_generation += 1
            self._snapshot_cache = None
            self.cache = None
            self._ledger_state = None

    def _current_core_identity(self):
        verify = getattr(self.transport, "_verify_endpoint", None)
        if not callable(verify):
            return None
        endpoint = verify()
        managed = endpoint[1]
        return (managed.process_id, managed.creation_time)

    def _ready(self):
        status = self.status()
        if not (status.core_ready and status.wallet_ready and status.payout_ready
                and status.installation_id == self.cfg.installation_id):
            scope = HybridWalletRpcTransport._active_deadline_scope()
            if scope is not None and scope[1]() >= scope[0]:
                raise TimeoutError("wallet snapshot deadline")
            raise GuiSnapshotFailure("wallet_readiness")
        return status

    def backup(self, request):
        self.invalidate_snapshot_cache()
        self._ready()
        target = self.cfg.resources["core_backups"] / ("wallet-backup-" + secrets.token_hex(16) + ".dat")
        receipt = self.adapter.backup_wallet(self.cfg.wallet_name, str(target))
        if (type(receipt) is not WalletBackupResult or receipt.verified is not True
                or receipt.destination != str(target) or receipt.size_bytes <= 0
                or not re.fullmatch("[0-9a-fA-F]{64}", receipt.sha256)):
            raise RuntimeError("backup verification failed")
        return dict(supported=True, verified=True, backup_id=target.name,
                    sha256=receipt.sha256, size_bytes=receipt.size_bytes)

    # Exact Core coinbase maturity boundary (vaqyron-core/src/wallet/wallet.cpp:3307):
    # GetBlocksToMaturity() = max(0, (COINBASE_MATURITY + 1) - chain_depth), COINBASE_MATURITY = 100.
    # Confirmations == 100 is still "immature"; confirmations >= 101 transitions to "generate".
    _COINBASE_MATURE_CONFIRMATIONS = 101

    def _block_hash_at_height(self, height):
        h = self.transport.call("getblockhash", [height])
        if not isinstance(h, str) or not re.fullmatch("[0-9a-f]{64}", h):
            raise ValueError("invalid blockhash")
        return h

    def _tip_and_height(self):
        info = self.transport.call("getblockchaininfo")
        tip = info["bestblockhash"]
        if not re.fullmatch("[0-9a-f]{64}", tip):
            raise ValueError("invalid tip")
        blocks = info.get("blocks")
        if type(blocks) is not int or blocks < 0:
            raise ValueError("invalid height")
        return tip, blocks

    def _tip(self):
        return self._tip_and_height()[0]

    def _page(self, offset, count=200):
        rows = self.transport.call("listtransactions", ["*", count, offset, False], wallet=True)
        if type(rows) is not list or len(rows) > count:
            raise ValueError("invalid history")
        return rows

    @staticmethod
    def _tx_row_key(item):
        return (
            item.get("txid"),
            item.get("vout"),
            item.get("category"),
            item.get("address"),
        )

    @staticmethod
    def _apply_coinbase_row(item, outputs, blocks, *, allow_update: bool = False):
        cat = item["category"]
        if cat in ("send", "receive", "orphan"):
            return
        if (cat not in ("generate", "immature")
                or type(item["confirmations"]) is not int or item["confirmations"] < 1
                or not re.fullmatch("[0-9a-f]{64}", item["txid"])
                or not re.fullmatch("[0-9a-f]{64}", item["blockhash"])
                or type(item["vout"]) is not int or item["vout"] < 0
                or type(item["amount"]) not in (int, float)):
            raise ValueError("invalid coinbase")
        value = Decimal(str(item["amount"]))
        if not value.is_finite() or value < 0 or value.quantize(Decimal("0.00000001")) != value:
            raise ValueError("invalid reward")
        key = (item["txid"], item["vout"])
        if key in outputs:
            if not allow_update:
                raise ValueError("unstable history")
            block = blocks.get(item["blockhash"])
            if block is not None:
                block["category"] = cat
                block["confirmations"] = item["confirmations"]
                if type(item.get("blockheight")) is int:
                    block["height"] = item["blockheight"]
            return
        outputs[key] = value
        block = blocks.setdefault(item["blockhash"], dict(
            blockhash=item["blockhash"], category=cat, confirmations=item["confirmations"],
            height=item.get("blockheight") if type(item.get("blockheight")) is int else None,
            time=item.get("blocktime") if type(item.get("blocktime")) is int else None,
            amount=Decimal(0)))
        block["amount"] += value

    @staticmethod
    def _summarize_ledger(outputs, blocks):
        latest = sorted(blocks.values(), key=lambda b: b["confirmations"])[:3]
        return float(sum(outputs.values())), len(blocks), [
            dict(b, amount=float(b["amount"])) for b in latest]

    def _full_history_scan(self, first_200, core_identity, tip, height):
        """Pure full-wallet scan; returns (totals, candidate_ledger_state) without mutating self."""
        outputs = {}
        blocks = {}
        known_orphans = set()
        anchor_key = self._tx_row_key(first_200[-1]) if first_200 else None
        rows, offset = first_200, 0
        while True:
            if self.stop_event.is_set():
                raise RuntimeError("stopping")
            for item in rows:
                if item.get("category") == "orphan":
                    known_orphans.add((item.get("txid"), item.get("vout")))
                self._apply_coinbase_row(item, outputs, blocks, allow_update=False)
            if len(rows) < 200:
                state = (core_identity, tip, height, anchor_key, outputs, blocks, known_orphans)
                return self._summarize_ledger(outputs, blocks), state
            offset += 200
            rows = self._page(offset, 200)

    def _compute_history_transactional(self, prev_state, core_identity, tip, height, recent):
        """Pure O(1) incremental ledger update; falls back to full scan on cold start, deep/shallow reorg,
        new orphan, >24 new rows (anchor absent), or off-window coinbase maturity transition."""
        can_incremental = False
        if prev_state is not None:
            p_id, p_tip, p_height, p_anchor, p_outputs, p_blocks, p_orphans = prev_state
            height_delta = height - p_height
            # 1. Require same Core process identity AND active-chain ancestor proof:
            #    positive height growth alone does not prove chain continuity (higher-height deep reorg).
            #    When tip changed with height_delta > 0, verify getblockhash(p_height) == p_tip.
            if p_id != core_identity:
                chain_continuous = False
            elif tip == p_tip and height_delta == 0:
                chain_continuous = True
            elif tip != p_tip and height_delta > 0:
                chain_continuous = (self._block_hash_at_height(p_height) == p_tip)
            else:
                chain_continuous = False
            # 2. Require previous newest transaction anchor still present in `recent` (guarantees zero missed rows)
            recent_row_keys = [self._tx_row_key(item) for item in recent]
            anchor_present = (p_anchor is None and len(recent) < 25) or (p_anchor in recent_row_keys)
            # 3. Require no NEW orphan AND no previously orphaned transaction becoming active again
            has_orphan_state_change = any(
                (item.get("category") == "orphan" and (item.get("txid"), item.get("vout")) not in p_orphans)
                or (item.get("category") != "orphan" and (item.get("txid"), item.get("vout")) in p_orphans)
                for item in recent
            )
            # 4. Require confirmation continuity for every already-known coinbase block visible in `recent`
            continuity_ok = True
            for item in recent:
                bh = item.get("blockhash")
                if item.get("category") in ("generate", "immature") and bh in p_blocks:
                    expected_conf = p_blocks[bh]["confirmations"] + height_delta
                    if item.get("confirmations") != expected_conf:
                        continuity_ok = False
                        break
            can_incremental = (
                chain_continuous
                and anchor_present
                and not has_orphan_state_change
                and continuity_ok
            )

        if can_incremental:
            p_id, p_tip, p_height, p_anchor, p_outputs, p_blocks, p_orphans = prev_state
            height_delta = height - p_height
            outputs = dict(p_outputs)
            # Advance confirmations and exact Core coinbase maturity (>= 101) on all existing blocks
            # so off-window entries stay accurate in O(1) without rescanning the full wallet.
            blocks = {}
            for bh, b in p_blocks.items():
                nb = dict(b)
                if height_delta > 0:
                    nb["confirmations"] = nb["confirmations"] + height_delta
                    if nb["category"] == "immature" and nb["confirmations"] >= self._COINBASE_MATURE_CONFIRMATIONS:
                        nb["category"] = "generate"
                blocks[bh] = nb
            known_orphans = set(p_orphans)
            for item in recent:
                self._apply_coinbase_row(item, outputs, blocks, allow_update=True)
            next_anchor = self._tx_row_key(recent[-1]) if recent else p_anchor
            next_state = (core_identity, tip, height, next_anchor, outputs, blocks, known_orphans)
            return self._summarize_ledger(outputs, blocks), next_state

        full_first = self._page(0, 200)
        return self._full_history_scan(full_first, core_identity, tip, height)

    @staticmethod
    def _read_stage(stage, fn, *args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except (TimeoutError, GuiSnapshotFailure):
            raise
        except WalletRpcTimeout as exc:
            raise TimeoutError("wallet snapshot deadline") from exc
        except (RuntimeError, OSError, ValueError, KeyError, TypeError) as exc:
            raise GuiSnapshotFailure(stage) from exc

    @staticmethod
    def _is_retryable_concurrent_shift(exc: GuiSnapshotFailure) -> bool:
        stage = exc.args[0] if exc.args else None
        if stage == "wallet_tip" and exc.__cause__ is None:
            return True
        if stage == "wallet_history":
            cause = exc.__cause__
            return isinstance(cause, ValueError) and str(cause) == "unstable history"
        return False

    def _collect_snapshot_fresh(self, prev_ledger_state, prev_cache):
        for attempt in range(2):
            try:
                return self._collect_snapshot_fresh_once(prev_ledger_state, prev_cache)
            except GuiSnapshotFailure as exc:
                if attempt > 0 or self.stop_event.is_set() or not self._is_retryable_concurrent_shift(exc):
                    raise
                scope = HybridWalletRpcTransport._active_deadline_scope()
                if scope is not None and (scope[0] - scope[1]()) <= 0.5:
                    raise

    def _collect_snapshot_fresh_once(self, prev_ledger_state, prev_cache):
        core_identity_before = self._read_stage("wallet_identity", self._current_core_identity)
        status = self._read_stage("wallet_readiness", self._ready)
        tip, height = self._read_stage("wallet_tip", self._tip_and_height)
        if prev_ledger_state is None:
            full_first = self._read_stage("wallet_history", self._page, 0, 200)
            first = full_first[-25:]
            totals, next_ledger_state = self._read_stage(
                "wallet_history",
                self._full_history_scan,
                full_first,
                core_identity_before,
                tip,
                height,
            )
        else:
            first = self._read_stage("wallet_history", self._page, 0, 25)
            if prev_cache and prev_cache[:3] == (core_identity_before, tip, first):
                totals = prev_cache[3]
                next_ledger_state = prev_ledger_state
            else:
                totals, next_ledger_state = self._read_stage(
                    "wallet_history",
                    self._compute_history_transactional,
                    prev_ledger_state,
                    core_identity_before,
                    tip,
                    height,
                    first,
                )
        balances = parse_wallet_balances(
            getbalances_payload=self._read_stage("wallet_balance", self.transport.call, "getbalances", wallet=True),
            getwalletinfo_payload=None)
        if balances.available is None or balances.immature is None:
            raise GuiSnapshotFailure("wallet_balance")
        latest_after = self._read_stage("wallet_history", self._page, 0, 1)
        expected_latest = first[-1:] if first else []
        tip_after, height_after = self._read_stage("wallet_tip", self._tip_and_height)
        if latest_after != expected_latest or tip_after != tip or height_after != height:
            raise GuiSnapshotFailure("wallet_tip")
        peers = None
        scope = HybridWalletRpcTransport._active_deadline_scope()
        remaining_for_peers = (
            (scope[0] - scope[1]()) if scope is not None else 0.5
        )
        if remaining_for_peers > 0.35:
            try:
                peer_deadline = time.monotonic() + min(0.30, remaining_for_peers - 0.15)
                with HybridWalletRpcTransport.cumulative_deadline_scope(peer_deadline):
                    raw_peers = self.transport.call("getconnectioncount")
                if type(raw_peers) is int and raw_peers >= 0:
                    peers = raw_peers
            except Exception:
                peers = None
        core_identity_after = self._read_stage("wallet_identity", self._current_core_identity)
        if core_identity_before is not None and core_identity_after != core_identity_before:
            raise GuiSnapshotFailure("wallet_identity")
        observed_utc = datetime.now(timezone.utc).isoformat()
        payload = dict(
            tip=tip,
            connected_peers=peers,
            observed_at_utc=observed_utc,
            freshness_age_seconds=0.0,
            max_freshness_seconds=self._snapshot_cache_ttl,
            cache_hit=False,
            resources=self._sample_core_resources(core_identity_after),
            wallet=dict(
                wallet_name=self.cfg.wallet_name,
                payout_address=status.payout_address,
                ownership_verified=status.payout_ready is True,
                available_balance=balances.available,
                immature_balance=balances.immature,
                unconfirmed_balance=balances.unconfirmed,
                balance_source=balances.source,
                lifetime_mining_rewards=totals[0],
                lifetime_mined_blocks=totals[1],
                recent_blocks=totals[2],
                recent_transactions=parse_recent_transactions(first),
                testnet_no_monetary_value=True,
            ),
        )
        return core_identity_after, tip, first, totals, next_ledger_state, payload

    def snapshot(self, request):
        deadline = time.monotonic() + 2.9
        with HybridWalletRpcTransport.cumulative_deadline_scope(deadline):
            result = self._snapshot(deadline)
            if time.monotonic() >= deadline:
                raise TimeoutError("wallet snapshot deadline")
            return result

    def _snapshot(self, deadline):
        while True:
            if time.monotonic() >= deadline:
                raise TimeoutError("wallet snapshot deadline")
            if self.stop_event.is_set():
                raise RuntimeError("stopping")
            now = float(self._clock())
            with self._snapshot_lock:
                cached = self._snapshot_cache
                inflight = self._snapshot_inflight
                if (
                    cached is not None
                    and self._snapshot_cache_ttl > 0.0
                    and (now - cached[0]) <= self._snapshot_cache_ttl
                ):
                    cached_mono, cached_identity, cached_payload = cached
                    live_identity = None
                else:
                    cached_payload = None
                    cached_identity = None
                    cached_mono = 0.0
                    if inflight is None:
                        inflight = threading.Event()
                        self._snapshot_inflight = inflight
                        start_gen = self._cache_generation
                        start_mono = now
                        prev_ledger_state = self._ledger_state
                        prev_cache = self.cache
                        is_leader = True
                    else:
                        start_gen = 0
                        start_mono = now
                        prev_ledger_state = None
                        prev_cache = None
                        is_leader = False
            if cached_payload is not None:
                if cached_identity is not None:
                    live_identity = self._current_core_identity()
                    if live_identity != cached_identity:
                        self.invalidate_snapshot_cache()
                        continue
                age = round(max(0.0, float(self._clock()) - cached_mono), 4)
                with self._snapshot_lock:
                    if cached is not self._snapshot_cache or self.stop_event.is_set():
                        continue
                if age <= self._snapshot_cache_ttl:
                    result = copy.deepcopy(cached_payload)
                    result["freshness_age_seconds"] = age
                    result["cache_hit"] = True
                    result["resources"] = self._sample_core_resources(cached_identity)
                    return result
                with self._snapshot_lock:
                    if self._snapshot_cache is cached:
                        self._snapshot_cache = None
                continue
            if not is_leader:
                if not inflight.wait(timeout=max(0, deadline - time.monotonic())):
                    raise TimeoutError("wallet snapshot busy")
                continue
            try:
                core_identity, tip, first, totals, next_ledger_state, payload = (
                    self._collect_snapshot_fresh(prev_ledger_state, prev_cache)
                )
                if time.monotonic() >= deadline:
                    raise TimeoutError("wallet snapshot deadline")
                with self._snapshot_lock:
                    if self._cache_generation != start_gen or self.stop_event.is_set():
                        raise GuiSnapshotFailure("snapshot_invalidated")
                    self._ledger_state = next_ledger_state
                    self.cache = (core_identity, tip, first, totals)
                    self._snapshot_cache = (start_mono, core_identity, copy.deepcopy(payload))
                return payload
            finally:
                with self._snapshot_lock:
                    if self._snapshot_inflight is inflight:
                        self._snapshot_inflight = None
                    inflight.set()

    def _serve(self):
        pipe = Win32GuiNamedPipeBoundary(
            timeout_seconds=1,
            cancellation=self.stop_event,
            max_instances=8,
        )
        self.server.serve_concurrent(
            pipe,
            stop_event=self.stop_event,
            listening=self.listening,
            max_workers=8,
        )

    def _serve_custody(self):
        pipe = Win32GuiNamedPipeBoundary(timeout_seconds=1, cancellation=self.stop_event)
        while not self.stop_event.is_set():
            try:
                self.custody_server.serve_once(pipe, listening=self.custody_listening)
            except (OSError, GuiBrokerError):
                if not self.custody_listening.is_set():
                    raise
                self.stop_event.wait(0.03)

    @property
    def is_running(self):
        return bool(
            self.internal.is_running
            and self.thread
            and self.thread.is_alive()
            and self.custody_thread
            and self.custody_thread.is_alive()
        )

    def start(self):
        sids = operator_sids()
        self.server = GuiBrokerServer(installation_id=self.cfg.installation_id,
            pipe_name=GUI_BROKER_PIPE_NAME + "-CoreOwner", owner_sid=self.cfg.core_service_sid,
            authorized_sids=sids,
            handlers={"gui_snapshot": self.snapshot, "wallet_backup_trigger": self.backup})
        custody_service = CoreWalletSelfCustodyService(
            rpc_client=_CoreOwnerCustodyRpcAdapter(self.transport, self.invalidate_snapshot_cache),
            protected_backup_dir=self.cfg.resources["core_backups"],
            owner_sids=(self.cfg.core_service_sid,),
            verified_backup_adapter=self.adapter,
        )
        self.custody_server = CoreOwnerCustodyServer(
            installation_id=self.cfg.installation_id,
            wallet_name=self.cfg.wallet_name,
            authorized_sids=sids,
            custody_service=custody_service,
            payout_address_reader=lambda: self._ready().payout_address,
            pipe_name=CUSTODY_PIPE_NAME,
            owner_sid=self.cfg.core_service_sid,
        )
        self.internal.start()
        try:
            self.thread = threading.Thread(target=self._serve, daemon=True)
            self.thread.start()
            self.custody_thread = threading.Thread(target=self._serve_custody, daemon=True)
            self.custody_thread.start()
            if (not self.listening.wait(3) or not self.custody_listening.wait(3)
                    or not self.is_running):
                raise RuntimeError("CoreOwner dashboard or custody endpoint unavailable")
        except Exception:
            self.stop()
            raise

    def stop(self):
        self.stop_event.set()
        self.invalidate_snapshot_cache()
        try:
            for t in (self.thread, self.custody_thread):
                if t and t.is_alive():
                    t.join(12)
                    if t.is_alive():
                        raise RuntimeError("CoreOwner request still active")
        finally:
            self.internal.stop()
