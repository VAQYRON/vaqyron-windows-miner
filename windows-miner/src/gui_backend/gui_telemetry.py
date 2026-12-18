"""TX17 RPC schema validation, incremental reward ledger, and sanitized GUI telemetry.

Reuses verified TX17 components:
- ``config.network_profiles.TESTNET`` & ``require_activation_allowed``
- ``config.consensus_profiles.TESTNET_CONSENSUS``
- ``miner.backend_status.MiningBackendStatus``
- ``miner.mining_event_log`` (sanitized JSONL schema)

Policy invariants:
- Unsupported or absent metrics return ``None`` (displayed as ``Unavailable``).
- Never fabricates production metrics.
- Never truncates all-time mining rewards to the latest 50 transactions.
- Never exposes RPC credentials, private keys, or raw wallet file paths.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Protocol

from config.consensus_profiles import TESTNET_CONSENSUS
from config.network_profiles import TESTNET, require_activation_allowed
from miner.backend_status import MiningBackendStatus
from miner.mining_event_log import _EVENT_FIELDS

from gui_backend.gui_rpc_policy import (
    validate_gui_core_rpc_method,
    validate_gui_miner_read_method,
)

_HASH64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX8_RE = re.compile(r"^[0-9a-fA-F]{8}$")
MAX_RECENT_TRANSACTIONS = 50
MAX_RECENT_EVENTS = 100


class TelemetrySchemaError(ValueError):
    """Raised when a Core RPC response violates the verified TX17 schema."""


class GuiCoreRpcReader(Protocol):
    """Read-only CoreOwner RPC transport contract for GUI telemetry."""

    def call(
        self,
        method: str,
        params: list[Any] | None = None,
        *,
        wallet: bool = False,
    ) -> Any: ...


def _opt_nonneg_int(val: Any) -> int | None:
    if type(val) is int and val >= 0:
        return val
    return None


def _opt_nonneg_float(val: Any) -> float | None:
    if type(val) in (int, float) and math.isfinite(float(val)) and float(val) >= 0.0:
        return float(val)
    return None


@dataclass(frozen=True, slots=True)
class BlockchainTelemetry:
    chain: str
    blocks: int
    headers: int | None
    verification_progress: float | None
    initial_block_download: bool | None
    best_block_hash: str | None


@dataclass(frozen=True, slots=True)
class MiningNetworkTelemetry:
    blocks: int
    next_height: int
    next_bits: str
    difficulty: float | None
    network_hashps: float | None


@dataclass(frozen=True, slots=True)
class WalletBalanceTelemetry:
    available: float | None
    immature: float | None
    unconfirmed: float | None
    source: str


def parse_blockchain_info(payload: Any) -> BlockchainTelemetry:
    """Validate TX17 ``getblockchaininfo`` response (matches rpc_client.py L670-L674)."""
    if type(payload) is not dict:
        raise TelemetrySchemaError("getblockchaininfo must return a JSON object")
    chain = payload.get("chain")
    if chain != TESTNET.chain_id:
        raise TelemetrySchemaError("getblockchaininfo chain does not match vaqyron-testnet")
    blocks = payload.get("blocks")
    if type(blocks) is not int or not 0 <= blocks <= 0x7FFFFFFF:
        raise TelemetrySchemaError("getblockchaininfo blocks height is invalid")

    headers = _opt_nonneg_int(payload.get("headers"))
    vp = _opt_nonneg_float(payload.get("verificationprogress"))
    if vp is not None:
        vp = min(1.0, vp)
    ibd = payload.get("initialblockdownload")
    ibd_val = ibd if type(ibd) is bool else None
    best = payload.get("bestblockhash")
    best_hash = best if isinstance(best, str) and _HASH64_RE.fullmatch(best) else None

    return BlockchainTelemetry(
        chain=chain,
        blocks=blocks,
        headers=headers,
        verification_progress=vp,
        initial_block_download=ibd_val,
        best_block_hash=best_hash,
    )


def parse_mining_info(payload: Any, expected_blocks: int | None = None) -> MiningNetworkTelemetry:
    """Validate TX17 ``getmininginfo`` response (matches rpc_client.py L680-L690)."""
    if type(payload) is not dict:
        raise TelemetrySchemaError("getmininginfo must return a JSON object")
    if payload.get("chain") != TESTNET.chain_id:
        raise TelemetrySchemaError("getmininginfo chain does not match vaqyron-testnet")
    blocks = payload.get("blocks")
    if type(blocks) is not int or not 0 <= blocks <= 0x7FFFFFFF:
        raise TelemetrySchemaError("getmininginfo blocks is invalid")
    if expected_blocks is not None and blocks != expected_blocks:
        raise TelemetrySchemaError("getmininginfo height disagrees with getblockchaininfo")

    next_block = payload.get("next")
    if type(next_block) is not dict:
        raise TelemetrySchemaError("getmininginfo.next object is missing")
    next_height = next_block.get("height")
    next_bits = next_block.get("bits")
    if type(next_height) is not int or next_height != blocks + 1:
        raise TelemetrySchemaError("getmininginfo.next.height is inconsistent")
    if not isinstance(next_bits, str) or not _HEX8_RE.fullmatch(next_bits):
        raise TelemetrySchemaError("getmininginfo.next.bits is invalid")

    difficulty = _opt_nonneg_float(payload.get("difficulty"))
    raw_nhps = _opt_nonneg_float(payload.get("networkhashps"))
    network_hashps = raw_nhps if (raw_nhps is not None and raw_nhps > 0.0) else None

    return MiningNetworkTelemetry(
        blocks=blocks,
        next_height=next_height,
        next_bits=next_bits.lower(),
        difficulty=difficulty,
        network_hashps=network_hashps,
    )


def parse_wallet_balances(
    *,
    getbalances_payload: Any = None,
    getwalletinfo_payload: Any = None,
) -> WalletBalanceTelemetry:
    """Parse spendable/immature balances from modern ``getbalances`` or legacy ``getwalletinfo``."""
    if type(getbalances_payload) is dict:
        mine = getbalances_payload.get("mine")
        if type(mine) is dict:
            trusted = _opt_nonneg_float(mine.get("trusted"))
            immature = _opt_nonneg_float(mine.get("immature"))
            unconfirmed = _opt_nonneg_float(mine.get("untrusted_pending"))
            if trusted is not None or immature is not None:
                return WalletBalanceTelemetry(
                    available=trusted,
                    immature=immature,
                    unconfirmed=unconfirmed,
                    source="getbalances",
                )

    if type(getwalletinfo_payload) is dict:
        balance = _opt_nonneg_float(getwalletinfo_payload.get("balance"))
        immature = _opt_nonneg_float(getwalletinfo_payload.get("immature_balance"))
        unconfirmed = _opt_nonneg_float(getwalletinfo_payload.get("unconfirmed_balance"))
        if balance is not None or immature is not None:
            return WalletBalanceTelemetry(
                available=balance,
                immature=immature,
                unconfirmed=unconfirmed,
                source="getwalletinfo",
            )

    return WalletBalanceTelemetry(
        available=None,
        immature=None,
        unconfirmed=None,
        source="unavailable",
    )


def parse_connection_count(payload: Any) -> int | None:
    """Validate ``getconnectioncount`` non-negative integer."""
    return _opt_nonneg_int(payload)


def parse_recent_transactions(payload: Any, *, limit: int = MAX_RECENT_TRANSACTIONS) -> list[dict[str, Any]]:
    """Sanitize bounded ``listtransactions`` rows strictly for UI display (never lifetime totals)."""
    if type(payload) is not list:
        raise TelemetrySchemaError("listtransactions must return a JSON array")
    bounded = min(max(1, int(limit)), MAX_RECENT_TRANSACTIONS)
    sanitized: list[dict[str, Any]] = []
    for item in payload[-bounded:]:
        if type(item) is not dict:
            continue
        category = item.get("category")
        if category not in {"generate", "immature", "orphan", "receive", "send"}:
            continue
        amount = item.get("amount")
        if type(amount) not in (int, float) or not math.isfinite(float(amount)):
            continue
        txid = item.get("txid")
        if not isinstance(txid, str) or not _HASH64_RE.fullmatch(txid):
            continue
        confirmations = item.get("confirmations")
        if type(confirmations) is not int:
            continue
        ts = _opt_nonneg_int(item.get("time"))
        addr = item.get("address")
        fee = item.get("fee")
        fee_val = (
            round(abs(float(fee)), 8)
            if type(fee) in (int, float) and math.isfinite(float(fee))
            else None
        )
        tx_status = (
            "pending"
            if confirmations == 0
            else ("confirmed" if confirmations > 0 else "conflicted")
        )
        sanitized.append(
            {
                "category": category,
                "amount": round(float(amount), 8),
                "confirmations": confirmations,
                "status": tx_status,
                "txid": txid,
                "address": addr if isinstance(addr, str) and len(addr) <= 128 else None,
                "fee": fee_val,
                "time": ts,
                "blockheight": _opt_nonneg_int(item.get("blockheight")),
            }
        )
    return list(reversed(sanitized))


class IncrementalCoinbaseRewardLedger:
    """Accurate all-time mining reward tracker via ``listsinceblock``.

    Avoids undercounting when a wallet has more than 50 transactions by
    cursoring ``lastblock`` incrementally and deduplicating coinbase outputs
    by ``(txid, vout)``.
    """

    def __init__(self) -> None:
        self._last_block_hash: str | None = None
        # Maps (txid, vout) -> (category, amount_float)
        self._coinbase_outputs: dict[tuple[str, int], tuple[str, float]] = {}

    @property
    def last_block_hash(self) -> str | None:
        return self._last_block_hash

    def update_from_rpc(self, rpc: GuiCoreRpcReader) -> tuple[float, int]:
        """Advance ledger using ``listsinceblock`` (including ``removed`` for reorgs).

        Handles blockchain reorganizations atomically by processing
        ``listsinceblock.removed`` first, then upserting confirmed/immature
        coinbase outputs and pruning orphaned or zero/negative-confirmation
        entries so duplicate or orphaned rewards are never counted.
        """
        validate_gui_core_rpc_method("listsinceblock", wallet=True)
        # Bitcoin Core listsinceblock(blockhash, target_confirmations, include_watchonly, include_removed)
        params = [self._last_block_hash, 1, False, True] if self._last_block_hash else []
        response = rpc.call("listsinceblock", params, wallet=True)
        if type(response) is not dict:
            raise TelemetrySchemaError("listsinceblock must return a JSON object")
        txs = response.get("transactions")
        if type(txs) is not list:
            raise TelemetrySchemaError("listsinceblock.transactions must be a list")
        removed = response.get("removed", [])
        if type(removed) is not list:
            raise TelemetrySchemaError("listsinceblock.removed must be a list when present")

        staged = dict(self._coinbase_outputs)

        # 1. Process reorg-disconnected entries in ``removed`` first
        for item in removed:
            if type(item) is not dict:
                continue
            txid = item.get("txid")
            vout = item.get("vout")
            if isinstance(txid, str) and _HASH64_RE.fullmatch(txid) and type(vout) is int and vout >= 0:
                staged.pop((txid, vout), None)

        # 2. Process active/updated entries in ``transactions``
        for tx in txs:
            if type(tx) is not dict:
                continue
            category = tx.get("category")
            txid = tx.get("txid")
            vout = tx.get("vout")
            amount = tx.get("amount")
            confirmations = tx.get("confirmations")
            if (
                not isinstance(txid, str)
                or not _HASH64_RE.fullmatch(txid)
                or type(vout) is not int
                or vout < 0
            ):
                continue
            key = (txid, vout)
            if (
                category == "orphan"
                or tx.get("abandoned") is True
                or (type(confirmations) is int and confirmations <= 0)
            ):
                staged.pop(key, None)
                continue
            if (
                category in {"generate", "immature"}
                and type(amount) in (int, float)
                and math.isfinite(float(amount))
                and float(amount) >= 0.0
                and (confirmations is None or (type(confirmations) is int and confirmations >= 1))
            ):
                staged[key] = (category, float(amount))

        self._coinbase_outputs = staged
        lastblock = response.get("lastblock")
        if isinstance(lastblock, str) and _HASH64_RE.fullmatch(lastblock):
            self._last_block_hash = lastblock

        total_rewards = round(sum(amt for _, amt in self._coinbase_outputs.values()), 8)
        return total_rewards, len(self._coinbase_outputs)

    def totals(self) -> tuple[float, int]:
        total_rewards = round(sum(amt for _, amt in self._coinbase_outputs.values()), 8)
        return total_rewards, len(self._coinbase_outputs)


def read_sanitized_events(
    event_log_path: Path | None,
    *,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Read and schema-filter sanitized JSONL events from TX17 ``events.jsonl``."""
    if event_log_path is None or not event_log_path.is_file():
        return []
    bounded = min(max(1, int(limit)), MAX_RECENT_EVENTS)
    records: list[dict[str, Any]] = []
    try:
        lines = event_log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    for line in lines[-bounded:]:
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if type(obj) is not dict:
            continue
        event_type = obj.get("event")
        fields = obj.get("fields")
        ts = obj.get("timestamp")
        if (
            event_type not in _EVENT_FIELDS
            or type(fields) is not dict
            or not isinstance(ts, str)
        ):
            continue
        allowed_keys = _EVENT_FIELDS[event_type]
        clean_fields = {k: v for k, v in fields.items() if k in allowed_keys}
        records.append({"timestamp": ts, "event": event_type, "fields": clean_fields})
    return records


class GuiTelemetryAssembler:
    """Assembles a verified, sanitized ``gui_snapshot`` without fabricating metrics."""

    def __init__(
        self,
        *,
        rpc: GuiCoreRpcReader,
        status_reader: Callable[[], MiningBackendStatus],
        runtime_state_reader: Callable[[], str],
        power_state_reader: Callable[[], dict[str, Any]],
        event_log_path: Path | None = None,
        reward_ledger: IncrementalCoinbaseRewardLedger | None = None,
        memory_mb_reader: Callable[[], dict[str, float | None]] | None = None,
        include_wallet_rpc: bool = True,
    ) -> None:
        require_activation_allowed("testnet")
        self._rpc = rpc
        self._status_reader = status_reader
        self._runtime_state_reader = runtime_state_reader
        self._power_state_reader = power_state_reader
        self._event_log_path = event_log_path
        self._ledger = reward_ledger or IncrementalCoinbaseRewardLedger()
        self._memory_mb_reader = memory_mb_reader
        self._include_wallet_rpc = bool(include_wallet_rpc)

    def _safe_rpc(
        self,
        method: str,
        params: list[Any] | None = None,
        *,
        wallet: bool = False,
        miner_read: bool = False,
    ) -> Any:
        if miner_read:
            validate_gui_miner_read_method(method)
        else:
            validate_gui_core_rpc_method(method, wallet=wallet)
        try:
            return self._rpc.call(method, params, wallet=wallet)
        except Exception:
            return None

    def counter_version(self):
        status = self._status_reader()
        return (status.state, status.submitted_blocks, status.accepted_blocks,
                status.confirmed_blocks, status.rejected_blocks, status.stale_blocks)

    def build_snapshot(
        self,
        *,
        prefetched_blockchain_info: Any = None,
    ) -> dict[str, Any]:
        status = self._status_reader()
        if type(status) is not MiningBackendStatus:
            raise TelemetrySchemaError("invalid MiningBackendStatus snapshot")

        chain_raw = (
            prefetched_blockchain_info
            if prefetched_blockchain_info is not None
            else self._safe_rpc("getblockchaininfo")
        )
        chain_info = parse_blockchain_info(chain_raw) if chain_raw is not None else None

        mining_raw = self._safe_rpc("getmininginfo", miner_read=True)
        mining_info = (
            parse_mining_info(
                mining_raw,
                expected_blocks=chain_info.blocks if chain_info else None,
            )
            if mining_raw is not None
            else None
        )

        if self._include_wallet_rpc:
            peers = parse_connection_count(self._safe_rpc("getconnectioncount"))
            balances_raw = self._safe_rpc("getbalances", wallet=True)
            walletinfo_raw = (
                self._safe_rpc("getwalletinfo", wallet=True)
                if balances_raw is None
                else None
            )
            balances = parse_wallet_balances(
                getbalances_payload=balances_raw,
                getwalletinfo_payload=walletinfo_raw,
            )
            total_rewards: float | None = None
            lifetime_blocks: int | None = None
            try:
                total_rewards, lifetime_blocks = self._ledger.update_from_rpc(self._rpc)
            except Exception:
                total_rewards, lifetime_blocks = None, None
            tx_raw = self._safe_rpc("listtransactions", ["*", MAX_RECENT_TRANSACTIONS, 0, False], wallet=True)
            recent_txs = (
                parse_recent_transactions(tx_raw, limit=MAX_RECENT_TRANSACTIONS)
                if tx_raw is not None
                else []
            )
        else:
            peers = None
            balances = WalletBalanceTelemetry(
                available=None,
                immature=None,
                unconfirmed=None,
                source="unavailable",
            )
            total_rewards = None
            lifetime_blocks = None
            recent_txs = []

        mem = self._memory_mb_reader() if callable(self._memory_mb_reader) else {}
        power = self._power_state_reader()

        return {
            "network": {
                "name": TESTNET.name,
                "chain_id": TESTNET.chain_id,
                "genesis_hash": TESTNET.genesis_hash,
                "mainnet_disabled": True,
                "approved_peers": list(TESTNET.approved_peers),
                "bestblockhash": chain_info.best_block_hash if chain_info else None,
                "blocks": chain_info.blocks if chain_info else None,
                "headers": chain_info.headers if chain_info else None,
                "verification_progress": chain_info.verification_progress if chain_info else None,
                "initial_block_download": chain_info.initial_block_download if chain_info else None,
                "difficulty": mining_info.difficulty if mining_info else None,
                "network_hashps": mining_info.network_hashps if mining_info else None,
                "connected_peers": peers,
            },
            "consensus": {
                "pow_algorithm": TESTNET_CONSENSUS.pow_algorithm,
                "pow_version": TESTNET_CONSENSUS.pow_version,
                "pow_n": TESTNET_CONSENSUS.pow_n,
                "pow_r": TESTNET_CONSENSUS.pow_r,
                "pow_personalization": TESTNET_CONSENSUS.pow_personalization.decode("ascii"),
                "target_spacing_seconds": TESTNET_CONSENSUS.target_spacing_seconds,
                "target_timespan_seconds": TESTNET_CONSENSUS.target_timespan_seconds,
                "initial_subsidy_vqrn": TESTNET_CONSENSUS.initial_subsidy_satoshis / 100_000_000,
                "coinbase_maturity": TESTNET_CONSENSUS.coinbase_maturity,
                "max_money_vqrn": TESTNET_CONSENSUS.max_money_satoshis / 100_000_000,
                "asert_enabled": TESTNET_CONSENSUS.asert_enabled,
                "enforce_bip94": TESTNET_CONSENSUS.enforce_bip94,
            },
            "mining": {
                "runtime_state": self._runtime_state_reader(),
                "core_ready": status.core_ready,
                "wallet_ready": status.wallet_ready,
                "synchronized": status.synchronized,
                "hashrate": status.hashrate,
                "uptime_seconds": status.uptime_seconds,
                "worker_count": status.worker_count,
                "max_supported_threads": 1,
                "multi_thread_deferred": True,
                "attempts": status.attempts,
                "submitted_blocks": status.submitted_blocks,
                "confirmed_blocks": status.confirmed_blocks,
                "accepted_blocks": status.accepted_blocks,
                "rejected_blocks": status.rejected_blocks,
                "stale_blocks": status.stale_blocks,
                "error": status.error,
            },
            "wallet": {
                "wallet_name": TESTNET.wallet_name,
                "payout_address": status.payout_address,
                "available_balance": balances.available,
                "immature_balance": balances.immature,
                "unconfirmed_balance": balances.unconfirmed,
                "balance_source": balances.source,
                "lifetime_mining_rewards": total_rewards,
                "lifetime_mined_blocks": lifetime_blocks,
                "recent_transactions": recent_txs,
                "testnet_no_monetary_value": True,
            },
            "host": {
                "on_battery": power.get("on_battery"),
                "pause_on_battery": power.get("pause_on_battery"),
                "stop_on_logout": power.get("stop_on_logout"),
                "paused_by_battery": power.get("paused_by_battery"),
                "core_memory_mb": mem.get("core_memory_mb"),
                "miner_memory_mb": mem.get("miner_memory_mb"),
                # Unsupported without privileged/kernel sensors: always None (Unavailable).
                "cpu_temperature_c": None,
            },
            "links": {
                "website": "https://vaqyron.com",
                "explorer": "https://explorer.vaqyron.com",
            },
        }

    def recent_events(self, limit: int = 50) -> dict[str, Any]:
        return {
            "events": read_sanitized_events(self._event_log_path, limit=limit),
        }
