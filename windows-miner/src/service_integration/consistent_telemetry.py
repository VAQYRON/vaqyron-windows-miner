from __future__ import annotations

import inspect
import threading
import time
from datetime import datetime, timezone
from typing import Any


class SnapshotConsistencyError(RuntimeError):
    """Raised when a consistent chain-tip snapshot cannot be obtained within retries."""


class AtomicTelemetrySnapshotCoordinator:
    """Serializes telemetry collection and enforces bestblockhash double-check consistency."""

    def __init__(
        self,
        *,
        rpc_client: Any,
        base_collector: Any,
        max_retries: int = 4,
    ) -> None:
        self._rpc = rpc_client
        self._collector = base_collector
        self._max_retries = max(1, int(max_retries))
        self._lock = threading.RLock()
        self._seq = 0
        self._total_consistency_retries = 0
        self._last_tip_hash: str | None = None

    @property
    def total_consistency_retries(self) -> int:
        with self._lock:
            return self._total_consistency_retries

    @property
    def last_tip_hash(self) -> str | None:
        with self._lock:
            return self._last_tip_hash

    def recent_events(self, limit):
        return self._collector.recent_events(limit=limit)

    def build_snapshot(self):
        with self._lock:
            build = self._collector.build_snapshot
            try:
                accepts_prefetch = "prefetched_blockchain_info" in inspect.signature(build).parameters
            except (TypeError, ValueError):
                accepts_prefetch = False
            for attempt in range(self._max_retries):
                before = self._collector.counter_version()
                chain_before = self._rpc.call("getblockchaininfo")
                tip = chain_before["bestblockhash"]
                snap = (
                    build(prefetched_blockchain_info=chain_before)
                    if accepts_prefetch
                    else build()
                )
                after = self._rpc.call("getblockchaininfo")["bestblockhash"]
                if (tip and tip == after == snap["network"]["bestblockhash"]
                        and before == self._collector.counter_version()):
                    self._seq += 1
                    self._last_tip_hash = tip
                    snap["consistency"] = dict(consistent=True, tip_hash=tip,
                        snapshot_seq=self._seq, retries_used=attempt,
                        observed_at_utc=datetime.now(timezone.utc).isoformat())
                    return snap
                self._total_consistency_retries += 1
                time.sleep(0.02)
            raise SnapshotConsistencyError("unstable chain tip or miner counters")
