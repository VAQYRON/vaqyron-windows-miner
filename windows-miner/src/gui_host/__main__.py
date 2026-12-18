"""Per-user dashboard. Only CoreOwner can supply wallet data or execute backup."""
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from gui_backend.gui_broker import (
    GUI_BROKER_PIPE_NAME, SNAPSHOT_FAILURES, GuiBrokerAuthorizationError, GuiBrokerTimeoutError,
)
from tx17_integration.hardened_bridge import BoundedGuiPipeClient, HardenedLiveBridgeServer


class DashboardClient:
    def __init__(self, installation_id):
        self.miner = BoundedGuiPipeClient(installation_id=installation_id)
        self.owner = BoundedGuiPipeClient(installation_id=installation_id,
                                          pipe_name=GUI_BROKER_PIPE_NAME + "-CoreOwner")

    @staticmethod
    def _read(client, stage, started):
        data = None
        category = "invalid_response"
        try:
            reply = client.call("gui_snapshot", deadline=started + 3.0)
            if not isinstance(reply, dict):
                raise ValueError("invalid response")
            if (reply.get("ok") is True and reply.get("schema_version") == 1
                    and reply.get("operation") == "gui_snapshot" and isinstance(reply.get("data"), dict)):
                data = reply["data"]
                category = "ok"
            elif reply.get("error") in ("unauthorized", "snapshot_busy", "replay_rejected", "internal_error", "timeout"):
                category = reply["error"]
            elif isinstance(reply.get("error"), str) and reply["error"] in SNAPSHOT_FAILURES:
                stage += "." + reply["error"]
                category = "snapshot_rejected"
        except GuiBrokerAuthorizationError:
            category = "unauthorized"
        except (GuiBrokerTimeoutError, TimeoutError):
            category = "timeout"
        except (OSError, RuntimeError, ValueError):
            category = "transport"
        elapsed = round((time.monotonic() - started) * 1000)
        if elapsed >= 3000:
            data, category = None, "timeout"
        return data, dict(stage=stage, category=category, elapsed_ms=elapsed,
                          remaining_ms=max(0, 3000 - elapsed))

    def call(self, operation, extra=None):
        if operation == "wallet_backup_trigger":
            return self.owner.call(operation, extra)
        if operation != "gui_snapshot":
            return self.miner.call(operation, extra)
        started = time.monotonic()
        with ThreadPoolExecutor(max_workers=1) as pool:
            for attempt in range(2):
                future = pool.submit(self._read, self.owner, "CoreOwner", started)
                miner, md = self._read(self.miner, "Miner", started)
                owner, od = future.result()
                if attempt or not owner or not miner:
                    break
                state = miner.get("consistency")
                if (not isinstance(state, dict) or state.get("consistent") is not True
                        or state.get("tip_hash") == owner.get("tip")):
                    break
                # A block can arrive between independent cache fills. Let the
                # cached side expire and verify BOTH peers again, at most once.
                waits = []
                for entry in (state, owner):
                    ttl, age = entry.get("max_freshness_seconds"), entry.get("freshness_age_seconds")
                    if (entry.get("cache_hit") is True and type(ttl) in (int, float)
                            and type(age) in (int, float) and 0 <= age <= ttl <= 2):
                        waits.append(ttl - age + 0.02)
                if not waits or time.monotonic() + max(waits) + 0.1 >= started + 3.0:
                    break
                time.sleep(max(waits))
        diag = [md, od]
        if attempt:
            md["tip_recheck"] = od["tip_recheck"] = True
        if miner is not None and (not isinstance(miner.get("mining"), dict)
                or not isinstance(miner.get("consistency", {}), dict)):
            md["category"] = "invalid_response"
            miner = None
        consistency = (miner or {}).get("consistency") or {}
        tip = consistency.get("tip_hash")
        valid_tip = isinstance(tip, str) and bool(re.fullmatch("[0-9a-f]{64}", tip))
        if owner is not None:
            if (not isinstance(owner.get("tip"), str) or not re.fullmatch("[0-9a-f]{64}", owner["tip"])
                    or not isinstance(owner.get("wallet"), dict)
                    or owner["wallet"].get("ownership_verified") is not True
                    or not owner["wallet"].get("payout_address")):
                od["category"] = "invalid_wallet"
                owner = None
            elif miner is not None and (not valid_tip or consistency.get("consistent") is not True or owner["tip"] != tip):
                od["category"] = "tip_mismatch"
                owner = None
        if miner is None:
            return dict(ok=False, error="broker_offline", diagnostics=diag,
                        owner_wallet=owner["wallet"] if owner else None)
        miner["wallet"] = {"balance_source": "unavailable", "testnet_no_monetary_value": True}
        host_section = miner.setdefault("host", {})
        host_section["core_cpu_percent"] = None
        host_section["core_memory_mb"] = None
        if owner:
            miner["wallet"] = owner["wallet"]
            if owner.get("connected_peers") is not None:
                miner.setdefault("network", {})["connected_peers"] = owner["connected_peers"]
            if isinstance(owner.get("resources"), dict):
                host_section["core_cpu_percent"] = owner["resources"].get("core_cpu_percent")
                host_section["core_memory_mb"] = owner["resources"].get("core_memory_mb")
        return dict(ok=True, operation=operation, schema_version=1, data=miner, diagnostics=diag)


def main():
    from gui_host.native_custody_ui import NativeCustodyWorkflow
    from gui_host.service_start import Recovery
    gui = Path(__file__).resolve().parents[2]
    installation_id = (gui / "installation-id.txt").read_text(encoding="ascii").strip()
    custody = NativeCustodyWorkflow(installation_id=installation_id)
    bridge = HardenedLiveBridgeServer(recovery=Recovery(), pipe_client=DashboardClient(installation_id),
                                      custody_launcher=custody.launch_async,
                                      send_status_reader=custody.last_send_status,
                                      address_handler=custody,
                                      dashboard_html_path=gui / "dashboard_live.html")
    bridge.start()
    try:
        return subprocess.call([str(gui / "VaqyronDashboard.exe"), "--url",
                                bridge.bootstrap_url], cwd=gui)
    finally:
        bridge.stop()


if __name__ == "__main__":
    raise SystemExit(main())
