"""Only the verified production bootstrap constructs this service component."""
import copy
import ctypes
import math
import queue
import threading
import time
import winreg

from core.hybrid_service_broker import HybridBrokerClient, HybridBrokerStatus
from gui_backend.gui_broker import GuiBrokerError, GuiSnapshotFailure, Win32GuiNamedPipeBoundary
from gui_backend.gui_lifecycle import GuiLifecycleCoordinator, compose_gui_broker_server
from gui_backend.gui_telemetry import GuiTelemetryAssembler
from gui_host.win32_host_telemetry import Win32HostTelemetry, Win32ProcessResourceTracker
from miner.backend_status import MiningBackendState, MiningBackendStatus
from miner.hybrid_miner_adapter import (
    HybridMinerAdapterError,
    HybridMinerReadinessCancelledError,
    wait_for_hybrid_broker_readiness,
)
from service_integration.consistent_telemetry import AtomicTelemetrySnapshotCoordinator, SnapshotConsistencyError
from service_integration.service_power_session import (
    ServicePowerAndSessionController, _GUID_ACDC_BYTES, _POWERBROADCAST_SETTING,
    SERVICE_CONTROL_POWEREVENT, SERVICE_CONTROL_SESSIONCHANGE,
    PBT_POWERSETTINGCHANGE, WTS_SESSION_LOGOFF,
)


def operator_sids():
    # Provisioned by an administrator. Never trust the connecting user to enroll.
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\VAQYRON\Testnet") as key:
        values, kind = winreg.QueryValueEx(key, "GuiOperatorSids")
    if kind != winreg.REG_MULTI_SZ:
        raise ValueError("invalid GUI operator policy")
    return tuple(values)


def _is_authenticated_ready(status, configuration=None) -> bool:
    """Verify full authenticated readiness (identity, genesis, freshness, core, wallet, sync, payout)."""
    if type(status) is not HybridBrokerStatus:
        return False
    if configuration is not None:
        if (
            status.installation_id != configuration.installation_id
            or status.network != configuration.network.name
            or status.genesis != configuration.network.genesis_hash
        ):
            return False
    if (
        status.observed_at is not None
        and (
            type(status.observed_at) not in (int, float)
            or not math.isfinite(float(status.observed_at))
            or abs(time.time() - float(status.observed_at)) > 30.0
        )
    ):
        return False
    return (
        status.core_ready is True
        and status.wallet_ready is True
        and status.synchronized is True
        and status.payout_ready is True
        and isinstance(status.payout_address, str)
        and bool(status.payout_address)
    )


class ProductionController:
    def __init__(self, component, session, broker, *, configuration=None):
        self.component = component
        self.session = session
        self.broker = broker
        self.configuration = configuration
        self.started = None
        self.initial_attempts = 0
        self.ready = None
        self.readiness_error = None

    def bind_runtime(self, component, session):
        self.component = component
        self.session = session

    def start(self, worker_count=1):
        if type(worker_count) is not int or worker_count != 1:
            return False
        if self.component is None or self.session is None:
            return False
        if self.component.server_running:
            return False
        try:
            current = self.broker.status()
        except Exception:
            return False
        self.ready = current
        # Never start hashing before full authenticated readiness is verified.
        if not _is_authenticated_ready(current, self.configuration):
            return False
        if self.component.start_server() is not True:
            return False
        self.initial_attempts = self.session.total_attempts
        self.started = time.monotonic()
        return True

    def stop(self):
        self.started = None
        if self.component is None:
            return True
        return self.component.stop_server()

    def status(self):
        running = bool(self.component is not None and self.component.server_running)
        history = self.session.history if self.session is not None else ()
        ready = self.ready
        elapsed = time.monotonic() - self.started if self.started is not None else None
        attempts = self.session.total_attempts if self.session is not None else 0
        accepted = sum(item.accepted for item in history)
        if self.readiness_error is not None:
            state = MiningBackendState.FAILED
        elif running:
            state = MiningBackendState.RUNNING
        elif self.started is not None:
            state = MiningBackendState.FAILED
        elif self.component is None:
            state = MiningBackendState.STARTING
        else:
            state = MiningBackendState.STOPPED
        return MiningBackendStatus(
            state=state,
            core_ready=bool(ready and ready.core_ready),
            wallet_ready=bool(ready and ready.wallet_ready),
            synchronized=bool(ready and ready.synchronized),
            payout_address=ready.payout_address if ready else None,
            hashrate=((attempts - self.initial_attempts) / elapsed
                      if running and elapsed and attempts > self.initial_attempts else None),
            uptime_seconds=elapsed,
            worker_count=int(running),
            attempts=attempts,
            accepted_blocks=accepted,
            submitted_blocks=accepted,
            confirmed_blocks=sum(item.confirmed for item in history),
            error=self.readiness_error,
        )


class GuiMinerService:
    role = "miner"

    def __init__(
        self,
        component,
        composition,
        broker,
        *,
        configuration=None,
        installation_authorization_id=None,
        session_composer=None,
        readiness_poll_interval_seconds=1.0,
        snapshot_cache_ttl_seconds=1.5,
        clock=time.monotonic,
    ):
        self.native = component
        self._configuration = configuration or (component.configuration if component is not None else None)
        self.installation_authorization_id = (
            installation_authorization_id
            or (component.installation_authorization_id if component is not None else "deferred")
        )
        self._session_composer = session_composer
        self._readiness_poll_interval = float(readiness_poll_interval_seconds)
        self._snapshot_cache_ttl = max(0.0, min(2.0, float(snapshot_cache_ttl_seconds)))
        self._clock = clock
        self._snapshot_lock = threading.Lock()
        self._poll = threading.local()
        self._cache_generation = 0
        self._snapshot_cache = None  # (observed_mono, counter_version, snapshot_dict)
        self._snapshot_inflight = None
        self._broker_status_observed_mono = 0.0
        self.controller = ProductionController(
            component,
            composition.session if composition is not None else None,
            broker,
            configuration=self._configuration,
        )
        self.rpc_call = composition.telemetry_call if composition is not None else None
        self.cancel = threading.Event()
        self.events = queue.SimpleQueue()
        self.threads = []
        self.notification = None
        self.online = threading.Event()
        self._readiness_lock = threading.Lock()
        self._readiness_phase = "ready" if component is not None else "starting"
        self._readiness_detail = (
            "Core, wallet, genesis, payout, and synchronization verified"
            if component is not None
            else "Waiting for authenticated Core, wallet, and synchronization readiness..."
        )
        self._readiness_started_at = time.monotonic()
        self._readiness_verified = component is not None
        self._external_cancellation = None
        self._miner_resource_tracker = Win32ProcessResourceTracker()
        try:
            self._miner_resource_tracker.sample_self_tree()
        except Exception:
            pass

    def _sample_miner_resources(self) -> dict:
        try:
            res = self._miner_resource_tracker.sample_self_tree()
            return {
                "miner_cpu_percent": res.get("cpu_percent"),
                "miner_memory_mb": res.get("memory_mb"),
            }
        except Exception:
            return {"miner_cpu_percent": None, "miner_memory_mb": None}

    def _on_readiness_progress(self, phase: str, detail: str) -> None:
        with self._readiness_lock:
            self._readiness_phase = phase
            self._readiness_detail = detail

    def readiness_progress(self) -> dict:
        with self._readiness_lock:
            wait_seconds = (
                None
                if self._readiness_verified
                else max(0.0, time.monotonic() - self._readiness_started_at)
            )
            return {
                "readiness_phase": self._readiness_phase,
                "readiness_detail": self._readiness_detail,
                "readiness_wait_seconds": wait_seconds,
            }

    def invalidate_snapshot_cache(self) -> None:
        with self._snapshot_lock:
            self._cache_generation += 1
            self._snapshot_cache = None
            self._broker_status_observed_mono = 0.0

    def _overlay_live_state(self, snapshot: dict, *, age_seconds: float, cache_hit: bool) -> dict:
        out = copy.deepcopy(snapshot)
        status = self.controller.status()
        mining = out.setdefault("mining", {})
        mining.update(
            {
                "runtime_state": self.lifecycle.current_runtime_state(),
                "core_ready": status.core_ready,
                "wallet_ready": status.wallet_ready,
                "synchronized": status.synchronized,
                "hashrate": status.hashrate,
                "uptime_seconds": status.uptime_seconds,
                "worker_count": status.worker_count,
                "attempts": status.attempts,
                "submitted_blocks": status.submitted_blocks,
                "confirmed_blocks": status.confirmed_blocks,
                "accepted_blocks": status.accepted_blocks,
                "rejected_blocks": status.rejected_blocks,
                "stale_blocks": status.stale_blocks,
                "error": status.error,
            }
        )
        mining.update(self.readiness_progress())
        power = self.lifecycle.power_state()
        host_update = {
            "on_battery": power.get("on_battery"),
            "pause_on_battery": power.get("pause_on_battery"),
            "stop_on_logout": power.get("stop_on_logout"),
            "paused_by_battery": power.get("paused_by_battery"),
        }
        host_update.update(self._sample_miner_resources())
        out.setdefault("host", {}).update(host_update)
        if isinstance(out.get("consistency"), dict):
            out["consistency"]["freshness_age_seconds"] = round(max(0.0, age_seconds), 4)
            out["consistency"]["max_freshness_seconds"] = self._snapshot_cache_ttl
            out["consistency"]["cache_hit"] = cache_hit
        return out

    def build_snapshot(self):
        deadline = time.monotonic() + 2.9
        while True:
            if time.monotonic() >= deadline:
                raise TimeoutError("miner snapshot deadline")
            now = float(self._clock())
            current_counter = (
                self._base_collector.counter_version()
                if hasattr(self, "_base_collector")
                else None
            )
            with self._snapshot_lock:
                cached = self._snapshot_cache
                inflight = self._snapshot_inflight
                if (
                    cached is not None
                    and self._snapshot_cache_ttl > 0.0
                    and (now - cached[0]) <= self._snapshot_cache_ttl
                    and cached[1] == current_counter
                ):
                    cached_mono, _, cached_snap = cached
                    return self._overlay_live_state(
                        cached_snap,
                        age_seconds=(now - cached_mono),
                        cache_hit=True,
                    )
                if inflight is None:
                    inflight = threading.Event()
                    self._snapshot_inflight = inflight
                    start_gen = self._cache_generation
                    start_counter = current_counter
                    start_mono = now
                    is_leader = True
                else:
                    start_gen = 0
                    start_counter = current_counter
                    start_mono = now
                    is_leader = False
            if not is_leader:
                if not inflight.wait(timeout=max(0, deadline - time.monotonic())):
                    raise TimeoutError("miner snapshot busy")
                continue
            try:
                self._poll.deadline = deadline
                now_leader = float(self._clock())
                need_broker_refresh = (
                    self.controller.ready is None
                    or self._snapshot_cache_ttl <= 0.0
                    or (now_leader - self._broker_status_observed_mono) > self._snapshot_cache_ttl
                )
                broker_refresh_failed = False
                if need_broker_refresh:
                    try:
                        broker = self.controller.broker
                        self.controller.ready = (broker.status(deadline=deadline)
                                                 if isinstance(broker, HybridBrokerClient)
                                                 else broker.status())
                        self._broker_status_observed_mono = float(self._clock())
                    except Exception:
                        broker_refresh_failed = True
                        self.controller.ready = None
                        # Publish unavailable readiness without invalidating this
                        # generation. A concurrent control still cancels delivery.
                        with self._snapshot_lock:
                            self._snapshot_cache = None
                            self._broker_status_observed_mono = 0.0
                if self.rpc_call is None:
                    snapshot = self._base_collector.build_snapshot()
                else:
                    try:
                        snapshot = self.telemetry.build_snapshot()
                    except SnapshotConsistencyError as exc:
                        raise GuiSnapshotFailure("miner_tip") from exc
                    except TimeoutError:
                        raise
                    except (RuntimeError, OSError, ValueError, KeyError) as exc:
                        raise GuiSnapshotFailure("miner_telemetry") from exc
                if time.monotonic() >= deadline:
                    raise TimeoutError("miner snapshot deadline")
                snapshot.setdefault("mining", {}).update(self.readiness_progress())
                snapshot.setdefault("host", {}).update(self._sample_miner_resources())
                if isinstance(snapshot.get("consistency"), dict):
                    snapshot["consistency"]["freshness_age_seconds"] = 0.0
                    snapshot["consistency"]["max_freshness_seconds"] = self._snapshot_cache_ttl
                    snapshot["consistency"]["cache_hit"] = False
                counter_after = (
                    self._base_collector.counter_version()
                    if hasattr(self, "_base_collector")
                    else None
                )
                with self._snapshot_lock:
                    if (
                        not broker_refresh_failed
                        and not self.cancel.is_set()
                        and self._cache_generation == start_gen
                        and counter_after == start_counter
                    ):
                        self._snapshot_cache = (
                            start_mono,
                            counter_after,
                            copy.deepcopy(snapshot),
                        )
                    if self.cancel.is_set() or self._cache_generation != start_gen:
                        raise GuiSnapshotFailure("snapshot_invalidated")
                return snapshot
            finally:
                del self._poll.deadline
                with self._snapshot_lock:
                    if self._snapshot_inflight is inflight:
                        self._snapshot_inflight = None
                    inflight.set()

    def recent_events(self, limit):
        return self.telemetry.recent_events(limit)

    def call(self, method, params=None, *, wallet=False):
        if self.rpc_call is None:
            raise RuntimeError("Miner telemetry RPC unavailable while synchronizing")
        deadline = time.monotonic() + 2
        deadline = min(deadline, getattr(self._poll, "deadline", deadline))
        if deadline <= time.monotonic():
            raise TimeoutError("miner telemetry deadline")
        return self.rpc_call(method, params, wallet=wallet,
                             deadline=deadline, cancellation=self.cancel)

    def bind_status_handle(self, handle):
        self.handle = handle

    def dispatch_control(self, control, event_type, data):
        # HandlerEx owns data only until return. Never wait for mining here.
        if control == SERVICE_CONTROL_POWEREVENT and event_type == PBT_POWERSETTINGCHANGE and data:
            if ctypes.string_at(data, 20) != _GUID_ACDC_BYTES + (4).to_bytes(4, "little"):
                return False
            setting = _POWERBROADCAST_SETTING.from_buffer_copy(ctypes.string_at(data, 24))
        elif control == SERVICE_CONTROL_SESSIONCHANGE and event_type == WTS_SESSION_LOGOFF:
            setting = None
        else:
            return False
        self.events.put((control, event_type, setting))
        return True

    def _controls(self):
        while not self.cancel.is_set():
            event = self.events.get()
            if event is None:
                return
            control, kind, setting = event
            self.power.handle_scm_control(control, kind, ctypes.addressof(setting) if setting else 0)

    def _serve(self):
        transport = Win32GuiNamedPipeBoundary(
            timeout_seconds=1,
            cancellation=self.cancel,
            max_instances=8,
        )
        self.gui.serve_concurrent(
            transport,
            stop_event=self.cancel,
            listening=self.online,
            max_workers=8,
        )

    def _readiness_loop(self, external_cancellation=None):
        """Safe, cancellable Synchronizing/Waiting loop supporting >120s sync without fatal failure."""
        class _CombinedCancel:
            def __init__(self, a, b):
                self._a, self._b = a, b

            def is_set(self):
                return self._a.is_set() or (self._b is not None and self._b.is_set())

            def wait(self, timeout=None):
                if self.is_set():
                    return True
                if self._b is None:
                    return self._a.wait(timeout)
                end = time.monotonic() + (timeout or 0.0)
                while not self.is_set():
                    rem = end - time.monotonic()
                    if rem <= 0:
                        return self.is_set()
                    self._a.wait(min(0.05, rem))
                return self.is_set()

        combined = _CombinedCancel(self.cancel, external_cancellation)
        try:
            status = wait_for_hybrid_broker_readiness(
                broker_client=self.controller.broker,
                configuration=self._configuration,
                timeout_seconds=None,
                poll_interval_seconds=self._readiness_poll_interval,
                cancellation=combined,
                progress_callback=self._on_readiness_progress,
            )
            if combined.is_set():
                return
            self.controller.ready = status
            if self.native is None and callable(self._session_composer):
                self._on_readiness_progress("composing_miner", "Authenticated readiness verified; initializing native miner...")
                component, composition = self._session_composer(combined, self._on_readiness_progress)
                if combined.is_set():
                    return
                self.native = component
                self.controller.bind_runtime(component, composition.session)
                self.rpc_call = composition.telemetry_call
            with self._readiness_lock:
                self._readiness_verified = True
                self._readiness_phase = "ready"
                self._readiness_detail = "Core, wallet, genesis, payout, and synchronization verified"
            if not combined.is_set():
                self.lifecycle.start_mining(automatic=True)
        except HybridMinerReadinessCancelledError:
            return
        except (HybridMinerAdapterError, RuntimeError, OSError, ValueError) as exc:
            # Permanent identity/genesis/authorization mismatch fails closed cleanly
            self.controller.readiness_error = str(exc)
            self._on_readiness_progress("error", str(exc))

    def _ensure_readiness_loop_running(self) -> None:
        """Ensure the cancellable readiness/sync loop is running without duplicating threads."""
        with self._readiness_lock:
            if self.cancel.is_set():
                return
            if self._readiness_verified and self.native is not None:
                return
            if self.controller.readiness_error is not None:
                return
            if any(t.name == "vaqyron-readiness-wait" and t.is_alive() for t in self.threads):
                return
            r_thread = threading.Thread(
                target=self._readiness_loop,
                args=(self._external_cancellation,),
                name="vaqyron-readiness-wait",
                daemon=True,
            )
            r_thread.start()
            self.threads.append(r_thread)

    def start_server(self):
        return self.start_server_with_cancellation(None)

    def start_server_with_cancellation(self, cancellation):
        self._external_cancellation = cancellation
        cfg = self._configuration
        try:
            self.controller.ready = self.controller.broker.status()
        except Exception:
            self.controller.ready = None
        self.lifecycle = GuiLifecycleCoordinator(
            miner_controller=self.controller,
            on_battery=Win32HostTelemetry().power_status()["on_battery"] is not False,
        )
        self.power = ServicePowerAndSessionController(self.lifecycle)
        collector = GuiTelemetryAssembler(
            rpc=self,
            status_reader=self.controller.status,
            runtime_state_reader=self.lifecycle.current_runtime_state,
            power_state_reader=self.lifecycle.power_state,
            include_wallet_rpc=False,
        )
        self._base_collector = collector
        self.telemetry = AtomicTelemetrySnapshotCoordinator(rpc_client=self, base_collector=collector)
        self.gui = compose_gui_broker_server(
            installation_id=cfg.installation_id,
            authorized_sids=operator_sids(),
            owner_sid=cfg.miner_service_sid,
            lifecycle=self.lifecycle,
            telemetry=self,
        )
        for _ctrl_op in ("miner_start", "miner_stop", "set_power_policy"):
            _orig = self.gui._handlers[_ctrl_op]
            def _wrapped_ctrl(req, _fn=_orig, _op=_ctrl_op):
                self.invalidate_snapshot_cache()
                try:
                    if _op == "miner_start" and (
                        self.native is None
                        or not _is_authenticated_ready(self.controller.ready, cfg)
                    ):
                        self._ensure_readiness_loop_running()
                    return _fn(req)
                finally:
                    self.invalidate_snapshot_cache()
            self.gui._handlers[_ctrl_op] = _wrapped_ctrl
        self.user32 = ctypes.WinDLL("user32", use_last_error=True)
        register = self.user32.RegisterPowerSettingNotification
        register.argtypes = (ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint)
        register.restype = ctypes.c_void_p
        self.notification = register(self.handle, _GUID_ACDC_BYTES, 1)
        if not self.notification:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            for target in (self._controls, self._serve):
                thread = threading.Thread(target=target, daemon=True)
                thread.start()
                self.threads.append(thread)
            if not self.online.wait(3):
                raise RuntimeError("GUI broker failed to start")

            if self.native is not None and _is_authenticated_ready(self.controller.ready, cfg):
                result = self.lifecycle.start_mining()
                if not result["accepted"] and result.get("reason") != "battery_protection_active":
                    raise RuntimeError("Miner startup rejected")
            else:
                # Enter safe, cancellable Synchronizing/Waiting state; never hash before readiness!
                self._ensure_readiness_loop_running()

            if not self.server_running:
                raise RuntimeError("GUI broker failed to start")
            return True
        except Exception:
            self.stop_server()
            raise

    @property
    def server_running(self):
        core_threads_alive = self.online.is_set() and all(
            t.is_alive() for t in self.threads if t.name != "vaqyron-readiness-wait"
        )
        return core_threads_alive and (
            self.controller.started is None
            or (self.native is not None and self.native.server_running)
        )

    def readiness_probe(self):
        if not self.server_running:
            return False
        if self.native is not None and self.native.server_running:
            return self.native.readiness_probe()
        return self.controller.started is None

    def stop_server(self):
        self.cancel.set()
        self.invalidate_snapshot_cache()
        self.events.put(None)
        if hasattr(self, "lifecycle"):
            self.lifecycle.set_service_online(False)
        stopped_initial = self.controller.stop()
        if self.notification:
            self.user32.UnregisterPowerSettingNotification(ctypes.c_void_p(self.notification))
            self.notification = None
        for thread in list(self.threads):
            thread.join(4)
        self.online.clear()
        stopped_final = self.controller.stop()
        return stopped_initial and stopped_final and not any(t.is_alive() for t in self.threads)

    @property
    def cleanup_recovery_evidence(self):
        return self.native.cleanup_recovery_evidence if self.native is not None else None

    def cleanup_recovery_probe(self):
        native_clean = True if self.native is None else self.native.cleanup_recovery_probe()
        return not any(t.is_alive() for t in self.threads) and native_clean
