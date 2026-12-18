"""Hardened loopback HTTP-to-Named-Pipe bridge for GUI-04 / Milestone M3.

Security fixes over M2:
- Strict ``Host`` header validation (exact ``127.0.0.1:<port>`` only; blocks DNS rebinding).
- Strict ``Origin`` validation on all API calls (if present, must equal exact ``http://127.0.0.1:<port>``).
- Protected session-token delivery: ``GET /`` requires a one-time CSPRNG bootstrap token
  (``?boot=<token>``) consumed atomically on first document load, preventing other local
  processes from scraping the session token.
- Strict request-body validation: max 4096 bytes (413), JSON Content-Type required (415),
  duplicate JSON key rejection, non-finite float rejection, strict field schema allowlist.
- Bounded HTTP socket timeouts (3.0s) and bounded named-pipe client timeouts (3.0s).
"""

from __future__ import annotations

import copy
import http.server
import json
import math
import secrets
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from gui_backend.gui_broker import (
    GUI_BROKER_PIPE_NAME,
    GuiBrokerError,
    GuiBrokerTimeoutError,
    win32_gui_pipe_client_exchange,
)
from gui_host.win32_host_telemetry import Win32HostTelemetry

MAX_BRIDGE_REQUEST_BYTES = 4096
DEFAULT_SOCKET_TIMEOUT_SECONDS = 3.0

_DASHBOARD_HTML_PATH = (
    Path(__file__).resolve().parents[3]
    / "gui"
    / "dashboard_live.html"
)


class _StrictJsonError(ValueError):
    pass


class _InflightSnapshot:
    __slots__ = ("event", "result")

    def __init__(self) -> None:
        self.event = threading.Event()
        self.result: tuple[int, dict[str, Any]] | None = None


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise _StrictJsonError("duplicate JSON key rejected")
        out[k] = v
    return out


def _parse_strict_json_object(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_BRIDGE_REQUEST_BYTES:
        raise _StrictJsonError("request body exceeds 4096 bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _StrictJsonError("invalid UTF-8") from exc
    try:
        obj = json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=lambda c: (_ for _ in ()).throw(
                _StrictJsonError(f"non-finite constant {c!r}")
            ),
        )
    except _StrictJsonError:
        raise
    except (ValueError, TypeError) as exc:
        raise _StrictJsonError("malformed JSON") from exc
    if type(obj) is not dict:
        raise _StrictJsonError("JSON body must be an object")
    return obj


_HIGH_PRIORITY_OPERATIONS = frozenset(
    {
        "miner_start",
        "miner_stop",
        "set_power_policy",
        "wallet_backup_trigger",
    }
)
_CUSTODY_LAUNCH_ACTIONS = frozenset(
    {
        "export_private_key",
        "export_descriptors",
        "import",
        "encrypted_backup",
        "encrypted_restore",
        "send_vqrn",
    }
)
_SEND_PREFILL_FIELDS = frozenset({"action", "recipient_address", "amount_vqrn", "send_max"})


class BoundedGuiPipeClient:
    """Authorized local Windows Named Pipe client with priority scheduling, bounded total deadlines, and CSPRNG nonces."""

    def __init__(
        self,
        *,
        installation_id: str,
        pipe_name: str = GUI_BROKER_PIPE_NAME,
        timeout_seconds: float = 3.0,
    ) -> None:
        self._installation_id = installation_id
        self._pipe_name = pipe_name
        self._timeout_seconds = float(timeout_seconds)
        self._cond = threading.Condition()
        self._busy = False
        self._high_waiters = 0

    def _acquire_gate(self, *, high_priority: bool, deadline: float) -> None:
        with self._cond:
            if high_priority:
                self._high_waiters += 1
            try:
                while self._busy or (not high_priority and self._high_waiters > 0):
                    remaining = deadline - time.monotonic()
                    if remaining <= 0.0:
                        raise GuiBrokerTimeoutError("pipe client lock acquisition timed out")
                    self._cond.wait(timeout=remaining)
                self._busy = True
            finally:
                if high_priority:
                    self._high_waiters -= 1

    def _release_gate(self) -> None:
        with self._cond:
            self._busy = False
            self._cond.notify_all()

    def call(
        self,
        operation: str,
        extra: dict[str, Any] | None = None,
        *,
        priority: bool | None = None,
        deadline: float | None = None,
    ) -> dict[str, Any]:
        high_priority = (
            bool(priority)
            if priority is not None
            else (operation in _HIGH_PRIORITY_OPERATIONS)
        )
        limit = time.monotonic() + max(0.05, self._timeout_seconds)
        deadline = limit if deadline is None else min(deadline, limit)
        self._acquire_gate(high_priority=high_priority, deadline=deadline)
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                raise GuiBrokerTimeoutError("pipe request deadline expired before transmission")
            payload: dict[str, Any] = {
                "operation": operation,
                "installation_id": self._installation_id,
                "nonce": "m5db-" + secrets.token_hex(16),
                "issued_at": time.time(),
            }
            if extra:
                payload.update(extra)
            raw_req = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8")
            raw_resp = win32_gui_pipe_client_exchange(
                self._pipe_name,
                raw_req,
                timeout_seconds=remaining,
            )
            return json.loads(raw_resp.decode("ascii"))
        finally:
            self._release_gate()


class HardenedLiveBridgeServer:
    """Security-hardened 127.0.0.1 bridge serving the live approved VAQYRON dashboard."""

    def __init__(
        self,
        *,
        pipe_client: BoundedGuiPipeClient,
        recovery=None,
        custody_launcher=None,
        send_status_reader=None,
        address_handler=None,
        host_telemetry: Win32HostTelemetry | None = None,
        port: int = 0,
        socket_timeout_seconds: float = DEFAULT_SOCKET_TIMEOUT_SECONDS,
        dashboard_html_path: Path | None = None,
    ) -> None:
        if (
            type(socket_timeout_seconds) not in (int, float)
            or not math.isfinite(float(socket_timeout_seconds))
            or not 0.5 <= float(socket_timeout_seconds) <= 15.0
        ):
            raise ValueError("socket_timeout_seconds must be in [0.5, 15.0]")
        self._pipe_client = pipe_client
        self._recovery = recovery
        self._custody_launcher = custody_launcher
        self._send_status_reader = send_status_reader
        self._address_handler = address_handler
        self._host_telemetry = host_telemetry or Win32HostTelemetry()
        self._socket_timeout = float(socket_timeout_seconds)
        self._session_token = secrets.token_hex(24)
        self._bootstrap_token = secrets.token_hex(24)
        self._bootstrap_lock = threading.Lock()
        self._bootstrap_consumed = False
        self._control_lock = threading.Lock()
        self._snapshot_coalesce_lock = threading.Lock()
        self._snapshot_inflight: "_InflightSnapshot | None" = None
        html_path = dashboard_html_path or _DASHBOARD_HTML_PATH
        self._assets_dir = html_path.parent / "assets"
        self._static_assets: dict[str, tuple[str, bytes]] = {}
        for rel_url, rel_file, mime in (
            ("/assets/fonts/CascadiaMono.ttf", Path("fonts") / "CascadiaMono.ttf", "font/ttf"),
            ("/assets/vaqyron-logo.png", Path("vaqyron-logo.png"), "image/png"),
        ):
            asset_file = self._assets_dir / rel_file
            if asset_file.is_file():
                self._static_assets[rel_url] = (mime, asset_file.read_bytes())
        self._html_bytes = (
            html_path.read_text(encoding="utf-8")
            .replace("__VAQYRON_SESSION_TOKEN__", self._session_token)
            .encode("utf-8")
        )
        self._server = self._build_server(port)
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        return int(self._server.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def bootstrap_url(self) -> str:
        """One-time launch URL passed exclusively to the trusted local WebView2 host."""
        return f"{self.base_url}/?boot={self._bootstrap_token}"

    @property
    def session_token(self) -> str:
        return self._session_token

    def start(self) -> str:
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.1},
            name="vaqyron-m3-hardened-bridge",
            daemon=True,
        )
        self._thread.start()
        return self.bootstrap_url

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)

    def _consume_bootstrap_token(self, provided: str) -> bool:
        with self._bootstrap_lock:
            if self._bootstrap_consumed:
                return False
            if not secrets.compare_digest(provided, self._bootstrap_token):
                return False
            self._bootstrap_consumed = True
            return True

    @staticmethod
    def _finalize_host_resources(host: dict[str, Any]) -> None:
        """Compute Total VAQYRON RAM only when all 3 component measurements are available."""
        parts = (
            host.get("miner_memory_mb"),
            host.get("core_memory_mb"),
            host.get("gui_memory_mb"),
        )
        if all(type(v) in (int, float) and v >= 0 for v in parts):
            host["total_vaqyron_memory_mb"] = round(sum(float(v) for v in parts), 1)
        else:
            host["total_vaqyron_memory_mb"] = None

    def _offline_snapshot_payload(self) -> dict[str, Any]:
        try:
            host = self._host_telemetry.snapshot()
        except Exception:
            host = {}
        host["miner_cpu_percent"] = None
        host["miner_memory_mb"] = None
        host["core_cpu_percent"] = None
        host["core_memory_mb"] = None
        host["total_vaqyron_memory_mb"] = None
        try:
            recovery = self._recovery.status() if self._recovery else None
        except Exception:
            recovery = None
        return {
            "ok": False,
            "error": "broker_offline",
            "host": host,
            "recovery": recovery,
        }

    def _fetch_coalesced_snapshot(self) -> tuple[int, dict[str, Any]]:
        """Coalesce concurrent in-flight /api/snapshot requests with per-generation binding."""
        with self._snapshot_coalesce_lock:
            slot = self._snapshot_inflight
            if slot is None:
                slot = _InflightSnapshot()
                self._snapshot_inflight = slot
                is_leader = True
            else:
                is_leader = False
        if not is_leader:
            if slot.event.wait(timeout=self._socket_timeout) and slot.result is not None:
                try:
                    return slot.result[0], copy.deepcopy(slot.result[1])
                except Exception:
                    return 503, self._offline_snapshot_payload()
            return 503, self._offline_snapshot_payload()
        status_code = 503
        payload: dict[str, Any] = {"ok": False, "error": "broker_offline"}
        try:
            payload = self._offline_snapshot_payload()
            resp = self._pipe_client.call("gui_snapshot")
            if resp.get("ok") and isinstance(resp.get("data"), dict):
                if self._recovery:
                    self._recovery.authenticated_snapshot()
                try:
                    host_snap = self._host_telemetry.snapshot()
                except Exception:
                    host_snap = {}
                host_dict = resp["data"].setdefault("host", {})
                host_dict.update(host_snap)
                self._finalize_host_resources(host_dict)
            elif self._recovery:
                resp["recovery"] = self._recovery.status()
            status_code, payload = 200, resp
        except (GuiBrokerError, OSError):
            status_code = 503
            payload = self._offline_snapshot_payload()
        finally:
            try:
                copied = copy.deepcopy(payload)
                slot.result = (status_code, copied)
            except Exception:
                slot.result = (503, {"ok": False, "error": "broker_offline"})
            finally:
                with self._snapshot_coalesce_lock:
                    if self._snapshot_inflight is slot:
                        self._snapshot_inflight = None
                slot.event.set()
        return status_code, payload

    def _build_server(self, port: int) -> http.server.ThreadingHTTPServer:
        parent = self

        class HardenedHandler(http.server.BaseHTTPRequestHandler):
            timeout = parent._socket_timeout

            def setup(self) -> None:
                super().setup()
                self.connection.settimeout(parent._socket_timeout)

            def log_message(self, format: str, *args: Any) -> None:
                return  # Never log tokens or URLs

            def _expected_host(self) -> str:
                return f"127.0.0.1:{parent.port}"

            def _expected_origin(self) -> str:
                return f"http://127.0.0.1:{parent.port}"

            def _validate_host_and_origin(self, *, require_api_origin_check: bool) -> bool:
                host = (self.headers.get("Host") or "").strip()
                if host != self._expected_host():
                    self._send_json(403, {"ok": False, "error": "invalid_host"})
                    return False
                origin = self.headers.get("Origin")
                if origin is not None and origin.strip() != self._expected_origin():
                    self._send_json(403, {"ok": False, "error": "invalid_origin"})
                    return False
                if require_api_origin_check:
                    sec_fetch = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
                    if sec_fetch and sec_fetch not in {"same-origin", "none"}:
                        self._send_json(403, {"ok": False, "error": "cross_site_rejected"})
                        return False
                return True

            def _send_security_headers(self) -> None:
                self.send_header("Cache-Control", "no-store, no-cache, private")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")

            def _send_json(self, status: int, obj: dict[str, Any]) -> None:
                data = json.dumps(obj, separators=(",", ":"), allow_nan=False).encode("utf-8")
                self.send_response(status)
                self._send_security_headers()
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _check_token(self) -> bool:
                return secrets.compare_digest(
                    self.headers.get("X-VAQYRON-Token", ""),
                    parent._session_token,
                )

            def do_GET(self) -> None:
                parsed = urlparse(self.path)
                path = parsed.path
                if path == "/":
                    if not self._validate_host_and_origin(require_api_origin_check=False):
                        return
                    qs = parse_qs(parsed.query)
                    boot = qs.get("boot", [""])[0]
                    if not parent._consume_bootstrap_token(boot):
                        self._send_json(403, {"ok": False, "error": "bootstrap_token_required"})
                        return
                    self.send_response(200)
                    self._send_security_headers()
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header(
                        "Content-Security-Policy",
                        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
                    )
                    self.send_header("Content-Length", str(len(parent._html_bytes)))
                    self.end_headers()
                    self.wfile.write(parent._html_bytes)
                    return

                if path in parent._static_assets:
                    if not self._validate_host_and_origin(require_api_origin_check=False):
                        return
                    mime, payload = parent._static_assets[path]
                    self.send_response(200)
                    self._send_security_headers()
                    self.send_header("Content-Type", mime)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return

                if not self._validate_host_and_origin(require_api_origin_check=True):
                    return
                if not self._check_token():
                    self._send_json(403, {"ok": False, "error": "forbidden"})
                    return

                if path == "/api/snapshot":
                    status_code, payload = parent._fetch_coalesced_snapshot()
                    self._send_json(status_code, payload)
                    return

                if path == "/api/events":
                    try:
                        resp = parent._pipe_client.call("recent_events", {"limit": 50})
                        self._send_json(200, resp)
                    except (GuiBrokerError, OSError):
                        self._send_json(503, {"ok": False, "error": "broker_offline"})
                    return

                if path == "/api/wallet/send-status":
                    if callable(parent._send_status_reader):
                        self._send_json(200, {"ok": True, "data": parent._send_status_reader()})
                    else:
                        self._send_json(200, {"ok": True, "data": {"state": "idle"}})
                    return

                if path == "/api/wallet/addresses":
                    if parent._address_handler is None or not callable(getattr(parent._address_handler, "address_history", None)):
                        self._send_json(503, {"ok": False, "error": "address_history_unavailable"})
                        return
                    try:
                        self._send_json(200, parent._address_handler.address_history())
                    except (GuiBrokerError, OSError):
                        self._send_json(503, {"ok": False, "error": "broker_offline"})
                    return

                self._send_json(404, {"ok": False, "error": "not_found"})

            def do_POST(self) -> None:
                if not self._validate_host_and_origin(require_api_origin_check=True):
                    return
                if not self._check_token():
                    self._send_json(403, {"ok": False, "error": "forbidden"})
                    return

                ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
                if ctype != "application/json":
                    self._send_json(415, {"ok": False, "error": "json_content_type_required"})
                    return

                raw_len = self.headers.get("Content-Length")
                try:
                    length = int(raw_len) if raw_len is not None else 0
                except ValueError:
                    self._send_json(400, {"ok": False, "error": "invalid_content_length"})
                    return
                if length < 0 or length > MAX_BRIDGE_REQUEST_BYTES:
                    self._send_json(413, {"ok": False, "error": "payload_too_large"})
                    return

                body = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    req_data = _parse_strict_json_object(body)
                except _StrictJsonError:
                    self._send_json(400, {"ok": False, "error": "invalid_json_body"})
                    return

                path = urlparse(self.path).path
                try:
                    if path == "/api/service/start" and parent._recovery:
                        if self.headers.get("Origin") != self._expected_origin():
                            self._send_json(403, {"ok": False, "error": "invalid_origin"})
                            return
                        if req_data or not length:
                            self._send_json(400, {"ok": False, "error": "unexpected_fields"})
                            return
                        result = parent._recovery.request()
                        self._send_json(202 if result["ok"] else 409, result)
                    elif path == "/api/miner/start":
                        if req_data:
                            self._send_json(400, {"ok": False, "error": "unexpected_fields"})
                            return
                        if not parent._control_lock.acquire(blocking=False):
                            self._send_json(409, {"ok": False, "error": "command_in_progress"})
                            return
                        try:
                            self._send_json(200, parent._pipe_client.call("miner_start"))
                        finally:
                            parent._control_lock.release()
                    elif path == "/api/miner/stop":
                        if req_data:
                            self._send_json(400, {"ok": False, "error": "unexpected_fields"})
                            return
                        if not parent._control_lock.acquire(blocking=False):
                            self._send_json(409, {"ok": False, "error": "command_in_progress"})
                            return
                        try:
                            self._send_json(200, parent._pipe_client.call("miner_stop"))
                        finally:
                            parent._control_lock.release()
                    elif path == "/api/open-external":
                        if set(req_data.keys()) != {"url"} or type(req_data["url"]) is not str:
                            self._send_json(400, {"ok": False, "error": "invalid_external_url"})
                            return
                        parsed_ext = urlparse(req_data["url"])
                        if parsed_ext.scheme != "https" or parsed_ext.hostname not in {"vaqyron.com", "explorer.vaqyron.com"}:
                            self._send_json(403, {"ok": False, "error": "external_host_not_allowed"})
                            return
                        import os
                        os.startfile(req_data["url"])  # type: ignore[attr-defined]
                        self._send_json(200, {"ok": True, "opened": True})
                    elif path == "/api/power-policy":
                        if set(req_data.keys()) != {"pause_on_battery", "stop_on_logout"} or (
                            type(req_data["pause_on_battery"]) is not bool
                            or type(req_data["stop_on_logout"]) is not bool
                        ):
                            self._send_json(400, {"ok": False, "error": "invalid_power_policy"})
                            return
                        self._send_json(
                            200,
                            parent._pipe_client.call("set_power_policy", req_data),
                        )
                    elif path == "/api/wallet/backup":
                        if req_data:
                            self._send_json(400, {"ok": False, "error": "unexpected_fields"})
                            return
                        self._send_json(200, parent._pipe_client.call("wallet_backup_trigger"))
                    elif path == "/api/wallet/new-address":
                        if req_data:
                            self._send_json(400, {"ok": False, "error": "unexpected_fields"})
                            return
                        if parent._address_handler is None or not callable(getattr(parent._address_handler, "new_receiving_address", None)):
                            self._send_json(503, {"ok": False, "error": "address_generation_unavailable"})
                            return
                        self._send_json(200, parent._address_handler.new_receiving_address())
                    elif path == "/api/wallet/custody/launch":
                        action = req_data.get("action")
                        if type(action) is not str or action not in _CUSTODY_LAUNCH_ACTIONS:
                            self._send_json(400, {"ok": False, "error": "invalid_custody_action"})
                            return
                        if action == "send_vqrn":
                            if not set(req_data.keys()).issubset(_SEND_PREFILL_FIELDS):
                                self._send_json(400, {"ok": False, "error": "invalid_send_fields"})
                                return
                            rec = req_data.get("recipient_address", "")
                            amt = req_data.get("amount_vqrn", "")
                            smax = req_data.get("send_max", False)
                            if (
                                type(rec) is not str
                                or len(rec) > 128
                                or type(amt) not in (str, int, float, type(None))
                                or type(smax) is not bool
                            ):
                                self._send_json(400, {"ok": False, "error": "invalid_send_fields"})
                                return
                            if not callable(parent._custody_launcher):
                                self._send_json(503, {"ok": False, "error": "custody_unavailable"})
                                return
                            result = parent._custody_launcher(
                                "send_vqrn",
                                {"recipient_address": rec, "amount_vqrn": amt, "send_max": smax},
                            )
                            self._send_json(200 if result.get("ok") else 409, result)
                            return
                        if set(req_data.keys()) != {"action"}:
                            self._send_json(400, {"ok": False, "error": "invalid_custody_action"})
                            return
                        if not callable(parent._custody_launcher):
                            self._send_json(503, {"ok": False, "error": "custody_unavailable"})
                            return
                        # Zero secrets cross the WebView HTTP bridge; launches native Win32 dialog only.
                        result = parent._custody_launcher(action)
                        self._send_json(200 if result.get("ok") else 409, result)
                    else:
                        self._send_json(404, {"ok": False, "error": "not_found"})
                except (GuiBrokerError, OSError):
                    self._send_json(503, {"ok": False, "error": "broker_offline"})

        return http.server.ThreadingHTTPServer(("127.0.0.1", port), HardenedHandler)
