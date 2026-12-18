"""Authorized local-user named-pipe GUI broker for VAQYRON GUI-02 / M1.

Security invariants:
- Dedicated pipe endpoint ``\\\\.\\pipe\\VAQYRON-testnet-gui-broker``; internal
  ``\\\\.\\pipe\\VAQYRON-testnet-broker`` SDDL is completely untouched.
- Protected DACL (``D:P``) grants access ONLY to SY, BA, and explicitly
  authorized local user / operator-group SIDs (``S-1-5-21-...``). Broad groups
  such as IU (``S-1-5-4``), AU (``S-1-5-11``), Everyone (``S-1-1-0``), and
  Anonymous are unconditionally rejected.
- ``PIPE_REJECT_REMOTE_CLIENTS`` (0x00000008) is enforced at CreateNamedPipeW
  and checked on every request.
- OS-derived client SID + PID + process creation time attestation.
- Bounded JSON framing (4096 B request / 16384 B response), duplicate-key
  rejection, non-finite float rejection, 30s replay window, and bounded nonce
  cache.
- Fixed 6-operation allowlist:
  ``gui_snapshot``, ``miner_start``, ``miner_stop``, ``set_power_policy``,
  ``wallet_backup_trigger``, ``recent_events``.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import json
import math
import os
import re
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Protocol

from config.network_profiles import require_activation_allowed

GUI_BROKER_PIPE_NAME = r"\\.\pipe\VAQYRON-testnet-gui-broker"
MAX_GUI_REQUEST_BYTES = 4096
MAX_GUI_RESPONSE_BYTES = 16384
DEFAULT_REPLAY_WINDOW_SECONDS = 30.0
MAX_REPLAY_NONCES = 4096

# Win32 CreateNamedPipeW flags
PIPE_ACCESS_DUPLEX = 0x00000003
FILE_FLAG_OVERLAPPED = 0x40000000
PIPE_TYPE_BYTE = 0x00000000
PIPE_READMODE_BYTE = 0x00000000
PIPE_WAIT = 0x00000000
PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
GUI_PIPE_MODE_FLAGS = (
    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS
)
_ERROR_IO_PENDING = 997
_ERROR_PIPE_CONNECTED = 535
_WAIT_OBJECT_0 = 0
_WAIT_TIMEOUT = 0x102
_SE_GROUP_ENABLED = 0x00000004
_SE_GROUP_USE_FOR_DENY_ONLY = 0x00000010

_LOCAL_SID_RE = re.compile(r"^S-1-5-21-(?:\d+-){2}\d+-\d+$", re.IGNORECASE)
_INSTALLATION_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_FORBIDDEN_BROAD_SIDS = frozenset(
    {
        "S-1-1-0",    # Everyone (WD)
        "S-1-5-4",    # Interactive Users (IU)
        "S-1-5-7",    # Anonymous (AN)
        "S-1-5-11",   # Authenticated Users (AU)
        "S-1-5-32-545",  # Builtin Users (BU)
        "S-1-5-32-546",  # Builtin Guests (BG)
        "WD",
        "IU",
        "AN",
        "AU",
        "BU",
        "BG",
    }
)

ALLOWED_GUI_OPERATIONS = frozenset(
    {
        "gui_snapshot",
        "miner_start",
        "miner_stop",
        "set_power_policy",
        "wallet_backup_trigger",
        "recent_events",
    }
)

_COMMON_FIELDS = frozenset({"operation", "installation_id", "nonce", "issued_at"})
_OPERATION_SCHEMAS: dict[str, frozenset[str]] = {
    "gui_snapshot": _COMMON_FIELDS,
    "miner_start": _COMMON_FIELDS,
    "miner_stop": _COMMON_FIELDS,
    "set_power_policy": _COMMON_FIELDS | frozenset({"pause_on_battery", "stop_on_logout"}),
    "wallet_backup_trigger": _COMMON_FIELDS,
    "recent_events": _COMMON_FIELDS | frozenset({"limit"}),
}


class GuiBrokerError(RuntimeError):
    """Sanitized GUI broker protocol or transport error."""


SNAPSHOT_FAILURES = frozenset({
    "wallet_readiness", "wallet_history", "wallet_balance", "wallet_identity",
    "wallet_tip", "miner_tip", "miner_telemetry", "snapshot_invalidated",
})


class GuiSnapshotFailure(GuiBrokerError):
    """Only fixed stage names may cross the authenticated GUI boundary."""


class GuiBrokerAuthorizationError(GuiBrokerError):
    """Caller identity, SDDL, or remote-client check failed."""


class GuiBrokerReplayError(GuiBrokerError):
    """Request nonce was replayed or timestamp is outside the replay window."""


class GuiBrokerValidationError(GuiBrokerError):
    """Request framing, JSON schema, or argument validation failed."""


class GuiBrokerTimeoutError(GuiBrokerError):
    """Named-pipe connect, read, or write exceeded its bounded deadline."""


class GuiBrokerCancelledError(GuiBrokerError):
    """Named-pipe wait was cleanly cancelled."""


@dataclass(frozen=True, slots=True)
class GuiClientAttestation:
    """OS-derived identity of the local named-pipe client."""

    client_sid: str
    client_pid: int
    client_creation_time: int
    is_remote_client: bool = False
    client_group_sids: tuple[str, ...] = ()


class GuiPipeTransport(Protocol):
    """Abstract named-pipe boundary for real Win32 and deterministic tests."""

    def create_server(self, pipe_name: str, sddl: str, pipe_mode: int) -> int: ...
    def accept_client(self, handle: int) -> GuiClientAttestation: ...
    def read_message(self, handle: int, max_bytes: int) -> bytes: ...
    def write_message(self, handle: int, data: bytes) -> None: ...
    def disconnect_and_close(self, handle: int) -> None: ...


def validate_authorized_local_sids(authorized_sids: tuple[str, ...] | frozenset[str]) -> tuple[str, ...]:
    """Ensure every authorized SID is an explicit local user/group SID (S-1-5-21-...)."""
    if not isinstance(authorized_sids, (tuple, frozenset, list)) or not authorized_sids:
        raise GuiBrokerAuthorizationError(
            "at least one explicit authorized local user or operator group SID is required"
        )
    normalized: list[str] = []
    seen: set[str] = set()
    for sid in authorized_sids:
        if type(sid) is not str or not sid:
            raise GuiBrokerAuthorizationError("authorized SID must be a non-empty string")
        upper = sid.upper()
        if upper in _FORBIDDEN_BROAD_SIDS:
            raise GuiBrokerAuthorizationError(
                f"broad/interactive principal {sid!r} is prohibited on GUI broker pipe"
            )
        if not _LOCAL_SID_RE.fullmatch(sid):
            raise GuiBrokerAuthorizationError(
                f"authorized SID {sid!r} must be an explicit local SID (S-1-5-21-...)"
            )
        if upper not in seen:
            seen.add(upper)
            normalized.append(sid)
    return tuple(normalized)


def build_gui_broker_sddl(
    authorized_sids: tuple[str, ...] | frozenset[str],
    *,
    owner_sid: str = "SY",
) -> str:
    """Build protected SDDL allowing SY, BA, and explicit local authorized SIDs only."""
    valid_sids = validate_authorized_local_sids(authorized_sids)
    service = re.fullmatch(r"S-1-5-80-(?:[0-9]+-){4}[0-9]+", owner_sid)
    if not service and owner_sid not in {"SY", "BA"} and not _LOCAL_SID_RE.fullmatch(owner_sid):
        raise GuiBrokerAuthorizationError("invalid pipe owner SID")
    aces = [
        "(A;;0x001F01FF;;;SY)",  # SYSTEM full control
        "(A;;0x001F01FF;;;BA)",  # Built-in Administrators full control
    ]
    if service:
        # Restricted service tokens need an explicit ACE. Let Windows assign the owner.
        aces.append(f"(A;;0x001F01FF;;;{owner_sid})")
    for sid in valid_sids:
        # FILE_GENERIC_READ | FILE_GENERIC_WRITE (0x0012019F) for local pipe client
        aces.append(f"(A;;0x0012019F;;;{sid})")
    return ("" if service else f"O:{owner_sid}") + "D:P" + "".join(aces)


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise GuiBrokerValidationError("duplicate JSON key rejected")
        result[key] = value
    return result


def decode_gui_request(raw_bytes: bytes) -> dict[str, Any]:
    """Decode and validate bounded JSON request framing."""
    if type(raw_bytes) is not bytes:
        raise GuiBrokerValidationError("request payload must be bytes")
    if not raw_bytes or len(raw_bytes) > MAX_GUI_REQUEST_BYTES:
        raise GuiBrokerValidationError("request payload size exceeds 4096-byte limit")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise GuiBrokerValidationError("request payload is not valid UTF-8") from exc
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=lambda c: (_ for _ in ()).throw(
                GuiBrokerValidationError(f"non-finite JSON constant {c!r} rejected")
            ),
        )
    except GuiBrokerValidationError:
        raise
    except (ValueError, TypeError) as exc:
        raise GuiBrokerValidationError("request payload is malformed JSON") from exc
    if type(parsed) is not dict:
        raise GuiBrokerValidationError("request payload must be a JSON object")
    return parsed


def encode_gui_response(payload: dict[str, Any]) -> bytes:
    """Encode sanitized JSON response with strict size and finite-number bounds."""
    if type(payload) is not dict:
        raise GuiBrokerError("response payload must be a JSON object")
    try:
        raw = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError) as exc:
        raise GuiBrokerError("response serialization failed") from exc
    if len(raw) > MAX_GUI_RESPONSE_BYTES:
        raise GuiBrokerError("response exceeds 16384-byte bound")
    return raw


class GuiBrokerServer:
    """Narrowly scoped, authenticated local-user GUI broker server."""

    def __init__(
        self,
        *,
        installation_id: str,
        authorized_sids: tuple[str, ...] | frozenset[str],
        handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]],
        pipe_name: str = GUI_BROKER_PIPE_NAME,
        owner_sid: str = "SY",
        replay_window_seconds: float = DEFAULT_REPLAY_WINDOW_SECONDS,
        clock: Callable[[], float] = time.time,
        network: str = "testnet",
    ) -> None:
        require_activation_allowed(network)
        if network != "testnet":
            raise GuiBrokerAuthorizationError("MAINNET is disabled")
        if type(installation_id) is not str or not _INSTALLATION_ID_RE.fullmatch(installation_id):
            raise GuiBrokerValidationError("invalid installation_id")
        if type(pipe_name) is not str or not pipe_name.startswith(r"\\.\pipe\VAQYRON-testnet-gui-broker"):
            raise GuiBrokerValidationError("noncanonical GUI broker pipe name")
        if (
            type(replay_window_seconds) not in (int, float)
            or not math.isfinite(float(replay_window_seconds))
            or not 1.0 <= float(replay_window_seconds) <= 60.0
        ):
            raise GuiBrokerValidationError("invalid replay window")
        expected_operations = ({"gui_snapshot", "wallet_backup_trigger"}
                               if pipe_name == GUI_BROKER_PIPE_NAME + "-CoreOwner"
                               else ALLOWED_GUI_OPERATIONS)
        if set(handlers.keys()) != expected_operations or any(
            not callable(fn) for fn in handlers.values()
        ):
            raise GuiBrokerValidationError("handlers must match the exact 6-operation allowlist")

        self._installation_id = installation_id
        self._authorized_sids = validate_authorized_local_sids(authorized_sids)
        self._authorized_sids_cf = frozenset(s.casefold() for s in self._authorized_sids)
        self._sddl = build_gui_broker_sddl(self._authorized_sids, owner_sid=owner_sid)
        self._pipe_name = pipe_name
        self._handlers = dict(handlers)
        self._replay_window = float(replay_window_seconds)
        self._clock = clock
        self._lock = threading.Lock()
        self._seen_nonces: dict[str, float] = {}

    @property
    def pipe_name(self) -> str:
        return self._pipe_name

    @property
    def security_descriptor(self) -> str:
        return self._sddl

    @property
    def pipe_mode_flags(self) -> int:
        return GUI_PIPE_MODE_FLAGS

    def _verify_client(self, attestation: GuiClientAttestation) -> None:
        if type(attestation) is not GuiClientAttestation:
            raise GuiBrokerAuthorizationError("client attestation is required")
        if attestation.is_remote_client is not False:
            raise GuiBrokerAuthorizationError("remote named-pipe clients are rejected")
        if (
            type(attestation.client_pid) is not int
            or attestation.client_pid <= 0
            or type(attestation.client_creation_time) is not int
            or attestation.client_creation_time <= 0
        ):
            raise GuiBrokerAuthorizationError("client process identity is invalid")
        if type(attestation.client_sid) is not str or not attestation.client_sid:
            raise GuiBrokerAuthorizationError("client SID is invalid")
        if type(attestation.client_group_sids) is not tuple or any(
            type(g) is not str or not g for g in attestation.client_group_sids
        ):
            raise GuiBrokerAuthorizationError("client group SIDs are invalid")

        user_authorized = attestation.client_sid.casefold() in self._authorized_sids_cf
        group_authorized = any(
            g.casefold() in self._authorized_sids_cf for g in attestation.client_group_sids
        )
        if not (user_authorized or group_authorized):
            raise GuiBrokerAuthorizationError(
                "client SID and enabled token group memberships are not authorized for GUI broker"
            )

    def _validate_and_record_request(self, req: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        operation = req.get("operation")
        if type(operation) is not str or operation not in self._handlers:
            raise GuiBrokerValidationError("unsupported GUI broker operation")
        expected_fields = _OPERATION_SCHEMAS[operation]
        if set(req.keys()) != expected_fields:
            raise GuiBrokerValidationError("request fields do not match operation schema")

        installation_id = req["installation_id"]
        if type(installation_id) is not str or installation_id != self._installation_id:
            raise GuiBrokerAuthorizationError("installation_id mismatch")

        nonce = req["nonce"]
        if type(nonce) is not str or not _NONCE_RE.fullmatch(nonce):
            raise GuiBrokerValidationError("request nonce format is invalid")

        issued_at = req["issued_at"]
        if type(issued_at) not in (int, float) or not math.isfinite(float(issued_at)):
            raise GuiBrokerValidationError("request issued_at timestamp is invalid")

        now = float(self._clock())
        age = now - float(issued_at)
        if age < -1.0 or age > self._replay_window:
            raise GuiBrokerReplayError("request timestamp is outside the 30-second replay window")

        if operation == "set_power_policy":
            if (
                type(req["pause_on_battery"]) is not bool
                or type(req["stop_on_logout"]) is not bool
            ):
                raise GuiBrokerValidationError("set_power_policy flags must be booleans")
        elif operation == "recent_events":
            limit = req["limit"]
            if type(limit) is not int or not 1 <= limit <= 100:
                raise GuiBrokerValidationError("recent_events limit must be an integer in [1, 100]")

        with self._lock:
            stale = [
                k for k, ts in self._seen_nonces.items() if now - ts > self._replay_window
            ]
            for k in stale:
                del self._seen_nonces[k]
            if nonce in self._seen_nonces:
                raise GuiBrokerReplayError("request nonce replay detected")
            if len(self._seen_nonces) >= MAX_REPLAY_NONCES:
                oldest = min(self._seen_nonces, key=self._seen_nonces.get)
                del self._seen_nonces[oldest]
            self._seen_nonces[nonce] = now

        return operation, req

    def handle_raw_request(
        self,
        raw_bytes: bytes,
        attestation: GuiClientAttestation,
        *,
        snapshot_slots: threading.BoundedSemaphore | None = None,
    ) -> bytes:
        """Process one bounded request and return a sanitized JSON response."""
        acquired_snapshot_slot = False
        try:
            self._verify_client(attestation)
            req = decode_gui_request(raw_bytes)
            operation, validated = self._validate_and_record_request(req)
            if operation == "gui_snapshot" and snapshot_slots is not None:
                if not snapshot_slots.acquire(blocking=False):
                    return encode_gui_response(
                        {"schema_version": 1, "ok": False, "error": "snapshot_busy"}
                    )
                acquired_snapshot_slot = True
            result = self._handlers[operation](validated)
            if type(result) is not dict:
                raise GuiBrokerError("handler returned non-object result")
            return encode_gui_response(
                {
                    "schema_version": 1,
                    "ok": True,
                    "operation": operation,
                    "data": result,
                }
            )
        except GuiSnapshotFailure as exc:
            stage = str(exc)
            return encode_gui_response({"schema_version": 1, "ok": False,
                "error": stage if stage in SNAPSHOT_FAILURES else "internal_error"})
        except TimeoutError:
            return encode_gui_response({"schema_version": 1, "ok": False, "error": "timeout"})
        except GuiBrokerAuthorizationError:
            return encode_gui_response(
                {"schema_version": 1, "ok": False, "error": "unauthorized"}
            )
        except GuiBrokerReplayError:
            return encode_gui_response(
                {"schema_version": 1, "ok": False, "error": "replay_rejected"}
            )
        except GuiBrokerValidationError:
            return encode_gui_response(
                {"schema_version": 1, "ok": False, "error": "invalid_request"}
            )
        except Exception:
            return encode_gui_response(
                {"schema_version": 1, "ok": False, "error": "internal_error"}
            )
        finally:
            if acquired_snapshot_slot and snapshot_slots is not None:
                snapshot_slots.release()

    def serve_once(self, transport: GuiPipeTransport, *, listening=None) -> bytes:
        """Accept one named-pipe client, read, attest (OS requires ReadFile before impersonation), dispatch, respond."""
        handle = transport.create_server(
            self._pipe_name,
            self._sddl,
            GUI_PIPE_MODE_FLAGS,
        )
        try:
            if listening is not None:
                listening.set()
            raw = transport.read_message(handle, MAX_GUI_REQUEST_BYTES)
            attestation = transport.accept_client(handle)
            response = self.handle_raw_request(raw, attestation)
            transport.write_message(handle, response)
            return response
        finally:
            transport.disconnect_and_close(handle)

    def serve_concurrent(
        self,
        transport: Any,
        *,
        stop_event: threading.Event,
        listening=None,
        max_workers: int = 8,
        max_snapshot_workers: int | None = None,
        shutdown_timeout_seconds: float = 3.0,
    ) -> None:
        """Accept named-pipe clients concurrently; reserve worker capacity for controls and bound shutdown."""
        total_workers = max(1, int(max_workers))
        if max_snapshot_workers is None:
            snap_limit = max(1, total_workers // 2) if total_workers >= 2 else 1
        else:
            snap_limit = max(1, min(int(max_snapshot_workers), max(1, total_workers - 1) if total_workers >= 2 else 1))
        slots = threading.BoundedSemaphore(total_workers)
        snapshot_slots = threading.BoundedSemaphore(snap_limit)
        workers_lock = threading.Lock()
        workers: set[threading.Thread] = set()

        def _handle_connected(handle: int) -> None:
            try:
                raw = transport.read_connected_message(handle, MAX_GUI_REQUEST_BYTES)
                attestation = transport.accept_client(handle)
                response = self.handle_raw_request(
                    raw,
                    attestation,
                    snapshot_slots=snapshot_slots,
                )
                transport.write_message(handle, response)
            except (GuiBrokerError, OSError, RuntimeError, ValueError):
                pass
            finally:
                try:
                    transport.disconnect_and_close(handle)
                finally:
                    slots.release()
                    with workers_lock:
                        workers.discard(threading.current_thread())

        try:
            while not stop_event.is_set():
                if not slots.acquire(timeout=0.05):
                    continue
                handle = None
                handed_off = False
                try:
                    handle = transport.create_server(
                        self._pipe_name,
                        self._sddl,
                        GUI_PIPE_MODE_FLAGS,
                    )
                    if listening is not None:
                        listening.set()
                    transport.connect_client(handle)
                    worker = threading.Thread(
                        target=_handle_connected,
                        args=(handle,),
                        daemon=True,
                    )
                    with workers_lock:
                        workers.add(worker)
                    worker.start()
                    handed_off = True
                except (GuiBrokerError, OSError, RuntimeError, ValueError):
                    if listening is not None and not listening.is_set():
                        raise
                    stop_event.wait(0.03)
                finally:
                    if not handed_off:
                        if handle is not None:
                            try:
                                transport.disconnect_and_close(handle)
                            except Exception:
                                pass
                        slots.release()
        finally:
            shutdown_deadline = time.monotonic() + max(0.05, float(shutdown_timeout_seconds))
            with workers_lock:
                active = list(workers)
            for worker in active:
                remaining = max(0.0, shutdown_deadline - time.monotonic())
                worker.join(timeout=remaining)


def get_current_windows_user_sid() -> str:
    """Return the OS-derived SID string of the current Windows process token."""
    if os.name != "nt":
        raise GuiBrokerError("Windows OS required for token SID inspection")
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    TOKEN_QUERY = 0x0008
    TokenUser = 1

    class _SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    class _TOKEN_USER(ctypes.Structure):
        _fields_ = [("User", _SID_AND_ATTRIBUTES)]

    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.LPWSTR),
    ]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)
    ):
        raise GuiBrokerError("OpenProcessToken failed")
    try:
        needed = wintypes.DWORD(0)
        advapi32.GetTokenInformation(token, TokenUser, None, 0, ctypes.byref(needed))
        buf = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(
            token, TokenUser, buf, needed.value, ctypes.byref(needed)
        ):
            raise GuiBrokerError("GetTokenInformation failed")
        tu = ctypes.cast(buf, ctypes.POINTER(_TOKEN_USER)).contents
        sid_ptr = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(tu.User.Sid, ctypes.byref(sid_ptr)):
            raise GuiBrokerError("ConvertSidToStringSidW failed")
        try:
            return str(sid_ptr.value)
        finally:
            kernel32.LocalFree(sid_ptr)
    finally:
        kernel32.CloseHandle(token)


class Win32GuiNamedPipeBoundary:
    """Native Win32 overlapped named-pipe boundary with bounded deadlines, cancellation, and TokenGroups attestation."""

    def __init__(
        self,
        *,
        timeout_seconds: float = 5.0,
        cancellation: threading.Event | None = None,
        max_instances: int = 1,
    ) -> None:
        if os.name != "nt":
            raise GuiBrokerError("Win32GuiNamedPipeBoundary requires Windows")
        if (
            type(timeout_seconds) not in (int, float)
            or not math.isfinite(float(timeout_seconds))
            or not 0.05 <= float(timeout_seconds) <= 60.0
        ):
            raise GuiBrokerValidationError("timeout_seconds must be in [0.05, 60.0]")
        if type(max_instances) is not int or not 1 <= max_instances <= 64:
            raise GuiBrokerValidationError("max_instances must be an integer in [1, 64]")
        self._timeout_seconds = float(timeout_seconds)
        self._cancellation = cancellation
        self._max_instances = max_instances
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        self._setup_prototypes()

    def _setup_prototypes(self) -> None:
        k = self._kernel32
        a = self._advapi32

        class SECURITY_ATTRIBUTES(ctypes.Structure):
            _fields_ = [
                ("nLength", wintypes.DWORD),
                ("lpSecurityDescriptor", ctypes.c_void_p),
                ("bInheritHandle", wintypes.BOOL),
            ]

        class OVERLAPPED(ctypes.Structure):
            _fields_ = [
                ("Internal", ctypes.c_size_t),
                ("InternalHigh", ctypes.c_size_t),
                ("Offset", wintypes.DWORD),
                ("OffsetHigh", wintypes.DWORD),
                ("hEvent", wintypes.HANDLE),
            ]

        class _FILETIME(ctypes.Structure):
            _fields_ = [("low", wintypes.DWORD), ("high", wintypes.DWORD)]

        self._SECURITY_ATTRIBUTES = SECURITY_ATTRIBUTES
        self._OVERLAPPED = OVERLAPPED
        self._FILETIME = _FILETIME

        a.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.ULONG),
        ]
        a.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
        k.LocalFree.argtypes = [wintypes.HLOCAL]
        k.LocalFree.restype = wintypes.HLOCAL
        k.CreateEventW.argtypes = [
            ctypes.c_void_p,
            wintypes.BOOL,
            wintypes.BOOL,
            wintypes.LPCWSTR,
        ]
        k.CreateEventW.restype = wintypes.HANDLE
        k.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        k.WaitForSingleObject.restype = wintypes.DWORD
        k.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.POINTER(OVERLAPPED)]
        k.CancelIoEx.restype = wintypes.BOOL
        k.GetOverlappedResult.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(OVERLAPPED),
            ctypes.POINTER(wintypes.DWORD),
            wintypes.BOOL,
        ]
        k.GetOverlappedResult.restype = wintypes.BOOL
        k.CreateNamedPipeW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(SECURITY_ATTRIBUTES),
        ]
        k.CreateNamedPipeW.restype = wintypes.HANDLE
        k.ConnectNamedPipe.argtypes = [wintypes.HANDLE, ctypes.POINTER(OVERLAPPED)]
        k.ConnectNamedPipe.restype = wintypes.BOOL
        k.GetNamedPipeClientProcessId.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.ULONG),
        ]
        k.GetNamedPipeClientProcessId.restype = wintypes.BOOL
        a.ImpersonateNamedPipeClient.argtypes = [wintypes.HANDLE]
        a.ImpersonateNamedPipeClient.restype = wintypes.BOOL
        a.RevertToSelf.argtypes = []
        a.RevertToSelf.restype = wintypes.BOOL
        a.OpenThreadToken.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.BOOL,
            ctypes.POINTER(wintypes.HANDLE),
        ]
        a.OpenThreadToken.restype = wintypes.BOOL
        k.GetCurrentThread.restype = wintypes.HANDLE
        a.GetTokenInformation.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        a.GetTokenInformation.restype = wintypes.BOOL
        a.ConvertSidToStringSidW.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.LPWSTR),
        ]
        a.ConvertSidToStringSidW.restype = wintypes.BOOL
        k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k.OpenProcess.restype = wintypes.HANDLE
        k.GetProcessTimes.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
        ]
        k.GetProcessTimes.restype = wintypes.BOOL
        k.ReadFile.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(OVERLAPPED),
        ]
        k.ReadFile.restype = wintypes.BOOL
        k.WriteFile.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(OVERLAPPED),
        ]
        k.WriteFile.restype = wintypes.BOOL
        k.FlushFileBuffers.argtypes = [wintypes.HANDLE]
        k.FlushFileBuffers.restype = wintypes.BOOL
        k.DisconnectNamedPipe.argtypes = [wintypes.HANDLE]
        k.DisconnectNamedPipe.restype = wintypes.BOOL
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        k.CloseHandle.restype = wintypes.BOOL

    def _cancel_and_drain_overlapped(self, handle: int, ov: Any) -> None:
        """Cancel pending overlapped I/O and block until terminal completion so buffers/OVERLAPPED stay valid."""
        k = self._kernel32
        k.CancelIoEx(handle, ctypes.byref(ov))
        transferred = wintypes.DWORD(0)
        # Always wait (bWait=True) until kernel releases OVERLAPPED, buffer, and hEvent.
        k.GetOverlappedResult(handle, ctypes.byref(ov), ctypes.byref(transferred), True)

    def _wait_overlapped(
        self,
        handle: int,
        ov: Any,
        deadline: float,
        op_name: str,
        *,
        keepalive: Any = None,
    ) -> int:
        """Wait on pending overlapped I/O with bounded deadline, cancellation, and safe CancelIoEx cleanup."""
        _ = keepalive  # Explicitly retain buffer reference until terminal I/O completion
        k = self._kernel32
        transferred = wintypes.DWORD(0)
        while True:
            if self._cancellation is not None and self._cancellation.is_set():
                self._cancel_and_drain_overlapped(handle, ov)
                raise GuiBrokerCancelledError(f"{op_name} cancelled")
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                self._cancel_and_drain_overlapped(handle, ov)
                raise GuiBrokerTimeoutError(f"{op_name} timed out after {self._timeout_seconds:.2f}s")
            slice_ms = max(1, min(50, int(remaining * 1000)))
            wait_rc = k.WaitForSingleObject(ov.hEvent, slice_ms)
            if wait_rc == _WAIT_OBJECT_0:
                if not k.GetOverlappedResult(handle, ctypes.byref(ov), ctypes.byref(transferred), False):
                    err = ctypes.get_last_error()
                    raise GuiBrokerError(f"{op_name} failed ({err})")
                return int(transferred.value)
            if wait_rc != _WAIT_TIMEOUT:
                self._cancel_and_drain_overlapped(handle, ov)
                raise GuiBrokerError(f"{op_name} wait failed ({ctypes.get_last_error()})")

    def create_server(self, pipe_name: str, sddl: str, pipe_mode: int) -> int:
        if not (pipe_mode & PIPE_REJECT_REMOTE_CLIENTS):
            raise GuiBrokerAuthorizationError("PIPE_REJECT_REMOTE_CLIENTS is mandatory")
        sd = ctypes.c_void_p()
        if not self._advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, 1, ctypes.byref(sd), None
        ):
            raise GuiBrokerError("SDDL conversion failed")
        try:
            sa = self._SECURITY_ATTRIBUTES()
            sa.nLength = ctypes.sizeof(self._SECURITY_ATTRIBUTES)
            sa.lpSecurityDescriptor = sd
            sa.bInheritHandle = False
            handle = self._kernel32.CreateNamedPipeW(
                pipe_name,
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                pipe_mode,
                self._max_instances,
                MAX_GUI_RESPONSE_BYTES,
                MAX_GUI_REQUEST_BYTES,
                int(self._timeout_seconds * 1000),
                ctypes.byref(sa),
            )
            if handle in (None, 0, -1, 0xFFFFFFFFFFFFFFFF):
                raise GuiBrokerError(f"CreateNamedPipeW failed ({ctypes.get_last_error()})")
            return int(handle)
        finally:
            self._kernel32.LocalFree(sd)

    def accept_client(self, handle: int) -> GuiClientAttestation:
        """Attest connected client User SID, enabled TokenGroups, PID, and creation_time."""
        pid = wintypes.ULONG(0)
        if not self._kernel32.GetNamedPipeClientProcessId(handle, ctypes.byref(pid)):
            raise GuiBrokerAuthorizationError("GetNamedPipeClientProcessId failed")

        client_sid, group_sids, creation_time = self._impersonate_and_read_identity(handle, int(pid.value))
        return GuiClientAttestation(
            client_sid=client_sid,
            client_pid=int(pid.value),
            client_creation_time=creation_time,
            is_remote_client=False,
            client_group_sids=group_sids,
        )

    def _sid_ptr_to_str(self, sid_ptr_val: int) -> str:
        sid_str = wintypes.LPWSTR()
        if not self._advapi32.ConvertSidToStringSidW(sid_ptr_val, ctypes.byref(sid_str)):
            raise GuiBrokerAuthorizationError("ConvertSidToStringSidW failed")
        try:
            return str(sid_str.value)
        finally:
            self._kernel32.LocalFree(sid_str)

    def _impersonate_and_read_identity(self, handle: int, pid: int) -> tuple[str, tuple[str, ...], int]:
        class _SID_AND_ATTRIBUTES(ctypes.Structure):
            _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

        class _TOKEN_USER(ctypes.Structure):
            _fields_ = [("User", _SID_AND_ATTRIBUTES)]

        if not self._advapi32.ImpersonateNamedPipeClient(handle):
            raise GuiBrokerAuthorizationError("ImpersonateNamedPipeClient failed")
        try:
            token = wintypes.HANDLE()
            if not self._advapi32.OpenThreadToken(
                self._kernel32.GetCurrentThread(), 0x0008, True, ctypes.byref(token)
            ):
                raise GuiBrokerAuthorizationError("OpenThreadToken failed")
            try:
                # 1. TokenUser (class 1)
                needed = wintypes.DWORD(0)
                self._advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))
                buf = ctypes.create_string_buffer(needed.value)
                if not self._advapi32.GetTokenInformation(
                    token, 1, buf, needed.value, ctypes.byref(needed)
                ):
                    raise GuiBrokerAuthorizationError("GetTokenInformation(TokenUser) failed")
                tu = ctypes.cast(buf, ctypes.POINTER(_TOKEN_USER)).contents
                user_sid = self._sid_ptr_to_str(tu.User.Sid)

                # 2. TokenGroups (class 2) — enabled, non-deny-only memberships only
                g_needed = wintypes.DWORD(0)
                self._advapi32.GetTokenInformation(token, 2, None, 0, ctypes.byref(g_needed))
                g_buf = ctypes.create_string_buffer(g_needed.value)
                if not self._advapi32.GetTokenInformation(
                    token, 2, g_buf, g_needed.value, ctypes.byref(g_needed)
                ):
                    raise GuiBrokerAuthorizationError("GetTokenInformation(TokenGroups) failed")
                group_count = ctypes.cast(g_buf, ctypes.POINTER(wintypes.DWORD)).contents.value
                # On x64, TOKEN_GROUPS has DWORD GroupCount + 4 bytes padding before SID_AND_ATTRIBUTES[0]
                offset = ctypes.sizeof(ctypes.c_void_p)
                entry_size = ctypes.sizeof(_SID_AND_ATTRIBUTES)
                groups: list[str] = []
                base_addr = ctypes.addressof(g_buf)
                for idx in range(group_count):
                    entry = _SID_AND_ATTRIBUTES.from_address(base_addr + offset + idx * entry_size)
                    attrs = int(entry.Attributes)
                    if (attrs & _SE_GROUP_ENABLED) and not (attrs & _SE_GROUP_USE_FOR_DENY_ONLY):
                        groups.append(self._sid_ptr_to_str(entry.Sid))
                return user_sid, tuple(groups), self._read_process_creation_time(pid)
            finally:
                self._kernel32.CloseHandle(token)
        finally:
            if not self._advapi32.RevertToSelf():
                raise SystemExit("unable to revert GUI client impersonation")

    def _read_process_creation_time(self, pid: int) -> int:
        k = self._kernel32
        proc = k.OpenProcess(0x1000, False, pid)
        if not proc:
            raise GuiBrokerAuthorizationError("OpenProcess failed for client PID")
        try:
            ft = self._FILETIME
            c, e, kt, ut = ft(), ft(), ft(), ft()
            if not k.GetProcessTimes(
                proc, ctypes.byref(c), ctypes.byref(e), ctypes.byref(kt), ctypes.byref(ut)
            ):
                raise GuiBrokerAuthorizationError("GetProcessTimes failed")
            return (int(c.high) << 32) | int(c.low)
        finally:
            k.CloseHandle(proc)

    def connect_client(self, handle: int) -> None:
        """Wait for one client connection on an overlapped pipe handle."""
        k = self._kernel32
        deadline = time.monotonic() + self._timeout_seconds
        conn_ev = k.CreateEventW(None, True, False, None)
        if not conn_ev:
            raise GuiBrokerError("CreateEventW failed for ConnectNamedPipe")
        try:
            ov = self._OVERLAPPED()
            ov.hEvent = conn_ev
            ok = k.ConnectNamedPipe(handle, ctypes.byref(ov))
            if not ok:
                err = ctypes.get_last_error()
                if err == _ERROR_IO_PENDING:
                    self._wait_overlapped(handle, ov, deadline, "ConnectNamedPipe")
                elif err != _ERROR_PIPE_CONNECTED:
                    raise GuiBrokerError(f"ConnectNamedPipe failed ({err})")
        finally:
            k.CloseHandle(conn_ev)

    def read_connected_message(self, handle: int, max_bytes: int) -> bytes:
        """Read a bounded JSON request from an already-connected pipe handle."""
        k = self._kernel32
        deadline = time.monotonic() + self._timeout_seconds
        accum = bytearray()
        while True:
            to_read = (max_bytes + 1) - len(accum)
            if to_read <= 0:
                return bytes(accum)
            chunk_cap = min(to_read, 65536)
            read_ev = k.CreateEventW(None, True, False, None)
            if not read_ev:
                raise GuiBrokerError("CreateEventW failed for ReadFile")
            try:
                ov_r = self._OVERLAPPED()
                ov_r.hEvent = read_ev
                buf = ctypes.create_string_buffer(chunk_cap)
                read_len = wintypes.DWORD(0)
                ok = k.ReadFile(handle, buf, chunk_cap, ctypes.byref(read_len), ctypes.byref(ov_r))
                if ok:
                    n = int(read_len.value)
                else:
                    err = ctypes.get_last_error()
                    if err == _ERROR_IO_PENDING:
                        n = self._wait_overlapped(handle, ov_r, deadline, "ReadFile", keepalive=buf)
                    elif err in (109, 233):  # ERROR_BROKEN_PIPE / ERROR_PIPE_NOT_CONNECTED
                        return bytes(accum)
                    else:
                        raise GuiBrokerError(f"ReadFile failed on GUI pipe ({err})")
                if n > 0:
                    accum.extend(buf.raw[:n])
                if len(accum) > max_bytes:
                    return bytes(accum)
                if _is_complete_json_object(bytes(accum)) or (len(accum) < 4096 and n < chunk_cap):
                    return bytes(accum)
            finally:
                k.CloseHandle(read_ev)

    def read_message(self, handle: int, max_bytes: int) -> bytes:
        self.connect_client(handle)
        return self.read_connected_message(handle, max_bytes)

    def write_message(self, handle: int, data: bytes) -> None:
        """Bounded overlapped response delivery (never calls blocking FlushFileBuffers)."""
        k = self._kernel32
        deadline = time.monotonic() + self._timeout_seconds
        total = len(data)
        offset = 0
        while offset < total:
            chunk = data[offset:]
            write_ev = k.CreateEventW(None, True, False, None)
            if not write_ev:
                raise GuiBrokerError("CreateEventW failed for WriteFile")
            try:
                ov_w = self._OVERLAPPED()
                ov_w.hEvent = write_ev
                chunk_buf = ctypes.create_string_buffer(chunk, len(chunk))
                written = wintypes.DWORD(0)
                ok = k.WriteFile(
                    handle,
                    chunk_buf,
                    len(chunk),
                    ctypes.byref(written),
                    ctypes.byref(ov_w),
                )
                if ok:
                    n = int(written.value)
                else:
                    err = ctypes.get_last_error()
                    if err == _ERROR_IO_PENDING:
                        n = self._wait_overlapped(handle, ov_w, deadline, "WriteFile", keepalive=chunk_buf)
                    else:
                        raise GuiBrokerError(f"WriteFile failed on GUI pipe ({err})")
                if n <= 0:
                    raise GuiBrokerError("WriteFile made zero progress on GUI pipe")
                offset += n
            finally:
                k.CloseHandle(write_ev)

        # Bounded drain: wait up to remaining deadline (capped at 0.25s) for healthy
        # client to read and close its handle, without ever blocking like FlushFileBuffers.
        drain_deadline = min(deadline, time.monotonic() + min(0.25, self._timeout_seconds))
        drain_ev = k.CreateEventW(None, True, False, None)
        if drain_ev:
            try:
                ov_d = self._OVERLAPPED()
                ov_d.hEvent = drain_ev
                sentinel = ctypes.create_string_buffer(1)
                got = wintypes.DWORD(0)
                ok = k.ReadFile(handle, sentinel, 1, ctypes.byref(got), ctypes.byref(ov_d))
                if not ok and ctypes.get_last_error() == _ERROR_IO_PENDING:
                    try:
                        self._wait_overlapped(handle, ov_d, drain_deadline, "ClientDrain", keepalive=sentinel)
                    except (GuiBrokerTimeoutError, GuiBrokerError):
                        pass
            finally:
                k.CloseHandle(drain_ev)

    def disconnect_and_close(self, handle: int) -> None:
        try:
            self._kernel32.CancelIoEx(handle, None)
            self._kernel32.DisconnectNamedPipe(handle)
        finally:
            self._kernel32.CloseHandle(handle)


def _verify_dashboard_server(kernel, handle, pipe_name):
    """Bind production GUI responses to the running SCM service before sending any request."""
    services = {GUI_BROKER_PIPE_NAME: "VAQYRON-Testnet-Miner",
                GUI_BROKER_PIPE_NAME + "-CoreOwner": "VAQYRON-Testnet-Core",
                GUI_BROKER_PIPE_NAME + "-CoreOwner-Custody": "VAQYRON-Testnet-Core"}
    if pipe_name not in services:
        raise GuiBrokerAuthorizationError("unknown service pipe")
    api = ctypes.WinDLL("advapi32", use_last_error=True)
    H, D, S = wintypes.HANDLE, wintypes.DWORD, wintypes.LPCWSTR
    api.OpenSCManagerW.argtypes = (S, S, D)
    api.OpenSCManagerW.restype = H
    api.OpenServiceW.argtypes = (H, S, D)
    api.OpenServiceW.restype = H
    api.CloseServiceHandle.argtypes = (H,)
    api.QueryServiceStatusEx.argtypes = (H, D, ctypes.c_void_p, D, ctypes.POINTER(D))
    kernel.GetNamedPipeServerProcessId.argtypes = (H, ctypes.POINTER(D))
    pid, needed = D(), D()
    status = (D * 9)()  # SERVICE_STATUS_PROCESS
    manager = api.OpenSCManagerW(None, None, 1)
    if not manager:
        raise GuiBrokerAuthorizationError("service manager unavailable")
    try:
        service = api.OpenServiceW(manager, services[pipe_name], 4)
        if not service:
            raise GuiBrokerAuthorizationError("service unavailable")
        try:
            if (not kernel.GetNamedPipeServerProcessId(handle, ctypes.byref(pid))
                    or not api.QueryServiceStatusEx(service, 0, status, ctypes.sizeof(status),
                                                    ctypes.byref(needed))
                    or status[1] != 4 or not pid.value or status[7] != pid.value):
                raise GuiBrokerAuthorizationError("GUI service identity mismatch")
        finally:
            api.CloseServiceHandle(service)
    finally:
        api.CloseServiceHandle(manager)


def _is_complete_json_object(raw: bytes) -> bool:
    if not raw or raw[-1:] != b"}":
        return False
    try:
        parsed = json.loads(raw.decode("utf-8"))
        return type(parsed) is dict
    except (UnicodeDecodeError, ValueError):
        return False


def win32_gui_pipe_client_exchange(
    pipe_name: str,
    request_bytes: bytes,
    *,
    timeout_seconds: float = 3.0,
    max_response_bytes: int = MAX_GUI_RESPONSE_BYTES,
) -> bytes:
    """Native Win32 named-pipe client exchange with safe CancelIoEx, complete writes, and bounded framing."""
    if os.name != "nt":
        raise GuiBrokerError("Win32 named-pipe client requires Windows")
    if type(request_bytes) is not bytes or not request_bytes:
        raise GuiBrokerValidationError("request payload must be non-empty bytes")
    if type(max_response_bytes) is not int or max_response_bytes <= 0:
        raise GuiBrokerValidationError("max_response_bytes must be a positive integer")
    k = ctypes.WinDLL("kernel32", use_last_error=True)

    class _OVERLAPPED(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_void_p),
            ("InternalHigh", ctypes.c_void_p),
            ("Offset", wintypes.DWORD),
            ("OffsetHigh", wintypes.DWORD),
            ("hEvent", wintypes.HANDLE),
        ]

    k.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    ]
    k.CreateFileW.restype = wintypes.HANDLE
    k.WaitNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
    k.WaitNamedPipeW.restype = wintypes.BOOL
    k.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    k.CreateEventW.restype = wintypes.HANDLE
    k.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    k.WaitForSingleObject.restype = wintypes.DWORD
    k.GetOverlappedResult.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(_OVERLAPPED), ctypes.POINTER(wintypes.DWORD), wintypes.BOOL,
    ]
    k.GetOverlappedResult.restype = wintypes.BOOL
    k.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    k.CancelIoEx.restype = wintypes.BOOL
    k.WriteFile.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(_OVERLAPPED),
    ]
    k.WriteFile.restype = wintypes.BOOL
    k.ReadFile.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(_OVERLAPPED),
    ]
    k.ReadFile.restype = wintypes.BOOL
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    k.CloseHandle.restype = wintypes.BOOL

    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    OPEN_EXISTING = 3
    ERROR_FILE_NOT_FOUND = 2
    ERROR_BROKEN_PIPE = 109
    ERROR_PIPE_BUSY = 231
    ERROR_PIPE_NOT_CONNECTED = 233
    ERROR_MORE_DATA = 234

    deadline = time.monotonic() + max(0.05, float(timeout_seconds))
    handle = None
    last_err = 0
    while True:
        h = k.CreateFileW(
            pipe_name, GENERIC_READ | GENERIC_WRITE, 0, None,
            OPEN_EXISTING, FILE_FLAG_OVERLAPPED, None,
        )
        if h not in (None, 0, -1, 0xFFFFFFFFFFFFFFFF):
            handle = h
            break
        last_err = ctypes.get_last_error()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise GuiBrokerTimeoutError(f"CreateFileW timed out ({last_err})")
        if last_err == ERROR_PIPE_BUSY:
            wait_ms = max(10, min(200, int(remaining * 1000)))
            k.WaitNamedPipeW(pipe_name, wait_ms)
        elif last_err == ERROR_FILE_NOT_FOUND:
            time.sleep(min(0.025, remaining))
        else:
            raise GuiBrokerError(f"CreateFileW failed ({last_err})")

    def _cancel_and_drain(ov: _OVERLAPPED) -> None:
        # Cancel pending async I/O and block until terminal completion while ov/buffer/hEvent are alive.
        k.CancelIoEx(handle, ctypes.byref(ov))
        drained = wintypes.DWORD(0)
        k.GetOverlappedResult(handle, ctypes.byref(ov), ctypes.byref(drained), True)

    def _finish_overlapped(ov: _OVERLAPPED, op_name: str, keepalive: Any) -> tuple[int, int]:
        _ = keepalive
        rem = deadline - time.monotonic()
        if rem <= 0:
            _cancel_and_drain(ov)
            raise GuiBrokerTimeoutError(f"{op_name} timed out on GUI pipe")
        rc = k.WaitForSingleObject(ov.hEvent, max(1, int(rem * 1000)))
        if rc != _WAIT_OBJECT_0:
            _cancel_and_drain(ov)
            raise GuiBrokerTimeoutError(f"{op_name} timed out on GUI pipe")
        transferred = wintypes.DWORD(0)
        if not k.GetOverlappedResult(handle, ctypes.byref(ov), ctypes.byref(transferred), False):
            err = ctypes.get_last_error()
            if err in (ERROR_MORE_DATA, ERROR_BROKEN_PIPE, ERROR_PIPE_NOT_CONNECTED):
                return int(transferred.value), err
            raise GuiBrokerError(f"{op_name} failed ({err})")
        return int(transferred.value), 0

    try:
        _verify_dashboard_server(k, handle, pipe_name)

        # 1. Verified complete write loop (retaining OVERLAPPED, buffer, and hEvent until completion)
        total_req = len(request_bytes)
        offset = 0
        while offset < total_req:
            if time.monotonic() >= deadline:
                raise GuiBrokerTimeoutError("WriteFile deadline exceeded on GUI pipe")
            chunk = request_bytes[offset:]
            chunk_buf = ctypes.create_string_buffer(chunk, len(chunk))
            write_ev = k.CreateEventW(None, True, False, None)
            if not write_ev:
                raise GuiBrokerError("CreateEventW failed for write")
            try:
                ov_w = _OVERLAPPED()
                ov_w.hEvent = write_ev
                written = wintypes.DWORD(0)
                ok = k.WriteFile(
                    handle, chunk_buf, len(chunk), ctypes.byref(written), ctypes.byref(ov_w)
                )
                if ok:
                    n = int(written.value)
                else:
                    err = ctypes.get_last_error()
                    if err == _ERROR_IO_PENDING:
                        n, w_err = _finish_overlapped(ov_w, "WriteFile", chunk_buf)
                        if w_err not in (0,):
                            raise GuiBrokerError(f"WriteFile incomplete ({w_err})")
                    else:
                        raise GuiBrokerError(f"WriteFile failed ({err})")
                if n <= 0:
                    raise GuiBrokerError("WriteFile made zero progress on GUI pipe")
                offset += n
            finally:
                k.CloseHandle(write_ev)
        if offset != total_req:
            raise GuiBrokerError("WriteFile did not transmit complete request")

        # 2. Bounded read loop rejecting oversized or truncated responses
        accum = bytearray()
        while True:
            if time.monotonic() >= deadline:
                raise GuiBrokerTimeoutError("ReadFile deadline exceeded on GUI pipe")
            to_read = (max_response_bytes + 1) - len(accum)
            if to_read <= 0:
                raise GuiBrokerValidationError("GUI broker response exceeds size limit")
            read_ev = k.CreateEventW(None, True, False, None)
            if not read_ev:
                raise GuiBrokerError("CreateEventW failed for read")
            try:
                ov_r = _OVERLAPPED()
                ov_r.hEvent = read_ev
                buf = ctypes.create_string_buffer(to_read)
                read_len = wintypes.DWORD(0)
                ok = k.ReadFile(handle, buf, to_read, ctypes.byref(read_len), ctypes.byref(ov_r))
                eof = False
                if ok:
                    n = int(read_len.value)
                else:
                    err = ctypes.get_last_error()
                    if err == _ERROR_IO_PENDING:
                        n, r_err = _finish_overlapped(ov_r, "ReadFile", buf)
                        if r_err in (ERROR_BROKEN_PIPE, ERROR_PIPE_NOT_CONNECTED):
                            eof = True
                    elif err == ERROR_MORE_DATA:
                        n = int(read_len.value)
                    elif err in (ERROR_BROKEN_PIPE, ERROR_PIPE_NOT_CONNECTED):
                        n = int(read_len.value)
                        eof = True
                    else:
                        raise GuiBrokerError(f"ReadFile failed ({err})")
                if n > 0:
                    accum.extend(buf.raw[:n])
                if len(accum) > max_response_bytes:
                    raise GuiBrokerValidationError("GUI broker response exceeds size limit")
                if _is_complete_json_object(bytes(accum)):
                    return bytes(accum)
                if eof or n == 0:
                    raise GuiBrokerValidationError("truncated or incomplete GUI broker response")
            finally:
                k.CloseHandle(read_ev)
    finally:
        k.CloseHandle(handle)
