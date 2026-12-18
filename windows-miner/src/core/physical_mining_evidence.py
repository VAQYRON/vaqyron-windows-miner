"""Trusted physical SCM mining evidence: execution and restart persistence phases."""

from __future__ import annotations

import hashlib
import base64
import json
import math
import os
import re
import sqlite3
import threading
import time
import uuid
from collections.abc import Mapping
from decimal import Decimal, InvalidOperation
from dataclasses import dataclass
from pathlib import Path
from pathlib import PureWindowsPath
from typing import Callable

from core.hybrid_mining_authorization import (
    HybridMiningAuthorization,
    HybridMiningAuthorizationError,
    require_protected_core_state,
)
from miner.foundation import GENESIS_HASH
from miner.windows_hybrid_verification import (
    HybridPreStartEvidence,
    NativeProcessIdentity,
)
from miner.windows_native_image import loaded_windows_process_modules
from installer.hybrid_msi_authorization import MsiAuthorizationError


SHA256 = re.compile(r"[0-9a-f]{64}")
ID32 = re.compile(r"[0-9a-f]{32}")
PURPOSE = "physical-605g-authenticated-mining-evidence-v1"
YESPOWER_SHA256 = "73a06601f8d80cf0e95fb76eaebab37e4dd0a7bd65c67a3ea530eb161c1d6202"
YESPOWER_SIZE = 73216
WORKER_SHA256 = "a2f3be5624ae64d040d8553f44e47d817b1c20e7e7eb006881b0416e75329b7c"
WORKER_SIZE = 162304
PROFILE_PURPOSE = "physical-scm-testnet-acceptance-v1"


def _protected_envelope(configuration, api, filename, *, optional=False):
    from miner.windows_hybrid_verification import (
        HybridVerificationError, NativePathSnapshot, _descriptor_acl,
    )

    path = str(configuration.storage.config_root / filename)
    try:
        item = api.inspect_path(path, read_content=True, max_bytes=16384)
    except HybridVerificationError as exc:
        if optional and getattr(exc.__cause__, "winerror", None) == 2:
            return None
        raise
    if (type(item) is not NativePathSnapshot
            or PureWindowsPath(item.path) != PureWindowsPath(path)
            or item.is_directory or item.is_reparse or item.delete_pending
            or item.hard_link_count != 1 or item.owner_sid != "S-1-5-18"
            or item.security_descriptor != _descriptor_acl(configuration)
            or type(item.content) is not bytes or not 0 < item.size <= 16384
            or len(item.content) != item.size
            or hashlib.sha256(item.content).hexdigest() != item.sha256):
        raise PhysicalMiningEvidenceError("physical authorization input is not protected")
    try:
        return decode_signed_envelope(item.content)
    except (ValueError, TypeError, UnicodeError) as exc:
        raise PhysicalMiningEvidenceError("invalid signed physical envelope") from exc


def decode_signed_envelope(raw):
    outer = json.loads(raw, object_pairs_hook=PhysicalMiningEvidenceStore._unique)
    if type(outer) is not dict or set(outer) != {"payload", "signature", "key_id", "algorithm"}:
        raise ValueError("invalid physical envelope fields")
    if any(type(value) is not str or not value for value in outer.values()):
        raise ValueError("invalid physical envelope values")
    return (base64.b64decode(outer["payload"], validate=True),
            base64.b64decode(outer["signature"], validate=True),
            outer["key_id"], outer["algorithm"])


@dataclass(frozen=True, slots=True)
class PhysicalScmProfile:
    host_sha256: str
    run_id: str
    transaction_id: str
    issued_at: int
    expires_at: int
    phase: str

    def require_current(self):
        if not self.issued_at <= time.time() < self.expires_at:
            raise PhysicalMiningEvidenceError("physical SCM profile expired or premature")


def load_physical_scm_profile(configuration, pre_start, api, trust):
    envelope = _protected_envelope(
        configuration, api, "physical-scm-acceptance.json", optional=True,
    )
    if envelope is None:
        return None
    payload, signature, key_id, algorithm = envelope
    trust.verify_signature(payload, key_id=key_id, algorithm=algorithm, signature=signature)
    expected = {
        "purpose": PROFILE_PURPOSE,
        "host_sha256": read_trusted_host_sha256(),
        "installation_id": configuration.installation_id,
        "network": "testnet",
        "genesis": GENESIS_HASH,
        "runtime_manifest_sha256": pre_start.runtime_manifest_sha256,
    }
    document = json.loads(payload, object_pairs_hook=PhysicalMiningEvidenceStore._unique)
    fields = {"run_id", "transaction_id", "issued_at", "expires_at", "phase"}
    if (type(document) is not dict or set(document) != expected.keys() | fields
            or any(document[key] != value for key, value in expected.items())
            or configuration.network.name != "testnet"
            or configuration.network.genesis_hash != GENESIS_HASH
            or any(type(document[key]) is not str or not ID32.fullmatch(document[key])
                   for key in ("run_id", "transaction_id"))
            or document["run_id"] == document["transaction_id"]
            or document["phase"] not in ("execution", "restart")
            or any(type(document[key]) is not int for key in ("issued_at", "expires_at"))
            or not 0 < document["expires_at"] - document["issued_at"] <= 3600):
        raise PhysicalMiningEvidenceError("physical SCM profile bindings invalid")
    profile = PhysicalScmProfile(expected["host_sha256"], **{key: document[key] for key in fields})
    profile.require_current()
    return profile


class ProtectedPhysicalEvidenceAuthorizer:
    """Accept exact, externally authorized evidence through the existing trust boundary."""

    def __init__(self, configuration, api, trust, profile, *, request_sink=None):
        self._configuration = configuration
        self._api = api
        self._trust = trust
        self._profile = profile
        self._request_sink = request_sink

    @property
    def phase(self):
        return self._profile.phase

    def __call__(self, payload, *, cancellation=None):
        self._profile.require_current()
        document = json.loads(payload, object_pairs_hook=PhysicalMiningEvidenceStore._unique)
        if self._profile.phase == "execution" and set(document) == EXECUTION_FIELDS:
            filename = "physical-scm-execution-receipt.json"
        elif self._profile.phase == "restart" and set(document) == RESTART_FIELDS:
            filename = "physical-scm-restart-receipt.json"
        else:
            raise PhysicalMiningEvidenceError("unrecognized evidence authorization purpose")
        envelope = _protected_envelope(
            self._configuration, self._api, filename, optional=True,
        )
        end = None
        if envelope is None and self._profile.phase == "execution":
            if cancellation is None or self._request_sink is None:
                raise PhysicalMiningEvidenceError("signed execution receipt unavailable")
            grant = HybridMiningAuthorization.from_document(document["authorization"])
            end = min(grant.expires_at, self._profile.expires_at)
            encoded = base64.b64encode(payload).decode("ascii")
            if cancellation.is_set() or time.time() >= end:
                raise PhysicalMiningEvidenceError("execution evidence window is closed")
            # This record carries claim data only. SCM, signature and ledger checks
            # still determine whether it can be used. No RPC credential is present.
            if self._request_sink({
                "phase": "physical_scm_execution_receipt_required",
                "purpose": PURPOSE,
                "payload_sha256": hashlib.sha256(payload).hexdigest(),
                "payload_base64_chunks": [
                    encoded[index:index + 512] for index in range(0, len(encoded), 512)
                ],
                "expires_at": end,
            }) is not True:
                raise PhysicalMiningEvidenceError("execution signing request could not be published")
            while time.time() < end:
                if cancellation.wait(min(0.20, max(0, end - time.time()))):
                    raise PhysicalMiningEvidenceError("execution signing request cancelled")
                if time.time() >= end:
                    break
                envelope = _protected_envelope(
                    self._configuration, self._api, filename, optional=True,
                )
                if envelope is not None:
                    break
        if envelope is None:
            raise PhysicalMiningEvidenceError("signed physical evidence receipt unavailable")
        signed, signature, key_id, algorithm = envelope
        if signed != payload:
            raise PhysicalMiningEvidenceError("signed physical evidence differs from the observation")
        self._trust.verify_signature(payload, key_id=key_id, algorithm=algorithm, signature=signature)
        if end is not None and (cancellation.is_set() or time.time() >= end):
            raise PhysicalMiningEvidenceError("execution evidence window is closed")
        return signature, key_id, algorithm

    def submit_restart(self, broker):
        self._profile.require_current()
        if self._profile.phase != "restart":
            raise PhysicalMiningEvidenceError("restart requires a signed restart profile")
        payload, signature, key_id, algorithm = _protected_envelope(
            self._configuration, self._api, "physical-scm-restart-receipt.json",
        )
        self._trust.verify_signature(payload, key_id=key_id, algorithm=algorithm, signature=signature)
        result = broker.submit_physical_mining_restart_evidence(
            payload, signature=signature, key_id=key_id, algorithm=algorithm,
        )
        if self._request_sink is not None:
            if "verified_export" not in result or self._request_sink({
                "phase": "physical_scm_authenticated_restart_export",
                "run_id": self._profile.run_id,
                "transaction_id": self._profile.transaction_id,
                "restart_evidence_id": result["evidence_id"],
                "evidence": result["verified_export"],
            }) is not True:
                raise PhysicalMiningEvidenceError("authenticated restart export was not delivered")
        return result


def verify_miner_mappings(configuration, runtime_verifier, pre_start, expected):
    """Core-side cross-check of the Miner loader, never a local Core DLL load."""
    if expected.process_id == os.getpid():
        raise PhysicalMiningEvidenceError("Core cannot substitute for the SCM Miner")

    def identify():
        return runtime_verifier.verify_service_host_process(
            configuration, pre_start, role="miner", process_id=expected.process_id,
        )

    if identify() != expected:
        raise PhysicalMiningEvidenceError("Miner identity changed before image inspection")
    try:
        modules = tuple(PureWindowsPath(path) for path in
                        loaded_windows_process_modules(expected.process_id))
    except OSError as exc:
        raise PhysicalMiningEvidenceError("SCM Miner loaded modules are unavailable") from exc
    for name in ("vaqyron_yespower_bridge.dll", "vaqyron_mining_worker.dll"):
        wanted = configuration.resources["miner_bin"] / name
        if [path for path in modules if path.name.casefold() == name] != [wanted]:
            raise PhysicalMiningEvidenceError("SCM Miner loaded module path mismatch")
    if identify() != expected:
        raise PhysicalMiningEvidenceError("Miner identity changed during image inspection")

EXECUTION_FIELDS = frozenset({
    "purpose", "host_sha256", "installation_id", "run_id", "transaction_id",
    "network", "genesis", "runtime_manifest_sha256",
    "miner_pid", "miner_creation_time", "miner_restricted_sid",
    "yespower_dll_sha256", "yespower_dll_size",
    "worker_dll_sha256", "worker_dll_size",
    "authorization", "baseline_hash", "baseline_height",
    "block_hash", "block_height", "reward_satoshis", "payout_address",
})
RESTART_FIELDS = frozenset({
    "purpose", "execution_evidence_id", "block_hash", "block_height",
    "payout_address", "persisted_block_hash", "persisted_height",
    "persisted_payout_address",
    "core_restart_pid", "core_restart_creation",
})


class PhysicalMiningEvidenceError(RuntimeError):
    pass


def read_trusted_host_sha256():
    if os.name != "nt":
        raise PhysicalMiningEvidenceError("Windows host identity unavailable")
    import winreg
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Cryptography",
            0,
            winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0),
        ) as key:
            machine_guid, _ = winreg.QueryValueEx(key, "MachineGuid")
    except OSError as exc:
        raise PhysicalMiningEvidenceError("Windows host identity unavailable") from exc
    if type(machine_guid) is not str or not re.fullmatch(r"[0-9a-fA-F-]{36}", machine_guid):
        raise PhysicalMiningEvidenceError("Windows host identity malformed")
    try:
        canonical = str(uuid.UUID(machine_guid))
    except ValueError as exc:
        raise PhysicalMiningEvidenceError("Windows host identity malformed") from exc
    if canonical != machine_guid.lower():
        raise PhysicalMiningEvidenceError("Windows host identity malformed")
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


class TrustedCoreRpcEvidenceReader:
    """Read block and chain evidence only through the authenticated live RPC client."""

    def __init__(self, rpc):
        from miner.live_testnet_rpc import LiveTestnetRpcClient
        if type(rpc) is LiveTestnetRpcClient and callable(getattr(rpc, "_call", None)):
            self._rpc = rpc
            self._transport = None
        elif callable(getattr(rpc, "call", None)):
            self._rpc = None
            self._transport = rpc
        else:
            raise PhysicalMiningEvidenceError("live authenticated Core RPC reader required")
    def _call(self, method, params=None, wallet=False):
        if self._rpc is not None:
            return self._rpc._call(
                method, [] if params is None else params, wallet=wallet,
                deadline=time.monotonic() + 10, cancellation=threading.Event(),
            )
        return self._transport.call(method, [] if params is None else params, wallet=wallet)

    def verify_active_chain_tip(self):
        chain = self._call("getblockchaininfo")
        genesis = self._call("getblockhash", [0])
        if (type(chain) is not dict or chain.get("chain") != "vaqyron-testnet"
                or type(chain.get("blocks")) is not int
                or chain.get("headers") != chain["blocks"]
                or chain.get("initialblockdownload") is not False
                or genesis != GENESIS_HASH):
            raise PhysicalMiningEvidenceError("authenticated chain baseline rejected")
        active = self._call("getblockhash", [chain["blocks"]])
        block = self._call("getblock", [active, 2])
        if (type(active) is not str or SHA256.fullmatch(active) is None
                or chain.get("bestblockhash") != active
                or type(block) is not dict or block.get("hash") != active
                or block.get("height") != chain["blocks"]
                or block.get("confirmations", 0) < 1):
            raise PhysicalMiningEvidenceError("authenticated active-chain tip rejected")
        return {"hash": active, "height": chain["blocks"], "active": True}

    def verify_accepted_block(self, block_hash, block_height):
        tip = self.verify_active_chain_tip()
        if tip["height"] < block_height:
            return None
        active = self._call("getblockhash", [block_height])
        block = self._call("getblock", [block_hash, 2])
        if (active == block_hash and type(block) is dict
                and block.get("hash") == block_hash
                and block.get("height") == block_height
                and block.get("confirmations", 0) >= 1):
            return {"hash": block_hash, "height": block_height, "accepted": True,
                    "previous_hash": block.get("previousblockhash")}
        return None

    def verify_active_chain(self, block_hash):
        tip = self.verify_active_chain_tip()
        if tip["hash"] == block_hash:
            return {"active": True, "hash": block_hash, "height": tip["height"]}
        try:
            height = self._call("getblock", [block_hash, 2])
        except Exception:
            return None
        if (type(height) is dict and height.get("hash") == block_hash
                and height.get("confirmations", 0) >= 1
                and type(height.get("height")) is int
                and self._call("getblockhash", [height["height"]]) == block_hash):
            return {"active": True, "hash": block_hash,
                    "height": height.get("height")}
        return None


class TrustedWalletCoinbaseReader:
    """Read wallet-owned coinbase evidence through the authenticated wallet transport."""

    def __init__(self, wallet_transport):
        if not callable(getattr(wallet_transport, "call", None)) and not callable(getattr(wallet_transport, "_call", None)):
            raise PhysicalMiningEvidenceError("authenticated wallet RPC reader required")
        self._wallet = wallet_transport
    def _call(self, method, params=None, wallet=True):
        if callable(getattr(self._wallet, "call", None)):
            return self._wallet.call(method, [] if params is None else params, wallet=wallet)
        return self._wallet._call(
            method, [] if params is None else params, wallet=wallet,
            deadline=time.monotonic() + 10, cancellation=threading.Event(),
        )

    def verify_coinbase_payout(self, block_hash, payout_address):
        block = self._call("getblock", [block_hash, 2], wallet=False)
        if type(block) is not dict or block.get("hash") != block_hash:
            return None
        transactions = block.get("tx")
        if type(transactions) is not list or not transactions:
            return None
        coinbase = transactions[0]
        inputs = coinbase.get("vin") if type(coinbase) is dict else None
        if (type(inputs) is not list or len(inputs) != 1
                or type(inputs[0]) is not dict
                or type(inputs[0].get("coinbase")) is not str
                or not inputs[0]["coinbase"]
                or type(coinbase.get("vout")) is not list):
            return None
        satoshis = 0
        for output in coinbase["vout"]:
            script = output.get("scriptPubKey") if type(output) is dict else None
            if type(script) is not dict:
                return None
            addresses = [script["address"]] if "address" in script else script.get("addresses", [])
            if type(addresses) is not list or payout_address not in addresses:
                continue
            value = output.get("value")
            if type(value) not in (int, float, Decimal):
                return None
            try:
                units = Decimal(str(value)) * 100_000_000
                if not units.is_finite() or units < 0 or units != units.to_integral_value():
                    return None
            except InvalidOperation:
                return None
            satoshis += int(units)
        if satoshis <= 0 or not self.verify_wallet_owned(payout_address):
            return None
        return {"block_hash": block_hash, "payout_address": payout_address,
                "reward_satoshis": satoshis, "wallet_owned": True}

    def verify_wallet_owned(self, payout_address):
        if not isinstance(payout_address, str) or not payout_address:
            return False
        info = self._call("getaddressinfo", [payout_address], wallet=True)
        return (
            type(info) is dict
            and info.get("address") == payout_address
            and info.get("ismine") is True
        )


class IndependentCoreMiningEvidenceVerifier:
    """Independent Core/wallet evidence provider; bool success from caller payload is forbidden."""

    def __init__(self, rpc_reader, wallet_reader):
        if not callable(getattr(rpc_reader, "verify_accepted_block", None)):
            raise PhysicalMiningEvidenceError("independent Core block reader is unavailable")
        if not callable(getattr(rpc_reader, "verify_active_chain", None)):
            raise PhysicalMiningEvidenceError("independent active-chain reader is unavailable")
        if not callable(getattr(wallet_reader, "verify_coinbase_payout", None)):
            raise PhysicalMiningEvidenceError("independent wallet coinbase reader is unavailable")
        if not callable(getattr(wallet_reader, "verify_wallet_owned", None)):
            raise PhysicalMiningEvidenceError("independent wallet ownership reader is unavailable")
        self._rpc = rpc_reader
        self._wallet = wallet_reader

    def verify_execution(self, document: dict) -> bool:
        block = self._rpc.verify_accepted_block(
            document["block_hash"], document["block_height"],
        )
        chain = self._rpc.verify_active_chain(document["block_hash"])
        coinbase = self._wallet.verify_coinbase_payout(
            document["block_hash"], document["payout_address"],
        )
        owned = self._wallet.verify_wallet_owned(document["payout_address"])
        if not all(type(item) is dict for item in (block, chain, coinbase)):
            return False
        if owned is not True:
            return False
        if (block.get("hash") != document["block_hash"]
                or block.get("height") != document["block_height"]
                or block.get("previous_hash") != document["baseline_hash"]
                or block.get("accepted") is not True
                or chain.get("active") is not True
                or chain.get("hash") != document["block_hash"]
                or coinbase.get("block_hash") != document["block_hash"]
                or coinbase.get("payout_address") != document["payout_address"]
                or type(coinbase.get("reward_satoshis")) is not int
                or coinbase.get("reward_satoshis") <= 0
                or coinbase["reward_satoshis"] != document["reward_satoshis"]
                or coinbase.get("wallet_owned") is not True):
            return False
        tip = self._rpc.verify_active_chain_tip()
        if (type(tip) is not dict
                or tip.get("hash") != document["block_hash"]
                or tip.get("height") != document["block_height"]
                or tip.get("active") is not True):
            return False
        baseline = getattr(self, "_authenticated_baseline", None)
        if (type(baseline) is not dict
                or baseline.get("hash") != document["baseline_hash"]
                or baseline.get("height") != document["baseline_height"]
                or baseline["height"] >= document["block_height"]
                or baseline["hash"] == document["block_hash"]):
            return False
        return True

    def capture_authenticated_baseline(self) -> dict:
        baseline = self._rpc.verify_active_chain_tip()
        if (type(baseline) is not dict
                or type(baseline.get("hash")) is not str
                or SHA256.fullmatch(baseline["hash"]) is None
                or type(baseline.get("height")) is not int
                or baseline["height"] < 4608
                or baseline.get("active") is not True):
            raise PhysicalMiningEvidenceError("authenticated chain baseline unavailable")
        self._authenticated_baseline = dict(baseline)
        return dict(baseline)

    def verify_restart(self, document: dict, *, expected_reward: int) -> bool:
        block = self._rpc.verify_accepted_block(
            document["persisted_block_hash"], document["persisted_height"],
        )
        chain = self._rpc.verify_active_chain(document["persisted_block_hash"])
        coinbase = self._wallet.verify_coinbase_payout(
            document["persisted_block_hash"], document["persisted_payout_address"],
        )
        owned = self._wallet.verify_wallet_owned(document["persisted_payout_address"])
        return (
            type(block) is dict and type(chain) is dict and type(coinbase) is dict
            and owned is True
            and block.get("hash") == document["persisted_block_hash"]
            and block.get("height") == document["persisted_height"]
            and block.get("accepted") is True
            and chain.get("active") is True
            and chain.get("height") == document["persisted_height"]
            and coinbase.get("block_hash") == document["persisted_block_hash"]
            and coinbase.get("payout_address") == document["persisted_payout_address"]
            and type(coinbase.get("reward_satoshis")) is int
            and coinbase["reward_satoshis"] == expected_reward
            and coinbase.get("wallet_owned") is True
        )


class PhysicalMinerEvidenceSubmitter:
    """Miner-side evidence submitter bound to real SCM/process and retained DLLs."""

    def __init__(
        self,
        composition,
        broker_client,
        evidence_authorizer,
        *,
        runtime_verifier,
        process_id,
        authorization_provider,
        native_binding,
    ):
        if type(composition) is not PhysicalMiningEvidenceComposition:
            raise PhysicalMiningEvidenceError("trusted evidence composition required")
        if not callable(getattr(broker_client, "submit_physical_mining_evidence", None)):
            raise PhysicalMiningEvidenceError("authenticated evidence broker required")
        if not all(callable(provider) for provider in (
            evidence_authorizer, authorization_provider, native_binding,
        )):
            raise PhysicalMiningEvidenceError("trusted evidence authorization required")
        if type(process_id) is not int or process_id <= 0:
            raise PhysicalMiningEvidenceError("Miner SCM PID required")
        self._composition = composition
        self._broker = broker_client
        self._authorize = evidence_authorizer
        self._runtime = runtime_verifier
        self._process_id = process_id
        self._current_authorization = authorization_provider
        self._native_binding = native_binding
        self._baseline = None
        self._execution = None

    def capture_baseline(self):
        baseline = self._composition.core_verifier.capture_authenticated_baseline()
        self._baseline = baseline
        return baseline

    def submit_confirmed_block(self, *, block_hash, block_height, payout_address,
                               reward_satoshis=None, cancellation=None):
        if self._baseline is None:
            raise PhysicalMiningEvidenceError("authenticated chain baseline was not captured")
        process = self._runtime.verify_service_host_process(
            self._composition.configuration,
            self._composition.pre_start,
            role="miner",
            process_id=self._process_id,
        )
        if (type(process) is not NativeProcessIdentity
                or process.process_id != self._process_id
                or process.creation_time <= 0
                or self._composition.configuration.miner_service_sid.casefold()
                not in {sid.casefold() for sid in process.restricted_sids}):
            raise PhysicalMiningEvidenceError("actual Miner process identity unavailable")
        authorization = self._current_authorization()
        self._native_binding(authorization)
        if (authorization.process_id != process.process_id
                or authorization.process_creation_time != process.creation_time):
            raise PhysicalMiningEvidenceError("consumed grant does not bind the Miner instance")
        if reward_satoshis is None:
            payout = self._composition.core_verifier._wallet.verify_coinbase_payout(
                block_hash, payout_address,
            )
            if type(payout) is not dict:
                raise PhysicalMiningEvidenceError("wallet-owned coinbase reward unavailable")
            reward_satoshis = payout.get("reward_satoshis")
        document = {
            "purpose": PURPOSE,
            "host_sha256": self._composition.host_sha256,
            "installation_id": self._composition.configuration.installation_id,
            "run_id": self._composition.run_id,
            "transaction_id": self._composition.transaction_id,
            "network": "testnet",
            "genesis": GENESIS_HASH,
            "runtime_manifest_sha256":
                self._composition.pre_start.runtime_manifest_sha256,
            "miner_pid": process.process_id,
            "miner_creation_time": process.creation_time,
            "miner_restricted_sid": process.user_sid,
            "yespower_dll_sha256": YESPOWER_SHA256,
            "yespower_dll_size": YESPOWER_SIZE,
            "worker_dll_sha256": WORKER_SHA256,
            "worker_dll_size": WORKER_SIZE,
            "authorization": authorization.to_document(),
            "baseline_hash": self._baseline["hash"],
            "baseline_height": self._baseline["height"],
            "block_hash": block_hash,
            "block_height": block_height,
            "reward_satoshis": reward_satoshis,
            "payout_address": payout_address,
        }
        payload = json.dumps(
            document, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii")
        authorized = self._authorize(payload, cancellation=cancellation)
        if (type(authorized) is not tuple or len(authorized) != 3):
            raise PhysicalMiningEvidenceError("trusted evidence authorization malformed")
        signature, key_id, algorithm = authorized
        if self._current_authorization() != authorization:
            raise PhysicalMiningEvidenceError("consumed Miner authorization changed")
        self._native_binding(authorization)
        result = self._broker.submit_physical_mining_evidence(
            payload, signature=signature, key_id=key_id, algorithm=algorithm,
        )
        self._execution = result
        return result

    def submit_restart(self, *, core_pid, core_creation,
                       block_hash, block_height, payout_address,
                       persisted_block_hash, persisted_height,
                       persisted_payout_address):
        if self._execution is None:
            raise PhysicalMiningEvidenceError("execution evidence is required")
        document = {
            "purpose": PURPOSE,
            "execution_evidence_id": self._execution["evidence_id"],
            "block_hash": block_hash,
            "block_height": block_height,
            "payout_address": payout_address,
            "persisted_block_hash": persisted_block_hash,
            "persisted_height": persisted_height,
            "persisted_payout_address": persisted_payout_address,
            "core_restart_pid": core_pid,
            "core_restart_creation": core_creation,
        }
        payload = json.dumps(
            document, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii")
        authorized = self._authorize(payload)
        if type(authorized) is not tuple or len(authorized) != 3:
            raise PhysicalMiningEvidenceError("trusted evidence authorization malformed")
        signature, key_id, algorithm = authorized
        return self._broker.submit_physical_mining_restart_evidence(
            payload, signature=signature, key_id=key_id, algorithm=algorithm,
        )


@dataclass(frozen=True, slots=True)
class PhysicalMiningEvidenceComposition:
    configuration: object
    pre_start: HybridPreStartEvidence
    authorization_issuer: object
    trust_boundary: object
    yespower_verifier: object
    worker_verifier: object
    core_verifier: IndependentCoreMiningEvidenceVerifier
    runtime_verifier: object
    authorization: object
    host_sha256: str
    run_id: str
    transaction_id: str
    profile: PhysicalScmProfile | None = None
    miner_image_verifier: Callable | None = None


def compose_trusted_physical_mining_evidence(
    *,
    configuration,
    pre_start,
    authorization_issuer,
    trust_boundary,
    yespower_verifier,
    worker_verifier,
    core_verifier,
    runtime_verifier,
    authorization,
    host_sha256,
    run_id,
    transaction_id,
    profile=None,
    miner_image_verifier=None,
):
    if not callable(getattr(trust_boundary, "verify_signature", None)):
        raise PhysicalMiningEvidenceError("trusted evidence authorization unavailable")
    if type(core_verifier) is not IndependentCoreMiningEvidenceVerifier:
        raise PhysicalMiningEvidenceError("independent Core evidence verifier required")
    return PhysicalMiningEvidenceComposition(
        configuration=configuration,
        pre_start=pre_start,
        authorization_issuer=authorization_issuer,
        trust_boundary=trust_boundary,
        yespower_verifier=yespower_verifier,
        worker_verifier=worker_verifier,
        core_verifier=core_verifier,
        runtime_verifier=runtime_verifier,
        authorization=authorization,
        host_sha256=host_sha256,
        run_id=run_id,
        transaction_id=transaction_id,
        profile=profile,
        miner_image_verifier=miner_image_verifier,
    )


class PhysicalMiningEvidenceStore:
    def __init__(
        self,
        composition: PhysicalMiningEvidenceComposition,
        *,
        storage_path: str | os.PathLike[str] | None = None,
        core_process_id: int,
        clock: Callable[[], float] = None,
    ):
        if type(composition) is not PhysicalMiningEvidenceComposition:
            raise PhysicalMiningEvidenceError("trusted physical evidence composition required")
        if (type(composition.host_sha256) is not str
                or SHA256.fullmatch(composition.host_sha256) is None
                or type(composition.run_id) is not str
                or ID32.fullmatch(composition.run_id) is None
                or type(composition.transaction_id) is not str
                or not 1 <= len(composition.transaction_id) <= 128
                or type(composition.core_verifier)
                is not IndependentCoreMiningEvidenceVerifier
                or not callable(getattr(composition.trust_boundary, "verify_signature", None))
                or not callable(composition.miner_image_verifier)):
            raise PhysicalMiningEvidenceError("physical evidence composition bindings invalid")
        if composition.profile is not None:
            composition.profile.require_current()
        if type(core_process_id) is not int or core_process_id <= 0:
            raise PhysicalMiningEvidenceError("retained Core process identity required")
        if clock is None:
            import time
            clock = time.time
        if not callable(clock):
            raise PhysicalMiningEvidenceError("physical evidence clock invalid")
        c = composition.configuration
        resources = getattr(c, "resources", None)
        core_state = (
            resources.get("core_state")
            if isinstance(resources, Mapping)
            else getattr(resources, "core_state", None)
        )
        if core_state is None:
            raise PhysicalMiningEvidenceError("protected Core state resource required")
        if storage_path is None:
            storage_path = Path(core_state) / "physical-mining-evidence.sqlite3"
        path = Path(storage_path)
        if not path.is_absolute():
            raise PhysicalMiningEvidenceError("protected evidence storage must be absolute")
        if path.parent != Path(str(core_state)):
            raise PhysicalMiningEvidenceError("evidence storage must remain in protected Core state")
        self._c = c
        self._composition = composition
        self._core_process_id = core_process_id
        self._clock = clock
        self._path = path
        self._lock = threading.RLock()
        require_protected_core_state(
            c, composition.runtime_verifier, composition.pre_start,
            process_id=core_process_id, ledger_path=path,
        )
        self._initialize()

    def capture_authorized_baseline(self, authorization):
        self.require_execution_profile()
        with self._lock:
            self._composition.core_verifier.capture_authenticated_baseline()
            self._baseline_authorization_id = authorization.authorization_id

    def require_execution_profile(self):
        profile = self._composition.profile
        if profile is not None:
            profile.require_current()
            if profile.phase != "execution":
                raise PhysicalMiningEvidenceError("restart profile cannot authorize mining")

    def _connect(self, *, initialize=False):
        comp = self._composition
        require_protected_core_state(
            self._c, comp.runtime_verifier, comp.pre_start,
            process_id=self._core_process_id, ledger_path=self._path,
        )
        create = initialize and (comp.profile is None or comp.profile.phase == "execution")
        mode = "rwc" if create else "rw"
        connection = sqlite3.connect(f"{self._path.as_uri()}?mode={mode}", uri=True, timeout=5.0)
        try:
            return self._configure_connection(connection)
        except BaseException:
            connection.close()
            raise

    @staticmethod
    def _configure_connection(connection):
        connection.execute("PRAGMA application_id=0x56304747")
        connection.execute("PRAGMA user_version=2")
        connection.execute("PRAGMA journal_mode=DELETE")
        connection.execute("PRAGMA synchronous=FULL")
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS execution_evidence (
                evidence_id TEXT PRIMARY KEY,
                authorization_id TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                block_hash TEXT NOT NULL,
                block_height INTEGER NOT NULL,
                core_pid INTEGER NOT NULL,
                core_creation INTEGER NOT NULL,
                recorded_at REAL NOT NULL,
                UNIQUE(payload_sha256)
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS restart_evidence (
                evidence_id TEXT PRIMARY KEY,
                execution_evidence_id TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                persisted_block_hash TEXT NOT NULL,
                persisted_height INTEGER NOT NULL,
                recorded_at REAL NOT NULL,
                UNIQUE(payload_sha256)
            )
            """
        )
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def _initialize(self):
        with self._lock:
            connection = self._connect(initialize=True)
            try:
                if connection.in_transaction:
                    connection.execute("COMMIT")
            finally:
                connection.close()
            comp = self._composition
            require_protected_core_state(
                self._c, comp.runtime_verifier, comp.pre_start,
                process_id=self._core_process_id, ledger_path=self._path,
            )

    @property
    def path(self):
        return str(self._path)

    @staticmethod
    def _unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate evidence JSON field")
            result[key] = value
        return result

    def _canonical(self, payload, fields):
        if type(payload) is not bytes or not 1 <= len(payload) <= 16384:
            raise PhysicalMiningEvidenceError("physical evidence envelope malformed")
        try:
            document = json.loads(
                payload.decode("ascii"),
                object_pairs_hook=self._unique,
                parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)),
            )
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
            raise PhysicalMiningEvidenceError("physical evidence payload malformed") from None
        if (type(document) is not dict or set(document) != fields
                or json.dumps(document, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=True, allow_nan=False).encode("ascii") != payload):
            raise PhysicalMiningEvidenceError("physical evidence payload not canonical")
        return document

    def verify_execution(
        self,
        payload: bytes,
        *,
        signature: bytes,
        key_id: str,
        algorithm: str,
        process: NativeProcessIdentity,
    ) -> dict:
        document = self._canonical(payload, EXECUTION_FIELDS)
        c = self._c
        comp = self._composition
        if comp.profile is not None:
            comp.profile.require_current()
            if comp.profile.phase != "execution":
                raise PhysicalMiningEvidenceError("execution requires a signed execution profile")
        if (document["purpose"] != PURPOSE
                or document["host_sha256"] != comp.host_sha256
                or document["installation_id"] != c.installation_id
                or document["run_id"] != comp.run_id
                or document["transaction_id"] != comp.transaction_id
                or document["network"] != "testnet"
                or document["network"] != c.network.name
                or document["genesis"] != GENESIS_HASH
                or document["genesis"] != c.network.genesis_hash
                or document["runtime_manifest_sha256"] != comp.pre_start.runtime_manifest_sha256):
            raise PhysicalMiningEvidenceError("execution identity bindings mismatch")
        try:
            comp.trust_boundary.verify_signature(
                payload, key_id=key_id, algorithm=algorithm, signature=signature,
            )
        except MsiAuthorizationError as exc:
            raise PhysicalMiningEvidenceError("execution signature rejected") from exc
        if (type(process) is not NativeProcessIdentity
                or process.process_id <= 0
                or process.creation_time <= 0
                or process.user_sid.casefold() != c.miner_service_sid.casefold()
                or document["miner_pid"] != process.process_id
                or document["miner_creation_time"] != process.creation_time
                or type(document["miner_restricted_sid"]) is not str
                or document["miner_restricted_sid"].casefold()
                not in {sid.casefold() for sid in process.restricted_sids}):
            raise PhysicalMiningEvidenceError("Miner SCM process identity mismatch")

        manifest = dict(comp.pre_start.runtime_manifest_files)
        yespower = manifest.get("miner-bin/vaqyron_yespower_bridge.dll")
        worker = manifest.get("miner-bin/vaqyron_mining_worker.dll")
        if (yespower != YESPOWER_SHA256
                or yespower != document["yespower_dll_sha256"]
                or document["yespower_dll_size"] != YESPOWER_SIZE
                or worker != WORKER_SHA256
                or worker != document["worker_dll_sha256"]
                or document["worker_dll_size"] != WORKER_SIZE):
            raise PhysicalMiningEvidenceError("Yespower manifest identity mismatch")
        comp.miner_image_verifier(process)

        try:
            authorization = HybridMiningAuthorization.from_document(document["authorization"])
        except (HybridMiningAuthorizationError, TypeError, KeyError) as exc:
            raise PhysicalMiningEvidenceError("execution authorization malformed") from exc
        ledger = getattr(comp.authorization_issuer, "_ledger", None)
        if ledger is None:
            raise PhysicalMiningEvidenceError("protected mining ledger unavailable")
        try:
            ledger.require_consumed(authorization, process)
        except (HybridMiningAuthorizationError, RuntimeError) as exc:
            raise PhysicalMiningEvidenceError("execution authorization unconsumed or invalid") from exc
        if (comp.profile is not None
                and getattr(self, "_baseline_authorization_id", None) != authorization.authorization_id):
            raise PhysicalMiningEvidenceError("Core baseline was not bound to this consumed grant")

        if (type(document["baseline_height"]) is not int
                or document["baseline_height"] < 4608
                or type(document["baseline_hash"]) is not str
                or SHA256.fullmatch(document["baseline_hash"]) is None
                or type(document["block_height"]) is not int
                or document["block_height"] != document["baseline_height"] + 1
                or document["block_height"] <= 4608
                or type(document["block_hash"]) is not str
                or SHA256.fullmatch(document["block_hash"]) is None
                or document["block_hash"] == document["baseline_hash"]
                or type(document["reward_satoshis"]) is not int
                or document["reward_satoshis"] <= 0
                or type(document["payout_address"]) is not str
                or not document["payout_address"]):
            raise PhysicalMiningEvidenceError("new accepted block fields invalid")
        if comp.core_verifier.verify_execution(document) is not True:
            raise PhysicalMiningEvidenceError("independent Core execution verification failed")
        require_protected_core_state(
            c, comp.runtime_verifier, comp.pre_start,
            process_id=self._core_process_id, ledger_path=self._path,
        )
        return document

    def record_execution(self, payload, **kwargs):
        with self._lock:
            document = self.verify_execution(payload, **kwargs)
        authorization = document["authorization"]["authorization_id"]
        payload_sha = hashlib.sha256(payload).hexdigest()
        evidence_id = hashlib.sha256(
            payload_sha.encode("ascii") + b":" + self._composition.run_id.encode("ascii")
        ).hexdigest()
        now = self._clock()
        core_identity = self._composition.runtime_verifier.verify_service_host_process(
            self._c, self._composition.pre_start,
            role="core", process_id=self._core_process_id,
        )
        if (type(core_identity) is not NativeProcessIdentity
                or core_identity.process_id != self._core_process_id
                or core_identity.creation_time <= 0
                or core_identity.user_sid.casefold()
                != self._c.core_service_sid.casefold()):
            raise PhysicalMiningEvidenceError("execution Core process identity mismatch")
        if type(now) not in (int, float) or not math.isfinite(float(now)):
            raise PhysicalMiningEvidenceError("evidence clock invalid")
        with self._lock:
            connection = self._connect()
            try:
                connection.execute("BEGIN IMMEDIATE")
                existing = connection.execute(
                    "SELECT evidence_id FROM execution_evidence "
                    "WHERE evidence_id=? OR payload_sha256=? OR authorization_id=? "
                    "OR block_hash=?",
                    (evidence_id, payload_sha, authorization, document["block_hash"]),
                ).fetchone()
                if existing:
                    raise PhysicalMiningEvidenceError("execution evidence replay rejected")
                connection.execute(
                    "INSERT INTO execution_evidence "
                    "(evidence_id, authorization_id, payload_sha256, payload_json, "
                    "block_hash, block_height, core_pid, core_creation, recorded_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (evidence_id, authorization, payload_sha, payload.decode("ascii"),
                     document["block_hash"], document["block_height"],
                     core_identity.process_id, core_identity.creation_time, float(now)),
                )
                connection.execute("COMMIT")
            except PhysicalMiningEvidenceError:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                raise
            except sqlite3.Error as exc:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                raise PhysicalMiningEvidenceError("execution evidence persistence failed") from exc
            finally:
                connection.close()
        return {"schema_version": 1, "accepted": True, "evidence_id": evidence_id,
                "payload_sha256": payload_sha}

    def verify_restart(self, payload, *, signature, key_id, algorithm):
        if self._composition.profile is not None:
            self._composition.profile.require_current()
            if self._composition.profile.phase != "restart":
                raise PhysicalMiningEvidenceError("restart requires a signed restart profile")
        document = self._canonical(payload, RESTART_FIELDS)
        if (document["purpose"] != PURPOSE
                or type(document["execution_evidence_id"]) is not str
                or not SHA256.fullmatch(document["execution_evidence_id"])
                or type(document["persisted_block_hash"]) is not str
                or SHA256.fullmatch(document["persisted_block_hash"]) is None
                or document["persisted_block_hash"] != document["block_hash"]
                or type(document["persisted_height"]) is not int
                or document["persisted_height"] != document["block_height"]
                or document["block_height"] <= 4608
                or type(document["persisted_payout_address"]) is not str
                or document["persisted_payout_address"] != document["payout_address"]):
            raise PhysicalMiningEvidenceError("restart evidence fields invalid")
        try:
            self._composition.trust_boundary.verify_signature(
                payload, key_id=key_id, algorithm=algorithm, signature=signature,
            )
        except MsiAuthorizationError as exc:
            raise PhysicalMiningEvidenceError("restart signature rejected") from exc
        require_protected_core_state(
            self._c, self._composition.runtime_verifier, self._composition.pre_start,
            process_id=self._core_process_id, ledger_path=self._path,
        )
        return document

    def record_restart(self, payload, **kwargs):
        document = self.verify_restart(payload, **kwargs)
        payload_sha = hashlib.sha256(payload).hexdigest()
        evidence_id = hashlib.sha256(
            payload_sha.encode("ascii") + b":" + document["execution_evidence_id"].encode("ascii")
        ).hexdigest()
        now = self._clock()
        with self._lock:
            connection = self._connect()
            try:
                connection.execute("BEGIN IMMEDIATE")
                execution = connection.execute(
                    "SELECT evidence_id, block_hash, block_height, payload_json, "
                    "core_pid, core_creation FROM execution_evidence "
                    "WHERE evidence_id=?",
                    (document["execution_evidence_id"],),
                ).fetchone()
                if execution is None:
                    raise PhysicalMiningEvidenceError("restart lacks execution evidence")
                if (execution[1] != document["persisted_block_hash"]
                        or execution[2] != document["persisted_height"]
                        or execution[3] == ""):
                    raise PhysicalMiningEvidenceError(
                        "restart persistence does not match execution evidence"
                    )
                recorded = self._canonical(execution[3].encode("ascii"), EXECUTION_FIELDS)
                if (recorded["payout_address"] != document["persisted_payout_address"]
                        or recorded["host_sha256"] != self._composition.host_sha256
                        or recorded["run_id"] != self._composition.run_id
                        or recorded["transaction_id"] != self._composition.transaction_id
                        or recorded["installation_id"] != self._c.installation_id
                        or recorded["runtime_manifest_sha256"]
                        != self._composition.pre_start.runtime_manifest_sha256):
                    raise PhysicalMiningEvidenceError("restart profile or payout differs from execution")
                try:
                    restart_identity = (
                        self._composition.runtime_verifier.verify_service_host_process(
                            self._c,
                            self._composition.pre_start,
                            role="core",
                            process_id=document["core_restart_pid"],
                        )
                    )
                except RuntimeError as exc:
                    raise PhysicalMiningEvidenceError(
                        "actual Core restart identity unavailable"
                    ) from exc
                if (type(restart_identity) is not NativeProcessIdentity
                        or restart_identity.process_id
                        != document["core_restart_pid"]
                        or restart_identity.process_id != self._core_process_id
                        or restart_identity.creation_time
                        != document["core_restart_creation"]
                        or restart_identity.creation_time <= 0
                        or restart_identity.user_sid.casefold()
                        != self._c.core_service_sid.casefold()
                        or restart_identity.process_id == execution[4]
                        and restart_identity.creation_time == execution[5]):
                    raise PhysicalMiningEvidenceError(
                        "Core restart identity did not change"
                    )
                if self._composition.core_verifier.verify_restart(
                    document, expected_reward=recorded["reward_satoshis"],
                ) is not True:
                    raise PhysicalMiningEvidenceError("independent Core restart verification failed")
                existing = connection.execute(
                    "SELECT evidence_id FROM restart_evidence "
                    "WHERE evidence_id=? OR payload_sha256=? OR execution_evidence_id=?",
                    (evidence_id, payload_sha, document["execution_evidence_id"]),
                ).fetchone()
                if existing:
                    raise PhysicalMiningEvidenceError("restart evidence replay rejected")
                connection.execute(
                    "INSERT INTO restart_evidence "
                    "(evidence_id, execution_evidence_id, payload_sha256, payload_json, "
                    "persisted_block_hash, persisted_height, recorded_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (evidence_id, document["execution_evidence_id"], payload_sha,
                     payload.decode("ascii"), document["persisted_block_hash"],
                     document["persisted_height"], float(now)),
                )
                connection.execute("COMMIT")
            except PhysicalMiningEvidenceError:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                raise
            except sqlite3.Error as exc:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                raise PhysicalMiningEvidenceError("restart evidence persistence failed") from exc
            finally:
                connection.close()
        response = {"schema_version": 1, "accepted": True, "evidence_id": evidence_id,
                    "payload_sha256": payload_sha}
        if self._composition.profile is not None:
            response["verified_export"] = {
                "execution_evidence_id": document["execution_evidence_id"],
                "block_hash": recorded["block_hash"],
                "height": recorded["block_height"],
                "reward_satoshis": recorded["reward_satoshis"],
                "payout_address": recorded["payout_address"],
                "core_pid": restart_identity.process_id,
                "core_creation": restart_identity.creation_time,
            }
        return response
