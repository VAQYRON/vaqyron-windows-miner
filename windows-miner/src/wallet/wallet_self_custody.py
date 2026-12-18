"""CoreOwner-only descriptor wallet self-custody, authenticated custody channel, CNG AES-256-GCM backup, and recovery.

Security invariants:
- Strictly TESTNET-only (MAINNET DISABLED).
- Dedicated local authenticated custody pipe (``\\\\.\\pipe\\VAQYRON-testnet-gui-broker-CoreOwner-Custody``)
  with protected DACL (``D:P``), ``PIPE_REJECT_REMOTE_CLIENTS``, OS-verified caller SID/PID/creation_time,
  genuine Windows user reauthentication (``LogonUserW`` + ``TokenUser`` SID verification),
  operation-bound single-use server-issued challenges, and strict replay rejection.
- Never accepts caller-supplied SID, timestamp, or nonce as authentication proof.
- Never exposes private keys or private descriptors via ordinary gui_snapshot, logs,
  telemetry, command-line arguments, URLs, unprotected temp files, or the ordinary WebView bridge.
- Verifies exact selected-address ownership and cryptographic descriptor derivation (via ``deriveaddresses``
  and BIP32 child key derivation + pubkey match). Never returns unrelated private material.
- Clearly distinguishes individual address private keys from wallet-wide extended private keys.
- Protects temporary wallet files with verified restrictive ACLs before writing.
- Never fabricates BIP39 seed phrases or recovery material.
- Imported keys/descriptors NEVER alter the active mining payout address.
"""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes as wintypes
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import tempfile
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, ROUND_DOWN
from pathlib import Path
from typing import Any, Callable

from config.consensus_profiles import TESTNET_CONSENSUS
from config.network_profiles import TESTNET, require_activation_allowed
from gui_backend.gui_broker import (
    GUI_PIPE_MODE_FLAGS,
    GuiBrokerAuthorizationError,
    GuiBrokerError,
    GuiBrokerValidationError,
    GuiClientAttestation,
    Win32GuiNamedPipeBoundary,
    build_gui_broker_sddl,
    validate_authorized_local_sids,
)

ENCRYPTED_BACKUP_MAGIC = "VAQYRON-ENCRYPTED-WALLET-BACKUP-V1"
PBKDF2_ITERATIONS = 600_000
MIN_PASSPHRASE_LENGTH = 12
CUSTODY_PIPE_NAME = r"\\.\pipe\VAQYRON-testnet-gui-broker-CoreOwner-Custody"
MAX_ENCRYPTED_ENVELOPE_BYTES = 8 * 1024 * 1024
MAX_CUSTODY_FRAME_OVERHEAD_BYTES = 64 * 1024
# Base64 expands envelope bytes by 4/3; add 64 KiB for JSON framing & metadata.
MAX_CUSTODY_MESSAGE_BYTES = (
    ((MAX_ENCRYPTED_ENVELOPE_BYTES + 2) // 3) * 4 + MAX_CUSTODY_FRAME_OVERHEAD_BYTES
)
MAX_CUSTODY_REQUEST_BYTES = MAX_CUSTODY_MESSAGE_BYTES
MAX_CUSTODY_RESPONSE_BYTES = MAX_CUSTODY_MESSAGE_BYTES
CHALLENGE_TTL_SECONDS = 120.0
PREVIEW_TTL_SECONDS = 300.0
MAX_PREPARED_PREVIEWS = 64
MAX_PENDING_CHALLENGES = 64
MAX_CONSUMED_CHALLENGES = 256

# CoreOwner-only self-custody & send RPC methods (NEVER granted to Miner!)
COREOWNER_CUSTODY_RPC_METHODS = frozenset(
    {
        "getwalletinfo",
        "getaddressinfo",
        "getbalances",
        "getnewaddress",
        "listreceivedbyaddress",
        "listunspent",
        "listdescriptors",
        "importdescriptors",
        "getdescriptorinfo",
        "deriveaddresses",
        "backupwallet",
        "restorewallet",
        "createwallet",
        "validateaddress",
        "estimatesmartfee",
        "createrawtransaction",
        "fundrawtransaction",
        "signrawtransactionwithwallet",
        "testmempoolaccept",
        "sendrawtransaction",
        "gettransaction",
    }
)

CUSTODY_SENSITIVE_OPERATIONS = frozenset(
    {
        "custody_export_private_key",
        "custody_export_descriptors",
        "custody_import",
        "custody_encrypted_backup",
        "custody_encrypted_restore",
        "custody_send_execute",
    }
)

CUSTODY_ALL_OPERATIONS = CUSTODY_SENSITIVE_OPERATIONS | frozenset(
    {
        "custody_capabilities",
        "custody_request_challenge",
        "custody_send_preview",
        "custody_new_receiving_address",
        "custody_address_history",
        "custody_tx_status",
    }
)

_SUBMISSION_ID_RE = re.compile(r"^[A-Za-z0-9._-]{16,64}$")
_PREVIEW_ID_RE = re.compile(r"^[0-9a-f]{32,64}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_MIN_SEND_VQRN = Decimal("0.00001000")
_SATOSHI_QUANT = Decimal("0.00000001")
_TESTNET_FALLBACK_FEERATE = 0.0001
_MAX_TRACKED_SUBMISSIONS = 256
_UNRESOLVED_SUBMISSION_STATES = frozenset({"broadcasting", "ambiguous_timeout", "txid_mismatch"})


@dataclass(frozen=True, slots=True)
class _PreparedSendPreview:
    """Server-frozen transaction preview bound to user confirmation."""

    preview_id: str
    preview_sha256: str
    wallet_name: str
    recipient_address: str
    amount_vqrn: float
    fee_vqrn: float
    total_debit_vqrn: float
    send_max: bool
    funded_hex: str
    client_sid: str
    created_at: float
    expires_at: float

_INSTALLATION_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_CHALLENGE_ID_RE = re.compile(r"^[0-9a-f]{64}$")
_WALLET_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

# secp256k1 curve parameters for exact BIP32 individual child key derivation
_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {ch: idx for idx, ch in enumerate(_B58_ALPHABET)}


class WalletCustodyError(RuntimeError):
    """Sanitized wallet self-custody error (never embeds secrets)."""


class WalletCustodyAuthorizationError(WalletCustodyError):
    """Raised when OS identity, reauthentication, challenge, or acknowledgement fails."""


class WalletCustodyReplayError(WalletCustodyAuthorizationError):
    """Raised when a single-use custody challenge is replayed."""


# ---------------------------------------------------------------------------
# Internal unforgeable custody authorization grant (server-minted only)
# ---------------------------------------------------------------------------
_GRANT_SENTINEL = object()


@dataclass(frozen=True, slots=True)
class CustodyAuthGrant:
    """Server-minted authorization grant after OS attestation, single-use challenge & reauth."""

    operation: str
    verified_user_sid: str
    client_pid: int
    client_creation_time: int
    challenge_id: str
    granted_at: float
    _sentinel: object

    def require_valid(self, *, expected_operation: str) -> None:
        if (
            self._sentinel is not _GRANT_SENTINEL
            or self.operation != expected_operation
            or not self.verified_user_sid
            or self.client_pid <= 0
            or self.client_creation_time <= 0
            or not _CHALLENGE_ID_RE.fullmatch(self.challenge_id)
        ):
            raise WalletCustodyAuthorizationError("Valid server-issued custody authorization grant required")


# ---------------------------------------------------------------------------
# Pure-Python Base58Check + secp256k1 + BIP32 child key derivation (unhardened)
# ---------------------------------------------------------------------------
def _b58check_decode(text: str) -> bytes:
    num = 0
    for ch in text:
        val = _B58_MAP.get(ch)
        if val is None:
            raise WalletCustodyError("Invalid Base58 character in key material")
        num = num * 58 + val
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    pad = len(text) - len(text.lstrip("1"))
    full = b"\x00" * pad + raw
    if len(full) < 5:
        raise WalletCustodyError("Base58Check payload too short")
    payload, checksum = full[:-4], full[-4:]
    if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != checksum:
        raise WalletCustodyError("Base58Check checksum mismatch")
    return payload


def _b58check_encode(payload: bytes) -> str:
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    full = payload + checksum
    num = int.from_bytes(full, "big")
    chars: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(_B58_ALPHABET[rem])
    pad = len(full) - len(full.lstrip(b"\x00"))
    return "1" * pad + "".join(reversed(chars))


def _ec_point_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _SECP256K1_P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, _SECP256K1_P - 2, _SECP256K1_P)) % _SECP256K1_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, _SECP256K1_P - 2, _SECP256K1_P)) % _SECP256K1_P
    x3 = (lam * lam - x1 - x2) % _SECP256K1_P
    y3 = (lam * (x1 - x3) - y1) % _SECP256K1_P
    return (x3, y3)


def _ec_pubkey_compressed(privkey_int: int) -> bytes:
    if not (1 <= privkey_int < _SECP256K1_N):
        raise WalletCustodyError("Private key scalar out of range")
    result: tuple[int, int] | None = None
    addend: tuple[int, int] | None = (_SECP256K1_GX, _SECP256K1_GY)
    k = privkey_int
    while k:
        if k & 1:
            result = _ec_point_add(result, addend)
        addend = _ec_point_add(addend, addend)
        k >>= 1
    if result is None:
        raise WalletCustodyError("Invalid public key point")
    x, y = result
    prefix = b"\x02" if (y % 2 == 0) else b"\x03"
    return prefix + x.to_bytes(32, "big")


def _bip32_ckd_priv(key_int: int, chain_code: bytes, index: int) -> tuple[int, bytes]:
    if index >= 0x80000000:
        data = b"\x00" + key_int.to_bytes(32, "big") + struct.pack(">I", index)
    else:
        data = _ec_pubkey_compressed(key_int) + struct.pack(">I", index)
    digest = hmac.new(chain_code, data, hashlib.sha512).digest()
    il = int.from_bytes(digest[:32], "big")
    ir = digest[32:]
    child_key = (il + key_int) % _SECP256K1_N
    if il >= _SECP256K1_N or child_key == 0:
        raise WalletCustodyError("Invalid BIP32 child derivation")
    return child_key, ir


# Exact per-chain Base58 prefixes from vaqyron-core/src/kernel/chainparams.cpp:
#   CVaqyronTestNetParams: EXT_SECRET_KEY={0x56,0x51,0x54,0x51}, SECRET_KEY={0x44}
#   CRegTestParams:        EXT_SECRET_KEY={0x04,0x35,0x83,0x94}, SECRET_KEY={0xef}
_CHAIN_KEY_PREFIXES: dict[str, tuple[bytes, bytes]] = {
    "vaqyron-testnet": (b"\x56\x51\x54\x51", b"\x44"),
    "regtest": (b"\x04\x35\x83\x94", b"\xef"),
}


def _active_network_key_prefixes() -> tuple[bytes, bytes]:
    prefixes = _CHAIN_KEY_PREFIXES.get(TESTNET.chain_id)
    if prefixes is None:
        raise WalletCustodyError(f"Unsupported active network chain_id: {TESTNET.chain_id!r}")
    return prefixes


def _validate_wif_for_active_network(wif: str) -> tuple[int, bool]:
    """Decode and validate a WIF against the active network prefix and secp256k1 scalar bounds."""
    _, expected_wif_prefix = _active_network_key_prefixes()
    raw = _b58check_decode(wif)
    if len(raw) not in (33, 34):
        raise WalletCustodyError("WIF payload length is invalid")
    if raw[:1] != expected_wif_prefix:
        raise WalletCustodyError("WIF network prefix does not match active network")
    compressed = len(raw) == 34
    if compressed and raw[33] != 0x01:
        raise WalletCustodyError("Compressed WIF marker byte is invalid")
    key_int = int.from_bytes(raw[1:33], "big")
    if not (1 <= key_int < _SECP256K1_N):
        raise WalletCustodyError("Private key scalar is out of valid secp256k1 range")
    return key_int, compressed


def _derive_individual_wif_from_xprv_descriptor(
    desc_str: str,
    *,
    child_index: int,
) -> tuple[str, str]:
    """Derive exact individual child WIF and compressed pubkey hex for the active network."""
    expected_ext_version, expected_wif_prefix = _active_network_key_prefixes()
    xprv_str: str | None = None
    suffix = ""
    raw: bytes | None = None
    for m in re.finditer(r"(?:^|[\(\],])([1-9A-HJ-NP-Za-km-z]{100,120})(/[0-9hH'/*]+)?", desc_str):
        candidate = m.group(1)
        try:
            decoded = _b58check_decode(candidate)
        except WalletCustodyError:
            continue
        if len(decoded) == 78:
            xprv_str = candidate
            suffix = m.group(2) or ""
            raw = decoded
            break
    if xprv_str is None or raw is None:
        raise WalletCustodyError("Descriptor does not contain a parseable extended private key")
    version = raw[:4]
    if version != expected_ext_version:
        raise WalletCustodyError("Extended private key version does not match active network")
    chain_code = raw[13:45]
    if raw[45] != 0:
        raise WalletCustodyError("Extended key is not a private key")
    key_int = int.from_bytes(raw[46:78], "big")
    if not (1 <= key_int < _SECP256K1_N):
        raise WalletCustodyError("Extended private key scalar is out of valid secp256k1 range")

    steps = [s for s in suffix.split("/") if s]
    for step in steps:
        if step in ("*", "*'", "*h", "*H"):
            hardened = step != "*"
            idx = (child_index + 0x80000000) if hardened else child_index
            key_int, chain_code = _bip32_ckd_priv(key_int, chain_code, idx)
        else:
            hardened = step.endswith(("'", "h", "H"))
            num_str = step[:-1] if hardened else step
            if not num_str.isdigit():
                raise WalletCustodyError("Unsupported derivation path step")
            idx = int(num_str) + (0x80000000 if hardened else 0)
            key_int, chain_code = _bip32_ckd_priv(key_int, chain_code, idx)
        if not (1 <= key_int < _SECP256K1_N):
            raise WalletCustodyError("Derived private key scalar is out of valid secp256k1 range")

    wif = _b58check_encode(expected_wif_prefix + key_int.to_bytes(32, "big") + b"\x01")
    pubkey_hex = _ec_pubkey_compressed(key_int).hex()
    return wif, pubkey_hex


def _parse_last_hd_index(hdkeypath: Any) -> int | None:
    if type(hdkeypath) is not str or not hdkeypath:
        return None
    parts = [p for p in hdkeypath.split("/") if p]
    if not parts:
        return None
    last = parts[-1]
    if last.endswith(("'", "h", "H")):
        last = last[:-1]
    return int(last) if last.isdigit() else None


# ---------------------------------------------------------------------------
# Genuine Windows local user reauthentication (LogonUserW + TokenUser SID)
# ---------------------------------------------------------------------------
def win32_verify_local_user_reauth(
    *,
    expected_sid: str,
    username: str,
    domain: str,
    password: str,
) -> str:
    """Verify genuine Windows local user credentials via LogonUserW and confirm OS TokenUser SID match."""
    if os.name != "nt":
        raise WalletCustodyAuthorizationError("Windows local user reauthentication requires Windows")
    if (
        type(expected_sid) is not str
        or not expected_sid
        or type(username) is not str
        or not username.strip()
        or type(domain) is not str
        or type(password) is not str
        or not password
    ):
        raise WalletCustodyAuthorizationError("Local user reauthentication credentials are required")

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    advapi32.LogonUserW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.LogonUserW.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    LOGON32_LOGON_NETWORK = 3
    LOGON32_PROVIDER_DEFAULT = 0

    token = wintypes.HANDLE()
    effective_domain = domain.strip() if domain.strip() else "."
    ok = advapi32.LogonUserW(
        username.strip(),
        effective_domain,
        password,
        LOGON32_LOGON_NETWORK,
        LOGON32_PROVIDER_DEFAULT,
        ctypes.byref(token),
    )
    if not ok or not token.value:
        raise WalletCustodyAuthorizationError("Windows local user reauthentication failed")

    try:
        needed = wintypes.DWORD(0)
        advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))
        if needed.value <= 0:
            raise WalletCustodyAuthorizationError("Unable to read authenticated token user SID")
        buf = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(token, 1, buf, needed.value, ctypes.byref(needed)):
            raise WalletCustodyAuthorizationError("GetTokenInformation(TokenUser) failed")

        class _SID_AND_ATTRIBUTES(ctypes.Structure):
            _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

        class _TOKEN_USER(ctypes.Structure):
            _fields_ = [("User", _SID_AND_ATTRIBUTES)]

        tu = ctypes.cast(buf, ctypes.POINTER(_TOKEN_USER)).contents
        sid_ptr = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(tu.User.Sid, ctypes.byref(sid_ptr)):
            raise WalletCustodyAuthorizationError("ConvertSidToStringSidW failed")
        try:
            verified_sid = str(sid_ptr.value)
        finally:
            kernel32.LocalFree(sid_ptr)
    finally:
        kernel32.CloseHandle(token)

    if verified_sid.casefold() != expected_sid.casefold():
        raise WalletCustodyAuthorizationError("Reauthenticated Windows user does not match pipe caller identity")
    return verified_sid


# ---------------------------------------------------------------------------
# Restrictive ACL protection for temporary wallet files BEFORE writing
# ---------------------------------------------------------------------------
def _get_current_process_user_sid() -> str:
    from gui_backend.gui_broker import get_current_windows_user_sid
    return get_current_windows_user_sid()


def apply_and_verify_restrictive_acl(path: Path, *, allowed_sids: tuple[str, ...]) -> str:
    """Apply a protected DACL (D:P) allowing only SY, BA, and allowed_sids, and verify it via Win32."""
    if os.name != "nt":
        raise WalletCustodyError("Restrictive Windows ACL enforcement requires Windows")

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    advapi32.GetSecurityDescriptorDacl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.BOOL),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.BOOL),
    ]
    advapi32.GetSecurityDescriptorDacl.restype = wintypes.BOOL
    advapi32.SetNamedSecurityInfoW.argtypes = [
        wintypes.LPWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    advapi32.SetNamedSecurityInfoW.restype = wintypes.DWORD
    advapi32.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
    advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(wintypes.ULONG),
    ]
    advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    aces = [
        "(A;OICI;FA;;;SY)",
        "(A;OICI;FA;;;BA)",
    ]
    seen = {"SY", "BA"}
    for sid in allowed_sids:
        if sid and sid.upper() not in seen:
            seen.add(sid.upper())
            aces.append(f"(A;OICI;FA;;;{sid})")
    target_sddl = "D:P" + "".join(aces)

    sd = ctypes.c_void_p()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        target_sddl, 1, ctypes.byref(sd), None
    ):
        raise WalletCustodyError(f"Failed to build restrictive SDDL ({ctypes.get_last_error()})")
    try:
        present = wintypes.BOOL(0)
        dacl = ctypes.c_void_p()
        defaulted = wintypes.BOOL(0)
        if not advapi32.GetSecurityDescriptorDacl(
            sd, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)
        ) or not present.value:
            raise WalletCustodyError("Failed to extract restrictive DACL")
        SE_FILE_OBJECT = 1
        DACL_SECURITY_INFORMATION = 0x00000004
        PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
        rc = advapi32.SetNamedSecurityInfoW(
            str(path),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            dacl,
            None,
        )
        if rc != 0:
            raise WalletCustodyError(f"Failed to apply restrictive ACL to temporary path (error {rc})")
    finally:
        kernel32.LocalFree(sd)

    # Verify the applied DACL directly from the OS before allowing any write
    out_sd = ctypes.c_void_p()
    rc = advapi32.GetNamedSecurityInfoW(
        str(path),
        1,  # SE_FILE_OBJECT
        0x00000004,  # DACL_SECURITY_INFORMATION
        None,
        None,
        None,
        None,
        ctypes.byref(out_sd),
    )
    if rc != 0 or not out_sd.value:
        raise WalletCustodyError(f"Failed to verify restrictive ACL (error {rc})")
    try:
        sddl_out = wintypes.LPWSTR()
        if not advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(
            out_sd, 1, 0x00000004, ctypes.byref(sddl_out), None
        ):
            raise WalletCustodyError("Failed to stringify verified DACL")
        try:
            verified_sddl = str(sddl_out.value)
        finally:
            kernel32.LocalFree(sddl_out)
    finally:
        kernel32.LocalFree(out_sd)

    # Must be protected DACL (D:P) with no broad principals
    if not verified_sddl.startswith("D:P"):
        raise WalletCustodyError("Temporary wallet directory DACL is not protected")
    for forbidden in (";;;WD)", ";;;AU)", ";;;BU)", ";;;IU)", ";;;BG)", ";;;AN)"):
        if forbidden in verified_sddl.upper():
            raise WalletCustodyError("Temporary wallet directory DACL contains forbidden broad principal")
    return verified_sddl


def _secure_wipe_file(path: Path) -> None:
    if path.is_file():
        try:
            size = path.stat().st_size
            if size > 0:
                with path.open("r+b") as fh:
                    fh.seek(0)
                    fh.write(b"\x00" * size)
                    fh.flush()
                    os.fsync(fh.fileno())
        except OSError:
            pass
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


@contextmanager
def protected_custody_temp_dir(*, base_dir: Path | None = None, owner_sids: tuple[str, ...] = ()):
    """Create an ACL-protected temporary directory, verify DACL BEFORE any write, and wipe on exit."""
    parent = Path(base_dir) if base_dir is not None else Path(tempfile.gettempdir())
    parent.mkdir(parents=True, exist_ok=True)
    tmp_dir = parent / ("vqrn-custody-" + secrets.token_hex(16))
    tmp_dir.mkdir(mode=0o700, exist_ok=False)
    try:
        effective_sids = tuple(s for s in owner_sids if s)
        if not effective_sids:
            effective_sids = (_get_current_process_user_sid(),)
        verified_sddl = apply_and_verify_restrictive_acl(tmp_dir, allowed_sids=effective_sids)
        yield tmp_dir, verified_sddl
    finally:
        if tmp_dir.exists():
            for child in tmp_dir.rglob("*"):
                if child.is_file():
                    _secure_wipe_file(child)
            try:
                tmp_dir.rmdir()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Pure Windows CNG (bcrypt.dll) PBKDF2-HMAC-SHA256 + AES-256-GCM
# ---------------------------------------------------------------------------
class _BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.ULONG),
        ("dwInfoVersion", wintypes.ULONG),
        ("pbNonce", ctypes.c_void_p),
        ("cbNonce", wintypes.ULONG),
        ("pbAuthData", ctypes.c_void_p),
        ("cbAuthData", wintypes.ULONG),
        ("pbTag", ctypes.c_void_p),
        ("cbTag", wintypes.ULONG),
        ("pbMacContext", ctypes.c_void_p),
        ("cbMacContext", wintypes.ULONG),
        ("cbAAD", wintypes.ULONG),
        ("cbData", ctypes.c_uint64),
        ("dwFlags", wintypes.ULONG),
    ]


def _cng_derive_key_pbkdf2_sha256(passphrase: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> bytes:
    if os.name != "nt":
        return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iterations, dklen=32)
    bcrypt = ctypes.WinDLL("bcrypt")
    alg = ctypes.c_void_p()
    rc = bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(alg), "SHA256", None, 0x00000008)
    if rc != 0:
        raise WalletCustodyError(f"CNG SHA256 provider failed (0x{rc & 0xFFFFFFFF:08x})")
    try:
        pw_bytes = passphrase.encode("utf-8")
        out = (ctypes.c_ubyte * 32)()
        rc = bcrypt.BCryptDeriveKeyPBKDF2(
            alg,
            ctypes.c_char_p(pw_bytes),
            len(pw_bytes),
            ctypes.c_char_p(salt),
            len(salt),
            ctypes.c_uint64(iterations),
            out,
            32,
            0,
        )
        if rc != 0:
            raise WalletCustodyError(f"CNG PBKDF2 derivation failed (0x{rc & 0xFFFFFFFF:08x})")
        return bytes(out)
    finally:
        bcrypt.BCryptCloseAlgorithmProvider(alg, 0)


def _cng_aes_gcm(key: bytes, nonce: bytes, aad: bytes, data: bytes, *, encrypt: bool, tag: bytes | None = None) -> tuple[bytes, bytes]:
    if os.name != "nt":
        raise WalletCustodyError("Windows CNG AES-256-GCM requires Windows")
    if len(key) != 32 or len(nonce) != 12:
        raise WalletCustodyError("Invalid AES-256-GCM key or nonce length")
    bcrypt = ctypes.WinDLL("bcrypt")
    alg = ctypes.c_void_p()
    rc = bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(alg), "AES", None, 0)
    if rc != 0:
        raise WalletCustodyError(f"CNG AES provider failed (0x{rc & 0xFFFFFFFF:08x})")
    hkey = ctypes.c_void_p()
    try:
        mode = "ChainingModeGCM".encode("utf-16-le") + b"\x00\x00"
        rc = bcrypt.BCryptSetProperty(alg, "ChainingMode", ctypes.c_char_p(mode), len(mode), 0)
        if rc != 0:
            raise WalletCustodyError(f"CNG GCM mode failed (0x{rc & 0xFFFFFFFF:08x})")
        rc = bcrypt.BCryptGenerateSymmetricKey(alg, ctypes.byref(hkey), None, 0, ctypes.c_char_p(key), len(key), 0)
        if rc != 0:
            raise WalletCustodyError(f"CNG key import failed (0x{rc & 0xFFFFFFFF:08x})")

        nonce_buf = ctypes.create_string_buffer(nonce, len(nonce))
        aad_buf = ctypes.create_string_buffer(aad, len(aad)) if aad else None
        tag_buf = ctypes.create_string_buffer(16) if encrypt else ctypes.create_string_buffer(tag or b"", 16)

        info = _BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO()
        info.cbSize = ctypes.sizeof(_BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO)
        info.dwInfoVersion = 1
        info.pbNonce = ctypes.addressof(nonce_buf)
        info.cbNonce = len(nonce)
        info.pbAuthData = ctypes.addressof(aad_buf) if aad_buf is not None else 0
        info.cbAuthData = len(aad)
        info.pbTag = ctypes.addressof(tag_buf)
        info.cbTag = 16

        in_buf = ctypes.create_string_buffer(data, len(data)) if data else ctypes.create_string_buffer(1)
        out_buf = ctypes.create_string_buffer(max(len(data), 1))
        out_len = wintypes.ULONG(0)

        fn = bcrypt.BCryptEncrypt if encrypt else bcrypt.BCryptDecrypt
        rc = fn(
            hkey,
            in_buf,
            len(data),
            ctypes.byref(info),
            None,
            0,
            out_buf,
            len(data),
            ctypes.byref(out_len),
            0,
        )
        if rc != 0:
            raise WalletCustodyError("Encrypted backup authentication or decryption failed")
        return bytes(out_buf.raw[: int(out_len.value)]), bytes(tag_buf.raw[:16])
    finally:
        if hkey.value:
            bcrypt.BCryptDestroyKey(hkey)
        bcrypt.BCryptCloseAlgorithmProvider(alg, 0)


def encrypt_wallet_backup_bytes(
    plaintext: bytes,
    *,
    passphrase: str,
    wallet_name: str,
    payout_address: str,
) -> bytes:
    """Encrypt raw wallet.dat bytes using Windows CNG PBKDF2-HMAC-SHA256 + AES-256-GCM."""
    require_activation_allowed("testnet")
    if type(passphrase) is not str or len(passphrase) < MIN_PASSPHRASE_LENGTH:
        raise WalletCustodyError(f"Backup passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters")
    if not plaintext:
        raise WalletCustodyError("Wallet backup payload is empty")
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    key = _cng_derive_key_pbkdf2_sha256(passphrase, salt, PBKDF2_ITERATIONS)
    aad_obj = {
        "magic": ENCRYPTED_BACKUP_MAGIC,
        "network": TESTNET.chain_id,
        "wallet_name": wallet_name,
        "payout_address": payout_address,
        "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(),
        "plaintext_size": len(plaintext),
    }
    aad = json.dumps(aad_obj, sort_keys=True, separators=(",", ":")).encode("ascii")
    ct, tag = _cng_aes_gcm(key, nonce, aad, plaintext, encrypt=True)
    envelope = {
        **aad_obj,
        "kdf": "PBKDF2-HMAC-SHA256",
        "kdf_iterations": PBKDF2_ITERATIONS,
        "cipher": "AES-256-GCM",
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "tag_b64": base64.b64encode(tag).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
    }
    return (json.dumps(envelope, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def decrypt_wallet_backup_bytes(envelope_bytes: bytes, *, passphrase: str) -> tuple[bytes, dict[str, Any]]:
    """Authenticate and decrypt a VAQYRON encrypted wallet backup envelope."""
    require_activation_allowed("testnet")
    try:
        env = json.loads(envelope_bytes.decode("ascii"))
    except Exception as exc:
        raise WalletCustodyError("Encrypted wallet backup format is invalid") from exc
    if (
        type(env) is not dict
        or env.get("magic") != ENCRYPTED_BACKUP_MAGIC
        or env.get("network") != TESTNET.chain_id
        or env.get("cipher") != "AES-256-GCM"
        or env.get("kdf") != "PBKDF2-HMAC-SHA256"
    ):
        raise WalletCustodyError("Encrypted wallet backup header is invalid or wrong network")
    salt = base64.b64decode(env["salt_b64"])
    nonce = base64.b64decode(env["nonce_b64"])
    tag = base64.b64decode(env["tag_b64"])
    ct = base64.b64decode(env["ciphertext_b64"])
    iterations = int(env["kdf_iterations"])
    if iterations < 100_000:
        raise WalletCustodyError("Encrypted backup KDF iteration count is below minimum")
    aad_obj = {
        "magic": env["magic"],
        "network": env["network"],
        "wallet_name": env["wallet_name"],
        "payout_address": env["payout_address"],
        "plaintext_sha256": env["plaintext_sha256"],
        "plaintext_size": env["plaintext_size"],
    }
    aad = json.dumps(aad_obj, sort_keys=True, separators=(",", ":")).encode("ascii")
    key = _cng_derive_key_pbkdf2_sha256(passphrase, salt, iterations)
    plaintext, _ = _cng_aes_gcm(key, nonce, aad, ct, encrypt=False, tag=tag)
    if (
        len(plaintext) != int(env["plaintext_size"])
        or hashlib.sha256(plaintext).hexdigest() != env["plaintext_sha256"]
    ):
        raise WalletCustodyError("Decrypted wallet backup integrity check failed")
    return plaintext, aad_obj


# ---------------------------------------------------------------------------
# Server-side single-use, operation-bound challenge & replay manager
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class _ChallengeRecord:
    challenge_id: str
    operation: str
    client_sid: str
    client_pid: int
    client_creation_time: int
    issued_at: float
    expires_at: float
    consumed: bool = False


class CustodyChallengeManager:
    """Server-owned single-use, operation-bound challenge store with replay rejection."""

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.time,
        ttl_seconds: float = CHALLENGE_TTL_SECONDS,
        reauth_verifier: Callable[..., str] | None = None,
    ) -> None:
        self._clock = clock
        self._ttl_seconds = float(ttl_seconds)
        self._reauth_verifier = reauth_verifier or win32_verify_local_user_reauth
        self._lock = threading.Lock()
        self._pending: dict[str, _ChallengeRecord] = {}
        self._consumed: dict[str, float] = {}

    def issue(self, *, operation: str, attestation: GuiClientAttestation) -> dict[str, Any]:
        if operation not in CUSTODY_SENSITIVE_OPERATIONS:
            raise WalletCustodyAuthorizationError("Unsupported custody operation for challenge")
        now = float(self._clock())
        challenge_id = secrets.token_hex(32)
        rec = _ChallengeRecord(
            challenge_id=challenge_id,
            operation=operation,
            client_sid=attestation.client_sid,
            client_pid=attestation.client_pid,
            client_creation_time=attestation.client_creation_time,
            issued_at=now,
            expires_at=now + self._ttl_seconds,
        )
        with self._lock:
            # Prune expired pending challenges
            expired_ids = [cid for cid, item in self._pending.items() if now > item.expires_at]
            for cid in expired_ids:
                self._pending.pop(cid, None)
            if len(self._pending) >= MAX_PENDING_CHALLENGES:
                oldest = min(self._pending, key=lambda cid: self._pending[cid].issued_at)
                self._pending.pop(oldest, None)
            self._pending[challenge_id] = rec
        return {
            "challenge_id": challenge_id,
            "target_operation": operation,
            "expires_in_seconds": int(self._ttl_seconds),
        }

    def consume_and_authorize(
        self,
        *,
        challenge_id: str,
        operation: str,
        attestation: GuiClientAttestation,
        acknowledged_warning: bool,
        reauth_username: str,
        reauth_domain: str,
        reauth_password: str,
    ) -> CustodyAuthGrant:
        if type(challenge_id) is not str or not _CHALLENGE_ID_RE.fullmatch(challenge_id):
            raise WalletCustodyAuthorizationError("Server-issued custody challenge_id is required")
        now = float(self._clock())
        with self._lock:
            if challenge_id in self._consumed:
                raise WalletCustodyReplayError("Custody challenge replay rejected")
            rec = self._pending.pop(challenge_id, None)
            if rec is None:
                raise WalletCustodyAuthorizationError("Unknown or expired custody challenge")
            # Record as consumed immediately (strictly single-use even if subsequent checks fail)
            if len(self._consumed) >= MAX_CONSUMED_CHALLENGES:
                oldest_c = min(self._consumed, key=lambda cid: self._consumed[cid])
                self._consumed.pop(oldest_c, None)
            self._consumed[challenge_id] = now

        if now > rec.expires_at:
            raise WalletCustodyAuthorizationError("Custody challenge expired")
        if rec.operation != operation:
            raise WalletCustodyAuthorizationError("Custody challenge is bound to a different operation")
        if (
            rec.client_sid.casefold() != attestation.client_sid.casefold()
            or rec.client_pid != attestation.client_pid
            or rec.client_creation_time != attestation.client_creation_time
        ):
            raise WalletCustodyAuthorizationError("Custody challenge caller identity mismatch")
        if acknowledged_warning is not True:
            raise WalletCustodyAuthorizationError("Explicit security warning acknowledgement required")

        verified_sid = self._reauth_verifier(
            expected_sid=attestation.client_sid,
            username=reauth_username,
            domain=reauth_domain,
            password=reauth_password,
        )
        if type(verified_sid) is not str or verified_sid.casefold() != attestation.client_sid.casefold():
            raise WalletCustodyAuthorizationError("User reauthentication identity mismatch")

        return CustodyAuthGrant(
            operation=operation,
            verified_user_sid=verified_sid,
            client_pid=attestation.client_pid,
            client_creation_time=attestation.client_creation_time,
            challenge_id=challenge_id,
            granted_at=now,
            _sentinel=_GRANT_SENTINEL,
        )


# ---------------------------------------------------------------------------
# CoreOwner Wallet Self-Custody Service
# ---------------------------------------------------------------------------
class CoreWalletSelfCustodyService:
    """CoreOwner-only wallet self-custody service for Bitcoin Core v30.3.0 descriptor wallets."""

    def __init__(
        self,
        *,
        rpc_client: Any,
        protected_backup_dir: Path | None = None,
        owner_sids: tuple[str, ...] = (),
        verified_backup_adapter: Any = None,
        submission_journal_path: Path | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        require_activation_allowed("testnet")
        self._rpc = rpc_client
        self._protected_backup_dir = Path(protected_backup_dir) if protected_backup_dir is not None else None
        self._owner_sids = tuple(owner_sids)
        self._verified_backup_adapter = verified_backup_adapter
        self._clock = clock
        self._send_lock = threading.Lock()
        self._prepared_previews: dict[str, _PreparedSendPreview] = {}
        self._inflight_submissions: set[str] = set()
        if submission_journal_path is not None:
            self._journal_path: Path | None = Path(submission_journal_path)
        elif self._protected_backup_dir is not None:
            self._journal_path = self._protected_backup_dir / "send-submissions.json"
        else:
            self._journal_path = None
        self._journal_corrupt_error: str | None = None
        self._submission_records: dict[str, dict[str, Any]] = {}
        try:
            self._submission_records = self._load_submission_journal()
        except WalletCustodyError as exc:
            # Never silently reset or overwrite a corrupt submission journal!
            self._journal_corrupt_error = str(exc)

    def _require_journal_healthy_locked(self) -> None:
        if self._journal_corrupt_error is not None:
            raise WalletCustodyError(self._journal_corrupt_error)

    def _load_submission_journal(self) -> dict[str, dict[str, Any]]:
        if self._journal_path is None or not self._journal_path.exists():
            return {}
        try:
            text = self._journal_path.read_text(encoding="utf-8")
            raw = json.loads(text)
        except Exception as exc:
            raise WalletCustodyError(
                "Submission journal is corrupt or unreadable; refusing to reset or execute sends"
            ) from exc
        if (
            type(raw) is not dict
            or raw.get("version") != 1
            or type(raw.get("submissions")) is not dict
        ):
            raise WalletCustodyError(
                "Submission journal schema is corrupt; refusing to reset or execute sends"
            )
        records: dict[str, dict[str, Any]] = {}
        for k, v in raw["submissions"].items():
            if type(k) is not str or type(v) is not dict or type(v.get("state")) is not str:
                raise WalletCustodyError(
                    "Submission journal entry is corrupt; refusing to reset or execute sends"
                )
            records[k] = dict(v)
        return records

    def _evict_resolved_submission_if_full_locked(self) -> None:
        if len(self._submission_records) < _MAX_TRACKED_SUBMISSIONS:
            return
        resolved_keys = [
            k
            for k, v in self._submission_records.items()
            if v.get("state") not in _UNRESOLVED_SUBMISSION_STATES
        ]
        if not resolved_keys:
            raise WalletCustodyError(
                "Submission journal capacity reached with unresolved broadcasts; "
                "reconcile pending transactions before sending"
            )
        oldest_key = min(
            resolved_keys,
            key=lambda k: float(self._submission_records[k].get("recorded_at", 0.0)),
        )
        self._submission_records.pop(oldest_key, None)

    def _persist_submission_journal_locked(self) -> None:
        self._require_journal_healthy_locked()
        if self._journal_path is None:
            return
        self._journal_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            {"version": 1, "submissions": self._submission_records},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        tmp_path = self._journal_path.with_suffix(".tmp." + secrets.token_hex(8))
        try:
            with tmp_path.open("wb") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            if os.name == "nt":
                effective_sids = tuple(s for s in self._owner_sids if s) or (_get_current_process_user_sid(),)
                apply_and_verify_restrictive_acl(tmp_path, allowed_sids=effective_sids)
            os.replace(tmp_path, self._journal_path)
            if os.name == "nt":
                effective_sids = tuple(s for s in self._owner_sids if s) or (_get_current_process_user_sid(),)
                apply_and_verify_restrictive_acl(self._journal_path, allowed_sids=effective_sids)
        finally:
            if tmp_path.exists():
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def _rpc_call(self, method: str, params: list[Any] | None = None, *, wallet: str | None = None) -> Any:
        if method not in COREOWNER_CUSTODY_RPC_METHODS:
            raise WalletCustodyAuthorizationError("RPC method is not in CoreOwner custody allowlist")
        return self._rpc.call(method, params or [], wallet=wallet)

    def wallet_capabilities(self, wallet_name: str, *, active_payout_address: str | None = None) -> dict[str, Any]:
        info = self._rpc_call("getwalletinfo", [], wallet=wallet_name)
        is_descriptor = bool(info.get("descriptors"))
        return {
            "wallet_name": wallet_name,
            "wallet_type": "descriptor" if is_descriptor else "legacy",
            "format": info.get("format"),
            "private_keys_enabled": bool(info.get("private_keys_enabled")),
            "dumpprivkey_supported": not is_descriptor,
            "individual_private_key_export_supported": bool(info.get("private_keys_enabled")),
            "private_descriptors_supported": is_descriptor and bool(info.get("private_keys_enabled")),
            "import_descriptors_supported": is_descriptor,
            "encrypted_backup_supported": True,
            "encrypted_restore_supported": True,
            "seed_phrase_fabricated": False,
            "active_payout_address": active_payout_address,
        }

    def export_recovery_descriptors(
        self,
        wallet_name: str,
        *,
        active_payout_address: str,
        grant: CustodyAuthGrant,
    ) -> dict[str, Any]:
        """Export wallet-wide extended private recovery descriptors under verified server grant."""
        grant.require_valid(expected_operation="custody_export_descriptors")
        caps = self.wallet_capabilities(wallet_name)
        if not caps["private_descriptors_supported"]:
            raise WalletCustodyError("Wallet does not support private descriptor export")
        addr_info = self._rpc_call("getaddressinfo", [active_payout_address], wallet=wallet_name)
        if not addr_info.get("ismine"):
            raise WalletCustodyError("Active payout address is not owned by this wallet")
        res = self._rpc_call("listdescriptors", [True], wallet=wallet_name)
        descs = res.get("descriptors") if isinstance(res, dict) else None
        if not isinstance(descs, list) or not descs:
            raise WalletCustodyError("Wallet returned no private recovery descriptors")
        return {
            "format": "vaqyron-core-private-descriptors-v1",
            "key_scope": "wallet_wide_extended_private_keys",
            "is_wallet_wide_extended_key": True,
            "network": TESTNET.chain_id,
            "wallet_name": wallet_name,
            "active_payout_address": active_payout_address,
            "descriptor_count": len(descs),
            "descriptors": descs,
            "warning": (
                "WALLET-WIDE EXTENDED PRIVATE KEYS: These descriptors contain extended private keys (tprv/xprv) "
                "that control ALL addresses and funds in this wallet, NOT just a single address. "
                "Store offline in an encrypted vault."
            ),
        }

    def export_address_private_material(
        self,
        wallet_name: str,
        address: str,
        *,
        grant: CustodyAuthGrant,
    ) -> dict[str, Any]:
        """Export ONLY the verified individual private key (WIF) for the exact selected address.

        Verifies exact selected-address ownership and cryptographic derivation via ``deriveaddresses``
        and compressed public key equality. Never returns unrelated private material or wallet-wide
        extended private keys.
        """
        grant.require_valid(expected_operation="custody_export_private_key")
        if type(address) is not str or not address.strip():
            raise WalletCustodyError("Target address is required")
        address = address.strip()
        addr_info = self._rpc_call("getaddressinfo", [address], wallet=wallet_name)
        if not addr_info.get("ismine") or not addr_info.get("solvable"):
            raise WalletCustodyError("Selected address is not owned by this wallet")

        expected_pubkey = str(addr_info.get("pubkey") or "").lower()
        hd_path = addr_info.get("hdkeypath")
        hd_index = _parse_last_hd_index(hd_path)

        res = self._rpc_call("listdescriptors", [True], wallet=wallet_name)
        descs = res.get("descriptors", []) if isinstance(res, dict) else []

        for d in descs:
            desc_str = str(d.get("desc", ""))
            if not desc_str:
                continue
            is_ranged = d.get("range") is not None or "/*" in desc_str

            # Case 1: Non-ranged single-key descriptor (e.g. imported WIF)
            if not is_ranged:
                try:
                    derived = self._rpc_call("deriveaddresses", [desc_str], wallet=None)
                except Exception:
                    continue
                if derived != [address]:
                    continue
                m_wif = re.search(r"\(([1-9A-HJ-NP-Za-km-z]{50,52})\)", desc_str)
                if not m_wif:
                    continue
                wif = m_wif.group(1)
                wif_key_int, wif_compressed = _validate_wif_for_active_network(wif)
                if expected_pubkey and wif_compressed:
                    if _ec_pubkey_compressed(wif_key_int).hex() != expected_pubkey:
                        raise WalletCustodyError("Imported WIF public key does not match selected address")
                return {
                    "address": address,
                    "ismine": True,
                    "key_scope": "individual_private_key",
                    "is_wallet_wide_extended_key": False,
                    "wallet_type": "descriptor",
                    "derivation_verified": True,
                    "hdkeypath": hd_path,
                    "single_key_wif": wif,
                    "single_key_descriptor": desc_str,
                    "warning": (
                        "INDIVIDUAL ADDRESS PRIVATE KEY ONLY: Controls only this single address, "
                        "not other addresses or change outputs in your wallet."
                    ),
                }

            # Case 2: Ranged HD descriptor — verify exact index derives `address`, then derive child WIF ONLY
            if hd_index is None:
                continue
            try:
                derived = self._rpc_call("deriveaddresses", [desc_str, [hd_index, hd_index]], wallet=None)
            except Exception:
                continue
            if derived != [address]:
                continue

            wif, derived_pubkey = _derive_individual_wif_from_xprv_descriptor(
                desc_str, child_index=hd_index
            )
            if expected_pubkey and derived_pubkey.lower() != expected_pubkey:
                raise WalletCustodyError("Derived individual private key public key mismatch")

            # Re-verify single-key descriptor directly via Core deriveaddresses
            script_prefix = desc_str.split("(", 1)[0]
            if script_prefix in ("wpkh", "pkh", "tr"):
                single_raw = f"{script_prefix}({wif})"
            elif desc_str.startswith("sh(wpkh("):
                single_raw = f"sh(wpkh({wif}))"
            else:
                single_raw = f"wpkh({wif})"
            single_info = self._rpc_call("getdescriptorinfo", [single_raw], wallet=None)
            single_canonical = str(single_info["descriptor"])
            # getdescriptorinfo strips private key in `descriptor`, so append checksum to raw private form
            checksum = str(single_info["checksum"])
            single_private_desc = f"{single_raw}#{checksum}"
            verify_derived = self._rpc_call("deriveaddresses", [single_canonical], wallet=None)
            if verify_derived != [address]:
                raise WalletCustodyError("Single-key descriptor derivation verification failed")

            return {
                "address": address,
                "ismine": True,
                "key_scope": "individual_private_key",
                "is_wallet_wide_extended_key": False,
                "wallet_type": "descriptor",
                "derivation_verified": True,
                "hdkeypath": hd_path,
                "single_key_wif": wif,
                "single_key_descriptor": single_private_desc,
                "warning": (
                    "INDIVIDUAL ADDRESS PRIVATE KEY ONLY: Derived solely for this single address. "
                    "Does NOT contain wallet-wide extended private keys (tprv/xprv). "
                    "Use Export Recovery Descriptors for full wallet-wide recovery."
                ),
            }

        raise WalletCustodyError("No descriptor in wallet cryptographically derives the selected address")

    def import_private_key_or_descriptors(
        self,
        wallet_name: str,
        *,
        active_payout_address: str,
        descriptors: list[dict[str, Any]] | None = None,
        wif_private_key: str | None = None,
        grant: CustodyAuthGrant,
    ) -> dict[str, Any]:
        """Import compatible recovery descriptors or WIF private key without altering active payout address."""
        grant.require_valid(expected_operation="custody_import")
        before_payout = self._rpc_call("getaddressinfo", [active_payout_address], wallet=wallet_name)
        if not before_payout.get("ismine"):
            raise WalletCustodyError("Active mining payout address ownership could not be verified before import")

        import_reqs: list[dict[str, Any]] = []
        if wif_private_key:
            raw_desc = f"wpkh({wif_private_key.strip()})"
            dinfo = self._rpc_call("getdescriptorinfo", [raw_desc], wallet=wallet_name)
            checksum = str(dinfo["checksum"])
            import_reqs.append({"desc": f"{raw_desc}#{checksum}", "timestamp": "now", "active": False})
        if descriptors:
            for d in descriptors:
                if type(d) is not dict or type(d.get("desc")) is not str or not d["desc"].strip():
                    raise WalletCustodyError("Invalid descriptor entry for import")
                req: dict[str, Any] = {
                    "desc": d["desc"].strip(),
                    "timestamp": d.get("timestamp", "now"),
                    "active": False,  # NEVER override the active mining payout chain!
                }
                if d.get("range") is not None:
                    req["range"] = d["range"]
                import_reqs.append(req)
        if not import_reqs:
            raise WalletCustodyError("No descriptors or private key provided for import")

        results = self._rpc_call("importdescriptors", [import_reqs], wallet=wallet_name)
        if not isinstance(results, list) or not all(r.get("success") for r in results):
            raise WalletCustodyError("One or more descriptors failed to import")

        # Post-import invariant: active mining payout address MUST remain owned & unchanged
        after_payout = self._rpc_call("getaddressinfo", [active_payout_address], wallet=wallet_name)
        if not after_payout.get("ismine"):
            raise WalletCustodyError("Post-import payout address ownership check failed")
        return {
            "imported_count": len(results),
            "active_payout_address_preserved": active_payout_address,
            "active_payout_changed": False,
        }

    def create_encrypted_wallet_backup(
        self,
        wallet_name: str,
        *,
        passphrase: str,
        active_payout_address: str,
        grant: CustodyAuthGrant,
    ) -> dict[str, Any]:
        """Create a Windows CNG AES-256-GCM encrypted wallet backup using ACL-protected temp staging.

        Never writes to any caller-selected filesystem path. Returns the authenticated encrypted
        envelope bytes (base64) so the non-privileged user process writes the destination file
        under the authenticated user's own OS permissions.
        """
        grant.require_valid(expected_operation="custody_encrypted_backup")

        raw_bytes: bytes
        verified_temp_sddl: str
        # Reuse existing verified backup adapter when available, else ACL-protected staging
        if self._verified_backup_adapter is not None and self._protected_backup_dir is not None:
            staged_target = self._protected_backup_dir / ("wallet-backup-" + secrets.token_hex(16) + ".dat")
            try:
                receipt = self._verified_backup_adapter.backup_wallet(wallet_name, str(staged_target))
                if not getattr(receipt, "verified", False):
                    raise WalletCustodyError("Verified CoreOwner backup failed")
                raw_bytes = staged_target.read_bytes()
                verified_temp_sddl = "core_backups_verified_policy"
            finally:
                _secure_wipe_file(staged_target)
        else:
            with protected_custody_temp_dir(
                base_dir=self._protected_backup_dir,
                owner_sids=self._owner_sids,
            ) as (tmp_dir, verified_temp_sddl):
                raw_dat = tmp_dir / (secrets.token_hex(16) + ".dat")
                try:
                    self._rpc_call("backupwallet", [str(raw_dat)], wallet=wallet_name)
                    raw_bytes = raw_dat.read_bytes()
                finally:
                    _secure_wipe_file(raw_dat)

        enc_bytes = encrypt_wallet_backup_bytes(
            raw_bytes,
            passphrase=passphrase,
            wallet_name=wallet_name,
            payout_address=active_payout_address,
        )
        if len(enc_bytes) > MAX_ENCRYPTED_ENVELOPE_BYTES:
            raise WalletCustodyError("Encrypted wallet backup exceeds maximum envelope size limit")
        return {
            "encrypted": True,
            "cipher": "AES-256-GCM",
            "kdf": "PBKDF2-HMAC-SHA256",
            "envelope_b64": base64.b64encode(enc_bytes).decode("ascii"),
            "size_bytes": len(enc_bytes),
            "sha256": hashlib.sha256(enc_bytes).hexdigest(),
            "payout_address": active_payout_address,
            "temp_acl_verified": True,
            "temp_acl_policy": verified_temp_sddl,
        }

    def restore_encrypted_wallet_backup(
        self,
        envelope_bytes: bytes,
        *,
        passphrase: str,
        target_wallet_name: str,
        expected_payout_address: str,
        grant: CustodyAuthGrant,
    ) -> dict[str, Any]:
        """Decrypt an encrypted backup envelope into ACL-protected staging, restore into a separate wallet, and verify payout ownership.

        Never opens or reads any caller-selected filesystem path.
        """
        grant.require_valid(expected_operation="custody_encrypted_restore")
        if type(target_wallet_name) is not str or not _WALLET_NAME_RE.fullmatch(target_wallet_name):
            raise WalletCustodyError("Invalid target recovery wallet name")
        if type(envelope_bytes) is not bytes or not envelope_bytes:
            raise WalletCustodyError("Encrypted backup envelope bytes are required")
        if len(envelope_bytes) > MAX_ENCRYPTED_ENVELOPE_BYTES:
            raise WalletCustodyError("Encrypted backup envelope exceeds maximum size limit")
        plaintext, meta = decrypt_wallet_backup_bytes(envelope_bytes, passphrase=passphrase)
        with protected_custody_temp_dir(
            base_dir=self._protected_backup_dir,
            owner_sids=self._owner_sids,
        ) as (tmp_dir, verified_temp_sddl):
            raw_dat = tmp_dir / (secrets.token_hex(16) + ".dat")
            try:
                raw_dat.write_bytes(plaintext)
                self._rpc_call("restorewallet", [target_wallet_name, str(raw_dat)], wallet=None)
            finally:
                _secure_wipe_file(raw_dat)

        addr_to_verify = expected_payout_address or str(meta.get("payout_address") or "")
        if not addr_to_verify:
            raise WalletCustodyError("Expected payout address is required for restore verification")
        addr_info = self._rpc_call("getaddressinfo", [addr_to_verify], wallet=target_wallet_name)
        if not addr_info.get("ismine") or not addr_info.get("solvable"):
            raise WalletCustodyError("Restored wallet does not own expected payout address")
        return {
            "restored": True,
            "wallet_name": target_wallet_name,
            "verified_payout_address": addr_to_verify,
            "ismine": True,
            "solvable": True,
            "temp_acl_verified": True,
            "temp_acl_policy": verified_temp_sddl,
            "backup_metadata": meta,
        }

    def prove_independent_recovery_and_signing(
        self,
        *,
        exported_descriptors: list[dict[str, Any]],
        recovery_wallet_name: str,
        owned_address: str,
    ) -> dict[str, Any]:
        """Recover into an independent blank descriptor wallet and prove real P2WPKH signing capability."""
        self._rpc_call("createwallet", [recovery_wallet_name, False, True, "", False, True], wallet=None)
        imp_reqs = []
        for d in exported_descriptors:
            req: dict[str, Any] = {
                "desc": str(d["desc"]),
                "timestamp": "now",
                "active": bool(d.get("active", False)),
                "internal": bool(d.get("internal", False)),
            }
            if d.get("range") is not None:
                req["range"] = d["range"]
            imp_reqs.append(req)
        imp_res = self._rpc_call("importdescriptors", [imp_reqs], wallet=recovery_wallet_name)
        if not all(x.get("success") for x in imp_res):
            raise WalletCustodyError("Independent recovery descriptor import failed")
        ai = self._rpc_call("getaddressinfo", [owned_address], wallet=recovery_wallet_name)
        if not ai.get("ismine") or not ai.get("solvable"):
            raise WalletCustodyError("Independent recovery wallet does not own or cannot solve address")

        script_pub_key = str(ai["scriptPubKey"])
        dummy_txid = "11" * 32
        raw_tx = self._rpc_call(
            "createrawtransaction",
            [[{"txid": dummy_txid, "vout": 0}], [{owned_address: 1.0}]],
            wallet=recovery_wallet_name,
        )
        signed = self._rpc_call(
            "signrawtransactionwithwallet",
            [
                raw_tx,
                [{"txid": dummy_txid, "vout": 0, "scriptPubKey": script_pub_key, "amount": 1.0001}],
            ],
            wallet=recovery_wallet_name,
        )
        if not signed.get("complete") or not signed.get("hex") or signed["hex"] == raw_tx:
            raise WalletCustodyError("Independent recovery wallet failed cryptographic signing proof")
        return {
            "independent_recovery_verified": True,
            "recovery_wallet_name": recovery_wallet_name,
            "owned_address": owned_address,
            "ismine": True,
            "solvable": True,
            "signing_complete": True,
            "signed_tx_hex_sha256": hashlib.sha256(str(signed["hex"]).encode("ascii")).hexdigest(),
        }

    # -----------------------------------------------------------------------
    # Receiving Address Generation & History (Preserves Mining Payout Address)
    # -----------------------------------------------------------------------
    def generate_receiving_address(
        self,
        wallet_name: str,
        *,
        active_payout_address: str,
    ) -> dict[str, Any]:
        """Generate a new bech32 TESTNET receiving address without altering the active mining payout address."""
        require_activation_allowed("testnet")
        before_payout = self._rpc_call("getaddressinfo", [active_payout_address], wallet=wallet_name)
        if not before_payout.get("ismine"):
            raise WalletCustodyError("Active mining payout address ownership could not be verified")

        new_addr = str(self._rpc_call("getnewaddress", ["receiving", "bech32"], wallet=wallet_name))
        if not new_addr or not new_addr.lower().startswith(TESTNET.address_prefix + "1"):
            raise WalletCustodyError("Core returned an invalid TESTNET receiving address")
        if new_addr == active_payout_address:
            raise WalletCustodyError("Generated receiving address collided with active payout address")

        after_payout = self._rpc_call("getaddressinfo", [active_payout_address], wallet=wallet_name)
        if not after_payout.get("ismine"):
            raise WalletCustodyError("Active mining payout address ownership changed unexpectedly")
        return {
            "address": new_addr,
            "label": "receiving",
            "network": TESTNET.chain_id,
            "active_payout_address_preserved": active_payout_address,
            "active_payout_changed": False,
        }

    def list_receiving_addresses(
        self,
        wallet_name: str,
        *,
        active_payout_address: str,
    ) -> dict[str, Any]:
        """List wallet receiving addresses (including payout & unused generated addresses)."""
        require_activation_allowed("testnet")
        rows = self._rpc_call("listreceivedbyaddress", [0, True, False], wallet=wallet_name)
        if not isinstance(rows, list):
            raise WalletCustodyError("Core returned invalid receiving address list")
        entries: list[dict[str, Any]] = []
        seen: set[str] = set()
        for item in rows:
            if not isinstance(item, dict):
                continue
            addr = item.get("address")
            if type(addr) is not str or not addr or addr in seen:
                continue
            seen.add(addr)
            amt = item.get("amount", 0.0)
            confs = item.get("confirmations", 0)
            txids = item.get("txids")
            entries.append(
                {
                    "address": addr,
                    "label": str(item.get("label") or ""),
                    "is_payout_address": addr == active_payout_address,
                    "received_vqrn": round(float(amt), 8) if type(amt) in (int, float) else 0.0,
                    "confirmations": int(confs) if type(confs) is int else 0,
                    "tx_count": len(txids) if isinstance(txids, list) else 0,
                }
            )
        if active_payout_address and active_payout_address not in seen:
            entries.insert(
                0,
                {
                    "address": active_payout_address,
                    "label": "payout",
                    "is_payout_address": True,
                    "received_vqrn": 0.0,
                    "confirmations": 0,
                    "tx_count": 0,
                },
            )
        # Keep payout address first, then generated receiving addresses
        entries.sort(key=lambda e: (0 if e["is_payout_address"] else 1))
        return {
            "network": TESTNET.chain_id,
            "active_payout_address": active_payout_address,
            "count": len(entries),
            "addresses": entries[:200],
        }

    def get_transaction_status(self, wallet_name: str, txid: str) -> dict[str, Any]:
        """Authoritative read-only confirmation lookup for a specific wallet transaction."""
        require_activation_allowed("testnet")
        if type(txid) is not str or not _SHA256_HEX_RE.fullmatch(txid):
            raise WalletCustodyError("Invalid transaction ID")
        tx = self._rpc_call("gettransaction", [txid], wallet=wallet_name)
        if not isinstance(tx, dict) or tx.get("txid") != txid:
            raise WalletCustodyError("Core returned invalid transaction record")
        confs = tx.get("confirmations")
        if type(confs) is not int:
            raise WalletCustodyError("Core transaction confirmation count is invalid")
        blockheight = tx.get("blockheight")
        blockheight_val = blockheight if type(blockheight) is int and blockheight >= 0 else None
        blockhash = tx.get("blockhash")
        blockhash_val = blockhash if type(blockhash) is str and _SHA256_HEX_RE.fullmatch(blockhash) else None
        status = "confirmed" if confs > 0 else ("conflicted" if confs < 0 else "pending")
        return {
            "txid": txid,
            "status": status,
            "confirmations": confs,
            "blockheight": blockheight_val,
            "blockhash": blockhash_val,
        }

    # -----------------------------------------------------------------------
    # Integrated Send VQRN (Preview, Validation, Local Signing & Broadcast)
    # -----------------------------------------------------------------------
    def _validate_testnet_recipient(self, recipient_address: str) -> dict[str, Any]:
        if type(recipient_address) is not str or not recipient_address.strip():
            raise WalletCustodyError("Recipient TESTNET address is required")
        addr = recipient_address.strip()
        if not addr.isascii() or len(addr) > 128:
            raise WalletCustodyError("Recipient address format is invalid")
        # Explicitly reject MAINNET addresses
        if addr.lower().startswith("vqrn1") or addr.lower().startswith("bc1"):
            raise WalletCustodyError("MAINNET addresses are not permitted (TESTNET ONLY)")
        info = self._rpc_call("validateaddress", [addr], wallet=None)
        if not isinstance(info, dict) or info.get("isvalid") is not True:
            raise WalletCustodyError("Recipient address is not a valid VAQYRON TESTNET address")
        canonical = str(info.get("address") or addr)
        if not canonical.lower().startswith(TESTNET.address_prefix + "1"):
            raise WalletCustodyError(
                f"Recipient address must be a VAQYRON TESTNET bech32 address ({TESTNET.address_prefix}1...)"
            )
        return info

    def _read_spendable_and_maturity(self, wallet_name: str) -> tuple[Decimal, Decimal, Decimal]:
        balances = self._rpc_call("getbalances", [], wallet=wallet_name)
        mine = balances.get("mine") if isinstance(balances, dict) else None
        if not isinstance(mine, dict):
            raise WalletCustodyError("Unable to read wallet balances from Core")
        spendable = Decimal(str(mine.get("trusted", 0))).quantize(_SATOSHI_QUANT, rounding=ROUND_DOWN)
        immature = Decimal(str(mine.get("immature", 0))).quantize(_SATOSHI_QUANT, rounding=ROUND_DOWN)
        unconfirmed = Decimal(str(mine.get("untrusted_pending", 0))).quantize(_SATOSHI_QUANT, rounding=ROUND_DOWN)
        return spendable, immature, unconfirmed

    def _estimate_testnet_feerate(self) -> tuple[float, str]:
        try:
            est = self._rpc_call("estimatesmartfee", [6], wallet=None)
            if isinstance(est, dict) and type(est.get("feerate")) in (int, float) and float(est["feerate"]) > 0:
                return float(est["feerate"]), "estimatesmartfee"
        except Exception:
            pass
        return _TESTNET_FALLBACK_FEERATE, "testnet_fallback"

    def _build_and_fund_send_tx(
        self,
        wallet_name: str,
        *,
        recipient_address: str,
        amount_vqrn: str | int | float | None,
        send_max: bool,
    ) -> dict[str, Any]:
        require_activation_allowed("testnet")
        addr_info = self._validate_testnet_recipient(recipient_address)
        recipient = str(addr_info["address"])
        spendable, immature, unconfirmed = self._read_spendable_and_maturity(wallet_name)
        maturity_blocks = TESTNET_CONSENSUS.coinbase_maturity

        if spendable <= Decimal("0"):
            if immature > Decimal("0"):
                raise WalletCustodyError(
                    f"No spendable balance yet: {immature:.8f} tVQRN is immature and requires "
                    f"{maturity_blocks} confirmations (coinbase maturity)."
                )
            if unconfirmed > Decimal("0"):
                raise WalletCustodyError(
                    f"No confirmed spendable balance yet: {unconfirmed:.8f} tVQRN is pending confirmation."
                )
            raise WalletCustodyError("Insufficient spendable balance (0.00000000 tVQRN available)")

        if send_max:
            requested = spendable
        else:
            if amount_vqrn is None or type(amount_vqrn) is bool:
                raise WalletCustodyError("Send amount is required")
            try:
                requested = Decimal(str(amount_vqrn).strip())
            except (InvalidOperation, ValueError) as exc:
                raise WalletCustodyError("Send amount must be a valid decimal number") from exc
            if not requested.is_finite() or requested <= Decimal("0"):
                raise WalletCustodyError("Send amount must be greater than zero")
            if requested.quantize(_SATOSHI_QUANT) != requested:
                raise WalletCustodyError("Send amount cannot exceed 8 decimal places")
            if requested < _MIN_SEND_VQRN:
                raise WalletCustodyError(f"Send amount is below minimum ({_MIN_SEND_VQRN:.8f} tVQRN)")
            if requested > spendable:
                if spendable + immature >= requested:
                    raise WalletCustodyError(
                        f"Insufficient mature spendable balance ({spendable:.8f} tVQRN spendable; "
                        f"{immature:.8f} tVQRN awaiting {maturity_blocks}-block coinbase maturity)."
                    )
                raise WalletCustodyError(
                    f"Insufficient spendable balance: requested {requested:.8f} tVQRN, "
                    f"only {spendable:.8f} tVQRN spendable."
                )

        # Verify at least one mature spendable UTXO exists
        utxos = self._rpc_call("listunspent", [1, 9999999], wallet=wallet_name)
        if not isinstance(utxos, list) or not utxos:
            raise WalletCustodyError(
                f"No mature spendable UTXOs available ({maturity_blocks}-block coinbase maturity required)."
            )

        feerate, fee_source = self._estimate_testnet_feerate()
        raw_unsigned = self._rpc_call(
            "createrawtransaction",
            [[], [{recipient: float(requested)}]],
            wallet=None,
        )
        fund_opts: dict[str, Any] = {
            "feeRate": feerate,
            "change_type": "bech32",
            "replaceable": True,
        }
        if send_max:
            fund_opts["subtractFeeFromOutputs"] = [0]

        try:
            funded = self._rpc_call("fundrawtransaction", [raw_unsigned, fund_opts], wallet=wallet_name)
        except Exception as exc:
            msg = str(exc)
            if "Insufficient funds" in msg or "exceeds" in msg:
                raise WalletCustodyError(
                    f"Insufficient spendable balance to cover amount plus network fee "
                    f"({spendable:.8f} tVQRN spendable). Try Send Max."
                ) from exc
            raise WalletCustodyError(f"Unable to build transaction: {msg}") from exc

        funded_hex = str(funded["hex"])
        fee_dec = Decimal(str(funded["fee"])).quantize(_SATOSHI_QUANT, rounding=ROUND_DOWN)
        if send_max:
            recipient_receives = (spendable - fee_dec).quantize(_SATOSHI_QUANT, rounding=ROUND_DOWN)
            total_debit = spendable
        else:
            recipient_receives = requested
            total_debit = (requested + fee_dec).quantize(_SATOSHI_QUANT, rounding=ROUND_DOWN)

        if recipient_receives < _MIN_SEND_VQRN:
            raise WalletCustodyError("Spendable balance is too small to cover the estimated network fee")
        if total_debit > spendable:
            raise WalletCustodyError(
                f"Total debit ({total_debit:.8f} tVQRN including {fee_dec:.8f} fee) exceeds "
                f"spendable balance ({spendable:.8f} tVQRN). Use Send Max."
            )

        return {
            "funded_hex": funded_hex,
            "recipient_address": recipient,
            "amount_vqrn": float(recipient_receives),
            "fee_vqrn": float(fee_dec),
            "total_debit_vqrn": float(total_debit),
            "spendable_balance_vqrn": float(spendable),
            "immature_balance_vqrn": float(immature),
            "coinbase_maturity_blocks": maturity_blocks,
            "fee_rate_vqrn_per_kvb": feerate,
            "fee_source": fee_source,
            "send_max": bool(send_max),
        }

    @staticmethod
    def _compute_preview_sha256(
        *,
        wallet_name: str,
        recipient_address: str,
        amount_vqrn: float,
        fee_vqrn: float,
        total_debit_vqrn: float,
        send_max: bool,
        funded_hex: str,
    ) -> str:
        canonical = json.dumps(
            {
                "wallet_name": wallet_name,
                "recipient_address": recipient_address,
                "amount_vqrn": f"{Decimal(str(amount_vqrn)).quantize(_SATOSHI_QUANT):.8f}",
                "fee_vqrn": f"{Decimal(str(fee_vqrn)).quantize(_SATOSHI_QUANT):.8f}",
                "total_debit_vqrn": f"{Decimal(str(total_debit_vqrn)).quantize(_SATOSHI_QUANT):.8f}",
                "send_max": bool(send_max),
                "funded_hex_sha256": hashlib.sha256(funded_hex.encode("ascii")).hexdigest(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("ascii")
        return hashlib.sha256(canonical).hexdigest()

    def preview_send_transaction(
        self,
        wallet_name: str,
        *,
        recipient_address: str,
        amount_vqrn: str | int | float | None = None,
        send_max: bool = False,
        client_sid: str = "",
    ) -> dict[str, Any]:
        """Dry-run TESTNET send validation, maturity check, fee estimation, and freeze exact transaction preview."""
        built = self._build_and_fund_send_tx(
            wallet_name,
            recipient_address=recipient_address,
            amount_vqrn=amount_vqrn,
            send_max=bool(send_max),
        )
        funded_hex = built.pop("funded_hex")
        now = float(self._clock())
        preview_id = secrets.token_hex(24)
        preview_sha256 = self._compute_preview_sha256(
            wallet_name=wallet_name,
            recipient_address=built["recipient_address"],
            amount_vqrn=built["amount_vqrn"],
            fee_vqrn=built["fee_vqrn"],
            total_debit_vqrn=built["total_debit_vqrn"],
            send_max=built["send_max"],
            funded_hex=funded_hex,
        )
        rec = _PreparedSendPreview(
            preview_id=preview_id,
            preview_sha256=preview_sha256,
            wallet_name=wallet_name,
            recipient_address=built["recipient_address"],
            amount_vqrn=built["amount_vqrn"],
            fee_vqrn=built["fee_vqrn"],
            total_debit_vqrn=built["total_debit_vqrn"],
            send_max=built["send_max"],
            funded_hex=funded_hex,
            client_sid=client_sid,
            created_at=now,
            expires_at=now + PREVIEW_TTL_SECONDS,
        )
        with self._send_lock:
            expired = [pid for pid, item in self._prepared_previews.items() if now > item.expires_at]
            for pid in expired:
                self._prepared_previews.pop(pid, None)
            if len(self._prepared_previews) >= MAX_PREPARED_PREVIEWS:
                oldest = min(self._prepared_previews, key=lambda pid: self._prepared_previews[pid].created_at)
                self._prepared_previews.pop(oldest, None)
            self._prepared_previews[preview_id] = rec

        built["preview_id"] = preview_id
        built["preview_sha256"] = preview_sha256
        built["expires_in_seconds"] = int(PREVIEW_TTL_SECONDS)
        built["network"] = TESTNET.chain_id
        built["testnet_no_monetary_value"] = True
        return built

    def _reconcile_tx_in_wallet(self, wallet_name: str, txid: str) -> tuple[str, Any]:
        """Tri-state wallet TX reconciliation: ('found', info) | ('absent', None) | ('rpc_error', reason).

        Distinguishes confirmed Core transaction absence (JSON-RPC error -5 / 'Invalid or non-wallet
        transaction id') from transient or transport RPC failures.
        """
        if not txid or not re.fullmatch(r"[0-9a-fA-F]{64}", txid):
            return "rpc_error", "invalid expected txid"
        try:
            info = self._rpc_call("gettransaction", [txid], wallet=wallet_name)
            if isinstance(info, dict) and str(info.get("txid", "")).lower() == txid.lower():
                return "found", info
            return "rpc_error", "unexpected gettransaction payload"
        except Exception as exc:
            msg = str(exc)
            # Bitcoin Core RPC_INVALID_ADDRESS_OR_KEY (-5): confirmed absent from wallet
            if (
                "Invalid or non-wallet transaction id" in msg
                or "'code': -5" in msg
                or '"code": -5' in msg
                or "'code':-5" in msg
                or '"code":-5' in msg
            ):
                return "absent", None
            return "rpc_error", f"{type(exc).__name__}: {msg}"

    def _amounts_equal(self, a: Any, b: float) -> bool:
        try:
            da = Decimal(str(a)).quantize(_SATOSHI_QUANT)
            db = Decimal(str(b)).quantize(_SATOSHI_QUANT)
            return da == db
        except (InvalidOperation, ValueError):
            return False

    def execute_send_transaction(
        self,
        wallet_name: str,
        *,
        preview_id: str,
        approved_preview_sha256: str,
        recipient_address: str,
        amount_vqrn: str | int | float,
        fee_vqrn: str | int | float,
        total_debit_vqrn: str | int | float,
        send_max: bool = False,
        submission_id: str,
        grant: CustodyAuthGrant,
    ) -> dict[str, Any]:
        """Sign and broadcast the EXACT user-approved preview transaction with durable duplicate prevention."""
        grant.require_valid(expected_operation="custody_send_execute")
        if type(submission_id) is not str or not _SUBMISSION_ID_RE.fullmatch(submission_id):
            raise WalletCustodyError("Valid submission_id is required to prevent duplicate transactions")

        # 1. Fail closed if journal is corrupt; check duplicate submission_id and unresolved ambiguous broadcasts
        existing_record: dict[str, Any] | None = None
        unresolved_others: list[tuple[str, dict[str, Any]]] = []
        with self._send_lock:
            self._require_journal_healthy_locked()
            if submission_id in self._inflight_submissions:
                raise WalletCustodyError("Duplicate transaction submission rejected: submission already in progress")
            existing_record = self._submission_records.get(submission_id)
            if existing_record is None:
                for other_id, other_rec in self._submission_records.items():
                    if other_rec.get("state") in _UNRESOLVED_SUBMISSION_STATES:
                        unresolved_others.append((other_id, other_rec))
                self._inflight_submissions.add(submission_id)

        if existing_record is not None:
            if existing_record.get("state") == "txid_mismatch":
                raise WalletCustodyError(
                    "Duplicate transaction submission rejected: prior submission ended in unresolved TXID mismatch; "
                    "preserving unresolved record and refusing retry until safely reconciled."
                )
            expected_txid = str(existing_record.get("expected_txid") or existing_record.get("txid") or "")
            rec_status, rec_data = self._reconcile_tx_in_wallet(wallet_name, expected_txid)
            if rec_status == "found":
                confs = int(rec_data.get("confirmations", 0))
                with self._send_lock:
                    existing_record["state"] = "broadcast"
                    existing_record["txid"] = expected_txid
                    self._persist_submission_journal_locked()
                raise WalletCustodyError(
                    f"Duplicate transaction submission rejected: transaction {expected_txid} "
                    f"was already broadcast (confirmations={confs})."
                )
            if rec_status == "rpc_error":
                raise WalletCustodyError(
                    "Unable to reconcile prior transaction status due to Core RPC error; "
                    "refusing duplicate retry until reconciliation succeeds."
                )
            # Never treat wallet RPC -5 alone as proof of non-broadcast after an ambiguous submission!
            with self._send_lock:
                if existing_record.get("state") in _UNRESOLVED_SUBMISSION_STATES:
                    existing_record["last_reconciliation"] = "wallet_rpc_minus_5_not_proof"
                    self._persist_submission_journal_locked()
            raise WalletCustodyError(
                "Duplicate transaction submission rejected: wallet RPC -5 is not proof of non-broadcast; "
                "preserving unresolved record and refusing duplicate retry until safely reconciled."
            )

        try:
            # 1b. Reconcile any unresolved ambiguous/TXID-mismatch broadcasts BEFORE allowing a new submission_id!
            for other_id, other_rec in unresolved_others:
                if other_rec.get("state") == "txid_mismatch":
                    raise WalletCustodyError(
                        f"Duplicate payment prevented: prior submission ({other_id}) has unresolved TXID mismatch; "
                        f"preserving unresolved record and refusing new payment until safely reconciled."
                    )
                other_txid = str(other_rec.get("expected_txid") or other_rec.get("txid") or "")
                rec_status, rec_data = self._reconcile_tx_in_wallet(wallet_name, other_txid)
                if rec_status == "rpc_error":
                    raise WalletCustodyError(
                        "Prior ambiguous broadcast could not be reconciled due to Core RPC error; "
                        "refusing new payment until reconciliation succeeds."
                    )
                if rec_status == "found":
                    confs = int(rec_data.get("confirmations", 0))
                    with self._send_lock:
                        other_rec["state"] = "broadcast"
                        other_rec["txid"] = other_txid
                        self._persist_submission_journal_locked()
                    raise WalletCustodyError(
                        f"Duplicate payment prevented: prior ambiguous broadcast ({other_id}) "
                        f"reconciled as already broadcast (txid={other_txid}, confirmations={confs}). "
                        f"Check wallet history and generate a fresh preview if you still intend to send."
                    )
                # Wallet RPC -5 alone is NEVER proof of non-broadcast after an ambiguous submission!
                with self._send_lock:
                    other_rec["state"] = "ambiguous_timeout"
                    other_rec["last_reconciliation"] = "wallet_rpc_minus_5_not_proof"
                    self._persist_submission_journal_locked()
                raise WalletCustodyError(
                    f"Duplicate payment prevented: prior ambiguous submission ({other_id}) returned wallet RPC -5 "
                    f"(not proof of non-broadcast); preserving unresolved record until safely reconciled."
                )
            # 2. Verify exact binding to server-frozen preview (NEVER silently rebuild!)
            if type(preview_id) is not str or not _PREVIEW_ID_RE.fullmatch(preview_id):
                raise WalletCustodyError("Valid server-issued preview_id is required; generate a fresh preview")
            if type(approved_preview_sha256) is not str or not _SHA256_HEX_RE.fullmatch(approved_preview_sha256):
                raise WalletCustodyError("Valid approved_preview_sha256 is required; generate a fresh preview")

            now = float(self._clock())
            with self._send_lock:
                preview = self._prepared_previews.get(preview_id)

            if preview is None or now > preview.expires_at:
                with self._send_lock:
                    self._prepared_previews.pop(preview_id, None)
                raise WalletCustodyError("Transaction preview expired or missing; generate a fresh preview and confirm again")
            if preview.wallet_name != wallet_name:
                raise WalletCustodyError("Transaction preview wallet mismatch; generate a fresh preview")
            if preview.client_sid and preview.client_sid.casefold() != grant.verified_user_sid.casefold():
                raise WalletCustodyError("Transaction preview caller identity mismatch; generate a fresh preview")
            if not secrets.compare_digest(preview.preview_sha256, approved_preview_sha256):
                raise WalletCustodyError("Approved transaction preview digest mismatch; generate a fresh preview and confirm again")
            if (
                str(recipient_address).strip() != preview.recipient_address
                or bool(send_max) != preview.send_max
                or not self._amounts_equal(amount_vqrn, preview.amount_vqrn)
                or not self._amounts_equal(fee_vqrn, preview.fee_vqrn)
                or not self._amounts_equal(total_debit_vqrn, preview.total_debit_vqrn)
            ):
                raise WalletCustodyError(
                    "Approved recipient, amount, fee, or total debit does not match frozen preview; "
                    "fresh confirmation required"
                )

            # 3. Sign the EXACT frozen preview transaction (never rebuild!)
            signed = self._rpc_call("signrawtransactionwithwallet", [preview.funded_hex], wallet=wallet_name)
            if not isinstance(signed, dict) or not signed.get("complete") or not signed.get("hex"):
                raise WalletCustodyError("Local wallet signing did not complete; generate a fresh preview")
            signed_hex = str(signed["hex"])

            mempool = self._rpc_call("testmempoolaccept", [[signed_hex]], wallet=None)
            if not isinstance(mempool, list) or not mempool or not mempool[0].get("allowed"):
                reason = (mempool[0].get("reject-reason") if isinstance(mempool, list) and mempool else "rejected")
                raise WalletCustodyError(
                    f"Approved transaction is no longer valid ({reason}); generate a fresh preview and confirm again"
                )
            expected_txid = str(mempool[0].get("txid") or "")
            if not re.fullmatch(r"[0-9a-fA-F]{64}", expected_txid):
                raise WalletCustodyError("Core did not return a valid expected transaction ID")

            # 4. Durably record submission BEFORE broadcasting so restart/timeout/response-loss can reconcile!
            journal_entry = {
                "submission_id": submission_id,
                "preview_id": preview.preview_id,
                "preview_sha256": preview.preview_sha256,
                "expected_txid": expected_txid,
                "txid": None,
                "recipient_address": preview.recipient_address,
                "amount_vqrn": preview.amount_vqrn,
                "fee_vqrn": preview.fee_vqrn,
                "total_debit_vqrn": preview.total_debit_vqrn,
                "send_max": preview.send_max,
                "state": "broadcasting",
                "recorded_at": now,
            }
            with self._send_lock:
                self._evict_resolved_submission_if_full_locked()
                self._submission_records[submission_id] = journal_entry
                self._persist_submission_journal_locked()

            # 5. Broadcast and reconcile on ambiguous RPC timeout/transport errors
            try:
                txid = str(self._rpc_call("sendrawtransaction", [signed_hex], wallet=None))
            except Exception as exc:
                rec_status, _rec_data = self._reconcile_tx_in_wallet(wallet_name, expected_txid)
                if rec_status == "found":
                    txid = expected_txid
                else:
                    # Never treat wallet RPC -5 alone as proof of non-broadcast; preserve as unresolved!
                    with self._send_lock:
                        journal_entry["state"] = "ambiguous_timeout"
                        journal_entry["last_reconciliation"] = (
                            "wallet_rpc_minus_5_not_proof" if rec_status == "absent" else "rpc_error"
                        )
                        self._persist_submission_journal_locked()
                        self._prepared_previews.pop(preview_id, None)
                    raise WalletCustodyError(
                        f"Broadcast status uncertain ({type(exc).__name__}); "
                        f"reconciled as unresolved ({journal_entry['last_reconciliation']}); "
                        f"preserving unresolved record and blocking duplicate payments until safely reconciled."
                    ) from exc

            if not re.fullmatch(r"[0-9a-fA-F]{64}", txid):
                raise WalletCustodyError("Core returned an invalid transaction ID")
            if txid.lower() != expected_txid.lower():
                with self._send_lock:
                    journal_entry["state"] = "txid_mismatch"
                    journal_entry["returned_txid"] = txid
                    self._persist_submission_journal_locked()
                    self._prepared_previews.pop(preview_id, None)
                raise WalletCustodyError(
                    f"Broadcast TXID mismatch: expected {expected_txid}, Core returned {txid}"
                )

            with self._send_lock:
                journal_entry["state"] = "broadcast"
                journal_entry["txid"] = txid
                self._persist_submission_journal_locked()
                self._prepared_previews.pop(preview_id, None)

            return {
                "broadcast": True,
                "txid": txid,
                "explorer_url": f"https://explorer.vaqyron.com/#path=%2Fapi%2Ftx%2F{txid}",
                "preview_id": preview.preview_id,
                "preview_sha256": preview.preview_sha256,
                "recipient_address": preview.recipient_address,
                "amount_vqrn": preview.amount_vqrn,
                "fee_vqrn": preview.fee_vqrn,
                "total_debit_vqrn": preview.total_debit_vqrn,
                "send_max": preview.send_max,
                "status": "pending",
                "confirmations": 0,
                "submission_id": submission_id,
                "network": TESTNET.chain_id,
            }
        finally:
            with self._send_lock:
                self._inflight_submissions.discard(submission_id)


# ---------------------------------------------------------------------------
# Dedicated Local Authenticated CoreOwner Custody Named-Pipe Server
# ---------------------------------------------------------------------------
def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise GuiBrokerValidationError("duplicate JSON key rejected")
        out[k] = v
    return out


class CoreOwnerCustodyServer:
    """Dedicated local authenticated custody pipe server hosted inside CoreOwner."""

    def __init__(
        self,
        *,
        installation_id: str,
        wallet_name: str,
        authorized_sids: tuple[str, ...] | frozenset[str],
        custody_service: CoreWalletSelfCustodyService,
        payout_address_reader: Callable[[], str],
        pipe_name: str = CUSTODY_PIPE_NAME,
        owner_sid: str = "SY",
        clock: Callable[[], float] = time.time,
        reauth_verifier: Callable[..., str] | None = None,
    ) -> None:
        require_activation_allowed("testnet")
        if type(installation_id) is not str or not _INSTALLATION_ID_RE.fullmatch(installation_id):
            raise GuiBrokerValidationError("invalid installation_id")
        if type(pipe_name) is not str or not pipe_name.startswith(CUSTODY_PIPE_NAME):
            raise GuiBrokerValidationError("noncanonical custody pipe name")
        self._installation_id = installation_id
        self._wallet_name = wallet_name
        self._authorized_sids = validate_authorized_local_sids(authorized_sids)
        self._authorized_sids_cf = frozenset(s.casefold() for s in self._authorized_sids)
        self._sddl = build_gui_broker_sddl(self._authorized_sids, owner_sid=owner_sid)
        self._pipe_name = pipe_name
        self._service = custody_service
        self._payout_address_reader = payout_address_reader
        self._challenges = CustodyChallengeManager(clock=clock, reauth_verifier=reauth_verifier)

    @property
    def pipe_name(self) -> str:
        return self._pipe_name

    @property
    def security_descriptor(self) -> str:
        return self._sddl

    def _verify_client(self, attestation: GuiClientAttestation) -> None:
        if type(attestation) is not GuiClientAttestation:
            raise WalletCustodyAuthorizationError("OS client attestation required")
        if attestation.is_remote_client is not False:
            raise WalletCustodyAuthorizationError("Remote clients rejected on custody channel")
        if attestation.client_pid <= 0 or attestation.client_creation_time <= 0 or not attestation.client_sid:
            raise WalletCustodyAuthorizationError("Invalid OS client process attestation")
        user_ok = attestation.client_sid.casefold() in self._authorized_sids_cf
        group_ok = any(g.casefold() in self._authorized_sids_cf for g in attestation.client_group_sids)
        if not (user_ok or group_ok):
            raise WalletCustodyAuthorizationError("Caller SID is not authorized for CoreOwner custody")

    def _decode_request(self, raw_bytes: bytes) -> dict[str, Any]:
        if type(raw_bytes) is not bytes or not raw_bytes or len(raw_bytes) > MAX_CUSTODY_REQUEST_BYTES:
            raise GuiBrokerValidationError("custody request size invalid")
        try:
            obj = json.loads(
                raw_bytes.decode("utf-8"),
                object_pairs_hook=_reject_dup_keys,
                parse_constant=lambda c: (_ for _ in ()).throw(
                    GuiBrokerValidationError(f"non-finite JSON constant {c!r}")
                ),
            )
        except GuiBrokerValidationError:
            raise
        except Exception as exc:
            raise GuiBrokerValidationError("malformed custody JSON request") from exc
        if type(obj) is not dict:
            raise GuiBrokerValidationError("custody request must be a JSON object")
        return obj

    def _encode_response(self, payload: dict[str, Any]) -> bytes:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
        if len(raw) > MAX_CUSTODY_RESPONSE_BYTES:
            raise WalletCustodyError("Custody response exceeds size limit")
        return raw

    def handle_request_bytes(self, raw_bytes: bytes, attestation: GuiClientAttestation) -> bytes:
        try:
            self._verify_client(attestation)
            req = self._decode_request(raw_bytes)
            if req.get("installation_id") != self._installation_id:
                raise WalletCustodyAuthorizationError("installation_id mismatch")
            # Explicitly reject any attempt to supply caller-side SID/timestamp/nonce as auth proof
            for forbidden_auth_field in ("user_sid", "client_sid", "authenticated_at", "challenge_nonce"):
                if forbidden_auth_field in req:
                    raise WalletCustodyAuthorizationError(
                        "Caller-supplied SID, timestamp, or nonce is not accepted as authentication proof"
                    )
            # Explicitly reject caller-supplied filesystem paths (user process performs user-selected file I/O)
            for forbidden_path_field in ("output_path", "backup_path"):
                if forbidden_path_field in req:
                    raise WalletCustodyAuthorizationError(
                        "Privileged CoreOwner service does not accept caller-selected filesystem paths"
                    )
            op = req.get("operation")
            if type(op) is not str or op not in CUSTODY_ALL_OPERATIONS:
                raise GuiBrokerValidationError("unsupported custody operation")

            if op == "custody_capabilities":
                payout = self._payout_address_reader()
                data = self._service.wallet_capabilities(self._wallet_name, active_payout_address=payout)
                return self._encode_response({"ok": True, "operation": op, "data": data})

            if op == "custody_new_receiving_address":
                payout = self._payout_address_reader()
                data = self._service.generate_receiving_address(
                    self._wallet_name,
                    active_payout_address=payout,
                )
                return self._encode_response({"ok": True, "operation": op, "data": data})

            if op == "custody_address_history":
                payout = self._payout_address_reader()
                data = self._service.list_receiving_addresses(
                    self._wallet_name,
                    active_payout_address=payout,
                )
                return self._encode_response({"ok": True, "operation": op, "data": data})

            if op == "custody_tx_status":
                txid = req.get("txid")
                if type(txid) is not str or not _SHA256_HEX_RE.fullmatch(txid):
                    raise GuiBrokerValidationError("valid 64-hex txid is required")
                data = self._service.get_transaction_status(self._wallet_name, txid)
                return self._encode_response({"ok": True, "operation": op, "data": data})

            if op == "custody_send_preview":
                data = self._service.preview_send_transaction(
                    self._wallet_name,
                    recipient_address=req.get("recipient_address", ""),
                    amount_vqrn=req.get("amount_vqrn"),
                    send_max=req.get("send_max") is True,
                    client_sid=attestation.client_sid,
                )
                return self._encode_response({"ok": True, "operation": op, "data": data})

            if op == "custody_request_challenge":
                target_op = req.get("target_operation")
                if type(target_op) is not str or target_op not in CUSTODY_SENSITIVE_OPERATIONS:
                    raise GuiBrokerValidationError("invalid target_operation for custody challenge")
                data = self._challenges.issue(operation=target_op, attestation=attestation)
                return self._encode_response({"ok": True, "operation": op, "data": data})

            # Sensitive operations require server-issued single-use challenge + warning ack + genuine reauth
            grant = self._challenges.consume_and_authorize(
                challenge_id=req.get("challenge_id", ""),
                operation=op,
                attestation=attestation,
                acknowledged_warning=req.get("acknowledged_warning") is True,
                reauth_username=req.get("reauth_username", ""),
                reauth_domain=req.get("reauth_domain", ""),
                reauth_password=req.get("reauth_password", ""),
            )
            payout = self._payout_address_reader()

            if op == "custody_export_private_key":
                address = req.get("address") or payout
                data = self._service.export_address_private_material(
                    self._wallet_name,
                    address,
                    grant=grant,
                )
            elif op == "custody_export_descriptors":
                data = self._service.export_recovery_descriptors(
                    self._wallet_name,
                    active_payout_address=payout,
                    grant=grant,
                )
            elif op == "custody_import":
                data = self._service.import_private_key_or_descriptors(
                    self._wallet_name,
                    active_payout_address=payout,
                    descriptors=req.get("descriptors"),
                    wif_private_key=req.get("wif_private_key"),
                    grant=grant,
                )
            elif op == "custody_encrypted_backup":
                data = self._service.create_encrypted_wallet_backup(
                    self._wallet_name,
                    passphrase=req.get("passphrase", ""),
                    active_payout_address=payout,
                    grant=grant,
                )
            elif op == "custody_encrypted_restore":
                env_b64 = req.get("envelope_b64")
                target_wallet = req.get("target_wallet_name")
                if type(env_b64) is not str or not env_b64.strip():
                    raise GuiBrokerValidationError("envelope_b64 is required")
                if type(target_wallet) is not str or target_wallet == self._wallet_name:
                    raise GuiBrokerValidationError("target_wallet_name must be a separate recovery wallet name")
                try:
                    envelope_bytes = base64.b64decode(env_b64.encode("ascii"), validate=True)
                except Exception as exc:
                    raise GuiBrokerValidationError("envelope_b64 is not valid base64") from exc
                data = self._service.restore_encrypted_wallet_backup(
                    envelope_bytes,
                    passphrase=req.get("passphrase", ""),
                    target_wallet_name=target_wallet,
                    expected_payout_address=req.get("expected_payout_address") or payout,
                    grant=grant,
                )
            elif op == "custody_send_execute":
                data = self._service.execute_send_transaction(
                    self._wallet_name,
                    preview_id=req.get("preview_id", ""),
                    approved_preview_sha256=req.get("approved_preview_sha256", ""),
                    recipient_address=req.get("recipient_address", ""),
                    amount_vqrn=req.get("amount_vqrn"),
                    fee_vqrn=req.get("fee_vqrn"),
                    total_debit_vqrn=req.get("total_debit_vqrn"),
                    send_max=req.get("send_max") is True,
                    submission_id=req.get("submission_id", ""),
                    grant=grant,
                )
            else:
                raise GuiBrokerValidationError("unsupported custody operation")

            return self._encode_response({"ok": True, "operation": op, "data": data})
        except WalletCustodyReplayError as exc:
            return self._encode_response({"ok": False, "error": "replay_rejected", "detail": str(exc)})
        except WalletCustodyAuthorizationError as exc:
            return self._encode_response({"ok": False, "error": "unauthorized", "detail": str(exc)})
        except (GuiBrokerValidationError, WalletCustodyError) as exc:
            return self._encode_response({"ok": False, "error": "custody_error", "detail": str(exc)})
        except Exception as exc:
            from wallet.wallet_contract import (
                WalletRpcAuthorizationError,
                WalletRpcFailure,
                WalletRpcTimeout,
            )
            if isinstance(exc, WalletRpcAuthorizationError):
                return self._encode_response({"ok": False, "error": "rpc_unauthorized", "detail": "Core RPC method or credentials unauthorized"})
            if isinstance(exc, WalletRpcTimeout):
                return self._encode_response({"ok": False, "error": "rpc_timeout", "detail": "Core RPC timed out"})
            if isinstance(exc, WalletRpcFailure):
                return self._encode_response({"ok": False, "error": "rpc_error", "detail": "Core RPC rejected request"})
            return self._encode_response({"ok": False, "error": "internal_error"})

    def serve_once(self, transport: Win32GuiNamedPipeBoundary, *, listening: threading.Event | None = None) -> bytes:
        handle = transport.create_server(self._pipe_name, self._sddl, GUI_PIPE_MODE_FLAGS)
        if listening is not None:
            listening.set()
        try:
            raw_req = transport.read_message(handle, MAX_CUSTODY_REQUEST_BYTES)
            attestation = transport.accept_client(handle)
            response = self.handle_request_bytes(raw_req, attestation)
            transport.write_message(handle, response)
            return response
        finally:
            transport.disconnect_and_close(handle)
