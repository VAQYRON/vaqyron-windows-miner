"""Signed, per-start identity records for the TESTNET Core shutdown client."""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes as wintypes
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import hashlib
import hmac
import json
import os
from pathlib import Path, PureWindowsPath
import re
import socket
import struct
import stat
from types import MappingProxyType
import uuid
from typing import Any, Callable, Mapping

from miner.independent_runtime import INDEPENDENT_CORE_EXECUTABLE_SIZE
from miner.testnet_peer_policy import ApprovedTestnetPeerConfig


IDENTITY_STORE = Path(
    r"E:\VAQYRON-SecureRuntime\core-shutdown-state"
)
ACTIVE_RECORD_PATH = IDENTITY_STORE / "active-identity.json"
GENERATION_PATH = IDENTITY_STORE / "generation.bin"
ARCHIVE_DIRECTORY = IDENTITY_STORE / "archive"
AUDIT_DIRECTORY = IDENTITY_STORE / "audit"

RECORD_FORMAT = "VAQYRON-CORE-SHUTDOWN-IDENTITY"
RECORD_VERSION = 2
SIGNATURE_ALGORITHM = "RSA-PKCS1-SHA256"
MAX_RECORD_BYTES = 16 * 1024
REGISTRATION_KEY_NAME = "VAQYRON-CoreShutdown-Identity-v1"
LOCAL_TWO_NODE_REGISTRATION_KEY_NAME = (
    "VAQYRON-Testnet-Node1-Shutdown-Identity-v2"
)
PROVISIONING_ONLY_RELEASE = False

CORE_EXECUTABLE = PureWindowsPath(
    r"E:\VAQYRON-SecureRuntime\core-bin\bitcoind.exe"
)
CORE_EXECUTABLE_SHA256 = (
    "784df8491e3952c1cf22da53b51f12235e3c8155ff6dde7138edf219dc77d06d"
)
CORE_OWNER_SID = "S-1-5-21-1054046153-3216043561-937275172-1006"
MINER_READER_SID = "S-1-5-21-1054046153-3216043561-937275172-1007"
CORE_DATADIR = PureWindowsPath(r"E:\VAQYRON-SecureRuntime\testnet-data")
LOCAL_TWO_NODE_DATADIR = PureWindowsPath(
    r"E:\VAQYRON-SecureRuntime\testnet-data-node1"
)
CORE_CHAIN = "vaqyron-testnet"
LOCAL_TWO_NODE_CHAIN_DIRECTORY = LOCAL_TWO_NODE_DATADIR / CORE_CHAIN
LOCAL_TWO_NODE_WALLET_DIRECTORY = LOCAL_TWO_NODE_CHAIN_DIRECTORY / "wallets"
LOCAL_TWO_NODE_COOKIE_PATH = LOCAL_TWO_NODE_CHAIN_DIRECTORY / ".cookie"
RPC_HOST = "127.0.0.1"
RPC_PORT = 39732
PROFILE_ID = "testnet-coreowner-rpcauth-shutdown-v2"
LOCAL_TWO_NODE_PROFILE_ID = (
    "local-two-node-testnet-coreowner-rpcauth-shutdown-v1"
)
LOCAL_TWO_NODE_WALLET_PREPARATION_PROFILE_ID = (
    "local-two-node-testnet-wallet-preparation-coreowner-rpcauth-shutdown-v1"
)
C2_NODE1_CORE_SHUTDOWN_PROFILE_ID = "c2-node1-testnet-core-shutdown-v1"
C2_NODE1_REGISTRATION_KEY_NAME = "VAQYRON-C2-Node1-CoreShutdown-Identity-v1"
C2_PUBLIC_KEY_PATH = IDENTITY_STORE / "c2-node1-public-key.b64"
C2_PUBLIC_KEY_PIN_REGISTRY_PATH = (
    r"SOFTWARE\VAQYRON\SecureRuntime\CoreShutdownIdentity"
    + "\\"
    + C2_NODE1_REGISTRATION_KEY_NAME
)
C2_PUBLIC_KEY_PIN_VALUE_NAME = "PublicKeySha256"
MAX_C2_PUBLIC_KEY_FILE_BYTES = 4096
_MACHINE_SIGNING_KEY_NAMES = frozenset(
    {
        REGISTRATION_KEY_NAME,
        LOCAL_TWO_NODE_REGISTRATION_KEY_NAME,
        C2_NODE1_REGISTRATION_KEY_NAME,
    }
)
CORE_RPC_METHODS = frozenset(
    {
        "getblock",
        "getblockchaininfo",
        "getblockhash",
        "getblocktemplate",
        "getmininginfo",
    }
)
C2_NODE1_MINER_RPC_USERNAME = "vaqyron-independent-miner"
C2_NODE1_MINER_RPC_METHODS = frozenset(
    {
        "getaddressinfo",
        "getblock",
        "getblockchaininfo",
        "getblockhash",
        "getblocktemplate",
        "getmininginfo",
        "getwalletinfo",
        "submitblock",
    }
)
C2_NODE1_COOKIE_RPC_METHODS = frozenset({"stop"})
LOCAL_TWO_NODE_CORE_RPC_METHODS = frozenset(
    {
        "getaddressinfo",
        "getblock",
        "getblockchaininfo",
        "getblockhash",
        "getblocktemplate",
        "getmininginfo",
        "getwalletinfo",
        "submitblock",
    }
)
LOCAL_TWO_NODE_WALLET_PREPARATION_CORE_RPC_METHODS = frozenset(
    {
        "backupwallet",
        "createwallet",
        "getaddressinfo",
        "getblockchaininfo",
        "getblockhash",
        "getnewaddress",
        "getwalletinfo",
        "listwalletdir",
        "stop",
    }
)
CORE_OWNER_RPC_USERNAME = "vaqyron-core-owner"
LOCAL_TWO_NODE_WALLET_NAME = "vqrn-testnet-mining-01"
LOCAL_TWO_NODE_PEER = "127.0.0.1:39735"
_CORE_OWNER_RPC_AUTH_RE = re.compile(
    r"^-rpcauth=vaqyron-core-owner:(?:[0-9a-fA-F]{16}|[0-9a-fA-F]{32})\$[0-9a-fA-F]{64}$"
)
_C2_NODE1_MINER_RPC_AUTH_RE = re.compile(
    rf"^-rpcauth={re.escape(C2_NODE1_MINER_RPC_USERNAME)}:"
    r"(?:[0-9a-fA-F]{16}|[0-9a-fA-F]{32})\$[0-9a-fA-F]{64}$"
)
_C2_NODE1_WALLET_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

_FORMAT_KEYS = frozenset(
    {"format", "version", "algorithm", "payload", "signature"}
)
_PAYLOAD_KEYS = frozenset(
    {
        "generation",
        "boot_id",
        "registered_at_utc",
        "pid",
        "creation_filetime",
        "executable",
        "executable_sha256",
        "owner_sid",
        "chain",
        "datadir",
        "rpc_host",
        "rpc_port",
        "listener_pid",
        "profile_id",
        "command_line_sha256",
        "owner_rpc_auth_sha256",
        "signing_key_id",
    }
)
_HEX_256 = re.compile(r"^[0-9a-f]{64}$")
_BCRYPT_RSA_PUBLIC_MAGIC = 0x31415352
_BCRYPT_PAD_PKCS1 = 0x00000002
_NCRYPT_MACHINE_KEY_FLAG = 0x00000020
_NCRYPT_SILENT_FLAG = 0x00000040
_NCRYPT_PAD_PKCS1_FLAG = 0x00000002


class ShutdownIdentityRecordError(RuntimeError):
    """Sanitized rejection of a shutdown identity record."""


class C2TrustSourceNotProvisionedError(ShutdownIdentityRecordError):
    """The protected C2 public key or its independent fingerprint pin is absent."""


class C2TrustProvisioningStatus(str, Enum):
    NOT_PROVISIONED = "NOT_PROVISIONED"
    PROVISIONED = "PROVISIONED"


@dataclass(frozen=True)
class CoreShutdownIdentityRecord:
    payload: Mapping[str, Any]
    record_id: str
    raw_bytes: bytes

    @property
    def generation(self) -> int:
        return self.payload["generation"]

    @property
    def pid(self) -> int:
        return self.payload["pid"]

    @property
    def creation_filetime(self) -> int:
        return self.payload["creation_filetime"]


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _canonical_json(value: Mapping[str, Any]) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError, UnicodeError):
        raise ShutdownIdentityRecordError("identity record is not canonicalizable") from None


def _normal_windows_path(value: str) -> str:
    path = PureWindowsPath(value)
    if not path.is_absolute() or ".." in path.parts:
        raise ShutdownIdentityRecordError("identity record path is invalid")
    return str(path).replace("/", "\\").casefold().rstrip("\\")


def validate_owner_rpc_auth_argument(owner_rpc_auth_argument: str) -> str:
    if (
        type(owner_rpc_auth_argument) is not str
        or not _CORE_OWNER_RPC_AUTH_RE.fullmatch(owner_rpc_auth_argument)
    ):
        raise ShutdownIdentityRecordError(
            "CoreOwner RPC authentication verifier is invalid"
        )
    return owner_rpc_auth_argument


def profile_identity(profile_id: str) -> tuple[PureWindowsPath, PureWindowsPath]:
    if profile_id == PROFILE_ID:
        datadir = CORE_DATADIR
    elif profile_id in (
        LOCAL_TWO_NODE_PROFILE_ID,
        LOCAL_TWO_NODE_WALLET_PREPARATION_PROFILE_ID,
        C2_NODE1_CORE_SHUTDOWN_PROFILE_ID,
    ):
        datadir = LOCAL_TWO_NODE_DATADIR
    else:
        raise ShutdownIdentityRecordError("Core shutdown profile is unsupported")
    return datadir, datadir / CORE_CHAIN


def registration_key_name_for_profile(profile_id: str) -> str:
    if profile_id == PROFILE_ID:
        return REGISTRATION_KEY_NAME
    if profile_id == C2_NODE1_CORE_SHUTDOWN_PROFILE_ID:
        return C2_NODE1_REGISTRATION_KEY_NAME
    if profile_id in (
        LOCAL_TWO_NODE_PROFILE_ID,
        LOCAL_TWO_NODE_WALLET_PREPARATION_PROFILE_ID,
    ):
        return LOCAL_TWO_NODE_REGISTRATION_KEY_NAME
    raise ShutdownIdentityRecordError("Core shutdown profile is unsupported")


def registration_confirmation(
    profile_id: str, pid: int, creation_filetime: int, *, recover: bool = False
) -> str:
    if (
        type(profile_id) is not str
        or profile_id
        not in (
            PROFILE_ID,
            LOCAL_TWO_NODE_PROFILE_ID,
            LOCAL_TWO_NODE_WALLET_PREPARATION_PROFILE_ID,
            C2_NODE1_CORE_SHUTDOWN_PROFILE_ID,
        )
    ):
        raise ShutdownIdentityRecordError("Core shutdown profile is unsupported")
    if recover and profile_id == LOCAL_TWO_NODE_WALLET_PREPARATION_PROFILE_ID:
        raise ShutdownIdentityRecordError(
            "wallet-preparation identity recovery is unsupported"
        )
    if (
        type(pid) is not int
        or not 0 < pid <= 0xFFFFFFFF
        or type(creation_filetime) is not int
        or creation_filetime <= 0
        or creation_filetime > 0x7FFFFFFFFFFFFFFF
    ):
        raise ShutdownIdentityRecordError("explicit Core identity is invalid")
    action = "RECOVER" if recover else "REGISTER"
    if profile_id == PROFILE_ID:
        topology = "TESTNET"
    elif profile_id == LOCAL_TWO_NODE_PROFILE_ID:
        topology = "LOCAL TWO NODE TESTNET"
    elif profile_id == C2_NODE1_CORE_SHUTDOWN_PROFILE_ID:
        topology = "C2 NODE 1 TESTNET"
    else:
        topology = "LOCAL TWO NODE WALLET PREPARATION"
    return (
        f"{action} VAQYRON {topology} CORE PID {pid} "
        f"FILETIME {creation_filetime}"
    )


def approved_profile_arguments(
    owner_rpc_auth_argument: str,
    profile_id: str = PROFILE_ID,
    *,
    miner_rpc_auth_argument: str | None = None,
    wallet_name: str | None = None,
    peer_config: ApprovedTestnetPeerConfig | None = None,
) -> tuple[str, ...]:
    validate_owner_rpc_auth_argument(owner_rpc_auth_argument)
    if profile_id == C2_NODE1_CORE_SHUTDOWN_PROFILE_ID:
        if (
            type(miner_rpc_auth_argument) is not str
            or not _C2_NODE1_MINER_RPC_AUTH_RE.fullmatch(
                miner_rpc_auth_argument
            )
            or type(wallet_name) is not str
            or not _C2_NODE1_WALLET_NAME_RE.fullmatch(wallet_name)
            or type(peer_config) is not ApprovedTestnetPeerConfig
            or peer_config.network != CORE_CHAIN
        ):
            raise ShutdownIdentityRecordError(
                "C2 Node 1 Core profile inputs are incomplete or invalid"
            )
        return (
            str(CORE_EXECUTABLE),
            "-noconf",
            "-nosettings",
            f"-chain={CORE_CHAIN}",
            f"-datadir={LOCAL_TWO_NODE_DATADIR}",
            "-server=1",
            f"-rpcbind={RPC_HOST}",
            f"-rpcallowip={RPC_HOST}",
            f"-rpcport={RPC_PORT}",
            "-rpcwhitelistdefault=1",
            f"-rpcwhitelist={CORE_OWNER_RPC_USERNAME}:stop",
            f"-rpcwhitelist={C2_NODE1_MINER_RPC_USERNAME}:"
            + ",".join(sorted(C2_NODE1_MINER_RPC_METHODS)),
            "-rpcwhitelist=__cookie__:stop",
            owner_rpc_auth_argument,
            miner_rpc_auth_argument,
            f"-wallet={wallet_name}",
            "-listen=0",
            "-listenonion=0",
            *peer_config.core_arguments(),
            "-dnsseed=0",
            "-discover=0",
            "-natpmp=0",
            "-rpcnamedpipe=0",
            "-winservice=0",
            "-rest=0",
        )
    if any(value is not None for value in (miner_rpc_auth_argument, wallet_name, peer_config)):
        raise ShutdownIdentityRecordError(
            "C2 Node 1 arguments require explicit C2 profile selection"
        )
    if profile_id == PROFILE_ID:
        datadir = CORE_DATADIR
        cookie_methods = CORE_RPC_METHODS
    elif profile_id == LOCAL_TWO_NODE_PROFILE_ID:
        datadir = LOCAL_TWO_NODE_DATADIR
        cookie_methods = LOCAL_TWO_NODE_CORE_RPC_METHODS
    elif profile_id == LOCAL_TWO_NODE_WALLET_PREPARATION_PROFILE_ID:
        datadir = LOCAL_TWO_NODE_DATADIR
        cookie_methods = LOCAL_TWO_NODE_WALLET_PREPARATION_CORE_RPC_METHODS - {
            "stop"
        }
    else:
        raise ShutdownIdentityRecordError("Core shutdown profile is unsupported")
    common = (
        str(CORE_EXECUTABLE),
        "-noconf",
        "-nosettings",
        f"-chain={CORE_CHAIN}",
        f"-datadir={datadir}",
        "-server=1",
        f"-rpcbind={RPC_HOST}",
        f"-rpcallowip={RPC_HOST}",
        f"-rpcport={RPC_PORT}",
        "-rpcwhitelistdefault=1",
        f"-rpcwhitelist={CORE_OWNER_RPC_USERNAME}:stop",
        owner_rpc_auth_argument,
    )
    cookie_whitelist = "__cookie__:" + ",".join(sorted(cookie_methods))
    if profile_id == LOCAL_TWO_NODE_PROFILE_ID:
        return (
            *common,
            f"-rpcwhitelist={cookie_whitelist}",
            f"-wallet={LOCAL_TWO_NODE_WALLET_NAME}",
            "-listen=0",
            "-listenonion=0",
            f"-connect={LOCAL_TWO_NODE_PEER}",
            "-dnsseed=0",
            "-discover=0",
            "-natpmp=0",
            "-rpcnamedpipe=0",
            "-winservice=0",
            "-rest=0",
        )


    if profile_id == LOCAL_TWO_NODE_WALLET_PREPARATION_PROFILE_ID:
        return (
            *common,
            f"-rpcwhitelist={cookie_whitelist}",
            "-disablewallet=0",
            f"-walletdir={LOCAL_TWO_NODE_WALLET_DIRECTORY}",
            f"-rpccookiefile={LOCAL_TWO_NODE_COOKIE_PATH}",
            "-listen=0",
            "-listenonion=0",
            f"-connect={LOCAL_TWO_NODE_PEER}",
            "-dnsseed=0",
            "-discover=0",
            "-natpmp=0",
            "-rpcnamedpipe=0",
            "-winservice=0",
            "-rest=0",
        )
    return (
        *common,
        f"-rpcwhitelist={cookie_whitelist}",
        "-disablewallet=1",
        "-listen=0",
        "-listenonion=0",
        "-connect=0",
        "-dnsseed=0",
        "-discover=0",
        "-natpmp=0",
        "-rpcnamedpipe=0",
        "-winservice=0",
        "-rest=0",
    )


def c2_node1_arguments_from_observed(
    arguments: tuple[str, ...],
) -> tuple[str, ...]:
    if type(arguments) is not tuple or any(type(argument) is not str for argument in arguments):
        raise ShutdownIdentityRecordError("C2 Core process arguments are invalid")
    auth_arguments = tuple(
        argument for argument in arguments if argument.startswith("-rpcauth=")
    )
    owner_auth = tuple(
        argument for argument in auth_arguments
        if argument.startswith(f"-rpcauth={CORE_OWNER_RPC_USERNAME}:")
    )
    miner_auth = tuple(
        argument for argument in auth_arguments
        if argument.startswith(f"-rpcauth={C2_NODE1_MINER_RPC_USERNAME}:")
    )
    wallet_arguments = tuple(
        argument for argument in arguments if argument.startswith("-wallet=")
    )
    peer_arguments = tuple(
        argument for argument in arguments if argument.startswith("-connect=")
    )
    if (
        len(auth_arguments) != 2
        or len(owner_auth) != 1
        or len(miner_auth) != 1
        or len(wallet_arguments) != 1
        or not peer_arguments
    ):
        raise ShutdownIdentityRecordError(
            "C2 Core process authentication, wallet, or peer arguments are invalid"
        )
    try:
        peer_config = ApprovedTestnetPeerConfig.from_strings(
            CORE_CHAIN,
            tuple(argument[len("-connect="):] for argument in peer_arguments),
        )
    except ValueError:
        raise ShutdownIdentityRecordError(
            "C2 Core process TESTNET peer arguments are invalid"
        ) from None
    return approved_profile_arguments(
        owner_auth[0],
        profile_id=C2_NODE1_CORE_SHUTDOWN_PROFILE_ID,
        miner_rpc_auth_argument=miner_auth[0],
        wallet_name=wallet_arguments[0][len("-wallet="):],
        peer_config=peer_config,
    )


def command_line_sha256(arguments: tuple[str, ...]) -> str:
    if type(arguments) is not tuple or any(type(arg) is not str for arg in arguments):
        raise ShutdownIdentityRecordError("Core command line is invalid")
    return hashlib.sha256(_canonical_json({"argv": list(arguments)})).hexdigest()


def _parse_rsa_public_blob(encoded: str) -> tuple[bytes, int]:
    if type(encoded) is not str or not encoded:
        raise ShutdownIdentityRecordError("registration public key is not provisioned")
    try:
        blob = base64.b64decode(encoded.encode("ascii"), validate=True)
    except (UnicodeError, ValueError):
        raise ShutdownIdentityRecordError("registration public key is invalid") from None
    if len(blob) < 24:
        raise ShutdownIdentityRecordError("registration public key is invalid")
    magic, bit_length, exponent_size, modulus_size, prime1_size, prime2_size = (
        struct.unpack("<6I", blob[:24])
    )
    if (
        magic != _BCRYPT_RSA_PUBLIC_MAGIC
        or bit_length < 2048
        or bit_length > 4096
        or bit_length % 8
        or exponent_size < 1
        or exponent_size > 8
        or modulus_size != bit_length // 8
        or prime1_size != 0
        or prime2_size != 0
        or len(blob) != 24 + exponent_size + modulus_size
    ):
        raise ShutdownIdentityRecordError("registration public key is invalid")
    exponent_start = 24
    exponent = int.from_bytes(blob[exponent_start : exponent_start + exponent_size], "big")
    modulus = int.from_bytes(blob[exponent_start + exponent_size :], "big")
    if exponent < 3 or exponent % 2 == 0 or modulus.bit_length() != bit_length:
        raise ShutdownIdentityRecordError("registration public key is invalid")
    return blob, modulus_size


def _ntstatus_failed(status: int) -> bool:
    return ctypes.c_long(status).value < 0


class _BcryptPkcs1PaddingInfo(ctypes.Structure):
    _fields_ = [("pszAlgId", wintypes.LPCWSTR)]


def verify_rsa_signature(
    message: bytes, signature: bytes, public_key_blob_b64: str
) -> bool:
    if os.name != "nt":
        raise ShutdownIdentityRecordError("Windows CNG signature verification is required")
    blob, signature_size = _parse_rsa_public_blob(public_key_blob_b64)
    if type(message) is not bytes or type(signature) is not bytes:
        raise ShutdownIdentityRecordError("identity signature input is invalid")
    if len(signature) != signature_size:
        return False

    bcrypt = ctypes.WinDLL(
        r"C:\Windows\System32\bcrypt.dll", use_last_error=True, winmode=0x800
    )
    bcrypt.BCryptOpenAlgorithmProvider.argtypes = [
        ctypes.POINTER(ctypes.c_void_p),
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.ULONG,
    ]
    bcrypt.BCryptOpenAlgorithmProvider.restype = ctypes.c_long
    bcrypt.BCryptImportKeyPair.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.LPCWSTR,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_ubyte),
        wintypes.ULONG,
        wintypes.ULONG,
    ]
    bcrypt.BCryptImportKeyPair.restype = ctypes.c_long
    bcrypt.BCryptVerifySignature.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_ubyte),
        wintypes.ULONG,
        ctypes.POINTER(ctypes.c_ubyte),
        wintypes.ULONG,
        wintypes.ULONG,
    ]
    bcrypt.BCryptVerifySignature.restype = ctypes.c_long
    bcrypt.BCryptDestroyKey.argtypes = [ctypes.c_void_p]
    bcrypt.BCryptDestroyKey.restype = ctypes.c_long
    bcrypt.BCryptCloseAlgorithmProvider.argtypes = [ctypes.c_void_p, wintypes.ULONG]
    bcrypt.BCryptCloseAlgorithmProvider.restype = ctypes.c_long

    provider = ctypes.c_void_p()
    key = ctypes.c_void_p()
    blob_buffer = (ctypes.c_ubyte * len(blob)).from_buffer_copy(blob)
    digest_buffer = (ctypes.c_ubyte * 32).from_buffer_copy(hashlib.sha256(message).digest())
    signature_buffer = (ctypes.c_ubyte * len(signature)).from_buffer_copy(signature)
    padding = _BcryptPkcs1PaddingInfo("SHA256")
    try:
        status = bcrypt.BCryptOpenAlgorithmProvider(
            ctypes.byref(provider), "RSA", None, 0
        )
        if _ntstatus_failed(status):
            raise ShutdownIdentityRecordError("Windows RSA provider could not be opened")
        status = bcrypt.BCryptImportKeyPair(
            provider,
            None,
            "RSAPUBLICBLOB",
            ctypes.byref(key),
            blob_buffer,
            len(blob),
            0,
        )
        if _ntstatus_failed(status):
            raise ShutdownIdentityRecordError("registration public key could not be imported")
        status = bcrypt.BCryptVerifySignature(
            key,
            ctypes.byref(padding),
            digest_buffer,
            len(digest_buffer),
            signature_buffer,
            len(signature_buffer),
            _BCRYPT_PAD_PKCS1,
        )
        return not _ntstatus_failed(status)
    finally:
        if key.value:
            bcrypt.BCryptDestroyKey(key)
        if provider.value:
            bcrypt.BCryptCloseAlgorithmProvider(provider, 0)


def _validate_payload(
    payload: Mapping[str, Any],
    *,
    expected_generation: int | None,
    expected_boot_id: str | None,
    public_key_blob_b64: str,
) -> None:
    if type(payload) is not dict or set(payload) != _PAYLOAD_KEYS:
        raise ShutdownIdentityRecordError("identity record fields are invalid")
    integer_fields = ("generation", "pid", "creation_filetime", "rpc_port", "listener_pid")
    for field_name in integer_fields:
        if type(payload.get(field_name)) is not int or payload[field_name] <= 0:
            raise ShutdownIdentityRecordError("identity record numeric field is invalid")
    if (
        payload["generation"] > 0x7FFFFFFFFFFFFFFF
        or payload["pid"] > 0xFFFFFFFF
        or payload["creation_filetime"] > 0x7FFFFFFFFFFFFFFF
        or payload["rpc_port"] > 65535
        or payload["listener_pid"] > 0xFFFFFFFF
    ):
        raise ShutdownIdentityRecordError("identity record generation or PID is invalid")
    if payload["listener_pid"] != payload["pid"]:
        raise ShutdownIdentityRecordError("identity record listener PID mismatch")
    if expected_generation is not None and payload["generation"] != expected_generation:
        raise ShutdownIdentityRecordError("identity record generation is stale")
    if payload["rpc_port"] != RPC_PORT:
        raise ShutdownIdentityRecordError("identity record RPC port is invalid")
    if expected_boot_id is not None and payload["boot_id"] != expected_boot_id:
        raise ShutdownIdentityRecordError("identity record belongs to another boot")
    if type(payload["boot_id"]) is not str or not _HEX_256.fullmatch(payload["boot_id"]):
        raise ShutdownIdentityRecordError("identity record boot identity is invalid")
    if type(payload["registered_at_utc"]) is not str:
        raise ShutdownIdentityRecordError("identity record timestamp is invalid")
    try:
        timestamp = datetime.fromisoformat(
            payload["registered_at_utc"].replace("Z", "+00:00")
        )
    except ValueError:
        raise ShutdownIdentityRecordError("identity record timestamp is invalid") from None
    if timestamp.tzinfo is None or timestamp.utcoffset() != timezone.utc.utcoffset(timestamp):
        raise ShutdownIdentityRecordError("identity record timestamp is not UTC")
    text_fields = (
        "executable",
        "executable_sha256",
        "owner_sid",
        "chain",
        "datadir",
        "rpc_host",
        "profile_id",
        "command_line_sha256",
        "owner_rpc_auth_sha256",
        "signing_key_id",
    )
    if any(type(payload.get(field_name)) is not str for field_name in text_fields):
        raise ShutdownIdentityRecordError("identity record text field is invalid")
    try:
        expected_datadir, _ = profile_identity(payload["profile_id"])
    except ShutdownIdentityRecordError:
        raise ShutdownIdentityRecordError(
            "identity record does not match the approved Core"
        ) from None
    if (
        _normal_windows_path(payload["executable"])
        != _normal_windows_path(str(CORE_EXECUTABLE))
        or payload["executable_sha256"] != CORE_EXECUTABLE_SHA256
        or payload["owner_sid"].casefold() != CORE_OWNER_SID.casefold()
        or payload["chain"] != CORE_CHAIN
        or _normal_windows_path(payload["datadir"])
        != _normal_windows_path(str(expected_datadir))
        or payload["rpc_host"] != RPC_HOST
    ):
        raise ShutdownIdentityRecordError("identity record does not match the approved Core")
    for field_name in (
        "executable_sha256",
        "command_line_sha256",
        "owner_rpc_auth_sha256",
        "signing_key_id",
    ):
        if not _HEX_256.fullmatch(payload[field_name]):
            raise ShutdownIdentityRecordError("identity record hash is invalid")
    public_blob, _ = _parse_rsa_public_blob(public_key_blob_b64)
    if payload["signing_key_id"] != hashlib.sha256(public_blob).hexdigest():
        raise ShutdownIdentityRecordError("identity record signing key is not pinned")


def parse_signed_record(
    data: bytes,
    *,
    public_key_blob_b64: str,
    expected_generation: int | None = None,
    expected_boot_id: str | None = None,
    signature_verifier: Callable[[bytes, bytes, str], bool] = verify_rsa_signature,
) -> CoreShutdownIdentityRecord:
    if type(data) is not bytes or not 1 <= len(data) <= MAX_RECORD_BYTES:
        raise ShutdownIdentityRecordError("identity record size is invalid")
    try:
        envelope = json.loads(
            data.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicate_keys,
        )
    except (UnicodeError, json.JSONDecodeError, ValueError):
        raise ShutdownIdentityRecordError("identity record is corrupt") from None
    if (
        type(envelope) is not dict
        or set(envelope) != _FORMAT_KEYS
        or envelope.get("format") != RECORD_FORMAT
        or type(envelope.get("version")) is not int
        or envelope["version"] != RECORD_VERSION
        or envelope.get("algorithm") != SIGNATURE_ALGORITHM
        or type(envelope.get("payload")) is not dict
        or type(envelope.get("signature")) is not str
    ):
        raise ShutdownIdentityRecordError("identity record format is unsupported")
    if _canonical_json(envelope) != data:
        raise ShutdownIdentityRecordError("identity record encoding is not canonical")
    payload = envelope["payload"]
    _validate_payload(
        payload,
        expected_generation=expected_generation,
        expected_boot_id=expected_boot_id,
        public_key_blob_b64=public_key_blob_b64,
    )
    try:
        signature = base64.b64decode(envelope["signature"].encode("ascii"), validate=True)
    except (UnicodeError, ValueError):
        raise ShutdownIdentityRecordError("identity record signature is malformed") from None
    signed_bytes = _canonical_json(payload)
    try:
        valid = signature_verifier(signed_bytes, signature, public_key_blob_b64)
    except ShutdownIdentityRecordError:
        raise
    except (OSError, ValueError, TypeError, ctypes.ArgumentError):
        raise ShutdownIdentityRecordError("identity record signature could not be verified") from None
    if valid is not True:
        raise ShutdownIdentityRecordError("identity record signature is invalid")
    return CoreShutdownIdentityRecord(
        MappingProxyType(dict(payload)),
        hashlib.sha256(data).hexdigest(),
        data,
    )


def build_signed_record(
    payload: Mapping[str, Any],
    *,
    public_key_blob_b64: str,
    signer: Callable[[bytes, str], bytes],
    signature_verifier: Callable[[bytes, bytes, str], bool] = verify_rsa_signature,
) -> bytes:
    _validate_payload(
        payload,
        expected_generation=None,
        expected_boot_id=None,
        public_key_blob_b64=public_key_blob_b64,
    )
    signed_bytes = _canonical_json(payload)
    try:
        signature = signer(
            signed_bytes,
            registration_key_name_for_profile(payload["profile_id"]),
        )
    except (
        ShutdownIdentityRecordError,
        OSError,
        ValueError,
        TypeError,
        ctypes.ArgumentError,
    ):
        raise ShutdownIdentityRecordError("identity record signing failed") from None
    if type(signature) is not bytes:
        raise ShutdownIdentityRecordError("identity record signature is invalid")
    envelope = {
        "format": RECORD_FORMAT,
        "version": RECORD_VERSION,
        "algorithm": SIGNATURE_ALGORITHM,
        "payload": dict(payload),
        "signature": base64.b64encode(signature).decode("ascii"),
    }
    encoded = _canonical_json(envelope)
    parse_signed_record(
        encoded,
        public_key_blob_b64=public_key_blob_b64,
        expected_generation=payload["generation"],
        expected_boot_id=payload["boot_id"],
        signature_verifier=signature_verifier,
    )
    return encoded


def sign_with_machine_key(
    data: bytes,
    key_name: str,
    public_key_blob_b64: str,
) -> bytes:
    if type(key_name) is not str or key_name not in _MACHINE_SIGNING_KEY_NAMES:
        raise ShutdownIdentityRecordError("unexpected machine signing key")
    if os.name != "nt":
        raise ShutdownIdentityRecordError("machine signing key is unavailable")
    ncrypt = ctypes.WinDLL(
        r"C:\Windows\System32\ncrypt.dll", use_last_error=True, winmode=0x800
    )
    ncrypt.NCryptOpenStorageProvider.argtypes = [
        ctypes.POINTER(ctypes.c_void_p),
        wintypes.LPCWSTR,
        wintypes.DWORD,
    ]
    ncrypt.NCryptOpenStorageProvider.restype = ctypes.c_long
    ncrypt.NCryptOpenKey.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    ncrypt.NCryptOpenKey.restype = ctypes.c_long
    ncrypt.NCryptSignHash.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_ubyte),
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_ubyte),
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.DWORD,
    ]
    ncrypt.NCryptSignHash.restype = ctypes.c_long
    ncrypt.NCryptFreeObject.argtypes = [ctypes.c_void_p]
    ncrypt.NCryptFreeObject.restype = ctypes.c_long

    provider = ctypes.c_void_p()
    key = ctypes.c_void_p()
    _, signature_size = _parse_rsa_public_blob(public_key_blob_b64)
    digest_buffer = (ctypes.c_ubyte * 32).from_buffer_copy(hashlib.sha256(data).digest())
    signature_buffer = (ctypes.c_ubyte * signature_size)()
    result_size = wintypes.DWORD()
    padding = _BcryptPkcs1PaddingInfo("SHA256")
    try:
        status = ncrypt.NCryptOpenStorageProvider(
            ctypes.byref(provider), "Microsoft Software Key Storage Provider", 0
        )
        if _ntstatus_failed(status):
            raise ShutdownIdentityRecordError("machine signing provider is unavailable")
        status = ncrypt.NCryptOpenKey(
            provider,
            ctypes.byref(key),
            key_name,
            0,
            _NCRYPT_MACHINE_KEY_FLAG | _NCRYPT_SILENT_FLAG,
        )
        if _ntstatus_failed(status):
            raise ShutdownIdentityRecordError("machine signing key is unavailable")
        status = ncrypt.NCryptSignHash(
            key,
            ctypes.byref(padding),
            digest_buffer,
            len(digest_buffer),
            signature_buffer,
            len(signature_buffer),
            ctypes.byref(result_size),
            _NCRYPT_PAD_PKCS1_FLAG | _NCRYPT_SILENT_FLAG,
        )
        if _ntstatus_failed(status) or result_size.value != signature_size:
            raise ShutdownIdentityRecordError("machine signing operation failed")
        return bytes(signature_buffer)
    finally:
        if key.value:
            ncrypt.NCryptFreeObject(key)
        if provider.value:
            ncrypt.NCryptFreeObject(provider)


def machine_boot_identity() -> str:
    if os.name != "nt":
        raise ShutdownIdentityRecordError("Windows boot identity is required")
    try:
        kernel = ctypes.WinDLL(
            r"C:\Windows\System32\kernel32.dll", use_last_error=True, winmode=0x800
        )
        kernel.GetTickCount64.argtypes = []
        kernel.GetTickCount64.restype = ctypes.c_ulonglong
        kernel.GetSystemTimeAsFileTime.argtypes = [ctypes.POINTER(wintypes.FILETIME)]
        kernel.GetSystemTimeAsFileTime.restype = None
        now = wintypes.FILETIME()
        kernel.GetSystemTimeAsFileTime(ctypes.byref(now))
        uptime_milliseconds = int(kernel.GetTickCount64())
    except (OSError, AttributeError, ctypes.ArgumentError):
        raise ShutdownIdentityRecordError("Windows boot time could not be verified") from None
    system_filetime = (now.dwHighDateTime << 32) | now.dwLowDateTime
    boot_filetime = system_filetime - uptime_milliseconds * 10_000
    if boot_filetime <= 0:
        raise ShutdownIdentityRecordError("Windows boot time could not be verified")
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography"
        ) as key:
            machine_guid = winreg.QueryValueEx(key, "MachineGuid")[0]
    except (ImportError, OSError, TypeError):
        raise ShutdownIdentityRecordError("Windows machine identity is unavailable") from None
    if type(machine_guid) is not str or not machine_guid:
        raise ShutdownIdentityRecordError("Windows machine identity is invalid")
    rounded_boot_time = boot_filetime // 10_000_000
    return hashlib.sha256(
        f"VAQYRON-BOOT-V1:{machine_guid.casefold()}:{rounded_boot_time}".encode("ascii")
    ).hexdigest()


def _strict_int(data: bytes, label: str) -> int:
    if type(data) is not bytes or len(data) != 8:
        raise ShutdownIdentityRecordError(f"{label} is invalid")
    value = struct.unpack(">Q", data)[0]
    if value > 0x7FFFFFFFFFFFFFFF:
        raise ShutdownIdentityRecordError(f"{label} is invalid")
    return value


def _read_regular_file(path: Path, maximum: int) -> bytes:
    try:
        before = os.stat(path, follow_symlinks=False)
        if (
            not stat.S_ISREG(before.st_mode)
            or getattr(before, "st_file_attributes", 0) & 0x0400
            or before.st_nlink != 1
            or before.st_size > maximum
        ):
            raise ShutdownIdentityRecordError("identity store file is unsafe")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    except FileNotFoundError:
        raise ShutdownIdentityRecordError("identity store file is missing") from None
    except ShutdownIdentityRecordError:
        raise
    except OSError:
        raise ShutdownIdentityRecordError("identity store file could not be read") from None
    try:
        opened = os.fstat(descriptor)
        if (
            opened.st_nlink != 1
            or opened.st_size != before.st_size
            or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
        ):
            raise ShutdownIdentityRecordError("identity store file changed while opening")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            content = stream.read(maximum + 1)
        after = os.stat(path, follow_symlinks=False)
        if (
            len(content) > maximum
            or (after.st_dev, after.st_ino, after.st_size)
            != (opened.st_dev, opened.st_ino, opened.st_size)
        ):
            raise ShutdownIdentityRecordError("identity store file changed while reading")
        return content
    except OSError:
        raise ShutdownIdentityRecordError("identity store file could not be verified") from None
    finally:
        os.close(descriptor)


def _read_c2_public_key_fingerprint_from_registry() -> str:
    if os.name != "nt":
        raise C2TrustSourceNotProvisionedError(
            "C2 public-key fingerprint pin is unavailable outside Windows"
        )
    try:
        import winreg
    except ImportError:
        raise C2TrustSourceNotProvisionedError(
            "C2 public-key fingerprint pin is unavailable"
        ) from None

    view = getattr(winreg, "KEY_WOW64_64KEY", 0)
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            C2_PUBLIC_KEY_PIN_REGISTRY_PATH,
            0,
            winreg.KEY_READ | view,
        ) as key:
            fingerprint, value_type = winreg.QueryValueEx(
                key, C2_PUBLIC_KEY_PIN_VALUE_NAME
            )
    except FileNotFoundError:
        raise C2TrustSourceNotProvisionedError(
            "C2 public-key fingerprint pin is not provisioned"
        ) from None
    except OSError as exc:
        if getattr(exc, "winerror", None) == 2:
            raise C2TrustSourceNotProvisionedError(
                "C2 public-key fingerprint pin is not provisioned"
            ) from None
        raise ShutdownIdentityRecordError(
            "C2 public-key fingerprint pin is unavailable"
        ) from None

    if value_type != winreg.REG_SZ or type(fingerprint) is not str:
        raise ShutdownIdentityRecordError(
            "C2 public-key fingerprint pin has an unsupported format"
        )

    write_access_masks = (
        winreg.KEY_SET_VALUE,
        winreg.KEY_CREATE_SUB_KEY,
        0x00010000,
        0x00040000,
        0x00080000,
    )
    for access in write_access_masks:
        try:
            writable = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                C2_PUBLIC_KEY_PIN_REGISTRY_PATH,
                0,
                access | view,
            )
        except OSError as exc:
            if getattr(exc, "winerror", None) == 5:
                continue
            raise ShutdownIdentityRecordError(
                "C2 public-key fingerprint pin permissions are unavailable"
            ) from None
        winreg.CloseKey(writable)
        raise ShutdownIdentityRecordError(
            "C2 public-key fingerprint pin is writable by this process"
        )

    return fingerprint


class C2TrustedPublicKeySource:
    """Resolve the pinned C2 public key without trusting identity-record contents."""

    def __init__(
        self,
        *,
        public_key_path: Path | None = None,
        fingerprint_provider: Callable[[], str] | None = None,
        read_file: Callable[[Path, int], bytes] | None = None,
    ) -> None:
        self._public_key_path = (
            C2_PUBLIC_KEY_PATH if public_key_path is None else Path(public_key_path)
        )
        self._fingerprint_provider = (
            _read_c2_public_key_fingerprint_from_registry
            if fingerprint_provider is None
            else fingerprint_provider
        )
        self._read_file = _read_regular_file if read_file is None else read_file
        if not callable(self._fingerprint_provider) or not callable(self._read_file):
            raise TypeError("C2 public-key trust providers must be callable")

    def resolve(self, profile_id: str) -> str:
        if (
            profile_id != C2_NODE1_CORE_SHUTDOWN_PROFILE_ID
            or registration_key_name_for_profile(profile_id)
            != C2_NODE1_REGISTRATION_KEY_NAME
        ):
            raise ShutdownIdentityRecordError(
                "C2 public-key source does not accept this profile"
            )
        try:
            _assert_local_path(self._public_key_path.parent)
        except ShutdownIdentityRecordError as exc:
            if "unavailable" in str(exc):
                raise C2TrustSourceNotProvisionedError(
                    "C2 public key is not provisioned"
                ) from None
            raise

        try:
            encoded_bytes = self._read_file(
                self._public_key_path,
                MAX_C2_PUBLIC_KEY_FILE_BYTES,
            )
        except ShutdownIdentityRecordError as exc:
            if str(exc) == "identity store file is missing":
                raise C2TrustSourceNotProvisionedError(
                    "C2 public key is not provisioned"
                ) from None
            raise
        if (
            type(encoded_bytes) is not bytes
            or not 1 <= len(encoded_bytes) <= MAX_C2_PUBLIC_KEY_FILE_BYTES
        ):
            raise ShutdownIdentityRecordError("C2 public-key file is invalid")
        try:
            encoded_key = encoded_bytes.decode("ascii", errors="strict")
        except UnicodeDecodeError:
            raise ShutdownIdentityRecordError(
                "C2 public-key file is not canonical base64"
            ) from None
        try:
            public_blob, _ = _parse_rsa_public_blob(encoded_key)
        except ShutdownIdentityRecordError:
            raise ShutdownIdentityRecordError(
                "C2 public-key file is invalid"
            ) from None
        if base64.b64encode(public_blob).decode("ascii") != encoded_key:
            raise ShutdownIdentityRecordError(
                "C2 public-key file is not canonical base64"
            )

        try:
            pinned_fingerprint = self._fingerprint_provider()
        except C2TrustSourceNotProvisionedError:
            raise
        except ShutdownIdentityRecordError:
            raise
        except OSError:
            raise ShutdownIdentityRecordError(
                "C2 public-key fingerprint pin is unavailable"
            ) from None
        if (
            type(pinned_fingerprint) is not str
            or not re.fullmatch(r"[0-9a-fA-F]{64}", pinned_fingerprint)
        ):
            raise ShutdownIdentityRecordError(
                "C2 public-key fingerprint pin is invalid"
            )
        actual_fingerprint = hashlib.sha256(public_blob).hexdigest()
        if not hmac.compare_digest(
            actual_fingerprint,
            pinned_fingerprint.casefold(),
        ):
            raise ShutdownIdentityRecordError(
                "C2 public key does not match the independent fingerprint pin"
            )
        return encoded_key

    def provisioning_status(self) -> C2TrustProvisioningStatus:
        try:
            self.resolve(C2_NODE1_CORE_SHUTDOWN_PROFILE_ID)
        except C2TrustSourceNotProvisionedError:
            return C2TrustProvisioningStatus.NOT_PROVISIONED
        return C2TrustProvisioningStatus.PROVISIONED


def read_active_record(
    *,
    public_key_blob_b64: str | None = None,
    public_key_resolver: Callable[[str], str] | None = None,
    expected_boot_id: str,
    store_directory: Path = IDENTITY_STORE,
    read_file: Callable[[Path, int], bytes] = _read_regular_file,
    signature_verifier: Callable[[bytes, bytes, str], bool] = verify_rsa_signature,
) -> CoreShutdownIdentityRecord:
    generation = _strict_int(
        read_file(store_directory / "generation.bin", 8), "identity generation"
    )
    if generation < 1:
        raise ShutdownIdentityRecordError("identity generation is not initialized")
    data = read_file(store_directory / "active-identity.json", MAX_RECORD_BYTES)
    if public_key_resolver is not None:
        if public_key_blob_b64 is not None:
            raise ShutdownIdentityRecordError("identity public-key policy is ambiguous")
        public_key_blob_b64 = public_key_resolver(identity_profile_from_record(data))
    if type(public_key_blob_b64) is not str or not public_key_blob_b64:
        raise ShutdownIdentityRecordError("identity verification public key is missing")
    return parse_signed_record(
        data,
        public_key_blob_b64=public_key_blob_b64,
        expected_generation=generation,
        expected_boot_id=expected_boot_id,
        signature_verifier=signature_verifier,
    )


def identity_profile_from_record(data: bytes) -> str:
    if type(data) is not bytes or not 1 <= len(data) <= MAX_RECORD_BYTES:
        raise ShutdownIdentityRecordError("identity record size is invalid")
    try:
        envelope = json.loads(
            data.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicate_keys,
        )
    except (UnicodeError, json.JSONDecodeError, ValueError):
        raise ShutdownIdentityRecordError("identity record is corrupt") from None
    if (
        type(envelope) is not dict
        or set(envelope) != _FORMAT_KEYS
        or envelope.get("format") != RECORD_FORMAT
        or type(envelope.get("version")) is not int
        or envelope["version"] != RECORD_VERSION
        or envelope.get("algorithm") != SIGNATURE_ALGORITHM
        or type(envelope.get("payload")) is not dict
        or type(envelope.get("signature")) is not str
        or _canonical_json(envelope) != data
    ):
        raise ShutdownIdentityRecordError("identity record format is unsupported")
    profile_id = envelope["payload"].get("profile_id")
    if type(profile_id) is not str:
        raise ShutdownIdentityRecordError("identity record profile is invalid")
    registration_key_name_for_profile(profile_id)
    return profile_id


def audit_record_bytes(record: CoreShutdownIdentityRecord) -> bytes:
    if type(record) is not CoreShutdownIdentityRecord:
        raise ShutdownIdentityRecordError("verified identity record is required")
    return _canonical_json(
        {
            "event": "identity-registration",
            "generation": record.generation,
            "pid": record.pid,
            "creation_filetime": record.creation_filetime,
            "record_id": record.record_id,
            "registered_at_utc": record.payload["registered_at_utc"],
        }
    )


def validate_audit_record(
    data: bytes, record: CoreShutdownIdentityRecord
) -> None:
    if type(data) is not bytes or type(record) is not CoreShutdownIdentityRecord:
        raise ShutdownIdentityRecordError("identity audit record is invalid")
    try:
        parsed = json.loads(
            data.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicate_keys,
        )
    except (UnicodeError, json.JSONDecodeError, ValueError):
        raise ShutdownIdentityRecordError("identity audit record is corrupt") from None
    expected = json.loads(audit_record_bytes(record).decode("ascii"))
    if parsed != expected or _canonical_json(parsed) != data:
        raise ShutdownIdentityRecordError("identity audit record does not match")


def expectation_from_record(record: CoreShutdownIdentityRecord) -> Any:
    if type(record) is not CoreShutdownIdentityRecord:
        raise ShutdownIdentityRecordError("verified identity record is required")
    from miner.windows_rpc_identity import CoreShutdownExpectation

    profile_id = record.payload["profile_id"]
    datadir, chain_directory = profile_identity(profile_id)
    return CoreShutdownExpectation(
        profile_id=profile_id,
        datadir=Path(str(datadir)),
        cookie_path=Path(str(chain_directory / ".cookie")),
        target_pid=record.pid,
        target_creation_time=record.creation_filetime,
        identity_record_id=record.record_id,
        identity_generation=record.generation,
        identity_boot_id=record.payload["boot_id"],
        owner_rpc_auth_sha256=record.payload["owner_rpc_auth_sha256"],
        command_line_sha256=record.payload["command_line_sha256"],
    )


def _assert_local_path(path: Path) -> None:
    if not path.is_absolute() or ".." in path.parts:
        raise ShutdownIdentityRecordError("identity store path is invalid")
    current = path
    while True:
        try:
            info = os.lstat(current)
        except OSError:
            raise ShutdownIdentityRecordError("identity store path is unavailable") from None
        if stat_is_reparse(info):
            raise ShutdownIdentityRecordError("identity store contains a reparse point")
        parent = current.parent
        if parent == current:
            break
        current = parent


def stat_is_reparse(info: os.stat_result) -> bool:
    return bool(getattr(info, "st_file_attributes", 0) & 0x0400)


def _write_new_file(
    path: Path,
    data: bytes,
    *,
    prepare_file_owner: Callable[[Path], None],
    verify_acl: Callable[[Path, bool], None],
) -> None:
    _assert_local_path(path.parent)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(path, flags, 0o600)
    except OSError:
        raise ShutdownIdentityRecordError("identity store file could not be created") from None
    try:
        with os.fdopen(descriptor, "wb", closefd=False) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(descriptor)
    except OSError:
        raise ShutdownIdentityRecordError("identity store file could not be written") from None
    finally:
        os.close(descriptor)
    prepare_file_owner(path)
    verify_acl(path, False)
    if _read_regular_file(path, max(len(data), 1)) != data:
        raise ShutdownIdentityRecordError("identity store file verification failed")


def _atomic_replace_file(
    path: Path,
    data: bytes,
    *,
    prepare_file_owner: Callable[[Path], None],
    verify_acl: Callable[[Path, bool], None],
    replace: Callable[[str | os.PathLike[str], str | os.PathLike[str]], None] = os.replace,
) -> None:
    _assert_local_path(path.parent)
    temporary = path.with_name(f".{path.name}.tmp-{uuid.uuid4().hex}")
    _write_new_file(
        temporary,
        data,
        prepare_file_owner=prepare_file_owner,
        verify_acl=verify_acl,
    )
    if os.path.lexists(path):
        _read_regular_file(path, MAX_RECORD_BYTES)
        verify_acl(path, False)
    try:
        replace(temporary, path)
    except OSError:
        raise ShutdownIdentityRecordError("atomic identity update failed") from None
    verify_acl(path, False)
    if _read_regular_file(path, max(len(data), 1)) != data:
        raise ShutdownIdentityRecordError("atomic identity update verification failed")


def _identity_payload(
    process: Any,
    *,
    generation: int,
    boot_id: str,
    registered_at: datetime,
    listener_pid: int,
    signing_key_id: str,
    public_key_blob_b64: str,
    profile_id: str = PROFILE_ID,
) -> dict[str, Any]:
    arguments = process.command_line
    if type(arguments) is not tuple or any(type(argument) is not str for argument in arguments):
        raise ShutdownIdentityRecordError("Core process profile is not approved")
    auth_arguments = tuple(
        argument for argument in arguments if argument.startswith("-rpcauth=")
    )
    if profile_id == C2_NODE1_CORE_SHUTDOWN_PROFILE_ID:
        owner_auth_arguments = tuple(
            argument for argument in auth_arguments
            if argument.startswith(f"-rpcauth={CORE_OWNER_RPC_USERNAME}:")
        )
        if len(owner_auth_arguments) != 1:
            raise ShutdownIdentityRecordError(
                "C2 CoreOwner RPC authentication profile is invalid"
            )
        owner_rpc_auth_argument = owner_auth_arguments[0]
        expected = c2_node1_arguments_from_observed(arguments)
        if (
            type(getattr(process, "executable_size", None)) is not int
            or process.executable_size != INDEPENDENT_CORE_EXECUTABLE_SIZE
        ):
            raise ShutdownIdentityRecordError(
                "C2 Core executable size does not match the pinned image"
            )
    else:
        if len(auth_arguments) != 1:
            raise ShutdownIdentityRecordError(
                "CoreOwner RPC authentication profile is invalid"
            )
        owner_rpc_auth_argument = auth_arguments[0]
        expected = approved_profile_arguments(
            owner_rpc_auth_argument,
            profile_id=profile_id,
        )
    datadir, _ = profile_identity(profile_id)
    if (
        len(arguments) != len(expected)
        or _normal_windows_path(arguments[0])
        != _normal_windows_path(str(CORE_EXECUTABLE))
        or arguments[1:] != expected[1:]
    ):
        raise ShutdownIdentityRecordError("Core process profile is not approved")
    if (
        type(process.pid) is not int
        or type(process.creation_time) is not int
        or process.pid <= 0
        or process.creation_time <= 0
        or listener_pid != process.pid
        or _normal_windows_path(process.executable)
        != _normal_windows_path(str(CORE_EXECUTABLE))
        or process.executable_sha256.casefold() != CORE_EXECUTABLE_SHA256
        or process.owner_sid.casefold() != CORE_OWNER_SID.casefold()
    ):
        raise ShutdownIdentityRecordError("Core process identity is not approved")
    if registered_at.tzinfo is None or registered_at.utcoffset() != timezone.utc.utcoffset(registered_at):
        raise ShutdownIdentityRecordError("registration timestamp must be UTC")
    payload = {
        "generation": generation,
        "boot_id": boot_id,
        "registered_at_utc": registered_at.isoformat(timespec="microseconds").replace(
            "+00:00", "Z"
        ),
        "pid": process.pid,
        "creation_filetime": process.creation_time,
        "executable": str(CORE_EXECUTABLE),
        "executable_sha256": CORE_EXECUTABLE_SHA256,
        "owner_sid": CORE_OWNER_SID,
        "chain": CORE_CHAIN,
        "datadir": str(datadir),
        "rpc_host": RPC_HOST,
        "rpc_port": RPC_PORT,
        "listener_pid": listener_pid,
        "profile_id": profile_id,
        "command_line_sha256": command_line_sha256(arguments),
        "owner_rpc_auth_sha256": hashlib.sha256(
            owner_rpc_auth_argument.encode("ascii")
        ).hexdigest(),
        "signing_key_id": signing_key_id,
    }
    _validate_payload(
        payload,
        expected_generation=generation,
        expected_boot_id=boot_id,
        public_key_blob_b64=public_key_blob_b64,
    )
    return payload


def _register_identity_locked(
    pid: int,
    creation_filetime: int,
    *,
    adapter: Any,
    public_key_blob_b64: str,
    confirmation: str,
    prepare_file_owner: Callable[[Path], None],
    verify_acl: Callable[[Path, bool], None],
    verify_signing_key_acl: Callable[[str], None] | None = None,
    signer: Callable[[bytes, str], bytes] | None = None,
    signature_verifier: Callable[[bytes, bytes, str], bool] = verify_rsa_signature,
    store_directory: Path = IDENTITY_STORE,
    boot_id: str | None = None,
    registered_at: datetime | None = None,
    connection_factory: Callable[..., socket.socket] = socket.create_connection,
    replace: Callable[[str | os.PathLike[str], str | os.PathLike[str]], None] = os.replace,
    recover: bool = False,
    profile_id: str = PROFILE_ID,
) -> CoreShutdownIdentityRecord:
    if PROVISIONING_ONLY_RELEASE:
        raise ShutdownIdentityRecordError(
            "identity registration is disabled in this release"
        )
    audit_directory = store_directory / "audit"
    if type(pid) is not int or pid <= 0 or pid > 0xFFFFFFFF:
        raise ShutdownIdentityRecordError("explicit Core PID is invalid")
    if type(creation_filetime) is not int or creation_filetime <= 0:
        raise ShutdownIdentityRecordError("explicit Core creation FILETIME is invalid")
    expected_phrase = registration_confirmation(
        profile_id,
        pid,
        creation_filetime,
        recover=recover,
    )
    if confirmation != expected_phrase:
        raise ShutdownIdentityRecordError("explicit registration confirmation is required")
    if getattr(adapter, "is_elevated_administrator", lambda: False)() is not True:
        raise ShutdownIdentityRecordError("identity registration requires elevated Administrator")
    verify_acl(store_directory, True)
    verify_acl(store_directory / "archive", True)
    verify_acl(store_directory / "audit", True)
    _assert_local_path(store_directory)
    _assert_local_path(store_directory / "archive")
    _assert_local_path(store_directory / "audit")

    public_blob, _ = _parse_rsa_public_blob(public_key_blob_b64)
    key_id = hashlib.sha256(public_blob).hexdigest()
    if verify_signing_key_acl is None:
        raise ShutdownIdentityRecordError("machine signing-key ACL verifier is required")
    registration_key_name = registration_key_name_for_profile(profile_id)
    verify_signing_key_acl(registration_key_name)
    if boot_id is None:
        boot_id = machine_boot_identity()
    if type(boot_id) is not str or not _HEX_256.fullmatch(boot_id):
        raise ShutdownIdentityRecordError("machine boot identity is invalid")
    if registered_at is None:
        registered_at = datetime.now(timezone.utc)
    if registered_at.tzinfo is None:
        raise ShutdownIdentityRecordError("registration timestamp must be UTC")

    process = adapter.inspect_process(pid, CORE_OWNER_SID, MINER_READER_SID)
    if process.pid != pid or process.creation_time != creation_filetime:
        raise ShutdownIdentityRecordError("explicit PID or creation FILETIME does not match")
    payload_probe = _identity_payload(
        process,
        generation=1,
        boot_id=boot_id,
        registered_at=registered_at,
        listener_pid=pid,
        signing_key_id=key_id,
        public_key_blob_b64=public_key_blob_b64,
        profile_id=profile_id,
    )
    if not adapter.process_is_alive(pid, creation_filetime):
        raise ShutdownIdentityRecordError("explicit Core process is no longer alive")

    connection = None
    try:
        connection = connection_factory((RPC_HOST, RPC_PORT), timeout=2.0)
        peer = connection.getpeername()
        local = connection.getsockname()
        if peer[0] != RPC_HOST or peer[1] != RPC_PORT or local[0] != RPC_HOST:
            raise ShutdownIdentityRecordError("Core RPC listener endpoint is not approved")
        listener_pid = adapter.listener_pid(connection, RPC_PORT)
    except ShutdownIdentityRecordError:
        raise
    except (OSError, TimeoutError, AttributeError, IndexError, TypeError, ValueError):
        raise ShutdownIdentityRecordError("Core RPC listener could not be verified") from None
    finally:
        if connection is not None:
            try:
                connection.close()
            except OSError:
                raise ShutdownIdentityRecordError(
                    "Core RPC listener connection could not be closed safely"
                ) from None
    if listener_pid != pid:
        raise ShutdownIdentityRecordError("Core RPC listener PID does not match")

    process_after = adapter.inspect_process(pid, CORE_OWNER_SID, MINER_READER_SID)
    if (
        process_after != process
        or not adapter.process_is_alive(pid, creation_filetime)
    ):
        raise ShutdownIdentityRecordError("Core identity changed during registration")

    active_path = store_directory / "active-identity.json"
    generation_path = store_directory / "generation.bin"
    archive_dir = store_directory / "archive"
    current_generation = 0
    generation_exists = os.path.lexists(generation_path)
    if generation_exists:
        verify_acl(generation_path, False)
        current_generation = _strict_int(
            _read_regular_file(generation_path, 8), "identity generation"
        )

    previous_bytes: bytes | None = None
    previous_record_valid = False
    active_exists = os.path.lexists(active_path)
    if active_exists:
        verify_acl(active_path, False)
        previous_bytes = _read_regular_file(active_path, MAX_RECORD_BYTES)
        try:
            previous = parse_signed_record(
                previous_bytes,
                public_key_blob_b64=public_key_blob_b64,
                expected_generation=current_generation,
                expected_boot_id=None,
                signature_verifier=signature_verifier,
            )
        except ShutdownIdentityRecordError:
            if not recover:
                raise ShutdownIdentityRecordError(
                    "active identity is corrupt; explicit recovery is required"
                ) from None
        else:
            previous_record_valid = True
            if adapter.process_is_alive(previous.pid, previous.creation_filetime):
                raise ShutdownIdentityRecordError(
                    "a previously registered Core is still alive"
                )
    elif current_generation != 0 and not recover:
        raise ShutdownIdentityRecordError(
            "active identity is missing; explicit recovery is required"
        )
    elif current_generation == 0 and generation_exists:
        raise ShutdownIdentityRecordError("identity generation is invalid")

    if previous_bytes is not None:
        if previous_record_valid:
            archive_path = archive_dir / (
                f"identity-{current_generation}-{uuid.uuid4().hex}.json"
            )
        else:
            archive_path = archive_dir / f"corrupt-{uuid.uuid4().hex}.bin"
        _write_new_file(
            archive_path,
            previous_bytes,
            prepare_file_owner=prepare_file_owner,
            verify_acl=verify_acl,
        )

    new_generation = current_generation + 1
    if new_generation > 0x7FFFFFFFFFFFFFFF:
        raise ShutdownIdentityRecordError("identity generation is exhausted")
    next_payload = dict(payload_probe)
    next_payload["generation"] = new_generation
    _validate_payload(
        next_payload,
        expected_generation=new_generation,
        expected_boot_id=boot_id,
        public_key_blob_b64=public_key_blob_b64,
    )
    signed_bytes = build_signed_record(
        next_payload,
        public_key_blob_b64=public_key_blob_b64,
        signer=signer
        or (
            lambda message, key_name: sign_with_machine_key(
                message, key_name, public_key_blob_b64
            )
        ),
        signature_verifier=signature_verifier,
    )
    signed_record = parse_signed_record(
        signed_bytes,
        public_key_blob_b64=public_key_blob_b64,
        expected_generation=new_generation,
        expected_boot_id=boot_id,
        signature_verifier=signature_verifier,
    )

    audit_path = audit_directory / (
        f"registration-{new_generation}-{signed_record.record_id}.json"
    )
    _write_new_file(
        audit_path,
        audit_record_bytes(signed_record),
        prepare_file_owner=prepare_file_owner,
        verify_acl=verify_acl,
    )
    _atomic_replace_file(
        generation_path,
        struct.pack(">Q", new_generation),
        prepare_file_owner=prepare_file_owner,
        verify_acl=verify_acl,
        replace=replace,
    )
    _atomic_replace_file(
        active_path,
        signed_bytes,
        prepare_file_owner=prepare_file_owner,
        verify_acl=verify_acl,
        replace=replace,
    )
    return signed_record


def register_identity(
    pid: int,
    creation_filetime: int,
    *,
    adapter: Any,
    public_key_blob_b64: str,
    confirmation: str,
    prepare_file_owner: Callable[[Path], None],
    verify_acl: Callable[[Path, bool], None],
    verify_signing_key_acl: Callable[[str], None] | None = None,
    signer: Callable[[bytes, str], bytes] | None = None,
    signature_verifier: Callable[[bytes, bytes, str], bool] = verify_rsa_signature,
    store_directory: Path = IDENTITY_STORE,
    boot_id: str | None = None,
    registered_at: datetime | None = None,
    connection_factory: Callable[..., socket.socket] = socket.create_connection,
    replace: Callable[[str | os.PathLike[str], str | os.PathLike[str]], None] = os.replace,
    recover: bool = False,
    profile_id: str = PROFILE_ID,
) -> CoreShutdownIdentityRecord:
    if PROVISIONING_ONLY_RELEASE:
        raise ShutdownIdentityRecordError(
            "identity registration is disabled in this release"
        )
    if not callable(prepare_file_owner):
        raise ShutdownIdentityRecordError("identity file owner setter is required")
    if not callable(verify_acl):
        raise ShutdownIdentityRecordError("identity store ACL verifier is required")
    if type(pid) is not int or pid <= 0 or pid > 0xFFFFFFFF:
        raise ShutdownIdentityRecordError("explicit Core PID is invalid")
    if type(creation_filetime) is not int or creation_filetime <= 0:
        raise ShutdownIdentityRecordError("explicit Core creation FILETIME is invalid")
    expected_phrase = registration_confirmation(
        profile_id,
        pid,
        creation_filetime,
        recover=recover,
    )
    if confirmation != expected_phrase:
        raise ShutdownIdentityRecordError("explicit registration confirmation is required")
    if getattr(adapter, "is_elevated_administrator", lambda: False)() is not True:
        raise ShutdownIdentityRecordError("identity registration requires elevated Administrator")
    archive_directory = store_directory / "archive"
    verify_acl(store_directory, True)
    verify_acl(archive_directory, True)
    audit_directory = store_directory / "audit"
    verify_acl(audit_directory, True)
    _assert_local_path(store_directory)
    _assert_local_path(archive_directory)
    _assert_local_path(audit_directory)
    lock_path = store_directory / "registration.lock"
    try:
        lock_descriptor = os.open(
            lock_path,
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_BINARY", 0),
            0o600,
        )
    except OSError:
        raise ShutdownIdentityRecordError(
            "identity registration is locked or the lock path is unsafe"
        ) from None
    lock_verified = False
    try:
        prepare_file_owner(lock_path)
        verify_acl(lock_path, False)
        lock_info = os.fstat(lock_descriptor)
        path_info = os.lstat(lock_path)
        if (
            not stat.S_ISREG(lock_info.st_mode)
            or stat_is_reparse(lock_info)
            or lock_info.st_nlink != 1
            or (lock_info.st_dev, lock_info.st_ino)
            != (path_info.st_dev, path_info.st_ino)
            or stat_is_reparse(path_info)
        ):
            raise ShutdownIdentityRecordError("identity registration lock is unsafe")
        lock_verified = True
        return _register_identity_locked(
            pid,
            creation_filetime,
            adapter=adapter,
            public_key_blob_b64=public_key_blob_b64,
            confirmation=confirmation,
            prepare_file_owner=prepare_file_owner,
            verify_acl=verify_acl,
            verify_signing_key_acl=verify_signing_key_acl,
            signer=signer,
            signature_verifier=signature_verifier,
            store_directory=store_directory,
            boot_id=boot_id,
            registered_at=registered_at,
            connection_factory=connection_factory,
            replace=replace,
            recover=recover,
            profile_id=profile_id,
        )
    finally:
        if lock_verified:
            try:
                final_info = os.lstat(lock_path)
                opened_info = os.fstat(lock_descriptor)
                lock_unchanged = (
                    not stat_is_reparse(final_info)
                    and final_info.st_nlink == 1
                    and (final_info.st_dev, final_info.st_ino)
                    == (opened_info.st_dev, opened_info.st_ino)
                )
            finally:
                os.close(lock_descriptor)
            if not lock_unchanged:
                raise ShutdownIdentityRecordError(
                    "identity registration lock changed unexpectedly"
                )
            try:
                os.unlink(lock_path)
            except OSError:
                raise ShutdownIdentityRecordError(
                    "identity registration lock could not be released"
                ) from None
        else:
            os.close(lock_descriptor)
