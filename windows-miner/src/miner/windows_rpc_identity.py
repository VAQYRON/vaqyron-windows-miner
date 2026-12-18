"""Fail-closed Windows identity checks for isolated Core RPC."""

from __future__ import annotations

import ctypes
import base64
import hashlib
import ipaddress
import json
import os
import re
import socket
import struct
import threading
import time
import ctypes.wintypes as wintypes
from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path, PureWindowsPath
from typing import Callable, Iterator, Protocol

from miner.core_shutdown_identity import (
    C2_NODE1_COOKIE_RPC_METHODS as _C2_NODE1_COOKIE_RPC_METHODS,
    C2_NODE1_CORE_SHUTDOWN_PROFILE_ID,
    C2_NODE1_MINER_RPC_METHODS,
    C2_NODE1_MINER_RPC_USERNAME,
    CORE_RPC_METHODS as _CORE_SHUTDOWN_COOKIE_RPC_METHODS,
    LOCAL_TWO_NODE_CORE_RPC_METHODS as _LOCAL_TWO_NODE_COOKIE_RPC_METHODS,
    LOCAL_TWO_NODE_PROFILE_ID as LOCAL_TWO_NODE_CORE_SHUTDOWN_PROFILE_ID,
    LOCAL_TWO_NODE_WALLET_PREPARATION_CORE_RPC_METHODS,
    LOCAL_TWO_NODE_WALLET_PREPARATION_PROFILE_ID,
    PROFILE_ID as CORE_SHUTDOWN_PROFILE_ID,
    ShutdownIdentityRecordError,
    approved_profile_arguments,
    c2_node1_arguments_from_observed,
    command_line_sha256 as shutdown_command_line_sha256,
    validate_owner_rpc_auth_argument,
)
from miner.foundation import CHAIN_TYPE
from miner.independent_runtime import (
    C2_CORE_OWNER_SID,
    C2_MINER_READER_SID,
    C2_NODE1_RUNTIME_PROFILE,
    C2_RUNTIME_ROOT,
    INDEPENDENT_CORE_EXECUTABLE_SIZE,
    STANDARD_RUNTIME_PROFILE,
)
from miner.testnet_peer_policy import (
    LOCAL_TESTNET_NODE1_RPC_PORT,
    LOCAL_TESTNET_NODE2_P2P_PORT,
    TESTNET_P2P_PORT,
    ApprovedTestnetPeerConfig,
    LocalTwoNodeTestnetPeerConfig,
)
from miner.windows_process_command_line import (
    ProcessCommandLineError,
    command_line_to_arguments,
    query_process_command_line,
)


_SID_RE = re.compile(r"^S-\d-\d+(?:-\d+)+$", re.IGNORECASE)
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SYSTEM_SID = "S-1-5-18"
_ADMINISTRATORS_SID = "S-1-5-32-544"
_COOKIE_LIMIT = 1024
READ_ONLY_RPC_METHODS = frozenset(
    {
        "getaddressinfo",
        "getblock",
        "getblockchaininfo",
        "getblockhash",
        "getblocktemplate",
        "getmininginfo",
        "getwalletinfo",
    }
)
READ_ONLY_NO_WALLET_RPC_METHODS = READ_ONLY_RPC_METHODS - frozenset(
    {"getaddressinfo", "getwalletinfo"}
)
LOCAL_NODE_VERIFICATION_RPC_METHODS = frozenset(
    {"getblockchaininfo", "getblockhash", "getblock"}
)
SUBMISSION_RPC_METHODS = C2_NODE1_MINER_RPC_METHODS
WALLET_PREPARATION_RPC_METHODS = frozenset(
    {
        "backupwallet",
        "createwallet",
        "getaddressinfo",
        "getblockchaininfo",
        "getblockhash",
        "getnewaddress",
        "getwalletinfo",
        "listwalletdir",
        "listwallets",
    }
)
CORE_SHUTDOWN_RPC_METHODS = frozenset({"stop"})
CORE_SHUTDOWN_PROFILE_RPC_METHODS = (
    _CORE_SHUTDOWN_COOKIE_RPC_METHODS | CORE_SHUTDOWN_RPC_METHODS
)
LOCAL_TWO_NODE_CORE_SHUTDOWN_PROFILE_RPC_METHODS = (
    _LOCAL_TWO_NODE_COOKIE_RPC_METHODS | CORE_SHUTDOWN_RPC_METHODS
)
LOCAL_TWO_NODE_WALLET_PREPARATION_CORE_SHUTDOWN_PROFILE_RPC_METHODS = (
    LOCAL_TWO_NODE_WALLET_PREPARATION_CORE_RPC_METHODS
)
C2_NODE1_CORE_SHUTDOWN_PROFILE_RPC_METHODS = (
    _C2_NODE1_COOKIE_RPC_METHODS | CORE_SHUTDOWN_RPC_METHODS
)
LOCAL_TWO_NODE_WALLET_PREPARATION_CORE_SHUTDOWN_PROFILE_ID = (
    LOCAL_TWO_NODE_WALLET_PREPARATION_PROFILE_ID
)


class CoreRpcProfile(Enum):
    READ_ONLY_NO_WALLET = "read-only-no-wallet"
    READ_ONLY = "read-only-no-wallet"
    READ_ONLY_EXISTING_WALLET = "read-only-existing-wallet"
    TESTNET_SUBMISSION = "testnet-submission"
    LOCAL_TWO_NODE_TESTNET = "local-two-node-testnet"
    LOCAL_TWO_NODE_WALLET_PREPARATION = "local-two-node-wallet-preparation"
    LOCAL_TWO_NODE_VERIFIER = "local-two-node-verifier"
    TESTNET_WALLET_PREPARATION = "testnet-wallet-preparation"


_WALLET_PREPARATION_PROFILES = frozenset(
    {
        CoreRpcProfile.TESTNET_WALLET_PREPARATION,
        CoreRpcProfile.LOCAL_TWO_NODE_WALLET_PREPARATION,
    }
)


def _is_wallet_preparation_profile(profile: CoreRpcProfile) -> bool:
    return profile in _WALLET_PREPARATION_PROFILES


_MINER_FILE_READ_MASK = (
    0x80000000 | 0x00000001 | 0x00000008 | 0x00000080 | 0x00020000
    | 0x00100000
)
_MINER_EXECUTABLE_MASK = _MINER_FILE_READ_MASK | 0x20000000 | 0x00000020
_MINER_DIRECTORY_TRAVERSE_MASK = (
    0x00000020 | 0x00000080 | 0x00020000 | 0x00100000
)
_MINER_NATIVE_PACKAGE_DIRECTORY_MASK = _MINER_DIRECTORY_TRAVERSE_MASK | 0x00000009
_AUTHENTICATED_USERS_SID = "S-1-5-11"
_BUILTIN_USERS_SID = "S-1-5-32-545"
_TRUSTED_INSTALLER_SID = (
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
)
_HYBRID_CORE_SERVICE_SID = (
    "S-1-5-80-3229527107-3194432270-1508670307-3921681129-1232421052"
)
_HYBRID_MINER_SERVICE_SID = (
    "S-1-5-80-1071260799-2034135987-4214085110-3915129809-675279849"
)
_HYBRID_PROGRAM_FILES_DIRECTORY = PureWindowsPath(r"C:\Program Files")
_HYBRID_RUNTIME_ROOT_DIRECTORY = PureWindowsPath(
    r"C:\Program Files\VAQYRON"
)
_HYBRID_CORE_BIN_DIRECTORY = _HYBRID_RUNTIME_ROOT_DIRECTORY / "core-bin"
_HYBRID_CORE_EXECUTABLE = _HYBRID_CORE_BIN_DIRECTORY / "bitcoind.exe"
_HYBRID_PYTHON_DIRECTORY = _HYBRID_RUNTIME_ROOT_DIRECTORY / "python"
_HYBRID_MINER_BIN_DIRECTORY = _HYBRID_RUNTIME_ROOT_DIRECTORY / "miner-bin"
_HYBRID_PYTHON_DEPENDENCY_FILES = frozenset(
    {
        _HYBRID_PYTHON_DIRECTORY / "vcruntime140.dll",
        _HYBRID_PYTHON_DIRECTORY / "vcruntime140_1.dll",
    }
)
_HYBRID_MINER_NATIVE_IMAGE_FILES = frozenset(
    {
        _HYBRID_MINER_BIN_DIRECTORY / "vaqyron_yespower_bridge.dll",
        _HYBRID_MINER_BIN_DIRECTORY / "vaqyron_mining_worker.dll",
        _HYBRID_MINER_BIN_DIRECTORY / "vcruntime140.dll",
        _HYBRID_MINER_BIN_DIRECTORY / "vcruntime140_1.dll",
        _HYBRID_MINER_BIN_DIRECTORY / "msvcp140.dll",
        _HYBRID_MINER_BIN_DIRECTORY / "msvcp140_atomic_wait.dll",
    }
)
_ALL_APPLICATION_PACKAGES_SID = "S-1-15-2-1"
_ALL_RESTRICTED_APPLICATION_PACKAGES_SID = "S-1-15-2-2"
_CREATOR_OWNER_SID = "S-1-3-0"
_NATIVE_VOLUME_ROOT_AUTHENTICATED_USERS_MASK = 0x001301BF
_NATIVE_VOLUME_ROOT_CREATE_SUBDIRECTORY_MASK = 0x00000004
_NATIVE_VOLUME_ROOT_AUTHENTICATED_USERS_INHERIT_MASK = 0xE0010000
_NATIVE_VOLUME_ROOT_BUILTIN_USERS_MASK = 0x001200A9
_NATIVE_VOLUME_ROOT_BUILTIN_USERS_INHERIT_MASK = 0xA0000000
_NATIVE_VOLUME_ROOT_CAPABILITY_SID = (
    "S-1-15-3-65536-1888954469-739942743-1668119174-2468466756-"
    "4239452838-1296943325-355587736-700089176"
)
_NATIVE_VOLUME_ROOT_CAPABILITY_READ_ONLY_MASK = 0x001000A1
_NATIVE_VOLUME_ROOT_TRAVERSE_CAPABILITY_SID = (
    "S-1-15-3-1024-132000074-4282653157-1538399343-3756252210-"
    "1772340707-3911835171-3004464742-3244162316"
)
_NATIVE_VOLUME_ROOT_CAPABILITY_TRAVERSE_ONLY_MASK = 0x00100020
_NATIVE_VOLUME_ROOT_CAPABILITY_POLICIES = {
    _NATIVE_VOLUME_ROOT_CAPABILITY_SID.casefold(): (
        _NATIVE_VOLUME_ROOT_CAPABILITY_READ_ONLY_MASK
    ),
    _NATIVE_VOLUME_ROOT_TRAVERSE_CAPABILITY_SID.casefold(): (
        _NATIVE_VOLUME_ROOT_CAPABILITY_TRAVERSE_ONLY_MASK
    ),
}
_NATIVE_VOLUME_ROOT_INHERIT_ONLY_FLAGS = frozenset({0x09, 0x0A, 0x0B})
_NATIVE_VOLUME_ROOT_ALLOWED_FLAGS = frozenset(
    {0x00, 0x01, 0x02, 0x03, 0x09, 0x0A, 0x0B}
)
_NATIVE_VOLUME_ROOT_TRUSTED_MASK = 0x001F01FF | 0xF0000000
_NATIVE_RUNTIME_INTERMEDIATE_DIRECTORY = PureWindowsPath(
    r"E:\VAQYRON-SecureRuntime"
)
_NATIVE_RUNTIME_CORE_BIN_DIRECTORY = PureWindowsPath(
    r"E:\VAQYRON-SecureRuntime\core-bin"
)
_NATIVE_RUNTIME_CORE_EXECUTABLE = PureWindowsPath(
    r"E:\VAQYRON-SecureRuntime\core-bin\bitcoind.exe"
)
_NATIVE_RUNTIME_CORE_SHA256 = (
    "784df8491e3952c1cf22da53b51f12235e3c8155ff6dde7138edf219dc77d06d"
)
_NATIVE_RUNTIME_PACKAGE_DIRECTORY = PureWindowsPath(
    r"E:\VAQYRON-SecureRuntime\miner-bin"
)
_NATIVE_RUNTIME_IMAGE_FILE = _NATIVE_RUNTIME_PACKAGE_DIRECTORY / (
    "vaqyron_yespower_bridge.dll"
)
_NATIVE_RUNTIME_WORKER_IMAGE_FILE = _NATIVE_RUNTIME_PACKAGE_DIRECTORY / (
    "vaqyron_mining_worker.dll"
)
_NATIVE_RUNTIME_INPUT_FILES = frozenset(
    {
        "windows-miner-runtime.json",
        "windows-miner-release-approval.json",
        "windows-miner-release-acceptance.json",
        "windows-miner-session-authorization.json",
        "windows-miner-operator-trust.json",
        "native-integrity.json",
    }
)
_MAX_NATIVE_RUNTIME_INPUT_BYTES = 64 * 1024
_NATIVE_RUNTIME_CORE_OWNER_SID = "S-1-5-21-1054046153-3216043561-937275172-1006"
_NATIVE_RUNTIME_MINER_READER_SID = "S-1-5-21-1054046153-3216043561-937275172-1007"
_NATIVE_RUNTIME_INHERITANCE_FLAGS = 0x03
_NATIVE_RUNTIME_TRUSTED_INHERITANCE_MASK = 0x001F01FF
_NATIVE_RUNTIME_CORE_OWNER_MASK = 0x00120020
_NATIVE_RUNTIME_MINER_READER_MASK = 0x001200A0
_NATIVE_IMAGE_INHERITED_FLAG = 0x10
_NATIVE_IMAGE_TRUSTED_MASK = 0x001F01FF
_NATIVE_IMAGE_OWNER_READER_MASK = 0x001200A9
_NATIVE_TESTNET_BASE_DATADIR_CORE_OWNER_MASK = 0x001301BF
_NATIVE_TESTNET_BASE_DATADIR_INHERITED_FLAGS = (
    _NATIVE_RUNTIME_INHERITANCE_FLAGS | _NATIVE_IMAGE_INHERITED_FLAG
)
_NATIVE_TESTNET_SUBMISSION_MINER_DIRECTORY_MASK = 0x001200A0
_NATIVE_TESTNET_SUBMISSION_MINER_COOKIE_MASK = 0x00120089
_NATIVE_TESTNET_CHAIN_DIRECTORY = PureWindowsPath(
    r"E:\VAQYRON-SecureRuntime\testnet-data-node1\vaqyron-testnet"
)
_NATIVE_TESTNET_WALLET_DIRECTORY = (
    _NATIVE_TESTNET_CHAIN_DIRECTORY / "wallets"
)
_NATIVE_TESTNET_WALLET_NAME = "vqrn-testnet-mining-01"
INDEPENDENT_MINER_RPC_USERNAME = "vaqyron-independent-miner"


def _valid_independent_miner_password(password: str) -> bool:
    if (
        type(password) is not str
        or not 16 <= len(password) <= 128
        or any(ord(character) < 33 or ord(character) > 126 for character in password)
        or ":" in password
        or "\\" in password
    ):
        return False
    try:
        if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", password):
            padded = password + ("=" * ((-len(password)) % 4))
            decoded = base64.b64decode(padded, validate=True)
            return 16 <= len(decoded) <= 64
        if re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", password):
            padded = password.replace("-", "+").replace("_", "/")
            padded += "=" * ((-len(padded)) % 4)
            decoded = base64.b64decode(padded, validate=True)
            return 16 <= len(decoded) <= 64
    except (ValueError, base64.binascii.Error):
        return False
    return False
_NATIVE_CORE_SHUTDOWN_CHAIN_DIRECTORY = PureWindowsPath(
    r"E:\VAQYRON-SecureRuntime\testnet-data\vaqyron-testnet"
)
_NATIVE_TESTNET_BACKUP_DIRECTORY = PureWindowsPath(
    r"E:\VAQYRON-SecureBackup\testnet-mining-wallet"
)
_NATIVE_TESTNET_BACKUP_NAME_RE = re.compile(
    r"^vqrn-testnet-mining-01-\d{8}T\d{12}Z\.dat$",
    re.IGNORECASE,
)
_NATIVE_WALLET_BACKUP_FULL_CONTROL = 0x001F01FF
_NATIVE_WALLET_BACKUP_INHERITANCE_FLAGS = 0x03
_NATIVE_WALLET_BACKUP_INHERITED_FLAG = 0x10
_UNTRUSTED_WRITE_MASK = (
    0x10000000 | 0x40000000 | 0x00010000 | 0x00040000 | 0x00080000
    | 0x00000002 | 0x00000004 | 0x00000010 | 0x00000040 | 0x00000100
)


class _HandleAclPolicy(Enum):
    STRICT = "strict"
    INDEPENDENT_NATIVE_DIRECTORY = "independent-native-directory"
    INDEPENDENT_NATIVE_IMAGE_FILE = "independent-native-image-file"
    INDEPENDENT_CORE_BIN_DIRECTORY = "independent-core-bin-directory"
    INDEPENDENT_CORE_EXECUTABLE_FILE = "independent-core-executable-file"
    HYBRID_PROGRAM_FILES_DIRECTORY = "hybrid-program-files-directory"
    HYBRID_RUNTIME_ROOT_DIRECTORY = "hybrid-runtime-root-directory"
    HYBRID_CORE_BIN_DIRECTORY = "hybrid-core-bin-directory"
    HYBRID_CORE_EXECUTABLE_FILE = "hybrid-core-executable-file"
    HYBRID_PYTHON_DIRECTORY = "hybrid-python-directory"
    HYBRID_PYTHON_DEPENDENCY_FILE = "hybrid-python-dependency-file"
    HYBRID_MINER_BIN_DIRECTORY = "hybrid-miner-bin-directory"
    HYBRID_MINER_NATIVE_IMAGE_FILE = "hybrid-miner-native-image-file"
    INDEPENDENT_RPC_DIRECTORY = "independent-rpc-directory"
    INDEPENDENT_RPC_COOKIE_FILE = "independent-rpc-cookie-file"
    NATIVE_VOLUME_ROOT = "native-volume-root"
    NATIVE_RUNTIME_INTERMEDIATE = "native-runtime-intermediate"
    NATIVE_CORE_BIN_DIRECTORY = "native-core-bin-directory"
    NATIVE_CORE_EXECUTABLE_FILE = "native-core-executable-file"
    NATIVE_TESTNET_INHERITED_DIRECTORY = "native-testnet-inherited-directory"
    NATIVE_TESTNET_SUBMISSION_BASE_DATADIR = (
        "native-testnet-submission-base-datadir"
    )
    NATIVE_TESTNET_SUBMISSION_CHAIN_DIRECTORY = (
        "native-testnet-submission-chain-directory"
    )
    NATIVE_TESTNET_SUBMISSION_COOKIE_FILE = (
        "native-testnet-submission-cookie-file"
    )
    NATIVE_WALLET_PREPARATION_BASE_DATADIR = (
        "native-wallet-preparation-base-datadir"
    )
    NATIVE_PACKAGE_DIRECTORY = "native-package-directory"
    NATIVE_IMAGE_FILE = "native-image-file"
    NATIVE_WORKER_IMAGE_FILE = "native-worker-image-file"
    NATIVE_RUNTIME_INPUT_FILE = "native-runtime-input-file"
    NATIVE_OWNER_AUTH_DIRECTORY = "native-owner-auth-directory"
    NATIVE_OWNER_AUTH_FILE = "native-owner-auth-file"
    NATIVE_WALLET_BACKUP_PARENT = "native-wallet-backup-parent"
    NATIVE_WALLET_BACKUP_DIRECTORY = "native-wallet-backup-directory"
    NATIVE_WALLET_BACKUP_FILE = "native-wallet-backup-file"


@dataclass(frozen=True)
class _WindowsAclAce:
    ace_type: int
    flags: int
    mask: int
    sid: str


class WindowsIdentityError(RuntimeError):
    """Sanitized failure to establish the expected local Core identity."""


def _raise_native_identity_api_error(
    message: str,
    native_api: str,
    error_code: int,
) -> None:
    error = WindowsIdentityError(message)
    if type(native_api) is str and re.fullmatch(
        r"[A-Za-z_][A-Za-z0-9_]*W?",
        native_api,
    ):
        error.native_api = native_api
    if type(error_code) is int and 0 <= error_code <= 0xFFFFFFFF:
        error.native_error_code = error_code
    raise error


@dataclass(frozen=True)
class CoreIdentityExpectation:
    executable: Path = field(repr=False)
    executable_sha256: str = field(repr=False)
    datadir: Path = field(repr=False)
    core_owner_sid: str = field(repr=False)
    miner_cookie_reader_sid: str = field(repr=False)
    rpc_port: int
    executable_size: int | None = field(default=None, repr=False)
    profile: CoreRpcProfile = CoreRpcProfile.READ_ONLY_NO_WALLET
    wallet_name: str | None = None
    peer_config: ApprovedTestnetPeerConfig | None = field(default=None, repr=False)
    local_peer_config: LocalTwoNodeTestnetPeerConfig | None = field(
        default=None, repr=False
    )
    wallet_directory: Path | None = field(default=None, repr=False)
    cookie_path: Path | None = field(default=None, repr=False)
    independent_route: bool = field(default=False, repr=False)
    rpc_credential_path: Path | None = field(default=None, repr=False)
    runtime_profile: str = field(default=STANDARD_RUNTIME_PROFILE, repr=False)

    def __post_init__(self) -> None:
        if type(self.independent_route) is not bool:
            raise ValueError("independent route selection must be explicit")
        if self.runtime_profile not in (
            STANDARD_RUNTIME_PROFILE,
            C2_NODE1_RUNTIME_PROFILE,
        ):
            raise ValueError("independent runtime profile is unsupported")
        if not self.independent_route and self.runtime_profile != STANDARD_RUNTIME_PROFILE:
            raise ValueError("compatibility profile is valid only for the independent route")
        if self.rpc_credential_path is not None:
            credential_path = Path(str(self.rpc_credential_path))
            if (
                not credential_path.is_absolute()
                or _is_device_or_network_path(str(credential_path))
                or ".." in credential_path.parts
            ):
                raise ValueError("independent RPC credential path is invalid")
            object.__setattr__(self, "rpc_credential_path", credential_path)
        if self.independent_route and self.rpc_credential_path is None:
            raise ValueError("independent route requires a dedicated RPC credential path")
        for name, value in (("executable", self.executable), ("datadir", self.datadir)):
            if not isinstance(value, (str, Path, PureWindowsPath)):
                raise ValueError(f"{name} must be an absolute local path")
            path = Path(str(value))
            if (
                not path.is_absolute()
                or _is_device_or_network_path(str(path))
                or ".." in path.parts
            ):
                raise ValueError(f"{name} must be an absolute local path")
            object.__setattr__(self, name, path)
        for name in ("wallet_directory", "cookie_path"):
            value = getattr(self, name)
            if value is None:
                continue
            if not isinstance(value, (str, Path, PureWindowsPath)):
                raise ValueError(f"{name.replace('_', ' ')} must be an absolute local path")
            path = Path(str(value))
            if (
                not path.is_absolute()
                or _is_device_or_network_path(str(path))
                or ".." in path.parts
            ):
                raise ValueError(f"{name.replace('_', ' ')} must be an absolute local path")
            object.__setattr__(self, name, path)
        if not isinstance(self.executable_sha256, str) or not _SHA256_RE.fullmatch(
            self.executable_sha256
        ):
            raise ValueError("an expected Core executable SHA-256 is required")
        for name, value in (
            ("Core owner SID", self.core_owner_sid),
            ("Miner cookie-reader SID", self.miner_cookie_reader_sid),
        ):
            if not isinstance(value, str) or not _SID_RE.fullmatch(value):
                raise ValueError(f"an expected {name} is required")
        if self.core_owner_sid.casefold() == self.miner_cookie_reader_sid.casefold():
            raise ValueError("Core and Miner SIDs must be distinct")
        if self.independent_route:
            protected_root = _normalized_windows_path(C2_RUNTIME_ROOT)
            executable_path = _normalized_windows_path(str(self.executable))
            datadir_path = _normalized_windows_path(str(self.datadir))
            c2_executable = _normalized_windows_path(
                str(PureWindowsPath(C2_RUNTIME_ROOT) / "core-bin" / "bitcoind.exe")
            )
            c2_datadir = _normalized_windows_path(
                str(PureWindowsPath(C2_RUNTIME_ROOT) / "testnet-data-node1")
            )
            if self.runtime_profile == C2_NODE1_RUNTIME_PROFILE:
                if (
                    executable_path != c2_executable
                    or datadir_path != c2_datadir
                    or self.executable_sha256.casefold()
                    != _NATIVE_RUNTIME_CORE_SHA256
                    or self.core_owner_sid.casefold() != C2_CORE_OWNER_SID.casefold()
                    or self.miner_cookie_reader_sid.casefold()
                    != C2_MINER_READER_SID.casefold()
                    or self.rpc_port != LOCAL_TESTNET_NODE1_RPC_PORT
                    or self.profile is not CoreRpcProfile.TESTNET_SUBMISSION
                    or self.rpc_credential_path is None
                    or _normalized_windows_path(str(self.rpc_credential_path))
                    != _normalized_windows_path(
                        str(PureWindowsPath(c2_datadir) / "miner-rpc.credentials")
                    )
                    or type(self.executable_size) is not int
                    or self.executable_size != INDEPENDENT_CORE_EXECUTABLE_SIZE
                ):
                    raise ValueError("C2 Core identity does not match the pinned Node 1 profile")
            elif (
                executable_path == c2_executable
                or executable_path.startswith(protected_root + "\\")
                or datadir_path.startswith(protected_root + "\\")
                or any(
                    sid.casefold() in {
                        C2_CORE_OWNER_SID.casefold(),
                        C2_MINER_READER_SID.casefold(),
                    }
                    for sid in (self.core_owner_sid, self.miner_cookie_reader_sid)
                )
            ):
                raise ValueError(
                    "protected runtime reuse requires explicit C2 selection"
                )
        if any(
            sid.casefold() in {_SYSTEM_SID.casefold(), _ADMINISTRATORS_SID.casefold()}
            for sid in (self.core_owner_sid, self.miner_cookie_reader_sid)
        ):
            raise ValueError("Core and Miner identities must be dedicated user SIDs")
        if type(self.rpc_port) is not int or not 1 <= self.rpc_port <= 65535:
            raise ValueError("an explicit RPC port is required")
        if type(self.profile) is not CoreRpcProfile:
            raise ValueError("an explicit Core RPC profile is required")
        if _is_wallet_preparation_profile(self.profile):
            if (
                _normalized_windows_path(str(self.executable))
                != _normalized_windows_path(str(_NATIVE_RUNTIME_CORE_EXECUTABLE))
                or self.executable_sha256.casefold()
                != _NATIVE_RUNTIME_CORE_SHA256
            ):
                raise ValueError("wallet preparation requires the pinned protected Core")
            if (
                self.core_owner_sid.casefold()
                != _NATIVE_RUNTIME_CORE_OWNER_SID.casefold()
                or self.miner_cookie_reader_sid.casefold()
                != _NATIVE_RUNTIME_MINER_READER_SID.casefold()
            ):
                raise ValueError("wallet preparation requires the pinned Windows identities")
            if not _valid_wallet_name(self.wallet_name):
                raise ValueError("wallet preparation requires one exact wallet")
            if self.wallet_directory is None or self.cookie_path is None:
                raise ValueError("wallet preparation requires exact wallet and cookie paths")
            if (
                not _is_beneath(self.wallet_directory, self.datadir)
                or _normalized_windows_path(str(self.wallet_directory))
                == _normalized_windows_path(str(self.datadir))
                or not _is_beneath(self.cookie_path, self.datadir)
                or _normalized_windows_path(str(self.cookie_path))
                == _normalized_windows_path(str(self.datadir))
            ):
                raise ValueError("wallet preparation paths must be beneath the protected datadir")
            if self.profile is CoreRpcProfile.TESTNET_WALLET_PREPARATION:
                if self.peer_config is not None or self.local_peer_config is not None:
                    raise ValueError(
                        "wallet preparation requires one exact wallet and no peers"
                    )
            elif (
                self.wallet_name != _NATIVE_TESTNET_WALLET_NAME
                or self.rpc_port != LOCAL_TESTNET_NODE1_RPC_PORT
                or self.peer_config is not None
                or type(self.local_peer_config) is not LocalTwoNodeTestnetPeerConfig
                or self.local_peer_config.network != CHAIN_TYPE
                or _normalized_windows_path(str(self.datadir))
                != _normalized_windows_path(
                    str(_NATIVE_TESTNET_CHAIN_DIRECTORY.parent)
                )
                or _normalized_windows_path(str(self.wallet_directory))
                != _normalized_windows_path(
                    str(_NATIVE_TESTNET_WALLET_DIRECTORY)
                )
                or _normalized_windows_path(str(self.cookie_path))
                != _normalized_windows_path(
                    str(_NATIVE_TESTNET_CHAIN_DIRECTORY / ".cookie")
                )
            ):
                raise ValueError(
                    "local wallet preparation requires the pinned Node 1 datadir, wallet, and Node 2 peer"
                )
        elif self.wallet_directory is not None or self.cookie_path is not None:
            raise ValueError("wallet and cookie paths are valid only for wallet preparation")
        elif self.profile is CoreRpcProfile.READ_ONLY_NO_WALLET:
            if (
                self.wallet_name is not None
                or self.peer_config is not None
                or self.local_peer_config is not None
            ):
                raise ValueError("no-wallet Core profile cannot select a wallet or peers")
        elif self.profile is CoreRpcProfile.READ_ONLY_EXISTING_WALLET:
            if (
                not _valid_wallet_name(self.wallet_name)
                or self.peer_config is not None
                or self.local_peer_config is not None
            ):
                raise ValueError(
                    "existing-wallet read-only profile requires one exact wallet and no peers"
                )
        elif self.profile is CoreRpcProfile.LOCAL_TWO_NODE_VERIFIER:
            if (
                self.wallet_name is not None
                or self.peer_config is not None
                or self.local_peer_config is not None
                or self.rpc_port in {
                    LOCAL_TESTNET_NODE1_RPC_PORT,
                    TESTNET_P2P_PORT,
                    LOCAL_TESTNET_NODE2_P2P_PORT,
                }
            ):
                raise ValueError(
                    "local Node 2 verifier requires a separate RPC port and no wallet"
                )
        elif self.profile is CoreRpcProfile.LOCAL_TWO_NODE_TESTNET:
            if (
                not _valid_wallet_name(self.wallet_name)
                or self.rpc_port != LOCAL_TESTNET_NODE1_RPC_PORT
                or self.peer_config is not None
                or type(self.local_peer_config) is not LocalTwoNodeTestnetPeerConfig
                or self.local_peer_config.network != CHAIN_TYPE
            ):
                raise ValueError(
                    "local TESTNET submission requires its fixed RPC endpoint, Node 2 peer, and wallet"
                )
        else:
            if (
                not _valid_wallet_name(self.wallet_name)
                or self.local_peer_config is not None
            ):
                raise ValueError("submission profile requires an exact wallet name")
            if (
                type(self.peer_config) is not ApprovedTestnetPeerConfig
                or self.peer_config.network != CHAIN_TYPE
            ):
                raise ValueError("submission profile requires approved TESTNET peers")


@dataclass(frozen=True)
class ProcessIdentity:
    pid: int
    creation_time: int
    executable: str = field(repr=False)
    executable_sha256: str = field(repr=False)
    owner_sid: str = field(repr=False)
    command_line: tuple[str, ...] = field(repr=False)
    executable_size: int = field(default=0, repr=False)


class SecureCookieLease(Protocol):
    def read(self) -> str: ...

    def close(self) -> None: ...


class WindowsIdentityAdapter(Protocol):
    def open_cookie(
        self,
        cookie_path: Path,
        datadir: Path,
        core_owner_sid: str,
        miner_cookie_reader_sid: str,
        *,
        profile: CoreRpcProfile | None = None,
    ) -> SecureCookieLease: ...

    def open_rpc_credentials(
        self,
        credential_path: Path,
        datadir: Path,
        core_owner_sid: str,
        miner_cookie_reader_sid: str,
    ) -> SecureCookieLease: ...

    def listener_pid(self, connection: socket.socket, port: int) -> int: ...

    def inspect_process(
        self, pid: int, core_owner_sid: str, miner_cookie_reader_sid: str
    ) -> ProcessIdentity: ...

    def process_is_alive(self, pid: int, creation_time: int) -> bool: ...

    def current_process_sid(self) -> str: ...

    def is_elevated_administrator(self) -> bool: ...

    def verify_wallet_backup_directory(
        self,
        path: Path,
        core_owner_sid: str,
        miner_cookie_reader_sid: str,
    ) -> None: ...

    def verify_wallet_backup_file(
        self,
        path: Path,
        backup_directory: Path,
        core_owner_sid: str,
        miner_cookie_reader_sid: str,
    ) -> tuple[int, str]: ...

@dataclass(frozen=True)
class ListenerIdentity:
    pid: int
    creation_time: int
    executable_sha256: str = field(repr=False)


@dataclass(frozen=True)
class CoreShutdownExpectation:
    executable: Path = field(
        default_factory=lambda: Path(str(_NATIVE_RUNTIME_CORE_EXECUTABLE)),
        repr=False,
    )
    executable_sha256: str = field(
        default=_NATIVE_RUNTIME_CORE_SHA256,
        repr=False,
    )
    executable_size: int = field(
        default=INDEPENDENT_CORE_EXECUTABLE_SIZE,
        repr=False,
    )
    datadir: Path = field(
        default_factory=lambda: Path(
            str(_NATIVE_CORE_SHUTDOWN_CHAIN_DIRECTORY.parent)
        ),
        repr=False,
    )
    core_owner_sid: str = field(
        default=_NATIVE_RUNTIME_CORE_OWNER_SID,
        repr=False,
    )
    miner_cookie_reader_sid: str = field(
        default=_NATIVE_RUNTIME_MINER_READER_SID,
        repr=False,
    )
    cookie_path: Path = field(
        default_factory=lambda: Path(
            str(_NATIVE_CORE_SHUTDOWN_CHAIN_DIRECTORY / ".cookie")
        ),
        repr=False,
    )
    rpc_host: str = "127.0.0.1"
    rpc_port: int = 39732
    chain: str = CHAIN_TYPE
    profile_id: str = CORE_SHUTDOWN_PROFILE_ID
    target_pid: int = 0
    target_creation_time: int = 0
    identity_record_id: str = field(default="", repr=False)
    identity_generation: int = 0
    identity_boot_id: str = field(default="", repr=False)
    owner_rpc_auth_sha256: str = field(default="", repr=False)
    command_line_sha256: str = field(default="", repr=False)

    def __post_init__(self) -> None:
        if self.profile_id == CORE_SHUTDOWN_PROFILE_ID:
            expected_chain_directory = _NATIVE_CORE_SHUTDOWN_CHAIN_DIRECTORY
        elif self.profile_id in (
            LOCAL_TWO_NODE_CORE_SHUTDOWN_PROFILE_ID,
            LOCAL_TWO_NODE_WALLET_PREPARATION_CORE_SHUTDOWN_PROFILE_ID,
            C2_NODE1_CORE_SHUTDOWN_PROFILE_ID,
        ):
            expected_chain_directory = _NATIVE_TESTNET_CHAIN_DIRECTORY
        else:
            raise ValueError("Core shutdown profile is not pinned")
        expected_paths = (
            (
                "Core executable",
                self.executable,
                _NATIVE_RUNTIME_CORE_EXECUTABLE,
            ),
            (
                "Core datadir",
                self.datadir,
                expected_chain_directory.parent,
            ),
            (
                "Core cookie",
                self.cookie_path,
                expected_chain_directory / ".cookie",
            ),
        )
        for label, value, expected in expected_paths:
            if not isinstance(value, (str, Path, PureWindowsPath)):
                raise ValueError(f"{label} path is invalid")
            path = PureWindowsPath(str(value))
            if (
                not path.is_absolute()
                or _is_device_or_network_path(str(path))
                or ".." in path.parts
                or _normalized_windows_path(str(path))
                != _normalized_windows_path(str(expected))
            ):
                raise ValueError(f"{label} path is not pinned")
        if (
            not isinstance(self.executable_sha256, str)
            or self.executable_sha256.casefold()
            != _NATIVE_RUNTIME_CORE_SHA256.casefold()
            or type(self.executable_size) is not int
            or self.executable_size != INDEPENDENT_CORE_EXECUTABLE_SIZE
        ):
            raise ValueError("Core executable hash is not pinned")
        if (
            not isinstance(self.core_owner_sid, str)
            or not isinstance(self.miner_cookie_reader_sid, str)
            or self.core_owner_sid.casefold()
            != _NATIVE_RUNTIME_CORE_OWNER_SID.casefold()
            or self.miner_cookie_reader_sid.casefold()
            != _NATIVE_RUNTIME_MINER_READER_SID.casefold()
        ):
            raise ValueError("Core shutdown identities are not pinned")
        if (
            not isinstance(self.rpc_host, str)
            or self.rpc_host != "127.0.0.1"
            or type(self.rpc_port) is not int
            or self.rpc_port != 39732
        ):
            raise ValueError("Core shutdown endpoint is not pinned")
        if not isinstance(self.chain, str) or self.chain != CHAIN_TYPE:
            raise ValueError("Core shutdown chain is not pinned")
        if (
            type(self.target_pid) is not int
            or not 0 < self.target_pid <= 0xFFFFFFFF
            or type(self.target_creation_time) is not int
            or self.target_creation_time <= 0
            or type(self.identity_generation) is not int
            or not 0 < self.identity_generation <= 0x7FFFFFFFFFFFFFFF
            or not isinstance(self.identity_record_id, str)
            or not _SHA256_RE.fullmatch(self.identity_record_id)
            or not isinstance(self.identity_boot_id, str)
            or not _SHA256_RE.fullmatch(self.identity_boot_id)
            or not isinstance(self.owner_rpc_auth_sha256, str)
            or not _SHA256_RE.fullmatch(self.owner_rpc_auth_sha256)
            or not isinstance(self.command_line_sha256, str)
            or not _SHA256_RE.fullmatch(self.command_line_sha256)
        ):
            raise ValueError("verified Core shutdown identity record is required")


class WindowsRpcIdentityVerifier:
    """Attest the accepted loopback socket before the cookie is read or sent."""

    def __init__(
        self,
        expectation: CoreIdentityExpectation,
        cookie_path: str | Path,
        *,
        adapter: WindowsIdentityAdapter | None = None,
        c2_lifecycle_verifier: CoreShutdownIdentityVerifier | None = None,
    ):
        if type(expectation) is not CoreIdentityExpectation:
            raise TypeError("expectation must be a CoreIdentityExpectation")
        cookie = Path(cookie_path)
        if not cookie.is_absolute() or _is_device_or_network_path(str(cookie)):
            raise ValueError("cookie path must be absolute and local")
        if not _is_beneath(cookie, expectation.datadir):
            raise ValueError("cookie path must be inside the explicitly configured datadir")
        if (
            _is_wallet_preparation_profile(expectation.profile)
            and cookie != expectation.cookie_path
        ):
            raise ValueError("wallet-preparation cookie path does not match its pin")
        if expectation.runtime_profile == C2_NODE1_RUNTIME_PROFILE:
            if type(c2_lifecycle_verifier) is not CoreShutdownIdentityVerifier:
                raise WindowsIdentityError(
                    "C2 signed Core lifecycle verification is required"
                )
            lifecycle_expectation = c2_lifecycle_verifier.expectation
            if (
                lifecycle_expectation.profile_id
                != C2_NODE1_CORE_SHUTDOWN_PROFILE_ID
                or expectation.independent_route is not True
                or expectation.profile is not CoreRpcProfile.TESTNET_SUBMISSION
                or _normalized_windows_path(str(lifecycle_expectation.executable))
                != _normalized_windows_path(str(expectation.executable))
                or lifecycle_expectation.executable_sha256.casefold()
                != expectation.executable_sha256.casefold()
                or lifecycle_expectation.executable_size != expectation.executable_size
                or _normalized_windows_path(str(lifecycle_expectation.datadir))
                != _normalized_windows_path(str(expectation.datadir))
                or _normalized_windows_path(str(lifecycle_expectation.cookie_path))
                != _normalized_windows_path(str(cookie))
                or lifecycle_expectation.core_owner_sid.casefold()
                != expectation.core_owner_sid.casefold()
                or lifecycle_expectation.miner_cookie_reader_sid.casefold()
                != expectation.miner_cookie_reader_sid.casefold()
                or lifecycle_expectation.rpc_host != "127.0.0.1"
                or lifecycle_expectation.rpc_port != expectation.rpc_port
                or lifecycle_expectation.chain != CHAIN_TYPE
            ):
                raise WindowsIdentityError(
                    "C2 signed lifecycle identity does not match the RPC profile"
                )
            c2_lifecycle_verifier.assert_current_record()
        elif c2_lifecycle_verifier is not None:
            raise WindowsIdentityError(
                "C2 lifecycle verification cannot be used by another profile"
            )
        if adapter is None:
            if os.name != "nt":
                raise WindowsIdentityError("Windows RPC identity checks require Windows")
            adapter = NativeWindowsIdentityAdapter()
        self._expectation = expectation
        self._cookie_path = cookie
        self._backup_directory = (
            Path(str(_NATIVE_TESTNET_BACKUP_DIRECTORY))
            if _is_wallet_preparation_profile(expectation.profile)
            else None
        )
        self._adapter = adapter
        self._c2_lifecycle_verifier = c2_lifecycle_verifier
        self._accepted_process: tuple[int, int] | None = None
        self._process_lock = threading.Lock()

    @property
    def profile(self) -> CoreRpcProfile:
        return self._expectation.profile

    @property
    def wallet_name(self) -> str | None:
        return self._expectation.wallet_name

    @property
    def miner_cookie_reader_sid(self) -> str:
        return self._expectation.miner_cookie_reader_sid

    @property
    def core_owner_sid(self) -> str:
        return self._expectation.core_owner_sid

    @property
    def datadir(self) -> Path:
        return self._expectation.datadir

    @property
    def rpc_port(self) -> int:
        return self._expectation.rpc_port

    @property
    def wallet_directory(self) -> Path | None:
        return self._expectation.wallet_directory

    @property
    def cookie_path(self) -> Path:
        return self._cookie_path

    @property
    def backup_directory(self) -> Path | None:
        return self._backup_directory

    def verify_wallet_backup_directory(self, path: str | Path) -> None:
        if not _is_wallet_preparation_profile(self.profile):
            raise WindowsIdentityError(
                "wallet backup verification requires the wallet-preparation profile"
            )
        requested = Path(path)
        if (
            self._backup_directory is None
            or not requested.is_absolute()
            or _is_device_or_network_path(str(requested))
            or ".." in requested.parts
            or _normalized_windows_path(str(requested))
            != _normalized_windows_path(str(self._backup_directory))
        ):
            raise WindowsIdentityError(
                "wallet backup directory does not match the approved path"
            )
        verifier = getattr(self._adapter, "verify_wallet_backup_directory", None)
        if not callable(verifier):
            raise WindowsIdentityError(
                "wallet backup directory ACL verification is unavailable"
            )
        verifier(
            self._backup_directory,
            self._expectation.core_owner_sid,
            self._expectation.miner_cookie_reader_sid,
        )

    def verify_wallet_backup_file(self, path: str | Path) -> tuple[int, str]:
        if not _is_wallet_preparation_profile(self.profile):
            raise WindowsIdentityError(
                "wallet backup verification requires the wallet-preparation profile"
            )
        requested = Path(path)
        if (
            self._backup_directory is None
            or not requested.is_absolute()
            or _is_device_or_network_path(str(requested))
            or ".." in requested.parts
            or _normalized_windows_path(str(requested.parent))
            != _normalized_windows_path(str(self._backup_directory))
            or not _NATIVE_TESTNET_BACKUP_NAME_RE.fullmatch(requested.name)
        ):
            raise WindowsIdentityError(
                "wallet backup file does not match the approved path"
            )
        verifier = getattr(self._adapter, "verify_wallet_backup_file", None)
        if not callable(verifier):
            raise WindowsIdentityError(
                "wallet backup file ACL verification is unavailable"
            )
        return verifier(
            requested,
            self._backup_directory,
            self._expectation.core_owner_sid,
            self._expectation.miner_cookie_reader_sid,
        )

    @contextmanager
    def open_rpc_credentials(self) -> Iterator[SecureCookieLease]:
        if not getattr(self._expectation, "independent_route", False):
            raise WindowsIdentityError(
                "dedicated RPC credentials are valid only for the independent route"
            )
        current_sid = self._adapter.current_process_sid()
        if (
            not isinstance(current_sid, str)
            or current_sid.casefold()
            != self._expectation.miner_cookie_reader_sid.casefold()
        ):
            raise WindowsIdentityError("Miner process SID does not match the RPC credential reader")
        credential_path = getattr(self._expectation, "rpc_credential_path", None)
        if not isinstance(credential_path, Path):
            raise WindowsIdentityError("independent RPC credential path is missing")
        if isinstance(self._adapter, NativeWindowsIdentityAdapter):
            lease = self._adapter.open_rpc_credentials(
                credential_path,
                self._expectation.datadir,
                self._expectation.core_owner_sid,
                self._expectation.miner_cookie_reader_sid,
            )
        elif callable(getattr(self._adapter, "open_rpc_credentials", None)):
            lease = self._adapter.open_rpc_credentials(
                credential_path,
                self._expectation.datadir,
                self._expectation.core_owner_sid,
                self._expectation.miner_cookie_reader_sid,
            )
        else:
            raise WindowsIdentityError("RPC credential lease is unavailable")
        try:
            yield lease
        finally:
            lease.close()

    @contextmanager
    def open_cookie(self) -> Iterator[SecureCookieLease]:
        current_sid = self._adapter.current_process_sid()
        expected_reader_sid = (
            self._expectation.core_owner_sid
            if _is_wallet_preparation_profile(self.profile)
            else self._expectation.miner_cookie_reader_sid
        )
        if (
            not isinstance(current_sid, str)
            or not _SID_RE.fullmatch(current_sid)
            or current_sid.casefold() != expected_reader_sid.casefold()
        ):
            if _is_wallet_preparation_profile(self.profile):
                raise WindowsIdentityError("CoreOwner process SID does not match the profile")
            raise WindowsIdentityError("Miner process SID does not match the cookie reader")
        if (
            _is_wallet_preparation_profile(self.profile)
            and isinstance(self._adapter, NativeWindowsIdentityAdapter)
        ):
            wallet_directory = self._expectation.wallet_directory
            if wallet_directory is None:
                raise WindowsIdentityError(
                    "wallet-preparation directory identity is not configured"
                )
            lease = self._adapter.open_wallet_preparation_cookie(
                self._cookie_path,
                self._expectation.datadir,
                self._expectation.core_owner_sid,
                self._expectation.miner_cookie_reader_sid,
                wallet_directory,
                profile=self.profile,
            )
        else:
            if isinstance(self._adapter, NativeWindowsIdentityAdapter):
                lease = self._adapter.open_cookie(
                    self._cookie_path,
                    self._expectation.datadir,
                    self._expectation.core_owner_sid,
                    self._expectation.miner_cookie_reader_sid,
                    profile=self.profile,
                )
            else:
                lease = self._adapter.open_cookie(
                    self._cookie_path,
                    self._expectation.datadir,
                    self._expectation.core_owner_sid,
                    self._expectation.miner_cookie_reader_sid,
                )
        try:
            yield lease
        finally:
            lease.close()

    @contextmanager
    def attest_connection(
        self, connection: socket.socket, *, host: str, port: int
    ) -> Iterator[ListenerIdentity]:
        if host != "127.0.0.1" or port != self._expectation.rpc_port:
            raise WindowsIdentityError("RPC endpoint does not match the trusted TESTNET endpoint")
        try:
            peer = connection.getpeername()
            local = connection.getsockname()
            peer_ip = ipaddress.ip_address(peer[0])
            local_ip = ipaddress.ip_address(local[0])
        except (AttributeError, OSError, TypeError, ValueError, IndexError) as exc:
            raise WindowsIdentityError("connected RPC endpoint could not be verified") from exc
        if (
            not peer_ip.is_loopback
            or not local_ip.is_loopback
            or str(peer_ip) != "127.0.0.1"
            or peer[1] != port
        ):
            raise WindowsIdentityError("connected RPC socket is not the configured IPv4 loopback")

        pid = self._adapter.listener_pid(connection, port)
        if type(pid) is not int or pid <= 0:
            raise WindowsIdentityError("RPC listener process could not be identified")
        process = self._adapter.inspect_process(
            pid,
            self._expectation.core_owner_sid,
            self._expectation.miner_cookie_reader_sid,
        )
        self._validate_process(process)
        if self._c2_lifecycle_verifier is not None:
            self._c2_lifecycle_verifier.validate_listener_process(process)
        if process.pid != pid:
            raise WindowsIdentityError(
                "RPC listener process identity does not match the socket owner"
            )
        process_key = (pid, process.creation_time)
        if self._accepted_process is not None and process_key != self._accepted_process:
            raise WindowsIdentityError("RPC listener process identity changed")
        with self._process_lock:
            if self._accepted_process is not None and process_key != self._accepted_process:
                raise WindowsIdentityError("RPC listener process identity changed")
            self._accepted_process = process_key
        if not self._adapter.process_is_alive(pid, process.creation_time):
            raise WindowsIdentityError("RPC listener process is no longer available")
        try:
            yield ListenerIdentity(pid, process.creation_time, process.executable_sha256)
        finally:
            if not self._adapter.process_is_alive(pid, process.creation_time):
                raise WindowsIdentityError("RPC listener process changed during the request")

    def _validate_process(self, process: ProcessIdentity) -> None:
        if (
            type(process) is not ProcessIdentity
            or type(process.pid) is not int
            or process.pid <= 0
            or type(process.creation_time) is not int
            or process.creation_time <= 0
            or not isinstance(process.executable, str)
            or not isinstance(process.executable_sha256, str)
            or not _SHA256_RE.fullmatch(process.executable_sha256)
            or not isinstance(process.owner_sid, str)
            or not _SID_RE.fullmatch(process.owner_sid)
        ):
            raise WindowsIdentityError("RPC listener process identity is malformed")
        expected = self._expectation
        if (
            process.executable_sha256.lower() != expected.executable_sha256.lower()
            or _normalized_windows_path(process.executable)
            != _normalized_windows_path(str(expected.executable))
            or process.owner_sid.casefold() != expected.core_owner_sid.casefold()
            or (
                expected.runtime_profile == C2_NODE1_RUNTIME_PROFILE
                and (
                    type(process.executable_size) is not int
                    or process.executable_size != expected.executable_size
                )
            )
        ):
            raise WindowsIdentityError("RPC listener is not the approved Core executable and owner")
        _validate_core_command_line(process.command_line, expected)


class CoreShutdownIdentityVerifier:
    """Attest the pinned Core process before one CoreOwner-only stop call."""

    def __init__(
        self,
        expectation: CoreShutdownExpectation,
        *,
        adapter: WindowsIdentityAdapter | None = None,
        expectation_loader: Callable[[], CoreShutdownExpectation] | None = None,
    ):
        self._expectation = expectation
        if type(self._expectation) is not CoreShutdownExpectation:
            raise TypeError("expectation must be a CoreShutdownExpectation")
        if not callable(expectation_loader):
            raise TypeError("expectation_loader must revalidate the signed identity record")
        if adapter is None:
            if os.name != "nt":
                raise WindowsIdentityError("Windows shutdown identity checks require Windows")
            adapter = NativeWindowsIdentityAdapter()
        self._adapter = adapter
        self._expectation_loader = expectation_loader

    @property
    def expectation(self) -> CoreShutdownExpectation:
        return self._expectation

    def attest_connection(self, connection: socket.socket) -> ListenerIdentity:
        self.assert_current_record()
        expected = self._expectation
        current_sid = self._adapter.current_process_sid()
        if (
            not isinstance(current_sid, str)
            or current_sid.casefold() != expected.core_owner_sid.casefold()
            or self._adapter.is_elevated_administrator() is not False
        ):
            raise WindowsIdentityError(
                "CoreOwner non-elevated process identity does not match"
            )
        try:
            peer = connection.getpeername()
            local = connection.getsockname()
            peer_ip = ipaddress.ip_address(peer[0])
            local_ip = ipaddress.ip_address(local[0])
        except (AttributeError, OSError, TypeError, ValueError, IndexError) as exc:
            raise WindowsIdentityError("connected RPC endpoint could not be verified") from exc
        if (
            str(peer_ip) != expected.rpc_host
            or peer[1] != expected.rpc_port
            or str(local_ip) != expected.rpc_host
        ):
            raise WindowsIdentityError("RPC socket does not match the pinned loopback endpoint")

        pid = self._adapter.listener_pid(connection, expected.rpc_port)
        if pid != expected.target_pid:
            raise WindowsIdentityError("RPC listener PID does not match the pinned Core")
        process = self._adapter.inspect_process(
            pid,
            expected.core_owner_sid,
            expected.miner_cookie_reader_sid,
        )
        self._validate_process(process)
        if not self._adapter.process_is_alive(pid, expected.target_creation_time):
            raise WindowsIdentityError("pinned Core process is no longer available")
        return ListenerIdentity(
            process.pid,
            process.creation_time,
            process.executable_sha256,
        )

    @contextmanager
    def verified_connection(
        self, connection: socket.socket
    ) -> Iterator[ListenerIdentity]:
        listener = self.attest_connection(connection)
        if not self._adapter.process_is_alive(
            listener.pid, listener.creation_time
        ):
            raise WindowsIdentityError("pinned Core process changed before shutdown")
        yield listener

    def original_process_is_alive(self) -> bool:
        return self._adapter.process_is_alive(
            self._expectation.target_pid,
            self._expectation.target_creation_time,
        )

    def assert_current_record(self) -> None:
        current = self._expectation_loader()
        if type(current) is not CoreShutdownExpectation or current != self._expectation:
            raise WindowsIdentityError("signed Core shutdown identity changed")

    def validate_listener_process(self, process: ProcessIdentity) -> None:
        self.assert_current_record()
        self._validate_process(process)

    def revalidate_connection(
        self, connection: socket.socket, expected_listener: ListenerIdentity
    ) -> None:
        if type(expected_listener) is not ListenerIdentity:
            raise TypeError("expected_listener must be a ListenerIdentity")
        current = self.attest_connection(connection)
        if current != expected_listener:
            raise WindowsIdentityError("Core process identity changed before stop")

    def _validate_process(self, process: ProcessIdentity) -> None:
        expected = self._expectation
        if (
            type(process) is not ProcessIdentity
            or type(process.pid) is not int
            or type(process.creation_time) is not int
            or not isinstance(process.executable, str)
            or not isinstance(process.executable_sha256, str)
            or not isinstance(process.owner_sid, str)
            or process.pid != expected.target_pid
            or process.creation_time != expected.target_creation_time
            or _normalized_windows_path(process.executable)
            != _normalized_windows_path(str(expected.executable))
            or process.executable_sha256.casefold()
            != expected.executable_sha256.casefold()
            or process.owner_sid.casefold() != expected.core_owner_sid.casefold()
            or (
                expected.profile_id == C2_NODE1_CORE_SHUTDOWN_PROFILE_ID
                and (
                    type(process.executable_size) is not int
                    or process.executable_size != expected.executable_size
                )
            )
        ):
            raise WindowsIdentityError("RPC listener is not the pinned Core process")
        _validate_core_shutdown_command_line(process.command_line, expected)


def _validate_core_shutdown_command_line(
    arguments: tuple[str, ...],
    expectation: CoreShutdownExpectation,
) -> None:
    if type(arguments) is not tuple or any(not isinstance(arg, str) for arg in arguments):
        raise WindowsIdentityError("Core shutdown process arguments are invalid")
    auth_arguments = tuple(
        argument for argument in arguments if argument.startswith("-rpcauth=")
    )
    if expectation.profile_id == C2_NODE1_CORE_SHUTDOWN_PROFILE_ID:
        owner_auth_arguments = tuple(
            argument for argument in auth_arguments
            if argument.startswith("-rpcauth=vaqyron-core-owner:")
        )
        if len(owner_auth_arguments) != 1:
            raise WindowsIdentityError(
                "C2 CoreOwner RPC authentication profile changed"
            )
        owner_auth_argument = owner_auth_arguments[0]
        try:
            auth_hash = hashlib.sha256(
                owner_auth_argument.encode("ascii")
            ).hexdigest()
            expected_arguments = c2_node1_arguments_from_observed(arguments)
        except (UnicodeEncodeError, ShutdownIdentityRecordError):
            raise WindowsIdentityError(
                "C2 Core shutdown process arguments are invalid"
            ) from None
    else:
        owner_auth_argument = auth_arguments[0] if len(auth_arguments) == 1 else ""
        try:
            auth_hash = (
                hashlib.sha256(owner_auth_argument.encode("ascii")).hexdigest()
                if owner_auth_argument
                else ""
            )
        except UnicodeEncodeError:
            auth_hash = ""
        try:
            expected_arguments = approved_profile_arguments(
                owner_auth_argument,
                profile_id=expectation.profile_id,
            )
        except ShutdownIdentityRecordError:
            raise WindowsIdentityError("Core shutdown process arguments are invalid") from None
    if auth_hash != expectation.owner_rpc_auth_sha256.casefold():
        raise WindowsIdentityError("CoreOwner RPC authentication profile changed")
    if (
        len(arguments) != len(expected_arguments)
        or _normalized_windows_path(arguments[0])
        != _normalized_windows_path(expected_arguments[0])
        or arguments[1:] != expected_arguments[1:]
    ):
        raise WindowsIdentityError("Core shutdown process arguments are invalid")
    try:
        command_hash = shutdown_command_line_sha256(arguments)
    except ShutdownIdentityRecordError:
        raise WindowsIdentityError("Core shutdown process arguments are invalid") from None
    if command_hash != expectation.command_line_sha256.casefold():
        raise WindowsIdentityError("Core shutdown process command line changed")



def _verify_local_owner_auth_config(
    config_path: Path, expectation: CoreIdentityExpectation
) -> None:
    directory = Path(r"E:\VAQYRON-SecureRuntime\node1-auth")
    match = re.fullmatch(
        r"owner-auth-([0-9a-f]{64})\.conf", config_path.name
    )
    if config_path.parent != directory or match is None:
        raise WindowsIdentityError("Owner auth config path is invalid")

    handles = []
    try:
        current = Path(directory.anchor)
        for index, component in enumerate(directory.parts):
            if index:
                current = current / component

            handle, final_path = _open_windows_file(
                current, directory=True, share_write=False
            )
            handles.append(handle)

            if _normalized_windows_path(final_path) != _normalized_windows_path(str(current)):
                raise WindowsIdentityError("Owner auth directory identity mismatch")

            if index == 0:
                _validate_native_volume_root_security(
                    handle, current, final_path,
                    expectation.miner_cookie_reader_sid,
                )
            elif current == directory:
                _validate_handle_security(
                    handle,
                    expectation.core_owner_sid,
                    expectation.miner_cookie_reader_sid,
                    directory=True,
                    core_owned=False,
                    policy=_HandleAclPolicy.NATIVE_OWNER_AUTH_DIRECTORY,
                )
            else:
                _validate_native_runtime_intermediate_directory_security(
                    handle, current, final_path,
                    expectation.miner_cookie_reader_sid,
                )

        handle, final_path = _open_windows_file(
            config_path, directory=False, share_write=False
        )
        handles.append(handle)

        if _normalized_windows_path(final_path) != _normalized_windows_path(str(config_path)):
            raise WindowsIdentityError("Owner auth file identity mismatch")

        _validate_handle_security(
            handle,
            expectation.core_owner_sid,
            expectation.miner_cookie_reader_sid,
            directory=False,
            core_owned=False,
            policy=_HandleAclPolicy.NATIVE_OWNER_AUTH_FILE,
        )

        before = _file_info(handle)
        if before["links"] != 1 or not 0 < before["size"] <= 1024:
            raise WindowsIdentityError("Owner auth file metadata is invalid")

        data = _read_windows_handle(handle, 1025)
        after = _file_info(handle)

        if (
            _file_identity(before) != _file_identity(after)
            or len(data) != before["size"]
            or hashlib.sha256(data).hexdigest() != match.group(1)
        ):
            raise WindowsIdentityError("Owner auth config integrity mismatch")

        try:
            lines = data.decode("ascii").splitlines()
            if len(lines) != 1 or not lines[0].startswith("rpcauth="):
                raise ValueError
            validate_owner_rpc_auth_argument("-" + lines[0])
        except (ValueError, ShutdownIdentityRecordError):
            raise WindowsIdentityError("Owner auth config content is invalid") from None

    finally:
        while handles:
            _close_windows_handle(handles.pop())


def _validate_core_command_line(
    arguments: tuple[str, ...], expectation: CoreIdentityExpectation
) -> None:
    if (
        type(arguments) is not tuple
        or not arguments
        or any(not isinstance(argument, str) for argument in arguments)
    ):
        raise WindowsIdentityError("Core process arguments could not be verified")
    if arguments[0] != str(expectation.executable):
        raise WindowsIdentityError("Core process command line names another executable")
    if expectation.profile is CoreRpcProfile.READ_ONLY_NO_WALLET:
        whitelist_methods = READ_ONLY_NO_WALLET_RPC_METHODS
    elif expectation.profile is CoreRpcProfile.LOCAL_TWO_NODE_VERIFIER:
        whitelist_methods = LOCAL_NODE_VERIFICATION_RPC_METHODS
    elif expectation.profile is CoreRpcProfile.READ_ONLY_EXISTING_WALLET:
        whitelist_methods = READ_ONLY_RPC_METHODS
    elif _is_wallet_preparation_profile(expectation.profile):
        whitelist_methods = WALLET_PREPARATION_RPC_METHODS
    else:
        whitelist_methods = SUBMISSION_RPC_METHODS
    whitelist = "__cookie__:" + ",".join(sorted(whitelist_methods))
    config_arguments = tuple(
        argument for argument in arguments if argument.startswith("-conf=")
    )

    if expectation.profile is CoreRpcProfile.LOCAL_TWO_NODE_TESTNET and config_arguments:
        if len(config_arguments) != 1:
            raise WindowsIdentityError("Owner auth config is ambiguous")

        config_path = Path(config_arguments[0][len("-conf="):])

        if (
            expectation.wallet_name != _NATIVE_TESTNET_WALLET_NAME
            or expectation.local_peer_config is None
        ):
            raise WindowsIdentityError("Local submission profile is incomplete")

        expected_config_arguments = (
            str(expectation.executable),
            "-chain=vaqyron-testnet",
            config_arguments[0],
            "-nosettings",
            f"-datadir={expectation.datadir}",
            *expectation.local_peer_config.core_arguments(),
            "-listen=0",
            "-discover=0",
            "-dnsseed=0",
            "-listenonion=0",
            "-natpmp=0",
            "-rest=0",
            "-rpcallowip=127.0.0.1",
            "-rpcbind=127.0.0.1",
            "-rpcnamedpipe=0",
            f"-rpcport={expectation.rpc_port}",
            "-rpcwhitelist=vaqyron-core-owner:stop",
            f"-rpcwhitelist={whitelist}",
            "-rpcwhitelistdefault=1",
            "-server=1",
            f"-wallet={expectation.wallet_name}",
            "-winservice=0",
        )

        if arguments != expected_config_arguments:
            raise WindowsIdentityError("Core config startup arguments do not match the exact local TESTNET profile")

        _verify_local_owner_auth_config(config_path, expectation)
        return

    if (
        expectation.profile is CoreRpcProfile.TESTNET_SUBMISSION
        and expectation.runtime_profile == C2_NODE1_RUNTIME_PROFILE
    ):
        try:
            expected = c2_node1_arguments_from_observed(arguments)
        except ShutdownIdentityRecordError:
            raise WindowsIdentityError(
                "C2 Node 1 Core startup arguments are invalid"
            ) from None
        wallet_arguments = tuple(
            argument for argument in arguments if argument.startswith("-wallet=")
        )
        peer_arguments = tuple(
            argument for argument in arguments if argument.startswith("-connect=")
        )
        if (
            expectation.wallet_name is None
            or expectation.peer_config is None
            or wallet_arguments != (f"-wallet={expectation.wallet_name}",)
            or peer_arguments != expectation.peer_config.core_arguments()
            or arguments != expected
        ):
            raise WindowsIdentityError(
                "C2 Node 1 Core startup arguments do not match the pinned profile"
            )
        return

    if (
        expectation.profile is CoreRpcProfile.TESTNET_SUBMISSION
        and getattr(expectation, "independent_route", False)
    ):
        owner_auth_arguments = tuple(
            argument for argument in arguments
            if argument.startswith("-rpcauth=vaqyron-core-owner:")
        )
        miner_auth_arguments = tuple(
            argument for argument in arguments
            if argument.startswith(
                f"-rpcauth={INDEPENDENT_MINER_RPC_USERNAME}:"
            )
        )
        if len(owner_auth_arguments) != 1 or len(miner_auth_arguments) != 1:
            raise WindowsIdentityError(
                "independent TESTNET submission requires separate owner and MinerReader RPC credentials"
            )
        try:
            validate_owner_rpc_auth_argument(owner_auth_arguments[0])
        except ShutdownIdentityRecordError:
            raise WindowsIdentityError(
                "independent CoreOwner RPC credential is invalid"
            ) from None
        miner_auth_re = re.compile(
            r"^-rpcauth="
            rf"{re.escape(INDEPENDENT_MINER_RPC_USERNAME)}:"
            r"(?:[0-9A-Fa-f]{16}|[0-9A-Fa-f]{32})\$[0-9A-Fa-f]{64}$"
        )
        if not miner_auth_re.fullmatch(miner_auth_arguments[0]):
            raise WindowsIdentityError(
                "independent MinerReader RPC credential is invalid"
            )
        miner_whitelist = (
            f"-rpcwhitelist={INDEPENDENT_MINER_RPC_USERNAME}:"
            + ",".join(sorted(SUBMISSION_RPC_METHODS))
        )
        owner_whitelist = (
            "-rpcwhitelist=vaqyron-core-owner:"
            "backupwallet,createwallet,getaddressinfo,getblockchaininfo,"
            "getblockhash,getmininginfo,getnewaddress,getwalletinfo,"
            "listwalletdir,listwallets,loadwallet,stop"
        )
        whitelist_arguments = tuple(
            argument for argument in arguments
            if argument.startswith("-rpcwhitelist=")
        )
        if whitelist_arguments != (
            owner_whitelist,
            miner_whitelist,
        ):
            raise WindowsIdentityError(
                "independent TESTNET RPC method whitelist is not exact"
            )
        if tuple(
            argument for argument in arguments
            if argument == "-rpcwhitelistdefault=1"
        ) != ("-rpcwhitelistdefault=1",):
            raise WindowsIdentityError(
                "independent TESTNET RPC whitelist must deny other methods"
            )
        if any(
            argument.startswith("-rpcwhitelistdefault=")
            and argument != "-rpcwhitelistdefault=1"
            for argument in arguments
        ):
            raise WindowsIdentityError(
                "independent TESTNET RPC whitelist default is unsafe"
            )
        if expectation.wallet_name is None or expectation.peer_config is None:
            raise WindowsIdentityError(
                "independent submission profile is missing wallet or peers"
            )
        expected = (
            str(expectation.executable),
            "-noconf",
            "-nosettings",
            "-chain=vaqyron-testnet",
            f"-datadir={expectation.datadir}",
            "-server=1",
            "-rpcbind=127.0.0.1",
            "-rpcallowip=127.0.0.1",
            f"-rpcport={expectation.rpc_port}",
            "-rpcwhitelistdefault=1",
            owner_whitelist,
            miner_whitelist,
            owner_auth_arguments[0],
            miner_auth_arguments[0],
            f"-wallet={expectation.wallet_name}",
            "-listen=0",
            "-listenonion=0",
            *expectation.peer_config.core_arguments(),
            "-dnsseed=0",
            "-discover=0",
            "-natpmp=0",
            "-rpcnamedpipe=0",
            "-winservice=0",
            "-rest=0",
        )
        if arguments != expected:
            raise WindowsIdentityError(
                "independent Core startup arguments do not match the exact TESTNET mining profile"
            )
        return

    owner_auth_arguments = tuple(
        argument for argument in arguments if argument.startswith("-rpcauth=")
    )
    local_wallet_preparation = (
        expectation.profile
        is CoreRpcProfile.LOCAL_TWO_NODE_WALLET_PREPARATION
    )
    if (
        expectation.profile is CoreRpcProfile.TESTNET_WALLET_PREPARATION
        or expectation.profile is CoreRpcProfile.LOCAL_TWO_NODE_VERIFIER
    ):
        if owner_auth_arguments:
            raise WindowsIdentityError(
                "profile must not configure CoreOwner RPC auth"
            )
        owner_auth_arguments_expected: tuple[str, ...] = ()
    else:
        independent_public_submission = (
            expectation.profile is CoreRpcProfile.TESTNET_SUBMISSION
            and expectation.independent_route is True
        )
        if independent_public_submission:
            if owner_auth_arguments:
                raise WindowsIdentityError(
                    "independent public TESTNET submission does not accept production RPC auth"
                )
            owner_auth_arguments_expected = ()
        else:
            if len(owner_auth_arguments) != 1:
                raise WindowsIdentityError(
                    "CoreOwner RPC authentication profile is missing or ambiguous"
                )
            try:
                owner_auth_argument = validate_owner_rpc_auth_argument(
                    owner_auth_arguments[0]
                )
            except ShutdownIdentityRecordError:
                raise WindowsIdentityError(
                    "CoreOwner RPC authentication profile is invalid"
                ) from None
            owner_auth_arguments_expected = (
                "-rpcwhitelist=vaqyron-core-owner:stop",
                owner_auth_argument,
            )
        if (
            not independent_public_submission
            and len(owner_auth_arguments) != 1
        ):
            raise WindowsIdentityError(
                "CoreOwner RPC authentication profile is missing or ambiguous"
            )
    if local_wallet_preparation and len(owner_auth_arguments) != 1:
        raise WindowsIdentityError(
            "local wallet-preparation shutdown authentication is missing"
        )
    independent_public_submission = (
        expectation.profile is CoreRpcProfile.TESTNET_SUBMISSION
        and expectation.independent_route is True
    )
    common = (
        str(expectation.executable),
        "-noconf",
        "-nosettings",
        "-chain=vaqyron-testnet",
        f"-datadir={expectation.datadir}",
        "-server=1",
        "-rpcbind=127.0.0.1",
        "-rpcallowip=127.0.0.1",
        f"-rpcport={expectation.rpc_port}",
        *(
            ()
            if independent_public_submission
            else (
                "-rpcwhitelistdefault=1",
                *owner_auth_arguments_expected,
                f"-rpcwhitelist={whitelist}",
            )
        ),
    )
    if expectation.profile is CoreRpcProfile.READ_ONLY_NO_WALLET:
        network_args = (
            "-disablewallet=1",
            "-listen=0",
            "-listenonion=0",
            "-connect=0",
        )
    elif expectation.profile is CoreRpcProfile.READ_ONLY_EXISTING_WALLET:
        if expectation.wallet_name is None:
            raise WindowsIdentityError(
                "existing-wallet read-only profile is missing its wallet"
            )
        network_args = (
            f"-wallet={expectation.wallet_name}",
            "-listen=0",
            "-listenonion=0",
            "-connect=0",
        )
    elif expectation.profile is CoreRpcProfile.TESTNET_WALLET_PREPARATION:
        if (
            expectation.wallet_name is None
            or expectation.wallet_directory is None
            or expectation.cookie_path is None
        ):
            raise WindowsIdentityError("wallet-preparation profile is incomplete")
        network_args = (
            "-disablewallet=0",
            f"-walletdir={expectation.wallet_directory}",
            f"-rpccookiefile={expectation.cookie_path}",
            "-listen=0",
            "-listenonion=0",
            "-connect=0",
        )
    elif (
        expectation.profile
        is CoreRpcProfile.LOCAL_TWO_NODE_WALLET_PREPARATION
    ):
        if (
            expectation.wallet_name != _NATIVE_TESTNET_WALLET_NAME
            or expectation.wallet_directory is None
            or expectation.cookie_path is None
            or expectation.local_peer_config is None
        ):
            raise WindowsIdentityError(
                "local wallet-preparation profile is incomplete"
            )
        network_args = (
            "-disablewallet=0",
            f"-walletdir={expectation.wallet_directory}",
            f"-rpccookiefile={expectation.cookie_path}",
            "-listen=0",
            "-listenonion=0",
            *expectation.local_peer_config.core_arguments(),
        )
    elif expectation.profile is CoreRpcProfile.LOCAL_TWO_NODE_VERIFIER:
        network_args = (
            "-disablewallet=1",
            "-bind=127.0.0.1",
            f"-port={LOCAL_TESTNET_NODE2_P2P_PORT}",
            "-listen=1",
            "-listenonion=0",
            "-connect=0",
        )
    elif expectation.profile is CoreRpcProfile.LOCAL_TWO_NODE_TESTNET:
        if expectation.wallet_name is None or expectation.local_peer_config is None:
            raise WindowsIdentityError(
                "local submission profile is missing its wallet or fixed peer"
            )
        network_args = (
            f"-wallet={expectation.wallet_name}",
            "-listen=0",
            "-listenonion=0",
            *expectation.local_peer_config.core_arguments(),
        )
    else:
        if expectation.wallet_name is None or expectation.peer_config is None:
            raise WindowsIdentityError(
                "submission profile is missing its wallet or approved peers"
            )
        network_args = (
            f"-wallet={expectation.wallet_name}",
            "-listen=0",
            "-listenonion=0",
            *expectation.peer_config.core_arguments(),
        )
    expected = (
        *common,
        *network_args,
        "-dnsseed=0",
        "-discover=0",
        "-natpmp=0",
        "-rpcnamedpipe=0",
        "-winservice=0",
        "-rest=0",
    )
    if arguments != expected:
        raise WindowsIdentityError("Core process arguments do not match the exact TESTNET RPC profile")


def _is_device_or_network_path(value: str) -> bool:
    return value.startswith(("\\\\", "\\\\?\\", "\\\\.\\", "\\??\\", "//"))


def _valid_wallet_name(value: str | None) -> bool:
    return (
        isinstance(value, str)
        and bool(value)
        and len(value) <= 64
        and all(
            character
            in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"
            for character in value
        )
        and value not in (".", "..")
    )


def _normalized_windows_path(value: str) -> str:
    return os.path.normcase(os.path.normpath(value)).rstrip("\\/")


def _hybrid_executable_acl_policy(path: str | Path) -> _HandleAclPolicy | None:
    normalized = _normalized_windows_path(str(path))
    for candidate, policy in (
        (
            _HYBRID_PROGRAM_FILES_DIRECTORY,
            _HandleAclPolicy.HYBRID_PROGRAM_FILES_DIRECTORY,
        ),
        (
            _HYBRID_RUNTIME_ROOT_DIRECTORY,
            _HandleAclPolicy.HYBRID_RUNTIME_ROOT_DIRECTORY,
        ),
        (
            _HYBRID_CORE_BIN_DIRECTORY,
            _HandleAclPolicy.HYBRID_CORE_BIN_DIRECTORY,
        ),
        (
            _HYBRID_CORE_EXECUTABLE,
            _HandleAclPolicy.HYBRID_CORE_EXECUTABLE_FILE,
        ),
    ):
        if normalized == _normalized_windows_path(str(candidate)):
            return policy
    return None


def _hybrid_native_image_acl_policy(
    path: str | Path,
    *,
    directory: bool,
) -> _HandleAclPolicy | None:
    normalized = _normalized_windows_path(str(path))
    if directory:
        for candidate, policy in (
            (
                _HYBRID_PROGRAM_FILES_DIRECTORY,
                _HandleAclPolicy.HYBRID_PROGRAM_FILES_DIRECTORY,
            ),
            (
                _HYBRID_RUNTIME_ROOT_DIRECTORY,
                _HandleAclPolicy.HYBRID_RUNTIME_ROOT_DIRECTORY,
            ),
            (
                _HYBRID_PYTHON_DIRECTORY,
                _HandleAclPolicy.HYBRID_PYTHON_DIRECTORY,
            ),
            (
                _HYBRID_MINER_BIN_DIRECTORY,
                _HandleAclPolicy.HYBRID_MINER_BIN_DIRECTORY,
            ),
        ):
            if normalized == _normalized_windows_path(str(candidate)):
                return policy
        return None
    for candidate in _HYBRID_PYTHON_DEPENDENCY_FILES:
        if normalized == _normalized_windows_path(str(candidate)):
            return _HandleAclPolicy.HYBRID_PYTHON_DEPENDENCY_FILE
    for candidate in _HYBRID_MINER_NATIVE_IMAGE_FILES:
        if normalized == _normalized_windows_path(str(candidate)):
            return _HandleAclPolicy.HYBRID_MINER_NATIVE_IMAGE_FILE
    return None


def _is_beneath(path: Path, parent: Path) -> bool:
    try:
        path_abs = os.path.abspath(path)
        parent_abs = os.path.abspath(parent)
        return os.path.commonpath((path_abs, parent_abs)).casefold() == parent_abs.casefold()
    except (OSError, ValueError):
        return False


class NativeWindowsIdentityAdapter:
    """Win32 implementation. Unsupported or incomplete OS checks fail closed."""

    def __init__(self, *, diagnostic_sink=None) -> None:
        if os.name != "nt":
            raise WindowsIdentityError("Windows RPC identity checks require Windows")
        if diagnostic_sink is not None and not (
            callable(diagnostic_sink)
            or callable(getattr(diagnostic_sink, "emit", None))
        ):
            raise WindowsIdentityError("Windows diagnostic sink is invalid")
        self._diagnostic_sink = diagnostic_sink

    def open_cookie(
        self,
        cookie_path: Path,
        datadir: Path,
        core_owner_sid: str,
        miner_cookie_reader_sid: str,
        *,
        profile: CoreRpcProfile | None = None,
    ) -> SecureCookieLease:
        return _NativeCookieLease(
            cookie_path,
            datadir,
            core_owner_sid,
            miner_cookie_reader_sid,
            profile=profile,
        )

    def open_rpc_credentials(
        self,
        credential_path: Path,
        datadir: Path,
        core_owner_sid: str,
        miner_cookie_reader_sid: str,
    ) -> SecureCookieLease:
        if credential_path.parent != datadir:
            raise WindowsIdentityError(
                "independent RPC credential must be directly beneath the datadir"
            )
        return _NativeCookieLease(
            credential_path,
            datadir,
            core_owner_sid,
            miner_cookie_reader_sid,
            profile=CoreRpcProfile.TESTNET_SUBMISSION,
            credential_purpose="independent_miner",
        )

    def open_wallet_preparation_cookie(
        self,
        cookie_path: Path,
        datadir: Path,
        core_owner_sid: str,
        miner_cookie_reader_sid: str,
        wallet_directory: Path,
        *,
        profile: CoreRpcProfile = CoreRpcProfile.TESTNET_WALLET_PREPARATION,
    ) -> SecureCookieLease:
        if not _is_wallet_preparation_profile(profile):
            raise WindowsIdentityError("cookie path profile is invalid")
        return _NativeCookieLease(
            cookie_path,
            datadir,
            core_owner_sid,
            miner_cookie_reader_sid,
            profile=profile,
            wallet_directory=wallet_directory,
        )

    def verify_wallet_backup_directory(
        self,
        path: Path,
        core_owner_sid: str,
        miner_cookie_reader_sid: str,
    ) -> None:
        _verify_native_wallet_backup_directory(
            path,
            core_owner_sid,
            miner_cookie_reader_sid,
        )

    def verify_wallet_backup_file(
        self,
        path: Path,
        backup_directory: Path,
        core_owner_sid: str,
        miner_cookie_reader_sid: str,
    ) -> tuple[int, str]:
        return _verify_native_wallet_backup_file(
            path,
            backup_directory,
            core_owner_sid,
            miner_cookie_reader_sid,
        )

    def listener_pid(self, connection: socket.socket, port: int) -> int:
        return _listener_pid_for_accepted_socket(connection, port)

    def inspect_process(
        self, pid: int, core_owner_sid: str, miner_cookie_reader_sid: str
    ) -> ProcessIdentity:
        return _inspect_windows_process(
            pid,
            core_owner_sid,
            miner_cookie_reader_sid,
            diagnostic_sink=self._diagnostic_sink,
        )

    def process_is_alive(self, pid: int, creation_time: int) -> bool:
        return _windows_process_is_alive(
            pid,
            creation_time,
            diagnostic_sink=self._diagnostic_sink,
        )

    def current_process_sid(self) -> str:
        return _current_windows_process_sid()

    def is_elevated_administrator(self) -> bool:
        if os.name != "nt":
            return False
        shell32 = ctypes.WinDLL(
            r"C:\Windows\System32\shell32.dll", use_last_error=True, winmode=0x800
        )
        shell32.IsUserAnAdmin.argtypes = []
        shell32.IsUserAnAdmin.restype = wintypes.BOOL
        return bool(shell32.IsUserAnAdmin())


class _NativeCookieLease:
    def __init__(
        self,
        cookie_path: Path,
        datadir: Path,
        core_owner_sid: str,
        miner_cookie_reader_sid: str,
        *,
        profile: CoreRpcProfile | None = None,
        wallet_directory: Path | None = None,
        credential_purpose: str = "legacy_cookie",
    ):
        if profile is None:
            if wallet_directory is not None:
                raise WindowsIdentityError(
                    "wallet directory requires the wallet-preparation profile"
                )
        elif type(profile) is not CoreRpcProfile:
            raise WindowsIdentityError("cookie path profile is invalid")
        elif _is_wallet_preparation_profile(profile):
            if wallet_directory is None:
                raise WindowsIdentityError(
                    "wallet-preparation directory identity is not configured"
                )
            if (
                not isinstance(wallet_directory, Path)
                or not wallet_directory.is_absolute()
                or _is_device_or_network_path(str(wallet_directory))
                or ".." in wallet_directory.parts
                or not _is_beneath(wallet_directory, datadir)
                or _normalized_windows_path(str(wallet_directory))
                == _normalized_windows_path(str(datadir))
            ):
                raise WindowsIdentityError(
                    "wallet-preparation directory identity is invalid"
                )
        elif profile in {
            CoreRpcProfile.TESTNET_SUBMISSION,
            CoreRpcProfile.LOCAL_TWO_NODE_TESTNET,
        }:
            if wallet_directory is not None:
                raise WindowsIdentityError(
                    "wallet directory requires the wallet-preparation profile"
                )
        else:
            raise WindowsIdentityError("cookie path profile is invalid")
        self._handles: list[int] = []
        self._cookie_handle: int | None = None
        self._core_owner_sid = core_owner_sid
        self._miner_cookie_reader_sid = miner_cookie_reader_sid
        self._profile = profile
        self._cookie_path = cookie_path
        if credential_purpose not in ("legacy_cookie", "independent_miner"):
            raise WindowsIdentityError("RPC credential purpose is invalid")
        self._credential_purpose = credential_purpose
        try:
            if _is_wallet_preparation_profile(profile):
                if wallet_directory is None:
                    raise WindowsIdentityError(
                        "wallet-preparation directory identity is not configured"
                    )
                self._open_verified_directories(
                    datadir,
                    wallet_directory,
                    core_owner_sid,
                    miner_cookie_reader_sid,
                    profile=profile,
                )
            canonical_datadir = self._open_verified_directories(
                datadir,
                cookie_path.parent,
                core_owner_sid,
                miner_cookie_reader_sid,
                profile=profile,
            )
            try:
                cookie_handle, cookie_path_final = _open_windows_file(
                    cookie_path, directory=False, share_write=False
                )
            except WindowsIdentityError:
                if credential_purpose == "independent_miner":
                    raise WindowsIdentityError(
                        "dedicated MinerReader RPC credential is missing or inaccessible; "
                        "provision the configured credential file and verify its reviewed ACL"
                    ) from None
                raise
            self._cookie_handle = cookie_handle
            self._handles.append(cookie_handle)
            if not _is_beneath(Path(cookie_path_final), Path(canonical_datadir)):
                raise WindowsIdentityError("RPC cookie escaped the configured datadir")
            if profile in {
                CoreRpcProfile.TESTNET_SUBMISSION,
                CoreRpcProfile.LOCAL_TWO_NODE_TESTNET,
            }:
                protected_cookie_path = _NATIVE_TESTNET_CHAIN_DIRECTORY / ".cookie"
                if (
                    _normalized_windows_path(str(cookie_path))
                    == _normalized_windows_path(str(protected_cookie_path))
                ):
                    _validate_native_testnet_submission_cookie_security(
                        cookie_handle,
                        cookie_path,
                        cookie_path_final,
                        core_owner_sid,
                        miner_cookie_reader_sid,
                    )
                else:
                    _validate_handle_security(
                        cookie_handle,
                        core_owner_sid,
                        miner_cookie_reader_sid,
                        directory=False,
                        cookie=True,
                        core_owned=True,
                        policy=_HandleAclPolicy.INDEPENDENT_RPC_COOKIE_FILE,
                    )
            else:
                _validate_handle_security(
                    cookie_handle,
                    core_owner_sid,
                    miner_cookie_reader_sid,
                    directory=False,
                    cookie=True,
                )
            info = _file_info(cookie_handle)
            if info["size"] > _COOKIE_LIMIT or info["links"] != 1:
                raise WindowsIdentityError("RPC cookie file is oversized or hard-linked")
            self._cookie_identity = _file_identity(info)
        except Exception:
            self.close()
            raise

    def _open_verified_directories(
        self,
        datadir: Path,
        cookie_parent: Path,
        core_owner_sid: str,
        miner_cookie_reader_sid: str,
        *,
        profile: CoreRpcProfile | None = None,
    ) -> str:
        datadir_abs = Path(os.path.abspath(datadir))
        cookie_parent_abs = Path(os.path.abspath(cookie_parent))
        if profile is not None and type(profile) is not CoreRpcProfile:
            raise WindowsIdentityError("cookie path profile is invalid")
        if (
            _is_wallet_preparation_profile(profile)
            and _is_volume_root_path(PureWindowsPath(str(datadir_abs)))
        ):
            raise WindowsIdentityError(
                "wallet-preparation base datadir profile is invalid"
            )
        if not _is_beneath(cookie_parent_abs, datadir_abs):
            raise WindowsIdentityError("RPC cookie directory escaped the configured datadir")

        datadir_final: str | None = None
        parts = cookie_parent_abs.parts
        if not parts:
            raise WindowsIdentityError("RPC cookie directory path is invalid")
        current = Path(parts[0])
        if not _is_volume_root_path(PureWindowsPath(str(current))):
            raise WindowsIdentityError("RPC cookie path has an unsupported volume root")
        for index, component in enumerate(parts):
            if index:
                current = current / component
            handle, final_path = _open_windows_file(
                current, directory=True, share_write=False
            )
            self._handles.append(handle)
            if _normalized_windows_path(final_path) != _normalized_windows_path(
                str(current)
            ):
                raise WindowsIdentityError("RPC cookie parent path contains a reparse point")
            if index == 0:
                _validate_native_volume_root_security(
                    handle,
                    current,
                    final_path,
                    miner_cookie_reader_sid,
                )
            elif (
                _is_wallet_preparation_profile(profile)
                and _normalized_windows_path(str(current))
                == _normalized_windows_path(str(datadir_abs))
            ):
                _validate_native_wallet_preparation_base_datadir_security(
                    handle,
                    datadir_abs,
                    final_path,
                    core_owner_sid,
                    miner_cookie_reader_sid,
                )
            elif _normalized_windows_path(str(current)) == _normalized_windows_path(
                str(_NATIVE_RUNTIME_INTERMEDIATE_DIRECTORY)
            ):
                _validate_native_runtime_intermediate_directory_security(
                    handle,
                    current,
                    final_path,
                    miner_cookie_reader_sid,
                )
            elif (
                _is_wallet_preparation_profile(profile)
                and _normalized_windows_path(str(current))
                in {
                    _normalized_windows_path(str(_NATIVE_TESTNET_CHAIN_DIRECTORY)),
                    _normalized_windows_path(str(_NATIVE_TESTNET_WALLET_DIRECTORY)),
                }
            ):
                _validate_native_testnet_inherited_directory_security(
                    handle,
                    current,
                    final_path,
                    core_owner_sid,
                    miner_cookie_reader_sid,
                )
            elif (
                profile in {
                    CoreRpcProfile.TESTNET_SUBMISSION,
                    CoreRpcProfile.LOCAL_TWO_NODE_TESTNET,
                }
                and _normalized_windows_path(str(current))
                == _normalized_windows_path(str(datadir_abs))
                and _normalized_windows_path(str(datadir_abs))
                == _normalized_windows_path(
                    str(_NATIVE_TESTNET_CHAIN_DIRECTORY.parent)
                )
            ):
                _validate_native_testnet_submission_base_datadir_security(
                    handle,
                    datadir_abs,
                    final_path,
                    core_owner_sid,
                    miner_cookie_reader_sid,
                )
            elif (
                profile in {
                    CoreRpcProfile.TESTNET_SUBMISSION,
                    CoreRpcProfile.LOCAL_TWO_NODE_TESTNET,
                }
                and _normalized_windows_path(str(current))
                == _normalized_windows_path(str(_NATIVE_TESTNET_CHAIN_DIRECTORY))
            ):
                _validate_native_testnet_submission_chain_directory_security(
                    handle,
                    current,
                    final_path,
                    core_owner_sid,
                    miner_cookie_reader_sid,
                )
            else:
                if (
                    profile in {
                        CoreRpcProfile.TESTNET_SUBMISSION,
                        CoreRpcProfile.LOCAL_TWO_NODE_TESTNET,
                    }
                    and _is_beneath(current, datadir_abs)
                ):
                    _validate_handle_security(
                        handle,
                        core_owner_sid,
                        miner_cookie_reader_sid,
                        directory=True,
                        core_owned=True,
                        policy=_HandleAclPolicy.INDEPENDENT_RPC_DIRECTORY,
                    )
                elif (
                    profile in {
                        CoreRpcProfile.TESTNET_SUBMISSION,
                        CoreRpcProfile.LOCAL_TWO_NODE_TESTNET,
                    }
                    and _is_beneath(datadir_abs, current)
                ):
                    _validate_handle_security(
                        handle,
                        core_owner_sid,
                        miner_cookie_reader_sid,
                        directory=True,
                        core_owned=False,
                        policy=_HandleAclPolicy.INDEPENDENT_NATIVE_DIRECTORY,
                    )
                else:
                    _validate_handle_security(
                        handle,
                        core_owner_sid,
                        miner_cookie_reader_sid,
                        directory=True,
                        core_owned=_is_beneath(current, datadir_abs),
                    )
            if _normalized_windows_path(final_path) == _normalized_windows_path(
                str(datadir_abs)
            ):
                datadir_final = final_path

        if datadir_final is None:
            raise WindowsIdentityError("configured TESTNET datadir was not verified")
        return datadir_final

    def read(self) -> str:
        if self._cookie_handle is None:
            raise WindowsIdentityError("RPC cookie handle is closed")
        if getattr(self, "_profile", None) in {
            CoreRpcProfile.TESTNET_SUBMISSION,
            CoreRpcProfile.LOCAL_TWO_NODE_TESTNET,
        }:
            protected_cookie_path = _NATIVE_TESTNET_CHAIN_DIRECTORY / ".cookie"
            cookie_path = getattr(self, "_cookie_path", None)
            if (
                cookie_path is None
                or _normalized_windows_path(str(cookie_path))
                == _normalized_windows_path(str(protected_cookie_path))
            ):
                _validate_native_testnet_submission_cookie_handle_security(
                    self._cookie_handle,
                    self._core_owner_sid,
                    self._miner_cookie_reader_sid,
                )
            else:
                _validate_handle_security(
                    self._cookie_handle,
                    self._core_owner_sid,
                    self._miner_cookie_reader_sid,
                    directory=False,
                    cookie=True,
                    core_owned=True,
                    policy=_HandleAclPolicy.INDEPENDENT_RPC_COOKIE_FILE,
                )
        else:
            _validate_handle_security(
                self._cookie_handle,
                self._core_owner_sid,
                self._miner_cookie_reader_sid,
                directory=False,
                cookie=True,
            )
        before = _file_info(self._cookie_handle)
        if _file_identity(before) != self._cookie_identity:
            raise WindowsIdentityError("RPC cookie identity changed after verification")
        data = _read_windows_handle(self._cookie_handle, _COOKIE_LIMIT + 1)
        after = _file_info(self._cookie_handle)
        if _file_identity(after) != self._cookie_identity:
            raise WindowsIdentityError("RPC cookie identity changed while being read")
        if len(data) > _COOKIE_LIMIT:
            raise WindowsIdentityError("RPC cookie file exceeds the configured limit")
        try:
            text = data.decode("ascii")
        except UnicodeDecodeError as exc:
            raise WindowsIdentityError("RPC cookie format is invalid") from exc
        if getattr(self, "_credential_purpose", "legacy_cookie") == "independent_miner":
            if text.count(":") != 1:
                raise WindowsIdentityError("independent RPC credential format is invalid")
            username, password = text.split(":", 1)
            if (
                username != INDEPENDENT_MINER_RPC_USERNAME
                or not _valid_independent_miner_password(password)
            ):
                raise WindowsIdentityError("independent RPC credential format is invalid")
            return text
        if (
            len(text) < len("__cookie__:") + 1
            or not text.startswith("__cookie__:")
            or any(not 0x21 <= ord(ch) <= 0x7E for ch in text)
            or text.count(":") != 1
        ):
            raise WindowsIdentityError("RPC cookie format is invalid")
        return text

    def close(self) -> None:
        first_error: WindowsIdentityError | None = None
        while self._handles:
            handle = self._handles.pop()
            if self._cookie_handle == handle:
                self._cookie_handle = None
            try:
                _close_windows_handle(handle)
            except WindowsIdentityError as exc:
                if first_error is None:
                    first_error = exc
        self._cookie_handle = None
        if first_error is not None:
            raise first_error


def _win32_libraries():
    if os.name != "nt":
        raise WindowsIdentityError("Windows RPC identity checks require Windows")
    return (
        ctypes.WinDLL("kernel32", use_last_error=True),
        ctypes.WinDLL("advapi32", use_last_error=True),
    )


def _raise_last_error(
    message: str,
    *,
    diagnostic_operation: str | None = None,
    native_api: str | None = None,
) -> None:
    error_code = ctypes.get_last_error()
    error = WindowsIdentityError(message)
    if type(error_code) is int and 0 <= error_code <= 0xFFFFFFFF:
        error.native_error_code = error_code
    if type(native_api) is str and re.fullmatch(
        r"[A-Za-z_][A-Za-z0-9_]*W?",
        native_api,
    ):
        error.native_api = native_api
    if (
        type(diagnostic_operation) is str
        and re.fullmatch(r"[a-z0-9_]{1,48}", diagnostic_operation) is not None
    ):
        error.diagnostic_operation = diagnostic_operation
    raise error from OSError(error_code)


def _open_windows_file(
    path: Path, *, directory: bool, share_write: bool
) -> tuple[int, str]:
    kernel32, _ = _win32_libraries()
    kernel32.CreateFileW.argtypes = (
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    )
    kernel32.CreateFileW.restype = wintypes.HANDLE
    access = 0x00020000 | 0x00000080
    if not directory:
        access |= 0x80000000
    share = 0x00000001
    if share_write:
        share |= 0x00000002 | 0x00000004
    flags = 0x00200000 | (0x02000000 if directory else 0)
    handle = kernel32.CreateFileW(
        str(path), access, share, None, 3, flags, None
    )
    handle_value = _windows_handle_value(handle)
    if handle_value is None:
        _raise_last_error("Windows path could not be opened safely")
    try:
        info = _file_info(handle_value)
        if info["attributes"] & 0x00000400:
            raise WindowsIdentityError("Windows reparse points are not allowed")
        if bool(info["attributes"] & 0x00000010) != directory:
            raise WindowsIdentityError("Windows path has an unexpected file type")
        final_path = _final_path(handle_value)
        if _is_device_or_network_path(final_path) and not final_path.startswith("\\\\?\\"):
            raise WindowsIdentityError("Windows path is not a local filesystem path")
        return handle_value, final_path
    except Exception:
        _close_windows_handle(handle_value)
        raise


def _file_info(handle: int) -> dict[str, int]:
    class _FileTime(ctypes.Structure):
        _fields_ = [("low", wintypes.DWORD), ("high", wintypes.DWORD)]

    class _ByHandleFileInformation(ctypes.Structure):
        _fields_ = [
            ("attributes", wintypes.DWORD),
            ("creation", _FileTime),
            ("access", _FileTime),
            ("write", _FileTime),
            ("volume", wintypes.DWORD),
            ("size_high", wintypes.DWORD),
            ("size_low", wintypes.DWORD),
            ("links", wintypes.DWORD),
            ("index_high", wintypes.DWORD),
            ("index_low", wintypes.DWORD),
        ]

    kernel32, _ = _win32_libraries()
    kernel32.GetFileInformationByHandle.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_ByHandleFileInformation),
    ]
    kernel32.GetFileInformationByHandle.restype = wintypes.BOOL
    result = _ByHandleFileInformation()
    if not kernel32.GetFileInformationByHandle(
        wintypes.HANDLE(handle), ctypes.byref(result)
    ):
        _raise_last_error("Windows file identity could not be verified")
    return {
        "attributes": int(result.attributes),
        "size": (int(result.size_high) << 32) | int(result.size_low),
        "links": int(result.links),
        "volume": int(result.volume),
        "index": (int(result.index_high) << 32) | int(result.index_low),
    }


def _file_identity(info: dict[str, int]) -> tuple[int, int, int, int]:
    return info["volume"], info["index"], info["links"], info["size"]


def _verify_native_wallet_backup_directory(
    path: Path,
    core_owner_sid: str,
    miner_cookie_reader_sid: str,
) -> None:
    if os.name != "nt":
        raise WindowsIdentityError("Wallet backup ACL verification requires Windows")
    expected_path = _normalized_windows_path(str(_NATIVE_TESTNET_BACKUP_DIRECTORY))
    requested_path = PureWindowsPath(str(path))
    if (
        not requested_path.is_absolute()
        or _is_device_or_network_path(str(requested_path))
        or ".." in requested_path.parts
        or _normalized_windows_path(str(requested_path)) != expected_path
        or core_owner_sid.casefold() != _NATIVE_RUNTIME_CORE_OWNER_SID.casefold()
        or miner_cookie_reader_sid.casefold()
        != _NATIVE_RUNTIME_MINER_READER_SID.casefold()
    ):
        raise WindowsIdentityError(
            "Wallet backup directory does not match the pinned identity"
        )

    handles: list[int] = []
    try:
        parts = requested_path.parts
        if not parts or not _is_volume_root_path(PureWindowsPath(parts[0])):
            raise WindowsIdentityError("Wallet backup volume root is invalid")
        current = Path(parts[0])
        for index, part in enumerate(parts):
            if index:
                current = current / part
            handle, final_path = _open_windows_file(
                current,
                directory=True,
                share_write=False,
            )
            handles.append(handle)
            if _normalized_windows_path(final_path) != _normalized_windows_path(
                str(current)
            ):
                raise WindowsIdentityError(
                    "Wallet backup path contains a reparse point"
                )
            if index == 0:
                _validate_native_volume_root_security(
                    handle,
                    current,
                    final_path,
                    miner_cookie_reader_sid,
                )
            elif index == len(parts) - 1:
                _validate_handle_security_with_policy(
                    handle,
                    core_owner_sid,
                    miner_cookie_reader_sid,
                    directory=True,
                    core_owned=True,
                    policy=_HandleAclPolicy.NATIVE_WALLET_BACKUP_DIRECTORY,
                )
            else:
                _validate_handle_security_with_policy(
                    handle,
                    core_owner_sid,
                    miner_cookie_reader_sid,
                    directory=True,
                    core_owned=False,
                    policy=_HandleAclPolicy.NATIVE_WALLET_BACKUP_PARENT,
                )
    except WindowsIdentityError:
        raise
    except Exception as exc:
        raise WindowsIdentityError(
            "Wallet backup directory could not be securely verified"
        ) from exc
    finally:
        for handle in reversed(handles):
            _close_windows_handle(handle)


def _verify_native_wallet_backup_file(
    path: Path,
    backup_directory: Path,
    core_owner_sid: str,
    miner_cookie_reader_sid: str,
) -> tuple[int, str]:
    if os.name != "nt":
        raise WindowsIdentityError("Wallet backup ACL verification requires Windows")
    requested_path = PureWindowsPath(str(path))
    expected_directory = _normalized_windows_path(str(_NATIVE_TESTNET_BACKUP_DIRECTORY))
    if (
        not requested_path.is_absolute()
        or _is_device_or_network_path(str(requested_path))
        or ".." in requested_path.parts
        or _normalized_windows_path(str(backup_directory)) != expected_directory
        or _normalized_windows_path(str(requested_path.parent)) != expected_directory
        or not _NATIVE_TESTNET_BACKUP_NAME_RE.fullmatch(requested_path.name)
    ):
        raise WindowsIdentityError("Wallet backup file path is not approved")

    _verify_native_wallet_backup_directory(
        Path(str(backup_directory)),
        core_owner_sid,
        miner_cookie_reader_sid,
    )
    handle, final_path = _open_windows_file(
        Path(str(requested_path)),
        directory=False,
        share_write=False,
    )
    try:
        if _normalized_windows_path(final_path) != _normalized_windows_path(
            str(requested_path)
        ):
            raise WindowsIdentityError("Wallet backup file path is not canonical")
        _validate_handle_security_with_policy(
            handle,
            core_owner_sid,
            miner_cookie_reader_sid,
            directory=False,
            core_owned=True,
            policy=_HandleAclPolicy.NATIVE_WALLET_BACKUP_FILE,
        )
        before = _file_info(handle)
        if before["size"] <= 0 or before["links"] != 1:
            raise WindowsIdentityError(
                "Wallet backup is empty or has unexpected hard links"
            )
        digest, bytes_read = _sha256_windows_handle(handle)
        after = _file_info(handle)
        if (
            bytes_read != before["size"]
            or _file_identity(before) != _file_identity(after)
            or after["size"] <= 0
            or after["links"] != 1
        ):
            raise WindowsIdentityError(
                "Wallet backup changed while its integrity was verified"
            )
        return after["size"], digest
    except WindowsIdentityError:
        raise
    except Exception as exc:
        raise WindowsIdentityError(
            "Wallet backup file could not be securely verified"
        ) from exc
    finally:
        _close_windows_handle(handle)


def _final_path(handle: int) -> str:
    kernel32, _ = _win32_libraries()
    kernel32.GetFinalPathNameByHandleW.argtypes = [
        wintypes.HANDLE,
        wintypes.LPWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    kernel32.GetFinalPathNameByHandleW.restype = wintypes.DWORD
    buffer = ctypes.create_unicode_buffer(32768)
    length = kernel32.GetFinalPathNameByHandleW(
        wintypes.HANDLE(handle), buffer, len(buffer), 0
    )
    if not length or length >= len(buffer):
        _raise_last_error("Windows final path could not be verified")
    value = buffer.value
    if value.startswith("\\\\?\\UNC\\"):
        raise WindowsIdentityError("network filesystem paths are not allowed")
    if value.startswith("\\\\?\\"):
        value = value[4:]
    return value


def _validate_handle_security_with_policy(
    handle: int,
    core_owner_sid: str,
    miner_cookie_reader_sid: str,
    *,
    directory: bool,
    cookie: bool = False,
    core_owned: bool = True,
    policy: _HandleAclPolicy = _HandleAclPolicy.STRICT,
    diagnostic_sink=None,
    diagnostic_run_id=None,
    diagnostic_details=None,
) -> None:
    class _AclSizeInformation(ctypes.Structure):
        _fields_ = [
            ("ace_count", wintypes.DWORD),
            ("bytes_in_use", wintypes.DWORD),
            ("bytes_free", wintypes.DWORD),
        ]

    kernel32, advapi32 = _win32_libraries()
    acl_diagnostic_details = dict(diagnostic_details or {})

    def diagnostic(outcome, predicate, details=None):
        if policy is not _HandleAclPolicy.NATIVE_VOLUME_ROOT:
            return
        combined = dict(acl_diagnostic_details)
        if details:
            combined.update(details)
        _emit_volume_root_diagnostic(
            diagnostic_sink,
            outcome,
            predicate,
            combined,
            run_id=diagnostic_run_id,
        )

    advapi32.GetSecurityInfo.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetSecurityInfo.restype = wintypes.DWORD
    owner_ptr = ctypes.c_void_p()
    group_ptr = ctypes.c_void_p()
    dacl_ptr = ctypes.c_void_p()
    descriptor = ctypes.c_void_p()
    security_information = 0x00000001 | 0x00000004
    if policy is _HandleAclPolicy.HYBRID_PROGRAM_FILES_DIRECTORY:
        security_information |= 0x00000002
    status = advapi32.GetSecurityInfo(
        wintypes.HANDLE(handle),
        1,
        security_information,
        ctypes.byref(owner_ptr),
        ctypes.byref(group_ptr),
        ctypes.byref(dacl_ptr),
        None,
        ctypes.byref(descriptor),
    )
    if status != 0:
        diagnostic(
            "api_failed",
            "volume_root.GetSecurityInfo_failed",
            {
                "native_api": "GetSecurityInfo",
                "native_error_code": int(status),
            },
        )
        _raise_native_identity_api_error(
            "Windows ACL could not be verified",
            "GetSecurityInfo",
            int(status),
        )
    try:
        dacl_protected = None
        dacl_auto_inherited = None
        if (
            policy is _HandleAclPolicy.NATIVE_VOLUME_ROOT
            and diagnostic_sink is not None
        ):
            try:
                control = wintypes.WORD()
                revision = wintypes.DWORD()
                advapi32.GetSecurityDescriptorControl.argtypes = [
                    ctypes.c_void_p,
                    ctypes.POINTER(wintypes.WORD),
                    ctypes.POINTER(wintypes.DWORD),
                ]
                advapi32.GetSecurityDescriptorControl.restype = wintypes.BOOL
                control_result = advapi32.GetSecurityDescriptorControl(
                    descriptor,
                    ctypes.byref(control),
                    ctypes.byref(revision),
                )
                if control_result:
                    acl_diagnostic_details["dacl_control_flags"] = int(
                        control.value
                    )
                    acl_diagnostic_details["security_descriptor_revision"] = int(
                        revision.value
                    )
                else:
                    control_error = ctypes.get_last_error()
                    diagnostic(
                        "api_failed",
                        "volume_root.GetSecurityDescriptorControl_failed",
                        {
                            "native_api": "GetSecurityDescriptorControl",
                            "native_error_code": control_error,
                        },
                    )
            except Exception as exc:
                diagnostic(
                    "api_failed",
                    "volume_root.GetSecurityDescriptorControl_exception",
                    {"exception_type": type(exc).__name__},
                )
        if policy in {
            _HandleAclPolicy.NATIVE_IMAGE_FILE,
            _HandleAclPolicy.NATIVE_WORKER_IMAGE_FILE,
            _HandleAclPolicy.NATIVE_RUNTIME_INTERMEDIATE,
            _HandleAclPolicy.NATIVE_CORE_BIN_DIRECTORY,
            _HandleAclPolicy.NATIVE_CORE_EXECUTABLE_FILE,
            _HandleAclPolicy.NATIVE_TESTNET_INHERITED_DIRECTORY,
            _HandleAclPolicy.NATIVE_TESTNET_SUBMISSION_BASE_DATADIR,
            _HandleAclPolicy.NATIVE_TESTNET_SUBMISSION_CHAIN_DIRECTORY,
            _HandleAclPolicy.NATIVE_TESTNET_SUBMISSION_COOKIE_FILE,
            _HandleAclPolicy.NATIVE_WALLET_PREPARATION_BASE_DATADIR,
            _HandleAclPolicy.NATIVE_WALLET_BACKUP_DIRECTORY,
            _HandleAclPolicy.NATIVE_WALLET_BACKUP_FILE,
            _HandleAclPolicy.HYBRID_PROGRAM_FILES_DIRECTORY,
            _HandleAclPolicy.HYBRID_RUNTIME_ROOT_DIRECTORY,
            _HandleAclPolicy.HYBRID_CORE_BIN_DIRECTORY,
            _HandleAclPolicy.HYBRID_CORE_EXECUTABLE_FILE,
            _HandleAclPolicy.HYBRID_PYTHON_DIRECTORY,
            _HandleAclPolicy.HYBRID_PYTHON_DEPENDENCY_FILE,
            _HandleAclPolicy.HYBRID_MINER_BIN_DIRECTORY,
            _HandleAclPolicy.HYBRID_MINER_NATIVE_IMAGE_FILE,
        }:
            control = wintypes.WORD()
            revision = wintypes.DWORD()
            advapi32.GetSecurityDescriptorControl.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(wintypes.WORD),
                ctypes.POINTER(wintypes.DWORD),
            ]
            advapi32.GetSecurityDescriptorControl.restype = wintypes.BOOL
            if not advapi32.GetSecurityDescriptorControl(
                descriptor,
                ctypes.byref(control),
                ctypes.byref(revision),
            ):
                error_code = ctypes.get_last_error()
                if policy in {
                    _HandleAclPolicy.HYBRID_PROGRAM_FILES_DIRECTORY,
                    _HandleAclPolicy.HYBRID_RUNTIME_ROOT_DIRECTORY,
                    _HandleAclPolicy.HYBRID_CORE_BIN_DIRECTORY,
                    _HandleAclPolicy.HYBRID_CORE_EXECUTABLE_FILE,
                    _HandleAclPolicy.HYBRID_PYTHON_DIRECTORY,
                    _HandleAclPolicy.HYBRID_PYTHON_DEPENDENCY_FILE,
                    _HandleAclPolicy.HYBRID_MINER_BIN_DIRECTORY,
                    _HandleAclPolicy.HYBRID_MINER_NATIVE_IMAGE_FILE,
                }:
                    message = (
                        "Hybrid executable-path DACL protection state could "
                        "not be verified"
                    )
                elif policy in {
                    _HandleAclPolicy.NATIVE_WALLET_BACKUP_DIRECTORY,
                    _HandleAclPolicy.NATIVE_WALLET_BACKUP_FILE,
                }:
                    message = (
                        "Wallet backup DACL protection state could not be verified"
                    )
                elif (
                    policy
                    is _HandleAclPolicy.NATIVE_WALLET_PREPARATION_BASE_DATADIR
                ):
                    message = (
                        "Native wallet-preparation base datadir DACL protection "
                        "state could not be verified"
                    )
                elif policy in {
                    _HandleAclPolicy.NATIVE_RUNTIME_INTERMEDIATE,
                    _HandleAclPolicy.NATIVE_TESTNET_INHERITED_DIRECTORY,
                }:
                    message = (
                        "Native directory DACL protection state could not be verified"
                    )
                else:
                    message = (
                        "Native image-file DACL protection state could not be verified"
                    )
                _raise_native_identity_api_error(
                    message,
                    "GetSecurityDescriptorControl",
                    error_code,
                )
            dacl_protected = bool(control.value & 0x1000)
            dacl_auto_inherited = bool(control.value & 0x0400)

        advapi32.GetSecurityDescriptorDacl.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.BOOL),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.BOOL),
        ]
        advapi32.GetSecurityDescriptorDacl.restype = wintypes.BOOL
        present = wintypes.BOOL()
        defaulted = wintypes.BOOL()
        acl = ctypes.c_void_p()
        if not advapi32.GetSecurityDescriptorDacl(
            descriptor, ctypes.byref(present), ctypes.byref(acl), ctypes.byref(defaulted)
        ):
            error_code = ctypes.get_last_error()
            diagnostic(
                "api_failed",
                "volume_root.GetSecurityDescriptorDacl_failed",
                {
                    "native_api": "GetSecurityDescriptorDacl",
                    "native_error_code": error_code,
                },
            )
            _raise_native_identity_api_error(
                "Windows ACL could not be inspected",
                "GetSecurityDescriptorDacl",
                error_code,
            )
        acl_diagnostic_details["dacl_present"] = bool(present.value)
        acl_diagnostic_details["dacl_defaulted"] = bool(defaulted.value)
        if not present.value or not acl.value:
            diagnostic(
                "rejected",
                "volume_root.dacl_absent",
                {
                    "dacl_present": bool(present.value),
                    "dacl_defaulted": bool(defaulted.value),
                },
            )
            raise WindowsIdentityError("Windows ACL is absent or unrestricted")
        advapi32.GetAclInformation.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
        ]
        advapi32.GetAclInformation.restype = wintypes.BOOL
        sizes = _AclSizeInformation()
        if not advapi32.GetAclInformation(
            acl, ctypes.byref(sizes), ctypes.sizeof(sizes), 2
        ):
            error_code = ctypes.get_last_error()
            diagnostic(
                "api_failed",
                "volume_root.GetAclInformation_failed",
                {
                    "native_api": "GetAclInformation",
                    "native_error_code": error_code,
                },
            )
            _raise_native_identity_api_error(
                "Windows ACL entries could not be inspected",
                "GetAclInformation",
                error_code,
            )
        advapi32.GetAce.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        advapi32.GetAce.restype = wintypes.BOOL
        entries = []
        acl_diagnostic_details["ace_count"] = int(sizes.ace_count)
        for index in range(sizes.ace_count):
            ace = ctypes.c_void_p()
            if not advapi32.GetAce(acl, index, ctypes.byref(ace)):
                error_code = ctypes.get_last_error()
                diagnostic(
                    "api_failed",
                    "volume_root.GetAce_failed",
                    {
                        "native_api": "GetAce",
                        "native_error_code": error_code,
                        "ace_index": int(index),
                    },
                )
                _raise_native_identity_api_error(
                    "Windows ACL entry could not be inspected",
                    "GetAce",
                    error_code,
                )
            ace_type = ctypes.c_ubyte.from_address(ace.value).value
            ace_flags = ctypes.c_ubyte.from_address(ace.value + 1).value
            mask = ctypes.c_uint32.from_address(ace.value + 4).value
            try:
                sid = _sid_string(ctypes.c_void_p(ace.value + 8))
            except Exception as exc:
                diagnostic(
                    "rejected",
                    "volume_root.ace_sid_decode_failed",
                    {
                        "ace_index": int(index),
                        "exception_type": type(exc).__name__,
                    },
                )
                raise
            entries.append(_WindowsAclAce(ace_type, ace_flags, mask, sid))
            if index < 32:
                diagnostic(
                    "observed",
                    "volume_root.ace_observed",
                    {
                        "ace_index": int(index),
                        "ace_type": int(ace_type),
                        "ace_flags": int(ace_flags),
                        "ace_sid": sid,
                        "access_mask": int(mask),
                    },
                )
            elif index == 32:
                diagnostic(
                    "truncated",
                    "volume_root.ace_diagnostics_truncated",
                    {"ace_count": int(sizes.ace_count), "captured_count": 32},
                )
        owner_sid = _sid_string(owner_ptr)
        group_sid = (
            _sid_string(group_ptr)
            if policy is _HandleAclPolicy.HYBRID_PROGRAM_FILES_DIRECTORY
            else None
        )
        acl_diagnostic_details["observed_owner_sid"] = owner_sid
        _validate_acl_entries(
            owner_sid,
            entries,
            core_owner_sid,
            miner_cookie_reader_sid,
            directory=directory,
            cookie=cookie,
            core_owned=core_owned,
            policy=policy,
            dacl_protected=dacl_protected,
            dacl_auto_inherited=dacl_auto_inherited,
            group_sid=group_sid,
            diagnostic_sink=diagnostic_sink,
            diagnostic_run_id=diagnostic_run_id,
            diagnostic_details=acl_diagnostic_details,
        )
    finally:
        if descriptor.value:
            kernel32.LocalFree.argtypes = [ctypes.c_void_p]
            kernel32.LocalFree.restype = ctypes.c_void_p
            kernel32.LocalFree(descriptor)


def _validate_acl_entries(
    owner_sid: str,
    entries: list[_WindowsAclAce] | tuple[_WindowsAclAce, ...],
    core_owner_sid: str,
    miner_cookie_reader_sid: str,
    *,
    directory: bool,
    cookie: bool = False,
    core_owned: bool = True,
    policy: _HandleAclPolicy = _HandleAclPolicy.STRICT,
    dacl_protected: bool | None = None,
    dacl_auto_inherited: bool | None = None,
    group_sid: str | None = None,
    diagnostic_sink=None,
    diagnostic_run_id=None,
    diagnostic_details=None,
) -> None:
    if not isinstance(policy, _HandleAclPolicy):
        raise WindowsIdentityError("Windows ACL policy is invalid")
    hybrid_policies = {
        _HandleAclPolicy.HYBRID_PROGRAM_FILES_DIRECTORY,
        _HandleAclPolicy.HYBRID_RUNTIME_ROOT_DIRECTORY,
        _HandleAclPolicy.HYBRID_CORE_BIN_DIRECTORY,
        _HandleAclPolicy.HYBRID_CORE_EXECUTABLE_FILE,
        _HandleAclPolicy.HYBRID_PYTHON_DIRECTORY,
        _HandleAclPolicy.HYBRID_PYTHON_DEPENDENCY_FILE,
        _HandleAclPolicy.HYBRID_MINER_BIN_DIRECTORY,
        _HandleAclPolicy.HYBRID_MINER_NATIVE_IMAGE_FILE,
    }
    if policy in hybrid_policies and (
        type(owner_sid) is not str
        or not _SID_RE.fullmatch(owner_sid)
        or type(core_owner_sid) is not str
        or not _SID_RE.fullmatch(core_owner_sid)
        or type(miner_cookie_reader_sid) is not str
        or not _SID_RE.fullmatch(miner_cookie_reader_sid)
        or not isinstance(entries, (list, tuple))
    ):
        raise WindowsIdentityError(
            "Hybrid executable-path ACL identity or entries are malformed"
        )
    if policy is _HandleAclPolicy.NATIVE_VOLUME_ROOT and (
        not directory or cookie or core_owned
    ):
        raise WindowsIdentityError("Native volume-root ACL policy is out of scope")
    if policy in {
        _HandleAclPolicy.HYBRID_PROGRAM_FILES_DIRECTORY,
        _HandleAclPolicy.HYBRID_RUNTIME_ROOT_DIRECTORY,
        _HandleAclPolicy.HYBRID_CORE_BIN_DIRECTORY,
        _HandleAclPolicy.HYBRID_PYTHON_DIRECTORY,
        _HandleAclPolicy.HYBRID_MINER_BIN_DIRECTORY,
    } and (not directory or cookie or core_owned):
        raise WindowsIdentityError("Hybrid directory ACL policy is out of scope")
    if policy in {
        _HandleAclPolicy.HYBRID_CORE_EXECUTABLE_FILE,
        _HandleAclPolicy.HYBRID_PYTHON_DEPENDENCY_FILE,
        _HandleAclPolicy.HYBRID_MINER_NATIVE_IMAGE_FILE,
    } and (directory or cookie or core_owned):
        raise WindowsIdentityError("Hybrid executable ACL policy is out of scope")
    if policy in {
        _HandleAclPolicy.HYBRID_PROGRAM_FILES_DIRECTORY,
        _HandleAclPolicy.HYBRID_RUNTIME_ROOT_DIRECTORY,
        _HandleAclPolicy.HYBRID_CORE_BIN_DIRECTORY,
        _HandleAclPolicy.HYBRID_CORE_EXECUTABLE_FILE,
        _HandleAclPolicy.HYBRID_PYTHON_DIRECTORY,
        _HandleAclPolicy.HYBRID_PYTHON_DEPENDENCY_FILE,
        _HandleAclPolicy.HYBRID_MINER_BIN_DIRECTORY,
        _HandleAclPolicy.HYBRID_MINER_NATIVE_IMAGE_FILE,
    } and dacl_protected is not True:
        raise WindowsIdentityError(
            "Hybrid executable-path DACL protection state is invalid"
        )
    if (
        policy is _HandleAclPolicy.HYBRID_PROGRAM_FILES_DIRECTORY
        and dacl_auto_inherited is not True
    ):
        raise WindowsIdentityError(
            "Program Files DACL auto-inheritance state is invalid"
        )
    if policy is _HandleAclPolicy.NATIVE_PACKAGE_DIRECTORY and (
        not directory or cookie or core_owned
    ):
        raise WindowsIdentityError("Native package ACL policy is out of scope")
    if policy is _HandleAclPolicy.NATIVE_CORE_BIN_DIRECTORY and (
        not directory or cookie or core_owned
    ):
        raise WindowsIdentityError("Native core-bin ACL policy is out of scope")
    if policy is _HandleAclPolicy.NATIVE_CORE_EXECUTABLE_FILE and (
        directory or cookie or core_owned
    ):
        raise WindowsIdentityError("Native core-executable ACL policy is out of scope")
    if policy is _HandleAclPolicy.NATIVE_RUNTIME_INPUT_FILE and (
        directory or not cookie or core_owned
    ):
        raise WindowsIdentityError("Native runtime-input ACL policy is out of scope")
    if policy is _HandleAclPolicy.NATIVE_CORE_EXECUTABLE_FILE and dacl_protected is not False:
        raise WindowsIdentityError(
            "Native core-executable DACL protection state is not reviewed"
        )
    if policy is _HandleAclPolicy.NATIVE_CORE_BIN_DIRECTORY and dacl_protected is not False:
        raise WindowsIdentityError(
            "Native core-bin DACL protection state is not reviewed"
        )
    if policy in {
        _HandleAclPolicy.NATIVE_IMAGE_FILE,
        _HandleAclPolicy.NATIVE_WORKER_IMAGE_FILE,
    } and (
        directory or cookie or core_owned
    ):
        raise WindowsIdentityError("Native image-file ACL policy is out of scope")
    if policy in {
        _HandleAclPolicy.NATIVE_IMAGE_FILE,
        _HandleAclPolicy.NATIVE_WORKER_IMAGE_FILE,
    } and dacl_protected is not False:
        raise WindowsIdentityError(
            "Native image-file DACL protection state is not reviewed"
        )
    if (
        policy is _HandleAclPolicy.NATIVE_RUNTIME_INTERMEDIATE
        and dacl_protected is not True
    ):
        raise WindowsIdentityError(
            "Native runtime-intermediate DACL protection state is not reviewed"
        )
    if (
        policy is _HandleAclPolicy.NATIVE_TESTNET_INHERITED_DIRECTORY
        and dacl_protected is not False
    ):
        raise WindowsIdentityError(
            "Native TESTNET descendant DACL inheritance state is not reviewed"
        )
    if policy in {
        _HandleAclPolicy.NATIVE_TESTNET_SUBMISSION_BASE_DATADIR,
        _HandleAclPolicy.NATIVE_TESTNET_SUBMISSION_CHAIN_DIRECTORY,
        _HandleAclPolicy.NATIVE_TESTNET_SUBMISSION_COOKIE_FILE,
    } and dacl_protected is not False:
        raise WindowsIdentityError(
            "Native TESTNET submission DACL inheritance state is not reviewed"
        )
    if (
        policy is _HandleAclPolicy.NATIVE_WALLET_PREPARATION_BASE_DATADIR
        and dacl_protected is not False
    ):
        raise WindowsIdentityError(
            "Wallet-preparation base-datadir DACL protection state is not reviewed"
        )
    if policy is _HandleAclPolicy.NATIVE_RUNTIME_INTERMEDIATE and (
        not directory or cookie or core_owned
    ):
        raise WindowsIdentityError(
            "Native runtime-intermediate ACL policy is out of scope"
        )
    if policy is _HandleAclPolicy.INDEPENDENT_NATIVE_DIRECTORY and (
        not directory or cookie or core_owned
    ):
        raise WindowsIdentityError(
            "Independent native-directory ACL policy is out of scope"
        )
    if policy is _HandleAclPolicy.INDEPENDENT_NATIVE_IMAGE_FILE and (
        directory or cookie or core_owned
    ):
        raise WindowsIdentityError(
            "Independent native-image ACL policy is out of scope"
        )
    if policy is _HandleAclPolicy.INDEPENDENT_CORE_BIN_DIRECTORY and (
        not directory or cookie or core_owned
    ):
        raise WindowsIdentityError(
            "Independent Core directory ACL policy is out of scope"
        )
    if policy is _HandleAclPolicy.INDEPENDENT_RPC_DIRECTORY and (
        not directory or cookie
    ):
        raise WindowsIdentityError(
            "Independent RPC directory ACL policy is out of scope"
        )
    if policy is _HandleAclPolicy.INDEPENDENT_CORE_EXECUTABLE_FILE and (
        directory or cookie or core_owned
    ):
        raise WindowsIdentityError(
            "Independent Core executable ACL policy is out of scope"
        )
    if policy is _HandleAclPolicy.INDEPENDENT_RPC_COOKIE_FILE and (
        directory or not cookie or not core_owned
    ):
        raise WindowsIdentityError(
            "Independent RPC cookie ACL policy is out of scope"
        )
    if policy is _HandleAclPolicy.NATIVE_TESTNET_INHERITED_DIRECTORY and (
        not directory or cookie or not core_owned
    ):
        raise WindowsIdentityError(
            "Native TESTNET descendant ACL policy is out of scope"
        )
    if policy is _HandleAclPolicy.NATIVE_TESTNET_SUBMISSION_BASE_DATADIR and (
        not directory or cookie or core_owned
    ):
        raise WindowsIdentityError(
            "Native TESTNET submission base-datadir ACL policy is out of scope"
        )
    if policy is _HandleAclPolicy.NATIVE_TESTNET_SUBMISSION_CHAIN_DIRECTORY and (
        not directory or cookie or not core_owned
    ):
        raise WindowsIdentityError(
            "Native TESTNET submission chain-directory ACL policy is out of scope"
        )
    if policy is _HandleAclPolicy.NATIVE_TESTNET_SUBMISSION_COOKIE_FILE and (
        directory or not cookie or not core_owned
    ):
        raise WindowsIdentityError(
            "Native TESTNET submission cookie ACL policy is out of scope"
        )
    if policy is _HandleAclPolicy.NATIVE_WALLET_PREPARATION_BASE_DATADIR and (
        not directory or cookie or core_owned
    ):
        raise WindowsIdentityError(
            "Wallet-preparation base-datadir ACL policy is out of scope"
        )
    if policy is _HandleAclPolicy.NATIVE_WALLET_BACKUP_PARENT and (
        not directory or cookie or core_owned
    ):
        raise WindowsIdentityError(
            "Wallet-backup parent ACL policy is out of scope"
        )
    if policy is _HandleAclPolicy.NATIVE_WALLET_BACKUP_DIRECTORY and (
        not directory or cookie or not core_owned
    ):
        raise WindowsIdentityError(
            "Wallet-backup directory ACL policy is out of scope"
        )
    if policy is _HandleAclPolicy.NATIVE_WALLET_BACKUP_FILE and (
        directory or cookie or not core_owned
    ):
        raise WindowsIdentityError(
            "Wallet-backup file ACL policy is out of scope"
        )

    actual_owner = owner_sid.casefold()
    core_sid = core_owner_sid.casefold()
    miner_sid = miner_cookie_reader_sid.casefold()
    system_sid = _SYSTEM_SID.casefold()
    administrators_sid = _ADMINISTRATORS_SID.casefold()
    trusted = {core_sid, system_sid, administrators_sid}
    if policy is _HandleAclPolicy.NATIVE_VOLUME_ROOT:
        if actual_owner not in {
            system_sid,
            _TRUSTED_INSTALLER_SID.casefold(),
        }:
            _emit_volume_root_diagnostic(
                diagnostic_sink,
                "rejected",
                "volume_root.owner_not_system",
                {
                    **(diagnostic_details or {}),
                    "observed_owner_sid": owner_sid,
                    "expected_owner_sid": _SYSTEM_SID,
                },
                run_id=diagnostic_run_id,
            )
            raise WindowsIdentityError("Native volume root owner is not trusted")
    elif policy is _HandleAclPolicy.HYBRID_PROGRAM_FILES_DIRECTORY:
        if (
            actual_owner != _TRUSTED_INSTALLER_SID.casefold()
            or type(group_sid) is not str
            or group_sid.casefold() != _TRUSTED_INSTALLER_SID.casefold()
            or core_sid != _HYBRID_CORE_SERVICE_SID.casefold()
            or miner_sid != _HYBRID_MINER_SERVICE_SID.casefold()
        ):
            raise WindowsIdentityError(
                "Hybrid Program Files owner, group, or service identity is invalid"
            )
    elif policy in {
        _HandleAclPolicy.HYBRID_RUNTIME_ROOT_DIRECTORY,
        _HandleAclPolicy.HYBRID_CORE_BIN_DIRECTORY,
        _HandleAclPolicy.HYBRID_CORE_EXECUTABLE_FILE,
        _HandleAclPolicy.HYBRID_PYTHON_DIRECTORY,
        _HandleAclPolicy.HYBRID_PYTHON_DEPENDENCY_FILE,
        _HandleAclPolicy.HYBRID_MINER_BIN_DIRECTORY,
        _HandleAclPolicy.HYBRID_MINER_NATIVE_IMAGE_FILE,
    }:
        if (
            actual_owner != system_sid
            or core_sid != _HYBRID_CORE_SERVICE_SID.casefold()
            or miner_sid != _HYBRID_MINER_SERVICE_SID.casefold()
        ):
            raise WindowsIdentityError(
                "Hybrid executable-path owner or service identity is invalid"
            )
    elif policy in {
        _HandleAclPolicy.NATIVE_RUNTIME_INTERMEDIATE,
        _HandleAclPolicy.NATIVE_PACKAGE_DIRECTORY,
        _HandleAclPolicy.NATIVE_CORE_BIN_DIRECTORY,
        _HandleAclPolicy.NATIVE_CORE_EXECUTABLE_FILE,
        _HandleAclPolicy.NATIVE_RUNTIME_INPUT_FILE,
        _HandleAclPolicy.NATIVE_IMAGE_FILE,
        _HandleAclPolicy.NATIVE_WORKER_IMAGE_FILE,
    }:
        if actual_owner != administrators_sid:
            raise WindowsIdentityError(
                "Native runtime directory owner is not trusted"
            )
    elif policy is _HandleAclPolicy.NATIVE_WALLET_PREPARATION_BASE_DATADIR:
        if actual_owner != administrators_sid:
            raise WindowsIdentityError(
                "Wallet-preparation base datadir owner is not Administrators"
            )
    elif policy in {
        _HandleAclPolicy.NATIVE_TESTNET_SUBMISSION_BASE_DATADIR,
        _HandleAclPolicy.NATIVE_TESTNET_SUBMISSION_CHAIN_DIRECTORY,
    }:
        if actual_owner != administrators_sid:
            raise WindowsIdentityError(
                "Native TESTNET submission directory owner is not Administrators"
            )
    elif policy in {
        _HandleAclPolicy.NATIVE_WALLET_BACKUP_DIRECTORY,
        _HandleAclPolicy.NATIVE_WALLET_BACKUP_FILE,
    } and actual_owner != core_sid:
        raise WindowsIdentityError(
            "Wallet backup owner does not match the Core account"
        )
    elif core_owned and actual_owner != core_sid:
        raise WindowsIdentityError("RPC cookie owner does not match the Core account")
    elif not core_owned and actual_owner not in trusted:
        raise WindowsIdentityError("Windows parent directory owner is not trusted")

    if policy is _HandleAclPolicy.NATIVE_VOLUME_ROOT:
        _validate_native_volume_root_acl_entries(
            owner_sid,
            entries,
            miner_cookie_reader_sid,
            diagnostic_sink=diagnostic_sink,
            run_id=diagnostic_run_id,
            diagnostic_details=diagnostic_details,
        )
        return
    if policy in {
        _HandleAclPolicy.HYBRID_PROGRAM_FILES_DIRECTORY,
        _HandleAclPolicy.HYBRID_RUNTIME_ROOT_DIRECTORY,
        _HandleAclPolicy.HYBRID_CORE_BIN_DIRECTORY,
        _HandleAclPolicy.HYBRID_CORE_EXECUTABLE_FILE,
        _HandleAclPolicy.HYBRID_PYTHON_DIRECTORY,
        _HandleAclPolicy.HYBRID_PYTHON_DEPENDENCY_FILE,
        _HandleAclPolicy.HYBRID_MINER_BIN_DIRECTORY,
        _HandleAclPolicy.HYBRID_MINER_NATIVE_IMAGE_FILE,
    }:
        _validate_hybrid_executable_path_acl_entries(
            owner_sid,
            group_sid,
            entries,
            policy,
        )
        return
    if policy in {
        _HandleAclPolicy.NATIVE_OWNER_AUTH_DIRECTORY,
        _HandleAclPolicy.NATIVE_OWNER_AUTH_FILE,
    }:
        is_directory = policy is _HandleAclPolicy.NATIVE_OWNER_AUTH_DIRECTORY
        if directory != is_directory or cookie or core_owned:
            raise WindowsIdentityError("Owner auth ACL policy is out of scope")
        if (
            owner_sid.casefold() != _ADMINISTRATORS_SID.casefold()
            or core_owner_sid.casefold() != _NATIVE_RUNTIME_CORE_OWNER_SID.casefold()
            or miner_cookie_reader_sid.casefold() != _NATIVE_RUNTIME_MINER_READER_SID.casefold()
            or len(entries) != 4
        ):
            raise WindowsIdentityError("Owner auth ACL identity is invalid")

        if is_directory:
            expected = {
                (0, 3, 0x1200A9, core_owner_sid.casefold()),
                (0, 0, 0x1200A0, miner_cookie_reader_sid.casefold()),
                (0, 19, 0x1F01FF, _SYSTEM_SID.casefold()),
                (0, 19, 0x1F01FF, _ADMINISTRATORS_SID.casefold()),
            }
        else:
            expected = {
                (0, 16, 0x1200A9, core_owner_sid.casefold()),
                (0, 0, 0x120089, miner_cookie_reader_sid.casefold()),
                (0, 16, 0x1F01FF, _SYSTEM_SID.casefold()),
                (0, 16, 0x1F01FF, _ADMINISTRATORS_SID.casefold()),
            }

        actual = [
            (entry.ace_type, entry.flags, entry.mask, entry.sid.casefold())
            for entry in entries
        ]
        if len(set(actual)) != 4 or set(actual) != expected:
            raise WindowsIdentityError("Owner auth DACL does not match reviewed permissions")
        return

    if policy is _HandleAclPolicy.NATIVE_RUNTIME_INPUT_FILE:
        _validate_native_runtime_input_file_acl_entries(
            owner_sid,
            entries,
            core_owner_sid,
            miner_cookie_reader_sid,
        )
        return
    if policy is _HandleAclPolicy.NATIVE_RUNTIME_INTERMEDIATE:
        _validate_native_runtime_intermediate_acl_entries(
            owner_sid,
            entries,
            miner_cookie_reader_sid,
            dacl_protected,
        )
        return
    if policy is _HandleAclPolicy.NATIVE_TESTNET_INHERITED_DIRECTORY:
        _validate_native_testnet_inherited_directory_acl_entries(
            owner_sid,
            entries,
            core_owner_sid,
            miner_cookie_reader_sid,
            dacl_protected,
        )
        return
    if policy is _HandleAclPolicy.NATIVE_TESTNET_SUBMISSION_BASE_DATADIR:
        _validate_native_testnet_submission_base_datadir_acl_entries(
            owner_sid,
            entries,
            core_owner_sid,
            miner_cookie_reader_sid,
            dacl_protected,
        )
        return
    if policy is _HandleAclPolicy.NATIVE_TESTNET_SUBMISSION_CHAIN_DIRECTORY:
        _validate_native_testnet_submission_chain_directory_acl_entries(
            owner_sid,
            entries,
            core_owner_sid,
            miner_cookie_reader_sid,
            dacl_protected,
        )
        return
    if policy is _HandleAclPolicy.NATIVE_TESTNET_SUBMISSION_COOKIE_FILE:
        _validate_native_testnet_submission_cookie_acl_entries(
            owner_sid,
            entries,
            core_owner_sid,
            miner_cookie_reader_sid,
            dacl_protected,
        )
        return
    if policy is _HandleAclPolicy.NATIVE_PACKAGE_DIRECTORY:
        _validate_native_package_directory_acl_entries(
            owner_sid,
            entries,
            miner_cookie_reader_sid,
        )
        return
    if policy is _HandleAclPolicy.NATIVE_CORE_BIN_DIRECTORY:
        _validate_native_core_bin_directory_acl_entries(
            owner_sid,
            entries,
            miner_cookie_reader_sid,
            dacl_protected,
        )
        return
    if policy is _HandleAclPolicy.NATIVE_CORE_EXECUTABLE_FILE:
        _validate_native_core_executable_file_acl_entries(
            owner_sid,
            entries,
            miner_cookie_reader_sid,
            dacl_protected,
        )
        return
    if policy is _HandleAclPolicy.NATIVE_IMAGE_FILE:
        _validate_native_image_file_acl_entries(
            owner_sid,
            entries,
            miner_cookie_reader_sid,
        )
        return
    if policy is _HandleAclPolicy.NATIVE_WORKER_IMAGE_FILE:
        _validate_native_worker_image_file_acl_entries(
            owner_sid,
            entries,
            miner_cookie_reader_sid,
        )
        return
    if policy is _HandleAclPolicy.NATIVE_WALLET_PREPARATION_BASE_DATADIR:
        _validate_native_wallet_preparation_base_datadir_acl_entries(
            owner_sid,
            entries,
            core_owner_sid,
            miner_cookie_reader_sid,
            dacl_protected,
        )
        return
    if policy is _HandleAclPolicy.NATIVE_WALLET_BACKUP_PARENT:
        _validate_native_wallet_backup_parent_acl_entries(
            owner_sid,
            entries,
            core_owner_sid,
            miner_cookie_reader_sid,
        )
        return
    if policy in {
        _HandleAclPolicy.NATIVE_WALLET_BACKUP_DIRECTORY,
        _HandleAclPolicy.NATIVE_WALLET_BACKUP_FILE,
    }:
        _validate_native_wallet_backup_acl_entries(
            owner_sid,
            entries,
            core_owner_sid,
            directory=directory,
            dacl_protected=dacl_protected,
        )
        return
    if policy is _HandleAclPolicy.INDEPENDENT_NATIVE_DIRECTORY:
        if actual_owner not in {system_sid, administrators_sid}:
            raise WindowsIdentityError(
                "Independent native-directory owner is not trusted"
            )
        for entry in entries:
            if (
                type(entry.ace_type) is not int
                or type(entry.flags) is not int
                or type(entry.mask) is not int
                or not isinstance(entry.sid, str)
                or entry.ace_type != 0
            ):
                raise WindowsIdentityError(
                    "Independent native-directory ACL entry is malformed"
                )
            allowed_flags = frozenset({
                0, 1, 2, 3, 4, 5, 6, 7,
                16, 17, 18, 19, 20, 21, 22, 23,
            })
            if entry.flags not in allowed_flags:
                raise WindowsIdentityError(
                    "Independent native-directory ACL flags are unsupported"
                )
            if entry.flags & 0x08:
                raise WindowsIdentityError(
                    "Independent native-directory inherit-only ACE is unsupported"
                )
            if entry.flags & 0x04 and not (entry.flags & 0x03):
                raise WindowsIdentityError(
                    "Independent native-directory no-propagate ACE lacks inheritance semantics"
                )
            sid = entry.sid.casefold()
            if sid in {system_sid, administrators_sid}:
                continue
            if sid not in {core_sid, miner_sid}:
                raise WindowsIdentityError(
                    "Independent native-directory ACL grants access to an unapproved SID"
                )
            if (
                entry.mask & _UNTRUSTED_WRITE_MASK
                or entry.mask & ~0x001200A9
            ):
                raise WindowsIdentityError(
                    "Independent native-directory ACL grants modification rights"
                )
        return
    if policy is _HandleAclPolicy.INDEPENDENT_NATIVE_IMAGE_FILE:
        if actual_owner != administrators_sid:
            raise WindowsIdentityError(
                "Independent native-image owner is not Administrators"
            )
        for entry in entries:
            if (
                type(entry.ace_type) is not int
                or type(entry.flags) is not int
                or type(entry.mask) is not int
                or not isinstance(entry.sid, str)
                or entry.ace_type != 0
            ):
                raise WindowsIdentityError(
                    "Independent native-image ACL entry is malformed"
                )
            if entry.flags not in (0, 16):
                raise WindowsIdentityError(
                    "Independent native-image ACL flags are unsupported"
                )
            sid = entry.sid.casefold()
            if sid in {system_sid, administrators_sid}:
                continue
            if sid not in {core_sid, miner_sid}:
                raise WindowsIdentityError(
                    "Independent native-image ACL grants access to an unapproved SID"
                )
            if (
                entry.mask & _UNTRUSTED_WRITE_MASK
                or entry.mask & ~0x001200A9
            ):
                raise WindowsIdentityError(
                    "Independent native-image ACL grants modification rights"
                )
        return
    if policy is _HandleAclPolicy.INDEPENDENT_CORE_BIN_DIRECTORY:
        if actual_owner != administrators_sid:
            raise WindowsIdentityError(
                "Independent Core directory owner is not Administrators"
            )
        for entry in entries:
            if (
                type(entry.ace_type) is not int
                or type(entry.flags) is not int
                or type(entry.mask) is not int
                or not isinstance(entry.sid, str)
                or entry.ace_type != 0
            ):
                raise WindowsIdentityError(
                    "Independent Core directory ACL entry is malformed"
                )
            allowed_flags = frozenset({
                0, 1, 2, 3, 16, 17, 18, 19,
                4, 5, 6, 7, 20, 21, 22, 23,
            })
            if entry.flags not in allowed_flags:
                raise WindowsIdentityError(
                    "Independent Core directory ACL flags are unsupported"
                )
            if entry.flags & 0x08:
                raise WindowsIdentityError(
                    "Independent Core directory inherit-only ACE is unsupported"
                )
            if entry.flags & 0x04 and not (entry.flags & 0x03):
                raise WindowsIdentityError(
                    "Independent Core directory no-propagate ACE lacks inheritance semantics"
                )
            sid = entry.sid.casefold()
            if sid in {system_sid, administrators_sid}:
                continue
            if sid not in {core_sid, miner_sid}:
                raise WindowsIdentityError(
                    "Independent Core directory grants access to an unapproved SID"
                )
            if (
                entry.mask & _UNTRUSTED_WRITE_MASK
                or entry.mask & ~0x001200A9
            ):
                raise WindowsIdentityError(
                    "Independent Core directory grants modification rights"
                )
        return
    if policy is _HandleAclPolicy.INDEPENDENT_CORE_EXECUTABLE_FILE:
        if actual_owner != administrators_sid:
            raise WindowsIdentityError(
                "Independent Core executable owner is not Administrators"
            )
        for entry in entries:
            if (
                type(entry.ace_type) is not int
                or type(entry.flags) is not int
                or type(entry.mask) is not int
                or not isinstance(entry.sid, str)
                or entry.ace_type != 0
                or entry.flags not in (0, 16)
            ):
                raise WindowsIdentityError(
                    "Independent Core executable ACL entry is malformed"
                )
            sid = entry.sid.casefold()
            if sid in {system_sid, administrators_sid}:
                continue
            if sid not in {core_sid, miner_sid}:
                raise WindowsIdentityError(
                    "Independent Core executable grants access to an unapproved SID"
                )
            if (
                entry.mask & _UNTRUSTED_WRITE_MASK
                or entry.mask & ~0x001200A9
            ):
                raise WindowsIdentityError(
                    "Independent Core executable grants modification rights"
                )
        return
    if policy is _HandleAclPolicy.INDEPENDENT_RPC_DIRECTORY:
        if actual_owner != core_sid:
            raise WindowsIdentityError(
                "Independent RPC directory owner does not match the Core SID"
            )
        for entry in entries:
            if (
                type(entry.ace_type) is not int
                or type(entry.flags) is not int
                or type(entry.mask) is not int
                or not isinstance(entry.sid, str)
                or entry.ace_type != 0
            ):
                raise WindowsIdentityError(
                    "Independent RPC directory ACL entry is malformed"
                )
            allowed_flags = frozenset({
                0, 1, 2, 3, 16, 17, 18, 19,
                4, 5, 6, 7, 20, 21, 22, 23,
            })
            if entry.flags not in allowed_flags:
                raise WindowsIdentityError(
                    "Independent RPC directory ACL flags are unsupported"
                )
            if entry.flags & 0x08:
                raise WindowsIdentityError(
                    "Independent RPC directory inherit-only ACE is unsupported"
                )
            if entry.flags & 0x04 and not (entry.flags & 0x03):
                raise WindowsIdentityError(
                    "Independent RPC directory no-propagate ACE lacks inheritance semantics"
                )
            sid = entry.sid.casefold()
            if sid in {system_sid, administrators_sid}:
                continue
            if sid == core_sid:
                if entry.mask & ~0x001301BF:
                    raise WindowsIdentityError(
                        "Independent RPC CoreOwner directory ACE is unsupported"
                    )
                continue
            if sid == miner_sid:
                if (
                    entry.mask & _UNTRUSTED_WRITE_MASK
                    or entry.mask & ~0x001200A9
                ):
                    raise WindowsIdentityError(
                        "Independent RPC MinerReader directory access is excessive"
                    )
                continue
            raise WindowsIdentityError(
                "Independent RPC directory grants access to an unapproved SID"
            )
        return
    if policy is _HandleAclPolicy.INDEPENDENT_RPC_COOKIE_FILE:
        if actual_owner != core_sid:
            raise WindowsIdentityError(
                "Independent RPC cookie owner does not match the Core SID"
            )
        for entry in entries:
            if (
                type(entry.ace_type) is not int
                or type(entry.flags) is not int
                or type(entry.mask) is not int
                or not isinstance(entry.sid, str)
                or entry.ace_type != 0
                or entry.flags not in (0, 16)
            ):
                raise WindowsIdentityError(
                    "Independent RPC cookie ACL entry is malformed"
                )
            sid = entry.sid.casefold()
            if sid in {system_sid, administrators_sid}:
                continue
            if sid == core_sid:
                if entry.mask & ~0x001F01FF:
                    raise WindowsIdentityError(
                        "Independent RPC CoreOwner cookie ACE is unsupported"
                    )
                continue
            if sid == miner_sid:
                if (
                    entry.mask & _UNTRUSTED_WRITE_MASK
                    or entry.mask & ~0x00120089
                ):
                    raise WindowsIdentityError(
                        "Independent RPC MinerReader cookie access is excessive"
                    )
                continue
            raise WindowsIdentityError(
                "Independent RPC cookie grants access to an unapproved SID"
            )
        return

    for entry in entries:
        if (
            type(entry.ace_type) is not int
            or type(entry.flags) is not int
            or type(entry.mask) is not int
            or not isinstance(entry.sid, str)
        ):
            raise WindowsIdentityError("Windows ACL entry is malformed")
        if entry.ace_type != 0 or entry.flags != 0:
            raise WindowsIdentityError("Unsupported Windows ACL entry type")
        mask = entry.mask
        sid = entry.sid.casefold()
        if sid in trusted:
            continue
        if sid != miner_sid:
            raise WindowsIdentityError("Windows ACL grants access to an unapproved SID")
        if policy is _HandleAclPolicy.NATIVE_PACKAGE_DIRECTORY:
            allowed_mask = _MINER_NATIVE_PACKAGE_DIRECTORY_MASK
        else:
            allowed_mask = (
                _MINER_DIRECTORY_TRAVERSE_MASK
                if directory
                else _MINER_FILE_READ_MASK
                if cookie
                else _MINER_EXECUTABLE_MASK
            )
        if mask & _UNTRUSTED_WRITE_MASK or mask & ~allowed_mask:
            raise WindowsIdentityError("Miner ACL grants access beyond read and traversal")


def _validate_hybrid_executable_path_acl_entries(
    owner_sid: str,
    group_sid: str | None,
    entries: list[_WindowsAclAce] | tuple[_WindowsAclAce, ...],
    policy: _HandleAclPolicy,
) -> None:
    if (
        type(owner_sid) is not str
        or not _SID_RE.fullmatch(owner_sid)
        or not isinstance(entries, (list, tuple))
    ):
        raise WindowsIdentityError(
            "Hybrid executable-path ACL identity or entries are malformed"
        )
    system = _SYSTEM_SID.casefold()
    administrators = _ADMINISTRATORS_SID.casefold()
    trusted_installer = _TRUSTED_INSTALLER_SID.casefold()
    core = _HYBRID_CORE_SERVICE_SID.casefold()
    miner = _HYBRID_MINER_SERVICE_SID.casefold()
    creator_owner = _CREATOR_OWNER_SID.casefold()
    all_packages = _ALL_APPLICATION_PACKAGES_SID.casefold()
    restricted_packages = _ALL_RESTRICTED_APPLICATION_PACKAGES_SID.casefold()

    if policy is _HandleAclPolicy.HYBRID_PROGRAM_FILES_DIRECTORY:
        if (
            owner_sid.casefold() != trusted_installer
            or type(group_sid) is not str
            or group_sid.casefold() != trusted_installer
        ):
            raise WindowsIdentityError(
                "Hybrid Program Files owner or group is invalid"
            )
        expected = [
            (0, 0x0B, 0x10000000, creator_owner),
            (0, 0x0B, 0x10000000, system),
            (0, 0, 0x001301BF, system),
            (0, 0x0B, 0x10000000, administrators),
            (0, 0, 0x001301BF, administrators),
            (0, 0x0B, 0xA0000000, _BUILTIN_USERS_SID.casefold()),
            (0, 0, 0x001200A9, _BUILTIN_USERS_SID.casefold()),
            (0, 0x0A, 0x10000000, trusted_installer),
            (0, 0, 0x001F01FF, trusted_installer),
            (0, 0, 0x001200A9, all_packages),
            (0, 0x0B, 0xA0000000, all_packages),
            (0, 0, 0x001200A9, restricted_packages),
            (0, 0x0B, 0xA0000000, restricted_packages),
        ]
    elif policy is _HandleAclPolicy.HYBRID_RUNTIME_ROOT_DIRECTORY:
        expected = [
            (0, 0x03, 0x001F01FF, system),
            (0, 0x03, 0x001F01FF, administrators),
            (0, 0, 0x001200A0, core),
            (0, 0, 0x001200A0, miner),
        ]
    elif policy is _HandleAclPolicy.HYBRID_CORE_BIN_DIRECTORY:
        from provisioning.acl_policy import ACCESS_MASKS, hybrid_core_directory_miner_rule

        rule = hybrid_core_directory_miner_rule(miner)
        (right,) = rule.rights
        expected = [
            (0, 0x03, 0x001F01FF, system),
            (0, 0x03, 0x001F01FF, administrators),
            (0, 0x03, 0x001200A9, core),
            (0, 0, ACCESS_MASKS[right], rule.identity),
        ]
    elif policy is _HandleAclPolicy.HYBRID_CORE_EXECUTABLE_FILE:
        from provisioning.acl_policy import (
            ACCESS_MASKS,
            hybrid_core_executable_miner_rule,
        )

        miner_rule = hybrid_core_executable_miner_rule(miner)
        (right,) = miner_rule.rights
        expected = [
            (0, 0, 0x001F01FF, system),
            (0, 0, 0x001F01FF, administrators),
            (0, 0, 0x001200A9, core),
            (0, 0, ACCESS_MASKS[right], miner_rule.identity),
        ]
    elif policy is _HandleAclPolicy.HYBRID_PYTHON_DIRECTORY:
        expected = [
            (0, 0x03, 0x001F01FF, system),
            (0, 0x03, 0x001F01FF, administrators),
            (0, 0x03, 0x001200A9, core),
            (0, 0x03, 0x001200A9, miner),
        ]
    elif policy is _HandleAclPolicy.HYBRID_PYTHON_DEPENDENCY_FILE:
        expected = [
            (0, 0, 0x001F01FF, system),
            (0, 0, 0x001F01FF, administrators),
            (0, 0, 0x001200A9, core),
            (0, 0, 0x001200A9, miner),
        ]
    elif policy is _HandleAclPolicy.HYBRID_MINER_BIN_DIRECTORY:
        expected = [
            (0, 0x03, 0x001F01FF, system),
            (0, 0x03, 0x001F01FF, administrators),
            (0, 0x03, 0x001200A9, miner),
        ]
    elif policy is _HandleAclPolicy.HYBRID_MINER_NATIVE_IMAGE_FILE:
        expected = [
            (0, 0, 0x001F01FF, system),
            (0, 0, 0x001F01FF, administrators),
            (0, 0, 0x001200A9, miner),
        ]
    else:
        raise WindowsIdentityError("Hybrid executable-path ACL policy is invalid")

    actual = []
    for entry in entries:
        if (
            type(entry.ace_type) is not int
            or type(entry.flags) is not int
            or type(entry.mask) is not int
            or type(entry.sid) is not str
            or not _SID_RE.fullmatch(entry.sid)
            or not 0 < entry.mask <= 0xFFFFFFFF
        ):
            raise WindowsIdentityError(
                "Hybrid executable-path ACE is malformed"
            )
        actual.append(
            (entry.ace_type, entry.flags, entry.mask, entry.sid.casefold())
        )

    # Win32 can reorder these allow-only ACEs when returning a handle DACL.
    matches = len(actual) == len(set(actual)) and set(actual) == set(expected)
    if not matches:
        raise WindowsIdentityError(
            "Hybrid executable-path DACL does not match the reviewed ACL"
        )


def _validate_native_runtime_input_file_acl_entries(
    owner_sid: str,
    entries: list[_WindowsAclAce] | tuple[_WindowsAclAce, ...],
    core_owner_sid: str,
    miner_cookie_reader_sid: str,
) -> None:
    if (
        not isinstance(owner_sid, str)
        or owner_sid.casefold() != _ADMINISTRATORS_SID.casefold()
        or not isinstance(core_owner_sid, str)
        or core_owner_sid.casefold() != _NATIVE_RUNTIME_CORE_OWNER_SID.casefold()
        or not isinstance(miner_cookie_reader_sid, str)
        or miner_cookie_reader_sid.casefold()
        != _NATIVE_RUNTIME_MINER_READER_SID.casefold()
        or not isinstance(entries, (list, tuple))
        or len(entries) != 4
    ):
        raise WindowsIdentityError("Native runtime-input ACL identity is invalid")

    expected = {
        (0, 0, 0x001F01FF, _SYSTEM_SID.casefold()),
        (0, 0, 0x001F01FF, _ADMINISTRATORS_SID.casefold()),
        (
            0,
            0,
            _NATIVE_IMAGE_OWNER_READER_MASK,
            _NATIVE_RUNTIME_CORE_OWNER_SID.casefold(),
        ),
        (
            0,
            0,
            _MINER_FILE_READ_MASK,
            _NATIVE_RUNTIME_MINER_READER_SID.casefold(),
        ),
    }
    actual = []
    for entry in entries:
        if (
            type(entry.ace_type) is not int
            or type(entry.flags) is not int
            or type(entry.mask) is not int
            or not isinstance(entry.sid, str)
            or not _SID_RE.fullmatch(entry.sid)
            or not 0 < entry.mask <= 0xFFFFFFFF
        ):
            raise WindowsIdentityError(
                "Native runtime-input ACE is malformed"
            )
        actual.append(
            (entry.ace_type, entry.flags, entry.mask, entry.sid.casefold())
        )
    if len(set(actual)) != len(actual) or set(actual) != expected:
        raise WindowsIdentityError(
            "Native runtime-input DACL does not match the reviewed ACL"
        )


def _validate_native_volume_root_acl_entries(
    owner_sid: str,
    entries: list[_WindowsAclAce] | tuple[_WindowsAclAce, ...],
    miner_cookie_reader_sid: str,
    *,
    diagnostic_sink=None,
    run_id=None,
    diagnostic_details=None,
) -> None:
    details = dict(diagnostic_details or {})
    details["observed_owner_sid"] = (
        owner_sid if isinstance(owner_sid, str) else type(owner_sid).__name__
    )
    if not isinstance(owner_sid, str):
        _emit_volume_root_diagnostic(
            diagnostic_sink,
            "rejected",
            "volume_root.owner_sid_type",
            details,
            run_id=run_id,
        )
        raise WindowsIdentityError("Native volume-root ACL is invalid")
    if not _SID_RE.fullmatch(owner_sid):
        _emit_volume_root_diagnostic(
            diagnostic_sink,
            "rejected",
            "volume_root.owner_sid_malformed",
            details,
            run_id=run_id,
        )
        raise WindowsIdentityError("Native volume-root ACL is invalid")
    if owner_sid.casefold() not in {
        _SYSTEM_SID.casefold(),
        _TRUSTED_INSTALLER_SID.casefold(),
    }:
        _emit_volume_root_diagnostic(
            diagnostic_sink,
            "rejected",
            "volume_root.owner_not_system",
            details,
            run_id=run_id,
        )
        raise WindowsIdentityError("Native volume-root ACL is invalid")
    if not isinstance(miner_cookie_reader_sid, str):
        _emit_volume_root_diagnostic(
            diagnostic_sink,
            "rejected",
            "volume_root.reader_sid_type",
            details,
            run_id=run_id,
        )
        raise WindowsIdentityError("Native volume-root ACL is invalid")
    if not _SID_RE.fullmatch(miner_cookie_reader_sid):
        _emit_volume_root_diagnostic(
            diagnostic_sink,
            "rejected",
            "volume_root.reader_sid_malformed",
            details,
            run_id=run_id,
        )
        raise WindowsIdentityError("Native volume-root ACL is invalid")
    if not entries:
        _emit_volume_root_diagnostic(
            diagnostic_sink,
            "rejected",
            "volume_root.dacl_empty",
            details,
            run_id=run_id,
        )
        raise WindowsIdentityError("Native volume-root ACL is invalid")

    trusted_sids = {
        _SYSTEM_SID.casefold(),
        _ADMINISTRATORS_SID.casefold(),
    }
    allowed_sids = trusted_sids | {
        _AUTHENTICATED_USERS_SID.casefold(),
        _BUILTIN_USERS_SID.casefold(),
        miner_cookie_reader_sid.casefold(),
    } | set(_NATIVE_VOLUME_ROOT_CAPABILITY_POLICIES)
    seen = set()
    for index, entry in enumerate(entries):
        ace_details = dict(details)
        ace_details.update({
            "ace_index": index,
            "ace_type": getattr(entry, "ace_type", None),
            "ace_flags": getattr(entry, "flags", None),
            "ace_sid": getattr(entry, "sid", None),
            "access_mask": getattr(entry, "mask", None),
        })
        if type(entry.ace_type) is not int:
            _emit_volume_root_diagnostic(
                diagnostic_sink, "rejected", "volume_root.ace_type_invalid",
                ace_details, run_id=run_id,
            )
            raise WindowsIdentityError("Native volume-root ACE is malformed")
        if type(entry.flags) is not int:
            _emit_volume_root_diagnostic(
                diagnostic_sink, "rejected", "volume_root.ace_flags_invalid",
                ace_details, run_id=run_id,
            )
            raise WindowsIdentityError("Native volume-root ACE is malformed")
        if type(entry.mask) is not int:
            _emit_volume_root_diagnostic(
                diagnostic_sink, "rejected", "volume_root.ace_mask_invalid",
                ace_details, run_id=run_id,
            )
            raise WindowsIdentityError("Native volume-root ACE is malformed")
        if not isinstance(entry.sid, str):
            _emit_volume_root_diagnostic(
                diagnostic_sink, "rejected", "volume_root.ace_sid_type",
                ace_details, run_id=run_id,
            )
            raise WindowsIdentityError("Native volume-root ACE is malformed")
        if not _SID_RE.fullmatch(entry.sid):
            _emit_volume_root_diagnostic(
                diagnostic_sink, "rejected", "volume_root.ace_sid_malformed",
                ace_details, run_id=run_id,
            )
            raise WindowsIdentityError("Native volume-root ACE is malformed")
        if not 0 < entry.mask <= 0xFFFFFFFF:
            _emit_volume_root_diagnostic(
                diagnostic_sink, "rejected", "volume_root.ace_mask_out_of_range",
                ace_details, run_id=run_id,
            )
            raise WindowsIdentityError("Native volume-root ACE is malformed")
        if entry.ace_type != 0:
            _emit_volume_root_diagnostic(
                diagnostic_sink, "rejected", "volume_root.ace_type_unsupported",
                ace_details, run_id=run_id,
            )
            raise WindowsIdentityError("Native volume-root ACE type is unsupported")
        if entry.flags not in _NATIVE_VOLUME_ROOT_ALLOWED_FLAGS:
            _emit_volume_root_diagnostic(
                diagnostic_sink, "rejected", "volume_root.ace_flags_unsupported",
                ace_details, run_id=run_id,
            )
            raise WindowsIdentityError("Native volume-root ACE flags are unsupported")

        sid = entry.sid.casefold()
        if sid not in allowed_sids:
            _emit_volume_root_diagnostic(
                diagnostic_sink, "rejected", "volume_root.ace_sid_unapproved",
                ace_details, run_id=run_id,
            )
            raise WindowsIdentityError("Native volume root grants access to an unapproved SID")
        key = sid, entry.flags
        if key in seen:
            _emit_volume_root_diagnostic(
                diagnostic_sink, "rejected", "volume_root.ace_duplicate",
                ace_details, run_id=run_id,
            )
            raise WindowsIdentityError("Native volume-root DACL contains duplicate ACEs")
        seen.add(key)

        if sid in _NATIVE_VOLUME_ROOT_CAPABILITY_POLICIES:
            expected_cap_mask = _NATIVE_VOLUME_ROOT_CAPABILITY_POLICIES[sid]
            if (
                entry.flags != 0
                or entry.mask != expected_cap_mask
            ):
                _emit_volume_root_diagnostic(
                    diagnostic_sink,
                    "rejected",
                    "volume_root.capability_ace_unsupported",
                    ace_details,
                    run_id=run_id,
                )
                raise WindowsIdentityError(
                    "Native volume-root capability ACE is unsupported"
                )
            continue

        if sid in trusted_sids:
            if entry.mask & ~_NATIVE_VOLUME_ROOT_TRUSTED_MASK:
                _emit_volume_root_diagnostic(
                    diagnostic_sink,
                    "rejected",
                    "volume_root.trusted_ace_mask_unsupported",
                    ace_details,
                    run_id=run_id,
                )
                raise WindowsIdentityError(
                    "Native volume-root trusted ACE mask is unsupported"
                )
            continue

        if entry.flags in _NATIVE_VOLUME_ROOT_INHERIT_ONLY_FLAGS:
            if sid == _AUTHENTICATED_USERS_SID.casefold():
                valid_mask = (
                    entry.mask == _NATIVE_VOLUME_ROOT_AUTHENTICATED_USERS_INHERIT_MASK
                )
            elif sid == _BUILTIN_USERS_SID.casefold():
                valid_mask = entry.mask in (
                    _NATIVE_VOLUME_ROOT_BUILTIN_USERS_MASK,
                    _NATIVE_VOLUME_ROOT_BUILTIN_USERS_INHERIT_MASK,
                )
            else:
                valid_mask = not (
                    entry.mask & ~_MINER_DIRECTORY_TRAVERSE_MASK
                )
            if not valid_mask:
                if sid == _AUTHENTICATED_USERS_SID.casefold():
                    predicate = "volume_root.authenticated_users_inherit_mask"
                elif sid == _BUILTIN_USERS_SID.casefold():
                    predicate = "volume_root.builtin_users_inherit_mask"
                else:
                    predicate = "volume_root.miner_inherit_mask"
                _emit_volume_root_diagnostic(
                    diagnostic_sink,
                    "rejected",
                    predicate,
                    ace_details,
                    run_id=run_id,
                )
                raise WindowsIdentityError(
                    "Native volume-root inherit-only ACE mask is unsupported"
                )
            continue

        if entry.flags in {0x01, 0x02, 0x03}:
            if sid == _AUTHENTICATED_USERS_SID.casefold():
                valid_mask = (
                    entry.mask
                    in {
                        _NATIVE_VOLUME_ROOT_AUTHENTICATED_USERS_INHERIT_MASK,
                        _NATIVE_VOLUME_ROOT_BUILTIN_USERS_MASK,
                    }
                    or not (entry.mask & ~_MINER_DIRECTORY_TRAVERSE_MASK)
                )
            elif sid == _BUILTIN_USERS_SID.casefold():
                valid_mask = (
                    entry.mask
                    in {
                        _NATIVE_VOLUME_ROOT_BUILTIN_USERS_MASK,
                        _NATIVE_VOLUME_ROOT_BUILTIN_USERS_INHERIT_MASK,
                    }
                    or not (entry.mask & ~_MINER_DIRECTORY_TRAVERSE_MASK)
                )
            else:
                valid_mask = not (
                    entry.mask & ~_MINER_DIRECTORY_TRAVERSE_MASK
                )
        elif sid == _AUTHENTICATED_USERS_SID.casefold():
            # A root-only create-directory ACE cannot modify an existing child
            # and does not propagate to the protected executable's ancestors.
            valid_mask = (
                entry.mask in {
                    _NATIVE_VOLUME_ROOT_AUTHENTICATED_USERS_MASK,
                    _NATIVE_VOLUME_ROOT_CREATE_SUBDIRECTORY_MASK,
                }
                or not (entry.mask & ~_MINER_DIRECTORY_TRAVERSE_MASK)
            )
        elif sid == _BUILTIN_USERS_SID.casefold():
            valid_mask = not (
                entry.mask & ~_NATIVE_VOLUME_ROOT_BUILTIN_USERS_MASK
            )
        else:
            valid_mask = not (entry.mask & ~_MINER_DIRECTORY_TRAVERSE_MASK)
        if not valid_mask:
            if sid == _AUTHENTICATED_USERS_SID.casefold():
                predicate = "volume_root.authenticated_users_mask"
            elif sid == _BUILTIN_USERS_SID.casefold():
                predicate = "volume_root.builtin_users_mask"
            else:
                predicate = "volume_root.miner_effective_mask"
            _emit_volume_root_diagnostic(
                diagnostic_sink,
                "rejected",
                predicate,
                ace_details,
                run_id=run_id,
            )
            raise WindowsIdentityError(
                "Native volume-root effective ACE grants unapproved permissions"
            )
    _emit_volume_root_diagnostic(
        diagnostic_sink,
        "verified",
        "volume_root.acl_verified",
        {
            **details,
            "ace_count": len(entries),
            "dacl_present": True,
        },
        run_id=run_id,
    )


def _emit_volume_root_diagnostic(
    sink,
    outcome,
    failure_predicate,
    details,
    *,
    run_id=None,
):
    if sink is None:
        return
    try:
        from core.windows_service_host import emit_runtime_diagnostic

        payload = dict(details)
        payload["failure_predicate"] = failure_predicate
        payload["diagnostic_id"] = failure_predicate
        if outcome == "rejected":
            payload.setdefault("exception_type", "WindowsIdentityError")
        elif outcome == "api_failed":
            payload.setdefault("exception_type", "NativeApiError")
        emit_runtime_diagnostic(
            sink,
            component="executable_volume_root_acl",
            operation="executable_volume_root_acl",
            outcome=outcome,
            details=payload,
            run_id=run_id,
        )
    except Exception as diagnostic_error:
        import sys

        print(
            "HYBRID_SERVICE_DIAGNOSTICS=UNAVAILABLE "
            "component=executable_volume_root_acl "
            f"error_type={type(diagnostic_error).__name__}",
            file=sys.stderr,
        )


def _validate_native_runtime_intermediate_acl_entries(
    owner_sid: str,
    entries: list[_WindowsAclAce] | tuple[_WindowsAclAce, ...],
    miner_cookie_reader_sid: str,
    dacl_protected: bool | None,
) -> None:
    if (
        not isinstance(owner_sid, str)
        or owner_sid.casefold() != _ADMINISTRATORS_SID.casefold()
        or miner_cookie_reader_sid.casefold()
        != _NATIVE_RUNTIME_MINER_READER_SID.casefold()
        or dacl_protected is not True
        or len(entries) != 4
    ):
        raise WindowsIdentityError(
            "Native runtime-intermediate ACL identity is invalid"
        )

    expected = {
        (
            0,
            _NATIVE_RUNTIME_INHERITANCE_FLAGS,
            _NATIVE_RUNTIME_TRUSTED_INHERITANCE_MASK,
            _SYSTEM_SID.casefold(),
        ),
        (
            0,
            _NATIVE_RUNTIME_INHERITANCE_FLAGS,
            _NATIVE_RUNTIME_TRUSTED_INHERITANCE_MASK,
            _ADMINISTRATORS_SID.casefold(),
        ),
        (
            0,
            0,
            _NATIVE_RUNTIME_CORE_OWNER_MASK,
            _NATIVE_RUNTIME_CORE_OWNER_SID.casefold(),
        ),
        (
            0,
            0,
            _NATIVE_RUNTIME_MINER_READER_MASK,
            _NATIVE_RUNTIME_MINER_READER_SID.casefold(),
        ),
    }
    actual = set()
    for entry in entries:
        if (
            type(entry.ace_type) is not int
            or type(entry.flags) is not int
            or type(entry.mask) is not int
            or not isinstance(entry.sid, str)
            or not _SID_RE.fullmatch(entry.sid)
            or not 0 < entry.mask <= 0xFFFFFFFF
        ):
            raise WindowsIdentityError(
                "Native runtime-intermediate ACE is malformed"
            )
        actual.add(
            (entry.ace_type, entry.flags, entry.mask, entry.sid.casefold())
        )
    if len(actual) != len(entries):
        raise WindowsIdentityError(
            "Native runtime-intermediate DACL contains duplicate ACEs"
        )
    if actual != expected:
        raise WindowsIdentityError(
            "Native runtime-intermediate DACL does not match the reviewed ACL"
        )


def _validate_native_testnet_inherited_directory_acl_entries(
    owner_sid: str,
    entries: list[_WindowsAclAce] | tuple[_WindowsAclAce, ...],
    core_owner_sid: str,
    miner_cookie_reader_sid: str,
    dacl_protected: bool | None,
) -> None:
    if (
        not isinstance(owner_sid, str)
        or not _SID_RE.fullmatch(owner_sid)
        or owner_sid.casefold() != _NATIVE_RUNTIME_CORE_OWNER_SID.casefold()
        or core_owner_sid.casefold() != _NATIVE_RUNTIME_CORE_OWNER_SID.casefold()
        or miner_cookie_reader_sid.casefold()
        != _NATIVE_RUNTIME_MINER_READER_SID.casefold()
        or dacl_protected is not False
        or not isinstance(entries, (list, tuple))
        or len(entries) != 3
    ):
        raise WindowsIdentityError(
            "Native TESTNET descendant ACL identity is invalid"
        )

    expected = {
        (
            0,
            _NATIVE_TESTNET_BASE_DATADIR_INHERITED_FLAGS,
            _NATIVE_TESTNET_BASE_DATADIR_CORE_OWNER_MASK,
            _NATIVE_RUNTIME_CORE_OWNER_SID.casefold(),
        ),
        (
            0,
            _NATIVE_TESTNET_BASE_DATADIR_INHERITED_FLAGS,
            _NATIVE_RUNTIME_TRUSTED_INHERITANCE_MASK,
            _SYSTEM_SID.casefold(),
        ),
        (
            0,
            _NATIVE_TESTNET_BASE_DATADIR_INHERITED_FLAGS,
            _NATIVE_RUNTIME_TRUSTED_INHERITANCE_MASK,
            _ADMINISTRATORS_SID.casefold(),
        ),
    }
    actual = []
    for entry in entries:
        if (
            type(entry.ace_type) is not int
            or type(entry.flags) is not int
            or type(entry.mask) is not int
            or not isinstance(entry.sid, str)
            or not _SID_RE.fullmatch(entry.sid)
            or not 0 < entry.mask <= 0xFFFFFFFF
        ):
            raise WindowsIdentityError(
                "Native TESTNET descendant ACE is malformed"
            )
        actual.append(
            (entry.ace_type, entry.flags, entry.mask, entry.sid.casefold())
        )
    if len(set(actual)) != len(actual) or set(actual) != expected:
        raise WindowsIdentityError(
            "Native TESTNET descendant DACL does not match the reviewed ACL"
        )


def _validate_native_testnet_submission_base_datadir_acl_entries(
    owner_sid: str,
    entries: list[_WindowsAclAce] | tuple[_WindowsAclAce, ...],
    core_owner_sid: str,
    miner_cookie_reader_sid: str,
    dacl_protected: bool | None,
) -> None:
    if (
        not isinstance(owner_sid, str)
        or owner_sid.casefold() != _ADMINISTRATORS_SID.casefold()
        or core_owner_sid.casefold() != _NATIVE_RUNTIME_CORE_OWNER_SID.casefold()
        or miner_cookie_reader_sid.casefold()
        != _NATIVE_RUNTIME_MINER_READER_SID.casefold()
        or dacl_protected is not False
        or not isinstance(entries, (list, tuple))
        or len(entries) != 4
    ):
        raise WindowsIdentityError(
            "Native TESTNET submission base-datadir ACL identity is invalid"
        )
    expected = {
        (
            0,
            _NATIVE_RUNTIME_INHERITANCE_FLAGS,
            _NATIVE_TESTNET_BASE_DATADIR_CORE_OWNER_MASK,
            _NATIVE_RUNTIME_CORE_OWNER_SID.casefold(),
        ),
        (
            0,
            0,
            _NATIVE_TESTNET_SUBMISSION_MINER_DIRECTORY_MASK,
            _NATIVE_RUNTIME_MINER_READER_SID.casefold(),
        ),
        (
            0,
            _NATIVE_TESTNET_BASE_DATADIR_INHERITED_FLAGS,
            _NATIVE_RUNTIME_TRUSTED_INHERITANCE_MASK,
            _SYSTEM_SID.casefold(),
        ),
        (
            0,
            _NATIVE_TESTNET_BASE_DATADIR_INHERITED_FLAGS,
            _NATIVE_RUNTIME_TRUSTED_INHERITANCE_MASK,
            _ADMINISTRATORS_SID.casefold(),
        ),
    }
    actual = []
    for entry in entries:
        if (
            type(entry.ace_type) is not int
            or type(entry.flags) is not int
            or type(entry.mask) is not int
            or not isinstance(entry.sid, str)
            or not _SID_RE.fullmatch(entry.sid)
            or not 0 < entry.mask <= 0xFFFFFFFF
        ):
            raise WindowsIdentityError(
                "Native TESTNET submission base-datadir ACE is malformed"
            )
        actual.append(
            (entry.ace_type, entry.flags, entry.mask, entry.sid.casefold())
        )
    if len(set(actual)) != len(actual) or set(actual) != expected:
        raise WindowsIdentityError(
            "Native TESTNET submission base-datadir DACL does not match the reviewed ACL"
        )


def _validate_native_testnet_submission_chain_directory_acl_entries(
    owner_sid: str,
    entries: list[_WindowsAclAce] | tuple[_WindowsAclAce, ...],
    core_owner_sid: str,
    miner_cookie_reader_sid: str,
    dacl_protected: bool | None,
) -> None:
    if (
        not isinstance(owner_sid, str)
        or owner_sid.casefold() != _ADMINISTRATORS_SID.casefold()
        or core_owner_sid.casefold() != _NATIVE_RUNTIME_CORE_OWNER_SID.casefold()
        or miner_cookie_reader_sid.casefold()
        != _NATIVE_RUNTIME_MINER_READER_SID.casefold()
        or dacl_protected is not False
        or not isinstance(entries, (list, tuple))
        or len(entries) != 4
    ):
        raise WindowsIdentityError(
            "Native TESTNET submission chain-directory ACL identity is invalid"
        )
    expected = {
        (
            0,
            _NATIVE_TESTNET_BASE_DATADIR_INHERITED_FLAGS,
            _NATIVE_TESTNET_BASE_DATADIR_CORE_OWNER_MASK,
            _NATIVE_RUNTIME_CORE_OWNER_SID.casefold(),
        ),
        (
            0,
            0,
            _NATIVE_TESTNET_SUBMISSION_MINER_DIRECTORY_MASK,
            _NATIVE_RUNTIME_MINER_READER_SID.casefold(),
        ),
        (
            0,
            _NATIVE_TESTNET_BASE_DATADIR_INHERITED_FLAGS,
            _NATIVE_RUNTIME_TRUSTED_INHERITANCE_MASK,
            _SYSTEM_SID.casefold(),
        ),
        (
            0,
            _NATIVE_TESTNET_BASE_DATADIR_INHERITED_FLAGS,
            _NATIVE_RUNTIME_TRUSTED_INHERITANCE_MASK,
            _ADMINISTRATORS_SID.casefold(),
        ),
    }
    actual = []
    for entry in entries:
        if (
            type(entry.ace_type) is not int
            or type(entry.flags) is not int
            or type(entry.mask) is not int
            or not isinstance(entry.sid, str)
            or not _SID_RE.fullmatch(entry.sid)
            or not 0 < entry.mask <= 0xFFFFFFFF
        ):
            raise WindowsIdentityError(
                "Native TESTNET submission chain-directory ACE is malformed"
            )
        actual.append(
            (entry.ace_type, entry.flags, entry.mask, entry.sid.casefold())
        )
    if len(set(actual)) != len(actual) or set(actual) != expected:
        raise WindowsIdentityError(
            "Native TESTNET submission chain-directory DACL does not match the reviewed ACL"
        )


def _validate_native_testnet_submission_cookie_acl_entries(
    owner_sid: str,
    entries: list[_WindowsAclAce] | tuple[_WindowsAclAce, ...],
    core_owner_sid: str,
    miner_cookie_reader_sid: str,
    dacl_protected: bool | None,
) -> None:
    if (
        not isinstance(owner_sid, str)
        or owner_sid.casefold() != _NATIVE_RUNTIME_CORE_OWNER_SID.casefold()
        or core_owner_sid.casefold() != _NATIVE_RUNTIME_CORE_OWNER_SID.casefold()
        or miner_cookie_reader_sid.casefold()
        != _NATIVE_RUNTIME_MINER_READER_SID.casefold()
        or dacl_protected is not False
        or not isinstance(entries, (list, tuple))
        or len(entries) != 4
    ):
        raise WindowsIdentityError(
            "Native TESTNET submission cookie ACL identity is invalid"
        )
    expected = {
        (
            0,
            _NATIVE_IMAGE_INHERITED_FLAG,
            _NATIVE_TESTNET_BASE_DATADIR_CORE_OWNER_MASK,
            _NATIVE_RUNTIME_CORE_OWNER_SID.casefold(),
        ),
        (
            0,
            0,
            _NATIVE_TESTNET_SUBMISSION_MINER_COOKIE_MASK,
            _NATIVE_RUNTIME_MINER_READER_SID.casefold(),
        ),
        (
            0,
            _NATIVE_IMAGE_INHERITED_FLAG,
            _NATIVE_RUNTIME_TRUSTED_INHERITANCE_MASK,
            _SYSTEM_SID.casefold(),
        ),
        (
            0,
            _NATIVE_IMAGE_INHERITED_FLAG,
            _NATIVE_RUNTIME_TRUSTED_INHERITANCE_MASK,
            _ADMINISTRATORS_SID.casefold(),
        ),
    }
    actual = []
    for entry in entries:
        if (
            type(entry.ace_type) is not int
            or type(entry.flags) is not int
            or type(entry.mask) is not int
            or not isinstance(entry.sid, str)
            or not _SID_RE.fullmatch(entry.sid)
            or not 0 < entry.mask <= 0xFFFFFFFF
        ):
            raise WindowsIdentityError(
                "Native TESTNET submission cookie ACE is malformed"
            )
        actual.append(
            (entry.ace_type, entry.flags, entry.mask, entry.sid.casefold())
        )
    if len(set(actual)) != len(actual) or set(actual) != expected:
        raise WindowsIdentityError(
            "Native TESTNET submission cookie DACL does not match the reviewed ACL"
        )


def _validate_native_wallet_preparation_base_datadir_acl_entries(
    owner_sid: str,
    entries: list[_WindowsAclAce] | tuple[_WindowsAclAce, ...],
    core_owner_sid: str,
    miner_cookie_reader_sid: str,
    dacl_protected: bool | None,
) -> None:
    if (
        not isinstance(owner_sid, str)
        or not _SID_RE.fullmatch(owner_sid)
        or owner_sid.casefold() != _ADMINISTRATORS_SID.casefold()
        or core_owner_sid.casefold() != _NATIVE_RUNTIME_CORE_OWNER_SID.casefold()
        or miner_cookie_reader_sid.casefold()
        != _NATIVE_RUNTIME_MINER_READER_SID.casefold()
        or dacl_protected is not False
        or not isinstance(entries, (list, tuple))
        or len(entries) != 3
    ):
        raise WindowsIdentityError(
            "Wallet-preparation base-datadir ACL identity is invalid"
        )

    expected = {
        (
            0,
            _NATIVE_RUNTIME_INHERITANCE_FLAGS,
            _NATIVE_TESTNET_BASE_DATADIR_CORE_OWNER_MASK,
            _NATIVE_RUNTIME_CORE_OWNER_SID.casefold(),
        ),
        (
            0,
            _NATIVE_TESTNET_BASE_DATADIR_INHERITED_FLAGS,
            _NATIVE_RUNTIME_TRUSTED_INHERITANCE_MASK,
            _SYSTEM_SID.casefold(),
        ),
        (
            0,
            _NATIVE_TESTNET_BASE_DATADIR_INHERITED_FLAGS,
            _NATIVE_RUNTIME_TRUSTED_INHERITANCE_MASK,
            _ADMINISTRATORS_SID.casefold(),
        ),
    }
    actual = []
    for entry in entries:
        if (
            type(entry.ace_type) is not int
            or type(entry.flags) is not int
            or type(entry.mask) is not int
            or not isinstance(entry.sid, str)
            or not _SID_RE.fullmatch(entry.sid)
            or not 0 < entry.mask <= 0xFFFFFFFF
        ):
            raise WindowsIdentityError(
                "Wallet-preparation base-datadir ACE is malformed"
            )
        actual.append(
            (entry.ace_type, entry.flags, entry.mask, entry.sid.casefold())
        )
    if len(set(actual)) != len(actual) or set(actual) != expected:
        raise WindowsIdentityError(
            "Wallet-preparation base-datadir DACL does not match the reviewed ACL"
        )


def _validate_native_wallet_backup_parent_acl_entries(
    owner_sid: str,
    entries: list[_WindowsAclAce] | tuple[_WindowsAclAce, ...],
    core_owner_sid: str,
    miner_cookie_reader_sid: str,
) -> None:
    trusted_owners = {
        core_owner_sid.casefold(),
        _SYSTEM_SID.casefold(),
        _ADMINISTRATORS_SID.casefold(),
    }
    allowed_sids = trusted_owners | {
        miner_cookie_reader_sid.casefold(),
        _AUTHENTICATED_USERS_SID.casefold(),
        _BUILTIN_USERS_SID.casefold(),
    }
    if (
        not isinstance(owner_sid, str)
        or not _SID_RE.fullmatch(owner_sid)
        or owner_sid.casefold() not in trusted_owners
        or not entries
    ):
        raise WindowsIdentityError("Wallet-backup parent ACL identity is invalid")

    seen: set[tuple[str, int]] = set()
    for entry in entries:
        if (
            type(entry.ace_type) is not int
            or type(entry.flags) is not int
            or type(entry.mask) is not int
            or not isinstance(entry.sid, str)
            or not _SID_RE.fullmatch(entry.sid)
            or entry.ace_type != 0
            or entry.flags not in {0, 0x10, 0x11, 0x12, 0x13}
            or not 0 < entry.mask <= 0xFFFFFFFF
        ):
            raise WindowsIdentityError("Wallet-backup parent ACE is invalid")
        sid = entry.sid.casefold()
        if sid not in allowed_sids or (sid, entry.flags) in seen:
            raise WindowsIdentityError(
                "Wallet-backup parent ACL contains an unapproved or duplicate ACE"
            )
        seen.add((sid, entry.flags))
        if sid not in trusted_owners and (
            entry.mask & _UNTRUSTED_WRITE_MASK
            or entry.mask & ~_MINER_DIRECTORY_TRAVERSE_MASK
        ):
            raise WindowsIdentityError(
                "Wallet-backup parent grants untrusted write access"
            )


def _validate_native_wallet_backup_acl_entries(
    owner_sid: str,
    entries: list[_WindowsAclAce] | tuple[_WindowsAclAce, ...],
    core_owner_sid: str,
    *,
    directory: bool,
    dacl_protected: bool | None,
) -> None:
    expected_flags = (
        _NATIVE_WALLET_BACKUP_INHERITANCE_FLAGS
        if directory
        else _NATIVE_WALLET_BACKUP_INHERITED_FLAG
    )
    expected_protection = directory
    if (
        not isinstance(owner_sid, str)
        or not _SID_RE.fullmatch(owner_sid)
        or owner_sid.casefold() != core_owner_sid.casefold()
        or dacl_protected is not expected_protection
        or len(entries) != 2
    ):
        raise WindowsIdentityError("Wallet-backup ACL identity is invalid")

    expected = {
        (
            0,
            expected_flags,
            _NATIVE_WALLET_BACKUP_FULL_CONTROL,
            core_owner_sid.casefold(),
        ),
        (
            0,
            expected_flags,
            _NATIVE_WALLET_BACKUP_FULL_CONTROL,
            _SYSTEM_SID.casefold(),
        ),
    }
    actual = []
    for entry in entries:
        if (
            type(entry.ace_type) is not int
            or type(entry.flags) is not int
            or type(entry.mask) is not int
            or not isinstance(entry.sid, str)
            or not _SID_RE.fullmatch(entry.sid)
            or not 0 < entry.mask <= 0xFFFFFFFF
        ):
            raise WindowsIdentityError("Wallet-backup ACE is malformed")
        actual.append(
            (entry.ace_type, entry.flags, entry.mask, entry.sid.casefold())
        )
    if len(set(actual)) != len(actual) or set(actual) != expected:
        raise WindowsIdentityError(
            "Wallet-backup DACL does not match the approved exact ACL"
        )


def _validate_native_core_bin_directory_acl_entries(
    owner_sid: str,
    entries: list[_WindowsAclAce] | tuple[_WindowsAclAce, ...],
    miner_cookie_reader_sid: str,
    dacl_protected: bool | None,
) -> None:
    if (
        not isinstance(owner_sid, str)
        or owner_sid.casefold() != _ADMINISTRATORS_SID.casefold()
        or miner_cookie_reader_sid.casefold()
        != _NATIVE_RUNTIME_MINER_READER_SID.casefold()
        or dacl_protected is not False
        or len(entries) != 4
    ):
        raise WindowsIdentityError(
            "Native core-bin ACL identity is invalid"
        )

    expected = {
        (
            0,
            0x13,
            _NATIVE_RUNTIME_TRUSTED_INHERITANCE_MASK,
            _SYSTEM_SID.casefold(),
        ),
        (
            0,
            0x13,
            _NATIVE_RUNTIME_TRUSTED_INHERITANCE_MASK,
            _ADMINISTRATORS_SID.casefold(),
        ),
        (
            0,
            _NATIVE_RUNTIME_INHERITANCE_FLAGS,
            _NATIVE_IMAGE_OWNER_READER_MASK,
            _NATIVE_RUNTIME_CORE_OWNER_SID.casefold(),
        ),
        (
            0,
            0,
            _NATIVE_RUNTIME_MINER_READER_MASK,
            _NATIVE_RUNTIME_MINER_READER_SID.casefold(),
        ),
    }
    actual = []
    for entry in entries:
        if (
            type(entry.ace_type) is not int
            or type(entry.flags) is not int
            or type(entry.mask) is not int
            or not isinstance(entry.sid, str)
            or not _SID_RE.fullmatch(entry.sid)
            or not 0 < entry.mask <= 0xFFFFFFFF
        ):
            raise WindowsIdentityError("Native core-bin ACE is malformed")
        actual.append(
            (entry.ace_type, entry.flags, entry.mask, entry.sid.casefold())
        )
    if len(set(actual)) != len(actual) or set(actual) != expected:
        raise WindowsIdentityError(
            "Native core-bin DACL does not match the reviewed ACL"
        )


def _validate_native_core_executable_file_acl_entries(
    owner_sid: str,
    entries: list[_WindowsAclAce] | tuple[_WindowsAclAce, ...],
    miner_cookie_reader_sid: str,
    dacl_protected: bool | None,
) -> None:
    if (
        not isinstance(owner_sid, str)
        or owner_sid.casefold() != _ADMINISTRATORS_SID.casefold()
        or miner_cookie_reader_sid.casefold()
        != _NATIVE_RUNTIME_MINER_READER_SID.casefold()
        or dacl_protected is not False
        or len(entries) != 4
    ):
        raise WindowsIdentityError(
            "Native core-executable ACL identity is invalid"
        )

    expected = {
        (
            0,
            _NATIVE_IMAGE_INHERITED_FLAG,
            _NATIVE_IMAGE_OWNER_READER_MASK,
            _NATIVE_RUNTIME_CORE_OWNER_SID.casefold(),
        ),
        (
            0,
            0,
            0x00120089,
            _NATIVE_RUNTIME_MINER_READER_SID.casefold(),
        ),
        (
            0,
            _NATIVE_IMAGE_INHERITED_FLAG,
            _NATIVE_IMAGE_TRUSTED_MASK,
            _SYSTEM_SID.casefold(),
        ),
        (
            0,
            _NATIVE_IMAGE_INHERITED_FLAG,
            _NATIVE_IMAGE_TRUSTED_MASK,
            _ADMINISTRATORS_SID.casefold(),
        ),
    }
    actual = []
    for entry in entries:
        if (
            type(entry.ace_type) is not int
            or type(entry.flags) is not int
            or type(entry.mask) is not int
            or not isinstance(entry.sid, str)
            or not _SID_RE.fullmatch(entry.sid)
            or not 0 < entry.mask <= 0xFFFFFFFF
        ):
            raise WindowsIdentityError(
                "Native core-executable ACE is malformed"
            )
        actual.append(
            (entry.ace_type, entry.flags, entry.mask, entry.sid.casefold())
        )
    if len(set(actual)) != len(actual) or set(actual) != expected:
        raise WindowsIdentityError(
            "Native core-executable DACL does not match the reviewed ACL"
        )


def _validate_native_package_directory_acl_entries(
    owner_sid: str,
    entries: list[_WindowsAclAce] | tuple[_WindowsAclAce, ...],
    miner_cookie_reader_sid: str,
) -> None:
    if (
        not isinstance(owner_sid, str)
        or owner_sid.casefold() != _ADMINISTRATORS_SID.casefold()
        or miner_cookie_reader_sid.casefold()
        != _NATIVE_RUNTIME_MINER_READER_SID.casefold()
        or len(entries) != 4
    ):
        raise WindowsIdentityError(
            "Native package-directory ACL identity is invalid"
        )

    expected = {
        (
            0,
            0x13,
            0x001F01FF,
            _SYSTEM_SID.casefold(),
        ),
        (
            0,
            0x13,
            0x001F01FF,
            _ADMINISTRATORS_SID.casefold(),
        ),
        (
            0,
            0x03,
            _MINER_NATIVE_PACKAGE_DIRECTORY_MASK,
            _NATIVE_RUNTIME_CORE_OWNER_SID.casefold(),
        ),
        (
            0,
            0x03,
            _MINER_NATIVE_PACKAGE_DIRECTORY_MASK,
            _NATIVE_RUNTIME_MINER_READER_SID.casefold(),
        ),
    }
    actual = set()
    for entry in entries:
        if (
            type(entry.ace_type) is not int
            or type(entry.flags) is not int
            or type(entry.mask) is not int
            or not isinstance(entry.sid, str)
            or not _SID_RE.fullmatch(entry.sid)
            or not 0 < entry.mask <= 0xFFFFFFFF
        ):
            raise WindowsIdentityError(
                "Native package-directory ACE is malformed"
            )
        actual.add(
            (entry.ace_type, entry.flags, entry.mask, entry.sid.casefold())
        )
    if len(actual) != len(entries):
        raise WindowsIdentityError(
            "Native package-directory DACL contains duplicate ACEs"
        )
    if actual != expected:
        raise WindowsIdentityError(
            "Native package-directory DACL does not match the reviewed ACL"
        )


def _validate_native_image_file_acl_entries(
    owner_sid: str,
    entries: list[_WindowsAclAce] | tuple[_WindowsAclAce, ...],
    miner_cookie_reader_sid: str,
) -> None:
    if (
        not isinstance(owner_sid, str)
        or owner_sid.casefold() != _ADMINISTRATORS_SID.casefold()
        or miner_cookie_reader_sid.casefold()
        != _NATIVE_RUNTIME_MINER_READER_SID.casefold()
        or len(entries) != 4
    ):
        raise WindowsIdentityError("Native image-file ACL identity is invalid")

    expected = {
        (
            0,
            _NATIVE_IMAGE_INHERITED_FLAG,
            _NATIVE_IMAGE_OWNER_READER_MASK,
            _NATIVE_RUNTIME_CORE_OWNER_SID.casefold(),
        ),
        (
            0,
            _NATIVE_IMAGE_INHERITED_FLAG,
            _NATIVE_IMAGE_OWNER_READER_MASK,
            _NATIVE_RUNTIME_MINER_READER_SID.casefold(),
        ),
        (
            0,
            _NATIVE_IMAGE_INHERITED_FLAG,
            _NATIVE_IMAGE_TRUSTED_MASK,
            _SYSTEM_SID.casefold(),
        ),
        (
            0,
            _NATIVE_IMAGE_INHERITED_FLAG,
            _NATIVE_IMAGE_TRUSTED_MASK,
            _ADMINISTRATORS_SID.casefold(),
        ),
    }
    actual = set()
    for entry in entries:
        if (
            type(entry.ace_type) is not int
            or type(entry.flags) is not int
            or type(entry.mask) is not int
            or not isinstance(entry.sid, str)
            or not _SID_RE.fullmatch(entry.sid)
            or not 0 < entry.mask <= 0xFFFFFFFF
        ):
            raise WindowsIdentityError("Native image-file ACE is malformed")
        actual.add(
            (entry.ace_type, entry.flags, entry.mask, entry.sid.casefold())
        )
    if len(actual) != len(entries):
        raise WindowsIdentityError(
            "Native image-file DACL contains duplicate ACEs"
        )
    if actual != expected:
        raise WindowsIdentityError(
            "Native image-file DACL does not match the reviewed ACL"
        )


def _validate_native_worker_image_file_acl_entries(
    owner_sid: str,
    entries: list[_WindowsAclAce] | tuple[_WindowsAclAce, ...],
    miner_cookie_reader_sid: str,
) -> None:
    if (
        not isinstance(owner_sid, str)
        or owner_sid.casefold() != _ADMINISTRATORS_SID.casefold()
        or miner_cookie_reader_sid.casefold()
        != _NATIVE_RUNTIME_MINER_READER_SID.casefold()
        or not isinstance(entries, (list, tuple))
        or len(entries) != 4
    ):
        raise WindowsIdentityError("Native worker image-file ACL identity is invalid")

    expected = (
        (
            0,
            _NATIVE_IMAGE_INHERITED_FLAG,
            _NATIVE_IMAGE_OWNER_READER_MASK,
            _NATIVE_RUNTIME_CORE_OWNER_SID.casefold(),
        ),
        (
            0,
            _NATIVE_IMAGE_INHERITED_FLAG,
            _NATIVE_IMAGE_OWNER_READER_MASK,
            _NATIVE_RUNTIME_MINER_READER_SID.casefold(),
        ),
        (
            0,
            _NATIVE_IMAGE_INHERITED_FLAG,
            _NATIVE_IMAGE_TRUSTED_MASK,
            _SYSTEM_SID.casefold(),
        ),
        (
            0,
            _NATIVE_IMAGE_INHERITED_FLAG,
            _NATIVE_IMAGE_TRUSTED_MASK,
            _ADMINISTRATORS_SID.casefold(),
        ),
    )
    actual = []
    for entry in entries:
        if (
            type(entry.ace_type) is not int
            or type(entry.flags) is not int
            or type(entry.mask) is not int
            or not isinstance(entry.sid, str)
            or not _SID_RE.fullmatch(entry.sid)
            or not 0 < entry.mask <= 0xFFFFFFFF
        ):
            raise WindowsIdentityError("Native worker image-file ACE is malformed")
        actual.append(
            (entry.ace_type, entry.flags, entry.mask, entry.sid.casefold())
        )
    if tuple(actual) != expected:
        raise WindowsIdentityError(
            "Native worker image-file DACL does not match the reviewed ordered ACL"
        )


def _validate_handle_security(
    handle: int,
    core_owner_sid: str,
    miner_cookie_reader_sid: str,
    *,
    directory: bool,
    cookie: bool = False,
    core_owned: bool = True,
    policy: _HandleAclPolicy = _HandleAclPolicy.STRICT,
) -> None:
    _validate_handle_security_with_policy(
        handle,
        core_owner_sid,
        miner_cookie_reader_sid,
        directory=directory,
        cookie=cookie,
        core_owned=core_owned,
        policy=policy,
    )


def _validate_native_wallet_preparation_base_datadir_security(
    handle: int,
    expected_directory: str | Path,
    final_path: str,
    core_owner_sid: str,
    miner_cookie_reader_sid: str,
) -> None:
    directory = PureWindowsPath(str(expected_directory))
    if (
        _is_volume_root_path(directory)
        or _normalized_windows_path(str(directory))
        != _normalized_windows_path(final_path)
        or core_owner_sid.casefold() != _NATIVE_RUNTIME_CORE_OWNER_SID.casefold()
        or miner_cookie_reader_sid.casefold()
        != _NATIVE_RUNTIME_MINER_READER_SID.casefold()
    ):
        raise WindowsIdentityError(
            "Wallet-preparation base datadir identity could not be verified"
        )
    _validate_handle_security_with_policy(
        handle,
        core_owner_sid,
        miner_cookie_reader_sid,
        directory=True,
        core_owned=False,
        policy=_HandleAclPolicy.NATIVE_WALLET_PREPARATION_BASE_DATADIR,
    )


def _validate_native_testnet_inherited_directory_security(
    handle: int,
    expected_directory: str | Path,
    final_path: str,
    core_owner_sid: str,
    miner_cookie_reader_sid: str,
) -> None:
    directory = PureWindowsPath(str(expected_directory))
    allowed_paths = {
        _normalized_windows_path(str(_NATIVE_TESTNET_CHAIN_DIRECTORY)),
        _normalized_windows_path(str(_NATIVE_TESTNET_WALLET_DIRECTORY)),
    }
    normalized_directory = _normalized_windows_path(str(directory))
    if (
        normalized_directory not in allowed_paths
        or normalized_directory != _normalized_windows_path(final_path)
        or core_owner_sid.casefold() != _NATIVE_RUNTIME_CORE_OWNER_SID.casefold()
        or miner_cookie_reader_sid.casefold()
        != _NATIVE_RUNTIME_MINER_READER_SID.casefold()
    ):
        raise WindowsIdentityError(
            "Native TESTNET descendant directory identity could not be verified"
        )
    _validate_handle_security_with_policy(
        handle,
        core_owner_sid,
        miner_cookie_reader_sid,
        directory=True,
        core_owned=True,
        policy=_HandleAclPolicy.NATIVE_TESTNET_INHERITED_DIRECTORY,
    )


def _validate_native_testnet_submission_base_datadir_security(
    handle: int,
    expected_directory: str | Path,
    final_path: str,
    core_owner_sid: str,
    miner_cookie_reader_sid: str,
) -> None:
    directory = PureWindowsPath(str(expected_directory))
    if (
        _normalized_windows_path(str(directory))
        != _normalized_windows_path(
            str(_NATIVE_TESTNET_CHAIN_DIRECTORY.parent)
        )
        or _normalized_windows_path(str(directory))
        != _normalized_windows_path(final_path)
        or core_owner_sid.casefold() != _NATIVE_RUNTIME_CORE_OWNER_SID.casefold()
        or miner_cookie_reader_sid.casefold()
        != _NATIVE_RUNTIME_MINER_READER_SID.casefold()
    ):
        raise WindowsIdentityError(
            "Native TESTNET submission base-datadir identity could not be verified"
        )
    _validate_handle_security_with_policy(
        handle,
        core_owner_sid,
        miner_cookie_reader_sid,
        directory=True,
        core_owned=False,
        policy=_HandleAclPolicy.NATIVE_TESTNET_SUBMISSION_BASE_DATADIR,
    )


def _validate_native_testnet_submission_chain_directory_security(
    handle: int,
    expected_directory: str | Path,
    final_path: str,
    core_owner_sid: str,
    miner_cookie_reader_sid: str,
) -> None:
    directory = PureWindowsPath(str(expected_directory))
    if (
        _normalized_windows_path(str(directory))
        != _normalized_windows_path(str(_NATIVE_TESTNET_CHAIN_DIRECTORY))
        or _normalized_windows_path(str(directory))
        != _normalized_windows_path(final_path)
        or core_owner_sid.casefold() != _NATIVE_RUNTIME_CORE_OWNER_SID.casefold()
        or miner_cookie_reader_sid.casefold()
        != _NATIVE_RUNTIME_MINER_READER_SID.casefold()
    ):
        raise WindowsIdentityError(
            "Native TESTNET submission chain-directory identity could not be verified"
        )
    _validate_handle_security_with_policy(
        handle,
        core_owner_sid,
        miner_cookie_reader_sid,
        directory=True,
        core_owned=True,
        policy=_HandleAclPolicy.NATIVE_TESTNET_SUBMISSION_CHAIN_DIRECTORY,
    )


def _validate_native_testnet_submission_cookie_security(
    handle: int,
    cookie_path: str | Path,
    final_path: str,
    core_owner_sid: str,
    miner_cookie_reader_sid: str,
) -> None:
    requested = PureWindowsPath(str(cookie_path))
    expected = PureWindowsPath(
        str(_NATIVE_TESTNET_CHAIN_DIRECTORY / ".cookie")
    )
    if (
        _normalized_windows_path(str(requested))
        != _normalized_windows_path(str(expected))
        or _normalized_windows_path(str(requested))
        != _normalized_windows_path(final_path)
        or core_owner_sid.casefold() != _NATIVE_RUNTIME_CORE_OWNER_SID.casefold()
        or miner_cookie_reader_sid.casefold()
        != _NATIVE_RUNTIME_MINER_READER_SID.casefold()
    ):
        raise WindowsIdentityError(
            "Native TESTNET submission cookie identity could not be verified"
        )
    _validate_native_testnet_submission_cookie_handle_security(
        handle,
        core_owner_sid,
        miner_cookie_reader_sid,
    )


def _validate_native_testnet_submission_cookie_handle_security(
    handle: int,
    core_owner_sid: str,
    miner_cookie_reader_sid: str,
) -> None:
    _validate_handle_security_with_policy(
        handle,
        core_owner_sid,
        miner_cookie_reader_sid,
        directory=False,
        cookie=True,
        core_owned=True,
        policy=_HandleAclPolicy.NATIVE_TESTNET_SUBMISSION_COOKIE_FILE,
    )


def _validate_native_volume_root_security(
    handle: int,
    expected_root: str | Path,
    final_path: str,
    miner_cookie_reader_sid: str,
    *,
    diagnostic_sink=None,
    run_id=None,
) -> None:
    root = PureWindowsPath(str(expected_root))
    diagnostic_details = {
        "original_volume_root": str(expected_root),
        "normalized_volume_root": _normalized_windows_path(str(root)),
        "final_volume_root": final_path,
        "normalized_final_volume_root": _normalized_windows_path(final_path),
    }
    if (
        not _is_volume_root_path(root)
        or _normalized_windows_path(str(root)) != _normalized_windows_path(final_path)
    ):
        _emit_volume_root_diagnostic(
            diagnostic_sink,
            "rejected",
            "volume_root.path_identity",
            diagnostic_details,
            run_id=run_id,
        )
        raise WindowsIdentityError("Native volume-root identity could not be verified")
    _validate_handle_security_with_policy(
        handle,
        _SYSTEM_SID,
        miner_cookie_reader_sid,
        directory=True,
        core_owned=False,
        policy=_HandleAclPolicy.NATIVE_VOLUME_ROOT,
        diagnostic_sink=diagnostic_sink,
        diagnostic_run_id=run_id,
        diagnostic_details=diagnostic_details,
    )


def _validate_native_runtime_intermediate_directory_security(
    handle: int,
    expected_directory: str | Path,
    final_path: str,
    miner_cookie_reader_sid: str,
) -> None:
    directory = PureWindowsPath(str(expected_directory))
    expected = _NATIVE_RUNTIME_INTERMEDIATE_DIRECTORY
    if (
        _normalized_windows_path(str(directory))
        != _normalized_windows_path(str(expected))
        or _normalized_windows_path(str(directory))
        != _normalized_windows_path(final_path)
    ):
        raise WindowsIdentityError(
            "Native runtime-intermediate directory identity could not be verified"
        )
    _validate_handle_security_with_policy(
        handle,
        _SYSTEM_SID,
        miner_cookie_reader_sid,
        directory=True,
        core_owned=False,
        policy=_HandleAclPolicy.NATIVE_RUNTIME_INTERMEDIATE,
    )


def _validate_native_core_bin_directory_security(
    handle: int,
    expected_directory: str | Path,
    final_path: str,
    miner_cookie_reader_sid: str,
) -> None:
    directory = PureWindowsPath(str(expected_directory))
    expected = _NATIVE_RUNTIME_CORE_BIN_DIRECTORY
    if (
        _normalized_windows_path(str(directory))
        != _normalized_windows_path(str(expected))
        or _normalized_windows_path(str(directory))
        != _normalized_windows_path(final_path)
    ):
        raise WindowsIdentityError(
            "Native core-bin directory identity could not be verified"
        )
    _validate_handle_security_with_policy(
        handle,
        _SYSTEM_SID,
        miner_cookie_reader_sid,
        directory=True,
        core_owned=False,
        policy=_HandleAclPolicy.NATIVE_CORE_BIN_DIRECTORY,
    )


def _validate_native_core_executable_file_security(
    handle: int,
    expected_file: str | Path,
    final_path: str,
    miner_cookie_reader_sid: str,
) -> None:
    executable = PureWindowsPath(str(expected_file))
    expected = _NATIVE_RUNTIME_CORE_EXECUTABLE
    if (
        _normalized_windows_path(str(executable))
        != _normalized_windows_path(str(expected))
        or _normalized_windows_path(str(executable))
        != _normalized_windows_path(final_path)
    ):
        raise WindowsIdentityError(
            "Native core-executable file identity could not be verified"
        )
    _validate_handle_security_with_policy(
        handle,
        _SYSTEM_SID,
        miner_cookie_reader_sid,
        directory=False,
        core_owned=False,
        policy=_HandleAclPolicy.NATIVE_CORE_EXECUTABLE_FILE,
    )


def _validate_native_package_directory_security(
    handle: int,
    expected_directory: str | Path,
    final_path: str,
    miner_cookie_reader_sid: str,
) -> None:
    directory = PureWindowsPath(str(expected_directory))
    expected = _NATIVE_RUNTIME_PACKAGE_DIRECTORY
    if (
        _normalized_windows_path(str(directory))
        != _normalized_windows_path(str(expected))
        or _normalized_windows_path(str(directory))
        != _normalized_windows_path(final_path)
    ):
        raise WindowsIdentityError("Native package-directory identity could not be verified")
    _validate_handle_security_with_policy(
        handle,
        _SYSTEM_SID,
        miner_cookie_reader_sid,
        directory=True,
        core_owned=False,
        policy=_HandleAclPolicy.NATIVE_PACKAGE_DIRECTORY,
    )


def _validate_native_image_file_security(
    handle: int,
    expected_image: str | Path,
    final_path: str,
    miner_cookie_reader_sid: str,
) -> None:
    image = PureWindowsPath(str(expected_image))
    expected = _NATIVE_RUNTIME_IMAGE_FILE
    if (
        _normalized_windows_path(str(image))
        != _normalized_windows_path(str(expected))
        or _normalized_windows_path(str(image))
        != _normalized_windows_path(final_path)
    ):
        raise WindowsIdentityError(
            "Native image-file identity could not be verified"
        )
    _validate_handle_security_with_policy(
        handle,
        _SYSTEM_SID,
        miner_cookie_reader_sid,
        directory=False,
        core_owned=False,
        policy=_HandleAclPolicy.NATIVE_IMAGE_FILE,
    )


def _validate_native_worker_image_file_security(
    handle: int,
    expected_image: str | Path,
    final_path: str,
    miner_cookie_reader_sid: str,
) -> None:
    image = PureWindowsPath(str(expected_image))
    expected = _NATIVE_RUNTIME_WORKER_IMAGE_FILE
    if (
        _normalized_windows_path(str(image))
        != _normalized_windows_path(str(expected))
        or _normalized_windows_path(str(image))
        != _normalized_windows_path(final_path)
    ):
        raise WindowsIdentityError(
            "Native worker image-file identity could not be verified"
        )
    _validate_handle_security_with_policy(
        handle,
        _SYSTEM_SID,
        miner_cookie_reader_sid,
        directory=False,
        core_owned=False,
        policy=_HandleAclPolicy.NATIVE_WORKER_IMAGE_FILE,
    )


def _is_volume_root_path(path: PureWindowsPath) -> bool:
    return (
        isinstance(path, PureWindowsPath)
        and re.fullmatch(r"[A-Za-z]:", path.drive) is not None
        and path.is_absolute()
        and path == PureWindowsPath(path.anchor)
    )


def _sid_string(sid: ctypes.c_void_p) -> str:
    _, advapi32 = _win32_libraries()
    advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.LPWSTR),
    ]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    text = wintypes.LPWSTR()
    if not advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)):
        _raise_last_error(
            "Windows security identity could not be read",
            native_api="ConvertSidToStringSidW",
        )
    try:
        return text.value
    finally:
        kernel32, _ = _win32_libraries()
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        kernel32.LocalFree(ctypes.cast(text, ctypes.c_void_p))


def _read_windows_handle(handle: int, limit: int) -> bytes:
    kernel32, _ = _win32_libraries()
    kernel32.SetFilePointerEx.argtypes = [
        wintypes.HANDLE,
        ctypes.c_longlong,
        ctypes.POINTER(ctypes.c_longlong),
        wintypes.DWORD,
    ]
    kernel32.SetFilePointerEx.restype = wintypes.BOOL
    if not kernel32.SetFilePointerEx(wintypes.HANDLE(handle), 0, None, 0):
        _raise_last_error("RPC cookie could not be read")
    buffer = ctypes.create_string_buffer(limit)
    read = wintypes.DWORD()
    kernel32.ReadFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    kernel32.ReadFile.restype = wintypes.BOOL
    if not kernel32.ReadFile(
        wintypes.HANDLE(handle), buffer, limit, ctypes.byref(read), None
    ):
        _raise_last_error("RPC cookie could not be read")
    return buffer.raw[: read.value]


def _sha256_windows_handle(handle: int) -> tuple[str, int]:
    kernel32, _ = _win32_libraries()
    kernel32.ReadFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    kernel32.ReadFile.restype = wintypes.BOOL
    digest = hashlib.sha256()
    total = 0
    block_size = 1024 * 1024
    while True:
        buffer = ctypes.create_string_buffer(block_size)
        read = wintypes.DWORD()
        if not kernel32.ReadFile(
            wintypes.HANDLE(handle),
            buffer,
            block_size,
            ctypes.byref(read),
            None,
        ):
            _raise_last_error("Wallet backup could not be hashed")
        if read.value == 0:
            break
        digest.update(buffer.raw[: read.value])
        total += read.value
    return digest.hexdigest().upper(), total


def read_protected_runtime_input(filename: str) -> bytes:
    if not isinstance(filename, str) or filename not in _NATIVE_RUNTIME_INPUT_FILES:
        raise WindowsIdentityError("Protected runtime input name is not approved")
    if os.name != "nt":
        raise WindowsIdentityError("Protected runtime inputs require Windows")
    reader_sid = _current_windows_process_sid()
    if (
        not isinstance(reader_sid, str)
        or not _SID_RE.fullmatch(reader_sid)
        or reader_sid.casefold() != _NATIVE_RUNTIME_MINER_READER_SID.casefold()
    ):
        raise WindowsIdentityError("Protected runtime input reader SID is invalid")

    directory = Path(str(_NATIVE_RUNTIME_PACKAGE_DIRECTORY))
    requested_file = directory / filename
    handles: list[int] = []
    try:
        components = directory.parts
        if not components:
            raise WindowsIdentityError("Protected runtime directory is invalid")
        current = Path(components[0])
        for index, component in enumerate(components):
            if index:
                current = current / component
            handle, final_path = _open_windows_file(
                current,
                directory=True,
                share_write=False,
            )
            handles.append(handle)
            if _normalized_windows_path(final_path) != _normalized_windows_path(
                str(current)
            ):
                raise WindowsIdentityError(
                    "Protected runtime directory contains a reparse point"
                )
            if index == 0:
                _validate_native_volume_root_security(
                    handle,
                    current,
                    final_path,
                    _NATIVE_RUNTIME_MINER_READER_SID,
                )
            elif _normalized_windows_path(str(current)) == _normalized_windows_path(
                str(_NATIVE_RUNTIME_INTERMEDIATE_DIRECTORY)
            ):
                _validate_native_runtime_intermediate_directory_security(
                    handle,
                    current,
                    final_path,
                    _NATIVE_RUNTIME_MINER_READER_SID,
                )
            elif index == len(components) - 1:
                _validate_native_package_directory_security(
                    handle,
                    current,
                    final_path,
                    _NATIVE_RUNTIME_MINER_READER_SID,
                )
            else:
                _validate_handle_security(
                    handle,
                    _SYSTEM_SID,
                    _NATIVE_RUNTIME_MINER_READER_SID,
                    directory=True,
                    core_owned=False,
                )

        file_handle, final_path = _open_windows_file(
            requested_file,
            directory=False,
            share_write=False,
        )
        handles.append(file_handle)
        if _normalized_windows_path(final_path) != _normalized_windows_path(
            str(requested_file)
        ):
            raise WindowsIdentityError("Protected runtime input path changed")
        _validate_handle_security(
            file_handle,
            _NATIVE_RUNTIME_CORE_OWNER_SID,
            _NATIVE_RUNTIME_MINER_READER_SID,
            directory=False,
            cookie=True,
            core_owned=False,
            policy=_HandleAclPolicy.NATIVE_RUNTIME_INPUT_FILE,
        )
        before = _file_info(file_handle)
        if before["links"] != 1 or not 0 < before["size"] <= _MAX_NATIVE_RUNTIME_INPUT_BYTES:
            raise WindowsIdentityError(
                "Protected runtime input is hard-linked, empty, or oversized"
            )
        data = _read_windows_handle(file_handle, _MAX_NATIVE_RUNTIME_INPUT_BYTES + 1)
        after = _file_info(file_handle)
        if (
            _file_identity(before) != _file_identity(after)
            or len(data) != after["size"]
            or len(data) > _MAX_NATIVE_RUNTIME_INPUT_BYTES
        ):
            raise WindowsIdentityError("Protected runtime input changed while read")
        return data
    finally:
        while handles:
            _close_windows_handle(handles.pop())


def _windows_handle_value(handle: int | ctypes.c_void_p | None) -> int | None:
    value = handle.value if isinstance(handle, ctypes.c_void_p) else handle
    invalid_handle = ctypes.c_void_p(-1).value
    pointer_max = (1 << (ctypes.sizeof(ctypes.c_void_p) * 8)) - 1
    if (
        type(value) is not int
        or value in (0, -1, invalid_handle)
        or value < 0
        or value > pointer_max
    ):
        return None
    return value


def _close_windows_handle(handle: int | ctypes.c_void_p | None) -> None:
    value = _windows_handle_value(handle)
    if value is None:
        raise WindowsIdentityError("Windows security handle is invalid")
    kernel32, _ = _win32_libraries()
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    if not kernel32.CloseHandle(wintypes.HANDLE(value)):
        _raise_last_error(
            "Windows security handle could not be closed",
            native_api="CloseHandle",
        )


def _listener_pid_for_accepted_socket(connection: socket.socket, port: int) -> int:
    class _TcpRowOwnerPid(ctypes.Structure):
        _fields_ = [
            ("state", wintypes.DWORD),
            ("local_address", wintypes.DWORD),
            ("local_port", wintypes.DWORD),
            ("remote_address", wintypes.DWORD),
            ("remote_port", wintypes.DWORD),
            ("pid", wintypes.DWORD),
        ]

    kernel32, _ = _win32_libraries()
    iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
    iphlpapi.GetExtendedTcpTable.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.ULONG),
        wintypes.BOOL,
        wintypes.ULONG,
        wintypes.ULONG,
        wintypes.ULONG,
    ]
    iphlpapi.GetExtendedTcpTable.restype = wintypes.DWORD
    try:
        local = connection.getsockname()
        peer = connection.getpeername()
        if local[0] != "127.0.0.1" or peer[0] != "127.0.0.1" or peer[1] != port:
            raise WindowsIdentityError("RPC socket endpoint changed during verification")
    except (OSError, TypeError, IndexError) as exc:
        raise WindowsIdentityError("RPC socket endpoints could not be verified") from exc

    local_port = int(local[1])
    peer_port = int(peer[1])
    for _ in range(20):
        size = wintypes.ULONG()
        status = iphlpapi.GetExtendedTcpTable(
            None, ctypes.byref(size), False, 2, 5, 0
        )
        if status not in (0, 122) or not size.value:
            raise WindowsIdentityError("Windows TCP ownership table is unavailable")
        header_size = ctypes.sizeof(wintypes.DWORD)
        row_size = ctypes.sizeof(_TcpRowOwnerPid)
        capacity = size.value
        if not header_size <= capacity <= header_size + 65536 * row_size:
            raise WindowsIdentityError("Windows TCP ownership table size is invalid")
        table = ctypes.create_string_buffer(capacity)
        status = iphlpapi.GetExtendedTcpTable(
            table, ctypes.byref(size), False, 2, 5, 0
        )
        if status == 122:
            continue
        if status != 0 or not header_size <= size.value <= capacity:
            raise WindowsIdentityError("Windows TCP ownership table is unavailable")
        count = wintypes.DWORD.from_buffer(table).value
        if count > 65536 or header_size + count * row_size > size.value:
            raise WindowsIdentityError("Windows TCP ownership table is malformed")
        base = ctypes.addressof(table) + header_size
        rows = ctypes.cast(base, ctypes.POINTER(_TcpRowOwnerPid))
        owners = []
        for index in range(count):
            row = rows[index]
            state = int(row.state)
            row_local_port = socket.ntohs(int(row.local_port) & 0xFFFF)
            row_remote_port = socket.ntohs(int(row.remote_port) & 0xFFFF)
            row_local_ip = socket.inet_ntoa(struct.pack("=I", int(row.local_address)))
            row_remote_ip = socket.inet_ntoa(struct.pack("=I", int(row.remote_address)))
            if (
                state == 5
                and row_local_ip == peer[0]
                and row_local_port == peer_port
                and row_remote_ip == local[0]
                and row_remote_port == local_port
                and row.pid
            ):
                owners.append(int(row.pid))
        if len(owners) > 1:
            raise WindowsIdentityError("accepted RPC socket has ambiguous ownership")
        if owners:
            try:
                if connection.getsockname() != local or connection.getpeername() != peer:
                    raise WindowsIdentityError("RPC socket endpoint changed during verification")
            except OSError as exc:
                raise WindowsIdentityError("RPC socket endpoints could not be verified") from exc
            return owners[0]
        time.sleep(0.01)
    raise WindowsIdentityError("accepted RPC socket has no verifiable server process")


def _with_process_identity_stage(
    stage: str,
    operation,
    *,
    diagnostic_operation: str | None = None,
):
    try:
        return operation()
    except (WindowsIdentityError, OSError) as exc:
        if getattr(exc, "diagnostic_stage", None) is None:
            exc.diagnostic_stage = stage
        if (
            getattr(exc, "diagnostic_operation", None) is None
            and type(diagnostic_operation) is str
            and re.fullmatch(r"[a-z0-9_]{1,48}", diagnostic_operation)
            is not None
        ):
            exc.diagnostic_operation = diagnostic_operation
        native_error_code = getattr(exc, "winerror", None)
        if (
            getattr(exc, "native_error_code", None) is None
            and type(native_error_code) is int
            and 0 <= native_error_code <= 0xFFFFFFFF
        ):
            exc.native_error_code = native_error_code
        raise


def _inspect_windows_process(
    pid: int,
    core_owner_sid: str,
    miner_cookie_reader_sid: str,
    *,
    diagnostic_sink=None,
) -> ProcessIdentity:
    kernel32, advapi32 = _with_process_identity_stage(
        "managed_core_open_process",
        _win32_libraries,
    )
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE

    def open_process():
        process_handle = kernel32.OpenProcess(0x00001000, False, pid)
        if _windows_handle_value(process_handle) is None:
            _raise_last_error("RPC listener process could not be opened")
        return process_handle

    process = _with_process_identity_stage(
        "managed_core_open_process",
        open_process,
    )
    try:
        image_buffer = ctypes.create_unicode_buffer(32768)
        image_length = wintypes.DWORD(len(image_buffer))
        kernel32.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
        ]
        kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL

        def query_image_path():
            if not kernel32.QueryFullProcessImageNameW(
                process, 0, image_buffer, ctypes.byref(image_length)
            ):
                _raise_last_error(
                    "RPC listener executable could not be identified"
                )
            return image_buffer.value

        executable = _with_process_identity_stage(
            "managed_core_executable_path",
            query_image_path,
        )

        class _FileTime(ctypes.Structure):
            _fields_ = [("low", wintypes.DWORD), ("high", wintypes.DWORD)]

        creation = _FileTime()
        exit_time = _FileTime()
        kernel_time = _FileTime()
        user_time = _FileTime()
        kernel32.GetProcessTimes.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_FileTime),
            ctypes.POINTER(_FileTime),
            ctypes.POINTER(_FileTime),
            ctypes.POINTER(_FileTime),
        ]
        kernel32.GetProcessTimes.restype = wintypes.BOOL
        if not kernel32.GetProcessTimes(
            process,
            ctypes.byref(creation),
            ctypes.byref(exit_time),
            ctypes.byref(kernel_time),
            ctypes.byref(user_time),
        ):
            _with_process_identity_stage(
                "managed_core_pid_creation_time",
                lambda: _raise_last_error(
                    "RPC listener process lifetime could not be verified"
                ),
            )
        created = (int(creation.high) << 32) | int(creation.low)

        owner_sid = _with_process_identity_stage(
            "managed_core_service_sid",
            lambda: _process_token_user_sid(process),
        )

        executable_hash, executable_size = _with_process_identity_stage(
            "executable_integrity",
            lambda: _hash_windows_file(
                Path(executable),
                core_owner_sid,
                miner_cookie_reader_sid,
                diagnostic_sink=diagnostic_sink,
            ),
        )
        command_line = _with_process_identity_stage(
            "managed_core_command_line",
            lambda: _query_process_command_line(
                process,
                pid,
                created,
                executable,
            ),
        )
        return ProcessIdentity(
            pid,
            created,
            executable,
            executable_hash,
            owner_sid,
            command_line,
            executable_size,
        )
    finally:
        _with_process_identity_stage(
            "managed_core_handle_cleanup",
            lambda: _close_windows_handle(process),
        )


def _process_token_user_sid(
    process: int | ctypes.c_void_p, *, allow_current_process_pseudo_handle: bool = False
) -> str:
    _, advapi32 = _win32_libraries()
    token = wintypes.HANDLE()
    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    process_value = _windows_handle_value(process)
    if allow_current_process_pseudo_handle:
        process_value = (
            process.value if isinstance(process, ctypes.c_void_p) else process
        )
        if process_value == -1:
            process_value = ctypes.c_void_p(-1).value
    if process_value in (None, 0) or not advapi32.OpenProcessToken(
        wintypes.HANDLE(process_value), 0x0008, ctypes.byref(token)
    ):
        _raise_last_error("Windows process owner could not be verified")
    if _windows_handle_value(token) is None:
        raise WindowsIdentityError("Windows process owner handle is invalid")
    try:
        needed = wintypes.DWORD()
        advapi32.GetTokenInformation.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.GetTokenInformation.restype = wintypes.BOOL
        advapi32.GetTokenInformation(
            token, 1, None, 0, ctypes.byref(needed)
        )
        if not needed.value or needed.value > 65536:
            raise WindowsIdentityError("Windows process owner could not be verified")
        token_buffer = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(
            token, 1, token_buffer, needed, ctypes.byref(needed)
        ):
            _raise_last_error("Windows process owner could not be verified")
        sid = ctypes.c_void_p.from_buffer(token_buffer).value
        return _sid_string(ctypes.c_void_p(sid))
    finally:
        _close_windows_handle(token)


def _current_windows_process_sid() -> str:
    kernel32, _ = _win32_libraries()
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    process = kernel32.GetCurrentProcess()
    if process is None:
        raise WindowsIdentityError("Miner process handle could not be verified")
    return _process_token_user_sid(
        process, allow_current_process_pseudo_handle=True
    )


def _windows_process_is_alive(
    pid: int,
    creation_time: int,
    *,
    diagnostic_sink=None,
    run_id=None,
) -> bool:
    def emit(outcome, details):
        try:
            from core.windows_service_host import emit_runtime_diagnostic

            emit_runtime_diagnostic(
                diagnostic_sink,
                component="windows_process_liveness",
                operation="verify_process_liveness",
                outcome=outcome,
                details=details,
                run_id=run_id,
            )
        except Exception as diagnostic_error:
            import sys

            print(
                "HYBRID_SERVICE_DIAGNOSTICS=UNAVAILABLE "
                "component=windows_process_liveness "
                f"error_type={type(diagnostic_error).__name__}",
                file=sys.stderr,
            )
            return

    try:
        kernel32, _ = _win32_libraries()
    except Exception as exc:
        emit("api_failed", {
            "failure_predicate": "liveness.win32_library_unavailable",
            "exception_type": type(exc).__name__,
            "process_alive": False,
        })
        raise
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    requested_access = 0x00100000 | 0x00001000
    process = kernel32.OpenProcess(requested_access, False, pid)
    open_error = (
        ctypes.get_last_error()
        if _windows_handle_value(process) is None
        else None
    )
    if _windows_handle_value(process) is None:
        emit("rejected", {
            "failure_predicate": "liveness.open_process_failed",
            "requested_pid": pid,
            "requested_access": requested_access,
            "native_api": "OpenProcess",
            "native_error_code": open_error,
            "process_alive": False,
        })
        return False
    emit("opened", {
        "requested_pid": pid,
        "requested_access": requested_access,
        "open_process_succeeded": True,
    })
    try:
        class _FileTime(ctypes.Structure):
            _fields_ = [("low", wintypes.DWORD), ("high", wintypes.DWORD)]

        created = _FileTime()
        exited = _FileTime()
        kernel_time = _FileTime()
        user_time = _FileTime()
        kernel32.GetProcessTimes.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_FileTime),
            ctypes.POINTER(_FileTime),
            ctypes.POINTER(_FileTime),
            ctypes.POINTER(_FileTime),
        ]
        kernel32.GetProcessTimes.restype = wintypes.BOOL
        kernel32.GetExitCodeProcess.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.DWORD),
        ]
        kernel32.GetExitCodeProcess.restype = wintypes.BOOL
        got_process_times = kernel32.GetProcessTimes(
            process,
            ctypes.byref(created),
            ctypes.byref(exited),
            ctypes.byref(kernel_time),
            ctypes.byref(user_time),
        )
        process_times_error = (
            ctypes.get_last_error() if not got_process_times else None
        )
        if not got_process_times:
            emit("rejected", {
                "failure_predicate": "liveness.get_process_times_failed",
                "requested_pid": pid,
                "requested_creation_time": creation_time,
                "native_api": "GetProcessTimes",
                "native_error_code": process_times_error,
                "process_alive": False,
            })
            return False
        actual_creation = (int(created.high) << 32) | int(created.low)
        if actual_creation != creation_time:
            emit("rejected", {
                "failure_predicate": "liveness.creation_time_mismatch",
                "requested_pid": pid,
                "expected_creation_time": creation_time,
                "observed_creation_time": actual_creation,
                "process_alive": False,
            })
            return False
        exit_code = wintypes.DWORD()
        got_exit_code = bool(
            kernel32.GetExitCodeProcess(process, ctypes.byref(exit_code))
        )
        exit_code_error = ctypes.get_last_error() if not got_exit_code else None
        if not got_exit_code:
            emit("rejected", {
                "failure_predicate": "liveness.get_exit_code_failed",
                "requested_pid": pid,
                "expected_creation_time": creation_time,
                "observed_creation_time": actual_creation,
                "native_api": "GetExitCodeProcess",
                "native_error_code": exit_code_error,
                "process_alive": False,
            })
            return False
        alive = exit_code.value == 259
        emit("verified" if alive else "rejected", {
            "failure_predicate": (
                None if alive else "liveness.process_not_active"
            ),
            "requested_pid": pid,
            "expected_creation_time": creation_time,
            "observed_creation_time": actual_creation,
            "observed_exit_code": int(exit_code.value),
            "process_alive": alive,
        })
        return alive
    finally:
        try:
            _close_windows_handle(process)
        except Exception as exc:
            emit("cleanup_failed", {
                "failure_predicate": "liveness.process_handle_cleanup_failed",
                "exception_type": type(exc).__name__,
                "native_api": getattr(exc, "native_api", None),
                "native_error_code": getattr(
                    exc,
                    "native_error_code",
                    getattr(exc, "winerror", None),
                ),
                "process_alive": False,
            })
            raise


def _hash_windows_file(
    path: Path,
    core_owner_sid: str,
    miner_cookie_reader_sid: str,
    *,
    diagnostic_sink=None,
    run_id=None,
) -> tuple[str, int]:
    parent_handles: list[int] = []
    reviewed_parents = []

    def diagnostic_step(name: str, operation):
        return _with_process_identity_stage(
            "executable_integrity",
            operation,
            diagnostic_operation=name,
        )

    try:
        absolute_path = Path(os.path.abspath(path))
        exact_hybrid_executable = (
            _hybrid_executable_acl_policy(absolute_path)
            is _HandleAclPolicy.HYBRID_CORE_EXECUTABLE_FILE
        )
        if exact_hybrid_executable and (
            core_owner_sid.casefold() != _HYBRID_CORE_SERVICE_SID.casefold()
            or miner_cookie_reader_sid.casefold()
            != _HYBRID_MINER_SERVICE_SID.casefold()
        ):
            raise WindowsIdentityError(
                "Hybrid executable service identity is not the reviewed identity"
            )
        current = Path(absolute_path.parts[0])
        root_handle, root_final = diagnostic_step(
            "executable_volume_root_open",
            lambda: _open_windows_file(
                current, directory=True, share_write=False
            ),
        )
        parent_handles.append(root_handle)
        diagnostic_step(
            "executable_volume_root_acl",
            lambda: _validate_native_volume_root_security(
                root_handle,
                current,
                root_final,
                miner_cookie_reader_sid,
                diagnostic_sink=diagnostic_sink,
                run_id=run_id,
            ),
        )
        if _normalized_windows_path(root_final) != _normalized_windows_path(
            str(current)
        ):
            raise WindowsIdentityError("Core executable parent contains a reparse point")
        for component in absolute_path.parts[1:-1]:
            current = current / component
            parent_handle, parent_final = diagnostic_step(
                "executable_parent_open",
                lambda: _open_windows_file(
                    current, directory=True, share_write=False
                ),
            )
            parent_handles.append(parent_handle)
            normalized = _normalized_windows_path(str(current))
            hybrid_parent_policy = _hybrid_executable_acl_policy(current)
            if exact_hybrid_executable and hybrid_parent_policy in {
                _HandleAclPolicy.HYBRID_PROGRAM_FILES_DIRECTORY,
                _HandleAclPolicy.HYBRID_RUNTIME_ROOT_DIRECTORY,
                _HandleAclPolicy.HYBRID_CORE_BIN_DIRECTORY,
            }:
                diagnostic_step(
                    "executable_parent_acl",
                    lambda: _validate_handle_security(
                        parent_handle,
                        core_owner_sid,
                        miner_cookie_reader_sid,
                        directory=True,
                        core_owned=False,
                        policy=hybrid_parent_policy,
                    ),
                )
                reviewed_parents.append((
                    parent_handle, normalized, hybrid_parent_policy,
                    _file_identity(_file_info(parent_handle)),
                ))
            elif normalized == _normalized_windows_path(
                str(_NATIVE_RUNTIME_INTERMEDIATE_DIRECTORY)
            ):
                diagnostic_step(
                    "executable_parent_acl",
                    lambda: _validate_native_runtime_intermediate_directory_security(
                        parent_handle,
                        current,
                        parent_final,
                        miner_cookie_reader_sid,
                    ),
                )
            elif normalized == _normalized_windows_path(
                str(_NATIVE_RUNTIME_CORE_BIN_DIRECTORY)
            ):
                diagnostic_step(
                    "executable_parent_acl",
                    lambda: _validate_native_core_bin_directory_security(
                        parent_handle,
                        current,
                        parent_final,
                        miner_cookie_reader_sid,
                    ),
                )
            else:
                if normalized == _normalized_windows_path(str(absolute_path.parent)):
                    diagnostic_step(
                        "executable_parent_acl",
                        lambda: _validate_handle_security(
                            parent_handle,
                            core_owner_sid,
                            miner_cookie_reader_sid,
                            directory=True,
                            core_owned=False,
                            policy=_HandleAclPolicy.INDEPENDENT_CORE_BIN_DIRECTORY,
                        ),
                    )
                elif not _normalized_windows_path(str(current)).startswith(
                    _normalized_windows_path(str(_NATIVE_RUNTIME_INTERMEDIATE_DIRECTORY))
                ):
                    diagnostic_step(
                        "executable_parent_acl",
                        lambda: _validate_handle_security(
                            parent_handle,
                            core_owner_sid,
                            miner_cookie_reader_sid,
                            directory=True,
                            core_owned=False,
                            policy=_HandleAclPolicy.INDEPENDENT_NATIVE_DIRECTORY,
                        ),
                    )
                else:
                    diagnostic_step(
                        "executable_parent_acl",
                        lambda: _validate_handle_security(
                            parent_handle,
                            core_owner_sid,
                            miner_cookie_reader_sid,
                            directory=True,
                            core_owned=False,
                        ),
                    )
            if _normalized_windows_path(parent_final) != _normalized_windows_path(
                str(current)
            ):
                raise WindowsIdentityError("Core executable parent contains a reparse point")
        handle, final_path = diagnostic_step(
            "executable_file_open",
            lambda: _open_windows_file(
                absolute_path, directory=False, share_write=False
            ),
        )
        parent_handles.append(handle)
        if _normalized_windows_path(final_path) != _normalized_windows_path(str(path)):
            raise WindowsIdentityError("Core executable path contains a reparse point")
        exact_core_executable = _normalized_windows_path(str(absolute_path)) == _normalized_windows_path(
            str(_NATIVE_RUNTIME_CORE_EXECUTABLE)
        )
        if exact_core_executable:
            diagnostic_step(
                "executable_file_acl",
                lambda: _validate_native_core_executable_file_security(
                    handle,
                    absolute_path,
                    final_path,
                    miner_cookie_reader_sid,
                ),
            )
        elif exact_hybrid_executable:
            diagnostic_step(
                "executable_file_acl",
                lambda: _validate_handle_security(
                    handle,
                    core_owner_sid,
                    miner_cookie_reader_sid,
                    directory=False,
                    core_owned=False,
                    policy=_HandleAclPolicy.HYBRID_CORE_EXECUTABLE_FILE,
                ),
            )
        else:
            diagnostic_step(
                "executable_file_acl",
                lambda: _validate_handle_security(
                    handle,
                    core_owner_sid,
                    miner_cookie_reader_sid,
                    directory=False,
                    core_owned=False,
                    policy=_HandleAclPolicy.INDEPENDENT_CORE_EXECUTABLE_FILE,
                ),
            )
        info = diagnostic_step(
            "executable_file_identity",
            lambda: _file_info(handle),
        )
        if info["links"] != 1 or info["size"] <= 0:
            raise WindowsIdentityError("Core executable is hard-linked")
        hybrid_images = {}
        if exact_hybrid_executable:
            from core.windows_core_process_controller import CORE_STARTUP_CHANNEL_IMAGES

            hybrid_images = dict(CORE_STARTUP_CHANNEL_IMAGES)
            hybrid_images[_NATIVE_RUNTIME_CORE_SHA256] = 8629248
        if (
            (exact_core_executable and info["size"] != INDEPENDENT_CORE_EXECUTABLE_SIZE)
            or (exact_hybrid_executable and info["size"] not in hybrid_images.values())
        ):
            raise WindowsIdentityError("Core executable size does not match the pinned image")
        file_identity = _file_identity(info)
        kernel32, _ = _win32_libraries()
        kernel32.SetFilePointerEx.argtypes = [
            wintypes.HANDLE,
            ctypes.c_longlong,
            ctypes.POINTER(ctypes.c_longlong),
            wintypes.DWORD,
        ]
        kernel32.SetFilePointerEx.restype = wintypes.BOOL
        if not kernel32.SetFilePointerEx(wintypes.HANDLE(handle), 0, None, 0):
            _raise_last_error(
                "Core executable identity could not be verified",
                diagnostic_operation="executable_file_seek",
            )
        kernel32.ReadFile.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.c_void_p,
        ]
        kernel32.ReadFile.restype = wintypes.BOOL
        digest = hashlib.sha256()
        bytes_read_total = 0
        while True:
            buffer = ctypes.create_string_buffer(1024 * 1024)
            read = wintypes.DWORD()
            if not kernel32.ReadFile(
                wintypes.HANDLE(handle),
                buffer,
                len(buffer),
                ctypes.byref(read),
                None,
            ):
                _raise_last_error(
                    "Core executable identity could not be verified",
                    diagnostic_operation="executable_file_read",
                )
            if read.value == 0:
                break
            digest.update(buffer.raw[: read.value])
            bytes_read_total += read.value
            if (
                (exact_core_executable or exact_hybrid_executable)
                and bytes_read_total > info["size"]
            ):
                raise WindowsIdentityError(
                    "Core executable size changed while being hashed"
                )
        after_info = diagnostic_step(
            "executable_file_identity_recheck",
            lambda: _file_info(handle),
        )
        if (
            _file_identity(after_info) != file_identity
            or bytes_read_total != after_info["size"]
        ):
            raise WindowsIdentityError("Core executable identity changed while being read")
        if exact_core_executable:
            diagnostic_step(
                "executable_file_acl_recheck",
                lambda: _validate_native_core_executable_file_security(
                    handle,
                    absolute_path,
                    final_path,
                    miner_cookie_reader_sid,
                ),
            )
        elif exact_hybrid_executable:
            diagnostic_step(
                "executable_file_acl_recheck",
                lambda: _validate_handle_security(
                    handle,
                    core_owner_sid,
                    miner_cookie_reader_sid,
                    directory=False,
                    core_owned=False,
                    policy=_HandleAclPolicy.HYBRID_CORE_EXECUTABLE_FILE,
                ),
            )
        else:
            diagnostic_step(
                "executable_file_acl_recheck",
                lambda: _validate_handle_security(
                    handle,
                    core_owner_sid,
                    miner_cookie_reader_sid,
                    directory=False,
                    core_owned=False,
                    policy=_HandleAclPolicy.INDEPENDENT_CORE_EXECUTABLE_FILE,
                ),
            )
        for parent, expected_path, policy, identity in reviewed_parents:
            parent_info = _file_info(parent)
            if (
                parent_info["attributes"] & 0x400
                or not parent_info["attributes"] & 0x10
                or _file_identity(parent_info) != identity
                or _normalized_windows_path(_final_path(parent)) != expected_path
            ):
                raise WindowsIdentityError("Hybrid executable parent changed while being read")
            diagnostic_step(
                "executable_parent_acl_recheck",
                lambda: _validate_handle_security(
                    parent, core_owner_sid, miner_cookie_reader_sid,
                    directory=True, core_owned=False, policy=policy,
                ),
            )
        digest_hex = digest.hexdigest()
        if exact_hybrid_executable and hybrid_images.get(digest_hex) != bytes_read_total:
            raise WindowsIdentityError("Hybrid Core executable digest or size is not approved")
        return digest_hex, bytes_read_total
    finally:
        first_error: WindowsIdentityError | None = None
        while parent_handles:
            open_handle = parent_handles.pop()
            try:
                diagnostic_step(
                    "executable_handle_close",
                    lambda: _close_windows_handle(open_handle),
                )
            except WindowsIdentityError as exc:
                if first_error is None:
                    first_error = exc
        if first_error is not None:
            raise first_error


def _query_process_command_line(
    process_handle,
    pid: int,
    creation_time: int,
    executable_path: str,
) -> tuple[str, ...]:
    if type(pid) is not int or pid <= 0:
        raise WindowsIdentityError("RPC listener process arguments could not be verified")
    try:
        return query_process_command_line(
            process_handle,
            process_id=pid,
            creation_time=creation_time,
            executable_path=executable_path,
        )
    except ProcessCommandLineError as exc:
        raise WindowsIdentityError(
            "Windows process arguments could not be verified"
        ) from exc


def _windows_command_line_to_argv(command_line: str) -> tuple[str, ...]:
    try:
        return command_line_to_arguments(command_line)
    except ProcessCommandLineError as exc:
        raise WindowsIdentityError(
            "Windows process arguments are malformed"
        ) from exc
