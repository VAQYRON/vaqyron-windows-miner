"""Independent Windows TESTNET runtime configuration."""

from dataclasses import dataclass
from pathlib import PureWindowsPath
import re

from miner.foundation import CHAIN_TYPE, GENESIS_HASH
from miner.testnet_peer_policy import ApprovedTestnetPeerConfig
INDEPENDENT_CORE_OWNER_RPC_WHITELIST = (
    "backupwallet",
    "createwallet",
    "getaddressinfo",
    "getblockchaininfo",
    "getblockhash",
    "getmininginfo",
    "getnewaddress",
    "getwalletinfo",
    "listwalletdir",
    "listwallets",
    "loadwallet",
    "stop",
)


_SID_RE = re.compile(r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+", re.IGNORECASE)
STANDARD_RUNTIME_PROFILE = "independent"
C2_NODE1_RUNTIME_PROFILE = "c2-node1"
INSTALLER_RUNTIME_PROFILE = "installer-coreowner-service"
HP_TRIAL_02_RUNTIME_PROFILE = "hp-trial-02"
C2_RUNTIME_ROOT = r"E:\VAQYRON-SecureRuntime"
INSTALLER_RUNTIME_ROOT = (
    r"C:\ProgramData\VAQYRON-PUBLIC-INSTALLER\VAQYRON-PUBLIC-TRIAL"
)
C2_CORE_OWNER_SID = "S-1-5-21-1054046153-3216043561-937275172-1006"
C2_MINER_READER_SID = "S-1-5-21-1054046153-3216043561-937275172-1007"
_PROTECTED_RUNTIME_ROOTS = (
    PureWindowsPath(r"C:\ProgramData\VAQYRON-PUBLIC-INSTALLER"),
    PureWindowsPath(r"C:\ProgramData\VAQYRON-PUBLIC-TRIAL02"),
    PureWindowsPath(C2_RUNTIME_ROOT),
)
_LEGACY_SIDS = frozenset({
    C2_CORE_OWNER_SID.casefold(),
    C2_MINER_READER_SID.casefold(),
})
_INVALID_FILENAME_CHARS = frozenset('<>"|?*:')
_RESERVED_WINDOWS_NAMES = frozenset({
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{number}" for number in range(1, 10)),
    *(f"LPT{number}" for number in range(1, 10)),
})


@dataclass(frozen=True)
class IndependentRuntimeConfig:
    runtime_root: str
    core_owner_sid: str
    miner_reader_sid: str
    wallet_name: str
    rpc_port: int = 39732
    runtime_profile: str = STANDARD_RUNTIME_PROFILE
    p2p_port: int = 39733

    def __post_init__(self):
        root = PureWindowsPath(self.runtime_root)

        if (
            not root.is_absolute()
            or not re.fullmatch(r"[A-Za-z]:", root.drive)
            or root == PureWindowsPath(root.anchor)
            or ".." in root.parts
            or self.runtime_root.startswith(("\\\\", "\\\\?\\", "\\\\.\\", "\\??\\"))
            or ":" in self.runtime_root.replace(root.drive, "", 1)
            or "\x00" in self.runtime_root
        ):
            raise ValueError("Invalid local runtime directory")

        for part in root.parts[1:]:
            if (
                not part
                or part in (".", "..")
                or part.endswith((" ", "."))
                or any(character in _INVALID_FILENAME_CHARS for character in part)
                or part.split(".", 1)[0].upper() in _RESERVED_WINDOWS_NAMES
            ):
                raise ValueError("Invalid local runtime directory")

        for sid in (self.core_owner_sid, self.miner_reader_sid):
            if not isinstance(sid, str) or not _SID_RE.fullmatch(sid):
                raise ValueError("Dedicated Windows user SID required")

        if self.core_owner_sid == self.miner_reader_sid:
            raise ValueError("Core and Miner identities must differ")

        if self.runtime_profile == C2_NODE1_RUNTIME_PROFILE:
            if (
                _normalized_windows_path(str(root))
                != _normalized_windows_path(C2_RUNTIME_ROOT)
                or self.core_owner_sid.casefold() != C2_CORE_OWNER_SID.casefold()
                or self.miner_reader_sid.casefold()
                != C2_MINER_READER_SID.casefold()
                or self.rpc_port != 39732
            ):
                raise ValueError("C2 Node 1 runtime identity does not match the pinned profile")
        elif self.runtime_profile == STANDARD_RUNTIME_PROFILE:
            if any(_is_beneath(root, protected) for protected in _PROTECTED_RUNTIME_ROOTS):
                raise ValueError("protected runtime paths require explicit C2 selection")
            if any(sid.casefold() in _LEGACY_SIDS for sid in (
                self.core_owner_sid,
                self.miner_reader_sid,
            )):
                raise ValueError("protected runtime identities require explicit C2 selection")
        elif self.runtime_profile == INSTALLER_RUNTIME_PROFILE:
            if (
                _normalized_windows_path(str(root))
                != _normalized_windows_path(INSTALLER_RUNTIME_ROOT)
                or any(
                    sid.casefold() in _LEGACY_SIDS
                    for sid in (
                        self.core_owner_sid,
                        self.miner_reader_sid,
                    )
                )
            ):
                raise ValueError(
                    "installer runtime identity does not match the canonical TESTNET target"
                )
            if self.p2p_port != 39733:
                raise ValueError(
                    "canonical installer P2P port does not match its profile"
                )
        elif self.runtime_profile == HP_TRIAL_02_RUNTIME_PROFILE:
            raise ValueError(
                "HP-TRIAL-02 legacy trial activation is prohibited"
            )
        else:
            raise ValueError("Unsupported independent runtime profile")

        if (
            not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", self.wallet_name)
        ):
            raise ValueError("Invalid wallet name")

        if (
            type(self.rpc_port) is not int
            or not 1024 <= self.rpc_port <= 65535
            or type(self.p2p_port) is not int
            or not 1024 <= self.p2p_port <= 65535
            or self.rpc_port == self.p2p_port
        ):
            raise ValueError("Invalid TESTNET RPC or P2P port")

    @property
    def chain(self):
        return CHAIN_TYPE

    @property
    def genesis(self):
        return GENESIS_HASH

    @property
    def root(self):
        return PureWindowsPath(self.runtime_root)

    @property
    def core_executable(self):
        return self.root / "core-bin" / "bitcoind.exe"

    @property
    def miner_directory(self):
        return self.root / "miner-bin"

    @property
    def worker_dll(self):
        return self.miner_directory / "vaqyron_mining_worker.dll"

    @property
    def yespower_dll(self):
        return self.miner_directory / "vaqyron_yespower_bridge.dll"

    @property
    def datadir(self):
        directory = (
            "testnet-data-node1"
            if self.runtime_profile == C2_NODE1_RUNTIME_PROFILE
            else "testnet-data"
        )
        return self.root / directory

    @property
    def cookie_path(self):
        return self.datadir / self.chain / ".cookie"

    @property
    def rpc_credential_path(self):
        return self.datadir / "miner-rpc.credentials"

    @property
    def wallet_directory(self):
        return self.datadir / self.chain / "wallets"

    @property
    def rpc_host(self):
        return "127.0.0.1"


INDEPENDENT_CORE_EXECUTABLE_SHA256 = (
    "784DF8491E3952C1CF22DA53B51F12235E3C8155FF6DDE7138EDF219DC77D06D"
)
INDEPENDENT_CORE_EXECUTABLE_SIZE = 8629248


def _normalized_windows_path(value: str) -> str:
    return str(PureWindowsPath(value)).replace("/", "\\").casefold().rstrip("\\")


def _is_beneath(path: PureWindowsPath, root: PureWindowsPath) -> bool:
    path_parts = tuple(part.casefold() for part in path.parts)
    root_parts = tuple(part.casefold() for part in root.parts)
    return len(path_parts) >= len(root_parts) and path_parts[: len(root_parts)] == root_parts


@dataclass(frozen=True)
class IndependentCoreIdentity:
    runtime: IndependentRuntimeConfig
    peer_config: ApprovedTestnetPeerConfig

    def __post_init__(self):
        if type(self.runtime) is not IndependentRuntimeConfig:
            raise TypeError("Independent runtime configuration required")
        if type(self.peer_config) is not ApprovedTestnetPeerConfig:
            raise ValueError("Independent TESTNET peer configuration required")
        if self.peer_config.network != "vaqyron-testnet":
            raise ValueError("MAINNET and non-TESTNET peers are prohibited")
        if self.peer_config.p2p_port != self.runtime.p2p_port:
            raise ValueError("TESTNET peer port does not match the runtime profile")

    @property
    def executable_sha256(self) -> str:
        return INDEPENDENT_CORE_EXECUTABLE_SHA256

    @property
    def executable_size(self) -> int:
        return INDEPENDENT_CORE_EXECUTABLE_SIZE


def build_independent_core_startup_arguments(
    runtime: IndependentRuntimeConfig,
    peer_config: ApprovedTestnetPeerConfig,
    core_rpcauth: str,
    miner_rpcauth: str,
    miner_whitelist: tuple[str, ...],
) -> tuple[str, ...]:
    """Build the one canonical independent TESTNET startup argv."""
    if type(runtime) is not IndependentRuntimeConfig:
        raise ValueError("independent runtime configuration required")
    if type(peer_config) is not ApprovedTestnetPeerConfig:
        raise ValueError("approved independent peer configuration required")
    if peer_config.p2p_port != runtime.p2p_port:
        raise ValueError("approved peer port does not match the runtime profile")
    if runtime.runtime_profile == C2_NODE1_RUNTIME_PROFILE:
        raise ValueError("independent startup builder rejects the historical C2 profile")
    if type(core_rpcauth) is not str or not core_rpcauth.startswith("-rpcauth=vaqyron-core-owner:"):
        raise ValueError("CoreOwner rpcauth directive is invalid")
    if type(miner_rpcauth) is not str or not miner_rpcauth.startswith("-rpcauth=vaqyron-independent-miner:"):
        raise ValueError("MinerReader rpcauth directive is invalid")
    if type(miner_whitelist) is not tuple:
        raise ValueError("MinerReader whitelist is invalid")
    expected_methods = (
        "getaddressinfo",
        "getblock",
        "getblockchaininfo",
        "getblockhash",
        "getblocktemplate",
        "getmininginfo",
        "getwalletinfo",
        "submitblock",
    )
    if miner_whitelist != tuple(sorted(expected_methods)):
        raise ValueError("independent MinerReader whitelist is not exact")
    return (
        str(runtime.core_executable),
        "-noconf",
        "-nosettings",
        f"-chain={CHAIN_TYPE}",
        f"-datadir={runtime.datadir}",
        "-server=1",
        "-rpcbind=127.0.0.1",
        "-rpcallowip=127.0.0.1",
        f"-rpcport={runtime.rpc_port}",
        *(
            (f"-port={runtime.p2p_port}",)
            if runtime.p2p_port != 39733
            else ()
        ),
        "-rpcwhitelistdefault=1",
        "-rpcwhitelist=vaqyron-core-owner:"
        + ",".join(INDEPENDENT_CORE_OWNER_RPC_WHITELIST),
        "-rpcwhitelist=vaqyron-independent-miner:" + ",".join(miner_whitelist),
        core_rpcauth,
        miner_rpcauth,
        f"-wallet={runtime.wallet_name}",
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


@dataclass(frozen=True)
class IndependentActivation:
    runtime: IndependentRuntimeConfig
    payout_address: str
    max_total_attempts: int
    max_runtime_seconds: float

    def __post_init__(self):
        if type(self.runtime) is not IndependentRuntimeConfig:
            raise TypeError("Independent runtime configuration required")
        if (
            not isinstance(self.payout_address, str)
            or not 0 <= len(self.payout_address) <= 128
            or not self.payout_address.isascii()
            or any(ord(character) < 33 or ord(character) > 126 for character in self.payout_address)
        ):
            raise ValueError("Invalid operator-local payout address")
        if (
            type(self.max_total_attempts) is not int
            or not 1 <= self.max_total_attempts <= 65536
        ):
            raise ValueError("Invalid independent mining attempt budget")
        if (
            type(self.max_runtime_seconds) not in (int, float)
            or not 0 < float(self.max_runtime_seconds) <= 60
        ):
            raise ValueError("Invalid independent mining runtime budget")
