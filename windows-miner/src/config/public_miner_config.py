from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import re
from pathlib import Path, PureWindowsPath

CHAIN = "vaqyron-testnet"
GENESIS = "e4bccdb17adaa76a26e23f67f21062674d30f4476493dfb5f8cf297dc523ef97"
TESTNET_P2P_PORT = 39733
DEFAULT_PEER = "195.35.6.133:39733"
LEGACY_PROTECTED_ROOTS = (
    r"E:\VAQYRON-SecureRuntime",
    r"E:\VAQYRON-SecureRuntime\miner-bin",
)
LEGACY_HP_SIDS = frozenset({
    "S-1-5-21-1054046153-3216043561-937275172-1006",
    "S-1-5-21-1054046153-3216043561-937275172-1007",
})
LEGACY_HP_PAYOUTS = frozenset({
    "tvqrn1qwh3nj2ev3pynfmredqx38khrj90rcmw3kw8zjr",
})

SID_RE = re.compile(r"^S-1-5-21(?:-\d+){3,4}$", re.IGNORECASE)
WALLET_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


class PublicMinerConfigError(ValueError):
    pass


def _validate_runtime_root(runtime_root: str) -> None:
    root = PureWindowsPath(runtime_root)
    if (
        not root.is_absolute()
        or not re.fullmatch(r"[A-Za-z]:", root.drive)
        or root == PureWindowsPath(root.anchor)
        or ".." in root.parts
        or "\x00" in runtime_root
        or ":" in runtime_root[len(root.drive):]
        or any(ch in '<>"|?*' for ch in runtime_root)
    ):
        raise PublicMinerConfigError("invalid local runtime directory")
    for legacy_root in LEGACY_PROTECTED_ROOTS:
        if runtime_root.casefold().startswith(legacy_root.casefold()):
            raise PublicMinerConfigError("legacy protected runtime fallback is prohibited")
    for part in root.parts[1:]:
        if not part or part in (".", "..") or part.endswith((" ", ".")):
            raise PublicMinerConfigError("invalid runtime path component")


def _validate_peers(
    peers: tuple[str, ...],
    p2p_port: int = TESTNET_P2P_PORT,
) -> tuple[str, ...]:
    if type(peers) is not tuple or not peers:
        raise PublicMinerConfigError("at least one TESTNET peer is required")
    normalized = []
    for peer in peers:
        if not isinstance(peer, str) or peer.count(":") != 1:
            raise PublicMinerConfigError("peer endpoint is invalid")
        address, port_text = peer.rsplit(":", 1)
        try:
            ip = ipaddress.ip_address(address)
        except ValueError as exc:
            raise PublicMinerConfigError("peer must use a numeric IP") from exc
        if ip.is_unspecified or ip.is_loopback or ip.is_link_local or ip.is_multicast or not ip.is_global:
            raise PublicMinerConfigError("peer must be public unicast")
        if not port_text.isdecimal() or int(port_text) != p2p_port:
            raise PublicMinerConfigError("peer port must match profile TESTNET P2P port")
        normalized.append(f"{ip}:{p2p_port}")
    if len(set(normalized)) != len(normalized):
        raise PublicMinerConfigError("duplicate TESTNET peer endpoint")
    return tuple(normalized)


@dataclass(frozen=True)
class PublicMinerInstallationSettings:
    """SID-independent settings collected before local account provisioning."""

    runtime_root: str
    rpc_port: int = 39742
    wallet_name: str = "vaqyron-public-testnet"
    peers: tuple[str, ...] = (DEFAULT_PEER,)
    p2p_port: int = TESTNET_P2P_PORT
    profile_id: str | None = None
    continuous_mining: bool = False
    max_attempts: int = 4096
    max_runtime_seconds: float = 30.0

    def __post_init__(self) -> None:
        _validate_runtime_root(self.runtime_root)
        if not WALLET_RE.fullmatch(self.wallet_name):
            raise PublicMinerConfigError("wallet name is invalid")
        if type(self.rpc_port) is not int or not 1024 <= self.rpc_port <= 65535:
            raise PublicMinerConfigError("RPC port is invalid")
        if (
            type(self.p2p_port) is not int
            or not 1024 <= self.p2p_port <= 65535
            or self.rpc_port == self.p2p_port
        ):
            raise PublicMinerConfigError("RPC port conflicts with TESTNET P2P")
        object.__setattr__(
            self,
            "peers",
            _validate_peers(self.peers, self.p2p_port),
        )
        if self.profile_id is not None:
            if self.profile_id != "PUBLIC-TRIAL":
                raise PublicMinerConfigError(
                    "legacy installation profiles are not accepted by hybrid runtime"
                )
        if type(self.continuous_mining) is not bool:
            raise PublicMinerConfigError("continuous-mining consent must be explicit")
        if type(self.max_attempts) is not int or not 1 <= self.max_attempts <= 4096:
            raise PublicMinerConfigError("attempt limit must be between 1 and 4096")
        if type(self.max_runtime_seconds) not in (int, float):
            raise PublicMinerConfigError("runtime limit is invalid")
        if not 0 < float(self.max_runtime_seconds) <= 30:
            raise PublicMinerConfigError("runtime limit must be at most 30 seconds")

    def bind_accounts(
        self,
        *,
        core_owner_sid: str,
        miner_reader_sid: str,
    ) -> PublicMinerConfig:
        if self.profile_id is not None and self.profile_id != "PUBLIC-TRIAL":
            raise PublicMinerConfigError(
                "legacy installation profile binding is prohibited"
            )
        return PublicMinerConfig(
            runtime_root=self.runtime_root,
            core_owner_sid=core_owner_sid,
            miner_reader_sid=miner_reader_sid,
            wallet_name=self.wallet_name,
            payout_address="",
            rpc_port=self.rpc_port,
            peers=self.peers,
            p2p_port=self.p2p_port,
            profile_id=self.profile_id,
            core_owner_account=(
                "VAQYRON-CoreOwner"
            ),
            miner_reader_account=(
                "VAQYRON-MinerReader"
            ),
            continuous_mining=self.continuous_mining,
            max_attempts=self.max_attempts,
            max_runtime_seconds=self.max_runtime_seconds,
            automatic_wallet_preparation=True,
        )


@dataclass(frozen=True)
class PublicMinerConfig:
    runtime_root: str
    core_owner_sid: str
    miner_reader_sid: str
    wallet_name: str
    payout_address: str
    rpc_port: int = 39742
    peers: tuple[str, ...] = (DEFAULT_PEER,)
    continuous_mining: bool = False
    max_attempts: int = 4096
    max_runtime_seconds: float = 30.0
    automatic_wallet_preparation: bool = False
    p2p_port: int = TESTNET_P2P_PORT
    profile_id: str | None = None
    core_owner_account: str = "VAQYRON-CoreOwner"
    miner_reader_account: str = "VAQYRON-MinerReader"

    def __post_init__(self) -> None:
        _validate_runtime_root(self.runtime_root)

        if not SID_RE.fullmatch(self.core_owner_sid):
            raise PublicMinerConfigError("CoreOwner SID is invalid")
        if not SID_RE.fullmatch(self.miner_reader_sid):
            raise PublicMinerConfigError("MinerReader SID is invalid")
        if (
            self.core_owner_sid.upper() in LEGACY_HP_SIDS
            or self.miner_reader_sid.upper() in LEGACY_HP_SIDS
        ):
            raise PublicMinerConfigError("legacy HP account SID is prohibited")
        if self.core_owner_sid.casefold() == self.miner_reader_sid.casefold():
            raise PublicMinerConfigError("CoreOwner and MinerReader must differ")

        if not WALLET_RE.fullmatch(self.wallet_name):
            raise PublicMinerConfigError("wallet name is invalid")
        if type(self.automatic_wallet_preparation) is not bool:
            raise PublicMinerConfigError("automatic wallet preparation must be explicit")
        if (
            not isinstance(self.payout_address, str)
            or (
                not self.payout_address
                and not self.automatic_wallet_preparation
            )
            or (
                self.automatic_wallet_preparation
                and bool(self.payout_address)
            )
            or len(self.payout_address) > 128
            or not self.payout_address.isascii()
        ):
            raise PublicMinerConfigError("payout address is invalid")
        if self.payout_address.casefold() in LEGACY_HP_PAYOUTS:
            raise PublicMinerConfigError("legacy HP payout address is prohibited")

        if type(self.rpc_port) is not int or not 1024 <= self.rpc_port <= 65535:
            raise PublicMinerConfigError("RPC port is invalid")
        if (
            type(self.p2p_port) is not int
            or not 1024 <= self.p2p_port <= 65535
            or self.rpc_port == self.p2p_port
        ):
            raise PublicMinerConfigError("RPC port conflicts with TESTNET P2P")

        object.__setattr__(
            self,
            "peers",
            _validate_peers(self.peers, self.p2p_port),
        )
        if (
            type(self.core_owner_account) is not str
            or type(self.miner_reader_account) is not str
            or self.core_owner_account.casefold()
                == self.miner_reader_account.casefold()
        ):
            raise PublicMinerConfigError("account identities are invalid")
        if self.profile_id is not None:
            if self.profile_id != "PUBLIC-TRIAL":
                raise PublicMinerConfigError(
                    "legacy installation profiles are not accepted by hybrid runtime"
                )

        if type(self.continuous_mining) is not bool:
            raise PublicMinerConfigError("continuous-mining consent must be explicit")
        if type(self.max_attempts) is not int or not 1 <= self.max_attempts <= 4096:
            raise PublicMinerConfigError("attempt limit must be between 1 and 4096")
        if type(self.max_runtime_seconds) not in (int, float):
            raise PublicMinerConfigError("runtime limit is invalid")
        if not 0 < float(self.max_runtime_seconds) <= 30:
            raise PublicMinerConfigError("runtime limit must be at most 30 seconds")

    @property
    def chain(self) -> str:
        return CHAIN

    @property
    def genesis(self) -> str:
        return GENESIS

    @property
    def core_executable(self) -> PureWindowsPath:
        return PureWindowsPath(self.runtime_root) / "core-bin" / "bitcoind.exe"

    @property
    def worker_dll(self) -> PureWindowsPath:
        return PureWindowsPath(self.runtime_root) / "miner-bin" / "vaqyron_mining_worker.dll"

    @property
    def yespower_dll(self) -> PureWindowsPath:
        return PureWindowsPath(self.runtime_root) / "miner-bin" / "vaqyron_yespower_bridge.dll"

    @property
    def datadir(self) -> PureWindowsPath:
        return PureWindowsPath(self.runtime_root) / "testnet-data"

    @property
    def cookie_path(self) -> PureWindowsPath:
        return self.datadir / CHAIN / ".cookie"

    @property
    def rpc_host(self) -> str:
        return "127.0.0.1"


def validate_ntfs_volume(volume_type: str) -> None:
    if volume_type.strip().upper() != "NTFS":
        raise PublicMinerConfigError("runtime directory must be on NTFS")
