"""VAQYRON Hybrid Miner network profiles."""

from dataclasses import dataclass
from types import MappingProxyType


@dataclass(frozen=True, slots=True)
class NetworkProfile:
    name: str
    chain_id: str
    genesis_hash: str
    network_magic: bytes
    rpc_port: int
    p2p_port: int
    address_prefix: str
    data_directory: str
    core_data_suffix: str
    wallet_name: str
    service_name: str
    rpc_identity: str
    activation_allowed: bool
    approved_peers: tuple[str, ...] = ()


TESTNET = NetworkProfile(
    name="testnet",
    chain_id="vaqyron-testnet",
    genesis_hash="e4bccdb17adaa76a26e23f67f21062674d30f4476493dfb5f8cf297dc523ef97",
    network_magic=bytes.fromhex("56515431"),
    rpc_port=39732,
    p2p_port=39733,
    address_prefix="tvqrn",
    data_directory="testnet",
    core_data_suffix="vaqyron-testnet",
    wallet_name="vaqyron-testnet-mining",
    service_name="VAQYRON-Testnet-Core",
    rpc_identity="vaqyron_testnet_miner",
    activation_allowed=True,
    approved_peers=("195.35.6.133:39733",),
)

MAINNET = NetworkProfile(
    name="mainnet",
    chain_id="main",
    genesis_hash="6632757c19c74eadb7605077994de2de96625cc6abab68f94f303e55fa3fe4e4",
    network_magic=bytes.fromhex("dc56274a"),
    rpc_port=29732,
    p2p_port=29733,
    address_prefix="vqrn",
    data_directory="mainnet",
    core_data_suffix="",
    wallet_name="vaqyron-mainnet-mining",
    service_name="VAQYRON-Mainnet-Core",
    rpc_identity="vaqyron_mainnet_miner",
    activation_allowed=False,
)

NETWORK_PROFILES = MappingProxyType({
    "testnet": TESTNET,
    "mainnet": MAINNET,
})


def get_network_profile(name: str) -> NetworkProfile:
    if type(name) is not str or name not in NETWORK_PROFILES:
        raise ValueError("Unsupported VAQYRON network")
    return NETWORK_PROFILES[name]


def require_activation_allowed(name: str) -> NetworkProfile:
    profile = get_network_profile(name)
    if not profile.activation_allowed:
        raise PermissionError("MAINNET activation is disabled")
    return profile


def verify_chain_identity(
    name: str,
    observed_chain: str,
    observed_genesis: str,
) -> None:
    profile = get_network_profile(name)

    if observed_chain != profile.chain_id:
        raise ValueError("Cross-network chain mismatch")

    if observed_genesis != profile.genesis_hash:
        raise ValueError("Genesis identity mismatch")
