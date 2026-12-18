"""Immutable consensus parameters derived from the canonical network registry."""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType

from config.network_profiles import MAINNET, NETWORK_PROFILES, TESTNET, NetworkProfile


@dataclass(frozen=True, slots=True)
class ConsensusProfile:
    network: NetworkProfile
    pow_limit: int
    target_spacing_seconds: int
    target_timespan_seconds: int
    asert_enabled: bool
    asert_half_life_seconds: int
    allow_min_difficulty_blocks: bool
    enforce_bip94: bool
    no_retargeting: bool
    initial_subsidy_satoshis: int
    subsidy_halving_interval: int
    coinbase_maturity: int
    max_money_satoshis: int
    pow_algorithm: str
    pow_version: str
    pow_n: int
    pow_r: int
    pow_personalization: bytes


TESTNET_CONSENSUS = ConsensusProfile(
    network=TESTNET,
    pow_limit=int("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 16),
    target_spacing_seconds=150,
    target_timespan_seconds=86_400,
    asert_enabled=False,
    asert_half_life_seconds=0,
    allow_min_difficulty_blocks=True,
    enforce_bip94=True,
    no_retargeting=False,
    initial_subsidy_satoshis=12 * 100_000_000,
    subsidy_halving_interval=1_000_000,
    coinbase_maturity=100,
    max_money_satoshis=24_000_000 * 100_000_000,
    pow_algorithm="yespower",
    pow_version="1.0",
    pow_n=2048,
    pow_r=16,
    pow_personalization=b"VAQYRON:pow:yespower:v1",
)

MAINNET_CONSENSUS = ConsensusProfile(
    network=MAINNET,
    pow_limit=int("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 16),
    target_spacing_seconds=150,
    target_timespan_seconds=1_209_600,
    asert_enabled=True,
    asert_half_life_seconds=43_200,
    allow_min_difficulty_blocks=False,
    enforce_bip94=False,
    no_retargeting=False,
    initial_subsidy_satoshis=12 * 100_000_000,
    subsidy_halving_interval=1_000_000,
    coinbase_maturity=100,
    max_money_satoshis=24_000_000 * 100_000_000,
    pow_algorithm="yespower",
    pow_version="1.0",
    pow_n=2048,
    pow_r=16,
    pow_personalization=b"VAQYRON:pow:yespower:v1",
)

CONSENSUS_PROFILES = MappingProxyType({
    "testnet": TESTNET_CONSENSUS,
    "mainnet": MAINNET_CONSENSUS,
})


def get_consensus_profile(
    network: str | NetworkProfile | ConsensusProfile,
) -> ConsensusProfile:
    if type(network) is str:
        profile = CONSENSUS_PROFILES.get(network)
        if profile is None:
            raise ValueError("Unsupported VAQYRON consensus network")
        return profile

    if type(network) is NetworkProfile:
        if type(network.name) is not str:
            raise ValueError("Network profile identity is malformed")
        registered = NETWORK_PROFILES.get(network.name)
        profile = CONSENSUS_PROFILES.get(network.name)
        if registered is not network or profile is None:
            raise ValueError("Network profile is not canonical")
        return profile

    if type(network) is ConsensusProfile:
        if (
            type(network.network) is not NetworkProfile
            or type(network.network.name) is not str
        ):
            raise ValueError("Consensus profile identity is malformed")
        profile = CONSENSUS_PROFILES.get(network.network.name)
        if profile is not network:
            raise ValueError("Consensus profile is not canonical")
        return profile

    raise ValueError("Unsupported VAQYRON consensus network")
