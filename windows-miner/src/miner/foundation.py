"""Offline network-aware VAQYRON consensus and header validation primitives.

This module deliberately has no RPC, networking, filesystem, wallet, or
Yespower implementation. Core-compatible Yespower is provided by the separate
TESTNET-only native adapter.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from hashlib import sha256
from struct import pack, unpack
from threading import Event
from types import MappingProxyType
from typing import Iterator, Protocol


CHAIN_TYPE = "vaqyron-testnet"
GENESIS_HASH = "e4bccdb17adaa76a26e23f67f21062674d30f4476493dfb5f8cf297dc523ef97"
POW_LIMIT = int("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 16)
INITIAL_SUBSIDY_SATOSHIS = 12 * 100_000_000
SUBSIDY_HALVING_INTERVAL = 1_000_000
COINBASE_MATURITY = 100
TARGET_SPACING_SECONDS = 150
TARGET_TIMESPAN_SECONDS = 86_400
DIFFICULTY_ADJUSTMENT_INTERVAL = TARGET_TIMESPAN_SECONDS // TARGET_SPACING_SECONDS
MAX_MONEY_SATOSHIS = 24_000_000 * 100_000_000
MAINNET_CHAIN_TYPE = "main"
MAINNET_GENESIS_HASH = "6632757c19c74eadb7605077994de2de96625cc6abab68f94f303e55fa3fe4e4"
MAINNET_POW_LIMIT = int("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 16)
MAX_OFFLINE_NONCES = 4096
UINT32_MAX = (1 << 32) - 1


@dataclass(frozen=True)
class PowParameters:
    algorithm: str
    version: str
    n: int
    r: int
    personalization: bytes


VAQYRON_TESTNET_POW = PowParameters(
    algorithm="yespower",
    version="1.0",
    n=2048,
    r=16,
    personalization=b"VAQYRON:pow:yespower:v1",
)

VAQYRON_MAINNET_POW = PowParameters(
    algorithm="yespower",
    version="1.0",
    n=2048,
    r=16,
    personalization=b"VAQYRON:pow:yespower:v1",
)


@dataclass(frozen=True)
class NetworkIdentity:
    chain_type: str
    genesis_hash: str
    pow: PowParameters


class _ConsensusParameters(Protocol):
    pow_limit: int
    initial_subsidy_satoshis: int
    subsidy_halving_interval: int
    max_money_satoshis: int


@dataclass(frozen=True, slots=True)
class _TestnetConsensusParameters:
    pow_limit: int = POW_LIMIT
    initial_subsidy_satoshis: int = INITIAL_SUBSIDY_SATOSHIS
    subsidy_halving_interval: int = SUBSIDY_HALVING_INTERVAL
    max_money_satoshis: int = MAX_MONEY_SATOSHIS


_TESTNET_CONSENSUS = _TestnetConsensusParameters()
ConsensusNetwork = str | NetworkIdentity


VAQYRON_TESTNET_IDENTITY = NetworkIdentity(
    chain_type=CHAIN_TYPE,
    genesis_hash=GENESIS_HASH,
    pow=VAQYRON_TESTNET_POW,
)

VAQYRON_MAINNET_IDENTITY = NetworkIdentity(
    chain_type=MAINNET_CHAIN_TYPE,
    genesis_hash=MAINNET_GENESIS_HASH,
    pow=VAQYRON_MAINNET_POW,
)

NETWORK_IDENTITIES = MappingProxyType({
    "testnet": VAQYRON_TESTNET_IDENTITY,
    "mainnet": VAQYRON_MAINNET_IDENTITY,
})


@dataclass(frozen=True)
class MiningJob:
    network: NetworkIdentity
    version: int
    previous_block_hash: bytes
    merkle_root: bytes
    timestamp: int
    compact_target: int
    nonce: int


@dataclass(frozen=True)
class NonceRange:
    start: int
    count: int

    def __post_init__(self) -> None:
        if type(self.start) is not int or not 0 <= self.start <= UINT32_MAX:
            raise ValueError("nonce range start must be an unsigned 32-bit integer")
        if type(self.count) is not int or self.count <= 0:
            raise ValueError("nonce range count must be a positive integer")
        if self.start + self.count > UINT32_MAX + 1:
            raise ValueError("nonce range exceeds the 32-bit nonce space")
        if self.count > MAX_OFFLINE_NONCES:
            raise ValueError(f"offline nonce range exceeds limit ({MAX_OFFLINE_NONCES})")


@dataclass(frozen=True)
class CorePowVector:
    header_hex: str
    block_id: str
    pow_digest: str


# Frozen from vaqyron-core/src/test/pow_tests.cpp. The digest strings are
# reference outputs; this module does not recompute Yespower.
CORE_POW_VECTORS = (
    CorePowVector(
        header_hex=(
            "040000001f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504"
            "0302010000112233445566778899aabbccddeeff00112233445566778899aabb"
            "ccddeeff01f15365ffff7f1c2a000000"
        ),
        block_id="56389990d677bf2487915edefb7eb64e8093f54bed2fe57aeda6f9b7bea2788d",
        pow_digest="a2358778eec38c3cea83dab72d3bc6187c07451d56971c33d8ef833b2c6e3c5a",
    ),
    CorePowVector(
        header_hex=(
            "050000003f3e3d3c3b3a393837363534333231302f2e2d2c2b2a292827262524"
            "232221205555555555555555555555555555555555555555555555555555555555"
            "5555557bf15365ffff7f1c63000000"
        ),
        block_id="ad1deacfc5f90f0e37dd94b6ad9c691b8598ca594bd64395e33b5116cf3acb1c",
        pow_digest="30736e42eac69d2a67a54d20ec62f933a60b4a10acb518439a04bd2e66b1d6a6",
    ),
)


def consensus_profile_for_identity(identity: NetworkIdentity) -> _ConsensusParameters:
    validate_network_identity(identity)
    if identity is VAQYRON_TESTNET_IDENTITY:
        return _TESTNET_CONSENSUS
    return _load_consensus_profile("mainnet")


def network_identity_for(
    network: ConsensusNetwork,
) -> NetworkIdentity:
    if type(network) is str:
        if network == "testnet":
            return VAQYRON_TESTNET_IDENTITY
        if network == "mainnet":
            return VAQYRON_MAINNET_IDENTITY
        raise ValueError("Unsupported VAQYRON consensus network")
    validate_network_identity(network)
    return network


def network_identity_for_chain(chain_type: str, genesis_hash: str) -> NetworkIdentity:
    if type(chain_type) is not str or type(genesis_hash) is not str:
        raise ValueError("network identity fields are malformed")
    for identity in NETWORK_IDENTITIES.values():
        if (
            chain_type == identity.chain_type
            and genesis_hash.lower() == identity.genesis_hash
        ):
            return identity
    raise ValueError("chain and genesis do not match a canonical VAQYRON network")


def validate_network_identity(identity: NetworkIdentity) -> None:
    if type(identity) is not NetworkIdentity:
        raise ValueError("network identity has an unsupported representation")
    if identity is not VAQYRON_TESTNET_IDENTITY and identity is not VAQYRON_MAINNET_IDENTITY:
        raise ValueError("network identity is not canonical")


def _load_consensus_profile(network: str) -> _ConsensusParameters:
    try:
        from config.consensus_profiles import get_consensus_profile
    except ModuleNotFoundError as exc:
        if exc.name in {"config", "config.consensus_profiles", "config.network_profiles"}:
            raise ValueError("Selected consensus profile is unavailable in this runtime package") from exc
        raise
    return get_consensus_profile(network)


def _resolve_profile(network: ConsensusNetwork) -> _ConsensusParameters:
    if type(network) is NetworkIdentity:
        return consensus_profile_for_identity(network)
    if type(network) is str:
        if network == "testnet":
            return _TESTNET_CONSENSUS
        if network == "mainnet":
            return _load_consensus_profile(network)
    raise ValueError("Unsupported VAQYRON consensus network")


def subsidy_at_height(
    height: int,
    network: ConsensusNetwork = VAQYRON_TESTNET_IDENTITY,
) -> int:
    if type(height) is not int or height < 0:
        raise ValueError("block height must be a non-negative integer")
    profile = _resolve_profile(network)
    halvings = height // profile.subsidy_halving_interval
    if halvings >= profile.initial_subsidy_satoshis.bit_length():
        return 0
    return profile.initial_subsidy_satoshis >> halvings


def decode_compact_target(
    compact: int,
    pow_limit: int | None = None,
    *,
    network: ConsensusNetwork | None = None,
) -> int:
    """Decode Core arith_uint256::SetCompact and DeriveTarget semantics."""
    if type(compact) is not int or not 0 <= compact <= UINT32_MAX:
        raise ValueError("compact target must be an unsigned 32-bit integer")
    if network is None:
        selected_limit = POW_LIMIT if pow_limit is None else pow_limit
    else:
        profile = _resolve_profile(network)
        selected_limit = profile.pow_limit
        if pow_limit is not None and pow_limit != selected_limit:
            raise ValueError("proof-of-work limit disagrees with selected network")
    if type(selected_limit) is not int or not 0 < selected_limit < (1 << 256):
        raise ValueError("proof-of-work limit must be a positive 256-bit integer")

    size = compact >> 24
    word = compact & 0x007FFFFF
    if size <= 3:
        word >>= 8 * (3 - size)
        target = word
    else:
        target = word << (8 * (size - 3))

    negative = word != 0 and (compact & 0x00800000) != 0
    overflow = word != 0 and (
        size > 34 or (word > 0xFF and size > 33) or (word > 0xFFFF and size > 32)
    )
    if negative or target == 0 or overflow or target > selected_limit:
        raise ValueError("compact target is invalid for the selected VAQYRON network")
    return target


def validate_job(job: MiningJob) -> None:
    if type(job) is not MiningJob:
        raise ValueError("mining job has an unsupported representation")
    consensus_profile_for_identity(job.network)
    if type(job.version) is not int or not -(1 << 31) <= job.version < (1 << 31):
        raise ValueError("header version must fit a signed 32-bit integer")
    if type(job.previous_block_hash) is not bytes or len(job.previous_block_hash) != 32:
        raise ValueError("previous block hash must be 32 serialized bytes")
    if type(job.merkle_root) is not bytes or len(job.merkle_root) != 32:
        raise ValueError("merkle root must be 32 serialized bytes")
    for name, value in (("timestamp", job.timestamp), ("nonce", job.nonce)):
        if type(value) is not int or not 0 <= value <= UINT32_MAX:
            raise ValueError(f"{name} must be an unsigned 32-bit integer")
    decode_compact_target(job.compact_target, network=job.network)


def serialize_header(job: MiningJob) -> bytes:
    """Serialize Core's 80-byte CBlockHeader wire layout."""
    validate_job(job)
    header = pack(
        "<i32s32sIII",
        job.version,
        job.previous_block_hash,
        job.merkle_root,
        job.timestamp,
        job.compact_target,
        job.nonce,
    )
    if len(header) != 80:
        raise AssertionError("Core block header serialization must be exactly 80 bytes")
    return header


def digest_meets_target(
    raw_digest: bytes,
    compact_target: int,
    network: ConsensusNetwork = VAQYRON_TESTNET_IDENTITY,
) -> bool:
    if type(raw_digest) is not bytes or len(raw_digest) != 32:
        raise ValueError("raw PoW digest must contain exactly 32 bytes")
    target = decode_compact_target(compact_target, network=network)
    return int.from_bytes(raw_digest, "little") <= target


def iter_header_candidates(
    job: MiningJob,
    nonce_range: NonceRange,
    cancellation: Event,
) -> Iterator[bytes]:
    """Yield at most the bounded nonce range; performs no hashing or I/O."""
    validate_job(job)
    if type(nonce_range) is not NonceRange:
        raise ValueError("nonce range has an unsupported representation")
    if not isinstance(cancellation, Event):
        raise TypeError("cancellation must be a threading.Event")
    for nonce in range(nonce_range.start, nonce_range.start + nonce_range.count):
        if cancellation.is_set():
            return
        yield serialize_header(replace(job, nonce=nonce))


def validate_core_reference_vectors(
    vectors: tuple[CorePowVector, ...] = CORE_POW_VECTORS,
) -> int:
    """Validate frozen fixture structure and Core block IDs, not Yespower output."""
    validate_network_identity(VAQYRON_TESTNET_IDENTITY)
    if type(vectors) is not tuple or not vectors or len(vectors) > len(CORE_POW_VECTORS):
        raise ValueError("reference vector set is empty or exceeds the bounded fixture set")

    for vector in vectors:
        if type(vector) is not CorePowVector:
            raise ValueError("reference vector has an unsupported representation")
        try:
            header = bytes.fromhex(vector.header_hex)
            expected_digest = bytes.fromhex(vector.pow_digest)
        except ValueError as exc:
            raise ValueError("reference vector contains malformed hexadecimal data") from exc
        if len(header) != 80 or len(expected_digest) != 32:
            raise ValueError("reference vector must contain an 80-byte header and 32-byte digest")

        version, previous, merkle, timestamp, compact_target, nonce = unpack(
            "<i32s32sIII", header
        )
        job = MiningJob(
            network=VAQYRON_TESTNET_IDENTITY,
            version=version,
            previous_block_hash=previous,
            merkle_root=merkle,
            timestamp=timestamp,
            compact_target=compact_target,
            nonce=nonce,
        )
        if serialize_header(job) != header:
            raise ValueError("reference header does not round-trip through Core wire encoding")
        calculated_block_id = sha256(sha256(header).digest()).digest()[::-1].hex()
        if calculated_block_id != vector.block_id:
            raise ValueError("reference block ID does not match Core SHA256d identity")
    return len(vectors)
