"""Offline candidate verification for canonical VAQYRON mining jobs."""

from __future__ import annotations

from dataclasses import dataclass
from struct import unpack
from typing import Protocol

from miner.canonical_job_builder import CanonicalMiningJob
from miner.foundation import (
    VAQYRON_TESTNET_IDENTITY,
    NetworkIdentity,
    digest_meets_target,
    network_identity_for_chain,
    validate_network_identity,
)
UINT32_MAX = 0xFFFFFFFF
_HEX_64 = frozenset("0123456789abcdefABCDEF")
_IDENTIFIER = __import__("re").compile(r"^[A-Za-z0-9_-]{1,128}$")
_OPAQUE = __import__("re").compile(r"^[!-~]{1,256}$")


@dataclass(frozen=True, slots=True)
class CandidateSubmissionEnvelope:
    """Canonical independent-Miner candidate DTO; no Gateway dependency."""

    device_id: str
    job_id: str
    generation_id: str
    previous_block_hash: str
    candidate_id: str
    idempotency_key: str
    nonce: int
    header: bytes
    claimed_digest: bytes

    def __post_init__(self) -> None:
        if type(self.nonce) is not int or not 0 <= self.nonce <= UINT32_MAX:
            raise ValueError("candidate nonce is out of range")
        for value, label in (
            (self.device_id, "device identifier"),
            (self.job_id, "job identifier"),
            (self.candidate_id, "candidate identifier"),
            (self.idempotency_key, "idempotency key"),
        ):
            if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
                raise ValueError(f"{label} is malformed")
        if not isinstance(self.generation_id, str) or not _OPAQUE.fullmatch(self.generation_id):
            raise ValueError("candidate generation identifier is malformed")
        if not isinstance(self.previous_block_hash, str) or len(self.previous_block_hash) != 64:
            raise ValueError("candidate previous-block hash is malformed")
        if any(c not in _HEX_64 for c in self.previous_block_hash):
            raise ValueError("candidate previous-block hash is malformed")
        if type(self.header) is not bytes or len(self.header) != 80:
            raise ValueError("candidate header must be 80 bytes")
        if type(self.claimed_digest) is not bytes or len(self.claimed_digest) != 32:
            raise ValueError("candidate claimed digest must be 32 bytes")


class DigestVerifierUnavailable(RuntimeError):
    """No independently recomputed Yespower digest is available."""


class YespowerDigestVerifier(Protocol):
    def recompute_digest(self, header: bytes, network: object) -> bytes: ...


def native_yespower_verifier(library_path: object | None = None) -> YespowerDigestVerifier:
    from miner.yespower_bridge import NativeYespowerVerifier

    return NativeYespowerVerifier(library_path)


@dataclass(frozen=True)
class CandidateIdentity:
    protocol_version: int
    chain_type: str
    genesis_hash: str
    job_id: str
    generation_id: str
    candidate_id: str
    previous_block_hash: str
    nonce: int
    header: bytes
    claimed_digest: bytes
    snapshot_fingerprint: str | None = None
    idempotency_key: str | None = None

    def __post_init__(self) -> None:
        strict_int_fields = (
            ("protocol_version", self.protocol_version),
            ("nonce", self.nonce),
        )
        for name, value in strict_int_fields:
            if type(value) is not int:
                raise ValueError(f"{name} must be an integer, not a boolean or other type")
        if self.protocol_version != 1:
            raise ValueError("candidate protocol version is unsupported")
        if (
            not isinstance(self.genesis_hash, str)
            or len(self.genesis_hash) != 64
            or any(character not in _HEX_64 for character in self.genesis_hash)
        ):
            raise ValueError("candidate genesis is malformed")
        network_identity_for_chain(self.chain_type, self.genesis_hash)
        if not 0 <= self.nonce <= UINT32_MAX:
            raise ValueError("candidate nonce is outside uint32")
        if not isinstance(self.header, bytes) or len(self.header) != 80:
            raise ValueError("candidate header must be exactly 80 bytes")
        if not isinstance(self.claimed_digest, bytes) or len(self.claimed_digest) != 32:
            raise ValueError("candidate claimed digest must be exactly 32 bytes")
        if not isinstance(self.previous_block_hash, str) or len(self.previous_block_hash) != 64:
            raise ValueError("candidate previous-block hash is malformed")
        if any(character not in _HEX_64 for character in self.previous_block_hash):
            raise ValueError("candidate previous-block hash is malformed")
        for name, value in (
            ("job_id", self.job_id),
            ("generation_id", self.generation_id),
            ("candidate_id", self.candidate_id),
        ):
            if not isinstance(value, str) or not value or len(value) > 256:
                raise ValueError(f"{name} is malformed or oversized")
        if self.snapshot_fingerprint is not None and (
            not isinstance(self.snapshot_fingerprint, str)
            or len(self.snapshot_fingerprint) != 64
            or any(character not in _HEX_64 for character in self.snapshot_fingerprint)
        ):
            raise ValueError("candidate snapshot fingerprint is malformed")
        if self.idempotency_key is not None and (
            not isinstance(self.idempotency_key, str) or not self.idempotency_key or len(self.idempotency_key) > 256
        ):
            raise ValueError("candidate idempotency key is malformed")


@dataclass(frozen=True)
class CandidateVerificationResult:
    status: str
    rejection_reason: str | None
    job_id: str
    candidate_id: str
    nonce: int | None
    computed_digest: bytes | None
    block_target_met: bool | None
    reconstructed_block: bytes | None = None


def candidate_from_envelope(
    envelope: CandidateSubmissionEnvelope,
    *,
    protocol_version: int = 1,
    genesis_hash: str | None = None,
    canonical_job: CanonicalMiningJob | None = None,
    network: NetworkIdentity | None = None,
) -> CandidateIdentity:
    if type(envelope) is not CandidateSubmissionEnvelope:
        raise ValueError("candidate must be a CandidateSubmissionEnvelope")
    snapshot_fingerprint = None
    if canonical_job is not None:
        if type(canonical_job) is not CanonicalMiningJob:
            raise ValueError("canonical_job must be a CanonicalMiningJob")
        if (
            envelope.job_id != canonical_job.job_id
            or envelope.generation_id != canonical_job.generation_id
            or envelope.previous_block_hash.lower()
            != canonical_job.previous_block_hash[::-1].hex()
        ):
            raise ValueError("candidate identity does not match the issued canonical job")
        if envelope.header != canonical_job.reconstruct_header(envelope.nonce):
            raise ValueError("candidate header does not match the issued canonical job")
        snapshot_fingerprint = canonical_job.snapshot_fingerprint
        selected_network = canonical_job.network
        validate_network_identity(selected_network)
        if network is not None:
            validate_network_identity(network)
            if network is not selected_network:
                raise ValueError("candidate network does not match the issued canonical job")
    else:
        selected_network = VAQYRON_TESTNET_IDENTITY if network is None else network
        validate_network_identity(selected_network)
    if genesis_hash is not None and (
        type(genesis_hash) is not str
        or genesis_hash.lower() != selected_network.genesis_hash
    ):
        raise ValueError("candidate genesis does not match the selected network")
    return CandidateIdentity(
        protocol_version=protocol_version,
        chain_type=selected_network.chain_type,
        genesis_hash=selected_network.genesis_hash,
        job_id=envelope.job_id,
        generation_id=envelope.generation_id,
        candidate_id=envelope.candidate_id,
        previous_block_hash=envelope.previous_block_hash,
        nonce=envelope.nonce,
        header=envelope.header,
        claimed_digest=envelope.claimed_digest,
        snapshot_fingerprint=snapshot_fingerprint,
        idempotency_key=envelope.idempotency_key,
    )


def verify_candidate(
    candidate: CandidateIdentity,
    job: CanonicalMiningJob,
    *,
    evaluation_time: int | None = None,
    job_expires_at: int | None = None,
    digest_verifier: YespowerDigestVerifier | None = None,
) -> CandidateVerificationResult:
    try:
        if type(candidate) is not CandidateIdentity:
            raise ValueError("candidate_malformed")
        validate_network_identity(job.network)
        candidate_network = network_identity_for_chain(candidate.chain_type, candidate.genesis_hash)
        if candidate_network is not job.network:
            raise ValueError("network_mismatch")
        if job.genesis_hash.lower() != job.network.genesis_hash:
            raise ValueError("genesis_mismatch")
        if candidate.protocol_version != job.protocol_version:
            raise ValueError("protocol_mismatch")
        if candidate.job_id != job.job_id:
            raise ValueError("job_id_mismatch")
        if candidate.generation_id != job.generation_id:
            raise ValueError("generation_mismatch")
        if candidate.previous_block_hash.lower() != job.previous_block_hash[::-1].hex():
            raise ValueError("previous_hash_mismatch")
        if candidate.snapshot_fingerprint is not None and candidate.snapshot_fingerprint.lower() != job.snapshot_fingerprint:
            raise ValueError("snapshot_fingerprint_mismatch")
        if evaluation_time is not None:
            if type(evaluation_time) is not int or evaluation_time < 0:
                raise ValueError("evaluation_time_invalid")
            if job_expires_at is None:
                raise ValueError("job_expiry_unavailable")
            if type(job_expires_at) is not int or job_expires_at < 0 or evaluation_time >= job_expires_at:
                raise ValueError("job_expired")

        if candidate.nonce < job.nonce_start or candidate.nonce > job.nonce_end:
            raise ValueError("nonce_out_of_range")
        expected_header = job.reconstruct_header(candidate.nonce)
        if candidate.header != expected_header:
            raise ValueError("header_mutation")
        if len(candidate.header) != 80:
            raise ValueError("header_length_invalid")
        version = unpack("<i", candidate.header[0:4])[0]
        if version != job.header_version:
            raise ValueError("header_version_mismatch")
        if candidate.header[4:36] != job.previous_block_hash:
            raise ValueError("previous_hash_mismatch")
        if candidate.header[36:68] != job.merkle_root:
            raise ValueError("merkle_root_mismatch")
        if unpack("<I", candidate.header[68:72])[0] != job.timestamp:
            raise ValueError("timestamp_mismatch")
        if unpack("<I", candidate.header[72:76])[0] != job.compact_target:
            raise ValueError("nbits_mismatch")

        if digest_verifier is None:
            return CandidateVerificationResult(
                status="STRUCTURALLY_VALID_CRYPTO_PENDING",
                rejection_reason=None,
                job_id=job.job_id,
                candidate_id=candidate.candidate_id,
                nonce=candidate.nonce,
                computed_digest=None,
                block_target_met=None,
                reconstructed_block=None,
            )

        try:
            computed_digest = digest_verifier.recompute_digest(candidate.header, job.network)
        except (DigestVerifierUnavailable, RuntimeError, OSError) as exc:
            raise ValueError("pow_digest_verifier_unavailable") from exc
        if type(computed_digest) is not bytes or len(computed_digest) != 32:
            raise ValueError("pow_digest_verifier_unavailable")
        if computed_digest != candidate.claimed_digest:
            raise ValueError("claimed_digest_mismatch")
        block_target_met = digest_meets_target(
            computed_digest,
            job.compact_target,
            network=job.network,
        )
        if not block_target_met:
            raise ValueError("block_target_not_met")

        block = job.reconstruct_block(candidate.nonce)
        if block[:80] != candidate.header:
            raise ValueError("reconstructed_header_mismatch")
        expected_block = job.header_template[:76] + candidate.header[76:80]
        if block[:80] != expected_block:
            raise ValueError("reconstructed_block_mismatch")
        return CandidateVerificationResult(
            status="CRYPTOGRAPHICALLY_VERIFIED",
            rejection_reason=None,
            job_id=job.job_id,
            candidate_id=candidate.candidate_id,
            nonce=candidate.nonce,
            computed_digest=computed_digest,
            block_target_met=True,
            reconstructed_block=block,
        )
    except ValueError as exc:
        reason = str(exc)
        return CandidateVerificationResult(
            status="REJECTED",
            rejection_reason=reason,
            job_id=getattr(candidate, "job_id", job.job_id),
            candidate_id=getattr(candidate, "candidate_id", ""),
            nonce=getattr(candidate, "nonce", None),
            computed_digest=None,
            block_target_met=None,
            reconstructed_block=None,
        )
