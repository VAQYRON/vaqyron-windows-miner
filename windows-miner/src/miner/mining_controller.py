"""Offline-only orchestration for injected mining and Core RPC boundaries."""

from __future__ import annotations

import json
import hashlib
import math
import re
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Protocol

from miner.block_wire import MAX_BLOCK_SERIALIZED_SIZE, sha256d, validate_payout_script
from miner.candidate_verifier import (
    CandidateIdentity,
    YespowerDigestVerifier,
    verify_candidate as independently_verify_candidate,
)
from miner.canonical_job_builder import CanonicalMiningJob, parse_transaction
from miner.foundation import (
    CHAIN_TYPE,
    GENESIS_HASH,
    POW_LIMIT,
    VAQYRON_TESTNET_IDENTITY,
    decode_compact_target,
)
from miner.rpc_client import (
    BlockTemplate,
    RpcAuthenticationError,
    RpcClientError,
    RpcProtocolError,
    RpcTimeoutError,
    ChainIdentityError,
    WalletOwnedPayout,
)


_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_TARGET_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_BLOCK_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_NONCE_RANGE_RE = re.compile(r"^[0-9a-fA-F]{16}$")
_MAX_TEMPLATE_SNAPSHOT_BYTES = 8 * 1024 * 1024


class MiningControllerError(RuntimeError):
    """A sanitized integration-state or candidate contract failure."""


class CachedGenerationToken:
    """Thread-safe generation snapshot for native-worker monitoring callbacks."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._generation: str | None = None
        self._error: Exception | None = None

    def publish(self, generation: str) -> None:
        if (
            not isinstance(generation, str)
            or not generation
            or not generation.isascii()
            or len(generation) > 1024
        ):
            raise ValueError("generation token is invalid")
        with self._lock:
            self._generation = generation
            self._error = None

    def fail(self, error: Exception) -> None:
        if not isinstance(error, Exception):
            raise TypeError("generation refresh error must be an exception")
        with self._lock:
            self._error = error

    def __call__(self) -> str:
        with self._lock:
            generation = self._generation
            error = self._error
        if error is not None:
            raise MiningControllerError("generation refresh failed") from error
        if generation is None:
            raise MiningControllerError("generation token is not initialized")
        return generation


class WorkerScanStatus(Enum):
    FOUND = "found"
    RANGE_EXHAUSTED = "range_exhausted"
    CANCELLED = "cancelled"
    STALE_GENERATION = "stale_generation"


class MiningCycleStatus(Enum):
    CONFIRMED = "confirmed"
    RESTART_VERIFIED = "restart_verified"
    SUBMITTED_UNCONFIRMED = "submitted_unconfirmed"
    SUBMISSION_INCONCLUSIVE = "submission_inconclusive"
    SUBMISSION_REJECTED = "submission_rejected"
    INVALID_CANDIDATE = "invalid_candidate"
    NONCE_BATCH_EXHAUSTED = "nonce_batch_exhausted"
    RANGE_EXHAUSTED = "range_exhausted"
    BUDGET_EXHAUSTED = "budget_exhausted"
    RPC_RETRYABLE_FAILURE = "rpc_retryable_failure"
    RPC_RETRY_EXHAUSTED = "rpc_retry_exhausted"
    RPC_AUTHENTICATION_FAILED = "rpc_authentication_failed"
    RPC_IDENTITY_FAILED = "rpc_identity_failed"
    TESTNET_IDENTITY_FAILED = "testnet_identity_failed"
    RPC_PROTOCOL_FAILED = "rpc_protocol_failed"
    RPC_FAILED = "rpc_failed"
    CANCELLED = "cancelled"
    STALE_GENERATION = "stale_generation"


def _rpc_failure_status(
    error: BaseException,
    event_sink: Callable[[str, dict[str, object]], object] | None = None,
) -> MiningCycleStatus:
    from miner.live_testnet_rpc import LiveRpcSecurityError

    if isinstance(error, (RpcTimeoutError, TimeoutError, ConnectionError)):
        return MiningCycleStatus.RPC_RETRYABLE_FAILURE
    if isinstance(error, RpcAuthenticationError):
        return MiningCycleStatus.RPC_AUTHENTICATION_FAILED
    if isinstance(error, ChainIdentityError):
        if event_sink is not None:
            event_sink("testnet_identity_failure", error.diagnostic_event_fields())
        return MiningCycleStatus.TESTNET_IDENTITY_FAILED
    if isinstance(error, LiveRpcSecurityError):
        return MiningCycleStatus.RPC_IDENTITY_FAILED
    if isinstance(error, RpcProtocolError):
        return MiningCycleStatus.RPC_PROTOCOL_FAILED
    return MiningCycleStatus.RPC_FAILED


class NativeOfflineStatus(Enum):
    CANDIDATE_VERIFIED = "candidate_verified"
    RANGE_EXHAUSTED = "range_exhausted"
    CANCELLED = "cancelled"
    STALE_GENERATION = "stale_generation"
    INVALID_CANDIDATE = "invalid_candidate"


@dataclass(frozen=True)
class MiningJobSnapshot:
    chain_type: str
    genesis_hash: str
    parent_hash: str
    target: str
    compact_target: int
    height: int
    generation: str
    template_payload: bytes = field(repr=False)
    payout: WalletOwnedPayout


@dataclass(frozen=True)
class WorkerCandidateEvidence:
    generation: str
    nonce: int
    header: bytes = field(repr=False)
    digest: bytes = field(repr=False)
    target: bytes = field(repr=False)


@dataclass(frozen=True)
class WorkerScanResult:
    status: WorkerScanStatus
    candidate: WorkerCandidateEvidence | None = None
    attempts: int = 0
    next_nonce: int = 0


@dataclass(frozen=True)
class NativeOfflineResult:
    status: NativeOfflineStatus
    generation: str
    attempts: int
    candidate: WorkerCandidateEvidence | None = field(default=None, repr=False)


@dataclass(frozen=True)
class CandidateBlock:
    generation: str
    height: int
    block_hash: str
    block_hex: str = field(repr=False)


@dataclass(frozen=True)
class NativeSubmissionAuthorization:
    chain_type: str
    native_mining_enabled: bool
    block_submission_enabled: bool

    def __post_init__(self) -> None:
        if (
            self.chain_type != CHAIN_TYPE
            or type(self.native_mining_enabled) is not bool
            or not self.native_mining_enabled
            or type(self.block_submission_enabled) is not bool
            or not self.block_submission_enabled
        ):
            raise ValueError(
                "native TESTNET mining and submission require explicit authorization"
            )


@dataclass(frozen=True)
class NativeMiningBudget:
    max_total_attempts: int
    max_runtime_seconds: float
    _attempts_used: int = field(default=0, init=False, repr=False)
    _started_at: float = field(
        default_factory=time.monotonic,
        init=False,
        repr=False,
    )
    _lock: threading.Lock = field(
        default_factory=threading.Lock,
        init=False,
        repr=False,
        compare=False,
    )

    def __post_init__(self) -> None:
        if (
            type(self.max_total_attempts) is not int
            or not 1 <= self.max_total_attempts <= 65_536
            or type(self.max_runtime_seconds) not in (int, float)
            or not math.isfinite(float(self.max_runtime_seconds))
            or not 0 < self.max_runtime_seconds <= 60
        ):
            raise ValueError("native mining budget is outside the configured bounds")

    @property
    def remaining_attempts(self) -> int:
        with self._lock:
            return self.max_total_attempts - self._attempts_used

    @property
    def attempts_used(self) -> int:
        with self._lock:
            return self._attempts_used

    @property
    def expired(self) -> bool:
        return time.monotonic() - self._started_at >= self.max_runtime_seconds

    @property
    def elapsed_seconds(self) -> float:
        return min(max(time.monotonic() - self._started_at, 0.0), float(self.max_runtime_seconds))

    @property
    def remaining_runtime_seconds(self) -> float:
        return max(float(self.max_runtime_seconds) - self.elapsed_seconds, 0.0)

    def record_attempts(self, attempts: int) -> bool:
        if type(attempts) is not int or attempts < 0:
            return False
        with self._lock:
            if attempts > self.max_total_attempts - self._attempts_used:
                object.__setattr__(self, "_attempts_used", self.max_total_attempts)
                return False
            object.__setattr__(self, "_attempts_used", self._attempts_used + attempts)
            return True


@dataclass(frozen=True)
class NativeRpcRetryPolicy:
    max_retries: int = 4
    initial_delay_seconds: float = 0.5
    max_delay_seconds: float = 5.0

    def __post_init__(self) -> None:
        if (
            type(self.max_retries) is not int
            or not 0 <= self.max_retries <= 10
            or type(self.initial_delay_seconds) not in (int, float)
            or not math.isfinite(float(self.initial_delay_seconds))
            or not 0.05 <= self.initial_delay_seconds <= 30
            or type(self.max_delay_seconds) not in (int, float)
            or not math.isfinite(float(self.max_delay_seconds))
            or not self.initial_delay_seconds <= self.max_delay_seconds <= 30
        ):
            raise ValueError("native RPC retry policy is outside the configured bounds")

    def delay_for(self, retry_index: int) -> float:
        if type(retry_index) is not int or not 0 <= retry_index < self.max_retries:
            raise ValueError("native RPC retry index is outside the configured bounds")
        return min(
            float(self.initial_delay_seconds) * (2**retry_index),
            float(self.max_delay_seconds),
        )


@dataclass(frozen=True)
class _NativeSubmissionContext:
    rpc: object = field(repr=False)
    digest_verifier: object = field(repr=False)
    miner_sid: str = field(repr=False)


class MiningRpcBoundary(Protocol):
    def get_testnet_template(self) -> BlockTemplate: ...

    def get_wallet_payout(self, address: str) -> WalletOwnedPayout: ...

    def submit_block(self, block_hex: str) -> str | None: ...

    def get_block_confirmation(self, block_hash: str, height: int) -> bool: ...


class NativeSubmissionRpcBoundary(Protocol):
    def get_testnet_template(
        self, cancellation: threading.Event | None = None
    ) -> BlockTemplate: ...

    def get_wallet_payout(
        self, address: str, cancellation: threading.Event | None = None
    ) -> WalletOwnedPayout: ...

    def submit_block(
        self,
        block_hex: str,
        template: BlockTemplate,
        cancellation: threading.Event | None = None,
    ) -> str | None: ...

    def get_block_confirmation(
        self,
        block_hash: str,
        height: int,
        cancellation: threading.Event | None = None,
    ) -> bool: ...


class MiningAssembler(Protocol):
    def assemble(self, snapshot: MiningJobSnapshot) -> object: ...

    def finalize(
        self,
        assembly: object,
        candidate: WorkerCandidateEvidence,
    ) -> CandidateBlock: ...


class MiningWorker(Protocol):
    def scan(
        self,
        snapshot: MiningJobSnapshot,
        cancellation: threading.Event,
    ) -> WorkerScanResult: ...


class NativeMiningWorker(Protocol):
    def scan_job(
        self,
        snapshot: MiningJobSnapshot,
        job: CanonicalMiningJob,
        cancellation: threading.Event,
        *,
        current_generation: Callable[[], str] | None = None,
    ) -> WorkerScanResult: ...

    def verify_candidate(
        self,
        snapshot: MiningJobSnapshot,
        job: CanonicalMiningJob,
        candidate: WorkerCandidateEvidence,
    ) -> bool: ...


class CandidateVerifier(Protocol):
    def verify(
        self,
        snapshot: MiningJobSnapshot,
        assembly: object,
        candidate: WorkerCandidateEvidence,
        block: CandidateBlock,
    ) -> bool: ...


class CanonicalCandidateBlockVerifier:
    """Verify native candidate-to-block binding after independent PoW checking."""

    def verify(
        self,
        snapshot: MiningJobSnapshot,
        assembly: object,
        candidate: WorkerCandidateEvidence,
        block: CandidateBlock,
    ) -> bool:
        if (
            type(snapshot) is not MiningJobSnapshot
            or type(assembly) is not CanonicalMiningJob
            or type(candidate) is not WorkerCandidateEvidence
            or type(block) is not CandidateBlock
        ):
            return False
        try:
            expected_header = assembly.reconstruct_header(candidate.nonce)
            expected_block = assembly.reconstruct_block(candidate.nonce)
        except ValueError:
            return False
        return (
            snapshot.generation == assembly.generation_id == candidate.generation
            and snapshot.height == assembly.height == block.height
            and block.generation == snapshot.generation
            and candidate.header == expected_header
            and expected_block[:80] == candidate.header
            and block.block_hex == expected_block.hex()
            and block.block_hash == sha256d(candidate.header)[::-1].hex()
        )


def _make_snapshot(
    template: BlockTemplate,
    payout: WalletOwnedPayout,
) -> MiningJobSnapshot:
    if type(template) is not BlockTemplate:
        raise MiningControllerError("template must be a validated TESTNET block template")
    if template.network != VAQYRON_TESTNET_IDENTITY:
        raise MiningControllerError("template is not bound to VAQYRON TESTNET")
    if type(payout) is not WalletOwnedPayout or payout.network != VAQYRON_TESTNET_IDENTITY:
        raise MiningControllerError("payout is not bound to a verified TESTNET wallet")
    if not payout.wallet_name or not payout.address:
        raise MiningControllerError("wallet payout identity is incomplete")
    try:
        script = validate_payout_script(payout.script_pub_key)
    except ValueError as exc:
        raise MiningControllerError("wallet payout script is invalid") from exc
    if not script:
        raise MiningControllerError("wallet payout script is empty")
    if not isinstance(template.previous_block_hash, str) or not _HASH_RE.fullmatch(
        template.previous_block_hash
    ):
        raise MiningControllerError("template parent hash is malformed")
    if not isinstance(template.target, str) or not _TARGET_RE.fullmatch(template.target):
        raise MiningControllerError("template target is malformed")
    try:
        decoded_target = decode_compact_target(template.compact_target, POW_LIMIT)
    except ValueError as exc:
        raise MiningControllerError("template compact target is invalid") from exc
    if int(template.target, 16) != decoded_target:
        raise MiningControllerError("template target disagrees with compact target")
    if type(template.height) is not int or template.height < 1:
        raise MiningControllerError("template height is invalid")
    if (
        not isinstance(template.generation_id, str)
        or not template.generation_id
        or len(template.generation_id) > 1024
    ):
        raise MiningControllerError("template generation is invalid")

    payload_value = {
        "version": template.version,
        "previous_block_hash": template.previous_block_hash.lower(),
        "transactions": template.transactions,
        "coinbase_value": template.coinbase_value,
        "target": template.target.lower(),
        "minimum_time": template.minimum_time,
        "current_time": template.current_time,
        "compact_target": template.compact_target,
        "height": template.height,
        "rules": template.rules,
        "nonce_range": template.nonce_range,
        "generation_id": template.generation_id,
        "coinbase_aux": [
            [name, data.hex()] for name, data in template.coinbase_aux
        ],
        "default_witness_commitment": template.default_witness_commitment,
    }
    try:
        payload = json.dumps(
            payload_value,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise MiningControllerError("template cannot be captured as an immutable snapshot") from exc
    if len(payload) > _MAX_TEMPLATE_SNAPSHOT_BYTES:
        raise MiningControllerError("template snapshot exceeds the configured size limit")

    return MiningJobSnapshot(
        CHAIN_TYPE,
        GENESIS_HASH,
        template.previous_block_hash.lower(),
        template.target.lower(),
        template.compact_target,
        template.height,
        template.generation_id,
        payload,
        WalletOwnedPayout(
            payout.network,
            payout.wallet_name,
            payout.address,
            script,
        ),
    )


class MiningController:
    """Coordinates injected offline worker, assembler, verifier, and mock RPC."""

    def __init__(
        self,
        *,
        rpc: MiningRpcBoundary,
        assembler: MiningAssembler | None,
        worker: MiningWorker | None,
        verifier: CandidateVerifier,
        current_generation: Callable[[], str],
        native_worker: NativeMiningWorker | None = None,
        _native_submission_context: _NativeSubmissionContext | None = None,
    ):
        self._rpc = rpc
        self._assembler = assembler
        self._worker = worker
        self._verifier = verifier
        if not callable(current_generation):
            raise TypeError("current_generation must be an explicit generation provider")
        self._current_generation = current_generation
        if native_worker is not None and not (
            callable(getattr(native_worker, "scan_job", None))
            and callable(getattr(native_worker, "verify_candidate", None))
        ):
            raise TypeError("native_worker must provide scan_job and verify_candidate")
        self._native_worker = native_worker
        if _native_submission_context is not None and type(
            _native_submission_context
        ) is not _NativeSubmissionContext:
            raise TypeError("native submission context must be created by authorized composition")
        self._native_submission_context = _native_submission_context
        self._native_nonce_state_key: str | None = None
        self._native_next_nonce: int | None = None
        self._native_extra_nonce_counter = 0
        self._native_last_coinbase: bytes | None = None
        self._native_last_job_id: str | None = None
        self._native_extranonce_validation_pending = False
        self._native_nonce_lock = threading.Lock()

    def _validate_native_submission_context(
        self,
        rpc: NativeSubmissionRpcBoundary,
        digest_verifier: YespowerDigestVerifier,
    ) -> None:
        from miner.live_testnet_rpc import LiveTestnetRpcClient
        from miner.windows_rpc_identity import CoreRpcProfile
        from miner.yespower_bridge import NativeYespowerVerifier

        context = self._native_submission_context
        if type(context) is not _NativeSubmissionContext:
            raise MiningControllerError(
                "native block submission requires authorized TESTNET composition"
            )
        if (
            type(rpc) is not LiveTestnetRpcClient
            or type(digest_verifier) is not NativeYespowerVerifier
            or self._rpc is not rpc
            or context.rpc is not rpc
            or context.digest_verifier is not digest_verifier
            or self._assembler is not None
            or self._worker is not None
        ):
            raise MiningControllerError(
                "native submission dependencies are not bound to authorized composition"
            )
        rpc_sid = rpc.miner_cookie_reader_sid
        verifier_sid = digest_verifier.reader_sid
        if (
            rpc.profile
            not in (
                CoreRpcProfile.TESTNET_SUBMISSION,
                CoreRpcProfile.LOCAL_TWO_NODE_TESTNET,
            )
            or type(rpc.wallet_name) is not str
            or not rpc.wallet_name
            or type(context.miner_sid) is not str
            or not context.miner_sid
            or type(rpc_sid) is not str
            or type(verifier_sid) is not str
            or rpc_sid.casefold() != context.miner_sid.casefold()
            or verifier_sid.casefold() != context.miner_sid.casefold()
        ):
            raise MiningControllerError(
                "native TESTNET RPC profile, wallet, and Miner SID must match"
            )

    @property
    def native_worker_invocation_enabled(self) -> bool:
        return self._native_worker is not None

    def run_native_offline(
        self,
        template: BlockTemplate,
        payout: WalletOwnedPayout,
        cancellation: threading.Event,
    ) -> NativeOfflineResult:
        if type(cancellation) is not threading.Event:
            raise TypeError("cancellation must be a threading.Event")
        if self._native_worker is None:
            raise MiningControllerError("an explicitly configured native worker is required")
        if cancellation.is_set():
            return NativeOfflineResult(
                NativeOfflineStatus.CANCELLED,
                getattr(template, "generation_id", ""),
                0,
            )

        snapshot = _make_snapshot(template, payout)
        if self._current_generation() != snapshot.generation:
            return NativeOfflineResult(
                NativeOfflineStatus.STALE_GENERATION,
                snapshot.generation,
                0,
            )
        from miner.native_worker_bridge import prepare_native_job

        try:
            job = prepare_native_job(template, payout)
        except (TypeError, ValueError) as exc:
            raise MiningControllerError("validated template could not become a native job") from exc

        scan = self._native_worker.scan_job(
            snapshot,
            job,
            cancellation,
            current_generation=self._current_generation,
        )
        assigned_count = job.nonce_end - job.nonce_start + 1
        if (
            type(scan) is not WorkerScanResult
            or type(scan.status) is not WorkerScanStatus
            or type(scan.attempts) is not int
            or not 0 <= scan.attempts <= min(4096, assigned_count)
            or type(scan.next_nonce) is not int
            or scan.next_nonce != job.nonce_start + scan.attempts
            or scan.next_nonce > job.nonce_end + 1
            or (
                scan.status is WorkerScanStatus.RANGE_EXHAUSTED
                and scan.attempts != assigned_count
            )
            or (
                scan.status is not WorkerScanStatus.FOUND
                and scan.candidate is not None
            )
        ):
            raise MiningControllerError("native worker returned an invalid scan result")
        if scan.status is WorkerScanStatus.CANCELLED or cancellation.is_set():
            return NativeOfflineResult(
                NativeOfflineStatus.CANCELLED,
                snapshot.generation,
                scan.attempts,
            )
        if (
            scan.status is WorkerScanStatus.STALE_GENERATION
            or self._current_generation() != snapshot.generation
        ):
            return NativeOfflineResult(
                NativeOfflineStatus.STALE_GENERATION,
                snapshot.generation,
                scan.attempts,
            )
        if scan.status is WorkerScanStatus.RANGE_EXHAUSTED:
            return NativeOfflineResult(
                NativeOfflineStatus.RANGE_EXHAUSTED,
                snapshot.generation,
                scan.attempts,
            )
        candidate = scan.candidate
        if scan.status is not WorkerScanStatus.FOUND or type(
            candidate
        ) is not WorkerCandidateEvidence:
            return NativeOfflineResult(
                NativeOfflineStatus.INVALID_CANDIDATE,
                snapshot.generation,
                scan.attempts,
            )
        if (
            scan.attempts == 0
            or type(candidate.nonce) is not int
            or not job.nonce_start <= candidate.nonce <= job.nonce_end
            or candidate.nonce != scan.next_nonce - 1
            or type(candidate.header) is not bytes
            or type(candidate.digest) is not bytes
            or type(candidate.target) is not bytes
        ):
            return NativeOfflineResult(
                NativeOfflineStatus.INVALID_CANDIDATE,
                snapshot.generation,
                scan.attempts,
            )

        try:
            expected_header = job.reconstruct_header(candidate.nonce)
        except ValueError:
            return NativeOfflineResult(
                NativeOfflineStatus.INVALID_CANDIDATE,
                snapshot.generation,
                scan.attempts,
            )
        if (
            candidate.generation != snapshot.generation
            or candidate.header != expected_header
            or candidate.target != job.full_target.to_bytes(32, "little")
            or type(candidate.digest) is not bytes
            or len(candidate.digest) != 32
            or not self._native_worker.verify_candidate(snapshot, job, candidate)
        ):
            return NativeOfflineResult(
                NativeOfflineStatus.INVALID_CANDIDATE,
                snapshot.generation,
                scan.attempts,
            )
        if cancellation.is_set():
            return NativeOfflineResult(
                NativeOfflineStatus.CANCELLED,
                snapshot.generation,
                scan.attempts,
            )
        if self._current_generation() != snapshot.generation:
            return NativeOfflineResult(
                NativeOfflineStatus.STALE_GENERATION,
                snapshot.generation,
                scan.attempts,
            )
        return NativeOfflineResult(
            NativeOfflineStatus.CANDIDATE_VERIFIED,
            snapshot.generation,
            scan.attempts,
            candidate,
        )

    def run_once(
        self,
        payout_address: str,
        cancellation: threading.Event,
    ) -> MiningCycleStatus:
        from miner.live_testnet_rpc import LiveTestnetRpcClient

        if isinstance(self._rpc, LiveTestnetRpcClient):
            raise MiningControllerError(
                "live TESTNET RPC requires an authorized native submission session"
            )
        if type(cancellation) is not threading.Event:
            raise TypeError("cancellation must be a threading.Event")
        if self._assembler is None or self._worker is None:
            raise MiningControllerError(
                "legacy assembly is unavailable in the native-only controller"
            )
        if cancellation.is_set():
            return MiningCycleStatus.CANCELLED

        template = self._rpc.get_testnet_template()
        payout = self._rpc.get_wallet_payout(payout_address)
        snapshot = _make_snapshot(template, payout)
        if self._current_generation() != snapshot.generation:
            return MiningCycleStatus.STALE_GENERATION

        assembly = self._assembler.assemble(snapshot)
        scan = self._worker.scan(snapshot, cancellation)
        if type(scan) is not WorkerScanResult:
            raise MiningControllerError("worker returned an invalid scan result")
        if scan.status is WorkerScanStatus.CANCELLED or cancellation.is_set():
            return MiningCycleStatus.CANCELLED
        if (
            scan.status is WorkerScanStatus.STALE_GENERATION
            or self._current_generation() != snapshot.generation
        ):
            return MiningCycleStatus.STALE_GENERATION
        if scan.status is WorkerScanStatus.RANGE_EXHAUSTED:
            return MiningCycleStatus.RANGE_EXHAUSTED
        if scan.status is not WorkerScanStatus.FOUND or type(
            scan.candidate
        ) is not WorkerCandidateEvidence:
            raise MiningControllerError("found scan result has no candidate evidence")

        candidate = scan.candidate
        if (
            candidate.generation != snapshot.generation
            or type(candidate.nonce) is not int
            or not 0 <= candidate.nonce <= 0xFFFFFFFF
            or type(candidate.header) is not bytes
            or len(candidate.header) != 80
            or type(candidate.digest) is not bytes
            or len(candidate.digest) != 32
            or type(candidate.target) is not bytes
            or len(candidate.target) != 32
            or candidate.target
            != int(snapshot.target, 16).to_bytes(32, "little")
        ):
            return MiningCycleStatus.INVALID_CANDIDATE

        block = self._assembler.finalize(assembly, candidate)
        if (
            type(block) is not CandidateBlock
            or block.generation != snapshot.generation
            or block.height != snapshot.height
            or not isinstance(block.block_hash, str)
            or not _HASH_RE.fullmatch(block.block_hash)
            or not isinstance(block.block_hex, str)
            or not block.block_hex
            or len(block.block_hex) > MAX_BLOCK_SERIALIZED_SIZE * 2
            or len(block.block_hex) % 2
            or not _BLOCK_HEX_RE.fullmatch(block.block_hex)
        ):
            return MiningCycleStatus.INVALID_CANDIDATE
        if not self._verifier.verify(snapshot, assembly, candidate, block):
            return MiningCycleStatus.INVALID_CANDIDATE
        if cancellation.is_set():
            return MiningCycleStatus.CANCELLED
        if self._current_generation() != snapshot.generation:
            return MiningCycleStatus.STALE_GENERATION

        submission = self._rpc.submit_block(block.block_hex)
        if submission not in (None, "duplicate", "duplicate-inconclusive"):
            return MiningCycleStatus.SUBMISSION_REJECTED
        confirmed = self._rpc.get_block_confirmation(block.block_hash, block.height)
        if confirmed:
            return MiningCycleStatus.CONFIRMED
        if submission is None:
            return MiningCycleStatus.SUBMITTED_UNCONFIRMED
        return MiningCycleStatus.SUBMISSION_INCONCLUSIVE

    def run_native_submission_cycle(
        self,
        payout_address: str,
        cancellation: threading.Event,
        *,
        authorization: NativeSubmissionAuthorization,
        budget: NativeMiningBudget,
        rpc: NativeSubmissionRpcBoundary,
        canonical_job_builder: Callable[..., CanonicalMiningJob],
        digest_verifier: YespowerDigestVerifier,
        event_sink: Callable[[str, dict[str, object]], object] | None = None,
        authorization_check: Callable[[], None] | None = None,
    ) -> MiningCycleStatus:
        if not self._native_nonce_lock.acquire(blocking=False):
            raise MiningControllerError("a native TESTNET mining cycle is already active")
        try:
            return self._run_native_submission_cycle_locked(
                payout_address,
                cancellation,
                authorization=authorization,
                budget=budget,
                rpc=rpc,
                canonical_job_builder=canonical_job_builder,
                digest_verifier=digest_verifier,
                event_sink=event_sink,
                authorization_check=authorization_check,
            )
        finally:
            self._native_nonce_lock.release()

    def _run_native_submission_cycle_locked(
        self,
        payout_address: str,
        cancellation: threading.Event,
        *,
        authorization: NativeSubmissionAuthorization,
        budget: NativeMiningBudget,
        rpc: NativeSubmissionRpcBoundary,
        canonical_job_builder: Callable[..., CanonicalMiningJob],
        digest_verifier: YespowerDigestVerifier,
        event_sink: Callable[[str, dict[str, object]], object] | None,
        authorization_check: Callable[[], None] | None,
    ) -> MiningCycleStatus:
        self._validate_native_submission_context(rpc, digest_verifier)
        if type(cancellation) is not threading.Event:
            raise TypeError("cancellation must be a threading.Event")
        if self._native_worker is None:
            raise MiningControllerError("an explicitly configured native worker is required")
        if (
            type(authorization) is not NativeSubmissionAuthorization
            or authorization.chain_type != CHAIN_TYPE
            or authorization.native_mining_enabled is not True
            or authorization.block_submission_enabled is not True
        ):
            raise MiningControllerError("explicit native TESTNET authorization is required")
        if type(budget) is not NativeMiningBudget:
            raise TypeError("a bounded native mining budget is required")
        if event_sink is not None and not callable(event_sink):
            raise TypeError("event_sink must be callable")
        if authorization_check is not None and not callable(authorization_check):
            raise TypeError("authorization_check must be callable")
        if (
            not isinstance(payout_address, str)
            or not payout_address
            or len(payout_address) > 128
            or not callable(canonical_job_builder)
            or not callable(getattr(digest_verifier, "recompute_digest", None))
        ):
            raise TypeError("native submission cycle dependencies are invalid")
        required_rpc_methods = (
            "get_testnet_template",
            "get_wallet_payout",
            "submit_block",
            "get_block_confirmation",
        )
        if any(not callable(getattr(rpc, method, None)) for method in required_rpc_methods):
            raise TypeError("native submission RPC boundary is incomplete")
        if budget.expired or budget.remaining_attempts == 0:
            return MiningCycleStatus.BUDGET_EXHAUSTED
        if cancellation.is_set():
            return MiningCycleStatus.CANCELLED

        from miner.live_testnet_rpc import LiveRpcSecurityError, StaleTemplateError
        from miner.native_worker_bridge import MAX_SCAN_ATTEMPTS, prepare_native_job

        if authorization_check is not None:
            authorization_check()
        try:
            template = rpc.get_testnet_template(cancellation)
        except (RpcClientError, TimeoutError, OSError) as exc:
            return _rpc_failure_status(exc, event_sink)
        except Exception as exc:
            from miner.live_testnet_rpc import LiveRpcSecurityError

            if isinstance(exc, LiveRpcSecurityError):
                return _rpc_failure_status(exc, event_sink)
            raise
        if budget.expired:
            return MiningCycleStatus.BUDGET_EXHAUSTED
        if cancellation.is_set():
            return MiningCycleStatus.CANCELLED
        if type(template) is not BlockTemplate or template.network != VAQYRON_TESTNET_IDENTITY:
            raise MiningControllerError("RPC template is not bound to VAQYRON TESTNET")
        if not isinstance(template.nonce_range, str) or not _NONCE_RANGE_RE.fullmatch(
            template.nonce_range
        ):
            return MiningCycleStatus.INVALID_CANDIDATE
        if authorization_check is not None:
            authorization_check()
        try:
            payout = rpc.get_wallet_payout(payout_address, cancellation)
        except (RpcClientError, TimeoutError, OSError) as exc:
            return _rpc_failure_status(exc, event_sink)
        except Exception as exc:
            from miner.live_testnet_rpc import LiveRpcSecurityError

            if isinstance(exc, LiveRpcSecurityError):
                return _rpc_failure_status(exc, event_sink)
            raise
        if budget.expired:
            return MiningCycleStatus.BUDGET_EXHAUSTED
        if cancellation.is_set():
            return MiningCycleStatus.CANCELLED
        if type(payout) is not WalletOwnedPayout or payout.address != payout_address:
            raise MiningControllerError("RPC payout does not match the requested wallet address")

        snapshot = _make_snapshot(template, payout)
        if self._current_generation() != snapshot.generation:
            return MiningCycleStatus.STALE_GENERATION
        range_start = int(template.nonce_range[:8], 16)
        range_end = int(template.nonce_range[8:], 16)
        nonce_key = hashlib.sha256(
            snapshot.template_payload
            + b"\0"
            + snapshot.payout.wallet_name.encode("utf-8")
            + b"\0"
            + snapshot.payout.address.encode("utf-8")
            + b"\0"
            + snapshot.payout.script_pub_key
        ).hexdigest()
        if self._native_nonce_state_key != nonce_key:
            self._native_nonce_state_key = nonce_key
            self._native_next_nonce = range_start
            self._native_extra_nonce_counter = 0
            self._native_last_coinbase = None
            self._native_extranonce_validation_pending = False
        cursor = self._native_next_nonce
        if cursor is None or cursor > range_end:
            return MiningCycleStatus.RANGE_EXHAUSTED
        remaining_attempts = budget.remaining_attempts
        if budget.expired or remaining_attempts <= 0:
            return MiningCycleStatus.BUDGET_EXHAUSTED
        batch_end = min(
            range_end,
            cursor + min(MAX_SCAN_ATTEMPTS, remaining_attempts) - 1,
        )
        extra_nonce = (
            self._native_extra_nonce_counter.to_bytes(8, "little")
            if self._native_extra_nonce_counter
            else b""
        )
        builder_options: dict[str, int | bytes] = {
            "nonce_start": cursor,
            "nonce_end": batch_end,
        }
        if extra_nonce:
            builder_options["extra_nonce"] = extra_nonce
        try:
            job = canonical_job_builder(
                template,
                snapshot.payout,
                **builder_options,
            )
        except (TypeError, ValueError):
            return MiningCycleStatus.INVALID_CANDIDATE
        if type(job) is not CanonicalMiningJob:
            return MiningCycleStatus.INVALID_CANDIDATE
        if event_sink is not None and self._native_last_job_id != job.job_id:
            self._native_last_job_id = job.job_id
            event_sink(
                "template_changed",
                {
                    "height": job.height,
                    "job_id": job.job_id,
                    "parent_hash": job.previous_block_hash[::-1].hex(),
                },
            )

        try:
            expected_transactions = tuple(
                bytes.fromhex(transaction["data"])
                for transaction in template.transactions
            )
            expected_commitment = (
                bytes.fromhex(template.default_witness_commitment)
                if template.default_witness_commitment is not None
                else None
            )
            coinbase = parse_transaction(job.coinbase_bytes)
            initial_block = job.reconstruct_block(job.nonce_start)
        except (KeyError, TypeError, ValueError):
            return MiningCycleStatus.INVALID_CANDIDATE
        if (
            self._native_extranonce_validation_pending
            and self._native_last_coinbase == job.coinbase_bytes
        ):
            return MiningCycleStatus.INVALID_CANDIDATE
        self._native_last_coinbase = job.coinbase_bytes
        self._native_extranonce_validation_pending = False
        if (
            job.network != VAQYRON_TESTNET_IDENTITY
            or job.genesis_hash.lower() != GENESIS_HASH
            or job.generation_id != snapshot.generation
            or job.height != snapshot.height
            or job.previous_block_hash[::-1].hex() != snapshot.parent_hash
            or job.header_version != template.version
            or job.compact_target != template.compact_target
            or job.full_target != int(template.target, 16)
            or job.timestamp != template.current_time
            or job.nonce_start != cursor
            or job.nonce_end != batch_end
            or job.nonce_start < range_start
            or job.nonce_end > range_end
            or job.nonce_end - job.nonce_start + 1 > MAX_SCAN_ATTEMPTS
            or job.transactions_bytes != expected_transactions
            or job.witness_commitment != expected_commitment
            or not coinbase.outputs
            or len(coinbase.outputs) != (2 if expected_commitment is not None else 1)
            or coinbase.outputs[0].script_pubkey != snapshot.payout.script_pub_key
            or coinbase.outputs[0].value != template.coinbase_value
            or sum(output.value for output in coinbase.outputs) != template.coinbase_value
            or (
                expected_commitment is not None
                and (
                    coinbase.outputs[-1].script_pubkey != expected_commitment
                    or coinbase.outputs[-1].value != 0
                )
            )
            or len(initial_block) > MAX_BLOCK_SERIALIZED_SIZE
        ):
            return MiningCycleStatus.INVALID_CANDIDATE

        if cancellation.is_set():
            return MiningCycleStatus.CANCELLED
        if self._current_generation() != snapshot.generation:
            return MiningCycleStatus.STALE_GENERATION
        if budget.expired or budget.remaining_attempts == 0:
            return MiningCycleStatus.BUDGET_EXHAUSTED
        scan_cancellation = threading.Event()
        stop_monitor = threading.Event()

        def monitor_budget() -> None:
            while not stop_monitor.wait(0.005):
                if cancellation.is_set() or budget.expired:
                    scan_cancellation.set()
                    return

        monitor = threading.Thread(
            target=monitor_budget,
            name="vaqyron-mining-budget",
            daemon=True,
        )
        scan_started_at = time.monotonic()
        monitor.start()
        try:
            scan = self._native_worker.scan_job(
                snapshot,
                job,
                scan_cancellation,
                current_generation=self._current_generation,
            )
        finally:
            stop_monitor.set()
            monitor.join()
        if (
            type(scan) is not WorkerScanResult
            or type(scan.status) is not WorkerScanStatus
            or type(scan.attempts) is not int
            or not 0 <= scan.attempts <= MAX_SCAN_ATTEMPTS
            or scan.attempts > job.nonce_end - job.nonce_start + 1
            or type(scan.next_nonce) is not int
            or (
                scan.status is WorkerScanStatus.RANGE_EXHAUSTED
                and scan.attempts != job.nonce_end - job.nonce_start + 1
            )
        ):
            return MiningCycleStatus.INVALID_CANDIDATE
        expected_next_nonce = cursor + scan.attempts
        if scan.next_nonce != expected_next_nonce or scan.next_nonce > job.nonce_end + 1:
            return MiningCycleStatus.INVALID_CANDIDATE
        if (
            scan.status is not WorkerScanStatus.FOUND
            and scan.candidate is not None
        ):
            return MiningCycleStatus.INVALID_CANDIDATE
        if not budget.record_attempts(scan.attempts):
            return MiningCycleStatus.BUDGET_EXHAUSTED
        if scan.status in (
            WorkerScanStatus.FOUND,
            WorkerScanStatus.RANGE_EXHAUSTED,
            WorkerScanStatus.CANCELLED,
        ) and scan.next_nonce == expected_next_nonce:
            self._native_next_nonce = expected_next_nonce
        if event_sink is not None:
            elapsed = max(time.monotonic() - scan_started_at, 0.000001)
            event_sink(
                "worker_scan",
                {
                    "status": scan.status.value,
                    "attempts": scan.attempts,
                    "hashes_per_second": scan.attempts / elapsed,
                },
            )
        if budget.expired:
            return MiningCycleStatus.BUDGET_EXHAUSTED
        if (
            cancellation.is_set()
            or scan_cancellation.is_set()
            or scan.status is WorkerScanStatus.CANCELLED
        ):
            return MiningCycleStatus.CANCELLED
        if (
            scan.status is WorkerScanStatus.STALE_GENERATION
            or self._current_generation() != snapshot.generation
        ):
            self._native_nonce_state_key = None
            self._native_next_nonce = None
            return MiningCycleStatus.STALE_GENERATION
        if scan.status is WorkerScanStatus.RANGE_EXHAUSTED:
            if self._native_next_nonce is not None and self._native_next_nonce > range_end:
                if self._native_extra_nonce_counter == (1 << 64) - 1:
                    return MiningCycleStatus.RANGE_EXHAUSTED
                self._native_extra_nonce_counter += 1
                self._native_next_nonce = range_start
                self._native_extranonce_validation_pending = True
            return MiningCycleStatus.NONCE_BATCH_EXHAUSTED
        candidate = scan.candidate
        if (
            scan.status is not WorkerScanStatus.FOUND
            or scan.attempts == 0
            or type(candidate) is not WorkerCandidateEvidence
            or candidate.generation != snapshot.generation
            or type(candidate.nonce) is not int
            or not job.nonce_start <= candidate.nonce <= job.nonce_end
            or candidate.nonce != scan.next_nonce - 1
            or type(candidate.header) is not bytes
            or type(candidate.digest) is not bytes
            or len(candidate.digest) != 32
            or type(candidate.target) is not bytes
            or candidate.target != job.full_target.to_bytes(32, "little")
        ):
            return MiningCycleStatus.INVALID_CANDIDATE
        try:
            expected_header = job.reconstruct_header(candidate.nonce)
        except ValueError:
            return MiningCycleStatus.INVALID_CANDIDATE
        if candidate.header != expected_header:
            return MiningCycleStatus.INVALID_CANDIDATE
        if cancellation.is_set():
            return MiningCycleStatus.CANCELLED
        if self._native_worker.verify_candidate(snapshot, job, candidate) is not True:
            return MiningCycleStatus.INVALID_CANDIDATE

        identity = CandidateIdentity(
            protocol_version=1,
            chain_type=CHAIN_TYPE,
            genesis_hash=GENESIS_HASH,
            job_id=job.job_id,
            generation_id=candidate.generation,
            candidate_id=f"{job.job_id}:{candidate.nonce}",
            previous_block_hash=job.previous_block_hash[::-1].hex(),
            nonce=candidate.nonce,
            header=candidate.header,
            claimed_digest=candidate.digest,
            snapshot_fingerprint=job.snapshot_fingerprint,
        )
        verified = independently_verify_candidate(
            identity,
            job,
            digest_verifier=digest_verifier,
        )
        if (
            verified.status != "CRYPTOGRAPHICALLY_VERIFIED"
            or verified.computed_digest != candidate.digest
            or verified.block_target_met is not True
            or type(verified.reconstructed_block) is not bytes
        ):
            return MiningCycleStatus.INVALID_CANDIDATE
        try:
            block_bytes = job.reconstruct_block(candidate.nonce)
        except ValueError:
            return MiningCycleStatus.INVALID_CANDIDATE
        if (
            block_bytes != verified.reconstructed_block
            or block_bytes[:80] != candidate.header
            or len(block_bytes) > MAX_BLOCK_SERIALIZED_SIZE
        ):
            return MiningCycleStatus.INVALID_CANDIDATE
        block = CandidateBlock(
            generation=snapshot.generation,
            height=job.height,
            block_hash=sha256d(candidate.header)[::-1].hex(),
            block_hex=block_bytes.hex(),
        )
        if event_sink is not None:
            event_sink("candidate_found", {"height": block.height, "nonce": candidate.nonce})
        if self._verifier.verify(snapshot, job, candidate, block) is not True:
            return MiningCycleStatus.INVALID_CANDIDATE
        if cancellation.is_set():
            return MiningCycleStatus.CANCELLED
        if self._current_generation() != snapshot.generation:
            return MiningCycleStatus.STALE_GENERATION
        if budget.expired:
            return MiningCycleStatus.BUDGET_EXHAUSTED

        if authorization_check is not None:
            authorization_check()
        try:
            current_template = rpc.get_testnet_template(cancellation)
        except (RpcClientError, TimeoutError, OSError) as exc:
            return _rpc_failure_status(exc, event_sink)
        except LiveRpcSecurityError as exc:
            return _rpc_failure_status(exc, event_sink)
        if budget.expired:
            return MiningCycleStatus.BUDGET_EXHAUSTED
        if cancellation.is_set():
            return MiningCycleStatus.CANCELLED
        if not _same_native_template_tip(template, current_template):
            return MiningCycleStatus.STALE_GENERATION
        if self._current_generation() != snapshot.generation:
            return MiningCycleStatus.STALE_GENERATION
        if cancellation.is_set():
            return MiningCycleStatus.CANCELLED
        if budget.expired:
            return MiningCycleStatus.BUDGET_EXHAUSTED

        if authorization_check is not None:
            authorization_check()
        if event_sink is not None:
            event_sink(
                "block_submission",
                {"height": block.height, "block_hash": block.block_hash},
            )
        try:
            submission = rpc.submit_block(block.block_hex, template, cancellation)
        except StaleTemplateError:
            if event_sink is not None:
                event_sink(
                    "block_result",
                    {
                        "height": block.height,
                        "block_hash": block.block_hash,
                        "result": MiningCycleStatus.STALE_GENERATION.value,
                        "response": "stale",
                    },
                )
            return MiningCycleStatus.STALE_GENERATION
        except RpcAuthenticationError:
            status = MiningCycleStatus.RPC_AUTHENTICATION_FAILED
            response = "authentication_failed"
        except (RpcTimeoutError, RpcProtocolError, TimeoutError, OSError, LiveRpcSecurityError):
            status = _confirm_native_submission(
                rpc,
                block,
                cancellation,
                submission_was_accepted=False,
            )
            response = "transport_unknown"
        except RpcClientError as exc:
            status = _rpc_failure_status(exc, event_sink)
            response = "inconclusive"
        else:
            if submission is None:
                response = "accepted"
                status = _confirm_native_submission(
                    rpc,
                    block,
                    cancellation,
                    submission_was_accepted=True,
                )
            elif type(submission) is str and submission in (
                "duplicate",
                "duplicate-inconclusive",
            ):
                response = "duplicate"
                status = _confirm_native_submission(
                    rpc,
                    block,
                    cancellation,
                    submission_was_accepted=False,
                )
            elif type(submission) is str and submission:
                response = "rejected"
                status = MiningCycleStatus.SUBMISSION_REJECTED
            else:
                response = "inconclusive"
                status = _confirm_native_submission(
                    rpc,
                    block,
                    cancellation,
                    submission_was_accepted=False,
                )

        if event_sink is not None:
            event_sink(
                "block_result",
                {
                    "height": block.height,
                    "block_hash": block.block_hash,
                    "result": status.value,
                    "response": response,
                },
            )
        return status


def _same_native_template_tip(
    expected: BlockTemplate,
    current: BlockTemplate,
) -> bool:
    return (
        type(current) is BlockTemplate
        and current.network == expected.network == VAQYRON_TESTNET_IDENTITY
        and current.generation_id == expected.generation_id
        and current.height == expected.height
        and current.previous_block_hash == expected.previous_block_hash
        and current.compact_target == expected.compact_target
        and current.target == expected.target
        and current.version == expected.version
    )


def _confirm_native_submission(
    rpc: NativeSubmissionRpcBoundary,
    block: CandidateBlock,
    cancellation: threading.Event,
    *,
    submission_was_accepted: bool,
) -> MiningCycleStatus:
    from miner.live_testnet_rpc import LiveRpcSecurityError

    if cancellation.is_set():
        return (
            MiningCycleStatus.SUBMITTED_UNCONFIRMED
            if submission_was_accepted
            else MiningCycleStatus.SUBMISSION_INCONCLUSIVE
        )
    try:
        confirmed = rpc.get_block_confirmation(
            block.block_hash,
            block.height,
            cancellation,
        )
    except (RpcClientError, TimeoutError, OSError, LiveRpcSecurityError):
        return (
            MiningCycleStatus.SUBMITTED_UNCONFIRMED
            if submission_was_accepted
            else MiningCycleStatus.SUBMISSION_INCONCLUSIVE
        )
    if type(confirmed) is not bool:
        return (
            MiningCycleStatus.SUBMITTED_UNCONFIRMED
            if submission_was_accepted
            else MiningCycleStatus.SUBMISSION_INCONCLUSIVE
        )
    if confirmed:
        return MiningCycleStatus.CONFIRMED
    return (
        MiningCycleStatus.SUBMITTED_UNCONFIRMED
        if submission_was_accepted
        else MiningCycleStatus.SUBMISSION_INCONCLUSIVE
    )


class NativeMiningSession:
    """Run bounded nonce batches only after explicit TESTNET authorization."""

    def __init__(
        self,
        *,
        controller: MiningController,
        payout_address: str,
        rpc: NativeSubmissionRpcBoundary,
        canonical_job_builder: Callable[..., CanonicalMiningJob],
        digest_verifier: YespowerDigestVerifier,
        authorization: NativeSubmissionAuthorization,
        budget: NativeMiningBudget,
        generation_cache: CachedGenerationToken | None = None,
        retry_policy: NativeRpcRetryPolicy | None = None,
        retry_waiter: Callable[[threading.Event, float], bool] | None = None,
        event_sink: Callable[[str, dict[str, object]], object] | None = None,
        production_authorization=None,
        physical_evidence_submitter=None,
        physical_restart_submitter=None,
    ) -> None:
        if type(controller) is not MiningController:
            raise TypeError("an explicit MiningController is required")
        if (
            type(authorization) is not NativeSubmissionAuthorization
            or type(budget) is not NativeMiningBudget
        ):
            raise TypeError("explicit TESTNET authorization and budget are required")
        if (
            not isinstance(payout_address, str)
            or not payout_address
            or len(payout_address) > 128
            or not callable(canonical_job_builder)
            or not callable(getattr(digest_verifier, "recompute_digest", None))
        ):
            raise TypeError("native mining session dependencies are invalid")
        if generation_cache is not None and type(generation_cache) is not CachedGenerationToken:
            raise TypeError("generation_cache must be a CachedGenerationToken")
        if generation_cache is not None and controller._current_generation is not generation_cache:
            raise TypeError("controller generation callback must use the session cache")
        if retry_policy is None:
            retry_policy = NativeRpcRetryPolicy()
        if type(retry_policy) is not NativeRpcRetryPolicy:
            raise TypeError("retry_policy must be a NativeRpcRetryPolicy")
        if retry_waiter is not None and not callable(retry_waiter):
            raise TypeError("retry_waiter must be callable")
        if event_sink is not None and not callable(event_sink):
            raise TypeError("event_sink must be callable")
        if production_authorization is not None and not (
            callable(getattr(production_authorization, "begin", None))
            and callable(getattr(production_authorization, "validate", None))
            and callable(getattr(production_authorization, "end", None))
        ):
            raise TypeError(
                "production_authorization must provide begin, validate, and end"
            )
        if physical_evidence_submitter is not None and not callable(
            getattr(physical_evidence_submitter, "capture_baseline", None)
        ):
            raise TypeError("physical evidence submitter is incomplete")
        controller._validate_native_submission_context(rpc, digest_verifier)
        self._controller = controller
        self._payout_address = payout_address
        self._rpc = rpc
        self._canonical_job_builder = canonical_job_builder
        self._digest_verifier = digest_verifier
        self._authorization = authorization
        self._budget = budget
        self._generation_cache = generation_cache
        self._retry_policy = retry_policy
        self._retry_waiter = retry_waiter or (lambda event, delay: event.wait(delay))
        self._event_sink = event_sink
        self._production_authorization = production_authorization
        self._physical_evidence_submitter = physical_evidence_submitter
        if (physical_restart_submitter is not None
                and (not callable(physical_restart_submitter) or physical_evidence_submitter is not None)):
            raise TypeError("physical restart path must be exclusive")
        self._physical_restart_submitter = physical_restart_submitter
        self._state_lock = threading.Lock()
        self._connection_status = "not_started"
        self._worker_status = "idle"
        self._last_status: str | None = None
        self._log_error: str | None = None
        self._session_started_at: float | None = None

    @property
    def attempts_used(self) -> int:
        return self._budget.attempts_used

    @property
    def max_total_attempts(self) -> int:
        return self._budget.max_total_attempts

    @property
    def max_runtime_seconds(self) -> float:
        return float(self._budget.max_runtime_seconds)

    @property
    def hashes_per_second(self) -> float:
        with self._state_lock:
            started_at = self._session_started_at
        if started_at is None:
            return 0.0
        elapsed = max(time.monotonic() - started_at, 0.001)
        return self.attempts_used / elapsed

    @property
    def connection_status(self) -> str:
        with self._state_lock:
            return self._connection_status

    @property
    def worker_status(self) -> str:
        with self._state_lock:
            return self._worker_status

    @property
    def last_status(self) -> str | None:
        with self._state_lock:
            return self._last_status

    @property
    def log_error(self) -> str | None:
        with self._state_lock:
            return self._log_error

    def mark_logging_failure(self) -> None:
        with self._state_lock:
            self._log_error = "MiningEventLogError"

    def _notify(self, event_type: str, fields: dict[str, object], *, cancellation=None) -> None:
        if event_type == "worker_scan":
            with self._state_lock:
                self._worker_status = str(fields["status"])
        elif event_type == "rpc_disconnect":
            with self._state_lock:
                self._connection_status = "disconnected"
        elif event_type == "rpc_reconnect":
            with self._state_lock:
                self._connection_status = "connected"
        elif event_type == "block_result":
            if (fields.get("result") == "confirmed"
                    and self._physical_evidence_submitter is not None):
                self._physical_evidence_submitter.submit_confirmed_block(
                    block_hash=str(fields["block_hash"]),
                    block_height=int(fields["height"]),
                    payout_address=self._payout_address,
                    cancellation=cancellation,
                )
        if self._event_sink is None:
            return
        try:
            written = self._event_sink(event_type, fields)
        except (OSError, ValueError):
            written = False
        if written is False:
            self.mark_logging_failure()

    def _refresh_generation_with_retry(
        self, cancellation: threading.Event, retry_count: int = 0
    ) -> MiningCycleStatus | None:
        if self._generation_cache is None:
            return None
        retries_used = retry_count
        disconnected = False
        while True:
            if cancellation.is_set():
                return MiningCycleStatus.CANCELLED
            if self._budget.expired:
                return MiningCycleStatus.BUDGET_EXHAUSTED
            try:
                self._refresh_generation(cancellation)
                if disconnected:
                    self._notify("rpc_reconnect", {"retry": retries_used})
                return None
            except (RpcTimeoutError, TimeoutError, ConnectionError) as exc:
                if retries_used >= self._retry_policy.max_retries:
                    return MiningCycleStatus.RPC_RETRY_EXHAUSTED
                delay = min(
                    self._retry_policy.delay_for(retries_used),
                    self._budget.remaining_runtime_seconds,
                )
                if delay <= 0:
                    return MiningCycleStatus.BUDGET_EXHAUSTED
                retries_used += 1
                self._notify(
                    "rpc_disconnect",
                    {
                        "error_code": "transport",
                        "retry": retries_used,
                        "delay_seconds": delay,
                    },
                )
                disconnected = True
                self._notify(
                    "recovery",
                    {
                        "action": "retry_rpc",
                        "retry": retries_used,
                        "delay_seconds": delay,
                    },
                )
                if self._wait_for_retry(cancellation, delay):
                    return MiningCycleStatus.CANCELLED
            except Exception as exc:
                return _rpc_failure_status(exc, self._notify)

    def _wait_for_retry(self, cancellation: threading.Event, delay: float) -> bool:
        waited = self._retry_waiter(cancellation, delay)
        if type(waited) is not bool:
            raise TypeError("retry_waiter must return a bool")
        return waited or cancellation.is_set()

    def run(self, cancellation: threading.Event) -> MiningCycleStatus:
        if type(cancellation) is not threading.Event:
            raise TypeError("cancellation must be a threading.Event")
        if cancellation.is_set():
            return MiningCycleStatus.CANCELLED
        if self._physical_restart_submitter is not None:
            result = self._physical_restart_submitter()
            if type(result) is not dict or result.get("accepted") is not True:
                raise MiningControllerError("authenticated physical restart was rejected")
            with self._state_lock:
                self._last_status = MiningCycleStatus.RESTART_VERIFIED.value
            return MiningCycleStatus.RESTART_VERIFIED
        with self._state_lock:
            self._session_started_at = time.monotonic()
        if (
            self._production_authorization is not None
            and (
                self._budget.remaining_runtime_seconds <= 0
                or self._budget.remaining_attempts <= 0
            )
        ):
            status = MiningCycleStatus.BUDGET_EXHAUSTED
            with self._state_lock:
                self._last_status = status.value
            return status
        try:
            if self._production_authorization is not None:
                self._production_authorization.begin(
                    max_total_attempts=self._budget.remaining_attempts,
                    max_runtime_seconds=self._budget.remaining_runtime_seconds,
                )
            if self._physical_evidence_submitter is not None:
                self._physical_evidence_submitter.capture_baseline()
            status = self._run(cancellation)
        finally:
            if self._production_authorization is not None:
                self._production_authorization.end()
        with self._state_lock:
            self._last_status = status.value
        return status

    def _require_production_authorization(self) -> None:
        if self._production_authorization is None:
            return
        try:
            self._production_authorization.validate()
        except Exception as exc:
            raise MiningControllerError(
                "local TESTNET mining authorization is no longer valid"
            ) from exc

    def _run(self, cancellation: threading.Event) -> MiningCycleStatus:
        if type(cancellation) is not threading.Event:
            raise TypeError("cancellation must be a threading.Event")
        if cancellation.is_set():
            return MiningCycleStatus.CANCELLED
        if self._budget.expired or self._budget.remaining_attempts == 0:
            return MiningCycleStatus.BUDGET_EXHAUSTED
        self._require_production_authorization()
        generation_status = self._refresh_generation_with_retry(cancellation)
        if generation_status is not None:
            return generation_status
        operation_cancellation = threading.Event()
        stop_monitor = threading.Event()
        stop_generation_monitor = threading.Event()
        generation_monitor: threading.Thread | None = None
        generation_cache = self._generation_cache

        def monitor() -> None:
            while not stop_monitor.wait(0.005):
                if cancellation.is_set() or self._budget.expired:
                    operation_cancellation.set()
                    return
                try:
                    self._require_production_authorization()
                except MiningControllerError:
                    operation_cancellation.set()
                    return

        watcher = threading.Thread(
            target=monitor,
            name="vaqyron-session-budget",
            daemon=True,
        )
        try:
            watcher.start()
            if generation_cache is not None:
                def refresh_generations() -> None:
                    retry_count = 0
                    disconnected = False
                    delay = 0.25
                    while not stop_generation_monitor.wait(delay):
                        if operation_cancellation.is_set():
                            return
                        try:
                            self._refresh_generation(operation_cancellation)
                            if disconnected:
                                self._notify(
                                    "rpc_reconnect",
                                    {"retry": retry_count},
                                )
                                disconnected = False
                            retry_count = 0
                            delay = 0.25
                        except (RpcTimeoutError, TimeoutError, ConnectionError) as exc:
                            if operation_cancellation.is_set():
                                return
                            if retry_count >= self._retry_policy.max_retries:
                                generation_cache.fail(exc)
                                operation_cancellation.set()
                                return
                            delay = min(
                                self._retry_policy.delay_for(retry_count),
                                self._budget.remaining_runtime_seconds,
                            )
                            if delay <= 0:
                                operation_cancellation.set()
                                return
                            retry_count += 1
                            disconnected = True
                            self._notify(
                                "rpc_disconnect",
                                {
                                    "error_code": "transport",
                                    "retry": retry_count,
                                    "delay_seconds": delay,
                                },
                            )
                        except Exception as exc:
                            if operation_cancellation.is_set():
                                return
                            _rpc_failure_status(exc)
                            generation_cache.fail(exc)
                            operation_cancellation.set()
                            return

                generation_monitor = threading.Thread(
                    target=refresh_generations,
                    name="vaqyron-generation-refresh",
                    daemon=True,
                )
                generation_monitor.start()
            retry_count = 0
            stale_retries = 0
            disconnected = False
            while True:
                if cancellation.is_set():
                    return MiningCycleStatus.CANCELLED
                if self._budget.expired or self._budget.remaining_attempts == 0:
                    return MiningCycleStatus.BUDGET_EXHAUSTED
                self._require_production_authorization()
                if self._generation_cache is not None:
                    try:
                        self._generation_cache()
                    except MiningControllerError as exc:
                        cause = exc.__cause__ or exc
                        result = _rpc_failure_status(cause, self._notify)
                        return (
                            MiningCycleStatus.RPC_RETRY_EXHAUSTED
                            if result is MiningCycleStatus.RPC_RETRYABLE_FAILURE
                            else result
                        )
                with self._state_lock:
                    self._worker_status = "scanning"
                status = self._controller.run_native_submission_cycle(
                    self._payout_address,
                    operation_cancellation,
                    authorization=self._authorization,
                    budget=self._budget,
                    rpc=self._rpc,
                    canonical_job_builder=self._canonical_job_builder,
                    digest_verifier=self._digest_verifier,
                    event_sink=lambda event, fields: self._notify(
                        event, fields, cancellation=cancellation,
                    ),
                    authorization_check=self._require_production_authorization,
                )
                if status is MiningCycleStatus.BUDGET_EXHAUSTED:
                    return MiningCycleStatus.BUDGET_EXHAUSTED
                if (
                    operation_cancellation.is_set()
                    and not cancellation.is_set()
                    and self._budget.expired
                    and status is MiningCycleStatus.CANCELLED
                ):
                    return MiningCycleStatus.BUDGET_EXHAUSTED
                self._require_production_authorization()
                if status not in (
                    MiningCycleStatus.RPC_RETRYABLE_FAILURE,
                    MiningCycleStatus.RPC_RETRY_EXHAUSTED,
                    MiningCycleStatus.RPC_AUTHENTICATION_FAILED,
                    MiningCycleStatus.RPC_IDENTITY_FAILED,
                    MiningCycleStatus.TESTNET_IDENTITY_FAILED,
                    MiningCycleStatus.RPC_PROTOCOL_FAILED,
                    MiningCycleStatus.RPC_FAILED,
                ):
                    with self._state_lock:
                        self._connection_status = "connected"
                if self._generation_cache is not None:
                    try:
                        self._generation_cache()
                    except MiningControllerError as exc:
                        cause = exc.__cause__ or exc
                        result = _rpc_failure_status(cause, self._notify)
                        return (
                            MiningCycleStatus.RPC_RETRY_EXHAUSTED
                            if result is MiningCycleStatus.RPC_RETRYABLE_FAILURE
                            else result
                        )
                if operation_cancellation.is_set() and not cancellation.is_set():
                    if self._budget.expired:
                        return MiningCycleStatus.BUDGET_EXHAUSTED
                    if self._generation_cache is not None:
                        try:
                            self._generation_cache()
                        except MiningControllerError as exc:
                            cause = exc.__cause__ or exc
                            result = _rpc_failure_status(cause, self._notify)
                            return (
                                MiningCycleStatus.RPC_RETRY_EXHAUSTED
                                if result is MiningCycleStatus.RPC_RETRYABLE_FAILURE
                                else result
                            )
                if status is MiningCycleStatus.NONCE_BATCH_EXHAUSTED:
                    if disconnected:
                        self._notify("rpc_reconnect", {"retry": retry_count})
                        disconnected = False
                        retry_count = 0
                    stale_retries = 0
                    continue
                if status is MiningCycleStatus.RPC_RETRYABLE_FAILURE:
                    if cancellation.is_set():
                        return MiningCycleStatus.CANCELLED
                    if self._budget.expired:
                        return MiningCycleStatus.BUDGET_EXHAUSTED
                    if retry_count >= self._retry_policy.max_retries:
                        return MiningCycleStatus.RPC_RETRY_EXHAUSTED
                    delay = min(
                        self._retry_policy.delay_for(retry_count),
                        self._budget.remaining_runtime_seconds,
                    )
                    if delay <= 0:
                        return MiningCycleStatus.BUDGET_EXHAUSTED
                    retry_count += 1
                    disconnected = True
                    self._notify(
                        "rpc_disconnect",
                        {
                            "error_code": "transport",
                            "retry": retry_count,
                            "delay_seconds": delay,
                        },
                    )
                    self._notify(
                        "recovery",
                        {
                            "action": "retry_rpc",
                            "retry": retry_count,
                            "delay_seconds": delay,
                        },
                    )
                    if self._wait_for_retry(cancellation, delay):
                        return MiningCycleStatus.CANCELLED
                    continue
                if disconnected and status not in (
                    MiningCycleStatus.RPC_RETRY_EXHAUSTED,
                    MiningCycleStatus.RPC_AUTHENTICATION_FAILED,
                    MiningCycleStatus.RPC_IDENTITY_FAILED,
                    MiningCycleStatus.TESTNET_IDENTITY_FAILED,
                    MiningCycleStatus.RPC_PROTOCOL_FAILED,
                    MiningCycleStatus.RPC_FAILED,
                ):
                    self._notify("rpc_reconnect", {"retry": retry_count})
                    disconnected = False
                    retry_count = 0
                if status is MiningCycleStatus.STALE_GENERATION:
                    if stale_retries >= self._retry_policy.max_retries:
                        return status
                    stale_retries += 1
                    delay = min(
                        self._retry_policy.delay_for(stale_retries - 1),
                        self._budget.remaining_runtime_seconds,
                    )
                    if delay <= 0:
                        return MiningCycleStatus.BUDGET_EXHAUSTED
                    self._notify(
                        "recovery",
                        {
                            "action": "refresh_template",
                            "retry": stale_retries,
                            "delay_seconds": delay,
                        },
                    )
                    if self._wait_for_retry(cancellation, delay):
                        return MiningCycleStatus.CANCELLED
                    generation_status = self._refresh_generation_with_retry(cancellation)
                    if generation_status is not None:
                        return generation_status
                    continue
                return status
        finally:
            stop_monitor.set()
            stop_generation_monitor.set()
            operation_cancellation.set()
            if watcher.is_alive():
                watcher.join()
            if generation_monitor is not None and generation_monitor.is_alive():
                generation_monitor.join()

    def _refresh_generation(self, cancellation: threading.Event) -> None:
        if self._generation_cache is None:
            return
        template = self._rpc.get_testnet_template(cancellation)
        if (
            type(template) is not BlockTemplate
            or template.network != VAQYRON_TESTNET_IDENTITY
            or not isinstance(template.generation_id, str)
        ):
            raise MiningControllerError(
                "generation refresh returned a non-TESTNET template"
            )
        self._generation_cache.publish(template.generation_id)

