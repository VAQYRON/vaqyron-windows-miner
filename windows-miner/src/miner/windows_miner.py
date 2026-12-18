"""Explicit offline composition boundary for the Windows VAQYRON TESTNET Miner."""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
import os
import sys
from typing import Callable

from miner.foundation import CHAIN_TYPE
from miner.mining_controller import (
    CanonicalCandidateBlockVerifier,
    CandidateVerifier,
    MiningAssembler,
    MiningController,
    MiningRpcBoundary,
    MiningWorker,
    CachedGenerationToken,
    NativeMiningBudget,
    NativeMiningSession,
    NativeRpcRetryPolicy,
    _NativeSubmissionContext,
    NativeSubmissionAuthorization,
)
from miner.live_testnet_rpc import LiveTestnetRpcClient
from miner.native_worker_bridge import NativeWorkerBridge, prepare_native_job
from miner.windows_rpc_identity import CoreRpcProfile, WindowsRpcIdentityVerifier
from miner.yespower_bridge import NativeYespowerVerifier
from miner.independent_runtime import (
    IndependentActivation,
    IndependentCoreIdentity,
    IndependentRuntimeConfig,
)
from miner.testnet_peer_policy import ApprovedTestnetPeerConfig


LOCAL_TESTNET_DEVELOPMENT_AUTHORIZATION_FORMAT = (
    "VAQYRON-LOCAL-TESTNET-DEVELOPMENT-ONLY"
)


@dataclass(frozen=True)
class LocalDevelopmentAuthorization:
    format: str
    owner_id: str
    chain_type: str
    datadir: str
    rpc_host: str
    rpc_port: int
    cookie_path: str
    wallet_name: str
    payout_address: str
    worker_sha256: str
    yespower_sha256: str
    expires_at_unix: int
    max_total_attempts: int
    max_runtime_seconds: float
    native_mining_enabled: bool
    block_submission_enabled: bool
    core_executable: str = r"E:\VAQYRON-SecureRuntime\core-bin\bitcoind.exe"
    core_executable_sha256: str = "784df8491e3952c1cf22da53b51f12235e3c8155ff6dde7138edf219dc77d06d"
    owner_sid: str = ""
    miner_reader_sid: str = ""
    approved_peers: tuple[str, ...] = ("127.0.0.1:39735",)
    artifact_sha256: str = ""


@dataclass(frozen=True)
class SignedLocalDevelopmentAuthorization:
    format: str
    schema_version: int
    payload: dict
    key_id: str
    public_key_b64: str
    public_key_fingerprint_sha256: str
    signature_b64: str
    session_id: str


def compose_windows_testnet_miner(
    *,
    chain_type: str,
    offline_only: bool,
    worker_dll_path: str | os.PathLike[str],
    worker_dll_directory: str | os.PathLike[str],
    rpc: MiningRpcBoundary,
    assembler: MiningAssembler,
    worker: MiningWorker,
    verifier: CandidateVerifier,
    current_generation: Callable[[], str],
) -> MiningController:
    """Compose existing Miner components without starting Core, RPC, or mining."""
    if type(chain_type) is not str or chain_type != CHAIN_TYPE:
        raise ValueError("the Windows Miner composition only supports VAQYRON TESTNET")
    if type(offline_only) is not bool or not offline_only:
        raise ValueError("this entry point only permits explicit offline composition")
    if isinstance(rpc, LiveTestnetRpcClient):
        raise ValueError("offline composition cannot use the live TESTNET RPC client")
    if any(
        getattr(boundary, "offline_only", False) is not True
        for boundary in (rpc, assembler, worker, verifier)
    ):
        raise ValueError("all injected Miner boundaries must be explicitly offline")
    if os.name != "nt" or ctypes.sizeof(ctypes.c_void_p) != 8:
        raise OSError("the Windows TESTNET Miner requires a 64-bit Windows process")

    native_worker = NativeWorkerBridge(
        worker_dll_path,
        expected_directory=worker_dll_directory,
    )
    return MiningController(
        rpc=rpc,
        assembler=assembler,
        worker=worker,
        verifier=verifier,
        current_generation=current_generation,
        native_worker=native_worker,
    )


def validate_local_development_authorization(
    authorization: LocalDevelopmentAuthorization,
    *,
    now_unix: int | float,
) -> LocalDevelopmentAuthorization:
    if type(authorization) is not LocalDevelopmentAuthorization:
        raise ValueError("local TESTNET development authorization is required")
    if authorization.format != LOCAL_TESTNET_DEVELOPMENT_AUTHORIZATION_FORMAT:
        raise ValueError("wrong development authorization domain")
    if authorization.chain_type != CHAIN_TYPE:
        raise ValueError("local development authorization is TESTNET-only")
    if (
        authorization.rpc_host != "127.0.0.1"
        or type(authorization.rpc_port) is not int
        or authorization.rpc_port != 39732
        or type(authorization.native_mining_enabled) is not bool
        or authorization.native_mining_enabled is not True
        or type(authorization.block_submission_enabled) is not bool
        or authorization.block_submission_enabled is not True
    ):
        raise ValueError("local development authorization does not match the bounded local profile")
    if (
        type(authorization.owner_id) is not str
        or not authorization.owner_id
        or type(authorization.datadir) is not str
        or not authorization.datadir
        or type(authorization.cookie_path) is not str
        or not authorization.cookie_path
        or type(authorization.wallet_name) is not str
        or not authorization.wallet_name
        or type(authorization.payout_address) is not str
        or not authorization.payout_address
    ):
        raise ValueError("local development authorization identity is incomplete")
    if (
        authorization.datadir.casefold()
        != r"E:\VAQYRON-SecureRuntime\testnet-data-node1".casefold()
        or authorization.cookie_path.casefold()
        != (
            r"E:\VAQYRON-SecureRuntime\testnet-data-node1"
            r"\vaqyron-testnet\.cookie"
        ).casefold()
        or authorization.wallet_name
        != "vqrn-testnet-mining-01"
    ):
        raise ValueError("local development Core datadir or cookie identity mismatch")
    if authorization.payout_address != (
        "tvqrn1qwh3nj2ev3pynfmredqx38khrj90rcmw3kw8zjr"
    ):
        raise ValueError("local development payout address mismatch")
    if (
        os.path.normcase(os.path.abspath(authorization.core_executable))
        != os.path.normcase(r"E:\VAQYRON-SecureRuntime\core-bin\bitcoind.exe")
        or authorization.core_executable_sha256.casefold()
        != "784df8491e3952c1cf22da53b51f12235e3c8155ff6dde7138edf219dc77d06d"
        or authorization.approved_peers != ("127.0.0.1:39735",)
        or type(authorization.owner_sid) is not str
        or not authorization.owner_sid
        or authorization.owner_sid.casefold()
        != "S-1-5-21-1054046153-3216043561-937275172-1006".casefold()
        or type(authorization.miner_reader_sid) is not str
        or not authorization.miner_reader_sid
        or authorization.miner_reader_sid.casefold()
        != "S-1-5-21-1054046153-3216043561-937275172-1007".casefold()
    ):
        raise ValueError("local development Core or peer identity mismatch")
    if (
        authorization.worker_sha256.casefold()
        != "a2f3be5624ae64d040d8553f44e47d817b1c20e7e7eb006881b0416e75329b7c"
        or authorization.yespower_sha256.casefold()
        != "73a06601f8d80cf0e95fb76eaebab37e4dd0a7bd65c67a3ea530eb161c1d6202"
    ):
        raise ValueError("local development authorization uses an unapproved native image")
    if type(authorization.expires_at_unix) is not int:
        raise ValueError("local development authorization expiry is invalid")
    if authorization.expires_at_unix <= int(now_unix):
        raise ValueError("local development authorization is expired")
    if (
        type(authorization.max_total_attempts) is not int
        or not 1 <= authorization.max_total_attempts <= 65536
        or type(authorization.max_runtime_seconds) not in (int, float)
        or not 0 < authorization.max_runtime_seconds <= 60
        or authorization.expires_at_unix - int(now_unix)
        < authorization.max_runtime_seconds
    ):
        raise ValueError("local development authorization budget is invalid")
    return authorization


def compose_local_development_windows_testnet_miner(
    *,
    authorization: LocalDevelopmentAuthorization,
    worker_dll_path: str | os.PathLike[str],
    worker_dll_directory: str | os.PathLike[str],
    expected_miner_sid: str,
    payout_address: str,
    rpc: LiveTestnetRpcClient,
    digest_verifier: NativeYespowerVerifier,
    canonical_job_builder: Callable,
    now_unix: int | float | None = None,
    current_generation: Callable[[], str] | None = None,
    retry_policy: NativeRpcRetryPolicy | None = None,
    event_sink: Callable[[str, dict[str, object]], object] | None = None,
    signed_authorization: dict | SignedLocalDevelopmentAuthorization | None = None,
    trusted_owner_verifier: Callable[[dict], dict] | None = None,
) -> NativeMiningSession:
    """Compose, but never start, an owner-authorized local TESTNET development session."""
    import time

    if (
        type(signed_authorization) is not dict
        or trusted_owner_verifier is None
        or not callable(trusted_owner_verifier)
    ):
        raise ValueError("development composition requires verified owner authorization")
    signed_payload = trusted_owner_verifier(signed_authorization)
    if type(signed_payload) is not dict:
        raise ValueError("development owner authorization verifier returned invalid evidence")
    payload = signed_payload.get("payload")
    if type(payload) is not dict:
        raise ValueError("development authorization payload is missing")

    validated = validate_local_development_authorization(
        authorization,
        now_unix=time.time() if now_unix is None else now_unix,
    )
    if (
        payload["chain_type"] != validated.chain_type
        or payload["datadir"] != validated.datadir
        or payload["rpc_host"] != validated.rpc_host
        or payload["rpc_port"] != validated.rpc_port
        or payload["cookie_path"] != validated.cookie_path
        or payload["wallet_name"] != validated.wallet_name
        or payload["payout_address"] != validated.payout_address
        or payload["worker_sha256"] != validated.worker_sha256
        or payload["yespower_sha256"] != validated.yespower_sha256
        or payload["expires_at_unix"] != validated.expires_at_unix
        or payload["max_total_attempts"] != validated.max_total_attempts
        or payload["max_runtime_seconds"] != validated.max_runtime_seconds
    ):
        raise ValueError("signed owner authorization does not match development composition")
    if type(rpc) is not LiveTestnetRpcClient:
        raise ValueError("local development composition requires the verified live RPC client")
    if rpc.profile is not CoreRpcProfile.LOCAL_TWO_NODE_TESTNET:
        raise ValueError("local development mode requires the local-two-node TESTNET profile")
    if (
        not rpc.wallet_name
        or rpc.wallet_name != validated.wallet_name
        or rpc.miner_cookie_reader_sid.casefold() != expected_miner_sid.casefold()
    ):
        raise ValueError("local development RPC wallet or Miner SID mismatch")
    if type(digest_verifier) is not NativeYespowerVerifier:
        raise ValueError("local development requires the pinned Yespower verifier")
    if digest_verifier.reader_sid.casefold() != expected_miner_sid.casefold():
        raise ValueError("local Yespower verifier SID mismatch")
    if canonical_job_builder is not prepare_native_job:
        raise ValueError("local development requires the pinned canonical job builder")
    if payout_address != validated.payout_address:
        raise ValueError("local development payout address mismatch")
    if os.name != "nt" or ctypes.sizeof(ctypes.c_void_p) != 8:
        raise OSError("the Windows TESTNET Miner requires a 64-bit Windows process")

    identity = getattr(rpc, "_identity", None)
    expectation = getattr(identity, "_expectation", None)
    endpoint = getattr(rpc, "_endpoint", None)
    if (
        type(identity) is not WindowsRpcIdentityVerifier
        or expectation is None
        or endpoint is None
        or os.path.normcase(os.path.abspath(str(expectation.executable)))
        != os.path.normcase(validated.core_executable)
        or expectation.executable_sha256.casefold()
        != validated.core_executable_sha256.casefold()
        or expectation.core_owner_sid.casefold()
        != validated.owner_sid.casefold()
        or expectation.miner_cookie_reader_sid.casefold()
        != validated.miner_reader_sid.casefold()
        or expectation.profile is not CoreRpcProfile.LOCAL_TWO_NODE_TESTNET
        or expectation.local_peer_config is None
        or expectation.local_peer_config.endpoints
        != validated.approved_peers
        or os.path.normcase(os.path.abspath(str(expectation.datadir)))
        != os.path.normcase(validated.datadir)
        or os.path.normcase(os.path.abspath(str(identity.cookie_path)))
        != os.path.normcase(validated.cookie_path)
        or expectation.rpc_port != validated.rpc_port
        or expectation.profile is not CoreRpcProfile.LOCAL_TWO_NODE_TESTNET
        or expectation.wallet_name != validated.wallet_name
        or endpoint.host != validated.rpc_host
        or endpoint.port != validated.rpc_port
        or os.path.normcase(os.path.abspath(os.fspath(worker_dll_path)))
        != os.path.normcase(r"E:\VAQYRON-SecureRuntime\miner-bin\vaqyron_mining_worker.dll")
        or os.path.normcase(os.path.abspath(os.fspath(worker_dll_directory)))
        != os.path.normcase(r"E:\VAQYRON-SecureRuntime\miner-bin")
    ):
        raise ValueError("local development runtime identity mismatch")

    from miner.mining_controller import (
        CachedGenerationToken,
        MiningController,
        NativeMiningBudget,
        NativeMiningSession,
        NativeSubmissionAuthorization,
        _NativeSubmissionContext,
        CanonicalCandidateBlockVerifier,
    )
    native_worker = NativeWorkerBridge(
        worker_dll_path,
        expected_directory=worker_dll_directory,
        expected_miner_sid=expected_miner_sid,
    )
    generation_cache = CachedGenerationToken()
    if current_generation is not None:
        generation_cache.publish(current_generation())
    controller = MiningController(
        rpc=rpc,
        assembler=None,
        worker=None,
        verifier=CanonicalCandidateBlockVerifier(),
        current_generation=generation_cache,
        native_worker=native_worker,
        _native_submission_context=_NativeSubmissionContext(
            rpc,
            digest_verifier,
            expected_miner_sid,
        ),
    )
    return NativeMiningSession(
        controller=controller,
        rpc=rpc,
        digest_verifier=digest_verifier,
        authorization=NativeSubmissionAuthorization(
            chain_type=CHAIN_TYPE,
            native_mining_enabled=True,
            block_submission_enabled=True,
        ),
        budget=NativeMiningBudget(
            max_total_attempts=validated.max_total_attempts,
            max_runtime_seconds=validated.max_runtime_seconds,
        ),
        payout_address=validated.payout_address,
        canonical_job_builder=canonical_job_builder,
        generation_cache=generation_cache,
        retry_policy=retry_policy,
        event_sink=event_sink,
    )


def compose_independent_windows_testnet_miner(
    *,
    configuration,
    core_identity,
    activation,
    rpc,
    identity,
    digest_verifier,
    canonical_job_builder,
    offline_only: bool,
    current_generation: Callable[[], str] | None = None,
    retry_policy: NativeRpcRetryPolicy | None = None,
    event_sink: Callable[[str, dict[str, object]], object] | None = None,
) -> NativeMiningSession:
    """Compose an operator-local TESTNET session without founder authorization."""
    from miner.independent_native_image import IndependentNativeImagePins
    from miner.mining_controller import (
        CachedGenerationToken,
        CanonicalCandidateBlockVerifier,
        MiningController,
        NativeMiningBudget,
        NativeMiningSession,
        NativeSubmissionAuthorization,
        _NativeSubmissionContext,
    )
    from miner.native_worker_bridge import prepare_native_job

    if (
        type(configuration) is not IndependentRuntimeConfig
        or type(core_identity) is not IndependentCoreIdentity
        or type(activation) is not IndependentActivation
    ):
        raise ValueError("independent runtime, Core identity, and activation are required")
    if core_identity.runtime is not configuration or activation.runtime is not configuration:
        raise ValueError("independent configuration identities are inconsistent")
    if type(offline_only) is not bool:
        raise ValueError("independent composition must explicitly select its execution boundary")
    if type(core_identity.peer_config) is not ApprovedTestnetPeerConfig:
        raise ValueError("independent public TESTNET peers are required")
    if (
        core_identity.peer_config.network != CHAIN_TYPE
        or not core_identity.peer_config.endpoints
    ):
        raise ValueError("independent peer configuration must be VAQYRON TESTNET")
    if type(identity) is not WindowsRpcIdentityVerifier:
        raise ValueError("independent composition requires the Windows RPC identity verifier")

    expectation = identity._expectation
    if (
        type(expectation) is not __import__(
            "miner.windows_rpc_identity", fromlist=["CoreIdentityExpectation"]
        ).CoreIdentityExpectation
        or os.path.normcase(os.path.abspath(str(expectation.executable)))
        != os.path.normcase(os.path.abspath(str(configuration.core_executable)))
        or expectation.executable_sha256.casefold()
        != core_identity.executable_sha256.casefold()
        or os.path.normcase(os.path.abspath(str(expectation.datadir)))
        != os.path.normcase(os.path.abspath(str(configuration.datadir)))
        or expectation.core_owner_sid.casefold() != configuration.core_owner_sid.casefold()
        or expectation.miner_cookie_reader_sid.casefold()
        != configuration.miner_reader_sid.casefold()
        or expectation.rpc_port != configuration.rpc_port
        or expectation.profile is not CoreRpcProfile.TESTNET_SUBMISSION
        or expectation.runtime_profile != configuration.runtime_profile
        or expectation.peer_config != core_identity.peer_config
        or expectation.wallet_name != configuration.wallet_name
        or os.path.normcase(os.path.abspath(str(identity.cookie_path)))
        != os.path.normcase(os.path.abspath(str(configuration.cookie_path)))
    ):
        raise ValueError("independent Core, RPC, peer, cookie and wallet identity mismatch")
    if offline_only:
        if type(rpc) is not LiveTestnetRpcClient:
            raise ValueError("offline independent composition requires an inert live-RPC type fixture")
        if getattr(rpc, "_enabled", True) is not False:
            raise ValueError("offline independent composition requires the live RPC gate disabled")
    else:
        if type(rpc) is not LiveTestnetRpcClient:
            raise ValueError("live independent composition requires the verified live RPC client")

    if type(digest_verifier) is not NativeYespowerVerifier:
        raise ValueError("independent composition requires the pinned Yespower verifier")
    if digest_verifier.reader_sid.casefold() != configuration.miner_reader_sid.casefold():
        raise ValueError("Yespower verifier SID does not match the independent Miner SID")
    if canonical_job_builder is not prepare_native_job:
        raise ValueError("independent composition requires the pinned canonical job builder")
    if current_generation is not None and not callable(current_generation):
        raise TypeError("independent generation provider is invalid")
    if os.name != "nt" or ctypes.sizeof(ctypes.c_void_p) != 8:
        raise OSError("the independent Windows TESTNET Miner requires 64-bit Windows")

    pins = IndependentNativeImagePins(configuration)
    generation_cache = CachedGenerationToken()
    if current_generation is not None:
        generation_cache.publish(current_generation())
    native_worker = NativeWorkerBridge(
        str(pins.worker_path),
        expected_directory=str(pins.directory),
        expected_miner_sid=pins.reader_sid,
        independent_pins=pins,
    )
    controller = MiningController(
        rpc=rpc,
        assembler=None,
        worker=None,
        verifier=CanonicalCandidateBlockVerifier(),
        current_generation=generation_cache,
        native_worker=native_worker,
        _native_submission_context=_NativeSubmissionContext(
            rpc,
            digest_verifier,
            pins.reader_sid,
        ),
    )
    authorization = NativeSubmissionAuthorization(
        chain_type=CHAIN_TYPE,
        native_mining_enabled=True,
        block_submission_enabled=True,
    )
    budget = NativeMiningBudget(
        max_total_attempts=activation.max_total_attempts,
        max_runtime_seconds=activation.max_runtime_seconds,
    )
    return NativeMiningSession(
        controller=controller,
        rpc=rpc,
        digest_verifier=digest_verifier,
        authorization=authorization,
        budget=budget,
        payout_address=activation.payout_address,
        canonical_job_builder=canonical_job_builder,
        generation_cache=generation_cache,
        retry_policy=retry_policy,
        event_sink=event_sink,
    )


def compose_authorized_windows_testnet_miner(
    *,
    chain_type: str,
    authorization: NativeSubmissionAuthorization,
    budget: NativeMiningBudget,
    worker_dll_path: str | os.PathLike[str],
    worker_dll_directory: str | os.PathLike[str],
    expected_miner_sid: str,
    activation_configuration: object,
    payout_address: str,
    rpc: LiveTestnetRpcClient,
    digest_verifier: NativeYespowerVerifier,
    canonical_job_builder: Callable,
    current_generation: Callable[[], str] | None = None,
    retry_policy: NativeRpcRetryPolicy | None = None,
    event_sink: Callable[[str, dict[str, object]], object] | None = None,
) -> NativeMiningSession:
    """Create, but never start, an explicitly authorized production session."""
    if type(chain_type) is not str or chain_type != CHAIN_TYPE:
        raise ValueError("the Windows Miner composition only supports VAQYRON TESTNET")
    if (
        type(authorization) is not NativeSubmissionAuthorization
        or type(budget) is not NativeMiningBudget
        or authorization.chain_type != CHAIN_TYPE
    ):
        raise ValueError("explicit bounded TESTNET mining authorization is required")
    if type(rpc) is not LiveTestnetRpcClient:
        raise ValueError("production composition requires the verified live RPC client")
    if (
        rpc.profile
        not in (
            CoreRpcProfile.TESTNET_SUBMISSION,
            CoreRpcProfile.LOCAL_TWO_NODE_TESTNET,
        )
        or not rpc.wallet_name
        or not isinstance(expected_miner_sid, str)
        or rpc.miner_cookie_reader_sid.casefold() != expected_miner_sid.casefold()
    ):
        raise ValueError(
            "live RPC profile, approved wallet, and Miner SID must match"
        )
    if type(digest_verifier) is not NativeYespowerVerifier:
        raise ValueError("production composition requires the pinned Yespower verifier")
    if digest_verifier.reader_sid.casefold() != expected_miner_sid.casefold():
        raise ValueError("Yespower verifier SID does not match the live RPC Miner SID")
    if not callable(canonical_job_builder) or (
        current_generation is not None and not callable(current_generation)
    ):
        raise TypeError("explicit canonical job and generation providers are required")
    if canonical_job_builder is not prepare_native_job:
        raise ValueError("production composition requires the pinned canonical job builder")
    if os.name != "nt" or ctypes.sizeof(ctypes.c_void_p) != 8:
        raise OSError("the Windows TESTNET Miner requires a 64-bit Windows process")

    from miner.windows_launcher import LauncherRuntimeConfiguration
    from miner.windows_runtime_providers import WindowsRuntimeProviders
    from miner.windows_rpc_identity import WindowsRpcIdentityVerifier

    authorized = WindowsRuntimeProviders().verify_activation()
    if (
        type(authorized) is not LauncherRuntimeConfiguration
        or authorized != activation_configuration
    ):
        raise ValueError(
            "signed release acceptance does not authorize this runtime configuration"
        )
    core = authorized.core
    identity = getattr(rpc, "_identity", None)
    expectation = getattr(identity, "_expectation", None)
    endpoint = getattr(rpc, "_endpoint", None)
    core_worker_path = authorized.worker_image.path
    if (
        type(identity) is not WindowsRpcIdentityVerifier
        or expectation is None
        or endpoint is None
        or os.path.normcase(os.path.abspath(str(expectation.executable)))
        != os.path.normcase(os.path.abspath(core.executable_path))
        or expectation.executable_sha256.casefold()
        != core.executable_sha256.casefold()
        or os.path.normcase(os.path.abspath(str(expectation.datadir)))
        != os.path.normcase(os.path.abspath(core.datadir))
        or expectation.core_owner_sid.casefold() != core.owner_sid.casefold()
        or expectation.miner_cookie_reader_sid.casefold()
        != core.miner_reader_sid.casefold()
        or expectation.rpc_port != core.rpc_port
        or expectation.profile.value != core.submission_profile
        or (
            core.submission_profile == "testnet-submission"
            and expectation.peer_config != core.approved_peers
        )
        or (
            core.submission_profile == "local-two-node-testnet"
            and expectation.local_peer_config != core.approved_peers
        )
        or expectation.wallet_name != core.wallet_name
        or os.path.normcase(os.path.abspath(str(identity.cookie_path)))
        != os.path.normcase(os.path.abspath(core.cookie_path))
        or endpoint.host != core.rpc_host
        or endpoint.port != core.rpc_port
        or rpc.wallet_name != core.wallet_name
        or rpc.miner_cookie_reader_sid.casefold()
        != core.cookie_reader_sid.casefold()
        or authorization.chain_type != authorized.authorization.chain_type
        or authorization.native_mining_enabled
        is not authorized.authorization.native_mining_enabled
        or authorization.block_submission_enabled
        is not authorized.authorization.block_submission_enabled
        or budget.max_total_attempts
        != authorized.authorization.max_total_attempts
        or budget.max_runtime_seconds
        != authorized.authorization.max_runtime_seconds
        or expected_miner_sid.casefold() != core.miner_reader_sid.casefold()
        or payout_address != core.payout_address
        or os.path.normcase(os.path.abspath(os.fspath(worker_dll_path)))
        != os.path.normcase(os.path.abspath(core_worker_path))
        or os.path.normcase(os.path.abspath(os.fspath(worker_dll_directory)))
        != os.path.normcase(os.path.dirname(os.path.abspath(core_worker_path)))
    ):
        raise ValueError(
            "production miner parameters do not match the authorized TESTNET runtime"
        )

    generation_cache = CachedGenerationToken()
    if current_generation is not None:
        generation_cache.publish(current_generation())

    native_worker = NativeWorkerBridge(
        worker_dll_path,
        expected_directory=worker_dll_directory,
        expected_miner_sid=expected_miner_sid,
    )
    controller = MiningController(
        rpc=rpc,
        assembler=None,
        worker=None,
        verifier=CanonicalCandidateBlockVerifier(),
        current_generation=generation_cache,
        native_worker=native_worker,
        _native_submission_context=_NativeSubmissionContext(
            rpc,
            digest_verifier,
            expected_miner_sid,
        ),
    )
    return NativeMiningSession(
        controller=controller,
        payout_address=payout_address,
        rpc=rpc,
        canonical_job_builder=canonical_job_builder,
        digest_verifier=digest_verifier,
        authorization=authorization,
        budget=budget,
        generation_cache=generation_cache,
        retry_policy=retry_policy,
        event_sink=event_sink,
    )


def main(argv: list[str] | None = None) -> int:
    """Forward explicit CLI commands to the guarded foreground launcher."""
    if argv is None:
        print(
            "No Core, RPC, wallet, mining, or submission action was started. "
            "Use 'python -m miner.windows_miner start' only after release and "
            "runtime authorization."
        )
        return 0
    from miner.windows_launcher import main as launcher_main

    return launcher_main(argv)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
