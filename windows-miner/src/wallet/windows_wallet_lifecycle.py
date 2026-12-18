from __future__ import annotations

import re
import os
import time
import uuid
import hashlib
import inspect
from pathlib import PureWindowsPath
from typing import Callable, Protocol

from core.core_lifecycle_contract import CoreLifecycleAdapter
from miner.foundation import CHAIN_TYPE, GENESIS_HASH
from wallet.wallet_contract import (
    WalletBackupResult,
    WalletCreationAuthorization,
    WalletError,
    WalletInspection,
    WalletPlan,
    WalletPresence,
    WalletPayoutVerification,
    WalletReadyResult,
    WalletRpcBoundary,
    WalletRpcTimeout,
)
from core.core_lifecycle_contract import CoreStatus


_SHA256_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)


class WalletAuthorizationVerifier(Protocol):
    def __call__(self, authorization: WalletCreationAuthorization) -> bool: ...


class WindowsWalletLifecycleAdapter:
    def __init__(
        self,
        plan: WalletPlan,
        *,
        backup_destination: str,
        core: CoreLifecycleAdapter,
        rpc: WalletRpcBoundary,
        creation_authorization_verifier: WalletAuthorizationVerifier,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        readiness_retry_timeout_seconds: float = 30.0,
        readiness_retry_interval_seconds: float = 0.5,
    ) -> None:
        if (
            type(plan) is not WalletPlan
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", plan.wallet_name)
            or not isinstance(plan.payout_address, str)
            or ("\n" in plan.payout_address)
            or type(plan.backup_required) is not bool
            or not isinstance(backup_destination, str)
            or not callable(getattr(core, "status", None))
            or not callable(getattr(rpc, "inspect_wallet", None))
            or not callable(creation_authorization_verifier)
            or not callable(clock)
            or not callable(sleep)
            or type(readiness_retry_timeout_seconds) not in (int, float)
            or not 0.0 <= float(readiness_retry_timeout_seconds) <= 120.0
            or type(readiness_retry_interval_seconds) not in (int, float)
            or not 0.01 <= float(readiness_retry_interval_seconds) <= 5.0
        ):
            raise WalletError("TESTNET wallet lifecycle configuration is invalid")
        path = PureWindowsPath(backup_destination)
        if (
            not path.is_absolute()
            or path.drive.startswith("\\\\")
            or ".." in path.parts
            or backup_destination.startswith(
                ("\\\\", "\\\\?\\", "\\\\.\\", "\\??\\")
            )
        ):
            raise WalletError("wallet backup destination is not a trusted local path")
        self._plan = plan
        self._backup_destination = str(path)
        self._core = core
        self._rpc = rpc
        self._authorization_verifier = creation_authorization_verifier
        self._verified_wallet_result = None
        self._verified_core_identity = None
        self._active_backup_destination = str(path)
        self._clock = clock
        self._sleep = sleep
        self._readiness_retry_timeout = float(readiness_retry_timeout_seconds)
        self._readiness_retry_interval = float(readiness_retry_interval_seconds)

    def _wait_cancellable(self, seconds: float, cancellation) -> None:
        if cancellation is not None and cancellation.is_set():
            raise WalletError("wallet preparation cancelled")
        if seconds <= 0:
            return
        if (
            cancellation is not None
            and callable(getattr(cancellation, "wait", None))
            and self._sleep is time.sleep
        ):
            if cancellation.wait(seconds):
                raise WalletError("wallet preparation cancelled")
        else:
            self._sleep(seconds)
        if cancellation is not None and cancellation.is_set():
            raise WalletError("wallet preparation cancelled")

    def _wait_for_wallet_core_ready(
        self,
        cancellation=None,
        *,
        deadline: float | None = None,
    ) -> CoreStatus:
        effective_deadline = (
            deadline
            if deadline is not None
            else (self._clock() + self._readiness_retry_timeout)
        )
        while True:
            if cancellation is not None and cancellation.is_set():
                raise WalletError("wallet preparation cancelled")
            if (effective_deadline - self._clock()) <= 0:
                err = WalletRpcTimeout("verified TESTNET Core is not ready for wallet RPC")
                err.transient = True
                raise err
            core_status = self._core.status()
            self._check_deadline(effective_deadline)
            if type(core_status) is not CoreStatus:
                raise WalletError("verified TESTNET Core is not ready for wallet RPC")
            if core_status.ready_for_wallet:
                return core_status
            if not core_status.process_running:
                raise WalletError("verified TESTNET Core is not ready for wallet RPC")
            if core_status.rpc_available and (
                not core_status.chain_identity_verified
                or not core_status.genesis_verified
            ):
                raise WalletError("verified TESTNET Core is not ready for wallet RPC")
            if core_status.rpc_failure_transient is not True:
                raise WalletError("verified TESTNET Core is not ready for wallet RPC")
            remaining = effective_deadline - self._clock()
            if remaining <= 0:
                err = WalletRpcTimeout("verified TESTNET Core is not ready for wallet RPC")
                err.transient = True
                raise err
            self._wait_cancellable(
                min(self._readiness_retry_interval, remaining),
                cancellation,
            )

    def _check_deadline(self, deadline: float | None) -> None:
        if deadline is not None and (deadline - self._clock()) <= 0.0:
            err = WalletRpcTimeout("wallet preparation cumulative deadline expired")
            err.transient = True
            raise err

    def _invoke_rpc(self, fn, *args, deadline: float | None = None):
        self._check_deadline(deadline)
        if deadline is not None:
            try:
                params = inspect.signature(fn).parameters
            except (TypeError, ValueError):
                params = {}
            if "deadline" in params:
                kwargs = {"deadline": deadline}
                if "clock" in params:
                    kwargs["clock"] = self._clock
                return fn(*args, **kwargs)
        return fn(*args)

    def _retry_transient_read(
        self,
        operation,
        *,
        cancellation=None,
        deadline: float | None = None,
    ):
        effective_deadline = (
            deadline
            if deadline is not None
            else (self._clock() + self._readiness_retry_timeout)
        )
        while True:
            if cancellation is not None and cancellation.is_set():
                raise WalletError("wallet preparation cancelled")
            self._check_deadline(effective_deadline)
            try:
                value = operation()
                self._check_deadline(effective_deadline)
                if cancellation is not None and cancellation.is_set():
                    raise WalletError("wallet preparation cancelled")
                return value
            except (
                TimeoutError,
                ConnectionRefusedError,
                ConnectionResetError,
                BrokenPipeError,
            ) as exc:
                is_transient = True
                last_exc = exc
            except Exception as exc:
                is_transient = getattr(exc, "transient", False) is True or isinstance(
                    exc, WalletRpcTimeout
                )
                last_exc = exc
            if not is_transient:
                raise last_exc
            remaining = effective_deadline - self._clock()
            if remaining <= 0:
                raise last_exc
            self._wait_cancellable(
                min(self._readiness_retry_interval, remaining),
                cancellation,
            )
            if cancellation is not None and cancellation.is_set():
                raise WalletError("wallet preparation cancelled")
            if (effective_deadline - self._clock()) <= 0:
                raise last_exc
            self._wait_for_wallet_core_ready(
                cancellation=cancellation,
                deadline=effective_deadline,
            )

    def ensure_wallet(
        self,
        creation_authorization: WalletCreationAuthorization | None = None,
        *,
        cancellation=None,
        policy=None,
    ) -> WalletReadyResult:
        self._verified_wallet_result = None
        if cancellation is not None and not hasattr(cancellation, "is_set"):
            raise WalletError("wallet preparation cancellation is invalid")
        if cancellation is not None and cancellation.is_set():
            raise WalletError("wallet preparation cancelled")
        cumulative_deadline = self._clock() + self._readiness_retry_timeout
        from wallet.hybrid_wallet_rpc_transport import HybridWalletRpcTransport
        with HybridWalletRpcTransport.cumulative_deadline_scope(
            cumulative_deadline, self._clock
        ):
            return self._ensure_wallet_within_deadline(
                creation_authorization,
                cancellation=cancellation,
                cumulative_deadline=cumulative_deadline,
            )

    def _ensure_wallet_within_deadline(
        self,
        creation_authorization: WalletCreationAuthorization | None,
        *,
        cancellation,
        cumulative_deadline: float,
    ) -> WalletReadyResult:
        core_status = self._wait_for_wallet_core_ready(
            cancellation=cancellation,
            deadline=cumulative_deadline,
        )

        def discover(*, after=None):
            def read():
                value = self._inspect(deadline=cumulative_deadline)
                self._validate_inspection(value, require_loaded=False)
                if after and (value.presence is WalletPresence.ABSENT or
                              (after == "load" and value.presence is WalletPresence.UNLOADED)):
                    # A timed-out write may still be committing. Poll reads only.
                    raise WalletRpcTimeout("wallet change not yet visible")
                return value
            return self._retry_transient_read(
                read, cancellation=cancellation, deadline=cumulative_deadline
            )

        inspection = discover()
        if inspection.presence is WalletPresence.ABSENT:
            max_create_attempts = 3
            last_create_exc: Exception | None = None
            for attempt in range(max_create_attempts):
                if cancellation is not None and cancellation.is_set():
                    raise WalletError("wallet preparation cancelled")
                self._check_deadline(cumulative_deadline)
                try:
                    inspection = self._create_wallet(
                        creation_authorization, deadline=cumulative_deadline
                    )
                    last_create_exc = None
                    break
                except Exception as exc:
                    if not (
                        isinstance(exc, WalletRpcTimeout)
                        or getattr(exc, "transient", False) is True
                    ):
                        raise
                    last_create_exc = exc
                    # Only a verified pre-dispatch failure guarantees no createwallet
                    # mutation is still executing in Core. For any uncertain/in-flight
                    # timeout, ONLY perform read-only reconciliation and NEVER retry
                    # createwallet!
                    may_still_be_executing = not (
                        getattr(exc, "before_dispatch", False) is True
                    )
                    if may_still_be_executing:
                        # Poll read-only inspection until wallet appears or deadline expires.
                        inspection = discover(after="create")
                        last_create_exc = None
                        break
                    # Pre-dispatch failure: still require verified read-only reconciliation
                    # confirming WalletPresence.ABSENT before retrying.
                    reconciled = None
                    for probe in range(3):
                        if cancellation is not None and cancellation.is_set():
                            raise WalletError("wallet preparation cancelled")
                        if self._clock() >= cumulative_deadline:
                            break
                        try:
                            val = self._inspect(deadline=cumulative_deadline)
                            self._validate_inspection(val, require_loaded=False)
                            reconciled = val
                            break
                        except Exception as probe_exc:
                            if not (
                                isinstance(probe_exc, (WalletRpcTimeout, TimeoutError))
                                or getattr(probe_exc, "transient", False) is True
                            ):
                                raise
                        if probe < 2:
                            rem = cumulative_deadline - self._clock()
                            if rem <= 0:
                                break
                            self._wait_cancellable(
                                min(self._readiness_retry_interval, rem),
                                cancellation,
                            )
                    if reconciled is None:
                        # Reconciliation was inconclusive: NEVER retry createwallet!
                        raise last_create_exc
                    if reconciled.presence is not WalletPresence.ABSENT:
                        inspection = reconciled
                        last_create_exc = None
                        break
                    if attempt + 1 >= max_create_attempts:
                        raise last_create_exc
                    rem = cumulative_deadline - self._clock()
                    if rem <= 0:
                        raise last_create_exc
                    self._wait_cancellable(
                        min(self._readiness_retry_interval, rem),
                        cancellation,
                    )
                    self._wait_for_wallet_core_ready(
                        cancellation=cancellation,
                        deadline=cumulative_deadline,
                    )
            if last_create_exc is not None:
                raise last_create_exc
        if inspection.presence is WalletPresence.UNLOADED:
            if cancellation is not None and cancellation.is_set():
                raise WalletError("wallet preparation cancelled")
            self._check_deadline(cumulative_deadline)
            try:
                inspection = self._invoke_rpc(
                    self._rpc.load_wallet,
                    self._plan.wallet_name,
                    deadline=cumulative_deadline,
                )
            except Exception as exc:
                if not (isinstance(exc, WalletRpcTimeout) or getattr(exc, "transient", False) is True):
                    raise
                inspection = discover(after="load")
        # The adapter already inspected after a successful create/load.
        # Preserve exact name, chain, genesis and loaded-state verification.
        self._validate_inspection(inspection, require_loaded=True)

        payout_address = self._plan.payout_address
        if not payout_address:
            if cancellation is not None and cancellation.is_set():
                raise WalletError("wallet preparation cancelled")
            self._check_deadline(cumulative_deadline)
            if not callable(
                getattr(self._rpc, "create_or_select_payout_address", None)
            ):
                raise WalletError("payout address selection is unavailable")
            payout_address = self._invoke_rpc(
                self._rpc.create_or_select_payout_address,
                self._plan.wallet_name,
                deadline=cumulative_deadline,
            )
            if (
                not isinstance(payout_address, str)
                or not payout_address
                or len(payout_address) > 128
            ):
                raise WalletError("wallet RPC returned an invalid payout address")

        backup: WalletBackupResult | None = None
        if self._plan.backup_required:
            max_backup_attempts = 3
            last_backup_exc: Exception | None = None
            attempted_backup_destinations: set[str] = set()
            for attempt in range(max_backup_attempts):
                if cancellation is not None and cancellation.is_set():
                    raise WalletError("wallet preparation cancelled")
                self._check_deadline(cumulative_deadline)
                # Always select a strictly distinct collision-safe destination,
                # even when a previous timed-out write has not yet appeared on disk.
                self._active_backup_destination = (
                    self._collision_safe_backup_destination(
                        exclude=attempted_backup_destinations
                    )
                )
                attempted_backup_destinations.add(
                    os.path.abspath(self._active_backup_destination).casefold()
                )
                try:
                    backup = self._invoke_rpc(
                        self._rpc.backup_wallet,
                        self._plan.wallet_name,
                        self._active_backup_destination,
                        deadline=cumulative_deadline,
                    )
                    self._validate_backup(backup)
                    last_backup_exc = None
                    break
                except Exception as exc:
                    if not (
                        isinstance(exc, WalletRpcTimeout)
                        or getattr(exc, "transient", False) is True
                    ):
                        raise
                    last_backup_exc = exc
                    if attempt + 1 >= max_backup_attempts:
                        raise
                    rem = cumulative_deadline - self._clock()
                    if rem <= 0:
                        raise
                    self._wait_cancellable(
                        min(self._readiness_retry_interval, rem),
                        cancellation,
                    )
                    self._wait_for_wallet_core_ready(
                        cancellation=cancellation,
                        deadline=cumulative_deadline,
                    )
            if last_backup_exc is not None:
                raise last_backup_exc

        if cancellation is not None and cancellation.is_set():
            raise WalletError("wallet preparation cancelled")
        self._check_deadline(cumulative_deadline)
        payout = self._retry_transient_read(
            lambda: self._invoke_rpc(
                self._rpc.verify_payout_ownership,
                self._plan.wallet_name,
                payout_address,
                deadline=cumulative_deadline,
            ),
            cancellation=cancellation,
            deadline=cumulative_deadline,
        )
        self._validate_payout(payout, payout_address)
        result = WalletReadyResult(
            wallet_name=self._plan.wallet_name,
            payout_address=payout_address,
            backup=backup,
            payout_verified=True,
        )
        self._check_deadline(cumulative_deadline)
        self._verified_wallet_result = result
        self._verified_core_identity = (
            core_status.pid,
            core_status.creation_time,
        )
        return result

    def inspect_wallet_status(self) -> dict:
        return self.verify_payout_status()

    def verify_payout_status(self, *, core_status: CoreStatus | None = None) -> dict:
        unavailable = {
            "wallet_ready": False,
            "payout_address": None,
            "backup_verified": False,
        }

        result = self._verified_wallet_result
        if type(result) is not WalletReadyResult:
            return unavailable

        try:
            if core_status is None:
                core_status = self._core.status()
            if (
                type(core_status) is not CoreStatus
                or not core_status.process_running
            ):
                self._verified_wallet_result = None
                self._verified_core_identity = None
                return unavailable
            if (
                self._verified_core_identity is None
                or (
                    core_status.pid,
                    core_status.creation_time,
                ) != self._verified_core_identity
            ):
                self._verified_wallet_result = None
                self._verified_core_identity = None
                return unavailable
            if core_status.rpc_available and (
                not core_status.chain_identity_verified
                or not core_status.genesis_verified
            ):
                self._verified_wallet_result = None
                self._verified_core_identity = None
                return unavailable
            if not core_status.ready_for_wallet:
                if core_status.rpc_failure_transient is True:
                    # Verified transient RPC unavailability on the same verified
                    # running Core process during IBD must not erase wallet state.
                    return unavailable
                self._verified_wallet_result = None
                return unavailable

            chain_evidence = None
            if (
                core_status.chain_identity_verified is True
                and core_status.genesis_verified is True
                and core_status.ready_for_wallet is True
                and type(core_status.pid) is int
                and core_status.pid > 0
                and type(core_status.creation_time) is int
                and core_status.creation_time > 0
            ):
                from wallet.windows_wallet_rpc import ProcessBoundChainGenesisEvidence
                chain_evidence = ProcessBoundChainGenesisEvidence(
                    process_id=core_status.pid,
                    creation_time=core_status.creation_time,
                    chain=CHAIN_TYPE,
                    genesis=GENESIS_HASH,
                    observed_monotonic=float(self._clock()),
                )
            inspect_fn = self._rpc.inspect_wallet
            try:
                inspect_params = inspect.signature(inspect_fn).parameters
            except (TypeError, ValueError):
                inspect_params = {}
            if chain_evidence is not None and "chain_genesis_evidence" in inspect_params:
                inspection = inspect_fn(
                    self._plan.wallet_name,
                    chain_genesis_evidence=chain_evidence,
                )
            else:
                inspection = self._inspect()
            self._validate_inspection(
                inspection, require_loaded=True
            )

            if (
                result.wallet_name != self._plan.wallet_name
                or result.payout_verified is not True
            ):
                raise WalletError("Verified wallet state is invalid")

            backup_verified = False
            if result.backup is not None:
                self._validate_backup(result.backup)
                backup_verified = True

            if self._plan.backup_required and not backup_verified:
                raise WalletError("Required wallet backup is missing")

            payout_fn = self._rpc.verify_payout_ownership
            try:
                payout_params = inspect.signature(payout_fn).parameters
            except (TypeError, ValueError):
                payout_params = {}
            if chain_evidence is not None and "chain_genesis_evidence" in payout_params:
                payout = payout_fn(
                    self._plan.wallet_name,
                    result.payout_address,
                    chain_genesis_evidence=chain_evidence,
                )
            else:
                payout = payout_fn(
                    self._plan.wallet_name,
                    result.payout_address,
                )
            self._validate_payout(
                payout, result.payout_address
            )

            return {
                "wallet_ready": True,
                "payout_address": result.payout_address,
                "backup_verified": backup_verified,
            }

        except (
            WalletRpcTimeout,
            TimeoutError,
            ConnectionRefusedError,
            ConnectionResetError,
            BrokenPipeError,
        ):
            return unavailable
        except Exception as exc:
            if getattr(exc, "transient", False) is True:
                return unavailable
            self._verified_wallet_result = None
            return unavailable

    def _create_wallet(
        self,
        authorization: WalletCreationAuthorization | None,
        *,
        deadline: float | None = None,
    ) -> WalletInspection:
        if (
            type(authorization) is not WalletCreationAuthorization
            or authorization.wallet_name != self._plan.wallet_name
            or not isinstance(authorization.authorization_id, str)
            or not authorization.authorization_id
            or self._authorization_verifier(authorization) is not True
        ):
            raise WalletError("wallet creation authorization is missing or invalid")
        created = self._invoke_rpc(
            self._rpc.create_wallet,
            self._plan.wallet_name,
            authorization,
            deadline=deadline,
        )
        self._validate_inspection(created, require_loaded=True)
        return created

    def _inspect(self, *, deadline: float | None = None) -> WalletInspection:
        inspection = self._invoke_rpc(
            self._rpc.inspect_wallet,
            self._plan.wallet_name,
            deadline=deadline,
        )
        if type(inspection) is not WalletInspection:
            raise WalletError("wallet RPC returned an invalid inspection")
        return inspection

    def _validate_inspection(
        self,
        inspection: WalletInspection,
        *,
        require_loaded: bool,
    ) -> None:
        if type(inspection) is not WalletInspection:
            raise WalletError("wallet RPC returned an invalid inspection")
        if (
            inspection.wallet_name != self._plan.wallet_name
            or not isinstance(inspection.chain, str)
            or inspection.chain != CHAIN_TYPE
            or not isinstance(inspection.genesis, str)
            or inspection.genesis.casefold() != GENESIS_HASH.casefold()
        ):
            raise WalletError("wallet identity does not match the TESTNET plan")
        if inspection.presence is WalletPresence.AMBIGUOUS:
            raise WalletError("wallet lookup is ambiguous")
        if require_loaded and inspection.presence is not WalletPresence.LOADED:
            raise WalletError("the exact TESTNET wallet is not loaded")

    def _collision_safe_backup_destination(
        self,
        *,
        exclude: set[str] | None = None,
    ) -> str:
        excluded = exclude or set()
        base = PureWindowsPath(self._backup_destination)
        stem = base.stem
        suffix = base.suffix
        for _ in range(128):
            candidate = str(base.with_name(
                f"{stem}-{uuid.uuid4().hex}{suffix}"
            ))
            norm = os.path.abspath(candidate).casefold()
            if norm not in excluded and not os.path.exists(candidate):
                return candidate
        raise WalletError("collision-safe wallet backup destination unavailable")

    def _validate_backup(self, backup: WalletBackupResult) -> None:
        if (
            type(backup) is not WalletBackupResult
            or not isinstance(backup.destination, str)
            or backup.verified is not True
            or backup.destination.casefold()
            != self._active_backup_destination.casefold()
            or not isinstance(backup.sha256, str)
            or not _SHA256_RE.fullmatch(backup.sha256)
            or type(backup.size_bytes) is not int
            or backup.size_bytes <= 0
        ):
            raise WalletError("wallet backup verification failed")
        try:
            info = os.stat(backup.destination)
            if (
                not os.path.isfile(backup.destination)
                or info.st_nlink != 1
                or info.st_size != backup.size_bytes
            ):
                raise WalletError("wallet backup evidence changed")
            digest = hashlib.sha256()
            with open(backup.destination, "rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
            if digest.hexdigest().casefold() != backup.sha256.casefold():
                raise WalletError("wallet backup hash changed")
        except WalletError:
            raise
        except OSError as exc:
            raise WalletError("wallet backup evidence unavailable") from exc

    def _validate_payout(
        self,
        payout: WalletPayoutVerification,
        payout_address: str,
    ) -> None:
        if (
            type(payout) is not WalletPayoutVerification
            or payout.wallet_name != self._plan.wallet_name
            or payout.address != payout_address
            or payout.chain != CHAIN_TYPE
            or not isinstance(payout.genesis, str)
            or payout.genesis.casefold() != GENESIS_HASH.casefold()
            or payout.owned is not True
        ):
            raise WalletError("TESTNET payout ownership verification failed")
