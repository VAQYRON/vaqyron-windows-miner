"""Authenticated offline composition for hybrid production lifecycle ordering."""

from __future__ import annotations

from dataclasses import dataclass

from config.hybrid_install_authorization import (
    HybridAuthorizationError,
    HybridAuthorizationStore,
    HybridInstallationAuthorizationVerifier,
    VerifiedHybridInstallationAuthorization,
)
from config.hybrid_runtime import (
    HybridRuntimeConfiguration,
    is_supported_runtime_configuration,
)
from config.network_profiles import require_activation_allowed
from miner.windows_hybrid_verification import (
    HybridPreStartEvidence,
    WindowsHybridRuntimeVerifier,
)


class HybridProductionLifecycleError(RuntimeError):
    pass


def _require_verified_runtime_context(
    configuration,
    runtime_verifier,
    pre_start,
) -> None:
    if (
        not is_supported_runtime_configuration(configuration)
        or type(runtime_verifier) is not WindowsHybridRuntimeVerifier
        or type(pre_start) is not HybridPreStartEvidence
        or runtime_verifier._provenance != "win32"
        or pre_start.provenance != "win32"
        or pre_start._verification_token
        is not runtime_verifier._verification_token
        or pre_start.installation_id != configuration.installation_id
        or pre_start.network != configuration.network.name
    ):
        raise HybridProductionLifecycleError(
            "native verified Hybrid runtime context is required"
        )


@dataclass(frozen=True, slots=True)
class HybridProductionLifecycle:
    configuration: HybridRuntimeConfiguration
    authorization: VerifiedHybridInstallationAuthorization
    core_component: object
    miner_component: object

    def __post_init__(self) -> None:
        if type(self.configuration) is not HybridRuntimeConfiguration:
            raise HybridProductionLifecycleError("hybrid configuration is invalid")
        require_activation_allowed(self.configuration.network.name)
        if (
            type(self.authorization)
            is not VerifiedHybridInstallationAuthorization
        ):
            raise HybridProductionLifecycleError(
                "committed installation authorization is required"
            )

    def start(self) -> None:
        core = self.core_component
        miner = self.miner_component
        try:
            if core.start_server() is not True:
                raise HybridProductionLifecycleError(
                    "Core lifecycle failed; Miner startup is blocked"
                )
        except Exception as startup_error:
            cleanup_failures = self._cleanup_components((core,))
            if cleanup_failures:
                raise ExceptionGroup(
                    "Core startup and cleanup failed",
                    [startup_error, *cleanup_failures],
                ) from None
            raise
        try:
            if miner.start_server() is not True:
                raise HybridProductionLifecycleError(
                    "Miner startup failed"
                )
        except Exception as startup_error:
            cleanup_failures = self._cleanup_components((miner, core))
            if cleanup_failures:
                raise ExceptionGroup(
                    "Miner startup and lifecycle cleanup failed",
                    [startup_error, *cleanup_failures],
                ) from None
            raise

    def stop(self) -> None:
        miner = self.miner_component
        core = self.core_component
        failures = self._cleanup_components((miner, core))
        if failures:
            raise ExceptionGroup(
                "hybrid shutdown failed",
                failures,
            )

    @staticmethod
    def _cleanup_components(components) -> list[Exception]:
        failures = []
        for component in components:
            try:
                if component.stop_server() is not True:
                    raise HybridProductionLifecycleError(
                        "component cleanup did not confirm success"
                    )
            except Exception as exc:
                failures.append(exc)
        return failures


def compose_hybrid_production_lifecycle(
    *,
    configuration: HybridRuntimeConfiguration,
    store: HybridAuthorizationStore,
    verifier: HybridInstallationAuthorizationVerifier,
    pre_start: HybridPreStartEvidence,
    runtime_verifier: WindowsHybridRuntimeVerifier,
    core_component,
    miner_component,
) -> HybridProductionLifecycle:
    if (
        type(store) is not HybridAuthorizationStore
        or type(verifier) is not HybridInstallationAuthorizationVerifier
    ):
        raise HybridProductionLifecycleError(
            "protected Hybrid authorization providers are required"
        )
    require_activation_allowed(configuration.network.name)
    _require_verified_runtime_context(
        configuration,
        runtime_verifier,
        pre_start,
    )
    try:
        authorization = store.load_and_verify(
            verifier,
            configuration,
            pre_start,
        )
        verifier.require_verified(
            authorization,
            configuration,
            pre_start,
        )
    except HybridAuthorizationError as exc:
        raise HybridProductionLifecycleError(
            "committed Hybrid installation authorization is invalid"
        ) from exc
    return HybridProductionLifecycle(
        configuration,
        authorization,
        core_component,
        miner_component,
    )
