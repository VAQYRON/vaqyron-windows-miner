"""Fail-closed SCM host for a single hybrid Core or Miner role."""

from __future__ import annotations

import os
from typing import Protocol

from config.hybrid_install_authorization import (
    HybridInstallationAuthorizationVerifier,
    VerifiedHybridInstallationAuthorization,
)
from config.hybrid_runtime import (
    HybridRuntimeConfiguration,
    is_supported_runtime_configuration,
)
from config.network_profiles import require_activation_allowed
from core.windows_service_host import (
    CoreOwnerWindowsService,
    Win32WindowsServiceApi,
    WindowsServiceApi,
)
from miner.windows_hybrid_verification import (
    HybridPreStartEvidence,
    WindowsHybridRuntimeVerifier,
)


class HybridServiceHostError(RuntimeError):
    pass


class HybridRoleComponent(Protocol):
    role: str
    server_running: bool

    def start_server(self) -> bool: ...

    def stop_server(self) -> bool: ...

    def readiness_probe(self) -> bool: ...


class HybridWindowsServiceHost:
    def __init__(
        self,
        configuration: HybridRuntimeConfiguration,
        *,
        role: str,
        component: HybridRoleComponent,
        pre_start: HybridPreStartEvidence,
        authorization_verifier: HybridInstallationAuthorizationVerifier,
        authorization: VerifiedHybridInstallationAuthorization,
        runtime_verifier: WindowsHybridRuntimeVerifier,
        service_api: WindowsServiceApi | None = None,
        startup_timeout_seconds: float = 30.0,
        shutdown_timeout_seconds: float = 30.0,
    ):
        component_role = getattr(component, "role", None)
        component_running = getattr(component, "server_running", None)
        component_authorization_id = getattr(
            component,
            "installation_authorization_id",
            None,
        )
        if (
            not is_supported_runtime_configuration(configuration)
            or type(role) is not str
            or role not in {"core", "miner"}
            or type(component_role) is not str
            or component_role != role
            or type(component_authorization_id) is not str
            or not callable(getattr(component, "start_server", None))
            or not callable(getattr(component, "stop_server", None))
            or not callable(getattr(component, "readiness_probe", None))
            or component_running is None
            or type(pre_start) is not HybridPreStartEvidence
            or type(authorization_verifier)
            is not HybridInstallationAuthorizationVerifier
            or type(authorization)
            is not VerifiedHybridInstallationAuthorization
            or type(runtime_verifier) is not WindowsHybridRuntimeVerifier
            or (
                service_api is not None
                and not callable(getattr(service_api, "dispatch", None))
            )
        ):
            raise HybridServiceHostError(
                "hybrid Windows service host inputs are incomplete"
            )
        try:
            require_activation_allowed(configuration.network.name)
            authorization_verifier.require_verified(
                authorization,
                configuration,
                pre_start,
            )
        except (PermissionError, RuntimeError) as exc:
            raise HybridServiceHostError(
                "hybrid service activation authorization failed"
            ) from exc

        if role == "core":
            service_name = configuration.services.core_service
            service_account = configuration.services.core_account
            service_sid = configuration.core_service_sid
        else:
            service_name = configuration.services.miner_service
            service_account = configuration.services.miner_account
            service_sid = configuration.miner_service_sid
        authorized = authorization.authorization
        if (
            authorized.network != configuration.network.name
            or authorized.genesis != configuration.network.genesis_hash
            or authorized.installation_id != configuration.installation_id
            or authorized.authorization_id != component_authorization_id
            or (
                role == "core"
                and (
                    authorized.core_service != service_name
                    or authorized.core_service_sid != service_sid
                )
            )
            or (
                role == "miner"
                and (
                    authorized.miner_service != service_name
                    or authorized.miner_service_sid != service_sid
                )
            )
            or type(service_account) is not str
        ):
            raise HybridServiceHostError(
                "hybrid service role is not bound to the signed authorization"
            )
        self.configuration = configuration
        self.role = role
        self._component = component
        self._pre_start = pre_start
        self._runtime_verifier = runtime_verifier
        self._service_name = service_name
        self._service = CoreOwnerWindowsService(
            service_name,
            component,
            readiness_probe=component.readiness_probe,
            service_api=service_api or Win32WindowsServiceApi(),
            startup_timeout_seconds=startup_timeout_seconds,
            shutdown_timeout_seconds=shutdown_timeout_seconds,
            status_poll_interval_seconds=1.0,
        )

    def run(self) -> int:
        try:
            self._runtime_verifier.verify_service_host_process(
                self.configuration,
                self._pre_start,
                role=self.role,
                process_id=os.getpid(),
            )
        except RuntimeError as exc:
            raise HybridServiceHostError(
                "hybrid service host process identity is invalid"
            ) from exc
        return self._service.run()
