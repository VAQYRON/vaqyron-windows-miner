"""TESTNET component composition; no process or service activation here."""
import os
from pathlib import Path

from config.hybrid_install_authorization import HybridInstallationAuthorizationVerifier
from config.hybrid_runtime import (
    HybridRuntimeConfiguration,
    is_supported_runtime_configuration,
)
from config.network_profiles import require_activation_allowed
from core.core_lifecycle_contract import (
    CoreLifecycleAction,
    CoreLifecycleExpectation,
    CoreBrokerResponse,
    CoreOperationPermit,
    CoreProcessSnapshot,
)
from core.hybrid_service_components import HybridCoreServiceComponent
from core.hybrid_service_broker import HybridBrokerServer, HybridBrokerService
from core.hybrid_mining_authorization import (
    HybridMiningAuthorizationIssuer,
    HybridMiningAuthorizationLedger,
    require_protected_core_state,
)
from core.windows_core_lifecycle import (
    WindowsCoreLifecycleAdapter,
    validate_expectation,
)
from core.windows_core_lifecycle import DisabledCoreOwnerBroker
from core.windows_core_process_controller import canonical_startup_command_sha256
from wallet.hybrid_wallet_rpc_transport import HybridWalletRpcTransport, HybridWindowsWalletRpcAdapter
from wallet.hybrid_wallet_backup_policy import wallet_backup_base, verify_generated_backup
from wallet.windows_wallet_lifecycle import WindowsWalletLifecycleAdapter
from wallet.wallet_contract import WalletPlan, WalletCreationAuthorization, WalletError
from miner.foundation import CHAIN_TYPE, GENESIS_HASH
from miner.windows_hybrid_verification import (
    HybridPreStartEvidence,
    WindowsHybridRuntimeVerifier,
)


class HybridCoreFactoryError(RuntimeError):
    pass


class HybridAuthenticatedControllerBroker:
    """Authenticated Hybrid adapter that routes lifecycle operations to the native controller."""

    def __init__(
        self,
        configuration,
        process_controller,
        *,
        pre_start_check=None,
    ):
        if (
            not is_supported_runtime_configuration(configuration)
            or not callable(getattr(process_controller, "status", None))
            or not callable(getattr(process_controller, "start", None))
            or not callable(getattr(process_controller, "stop", None))
            or (
                pre_start_check is not None
                and not callable(pre_start_check)
            )
        ):
            raise HybridCoreFactoryError(
                "authenticated Hybrid Core process controller is incomplete"
            )
        self._configuration = configuration
        self._controller = process_controller
        self._pre_start_check = pre_start_check

    def verify_absent_shutdown(self, installation_id):
        if installation_id != self._configuration.installation_id:
            raise HybridCoreFactoryError("Hybrid Core installation identity mismatch")
        verify = getattr(self._controller, "verify_absent_shutdown", None)
        if not callable(verify):
            raise HybridCoreFactoryError("Hybrid Core shutdown proof verifier is unavailable")
        return verify()

    def process_running(self, installation_id) -> bool:
        if installation_id != self._configuration.installation_id:
            raise HybridCoreFactoryError("Hybrid Core installation identity mismatch")
        check = getattr(self._controller, "process_running", None)
        if callable(check):
            running = check()
            if type(running) is not bool:
                raise HybridCoreFactoryError("Hybrid Core liveness evidence is malformed")
            return running
        snapshot = self._controller.status()
        if type(snapshot) is not CoreProcessSnapshot:
            raise HybridCoreFactoryError("Hybrid Core controller returned malformed evidence")
        from core.core_lifecycle_contract import CoreProcessState
        return snapshot.state is CoreProcessState.RUNNING

    def request(
        self,
        operation,
        installation_id,
        *,
        process_observer=None,
    ):
        from core.core_lifecycle_contract import CoreOperation
        if installation_id != self._configuration.installation_id:
            raise HybridCoreFactoryError("Hybrid Core installation identity mismatch")
        if operation is CoreOperation.STATUS:
            snapshot = self._controller.status()
            process_started = False
            authenticated_stop = False
        elif operation is CoreOperation.START:
            if self._pre_start_check is not None:
                self._pre_start_check()
            start_with_ownership = getattr(
                self._controller,
                "start_with_ownership",
                None,
            )
            if callable(start_with_ownership):
                if process_observer is not None:
                    snapshot, process_started = start_with_ownership(
                        process_observer=process_observer
                    )
                else:
                    snapshot, process_started = start_with_ownership()
            else:
                snapshot = self._controller.start()
                process_started = True
            authenticated_stop = False
        elif operation is CoreOperation.STOP:
            snapshot = self._controller.stop()
            process_started = False
            authenticated_stop = True
        else:
            raise HybridCoreFactoryError("unsupported Hybrid Core lifecycle operation")
        if type(snapshot) is not CoreProcessSnapshot:
            raise HybridCoreFactoryError("Hybrid Core controller returned malformed evidence")
        return CoreBrokerResponse(
            operation,
            snapshot,
            authenticated_stop,
            process_started,
        )


class HybridTestnetWalletLifecycle(WindowsWalletLifecycleAdapter):
    def __init__(self, configuration, runtime_verifier, pre_start, **kwargs):
        self._hybrid_configuration = configuration
        self._hybrid_verifier = runtime_verifier
        self._hybrid_pre_start = pre_start
        super().__init__(**kwargs)

    def _validate_backup(self, backup):
        super()._validate_backup(backup)
        current = verify_generated_backup(
            self._hybrid_configuration, self._hybrid_verifier,
            self._hybrid_pre_start, backup.destination,
        )
        if current != backup:
            raise WalletError("Protected backup evidence changed")


def compose_hybrid_core_lifecycle(
    *,
    configuration,
    runtime_verifier,
    pre_start,
    authorization_verifier,
    authorization,
    broker=None,
    process_controller=None,
    isolated_credential_provider=None,
    isolated_activation_session=None,
):
    """Compose the independent Hybrid Core lifecycle without activating it."""
    if (
        not is_supported_runtime_configuration(configuration)
        or type(runtime_verifier) is not WindowsHybridRuntimeVerifier
        or type(pre_start) is not HybridPreStartEvidence
        or runtime_verifier._provenance != "win32"
        or pre_start.provenance != "win32"
        or pre_start._verification_token is not runtime_verifier._verification_token
        or pre_start.installation_id != configuration.installation_id
        or pre_start.network != configuration.network.name
    ):
        raise HybridCoreFactoryError(
            "Hybrid Core lifecycle requires native pre-start evidence"
        )
    require_activation_allowed(configuration.network.name)
    if configuration.network.name != "testnet":
        raise HybridCoreFactoryError("only TESTNET Core lifecycle is active")
    from config.hybrid_install_authorization import (
        HybridInstallationAuthorizationVerifier,
        VerifiedHybridInstallationAuthorization,
    )
    if (
        type(authorization_verifier)
        is not HybridInstallationAuthorizationVerifier
        or type(authorization)
        is not VerifiedHybridInstallationAuthorization
    ):
        raise HybridCoreFactoryError(
            "committed installation authorization is required"
        )
    pre_start_check = None
    if isolated_credential_provider is not None:
        from installer.hybrid_activation_gate import (
            IsolatedTestnetActivationSession,
        )
        from installer.isolated_rpc_credentials import (
            IsolatedRpcCredentialProvider,
        )
        if (
            type(isolated_credential_provider)
            is not IsolatedRpcCredentialProvider
            or type(isolated_activation_session)
            is not IsolatedTestnetActivationSession
            or isolated_activation_session.configuration
            is not isolated_credential_provider.configuration
            or isolated_activation_session.authorization_type
            != "execution"
            or isolated_activation_session.ledger.run_id
            != isolated_credential_provider.configuration.run_id
            or not isolated_credential_provider.matches_hybrid_runtime(
                configuration
            )
            or process_controller is None
            or (
                broker is not None
                and type(broker) is not DisabledCoreOwnerBroker
            )
        ):
            raise HybridCoreFactoryError(
                "Signed isolated TESTNET credential startup binding is invalid"
            )

        def verify_isolated_credentials():
            isolated_credential_provider.verify_provisioned(
                isolated_activation_session
            )

        pre_start_check = verify_isolated_credentials
    elif isolated_activation_session is not None:
        raise HybridCoreFactoryError(
            "Isolated TESTNET activation session requires its provider"
        )
    authorization_verifier.require_verified(
        authorization,
        configuration,
        pre_start,
    )

    executable = str(configuration.resources["core_bin"] / "bitcoind.exe")
    executable_evidence = None
    for path in pre_start.verified_paths:
        if str(path.path).casefold() == executable.casefold():
            executable_evidence = path
            break
    if executable_evidence is None:
        raise HybridCoreFactoryError(
            "verified Core executable identity is unavailable"
        )

    config_path = str(
        configuration.resources["core_config"] / "vaqyron.conf"
    )
    data_path = str(configuration.resources["core_data"])
    arguments = (
        "-conf=" + config_path,
        "-datadir=" + data_path,
        configuration.core_connect_argument,
    )
    command_sha = canonical_startup_command_sha256(
        executable,
        arguments,
    )
    expectation = CoreLifecycleExpectation(
        installation_id=configuration.installation_id,
        core_owner_sid=configuration.core_service_sid,
        profile_id="testnet-submission",
        executable_path=executable,
        executable_sha256=executable_evidence.sha256,
        executable_size=executable_evidence.size,
        command_line_sha256=command_sha,
        chain=configuration.network.chain_id,
        genesis=configuration.network.genesis_hash,
        wallet_name=configuration.wallet_name,
        startup_timeout_seconds=120.0,
        stop_timeout_seconds=30.0,
    )
    validate_expectation(expectation)

    if process_controller is not None:
        if not (
            callable(getattr(process_controller, "status", None))
            and callable(getattr(process_controller, "start", None))
            and callable(getattr(process_controller, "stop", None))
        ):
            raise HybridCoreFactoryError(
                "native Core process controller is incomplete"
            )
        if broker is None or type(broker) is DisabledCoreOwnerBroker:
            broker = HybridAuthenticatedControllerBroker(
                configuration,
                process_controller,
                pre_start_check=pre_start_check,
            )
    elif broker is None:
        broker = DisabledCoreOwnerBroker()

    def identity_verifies(snapshot, expected):
        if type(snapshot) is not CoreProcessSnapshot:
            return False
        return (
            snapshot.owner_sid is not None
            and snapshot.owner_sid.casefold()
            == expected.core_owner_sid.casefold()
            and snapshot.executable_path is not None
            and snapshot.executable_path.casefold()
            == expected.executable_path.casefold()
            and snapshot.executable_sha256 is not None
            and snapshot.executable_sha256.casefold()
            == expected.executable_sha256.casefold()
            and snapshot.executable_size == expected.executable_size
            and snapshot.profile_id == expected.profile_id
            and snapshot.command_line_sha256
            == expected.command_line_sha256
        )

    class _IdentityVerifier:
        def verify(self, snapshot, expected):
            return identity_verifies(snapshot, expected)

    def installation_verifies(expected):
        return (
            expected.installation_id == configuration.installation_id
            and expected.profile_id == "testnet-submission"
        )

    def trust_verifies(expected):
        return (
            expected.executable_sha256
            == executable_evidence.sha256
            and expected.executable_size
            == executable_evidence.size
            and expected.chain == configuration.network.chain_id
            and expected.genesis
            == configuration.network.genesis_hash
        )

    def permit_verifies(permit):
        from core.core_lifecycle_contract import CoreOperationPermit
        return (
            type(permit) is CoreOperationPermit
            and permit.installation_id == configuration.installation_id
            and permit.authorization_id
            == pre_start.authorization_id
        )

    return WindowsCoreLifecycleAdapter(
        expectation,
        broker,
        identity_verifier=_IdentityVerifier(),
        installation_identity_verifier=installation_verifies,
        trust_verifier=trust_verifies,
        authorization_verifier=permit_verifies,
    )


def compose_core_component(*, configuration, authorization_verifier,
                           authorization, runtime_verifier, pre_start,
                           core=None, native_pipe=None,
                           wallet_activation_evidence=None,
                           diagnostic_sink=None,
                           physical_mining_evidence_composition=None,
                           physical_mining_core_process_id=None,
                           physical_profile=None, physical_release_trust=None):
    """Compose with an explicitly supplied, separately verified Core provider."""
    if not is_supported_runtime_configuration(configuration):
        raise ValueError("Hybrid configuration required")
    require_activation_allowed(configuration.network.name)
    if (configuration.network.name != "testnet"
            or configuration.network.chain_id != CHAIN_TYPE
            or configuration.network.genesis_hash != GENESIS_HASH):
        raise ValueError("TESTNET wallet identity mismatch")
    if type(authorization_verifier) is not HybridInstallationAuthorizationVerifier:
        raise ValueError("Installation authorization verifier required")
    signed = authorization_verifier.require_verified(
        authorization, configuration, pre_start
    )
    auth_id = signed.authorization_id
    if core is None:
        core = compose_hybrid_core_lifecycle(
            configuration=configuration,
            runtime_verifier=runtime_verifier,
            pre_start=pre_start,
            authorization_verifier=authorization_verifier,
            authorization=authorization,
        )
    wallet_auth = WalletCreationAuthorization(configuration.wallet_name, auth_id)

    def verify_creation(candidate):
        current = authorization_verifier.require_verified(
            authorization, configuration, pre_start
        )
        return (type(candidate) is WalletCreationAuthorization
                and candidate == wallet_auth
                and current.authorization_id == auth_id)

    transport = HybridWalletRpcTransport(
        configuration,
        runtime_verifier,
        pre_start,
        activation_evidence=wallet_activation_evidence,
        diagnostic_sink=diagnostic_sink,
    )
    rpc = HybridWindowsWalletRpcAdapter(configuration.wallet_name, transport)
    wallet = HybridTestnetWalletLifecycle(
        configuration, runtime_verifier, pre_start,
        plan=WalletPlan(configuration.wallet_name, "", backup_required=True),
        backup_destination=wallet_backup_base(configuration),
        core=core, rpc=rpc, creation_authorization_verifier=verify_creation,
    )
    component = HybridCoreServiceComponent(
        configuration, core=core, wallet=wallet,
        wallet_authorization=wallet_auth, installation_authorization_id=auth_id,
        start_permit=CoreOperationPermit(CoreLifecycleAction.START, configuration.installation_id, auth_id),
        stop_permit=CoreOperationPermit(CoreLifecycleAction.STOP, configuration.installation_id, auth_id),
    )
    ledger_path = (
        Path(str(configuration.resources["core_state"]))
        / "mining-authorizations.sqlite3"
    )

    def verify_ledger_storage(path):
        require_protected_core_state(
            configuration,
            runtime_verifier,
            pre_start,
            process_id=os.getpid(),
            ledger_path=path,
        )

    ledger = HybridMiningAuthorizationLedger(
        ledger_path,
        installation_id=configuration.installation_id,
        service_sid=configuration.miner_service_sid,
        storage_guard=verify_ledger_storage,
    )
    issuer = HybridMiningAuthorizationIssuer(
        configuration,
        authorization_verifier,
        authorization,
        pre_start,
        ledger,
    )
    if physical_profile is not None:
        from core.physical_mining_evidence import (
            IndependentCoreMiningEvidenceVerifier, PhysicalScmProfile,
            TrustedCoreRpcEvidenceReader, TrustedWalletCoinbaseReader,
            compose_trusted_physical_mining_evidence, verify_miner_mappings,
        )
        from installer.hybrid_msi_authorization import MsiSignatureTrustBoundary
        if (type(physical_profile) is not PhysicalScmProfile
                or type(physical_release_trust) is not MsiSignatureTrustBoundary
                or physical_mining_evidence_composition is not None
                or physical_mining_core_process_id is not None):
            raise ValueError("incomplete or ambiguous physical SCM composition")
        physical_profile.require_current()
        physical_release_trust.verify_public_anchor()
        physical_mining_core_process_id = os.getpid()
        physical_mining_evidence_composition = compose_trusted_physical_mining_evidence(
            configuration=configuration, pre_start=pre_start,
            authorization_issuer=issuer, trust_boundary=physical_release_trust,
            yespower_verifier=None, worker_verifier=None,
            core_verifier=IndependentCoreMiningEvidenceVerifier(
                TrustedCoreRpcEvidenceReader(transport), TrustedWalletCoinbaseReader(transport),
            ),
            runtime_verifier=runtime_verifier, authorization=authorization,
            host_sha256=physical_profile.host_sha256, run_id=physical_profile.run_id,
            transaction_id=physical_profile.transaction_id, profile=physical_profile,
            miner_image_verifier=lambda process: verify_miner_mappings(
                configuration, runtime_verifier, pre_start, process,
            ),
        )

    def observe_acceptance_rpc(method, params, wallet):
        return transport.call(
            method,
            params,
            wallet=wallet,
            timeout_seconds=10.0,
        )

    server = HybridBrokerServer(
        configuration,
        component.broker_status,
        native=native_pipe,
        runtime_verifier=runtime_verifier,
        pre_start=pre_start,
        mining_authorization_issuer=issuer,
        rpc_observer=observe_acceptance_rpc,
        physical_mining_evidence_composition=physical_mining_evidence_composition,
        core_process_id=physical_mining_core_process_id,
        diagnostic_sink=diagnostic_sink,
    )
    from service_integration.core_wallet import CoreWalletBroker
    component.attach_broker(CoreWalletBroker(
        HybridBrokerService(server), configuration, transport, rpc, component.broker_status))
    return component
