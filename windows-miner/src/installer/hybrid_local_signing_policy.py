"""Isolated machine-local Hybrid installation signing policy."""

from dataclasses import dataclass
import hashlib
import re

from config.hybrid_runtime import (
    HybridRuntimeConfiguration,
    build_hybrid_runtime_configuration,
)


class HybridLocalSigningPolicyError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class HybridLocalSigningPolicy:
    installation_id: str
    network: str
    key_name: str
    provider: str
    algorithm: str
    machine_scope: bool
    export_policy: int
    key_usage: int
    owner_sid: str
    signing_principal_sid: str


def build_local_signing_policy(
    configuration: HybridRuntimeConfiguration,
) -> HybridLocalSigningPolicy:

    if type(configuration) is not HybridRuntimeConfiguration:
        raise HybridLocalSigningPolicyError(
            "Invalid runtime configuration"
        )

    if configuration.network.name != "testnet":
        raise HybridLocalSigningPolicyError(
            "Local signing activation is TESTNET only"
        )

    canonical = build_hybrid_runtime_configuration(
        "testnet",
        program_files_root=configuration.program_files_root,
        program_data_root=configuration.program_data_root,
    )

    if configuration != canonical:
        raise HybridLocalSigningPolicyError(
            "Noncanonical runtime configuration"
        )

    return HybridLocalSigningPolicy(
        installation_id=canonical.installation_id,
        network="testnet",
        key_name=(
            "VAQYRON-Hybrid-Testnet-InstallAuth-v1-"
            + canonical.installation_id
        ),
        provider="Microsoft Software Key Storage Provider",
        algorithm="ECDSA_P256",
        machine_scope=True,
        export_policy=0,
        key_usage=2,
        owner_sid="S-1-5-18",
        signing_principal_sid="S-1-5-18",
    )


_LOCAL_KEY_SECURITY_SDDL = "O:SYG:SYD:P(A;;GA;;;SY)"


def transaction_key_name(configuration, origin_transaction_id):
    """A new enrollment selects its own slot, never the legacy installation slot."""
    policy = build_local_signing_policy(configuration)
    if (type(origin_transaction_id) is not str
            or re.fullmatch(r"[A-Za-z0-9._-]{1,128}", origin_transaction_id) is None):
        raise HybridLocalSigningPolicyError("Invalid key origin transaction")
    digest = hashlib.sha256(origin_transaction_id.encode("ascii")).hexdigest()
    return f"VAQYRON-Hybrid-Testnet-InstallAuth-v2-{policy.installation_id}-{digest}"


def build_protected_key_creation_parameters(
    configuration: HybridRuntimeConfiguration,
) -> dict:

    policy = build_local_signing_policy(configuration)

    return {
        "installation_id": policy.installation_id,
        "network": policy.network,
        "provider": policy.provider,
        "algorithm": policy.algorithm,
        "key_name": policy.key_name,
        "creation_flags": 0x00000020,
        "open_flags": 0x00000060,
        "finalize_flags": 0x00000040,
        "export_policy": bytes(4),
        "key_usage": (2).to_bytes(4, "little"),
        "security_descriptor_sddl": _LOCAL_KEY_SECURITY_SDDL,
        "overwrite_existing": False,
    }


def require_protected_key_creation_parameters(
    configuration: HybridRuntimeConfiguration,
    parameters: dict,
) -> None:

    expected = build_protected_key_creation_parameters(
        configuration
    )

    if type(parameters) is not dict:
        raise HybridLocalSigningPolicyError(
            "Invalid key creation parameters"
        )

    if parameters.keys() != expected.keys():
        raise HybridLocalSigningPolicyError(
            "Unexpected key creation fields"
        )

    for name, value in expected.items():
        actual = parameters[name]

        if type(actual) is not type(value) or actual != value:
            raise HybridLocalSigningPolicyError(
                "Unauthorized key creation parameter: " + name
            )
