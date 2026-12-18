"""Network-specific Windows service identity definitions."""

from dataclasses import dataclass
from .network_profiles import get_network_profile


@dataclass(frozen=True, slots=True)
class ServiceIdentity:
    network: str
    core_service: str
    core_account: str
    miner_service: str
    miner_account: str
    broker_pipe: str
    activation_allowed: bool


def build_service_identity(network: str) -> ServiceIdentity:
    profile = get_network_profile(network)

    core = profile.service_name
    miner = f"VAQYRON-{profile.name.capitalize()}-Miner"

    return ServiceIdentity(
        network=profile.name,
        core_service=core,
        core_account=f"NT SERVICE\\{core}",
        miner_service=miner,
        miner_account=f"NT SERVICE\\{miner}",
        broker_pipe=rf"\\.\pipe\VAQYRON-{profile.name}-broker",
        activation_allowed=profile.activation_allowed,
    )
