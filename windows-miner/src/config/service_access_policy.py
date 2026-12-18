"""Declarative service access policy."""

from dataclasses import dataclass
from .service_sid import get_network_service_sids


@dataclass(frozen=True, slots=True)
class AccessRule:
    resource: str
    principal_sid: str
    permission: str


def build_service_access_policy(network: str) -> tuple[AccessRule, ...]:
    core, miner = get_network_service_sids(network)

    return (
        AccessRule("core_bin", core, "read_execute"),
        AccessRule("miner_bin", miner, "read_execute"),
        AccessRule("python_runtime", core, "read_execute"),
        AccessRule("python_runtime", miner, "read_execute"),
        AccessRule("miner_python", core, "read_execute"),
        AccessRule("miner_python", miner, "read_execute"),
        AccessRule("core_data", core, "modify"),
        AccessRule("core_config", core, "read"),
        AccessRule("miner_config", miner, "read"),
        AccessRule("core_state", core, "modify"),
        AccessRule("miner_state", miner, "modify"),
        AccessRule("core_backups", core, "modify"),
        AccessRule("miner_backups", miner, "modify"),
        AccessRule("wallet_root", core, "modify"),
        AccessRule("core_credentials", core, "read"),
        AccessRule("miner_credentials", miner, "read"),
        AccessRule("core_logs", core, "modify"),
        AccessRule("miner_logs", miner, "modify"),
    )


def get_permission(
    network: str,
    principal_sid: str,
    resource: str,
) -> str:
    for rule in build_service_access_policy(network):
        if (
            rule.principal_sid == principal_sid
            and rule.resource == resource
        ):
            return rule.permission

    return "denied"
