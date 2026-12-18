"""Combined network access plan."""

from types import MappingProxyType

from .resource_mapping import build_resource_mapping
from .service_access_policy import build_service_access_policy


def build_combined_access_plan(
    program_files: str,
    program_data: str,
):
    plan = {}

    for network in ("testnet", "mainnet"):
        mapping = build_resource_mapping(
            network, program_files, program_data
        )

        for rule in build_service_access_policy(network):
            path = mapping[rule.resource]
            principals = plan.setdefault(path, {})

            existing = principals.get(rule.principal_sid)

            if existing is not None and existing != rule.permission:
                raise ValueError("Conflicting access permissions")

            principals[rule.principal_sid] = rule.permission

    return MappingProxyType({
        path: MappingProxyType(principals)
        for path, principals in plan.items()
    })
