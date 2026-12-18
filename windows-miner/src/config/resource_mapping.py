"""Physical resource mapping for service access policies."""

from types import MappingProxyType
from .storage_layout import build_storage_layout
from .service_access_policy import build_service_access_policy


def build_resource_mapping(
    network: str,
    program_files: str,
    program_data: str,
):
    layout = build_storage_layout(
        network, program_files, program_data
    )

    resources = {
        "core_bin": layout.core_bin,
        "miner_bin": layout.miner_bin,
        "python_runtime": layout.python_runtime,
        "miner_python": layout.binaries / "miner-python",
        "core_data": layout.core_data,
        "core_config": layout.config_root / "core",
        "miner_config": layout.config_root / "miner",
        "core_state": layout.state_root / "core",
        "miner_state": layout.state_root / "miner",
        "core_backups": layout.backup_root / "core",
        "miner_backups": layout.backup_root / "miner",
        "wallet_root": layout.wallet_root,
        "core_credentials": layout.credentials_root / "core",
        "miner_credentials": layout.credentials_root / "miner",
        "core_logs": layout.logs_root / "core",
        "miner_logs": layout.logs_root / "miner",
    }

    expected = {
        rule.resource
        for rule in build_service_access_policy(network)
    }

    if set(resources) != expected:
        raise ValueError("Resource mapping mismatch")

    return MappingProxyType(resources)
