"""VAQYRON Hybrid storage layout."""

from dataclasses import dataclass
from pathlib import PureWindowsPath
import ntpath
import unicodedata
from .network_profiles import get_network_profile


@dataclass(frozen=True, slots=True)
class StorageLayout:
    network: str
    binaries: PureWindowsPath
    core_bin: PureWindowsPath
    miner_bin: PureWindowsPath
    python_runtime: PureWindowsPath
    data_root: PureWindowsPath
    core_data: PureWindowsPath
    wallet_root: PureWindowsPath
    config_root: PureWindowsPath
    credentials_root: PureWindowsPath
    logs_root: PureWindowsPath
    state_root: PureWindowsPath
    backup_root: PureWindowsPath


def _validate_root(value: str) -> PureWindowsPath:
    if type(value) is not str or not value:
        raise ValueError("Invalid storage root")
    if any(
        unicodedata.category(character) in {"Cc", "Zl", "Zp"}
        for character in value
    ):
        raise ValueError("Unsafe storage root")

    path = PureWindowsPath(value)

    if (
        not path.is_absolute()
        or len(path.drive) != 2
        or path.drive[1] != ":"
        or ".." in path.parts
        or len(path.parts) < 2
        or any(
            ":" in part or part.endswith((" ", "."))
            or ntpath.isreserved(part)
            for part in path.parts[1:]
        )
    ):
        raise ValueError("Unsafe storage root")

    return path


def build_storage_layout(
    network: str,
    program_files: str,
    program_data: str,
) -> StorageLayout:

    profile = get_network_profile(network)

    binaries = _validate_root(program_files) / "VAQYRON"
    shared_data = _validate_root(program_data) / "VAQYRON"

    if (
        binaries == shared_data
        or binaries in shared_data.parents
        or shared_data in binaries.parents
    ):
        raise ValueError("Binary and data roots overlap")

    data = shared_data / profile.data_directory
    core = data / "core-data"
    chain = core / profile.core_data_suffix

    return StorageLayout(
        network=profile.name,
        binaries=binaries,
        core_bin=binaries / "core-bin",
        miner_bin=binaries / "miner-bin",
        python_runtime=binaries / "python",
        data_root=data,
        core_data=core,
        wallet_root=chain / "wallets",
        config_root=data / "config",
        credentials_root=data / "credentials",
        logs_root=data / "logs",
        state_root=data / "state",
        backup_root=data / "backups",
    )
