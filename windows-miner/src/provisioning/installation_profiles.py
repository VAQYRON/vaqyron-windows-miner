from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import PureWindowsPath


_PROFILE_SPECS = {
    "PUBLIC-TRIAL": (
        r"C:\ProgramData\VAQYRON-PUBLIC-INSTALLER",
        r"C:\ProgramData\VAQYRON-PUBLIC-INSTALLER\VAQYRON-PUBLIC-TRIAL",
        "VAQYRON-CoreOwner",
        "VAQYRON-MinerReader",
        39742,
        39733,
        "vaqyron-public-testnet",
    ),
    "HP-TRIAL-02": (
        r"C:\ProgramData\VAQYRON-PUBLIC-TRIAL02",
        r"C:\ProgramData\VAQYRON-PUBLIC-TRIAL02\runtime",
        "VAQ-T02-CoreOwner",
        "VAQ-T02-MinerRead",
        39752,
        39753,
        "vaqyron-trial02-testnet",
    ),
}


class InstallationProfileError(ValueError):
    pass


@dataclass(frozen=True)
class InstallationProfile:
    profile_id: str
    installer_parent: str
    runtime_root: str
    core_owner_account: str
    miner_reader_account: str
    rpc_port: int
    p2p_port: int
    wallet_name: str

    @property
    def account_names(self) -> tuple[str, str]:
        return (self.core_owner_account, self.miner_reader_account)

    def __post_init__(self) -> None:
        expected = _PROFILE_SPECS.get(self.profile_id)
        actual = (
            self.installer_parent,
            self.runtime_root,
            self.core_owner_account,
            self.miner_reader_account,
            self.rpc_port,
            self.p2p_port,
            self.wallet_name,
        )
        if expected is None or actual != expected:
            raise InstallationProfileError(
                "installation profile is not an approved immutable profile"
            )
        parent = PureWindowsPath(self.installer_parent)
        runtime = PureWindowsPath(self.runtime_root)
        if (
            not parent.is_absolute()
            or not runtime.is_absolute()
            or parent.drive.casefold() != "c:"
            or runtime.drive.casefold() != "c:"
            or ".." in parent.parts
            or ".." in runtime.parts
            or not _is_beneath(runtime, parent)
        ):
            raise InstallationProfileError(
                "installation profile paths are invalid"
            )
        for account in (
            self.core_owner_account,
            self.miner_reader_account,
        ):
            if (
                not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,19}", account)
                or account.endswith((".", " "))
            ):
                raise InstallationProfileError(
                    "installation profile account name is invalid"
                )
        if (
            self.core_owner_account.casefold()
            == self.miner_reader_account.casefold()
            or type(self.rpc_port) is not int
            or type(self.p2p_port) is not int
            or not 1024 <= self.rpc_port <= 65535
            or not 1024 <= self.p2p_port <= 65535
            or self.rpc_port == self.p2p_port
            or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", self.wallet_name)
        ):
            raise InstallationProfileError(
                "installation profile identities or ports are invalid"
            )

    @property
    def journal_path(self) -> str:
        return str(PureWindowsPath(self.installer_parent) / "installation-state.json")

    @property
    def lock_path(self) -> str:
        return self.journal_path + ".lock"

    def installation_id(
        self,
        *,
        core_owner_sid: str,
        miner_reader_sid: str,
    ) -> str:
        sid_pattern = r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+"
        if (
            not re.fullmatch(sid_pattern, core_owner_sid)
            or not re.fullmatch(sid_pattern, miner_reader_sid)
            or core_owner_sid.casefold() == miner_reader_sid.casefold()
        ):
            raise InstallationProfileError(
                "installation profile requires distinct provisioned account SIDs"
            )
        material = "|".join(
            (
                self.profile_id,
                self.runtime_root.casefold(),
                core_owner_sid.casefold(),
                miner_reader_sid.casefold(),
                self.wallet_name,
            )
        )
        return "independent-" + hashlib.sha256(
            material.encode("utf-8")
        ).hexdigest()[:32]

    def service_name(self, installation_id: str) -> str:
        if not re.fullmatch(r"independent-[0-9a-f]{32}", installation_id):
            raise InstallationProfileError("installation identity is invalid")
        return "VAQYRON-CoreOwner-" + installation_id

    def named_pipe(self, installation_id: str) -> str:
        self.service_name(installation_id)
        return r"\\.\pipe\VAQYRON-" + installation_id

    def protected_configuration_identity(self, installation_id: str) -> str:
        self.service_name(installation_id)
        return "core-owner-" + installation_id

    def protected_configuration_path(self, installation_id: str) -> str:
        identity = self.protected_configuration_identity(installation_id)
        return str(
            PureWindowsPath(self.runtime_root)
            / "protected-config"
            / f"{identity}.json"
        )


def _is_beneath(path: PureWindowsPath, root: PureWindowsPath) -> bool:
    path_parts = tuple(part.casefold() for part in path.parts)
    root_parts = tuple(part.casefold() for part in root.parts)
    return (
        len(path_parts) > len(root_parts)
        and path_parts[: len(root_parts)] == root_parts
    )


PUBLIC_TRIAL_PROFILE = InstallationProfile(
    "PUBLIC-TRIAL",
    *_PROFILE_SPECS["PUBLIC-TRIAL"],
)
HP_TRIAL_02_PROFILE = InstallationProfile(
    "HP-TRIAL-02",
    *_PROFILE_SPECS["HP-TRIAL-02"],
)

_PROFILES = {
    PUBLIC_TRIAL_PROFILE.profile_id: PUBLIC_TRIAL_PROFILE,
    HP_TRIAL_02_PROFILE.profile_id: HP_TRIAL_02_PROFILE,
}


def resolve_installation_profile(profile_id: str) -> InstallationProfile:
    if type(profile_id) is not str:
        raise InstallationProfileError("installation profile selection is invalid")
    try:
        return _PROFILES[profile_id]
    except KeyError as exc:
        raise InstallationProfileError(
            "unsupported installation profile"
        ) from exc


def installation_profile_for_runtime(
    runtime_root: str,
) -> InstallationProfile | None:
    if type(runtime_root) is not str:
        return None
    normalized = str(PureWindowsPath(runtime_root)).casefold().rstrip("\\")
    for profile in _PROFILES.values():
        if normalized == profile.runtime_root.casefold():
            return profile
    return None


def installation_profile_for_parent(
    installer_parent: str,
) -> InstallationProfile | None:
    if type(installer_parent) is not str:
        return None
    normalized = str(PureWindowsPath(installer_parent)).casefold().rstrip("\\")
    for profile in _PROFILES.values():
        if normalized == profile.installer_parent.casefold():
            return profile
    return None


def installation_profile_for_journal(
    journal_path: str,
) -> InstallationProfile | None:
    if type(journal_path) is not str:
        return None
    return installation_profile_for_parent(
        str(PureWindowsPath(journal_path).parent)
    )
