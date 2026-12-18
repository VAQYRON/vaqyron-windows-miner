from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Protocol


class WalletError(RuntimeError):
    pass


class WalletRpcAuthorizationError(WalletError):
    pass


class WalletRpcFailure(WalletError):
    pass


class WalletRpcTimeout(WalletRpcFailure):
    pass


class WalletPresence(str, Enum):
    ABSENT = "absent"
    UNLOADED = "unloaded"
    LOADED = "loaded"
    AMBIGUOUS = "ambiguous"


@dataclass(frozen=True)
class WalletCreationAuthorization:
    wallet_name: str
    authorization_id: str


@dataclass(frozen=True)
class WalletPlan:
    wallet_name: str
    payout_address: str
    backup_required: bool = True
    ownership_verified: bool = False


@dataclass(frozen=True)
class WalletInspection:
    wallet_name: str
    presence: WalletPresence
    chain: str
    genesis: str


@dataclass(frozen=True)
class WalletBackupResult:
    destination: str
    sha256: str
    size_bytes: int
    verified: bool


@dataclass(frozen=True)
class WalletPayoutVerification:
    wallet_name: str
    address: str
    chain: str
    genesis: str
    owned: bool


@dataclass(frozen=True)
class WalletReadyResult:
    wallet_name: str
    payout_address: str
    backup: WalletBackupResult | None
    payout_verified: bool


class WalletRpcBoundary(Protocol):
    def inspect_wallet(self, wallet_name: str) -> WalletInspection: ...
    def create_wallet(
        self,
        wallet_name: str,
        authorization: WalletCreationAuthorization,
    ) -> WalletInspection: ...
    def load_wallet(self, wallet_name: str) -> WalletInspection: ...
    def create_or_select_payout_address(
        self,
        wallet_name: str,
    ) -> str: ...
    def backup_wallet(
        self,
        wallet_name: str,
        destination: str,
    ) -> WalletBackupResult: ...
    def verify_payout_ownership(
        self,
        wallet_name: str,
        payout_address: str,
    ) -> WalletPayoutVerification: ...
