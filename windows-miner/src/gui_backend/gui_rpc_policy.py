"""Minimal additive read-only RPC policy for GUI-02 / Milestone M1.

Reuses and preserves verified TX17 ``config.rpc_policy`` without modifying
MINER_RPC_METHODS or any write/custody boundaries.
"""

from __future__ import annotations

from config.network_profiles import require_activation_allowed
from config.rpc_policy import (
    CORE_RPC_METHODS,
    CORE_RPC_ROOT_METHODS,
    CORE_RPC_WALLET_METHODS,
    MINER_RPC_METHODS,
    MINER_RPC_ROOT_METHODS,
)

# Strictly read-only additive methods required by the GUI-01B dashboard:
# - getconnectioncount: integer peer count (Network screen)
# - getbalances: spendable/immature balance split (Bitcoin Core v28+/v29 schema)
# - listtransactions: bounded <=50 recent rows display table ONLY
# - listsinceblock: incremental cursor scan for accurate all-time coinbase rewards
GUI_ADDITIVE_CORE_ROOT_METHODS = frozenset({"getconnectioncount"})
GUI_ADDITIVE_CORE_WALLET_METHODS = frozenset(
    {
        "getbalances",
        "listtransactions",
        "listsinceblock",
    }
)

EXTENDED_CORE_RPC_ROOT_METHODS = (
    CORE_RPC_ROOT_METHODS | GUI_ADDITIVE_CORE_ROOT_METHODS
)
EXTENDED_CORE_RPC_WALLET_METHODS = (
    CORE_RPC_WALLET_METHODS | GUI_ADDITIVE_CORE_WALLET_METHODS
)
EXTENDED_CORE_RPC_METHODS = (
    EXTENDED_CORE_RPC_ROOT_METHODS | EXTENDED_CORE_RPC_WALLET_METHODS
)

# Forbidden dangerous/key-export/spend methods must NEVER enter any allowlist.
FORBIDDEN_GUI_RPC_METHODS = frozenset(
    {
        "dumpprivkey",
        "dumpwallet",
        "encryptwallet",
        "importdescriptors",
        "importprivkey",
        "listdescriptors",
        "sendtoaddress",
        "sendmany",
        "sendrawtransaction",
        "signrawtransactionwithwallet",
        "walletpassphrase",
    }
)

if EXTENDED_CORE_RPC_METHODS & FORBIDDEN_GUI_RPC_METHODS:
    raise RuntimeError("GUI RPC policy contains a forbidden custody/spend method")

if MINER_RPC_METHODS & (
    GUI_ADDITIVE_CORE_ROOT_METHODS | GUI_ADDITIVE_CORE_WALLET_METHODS
):
    raise RuntimeError("Miner RPC role must not inherit CoreOwner GUI methods")


def assert_testnet_only(network: str = "testnet") -> None:
    """Fail closed if anything other than TESTNET is requested (MAINNET DISABLED)."""
    profile = require_activation_allowed(network)
    if profile.name != "testnet":
        raise PermissionError("GUI-02 M1 only permits VAQYRON TESTNET")


def validate_gui_core_rpc_method(method: str, *, wallet: bool = False) -> str:
    """Validate that a CoreOwner RPC call is within the M1 read-only/backup policy."""
    if type(method) is not str or not method:
        raise PermissionError("RPC method name is invalid")
    if method in FORBIDDEN_GUI_RPC_METHODS:
        raise PermissionError(f"RPC method {method!r} is forbidden")
    allowed = (
        EXTENDED_CORE_RPC_WALLET_METHODS
        if wallet
        else EXTENDED_CORE_RPC_ROOT_METHODS
    )
    if method not in allowed:
        raise PermissionError(
            f"RPC method {method!r} is outside the M1 CoreOwner allowlist"
        )
    return method


def validate_gui_miner_read_method(method: str) -> str:
    """Validate read-only Miner RPC methods (e.g., ``getmininginfo``) using TX17's existing allowlist."""
    if type(method) is not str or method not in (MINER_RPC_ROOT_METHODS - {"submitblock"}):
        raise PermissionError(
            f"RPC method {method!r} is outside TX17 read-only Miner allowlist"
        )
    return method
