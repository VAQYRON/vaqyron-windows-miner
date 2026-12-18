"""Offline protected RPC credential provisioning contract for the MSI."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from config.network_profiles import get_network_profile


class MsiCredentialError(RuntimeError):
    pass


_PASSWORD_RE = re.compile(r"[A-Za-z0-9_-]{43}")
_SALT_RE = re.compile(r"[0-9a-f]{32}")


@dataclass(frozen=True, slots=True)
class MsiCredentialPair:
    core_username: str
    core_password: str
    core_rpcauth: str
    miner_username: str
    miner_password: str
    miner_rpcauth: str


def generate_msi_rpc_credentials(*, network="testnet", random_hex=None) -> MsiCredentialPair:
    if random_hex is not None:
        raise MsiCredentialError(
            "caller-supplied credential entropy is prohibited"
        )

    def password() -> str:
        return base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")

    def rpcauth(username: str, secret: str) -> str:
        if not _PASSWORD_RE.fullmatch(secret):
            raise MsiCredentialError("invalid RPC credential")
        salt = secrets.token_bytes(16).hex()
        digest = hmac.new(
            salt.encode("ascii"),
            secret.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        return f"rpcauth={username}:{salt}${digest}"

    profile = get_network_profile(network)
    core_username = f"vaqyron_{profile.name}_core_owner"
    miner_username = profile.rpc_identity
    core_password = password()
    miner_password = password()
    if core_password == miner_password:
        raise MsiCredentialError("RPC credential collision")
    return MsiCredentialPair(
        core_username,
        core_password,
        rpcauth(core_username, core_password),
        miner_username,
        miner_password,
        rpcauth(miner_username, miner_password),
    )
