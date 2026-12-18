"""Network-scoped hybrid ACL principal validation."""

from config.service_sid import get_network_service_sids
from provisioning.acl_policy import _validate_sid


def validate_hybrid_acl_sid(network, sid):
    if network not in ("testnet", "mainnet"):
        return False

    if not _validate_sid(sid):
        return False

    return sid in (
        "S-1-5-18",
        "S-1-5-32-544",
        *get_network_service_sids(network),
    )


def validate_hybrid_descriptor(network, descriptor):
    from provisioning.acl_policy import _native_acl_entries

    owner, entries = _native_acl_entries(descriptor)

    if network not in ("testnet", "mainnet"):
        raise ValueError("Unknown network")

    if owner != "S-1-5-18":
        raise ValueError("SYSTEM ownership required")

    if not entries:
        raise ValueError("Empty DACL rejected")

    for entry in entries:
        if not validate_hybrid_acl_sid(network, entry["sid"]):
            raise ValueError("Unauthorized ACL principal")

    return owner, entries
