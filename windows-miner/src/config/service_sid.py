"""Deterministic Windows service SID calculation."""

import hashlib
import re
import struct

from .service_identity import build_service_identity


def calculate_service_sid(service_name: str) -> str:
    if (
        type(service_name) is not str
        or not re.fullmatch(
            r"[A-Za-z0-9-]{1,256}", service_name
        )
    ):
        raise ValueError("Invalid service name")

    digest = hashlib.sha1(
        service_name.upper().encode("utf-16-le")
    ).digest()

    values = struct.unpack("<5I", digest)

    return "S-1-5-80-" + "-".join(map(str, values))


def get_network_service_sids(network: str) -> tuple[str, str]:
    identity = build_service_identity(network)

    return (
        calculate_service_sid(identity.core_service),
        calculate_service_sid(identity.miner_service),
    )
