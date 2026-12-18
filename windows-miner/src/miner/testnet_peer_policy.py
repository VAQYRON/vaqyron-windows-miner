"""Explicit offline validation for opt-in VAQYRON TESTNET peer endpoints."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from miner.foundation import CHAIN_TYPE


TESTNET_P2P_PORT = 39733
LOCAL_TESTNET_NODE1_RPC_PORT = 39732
LOCAL_TESTNET_NODE2_P2P_PORT = 39735
LOCAL_TESTNET_NODE2_ENDPOINT = f"127.0.0.1:{LOCAL_TESTNET_NODE2_P2P_PORT}"


@dataclass(frozen=True)
class TestnetPeerEndpoint:
    address: str
    port: int

    def __post_init__(self) -> None:
        if (
            not isinstance(self.address, str)
            or not self.address
            or "%" in self.address
        ):
            raise ValueError("peer address must be a numeric IP literal")
        try:
            address = ipaddress.ip_address(self.address)
        except ValueError as exc:
            raise ValueError("peer address must be a numeric IP literal") from exc
        if (
            not address.is_global
            or address.is_unspecified
            or address.is_multicast
            or address.is_loopback
            or address.is_link_local
        ):
            raise ValueError("peer address must identify a public unicast endpoint")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError(
                "peer port must be a valid TESTNET port"
            )
        object.__setattr__(self, "address", str(address))

    @classmethod
    def parse(cls, value: str) -> TestnetPeerEndpoint:
        if (
            not isinstance(value, str)
            or not value
            or len(value) > 64
            or not value.isascii()
            or any(character.isspace() for character in value)
        ):
            raise ValueError("peer endpoint must be a numeric IP and port")
        if value.startswith("["):
            end = value.find("]")
            if end < 0 or value[end + 1 : end + 2] != ":":
                raise ValueError("IPv6 peer endpoint must use [address]:port")
            address = value[1:end]
            port_text = value[end + 2 :]
            try:
                if ipaddress.ip_address(address).version != 6:
                    raise ValueError("bracketed peer address must be IPv6")
            except ValueError as exc:
                raise ValueError("bracketed peer address must be IPv6") from exc
        else:
            if value.count(":") != 1:
                raise ValueError("IPv4 peer endpoint must use address:port")
            address, port_text = value.rsplit(":", 1)
            try:
                if ipaddress.ip_address(address).version != 4:
                    raise ValueError("peer address must be IPv4")
            except ValueError as exc:
                raise ValueError("peer address must be IPv4") from exc
        if not 1 <= len(port_text) <= 5 or not port_text.isdecimal():
            raise ValueError("peer port must be decimal")
        return cls(address, int(port_text, 10))

    def as_core_argument(self) -> str:
        try:
            address = ipaddress.ip_address(self.address)
        except ValueError as exc:
            raise ValueError("peer address must be a numeric IP literal") from exc
        host = f"[{address}]" if address.version == 6 else str(address)
        return f"-connect={host}:{self.port}"


@dataclass(frozen=True)
class ApprovedTestnetPeerConfig:
    network: str
    endpoints: tuple[TestnetPeerEndpoint, ...]
    p2p_port: int = TESTNET_P2P_PORT

    def __post_init__(self) -> None:
        if type(self.network) is not str or self.network != CHAIN_TYPE:
            raise ValueError("peer configuration must be for VAQYRON TESTNET")
        if type(self.endpoints) is not tuple or not self.endpoints:
            raise ValueError("at least one explicitly approved TESTNET peer is required")
        if any(type(endpoint) is not TestnetPeerEndpoint for endpoint in self.endpoints):
            raise ValueError("peer configuration contains an invalid endpoint")
        if (
            type(self.p2p_port) is not int
            or not 1 <= self.p2p_port <= 65535
            or any(endpoint.port != self.p2p_port for endpoint in self.endpoints)
        ):
            raise ValueError("peer endpoints do not match the profile P2P port")
        normalized = tuple((endpoint.address, endpoint.port) for endpoint in self.endpoints)
        if len(set(normalized)) != len(normalized):
            raise ValueError("peer configuration contains duplicate endpoints")

    @classmethod
    def from_strings(
        cls,
        network: str,
        endpoints: tuple[str, ...],
        *,
        p2p_port: int = TESTNET_P2P_PORT,
    ) -> ApprovedTestnetPeerConfig:
        if type(endpoints) is not tuple or not endpoints:
            raise ValueError("at least one explicitly approved TESTNET peer is required")
        return cls(
            network,
            tuple(TestnetPeerEndpoint.parse(endpoint) for endpoint in endpoints),
            p2p_port,
        )

    def core_arguments(self) -> tuple[str, ...]:
        return tuple(endpoint.as_core_argument() for endpoint in self.endpoints)


@dataclass(frozen=True)
class LocalTwoNodeTestnetPeerConfig:
    network: str
    endpoints: tuple[str, ...]

    def __post_init__(self) -> None:
        if type(self.network) is not str or self.network != CHAIN_TYPE:
            raise ValueError("peer configuration must be for VAQYRON TESTNET")
        if (
            type(self.endpoints) is not tuple
            or self.endpoints != (LOCAL_TESTNET_NODE2_ENDPOINT,)
        ):
            raise ValueError("local TESTNET profile requires its one fixed Node 2 peer")

    @classmethod
    def from_strings(
        cls, network: str, endpoints: tuple[str, ...]
    ) -> LocalTwoNodeTestnetPeerConfig:
        return cls(network, endpoints)

    def core_arguments(self) -> tuple[str, ...]:
        return (f"-connect={LOCAL_TESTNET_NODE2_ENDPOINT}",)
