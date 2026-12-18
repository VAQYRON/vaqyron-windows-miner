"""Explicitly gated Windows RPC client for isolated VAQYRON TESTNET Core."""

from __future__ import annotations

import base64
import errno
import ipaddress
import json
import os
import re
import select
import socket
import threading
import time
from contextlib import AbstractContextManager, ExitStack, contextmanager, nullcontext
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import quote

from miner.block_wire import MAX_BLOCK_SERIALIZED_SIZE
from miner.foundation import (
    CHAIN_TYPE,
    GENESIS_HASH,
    POW_LIMIT,
    VAQYRON_TESTNET_IDENTITY,
    decode_compact_target,
)
from miner.rpc_client import (
    MAX_RESPONSE_BYTES,
    BlockTemplate,
    ChainIdentityError,
    CookieCredentialError,
    RpcAuthenticationError,
    RpcClientError,
    RpcProtocolError,
    RpcTimeoutError,
    TestnetRpcClient,
    WalletOwnedPayout,
    _HEX_32,
    _HEX_4,
    _reject_duplicate_keys,
    _require_hash,
    _require_int,
    _require_object,
    validate_wallet_payout,
)
from miner.windows_rpc_identity import (
    CoreRpcProfile,
    LOCAL_NODE_VERIFICATION_RPC_METHODS,
    READ_ONLY_RPC_METHODS,
    READ_ONLY_NO_WALLET_RPC_METHODS,
    WindowsIdentityError,
    WindowsRpcIdentityVerifier,
)


_ROOT_METHODS = frozenset(
    {
        "getblockchaininfo",
        "getblockhash",
        "getmininginfo",
        "getblocktemplate",
        "getblock",
        "submitblock",
    }
)
_WALLET_METHODS = frozenset({"getwalletinfo", "getaddressinfo"})
_READ_ONLY_WALLET_METHODS = _WALLET_METHODS & READ_ONLY_RPC_METHODS
_READ_ONLY_ROOT_METHODS = READ_ONLY_RPC_METHODS - _READ_ONLY_WALLET_METHODS
_NO_WALLET_ROOT_METHODS = READ_ONLY_NO_WALLET_RPC_METHODS
_MAX_REQUEST_BYTES = MAX_BLOCK_SERIALIZED_SIZE * 2 + 4096
_MAX_HEADER_BYTES = 64 * 1024
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")


def _validate_independent_miner_password(password: str) -> bool:
    from miner.windows_rpc_identity import _valid_independent_miner_password
    return _valid_independent_miner_password(password)


class LiveRpcDisabledError(RuntimeError):
    """Raised when the explicit live TESTNET gate is not enabled."""


class LiveRpcSecurityError(RuntimeError):
    """Sanitized Windows endpoint or cookie trust failure."""


class StaleTemplateError(RuntimeError):
    """The active TESTNET template changed before block submission."""


class IndependentBlockState(str, Enum):
    NODE1_ACCEPTED = "NODE1_ACCEPTED"
    NODE2_CONFIRMED = "NODE2_CONFIRMED"
    NODE2_PENDING = "NODE2_PENDING"
    NODE2_REJECTED = "NODE2_REJECTED"
    VERIFICATION_ERROR = "VERIFICATION_ERROR"


@dataclass(frozen=True)
class IndependentBlockVerificationReport:
    states: tuple[IndependentBlockState, ...]

    @property
    def final_state(self) -> IndependentBlockState:
        return self.states[-1]


class Node2VerificationAdapter(Protocol):
    def verify_independent_block_status(
        self,
        block_hash: str,
        height: int,
        cancellation: threading.Event | None = None,
    ) -> IndependentBlockState: ...


@dataclass(frozen=True)
class OfflineNode2VerificationAdapter:
    """Ephemeral offline-only mock; it has no RPC, credentials or network path."""

    block_hash: str
    height: int
    state: IndependentBlockState
    offline_only: bool = True

    def verify_independent_block_status(
        self,
        block_hash: str,
        height: int,
        cancellation: threading.Event | None = None,
    ) -> IndependentBlockState:
        if (
            self.offline_only is not True
            or type(block_hash) is not str
            or block_hash != self.block_hash
            or type(height) is not int
            or height != self.height
        ):
            return IndependentBlockState.VERIFICATION_ERROR
        return self.state


class LiveRpcConnection(Protocol):
    @property
    def socket(self) -> socket.socket: ...

    def exchange(
        self,
        request: bytes,
        *,
        deadline: float,
        cancellation: threading.Event,
    ) -> tuple[int, dict[str, str], bytes]: ...


class LiveRpcConnector(Protocol):
    def connect(
        self,
        host: str,
        port: int,
        *,
        deadline: float,
        cancellation: threading.Event,
    ) -> AbstractContextManager[LiveRpcConnection]: ...


@dataclass(frozen=True)
class _Endpoint:
    host: str
    port: int

    def __post_init__(self) -> None:
        try:
            address = ipaddress.ip_address(self.host)
        except ValueError as exc:
            raise ValueError("RPC host must be a numeric loopback address") from exc
        if str(address) != "127.0.0.1":
            raise ValueError("live TESTNET RPC requires IPv4 loopback")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError("an explicit RPC port is required")


@dataclass(frozen=True)
class _RpcMethodPolicy:
    root_methods: frozenset[str]
    wallet_methods: frozenset[str]


_WRITE_METHOD_POLICY = _RpcMethodPolicy(_ROOT_METHODS, _WALLET_METHODS)
_READ_ONLY_METHOD_POLICY = _RpcMethodPolicy(
    _READ_ONLY_ROOT_METHODS, _READ_ONLY_WALLET_METHODS
)
_WALLET_PREPARATION_METHOD_POLICY = _RpcMethodPolicy(
    frozenset(
        {
            "getblockchaininfo",
            "getblockhash",
            "stop",
            "backupwallet",
            "createwallet",
            "getaddressinfo",
            "getnewaddress",
            "getwalletinfo",
            "listwalletdir",
            "loadwallet",
        }
    ),
    frozenset(
        {
            "backupwallet",
            "createwallet",
            "getaddressinfo",
            "getnewaddress",
            "getwalletinfo",
            "listwalletdir",
            "loadwallet",
        }
    ),
)
_NO_WALLET_METHOD_POLICY = _RpcMethodPolicy(
    _NO_WALLET_ROOT_METHODS,
    frozenset(),
)
_LOCAL_NODE_VERIFICATION_METHOD_POLICY = _RpcMethodPolicy(
    LOCAL_NODE_VERIFICATION_RPC_METHODS,
    frozenset(),
)


class LiveTestnetRpcClient:
    """Narrow live client; credentials are read only after listener attestation."""

    def __init__(
        self,
        *,
        host: str,
        port: int,
        wallet_name: str | None,
        identity: WindowsRpcIdentityVerifier,
        enabled: bool = False,
        timeout_seconds: float = 10.0,
        connector: LiveRpcConnector | None = None,
        clock=time.monotonic,
        rpc_credential_path: str | None = None,
        hybrid_peer_verifier=None,
        hybrid_configuration=None,
        hybrid_pre_start=None,
        isolated_credential_provider=None,
        isolated_activation_session=None,
    ):
        if enabled is not True:
            raise LiveRpcDisabledError("live TESTNET RPC requires explicit opt-in")
        if type(identity) is not WindowsRpcIdentityVerifier:
            raise LiveRpcDisabledError("a Windows listener identity verifier is required")
        if type(self) is _ReadOnlyLiveTestnetRpcClient:
            expected_profile = identity.profile
            if expected_profile not in (
                CoreRpcProfile.READ_ONLY_NO_WALLET,
                CoreRpcProfile.READ_ONLY_EXISTING_WALLET,
                CoreRpcProfile.LOCAL_TWO_NODE_VERIFIER,
            ):
                raise LiveRpcDisabledError(
                    "read-only RPC client requires an attested read-only Core profile"
                )
        else:
            expected_profile = identity.profile
            if expected_profile not in (
                CoreRpcProfile.TESTNET_SUBMISSION,
                CoreRpcProfile.LOCAL_TWO_NODE_TESTNET,
                CoreRpcProfile.TESTNET_WALLET_PREPARATION,
                CoreRpcProfile.LOCAL_TWO_NODE_WALLET_PREPARATION,
            ):
                raise LiveRpcDisabledError(
                    "RPC client and attested Core profile do not match"
                )
        if (
            getattr(identity._expectation, "independent_route", False)
            and rpc_credential_path is None
        ):
            raise LiveRpcDisabledError(
                "independent RPC requires a dedicated credential path"
            )
        if rpc_credential_path is not None:
            credential_path = Path(rpc_credential_path)
            if (
                not credential_path.is_absolute()
                or ".." in credential_path.parts
            ):
                raise LiveRpcDisabledError(
                    "independent RPC credential path is invalid"
                )
            if (
                not getattr(identity._expectation, "independent_route", False)
                or getattr(identity._expectation, "rpc_credential_path", None)
                != credential_path
            ):
                raise LiveRpcDisabledError(
                    "RPC credential path does not match the independent identity"
                )
        self._rpc_credential_path = (
            None if rpc_credential_path is None else credential_path
        )
        if hybrid_peer_verifier is not None:
            if not callable(getattr(hybrid_peer_verifier, "verify_connected_rpc_peer", None)):
                raise LiveRpcDisabledError(
                    "Hybrid connected RPC peer verifier is incomplete"
                )
            from config.hybrid_runtime import HybridRuntimeConfiguration
            from miner.windows_hybrid_verification import HybridPreStartEvidence
            if (
                type(hybrid_configuration) is not HybridRuntimeConfiguration
                or type(hybrid_pre_start) is not HybridPreStartEvidence
            ):
                raise LiveRpcDisabledError(
                    "Hybrid connected RPC peer evidence is incomplete"
                )
        if isolated_credential_provider is not None:
            from installer.hybrid_activation_gate import (
                IsolatedTestnetActivationSession,
            )
            from installer.isolated_rpc_credentials import (
                IsolatedRpcCredentialProvider,
            )
            isolated_configuration = getattr(
                isolated_credential_provider,
                "configuration",
                None,
            )
            if (
                type(isolated_credential_provider)
                is not IsolatedRpcCredentialProvider
                or type(isolated_activation_session)
                is not IsolatedTestnetActivationSession
                or isolated_activation_session.configuration
                is not isolated_configuration
                or isolated_activation_session.authorization_type
                != "execution"
                or isolated_activation_session.ledger.run_id
                != isolated_configuration.run_id
                or host != isolated_configuration.rpc_host
                or port != isolated_configuration.rpc_port
                or wallet_name != isolated_configuration.wallet_name
                or rpc_credential_path is not None
            ):
                raise LiveRpcDisabledError(
                    "Signed isolated TESTNET credential binding is invalid"
                )
        elif isolated_activation_session is not None:
            raise LiveRpcDisabledError(
                "Isolated TESTNET activation session requires its provider"
            )
        self._hybrid_peer_verifier = hybrid_peer_verifier
        self._hybrid_configuration = hybrid_configuration
        self._hybrid_pre_start = hybrid_pre_start
        self._isolated_credential_provider = isolated_credential_provider
        self._isolated_activation_session = isolated_activation_session
        self._endpoint = _Endpoint(host, port)
        if expected_profile in (
            CoreRpcProfile.READ_ONLY_NO_WALLET,
            CoreRpcProfile.LOCAL_TWO_NODE_VERIFIER,
        ):
            if wallet_name is not None or identity.wallet_name is not None:
                raise LiveRpcDisabledError(
                    "no-wallet read-only RPC profile cannot select a wallet"
                )
        else:
            if (
                not isinstance(wallet_name, str)
                or not wallet_name
                or len(wallet_name) > 64
                or any(ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-" for ch in wallet_name)
                or wallet_name in (".", "..")
            ):
                raise ValueError("wallet name is invalid")
            if identity.wallet_name != wallet_name:
                raise LiveRpcDisabledError(
                    "RPC wallet does not match the attested Core profile"
                )
        if type(timeout_seconds) not in (int, float) or not 0 < timeout_seconds <= 30:
            raise ValueError("total RPC deadline must be greater than 0 and at most 30 seconds")
        self._wallet_name = wallet_name
        self._profile = expected_profile
        self._identity = identity
        self._connector = connector or _SocketConnector()
        self._timeout_seconds = float(timeout_seconds)
        self._clock = clock
        self._request_id = 0
        self._request_lock = threading.Lock()

    @classmethod
    def _create_read_only(cls, **kwargs) -> LiveTestnetRpcClient:
        if cls is not LiveTestnetRpcClient:
            raise TypeError("read-only client factory is internal to LiveTestnetRpcClient")
        return _ReadOnlyLiveTestnetRpcClient(**kwargs)

    def _rpc_method_policy(self) -> _RpcMethodPolicy:
        if type(self) is _ReadOnlyLiveTestnetRpcClient:
            if self._profile is CoreRpcProfile.READ_ONLY_NO_WALLET:
                return _NO_WALLET_METHOD_POLICY
            if self._profile is CoreRpcProfile.LOCAL_TWO_NODE_VERIFIER:
                return _LOCAL_NODE_VERIFICATION_METHOD_POLICY
            return _READ_ONLY_METHOD_POLICY
        if self._profile in (
            CoreRpcProfile.TESTNET_WALLET_PREPARATION,
            CoreRpcProfile.LOCAL_TWO_NODE_WALLET_PREPARATION,
        ):
            return _WALLET_PREPARATION_METHOD_POLICY
        return _WRITE_METHOD_POLICY

    @property
    def profile(self) -> CoreRpcProfile:
        return self._profile

    @property
    def wallet_name(self) -> str | None:
        return self._wallet_name

    def call_wallet_preparation_rpc(
        self,
        method: str,
        params: list[Any] | dict[str, Any] | None = None,
        *,
        wallet: bool = False,
        cancellation: threading.Event | None = None,
    ) -> Any:
        if self._profile not in (
            CoreRpcProfile.TESTNET_WALLET_PREPARATION,
            CoreRpcProfile.LOCAL_TWO_NODE_WALLET_PREPARATION,
        ):
            raise LiveRpcDisabledError(
                "wallet preparation RPC is disabled by the attested Core profile"
            )
        event = _cancellation_event(cancellation)
        deadline = self._clock() + self._timeout_seconds
        return self._call(
            method,
            params,
            wallet=wallet,
            deadline=deadline,
            cancellation=event,
        )

    @property
    def miner_cookie_reader_sid(self) -> str:
        return self._identity.miner_cookie_reader_sid

    def get_testnet_template(
        self, cancellation: threading.Event | None = None
    ) -> BlockTemplate:
        event = _cancellation_event(cancellation)
        deadline = self._clock() + self._timeout_seconds
        return self._get_testnet_template(deadline, event)

    def _get_testnet_template(
        self, deadline: float, event: threading.Event
    ) -> BlockTemplate:
        for attempt in range(3):
            try:
                return self._get_testnet_template_once(deadline, event)
            except ChainIdentityError as exc:
                if attempt == 0 and exc.stage in {
                    "template_parent_identity",
                    "mining_height_identity",
                }:
                    continue
                raise
            except RpcProtocolError as exc:
                if (
                    attempt < 2
                    and str(exc) == "template bits disagree with getmininginfo"
                ):
                    continue
                raise
        raise AssertionError("bounded template identity retry was exhausted")

    def _get_testnet_template_once(
        self, deadline: float, event: threading.Event
    ) -> BlockTemplate:
        chain_info = _require_object(
            self._call("getblockchaininfo", deadline=deadline, cancellation=event),
            "getblockchaininfo",
        )
        if chain_info.get("chain") != CHAIN_TYPE:
            raise ChainIdentityError(
                "node chain is not VAQYRON TESTNET",
                method="getblockchaininfo",
                stage="chain_identity",
                chain_name=chain_info.get("chain"),
                blockchain_height=chain_info.get("blocks"),
                best_block_hash=chain_info.get("bestblockhash"),
            )
        blocks = _require_int(chain_info.get("blocks"), "blockchain height", 0, 2**31 - 1)
        best_hash = _require_hash(chain_info.get("bestblockhash"), "best block hash")
        genesis = _require_hash(
            self._call("getblockhash", [0], deadline=deadline, cancellation=event),
            "genesis block hash",
        )
        if genesis != GENESIS_HASH:
            raise ChainIdentityError(
                "node genesis does not match VAQYRON TESTNET",
                method="getblockhash",
                stage="genesis_identity",
                chain_name=chain_info.get("chain"),
                blockchain_height=blocks,
                best_block_hash=best_hash,
            )
        mining_info = _require_object(
            self._call("getmininginfo", deadline=deadline, cancellation=event),
            "getmininginfo",
        )
        if mining_info.get("chain") != CHAIN_TYPE:
            raise ChainIdentityError(
                "mining RPC reports a different chain",
                method="getmininginfo",
                stage="mining_chain_identity",
                chain_name=mining_info.get("chain"),
                blockchain_height=blocks,
                best_block_hash=best_hash,
            )
        if _require_int(mining_info.get("blocks"), "mining height", 0, 2**31 - 1) != blocks:
            raise ChainIdentityError(
                "blockchain and mining RPC heights disagree",
                method="getmininginfo",
                stage="mining_height_identity",
                chain_name=chain_info.get("chain"),
                blockchain_height=blocks,
                best_block_hash=best_hash,
            )
        next_block = _require_object(mining_info.get("next"), "next-block mining info")
        if _require_int(next_block.get("height"), "next-block height", 1, 2**31 - 1) != blocks + 1:
            raise ChainIdentityError(
                "mining RPC next height is inconsistent",
                method="getmininginfo",
                stage="mining_next_height_identity",
                chain_name=chain_info.get("chain"),
                blockchain_height=blocks,
                best_block_hash=best_hash,
            )
        bits = next_block.get("bits")
        if not isinstance(bits, str) or not _HEX_4.fullmatch(bits):
            raise RpcProtocolError("next-block bits must be eight hexadecimal characters")
        response = _require_object(
            self._call(
                "getblocktemplate",
                [{"rules": ["segwit"]}],
                deadline=deadline,
                cancellation=event,
            ),
            "getblocktemplate",
        )
        try:
            template = TestnetRpcClient._parse_template(response, blocks, best_hash, bits)
        except ChainIdentityError as exc:
            raise ChainIdentityError(
                str(exc),
                method="getblocktemplate",
                stage="template_parent_identity",
                chain_name=chain_info.get("chain"),
                blockchain_height=blocks,
                best_block_hash=best_hash,
                template_height=response.get("height"),
                template_previousblockhash=response.get("previousblockhash"),
            ) from exc
        if template.network != VAQYRON_TESTNET_IDENTITY:
            raise ChainIdentityError(
                "template is not bound to VAQYRON TESTNET",
                method="getblocktemplate",
                stage="template_network_identity",
                chain_name=chain_info.get("chain"),
                blockchain_height=blocks,
                best_block_hash=best_hash,
                template_height=response.get("height"),
                template_previousblockhash=response.get("previousblockhash"),
            )
        return template

    def get_wallet_payout(
        self, address: str, cancellation: threading.Event | None = None
    ) -> WalletOwnedPayout:
        if not {"getwalletinfo", "getaddressinfo"} <= self._rpc_method_policy().wallet_methods:
            raise ValueError("wallet reads are disabled by the attested Core profile")
        if not isinstance(address, str) or not address or len(address) > 128:
            raise ValueError("wallet address is malformed")
        event = _cancellation_event(cancellation)
        deadline = self._clock() + self._timeout_seconds
        chain_info = _require_object(
            self._call("getblockchaininfo", deadline=deadline, cancellation=event),
            "getblockchaininfo",
        )
        if chain_info.get("chain") != CHAIN_TYPE:
            raise ChainIdentityError(
                "wallet node is not VAQYRON TESTNET",
                method="getblockchaininfo",
                stage="wallet_chain_identity",
                chain_name=chain_info.get("chain"),
                blockchain_height=chain_info.get("blocks"),
                best_block_hash=chain_info.get("bestblockhash"),
            )
        genesis = _require_hash(
            self._call("getblockhash", [0], deadline=deadline, cancellation=event),
            "wallet node genesis",
        )
        wallet_info = _require_object(
            self._call(
                "getwalletinfo",
                wallet=True,
                deadline=deadline,
                cancellation=event,
            ),
            "getwalletinfo",
        )
        address_info = _require_object(
            self._call(
                "getaddressinfo",
                [address],
                wallet=True,
                deadline=deadline,
                cancellation=event,
            ),
            "getaddressinfo",
        )
        try:
            return validate_wallet_payout(
                chain_info=chain_info,
                genesis_hash=genesis,
                wallet_name=self._wallet_name,
                requested_address=address,
                wallet_info=wallet_info,
                address_info=address_info,
            )
        except ChainIdentityError as exc:
            raise ChainIdentityError(
                str(exc),
                method="getblockhash",
                stage="wallet_genesis_identity",
                chain_name=chain_info.get("chain"),
                blockchain_height=chain_info.get("blocks"),
                best_block_hash=chain_info.get("bestblockhash"),
            ) from exc

    def submit_block(
        self,
        block_hex: str,
        template: BlockTemplate,
        cancellation: threading.Event | None = None,
    ) -> str | None:
        if "submitblock" not in self._rpc_method_policy().root_methods:
            raise ValueError("RPC method is not in the live TESTNET allowlist")
        if not _is_well_formed_testnet_template(template):
            raise ValueError("submission requires a validated VAQYRON TESTNET template")
        if (
            not isinstance(block_hex, str)
            or not block_hex
            or len(block_hex) > MAX_BLOCK_SERIALIZED_SIZE * 2
            or len(block_hex) % 2
            or any(ch not in "0123456789abcdefABCDEF" for ch in block_hex)
        ):
            raise RpcProtocolError("candidate block encoding is invalid or oversized")
        block = bytes.fromhex(block_hex)
        if (
            len(block) < 80
            or int.from_bytes(block[:4], "little") != template.version
            or block[4:36] != bytes.fromhex(template.previous_block_hash)[::-1]
            or int.from_bytes(block[72:76], "little") != template.compact_target
        ):
            raise RpcProtocolError("candidate block header does not match the TESTNET template")
        event = _cancellation_event(cancellation)
        deadline = self._clock() + self._timeout_seconds
        current = self._get_testnet_template(deadline, event)
        if not _same_testnet_template(template, current):
            raise StaleTemplateError("TESTNET template changed; candidate was not submitted")
        result = self._call(
            "submitblock",
            [block_hex.lower()],
            deadline=deadline,
            cancellation=event,
        )
        if result is not None and not isinstance(result, str):
            raise RpcProtocolError("submitblock returned an unsupported result")
        return result

    def get_block_confirmation(
        self,
        block_hash: str,
        height: int,
        cancellation: threading.Event | None = None,
    ) -> bool:
        try:
            return (
                self._get_block_confirmation_status(
                    block_hash,
                    height,
                    cancellation,
                )
                is IndependentBlockState.NODE2_CONFIRMED
            )
        except (RpcClientError, LiveRpcSecurityError, OSError, TimeoutError):
            return False

    def _get_block_confirmation_status(
        self,
        block_hash: str,
        height: int,
        cancellation: threading.Event | None = None,
    ) -> IndependentBlockState:
        expected_hash = _require_hash(block_hash, "candidate block hash")
        expected_height = _require_int(height, "candidate block height", 1, 2**31 - 1)
        event = _cancellation_event(cancellation)
        deadline = self._clock() + self._timeout_seconds
        chain_info = _require_object(
            self._call("getblockchaininfo", deadline=deadline, cancellation=event),
            "getblockchaininfo",
        )
        if chain_info.get("chain") != CHAIN_TYPE:
            return IndependentBlockState.NODE2_REJECTED
        genesis = _require_hash(
            self._call("getblockhash", [0], deadline=deadline, cancellation=event),
            "genesis block hash",
        )
        if genesis != GENESIS_HASH:
            return IndependentBlockState.NODE2_REJECTED
        blocks = _require_int(
            chain_info.get("blocks"), "blockchain height", 0, 2**31 - 1
        )
        if blocks < expected_height:
            return IndependentBlockState.NODE2_PENDING
        active_hash = _require_hash(
            self._call(
                "getblockhash",
                [expected_height],
                deadline=deadline,
                cancellation=event,
            ),
            "active-chain block hash",
        )
        if active_hash != expected_hash:
            return IndependentBlockState.NODE2_REJECTED
        block = _require_object(
            self._call(
                "getblock",
                [expected_hash, 1],
                deadline=deadline,
                cancellation=event,
            ),
            "getblock",
        )
        block_hash_value = _require_hash(block.get("hash"), "block hash")
        block_height = _require_int(
            block.get("height"), "block height", 1, 2**31 - 1
        )
        confirmations = _require_int(
            block.get("confirmations"), "block confirmations", 0, 2**31 - 1
        )
        if (
            block_hash_value != expected_hash
            or block_height != expected_height
            or confirmations < 1
        ):
            return IndependentBlockState.NODE2_REJECTED
        active_hash_after_fetch = _require_hash(
            self._call(
                "getblockhash",
                [expected_height],
                deadline=deadline,
                cancellation=event,
            ),
            "active-chain block hash",
        )
        if active_hash_after_fetch != expected_hash:
            return IndependentBlockState.NODE2_REJECTED
        return IndependentBlockState.NODE2_CONFIRMED

    def verify_independent_block_status(
        self,
        block_hash: str,
        height: int,
        cancellation: threading.Event | None = None,
    ) -> IndependentBlockState:
        if (
            type(self) is not _ReadOnlyLiveTestnetRpcClient
            or self.profile is not CoreRpcProfile.LOCAL_TWO_NODE_VERIFIER
        ):
            raise LiveRpcDisabledError(
                "independent block verification requires the read-only Node 2 profile"
            )
        try:
            return self._get_block_confirmation_status(
                block_hash,
                height,
                cancellation,
            )
        except RpcTimeoutError:
            return IndependentBlockState.NODE2_PENDING
        except RpcProtocolError as exc:
            if (
                exc.category == "json_rpc_error"
                and exc.rpc_error_code == -28
            ):
                return IndependentBlockState.NODE2_PENDING
            return IndependentBlockState.VERIFICATION_ERROR
        except (RpcClientError, LiveRpcSecurityError):
            return IndependentBlockState.VERIFICATION_ERROR
        except (OSError, TimeoutError):
            return IndependentBlockState.NODE2_PENDING

    def verify_independent_block(
        self,
        block_hash: str,
        height: int,
        cancellation: threading.Event | None = None,
    ) -> bool:
        return (
            self.verify_independent_block_status(block_hash, height, cancellation)
            is IndependentBlockState.NODE2_CONFIRMED
        )

    def _verify_hybrid_peer(self, sock):
        try:
            local = sock.getsockname()
            peer = sock.getpeername()
            return self._hybrid_peer_verifier.verify_connected_rpc_peer(
                self._hybrid_configuration,
                self._hybrid_pre_start,
                local_address=peer[0],
                local_port=peer[1],
                remote_address=local[0],
                remote_port=local[1],
            )
        except Exception as exc:
            raise LiveRpcSecurityError(
                "Hybrid connected RPC peer identity failed"
            ) from exc

    def _is_genuine_miner_shutdown_abort(
        self,
        exc: Exception,
        cancellation: threading.Event | None,
    ) -> bool:
        if cancellation is None or not cancellation.is_set():
            return False
        from miner.windows_hybrid_verification import (
            HybridVerificationStageError,
            NativeServiceProcess,
        )
        if (
            type(exc) is not HybridVerificationStageError
            or exc.diagnostic_stage != "service_host_process_verification"
        ):
            return False
        api = getattr(self._hybrid_peer_verifier, "_api", None)
        query_service = getattr(api, "query_service_process", None)
        if not callable(query_service):
            return False
        miner_service = self._hybrid_configuration.services.miner_service
        try:
            service = query_service(miner_service)
        except Exception:
            return False
        return (
            type(service) is NativeServiceProcess
            and service.service_name == miner_service
            and service.process_id == os.getpid()
            and service.state == "stop_pending"
        )

    def _read_hybrid_miner_credentials(
        self,
        cancellation: threading.Event | None = None,
    ) -> tuple[str, str]:
        from miner.windows_hybrid_verification import (
            _read_authenticated_role_rpc_credentials,
        )
        expected_path = str(self._hybrid_configuration.miner_rpc_credentials)
        if (
            os.path.normcase(os.path.normpath(self._rpc_credential_path))
            != os.path.normcase(os.path.normpath(expected_path))
        ):
            raise LiveRpcSecurityError(
                "Hybrid Miner RPC credential path mismatch"
            )
        try:
            return _read_authenticated_role_rpc_credentials(
                self._hybrid_peer_verifier,
                self._hybrid_configuration,
                self._hybrid_pre_start,
                role="miner",
            )
        except Exception as exc:
            if self._is_genuine_miner_shutdown_abort(exc, cancellation):
                raise RpcTimeoutError(
                    "RPC request was cancelled during Miner service shutdown"
                ) from exc
            raise LiveRpcSecurityError(
                "Hybrid authenticated Miner RPC credentials failed verification"
            ) from exc

    def _call(
        self,
        method: str,
        params: list[Any] | dict[str, Any] | None = None,
        *,
        wallet: bool = False,
        deadline: float,
        cancellation: threading.Event,
    ) -> Any:
        allowed = (
            self._rpc_method_policy().wallet_methods
            if wallet
            else self._rpc_method_policy().root_methods
        )
        if method not in allowed:
            raise ValueError("RPC method is not in the live TESTNET allowlist")
        route = (
            "/wallet/" + quote(self._wallet_name, safe="")
            if wallet
            else "/"
        )
        with self._request_lock:
            self._request_id += 1
            request_id = self._request_id
        try:
            body = json.dumps(
                {
                    "jsonrpc": "1.0",
                    "id": request_id,
                    "method": method,
                    "params": params if params is not None else [],
                },
                separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise RpcProtocolError("RPC request parameters are invalid") from exc
        if len(body) > _MAX_REQUEST_BYTES:
            raise RpcProtocolError("RPC request exceeds the configured size limit")
        _check_deadline(deadline, cancellation, self._clock)

        try:
            with self._connector.connect(
                self._endpoint.host,
                self._endpoint.port,
                deadline=deadline,
                cancellation=cancellation,
            ) as connection:
                attestation = (
                    nullcontext()
                    if self._hybrid_peer_verifier is not None
                    else self._identity.attest_connection(
                        connection.socket,
                        host=self._endpoint.host,
                        port=self._endpoint.port,
                    )
                )
                with attestation, ExitStack() as credential_leases:
                    _check_deadline(deadline, cancellation, self._clock)
                    verified_socket = connection.socket
                    if self._hybrid_peer_verifier is not None:
                        owner = self._verify_hybrid_peer(verified_socket)
                    if self._isolated_credential_provider is not None:
                        isolated_configuration = (
                            self._isolated_credential_provider.configuration
                        )
                        username, password = (
                            self._isolated_credential_provider.read_for_operation(
                                self._isolated_activation_session,
                                role="miner",
                                operation="mining-authorize",
                            )
                        )
                        if (
                            username
                            != isolated_configuration.miner_rpc_identity
                            or not re.fullmatch(
                                r"[A-Za-z0-9_-]{43}",
                                password,
                            )
                        ):
                            raise CookieCredentialError("malformed")
                    elif self._rpc_credential_path is not None:
                        if self._hybrid_peer_verifier is not None:
                            _check_deadline(deadline, cancellation, self._clock)
                            username, password = (
                                self._read_hybrid_miner_credentials(
                                    cancellation=cancellation
                                )
                            )
                            _check_deadline(deadline, cancellation, self._clock)
                        else:
                            credential = credential_leases.enter_context(
                                self._identity.open_rpc_credentials()
                            )
                            _check_deadline(deadline, cancellation, self._clock)
                            credential_text = credential.read()
                            username, separator, password = (
                                credential_text.partition(":")
                            )
                            if (
                                not separator
                                or username != "vaqyron-independent-miner"
                                or not _validate_independent_miner_password(
                                    password
                                )
                                or credential_text.count(":") != 1
                            ):
                                raise CookieCredentialError("malformed")
                    else:
                        cookie = credential_leases.enter_context(self._identity.open_cookie())
                        _check_deadline(deadline, cancellation, self._clock)
                        cookie_text = cookie.read()
                        username, separator, password = cookie_text.partition(":")
                        if not separator or username != "__cookie__" or not password:
                            raise CookieCredentialError("malformed")
                    authorization = base64.b64encode(
                        f"{username}:{password}".encode("ascii")
                    ).decode("ascii")
                    request = _http_request(route, body, request_id, authorization)
                    if self._hybrid_peer_verifier is not None:
                        if self._verify_hybrid_peer(verified_socket) != owner:
                            raise LiveRpcSecurityError(
                                "Hybrid connected RPC peer changed before transmission"
                            )
                    if connection.socket is not verified_socket:
                        raise LiveRpcSecurityError("RPC connected socket changed before transmission")
                    _check_deadline(deadline, cancellation, self._clock)
                    status, headers, response_body = connection.exchange(
                        request,
                        deadline=deadline,
                        cancellation=cancellation,
                    )
                    _check_deadline(deadline, cancellation, self._clock)
        except WindowsIdentityError as exc:
            raise LiveRpcSecurityError(str(exc)) from exc
        except (OSError, TimeoutError) as exc:
            raise RpcTimeoutError("RPC connection or response timed out") from exc
        if (
            type(status) is not int
            or type(headers) is not dict
            or any(
                not isinstance(key, str) or not isinstance(value, str)
                for key, value in headers.items()
            )
            or type(response_body) is not bytes
            or len(response_body) > MAX_RESPONSE_BYTES
        ):
            raise RpcProtocolError("RPC transport returned a malformed or oversized response")
        if status == 401:
            raise RpcAuthenticationError("RPC authentication failed")
        if status != 200:
            raise RpcProtocolError(
                f"RPC returned HTTP status {status}",
                category="http_protocol",
                stage="http_response",
                method=method,
                http_status=status,
            )
        if headers.get("content-type", "").split(";", 1)[0].strip().casefold() != "application/json":
            raise RpcProtocolError(
                "RPC response content type is not JSON",
                category="http_protocol",
                stage="http_response",
                method=method,
            )
        try:
            envelope = json.loads(response_body, object_pairs_hook=_reject_duplicate_keys)
        except (RpcProtocolError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise RpcProtocolError(
                "RPC response is not valid JSON",
                category="malformed_json",
                stage="json_decode",
                method=method,
            ) from exc
        envelope = _require_object(envelope, "RPC response")
        if (
            type(envelope.get("id")) is not int
            or envelope["id"] != request_id
            or "result" not in envelope
            or "error" not in envelope
        ):
            raise RpcProtocolError("RPC response envelope does not match the request")
        if envelope["error"] is not None:
            error = envelope["error"]
            error_code = (
                error.get("code")
                if type(error) is dict and type(error.get("code")) is int
                else None
            )
            raise RpcProtocolError(
                f"RPC method {method} returned an error",
                category="json_rpc_error",
                stage="json_rpc_error",
                method=method,
                rpc_error_code=error_code,
            )
        _check_deadline(deadline, cancellation, self._clock)
        return envelope["result"]


class _ReadOnlyLiveTestnetRpcClient(LiveTestnetRpcClient):
    def submit_block(
        self,
        block_hex: str,
        template: BlockTemplate,
        cancellation: threading.Event | None = None,
    ) -> str | None:
        raise ValueError("RPC method is not in the live TESTNET allowlist")


def verify_node2_after_node1_acceptance(
    *,
    node1_accepted: bool,
    block_hash: str,
    height: int,
    node2_client: LiveTestnetRpcClient | OfflineNode2VerificationAdapter | None,
    cancellation: threading.Event | None = None,
) -> IndependentBlockVerificationReport:
    """Run the separately attested Node 2 check only after Node 1 acceptance."""
    if type(node1_accepted) is not bool:
        raise TypeError("Node 1 acceptance must be an explicit boolean")
    if not node1_accepted:
        return IndependentBlockVerificationReport(
            (IndependentBlockState.VERIFICATION_ERROR,)
        )
    try:
        _require_hash(block_hash, "candidate block hash")
        _require_int(height, "candidate block height", 1, 2**31 - 1)
    except RpcProtocolError:
        return IndependentBlockVerificationReport(
            (
                IndependentBlockState.NODE1_ACCEPTED,
                IndependentBlockState.VERIFICATION_ERROR,
            )
        )
    if node2_client is None:
        return IndependentBlockVerificationReport(
            (
                IndependentBlockState.NODE1_ACCEPTED,
                IndependentBlockState.NODE2_PENDING,
            )
        )
    if type(node2_client) is OfflineNode2VerificationAdapter:
        if node2_client.offline_only is not True:
            return IndependentBlockVerificationReport(
                (
                    IndependentBlockState.NODE1_ACCEPTED,
                    IndependentBlockState.VERIFICATION_ERROR,
                )
            )
    elif type(node2_client) is not _ReadOnlyLiveTestnetRpcClient:
        return IndependentBlockVerificationReport(
            (
                IndependentBlockState.NODE1_ACCEPTED,
                IndependentBlockState.VERIFICATION_ERROR,
            )
        )
    try:
        node2_status = node2_client.verify_independent_block_status(
            block_hash,
            height,
            cancellation,
        )
    except LiveRpcDisabledError:
        node2_status = IndependentBlockState.VERIFICATION_ERROR
    return IndependentBlockVerificationReport(
        (IndependentBlockState.NODE1_ACCEPTED, node2_status)
    )


def _cancellation_event(event: threading.Event | None) -> threading.Event:
    if event is None:
        return threading.Event()
    if type(event) is not threading.Event:
        raise TypeError("cancellation must be a threading.Event")
    return event


def _is_well_formed_testnet_template(template: BlockTemplate) -> bool:
    if (
        type(template) is not BlockTemplate
        or template.network != VAQYRON_TESTNET_IDENTITY
        or type(template.version) is not int
        or not -(2**31) <= template.version <= 2**31 - 1
        or type(template.height) is not int
        or not 1 <= template.height <= 2**31 - 1
        or type(template.previous_block_hash) is not str
        or not _HEX_32.fullmatch(template.previous_block_hash)
        or template.previous_block_hash != template.previous_block_hash.lower()
        or type(template.generation_id) is not str
        or not template.generation_id
        or len(template.generation_id) > 256
        or not template.generation_id.isascii()
        or any(ord(character) < 0x20 or ord(character) > 0x7E for character in template.generation_id)
        or type(template.compact_target) is not int
        or not 0 <= template.compact_target <= 0xFFFFFFFF
        or type(template.target) is not str
        or not _HEX_32.fullmatch(template.target)
        or template.target != template.target.lower()
    ):
        return False
    try:
        decoded_target = decode_compact_target(template.compact_target, POW_LIMIT)
    except ValueError:
        return False
    return int(template.target, 16) == decoded_target


def _same_testnet_template(expected: BlockTemplate, current: BlockTemplate) -> bool:
    return (
        _is_well_formed_testnet_template(expected)
        and _is_well_formed_testnet_template(current)
        and expected.height == current.height
        and expected.previous_block_hash == current.previous_block_hash
        and expected.generation_id == current.generation_id
        and expected.version == current.version
        and expected.compact_target == current.compact_target
        and expected.target == current.target
    )


def _check_deadline(
    deadline: float,
    cancellation: threading.Event,
    clock,
) -> None:
    if cancellation.is_set():
        raise RpcTimeoutError("RPC request was cancelled")
    if clock() >= deadline:
        raise RpcTimeoutError("RPC total deadline expired")


def _http_request(route: str, body: bytes, request_id: int, authorization: str) -> bytes:
    request = (
        f"POST {route} HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "Connection: close\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Authorization: Basic {authorization}\r\n"
        f"X-VAQYRON-Request-ID: {request_id}\r\n"
        "\r\n"
    ).encode("ascii") + body
    if len(request) > _MAX_REQUEST_BYTES + _MAX_HEADER_BYTES:
        raise RpcProtocolError("RPC request exceeds the configured size limit")
    return request


class _SocketConnector:
    def connect(
        self,
        host: str,
        port: int,
        *,
        deadline: float,
        cancellation: threading.Event,
    ) -> AbstractContextManager[LiveRpcConnection]:
        return _SocketConnection.open(
            host, port, deadline=deadline, cancellation=cancellation
        )


class _SocketConnection:
    def __init__(self, sock: socket.socket, clock):
        self._socket = sock
        self._clock = clock

    @property
    def socket(self) -> socket.socket:
        return self._socket

    @classmethod
    @contextmanager
    def open(
        cls,
        host: str,
        port: int,
        *,
        deadline: float,
        cancellation: threading.Event,
    ):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.setblocking(False)
            result = sock.connect_ex((host, port))
            if result not in (
                0,
                errno.EINPROGRESS,
                errno.EWOULDBLOCK,
                errno.EALREADY,
                10035,
                10036,
            ):
                raise OSError(result, "loopback connect failed")
            if result != 0:
                _wait_socket(sock, write=True, deadline=deadline, cancellation=cancellation, clock=time.monotonic)
                error = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if error:
                    raise OSError(error, "loopback connect failed")
            yield cls(sock, time.monotonic)
        finally:
            sock.close()

    def exchange(
        self,
        request: bytes,
        *,
        deadline: float,
        cancellation: threading.Event,
    ) -> tuple[int, dict[str, str], bytes]:
        self._send_all(request, deadline, cancellation)
        response = bytearray()
        header_end = -1
        while header_end < 0:
            if len(response) > _MAX_HEADER_BYTES:
                raise RpcProtocolError("RPC response headers exceed the configured size limit")
            response.extend(self._recv(4096, deadline, cancellation))
            header_end = response.find(b"\r\n\r\n")
            if not response and header_end < 0:
                raise RpcProtocolError("RPC response ended before its headers")
        if header_end + 4 > _MAX_HEADER_BYTES:
            raise RpcProtocolError("RPC response headers exceed the configured size limit")
        status, headers = _parse_http_headers(bytes(response[:header_end]))
        content_length = headers.get("content-length")
        if (
            content_length is None
            or not content_length.isascii()
            or not content_length.isdecimal()
        ):
            raise RpcProtocolError("RPC response Content-Length is missing or malformed")
        body_length = int(content_length)
        if body_length > MAX_RESPONSE_BYTES:
            raise RpcProtocolError("RPC response exceeds the configured size limit")
        if (
            "transfer-encoding" in headers
            or headers.get("content-encoding", "identity").casefold() != "identity"
        ):
            raise RpcProtocolError("RPC response uses unsupported transfer encoding")
        body_start = header_end + 4
        body = bytearray(response[body_start:])
        if len(body) > body_length:
            raise RpcProtocolError("RPC response contains trailing bytes")
        while len(body) < body_length:
            body.extend(self._recv(min(65536, body_length - len(body)), deadline, cancellation))
        return status, headers, bytes(body)

    def _send_all(
        self, data: bytes, deadline: float, cancellation: threading.Event
    ) -> None:
        offset = 0
        while offset < len(data):
            _wait_socket(
                self._socket,
                write=True,
                deadline=deadline,
                cancellation=cancellation,
                clock=self._clock,
            )
            try:
                sent = self._socket.send(data[offset:])
            except (BlockingIOError, InterruptedError):
                continue
            if sent <= 0:
                raise OSError("loopback RPC socket closed during request")
            offset += sent

    def _recv(
        self, size: int, deadline: float, cancellation: threading.Event
    ) -> bytes:
        while True:
            _wait_socket(
                self._socket,
                write=False,
                deadline=deadline,
                cancellation=cancellation,
                clock=self._clock,
            )
            try:
                data = self._socket.recv(size)
            except (BlockingIOError, InterruptedError):
                continue
            if not data:
                raise RpcProtocolError("RPC response ended before Content-Length bytes arrived")
            return data


def _wait_socket(
    sock: socket.socket,
    *,
    write: bool,
    deadline: float,
    cancellation: threading.Event,
    clock,
) -> None:
    while True:
        _check_deadline(deadline, cancellation, clock)
        remaining = deadline - clock()
        timeout = max(0.0, min(remaining, 0.1))
        readable, writable, exceptional = select.select(
            [] if write else [sock],
            [sock] if write else [],
            [sock],
            timeout,
        )
        if exceptional:
            raise OSError("loopback RPC socket failed")
        if (writable if write else readable):
            return


def _parse_http_headers(data: bytes) -> tuple[int, dict[str, str]]:
    try:
        lines = data.decode("iso-8859-1").split("\r\n")
    except UnicodeDecodeError as exc:
        raise RpcProtocolError("RPC response headers are malformed") from exc
    if not lines or len(lines[0]) > 128:
        raise RpcProtocolError("RPC HTTP status line is malformed")
    status_parts = lines[0].split(" ")
    if (
        len(status_parts) != 3
        or status_parts[0] not in ("HTTP/1.0", "HTTP/1.1")
        or not status_parts[1].isdigit()
        or len(status_parts[1]) != 3
    ):
        raise RpcProtocolError("RPC HTTP status line is malformed")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line or line[0] in " \t" or ":" not in line:
            raise RpcProtocolError("RPC HTTP header is malformed")
        name, value = line.split(":", 1)
        key = name.strip().casefold()
        if (
            not _HEADER_NAME_RE.fullmatch(name)
            or key in headers
            or any(ord(ch) < 0x20 and ch != "\t" for ch in value)
        ):
            raise RpcProtocolError("RPC HTTP response contains duplicate headers")
        headers[key] = value.strip()
    return int(status_parts[1]), headers
