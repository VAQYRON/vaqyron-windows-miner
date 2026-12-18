"""Read-only, loopback-only RPC access for VAQYRON TESTNET templates."""

from __future__ import annotations

import base64
import http.client
import ipaddress
import json
import os
import re
import socket
import stat
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

from miner.foundation import (
    CHAIN_TYPE,
    GENESIS_HASH,
    VAQYRON_TESTNET_IDENTITY,
    NetworkIdentity,
    consensus_profile_for_identity,
    decode_compact_target,
    validate_network_identity,
)
from miner.block_wire import (
    MAX_BLOCK_SERIALIZED_SIZE,
    MAX_BLOCK_SIGOPS_COST,
    MAX_BLOCK_WEIGHT,
    sha256d,
    validate_core_template_limits,
    validate_payout_script,
)


MAX_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_COOKIE_BYTES = 1024
_COOKIE_ERROR_CATEGORIES = frozenset(
    {"empty", "malformed", "missing", "oversized", "unreadable", "unsafe_file"}
)
_HEX_32 = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX_4 = re.compile(r"^[0-9a-fA-F]{8}$")
_HEX_NONCE_RANGE = re.compile(r"^[0-9a-fA-F]{16}$")
_ALLOWED_METHODS = frozenset(
    {"getblockchaininfo", "getblockhash", "getmininginfo", "getblocktemplate"}
)
CHAIN_IDENTITY_DIAGNOSTIC_METHODS = frozenset(
    {
        "getblockchaininfo",
        "getblockhash",
        "getmininginfo",
        "getblocktemplate",
    }
)
CHAIN_IDENTITY_DIAGNOSTIC_STAGES = frozenset(
    {
        "chain_identity",
        "genesis_identity",
        "mining_chain_identity",
        "mining_height_identity",
        "mining_next_height_identity",
        "template_parent_identity",
        "template_network_identity",
        "wallet_chain_identity",
        "wallet_genesis_identity",
    }
)
CHAIN_IDENTITY_DIAGNOSTIC_MESSAGES = frozenset(
    {
        "node chain is not VAQYRON TESTNET",
        "node genesis does not match VAQYRON TESTNET",
        "mining RPC reports a different chain",
        "blockchain and mining RPC heights disagree",
        "mining RPC next height is inconsistent",
        "template does not extend the verified active tip",
        "template is not bound to VAQYRON TESTNET",
        "RPC template is not bound to VAQYRON TESTNET",
        "wallet node is not VAQYRON TESTNET",
        "wallet node genesis does not match VAQYRON TESTNET",
        "Core is not on VAQYRON TESTNET",
        "Core genesis does not match VAQYRON TESTNET",
    }
)
_RPC_ERROR_CATEGORIES = frozenset(
    {
        "http_protocol",
        "malformed_json",
        "envelope_validation",
        "json_rpc_error",
        "template_validation",
        "unexpected",
    }
)
_RPC_ERROR_STAGES = frozenset(
    {
        "http_response",
        "json_decode",
        "json_rpc_envelope",
        "json_rpc_error",
        "template_validation",
        "unknown",
    }
)
_RPC_ERROR_FIELDS = frozenset(
    {
        "bits",
        "target",
    }
)
_MIN_RPC_ERROR_CODE = -(1 << 31)
_MAX_RPC_ERROR_CODE = (1 << 31) - 1
_SUPPORTED_TEMPLATE_FIELDS = frozenset(
    {
        "version",
        "rules",
        "vbavailable",
        "capabilities",
        "vbrequired",
        "previousblockhash",
        "transactions",
        "coinbaseaux",
        "coinbasevalue",
        "longpollid",
        "target",
        "mintime",
        "mutable",
        "noncerange",
        "sigoplimit",
        "sizelimit",
        "weightlimit",
        "curtime",
        "bits",
        "height",
        "signet_challenge",
        "default_witness_commitment",
    }
)
_SUPPORTED_TRANSACTION_FIELDS = frozenset(
    {"data", "txid", "hash", "depends", "fee", "sigops", "weight"}
)


class RpcClientError(RuntimeError):
    """Base for sanitized RPC client failures."""


class RpcAuthenticationError(RpcClientError):
    pass


class RpcTimeoutError(RpcClientError):
    pass


class RpcProtocolError(RpcClientError):
    """A protocol failure with bounded, non-secret diagnostic metadata."""

    def __init__(
        self,
        *args: Any,
        category: str = "unexpected",
        stage: str = "unknown",
        method: str | None = None,
        http_status: int | None = None,
        rpc_error_code: int | None = None,
        field: str | None = None,
    ) -> None:
        super().__init__(*args)
        self.category = (
            category if type(category) is str and category in _RPC_ERROR_CATEGORIES
            else "unexpected"
        )
        self.stage = (
            stage if type(stage) is str and stage in _RPC_ERROR_STAGES else "unknown"
        )
        self.method = (
            method if type(method) is str and method in _ALLOWED_METHODS else None
        )
        self.http_status = (
            http_status
            if type(http_status) is int and 100 <= http_status <= 599
            else None
        )
        self.rpc_error_code = (
            rpc_error_code
            if type(rpc_error_code) is int
            and _MIN_RPC_ERROR_CODE <= rpc_error_code <= _MAX_RPC_ERROR_CODE
            else None
        )
        self.field = (
            field if type(field) is str and field in _RPC_ERROR_FIELDS else None
        )


def _copy_rpc_protocol_error(
    error: RpcProtocolError,
    *,
    category: str,
    stage: str,
    method: str | None = None,
    http_status: int | None = None,
    rpc_error_code: int | None = None,
    field: str | None = None,
) -> RpcProtocolError:
    return RpcProtocolError(
        *error.args,
        category=category,
        stage=stage,
        method=method,
        http_status=http_status,
        rpc_error_code=rpc_error_code,
        field=field,
    )


def _extract_http_500_rpc_error_code(
    body: bytes,
    content_type: str,
    request_id: int,
) -> int | None:
    if (
        type(body) is not bytes
        or len(body) > MAX_RESPONSE_BYTES
        or type(content_type) is not str
        or content_type.split(";", 1)[0].strip().lower() != "application/json"
    ):
        return None
    try:
        envelope = json.loads(body, object_pairs_hook=_reject_duplicate_keys)
    except (
        json.JSONDecodeError,
        UnicodeDecodeError,
        ValueError,
        RecursionError,
        RpcProtocolError,
    ):
        return None
    if (
        type(envelope) is not dict
        or type(envelope.get("id")) is not int
        or envelope["id"] != request_id
        or "result" not in envelope
        or "error" not in envelope
    ):
        return None
    error = envelope["error"]
    if type(error) is not dict:
        return None
    code = error.get("code")
    if (
        type(code) is not int
        or not _MIN_RPC_ERROR_CODE <= code <= _MAX_RPC_ERROR_CODE
    ):
        return None
    return code


class ChainIdentityError(RpcClientError):
    def __init__(
        self,
        message: str,
        *,
        method: str | None = None,
        stage: str | None = None,
        chain_name: str | None = None,
        blockchain_height: int | None = None,
        best_block_hash: str | None = None,
        template_height: int | None = None,
        template_previousblockhash: str | None = None,
    ) -> None:
        super().__init__(message)
        self.category = "testnet_identity"
        self.method = (
            method if type(method) is str and method in CHAIN_IDENTITY_DIAGNOSTIC_METHODS else None
        )
        self.stage = (
            stage if type(stage) is str and stage in CHAIN_IDENTITY_DIAGNOSTIC_STAGES else None
        )
        self.chain_name = (
            chain_name
            if type(chain_name) is str
            and len(chain_name) <= 64
            and chain_name.isascii()
            and re.fullmatch(r"[A-Za-z0-9._-]{1,64}", chain_name)
            else None
        )
        self.blockchain_height = (
            blockchain_height
            if type(blockchain_height) is int and 0 <= blockchain_height <= 0x7FFFFFFF
            else None
        )
        self.best_block_hash = (
            best_block_hash.lower()
            if type(best_block_hash) is str and _HEX_32.fullmatch(best_block_hash)
            else None
        )
        self.template_height = (
            template_height
            if type(template_height) is int and 1 <= template_height <= 0x7FFFFFFF
            else None
        )
        self.template_previousblockhash = (
            template_previousblockhash.lower()
            if type(template_previousblockhash) is str
            and _HEX_32.fullmatch(template_previousblockhash)
            else None
        )

    def diagnostic_event_fields(self) -> dict[str, object]:
        message = self.args[0] if self.args and type(self.args[0]) is str else ""
        if message not in CHAIN_IDENTITY_DIAGNOSTIC_MESSAGES:
            message = "node identity validation failed"
        return {
            "rpc_method": self.method,
            "failure_stage": self.stage,
            "exception_category": self.category,
            "exception_message": message,
            "chain_name": self.chain_name,
            "blockchain_height": self.blockchain_height,
            "best_block_hash": self.best_block_hash,
            "template_height": self.template_height,
            "template_previousblockhash": self.template_previousblockhash,
        }


class CookieCredentialError(RpcClientError):
    """A sanitized, deterministic failure while loading Core cookie credentials."""

    def __init__(self, category: str):
        if category not in _COOKIE_ERROR_CATEGORIES:
            raise ValueError("RPC cookie error category is invalid")
        self.category = category
        super().__init__(f"RPC cookie credentials rejected ({category})")


@dataclass(frozen=True)
class RpcCredentials:
    username: str = field(repr=False)
    password: str = field(repr=False)


@dataclass(frozen=True)
class CookieFileCredentialProvider:
    """Load explicitly configured Core cookie credentials only when requested."""

    path: Path = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.path, (str, Path)):
            raise ValueError("RPC cookie path must be an absolute trusted path")
        path = Path(self.path)
        if not path.is_absolute():
            raise ValueError("RPC cookie path must be an absolute trusted path")
        object.__setattr__(self, "path", path)

    def load(self) -> RpcCredentials:
        try:
            path_info = self.path.lstat()
        except FileNotFoundError:
            raise CookieCredentialError("missing") from None
        except OSError:
            raise CookieCredentialError("unreadable") from None

        if not self._is_safe_regular_file(path_info):
            raise CookieCredentialError("unsafe_file")
        if path_info.st_size > MAX_COOKIE_BYTES:
            raise CookieCredentialError("oversized")

        try:
            with self.path.open("rb") as cookie_file:
                opened_info = os.fstat(cookie_file.fileno())
                if (
                    not self._is_safe_regular_file(opened_info)
                    or (opened_info.st_dev, opened_info.st_ino)
                    != (path_info.st_dev, path_info.st_ino)
                ):
                    raise CookieCredentialError("unsafe_file")
                cookie = cookie_file.read(MAX_COOKIE_BYTES + 1)
        except CookieCredentialError:
            raise
        except FileNotFoundError:
            raise CookieCredentialError("missing") from None
        except OSError:
            raise CookieCredentialError("unreadable") from None

        if len(cookie) > MAX_COOKIE_BYTES:
            raise CookieCredentialError("oversized")
        if not cookie:
            raise CookieCredentialError("empty")
        try:
            text = cookie.decode("ascii")
        except UnicodeDecodeError:
            raise CookieCredentialError("malformed") from None
        if any(not 0x21 <= ord(character) <= 0x7E for character in text):
            raise CookieCredentialError("malformed")
        if text.count(":") != 1:
            raise CookieCredentialError("malformed")
        username, password = text.split(":", 1)
        if username != "__cookie__" or not password:
            raise CookieCredentialError("malformed")
        return RpcCredentials(username, password)

    @staticmethod
    def _is_safe_regular_file(file_info: os.stat_result) -> bool:
        reparse_point = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        attributes = getattr(file_info, "st_file_attributes", 0)
        return stat.S_ISREG(file_info.st_mode) and not (attributes & reparse_point)


@dataclass(frozen=True)
class RpcEndpoint:
    host: str
    port: int
    username: str | None = field(default=None, repr=False)
    password: str | None = field(default=None, repr=False)
    connect_timeout: float = 2.0
    read_timeout: float = 2.0
    cookie_credentials: CookieFileCredentialProvider | None = field(
        default=None, repr=False
    )

    def __post_init__(self) -> None:
        try:
            address = ipaddress.ip_address(self.host)
        except ValueError as exc:
            raise ValueError("RPC host must be a numeric loopback address") from exc
        if not address.is_loopback:
            raise ValueError("RPC endpoint must be loopback-only")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError("RPC port must be an explicitly configured TCP port")
        explicit_credentials = self.username is not None or self.password is not None
        if self.cookie_credentials is not None and explicit_credentials:
            raise ValueError("configure either explicit RPC credentials or a cookie provider")
        if self.cookie_credentials is not None:
            if type(self.cookie_credentials) is not CookieFileCredentialProvider:
                raise ValueError("RPC cookie provider has an unsupported type")
        elif (
            not isinstance(self.username, str)
            or not self.username
            or not isinstance(self.password, str)
            or not self.password
        ):
            raise ValueError("explicit RPC username and password are required")
        for name, timeout in (
            ("connect_timeout", self.connect_timeout),
            ("read_timeout", self.read_timeout),
        ):
            if type(timeout) not in (int, float) or not 0 < timeout <= 30:
                raise ValueError(f"{name} must be greater than 0 and at most 30 seconds")

    @classmethod
    def from_cookie_file(
        cls,
        *,
        host: str,
        port: int,
        cookie_file: str | Path,
        connect_timeout: float = 2.0,
        read_timeout: float = 2.0,
    ) -> RpcEndpoint:
        return cls(
            host=host,
            port=port,
            connect_timeout=connect_timeout,
            read_timeout=read_timeout,
            cookie_credentials=CookieFileCredentialProvider(cookie_file),
        )

    def _get_credentials(self) -> RpcCredentials:
        if self.cookie_credentials is not None:
            return self.cookie_credentials.load()
        if self.username is None or self.password is None:
            raise RpcAuthenticationError("RPC credentials are unavailable")
        return RpcCredentials(self.username, self.password)


@dataclass(frozen=True)
class BlockTemplate:
    version: int
    previous_block_hash: str
    transactions: tuple[dict[str, Any], ...]
    coinbase_value: int
    target: str
    minimum_time: int
    current_time: int
    compact_target: int
    height: int
    rules: tuple[str, ...]
    nonce_range: str
    network: NetworkIdentity
    generation_id: str
    coinbase_aux: tuple[tuple[str, bytes], ...]
    default_witness_commitment: str | None
    sigop_limit: int
    size_limit: int
    weight_limit: int | None


def _require_object(value: Any, label: str) -> dict[str, Any]:
    if type(value) is not dict:
        raise RpcProtocolError(f"{label} must be a JSON object")
    return value


def _require_int(value: Any, label: str, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise RpcProtocolError(f"{label} is outside its valid integer range")
    return value


def _require_hash(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _HEX_32.fullmatch(value):
        raise RpcProtocolError(f"{label} must be a 32-byte hexadecimal hash")
    return value.lower()


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise RpcProtocolError("RPC response contains duplicate JSON object keys")
        result[key] = value
    return result


class TestnetRpcClient:
    """Read-only RPC client; no wallet, mining, or block-submission methods."""

    def __init__(self, endpoint: RpcEndpoint):
        if type(endpoint) is not RpcEndpoint:
            raise TypeError("endpoint must be an explicitly configured RpcEndpoint")
        self._endpoint = endpoint
        self._request_id = 0

    def _call(self, method: str, params: list[Any] | dict[str, Any] | None = None) -> Any:
        if method not in _ALLOWED_METHODS:
            raise ValueError("RPC method is not in the read-only allowlist")
        self._request_id += 1
        request_id = self._request_id
        payload = json.dumps(
            {"jsonrpc": "1.0", "id": request_id, "method": method, "params": params or []},
            separators=(",", ":"),
        ).encode("utf-8")
        credentials = self._endpoint._get_credentials()
        auth = base64.b64encode(
            f"{credentials.username}:{credentials.password}".encode("utf-8")
        ).decode("ascii")
        connection = http.client.HTTPConnection(
            self._endpoint.host,
            self._endpoint.port,
            timeout=self._endpoint.connect_timeout,
        )
        try:
            connection.connect()
            if connection.sock is None:
                raise RpcProtocolError("RPC connection did not provide a socket")
            connection.sock.settimeout(self._endpoint.read_timeout)
            connection.request(
                "POST",
                "/",
                body=payload,
                headers={
                    "Authorization": f"Basic {auth}",
                    "Content-Type": "application/json",
                    "Connection": "close",
                },
            )
            response = connection.getresponse()
            if response.status == 401:
                raise RpcAuthenticationError("RPC authentication failed")
            if response.status != 200:
                error_code = None
                if response.status == 500:
                    content_type = response.getheader("Content-Type", "")
                    body = response.read(MAX_RESPONSE_BYTES + 1)
                    if len(body) <= MAX_RESPONSE_BYTES:
                        error_code = _extract_http_500_rpc_error_code(
                            body,
                            content_type,
                            request_id,
                        )
                raise RpcProtocolError(
                    f"RPC returned HTTP status {response.status}",
                    category="http_protocol",
                    stage="http_response",
                    method=method,
                    http_status=response.status,
                    rpc_error_code=error_code,
                )
            content_type = response.getheader("Content-Type", "")
            if content_type.split(";", 1)[0].strip().lower() != "application/json":
                raise RpcProtocolError(
                    "RPC response content type is not JSON",
                    category="http_protocol",
                    stage="http_response",
                    method=method,
                )
            body = response.read(MAX_RESPONSE_BYTES + 1)
            if len(body) > MAX_RESPONSE_BYTES:
                raise RpcProtocolError(
                    "RPC response exceeds the configured size limit",
                    category="http_protocol",
                    stage="http_response",
                    method=method,
                )
        except (socket.timeout, TimeoutError) as exc:
            raise RpcTimeoutError("RPC connection or response timed out") from exc
        except RpcClientError:
            raise
        except (OSError, http.client.HTTPException) as exc:
            raise RpcClientError("RPC transport failed") from exc
        finally:
            connection.close()

        try:
            envelope = json.loads(body, object_pairs_hook=_reject_duplicate_keys)
        except RpcProtocolError as exc:
            raise _copy_rpc_protocol_error(
                exc,
                category="malformed_json",
                stage="json_decode",
                method=method,
            ) from exc
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise RpcProtocolError(
                "RPC response is not valid JSON",
                category="malformed_json",
                stage="json_decode",
                method=method,
            ) from exc
        try:
            envelope = _require_object(envelope, "RPC response")
            if (
                type(envelope.get("id")) is not int
                or envelope["id"] != request_id
                or "result" not in envelope
                or "error" not in envelope
            ):
                raise RpcProtocolError("RPC response envelope does not match the request")
        except RpcProtocolError as exc:
            raise _copy_rpc_protocol_error(
                exc,
                category="envelope_validation",
                stage="json_rpc_envelope",
                method=method,
            ) from exc
        if envelope["error"] is not None:
            error = envelope["error"]
            error_code = None
            if type(error) is dict:
                candidate_code = error.get("code")
                if (
                    type(candidate_code) is int
                    and _MIN_RPC_ERROR_CODE <= candidate_code <= _MAX_RPC_ERROR_CODE
                ):
                    error_code = candidate_code
            raise RpcProtocolError(
                f"RPC method {method} returned an error",
                category="json_rpc_error",
                stage="json_rpc_error",
                method=method,
                rpc_error_code=error_code,
            )
        return envelope["result"]

    def get_testnet_template(self) -> BlockTemplate:
        """Verify chain identity, then fetch and validate a template without hashing."""
        chain_info = _require_object(self._call("getblockchaininfo"), "getblockchaininfo")
        if chain_info.get("chain") != CHAIN_TYPE:
            raise ChainIdentityError("node chain is not VAQYRON TESTNET")
        blocks = _require_int(chain_info.get("blocks"), "blockchain height", 0, 2**31 - 1)
        best_hash = _require_hash(chain_info.get("bestblockhash"), "best block hash")

        genesis_hash = self._call("getblockhash", [0])
        if _require_hash(genesis_hash, "genesis block hash") != GENESIS_HASH:
            raise ChainIdentityError("node genesis does not match VAQYRON TESTNET")

        mining_info = _require_object(self._call("getmininginfo"), "getmininginfo")
        if mining_info.get("chain") != CHAIN_TYPE:
            raise ChainIdentityError("mining RPC reports a different chain")
        if _require_int(mining_info.get("blocks"), "mining height", 0, 2**31 - 1) != blocks:
            raise ChainIdentityError("blockchain and mining RPC heights disagree")
        next_block = _require_object(mining_info.get("next"), "next-block mining info")
        if _require_int(next_block.get("height"), "next-block height", 1, 2**31 - 1) != blocks + 1:
            raise ChainIdentityError("mining RPC next height is inconsistent")
        next_bits = next_block.get("bits")
        if not isinstance(next_bits, str) or not _HEX_4.fullmatch(next_bits):
            raise RpcProtocolError("next-block bits must be eight hexadecimal characters")

        response = _require_object(
            self._call("getblocktemplate", [{"rules": ["segwit"]}]),
            "getblocktemplate",
        )
        try:
            return self._parse_template(response, blocks, best_hash, next_bits)
        except RpcProtocolError as exc:
            raise _copy_rpc_protocol_error(
                exc,
                category="template_validation",
                stage="template_validation",
                method="getblocktemplate",
                field=exc.field,
            ) from exc

    @staticmethod
    def _parse_template(
        response: dict[str, Any],
        tip_height: int,
        best_hash: str,
        expected_bits: str,
        network: NetworkIdentity = VAQYRON_TESTNET_IDENTITY,
    ) -> BlockTemplate:
        try:
            validate_network_identity(network)
        except ValueError as exc:
            raise RpcProtocolError("template network identity is unsupported") from exc
        consensus = consensus_profile_for_identity(network)
        unsupported_fields = set(response) - _SUPPORTED_TEMPLATE_FIELDS
        if unsupported_fields:
            raise RpcProtocolError("template contains unsupported fields")
        version = _require_int(response.get("version"), "template version", -(2**31), 2**31 - 1)
        previous_hash = _require_hash(response.get("previousblockhash"), "previous block hash")
        if previous_hash != best_hash:
            raise ChainIdentityError("template does not extend the verified active tip")
        height = _require_int(response.get("height"), "template height", 1, 2**31 - 1)
        if height != tip_height + 1:
            raise RpcProtocolError("template height is inconsistent with the verified tip")

        bits_text = response.get("bits")
        if not isinstance(bits_text, str) or not _HEX_4.fullmatch(bits_text):
            raise RpcProtocolError("template bits must be eight hexadecimal characters")
        if bits_text.lower() != expected_bits.lower():
            raise RpcProtocolError("template bits disagree with getmininginfo")
        compact_target = int(bits_text, 16)
        try:
            target_value = decode_compact_target(compact_target, network=network)
        except ValueError as exc:
            raise RpcProtocolError(
                str(exc),
                category="template_validation",
                stage="template_validation",
                method="getblocktemplate",
                field="bits",
            ) from exc
        target_text = response.get("target")
        if not isinstance(target_text, str) or not _HEX_32.fullmatch(target_text):
            raise RpcProtocolError("template target must be a 32-byte hexadecimal value")
        if int(target_text, 16) != target_value:
            raise RpcProtocolError("template target disagrees with compact bits")

        coinbase_value = _require_int(
            response.get("coinbasevalue"),
            "coinbase value",
            0,
            consensus.max_money_satoshis,
        )
        minimum_time = _require_int(response.get("mintime"), "minimum time", 0, 2**32 - 1)
        current_time = _require_int(response.get("curtime"), "current time", 0, 2**32 - 1)
        if current_time < minimum_time:
            raise RpcProtocolError("template current time precedes minimum time")

        rules = response.get("rules")
        if type(rules) is not list or any(type(rule) is not str or not rule for rule in rules):
            raise RpcProtocolError("template rules must be a list of non-empty strings")
        if len(set(rules)) != len(rules):
            raise RpcProtocolError("template rules contain duplicates")
        longpoll_id = response.get("longpollid")
        if (
            not isinstance(longpoll_id, str)
            or not longpoll_id
            or len(longpoll_id) > 256
            or not longpoll_id.isascii()
            or any(ord(character) < 0x20 or ord(character) > 0x7e for character in longpoll_id)
        ):
            raise RpcProtocolError("template longpollid must be bounded printable ASCII")

        transactions = response.get("transactions")
        if type(transactions) is not list or len(transactions) > 100_000:
            raise RpcProtocolError("template transactions must be a bounded array")
        checked_transactions: list[dict[str, Any]] = []
        for index, transaction in enumerate(transactions, start=1):
            item = _require_object(transaction, "template transaction")
            if set(item) - _SUPPORTED_TRANSACTION_FIELDS:
                raise RpcProtocolError("template transaction contains unsupported fields")
            data = item.get("data")
            if not isinstance(data, str) or not data or len(data) % 2 or not re.fullmatch(
                r"[0-9a-fA-F]+", data
            ):
                raise RpcProtocolError("template transaction data must be non-empty hexadecimal")
            _require_hash(item.get("txid"), "template transaction txid")
            if "hash" in item:
                _require_hash(item["hash"], "template transaction hash")
            dependencies = item.get("depends")
            if type(dependencies) is not list:
                raise RpcProtocolError("template transaction dependencies must be an array")
            for dependency in dependencies:
                _require_int(dependency, "transaction dependency index", 1, index - 1)
            if len(set(dependencies)) != len(dependencies):
                raise RpcProtocolError("template transaction dependencies contain duplicates")
            if "fee" in item:
                _require_int(item["fee"], "template transaction fee", -(2**63), 2**63 - 1)
            if "sigops" not in item:
                raise RpcProtocolError(
                    "template transaction sigop cost is unknown and cannot be assumed zero"
                )
            _require_int(item["sigops"], "template transaction sigops", 0, 2**63 - 1)
            if "weight" not in item:
                raise RpcProtocolError("template transaction weight is required")
            _require_int(item["weight"], "template transaction weight", 1, 2**63 - 1)
            checked_transactions.append(item)

        coinbase_aux = _require_object(response.get("coinbaseaux"), "coinbaseaux")
        checked_coinbase_aux: list[tuple[str, bytes]] = []
        for key, value in coinbase_aux.items():
            if not isinstance(key, str) or not isinstance(value, str) or (
                value and (len(value) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", value))
            ):
                raise RpcProtocolError("coinbaseaux must map names to hexadecimal strings")
            checked_coinbase_aux.append((key, bytes.fromhex(value)))

        nonce_range = response.get("noncerange")
        if not isinstance(nonce_range, str) or not _HEX_NONCE_RANGE.fullmatch(nonce_range):
            raise RpcProtocolError("template nonce range must be 16 hexadecimal characters")
        nonce_start = int(nonce_range[:8], 16)
        nonce_end = int(nonce_range[8:], 16)
        if nonce_start > nonce_end:
            raise RpcProtocolError("template nonce range is reversed")

        sigop_limit = _require_int(
            response.get("sigoplimit"), "template sigoplimit", 1, MAX_BLOCK_SIGOPS_COST
        )
        size_limit = _require_int(
            response.get("sizelimit"), "template sizelimit", 1, MAX_BLOCK_SERIALIZED_SIZE
        )
        weight_limit = None
        if "weightlimit" in response:
            weight_limit = _require_int(
                response["weightlimit"], "template weightlimit", 1, MAX_BLOCK_WEIGHT
            )
        try:
            validate_core_template_limits(sigop_limit, size_limit, weight_limit)
        except ValueError as exc:
            raise RpcProtocolError(str(exc)) from exc
        mutable = response.get("mutable")
        if type(mutable) is not list or any(type(item) is not str or not item for item in mutable):
            raise RpcProtocolError("template mutable field must be a list of non-empty strings")
        if "time" not in mutable:
            raise RpcProtocolError("template does not permit the supported timestamp adjustment")
        required_version_bits = _require_int(
            response.get("vbrequired"), "template vbrequired", 0, 2**31 - 1
        )
        if required_version_bits & ~(version & 0xFFFFFFFF):
            raise RpcProtocolError("template version omits required version bits")
        if type(response.get("vbavailable")) is not dict:
            raise RpcProtocolError("template vbavailable must be an object")
        for rule_name, bit in response["vbavailable"].items():
            if not isinstance(rule_name, str) or not rule_name:
                raise RpcProtocolError("template vbavailable contains an invalid rule name")
            _require_int(bit, "template version-bit index", 0, 31)
        if type(response.get("capabilities")) is not list or any(
            type(item) is not str for item in response["capabilities"]
        ):
            raise RpcProtocolError("template capabilities must be a list of strings")
        commitment = response.get("default_witness_commitment")
        if commitment is not None:
            if not isinstance(commitment, str) or not commitment or len(commitment) % 2 or not re.fullmatch(
                r"[0-9a-fA-F]+", commitment
            ):
                raise RpcProtocolError("default witness commitment must be non-empty hexadecimal")
        if "signet_challenge" in response:
            raise RpcProtocolError("signet templates are unsupported for VAQYRON")

        return BlockTemplate(
            version=version,
            previous_block_hash=previous_hash,
            transactions=tuple(checked_transactions),
            coinbase_value=coinbase_value,
            target=target_text.lower(),
            minimum_time=minimum_time,
            current_time=current_time,
            compact_target=compact_target,
            height=height,
            rules=tuple(rules),
            nonce_range=nonce_range.lower(),
            network=network,
            generation_id=longpoll_id,
            coinbase_aux=tuple(checked_coinbase_aux),
            default_witness_commitment=commitment.lower() if commitment is not None else None,
            sigop_limit=sigop_limit,
            size_limit=size_limit,
            weight_limit=weight_limit,
        )


class TestnetRpcTemplateProvider:
    """Expose the validated RPC client through the Gateway template-provider contract."""

    def __init__(self, client: TestnetRpcClient):
        if not callable(getattr(client, "get_testnet_template", None)):
            raise TypeError("client must provide get_testnet_template()")
        self._client = client

    def get_current_template(self) -> BlockTemplate:
        template = self._client.get_testnet_template()
        if type(template) is not BlockTemplate:
            raise RpcProtocolError("RPC client did not return a validated block template")
        if (
            template.network != VAQYRON_TESTNET_IDENTITY
            or template.network.chain_type != CHAIN_TYPE
            or template.network.genesis_hash != GENESIS_HASH
        ):
            raise ChainIdentityError("RPC template is not bound to VAQYRON TESTNET")
        return template


REAL_RPC_TRANSPORT_ENABLED = False
INTEGRATION_ROOT_METHODS = frozenset(
    {
        "getblockchaininfo",
        "getblockhash",
        "getmininginfo",
        "getblocktemplate",
        "getblock",
        "submitblock",
    }
)
INTEGRATION_WALLET_METHODS = frozenset({"getwalletinfo", "getaddressinfo"})
_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BASE58_TESTNET_P2PKH_PREFIX = 0x42
_BASE58_TESTNET_P2SH_PREFIX = 0x43
_BECH32_TESTNET_HRP = "tvqrn"
_MAX_INTEGRATION_REQUEST_BYTES = 8 * 1024 * 1024


class RpcTransportDisabledError(RpcClientError):
    """Raised when an integration path would require real HTTP transport."""


class RpcSecurityError(RpcClientError):
    """A sanitized integration boundary validation failure."""


class SyntheticRpcCookieCredentialProvider:
    """In-memory cookie source for offline RPC mocks; never reads a file."""

    def __init__(self, cookie: str):
        self._lock = threading.Lock()
        self._cookie = self._validate(cookie)

    @staticmethod
    def _validate(cookie: str) -> str:
        if (
            type(cookie) is not str
            or not 16 <= len(cookie) <= 128
            or not re.fullmatch(r"[A-Za-z0-9_-]+", cookie)
        ):
            raise ValueError("synthetic RPC cookie is malformed")
        return cookie

    def rotate(self, cookie: str) -> None:
        validated = self._validate(cookie)
        with self._lock:
            self._cookie = validated

    def load(self) -> RpcCredentials:
        with self._lock:
            return RpcCredentials("__cookie__", self._cookie)


@dataclass(frozen=True)
class RpcIntegrationRequest:
    request_id: int
    method: str
    route: str
    body: bytes = field(repr=False)
    authorization: str = field(repr=False)


@dataclass(frozen=True)
class MockRpcReply:
    status: int
    body: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if type(self.status) is not int or not 100 <= self.status <= 599:
            raise ValueError("mock RPC status must be a valid HTTP status")
        if type(self.body) is not bytes:
            raise TypeError("mock RPC body must be immutable bytes")


class MockRpcTransport:
    """A finite in-memory response queue. It has no socket or HTTP implementation."""

    def __init__(self, replies: list[MockRpcReply]):
        if type(replies) is not list or any(type(reply) is not MockRpcReply for reply in replies):
            raise TypeError("mock RPC replies must be a list of MockRpcReply values")
        self._replies = list(replies)
        self.requests: list[RpcIntegrationRequest] = []

    def send(self, request: RpcIntegrationRequest) -> MockRpcReply:
        if type(request) is not RpcIntegrationRequest:
            raise TypeError("mock transport received an unsupported request")
        if not self._replies:
            raise RpcProtocolError("mock RPC response queue is exhausted")
        self.requests.append(request)
        return self._replies.pop(0)


@dataclass(frozen=True)
class WalletOwnedPayout:
    network: NetworkIdentity
    wallet_name: str
    address: str
    script_pub_key: bytes = field(repr=False)


def _base58_decode(text: str) -> bytes:
    number = 0
    for character in text:
        digit = _BASE58_ALPHABET.find(character)
        if digit < 0:
            raise RpcSecurityError("wallet address has invalid TESTNET encoding")
        number = number * 58 + digit
    decoded = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    leading_zeroes = len(text) - len(text.lstrip("1"))
    return b"\x00" * leading_zeroes + decoded


def _base58_encode(data: bytes) -> str:
    number = int.from_bytes(data, "big")
    encoded = ""
    while number:
        number, remainder = divmod(number, 58)
        encoded = _BASE58_ALPHABET[remainder] + encoded
    leading_zeroes = len(data) - len(data.lstrip(b"\x00"))
    return "1" * leading_zeroes + (encoded or ("" if leading_zeroes else "1"))


def _bech32_polymod(values: list[int]) -> int:
    generators = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    checksum = 1
    for value in values:
        top = checksum >> 25
        checksum = ((checksum & 0x1FFFFFF) << 5) ^ value
        for index, generator in enumerate(generators):
            if (top >> index) & 1:
                checksum ^= generator
    return checksum


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(character) >> 5 for character in hrp] + [0] + [
        ord(character) & 31 for character in hrp
    ]


def _convert_5_to_8(values: list[int]) -> bytes:
    accumulator = 0
    bits = 0
    output = bytearray()
    for value in values:
        if not 0 <= value < 32:
            raise RpcSecurityError("wallet witness address is malformed")
        accumulator = (accumulator << 5) | value
        bits += 5
        while bits >= 8:
            bits -= 8
            output.append((accumulator >> bits) & 0xFF)
    if bits >= 5 or ((accumulator << (8 - bits)) & 0xFF):
        raise RpcSecurityError("wallet witness address has invalid padding")
    return bytes(output)


def _testnet_address_to_script(address: str) -> bytes:
    if type(address) is not str or not address or len(address) > 128:
        raise RpcSecurityError("wallet address is malformed")

    if "1" in address and address.lower().split("1", 1)[0] == _BECH32_TESTNET_HRP:
        if address.lower() != address and address.upper() != address:
            raise RpcSecurityError("wallet witness address mixes letter case")
        normalized = address.lower()
        separator = normalized.rfind("1")
        if separator < 1 or separator + 7 > len(normalized) or len(normalized) > 90:
            raise RpcSecurityError("wallet witness address has invalid length")
        hrp = normalized[:separator]
        if hrp != _BECH32_TESTNET_HRP:
            raise RpcSecurityError("wallet witness address is for another network")
        try:
            data = [_BECH32_CHARSET.index(character) for character in normalized[separator + 1 :]]
        except ValueError as exc:
            raise RpcSecurityError("wallet witness address has invalid encoding") from exc
        polymod = _bech32_polymod(_bech32_hrp_expand(hrp) + data)
        if len(data) < 7:
            raise RpcSecurityError("wallet witness address has invalid data")
        version = data[0]
        program = _convert_5_to_8(data[1:-6])
        if not 0 <= version <= 16 or not 2 <= len(program) <= 40:
            raise RpcSecurityError("wallet witness address has invalid program")
        if version == 0:
            if polymod != 1 or len(program) not in (20, 32):
                raise RpcSecurityError("wallet witness address checksum or program is invalid")
            opcode = 0
        else:
            if polymod != 0x2BC830A3:
                raise RpcSecurityError("wallet witness address checksum is invalid")
            opcode = 0x50 + version
        return validate_payout_script(bytes((opcode, len(program))) + program)

    decoded = _base58_decode(address)
    if len(decoded) != 25:
        raise RpcSecurityError("wallet address has invalid TESTNET encoding")
    payload, checksum = decoded[:-4], decoded[-4:]
    if sha256d(payload)[:4] != checksum or _base58_encode(decoded) != address:
        raise RpcSecurityError("wallet address checksum is invalid")
    if payload[0] == _BASE58_TESTNET_P2PKH_PREFIX:
        script = b"\x76\xa9\x14" + payload[1:] + b"\x88\xac"
    elif payload[0] == _BASE58_TESTNET_P2SH_PREFIX:
        script = b"\xa9\x14" + payload[1:] + b"\x87"
    else:
        raise RpcSecurityError("wallet address is for another network")
    return validate_payout_script(script)


def validate_wallet_payout(
    *,
    chain_info: dict[str, Any],
    genesis_hash: str,
    wallet_name: str,
    requested_address: str,
    wallet_info: dict[str, Any],
    address_info: dict[str, Any],
) -> WalletOwnedPayout:
    if type(chain_info) is not dict or chain_info.get("chain") != CHAIN_TYPE:
        raise ChainIdentityError("wallet node is not VAQYRON TESTNET")
    if _require_hash(genesis_hash, "wallet node genesis") != GENESIS_HASH:
        raise ChainIdentityError("wallet node genesis does not match VAQYRON TESTNET")
    if (
        not isinstance(wallet_name, str)
        or not wallet_name
        or type(wallet_info) is not dict
        or wallet_info.get("walletname") != wallet_name
        or wallet_info.get("private_keys_enabled") is not True
    ):
        raise RpcSecurityError(
            "selected wallet identity or spendability could not be verified"
        )
    if (
        not isinstance(requested_address, str)
        or not requested_address
        or type(address_info) is not dict
        or address_info.get("address") != requested_address
    ):
        raise RpcSecurityError("wallet address is not canonical")
    if type(address_info.get("ismine")) is not bool or not address_info["ismine"]:
        raise RpcSecurityError("selected wallet does not own the payout address")

    script_text = address_info.get("scriptPubKey")
    if (
        not isinstance(script_text, str)
        or not script_text
        or len(script_text) % 2
        or not re.fullmatch(r"[0-9a-fA-F]+", script_text)
    ):
        raise RpcSecurityError("wallet payout script is malformed")
    script = validate_payout_script(bytes.fromhex(script_text))
    if _testnet_address_to_script(requested_address) != script:
        raise RpcSecurityError("wallet address and payout script do not match")
    return WalletOwnedPayout(
        VAQYRON_TESTNET_IDENTITY,
        wallet_name,
        requested_address,
        script,
    )


class TestnetCoreRpcClient:
    """Mock-only TESTNET integration RPC boundary with no live HTTP transport."""

    real_transport_enabled = REAL_RPC_TRANSPORT_ENABLED

    def __init__(
        self,
        *,
        host: str,
        port: int,
        wallet_name: str,
        credentials: SyntheticRpcCookieCredentialProvider,
        transport: MockRpcTransport,
    ):
        try:
            endpoint = ipaddress.ip_address(host)
        except (TypeError, ValueError) as exc:
            raise ValueError("RPC host must be a numeric loopback address") from exc
        if not endpoint.is_loopback:
            raise ValueError("RPC endpoint must be loopback-only")
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("RPC port must be an explicitly configured TCP port")
        if (
            not isinstance(wallet_name, str)
            or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", wallet_name)
            or wallet_name in (".", "..")
        ):
            raise ValueError("wallet name is invalid")
        if type(credentials) is not SyntheticRpcCookieCredentialProvider:
            raise RpcTransportDisabledError(
                "file-based RPC credentials are disabled until Windows ACL and listener identity are verified"
            )
        if type(transport) is not MockRpcTransport:
            raise RpcTransportDisabledError(
                "real Core RPC transport is disabled; only the in-memory mock is available"
            )
        self._host = str(endpoint)
        self._port = port
        self._wallet_name = wallet_name
        self._credentials = credentials
        self._transport = transport
        self._request_id = 0

    @classmethod
    def from_cookie_file(cls, **kwargs: Any) -> TestnetCoreRpcClient:
        raise RpcTransportDisabledError(
            "file-based RPC credentials are disabled until Windows ACL and listener identity are verified"
        )

    def _call(
        self,
        method: str,
        params: list[Any] | dict[str, Any] | None = None,
        *,
        wallet: bool = False,
    ) -> Any:
        if wallet:
            if method not in INTEGRATION_WALLET_METHODS:
                raise ValueError("RPC wallet method is not in the least-privilege allowlist")
            route = "/wallet/" + quote(self._wallet_name, safe="")
        else:
            if method not in INTEGRATION_ROOT_METHODS:
                raise ValueError("RPC method is not in the least-privilege allowlist")
            route = "/"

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
            raise RpcProtocolError("RPC request parameters are not valid JSON values") from exc
        if len(body) > _MAX_INTEGRATION_REQUEST_BYTES:
            raise RpcProtocolError("RPC request exceeds the configured size limit")

        credentials = self._credentials.load()
        authorization = "Basic " + base64.b64encode(
            f"{credentials.username}:{credentials.password}".encode("ascii")
        ).decode("ascii")
        request = RpcIntegrationRequest(
            request_id,
            method,
            route,
            body,
            authorization,
        )
        try:
            response = self._transport.send(request)
        except RpcClientError:
            raise
        except (OSError, TimeoutError) as exc:
            raise RpcTimeoutError("mock RPC transport failed") from exc
        if type(response) is not MockRpcReply:
            raise RpcProtocolError("mock RPC transport returned an invalid response")
        if response.status == 401:
            raise RpcAuthenticationError("RPC authentication failed")
        if response.status != 200:
            raise RpcProtocolError(
                f"RPC returned HTTP status {response.status}",
                category="http_protocol",
                stage="http_response",
                method=method,
                http_status=response.status,
            )
        if type(response.body) is not bytes or len(response.body) > MAX_RESPONSE_BYTES:
            raise RpcProtocolError("RPC response exceeds the configured size limit")
        try:
            envelope = json.loads(response.body, object_pairs_hook=_reject_duplicate_keys)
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
            raise RpcProtocolError(f"RPC method {method} returned an error")
        return envelope["result"]

    def get_testnet_template(self) -> BlockTemplate:
        chain_info = _require_object(
            self._call("getblockchaininfo"), "getblockchaininfo"
        )
        if chain_info.get("chain") != CHAIN_TYPE:
            raise ChainIdentityError("node chain is not VAQYRON TESTNET")
        blocks = _require_int(
            chain_info.get("blocks"), "blockchain height", 0, 2**31 - 1
        )
        best_hash = _require_hash(chain_info.get("bestblockhash"), "best block hash")
        genesis = _require_hash(
            self._call("getblockhash", [0]), "genesis block hash"
        )
        if genesis != GENESIS_HASH:
            raise ChainIdentityError("node genesis does not match VAQYRON TESTNET")

        mining_info = _require_object(
            self._call("getmininginfo"), "getmininginfo"
        )
        if mining_info.get("chain") != CHAIN_TYPE:
            raise ChainIdentityError("mining RPC reports a different chain")
        if _require_int(
            mining_info.get("blocks"), "mining height", 0, 2**31 - 1
        ) != blocks:
            raise ChainIdentityError("blockchain and mining RPC heights disagree")
        next_block = _require_object(mining_info.get("next"), "next-block mining info")
        if _require_int(
            next_block.get("height"), "next-block height", 1, 2**31 - 1
        ) != blocks + 1:
            raise ChainIdentityError("mining RPC next height is inconsistent")
        expected_bits = next_block.get("bits")
        if not isinstance(expected_bits, str) or not _HEX_4.fullmatch(expected_bits):
            raise RpcProtocolError("next-block bits must be eight hexadecimal characters")

        response = _require_object(
            self._call("getblocktemplate", [{"rules": ["segwit"]}]),
            "getblocktemplate",
        )
        try:
            return TestnetRpcClient._parse_template(
                response, blocks, best_hash, expected_bits
            )
        except RpcProtocolError as exc:
            raise _copy_rpc_protocol_error(
                exc,
                category="template_validation",
                stage="template_validation",
                method="getblocktemplate",
                field=exc.field,
            ) from exc

    def get_wallet_payout(self, address: str) -> WalletOwnedPayout:
        if (
            not isinstance(address, str)
            or not address
            or len(address) > 128
            or any(ord(character) < 33 or ord(character) > 126 for character in address)
        ):
            raise RpcSecurityError("requested wallet address is malformed")
        chain_info = _require_object(
            self._call("getblockchaininfo"), "getblockchaininfo"
        )
        genesis = _require_hash(
            self._call("getblockhash", [0]), "genesis block hash"
        )
        wallet_info = _require_object(
            self._call("getwalletinfo", wallet=True), "getwalletinfo"
        )
        address_info = _require_object(
            self._call("getaddressinfo", [address], wallet=True),
            "getaddressinfo",
        )
        return validate_wallet_payout(
            chain_info=chain_info,
            genesis_hash=genesis,
            wallet_name=self._wallet_name,
            requested_address=address,
            wallet_info=wallet_info,
            address_info=address_info,
        )

    def submit_block(self, block_hex: str) -> str | None:
        if (
            not isinstance(block_hex, str)
            or not block_hex
            or len(block_hex) > MAX_BLOCK_SERIALIZED_SIZE * 2
            or len(block_hex) % 2
            or not re.fullmatch(r"[0-9a-fA-F]+", block_hex)
        ):
            raise RpcProtocolError("candidate block encoding is invalid or oversized")
        result = self._call("submitblock", [block_hex.lower()])
        if result is not None and not isinstance(result, str):
            raise RpcProtocolError("submitblock returned an unsupported result")
        return result

    def get_block_confirmation(self, block_hash: str, height: int) -> bool:
        expected_hash = _require_hash(block_hash, "candidate block hash")
        expected_height = _require_int(height, "candidate block height", 1, 2**31 - 1)
        confirmed_hash = self._call("getblockhash", [expected_height])
        if _require_hash(confirmed_hash, "confirmed block hash") != expected_hash:
            return False
        block = _require_object(
            self._call("getblock", [expected_hash, 1]), "getblock"
        )
        return (
            _require_hash(block.get("hash"), "block hash") == expected_hash
            and _require_int(block.get("height"), "block height", 1, 2**31 - 1)
            == expected_height
        )
