"""Immutable offline mining-job validation; block assembly remains out of scope."""

from __future__ import annotations

import re
from dataclasses import dataclass

from miner.foundation import (
    MAX_MONEY_SATOSHIS,
    NetworkIdentity,
    consensus_profile_for_identity,
    decode_compact_target,
    subsidy_at_height,
    validate_network_identity,
)
from miner.block_wire import (
    validate_payout_script,
    validate_core_template_limits,
)
from miner.rpc_client import BlockTemplate


MAX_BLOCK_TEMPLATE_TRANSACTIONS = 100_000
MAX_TRANSACTION_DATA_BYTES = 8 * 1024 * 1024
MAX_GENERATION_ID_LENGTH = 256
MAX_COINBASE_VALUE = MAX_MONEY_SATOSHIS
MAX_COINBASE_AUX_BYTES = 100
TEST_ONLY_PAYOUT_SCRIPT = bytes.fromhex("0014" + "11" * 20)
SUPPORTED_TEMPLATE_RULES = frozenset({"csv", "segwit", "taproot"})
WITNESS_COMMITMENT_PREFIX = bytes.fromhex("6a24aa21a9ed")
_HEX_32 = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX_4 = re.compile(r"^[0-9a-fA-F]{8}$")
_HEX = re.compile(r"^[0-9a-fA-F]+$")


@dataclass(frozen=True)
class OfflineTransactionMetadata:
    data: bytes
    txid: str
    witness_hash: str | None
    dependencies: tuple[int, ...]
    fee: int | None
    sigops: int
    weight: int


@dataclass(frozen=True)
class OfflineBlockJob:
    network: NetworkIdentity
    height: int
    previous_block_hash: str
    version: int
    compact_target: int
    target: int
    generation_id: str
    payout_script: bytes
    coinbase_value: int
    coinbase_aux: tuple[tuple[str, bytes], ...]
    transactions: tuple[OfflineTransactionMetadata, ...]
    rules: tuple[str, ...]
    default_witness_commitment: bytes | None
    minimum_time: int
    current_time: int
    nonce_range: str
    sigop_limit: int
    size_limit: int
    weight_limit: int | None

    def __post_init__(self) -> None:
        validate_network_identity(self.network)
        consensus = consensus_profile_for_identity(self.network)
        if type(self.height) is not int or not 1 <= self.height <= 0x7fffffff:
            raise ValueError("job height is outside the supported range")
        if not isinstance(self.previous_block_hash, str) or not _HEX_32.fullmatch(
            self.previous_block_hash
        ):
            raise ValueError("job previous block hash is malformed")
        if type(self.version) is not int or not -(1 << 31) <= self.version < (1 << 31):
            raise ValueError("job version must fit a signed 32-bit integer")
        if type(self.compact_target) is not int or not 0 <= self.compact_target <= 0xffffffff:
            raise ValueError("job compact target must be an unsigned 32-bit integer")
        if type(self.target) is not int or self.target != decode_compact_target(
            self.compact_target, network=self.network
        ):
            raise ValueError("job target disagrees with its compact target")
        _validate_generation_id(self.generation_id)
        validate_payout_script(self.payout_script)
        validate_core_template_limits(
            self.sigop_limit,
            self.size_limit,
            self.weight_limit,
        )
        if (
            type(self.coinbase_value) is not int
            or not 0 <= self.coinbase_value <= consensus.max_money_satoshis
        ):
            raise ValueError("job coinbase value is outside the supported range")
        minimum_subsidy = subsidy_at_height(self.height, self.network)
        if self.coinbase_value < minimum_subsidy:
            raise ValueError("job coinbase value is below the scheduled subsidy")
        if type(self.coinbase_aux) is not tuple:
            raise ValueError("job coinbase auxiliary data must be immutable")
        aux_names: set[str] = set()
        aux_size = 0
        for entry in self.coinbase_aux:
            if (
                type(entry) is not tuple
                or len(entry) != 2
                or not isinstance(entry[0], str)
                or not entry[0]
                or not entry[0].isascii()
                or type(entry[1]) is not bytes
                or entry[0] in aux_names
            ):
                raise ValueError("job coinbase auxiliary data is malformed")
            aux_names.add(entry[0])
            aux_size += len(entry[1])
        if aux_size > MAX_COINBASE_AUX_BYTES:
            raise ValueError("job coinbase auxiliary data exceeds the script-size bound")
        if type(self.transactions) is not tuple or len(self.transactions) > MAX_BLOCK_TEMPLATE_TRANSACTIONS:
            raise ValueError("job transactions must be a bounded immutable sequence")
        txids: set[str] = set()
        for index, transaction in enumerate(self.transactions, start=1):
            if type(transaction) is not OfflineTransactionMetadata:
                raise ValueError("job transaction metadata has an unsupported representation")
            if (
                type(transaction.data) is not bytes
                or not transaction.data
                or len(transaction.data) > MAX_TRANSACTION_DATA_BYTES
                or not isinstance(transaction.txid, str)
                or not _HEX_32.fullmatch(transaction.txid)
                or transaction.txid.lower() in txids
            ):
                raise ValueError("job transaction metadata is malformed")
            txids.add(transaction.txid.lower())
            if transaction.witness_hash is not None and (
                not isinstance(transaction.witness_hash, str)
                or not _HEX_32.fullmatch(transaction.witness_hash)
            ):
                raise ValueError("job transaction witness hash is malformed")
            if type(transaction.dependencies) is not tuple:
                raise ValueError("job transaction dependencies must be immutable")
            if any(
                type(dependency) is not int
                or not 1 <= dependency < index
                for dependency in transaction.dependencies
            ):
                raise ValueError("job transaction dependency is inconsistent")
            if len(set(transaction.dependencies)) != len(transaction.dependencies):
                raise ValueError("job transaction dependencies contain duplicates")
            if type(transaction.sigops) is not int or not 0 <= transaction.sigops <= (1 << 63) - 1:
                raise ValueError("job transaction sigop cost is missing or invalid")
            if type(transaction.weight) is not int or not 1 <= transaction.weight <= (1 << 63) - 1:
                raise ValueError("job transaction weight is missing or invalid")
            for field_name, value, minimum in (
                ("fee", transaction.fee, -(1 << 63)),
            ):
                if value is not None and (
                    type(value) is not int or not minimum <= value <= (1 << 63) - 1
                ):
                    raise ValueError(f"job transaction {field_name} is outside its valid range")
        if type(self.rules) is not tuple:
            raise ValueError("job rules must be immutable")
        if not self.rules:
            raise ValueError("job rules must not be empty")
        normalized_rules = _normalized_rules(self.rules)
        if self.weight_limit is None and "segwit" in normalized_rules:
            raise ValueError("a pre-SegWit template cannot advertise the SegWit rule")
        if type(self.default_witness_commitment) not in (bytes, type(None)):
            raise ValueError("job witness commitment must be immutable bytes")
        if self.default_witness_commitment is not None and (
            len(self.default_witness_commitment) != 38
            or not self.default_witness_commitment.startswith(WITNESS_COMMITMENT_PREFIX)
        ):
            raise ValueError("job witness commitment is malformed")
        if "segwit" in normalized_rules:
            if self.default_witness_commitment is None:
                raise ValueError("segwit job is missing its witness commitment")
            if any(transaction.witness_hash is None for transaction in self.transactions):
                raise ValueError("segwit job transaction is missing its witness hash")
        if (
            type(self.minimum_time) is not int
            or type(self.current_time) is not int
            or not 0 <= self.minimum_time <= self.current_time <= 0xffffffff
        ):
            raise ValueError("job time fields are inconsistent")
        if (
            not isinstance(self.nonce_range, str)
            or len(self.nonce_range) != 16
            or not _HEX_4.fullmatch(self.nonce_range[:8])
            or not _HEX_4.fullmatch(self.nonce_range[8:])
            or int(self.nonce_range[:8], 16) > int(self.nonce_range[8:], 16)
        ):
            raise ValueError("job nonce range is malformed")

    @classmethod
    def from_template(
        cls,
        template: BlockTemplate,
        payout_script: bytes,
    ) -> OfflineBlockJob:
        if type(template) is not BlockTemplate:
            raise TypeError("template must be a validated BlockTemplate")
        validate_network_identity(template.network)
        consensus = consensus_profile_for_identity(template.network)
        validate_payout_script(payout_script)
        _validate_generation_id(template.generation_id)
        if type(template.height) is not int or not 1 <= template.height <= 0x7fffffff:
            raise ValueError("template height is outside the supported range")
        if not isinstance(template.previous_block_hash, str) or not _HEX_32.fullmatch(
            template.previous_block_hash
        ):
            raise ValueError("previous block hash must be a 32-byte hexadecimal value")
        if type(template.version) is not int or not -(1 << 31) <= template.version < (1 << 31):
            raise ValueError("template version must fit a signed 32-bit integer")
        if type(template.compact_target) is not int or not 0 <= template.compact_target <= 0xffffffff:
            raise ValueError("compact target must be an unsigned 32-bit integer")
        target = decode_compact_target(template.compact_target, network=template.network)
        if not isinstance(template.target, str) or not _HEX_32.fullmatch(template.target):
            raise ValueError("target must be a 32-byte hexadecimal value")
        if int(template.target, 16) != target:
            raise ValueError("template target disagrees with compact target")
        if (
            type(template.coinbase_value) is not int
            or not 0 <= template.coinbase_value <= consensus.max_money_satoshis
        ):
            raise ValueError("coinbase value is outside the supported range")
        minimum_subsidy = subsidy_at_height(template.height, template.network)
        if template.coinbase_value < minimum_subsidy:
            raise ValueError("coinbase value is below the scheduled network subsidy")
        if type(template.rules) is not tuple or not template.rules:
            raise ValueError("template rules must be a non-empty immutable sequence")
        normalized_rules = _normalized_rules(template.rules)
        if type(template.coinbase_aux) is not tuple:
            raise ValueError("coinbase auxiliary data must be immutable")
        checked_aux: list[tuple[str, bytes]] = []
        seen_aux_keys: set[str] = set()
        for item in template.coinbase_aux:
            if (
                type(item) is not tuple
                or len(item) != 2
                or not isinstance(item[0], str)
                or not item[0]
                or not item[0].isascii()
                or type(item[1]) is not bytes
                or item[0] in seen_aux_keys
            ):
                raise ValueError("coinbase auxiliary data is malformed")
            seen_aux_keys.add(item[0])
            checked_aux.append((item[0], item[1]))
        if sum(len(data) for _, data in checked_aux) > MAX_COINBASE_AUX_BYTES:
            raise ValueError("coinbase auxiliary data exceeds the script-size bound")

        if type(template.transactions) is not tuple or len(template.transactions) > MAX_BLOCK_TEMPLATE_TRANSACTIONS:
            raise ValueError("template transactions must be a bounded immutable sequence")
        checked_transactions: list[OfflineTransactionMetadata] = []
        seen_txids: set[str] = set()
        for index, item in enumerate(template.transactions, start=1):
            if type(item) is not dict:
                raise ValueError("template transaction must be an object")
            data = item.get("data")
            txid = item.get("txid")
            witness_hash = item.get("hash")
            dependencies = item.get("depends")
            if (
                not isinstance(data, str)
                or not data
                or len(data) % 2
                or len(data) > MAX_TRANSACTION_DATA_BYTES * 2
                or not _HEX.fullmatch(data)
            ):
                raise ValueError("template transaction data is malformed or oversized")
            if not isinstance(txid, str) or not _HEX_32.fullmatch(txid):
                raise ValueError("template transaction txid is malformed")
            txid = txid.lower()
            if txid in seen_txids:
                raise ValueError("template contains duplicate transaction identifiers")
            seen_txids.add(txid)
            if witness_hash is not None and (
                not isinstance(witness_hash, str) or not _HEX_32.fullmatch(witness_hash)
            ):
                raise ValueError("template transaction witness hash is malformed")
            if type(dependencies) is not list:
                raise ValueError("template transaction dependencies must be an array")
            checked_dependencies: list[int] = []
            for dependency in dependencies:
                if (
                    type(dependency) is not int
                    or not 1 <= dependency < index
                    or dependency in checked_dependencies
                ):
                    raise ValueError("template transaction dependency is inconsistent")
                checked_dependencies.append(dependency)
            fee = _optional_bounded_int(item, "fee", -(1 << 63), (1 << 63) - 1)
            sigops = item.get("sigops")
            if type(sigops) is not int or not 0 <= sigops <= (1 << 63) - 1:
                raise ValueError("template transaction sigop cost is missing or invalid")
            weight = item.get("weight")
            if type(weight) is not int or not 1 <= weight <= (1 << 63) - 1:
                raise ValueError("template transaction weight is missing or invalid")
            checked_transactions.append(
                OfflineTransactionMetadata(
                    data=bytes.fromhex(data),
                    txid=txid,
                    witness_hash=witness_hash.lower() if witness_hash is not None else None,
                    dependencies=tuple(checked_dependencies),
                    fee=fee,
                    sigops=sigops,
                    weight=weight,
                )
            )

        commitment_text = template.default_witness_commitment
        commitment: bytes | None = None
        if commitment_text is not None:
            if (
                not isinstance(commitment_text, str)
                or len(commitment_text) != 76
                or not _HEX.fullmatch(commitment_text)
            ):
                raise ValueError("default witness commitment must be a 38-byte hex script")
            commitment = bytes.fromhex(commitment_text)
            if not commitment.startswith(WITNESS_COMMITMENT_PREFIX):
                raise ValueError("default witness commitment has an invalid script prefix")
        if "segwit" in normalized_rules and commitment is None:
            raise ValueError("segwit template is missing its default witness commitment")
        if "segwit" in normalized_rules and any(
            transaction.witness_hash is None for transaction in checked_transactions
        ):
            raise ValueError("segwit template transaction is missing its witness hash")
        if (
            type(template.minimum_time) is not int
            or type(template.current_time) is not int
            or not 0 <= template.minimum_time <= template.current_time <= 0xffffffff
        ):
            raise ValueError("template time fields are inconsistent")
        if (
            not isinstance(template.nonce_range, str)
            or not _HEX_4.fullmatch(template.nonce_range[:8])
            or not _HEX_4.fullmatch(template.nonce_range[8:])
            or len(template.nonce_range) != 16
            or int(template.nonce_range[:8], 16) > int(template.nonce_range[8:], 16)
        ):
            raise ValueError("template nonce range is malformed")

        return cls(
            network=template.network,
            height=template.height,
            previous_block_hash=template.previous_block_hash.lower(),
            version=template.version,
            compact_target=template.compact_target,
            target=target,
            generation_id=template.generation_id,
            payout_script=bytes(payout_script),
            coinbase_value=template.coinbase_value,
            coinbase_aux=tuple(checked_aux),
            transactions=tuple(checked_transactions),
            rules=tuple(template.rules),
            default_witness_commitment=commitment,
            minimum_time=template.minimum_time,
            current_time=template.current_time,
            nonce_range=template.nonce_range.lower(),
            sigop_limit=template.sigop_limit,
            size_limit=template.size_limit,
            weight_limit=template.weight_limit,
        )


def is_job_current(job: OfflineBlockJob, current_generation_id: str) -> bool:
    if type(job) is not OfflineBlockJob:
        raise TypeError("job must be an OfflineBlockJob")
    _validate_generation_id(current_generation_id)
    return job.generation_id == current_generation_id


def _validate_generation_id(generation_id: str) -> None:
    if (
        not isinstance(generation_id, str)
        or not generation_id
        or len(generation_id) > MAX_GENERATION_ID_LENGTH
        or not generation_id.isascii()
        or any(ord(character) < 0x21 or ord(character) > 0x7e for character in generation_id)
    ):
        raise ValueError("template generation identifier must be bounded printable ASCII")


def _normalized_rules(rules: tuple[str, ...]) -> tuple[str, ...]:
    normalized: list[str] = []
    seen: set[str] = set()
    for rule in rules:
        if not isinstance(rule, str) or not rule:
            raise ValueError("template contains an invalid rule")
        name = rule[1:] if rule.startswith("!") else rule
        if name not in SUPPORTED_TEMPLATE_RULES:
            raise ValueError(f"unsupported required template rule: {rule}")
        if name in seen:
            raise ValueError("template contains duplicate rules")
        seen.add(name)
        normalized.append(name)
    return tuple(normalized)


def _optional_bounded_int(
    transaction: dict[str, object],
    field: str,
    minimum: int,
    maximum: int,
) -> int | None:
    value = transaction.get(field)
    if value is None:
        return None
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"template transaction {field} is outside its valid range")
    return value
