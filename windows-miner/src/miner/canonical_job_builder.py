"""Offline canonical mining-job construction for explicitly selected networks."""

from __future__ import annotations

import json
from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from miner.block_assembler import OfflineBlockJob
from miner.block_wire import (
    MAX_COINBASE_SCRIPT_SIG_SIZE,
    MAX_BLOCK_WEIGHT,
    Transaction,
    TxInput,
    TxOutPoint,
    TxOutput,
    add_witness_commitment,
    build_coinbase,
    compact_size,
    legacy_sigop_count,
    merkle_root,
    script_num,
    serialize_block,
    serialize_header as serialize_block_header,
    sha256d,
    validate_core_template_limits,
    validate_payout_script,
    WITNESS_SCALE_FACTOR,
    witness_merkle_root,
)
from miner.foundation import (
    NetworkIdentity,
    decode_compact_target,
    validate_network_identity,
)
from miner.rpc_client import BlockTemplate


UINT32_MAX = (1 << 32) - 1
MAX_TRANSACTION_BYTES = 8 * 1024 * 1024
MAX_JOBS = 1_000_000


def _read_compact_size(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data):
        raise ValueError("CompactSize extends beyond transaction bytes")
    prefix = data[offset]
    offset += 1
    widths = {0xfd: 2, 0xfe: 4, 0xff: 8}
    if prefix < 0xfd:
        return prefix, offset
    width = widths[prefix]
    if offset + width > len(data):
        raise ValueError("CompactSize payload extends beyond transaction bytes")
    value = int.from_bytes(data[offset:offset + width], "little")
    if (prefix == 0xfd and value < 0xfd) or (prefix == 0xfe and value <= 0xffff) or (
        prefix == 0xff and value <= UINT32_MAX
    ):
        raise ValueError("transaction uses non-canonical CompactSize")
    return value, offset + width


def parse_transaction(data: bytes) -> Transaction:
    if type(data) is not bytes or not data or len(data) > MAX_TRANSACTION_BYTES:
        raise ValueError("transaction bytes are empty or oversized")
    if len(data) < 10:
        raise ValueError("transaction bytes are truncated")

    offset = 4
    input_count_offset = 4
    has_witness = False
    if data[4:6] == b"\x00\x01":
        has_witness = True
        offset = 6
        input_count_offset = 6

    input_count, offset = _read_compact_size(data, offset)
    if input_count == 0 or input_count > 1_000_000:
        raise ValueError("transaction has an invalid or oversized input vector")
    inputs: list[TxInput] = []
    for _ in range(input_count):
        if offset + 40 > len(data):
            raise ValueError("transaction input is truncated")
        previous = TxOutPoint(data[offset:offset + 32], int.from_bytes(data[offset + 32:offset + 36], "little"))
        offset += 36
        script_size, offset = _read_compact_size(data, offset)
        if script_size > 10_000 or offset + script_size + 4 > len(data):
            raise ValueError("transaction input script is malformed")
        script = data[offset:offset + script_size]
        offset += script_size
        sequence = int.from_bytes(data[offset:offset + 4], "little")
        offset += 4
        inputs.append(TxInput(previous, script, sequence))

    output_count, offset = _read_compact_size(data, offset)
    if output_count > 100_000:
        raise ValueError("transaction output vector is oversized")
    outputs: list[TxOutput] = []
    for _ in range(output_count):
        if offset + 8 > len(data):
            raise ValueError("transaction output is truncated")
        value_raw = int.from_bytes(data[offset:offset + 8], "little", signed=True)
        offset += 8
        script_size, offset = _read_compact_size(data, offset)
        if script_size > 10_000 or offset + script_size > len(data):
            raise ValueError("transaction output script is malformed")
        script = data[offset:offset + script_size]
        offset += script_size
        outputs.append(TxOutput(value_raw, script))

    witnesses: list[tuple[bytes, ...]] = []
    if has_witness:
        for _ in inputs:
            stack_size, offset = _read_compact_size(data, offset)
            if stack_size > 100_000:
                raise ValueError("witness stack is oversized")
            stack: list[bytes] = []
            for _ in range(stack_size):
                item_size, offset = _read_compact_size(data, offset)
                if item_size > 10_000 or offset + item_size > len(data):
                    raise ValueError("witness item is malformed")
                stack.append(data[offset:offset + item_size])
                offset += item_size
            witnesses.append(tuple(stack))

    if offset + 4 != len(data):
        raise ValueError("transaction bytes contain trailing or missing data")
    locktime = int.from_bytes(data[offset:offset + 4], "little")
    transaction = Transaction(
        version=int.from_bytes(data[:4], "little", signed=True),
        inputs=tuple(inputs),
        outputs=tuple(outputs),
        locktime=locktime,
        witnesses=tuple(witnesses),
    )
    if has_witness != transaction.has_witness():
        raise ValueError("transaction witness marker does not match witness stacks")
    if transaction.serialize() != data:
        raise ValueError("transaction is not canonical under Core serialization")
    return transaction


@dataclass(frozen=True)
class CanonicalMiningJob:
    protocol_version: int
    network: NetworkIdentity
    genesis_hash: str
    generation_id: str
    job_id: str
    snapshot_fingerprint: str
    height: int
    previous_block_hash: bytes
    header_version: int
    compact_target: int
    full_target: int
    timestamp: int
    header_template: bytes
    merkle_root: bytes
    coinbase_bytes: bytes
    transactions_bytes: tuple[bytes, ...]
    witness_commitment: bytes | None
    transaction_sigops: tuple[int, ...]
    transaction_weights: tuple[int, ...]
    sigop_limit: int
    size_limit: int
    weight_limit: int | None
    nonce_start: int
    nonce_end: int

    def __post_init__(self) -> None:
        validate_network_identity(self.network)
        if not isinstance(self.genesis_hash, str) or len(self.genesis_hash) != 64:
            raise ValueError("canonical job genesis is malformed")
        if self.network.genesis_hash != self.genesis_hash.lower():
            raise ValueError("canonical job genesis does not match its selected network")
        if type(self.protocol_version) is not int or self.protocol_version != 1:
            raise ValueError("unsupported canonical job protocol version")
        for name, value in (
            ("job identifier", self.job_id),
            ("snapshot fingerprint", self.snapshot_fingerprint),
        ):
            if (
                not isinstance(value, str)
                or len(value) != 64
                or any(character not in "0123456789abcdef" for character in value)
            ):
                raise ValueError(f"canonical {name} must be lowercase SHA-256 hexadecimal")
        if (
            not isinstance(self.generation_id, str)
            or not self.generation_id
            or len(self.generation_id) > 256
            or not self.generation_id.isascii()
            or any(ord(character) < 0x21 or ord(character) > 0x7e for character in self.generation_id)
        ):
            raise ValueError("canonical generation identifier is malformed")
        if type(self.height) is not int or not 1 <= self.height <= 0x7fffffff:
            raise ValueError("canonical job height is invalid")
        if type(self.header_version) is not int or not -(1 << 31) <= self.header_version < (1 << 31):
            raise ValueError("canonical header version is outside the signed 32-bit range")
        if type(self.previous_block_hash) is not bytes or len(self.previous_block_hash) != 32:
            raise ValueError("canonical previous block hash is invalid")
        if type(self.header_template) is not bytes or len(self.header_template) != 80:
            raise ValueError("canonical header template must contain 80 bytes")
        if int.from_bytes(self.header_template[:4], "little", signed=True) != self.header_version:
            raise ValueError("canonical header version does not match the job")
        if self.header_template[4:36] != self.previous_block_hash:
            raise ValueError("canonical header previous hash does not match the job")
        if type(self.merkle_root) is not bytes or len(self.merkle_root) != 32:
            raise ValueError("canonical Merkle root is invalid")
        if self.header_template[36:68] != self.merkle_root:
            raise ValueError("header template Merkle root does not match the canonical root")
        if type(self.coinbase_bytes) is not bytes or not self.coinbase_bytes:
            raise ValueError("canonical Coinbase bytes are invalid")
        if type(self.transactions_bytes) is not tuple:
            raise ValueError("canonical transaction snapshot must be immutable")
        if (
            type(self.transaction_sigops) is not tuple
            or type(self.transaction_weights) is not tuple
            or len(self.transaction_sigops) != len(self.transactions_bytes)
            or len(self.transaction_weights) != len(self.transactions_bytes)
        ):
            raise ValueError("canonical transaction limit metadata is incomplete")
        if any(type(value) is not int or not 0 <= value <= (1 << 63) - 1 for value in self.transaction_sigops):
            raise ValueError("canonical transaction sigop metadata is invalid")
        if any(type(value) is not int or not 1 <= value <= (1 << 63) - 1 for value in self.transaction_weights):
            raise ValueError("canonical transaction weight metadata is invalid")
        validate_core_template_limits(
            self.sigop_limit,
            self.size_limit,
            self.weight_limit,
        )
        if type(self.timestamp) is not int or not 0 <= self.timestamp <= UINT32_MAX:
            raise ValueError("canonical timestamp is invalid")
        if int.from_bytes(self.header_template[68:72], "little") != self.timestamp:
            raise ValueError("canonical header timestamp does not match the job")
        if type(self.compact_target) is not int or not 0 <= self.compact_target <= UINT32_MAX:
            raise ValueError("canonical compact target is invalid")
        if int.from_bytes(self.header_template[72:76], "little") != self.compact_target:
            raise ValueError("canonical header compact target does not match the job")
        if decode_compact_target(self.compact_target, network=self.network) != self.full_target:
            raise ValueError("canonical target disagrees with compact target")
        for nonce in (self.nonce_start, self.nonce_end):
            if type(nonce) is not int or not 0 <= nonce <= UINT32_MAX:
                raise ValueError("canonical nonce range is outside uint32")
        if self.nonce_start > self.nonce_end:
            raise ValueError("canonical nonce range is reversed")
        if int.from_bytes(self.header_template[76:80], "little") != self.nonce_start:
            raise ValueError("canonical header nonce does not match the assigned range")
        if self.witness_commitment is not None and (
            type(self.witness_commitment) is not bytes
            or len(self.witness_commitment) != 38
            or not self.witness_commitment.startswith(bytes.fromhex("6a24aa21a9ed"))
        ):
            raise ValueError("canonical witness commitment is malformed")
        self._validate_block_snapshot()

    def _validate_block_snapshot(self) -> None:
        coinbase = parse_transaction(self.coinbase_bytes)
        if len(coinbase.inputs) != 1:
            raise ValueError("canonical block must contain one coinbase input")
        coinbase_input = coinbase.inputs[0]
        if coinbase_input.previous.txid != bytes(32) or coinbase_input.previous.index != UINT32_MAX:
            raise ValueError("canonical first transaction is not a coinbase")
        if not 2 <= len(coinbase_input.script_sig) <= MAX_COINBASE_SCRIPT_SIG_SIZE:
            raise ValueError("canonical coinbase scriptSig must contain between 2 and 100 bytes")
        if not coinbase_input.script_sig.startswith(script_num(self.height)):
            raise ValueError("canonical coinbase scriptSig does not begin with the BIP34 height")
        if not coinbase.outputs:
            raise ValueError("canonical coinbase has no payout output")
        validate_payout_script(coinbase.outputs[0].script_pubkey)

        transactions = tuple(parse_transaction(data) for data in self.transactions_bytes)
        root, mutated = merkle_root((coinbase.txid(), *(tx.txid() for tx in transactions)))
        if mutated or root != self.merkle_root:
            raise ValueError("canonical transaction snapshot does not match its Merkle root")
        if self.witness_commitment is not None:
            if (
                len(coinbase.witnesses) != 1
                or len(coinbase.witnesses[0]) != 1
                or len(coinbase.witnesses[0][0]) != 32
            ):
                raise ValueError("canonical coinbase witness reserved value is invalid")
            reserved_value = coinbase.witnesses[0][0]
            witness_root, witness_mutated = witness_merkle_root((coinbase, *transactions))
            if witness_mutated:
                raise ValueError("canonical witness Merkle mutation detected")
            matching_commitments = [
                output.script_pubkey
                for output in coinbase.outputs
                if len(output.script_pubkey) == 38
                and output.script_pubkey.startswith(bytes.fromhex("6a24aa21a9ed"))
            ]
            if not matching_commitments or matching_commitments[-1] != self.witness_commitment:
                raise ValueError("canonical coinbase does not contain its witness commitment")
            if matching_commitments[-1] != (
                bytes.fromhex("6a24aa21a9ed")
                + sha256d(witness_root + reserved_value)
            ):
                raise ValueError("canonical witness commitment does not match its transactions")
        elif coinbase.has_witness() or any(tx.has_witness() for tx in transactions):
            raise ValueError("canonical witness data is missing its block commitment")

    def reconstruct_header(self, nonce: int) -> bytes:
        if type(nonce) is not int:
            raise ValueError("candidate nonce must be an integer")
        if nonce < self.nonce_start or nonce > self.nonce_end:
            raise ValueError("candidate nonce is outside the assigned range")
        header = bytearray(self.header_template)
        header[76:80] = pack("<I", nonce)
        return bytes(header)

    def reconstruct_block(self, nonce: int) -> bytes:
        header = self.reconstruct_header(nonce)
        if header[36:68] != self.merkle_root:
            raise ValueError("reconstructed header Merkle root is inconsistent")
        transactions = (
            parse_transaction(self.coinbase_bytes),
            *(parse_transaction(data) for data in self.transactions_bytes),
        )
        template_transactions = transactions[1:]
        calculated_weights = tuple(
            (len(transaction.serialize_no_witness()) * (WITNESS_SCALE_FACTOR - 1))
            + len(transaction.serialize())
            for transaction in template_transactions
        )
        if calculated_weights != self.transaction_weights:
            raise ValueError("Core transaction weight metadata disagrees with serialized data")
        if self.weight_limit is None and (
            self.witness_commitment is not None
            or any(transaction.has_witness() for transaction in transactions)
        ):
            raise ValueError("a pre-SegWit template cannot reconstruct witness data")

        block = serialize_block(
            header=header,
            transactions=transactions,
            expected_merkle_root=self.merkle_root,
        )
        stripped_block = (
            header
            + compact_size(len(transactions))
            + b"".join(transaction.serialize_no_witness() for transaction in transactions)
        )
        block_weight = (
            len(stripped_block) * (WITNESS_SCALE_FACTOR - 1)
            + len(block)
        )
        effective_weight_limit = (
            self.weight_limit if self.weight_limit is not None else MAX_BLOCK_WEIGHT
        )
        if len(block) > self.size_limit:
            raise ValueError("reconstructed block exceeds the Core template size limit")
        if block_weight > effective_weight_limit:
            raise ValueError("reconstructed block exceeds the Core weight limit")

        coinbase = transactions[0]
        coinbase_legacy_sigops = sum(
            legacy_sigop_count(txin.script_sig) for txin in coinbase.inputs
        ) + sum(legacy_sigop_count(txout.script_pubkey) for txout in coinbase.outputs)
        coinbase_sigop_cost = coinbase_legacy_sigops * (
            1 if self.weight_limit is None else WITNESS_SCALE_FACTOR
        )
        total_sigops = sum(self.transaction_sigops) + coinbase_sigop_cost
        if total_sigops > self.sigop_limit:
            raise ValueError("reconstructed block exceeds the Core template sigop limit")
        return block


def _parse_nonce_range(value: str) -> tuple[int, int]:
    if not isinstance(value, str) or len(value) != 16 or any(ch not in "0123456789abcdefABCDEF" for ch in value):
        raise ValueError("Core nonce range must contain 16 hexadecimal characters")
    start = int(value[:8], 16)
    end = int(value[8:], 16)
    if start > end:
        raise ValueError("Core nonce range is reversed")
    return start, end


def _canonical_id(payload: bytes) -> str:
    return sha256(payload).hexdigest()


def build_canonical_job(
    template: OfflineBlockJob,
    *,
    payout_script: bytes,
    timestamp: int,
    nonce_start: int,
    nonce_end: int,
    extra_nonce: bytes = b"",
    witness_reserved_value: bytes | None = None,
) -> CanonicalMiningJob:
    if type(template) is not OfflineBlockJob:
        raise TypeError("template must be an OfflineBlockJob")
    validate_network_identity(template.network)
    validate_payout_script(payout_script)
    if payout_script != template.payout_script:
        raise ValueError("payout script does not match the validated block job")
    if type(timestamp) is not int or not template.minimum_time <= timestamp <= template.current_time:
        raise ValueError("timestamp is outside the validated template interval")
    if timestamp > UINT32_MAX:
        raise ValueError("timestamp exceeds uint32")

    core_start, core_end = _parse_nonce_range(template.nonce_range)
    for nonce in (nonce_start, nonce_end):
        if type(nonce) is not int or not 0 <= nonce <= UINT32_MAX:
            raise ValueError("assigned nonce is outside uint32")
    if nonce_start > nonce_end:
        raise ValueError("assigned nonce range is reversed")
    if nonce_start < core_start or nonce_end > core_end:
        raise ValueError("assigned nonce range exceeds the Core template range")

    segwit = any(rule.lstrip("!") == "segwit" for rule in template.rules)
    if segwit and template.default_witness_commitment is None:
        raise ValueError("SegWit template requires an explicit witness commitment")
    if segwit and witness_reserved_value is None:
        raise ValueError("SegWit template requires an explicit witness reserved value")
    if not segwit and witness_reserved_value is not None:
        raise ValueError("witness reserved value is not allowed without the SegWit rule")

    coinbase = build_coinbase(
        height=template.height,
        payout_script=payout_script,
        value=template.coinbase_value,
        extra_nonce=extra_nonce,
        coinbase_aux=template.coinbase_aux,
        version=2,
        witness_reserved_value=witness_reserved_value,
    )

    parsed_transactions: list[Transaction] = []
    transaction_bytes: list[bytes] = []
    for transaction in template.transactions:
        parsed = parse_transaction(transaction.data)
        calculated_txid = parsed.txid()[::-1].hex()
        if calculated_txid != transaction.txid.lower():
            raise ValueError("template transaction TXID does not match serialized bytes")
        if template.weight_limit is None and parsed.has_witness():
            raise ValueError("a pre-SegWit template cannot contain witness transactions")
        if segwit and transaction.witness_hash is None:
            raise ValueError("SegWit transaction is missing its witness hash")
        if segwit and parsed.witness_txid()[::-1].hex() != transaction.witness_hash.lower():
            raise ValueError("template transaction witness hash does not match serialized bytes")
        parsed_transactions.append(parsed)
        transaction_bytes.append(transaction.data)

    witness_commitment = None
    if segwit:
        witness_root, mutated = witness_merkle_root((coinbase.transaction, *parsed_transactions))
        if mutated:
            raise ValueError("witness Merkle mutation detected")
        coinbase = add_witness_commitment(coinbase, witness_root)
        witness_commitment = coinbase.transaction.outputs[-1].script_pubkey
        if witness_commitment != template.default_witness_commitment:
            raise ValueError("reconstructed witness commitment differs from the Core template commitment")

    transactions = (coinbase.transaction, *parsed_transactions)
    root, mutated = merkle_root(tuple(transaction.txid() for transaction in transactions))
    if mutated:
        raise ValueError("transaction Merkle mutation detected")

    header_template = serialize_block_header(
        version=template.version,
        previous_block_hash=bytes.fromhex(template.previous_block_hash)[::-1],
        merkle_root_bytes=root,
        timestamp=timestamp,
        compact_target=template.compact_target,
        nonce=nonce_start,
    )
    snapshot_payload = json.dumps(
        {
            "protocol_version": 1,
            "network": template.network.chain_type,
            "genesis": template.network.genesis_hash,
            "generation_id": template.generation_id,
            "height": template.height,
            "previous_block_hash": template.previous_block_hash.lower(),
            "header_version": template.version,
            "compact_target": template.compact_target,
            "timestamp": timestamp,
            "nonce_start": nonce_start,
            "nonce_end": nonce_end,
            "sigop_limit": template.sigop_limit,
            "size_limit": template.size_limit,
            "weight_limit": template.weight_limit,
            "coinbase": coinbase.transaction.serialize().hex(),
            "transactions": [
                {
                    "data": data.hex(),
                    "sigops": transaction.sigops,
                    "weight": transaction.weight,
                }
                for data, transaction in zip(transaction_bytes, template.transactions)
            ],
            "witness_commitment": witness_commitment.hex() if witness_commitment else None,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")
    snapshot_fingerprint = _canonical_id(snapshot_payload)
    job_id = _canonical_id(
        snapshot_payload + b"\x00job-id\x00" + template.generation_id.encode("ascii")
    )

    job = CanonicalMiningJob(
        protocol_version=1,
        network=template.network,
        genesis_hash=template.network.genesis_hash,
        generation_id=template.generation_id,
        job_id=job_id,
        snapshot_fingerprint=snapshot_fingerprint,
        height=template.height,
        previous_block_hash=bytes.fromhex(template.previous_block_hash)[::-1],
        header_version=template.version,
        compact_target=template.compact_target,
        full_target=decode_compact_target(template.compact_target, network=template.network),
        timestamp=timestamp,
        header_template=header_template,
        merkle_root=root,
        coinbase_bytes=coinbase.transaction.serialize(),
        transactions_bytes=tuple(transaction_bytes),
        witness_commitment=witness_commitment,
        transaction_sigops=tuple(transaction.sigops for transaction in template.transactions),
        transaction_weights=tuple(transaction.weight for transaction in template.transactions),
        sigop_limit=template.sigop_limit,
        size_limit=template.size_limit,
        weight_limit=template.weight_limit,
        nonce_start=nonce_start,
        nonce_end=nonce_end,
    )
    job.reconstruct_block(nonce_start)
    return job
