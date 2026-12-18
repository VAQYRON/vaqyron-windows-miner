"""Offline Core-compatible serialization primitives for VAQYRON TESTNET blocks."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from struct import pack, unpack

UINT32_MAX = (1 << 32) - 1
UINT64_MAX = (1 << 64) - 1
MAX_SCRIPT_SIZE = 10_000
MAX_COINBASE_SCRIPT_SIG_SIZE = 100
MAX_TRANSACTION_SIZE = 400_000
MAX_BLOCK_SERIALIZED_SIZE = 4_000_000
MAX_BLOCK_SIZE = MAX_BLOCK_SERIALIZED_SIZE
MAX_BLOCK_WEIGHT = 4_000_000
MAX_BLOCK_SIGOPS_COST = 80_000
WITNESS_SCALE_FACTOR = 4
MAX_MONEY = 24_000_000 * 100_000_000


def legacy_sigop_count(script: bytes) -> int:
    """Mirror Core CScript::GetSigOpCount(false) for a serialized script."""
    if type(script) is not bytes:
        raise ValueError("script must be immutable bytes")
    offset = 0
    count = 0
    while offset < len(script):
        opcode = script[offset]
        offset += 1
        if 1 <= opcode <= 75:
            data_size = opcode
        elif opcode == 0x4C:
            if offset + 1 > len(script):
                break
            data_size = script[offset]
            offset += 1
        elif opcode == 0x4D:
            if offset + 2 > len(script):
                break
            data_size = int.from_bytes(script[offset:offset + 2], "little")
            offset += 2
        elif opcode == 0x4E:
            if offset + 4 > len(script):
                break
            data_size = int.from_bytes(script[offset:offset + 4], "little")
            offset += 4
        else:
            data_size = 0
            if opcode in (0xAC, 0xAD):
                count += 1
            elif opcode in (0xAE, 0xAF):
                count += 20
        if offset + data_size > len(script):
            break
        offset += data_size
    return count


def validate_core_template_limits(
    sigop_limit: int,
    size_limit: int,
    weight_limit: int | None,
) -> None:
    if type(sigop_limit) is not int or not 1 <= sigop_limit <= MAX_BLOCK_SIGOPS_COST:
        raise ValueError("Core sigop limit is outside the consensus range")
    if type(size_limit) is not int or not 1 <= size_limit <= MAX_BLOCK_SERIALIZED_SIZE:
        raise ValueError("Core size limit is outside the consensus range")
    if weight_limit is None:
        if (
            sigop_limit > MAX_BLOCK_SIGOPS_COST // WITNESS_SCALE_FACTOR
            or size_limit > MAX_BLOCK_SERIALIZED_SIZE // WITNESS_SCALE_FACTOR
        ):
            raise ValueError("pre-SegWit template limits exceed Core's scaled limits")
    elif type(weight_limit) is not int or not 1 <= weight_limit <= MAX_BLOCK_WEIGHT:
        raise ValueError("Core weight limit is outside the consensus range")


def compact_size(value: int) -> bytes:
    if type(value) is not int or not 0 <= value <= UINT32_MAX:
        raise ValueError("CompactSize value must fit an unsigned 32-bit integer")
    if value < 0xFD:
        return bytes([value])
    if value <= 0xFFFF:
        return b"\xfd" + pack("<H", value)
    if value <= UINT32_MAX:
        return b"\xfe" + pack("<I", value)
    raise ValueError("CompactSize value exceeds the supported 32-bit range")


def compact_size_64(value: int) -> bytes:
    if type(value) is not int or not 0 <= value <= UINT64_MAX:
        raise ValueError("CompactSize value exceeds the unsigned 64-bit range")
    if value <= UINT32_MAX:
        return compact_size(value)
    return b"\xff" + pack("<Q", value)


def script_push(data: bytes) -> bytes:
    if type(data) is not bytes:
        raise ValueError("script push must be bytes")
    if len(data) > 520:
        raise ValueError("script push exceeds 520 bytes")
    if len(data) == 0:
        return b"\x00"
    if len(data) <= 75:
        prefix = bytes([len(data)])
    elif len(data) <= 0xFF:
        prefix = b"\x4c" + bytes([len(data)])
    elif len(data) <= 0xFFFF:
        prefix = b"\x4d" + pack("<H", len(data))
    else:
        prefix = b"\x4e" + pack("<I", len(data))
    return prefix + data


def script_num(value: int) -> bytes:
    if type(value) is not int or not 0 <= value <= (1 << 31) - 1:
        raise ValueError("script number must fit a positive signed 31-bit Core script number")
    if value == 0:
        return b"\x00"
    if 1 <= value <= 16:
        return bytes([0x50 + value])

    raw = bytearray()
    remaining = value
    while remaining:
        raw.append(remaining & 0xFF)
        remaining >>= 8
    if raw[-1] & 0x80:
        raw.append(0)
    return bytes([len(raw)]) + bytes(raw)


def sha256d(data: bytes) -> bytes:
    return sha256(sha256(data).digest()).digest()


@dataclass(frozen=True)
class TxOutPoint:
    txid: bytes
    index: int

    def __post_init__(self) -> None:
        if type(self.txid) is not bytes or len(self.txid) != 32:
            raise ValueError("outpoint transaction ID must be 32 serialized bytes")
        if type(self.index) is not int or not 0 <= self.index <= UINT32_MAX:
            raise ValueError("outpoint index must be an unsigned 32-bit integer")

    def serialize(self) -> bytes:
        return self.txid + pack("<I", self.index)


@dataclass(frozen=True)
class TxInput:
    previous: TxOutPoint
    script_sig: bytes
    sequence: int = 0xFFFFFFFF

    def __post_init__(self) -> None:
        if not isinstance(self.previous, TxOutPoint):
            raise ValueError("transaction input has an invalid outpoint")
        if type(self.script_sig) is not bytes or len(self.script_sig) > MAX_SCRIPT_SIZE:
            raise ValueError("transaction input script is invalid or oversized")
        if type(self.sequence) is not int or not 0 <= self.sequence <= UINT32_MAX:
            raise ValueError("transaction sequence must be an unsigned 32-bit integer")

    def serialize(self) -> bytes:
        return (
            self.previous.serialize()
            + compact_size(len(self.script_sig))
            + self.script_sig
            + pack("<I", self.sequence)
        )


@dataclass(frozen=True)
class TxOutput:
    value: int
    script_pubkey: bytes

    def __post_init__(self) -> None:
        if type(self.value) is not int or not -1 <= self.value <= MAX_MONEY:
            raise ValueError("transaction output value is outside the supported signed 64-bit range")
        if type(self.script_pubkey) is not bytes or len(self.script_pubkey) > MAX_SCRIPT_SIZE:
            raise ValueError("transaction output script is invalid or oversized")

    def serialize(self) -> bytes:
        return pack("<q", self.value) + compact_size(len(self.script_pubkey)) + self.script_pubkey


@dataclass(frozen=True)
class Transaction:
    version: int
    inputs: tuple[TxInput, ...]
    outputs: tuple[TxOutput, ...]
    locktime: int
    witnesses: tuple[tuple[bytes, ...], ...] = ()

    def __post_init__(self) -> None:
        if type(self.version) is not int or not -(1 << 31) <= self.version < (1 << 31):
            raise ValueError("transaction version must fit a signed 32-bit integer")
        if type(self.inputs) is not tuple or not self.inputs or len(self.inputs) > 0xFFFFFFFF:
            raise ValueError("transaction input vector must be non-empty")
        if type(self.outputs) is not tuple or len(self.outputs) > 0xFFFFFFFF:
            raise ValueError("transaction output vector is invalid")
        if type(self.locktime) is not int or not 0 <= self.locktime <= UINT32_MAX:
            raise ValueError("transaction locktime must be an unsigned 32-bit integer")
        witnesses = self.witnesses
        if witnesses == () and self.inputs:
            object.__setattr__(self, "witnesses", tuple(() for _ in self.inputs))
            witnesses = self.witnesses
        if type(witnesses) is not tuple or len(witnesses) != len(self.inputs):
            raise ValueError("witness vector must contain one stack per input")
        if any(type(stack) is not tuple for stack in witnesses):
            raise ValueError("witness stack must be an immutable tuple")
        for stack in witnesses:
            if any(type(item) is not bytes or len(item) > MAX_SCRIPT_SIZE for item in stack):
                raise ValueError("witness item is invalid or oversized")

    def has_witness(self) -> bool:
        return any(stack for stack in self.witnesses)

    def serialize_no_witness(self) -> bytes:
        return (
            pack("<i", self.version)
            + compact_size(len(self.inputs))
            + b"".join(item.serialize() for item in self.inputs)
            + compact_size(len(self.outputs))
            + b"".join(output.serialize() for output in self.outputs)
            + pack("<I", self.locktime)
        )

    def serialize(self) -> bytes:
        if not self.has_witness():
            return self.serialize_no_witness()

        first = pack("<i", self.version) + b"\x00\x01"
        first += compact_size(len(self.inputs)) + b"".join(item.serialize() for item in self.inputs)
        first += compact_size(len(self.outputs)) + b"".join(output.serialize() for output in self.outputs)
        witness = bytearray()
        for stack in self.witnesses:
            witness.extend(compact_size(len(stack)))
            for item in stack:
                witness.extend(compact_size_64(len(item)))
                witness.extend(item)
        return first + bytes(witness) + pack("<I", self.locktime)

    def txid(self) -> bytes:
        return sha256d(self.serialize_no_witness())

    def witness_txid(self) -> bytes:
        return sha256d(self.serialize())

    @property
    def size(self) -> int:
        return len(self.serialize())


@dataclass(frozen=True)
class Coinbase:
    transaction: Transaction
    reserved_value: bytes


def push_script_integer(value: int) -> bytes:
    return script_num(value)


def validate_payout_script(script: bytes) -> bytes:
    if type(script) is not bytes:
        raise ValueError("payout script must be immutable bytes")
    if (
        len(script) == 25
        and script[:3] == bytes.fromhex("76a914")
        and script[-2:] == bytes.fromhex("88ac")
    ):
        return script
    if (
        len(script) == 23
        and script[:2] == bytes.fromhex("a914")
        and script[-1:] == bytes.fromhex("87")
    ):
        return script
    if len(script) >= 4 and script[1] == len(script) - 2:
        program_length = len(script) - 2
        if script[0] == 0 and program_length in (20, 32):
            return script
        if 0x51 <= script[0] <= 0x60 and 2 <= program_length <= 40:
            return script
    raise ValueError("payout script is not a supported standard output script")


def build_coinbase(
    *,
    height: int,
    payout_script: bytes,
    value: int,
    extra_nonce: bytes = b"",
    coinbase_aux: tuple[tuple[str, bytes], ...] = (),
    version: int = 2,
    witness_reserved_value: bytes | None = None,
) -> Coinbase:
    if type(height) is not int or not 1 <= height <= (1 << 31) - 1:
        raise ValueError("block height must fit the positive BIP34 script number range")
    validate_payout_script(payout_script)
    if type(value) is not int or not 0 <= value <= MAX_MONEY:
        raise ValueError("coinbase value exceeds VAQYRON money bounds")
    if type(extra_nonce) is not bytes or len(extra_nonce) > 256:
        raise ValueError("extra nonce must be bounded bytes")
    if type(coinbase_aux) is not tuple:
        raise ValueError("coinbase auxiliary data must be an immutable tuple")
    auxiliary_values: list[bytes] = []
    auxiliary_keys: set[str] = set()
    for entry in coinbase_aux:
        if (
            type(entry) is not tuple
            or len(entry) != 2
            or type(entry[0]) is not str
            or not entry[0]
            or not entry[0].isascii()
            or type(entry[1]) is not bytes
            or entry[0] in auxiliary_keys
        ):
            raise ValueError("coinbase auxiliary data is malformed")
        auxiliary_keys.add(entry[0])
        auxiliary_values.append(entry[1])

    script_sig = script_num(height) + b"\x00" + b"".join(auxiliary_values)
    if extra_nonce:
        script_sig += script_push(extra_nonce)
    if not 2 <= len(script_sig) <= MAX_COINBASE_SCRIPT_SIG_SIZE:
        raise ValueError("coinbase scriptSig must contain between 2 and 100 bytes")
    coinbase_input = TxInput(
        previous=TxOutPoint(txid=b"\x00" * 32, index=UINT32_MAX),
        script_sig=script_sig,
        sequence=0xFFFFFFFE,
    )
    reserved = witness_reserved_value if witness_reserved_value is not None else b"\x00" * 32
    if type(reserved) is not bytes or len(reserved) != 32:
        raise ValueError("coinbase witness reserved value must be exactly 32 bytes")
    transaction = Transaction(
        version=version,
        inputs=(coinbase_input,),
        outputs=(TxOutput(value=value, script_pubkey=payout_script),),
        locktime=height - 1,
        witnesses=((reserved,),) if witness_reserved_value is not None else ((),),
    )
    return Coinbase(transaction=transaction, reserved_value=reserved)


def merkle_root(leaves: list[bytes] | tuple[bytes, ...]) -> tuple[bytes, bool]:
    if type(leaves) not in (list, tuple):
        raise ValueError("Merkle leaves must be an ordered list or tuple")
    hashes = list(leaves)
    for leaf in hashes:
        if type(leaf) is not bytes or len(leaf) != 32:
            raise ValueError("Merkle leaf must be exactly 32 serialized bytes")
    mutated = False
    while len(hashes) > 1:
        for index in range(0, len(hashes) - 1, 2):
            if hashes[index] == hashes[index + 1]:
                mutated = True
        if len(hashes) & 1:
            hashes.append(hashes[-1])
        hashes = [
            sha256d(hashes[index] + hashes[index + 1])
            for index in range(0, len(hashes), 2)
        ]
    if not hashes:
        return b"\x00" * 32, False
    return hashes[0], mutated


def witness_merkle_root(transactions: tuple[Transaction, ...] | list[Transaction]) -> tuple[bytes, bool]:
    if type(transactions) not in (list, tuple) or not transactions:
        raise ValueError("witness Merkle tree requires at least Coinbase")
    leaves = [b"\x00" * 32]
    for index, transaction in enumerate(transactions[1:], start=1):
        if not isinstance(transaction, Transaction):
            raise ValueError(f"transaction {index} has an unsupported representation")
        leaves.append(transaction.witness_txid())
    return merkle_root(leaves)


def witness_commitment(witness_root: bytes, reserved_value: bytes) -> bytes:
    if type(witness_root) is not bytes or len(witness_root) != 32:
        raise ValueError("witness root must be exactly 32 bytes")
    if type(reserved_value) is not bytes or len(reserved_value) != 32:
        raise ValueError("reserved value must be exactly 32 bytes")
    return b"\x6a\x24\xaa\x21\xa9\xed" + sha256d(witness_root + reserved_value)


def add_witness_commitment(coinbase: Coinbase, witness_root: bytes) -> Coinbase:
    if not isinstance(coinbase, Coinbase):
        raise ValueError("coinbase has an unsupported representation")
    commitment = witness_commitment(witness_root, coinbase.reserved_value)
    transaction = Transaction(
        version=coinbase.transaction.version,
        inputs=coinbase.transaction.inputs,
        outputs=coinbase.transaction.outputs + (TxOutput(value=0, script_pubkey=commitment),),
        locktime=coinbase.transaction.locktime,
        witnesses=coinbase.transaction.witnesses,
    )
    return Coinbase(transaction=transaction, reserved_value=coinbase.reserved_value)


def serialize_header(
    *,
    version: int,
    previous_block_hash: bytes,
    merkle_root_bytes: bytes,
    timestamp: int,
    compact_target: int,
    nonce: int,
) -> bytes:
    if type(version) is not int or not -(1 << 31) <= version < (1 << 31):
        raise ValueError("header version is outside the signed 32-bit range")
    if type(previous_block_hash) is not bytes or len(previous_block_hash) != 32:
        raise ValueError("previous block hash must be exactly 32 serialized bytes")
    if type(merkle_root_bytes) is not bytes or len(merkle_root_bytes) != 32:
        raise ValueError("Merkle root must be exactly 32 serialized bytes")
    for name, value in (("timestamp", timestamp), ("nonce", nonce)):
        if type(value) is not int or not 0 <= value <= UINT32_MAX:
            raise ValueError(f"{name} must be an unsigned 32-bit integer")
    if type(compact_target) is not int or not 0 <= compact_target <= UINT32_MAX:
        raise ValueError("compact target must be an unsigned 32-bit integer")
    return pack(
        "<i32s32sIII",
        version,
        previous_block_hash,
        merkle_root_bytes,
        timestamp,
        compact_target,
        nonce,
    )


def serialize_block(
    *,
    header: bytes,
    transactions: tuple[Transaction, ...] | list[Transaction],
    expected_merkle_root: bytes,
) -> bytes:
    if type(header) is not bytes or len(header) != 80:
        raise ValueError("block header must be exactly 80 bytes")
    if type(transactions) not in (list, tuple) or not transactions:
        raise ValueError("block must contain at least a Coinbase transaction")
    if not isinstance(transactions[0], Transaction) or not transactions[0].inputs:
        raise ValueError("transaction zero is not a Coinbase transaction")
    if any(not isinstance(transaction, Transaction) for transaction in transactions):
        raise ValueError("block contains an unsupported transaction")

    root, mutated = merkle_root([transaction.txid() for transaction in transactions])
    if mutated:
        raise ValueError("transaction Merkle leaves contain a detected duplicate-pair mutation")
    serialized_transactions = b"".join(transaction.serialize() for transaction in transactions)
    if len(serialized_transactions) > MAX_BLOCK_SIZE:
        raise ValueError("serialized block exceeds the fixed size bound")
    if header[36:68] != root:
        raise ValueError("header Merkle root does not match the block transactions")
    if type(expected_merkle_root) is not bytes or len(expected_merkle_root) != 32:
        raise ValueError("expected Merkle root must be exactly 32 bytes")
    if root != expected_merkle_root:
        raise ValueError("expected Merkle root does not match block transactions")
    return header + compact_size(len(transactions)) + serialized_transactions
