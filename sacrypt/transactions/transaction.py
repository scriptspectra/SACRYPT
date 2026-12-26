"""UTXO transaction model, deterministic binary serialization, and Ed25519 signing.

This module defines the core SACRYPT UTXO transaction structures:

    OutPoint:
        Immutable reference (txid, output_index) to a previously created output.
    TxInput:
        Spends an OutPoint and carries optional Ed25519 authorization fields
        (32-byte public_key and 64-byte signature).
    TxOutput:
        Assigns a strictly positive integer amount (smallest units) to a
        validated SACRYPT address.
    Transaction:
        Immutable transaction supporting both regular UTXO spends and
        block-height-committed coinbase reward transactions.

Binary serialization uses explicit big-endian (network byte order) layout via
Python's ``struct`` module. No dictionary ordering or JSON serialization is
used for consensus transaction encoding or transaction ID derivation.

This module intentionally does not check UTXO existence, balances, fees, or
block reward subsidies. Those belong to the state engine and consensus layer.
"""

from __future__ import annotations

import hmac
import struct
from dataclasses import dataclass
from typing import Any

from sacrypt.crypto.hashing import DOMAIN_TRANSACTION, HASH_SIZE, domain_hash
from sacrypt.crypto.identity import KeyPair, derive_address, is_valid_address
from sacrypt.crypto.signatures import (
    PUBLIC_KEY_SIZE,
    SIGNATURE_SIZE,
    verify_signature,
)

SUPPORTED_TX_VERSION = 1
DOMAIN_TX_SIGNING_PREIMAGE = b"SACRYPT:TX:SIGHASH_ALL:v1"

_FLAG_REGULAR = 0x00
_FLAG_COINBASE = 0x01

_UINT8_MAX = 0xFF
_UINT16_MAX = 0xFFFF
_UINT32_MAX = 0xFFFFFFFF
_UINT64_MAX = 0xFFFFFFFFFFFFFFFF

MAX_TX_INPUTS = 10_000
MAX_TX_OUTPUTS = 10_000
MAX_TX_SIZE_BYTES = 1 * 1024 * 1024  # 1 MiB


def _require_bytes(value: Any, field_name: str) -> bytes:
    """Validate that value is an exact bytes object."""
    if not isinstance(value, bytes):
        raise TypeError(f"{field_name} must be bytes")
    return value


def _require_int_range(
    value: Any,
    field_name: str,
    *,
    min_value: int,
    max_value: int,
) -> int:
    """Validate an integer (excluding bool) within [min_value, max_value]."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{field_name} must be an integer")
    if not min_value <= value <= max_value:
        raise ValueError(
            f"{field_name} must be between {min_value} and {max_value}"
        )
    return value


class _BinaryReader:
    """Cursor-based big-endian binary reader with strict bounds checking."""

    def __init__(self, raw: bytes) -> None:
        self._raw = raw
        self._offset = 0

    @property
    def offset(self) -> int:
        return self._offset

    @property
    def remaining(self) -> int:
        return len(self._raw) - self._offset

    def read_bytes(self, count: int, field_name: str) -> bytes:
        """Read exactly count raw bytes or raise ValueError if truncated."""
        if count < 0 or self._offset + count > len(self._raw):
            raise ValueError(
                f"Truncated transaction while reading {field_name} "
                f"(needed {count} bytes, {self.remaining} remaining)"
            )
        chunk = self._raw[self._offset : self._offset + count]
        self._offset += count
        return chunk

    def read_struct(self, fmt: str, field_name: str) -> tuple[Any, ...]:
        """Unpack a big-endian struct format from the current cursor position."""
        size = struct.calcsize(fmt)
        chunk = self.read_bytes(size, field_name)
        return struct.unpack(fmt, chunk)


@dataclass(frozen=True, slots=True)
class OutPoint:
    """Immutable reference to a specific output of a previous transaction.

    Attributes:
        txid:
            32-byte transaction identifier of the referenced transaction.
        index:
            Zero-based uint32 output index within that transaction.
    """

    txid: bytes
    index: int

    def __post_init__(self) -> None:
        txid = _require_bytes(self.txid, "txid")
        if len(txid) != HASH_SIZE:
            raise ValueError(f"txid must contain exactly {HASH_SIZE} bytes")
        _require_int_range(
            self.index,
            "index",
            min_value=0,
            max_value=_UINT32_MAX,
        )


@dataclass(frozen=True, slots=True)
class TxInput:
    """Immutable transaction input spending an existing OutPoint.

    Attributes:
        outpoint:
            Reference to the UTXO being consumed.
        public_key:
            Empty bytes (unsigned) or raw 32-byte Ed25519 public key.
        signature:
            Empty bytes (unsigned) or raw 64-byte Ed25519 signature.
    """

    outpoint: OutPoint
    public_key: bytes = b""
    signature: bytes = b""

    def __post_init__(self) -> None:
        if not isinstance(self.outpoint, OutPoint):
            raise TypeError("outpoint must be an OutPoint")

        pub = _require_bytes(self.public_key, "public_key")
        if len(pub) not in (0, PUBLIC_KEY_SIZE):
            raise ValueError(
                f"public_key must be empty or exactly {PUBLIC_KEY_SIZE} bytes"
            )

        sig = _require_bytes(self.signature, "signature")
        if len(sig) not in (0, SIGNATURE_SIZE):
            raise ValueError(
                f"signature must be empty or exactly {SIGNATURE_SIZE} bytes"
            )


@dataclass(frozen=True, slots=True)
class TxOutput:
    """Immutable transaction output assigning integer smallest units to an address.

    Attributes:
        recipient_address:
            Validated SACRYPT address (sac1<64 lowercase hex>).
        amount:
            Strictly positive uint64 integer in smallest units (1..2^64-1).
    """

    recipient_address: str
    amount: int

    def __post_init__(self) -> None:
        if not isinstance(self.recipient_address, str):
            raise TypeError("recipient_address must be a string")
        if not is_valid_address(self.recipient_address):
            raise ValueError(
                f"Invalid SACRYPT recipient address: {self.recipient_address!r}"
            )
        _require_int_range(
            self.amount,
            "amount",
            min_value=1,
            max_value=_UINT64_MAX,
        )


@dataclass(frozen=True, slots=True)
class Transaction:
    """Immutable UTXO transaction supporting regular spends and coinbase rewards.

    Attributes:
        inputs:
            Tuple of TxInput instances (empty for coinbase, >= 1 for regular).
        outputs:
            Non-empty tuple of TxOutput instances.
        version:
            Protocol transaction format version (currently 1).
        is_coinbase:
            True for block-reward coinbase transactions, False for regular spends.
        block_height:
            Non-negative uint64 block height required for coinbase transactions
            (ensures distinct txids across blocks); must be None for regular
            transactions.
    """

    inputs: tuple[TxInput, ...]
    outputs: tuple[TxOutput, ...]
    version: int = SUPPORTED_TX_VERSION
    is_coinbase: bool = False
    block_height: int | None = None

    def __post_init__(self) -> None:
        version = _require_int_range(
            self.version,
            "version",
            min_value=1,
            max_value=_UINT32_MAX,
        )
        if version != SUPPORTED_TX_VERSION:
            raise ValueError(
                f"Unsupported transaction version: {version} "
                f"(expected {SUPPORTED_TX_VERSION})"
            )

        if not isinstance(self.is_coinbase, bool):
            raise TypeError("is_coinbase must be a boolean")

        if not isinstance(self.inputs, tuple):
            raise TypeError("inputs must be a tuple of TxInput instances")
        if not isinstance(self.outputs, tuple):
            raise TypeError("outputs must be a tuple of TxOutput instances")

        if len(self.inputs) > MAX_TX_INPUTS:
            raise ValueError(
                f"Transaction input count {len(self.inputs)} exceeds "
                f"maximum {MAX_TX_INPUTS}"
            )
        if len(self.outputs) == 0:
            raise ValueError("Transaction must contain at least one output")
        if len(self.outputs) > MAX_TX_OUTPUTS:
            raise ValueError(
                f"Transaction output count {len(self.outputs)} exceeds "
                f"maximum {MAX_TX_OUTPUTS}"
            )

        for idx, inp in enumerate(self.inputs):
            if not isinstance(inp, TxInput):
                raise TypeError(f"inputs[{idx}] must be a TxInput")

        for idx, out in enumerate(self.outputs):
            if not isinstance(out, TxOutput):
                raise TypeError(f"outputs[{idx}] must be a TxOutput")

        if self.is_coinbase:
            if len(self.inputs) != 0:
                raise ValueError("Coinbase transactions must have zero inputs")
            if self.block_height is None:
                raise ValueError(
                    "Coinbase transactions must specify block_height"
                )
            _require_int_range(
                self.block_height,
                "block_height",
                min_value=0,
                max_value=_UINT64_MAX,
            )
        else:
            if len(self.inputs) == 0:
                raise ValueError(
                    "Regular transactions must contain at least one input"
                )
            if self.block_height is not None:
                raise ValueError(
                    "Regular transactions must have block_height=None"
                )
            seen_outpoints: set[OutPoint] = set()
            for inp in self.inputs:
                if inp.outpoint in seen_outpoints:
                    raise ValueError(
                        "Regular transaction contains duplicate OutPoint"
                    )
                seen_outpoints.add(inp.outpoint)

    def _serialize_outputs(self, buf: bytearray) -> None:
        """Append big-endian output count and serialized outputs to buf."""
        buf.extend(struct.pack(">I", len(self.outputs)))
        for out in self.outputs:
            addr_bytes = out.recipient_address.encode("utf-8")
            if len(addr_bytes) > _UINT16_MAX:
                raise ValueError("Encoded recipient address exceeds uint16")
            buf.extend(struct.pack(">H", len(addr_bytes)))
            buf.extend(addr_bytes)
            buf.extend(struct.pack(">Q", out.amount))

    def signing_preimage(self) -> bytes:
        """Compute the domain-separated SIGHASH_ALL transaction signing preimage.

        Commits deterministically to version, coinbase flag, optional coinbase
        block_height, all input OutPoints (without public keys or signatures),
        and all outputs (recipient_address and amount).

        Returns:
            32-byte domain-separated SHA-256 digest over the canonical unsigned
            transaction body.
        """
        buf = bytearray()
        flag = _FLAG_COINBASE if self.is_coinbase else _FLAG_REGULAR
        buf.extend(struct.pack(">IB", self.version, flag))

        if self.is_coinbase:
            assert self.block_height is not None
            buf.extend(struct.pack(">Q", self.block_height))

        buf.extend(struct.pack(">I", len(self.inputs)))
        for inp in self.inputs:
            buf.extend(inp.outpoint.txid)
            buf.extend(struct.pack(">I", inp.outpoint.index))

        self._serialize_outputs(buf)
        return domain_hash(DOMAIN_TX_SIGNING_PREIMAGE, bytes(buf))

    def serialize(self) -> bytes:
        """Serialize the complete transaction into deterministic big-endian bytes.

        Returns:
            Canonical binary encoding of the transaction including authorization
            fields.

        Raises:
            ValueError: If the encoded transaction exceeds MAX_TX_SIZE_BYTES.
        """
        buf = bytearray()
        flag = _FLAG_COINBASE if self.is_coinbase else _FLAG_REGULAR
        buf.extend(struct.pack(">IB", self.version, flag))

        if self.is_coinbase:
            assert self.block_height is not None
            buf.extend(struct.pack(">Q", self.block_height))

        buf.extend(struct.pack(">I", len(self.inputs)))
        for inp in self.inputs:
            buf.extend(inp.outpoint.txid)
            buf.extend(struct.pack(">I", inp.outpoint.index))
            buf.extend(struct.pack(">B", len(inp.public_key)))
            buf.extend(inp.public_key)
            buf.extend(struct.pack(">B", len(inp.signature)))
            buf.extend(inp.signature)

        self._serialize_outputs(buf)

        if len(buf) > MAX_TX_SIZE_BYTES:
            raise ValueError(
                f"Serialized transaction size {len(buf)} exceeds maximum "
                f"{MAX_TX_SIZE_BYTES} bytes"
            )

        return bytes(buf)

    @classmethod
    def deserialize(cls, raw: bytes) -> Transaction:
        """Deserialize a Transaction from strict canonical big-endian bytes.

        Rejects non-bytes input, empty or oversized buffers, unsupported
        versions, invalid flags, malformed field lengths, truncated buffers,
        and unexpected trailing bytes.

        Args:
            raw: Complete serialized transaction bytes.

        Returns:
            A validated immutable Transaction instance.

        Raises:
            TypeError: If raw is not bytes.
            ValueError: If raw violates the binary format or transaction rules.
        """
        raw = _require_bytes(raw, "raw")
        if len(raw) == 0:
            raise ValueError("Cannot deserialize empty transaction bytes")
        if len(raw) > MAX_TX_SIZE_BYTES:
            raise ValueError(
                f"Raw transaction size {len(raw)} exceeds maximum "
                f"{MAX_TX_SIZE_BYTES} bytes"
            )

        reader = _BinaryReader(raw)
        version, flag = reader.read_struct(">IB", "header")

        if version != SUPPORTED_TX_VERSION:
            raise ValueError(
                f"Unsupported transaction version: {version} "
                f"(expected {SUPPORTED_TX_VERSION})"
            )

        if flag == _FLAG_REGULAR:
            is_coinbase = False
            block_height: int | None = None
        elif flag == _FLAG_COINBASE:
            is_coinbase = True
            (block_height,) = reader.read_struct(">Q", "block_height")
        else:
            raise ValueError(f"Invalid transaction flag byte: 0x{flag:02x}")

        (input_count,) = reader.read_struct(">I", "input_count")
        if input_count > MAX_TX_INPUTS:
            raise ValueError(
                f"Input count {input_count} exceeds maximum {MAX_TX_INPUTS}"
            )

        inputs_list: list[TxInput] = []
        for idx in range(input_count):
            prev_txid = reader.read_bytes(HASH_SIZE, f"inputs[{idx}].txid")
            (output_index,) = reader.read_struct(
                ">I", f"inputs[{idx}].output_index"
            )
            (pubkey_len,) = reader.read_struct(
                ">B", f"inputs[{idx}].pubkey_len"
            )
            if pubkey_len not in (0, PUBLIC_KEY_SIZE):
                raise ValueError(
                    f"inputs[{idx}].pubkey_len must be 0 or {PUBLIC_KEY_SIZE}, "
                    f"got {pubkey_len}"
                )
            public_key = reader.read_bytes(
                pubkey_len, f"inputs[{idx}].public_key"
            )
            (sig_len,) = reader.read_struct(">B", f"inputs[{idx}].sig_len")
            if sig_len not in (0, SIGNATURE_SIZE):
                raise ValueError(
                    f"inputs[{idx}].sig_len must be 0 or {SIGNATURE_SIZE}, "
                    f"got {sig_len}"
                )
            signature = reader.read_bytes(sig_len, f"inputs[{idx}].signature")
            inputs_list.append(
                TxInput(
                    outpoint=OutPoint(txid=prev_txid, index=output_index),
                    public_key=public_key,
                    signature=signature,
                )
            )

        (output_count,) = reader.read_struct(">I", "output_count")
        if output_count == 0:
            raise ValueError("Transaction must contain at least one output")
        if output_count > MAX_TX_OUTPUTS:
            raise ValueError(
                f"Output count {output_count} exceeds maximum {MAX_TX_OUTPUTS}"
            )

        outputs_list: list[TxOutput] = []
        for idx in range(output_count):
            (addr_len,) = reader.read_struct(">H", f"outputs[{idx}].addr_len")
            addr_bytes = reader.read_bytes(
                addr_len, f"outputs[{idx}].recipient_address"
            )
            try:
                recipient_address = addr_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError(
                    f"outputs[{idx}].recipient_address is not valid UTF-8"
                ) from exc
            (amount,) = reader.read_struct(">Q", f"outputs[{idx}].amount")
            outputs_list.append(
                TxOutput(recipient_address=recipient_address, amount=amount)
            )

        if reader.remaining != 0:
            raise ValueError(
                f"Unexpected {reader.remaining} trailing byte(s) in "
                "serialized transaction"
            )

        return cls(
            inputs=tuple(inputs_list),
            outputs=tuple(outputs_list),
            version=version,
            is_coinbase=is_coinbase,
            block_height=block_height,
        )

    def txid(self) -> bytes:
        """Compute the 32-byte domain-separated transaction identifier.

        Hashes the complete serialized transaction (including authorization
        data) under DOMAIN_TRANSACTION.
        """
        return domain_hash(DOMAIN_TRANSACTION, self.serialize())

    def _validate_input_index(self, input_index: int) -> int:
        """Validate an input index against this transaction's inputs tuple."""
        if isinstance(input_index, bool) or not isinstance(input_index, int):
            raise TypeError("input_index must be an integer")
        if not 0 <= input_index < len(self.inputs):
            raise IndexError(
                f"input_index {input_index} out of range for transaction with "
                f"{len(self.inputs)} input(s)"
            )
        return input_index

    def with_signed_input(
        self,
        input_index: int,
        identity: KeyPair,
    ) -> Transaction:
        """Return a new Transaction with the selected input signed by identity.

        The original Transaction instance is never mutated.

        Args:
            input_index: Zero-based index into self.inputs.
            identity: Ed25519 KeyPair used to authorize spending the input.

        Returns:
            A new immutable Transaction with public_key and signature populated
            on inputs[input_index].

        Raises:
            ValueError: If this is a coinbase transaction.
            TypeError: If input_index is not an int or identity is not a KeyPair.
            IndexError: If input_index is out of bounds.
        """
        if self.is_coinbase:
            raise ValueError("Coinbase transactions have no inputs to sign")

        idx = self._validate_input_index(input_index)
        if not isinstance(identity, KeyPair):
            raise TypeError("identity must be a KeyPair")

        preimage = self.signing_preimage()
        signature = identity.sign(preimage)

        target = self.inputs[idx]
        signed_input = TxInput(
            outpoint=target.outpoint,
            public_key=identity.public_key,
            signature=signature,
        )

        new_inputs = (
            self.inputs[:idx] + (signed_input,) + self.inputs[idx + 1 :]
        )
        return Transaction(
            inputs=new_inputs,
            outputs=self.outputs,
            version=self.version,
            is_coinbase=self.is_coinbase,
            block_height=self.block_height,
        )

    def verify_input_signature(
        self,
        input_index: int,
        expected_owner_address: str,
    ) -> bool:
        """Verify ownership and Ed25519 authorization for one transaction input.

        Both checks must pass:
            1. derive_address(input.public_key) == expected_owner_address
            2. verify_signature(input.public_key, signing_preimage(), input.signature)

        Args:
            input_index: Zero-based index into self.inputs.
            expected_owner_address: SACRYPT address of the UTXO owner.

        Returns:
            True if the input carries a valid signature from the public key
            owning expected_owner_address; otherwise False.

        Raises:
            TypeError: If input_index is not an int or expected_owner_address
                is not a string.
            IndexError: If input_index is out of bounds.
        """
        idx = self._validate_input_index(input_index)
        if not isinstance(expected_owner_address, str):
            raise TypeError("expected_owner_address must be a string")
        if not is_valid_address(expected_owner_address):
            return False

        inp = self.inputs[idx]
        if (
            len(inp.public_key) != PUBLIC_KEY_SIZE
            or len(inp.signature) != SIGNATURE_SIZE
        ):
            return False

        derived = derive_address(inp.public_key)
        if not hmac.compare_digest(derived, expected_owner_address):
            return False

        return verify_signature(
            inp.public_key,
            self.signing_preimage(),
            inp.signature,
        )
