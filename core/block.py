"""Block and BlockHeader primitives with deterministic SHA-256 hashing.

Design overview:
- Separates BlockHeader from Block body (`data`), mirroring real protocols
  (Bitcoin, Ethereum) so headers can be hashed, synced, and verified
  independently of full payloads and `data_hash` can later be upgraded to a
  Merkle root without breaking the header schema.
- Enforces canonical JSON serialization (sorted keys, no extra whitespace,
  no NaN/Infinity) so independent nodes always compute identical hashes.
- Uses immutable dataclasses (`frozen=True`) and explicit integer Unix
  timestamps to avoid floating-point serialization drift across platforms.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from typing import Any

GENESIS_PREVIOUS_HASH: str = "0" * 64
_HEX_CHARS = frozenset("0123456789abcdef")


def _is_valid_sha256_hex(value: Any) -> bool:
    """Return True if value is a 64-character lowercase hexadecimal string."""
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in _HEX_CHARS for ch in value)
    )


def _is_non_negative_int(value: Any) -> bool:
    """Return True if value is a non-negative int (excluding bool)."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize a JSON-compatible object into deterministic UTF-8 bytes.

    Sorting keys, stripping whitespace, and disallowing NaN/Infinity ensures
    that semantically identical payloads hash to the exact same digest on
    every node.
    """
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Return the lowercase 64-character SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def compute_data_hash(data: Any) -> str:
    """Compute a deterministic SHA-256 commitment over a block's body payload."""
    return sha256_hex(canonical_json_bytes(data))


@dataclass(frozen=True)
class BlockHeader:
    """Fixed-schema metadata committed to by a block's hash."""

    index: int
    timestamp: int
    previous_hash: str
    data_hash: str
    nonce: int = 0

    def __post_init__(self) -> None:
        if not _is_non_negative_int(self.index):
            raise ValueError(f"index must be a non-negative int, got {self.index!r}")
        if not _is_non_negative_int(self.timestamp):
            raise ValueError(
                f"timestamp must be a non-negative int, got {self.timestamp!r}"
            )
        if not _is_non_negative_int(self.nonce):
            raise ValueError(f"nonce must be a non-negative int, got {self.nonce!r}")
        if not _is_valid_sha256_hex(self.previous_hash):
            raise ValueError(
                f"previous_hash must be a 64-char lowercase hex string, got {self.previous_hash!r}"
            )
        if not _is_valid_sha256_hex(self.data_hash):
            raise ValueError(
                f"data_hash must be a 64-char lowercase hex string, got {self.data_hash!r}"
            )

    def to_dict(self) -> dict[str, Any]:
        """Convert the header to a plain JSON-serializable dictionary."""
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "previous_hash": self.previous_hash,
            "data_hash": self.data_hash,
            "nonce": self.nonce,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> BlockHeader:
        """Reconstruct a BlockHeader from a serialized dictionary."""
        return cls(
            index=raw["index"],
            timestamp=raw["timestamp"],
            previous_hash=raw["previous_hash"],
            data_hash=raw["data_hash"],
            nonce=raw["nonce"],
        )

    def compute_hash(self) -> str:
        """Compute the deterministic SHA-256 hash of this block header."""
        return sha256_hex(canonical_json_bytes(self.to_dict()))


@dataclass(frozen=True)
class Block:
    """An immutable block binding a BlockHeader, its body payload, and its hash."""

    header: BlockHeader
    data: Any
    block_hash: str

    def __post_init__(self) -> None:
        if not isinstance(self.header, BlockHeader):
            raise TypeError(f"header must be a BlockHeader, got {type(self.header)!r}")
        if not _is_valid_sha256_hex(self.block_hash):
            raise ValueError(
                f"block_hash must be a 64-char lowercase hex string, got {self.block_hash!r}"
            )

    @classmethod
    def create(
        cls,
        index: int,
        previous_hash: str,
        data: Any,
        timestamp: int | None = None,
        nonce: int = 0,
    ) -> Block:
        """Construct a new block and compute its data_hash and block_hash."""
        resolved_timestamp = int(time.time()) if timestamp is None else timestamp
        data_hash = compute_data_hash(data)
        header = BlockHeader(
            index=index,
            timestamp=resolved_timestamp,
            previous_hash=previous_hash,
            data_hash=data_hash,
            nonce=nonce,
        )
        return cls(header=header, data=data, block_hash=header.compute_hash())

    def verify_integrity(self) -> bool:
        """Verify that body matches header.data_hash and header matches block_hash."""
        try:
            expected_data_hash = compute_data_hash(self.data)
        except (TypeError, ValueError):
            return False

        if expected_data_hash != self.header.data_hash:
            return False

        return self.header.compute_hash() == self.block_hash

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full block to a JSON-compatible dictionary."""
        return {
            "header": self.header.to_dict(),
            "data": self.data,
            "block_hash": self.block_hash,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Block:
        """Deserialize a Block from a dictionary without trusting its integrity."""
        return cls(
            header=BlockHeader.from_dict(raw["header"]),
            data=raw["data"],
            block_hash=raw["block_hash"],
        )
