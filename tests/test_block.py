"""Unit and adversarial tests for core.block."""

import pytest

from sacrypt.core.block import (
    GENESIS_PREVIOUS_HASH,
    Block,
    BlockHeader,
    canonical_json_bytes,
    compute_data_hash,
)


def test_block_hash_is_deterministic() -> None:
    """Identical inputs must always produce the exact same 64-char hex hash."""
    b1 = Block.create(
        index=0,
        previous_hash=GENESIS_PREVIOUS_HASH,
        data={"msg": "Genesis"},
        timestamp=1_700_000_000,
        nonce=0,
    )
    b2 = Block.create(
        index=0,
        previous_hash=GENESIS_PREVIOUS_HASH,
        data={"msg": "Genesis"},
        timestamp=1_700_000_000,
        nonce=0,
    )

    assert len(b1.block_hash) == 64
    assert b1.block_hash == b2.block_hash
    assert b1.header.data_hash == b2.header.data_hash
    assert b1.verify_integrity() is True


def test_canonical_serialization_ignores_dict_key_order() -> None:
    """Two nodes with different dict insertion order must derive the same hash."""
    b1 = Block.create(
        index=1,
        previous_hash=GENESIS_PREVIOUS_HASH,
        data={"sender": "alice", "recipient": "bob", "amount": 10},
        timestamp=1_700_000_010,
    )
    b2 = Block.create(
        index=1,
        previous_hash=GENESIS_PREVIOUS_HASH,
        data={"amount": 10, "recipient": "bob", "sender": "alice"},
        timestamp=1_700_000_010,
    )

    assert b1.header.data_hash == b2.header.data_hash
    assert b1.block_hash == b2.block_hash


def test_single_character_change_triggers_avalanche() -> None:
    """Changing 1 character in the payload must alter both data_hash and block_hash."""
    b1 = Block.create(
        index=1,
        previous_hash=GENESIS_PREVIOUS_HASH,
        data="Alice -> Bob: 10",
        timestamp=1_700_000_010,
    )
    b2 = Block.create(
        index=1,
        previous_hash=GENESIS_PREVIOUS_HASH,
        data="Alice -> Bob: 11",
        timestamp=1_700_000_010,
    )

    assert b1.header.data_hash != b2.header.data_hash
    assert b1.block_hash != b2.block_hash


def test_round_trip_serialization_preserves_integrity() -> None:
    """Serializing to dict and back (e.g. SQLite/HTTP) must preserve validity."""
    original = Block.create(
        index=2,
        previous_hash="a" * 64,
        data=[{"from": "alice", "to": "bob", "amount": 5}],
        timestamp=1_700_000_020,
        nonce=42,
    )

    restored = Block.from_dict(original.to_dict())

    assert restored == original
    assert restored.verify_integrity() is True


# --- Adversarial / Negative Tests ---


def test_tampered_body_fails_integrity() -> None:
    """Replacing block body while keeping header and block_hash must be caught."""
    valid = Block.create(
        index=1,
        previous_hash=GENESIS_PREVIOUS_HASH,
        data="Alice -> Bob: 10",
        timestamp=1_700_000_010,
    )

    forged = Block(
        header=valid.header,
        data="Alice -> Bob: 1000000",
        block_hash=valid.block_hash,
    )

    assert forged.verify_integrity() is False


def test_tampered_block_hash_fails_integrity() -> None:
    """Claiming a fake block_hash for a valid header must be caught."""
    valid = Block.create(
        index=1,
        previous_hash=GENESIS_PREVIOUS_HASH,
        data="Alice -> Bob: 10",
        timestamp=1_700_000_010,
    )

    forged = Block(
        header=valid.header,
        data=valid.data,
        block_hash="f" * 64,
    )

    assert forged.verify_integrity() is False


def test_tampered_header_field_fails_integrity() -> None:
    """Modifying a header field (e.g. timestamp) without recomputing hash must fail."""
    valid = Block.create(
        index=1,
        previous_hash=GENESIS_PREVIOUS_HASH,
        data="Alice -> Bob: 10",
        timestamp=1_700_000_010,
    )

    altered_header = BlockHeader(
        index=valid.header.index,
        timestamp=valid.header.timestamp + 1,
        previous_hash=valid.header.previous_hash,
        data_hash=valid.header.data_hash,
        nonce=valid.header.nonce,
    )
    forged = Block(
        header=altered_header,
        data=valid.data,
        block_hash=valid.block_hash,
    )

    assert forged.verify_integrity() is False


def test_invalid_header_fields_are_rejected() -> None:
    """Malformed hashes, negative indices, or bools must fail fast on construction."""
    valid_hash = compute_data_hash("ok")

    with pytest.raises(ValueError):
        BlockHeader(index=-1, timestamp=1, previous_hash=valid_hash, data_hash=valid_hash)

    with pytest.raises(ValueError):
        BlockHeader(index=True, timestamp=1, previous_hash=valid_hash, data_hash=valid_hash)

    with pytest.raises(ValueError):
        BlockHeader(index=0, timestamp=1, previous_hash="not-a-hash", data_hash=valid_hash)

    with pytest.raises(ValueError):
        BlockHeader(index=0, timestamp=1, previous_hash="A" * 64, data_hash=valid_hash)


def test_canonical_json_rejects_nan() -> None:
    """Non-standard JSON values like NaN must be rejected to prevent cross-node drift."""
    with pytest.raises(ValueError):
        canonical_json_bytes({"amount": float("nan")})
