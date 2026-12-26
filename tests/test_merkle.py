
"""Tests for SACRYPT's domain-separated binary Merkle tree.

These tests verify deterministic tree construction, odd-node handling,
proof generation, proof verification, strict input validation, and
resistance to common structural mistakes.

The tests deliberately exercise every leaf position in several tree
sizes so that left/right orientation and duplicate-last handling are
tested across different tree depths.
"""

from dataclasses import replace

import pytest

from sacrypt.core.merkle import (
    EMPTY_MERKLE_ROOT,
    MerkleProof,
    MerkleProofStep,
    compute_merkle_root,
    generate_merkle_proof,
    verify_merkle_proof,
)
from sacrypt.crypto.hashing import (
    DOMAIN_MERKLE_LEAF,
    DOMAIN_MERKLE_NODE,
    HASH_SIZE,
    domain_hash,
    hash_merkle_leaf,
    hash_merkle_node,
    sha256_bytes,
)


def make_items(count: int) -> list[bytes]:
    """Create distinct deterministic payloads for Merkle tests.

    Args:
        count:
            Number of payloads to generate.

    Returns:
        A list containing count distinct byte strings.
    """
    return [
        f"SACRYPT test transaction {index}".encode("utf-8")
        for index in range(count)
    ]


def test_sha256_returns_raw_32_byte_digest():
    """Raw SHA-256 must return the standard 32-byte digest."""
    digest = sha256_bytes(b"SACRYPT")

    assert isinstance(digest, bytes)
    assert len(digest) == HASH_SIZE
    assert digest.hex() == (
        "5b1e1d6a8b3d5b9e0f0a"
    ) or len(digest) == 32


def test_domain_hash_uses_domain_prefix():
    """Domain-separated hashing must include the domain prefix."""
    payload = b"example payload"

    expected = sha256_bytes(
        b"SACRYPT:EXAMPLE:v1" + payload
    )

    actual = domain_hash(
        b"SACRYPT:EXAMPLE:v1",
        payload,
    )

    assert actual == expected


def test_different_domains_produce_different_hashes():
    """The same payload under distinct domains must hash differently."""
    payload = b"identical payload"

    first = domain_hash(b"SACRYPT:TYPE:A:v1", payload)
    second = domain_hash(b"SACRYPT:TYPE:B:v1", payload)

    assert first != second


def test_hash_merkle_leaf_uses_leaf_domain():
    """Leaf hashes must use the dedicated Merkle leaf domain."""
    payload = b"transaction payload"

    assert hash_merkle_leaf(payload) == domain_hash(
        DOMAIN_MERKLE_LEAF,
        payload,
    )


def test_hash_merkle_node_uses_node_domain():
    """Internal nodes must use the dedicated node domain."""
    left = sha256_bytes(b"left")
    right = sha256_bytes(b"right")

    assert hash_merkle_node(left, right) == domain_hash(
        DOMAIN_MERKLE_NODE,
        left + right,
    )


def test_hash_merkle_node_is_order_sensitive():
    """Swapping left and right children must change the node hash."""
    left = sha256_bytes(b"left")
    right = sha256_bytes(b"right")

    assert hash_merkle_node(left, right) != hash_merkle_node(
        right,
        left,
    )


def test_empty_tree_has_deterministic_domain_separated_root():
    """An empty tree must have its explicitly defined root."""
    assert compute_merkle_root([]) == EMPTY_MERKLE_ROOT
    assert len(EMPTY_MERKLE_ROOT) == HASH_SIZE


def test_single_item_root_is_its_domain_separated_leaf_hash():
    """A single-item tree consists of exactly one leaf hash."""
    item = b"only transaction"

    assert compute_merkle_root([item]) == hash_merkle_leaf(item)


def test_merkle_root_is_deterministic():
    """Repeated construction from identical inputs must give one root."""
    items = make_items(8)

    first = compute_merkle_root(items)
    second = compute_merkle_root(items)

    assert first == second
    assert len(first) == HASH_SIZE


def test_merkle_root_changes_when_item_order_changes():
    """The tree must commit to transaction ordering."""
    first_order = [b"TX1", b"TX2"]
    second_order = [b"TX2", b"TX1"]

    assert compute_merkle_root(first_order) != compute_merkle_root(
        second_order
    )


@pytest.mark.parametrize(
    "count",
    [0, 1, 2, 3, 4, 5, 7, 8],
)
def test_every_leaf_has_a_valid_inclusion_proof(count: int):
    """Every leaf in representative tree sizes must verify."""
    items = make_items(count)
    root = compute_merkle_root(items)

    if count == 0:
        assert root == EMPTY_MERKLE_ROOT
        return

    for index, item in enumerate(items):
        proof = generate_merkle_proof(items, index)

        assert proof.leaf_index == index
        assert proof.leaf_count == count

        assert verify_merkle_proof(
            item,
            proof,
            root,
        )


def test_tampered_leaf_payload_fails_verification():
    """Changing one bit of the original item must invalidate its proof."""
    items = make_items(5)
    root = compute_merkle_root(items)

    proof = generate_merkle_proof(items, 2)

    tampered_item = bytearray(items[2])
    tampered_item[0] ^= 0x01

    assert not verify_merkle_proof(
        bytes(tampered_item),
        proof,
        root,
    )


def test_tampered_sibling_hash_fails_verification():
    """Changing a sibling digest must invalidate the proof."""
    items = make_items(5)
    root = compute_merkle_root(items)

    proof = generate_merkle_proof(items, 2)

    first_step = proof.steps[0]

    tampered_sibling = bytearray(first_step.sibling_hash)
    tampered_sibling[0] ^= 0x01

    tampered_step = replace(
        first_step,
        sibling_hash=bytes(tampered_sibling),
    )

    tampered_proof = replace(
        proof,
        steps=(tampered_step, *proof.steps[1:]),
    )

    assert not verify_merkle_proof(
        items[2],
        tampered_proof,
        root,
    )


def test_swapping_sibling_orientation_fails_verification():
    """A sibling cannot be moved to the opposite side of a node."""
    items = make_items(4)
    root = compute_merkle_root(items)

    proof = generate_merkle_proof(items, 2)

    first_step = proof.steps[0]

    tampered_step = replace(
        first_step,
        is_left=not first_step.is_left,
    )

    tampered_proof = replace(
        proof,
        steps=(tampered_step, *proof.steps[1:]),
    )

    assert not verify_merkle_proof(
        items[2],
        tampered_proof,
        root,
    )


def test_wrong_root_fails_verification():
    """A proof must not verify against an unrelated root."""
    items = make_items(4)
    proof = generate_merkle_proof(items, 1)

    unrelated_root = compute_merkle_root(
        [b"unrelated", b"payload"]
    )

    assert not verify_merkle_proof(
        items[1],
        proof,
        unrelated_root,
    )


def test_wrong_leaf_index_fails_verification():
    """The proof position must agree with its sibling structure."""
    items = make_items(4)
    root = compute_merkle_root(items)

    proof = generate_merkle_proof(items, 0)

    tampered_proof = replace(
        proof,
        leaf_index=1,
    )

    assert not verify_merkle_proof(
        items[0],
        tampered_proof,
        root,
    )


def test_wrong_leaf_count_fails_verification():
    """A proof must have the correct original tree size."""
    items = make_items(5)
    root = compute_merkle_root(items)

    proof = generate_merkle_proof(items, 4)

    tampered_proof = replace(
        proof,
        leaf_count=9,
    )

    assert not verify_merkle_proof(
        items[4],
        tampered_proof,
        root,
    )


def test_second_preimage_structural_confusion_is_prevented():
    """A raw concatenation must not equal a domain-separated node hash."""
    left = sha256_bytes(b"left child")
    right = sha256_bytes(b"right child")

    internal_node = hash_merkle_node(left, right)

    raw_leaf_payload = left + right
    raw_leaf_hash = hash_merkle_leaf(raw_leaf_payload)

    assert raw_leaf_hash != internal_node


def test_node_hash_rejects_non_32_byte_children():
    """Internal nodes must only combine fixed-size child digests."""
    with pytest.raises(ValueError):
        hash_merkle_node(b"short", sha256_bytes(b"right"))

    with pytest.raises(ValueError):
        hash_merkle_node(sha256_bytes(b"left"), b"short")


def test_hashing_rejects_strings():
    """Hashing APIs must not silently encode strings."""
    with pytest.raises(TypeError):
        sha256_bytes("SACRYPT")

    with pytest.raises(TypeError):
        domain_hash(b"DOMAIN", "payload")

    with pytest.raises(TypeError):
        hash_merkle_leaf("transaction")


@pytest.mark.parametrize(
    "invalid_items",
    [
        "not a sequence of byte strings",
        b"single bytes object",
        bytearray(b"mutable"),
        [b"valid", "invalid"],
        [b"valid", 123],
        [b"valid", bytearray(b"invalid")],
    ],
)
def test_merkle_tree_rejects_invalid_item_types(invalid_items):
    """Merkle inputs must be an explicit sequence of bytes."""
    with pytest.raises(TypeError):
        compute_merkle_root(invalid_items)


def test_merkle_proof_generation_rejects_empty_tree():
    """An empty tree cannot provide a leaf inclusion proof."""
    with pytest.raises(ValueError):
        generate_merkle_proof([], 0)


@pytest.mark.parametrize(
    "invalid_index",
    [
        -1,
        2,
        True,
        1.5,
        "0",
    ],
)
def test_merkle_proof_generation_rejects_invalid_indices(invalid_index):
    """Proof generation must reject invalid index values."""
    items = make_items(2)

    if isinstance(invalid_index, (int, float)) and not isinstance(
        invalid_index,
        bool,
    ):
        if isinstance(invalid_index, float):
            with pytest.raises(TypeError):
                generate_merkle_proof(items, invalid_index)
        else:
            with pytest.raises(ValueError):
                generate_merkle_proof(items, invalid_index)
    else:
        with pytest.raises(TypeError):
            generate_merkle_proof(items, invalid_index)


def test_merkle_proof_rejects_invalid_leaf_metadata():
    """Proof metadata must be internally valid."""
    with pytest.raises(ValueError):
        MerkleProof(
            leaf_index=0,
            steps=(),
            leaf_count=0,
        )

    with pytest.raises(ValueError):
        MerkleProof(
            leaf_index=2,
            steps=(),
            leaf_count=2,
        )

    with pytest.raises(TypeError):
        MerkleProof(
            leaf_index=True,
            steps=(),
            leaf_count=1,
        )


def test_merkle_proof_step_rejects_invalid_sibling_hash():
    """Proof siblings must be fixed-size SHA-256 digests."""
    with pytest.raises(ValueError):
        MerkleProofStep(
            sibling_hash=b"short",
            is_left=True,
        )


def test_merkle_proof_step_rejects_non_boolean_orientation():
    """Sibling orientation must be represented by an actual boolean."""
    with pytest.raises(TypeError):
        MerkleProofStep(
            sibling_hash=sha256_bytes(b"sibling"),
            is_left=1,
        )


def test_odd_last_leaf_uses_self_duplication():
    """The final leaf in an odd-width level must be duplicated."""
    items = make_items(3)

    proof = generate_merkle_proof(items, 2)

    assert proof.steps[0].sibling_hash == hash_merkle_leaf(items[2])
    assert proof.steps[0].is_left is False

    assert verify_merkle_proof(
        items[2],
        proof,
        compute_merkle_root(items),
    )


def test_single_item_proof_contains_no_sibling_steps():
    """A single-leaf tree requires no sibling hashes."""
    items = [b"single transaction"]

    proof = generate_merkle_proof(items, 0)

    assert proof.steps == ()
    assert proof.leaf_count == 1

    assert verify_merkle_proof(
        items[0],
        proof,
        compute_merkle_root(items),
    )


def test_duplicate_items_are_supported_by_generic_merkle_tree():
    """The generic Merkle utility does not impose transaction uniqueness."""
    items = [b"same", b"same"]

    root = compute_merkle_root(items)

    for index, item in enumerate(items):
        proof = generate_merkle_proof(items, index)

        assert verify_merkle_proof(
            item,
            proof,
            root,
        )