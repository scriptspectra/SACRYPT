
"""Binary Merkle trees and inclusion proofs for SACRYPT.

This module implements a deterministic binary Merkle tree over an
ordered sequence of byte strings.

Tree construction:

    1. Hash every original item with DOMAIN_MERKLE_LEAF.
    2. Pair adjacent 32-byte hashes.
    3. Hash each pair with DOMAIN_MERKLE_NODE.
    4. If a level contains an odd number of hashes, duplicate its
       final hash as both children of the final parent.
    5. Repeat until a single root remains.

The empty tree has a separately domain-separated root:

    SHA256(DOMAIN_MERKLE_EMPTY)

A single-item tree contains the domain-separated hash of that item.

Proofs contain the original leaf index, the original leaf count, and
the sibling hash and orientation at every level. The leaf count allows
verification of the expected path structure, including odd-node
duplication.

The tree commits to item order. Reordering items generally produces
a different root.

This module does not define transaction serialization, transaction
identity, or block validation. Those responsibilities belong to
higher-level SACRYPT components.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from sacrypt.crypto.hashing import (
    DOMAIN_MERKLE_EMPTY,
    HASH_SIZE,
    domain_hash,
    hash_merkle_leaf,
    hash_merkle_node,
)

EMPTY_MERKLE_ROOT = domain_hash(DOMAIN_MERKLE_EMPTY, b"")


def _require_bytes(value: object, *, field_name: str) -> bytes:
    """Require an exact bytes value.

    This module intentionally does not accept strings, bytearrays, or
    memoryviews. Callers must choose and perform their serialization
    and byte conversion explicitly.

    Args:
        value:
            Object to validate.

        field_name:
            Name included in the error message.

    Returns:
        The original bytes object.

    Raises:
        TypeError:
            If value is not bytes.
    """
    if not isinstance(value, bytes):
        raise TypeError(f"{field_name} must be bytes")

    return value


def _validate_items(items: Sequence[bytes]) -> tuple[bytes, ...]:
    """Validate and snapshot a sequence of Merkle leaf payloads.

    Taking a tuple snapshot ensures that tree construction and proof
    generation operate on a stable sequence even if the caller later
    modifies its original list.

    Args:
        items:
            Ordered sequence of original leaf payloads.

    Returns:
        An immutable tuple containing the validated payloads.

    Raises:
        TypeError:
            If items is not a supported sequence or an element is
            not bytes.
    """
    if isinstance(items, (bytes, bytearray, memoryview, str)):
        raise TypeError(
            "items must be a sequence of bytes objects, not a single "
            "bytes-like object or string"
        )

    if not isinstance(items, Sequence):
        raise TypeError("items must be a sequence")

    snapshot = tuple(items)

    for index, item in enumerate(snapshot):
        _require_bytes(item, field_name=f"items[{index}]")

    return snapshot


def _validate_hash(
    value: object,
    *,
    field_name: str,
) -> bytes:
    """Require a 32-byte SHA-256 digest.

    Args:
        value:
            Candidate digest.

        field_name:
            Name included in validation errors.

    Returns:
        The validated digest.

    Raises:
        TypeError:
            If value is not bytes.

        ValueError:
            If its length is not 32 bytes.
    """
    _require_bytes(value, field_name=field_name)

    if len(value) != HASH_SIZE:
        raise ValueError(
            f"{field_name} must contain exactly {HASH_SIZE} bytes"
        )

    return value


@dataclass(frozen=True, slots=True)
class MerkleProofStep:
    """Represent one sibling hash along a Merkle inclusion path.

    Attributes:
        sibling_hash:
            The 32-byte digest of the sibling subtree.

        is_left:
            True when the sibling is the left child and the current
            subtree is the right child. False when the sibling is
            the right child and the current subtree is the left child.
    """

    sibling_hash: bytes
    is_left: bool

    def __post_init__(self) -> None:
        """Validate the immutable proof-step fields."""
        _validate_hash(
            self.sibling_hash,
            field_name="sibling_hash",
        )

        if not isinstance(self.is_left, bool):
            raise TypeError("is_left must be a boolean")


@dataclass(frozen=True, slots=True)
class MerkleProof:
    """Represent an inclusion proof for one original Merkle leaf.

    Attributes:
        leaf_index:
            Zero-based position of the leaf in the original ordered
            item sequence.

        steps:
            Ordered sibling information from the leaf level upwards
            to the root.

        leaf_count:
            Number of original leaves in the tree. This is required
            to validate proof depth and the orientation of each
            sibling, including duplicated odd nodes.

    A proof for an empty tree is not valid. A one-leaf proof contains
    no sibling steps and has leaf_index zero and leaf_count one.
    """

    leaf_index: int
    steps: tuple[MerkleProofStep, ...]
    leaf_count: int

    def __post_init__(self) -> None:
        """Validate the proof's immutable structural metadata."""
        if (
            isinstance(self.leaf_index, bool)
            or not isinstance(self.leaf_index, int)
        ):
            raise TypeError("leaf_index must be an integer")

        if self.leaf_index < 0:
            raise ValueError("leaf_index cannot be negative")

        if (
            isinstance(self.leaf_count, bool)
            or not isinstance(self.leaf_count, int)
        ):
            raise TypeError("leaf_count must be an integer")

        if self.leaf_count <= 0:
            raise ValueError("leaf_count must be positive")

        if self.leaf_index >= self.leaf_count:
            raise ValueError(
                "leaf_index must be smaller than leaf_count"
            )

        if not isinstance(self.steps, tuple):
            raise TypeError("steps must be a tuple")

        for index, step in enumerate(self.steps):
            if not isinstance(step, MerkleProofStep):
                raise TypeError(
                    f"steps[{index}] must be a MerkleProofStep"
                )


def compute_merkle_root(items: Sequence[bytes]) -> bytes:
    """Calculate the Merkle root for an ordered sequence of byte strings.

    The input items are treated as original leaf payloads. They are
    never interpreted as precomputed leaf hashes.

    An empty sequence returns EMPTY_MERKLE_ROOT, which is a
    domain-separated digest reserved for the empty tree.

    A non-empty sequence is hashed using the leaf and internal-node
    domains defined in sacrypt.crypto.hashing.

    Odd levels use duplicate-last handling. If a level has an odd
    number of nodes, its last node is paired with itself.

    Args:
        items:
            Ordered sequence of original leaf payloads.

    Returns:
        The 32-byte Merkle root.

    Raises:
        TypeError:
            If the input is not a sequence of bytes objects.
    """
    validated_items = _validate_items(items)

    if not validated_items:
        return EMPTY_MERKLE_ROOT

    current_level = [
        hash_merkle_leaf(item)
        for item in validated_items
    ]

    while len(current_level) > 1:
        next_level: list[bytes] = []

        for index in range(0, len(current_level), 2):
            left = current_level[index]

            if index + 1 < len(current_level):
                right = current_level[index + 1]
            else:
                right = left

            next_level.append(
                hash_merkle_node(left, right)
            )

        current_level = next_level

    return current_level[0]


def generate_merkle_proof(
    items: Sequence[bytes],
    index: int,
) -> MerkleProof:
    """Generate an inclusion proof for one item in a Merkle tree.

    The proof contains one sibling digest for every tree level above
    the selected leaf. Sibling orientation is recorded explicitly.

    When the selected leaf is the final node of an odd-sized level,
    its sibling is the node itself because the tree construction
    duplicates the final node.

    Args:
        items:
            Original ordered sequence of leaf payloads.

        index:
            Zero-based index of the item whose inclusion must be
            demonstrated.

    Returns:
        A MerkleProof containing the selected index, original leaf
        count, and ordered sibling steps.

    Raises:
        TypeError:
            If items is not a sequence of bytes objects, or index
            is not an integer.

        ValueError:
            If the sequence is empty or index is outside its bounds.
    """
    validated_items = _validate_items(items)

    if isinstance(index, bool) or not isinstance(index, int):
        raise TypeError("index must be an integer")

    if not validated_items:
        raise ValueError(
            "cannot generate a proof for an empty Merkle tree"
        )

    if not 0 <= index < len(validated_items):
        raise ValueError("index is outside the item sequence")

    current_level = [
        hash_merkle_leaf(item)
        for item in validated_items
    ]

    current_index = index
    steps: list[MerkleProofStep] = []

    while len(current_level) > 1:
        if current_index % 2 == 0:
            sibling_index = current_index + 1

            if sibling_index >= len(current_level):
                sibling_index = current_index

            sibling_is_left = False

        else:
            sibling_index = current_index - 1
            sibling_is_left = True

        steps.append(
            MerkleProofStep(
                sibling_hash=current_level[sibling_index],
                is_left=sibling_is_left,
            )
        )

        next_level: list[bytes] = []

        for position in range(0, len(current_level), 2):
            left = current_level[position]

            if position + 1 < len(current_level):
                right = current_level[position + 1]
            else:
                right = left

            next_level.append(
                hash_merkle_node(left, right)
            )

        current_index //= 2
        current_level = next_level

    return MerkleProof(
        leaf_index=index,
        steps=tuple(steps),
        leaf_count=len(validated_items),
    )


def _expected_proof_shape(
    leaf_index: int,
    leaf_count: int,
) -> tuple[tuple[bool, bool], ...]:
    """Calculate the expected orientation and duplication at each level.

    Each returned pair contains:

        (sibling_is_left, sibling_is_self)

    This is derived from the original leaf position and tree width.
    It prevents a proof from claiming an arbitrary sibling direction
    inconsistent with its stated position.

    Args:
        leaf_index:
            Original zero-based leaf index.

        leaf_count:
            Original number of leaves.

    Returns:
        A tuple describing the required sibling structure at every
        level.
    """
    current_index = leaf_index
    current_width = leaf_count

    shape: list[tuple[bool, bool]] = []

    while current_width > 1:
        sibling_is_left = current_index % 2 == 1
        sibling_is_self = (
            current_index % 2 == 0
            and current_index + 1 >= current_width
        )

        shape.append(
            (sibling_is_left, sibling_is_self)
        )

        current_index //= 2
        current_width = (current_width + 1) // 2

    return tuple(shape)


def verify_merkle_proof(
    item: bytes,
    proof: MerkleProof,
    expected_root: bytes,
) -> bool:
    """Verify that an item is committed by a supplied Merkle root.

    Verification begins by hashing the original item with the leaf
    domain. Each sibling is then combined with the current digest
    using the recorded left/right orientation.

    The proof's leaf count and index are used to reconstruct the
    expected tree path. This verifies that the supplied path depth,
    sibling directions, and odd-node self-duplication behavior are
    structurally consistent with the claimed position.

    The final calculated digest is compared with expected_root using
    a constant-time byte comparison.

    Invalid proof structures return False rather than raising
    validation exceptions. Invalid types for the top-level arguments
    also return False.

    Args:
        item:
            Original bytes committed by the leaf.

        proof:
            Inclusion proof generated for the item.

        expected_root:
            Expected 32-byte Merkle root.

    Returns:
        True if the proof reconstructs the expected root and its
        structure is consistent with the claimed leaf position;
        otherwise False.
    """
    import hmac

    if not isinstance(item, bytes):
        return False

    if not isinstance(proof, MerkleProof):
        return False

    if not isinstance(expected_root, bytes):
        return False

    if len(expected_root) != HASH_SIZE:
        return False

    expected_shape = _expected_proof_shape(
        proof.leaf_index,
        proof.leaf_count,
    )

    if len(proof.steps) != len(expected_shape):
        return False

    current_hash = hash_merkle_leaf(item)

    for step, (expected_is_left, sibling_is_self) in zip(
        proof.steps,
        expected_shape,
        strict=True,
    ):
        if step.is_left is not expected_is_left:
            return False

        if sibling_is_self and step.sibling_hash != current_hash:
            return False

        if step.is_left:
            current_hash = hash_merkle_node(
                step.sibling_hash,
                current_hash,
            )
        else:
            current_hash = hash_merkle_node(
                current_hash,
                step.sibling_hash,
            )

    return hmac.compare_digest(
        current_hash,
        expected_root,
    )