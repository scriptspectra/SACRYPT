
"""Domain-separated SHA-256 primitives for the SACRYPT blockchain.

This module defines the hashing conventions used throughout SACRYPT.

Raw SHA-256 is exposed for operations that explicitly require an
unprefixed SHA-256 digest. Consensus-sensitive structures should
prefer domain_hash() or one of the typed convenience functions.

Domain separation distinguishes different categories of hashed data.
For example, a Merkle leaf and a Merkle internal node use different
prefixes, preventing their encodings from being interpreted as the
same type of object.

All public functions operate on bytes. Text encoding and serialization
must be performed explicitly by the calling subsystem.

Hash construction:

    domain_hash(domain, payload) = SHA256(domain || payload)

The domain is concatenated directly with the payload. Domain constants
are fixed, non-empty byte strings defined by this module.
"""

from __future__ import annotations

import hashlib


DOMAIN_BLOCK_HEADER = b"SACRYPT:BLOCK:HEADER:v1"
DOMAIN_TRANSACTION = b"SACRYPT:TRANSACTION:v1"

DOMAIN_MERKLE_LEAF = b"SACRYPT:MERKLE:LEAF:v1"
DOMAIN_MERKLE_NODE = b"SACRYPT:MERKLE:NODE:v1"
DOMAIN_MERKLE_EMPTY = b"SACRYPT:MERKLE:EMPTY:v1"

DOMAIN_ADDRESS = b"SACRYPT:ADDRESS:v1"

HASH_SIZE = hashlib.sha256().digest_size


def _require_bytes(value: object, *, field_name: str) -> bytes:
    """Validate that a value is exactly a bytes object.

    Strict bytes validation prevents accidental acceptance of strings,
    integers, bytearray instances, memoryviews, or other objects whose
    conversion into bytes could be ambiguous.

    Args:
        value:
            Object to validate.

        field_name:
            Name used in the resulting error message.

    Returns:
        The original bytes object.

    Raises:
        TypeError:
            If value is not a bytes instance.
    """
    if not isinstance(value, bytes):
        raise TypeError(f"{field_name} must be bytes")

    return value


def sha256_bytes(data: bytes) -> bytes:
    """Return the raw SHA-256 digest of a byte sequence.

    This function performs ordinary SHA-256 without adding a domain
    prefix. It is intended for constructions that explicitly require
    raw SHA-256.

    Args:
        data:
            Input bytes to hash.

    Returns:
        A 32-byte SHA-256 digest.

    Raises:
        TypeError:
            If data is not bytes.
    """
    _require_bytes(data, field_name="data")

    return hashlib.sha256(data).digest()


def domain_hash(domain: bytes, payload: bytes) -> bytes:
    """Hash a payload under an explicit SACRYPT cryptographic domain.

    The resulting digest is:

        SHA256(domain || payload)

    Domain separation gives different semantic object types distinct
    hashing namespaces. For example, a transaction hash and a Merkle
    leaf hash use different prefixes even when their payload bytes
    happen to be identical.

    The caller is responsible for using a fixed, unambiguous domain
    identifier. SACRYPT's predefined domain constants are preferred.

    Args:
        domain:
            Non-empty byte string identifying the hashing domain.

        payload:
            Byte sequence belonging to that domain.

    Returns:
        A 32-byte SHA-256 digest.

    Raises:
        TypeError:
            If domain or payload is not bytes.

        ValueError:
            If domain is empty.
    """
    _require_bytes(domain, field_name="domain")
    _require_bytes(payload, field_name="payload")

    if not domain:
        raise ValueError("domain cannot be empty")

    return sha256_bytes(domain + payload)


def hash_merkle_leaf(leaf: bytes) -> bytes:
    """Calculate the domain-separated hash of one Merkle leaf.

    Raw transaction or application data must be passed to this
    function. Callers must not pre-hash the data unless the Merkle
    tree specification explicitly requires a hash as the leaf payload.

    Construction:

        SHA256(DOMAIN_MERKLE_LEAF || leaf)

    Args:
        leaf:
            Original serialized data committed by this leaf.

    Returns:
        A 32-byte Merkle leaf digest.

    Raises:
        TypeError:
            If leaf is not bytes.
    """
    return domain_hash(DOMAIN_MERKLE_LEAF, leaf)


def hash_merkle_node(left: bytes, right: bytes) -> bytes:
    """Calculate the domain-separated hash of a Merkle internal node.

    Child hashes are concatenated in their specified order:

        SHA256(DOMAIN_MERKLE_NODE || left || right)

    The order is significant. Swapping the left and right child changes
    the resulting digest.

    Both child hashes must already be 32-byte SHA-256 digests. This
    prevents accidental mixing of raw application data and tree nodes.

    Args:
        left:
            Digest of the left child.

        right:
            Digest of the right child.

    Returns:
        A 32-byte internal-node digest.

    Raises:
        TypeError:
            If either child is not bytes.

        ValueError:
            If either child is not exactly 32 bytes.
    """
    _require_bytes(left, field_name="left")
    _require_bytes(right, field_name="right")

    if len(left) != HASH_SIZE:
        raise ValueError(
            f"left must contain exactly {HASH_SIZE} bytes"
        )

    if len(right) != HASH_SIZE:
        raise ValueError(
            f"right must contain exactly {HASH_SIZE} bytes"
        )

    return domain_hash(
        DOMAIN_MERKLE_NODE,
        left + right,
    )
