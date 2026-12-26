
"""Cryptographic primitives used by the SACRYPT blockchain.

This package contains carefully specified cryptographic building blocks
used by transaction identity, block identity, Merkle commitments, and
address derivation.

Consensus-critical code should import primitives from this package
rather than implementing hashing independently in different modules.
"""

from sacrypt.crypto.hashing import (
    DOMAIN_ADDRESS,
    DOMAIN_BLOCK_HEADER,
    DOMAIN_MERKLE_EMPTY,
    DOMAIN_MERKLE_LEAF,
    DOMAIN_MERKLE_NODE,
    DOMAIN_TRANSACTION,
    domain_hash,
    hash_merkle_leaf,
    hash_merkle_node,
    sha256_bytes,
)

__all__ = [
    "DOMAIN_ADDRESS",
    "DOMAIN_BLOCK_HEADER",
    "DOMAIN_MERKLE_EMPTY",
    "DOMAIN_MERKLE_LEAF",
    "DOMAIN_MERKLE_NODE",
    "DOMAIN_TRANSACTION",
    "domain_hash",
    "hash_merkle_leaf",
    "hash_merkle_node",
    "sha256_bytes",
]

from sacrypt.crypto.identity import (
    ADDRESS_PREFIX,
    KeyPair,
    derive_address,
    generate_keypair,
    is_valid_address,
)
from sacrypt.crypto.signatures import (
    DOMAIN_SIGNATURE,
    sign_message,
    verify_signature,
)
