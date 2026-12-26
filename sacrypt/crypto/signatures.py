
"""Ed25519 message signing and signature verification for SACRYPT.

This module provides a small, explicit interface around the Ed25519
implementation supplied by the ``cryptography`` package.

Before signing or verifying, the message is hashed with a SACRYPT-specific
signature domain. This provides domain separation between SACRYPT signatures
and other uses of Ed25519.

The functions in this module operate on raw message bytes. They deliberately
do not serialize Python objects, transactions, or dictionaries. Callers must
provide the exact canonical byte representation that they intend to sign.
"""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from sacrypt.crypto.hashing import domain_hash


DOMAIN_SIGNATURE = b"SACRYPT:SIGNATURE:v1"

SIGNATURE_SIZE = 64
PUBLIC_KEY_SIZE = 32


def _require_bytes(value: object, name: str) -> bytes:
    """Validate that a value is a bytes instance.

    Args:
        value: Value to validate.
        name: Argument name used in the resulting error message.

    Returns:
        The original bytes value.

    Raises:
        TypeError: If the value is not a bytes instance.
    """
    if not isinstance(value, bytes):
        raise TypeError(f"{name} must be bytes.")

    return value


def _prepare_signing_payload(message: bytes) -> bytes:
    """Construct the domain-separated payload that Ed25519 will sign.

    The caller's message is hashed under DOMAIN_SIGNATURE before signing.
    This ensures that SACRYPT message signatures have a distinct purpose
    from signatures over the same bytes in unrelated protocols.

    Args:
        message: Original application message.

    Returns:
        A 32-byte SHA-256 digest containing the domain-separated message.
    """
    return domain_hash(DOMAIN_SIGNATURE, message)


def sign_message(
    private_key: Ed25519PrivateKey,
    message: bytes,
) -> bytes:
    """Create an Ed25519 signature for a SACRYPT message.

    The private key must be an Ed25519 private-key object. Raw private-key
    bytes are intentionally not accepted here; callers should first restore
    the key using the identity module.

    Args:
        private_key: Ed25519 private key used to sign the message.
        message: Exact message bytes to sign.

    Returns:
        A 64-byte Ed25519 signature.

    Raises:
        TypeError: If the private key or message has an invalid type.
    """
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("private_key must be an Ed25519PrivateKey.")

    message = _require_bytes(message, "message")
    signing_payload = _prepare_signing_payload(message)

    return private_key.sign(signing_payload)


def verify_signature(
    public_key: bytes,
    message: bytes,
    signature: bytes,
) -> bool:
    """Verify an Ed25519 signature over a SACRYPT message.

    Invalid signatures, malformed public-key lengths, and cryptographically
    invalid public keys return False. Incorrect Python argument types raise
    TypeError so programming errors are not silently hidden.

    Args:
        public_key: Raw 32-byte Ed25519 public key.
        message: Original message bytes that were signed.
        signature: Raw 64-byte Ed25519 signature.

    Returns:
        True if the signature is valid for this public key and message;
        otherwise False.

    Raises:
        TypeError: If any argument is not bytes.
    """
    public_key = _require_bytes(public_key, "public_key")
    message = _require_bytes(message, "message")
    signature = _require_bytes(signature, "signature")

    if len(public_key) != PUBLIC_KEY_SIZE:
        return False

    if len(signature) != SIGNATURE_SIZE:
        return False

    try:
        ed25519_public_key = Ed25519PublicKey.from_public_bytes(public_key)
        signing_payload = _prepare_signing_payload(message)

        ed25519_public_key.verify(signature, signing_payload)

    except (InvalidSignature, ValueError):
        return False

    return True