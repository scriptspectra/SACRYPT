
"""Cryptographic identity and address management for SACRYPT.

An identity consists of:

    1. An Ed25519 private key.
    2. The corresponding raw Ed25519 public key.
    3. A deterministic SACRYPT address derived from that public key.

Private keys are kept as cryptography key objects rather than ordinary
application strings. Raw private-key export is available only through an
explicit method.

The address format in this implementation is:

    sac1<64 lowercase hexadecimal characters>

The ``sac1`` prefix identifies this initial SACRYPT address format. The
remaining characters encode a 32-byte domain-separated public-key hash.

This is an educational prototype address format. It does not yet include
a checksum, network identifier, or a human-readable encoding such as Bech32.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from sacrypt.crypto.hashing import DOMAIN_ADDRESS, domain_hash
from sacrypt.crypto.signatures import sign_message


ADDRESS_PREFIX = "sac1"
ADDRESS_HASH_SIZE = 32
PRIVATE_KEY_SIZE = 32
PUBLIC_KEY_SIZE = 32


def _require_bytes(value: object, name: str) -> bytes:
    """Validate that a value is a bytes instance.

    Args:
        value: Value to validate.
        name: Argument name used in the error message.

    Returns:
        The original bytes value.

    Raises:
        TypeError: If value is not bytes.
    """
    if not isinstance(value, bytes):
        raise TypeError(f"{name} must be bytes.")

    return value


def derive_address(public_key: bytes) -> str:
    """Derive a deterministic SACRYPT address from an Ed25519 public key.

    Address derivation is deterministic: the same public key always produces
    the same address.

    The public key is hashed under DOMAIN_ADDRESS to distinguish address
    derivation from other uses of SHA-256 within SACRYPT.

    Args:
        public_key: Raw 32-byte Ed25519 public key.

    Returns:
        SACRYPT address in the ``sac1`` hexadecimal format.

    Raises:
        TypeError: If public_key is not bytes.
        ValueError: If public_key does not contain exactly 32 bytes.
    """
    public_key = _require_bytes(public_key, "public_key")

    if len(public_key) != PUBLIC_KEY_SIZE:
        raise ValueError(
            f"An Ed25519 public key must contain {PUBLIC_KEY_SIZE} bytes."
        )

    address_hash = domain_hash(DOMAIN_ADDRESS, public_key)

    if len(address_hash) != ADDRESS_HASH_SIZE:
        raise ValueError("Address derivation produced an invalid hash length.")

    return f"{ADDRESS_PREFIX}{address_hash.hex()}"


def is_valid_address(address: str) -> bool:
    """Check the structural validity of a SACRYPT address.

    This function validates the prefix, hexadecimal representation, and
    expected length. It does not prove ownership or establish that the
    address belongs to a particular network.

    Args:
        address: Address string to inspect.

    Returns:
        True if the address has the expected SACRYPT format.
    """
    if not isinstance(address, str):
        return False

    expected_length = len(ADDRESS_PREFIX) + ADDRESS_HASH_SIZE * 2

    if len(address) != expected_length:
        return False

    if not address.startswith(ADDRESS_PREFIX):
        return False

    encoded_hash = address[len(ADDRESS_PREFIX):]

    if encoded_hash != encoded_hash.lower():
        return False

    try:
        decoded_hash = bytes.fromhex(encoded_hash)
    except ValueError:
        return False

    return len(decoded_hash) == ADDRESS_HASH_SIZE


@dataclass(frozen=True, slots=True, repr=False)
class KeyPair:
    """An Ed25519 key pair and its corresponding SACRYPT address.

    Instances should normally be created through ``generate`` or
    ``from_private_bytes``. The constructor also validates that the supplied
    public key and address actually correspond to the private key.

    The private key is excluded from the generated representation. This
    reduces the risk of accidental disclosure through logging or debugging,
    but it does not replace proper secret storage or access controls.
    """

    _private_key: Ed25519PrivateKey = field(repr=False, compare=False)
    public_key: bytes
    address: str

    def __post_init__(self) -> None:
        """Verify that all identity fields describe the same key pair."""
        if not isinstance(self._private_key, Ed25519PrivateKey):
            raise TypeError("_private_key must be an Ed25519PrivateKey.")

        public_key = _require_bytes(self.public_key, "public_key")

        if len(public_key) != PUBLIC_KEY_SIZE:
            raise ValueError("The public key must contain exactly 32 bytes.")

        expected_public_key = self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

        if public_key != expected_public_key:
            raise ValueError(
                "The supplied public key does not match the private key."
            )

        expected_address = derive_address(public_key)

        if self.address != expected_address:
            raise ValueError(
                "The supplied address does not match the public key."
            )

    @classmethod
    def generate(cls) -> KeyPair:
        """Generate a new random Ed25519 identity.

        Returns:
            A new KeyPair with a cryptographically generated private key,
            corresponding public key, and derived SACRYPT address.
        """
        private_key = Ed25519PrivateKey.generate()

        public_key = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

        address = derive_address(public_key)

        return cls(
            _private_key=private_key,
            public_key=public_key,
            address=address,
        )

    @classmethod
    def from_private_bytes(cls, private_key_bytes: bytes) -> KeyPair:
        """Restore an identity from a raw Ed25519 private-key seed.

        Ed25519 raw private-key serialization uses 32 bytes. Restoring an
        identity from the same private-key bytes always reproduces the same
        public key and SACRYPT address.

        Args:
            private_key_bytes: Raw 32-byte Ed25519 private-key material.

        Returns:
            Restored KeyPair.

        Raises:
            TypeError: If private_key_bytes is not bytes.
            ValueError: If its length is not exactly 32 bytes.
        """
        private_key_bytes = _require_bytes(
            private_key_bytes,
            "private_key_bytes",
        )

        if len(private_key_bytes) != PRIVATE_KEY_SIZE:
            raise ValueError(
                f"An Ed25519 private key must contain "
                f"{PRIVATE_KEY_SIZE} bytes."
            )

        private_key = Ed25519PrivateKey.from_private_bytes(
            private_key_bytes
        )

        public_key = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

        address = derive_address(public_key)

        return cls(
            _private_key=private_key,
            public_key=public_key,
            address=address,
        )

    def export_private_bytes(self) -> bytes:
        """Export the raw private-key bytes.

        This operation explicitly exposes secret key material. The caller is
        responsible for protecting the returned bytes and must never log,
        publish, transmit, or commit them to source control.

        The current implementation exports an unencrypted 32-byte private
        key. Password-based encryption and a dedicated wallet-storage format
        are separate future features.

        Returns:
            Raw 32-byte Ed25519 private-key material.
        """
        return self._private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )

    def sign(self, message: bytes) -> bytes:
        """Sign a message using this identity's private key.

        The signature uses SACRYPT's domain-separated signing format.

        Args:
            message: Exact message bytes to sign.

        Returns:
            A 64-byte Ed25519 signature.
        """
        return sign_message(self._private_key, message)

    def __repr__(self) -> str:
        """Return an identity representation that excludes private material."""
        return (
            f"KeyPair(public_key={self.public_key.hex()!r}, "
            f"address={self.address!r})"
        )


def generate_keypair() -> KeyPair:
    """Generate and return a new SACRYPT Ed25519 identity."""
    return KeyPair.generate()
