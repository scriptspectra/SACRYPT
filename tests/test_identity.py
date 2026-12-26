
"""Tests for SACRYPT Ed25519 identities and address derivation."""

from dataclasses import FrozenInstanceError

import pytest

from sacrypt.crypto.identity import (
    ADDRESS_PREFIX,
    KeyPair,
    derive_address,
    generate_keypair,
    is_valid_address,
)


def test_generate_keypair_creates_valid_identity():
    """A generated identity must contain a public key and valid address."""
    identity = generate_keypair()

    assert isinstance(identity, KeyPair)
    assert len(identity.public_key) == 32
    assert identity.address.startswith(ADDRESS_PREFIX)
    assert is_valid_address(identity.address)


def test_generate_keypair_produces_independent_identities():
    """Independent key generation should produce different identities."""
    first = generate_keypair()
    second = generate_keypair()

    assert first.public_key != second.public_key
    assert first.address != second.address


def test_address_derivation_is_deterministic():
    """The same public key must always produce the same address."""
    identity = generate_keypair()

    first_address = derive_address(identity.public_key)
    second_address = derive_address(identity.public_key)

    assert first_address == second_address
    assert first_address == identity.address


def test_address_derivation_changes_for_different_public_keys():
    """Different public keys should produce different derived addresses."""
    first = generate_keypair()
    second = generate_keypair()

    assert derive_address(first.public_key) != derive_address(second.public_key)


def test_private_key_export_and_restoration_preserve_identity():
    """Restoring a key pair must reproduce its public key and address."""
    original = generate_keypair()
    private_key_bytes = original.export_private_bytes()

    restored = KeyPair.from_private_bytes(private_key_bytes)

    assert restored.public_key == original.public_key
    assert restored.address == original.address
    assert restored.export_private_bytes() == private_key_bytes


def test_restored_identity_can_sign():
    """A restored identity must retain the ability to sign messages."""
    original = generate_keypair()
    restored = KeyPair.from_private_bytes(original.export_private_bytes())

    message = b"SACRYPT identity restoration test"

    original_signature = original.sign(message)
    restored_signature = restored.sign(message)

    assert original_signature == restored_signature


def test_private_key_export_has_expected_length():
    """Raw Ed25519 private-key serialization must contain 32 bytes."""
    identity = generate_keypair()

    assert len(identity.export_private_bytes()) == 32


def test_public_key_has_expected_length():
    """Raw Ed25519 public-key serialization must contain 32 bytes."""
    identity = generate_keypair()

    assert len(identity.public_key) == 32


@pytest.mark.parametrize(
    "private_key_bytes",
    [
        b"",
        b"\x00" * 31,
        b"\x00" * 33,
    ],
)
def test_restore_rejects_invalid_private_key_length(private_key_bytes):
    """Private-key restoration must reject incorrect byte lengths."""
    with pytest.raises(ValueError):
        KeyPair.from_private_bytes(private_key_bytes)


def test_restore_rejects_non_bytes_private_key():
    """Private-key restoration must reject non-bytes input."""
    with pytest.raises(TypeError):
        KeyPair.from_private_bytes("not bytes")


def test_address_derivation_rejects_invalid_public_key_length():
    """Address derivation must reject public keys of the wrong length."""
    with pytest.raises(ValueError):
        derive_address(b"\x00" * 31)


def test_address_derivation_rejects_non_bytes_input():
    """Address derivation must reject non-bytes input."""
    with pytest.raises(TypeError):
        derive_address("not bytes")


@pytest.mark.parametrize(
    "address",
    [
        "",
        "sac1",
        "wrong" + "0" * 64,
        "sac1" + "0" * 63,
        "sac1" + "g" * 64,
        "SAC1" + "0" * 64,
        "sac1" + "A" * 64,
    ],
)
def test_invalid_address_formats_are_rejected(address):
    """Malformed addresses must fail structural validation."""
    assert not is_valid_address(address)


def test_valid_address_passes_structural_validation():
    """An address produced by derive_address must pass validation."""
    identity = generate_keypair()

    assert is_valid_address(identity.address)


def test_address_validation_rejects_non_string_values():
    """Address validation should safely reject values of other types."""
    assert not is_valid_address(None)
    assert not is_valid_address(123)
    assert not is_valid_address(b"sac1")


def test_keypair_repr_does_not_expose_private_key():
    """The default identity representation must not reveal private bytes."""
    identity = generate_keypair()

    representation = repr(identity)

    assert identity.address in representation
    assert identity.public_key.hex() in representation
    assert identity.export_private_bytes().hex() not in representation


def test_keypair_fields_are_immutable():
    """Identity metadata must not be reassigned after construction."""
    identity = generate_keypair()

    with pytest.raises(FrozenInstanceError):
        identity.address = "sac1" + "0" * 64


def test_keypair_rejects_mismatched_public_key():
    """A key pair cannot contain a public key from another identity."""
    first = generate_keypair()
    second = generate_keypair()

    with pytest.raises(ValueError):
        KeyPair(
            _private_key=first._private_key,
            public_key=second.public_key,
            address=first.address,
        )


def test_keypair_rejects_mismatched_address():
    """A key pair cannot claim an address derived from another key."""
    first = generate_keypair()
    second = generate_keypair()

    with pytest.raises(ValueError):
        KeyPair(
            _private_key=first._private_key,
            public_key=first.public_key,
            address=second.address,
        )