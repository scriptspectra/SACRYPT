
"""Tests for SACRYPT domain-separated Ed25519 signatures."""

import pytest

from sacrypt.crypto.identity import generate_keypair
from sacrypt.crypto.signatures import (
    SIGNATURE_SIZE,
    sign_message,
    verify_signature,
)


def test_sign_and_verify_message():
    """A signature must verify against its original public key and message."""
    identity = generate_keypair()
    message = b"SACRYPT transaction authorization"

    signature = identity.sign(message)

    assert verify_signature(identity.public_key, message, signature)


def test_sign_message_returns_64_byte_signature():
    """Ed25519 signatures must contain exactly 64 bytes."""
    identity = generate_keypair()

    signature = identity.sign(b"test message")

    assert len(signature) == SIGNATURE_SIZE


def test_sign_message_is_deterministic_for_same_key_and_message():
    """Ed25519 must produce the same signature for identical inputs."""
    identity = generate_keypair()
    message = b"deterministic signing test"

    first_signature = identity.sign(message)
    second_signature = identity.sign(message)

    assert first_signature == second_signature


def test_different_messages_produce_different_signatures():
    """Changing the message must change its Ed25519 signature."""
    identity = generate_keypair()

    first_signature = identity.sign(b"message one")
    second_signature = identity.sign(b"message two")

    assert first_signature != second_signature


def test_signature_fails_for_modified_message():
    """A signature must not verify after its message has been modified."""
    identity = generate_keypair()
    message = b"original transaction"
    signature = identity.sign(message)

    assert not verify_signature(
        identity.public_key,
        b"modified transaction",
        signature,
    )


def test_signature_fails_for_different_public_key():
    """A signature must not verify under an unrelated public key."""
    first = generate_keypair()
    second = generate_keypair()

    message = b"transaction authorization"
    signature = first.sign(message)

    assert not verify_signature(
        second.public_key,
        message,
        signature,
    )


def test_signature_fails_when_signature_is_modified():
    """Changing a signature byte must cause verification to fail."""
    identity = generate_keypair()
    message = b"transaction authorization"

    signature = bytearray(identity.sign(message))
    signature[0] ^= 0x01

    assert not verify_signature(
        identity.public_key,
        message,
        bytes(signature),
    )


def test_signature_fails_when_signature_is_truncated():
    """A signature shorter than 64 bytes must be rejected."""
    identity = generate_keypair()
    message = b"transaction authorization"
    signature = identity.sign(message)

    assert not verify_signature(
        identity.public_key,
        message,
        signature[:-1],
    )


def test_signature_fails_when_signature_is_extended():
    """A signature longer than 64 bytes must be rejected."""
    identity = generate_keypair()
    message = b"transaction authorization"
    signature = identity.sign(message)

    assert not verify_signature(
        identity.public_key,
        message,
        signature + b"\x00",
    )


def test_signature_fails_for_invalid_public_key_length():
    """A public key with an incorrect length must be rejected."""
    identity = generate_keypair()
    message = b"transaction authorization"
    signature = identity.sign(message)

    assert not verify_signature(
        b"\x00" * 31,
        message,
        signature,
    )


def test_signature_fails_for_invalid_public_key_encoding():
    """An invalid Ed25519 public-key encoding must be rejected."""
    identity = generate_keypair()
    message = b"transaction authorization"
    signature = identity.sign(message)

    assert not verify_signature(
        b"\xff" * 32,
        message,
        signature,
    )


def test_empty_message_can_be_signed_and_verified():
    """Empty messages are valid byte sequences for Ed25519 signing."""
    identity = generate_keypair()

    signature = identity.sign(b"")

    assert verify_signature(identity.public_key, b"", signature)


def test_empty_signature_is_rejected():
    """An empty signature must never be accepted."""
    identity = generate_keypair()

    assert not verify_signature(
        identity.public_key,
        b"message",
        b"",
    )


def test_non_bytes_message_is_rejected_during_signing():
    """Signing must require an explicit byte representation."""
    identity = generate_keypair()

    with pytest.raises(TypeError):
        identity.sign("not bytes")


def test_non_bytes_public_key_is_rejected():
    """Verification must reject a public key of the wrong Python type."""
    identity = generate_keypair()
    signature = identity.sign(b"message")

    with pytest.raises(TypeError):
        verify_signature(
            "not bytes",
            b"message",
            signature,
        )


def test_non_bytes_message_is_rejected_during_verification():
    """Verification must not silently serialize arbitrary Python objects."""
    identity = generate_keypair()
    signature = identity.sign(b"message")

    with pytest.raises(TypeError):
        verify_signature(
            identity.public_key,
            "message",
            signature,
        )


def test_non_bytes_signature_is_rejected():
    """Verification must require signature bytes."""
    identity = generate_keypair()

    with pytest.raises(TypeError):
        verify_signature(
            identity.public_key,
            b"message",
            "not bytes",
        )


def test_raw_signing_function_rejects_invalid_private_key_type():
    """The signing API must only accept an Ed25519 private-key object."""
    with pytest.raises(TypeError):
        sign_message(b"not a private key", b"message")
