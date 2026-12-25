
"""Tests for the SACRYPT peer handshake implementation.

The test suite verifies both sides of the handshake, including:

    - Node identity construction and serialization.
    - Successful outbound and inbound handshakes.
    - Network compatibility validation.
    - Self-connection rejection.
    - Unexpected message rejection.
    - Connection termination during handshaking.
    - Handshake timeout enforcement.
    - Restoration of the socket's original timeout.

socket.socketpair() provides two connected sockets that can exchange
data in both directions. It is useful for testing the handshake
without introducing the additional complexity of a TCP listener.
"""

import socket
from concurrent.futures import ThreadPoolExecutor

import pytest

from sacrypt.network.handshake import (
    DEFAULT_HANDSHAKE_TIMEOUT,
    AttemptIdMismatchError,
    HandshakeError,
    HandshakeResult,
    NetworkMismatchError,
    NodeIdentity,
    SelfConnectionError,
    UnexpectedHandshakeMessageError,
    decode_connection_attempt_id,
    encode_connection_attempt_id,
    generate_connection_attempt_id,
    perform_inbound_handshake,
    perform_outbound_handshake,
    validate_connection_attempt_id,
)
from sacrypt.network.protocol import (
    Message,
    MessageType,
    recv_message,
    send_message,
)


NODE_A = NodeIdentity(
    node_id="node-a",
    network_id="sacrypt-testnet",
    listen_port=8001,
    chain_height=10,
)

NODE_B = NodeIdentity(
    node_id="node-b",
    network_id="sacrypt-testnet",
    listen_port=8002,
    chain_height=12,
)

NODE_OTHER_NETWORK = NodeIdentity(
    node_id="node-c",
    network_id="another-network",
    listen_port=8003,
    chain_height=5,
)


SAMPLE_ATTEMPT_ID = bytes.fromhex("0123456789abcdef0123456789abcdef")
SAMPLE_ATTEMPT_ID_HEX = SAMPLE_ATTEMPT_ID.hex()


def _hello_payload_with_attempt(
    identity: NodeIdentity,
    attempt_id_hex: str = SAMPLE_ATTEMPT_ID_HEX,
) -> dict[str, object]:
    payload = identity.to_hello_payload()
    payload["connection_attempt_id"] = attempt_id_hex
    return payload


def _send_message(sock: socket.socket, message: Message) -> None:
    """Send a protocol message through a socket.

    This helper keeps the test setup concise when a test needs to
    simulate a remote peer sending a particular message.
    """
    send_message(sock, message)


def test_default_handshake_timeout_is_positive() -> None:
    """The default timeout must permit a bounded blocking operation."""
    assert DEFAULT_HANDSHAKE_TIMEOUT > 0


def test_node_identity_payload_round_trip() -> None:
    """An identity should survive conversion to and from its payload."""
    payload = NODE_A.to_hello_payload()

    reconstructed = NodeIdentity.from_payload(payload)

    assert reconstructed == NODE_A


def test_node_identity_returns_fresh_payload() -> None:
    """Changing a returned payload must not change the identity."""
    first_payload = NODE_A.to_hello_payload()
    second_payload = NODE_A.to_hello_payload()

    first_payload["node_id"] = "modified-node"

    assert second_payload["node_id"] == NODE_A.node_id
    assert NODE_A.node_id == "node-a"


@pytest.mark.parametrize(
    ("field", "value", "expected_exception"),
    [
        ("node_id", "", ValueError),
        ("node_id", "   ", ValueError),
        ("node_id", 123, TypeError),
        ("network_id", "", ValueError),
        ("network_id", None, TypeError),
        ("listen_port", 0, ValueError),
        ("listen_port", 65536, ValueError),
        ("listen_port", True, TypeError),
        ("listen_port", "8001", TypeError),
        ("chain_height", -1, ValueError),
        ("chain_height", True, TypeError),
        ("chain_height", 1.5, TypeError),
    ],
)
def test_node_identity_rejects_invalid_fields(
    field: str,
    value: object,
    expected_exception: type[Exception],
) -> None:
    """Identity construction must reject invalid field values."""
    values = NODE_A.to_hello_payload()
    values[field] = value

    with pytest.raises(expected_exception):
        NodeIdentity(**values)


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"node_id": "node-a"},
        {
            "node_id": "node-a",
            "network_id": "sacrypt-testnet",
            "listen_port": 8001,
            "chain_height": 10,
            "unexpected": "field",
        },
    ],
)
def test_identity_from_payload_rejects_invalid_structure(
    payload: dict[str, object],
) -> None:
    """Identity parsing must reject missing and unexpected fields."""
    with pytest.raises(ValueError):
        NodeIdentity.from_payload(payload)


def test_identity_from_payload_rejects_non_mapping() -> None:
    """Identity parsing must receive a mapping rather than a scalar."""
    with pytest.raises(TypeError):
        NodeIdentity.from_payload("not-a-mapping")


def test_successful_bidirectional_handshake() -> None:
    """Two compatible nodes should complete the handshake successfully.

    The outbound handshake runs in a worker thread because both sides
    must send and receive messages. Running them sequentially in the
    same thread would cause the first side to wait before the second
    side gets an opportunity to respond.
    """
    local_socket, remote_socket = socket.socketpair()

    local_socket.settimeout(2.0)
    remote_socket.settimeout(2.0)

    try:
        with ThreadPoolExecutor(max_workers=1) as executor:
            outbound_future = executor.submit(
                perform_outbound_handshake,
                local_socket,
                NODE_A,
                timeout=1.0,
            )

            inbound_result = perform_inbound_handshake(
                remote_socket,
                NODE_B,
                timeout=1.0,
            )

            outbound_result = outbound_future.result(timeout=2.0)

        assert isinstance(outbound_result, HandshakeResult)
        assert isinstance(inbound_result, HandshakeResult)
        assert outbound_result.remote_identity == NODE_B
        assert inbound_result.remote_identity == NODE_A
        assert len(outbound_result.connection_attempt_id) == 16
        assert (
            outbound_result.connection_attempt_id
            == inbound_result.connection_attempt_id
        )

        assert local_socket.gettimeout() == 2.0
        assert remote_socket.gettimeout() == 2.0

    finally:
        local_socket.close()
        remote_socket.close()


def test_outbound_handshake_rejects_network_mismatch() -> None:
    """The initiating node must reject an incompatible remote network."""
    local_socket, remote_socket = socket.socketpair()

    local_socket.settimeout(1.0)
    remote_socket.settimeout(1.0)

    try:
        with ThreadPoolExecutor(max_workers=1) as executor:
            outbound_future = executor.submit(
                perform_outbound_handshake,
                local_socket,
                NODE_A,
                timeout=0.5,
            )

            request = recv_message(remote_socket)

            assert request is not None
            assert request.msg_type == MessageType.HELLO

            _send_message(
                remote_socket,
                Message(
                    msg_type=MessageType.HELLO_ACK,
                    payload=_hello_payload_with_attempt(
                        NODE_OTHER_NETWORK,
                        request.payload["connection_attempt_id"],
                    ),
                ),
            )

            with pytest.raises(NetworkMismatchError):
                outbound_future.result(timeout=2.0)

    finally:
        local_socket.close()
        remote_socket.close()


def test_inbound_handshake_rejects_network_mismatch() -> None:
    """The receiving node must reject incompatible peers before ACK."""
    local_socket, remote_socket = socket.socketpair()

    local_socket.settimeout(0.5)
    remote_socket.settimeout(1.0)

    try:
        _send_message(
            remote_socket,
            Message(
                msg_type=MessageType.HELLO,
                payload=_hello_payload_with_attempt(NODE_OTHER_NETWORK),
            ),
        )

        with pytest.raises(NetworkMismatchError):
            perform_inbound_handshake(
                local_socket,
                NODE_A,
                timeout=0.5,
            )

        with pytest.raises(TimeoutError):
            recv_message(remote_socket)

    finally:
        local_socket.close()
        remote_socket.close()


def test_outbound_handshake_rejects_self_connection() -> None:
    """The initiating node must reject its own advertised identity."""
    local_socket, remote_socket = socket.socketpair()

    local_socket.settimeout(1.0)
    remote_socket.settimeout(1.0)

    try:
        with ThreadPoolExecutor(max_workers=1) as executor:
            outbound_future = executor.submit(
                perform_outbound_handshake,
                local_socket,
                NODE_A,
                timeout=0.5,
            )

            request = recv_message(remote_socket)

            assert request is not None

            _send_message(
                remote_socket,
                Message(
                    msg_type=MessageType.HELLO_ACK,
                    payload=_hello_payload_with_attempt(
                        NODE_A,
                        request.payload["connection_attempt_id"],
                    ),
                ),
            )

            with pytest.raises(SelfConnectionError):
                outbound_future.result(timeout=2.0)

    finally:
        local_socket.close()
        remote_socket.close()


def test_inbound_handshake_rejects_self_connection() -> None:
    """The receiving node must reject a peer with its own node ID."""
    local_socket, remote_socket = socket.socketpair()

    local_socket.settimeout(0.5)
    remote_socket.settimeout(1.0)

    try:
        _send_message(
            remote_socket,
            Message(
                msg_type=MessageType.HELLO,
                payload=_hello_payload_with_attempt(NODE_A),
            ),
        )

        with pytest.raises(SelfConnectionError):
            perform_inbound_handshake(
                local_socket,
                NODE_A,
                timeout=0.5,
            )

        with pytest.raises(TimeoutError):
            recv_message(remote_socket)

    finally:
        local_socket.close()
        remote_socket.close()


def test_outbound_handshake_rejects_unexpected_message() -> None:
    """The outbound side must require HELLO_ACK after sending HELLO."""
    local_socket, remote_socket = socket.socketpair()

    local_socket.settimeout(1.0)
    remote_socket.settimeout(1.0)

    try:
        with ThreadPoolExecutor(max_workers=1) as executor:
            outbound_future = executor.submit(
                perform_outbound_handshake,
                local_socket,
                NODE_A,
                timeout=0.5,
            )

            request = recv_message(remote_socket)

            assert request is not None
            assert request.msg_type == MessageType.HELLO

            _send_message(
                remote_socket,
                Message(
                    msg_type=MessageType.PING,
                    payload={"nonce": 123},
                ),
            )

            with pytest.raises(UnexpectedHandshakeMessageError):
                outbound_future.result(timeout=2.0)

    finally:
        local_socket.close()
        remote_socket.close()


def test_inbound_handshake_rejects_unexpected_message() -> None:
    """The inbound side must require HELLO as its first message."""
    local_socket, remote_socket = socket.socketpair()

    local_socket.settimeout(0.5)
    remote_socket.settimeout(1.0)

    try:
        _send_message(
            remote_socket,
            Message(
                msg_type=MessageType.PING,
                payload={"nonce": 123},
            ),
        )

        with pytest.raises(UnexpectedHandshakeMessageError):
            perform_inbound_handshake(
                local_socket,
                NODE_A,
                timeout=0.5,
            )

    finally:
        local_socket.close()
        remote_socket.close()


def test_outbound_handshake_handles_connection_closed_before_ack() -> None:
    """An early disconnect must produce a handshake failure."""
    local_socket, remote_socket = socket.socketpair()

    local_socket.settimeout(1.0)
    remote_socket.settimeout(1.0)

    try:
        with ThreadPoolExecutor(max_workers=1) as executor:
            outbound_future = executor.submit(
                perform_outbound_handshake,
                local_socket,
                NODE_A,
                timeout=0.5,
            )

            request = recv_message(remote_socket)

            assert request is not None
            assert request.msg_type == MessageType.HELLO

            remote_socket.close()

            with pytest.raises(HandshakeError):
                outbound_future.result(timeout=2.0)

    finally:
        local_socket.close()
        remote_socket.close()


def test_inbound_handshake_handles_connection_closed_before_hello() -> None:
    """An early inbound disconnect must produce a handshake failure."""
    local_socket, remote_socket = socket.socketpair()

    local_socket.settimeout(0.5)
    remote_socket.close()

    try:
        with pytest.raises(HandshakeError):
            perform_inbound_handshake(
                local_socket,
                NODE_A,
                timeout=0.5,
            )

    finally:
        local_socket.close()


def test_outbound_handshake_enforces_timeout() -> None:
    """The outbound side must not wait indefinitely for an acknowledgement."""
    local_socket, remote_socket = socket.socketpair()

    local_socket.settimeout(2.0)
    remote_socket.settimeout(2.0)

    try:
        with pytest.raises(TimeoutError):
            perform_outbound_handshake(
                local_socket,
                NODE_A,
                timeout=0.1,
            )

    finally:
        local_socket.close()
        remote_socket.close()


def test_inbound_handshake_enforces_timeout() -> None:
    """The inbound side must not wait indefinitely for a HELLO message."""
    local_socket, remote_socket = socket.socketpair()

    local_socket.settimeout(2.0)
    remote_socket.settimeout(2.0)

    try:
        with pytest.raises(TimeoutError):
            perform_inbound_handshake(
                local_socket,
                NODE_A,
                timeout=0.1,
            )

    finally:
        local_socket.close()
        remote_socket.close()


def test_socket_timeout_is_restored_after_success() -> None:
    """A successful handshake must preserve the socket's original timeout."""
    local_socket, remote_socket = socket.socketpair()

    local_socket.settimeout(3.0)
    remote_socket.settimeout(3.0)

    try:
        with ThreadPoolExecutor(max_workers=1) as executor:
            outbound_future = executor.submit(
                perform_outbound_handshake,
                local_socket,
                NODE_A,
                timeout=0.5,
            )

            perform_inbound_handshake(
                remote_socket,
                NODE_B,
                timeout=0.5,
            )

            outbound_future.result(timeout=2.0)

        assert local_socket.gettimeout() == 3.0
        assert remote_socket.gettimeout() == 3.0

    finally:
        local_socket.close()
        remote_socket.close()


def test_socket_timeout_is_restored_after_failure() -> None:
    """A failed handshake must also restore the original socket timeout."""
    local_socket, remote_socket = socket.socketpair()

    local_socket.settimeout(3.0)
    remote_socket.settimeout(3.0)

    try:
        with pytest.raises(TimeoutError):
            perform_inbound_handshake(
                local_socket,
                NODE_A,
                timeout=0.1,
            )

        assert local_socket.gettimeout() == 3.0

    finally:
        local_socket.close()
        remote_socket.close()


def test_generate_and_round_trip_connection_attempt_id() -> None:
    """Generated attempt IDs must be 16 random bytes and round-trip cleanly."""
    first = generate_connection_attempt_id()
    second = generate_connection_attempt_id()

    assert isinstance(first, bytes)
    assert len(first) == 16
    assert first != second
    assert decode_connection_attempt_id(encode_connection_attempt_id(first)) == first


@pytest.mark.parametrize(
    ("bad_value", "expected_exc"),
    [
        (b"short", ValueError),
        (b"\x00" * 17, ValueError),
        ("0123456789abcdef0123456789abcdef", TypeError),
        (123, TypeError),
    ],
)
def test_validate_connection_attempt_id_rejects_invalid_bytes(
    bad_value: object,
    expected_exc: type[Exception],
) -> None:
    with pytest.raises(expected_exc):
        validate_connection_attempt_id(bad_value)


@pytest.mark.parametrize(
    ("bad_hex", "expected_exc"),
    [
        ("", ValueError),
        ("0123456789abcdef", ValueError),
        ("0123456789ABCDEF0123456789abcdef", ValueError),
        ("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", ValueError),
        (b"\x00" * 16, TypeError),
        (None, TypeError),
    ],
)
def test_decode_connection_attempt_id_rejects_invalid_hex(
    bad_hex: object,
    expected_exc: type[Exception],
) -> None:
    with pytest.raises(expected_exc):
        decode_connection_attempt_id(bad_hex)


def test_explicit_connection_attempt_id_preserved_across_handshake() -> None:
    """An explicit 16-byte attempt ID must be echoed and returned by both ends."""
    local_socket, remote_socket = socket.socketpair()
    explicit_id = bytes.fromhex("200000000000000000000000000000ff")

    try:
        with ThreadPoolExecutor(max_workers=1) as executor:
            outbound_future = executor.submit(
                perform_outbound_handshake,
                local_socket,
                NODE_A,
                timeout=1.0,
                connection_attempt_id=explicit_id,
            )

            inbound_result = perform_inbound_handshake(
                remote_socket,
                NODE_B,
                timeout=1.0,
            )

            outbound_result = outbound_future.result(timeout=2.0)

        assert outbound_result.connection_attempt_id == explicit_id
        assert inbound_result.connection_attempt_id == explicit_id
    finally:
        local_socket.close()
        remote_socket.close()


def test_outbound_handshake_rejects_mismatched_echoed_attempt_id() -> None:
    """The initiator must reject a HELLO_ACK that echoes a different attempt ID."""
    local_socket, remote_socket = socket.socketpair()
    sent_id = bytes.fromhex("11111111111111111111111111111111")
    wrong_id_hex = "22222222222222222222222222222222"

    try:
        with ThreadPoolExecutor(max_workers=1) as executor:
            outbound_future = executor.submit(
                perform_outbound_handshake,
                local_socket,
                NODE_A,
                timeout=1.0,
                connection_attempt_id=sent_id,
            )

            request = recv_message(remote_socket)
            assert request is not None
            assert request.payload["connection_attempt_id"] == sent_id.hex()

            _send_message(
                remote_socket,
                Message(
                    msg_type=MessageType.HELLO_ACK,
                    payload=_hello_payload_with_attempt(NODE_B, wrong_id_hex),
                ),
            )

            with pytest.raises(AttemptIdMismatchError):
                outbound_future.result(timeout=2.0)
    finally:
        local_socket.close()
        remote_socket.close()


@pytest.mark.parametrize(
    "timeout",
    [
        0,
        -1,
        float("inf"),
        float("-inf"),
        float("nan"),
    ],
)
def test_handshake_rejects_invalid_timeout_values(
    timeout: float,
) -> None:
    """Timeouts must be finite and strictly positive."""
    local_socket, remote_socket = socket.socketpair()

    try:
        with pytest.raises(ValueError):
            perform_inbound_handshake(
                local_socket,
                NODE_A,
                timeout=timeout,
            )

    finally:
        local_socket.close()
        remote_socket.close()


@pytest.mark.parametrize(
    "timeout",
    [
        True,
        False,
        None,
        "5",
        object(),
    ],
)
def test_handshake_rejects_invalid_timeout_types(
    timeout: object,
) -> None:
    """Timeouts must not accept booleans or unrelated Python objects."""
    local_socket, remote_socket = socket.socketpair()

    try:
        with pytest.raises(TypeError):
            perform_inbound_handshake(
                local_socket,
                NODE_A,
                timeout=timeout,
            )

    finally:
        local_socket.close()
        remote_socket.close()
