# SACRYPT Node A                    SACRYPT Node B
#     |                                  |
#     | -------- TCP connection -------- |
#     |                                  |
#     | -------- HELLO ----------------> |
#     |                                  |
#     |       Validate identity          |
#     |       Validate network ID        |
#     |       Reject self-connection     |
#     |                                  |
#     | <------ HELLO_ACK -------------- |
#     |                                  |
#     |       Both peers authenticated   |
#     |                                  |
#     | <------ PING / PONG -----------> |


"""Peer handshake implementation for the SACRYPT networking layer.

The handshake establishes whether two SACRYPT nodes are compatible
enough to communicate with each other.

Before a connection can be treated as an established peer connection,
both nodes exchange identity information:

    1. The initiating node sends a HELLO message.
    2. The receiving node validates the remote identity.
    3. The receiving node responds with HELLO_ACK.
    4. The initiating node validates the acknowledgement.

The handshake checks:

    - Whether both nodes belong to the same blockchain network.
    - Whether a node is accidentally connecting to itself.
    - Whether the remote node provides a structurally valid identity.
    - Whether the expected handshake messages are received.
    - Whether the handshake completes within a bounded time.

The handshake does not cryptographically authenticate a peer's identity.
A remote node can currently claim an arbitrary node_id. Cryptographic
peer authentication is a separate security feature that can be added
later.

This module depends on the application-level protocol layer and does
not implement TCP connection establishment or peer management.
"""

import math
import secrets
from dataclasses import dataclass
from collections.abc import Mapping
from typing import Any

from sacrypt.network.protocol import (
    CONNECTION_ATTEMPT_ID_BYTES,
    CONNECTION_ATTEMPT_ID_HEX_LENGTH,
    Message,
    MessageType,
    ProtocolError,
    recv_message,
    send_message,
)


DEFAULT_HANDSHAKE_TIMEOUT = 5.0
_LOWERCASE_HEX_CHARS = frozenset("0123456789abcdef")

_IDENTITY_FIELDS = {
    "node_id",
    "network_id",
    "listen_port",
    "chain_height",
}


def generate_connection_attempt_id() -> bytes:
    """Generate a cryptographically random 128-bit connection-attempt identifier.

    Each outbound TCP connection attempt receives its own unique 16-byte
    identifier so both endpoints can deterministically resolve simultaneous
    duplicate connections. This value is not an authentication credential.

    Returns:
        Exactly 16 random bytes produced by Python's secrets module.
    """
    return secrets.token_bytes(CONNECTION_ATTEMPT_ID_BYTES)


def validate_connection_attempt_id(attempt_id: Any) -> bytes:
    """Validate an internal 128-bit connection-attempt identifier.

    Args:
        attempt_id:
            Candidate identifier expected to be an exact 16-byte value.

    Returns:
        The validated 16-byte identifier unchanged.

    Raises:
        TypeError: If attempt_id is not a bytes instance.
        ValueError: If attempt_id is not exactly 16 bytes long.
    """
    if not isinstance(attempt_id, bytes):
        raise TypeError("connection_attempt_id must be bytes")

    if len(attempt_id) != CONNECTION_ATTEMPT_ID_BYTES:
        raise ValueError(
            "connection_attempt_id must be exactly "
            f"{CONNECTION_ATTEMPT_ID_BYTES} bytes"
        )

    return attempt_id


def encode_connection_attempt_id(attempt_id: bytes) -> str:
    """Encode a 16-byte connection-attempt ID as canonical lowercase hex."""
    validated = validate_connection_attempt_id(attempt_id)
    return validated.hex()


def decode_connection_attempt_id(value: Any) -> bytes:
    """Decode a canonical 32-char lowercase hex connection-attempt ID to bytes.

    Invalid lengths, uppercase characters, whitespace, or non-hexadecimal
    characters are rejected without silent normalization.

    Args:
        value:
            Hexadecimal string received from a protocol payload.

    Returns:
        The decoded 16-byte identifier.

    Raises:
        TypeError: If value is not a string.
        ValueError: If value is not exactly 32 lowercase hex characters.
    """
    if not isinstance(value, str):
        raise TypeError("connection_attempt_id must be a string")

    if len(value) != CONNECTION_ATTEMPT_ID_HEX_LENGTH:
        raise ValueError(
            "connection_attempt_id must be exactly "
            f"{CONNECTION_ATTEMPT_ID_HEX_LENGTH} lowercase hex characters"
        )

    if any(ch not in _LOWERCASE_HEX_CHARS for ch in value):
        raise ValueError(
            "connection_attempt_id must contain only lowercase hex characters"
        )

    return bytes.fromhex(value)


class HandshakeError(ProtocolError):
    """Base exception for failures during peer handshaking.

    All handshake-specific exceptions inherit from this class so
    callers can handle handshake failures without needing to catch
    every individual failure type.
    """


class NetworkMismatchError(HandshakeError):
    """Raised when two nodes belong to different blockchain networks.

    Nodes operating on different networks must not establish a peer
    relationship because their blocks, transactions, and consensus
    rules may not be compatible.
    """


class SelfConnectionError(HandshakeError):
    """Raised when a node attempts to establish a connection to itself.

    This prevents a node from accidentally treating one of its own
    network interfaces or connections as an independent peer.
    """


class UnexpectedHandshakeMessageError(HandshakeError):
    """Raised when a node receives an unexpected message during handshake.

    For example, an outbound handshake expects HELLO_ACK after sending
    HELLO. Receiving PING or another message instead is a protocol
    violation for the current handshake state.
    """


class AttemptIdMismatchError(HandshakeError):
    """Raised when HELLO_ACK does not echo the initiator's connection_attempt_id."""


@dataclass(frozen=True)
class HandshakeResult:
    """Validated outcome of a completed inbound or outbound peer handshake.

    Attributes:
        remote_identity:
            Validated identity advertised by the remote node.
        connection_attempt_id:
            Canonical 16-byte identifier bound to this physical TCP attempt.
    """

    remote_identity: NodeIdentity
    connection_attempt_id: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.remote_identity, NodeIdentity):
            raise TypeError("remote_identity must be a NodeIdentity")
        validate_connection_attempt_id(self.connection_attempt_id)


@dataclass(frozen=True)
class NodeIdentity:
    """Immutable identity information advertised by a SACRYPT node.

    A node includes this information in its HELLO and HELLO_ACK messages
    so that another node can determine whether it is compatible.

    Attributes:
        node_id:
            Identifier assigned to this node. It must be a non-empty
            string. At this stage, it is an advertised identifier and
            is not cryptographically authenticated.

        network_id:
            Identifier of the blockchain network to which the node
            belongs. Nodes must have matching network identifiers to
            communicate as peers.

        listen_port:
            TCP port on which the node advertises that it accepts
            incoming peer connections. Valid ports range from 1 to
            65535.

        chain_height:
            Height of the node's currently selected active chain.
            The genesis block has height zero, so the value cannot
            be negative.
    """

    node_id: str
    network_id: str
    listen_port: int
    chain_height: int = 0

    def __post_init__(self) -> None:
        """Validate the identity fields after dataclass initialization.

        Frozen dataclasses prevent normal attribute reassignment, but
        they do not automatically validate the values supplied to the
        constructor. This method enforces the identity invariants.
        
        Raises:
            ValueError: If a string field is empty or contains only
                whitespace.
            TypeError: If a field has an unsupported Python type.
            ValueError: If the advertised port or chain height is
                outside its permitted range.
        """
        if not isinstance(self.node_id, str):
            raise TypeError("node_id must be a string")

        if not self.node_id.strip():
            raise ValueError("node_id cannot be empty")

        if not isinstance(self.network_id, str):
            raise TypeError("network_id must be a string")

        if not self.network_id.strip():
            raise ValueError("network_id cannot be empty")

        if isinstance(self.listen_port, bool) or not isinstance(
            self.listen_port, int
        ):
            raise TypeError("listen_port must be an integer")

        if not 1 <= self.listen_port <= 65535:
            raise ValueError("listen_port must be between 1 and 65535")

        if isinstance(self.chain_height, bool) or not isinstance(
            self.chain_height, int
        ):
            raise TypeError("chain_height must be an integer")

        if self.chain_height < 0:
            raise ValueError("chain_height cannot be negative")

    def to_hello_payload(self) -> dict[str, Any]:
        """Convert the identity into a protocol-compatible payload.

        A fresh dictionary is returned on every call. This prevents
        callers from modifying the identity object through a returned
        payload reference.

        Returns:
            A dictionary containing node_id, network_id, listen_port,
            and chain_height. The dictionary can be used as the payload
            of a HELLO or HELLO_ACK message.
        """
        return {
            "node_id": self.node_id,
            "network_id": self.network_id,
            "listen_port": self.listen_port,
            "chain_height": self.chain_height,
        }

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any]) -> "NodeIdentity":
        """Construct a node identity from a received message payload.

        The payload must contain exactly the four identity fields
        defined by the handshake protocol. Rejecting unexpected fields
        keeps the identity representation explicit and prevents
        silently accepting an incompatible payload structure.

        Args:
            payload:
                Mapping received from a decoded HELLO or HELLO_ACK
                message.

        Returns:
            A validated NodeIdentity instance.

        Raises:
            TypeError: If payload is not a mapping.
            ValueError: If the payload has missing or unexpected fields,
                or if one of its values violates identity constraints.
        """
        if not isinstance(payload, Mapping):
            raise TypeError("identity payload must be a mapping")

        if set(payload.keys()) != _IDENTITY_FIELDS:
            raise ValueError(
                "identity payload must contain exactly "
                f"{sorted(_IDENTITY_FIELDS)}"
            )

        return cls(
            node_id=payload["node_id"],
            network_id=payload["network_id"],
            listen_port=payload["listen_port"],
            chain_height=payload["chain_height"],
        )


def _validate_timeout(timeout: float) -> float:
    """Validate and normalize a socket handshake timeout.

    A handshake must have a finite, positive timeout. An infinite
    timeout could leave a connection blocked indefinitely, while a
    zero timeout would place the socket into non-blocking mode.

    Args:
        timeout:
            Maximum permitted duration for an individual blocking
            socket operation during the handshake.

    Returns:
        The validated timeout converted to a float.

    Raises:
        TypeError: If timeout is not an integer or float, or is bool.
        ValueError: If timeout is zero, negative, NaN, or infinite.
    """
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise TypeError("timeout must be an integer or float")

    normalized_timeout = float(timeout)

    if not math.isfinite(normalized_timeout) or normalized_timeout <= 0:
        raise ValueError("timeout must be finite and greater than zero")

    return normalized_timeout


def _validate_remote_identity(
    payload: Mapping[str, Any],
    local: NodeIdentity,
) -> NodeIdentity:
    """Parse and validate the identity advertised by a remote peer.

    The remote identity must be structurally valid, belong to the same
    network as the local node, and have a different node identifier.

    Args:
        payload:
            Identity payload extracted from a HELLO or HELLO_ACK message.

        local:
            Identity of the node performing the validation.

    Returns:
        The validated remote node identity.

    Raises:
        HandshakeError: If the remote identity is malformed.
        NetworkMismatchError: If the remote node belongs to another
            blockchain network.
        SelfConnectionError: If the remote node advertises the local
            node's identifier.
    """
    try:
        remote = NodeIdentity.from_payload(payload)
    except (TypeError, ValueError, KeyError) as exc:
        raise HandshakeError(
            f"invalid remote node identity: {exc}"
        ) from exc

    if remote.network_id != local.network_id:
        raise NetworkMismatchError(
            f"network mismatch: local network is {local.network_id!r}, "
            f"remote network is {remote.network_id!r}"
        )

    if remote.node_id == local.node_id:
        raise SelfConnectionError(
            "received a connection identifying the remote node "
            "as the local node"
        )

    return remote


def _require_message_type(
    message: Message,
    expected: MessageType,
) -> None:
    """Ensure that a received message matches the expected handshake step.

    Args:
        message:
            Decoded message received from the remote peer.

        expected:
            Message type required by the current handshake state.

    Raises:
        UnexpectedHandshakeMessageError: If the received message has
            a different message type.
    """
    if message.msg_type != expected:
        raise UnexpectedHandshakeMessageError(
            f"expected {expected.value}, "
            f"received {message.msg_type.value}"
        )


def _extract_handshake_data(
    payload: Mapping[str, Any],
    local: NodeIdentity,
) -> tuple[NodeIdentity, bytes]:
    """Extract and validate both remote identity and attempt ID from a handshake payload."""
    if not isinstance(payload, Mapping):
        raise HandshakeError("handshake payload must be a mapping")

    if "connection_attempt_id" not in payload:
        raise HandshakeError("missing connection_attempt_id in handshake payload")

    try:
        attempt_id = decode_connection_attempt_id(
            payload["connection_attempt_id"]
        )
    except (TypeError, ValueError) as exc:
        raise HandshakeError(
            f"invalid connection_attempt_id: {exc}"
        ) from exc

    identity_payload = {
        key: payload[key] for key in payload if key != "connection_attempt_id"
    }
    remote = _validate_remote_identity(identity_payload, local)
    return remote, attempt_id


def perform_outbound_handshake(
    sock: Any,
    local: NodeIdentity,
    *,
    timeout: float = DEFAULT_HANDSHAKE_TIMEOUT,
    connection_attempt_id: bytes | None = None,
) -> HandshakeResult:
    """Perform the initiating side of the SACRYPT peer handshake.

    The initiating node generates (or uses the supplied) 128-bit
    connection_attempt_id, sends HELLO, and waits for HELLO_ACK. It
    verifies that the responder echoes the exact same attempt ID and
    presents a compatible remote identity.

    The socket's original timeout is restored before this function
    returns or raises an exception.

    Args:
        sock:
            Connected, blocking socket used to communicate with the
            remote node.
        local:
            Identity of the node initiating the connection.
        timeout:
            Maximum duration, in seconds, for each blocking socket
            operation during the handshake.
        connection_attempt_id:
            Optional explicit 16-byte connection-attempt ID. When None,
            a fresh cryptographically random ID is generated.

    Returns:
        HandshakeResult containing the validated remote NodeIdentity and
        the 16-byte connection_attempt_id for this physical connection.
    """
    if not isinstance(local, NodeIdentity):
        raise TypeError("local must be a NodeIdentity")

    normalized_timeout = _validate_timeout(timeout)
    attempt_id = (
        generate_connection_attempt_id()
        if connection_attempt_id is None
        else validate_connection_attempt_id(connection_attempt_id)
    )
    previous_timeout = sock.gettimeout()

    try:
        sock.settimeout(normalized_timeout)

        hello_payload = local.to_hello_payload()
        hello_payload["connection_attempt_id"] = encode_connection_attempt_id(
            attempt_id
        )
        hello = Message(
            msg_type=MessageType.HELLO,
            payload=hello_payload,
        )
        send_message(sock, hello)

        response = recv_message(sock)

        if response is None:
            raise HandshakeError(
                "connection closed before HELLO_ACK was received"
            )

        _require_message_type(response, MessageType.HELLO_ACK)

        remote, echoed_attempt_id = _extract_handshake_data(
            response.payload, local
        )

        if echoed_attempt_id != attempt_id:
            raise AttemptIdMismatchError(
                "HELLO_ACK echoed a different connection_attempt_id"
            )

        return HandshakeResult(
            remote_identity=remote,
            connection_attempt_id=attempt_id,
        )

    finally:
        sock.settimeout(previous_timeout)


def perform_inbound_handshake(
    sock: Any,
    local: NodeIdentity,
    *,
    timeout: float = DEFAULT_HANDSHAKE_TIMEOUT,
) -> HandshakeResult:
    """Perform the receiving side of the SACRYPT peer handshake.

    The receiving node waits for HELLO, validates the advertised remote
    identity and connection_attempt_id, and sends HELLO_ACK echoing the
    exact same connection_attempt_id only after all checks succeed.

    The socket's original timeout is restored before this function
    returns or raises an exception.

    Args:
        sock:
            Accepted TCP connection socket.
        local:
            Identity of the node accepting the connection.
        timeout:
            Maximum duration, in seconds, for each blocking socket
            operation during the handshake.

    Returns:
        HandshakeResult containing the validated remote NodeIdentity and
        the 16-byte connection_attempt_id received from the initiator.
    """
    if not isinstance(local, NodeIdentity):
        raise TypeError("local must be a NodeIdentity")

    normalized_timeout = _validate_timeout(timeout)
    previous_timeout = sock.gettimeout()

    try:
        sock.settimeout(normalized_timeout)

        request = recv_message(sock)

        if request is None:
            raise HandshakeError(
                "connection closed before HELLO was received"
            )

        _require_message_type(request, MessageType.HELLO)

        remote, attempt_id = _extract_handshake_data(request.payload, local)

        ack_payload = local.to_hello_payload()
        ack_payload["connection_attempt_id"] = encode_connection_attempt_id(
            attempt_id
        )
        acknowledgement = Message(
            msg_type=MessageType.HELLO_ACK,
            payload=ack_payload,
        )
        send_message(sock, acknowledgement)

        return HandshakeResult(
            remote_identity=remote,
            connection_attempt_id=attempt_id,
        )

    finally:
        sock.settimeout(previous_timeout)
