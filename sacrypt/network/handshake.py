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
from dataclasses import dataclass
from collections.abc import Mapping
from typing import Any

from sacrypt.network.protocol import (
    Message,
    MessageType,
    ProtocolError,
    recv_message,
    send_message,
)


DEFAULT_HANDSHAKE_TIMEOUT = 5.0

_IDENTITY_FIELDS = {
    "node_id",
    "network_id",
    "listen_port",
    "chain_height",
}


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


def perform_outbound_handshake(
    sock: Any,
    local: NodeIdentity,
    *,
    timeout: float = DEFAULT_HANDSHAKE_TIMEOUT,
) -> NodeIdentity:
    """Perform the initiating side of the SACRYPT peer handshake.

    This function is called by a node after it has established a TCP
    connection to another node.

    The initiating node sends HELLO and waits for HELLO_ACK. It only
    considers the remote identity acceptable after validating the
    acknowledgement.

    The socket's original timeout is restored before this function
    returns or raises an exception. This is important because the
    socket may be reused by a peer connection manager after handshaking.

    Args:
        sock:
            Connected, blocking socket used to communicate with the
            remote node.

        local:
            Identity of the node initiating the connection.

        timeout:
            Maximum duration, in seconds, for each blocking socket
            operation during the handshake.

    Returns:
        The validated identity advertised by the remote node.

    Raises:
        TypeError: If local is not a NodeIdentity or timeout has an
            unsupported type.
        ValueError: If timeout is not finite and positive.
        HandshakeError: If the connection closes, the remote identity
            is invalid, or the handshake cannot be completed.
        UnexpectedHandshakeMessageError: If the remote node responds
            with a message other than HELLO_ACK.
        NetworkMismatchError: If the remote node belongs to another
            network.
        SelfConnectionError: If the remote node identifies itself as
            the local node.
        TimeoutError: If a socket operation exceeds the configured
            timeout.
        OSError: If a socket operation fails.
    """
    if not isinstance(local, NodeIdentity):
        raise TypeError("local must be a NodeIdentity")

    normalized_timeout = _validate_timeout(timeout)
    previous_timeout = sock.gettimeout()

    try:
        sock.settimeout(normalized_timeout)

        hello = Message(
            msg_type=MessageType.HELLO,
            payload=local.to_hello_payload(),
        )
        send_message(sock, hello)

        response = recv_message(sock)

        if response is None:
            raise HandshakeError(
                "connection closed before HELLO_ACK was received"
            )

        _require_message_type(response, MessageType.HELLO_ACK)

        return _validate_remote_identity(response.payload, local)

    finally:
        sock.settimeout(previous_timeout)


def perform_inbound_handshake(
    sock: Any,
    local: NodeIdentity,
    *,
    timeout: float = DEFAULT_HANDSHAKE_TIMEOUT,
) -> NodeIdentity:
    """Perform the receiving side of the SACRYPT peer handshake.

    This function is called by a node after accepting an incoming TCP
    connection from another node.

    The receiving node waits for HELLO, validates the advertised remote
    identity, and sends HELLO_ACK only after successful validation.

    In particular, a node must not acknowledge a peer that belongs to
    another network or identifies itself as the local node.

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
        The validated identity advertised by the connecting node.

    Raises:
        TypeError: If local is not a NodeIdentity or timeout has an
            unsupported type.
        ValueError: If timeout is not finite and positive.
        HandshakeError: If the connection closes or the remote identity
            is invalid.
        UnexpectedHandshakeMessageError: If the remote node sends a
            message other than HELLO.
        NetworkMismatchError: If the remote node belongs to another
            network.
        SelfConnectionError: If the remote node identifies itself as
            the local node.
        TimeoutError: If a socket operation exceeds the configured
            timeout.
        OSError: If a socket operation fails.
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

        remote = _validate_remote_identity(request.payload, local)

        acknowledgement = Message(
            msg_type=MessageType.HELLO_ACK,
            payload=local.to_hello_payload(),
        )
        send_message(sock, acknowledgement)

        return remote

    finally:
        sock.settimeout(previous_timeout)
