
"""Persistent TCP peer connection management for the SACRYPT network.

This module provides the PeerConnection abstraction, which represents
one established connection between two SACRYPT nodes.

The lower networking layers have deliberately separate responsibilities:

    framing.py:
        Converts a byte stream into complete framed messages.

    protocol.py:
        Encodes, decodes, and validates application-level messages.

    handshake.py:
        Exchanges node identities and checks initial network compatibility.

    connection.py:
        Owns the established socket, coordinates concurrent reads and
        writes, tracks connection state, and manages shutdown.

A PeerConnection is created only after a successful handshake. It then
provides a persistent communication channel that higher-level systems
such as PeerManager can use without manipulating raw sockets directly.

Concurrency guarantees:

    - Multiple threads may send messages through one connection.
    - Writes are serialized so complete frames cannot interleave.
    - Reads are serialized so multiple consumers cannot split or steal
      bytes belonging to the same protocol message.
    - State transitions are protected by a dedicated state lock.
    - Shutdown is idempotent and can interrupt a thread blocked in recv().
    - No state lock is held while waiting for network I/O.

Time tracking uses time.monotonic() rather than wall-clock time. This
prevents clock corrections from invalidating elapsed-time measurements.

This implementation does not provide peer discovery, automatic
reconnection, message dispatch, heartbeat scheduling, or cryptographic
peer authentication. Those responsibilities belong to other layers.
"""

import math
import socket
import threading
import time

from enum import Enum
from typing import Self

from sacrypt.network.handshake import (
    NodeIdentity,
    generate_connection_attempt_id,
    perform_inbound_handshake,
    perform_outbound_handshake,
    validate_connection_attempt_id,
)
from sacrypt.network.protocol import (
    Message,
    recv_message,
    send_message,
)


DEFAULT_CONNECT_TIMEOUT = 5.0
DEFAULT_HANDSHAKE_TIMEOUT = 5.0
DEFAULT_READ_TIMEOUT = 30.0


class ConnectionDirection(str, Enum):
    """Describes which side initiated the TCP connection.

    OUTBOUND:
        This node initiated the TCP connection using connect().

    INBOUND:
        This node accepted an incoming TCP connection using accept().

    Direction is useful for peer-management policies, connection
    limits, diagnostics, and deciding which side should retain a
    connection when duplicate connections exist.
    """

    INBOUND = "inbound"
    OUTBOUND = "outbound"


class ConnectionState(str, Enum):
    """Represents the lifecycle state of a PeerConnection.

    CONNECTED:
        TCP connection and application-level handshake succeeded.
        The connection is available for message exchange.

    CLOSED:
        The connection has been shut down and cannot be reused.

    This initial implementation does not expose CONNECTING because
    connection establishment and handshaking happen inside the
    connect() and accept() factory methods. An object is returned
    only after establishment succeeds.
    """

    CONNECTED = "connected"
    CLOSED = "closed"


class PeerConnectionError(Exception):
    """Base exception for failures in persistent peer connections.

    Higher-level networking components can catch this exception to
    handle connection-specific failures without accidentally catching
    unrelated built-in exceptions such as Python's ConnectionError.
    """


class ConnectionClosedError(PeerConnectionError):
    """Raised when an operation requires an established connection.

    This exception is raised when send() or another state-dependent
    operation is attempted after the connection has entered CLOSED.
    """


def _validate_positive_timeout(
    value: float | None,
    *,
    field_name: str,
    allow_none: bool = False,
) -> float | None:
    """Validate a timeout value used by the connection layer.

    A finite positive timeout is required for bounded blocking
    operations. None is permitted only when the caller explicitly
    allows an indefinitely blocking socket operation.

    Boolean values are rejected even though bool is a subclass of int
    in Python. Accepting True as a timeout would silently interpret it
    as one second.

    Args:
        value:
            Timeout value in seconds, or None when allowed.

        field_name:
            Name of the argument being validated. It is included in
            exception messages to make configuration errors easier
            to diagnose.

        allow_none:
            Whether None represents an intentionally blocking socket.

    Returns:
        The validated timeout as a float, or None when allowed.

    Raises:
        TypeError:
            If the value has an unsupported type or None is not allowed.

        ValueError:
            If the timeout is zero, negative, NaN, or infinite.
    """
    if value is None:
        if allow_none:
            return None

        raise TypeError(f"{field_name} cannot be None")

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{field_name} must be an integer or float")

    normalized = float(value)

    if not math.isfinite(normalized) or normalized <= 0:
        raise ValueError(
            f"{field_name} must be finite and greater than zero"
        )

    return normalized


class PeerConnection:
    """Own one established, persistent TCP connection to a remote node.

    PeerConnection is the boundary between raw socket operations and
    the higher-level SACRYPT peer-management system.

    Instances are created through connect() or accept(). These
    factories establish the TCP connection, complete the application
    handshake, configure the socket's normal read timeout, and only
    then return a usable PeerConnection.

    Each instance exclusively owns its socket. Higher-level components
    should use send(), recv(), and close() rather than accessing the
    underlying socket directly.

    Concurrency model:

        _state_lock:
            Protects connection state and last_seen.

        _write_lock:
            Serializes complete message writes.

        _read_lock:
            Serializes complete message reads.

        _close_lock:
            Ensures that concurrent close() calls do not race while
            shutting down and closing the underlying socket.

    The state lock is never held while performing blocking network I/O.
    This is essential because close() must remain able to change the
    state and interrupt a blocked receive operation.

    Attributes:
        remote_identity:
            Validated identity advertised by the remote node during
            the handshake.

        remote_address:
            Network address of the remote TCP endpoint.

        direction:
            Indicates whether this node initiated or accepted the
            connection.

        connected_at:
            Monotonic timestamp recorded when the PeerConnection
            object was successfully created.

    Note:
        remote_identity represents an identity that passed the current
        handshake checks. It is not cryptographic proof of ownership
        of the advertised node_id.
    """

    def __init__(
        self,
        sock: socket.socket,
        remote_identity: NodeIdentity,
        remote_address: tuple[str, int],
        direction: ConnectionDirection,
        *,
        connection_attempt_id: bytes | None = None,
    ) -> None:
        """Initialize an already-established peer connection.

        Normal application code should prefer connect() or accept().
        Those factories guarantee that the socket has completed the
        appropriate handshake before constructing this object.

        Args:
            sock:
                Connected socket exclusively owned by this instance.

            remote_identity:
                Validated identity returned by the handshake.

            remote_address:
                Remote endpoint address represented as (host, port).

            direction:
                Direction in which the TCP connection was established.

        Raises:
            TypeError:
                If the supplied socket, identity, address, or direction
                has an incompatible type.

            ValueError:
                If the remote address does not contain a valid host
                and TCP port.
        """
        if not isinstance(sock, socket.socket):
            raise TypeError("sock must be a socket.socket instance")

        if not isinstance(remote_identity, NodeIdentity):
            raise TypeError("remote_identity must be a NodeIdentity")

        if not isinstance(direction, ConnectionDirection):
            raise TypeError(
                "direction must be a ConnectionDirection"
            )

        if (
            not isinstance(remote_address, tuple)
            or len(remote_address) != 2
        ):
            raise ValueError(
                "remote_address must be a (host, port) tuple"
            )

        host, port = remote_address

        if not isinstance(host, str) or not host:
            raise ValueError("remote address host must be a non-empty string")

        if isinstance(port, bool) or not isinstance(port, int):
            raise TypeError("remote address port must be an integer")

        if not 1 <= port <= 65535:
            raise ValueError(
                "remote address port must be between 1 and 65535"
            )

        validated_attempt_id = (
            generate_connection_attempt_id()
            if connection_attempt_id is None
            else validate_connection_attempt_id(connection_attempt_id)
        )

        self.remote_identity = remote_identity
        self.remote_address = (host, port)
        self.direction = direction
        self.connection_attempt_id = validated_attempt_id

        self.connected_at = time.monotonic()
        self._last_seen = self.connected_at

        self._sock = sock
        self._state = ConnectionState.CONNECTED

        self._state_lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._read_lock = threading.Lock()
        self._close_lock = threading.Lock()

    @classmethod
    def connect(
        cls,
        host: str,
        port: int,
        local: NodeIdentity,
        *,
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
        handshake_timeout: float = DEFAULT_HANDSHAKE_TIMEOUT,
        read_timeout: float | None = DEFAULT_READ_TIMEOUT,
        connection_attempt_id: bytes | None = None,
    ) -> Self:
        """Establish an outbound TCP connection and complete its handshake.

        This factory is used when the local node initiates a connection
        to a remote peer.

        The operation has three distinct stages:

            1. Establish a TCP connection to the remote endpoint.
            2. Perform the outbound HELLO / HELLO_ACK handshake.
            3. Configure the socket for normal peer communication.

        A PeerConnection is returned only after all three stages succeed.

        If handshaking or socket configuration fails after TCP
        establishment, the newly created socket is closed before the
        original exception is propagated. This prevents failed
        connections from leaking file descriptors.

        Args:
            host:
                Hostname or IP address of the remote node.

            port:
                TCP listening port of the remote node.

            local:
                Identity of the local SACRYPT node.

            connect_timeout:
                Maximum duration allowed for TCP connection establishment.

            handshake_timeout:
                Timeout used by the application-level handshake.

            read_timeout:
                Timeout used by subsequent blocking receive operations.
                None configures an indefinitely blocking receive.

        Returns:
            A connected PeerConnection whose remote_identity contains
            the validated identity advertised by the remote node.

        Raises:
            TypeError:
                If host, port, or timeout arguments have invalid types.

            ValueError:
                If the port or timeout values are outside their
                permitted ranges.

            OSError:
                If TCP connection establishment or socket configuration
                fails.

            HandshakeError:
                If the remote peer fails the outbound handshake.

            PeerConnectionError:
                If connection-specific establishment fails.
        """
        if not isinstance(host, str) or not host.strip():
            raise ValueError("host must be a non-empty string")

        if isinstance(port, bool) or not isinstance(port, int):
            raise TypeError("port must be an integer")

        if not 1 <= port <= 65535:
            raise ValueError("port must be between 1 and 65535")

        if not isinstance(local, NodeIdentity):
            raise TypeError("local must be a NodeIdentity")

        normalized_connect_timeout = _validate_positive_timeout(
            connect_timeout,
            field_name="connect_timeout",
        )

        normalized_read_timeout = _validate_positive_timeout(
            read_timeout,
            field_name="read_timeout",
            allow_none=True,
        )

        # handshake_timeout is validated by perform_outbound_handshake().
        sock = socket.create_connection(
            (host, port),
            timeout=normalized_connect_timeout,
        )

        try:
            handshake_result = perform_outbound_handshake(
                sock,
                local,
                timeout=handshake_timeout,
                connection_attempt_id=connection_attempt_id,
            )

            sock.settimeout(normalized_read_timeout)

            remote_address = sock.getpeername()
            remote_host = remote_address[0]
            remote_port = remote_address[1]

            return cls(
                sock=sock,
                remote_identity=handshake_result.remote_identity,
                remote_address=(remote_host, remote_port),
                direction=ConnectionDirection.OUTBOUND,
                connection_attempt_id=handshake_result.connection_attempt_id,
            )

        except BaseException:
            # The socket belongs to this factory until construction
            # succeeds. Any failure must release that resource.
            sock.close()
            raise

    @classmethod
    def accept(
        cls,
        sock: socket.socket,
        remote_address: tuple[str, int],
        local: NodeIdentity,
        *,
        handshake_timeout: float = DEFAULT_HANDSHAKE_TIMEOUT,
        read_timeout: float | None = DEFAULT_READ_TIMEOUT,
    ) -> Self:
        """Complete an inbound handshake on an already-accepted socket.

        This factory is called by the server side after a listening
        socket's accept() method returns a new TCP connection.

        The supplied socket is considered owned by this factory. If
        the handshake or subsequent configuration fails, the socket
        is closed before the exception is propagated.

        Args:
            sock:
                Socket returned by the listening socket's accept()
                operation.

            remote_address:
                Address returned alongside the accepted socket.

            local:
                Identity of the node accepting the connection.

            handshake_timeout:
                Maximum duration for each blocking handshake operation.

            read_timeout:
                Timeout for subsequent blocking receive operations.
                None means receive operations may block indefinitely.

        Returns:
            A connected inbound PeerConnection.

        Raises:
            TypeError:
                If the socket or local identity has an invalid type.

            ValueError:
                If timeout values or the remote address are invalid.

            OSError:
                If socket configuration or communication fails.

            HandshakeError:
                If the remote peer fails the inbound handshake.
        """
        if not isinstance(sock, socket.socket):
            raise TypeError("sock must be a socket.socket instance")


        if not isinstance(sock, socket.socket):
            raise TypeError("sock must be a socket.socket instance")

        try:
            if not isinstance(local, NodeIdentity):
                raise TypeError("local must be a NodeIdentity")

            normalized_read_timeout = _validate_positive_timeout(
                read_timeout,
                field_name="read_timeout",
                allow_none=True,
            )

            handshake_result = perform_inbound_handshake(
                sock,
                local,
                timeout=handshake_timeout,
            )

            sock.settimeout(normalized_read_timeout)

            return cls(
                sock=sock,
                remote_identity=handshake_result.remote_identity,
                remote_address=remote_address,
                direction=ConnectionDirection.INBOUND,
                connection_attempt_id=handshake_result.connection_attempt_id,
            )

        except BaseException:
            # An accepted socket must not remain open if it cannot
            # become a valid PeerConnection.
            sock.close()
            raise

    @property
    def state(self) -> ConnectionState:
        """Return the current connection state in a thread-safe manner.

        Returns:
            CONNECTED while the connection is available, or CLOSED
            after shutdown has begun.
        """
        with self._state_lock:
            return self._state

    @property
    def last_seen(self) -> float:
        """Return the monotonic timestamp of the most recently received message.

        The timestamp is updated only after recv_message() successfully
        decodes a complete protocol message.

        Returns:
            A time.monotonic() timestamp suitable for measuring elapsed
            time since the last received message.
        """
        with self._state_lock:
            return self._last_seen

    def _ensure_connected(self) -> None:
        """Raise an exception unless the connection is currently usable.

        This check must be performed while holding _state_lock so that
        state inspection and the corresponding decision are consistent.

        Raises:
            ConnectionClosedError:
                If the connection has already entered CLOSED.
        """
        if self._state is not ConnectionState.CONNECTED:
            raise ConnectionClosedError(
                "peer connection is closed"
            )

    def send(self, message: Message) -> None:
        """Send one complete application-level message to the remote peer.

        Multiple threads may call send() concurrently. The dedicated
        write lock serializes complete framed messages so that bytes
        belonging to separate messages cannot interleave.

        The state lock is held only for a short state check. It is not
        held while send_message() performs potentially blocking socket
        operations.

        Args:
            message:
                Validated protocol Message to transmit.

        Raises:
            TypeError:
                If message is not a protocol Message.

            ConnectionClosedError:
                If the connection is already closed.

            OSError:
                If the underlying socket fails during transmission.
                The connection is closed before the exception escapes.
        """
        if not isinstance(message, Message):
            raise TypeError("message must be a Message")

        try:
            with self._write_lock:
                with self._state_lock:
                    self._ensure_connected()

                send_message(
                    self._sock,
                    message,
                    write_lock=None,
                )

        except OSError:
            self.close()
            raise

    def recv(self) -> Message | None:
        """Receive one complete message from the remote peer.

        Only one thread may read from the socket at a time. Without
        this restriction, concurrent receive operations could consume
        different portions of the same TCP frame.

        A successful receive updates last_seen using time.monotonic().

        Clean EOF is represented by None. When EOF is detected, the
        connection transitions to CLOSED.

        If the local node closes the connection while this method is
        blocked in a receive operation, socket shutdown interrupts the
        operation. That locally initiated shutdown is also represented
        by None.

        Framing, decoding, and protocol validation errors close the
        connection and are propagated to the caller.

        Returns:
            A decoded Message when one is received, or None when the
            connection is closed or reaches clean EOF.

        Raises:
            ConnectionClosedError:
                If recv() is called after the connection is closed.

            OSError:
                If an unexpected socket failure occurs while the
                connection is still active.

            Exception:
                Any framing or protocol decoding exception raised by
                recv_message(). The connection is closed first.
        """
        with self._read_lock:
            with self._state_lock:
                self._ensure_connected()

            try:
                message = recv_message(self._sock)

            except socket.timeout:
                if self.state is ConnectionState.CLOSED:
                    return None

                raise

            except OSError:
                # close() may have been called by another thread while
                # this thread was blocked inside the socket receive.
                if self.state is ConnectionState.CLOSED:
                    return None

                self.close()
                raise

            except Exception:
                # A malformed frame or protocol message makes this
                # connection unusable. Do not continue reading from
                # a stream whose message boundaries or protocol state
                # may no longer be trustworthy.
                self.close()
                raise

            if message is None:
                self.close()
                return None

            with self._state_lock:
                if self._state is ConnectionState.CONNECTED:
                    self._last_seen = time.monotonic()

            return message

    def close(self) -> None:
        """Shut down and release the underlying socket exactly once.

        Shutdown is idempotent: multiple callers can invoke close()
        without causing repeated state transitions or socket errors.

        The state is changed to CLOSED before socket shutdown begins.
        This ensures that new send() and recv() operations cannot start
        after shutdown has been initiated.

        socket.shutdown(SHUT_RDWR) is attempted before socket.close().
        Shutdown interrupts blocking operations on the socket, allowing
        another thread waiting inside recv() to wake up.

        The close lock serializes concurrent close() calls. The state
        lock is released before socket shutdown so that a blocked network
        operation never prevents other threads from inspecting state.

        Repeated calls after the first completed shutdown are harmless.
        """
        with self._close_lock:
            with self._state_lock:
                if self._state is ConnectionState.CLOSED:
                    return

                self._state = ConnectionState.CLOSED

            try:
                self._sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                # The remote endpoint may already have closed the
                # connection, or the socket may already be unusable.
                pass
            finally:
                self._sock.close()

    def __enter__(self) -> Self:
        """Return this connection for use in a with statement.

        Returns:
            This PeerConnection instance.

        Raises:
            ConnectionClosedError:
                If the connection has already been closed.
        """
        with self._state_lock:
            self._ensure_connected()

        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: object,
    ) -> None:
        """Close the connection when leaving a with statement.

        The connection is closed whether the managed block completes
        normally or raises an exception. Exceptions from the managed
        block are not suppressed.
        """
        self.close()