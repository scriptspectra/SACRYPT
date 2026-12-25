
"""
TCP message framing for SACRYPT.

TCP provides a continuous byte stream rather than preserving application
message boundaries. This module defines a framing format that allows SACRYPT
nodes to identify individual messages.

Wire format:
    [4-byte unsigned big-endian payload length][payload bytes]

Responsibilities:
    - Read exactly the requested number of bytes.
    - Encode and decode message-length prefixes.
    - Enforce maximum message sizes.
    - Detect incomplete frames and clean disconnections.
    - Prevent concurrent writers from interleaving frames when they share
      a write lock.

This module handles transport-level bytes only. JSON serialization,
blockchain validation, peer discovery and consensus belong to other modules.
"""

from __future__ import annotations

import socket
import struct
import threading
from typing import Final


HEADER_FORMAT: Final[str] = "!I"
HEADER_SIZE: Final[int] = struct.calcsize(HEADER_FORMAT)

DEFAULT_MAX_MESSAGE_SIZE: Final[int] = 1 * 1024 * 1024  # 1 MiB


class FramingError(Exception):
    """Base exception for SACRYPT message-framing errors."""


class PeerDisconnectedError(FramingError):
    """Raised when a peer disconnects before sending any expected data."""


class IncompleteReadError(FramingError):
    """Raised when a peer disconnects after sending only part of a frame."""


class MessageTooLargeError(FramingError):
    """Raised when a message exceeds the configured size limit."""


def _validate_max_message_size(max_message_size: int) -> None:
    """
    Validate the configured maximum payload size.

    The framing header is an unsigned 32-bit integer, so the maximum
    representable payload length is 2^32 - 1.
    """

    if isinstance(max_message_size, bool) or not isinstance(
        max_message_size, int
    ):
        raise TypeError("max_message_size must be an integer")

    if not 0 < max_message_size <= 0xFFFFFFFF:
        raise ValueError(
            "max_message_size must be between 1 and 2^32 - 1"
        )


def _validate_payload(payload: bytes) -> None:
    """Ensure outgoing message payloads are represented as bytes."""

    if not isinstance(payload, bytes):
        raise TypeError("payload must be bytes")


def recv_exactly(
    sock: socket.socket,
    num_bytes: int,
    *,
    allow_clean_eof: bool = False,
) -> bytes | None:
    """
    Receive exactly the requested number of bytes from a TCP socket.

    TCP does not guarantee that one recv() call returns all requested bytes.
    This function repeatedly reads the remaining number of bytes until the
    requested amount has been collected.

    Args:
        sock: Connected socket from which bytes are received.
        num_bytes: Exact number of bytes to receive.
        allow_clean_eof: If True, return None when the peer disconnects
            before sending any bytes. This is useful when waiting for a
            new frame header.

    Returns:
        The requested bytes, or None when clean EOF is explicitly allowed.

    Raises:
        TypeError: If num_bytes is not an integer.
        ValueError: If num_bytes is negative.
        PeerDisconnectedError: If EOF occurs before any bytes are received
            and clean EOF is not allowed.
        IncompleteReadError: If EOF occurs after a partial read.
        socket.timeout: If the socket timeout expires.
        OSError: If an underlying socket operation fails.
    """

    if isinstance(num_bytes, bool) or not isinstance(num_bytes, int):
        raise TypeError("num_bytes must be an integer")

    if num_bytes < 0:
        raise ValueError("num_bytes cannot be negative")

    if num_bytes == 0:
        return b""

    buffer = bytearray()

    while len(buffer) < num_bytes:
        remaining = num_bytes - len(buffer)

        # Request only the bytes still needed. This prevents this operation
        # from consuming bytes belonging to the next frame.
        chunk = sock.recv(remaining)

        if not chunk:
            if not buffer and allow_clean_eof:
                return None

            if not buffer:
                raise PeerDisconnectedError(
                    "Peer disconnected before sending data"
                )

            raise IncompleteReadError(
                f"Expected {num_bytes} bytes, "
                f"but received only {len(buffer)}"
            )

        buffer.extend(chunk)

    return bytes(buffer)


def recv_frame(
    sock: socket.socket,
    *,
    max_message_size: int = DEFAULT_MAX_MESSAGE_SIZE,
) -> bytes | None:
    """
    Receive one complete SACRYPT frame.

    A frame consists of a four-byte unsigned big-endian length prefix
    followed by the specified number of payload bytes.

    The payload size is checked before its contents are read, preventing
    an untrusted peer from declaring an arbitrarily large message.

    Args:
        sock: Connected socket from which the frame is received.
        max_message_size: Maximum permitted payload size in bytes.

    Returns:
        Complete payload bytes, or None if the peer cleanly disconnects
        before starting another frame.

    Raises:
        TypeError: If max_message_size is not an integer.
        ValueError: If max_message_size is outside the permitted range.
        FramingError: If the frame contains an invalid zero-length payload.
        IncompleteReadError: If the header or payload is truncated.
        MessageTooLargeError: If the declared payload exceeds the limit.
        socket.timeout: If the socket timeout expires.
        OSError: If an underlying socket operation fails.
    """

    _validate_max_message_size(max_message_size)

    # Clean EOF is acceptable only before a new frame header begins.
    header = recv_exactly(
        sock,
        HEADER_SIZE,
        allow_clean_eof=True,
    )

    if header is None:
        return None

    (payload_size,) = struct.unpack(HEADER_FORMAT, header)

    if payload_size == 0:
        raise FramingError("Empty frames are not permitted")

    # Reject oversized frames before reading their payload.
    if payload_size > max_message_size:
        raise MessageTooLargeError(
            f"Incoming message size {payload_size} exceeds "
            f"maximum allowed size {max_message_size}"
        )

    # EOF during payload reception indicates an incomplete frame.

    # Once the header has been received, any EOF before the complete
    # payload arrives means the frame has been truncated.
    try:
        payload = recv_exactly(sock, payload_size)
    except PeerDisconnectedError as exc:
        raise IncompleteReadError(
            f"Peer disconnected before sending the declared "
            f"payload of {payload_size} bytes"
        ) from exc

    return payload

def send_frame(
    sock: socket.socket,
    payload: bytes,
    *,
    max_message_size: int = DEFAULT_MAX_MESSAGE_SIZE,
    write_lock: threading.Lock | None = None,
) -> None:
    """
    Send one complete SACRYPT frame over a TCP connection.

    The payload length is encoded as an unsigned 32-bit big-endian integer.
    sendall() ensures that the complete frame is handed to the socket layer
    or an exception is raised.

    When multiple threads write to the same socket, they must share the
    same write_lock. This prevents their frame bytes from interleaving.

    Args:
        sock: Connected socket used to transmit the frame.
        payload: Serialized message payload.
        max_message_size: Maximum permitted payload size in bytes.
        write_lock: Optional lock shared by all writers using this socket.

    Raises:
        TypeError: If payload or max_message_size has an invalid type.
        ValueError: If max_message_size is outside the permitted range.
        FramingError: If the payload is empty.
        MessageTooLargeError: If the payload exceeds the configured limit.
        socket.timeout: If the socket timeout expires.
        OSError: If an underlying socket operation fails.
    """

    _validate_max_message_size(max_message_size)
    _validate_payload(payload)

    payload_size = len(payload)

    if payload_size == 0:
        raise FramingError("Empty frames are not permitted")

    if payload_size > max_message_size:
        raise MessageTooLargeError(
            f"Outgoing message size {payload_size} exceeds "
            f"maximum allowed size {max_message_size}"
        )

    header = struct.pack(HEADER_FORMAT, payload_size)
    frame = header + payload

    if write_lock is None:
        sock.sendall(frame)
        return

    with write_lock:
        sock.sendall(frame)
