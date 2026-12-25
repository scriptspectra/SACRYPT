
"""
Tests for SACRYPT TCP message framing.

The test suite covers:
    - Exact reads under fragmented TCP delivery.
    - Frame boundaries and back-to-back messages.
    - Clean disconnections and truncated frames.
    - Message-size validation.
    - Socket timeout propagation.
    - Real TCP communication.
    - Concurrent frame transmission.

Fake sockets are used for deterministic unit tests. Real localhost TCP
connections are used for integration tests.
"""

import socket
import struct
import threading

import pytest

from sacrypt.network.framing import (
    DEFAULT_MAX_MESSAGE_SIZE,
    HEADER_FORMAT,
    HEADER_SIZE,
    FramingError,
    IncompleteReadError,
    MessageTooLargeError,
    PeerDisconnectedError,
    recv_exactly,
    recv_frame,
    send_frame,
)


class FakeSocket:
    """A deterministic socket substitute for testing fragmented reads."""

    def __init__(self, chunks):
        self.chunks = list(chunks)
        self.recv_calls = []

    def recv(self, num_bytes):
        self.recv_calls.append(num_bytes)

        if not self.chunks:
            return b""

        chunk = self.chunks.pop(0)

        if len(chunk) > num_bytes:
            self.chunks.insert(0, chunk[num_bytes:])
            return chunk[:num_bytes]

        return chunk


def encode_frame(payload: bytes) -> bytes:
    """Build a valid SACRYPT frame for test input."""

    return struct.pack(HEADER_FORMAT, len(payload)) + payload


# recv_exactly unit tests

def test_recv_exactly_reassembles_fragmented_data():
    fake_socket = FakeSocket([
        b"AB",
        b"C",
        b"DEF",
        b"GH",
    ])

    result = recv_exactly(fake_socket, 8)

    assert result == b"ABCDEFGH"
    assert fake_socket.recv_calls == [8, 6, 5, 2]


def test_recv_exactly_handles_single_complete_chunk():
    fake_socket = FakeSocket([b"HELLO"])

    result = recv_exactly(fake_socket, 5)

    assert result == b"HELLO"


def test_recv_exactly_zero_bytes_returns_empty_bytes():
    fake_socket = FakeSocket([])

    result = recv_exactly(fake_socket, 0)

    assert result == b""
    assert fake_socket.recv_calls == []


def test_recv_exactly_rejects_negative_byte_count():
    fake_socket = FakeSocket([])

    with pytest.raises(ValueError):
        recv_exactly(fake_socket, -1)


def test_recv_exactly_rejects_boolean_byte_count():
    fake_socket = FakeSocket([])

    with pytest.raises(TypeError):
        recv_exactly(fake_socket, True)


def test_recv_exactly_detects_clean_disconnection():
    fake_socket = FakeSocket([b""])

    with pytest.raises(PeerDisconnectedError):
        recv_exactly(fake_socket, 5)


def test_recv_exactly_detects_incomplete_read():
    fake_socket = FakeSocket([
        b"AB",
        b"CD",
        b"",
    ])

    with pytest.raises(IncompleteReadError):
        recv_exactly(fake_socket, 5)


def test_recv_exactly_allows_clean_eof_when_requested():
    fake_socket = FakeSocket([b""])

    result = recv_exactly(
        fake_socket,
        HEADER_SIZE,
        allow_clean_eof=True,
    )

    assert result is None


def test_recv_exactly_propagates_socket_timeout():
    class TimeoutSocket:
        def recv(self, num_bytes):
            raise socket.timeout("Simulated timeout")

    with pytest.raises(socket.timeout):
        recv_exactly(TimeoutSocket(), 5)


# recv_frame unit tests

def test_recv_frame_reads_complete_frame():
    fake_socket = FakeSocket([
        encode_frame(b"HELLO")
    ])

    assert recv_frame(fake_socket) == b"HELLO"


def test_recv_frame_handles_fragmented_header_and_payload():
    frame = encode_frame(b"HELLO WORLD")

    fake_socket = FakeSocket([
        frame[:1],
        frame[1:3],
        frame[3:6],
        frame[6:],
    ])

    assert recv_frame(fake_socket) == b"HELLO WORLD"


def test_recv_frame_reads_back_to_back_frames_without_overreading():
    combined_stream = (
        encode_frame(b"FIRST")
        + encode_frame(b"SECOND")
    )

    fake_socket = FakeSocket([combined_stream])

    assert recv_frame(fake_socket) == b"FIRST"
    assert recv_frame(fake_socket) == b"SECOND"


def test_recv_frame_returns_none_on_clean_eof():
    fake_socket = FakeSocket([b""])

    assert recv_frame(fake_socket) is None


def test_recv_frame_detects_truncated_header():
    fake_socket = FakeSocket([
        b"\x00\x00",
        b"",
    ])

    with pytest.raises(IncompleteReadError):
        recv_frame(fake_socket)


def test_recv_frame_detects_disconnect_immediately_after_header():
    header = struct.pack(HEADER_FORMAT, 10)

    fake_socket = FakeSocket([
        header,
        b"",
    ])

    with pytest.raises(IncompleteReadError):
        recv_frame(fake_socket)


def test_recv_frame_detects_truncated_payload():
    header = struct.pack(HEADER_FORMAT, 10)

    fake_socket = FakeSocket([
        header,
        b"HELLO",
        b"",
    ])

    with pytest.raises(IncompleteReadError):
        recv_frame(fake_socket)


def test_recv_frame_rejects_empty_frame():
    fake_socket = FakeSocket([
        struct.pack(HEADER_FORMAT, 0)
    ])

    with pytest.raises(FramingError):
        recv_frame(fake_socket)


def test_recv_frame_rejects_oversized_message():
    fake_socket = FakeSocket([
        struct.pack(HEADER_FORMAT, 0xFFFFFFFF)
    ])

    with pytest.raises(MessageTooLargeError):
        recv_frame(fake_socket, max_message_size=1024)

    # Only the four-byte header should have been read.
    assert fake_socket.recv_calls == [HEADER_SIZE]


def test_recv_frame_rejects_invalid_maximum_size():
    fake_socket = FakeSocket([])

    with pytest.raises(ValueError):
        recv_frame(fake_socket, max_message_size=0)


# send_frame unit tests

def test_send_frame_rejects_empty_payload():
    class RecordingSocket:
        def sendall(self, data):
            raise AssertionError("sendall must not be called")

    with pytest.raises(FramingError):
        send_frame(RecordingSocket(), b"")


def test_send_frame_rejects_oversized_payload():
    class RecordingSocket:
        def sendall(self, data):
            raise AssertionError("sendall must not be called")

    with pytest.raises(MessageTooLargeError):
        send_frame(
            RecordingSocket(),
            b"TOO LARGE",
            max_message_size=4,
        )


def test_send_frame_encodes_correct_length_prefix():
    class RecordingSocket:
        def __init__(self):
            self.sent_data = None

        def sendall(self, data):
            self.sent_data = data

    fake_socket = RecordingSocket()

    send_frame(fake_socket, b"HELLO")

    assert fake_socket.sent_data == encode_frame(b"HELLO")


def test_send_frame_uses_write_lock():
    class RecordingSocket:
        def __init__(self):
            self.sent_data = None

        def sendall(self, data):
            self.sent_data = data

    fake_socket = RecordingSocket()
    lock = threading.Lock()

    send_frame(
        fake_socket,
        b"HELLO",
        write_lock=lock,
    )

    assert fake_socket.sent_data == encode_frame(b"HELLO")


# Real TCP integration tests

def test_tcp_client_server_exchange_multiple_frames():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    try:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(3)

        address = server.getsockname()

        payloads = [
            b"A",
            b"B" * (64 * 1024),
            b"C" * (512 * 1024),
        ]

        def client():
            with socket.create_connection(address, timeout=3) as client_socket:
                for payload in payloads:
                    send_frame(client_socket, payload)

        client_thread = threading.Thread(target=client)
        client_thread.start()

        connection, _ = server.accept()

        with connection:
            received = [
                recv_frame(connection)
                for _ in payloads
            ]

        client_thread.join(timeout=5)

        assert not client_thread.is_alive()
        assert received == payloads

    finally:
        server.close()


def test_tcp_recv_frame_propagates_socket_timeout():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    try:
        server.bind(("127.0.0.1", 0))
        server.listen(1)

        address = server.getsockname()

        with socket.create_connection(address, timeout=3) as client:
            connection, _ = server.accept()

            with connection:
                connection.settimeout(0.1)

                client.sendall(b"\x00\x00")

                with pytest.raises(socket.timeout):
                    recv_frame(connection)

    finally:
        server.close()


def test_tcp_concurrent_writers_preserve_frame_integrity():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    try:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(3)

        address = server.getsockname()

        payloads = [
            bytes([index]) * 4096
            for index in range(1, 9)
        ]

        write_lock = threading.Lock()

        def writer(client_socket, payload):
            send_frame(
                client_socket,
                payload,
                write_lock=write_lock,
            )

        def client():
            with socket.create_connection(address, timeout=3) as client_socket:
                threads = [
                    threading.Thread(
                        target=writer,
                        args=(client_socket, payload),
                    )
                    for payload in payloads
                ]

                for thread in threads:
                    thread.start()

                for thread in threads:
                    thread.join(timeout=5)

                assert all(not thread.is_alive() for thread in threads)

        client_thread = threading.Thread(target=client)
        client_thread.start()

        connection, _ = server.accept()

        with connection:
            received = [
                recv_frame(connection)
                for _ in payloads
            ]

        client_thread.join(timeout=5)

        assert not client_thread.is_alive()
        assert len(received) == len(payloads)
        assert sorted(received) == sorted(payloads)

    finally:
        server.close()
