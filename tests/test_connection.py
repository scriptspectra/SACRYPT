"""Unit and real-TCP integration tests for sacrypt.network.connection."""

from __future__ import annotations

import math
import socket
import threading
import time
from typing import Any

import pytest

from sacrypt.network.connection import (
    ConnectionClosedError,
    ConnectionDirection,
    ConnectionState,
    PeerConnection,
)
from sacrypt.network.framing import send_frame
from sacrypt.network.handshake import (
    NetworkMismatchError,
    NodeIdentity,
    SelfConnectionError,
)
from sacrypt.network.protocol import (
    InvalidEncodingError,
    Message,
    MessageType,
)


def _make_identity(
    node_id: str,
    *,
    network_id: str = "sacrypt-devnet",
    listen_port: int = 5001,
    chain_height: int = 0,
) -> NodeIdentity:
    return NodeIdentity(
        node_id=node_id,
        network_id=network_id,
        listen_port=listen_port,
        chain_height=chain_height,
    )


def _establish_pair(
    local_a: NodeIdentity,
    local_b: NodeIdentity,
    *,
    read_timeout: float | None = 5.0,
) -> tuple[PeerConnection, PeerConnection]:
    """Establish a real localhost TCP PeerConnection pair (outbound A, inbound B)."""
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_sock.bind(("127.0.0.1", 0))
    server_sock.listen(1)
    _, port = server_sock.getsockname()

    accepted: list[PeerConnection] = []
    server_errors: list[BaseException] = []

    def accept_worker() -> None:
        try:
            client_sock, addr = server_sock.accept()
            conn = PeerConnection.accept(
                client_sock,
                addr,
                local_b,
                handshake_timeout=2.0,
                read_timeout=read_timeout,
            )
            accepted.append(conn)
        except BaseException as exc:
            server_errors.append(exc)
        finally:
            server_sock.close()

    thread = threading.Thread(target=accept_worker, daemon=True)
    thread.start()

    outbound = PeerConnection.connect(
        "127.0.0.1",
        port,
        local_a,
        connect_timeout=2.0,
        handshake_timeout=2.0,
        read_timeout=read_timeout,
    )

    thread.join(timeout=3.0)
    assert not thread.is_alive(), "accept_worker hung"
    if server_errors:
        outbound.close()
        raise server_errors[0]

    assert len(accepted) == 1
    return outbound, accepted[0]


# --- Establishment & Bidirectional Messaging ---


def test_real_tcp_connect_and_accept_exchange_identities() -> None:
    id_a = _make_identity("node-a", listen_port=5001, chain_height=3)
    id_b = _make_identity("node-b", listen_port=5002, chain_height=7)

    conn_a, conn_b = _establish_pair(id_a, id_b)
    try:
        assert conn_a.state is ConnectionState.CONNECTED
        assert conn_b.state is ConnectionState.CONNECTED

        assert conn_a.direction is ConnectionDirection.OUTBOUND
        assert conn_b.direction is ConnectionDirection.INBOUND

        assert conn_a.remote_identity == id_b
        assert conn_b.remote_identity == id_a

        assert isinstance(conn_a.connection_attempt_id, bytes)
        assert len(conn_a.connection_attempt_id) == 16
        assert conn_a.connection_attempt_id == conn_b.connection_attempt_id

        assert conn_a.remote_address[0] == "127.0.0.1"
        assert conn_b.remote_address[0] == "127.0.0.1"

        assert conn_a.connected_at == conn_a.last_seen
        assert conn_b.connected_at == conn_b.last_seen
    finally:
        conn_a.close()
        conn_b.close()


def test_bidirectional_ping_pong_updates_last_seen() -> None:
    id_a = _make_identity("node-a", listen_port=5001)
    id_b = _make_identity("node-b", listen_port=5002)

    conn_a, conn_b = _establish_pair(id_a, id_b)
    try:
        initial_b_seen = conn_b.last_seen
        initial_a_seen = conn_a.last_seen
        time.sleep(0.01)

        ping = Message(MessageType.PING, {"nonce": 42})
        conn_a.send(ping)
        received_ping = conn_b.recv()

        assert received_ping == ping
        assert conn_b.last_seen >= initial_b_seen

        time.sleep(0.01)
        pong = Message(MessageType.PONG, {"nonce": 42})
        conn_b.send(pong)
        received_pong = conn_a.recv()

        assert received_pong == pong
        assert conn_a.last_seen >= initial_a_seen
    finally:
        conn_a.close()
        conn_b.close()


# --- Failure Cleanup (No Socket Leaks) ---


def test_accept_closes_socket_on_network_mismatch() -> None:
    client_sock, server_sock = socket.socketpair()
    id_a = _make_identity("node-a", network_id="sacrypt-devnet")
    id_b = _make_identity("node-b", network_id="sacrypt-testnet")

    server_errors: list[BaseException] = []

    def server_worker() -> None:
        try:
            PeerConnection.accept(
                server_sock,
                ("127.0.0.1", 5001),
                id_b,
                handshake_timeout=1.0,
            )
        except BaseException as exc:
            server_errors.append(exc)

    thread = threading.Thread(target=server_worker, daemon=True)
    thread.start()

    try:
        hello_payload = id_a.to_hello_payload()
        hello_payload["connection_attempt_id"] = "0123456789abcdef0123456789abcdef"
        hello = Message(MessageType.HELLO, hello_payload)
        from sacrypt.network.protocol import send_message

        send_message(client_sock, hello)
        thread.join(timeout=2.0)

        assert len(server_errors) == 1
        assert isinstance(server_errors[0], NetworkMismatchError)
        assert server_sock.fileno() == -1
    finally:
        client_sock.close()


def test_accept_closes_socket_on_self_connection() -> None:
    client_sock, server_sock = socket.socketpair()
    same_id = _make_identity("node-same")

    server_errors: list[BaseException] = []

    def server_worker() -> None:
        try:
            PeerConnection.accept(
                server_sock,
                ("127.0.0.1", 5001),
                same_id,
                handshake_timeout=1.0,
            )
        except BaseException as exc:
            server_errors.append(exc)

    thread = threading.Thread(target=server_worker, daemon=True)
    thread.start()

    try:
        from sacrypt.network.protocol import send_message

        hello_payload = same_id.to_hello_payload()
        hello_payload["connection_attempt_id"] = "0123456789abcdef0123456789abcdef"
        send_message(
            client_sock,
            Message(MessageType.HELLO, hello_payload),
        )
        thread.join(timeout=2.0)

        assert len(server_errors) == 1
        assert isinstance(server_errors[0], SelfConnectionError)
        assert server_sock.fileno() == -1
    finally:
        client_sock.close()


# --- Lifecycle, Shutdown & Context Manager ---


def test_send_and_recv_after_close_raise_connection_closed() -> None:
    conn_a, conn_b = _establish_pair(
        _make_identity("node-a"),
        _make_identity("node-b"),
    )
    try:
        conn_a.close()
        assert conn_a.state is ConnectionState.CLOSED

        with pytest.raises(ConnectionClosedError):
            conn_a.send(Message(MessageType.PING, {"nonce": 1}))

        with pytest.raises(ConnectionClosedError):
            conn_a.recv()
    finally:
        conn_a.close()
        conn_b.close()


def test_close_is_idempotent_and_thread_safe() -> None:
    conn_a, conn_b = _establish_pair(
        _make_identity("node-a"),
        _make_identity("node-b"),
    )
    try:
        barrier = threading.Barrier(6)
        errors: list[BaseException] = []

        def closer() -> None:
            try:
                barrier.wait(timeout=2.0)
                conn_a.close()
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=closer) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=2.0)

        assert errors == []
        assert conn_a.state is ConnectionState.CLOSED
    finally:
        conn_b.close()


def test_context_manager_closes_connection_and_rejects_reentry() -> None:
    conn_a, conn_b = _establish_pair(
        _make_identity("node-a"),
        _make_identity("node-b"),
    )
    try:
        with conn_a as managed:
            assert managed is conn_a
            assert conn_a.state is ConnectionState.CONNECTED

        assert conn_a.state is ConnectionState.CLOSED

        with pytest.raises(ConnectionClosedError):
            with conn_a:
                pass
    finally:
        conn_b.close()


def test_remote_graceful_close_returns_none_and_closes_local() -> None:
    conn_a, conn_b = _establish_pair(
        _make_identity("node-a"),
        _make_identity("node-b"),
    )
    try:
        conn_a.close()
        assert conn_b.recv() is None
        assert conn_b.state is ConnectionState.CLOSED
    finally:
        conn_b.close()


def test_local_close_interrupts_blocked_recv() -> None:
    conn_a, conn_b = _establish_pair(
        _make_identity("node-a"),
        _make_identity("node-b"),
        read_timeout=5.0,
    )
    result: list[Message | None] = []
    errors: list[BaseException] = []

    def reader() -> None:
        try:
            result.append(conn_b.recv())
        except BaseException as exc:
            errors.append(exc)

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()

    try:
        time.sleep(0.05)
        conn_b.close()
        thread.join(timeout=2.0)

        assert not thread.is_alive(), "blocked recv() was not interrupted by close()"
        assert errors == []
        assert result == [None]
        assert conn_b.state is ConnectionState.CLOSED
    finally:
        conn_a.close()


# --- Concurrency & Adversarial Cases ---


def test_concurrent_writers_deliver_all_messages_intact() -> None:
    conn_a, conn_b = _establish_pair(
        _make_identity("node-a"),
        _make_identity("node-b"),
        read_timeout=5.0,
    )
    num_threads = 5
    msgs_per_thread = 10
    total = num_threads * msgs_per_thread
    send_errors: list[BaseException] = []

    def writer(worker_id: int) -> None:
        try:
            for seq in range(msgs_per_thread):
                nonce = worker_id * 1000 + seq
                conn_a.send(Message(MessageType.PING, {"nonce": nonce}))
        except BaseException as exc:
            send_errors.append(exc)

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(num_threads)]
    for t in threads:
        t.start()

    try:
        received_nonces: set[int] = set()
        for _ in range(total):
            msg = conn_b.recv()
            assert msg is not None
            assert msg.msg_type is MessageType.PING
            received_nonces.add(msg.payload["nonce"])

        for t in threads:
            t.join(timeout=3.0)

        assert send_errors == []
        assert len(received_nonces) == total
    finally:
        conn_a.close()
        conn_b.close()


def test_malformed_incoming_payload_closes_connection() -> None:
    client_sock, server_sock = socket.socketpair()
    conn = PeerConnection(
        sock=server_sock,
        remote_identity=_make_identity("peer-evil"),
        remote_address=("127.0.0.1", 5001),
        direction=ConnectionDirection.INBOUND,
    )
    try:
        send_frame(client_sock, b"{not valid json")

        with pytest.raises(InvalidEncodingError):
            conn.recv()

        assert conn.state is ConnectionState.CLOSED
    finally:
        client_sock.close()
        conn.close()


def test_read_timeout_keeps_connection_open_and_propagates() -> None:
    conn_a, conn_b = _establish_pair(
        _make_identity("node-a"),
        _make_identity("node-b"),
        read_timeout=0.05,
    )
    try:
        with pytest.raises(TimeoutError):
            conn_b.recv()

        assert conn_b.state is ConnectionState.CONNECTED

        ping = Message(MessageType.PING, {"nonce": 99})
        conn_a.send(ping)
        assert conn_b.recv() == ping
    finally:
        conn_a.close()
        conn_b.close()


# --- Input Validation ---


def test_send_rejects_non_message() -> None:
    client_sock, server_sock = socket.socketpair()
    conn = PeerConnection(
        sock=server_sock,
        remote_identity=_make_identity("node-a"),
        remote_address=("127.0.0.1", 5001),
        direction=ConnectionDirection.INBOUND,
    )
    try:
        with pytest.raises(TypeError):
            conn.send("not-a-message")  # type: ignore[arg-type]
    finally:
        client_sock.close()
        conn.close()


@pytest.mark.parametrize(
    "bad_timeout,expected_exc",
    [
        (0, ValueError),
        (-1.0, ValueError),
        (math.nan, ValueError),
        (math.inf, ValueError),
        (True, TypeError),
        ("5", TypeError),
    ],
)
def test_connect_rejects_invalid_timeouts(
    bad_timeout: Any,
    expected_exc: type[Exception],
) -> None:
    with pytest.raises(expected_exc):
        PeerConnection.connect(
            "127.0.0.1",
            5001,
            _make_identity("node-a"),
            connect_timeout=bad_timeout,
        )
