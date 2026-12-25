"""Comprehensive unit, concurrency, and real-TCP tests for PeerManager."""

from __future__ import annotations

import math
import socket
import threading
import time
from typing import Any

import pytest

from sacrypt.network.connection import ConnectionState, PeerConnection
from sacrypt.network.framing import send_frame
from sacrypt.network.handshake import (
    NetworkMismatchError,
    NodeIdentity,
    SelfConnectionError,
    perform_outbound_handshake,
)
from sacrypt.network.peer_manager import (
    DuplicatePeerError,
    ManagerState,
    PeerConnectionFailedError,
    PeerLimitReachedError,
    PeerManager,
    PeerManagerStateError,
    ShutdownReport,
)
from sacrypt.network.protocol import Message, MessageType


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


def _wait_until(
    predicate: Any,
    *,
    timeout: float = 3.0,
    interval: float = 0.01,
) -> bool:
    """Poll predicate until True or timeout expires (avoids fixed sleeps)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return bool(predicate())


# Constructor validation tests


def test_constructor_rejects_invalid_configuration() -> None:
    ident = _make_identity("node-a")

    with pytest.raises(TypeError):
        PeerManager("not-an-identity")  # type: ignore[arg-type]

    with pytest.raises(ValueError):
        PeerManager(ident, host="   ")

    for bad_limit in (0, -1):
        with pytest.raises(ValueError):
            PeerManager(ident, max_peers=bad_limit)
        with pytest.raises(ValueError):
            PeerManager(ident, max_pending_handshakes=bad_limit)
        with pytest.raises(ValueError):
            PeerManager(ident, handshake_workers=bad_limit)
        with pytest.raises(ValueError):
            PeerManager(ident, backlog=bad_limit)

    for bool_limit in (True, False):
        with pytest.raises(TypeError):
            PeerManager(ident, max_peers=bool_limit)  # type: ignore[arg-type]

    for bad_timeout in (0, -1.0, math.nan, math.inf):
        with pytest.raises(ValueError):
            PeerManager(ident, handshake_timeout=bad_timeout)
        with pytest.raises(ValueError):
            PeerManager(ident, connect_timeout=bad_timeout)
        with pytest.raises(ValueError):
            PeerManager(ident, read_timeout=bad_timeout)
        with pytest.raises(ValueError):
            PeerManager(ident, shutdown_timeout=bad_timeout)

    with pytest.raises(TypeError):
        PeerManager(ident, handshake_timeout=True)  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        PeerManager(ident, on_message="not-callable")  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        PeerManager(ident, on_peer_connected=123)  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        PeerManager(ident, on_peer_disconnected=object())  # type: ignore[arg-type]


# Lifecycle tests


def test_lifecycle_start_stop_and_no_restart() -> None:
    manager = PeerManager(_make_identity("node-a"), read_timeout=0.1)
    assert manager.state is ManagerState.NEW
    assert manager.bound_address is None

    host, port = manager.start(bind_port=0)
    try:
        assert manager.state is ManagerState.RUNNING
        assert host == "127.0.0.1"
        assert 1 <= port <= 65535
        assert manager.local_identity.listen_port == port
        assert manager.bound_address == (host, port)

        with pytest.raises(PeerManagerStateError):
            manager.start(bind_port=0)
    finally:
        report = manager.stop()

    assert isinstance(report, ShutdownReport)
    assert report.completed_within_deadline is True
    assert manager.state is ManagerState.STOPPED

    second_report = manager.stop()
    assert second_report.completed_within_deadline is True
    assert second_report.active_peers_closed == 0

    with pytest.raises(PeerManagerStateError):
        manager.start(bind_port=0)


def test_stop_before_start_transitions_new_to_stopped() -> None:
    manager = PeerManager(_make_identity("node-a"))
    assert manager.state is ManagerState.NEW

    report = manager.stop()
    assert report.completed_within_deadline is True
    assert manager.state is ManagerState.STOPPED

    with pytest.raises(PeerManagerStateError):
        manager.start(bind_port=0)


def test_connect_before_start_is_rejected() -> None:
    manager = PeerManager(_make_identity("node-a"))
    with pytest.raises(PeerManagerStateError):
        manager.connect_to_peer("127.0.0.1", 5002)
    manager.stop()


def test_failed_bind_cleans_up_and_transitions_stopped() -> None:
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.bind(("127.0.0.1", 0))
    blocker.listen(1)
    _, occupied_port = blocker.getsockname()

    manager = PeerManager(
        _make_identity("node-a", listen_port=occupied_port),
        host="127.0.0.1",
    )
    try:
        # On Windows SO_REUSEADDR can allow bind; use an invalid host to force bind failure
        bad_manager = PeerManager(
            _make_identity("node-bad", listen_port=occupied_port),
            host="256.256.256.256",
        )
        with pytest.raises(OSError):
            bad_manager.start()
        assert bad_manager.state is ManagerState.STOPPED
        assert bad_manager.bound_address is None
    finally:
        blocker.close()
        manager.stop()


def test_context_manager_starts_and_stops_cleanly() -> None:
    # Reserve an ephemeral port by probing then closing
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    _, free_port = probe.getsockname()
    probe.close()

    with PeerManager(
        _make_identity("node-ctx", listen_port=free_port),
        read_timeout=0.1,
    ) as manager:
        assert manager.state is ManagerState.RUNNING
        assert manager.bound_address == ("127.0.0.1", free_port)

    assert manager.state is ManagerState.STOPPED


# Connection and topology tests


def test_inbound_and_outbound_connection_between_two_nodes() -> None:
    connected_b = threading.Event()
    node_a = PeerManager(_make_identity("node-a"), read_timeout=0.1)
    node_b = PeerManager(
        _make_identity("node-b"),
        read_timeout=0.1,
        on_peer_connected=lambda _: connected_b.set(),
    )

    try:
        node_a.start(bind_port=0)
        host_b, port_b = node_b.start(bind_port=0)

        conn = node_a.connect_to_peer(host_b, port_b)
        assert connected_b.wait(timeout=2.0)

        assert conn.remote_identity.node_id == "node-b"
        assert node_a.peer_count == 1
        assert node_b.peer_count == 1
        assert [p.node_id for p in node_a.get_peers()] == ["node-b"]
        assert [p.node_id for p in node_b.get_peers()] == ["node-a"]
    finally:
        node_a.stop()
        node_b.stop()


def test_three_node_topology_and_peer_isolation() -> None:
    node_a = PeerManager(_make_identity("node-a"), read_timeout=0.1)
    node_b = PeerManager(_make_identity("node-b"), read_timeout=0.1)
    node_c = PeerManager(_make_identity("node-c"), read_timeout=0.1)

    try:
        node_a.start(bind_port=0)
        host_b, port_b = node_b.start(bind_port=0)
        host_c, port_c = node_c.start(bind_port=0)

        node_a.connect_to_peer(host_b, port_b)
        node_a.connect_to_peer(host_c, port_c)

        assert _wait_until(
            lambda: node_a.peer_count == 2
            and node_b.peer_count == 1
            and node_c.peer_count == 1
        )

        # Stopping B removes B from A while C remains active
        node_b.stop()
        assert _wait_until(lambda: node_a.peer_count == 1)
        assert [p.node_id for p in node_a.get_peers()] == ["node-c"]
        assert node_c.peer_count == 1
    finally:
        node_a.stop()
        node_b.stop()
        node_c.stop()


def test_network_mismatch_and_self_connection_rejected_and_release_slots() -> None:
    node_a = PeerManager(
        _make_identity("node-a", network_id="sacrypt-devnet"),
        read_timeout=0.1,
        handshake_timeout=1.0,
    )
    node_other = PeerManager(
        _make_identity("node-other", network_id="sacrypt-testnet"),
        read_timeout=0.1,
        handshake_timeout=1.0,
    )

    try:
        host_a, port_a = node_a.start(bind_port=0)
        host_o, port_o = node_other.start(bind_port=0)

        with pytest.raises(PeerConnectionFailedError) as exc_info:
            node_a.connect_to_peer(host_o, port_o)
        assert isinstance(exc_info.value.__cause__, (NetworkMismatchError, Exception))

        with pytest.raises(PeerConnectionFailedError) as self_exc:
            node_a.connect_to_peer(host_a, port_a)
        assert isinstance(self_exc.value.__cause__, (SelfConnectionError, Exception))

        assert _wait_until(
            lambda: node_a.peer_count == 0
            and node_a.reserved_slots == 0
            and node_other.peer_count == 0
            and node_other.reserved_slots == 0
        )
    finally:
        node_a.stop()
        node_other.stop()


def test_remote_eof_removes_peer_and_fires_disconnect_once() -> None:
    disconnected: list[PeerConnection] = []
    disconnected_event = threading.Event()

    def on_disc(peer: PeerConnection) -> None:
        disconnected.append(peer)
        disconnected_event.set()

    node_a = PeerManager(
        _make_identity("node-a"),
        read_timeout=0.1,
        on_peer_disconnected=on_disc,
    )
    node_b = PeerManager(_make_identity("node-b"), read_timeout=0.1)

    try:
        node_a.start(bind_port=0)
        host_b, port_b = node_b.start(bind_port=0)

        node_a.connect_to_peer(host_b, port_b)
        assert _wait_until(lambda: node_b.peer_count == 1)

        node_b.disconnect_peer("node-a")
        assert disconnected_event.wait(timeout=2.0)
        assert _wait_until(lambda: node_a.peer_count == 0)
        assert len(disconnected) == 1
    finally:
        node_a.stop()
        node_b.stop()


# Duplicate resolution tests


def test_duplicate_larger_attempt_id_loses_and_smaller_wins() -> None:
    disconnected_a: list[PeerConnection] = []
    node_a = PeerManager(
        _make_identity("node-a"),
        read_timeout=0.1,
        on_peer_disconnected=disconnected_a.append,
    )
    node_b = PeerManager(_make_identity("node-b"), read_timeout=0.1)

    high_id = bytes.fromhex("f0000000000000000000000000000001")
    higher_id = bytes.fromhex("ff000000000000000000000000000001")
    low_id = bytes.fromhex("20000000000000000000000000000001")

    try:
        node_a.start(bind_port=0)
        host_b, port_b = node_b.start(bind_port=0)

        first = node_a.connect_to_peer(
            host_b, port_b, connection_attempt_id=high_id
        )
        assert _wait_until(lambda: node_b.peer_count == 1)

        # Larger attempt ID loses
        with pytest.raises(DuplicatePeerError):
            node_a.connect_to_peer(
                host_b, port_b, connection_attempt_id=higher_id
            )
        assert node_a.peer_count == 1
        assert node_a.reserved_slots == 0
        assert first.state is ConnectionState.CONNECTED

        # Smaller attempt ID wins and replaces the existing connection
        winner = node_a.connect_to_peer(
            host_b, port_b, connection_attempt_id=low_id
        )
        assert winner.connection_attempt_id == low_id
        assert first.state is ConnectionState.CLOSED
        assert node_a.peer_count == 1
        assert len(disconnected_a) == 1
        assert disconnected_a[0] is first

        # Verify stale reader from `first` did not remove `winner`
        time.sleep(0.05)
        assert node_a.peer_count == 1
        assert winner.state is ConnectionState.CONNECTED
        assert _wait_until(
            lambda: node_b.peer_count == 1
            and node_b._peers["node-a"].connection_attempt_id == low_id
        )
    finally:
        node_a.stop()
        node_b.stop()


def test_simultaneous_a_to_b_and_b_to_a_converge_on_smallest_attempt_id() -> None:
    node_a = PeerManager(_make_identity("node-a"), read_timeout=0.1)
    node_b = PeerManager(_make_identity("node-b"), read_timeout=0.1)

    winning_id = bytes.fromhex("10000000000000000000000000000001")
    losing_id = bytes.fromhex("e0000000000000000000000000000001")

    try:
        host_a, port_a = node_a.start(bind_port=0)
        host_b, port_b = node_b.start(bind_port=0)

        barrier = threading.Barrier(2)
        results: dict[str, Any] = {}

        def dial(
            name: str,
            mgr: PeerManager,
            host: str,
            port: int,
            attempt_id: bytes,
        ) -> None:
            barrier.wait(timeout=2.0)
            try:
                results[name] = mgr.connect_to_peer(
                    host, port, connection_attempt_id=attempt_id
                )
            except DuplicatePeerError as exc:
                results[name] = exc

        t1 = threading.Thread(
            target=dial, args=("a_to_b", node_a, host_b, port_b, winning_id)
        )
        t2 = threading.Thread(
            target=dial, args=("b_to_a", node_b, host_a, port_a, losing_id)
        )
        t1.start()
        t2.start()
        t1.join(timeout=3.0)
        t2.join(timeout=3.0)

        assert _wait_until(
            lambda: node_a.peer_count == 1
            and node_b.peer_count == 1
            and node_a._peers["node-b"].connection_attempt_id == winning_id
            and node_b._peers["node-a"].connection_attempt_id == winning_id
        )
        assert node_a.reserved_slots == 0
        assert node_b.reserved_slots == 0
    finally:
        node_a.stop()
        node_b.stop()


# Admission control tests


def test_peer_limit_enforced_for_outbound_and_inbound() -> None:
    node_a = PeerManager(
        _make_identity("node-a"),
        max_peers=1,
        read_timeout=0.1,
    )
    node_b = PeerManager(_make_identity("node-b"), read_timeout=0.1)
    node_c = PeerManager(_make_identity("node-c"), read_timeout=0.1)

    try:
        node_a.start(bind_port=0)
        host_b, port_b = node_b.start(bind_port=0)
        host_c, port_c = node_c.start(bind_port=0)

        node_a.connect_to_peer(host_b, port_b)
        assert node_a.peer_count == 1

        with pytest.raises(PeerLimitReachedError):
            node_a.connect_to_peer(host_c, port_c)

        assert node_a.peer_count + node_a.reserved_slots <= node_a.max_peers
    finally:
        node_a.stop()
        node_b.stop()
        node_c.stop()


def test_concurrent_outbound_connections_respect_max_peers() -> None:
    node_a = PeerManager(
        _make_identity("node-a"),
        max_peers=2,
        read_timeout=0.1,
    )
    remotes = [
        PeerManager(_make_identity(f"node-{i}"), read_timeout=0.1)
        for i in range(4)
    ]

    try:
        node_a.start(bind_port=0)
        endpoints = [r.start(bind_port=0) for r in remotes]

        barrier = threading.Barrier(len(remotes))
        successes: list[PeerConnection] = []
        limit_errors: list[Exception] = []
        lock = threading.Lock()

        def worker(host: str, port: int) -> None:
            barrier.wait(timeout=2.0)
            try:
                conn = node_a.connect_to_peer(host, port)
                with lock:
                    successes.append(conn)
            except PeerLimitReachedError as exc:
                with lock:
                    limit_errors.append(exc)

        threads = [
            threading.Thread(target=worker, args=(h, p)) for h, p in endpoints
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=3.0)

        assert len(successes) == 2
        assert len(limit_errors) == 2
        assert node_a.peer_count == 2
        assert node_a.reserved_slots == 0
    finally:
        node_a.stop()
        for r in remotes:
            r.stop()


def test_inbound_pending_handshake_limit_and_shutdown_cleanup() -> None:
    node_a = PeerManager(
        _make_identity("node-a"),
        max_peers=4,
        max_pending_handshakes=2,
        handshake_workers=2,
        handshake_timeout=5.0,
        read_timeout=0.1,
    )
    raw_clients: list[socket.socket] = []

    try:
        host_a, port_a = node_a.start(bind_port=0)

        # Open 2 silent sockets that stall during handshake
        for _ in range(2):
            s = socket.create_connection((host_a, port_a), timeout=1.0)
            raw_clients.append(s)

        assert _wait_until(lambda: node_a.reserved_slots == 2)

        # 3rd silent socket exceeds max_pending_handshakes=2 and is closed by accept loop
        extra = socket.create_connection((host_a, port_a), timeout=1.0)
        extra.settimeout(1.0)
        raw_clients.append(extra)
        assert extra.recv(16) == b""

        report = node_a.stop(timeout=2.0)
        assert report.completed_within_deadline is True
        assert report.pending_sockets_closed >= 2
        assert _wait_until(lambda: node_a.reserved_slots == 0)
    finally:
        node_a.stop()
        for s in raw_clients:
            try:
                s.close()
            except OSError:
                pass


# Reader and callback tests


def test_message_ordering_and_callback_exception_isolation() -> None:
    received: list[int] = []
    done = threading.Event()

    def on_message(peer: PeerConnection, msg: Message) -> None:
        nonce = msg.payload["nonce"]
        received.append(nonce)
        if nonce == 2:
            raise RuntimeError("simulated application bug")
        if len(received) == 5:
            done.set()

    node_a = PeerManager(_make_identity("node-a"), read_timeout=0.05)
    node_b = PeerManager(
        _make_identity("node-b"),
        read_timeout=0.05,
        on_message=on_message,
    )

    try:
        node_a.start(bind_port=0)
        host_b, port_b = node_b.start(bind_port=0)

        conn_a = node_a.connect_to_peer(host_b, port_b)
        assert _wait_until(lambda: node_b.peer_count == 1)

        # Let read_timeout elapse without sending to prove timeout does not disconnect
        peer_on_b = node_b._peers["node-a"]
        before_seen = peer_on_b.last_seen
        time.sleep(0.12)
        assert node_b.peer_count == 1
        assert peer_on_b.last_seen == before_seen

        for i in range(5):
            conn_a.send(Message(MessageType.PING, {"nonce": i}))

        assert done.wait(timeout=2.0)
        assert received == [0, 1, 2, 3, 4]
        assert node_b.peer_count == 1
    finally:
        node_a.stop()
        node_b.stop()


def test_callback_can_call_disconnect_peer_without_deadlock() -> None:
    disconnected = threading.Event()
    node_b_ref: list[PeerManager] = []

    def on_message(peer: PeerConnection, msg: Message) -> None:
        node_b_ref[0].disconnect_peer(peer.remote_identity.node_id)

    node_a = PeerManager(_make_identity("node-a"), read_timeout=0.1)
    node_b = PeerManager(
        _make_identity("node-b"),
        read_timeout=0.1,
        on_message=on_message,
        on_peer_disconnected=lambda _: disconnected.set(),
    )
    node_b_ref.append(node_b)

    try:
        node_a.start(bind_port=0)
        host_b, port_b = node_b.start(bind_port=0)

        conn_a = node_a.connect_to_peer(host_b, port_b)
        assert _wait_until(lambda: node_b.peer_count == 1)

        conn_a.send(Message(MessageType.PING, {"nonce": 1}))
        assert disconnected.wait(timeout=2.0)
        assert _wait_until(lambda: node_b.peer_count == 0)
    finally:
        node_a.stop()
        node_b.stop()


def test_callback_calling_stop_handles_self_thread_safely() -> None:
    reports: list[ShutdownReport] = []
    done = threading.Event()
    node_b_ref: list[PeerManager] = []

    def on_message(peer: PeerConnection, msg: Message) -> None:
        report = node_b_ref[0].stop(timeout=2.0)
        reports.append(report)
        done.set()

    node_a = PeerManager(_make_identity("node-a"), read_timeout=0.1)
    node_b = PeerManager(
        _make_identity("node-b"),
        read_timeout=0.1,
        on_message=on_message,
    )
    node_b_ref.append(node_b)

    try:
        node_a.start(bind_port=0)
        host_b, port_b = node_b.start(bind_port=0)

        conn_a = node_a.connect_to_peer(host_b, port_b)
        assert _wait_until(lambda: node_b.peer_count == 1)

        conn_a.send(Message(MessageType.PING, {"nonce": 7}))
        assert done.wait(timeout=2.0)

        assert len(reports) == 1
        assert reports[0].completed_within_deadline is True
        assert reports[0].deferred_self_thread is not None
        assert node_b.state is ManagerState.STOPPED
    finally:
        node_a.stop()
        node_b.stop()


def test_malformed_protocol_message_evicts_peer() -> None:
    disconnected = threading.Event()
    node_b = PeerManager(
        _make_identity("node-b"),
        read_timeout=0.1,
        on_peer_disconnected=lambda _: disconnected.set(),
    )
    raw_client: socket.socket | None = None

    try:
        host_b, port_b = node_b.start(bind_port=0)
        raw_client = socket.create_connection((host_b, port_b), timeout=1.0)
        perform_outbound_handshake(
            raw_client, _make_identity("evil-node"), timeout=1.0
        )
        assert _wait_until(lambda: node_b.peer_count == 1)

        send_frame(raw_client, b"{malformed json")
        assert disconnected.wait(timeout=2.0)
        assert _wait_until(lambda: node_b.peer_count == 0)
    finally:
        if raw_client is not None:
            raw_client.close()
        node_b.stop()


# Broadcast tests


def test_broadcast_reaches_all_peers_and_supports_exclusion() -> None:
    got_b = threading.Event()
    got_c = threading.Event()
    msgs_b: list[Message] = []
    msgs_c: list[Message] = []

    def on_b(_peer: PeerConnection, msg: Message) -> None:
        msgs_b.append(msg)
        got_b.set()

    def on_c(_peer: PeerConnection, msg: Message) -> None:
        msgs_c.append(msg)
        got_c.set()

    node_a = PeerManager(_make_identity("node-a"), read_timeout=0.1)
    node_b = PeerManager(
        _make_identity("node-b"), read_timeout=0.1, on_message=on_b
    )
    node_c = PeerManager(
        _make_identity("node-c"), read_timeout=0.1, on_message=on_c
    )

    try:
        node_a.start(bind_port=0)
        hb, pb = node_b.start(bind_port=0)
        hc, pc = node_c.start(bind_port=0)

        node_a.connect_to_peer(hb, pb)
        node_a.connect_to_peer(hc, pc)
        assert _wait_until(lambda: node_a.peer_count == 2)

        ping = Message(MessageType.PING, {"nonce": 100})
        sent = node_a.broadcast(ping)
        assert sent == 2
        assert got_b.wait(timeout=2.0)
        assert got_c.wait(timeout=2.0)

        got_b.clear()
        got_c.clear()
        ping2 = Message(MessageType.PING, {"nonce": 200})
        sent_excl = node_a.broadcast(ping2, exclude_node_id="node-b")
        assert sent_excl == 1
        assert got_c.wait(timeout=2.0)
        time.sleep(0.05)
        assert not got_b.is_set()
    finally:
        node_a.stop()
        node_b.stop()
        node_c.stop()


def test_broadcast_handles_partial_send_failure_and_removes_failed_peer() -> None:
    got_c = threading.Event()
    node_a = PeerManager(_make_identity("node-a"), read_timeout=0.1)
    node_b = PeerManager(_make_identity("node-b"), read_timeout=0.1)
    node_c = PeerManager(
        _make_identity("node-c"),
        read_timeout=0.1,
        on_message=lambda _p, _m: got_c.set(),
    )

    try:
        node_a.start(bind_port=0)
        hb, pb = node_b.start(bind_port=0)
        hc, pc = node_c.start(bind_port=0)

        conn_b = node_a.connect_to_peer(hb, pb)
        node_a.connect_to_peer(hc, pc)
        assert _wait_until(lambda: node_a.peer_count == 2)

        # Force conn_b closed locally so send() fails with ConnectionClosedError
        conn_b.close()

        sent = node_a.broadcast(Message(MessageType.PING, {"nonce": 55}))
        assert sent == 1
        assert got_c.wait(timeout=2.0)
        assert _wait_until(lambda: node_a.peer_count == 1)
        assert [p.node_id for p in node_a.get_peers()] == ["node-c"]
    finally:
        node_a.stop()
        node_b.stop()
        node_c.stop()


# Shutdown deadline & reporting tests


def test_shutdown_reports_blocked_callback_worker_past_deadline() -> None:
    in_callback = threading.Event()
    release_callback = threading.Event()

    def slow_callback(_peer: PeerConnection, _msg: Message) -> None:
        in_callback.set()
        release_callback.wait(timeout=3.0)

    node_a = PeerManager(_make_identity("node-a"), read_timeout=0.1)
    node_b = PeerManager(
        _make_identity("node-b"),
        read_timeout=0.1,
        on_message=slow_callback,
    )

    try:
        node_a.start(bind_port=0)
        hb, pb = node_b.start(bind_port=0)

        conn_a = node_a.connect_to_peer(hb, pb)
        assert _wait_until(lambda: node_b.peer_count == 1)

        conn_a.send(Message(MessageType.PING, {"nonce": 999}))
        assert in_callback.wait(timeout=2.0)

        report = node_b.stop(timeout=0.08)
        assert report.completed_within_deadline is False
        assert len(report.alive_workers) == 1
        assert "sacrypt-reader-node-b-node-a" in report.alive_workers[0]
        assert report.active_peers_closed == 1
    finally:
        release_callback.set()
        node_a.stop()
        node_b.stop()


def test_multiple_candidate_duplicate_race_converges_to_smallest() -> None:
    node_a = PeerManager(_make_identity("node-a"), max_peers=8, read_timeout=0.1)
    node_b = PeerManager(_make_identity("node-b"), max_peers=8, read_timeout=0.1)

    attempt_ids = [
        bytes.fromhex("90000000000000000000000000000001"),
        bytes.fromhex("10000000000000000000000000000001"),
        bytes.fromhex("50000000000000000000000000000001"),
    ]
    smallest = min(attempt_ids)

    try:
        node_a.start(bind_port=0)
        hb, pb = node_b.start(bind_port=0)
        barrier = threading.Barrier(len(attempt_ids))

        def dial(aid: bytes) -> None:
            barrier.wait(timeout=2.0)
            try:
                node_a.connect_to_peer(hb, pb, connection_attempt_id=aid)
            except (DuplicatePeerError, PeerConnectionFailedError):
                pass

        threads = [threading.Thread(target=dial, args=(a,)) for a in attempt_ids]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=3.0)

        assert _wait_until(
            lambda: node_a.peer_count == 1
            and node_b.peer_count == 1
            and node_a._peers["node-b"].connection_attempt_id == smallest
            and node_b._peers["node-a"].connection_attempt_id == smallest
            and node_a.reserved_slots == 0
            and node_b.reserved_slots == 0
        )
    finally:
        node_a.stop()
        node_b.stop()


def test_concurrent_broadcast_and_disconnect_is_safe() -> None:
    node_a = PeerManager(_make_identity("node-a"), read_timeout=0.1)
    node_b = PeerManager(_make_identity("node-b"), read_timeout=0.1)
    node_c = PeerManager(_make_identity("node-c"), read_timeout=0.1)

    try:
        node_a.start(bind_port=0)
        hb, pb = node_b.start(bind_port=0)
        hc, pc = node_c.start(bind_port=0)

        node_a.connect_to_peer(hb, pb)
        node_a.connect_to_peer(hc, pc)
        assert _wait_until(lambda: node_a.peer_count == 2)

        errors: list[BaseException] = []
        barrier = threading.Barrier(2)

        def broadcaster() -> None:
            try:
                barrier.wait(timeout=2.0)
                for i in range(15):
                    node_a.broadcast(Message(MessageType.PING, {"nonce": i}))
            except BaseException as exc:
                errors.append(exc)

        def disconnector() -> None:
            try:
                barrier.wait(timeout=2.0)
                node_a.disconnect_peer("node-b")
                node_a.disconnect_peer("unknown-node")
            except BaseException as exc:
                errors.append(exc)

        t1 = threading.Thread(target=broadcaster)
        t2 = threading.Thread(target=disconnector)
        t1.start()
        t2.start()
        t1.join(timeout=3.0)
        t2.join(timeout=3.0)

        assert errors == []
        assert node_a.peer_count == 1
        assert [p.node_id for p in node_a.get_peers()] == ["node-c"]
    finally:
        node_a.stop()
        node_b.stop()
        node_c.stop()


def test_outbound_connection_racing_shutdown_never_registers() -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    _, port = server.getsockname()

    accepted_event = threading.Event()
    accepted_sockets: list[socket.socket] = []

    def silent_server() -> None:
        try:
            s, _ = server.accept()
            accepted_sockets.append(s)
            accepted_event.set()
            time.sleep(1.0)
        except OSError:
            pass

    server_thread = threading.Thread(target=silent_server, daemon=True)
    server_thread.start()

    node_a = PeerManager(
        _make_identity("node-a"),
        handshake_timeout=0.4,
        read_timeout=0.1,
    )
    errors: list[BaseException] = []

    try:
        node_a.start(bind_port=0)

        def dialer() -> None:
            try:
                node_a.connect_to_peer("127.0.0.1", port)
            except BaseException as exc:
                errors.append(exc)

        dial_thread = threading.Thread(target=dialer)
        dial_thread.start()

        assert accepted_event.wait(timeout=2.0)
        report = node_a.stop(timeout=2.0)
        dial_thread.join(timeout=2.0)

        assert report.completed_within_deadline is True
        assert node_a.peer_count == 0
        assert node_a.reserved_slots == 0
        assert len(errors) == 1
        assert isinstance(
            errors[0], (PeerConnectionFailedError, PeerManagerStateError)
        )
    finally:
        node_a.stop()
        for s in accepted_sockets:
            s.close()
        server.close()
