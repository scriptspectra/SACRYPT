"""Multi-peer TCP connection management for SACRYPT nodes.

PeerManager coordinates the lifecycle of multiple concurrent PeerConnection
instances for a single SACRYPT node. It owns:

    - The TCP listening socket and accept worker.
    - A bounded thread pool for inbound peer handshakes.
    - Atomic admission reservations enforcing max_peers.
    - A thread-safe registry of active peers keyed by remote node_id.
    - Deterministic duplicate-connection resolution using 128-bit
      connection-attempt identifiers (lexicographically smallest wins).
    - One dedicated reader worker thread per registered peer.
    - Snapshot-based sequential message broadcasting.
    - Bounded, idempotent graceful shutdown reporting any workers that
      did not exit before the deadline.

Lock ordering invariant:
    When acquiring multiple internal locks, always follow:
        _lifecycle_lock -> _registry_lock -> _pending_lock -> _workers_lock

    No manager lock is ever held during blocking socket I/O, application
    callback invocation, or thread joins.

Known v1 limitations:
    - Peer identities are advertised rather than cryptographically
      authenticated; a peer may spoof a node_id.
    - Automatic peer discovery and automatic reconnection are out of scope.
    - Broadcast sends sequentially across peers; one slow peer can delay
      delivery to subsequent peers within its socket write timeout.
    - DNS resolution during outbound connect() may not be strictly bounded
      by connect_timeout on all platforms.
    - Python cannot forcibly terminate threads whose application callbacks
      block past the shutdown deadline.
"""

from __future__ import annotations

import logging
import math
import socket
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from enum import Enum
from typing import Any, Self

from sacrypt.network.connection import (
    ConnectionClosedError,
    ConnectionState,
    PeerConnection,
)
from sacrypt.network.framing import FramingError
from sacrypt.network.handshake import (
    HandshakeError,
    NodeIdentity,
    generate_connection_attempt_id,
    validate_connection_attempt_id,
)
from sacrypt.network.protocol import Message, ProtocolError

logger = logging.getLogger(__name__)

MessageCallback = Callable[[PeerConnection, Message], None]
PeerEventCallback = Callable[[PeerConnection], None]

_ACCEPT_POLL_TIMEOUT = 0.2


class ManagerState(str, Enum):
    """Explicit one-way lifecycle state of a PeerManager."""

    NEW = "new"
    RUNNING = "running"
    STOPPED = "stopped"


class PeerManagerError(Exception):
    """Base exception for PeerManager operational and lifecycle errors."""


class PeerManagerStateError(PeerManagerError):
    """Raised when an operation is invalid for the manager's lifecycle state."""


class PeerLimitReachedError(PeerManagerError):
    """Raised when admitting another peer would exceed max_peers."""


class DuplicatePeerError(PeerManagerError):
    """Raised when an outbound connection loses duplicate tie-breaking."""


class PeerConnectionFailedError(PeerManagerError):
    """Raised when TCP establishment or handshaking fails for an outbound peer."""


class PeerAdmissionError(PeerManagerError):
    """Raised when an inbound or outbound connection cannot be admitted."""


@dataclass(frozen=True)
class ShutdownReport:
    """Structured summary produced by PeerManager.stop().

    Attributes:
        completed_within_deadline:
            True if all owned worker threads (excluding the caller's own
            thread if stop() was invoked from inside a reader callback)
            terminated before the shutdown deadline.
        alive_workers:
            Names of owned worker threads still alive when the deadline expired.
        active_peers_closed:
            Number of registered PeerConnection instances closed during shutdown.
        pending_sockets_closed:
            Number of in-flight inbound sockets closed during shutdown.
        cleanup_errors:
            Descriptions of non-fatal cleanup errors encountered during shutdown.
        deferred_self_thread:
            Name of the current thread when stop() was invoked from an owned
            reader worker, which cannot join itself.
    """

    completed_within_deadline: bool
    alive_workers: tuple[str, ...]
    active_peers_closed: int
    pending_sockets_closed: int
    cleanup_errors: tuple[str, ...]
    deferred_self_thread: str | None = None


def _validate_positive_int(value: Any, field_name: str) -> int:
    """Validate that a configuration limit is a strictly positive integer."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{field_name} must be an integer")
    if value <= 0:
        raise ValueError(f"{field_name} must be greater than zero")
    return value


def _validate_positive_timeout(value: Any, field_name: str) -> float:
    """Validate that a timeout is a finite positive number (excluding bool)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{field_name} must be an integer or float")
    normalized = float(value)
    if not math.isfinite(normalized) or normalized <= 0:
        raise ValueError(f"{field_name} must be finite and greater than zero")
    return normalized


def _validate_optional_callback(value: Any, field_name: str) -> Any:
    """Validate that an optional callback is either None or callable."""
    if value is not None and not callable(value):
        raise TypeError(f"{field_name} must be callable or None")
    return value


class PeerManager:
    """Manage concurrent inbound and outbound TCP peer connections for a node.

    Lifecycle:
        NEW -> RUNNING -> STOPPED (restart is not supported).

    Thread safety:
        All public methods are thread-safe. Callbacks execute outside internal
        locks: on_message runs on the peer's dedicated reader worker thread
        (preserving per-peer receive order), while on_peer_connected and
        on_peer_disconnected run outside manager locks and at most once per
        registered PeerConnection.
    """

    def __init__(
        self,
        local_identity: NodeIdentity,
        *,
        host: str = "127.0.0.1",
        max_peers: int = 32,
        max_pending_handshakes: int = 8,
        handshake_timeout: float = 5.0,
        connect_timeout: float = 5.0,
        read_timeout: float = 1.0,
        shutdown_timeout: float = 5.0,
        backlog: int = 32,
        handshake_workers: int = 8,
        on_message: MessageCallback | None = None,
        on_peer_connected: PeerEventCallback | None = None,
        on_peer_disconnected: PeerEventCallback | None = None,
    ) -> None:
        """Validate configuration and initialize manager state without I/O.

        Args:
            local_identity:
                Validated identity advertised by this node during handshakes.
            host:
                Local interface address on which the TCP listener binds.
            max_peers:
                Maximum number of simultaneous registered plus reserved peers.
            max_pending_handshakes:
                Maximum number of queued/in-flight inbound handshakes.
            handshake_timeout:
                Timeout in seconds for each blocking handshake operation.
            connect_timeout:
                Timeout in seconds for outbound TCP connection establishment.
            read_timeout:
                Read timeout in seconds for active peer reader loops.
            shutdown_timeout:
                Default overall deadline in seconds for stop().
            backlog:
                TCP listen backlog size.
            handshake_workers:
                Maximum worker threads in the inbound handshake pool.
            on_message:
                Optional callback invoked as on_message(peer, message). Must
                execute promptly so the peer's reader loop is not stalled.
            on_peer_connected:
                Optional callback invoked as on_peer_connected(peer).
            on_peer_disconnected:
                Optional callback invoked as on_peer_disconnected(peer).

        Raises:
            TypeError: If any argument has an invalid type.
            ValueError: If any limit, host, or timeout is outside valid bounds.
        """
        if not isinstance(local_identity, NodeIdentity):
            raise TypeError("local_identity must be a NodeIdentity")

        if not isinstance(host, str) or not host.strip():
            raise ValueError("host must be a non-empty string")

        self._local_identity = local_identity
        self._host = host
        self._max_peers = _validate_positive_int(max_peers, "max_peers")
        self._max_pending_handshakes = _validate_positive_int(
            max_pending_handshakes, "max_pending_handshakes"
        )
        self._handshake_timeout = _validate_positive_timeout(
            handshake_timeout, "handshake_timeout"
        )
        self._connect_timeout = _validate_positive_timeout(
            connect_timeout, "connect_timeout"
        )
        self._read_timeout = _validate_positive_timeout(
            read_timeout, "read_timeout"
        )
        self._shutdown_timeout = _validate_positive_timeout(
            shutdown_timeout, "shutdown_timeout"
        )
        self._backlog = _validate_positive_int(backlog, "backlog")
        self._handshake_workers = _validate_positive_int(
            handshake_workers, "handshake_workers"
        )

        self._on_message: MessageCallback | None = _validate_optional_callback(
            on_message, "on_message"
        )
        self._on_peer_connected: PeerEventCallback | None = (
            _validate_optional_callback(on_peer_connected, "on_peer_connected")
        )
        self._on_peer_disconnected: PeerEventCallback | None = (
            _validate_optional_callback(
                on_peer_disconnected, "on_peer_disconnected"
            )
        )

        self._lifecycle_lock = threading.Lock()
        self._registry_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._workers_lock = threading.Lock()

        self._state = ManagerState.NEW
        self._shutdown_event = threading.Event()
        self._server_sock: socket.socket | None = None
        self._bound_address: tuple[str, int] | None = None
        self._handshake_executor: ThreadPoolExecutor | None = None

        self._peers: dict[str, PeerConnection] = {}
        self._reserved_slots: int = 0

        self._pending_sockets: set[socket.socket] = set()
        self._pending_futures: set[Future[None]] = set()
        self._pending_handshakes: int = 0

        self._workers: set[threading.Thread] = set()

    @property
    def state(self) -> ManagerState:
        """Return the manager's current lifecycle state."""
        with self._lifecycle_lock:
            return self._state

    @property
    def local_identity(self) -> NodeIdentity:
        """Return the manager's effective local NodeIdentity."""
        with self._lifecycle_lock:
            return self._local_identity

    @property
    def bound_address(self) -> tuple[str, int] | None:
        """Return the bound (host, port) once started, or None before start."""
        with self._lifecycle_lock:
            return self._bound_address

    @property
    def max_peers(self) -> int:
        """Return the configured maximum peer capacity."""
        return self._max_peers

    @property
    def peer_count(self) -> int:
        """Return the number of currently registered active peers."""
        with self._registry_lock:
            return len(self._peers)

    @property
    def reserved_slots(self) -> int:
        """Return the number of currently reserved admission slots."""
        with self._registry_lock:
            return self._reserved_slots

    def get_peers(self) -> list[NodeIdentity]:
        """Return a snapshot list of remote NodeIdentity objects for active peers."""
        with self._registry_lock:
            return [conn.remote_identity for conn in self._peers.values()]

    def start(self, *, bind_port: int | None = None) -> tuple[str, int]:
        """Bind the TCP listener, start the accept worker, and enter RUNNING.

        Args:
            bind_port:
                Optional TCP port to bind. Pass 0 to request an OS-assigned
                ephemeral port (the effective local_identity.listen_port is
                updated to the actual bound port before accepting peers).
                When None, local_identity.listen_port is used.

        Returns:
            The actual bound (host, port) tuple.

        Raises:
            PeerManagerStateError: If the manager is not in NEW state.
            TypeError: If bind_port is not an int or None.
            ValueError: If bind_port is outside 0..65535.
            OSError: If binding or listening on the socket fails. Partially
                allocated resources are cleaned up before re-raising.
        """
        if bind_port is not None:
            if isinstance(bind_port, bool) or not isinstance(bind_port, int):
                raise TypeError("bind_port must be an integer or None")
            if not 0 <= bind_port <= 65535:
                raise ValueError("bind_port must be between 0 and 65535")

        with self._lifecycle_lock:
            if self._state is not ManagerState.NEW:
                raise PeerManagerStateError(
                    f"Cannot start PeerManager in state {self._state.value}"
                )

            target_port = (
                self._local_identity.listen_port
                if bind_port is None
                else bind_port
            )

            server_sock: socket.socket | None = None
            executor: ThreadPoolExecutor | None = None

            try:
                server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                server_sock.setsockopt(
                    socket.SOL_SOCKET, socket.SO_REUSEADDR, 1
                )
                server_sock.bind((self._host, target_port))
                server_sock.listen(self._backlog)
                server_sock.settimeout(_ACCEPT_POLL_TIMEOUT)

                bound_host, bound_port = server_sock.getsockname()[:2]

                if bound_port != self._local_identity.listen_port:
                    self._local_identity = NodeIdentity(
                        node_id=self._local_identity.node_id,
                        network_id=self._local_identity.network_id,
                        listen_port=bound_port,
                        chain_height=self._local_identity.chain_height,
                    )

                executor = ThreadPoolExecutor(
                    max_workers=self._handshake_workers,
                    thread_name_prefix=(
                        f"sacrypt-hs-{self._local_identity.node_id}"
                    ),
                )

                self._server_sock = server_sock
                self._bound_address = (bound_host, bound_port)
                self._handshake_executor = executor
                self._state = ManagerState.RUNNING

                accept_thread = threading.Thread(
                    target=self._accept_loop,
                    args=(server_sock,),
                    name=f"sacrypt-accept-{self._local_identity.node_id}",
                    daemon=True,
                )
                with self._workers_lock:
                    self._workers.add(accept_thread)
                accept_thread.start()

                return (bound_host, bound_port)

            except BaseException:
                self._server_sock = None
                self._bound_address = None
                self._handshake_executor = None
                self._state = ManagerState.STOPPED
                self._shutdown_event.set()
                if server_sock is not None:
                    try:
                        server_sock.close()
                    except OSError:
                        pass
                if executor is not None:
                    executor.shutdown(wait=False, cancel_futures=True)
                raise

    def _try_reserve_slot(self) -> tuple[bool, str]:
        """Atomically reserve one peer admission slot if RUNNING and under cap.

        Returns:
            (True, "") on success, or (False, reason) where reason is
            "stopped" or "limit".
        """
        with self._lifecycle_lock:
            if self._state is not ManagerState.RUNNING:
                return False, "stopped"
            with self._registry_lock:
                if len(self._peers) + self._reserved_slots >= self._max_peers:
                    return False, "limit"
                self._reserved_slots += 1
                return True, ""

    def _release_reserved_slot(self) -> None:
        """Release one previously reserved peer admission slot."""
        with self._registry_lock:
            if self._reserved_slots > 0:
                self._reserved_slots -= 1

    def _register_peer_with_reservation(
        self,
        candidate: PeerConnection,
    ) -> tuple[str, PeerConnection | None]:
        """Atomically consume one reservation and register or resolve candidate.

        Lock order: _lifecycle_lock -> _registry_lock.

        Returns:
            ("registered", None):
                Candidate registered as a new peer.
            ("replaced", old_peer):
                Candidate won duplicate tie-breaking against old_peer and
                replaced it in the registry.
            ("duplicate_rejected", None):
                Candidate lost duplicate tie-breaking against an existing peer.
            ("shutdown", None):
                Manager transitioned out of RUNNING before registration.
        """
        remote_id = candidate.remote_identity.node_id
        with self._lifecycle_lock:
            with self._registry_lock:
                if self._reserved_slots > 0:
                    self._reserved_slots -= 1

                if self._state is not ManagerState.RUNNING:
                    return "shutdown", None

                existing = self._peers.get(remote_id)
                if existing is None:
                    self._peers[remote_id] = candidate
                    return "registered", None

                if (
                    candidate.connection_attempt_id
                    < existing.connection_attempt_id
                ):
                    self._peers[remote_id] = candidate
                    return "replaced", existing

                return "duplicate_rejected", None

    def _remove_peer_if_same(self, peer: PeerConnection) -> bool:
        """Remove peer from the registry only if it is still the active object."""
        remote_id = peer.remote_identity.node_id
        with self._registry_lock:
            if self._peers.get(remote_id) is peer:
                del self._peers[remote_id]
                return True
            return False

    def _start_reader_worker(self, peer: PeerConnection) -> None:
        """Spawn and track the dedicated reader worker thread for a registered peer."""
        worker = threading.Thread(
            target=self._peer_read_loop,
            args=(peer,),
            name=(
                f"sacrypt-reader-{self._local_identity.node_id}-"
                f"{peer.remote_identity.node_id}"
            ),
            daemon=True,
        )
        with self._workers_lock:
            self._workers.add(worker)
        worker.start()

    def _unregister_worker(self, thread: threading.Thread) -> None:
        """Remove a finished worker thread from the live worker tracking set."""
        with self._workers_lock:
            self._workers.discard(thread)

    def _invoke_callback(
        self,
        callback: Callable[..., None] | None,
        *args: Any,
    ) -> None:
        """Invoke an application callback outside locks, logging ordinary errors."""
        if callback is None:
            return
        try:
            callback(*args)
        except Exception:
            logger.exception(
                "PeerManager callback %r raised an exception",
                callback,
            )

    def _accept_loop(self, server_sock: socket.socket) -> None:
        """Accept incoming TCP connections and dispatch bounded handshake tasks."""
        current = threading.current_thread()
        try:
            while not self._shutdown_event.is_set():
                try:
                    client_sock, remote_addr = server_sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    if self._shutdown_event.is_set():
                        break
                    logger.exception("Unexpected error in TCP accept loop")
                    break

                reserved, reason = self._try_reserve_slot()
                if not reserved:
                    self._close_raw_socket(client_sock)
                    if reason == "stopped":
                        break
                    continue

                with self._pending_lock:
                    if (
                        self._shutdown_event.is_set()
                        or self._pending_handshakes
                        >= self._max_pending_handshakes
                    ):
                        admitted_pending = False
                    else:
                        self._pending_handshakes += 1
                        self._pending_sockets.add(client_sock)
                        admitted_pending = True

                if not admitted_pending:
                    self._release_reserved_slot()
                    self._close_raw_socket(client_sock)
                    continue

                with self._lifecycle_lock:
                    executor = (
                        self._handshake_executor
                        if self._state is ManagerState.RUNNING
                        else None
                    )

                if executor is None:
                    self._cleanup_pending_inbound(client_sock)
                    self._release_reserved_slot()
                    self._close_raw_socket(client_sock)
                    break

                try:
                    future = executor.submit(
                        self._handle_inbound_handshake,
                        client_sock,
                        (remote_addr[0], remote_addr[1]),
                    )
                except RuntimeError:
                    self._cleanup_pending_inbound(client_sock)
                    self._release_reserved_slot()
                    self._close_raw_socket(client_sock)
                    break

                with self._pending_lock:
                    self._pending_futures.add(future)
                future.add_done_callback(self._discard_pending_future)
        finally:
            self._unregister_worker(current)

    def _discard_pending_future(self, future: Future[None]) -> None:
        """Remove a completed handshake future from the pending future set."""
        with self._pending_lock:
            self._pending_futures.discard(future)

    def _cleanup_pending_inbound(self, sock: socket.socket) -> None:
        """Remove a socket from pending tracking and release its pending slot."""
        with self._pending_lock:
            if sock in self._pending_sockets:
                self._pending_sockets.discard(sock)
                if self._pending_handshakes > 0:
                    self._pending_handshakes -= 1

    @staticmethod
    def _close_raw_socket(sock: socket.socket) -> None:
        """Best-effort shutdown and close of an unowned raw socket."""
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass

    def _handle_inbound_handshake(
        self,
        client_sock: socket.socket,
        remote_address: tuple[str, int],
    ) -> None:
        """Complete an inbound handshake on a worker thread and register if valid."""
        reservation_held = True
        try:
            if self._shutdown_event.is_set():
                self._close_raw_socket(client_sock)
                return

            local_id = self.local_identity
            try:
                candidate = PeerConnection.accept(
                    client_sock,
                    remote_address,
                    local_id,
                    handshake_timeout=self._handshake_timeout,
                    read_timeout=self._read_timeout,
                )
            except (HandshakeError, ProtocolError, FramingError, OSError):
                return

            outcome, replaced_peer = self._register_peer_with_reservation(
                candidate
            )
            reservation_held = False

            if outcome in ("registered", "replaced"):
                if replaced_peer is not None:
                    replaced_peer.close()
                    self._invoke_callback(
                        self._on_peer_disconnected, replaced_peer
                    )
                self._start_reader_worker(candidate)
                self._invoke_callback(self._on_peer_connected, candidate)
            else:
                candidate.close()
        finally:
            self._cleanup_pending_inbound(client_sock)
            if reservation_held:
                self._release_reserved_slot()

    def connect_to_peer(
        self,
        host: str,
        port: int,
        *,
        connection_attempt_id: bytes | None = None,
    ) -> PeerConnection:
        """Synchronously establish an outbound peer connection and register it.

        Note:
            On some platforms, DNS hostname resolution inside
            socket.create_connection() may not be strictly bounded by
            connect_timeout.

        Args:
            host:
                Remote peer hostname or IP address.
            port:
                Remote peer TCP listening port (1..65535).
            connection_attempt_id:
                Optional explicit 16-byte connection-attempt ID (primarily for
                deterministic testing). When None, a cryptographically random
                128-bit ID is generated via secrets.

        Returns:
            The newly registered PeerConnection.

        Raises:
            ValueError: If host, port, or connection_attempt_id is invalid.
            TypeError: If argument types are invalid.
            PeerManagerStateError: If the manager is not RUNNING or stops
                before registration completes.
            PeerLimitReachedError: If active plus reserved peers equals max_peers.
            PeerConnectionFailedError: If TCP connect or handshake fails.
            DuplicatePeerError: If an existing connection to the same remote
                node_id wins duplicate tie-breaking.
        """
        if not isinstance(host, str) or not host.strip():
            raise ValueError("host must be a non-empty string")
        if isinstance(port, bool) or not isinstance(port, int):
            raise TypeError("port must be an integer")
        if not 1 <= port <= 65535:
            raise ValueError("port must be between 1 and 65535")

        attempt_id = (
            generate_connection_attempt_id()
            if connection_attempt_id is None
            else validate_connection_attempt_id(connection_attempt_id)
        )

        reserved, reason = self._try_reserve_slot()
        if not reserved:
            if reason == "stopped":
                raise PeerManagerStateError(
                    f"Cannot connect_to_peer while manager is {self.state.value}"
                )
            raise PeerLimitReachedError(
                f"Peer limit reached (max_peers={self._max_peers})"
            )

        reservation_held = True
        try:
            local_id = self.local_identity
            try:
                candidate = PeerConnection.connect(
                    host,
                    port,
                    local_id,
                    connect_timeout=self._connect_timeout,
                    handshake_timeout=self._handshake_timeout,
                    read_timeout=self._read_timeout,
                    connection_attempt_id=attempt_id,
                )
            except (
                HandshakeError,
                ProtocolError,
                FramingError,
                OSError,
            ) as exc:
                raise PeerConnectionFailedError(
                    f"Failed to connect to {host}:{port}: {exc}"
                ) from exc

            outcome, replaced_peer = self._register_peer_with_reservation(
                candidate
            )
            reservation_held = False

            if outcome == "shutdown":
                candidate.close()
                raise PeerManagerStateError(
                    "PeerManager stopped before outbound peer could be registered"
                )

            if outcome == "duplicate_rejected":
                candidate.close()
                raise DuplicatePeerError(
                    "Outbound connection to "
                    f"{candidate.remote_identity.node_id!r} lost duplicate resolution"
                )

            if replaced_peer is not None:
                replaced_peer.close()
                self._invoke_callback(
                    self._on_peer_disconnected, replaced_peer
                )

            self._start_reader_worker(candidate)
            self._invoke_callback(self._on_peer_connected, candidate)
            return candidate
        finally:
            if reservation_held:
                self._release_reserved_slot()

    def _peer_read_loop(self, peer: PeerConnection) -> None:
        """Read messages sequentially from one peer until disconnect or shutdown."""
        current = threading.current_thread()
        try:
            while (
                not self._shutdown_event.is_set()
                and peer.state is ConnectionState.CONNECTED
            ):
                try:
                    message = peer.recv()
                except TimeoutError:
                    continue
                except (
                    ConnectionClosedError,
                    FramingError,
                    ProtocolError,
                    OSError,
                ):
                    break

                if message is None:
                    break

                self._invoke_callback(self._on_message, peer, message)
        finally:
            removed = self._remove_peer_if_same(peer)
            peer.close()
            if removed:
                self._invoke_callback(self._on_peer_disconnected, peer)
            self._unregister_worker(current)

    def disconnect_peer(self, node_id: str) -> None:
        """Disconnect and remove the active peer with the given node_id.

        Idempotent: disconnecting an unknown or already-removed node_id is a
        harmless no-op.
        """
        if not isinstance(node_id, str):
            raise TypeError("node_id must be a string")

        with self._registry_lock:
            peer = self._peers.pop(node_id, None)

        if peer is None:
            return

        peer.close()
        self._invoke_callback(self._on_peer_disconnected, peer)

    def broadcast(
        self,
        message: Message,
        *,
        exclude_node_id: str | None = None,
    ) -> int:
        """Send a protocol message sequentially to all active peers.

        Takes a snapshot of target peers under the registry lock, releases the
        lock, and sends sequentially. Any peer whose send fails is closed and
        removed using connection-object identity checks so a newer replacement
        connection is never accidentally evicted.

        Note:
            Broadcast is not atomic, and sends are sequential in v1; a slow
            peer can delay subsequent sends up to its socket write timeout.

        Args:
            message:
                Validated protocol Message to transmit.
            exclude_node_id:
                Optional remote node_id to skip (e.g., the message's origin).

        Returns:
            Number of peers to which send() succeeded.

        Raises:
            TypeError: If message is not a Message or exclude_node_id is not
                a string or None.
        """
        if not isinstance(message, Message):
            raise TypeError("message must be a Message")
        if exclude_node_id is not None and not isinstance(
            exclude_node_id, str
        ):
            raise TypeError("exclude_node_id must be a string or None")

        with self._registry_lock:
            targets = [
                conn
                for node_id, conn in self._peers.items()
                if node_id != exclude_node_id
            ]

        sent_count = 0
        for peer in targets:
            try:
                peer.send(message)
                sent_count += 1
            except (ConnectionClosedError, OSError):
                removed = self._remove_peer_if_same(peer)
                peer.close()
                if removed:
                    self._invoke_callback(self._on_peer_disconnected, peer)

        return sent_count

    def stop(self, *, timeout: float | None = None) -> ShutdownReport:
        """Perform an idempotent, bounded graceful shutdown of the manager.

        Transitions NEW or RUNNING to STOPPED, prevents new registrations,
        closes the listening socket, pending inbound sockets, and all active
        peer connections, shuts down the handshake executor, and joins owned
        worker threads within a single overall deadline.

        If invoked from one of the manager's own reader worker threads (for
        example, inside an on_message callback), that current thread is never
        joined and is reported in ShutdownReport.deferred_self_thread.

        Args:
            timeout:
                Optional overall shutdown deadline in seconds. Defaults to the
                manager's configured shutdown_timeout.

        Returns:
            A ShutdownReport summarizing shutdown completion and resource
            cleanup.
        """
        effective_timeout = (
            self._shutdown_timeout
            if timeout is None
            else _validate_positive_timeout(timeout, "timeout")
        )
        deadline = time.monotonic() + effective_timeout
        cleanup_errors: list[str] = []

        with self._lifecycle_lock:
            if self._state is ManagerState.STOPPED:
                return ShutdownReport(
                    completed_within_deadline=True,
                    alive_workers=(),
                    active_peers_closed=0,
                    pending_sockets_closed=0,
                    cleanup_errors=(),
                )
            self._state = ManagerState.STOPPED
            server_sock = self._server_sock
            self._server_sock = None
            executor = self._handshake_executor
            self._handshake_executor = None

        self._shutdown_event.set()

        if server_sock is not None:
            try:
                server_sock.close()
            except OSError as exc:
                cleanup_errors.append(f"server socket close failed: {exc}")

        with self._pending_lock:
            pending_sockets = list(self._pending_sockets)
            self._pending_sockets.clear()
            self._pending_handshakes = 0
            pending_futures = list(self._pending_futures)

        for future in pending_futures:
            if future.cancel():
                self._release_reserved_slot()

        pending_sockets_closed = 0
        for sock in pending_sockets:
            try:
                self._close_raw_socket(sock)
                pending_sockets_closed += 1
            except Exception as exc:
                cleanup_errors.append(f"pending socket close failed: {exc}")

        with self._registry_lock:
            active_peers = list(self._peers.values())
            self._peers.clear()

        active_peers_closed = 0
        for peer in active_peers:
            try:
                peer.close()
                active_peers_closed += 1
            except Exception as exc:
                cleanup_errors.append(
                    f"peer {peer.remote_identity.node_id!r} close failed: {exc}"
                )
            self._invoke_callback(self._on_peer_disconnected, peer)

        if executor is not None:
            executor.shutdown(wait=False, cancel_futures=True)

        current = threading.current_thread()
        deferred_self: str | None = None

        with self._workers_lock:
            workers_to_join = list(self._workers)

        for worker in workers_to_join:
            if worker is current:
                deferred_self = worker.name
                continue
            remaining = max(0.0, deadline - time.monotonic())
            worker.join(timeout=remaining)

        for future in pending_futures:
            if future.done():
                continue
            remaining = max(0.0, deadline - time.monotonic())
            if remaining <= 0.0:
                break
            try:
                future.result(timeout=remaining)
            except Exception:
                pass

        alive_workers = tuple(
            worker.name
            for worker in workers_to_join
            if worker is not current and worker.is_alive()
        )
        completed = len(alive_workers) == 0

        return ShutdownReport(
            completed_within_deadline=completed,
            alive_workers=alive_workers,
            active_peers_closed=active_peers_closed,
            pending_sockets_closed=pending_sockets_closed,
            cleanup_errors=tuple(cleanup_errors),
            deferred_self_thread=deferred_self,
        )

    def __enter__(self) -> Self:
        """Start the manager when entering a context block."""
        self.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: object,
    ) -> None:
        """Stop the manager when leaving a context block."""
        self.stop()
