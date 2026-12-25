# SACRYPT Networking Specification (Stage 3.3)

## 1. Component Responsibilities

| Module | Responsibility |
|---|---|
| `sacrypt/network/framing.py` | 4-byte unsigned big-endian length-prefixed TCP framing, exact reads, max payload enforcement, thread-safe writes. |
| `sacrypt/network/protocol.py` | Versioned JSON application envelope (`version=1`), strict payload schemas, duplicate-key and `NaN`/`Infinity` rejection, deep payload immutability. |
| `sacrypt/network/handshake.py` | `NodeIdentity`, 128-bit `connection_attempt_id` generation/encoding/validation, outbound (`HELLO` -> `HELLO_ACK`) and inbound (`HELLO` -> validate -> `HELLO_ACK`) handshakes with timeout restoration. |
| `sacrypt/network/connection.py` | `PeerConnection` owning a single handshaked TCP socket, independent read/write/state/close locks, monotonic `last_seen` tracking, idempotent shutdown, and timeout propagation without closing healthy peers. |
| `sacrypt/network/peer_manager.py` | Multi-peer TCP listener, bounded inbound handshake worker pool, atomic admission control, deterministic duplicate resolution, per-peer reader workers, sequential broadcast, and bounded graceful shutdown. |

---

## 2. Connection-Attempt ID Format

Every outbound TCP connection attempt generates a unique 128-bit identifier using Python's `secrets.token_bytes(16)`.

- **Internal representation:** `bytes` of length exactly `16` (`CONNECTION_ATTEMPT_ID_BYTES = 16`).
- **Wire representation (JSON):** Exactly `32` lowercase hexadecimal characters (`[0-9a-f]{32}`).
- **Strict validation:** Uppercase hex, `0x` prefixes, whitespace, wrong lengths, empty strings, and non-string values are rejected without silent normalization.
- **Scope & non-goal:** Identifies one physical TCP connection attempt for deterministic duplicate resolution. It is **not** a cryptographic authentication credential.

---

## 3. Handshake Protocol (`HELLO` / `HELLO_ACK`)

Protocol version remains `1` during pre-release v0.1 development. Both `HELLO` and `HELLO_ACK` strictly require:
```json
{
  "node_id": "node-a",
  "network_id": "sacrypt-devnet",
  "listen_port": 5001,
  "chain_height": 0,
  "connection_attempt_id": "0123456789abcdef0123456789abcdef"
}
```

1. **Outbound initiator** generates (or uses explicit) 16-byte `connection_attempt_id`, sends `HELLO`, awaits `HELLO_ACK`, verifies `network_id`, rejects self-connection (`remote.node_id == local.node_id`), and rejects mismatched echoed `connection_attempt_id` (`AttemptIdMismatchError`).
2. **Inbound responder** awaits `HELLO`, validates schema, `network_id`, non-self `node_id`, and `connection_attempt_id`, and **only then** replies with `HELLO_ACK` echoing the exact same `connection_attempt_id`.
3. Both sides restore the socket's prior timeout in `finally:` and expose `peer.connection_attempt_id` on `PeerConnection`.

---

## 4. Duplicate-Connection Resolution Algorithm

For every remote `node_id`, `PeerManager` maintains at most one active registered `PeerConnection`.

When a new handshaked `candidate` arrives for a `remote_id` that already has an `existing` registered connection:
1. Acquire `_lifecycle_lock` -> `_registry_lock`.
2. Compare `candidate.connection_attempt_id < existing.connection_attempt_id` (standard byte-order lexicographic comparison over 16 bytes, equivalent to 32-char lowercase hex comparison).
3. **If `candidate` is smaller:** atomically replace `_peers[remote_id] = candidate`. Outside locks, close `existing`, invoke `on_peer_disconnected(existing)`, start `candidate`'s reader worker, and invoke `on_peer_connected(candidate)`.
4. **If `existing` is smaller or equal:** leave `existing` untouched and close `candidate` outside locks without firing `on_peer_disconnected(candidate)`.

Because both Node A and Node B observe the exact same two `connection_attempt_id` values for simultaneous A->B and B->A TCP connections, both nodes independently converge on the exact same physical connection.

All peer removals (`_remove_peer_if_same`) check object identity (`_peers.get(node_id) is peer`), guaranteeing that a stale reader worker or broadcast error for a replaced connection can never evict its replacement.

---

## 5. Admission-Control Model

`PeerManager` maintains `_peers` and `_reserved_slots` under `_registry_lock`, enforcing:
```text
len(_peers) + _reserved_slots <= max_peers
```

- Capacity is reserved atomically **before** starting an inbound or outbound handshake.
- Every reservation has exactly one terminal outcome: consumed by registration, released on duplicate rejection, released on handshake/connect failure, or released on cancellation/shutdown.
- Inbound handshakes are additionally bounded by `max_pending_handshakes` and a fixed-size `ThreadPoolExecutor(max_workers=handshake_workers)`. Pending inbound sockets are tracked in `_pending_sockets` so `stop()` closes them immediately.

---

## 6. Thread Ownership & Lock Ordering

**Owned threads:**
- 1 accept worker (`sacrypt-accept-<node_id>`)
- Bounded handshake worker pool (`sacrypt-hs-<node_id>_*`, size `handshake_workers`)
- 1 reader worker per registered peer (`sacrypt-reader-<local_id>-<remote_id>`)

**Lock hierarchy (strict acquisition order):**
```text
_lifecycle_lock -> _registry_lock -> _pending_lock -> _workers_lock
```

**Deadlock-prevention rules:**
- No blocking socket I/O while holding any manager lock.
- No application callback execution while holding any manager lock.
- No `thread.join()` while holding any manager lock.
- No manager lock acquisition while holding `PeerConnection` private locks.

---

## 7. Lifecycle State Machine

```text
NEW --start()--> RUNNING --stop()--> STOPPED
NEW --stop()---> STOPPED
```

- `start()` is valid only in `NEW` (restart is unsupported).
- `connect_to_peer()` is valid only in `RUNNING`.
- `stop()` is idempotent in all states.
- Any failure during `start()` cleans up partially allocated resources and transitions to `STOPPED`.

---

## 8. Callback Execution & Broadcast Semantics

- `on_message(peer, message)` runs on that peer's reader worker, preserving strict per-peer receive order (no global cross-peer ordering).
- Ordinary `Exception`s raised by callbacks are logged and do not disconnect the peer or affect other reader workers. Callbacks must execute promptly to avoid stalling reads or shutdown.
- `on_peer_disconnected(peer)` is invoked at most once per registered connection; candidates rejected prior to registration never trigger it.
- `broadcast(message, exclude_node_id=...)` snapshots targets under `_registry_lock`, releases the lock, sends sequentially, evicts failed peers using object-identity checks, and returns the successful send count.

---

## 9. Bounded Graceful Shutdown Protocol

`stop(timeout=...) -> ShutdownReport` uses one overall monotonic deadline:
1. Atomically transition to `STOPPED` under `_lifecycle_lock`.
2. Set `_shutdown_event`.
3. Close the listening socket.
4. Cancel queued handshake futures (releasing their admission reservations) and close all pending inbound sockets.
5. Pop and close all registered peers, firing `on_peer_disconnected`.
6. Shut down the handshake executor (`wait=False, cancel_futures=True`).
7. Join tracked workers using the remaining deadline, **never joining `threading.current_thread()`** (if invoked from a reader callback, that thread is recorded in `deferred_self_thread`).
8. Return `ShutdownReport` with `completed_within_deadline`, `alive_workers`, `active_peers_closed`, `pending_sockets_closed`, `cleanup_errors`, and `deferred_self_thread`.

---

## 10. Known Limitations (v1)

- **Unauthenticated peer identities:** `node_id` is self-advertised; cryptographic peer authentication (Ed25519 challenge-response) is planned for a later stage.
- **No automatic peer discovery or reconnection:** Out of scope for Stage 3.3.
- **No peer reputation / rate limiting:** Malformed frames disconnect the peer, but IP-level connection flooding is only bounded by `max_pending_handshakes` and `max_peers`.
- **Sequential broadcast:** A slow peer can delay sends to subsequent peers until its socket write fails or completes.
- **Slow application callbacks:** Python cannot forcibly kill threads; a callback blocking past `shutdown_timeout` is reported in `ShutdownReport.alive_workers`.
- **DNS resolution timeout:** `socket.create_connection()` DNS lookup may not be strictly bounded by `connect_timeout` on all OSes.
