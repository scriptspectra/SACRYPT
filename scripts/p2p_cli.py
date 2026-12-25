"""Interactive CLI for testing the SACRYPT TCP P2P protocol from the terminal.

Modes:
    node    Run a live SACRYPT PeerManager node that logs events and responds
            to PING and GET_PEERS messages.
    client  Connect to a running SACRYPT node and send protocol messages
            interactively (like Postman/curl for SACRYPT over TCP).
    attack  Send malformed, oversized, HTTP, or wrong-network frames to a
            running node to observe protocol/framing defenses live.
"""

from __future__ import annotations

import argparse
import json
import socket
import struct
import sys
import time
from pathlib import Path
from typing import Any

# Ensure the repository root is importable when invoked as `python scripts/p2p_cli.py`.
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from sacrypt.network.connection import PeerConnection
from sacrypt.network.framing import HEADER_FORMAT, send_frame
from sacrypt.network.handshake import (
    NodeIdentity,
    perform_outbound_handshake,
)
from sacrypt.network.peer_manager import PeerManager
from sacrypt.network.protocol import (
    Message,
    MessageType,
    encode_message,
)


def _format_wire_preview(message: Message) -> str:
    """Return a readable preview of the 4-byte length prefix and JSON payload."""
    payload_bytes = encode_message(message)
    header_bytes = struct.pack(HEADER_FORMAT, len(payload_bytes))
    return (
        f"header=0x{header_bytes.hex()} ({len(payload_bytes)} bytes) | "
        f"body={payload_bytes.decode('utf-8')}"
    )


def _parse_endpoint(raw: str) -> tuple[str, int]:
    """Parse a host:port endpoint string."""
    if ":" not in raw:
        raise ValueError(f"Expected host:port, got {raw!r}")
    host, port_str = raw.rsplit(":", 1)
    return host, int(port_str)


def _run_node(args: argparse.Namespace) -> int:
    """Start a live SACRYPT node and log all peer activity until Ctrl+C."""
    identity = NodeIdentity(
        node_id=args.id,
        network_id=args.network,
        listen_port=args.port,
        chain_height=args.height,
    )

    manager_ref: list[PeerManager] = []

    def on_connected(peer: PeerConnection) -> None:
        print(
            f"[CONNECTED]    peer={peer.remote_identity.node_id} "
            f"dir={peer.direction.value} "
            f"addr={peer.remote_address[0]}:{peer.remote_address[1]} "
            f"attempt={peer.connection_attempt_id.hex()[:12]}..."
        )

    def on_disconnected(peer: PeerConnection) -> None:
        print(
            f"[DISCONNECTED] peer={peer.remote_identity.node_id} "
            f"attempt={peer.connection_attempt_id.hex()[:12]}..."
        )

    def on_message(peer: PeerConnection, msg: Message) -> None:
        print(
            f"[RECV]         from={peer.remote_identity.node_id} "
            f"type={msg.msg_type.value} payload={dict(msg.payload)}"
        )
        if msg.msg_type is MessageType.PING:
            pong = Message(MessageType.PONG, {"nonce": msg.payload["nonce"]})
            peer.send(pong)
            print(f"[AUTO-REPLY]   to={peer.remote_identity.node_id} PONG")
        elif msg.msg_type is MessageType.GET_PEERS and manager_ref:
            peers_list = [
                {"host": "127.0.0.1", "port": p.listen_port}
                for p in manager_ref[0].get_peers()
            ]
            reply = Message(MessageType.PEERS, {"peers": peers_list})
            peer.send(reply)
            print(
                f"[AUTO-REPLY]   to={peer.remote_identity.node_id} "
                f"PEERS ({len(peers_list)} peers)"
            )

    manager = PeerManager(
        identity,
        host=args.host,
        max_peers=args.max_peers,
        read_timeout=0.5,
        on_message=on_message,
        on_peer_connected=on_connected,
        on_peer_disconnected=on_disconnected,
    )
    manager_ref.append(manager)

    bound_host, bound_port = manager.start()
    print(
        f"SACRYPT node {identity.node_id!r} listening on "
        f"{bound_host}:{bound_port} (network={identity.network_id})"
    )

    for endpoint in args.connect:
        peer_host, peer_port = _parse_endpoint(endpoint)
        try:
            conn = manager.connect_to_peer(peer_host, peer_port)
            print(
                f"[DIALED]       connected to {conn.remote_identity.node_id} "
                f"at {peer_host}:{peer_port}"
            )
        except Exception as exc:
            print(f"[DIAL FAILED]  {peer_host}:{peer_port} -> {exc}")

    print("Press Ctrl+C to shut down cleanly.\n")
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nShutting down...")
        report = manager.stop(timeout=3.0)
        print(f"ShutdownReport: {report}")
    return 0


def _print_client_help() -> None:
    print(
        "Commands:\n"
        "  ping [nonce]            Send PING and wait for PONG\n"
        "  get_peers               Send GET_PEERS and wait for PEERS\n"
        "  new_tx <json_obj>       Send NEW_TX (e.g. new_tx {\"id\":\"tx1\",\"amount\":10})\n"
        "  new_block <json_obj>    Send NEW_BLOCK (e.g. new_block {\"index\":1})\n"
        "  get_blocks <from_idx>   Send GET_BLOCKS (e.g. get_blocks 0)\n"
        "  recv                    Wait for one incoming message\n"
        "  help                    Show this help\n"
        "  quit                    Disconnect and exit"
    )


def _run_client(args: argparse.Namespace) -> int:
    """Connect interactively to a SACRYPT node and send protocol messages."""
    local = NodeIdentity(
        node_id=args.id,
        network_id=args.network,
        listen_port=args.listen_port,
        chain_height=0,
    )

    print(f"Connecting to {args.host}:{args.port} as {local.node_id!r}...")
    with PeerConnection.connect(
        args.host,
        args.port,
        local,
        connect_timeout=3.0,
        handshake_timeout=3.0,
        read_timeout=2.0,
    ) as conn:
        print(
            f"Handshake OK!\n"
            f"  remote_node  = {conn.remote_identity.node_id}\n"
            f"  network_id   = {conn.remote_identity.network_id}\n"
            f"  chain_height = {conn.remote_identity.chain_height}\n"
            f"  attempt_id   = {conn.connection_attempt_id.hex()}\n"
        )
        _print_client_help()

        while True:
            try:
                raw_line = input("\nsacrypt> ").strip()
            except (EOFError, KeyboardInterrupt):
                print("\nDisconnecting.")
                break

            if not raw_line:
                continue

            parts = raw_line.split(maxsplit=1)
            cmd = parts[0].lower()
            rest = parts[1] if len(parts) > 1 else ""

            try:
                if cmd in ("quit", "exit"):
                    break
                if cmd == "help":
                    _print_client_help()
                    continue
                if cmd == "recv":
                    reply = conn.recv()
                    print(f"[RECV] {reply}")
                    continue

                expect_reply = False
                if cmd == "ping":
                    nonce = int(rest) if rest else int(time.time()) % 100_000
                    msg = Message(MessageType.PING, {"nonce": nonce})
                    expect_reply = True
                elif cmd == "get_peers":
                    msg = Message(MessageType.GET_PEERS, {})
                    expect_reply = True
                elif cmd == "new_tx":
                    tx_obj: Any = json.loads(rest) if rest else {"id": "tx-1", "amount": 10}
                    msg = Message(MessageType.NEW_TX, {"transaction": tx_obj})
                elif cmd == "new_block":
                    blk_obj: Any = json.loads(rest) if rest else {"index": 1, "hash": "0" * 64}
                    msg = Message(MessageType.NEW_BLOCK, {"block": blk_obj})
                elif cmd == "get_blocks":
                    from_idx = int(rest) if rest else 0
                    msg = Message(MessageType.GET_BLOCKS, {"from_index": from_idx})
                else:
                    print(f"Unknown command: {cmd!r}. Type 'help' for commands.")
                    continue

                print(f"[WIRE OUT] {_format_wire_preview(msg)}")
                conn.send(msg)

                if expect_reply:
                    reply = conn.recv()
                    if reply is None:
                        print("[EOF] Remote node closed the connection.")
                        break
                    print(f"[WIRE IN]  {_format_wire_preview(reply)}")
                    print(f"[PARSED]   {reply.msg_type.value} {dict(reply.payload)}")
            except Exception as exc:
                print(f"[ERROR] {type(exc).__name__}: {exc}")

    return 0


def _run_attack(args: argparse.Namespace) -> int:
    """Send an adversarial payload to observe framing/protocol defenses."""
    sock = socket.create_connection((args.host, args.port), timeout=2.0)
    sock.settimeout(2.0)
    try:
        if args.scenario == "http":
            raw = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
            print(f"[ATTACK: http] Sending {raw!r} (first 4 bytes 'GET ' = 1,195,725,856 bytes)")
            sock.sendall(raw)
        elif args.scenario == "oversized":
            raw = struct.pack(HEADER_FORMAT, 0xFFFFFFFF)
            print("[ATTACK: oversized] Sending 4-byte length header 0xFFFFFFFF (4.29 GB)")
            sock.sendall(raw)
        elif args.scenario == "bad_json":
            print("[ATTACK: bad_json] Completing handshake first, then sending malformed JSON...")
            perform_outbound_handshake(
                sock,
                NodeIdentity("attacker-node", args.network, 5998),
                timeout=2.0,
            )
            send_frame(sock, b"{not valid json")
            print("[ATTACK: bad_json] Malformed frame sent.")
        elif args.scenario == "wrong_network":
            print("[ATTACK: wrong_network] Sending HELLO with network_id='wrong-net'...")
            try:
                perform_outbound_handshake(
                    sock,
                    NodeIdentity("attacker-node", "wrong-net", 5998),
                    timeout=1.0,
                )
            except Exception as exc:
                print(f"[RESULT] Handshake rejected as expected: {type(exc).__name__}: {exc}")
                return 0

        try:
            response = sock.recv(1024)
            print(f"[RESULT] Server response bytes: {response!r} (empty b'' means server closed socket)")
        except OSError as exc:
            print(f"[RESULT] Connection closed/reset by server: {type(exc).__name__}: {exc}")
    finally:
        sock.close()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="SACRYPT P2P Protocol CLI (Postman-style TCP tester)"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_node = sub.add_parser("node", help="Run a live SACRYPT node")
    p_node.add_argument("--id", default="node-a", help="Node ID (default: node-a)")
    p_node.add_argument("--host", default="127.0.0.1", help="Bind host")
    p_node.add_argument("--port", type=int, default=5001, help="Listen port")
    p_node.add_argument("--network", default="sacrypt-devnet", help="Network ID")
    p_node.add_argument("--height", type=int, default=0, help="Initial chain height")
    p_node.add_argument("--max-peers", type=int, default=16, help="Max peers")
    p_node.add_argument(
        "--connect",
        action="append",
        default=[],
        help="Optional peer host:port to dial on startup (repeatable)",
    )

    p_client = sub.add_parser("client", help="Interactive SACRYPT protocol client")
    p_client.add_argument("--host", default="127.0.0.1", help="Target node host")
    p_client.add_argument("--port", type=int, default=5001, help="Target node port")
    p_client.add_argument("--id", default="cli-client", help="Client node ID")
    p_client.add_argument("--listen-port", type=int, default=5999, help="Advertised port")
    p_client.add_argument("--network", default="sacrypt-devnet", help="Network ID")

    p_attack = sub.add_parser("attack", help="Send adversarial probes to a node")
    p_attack.add_argument(
        "scenario",
        choices=["http", "oversized", "bad_json", "wrong_network"],
        help="Adversarial scenario to run",
    )
    p_attack.add_argument("--host", default="127.0.0.1", help="Target node host")
    p_attack.add_argument("--port", type=int, default=5001, help="Target node port")
    p_attack.add_argument("--network", default="sacrypt-devnet", help="Network ID")

    args = parser.parse_args()
    if args.command == "node":
        return _run_node(args)
    if args.command == "client":
        return _run_client(args)
    return _run_attack(args)


if __name__ == "__main__":
    raise SystemExit(main())
