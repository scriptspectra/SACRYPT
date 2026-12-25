
from __future__ import annotations

import json
import socket
import threading

import pytest

from sacrypt.network.framing import (
    IncompleteReadError,
    MessageTooLargeError,
    send_frame,
)

from sacrypt.network.protocol import (
    PROTOCOL_VERSION,
    InvalidEncodingError,
    InvalidMessageError,
    Message,
    MessageType,
    UnknownMessageTypeError,
    UnsupportedVersionError,
    decode_message,
    encode_message,
    recv_message,
    send_message,
)


VALID_ATTEMPT_ID = "0123456789abcdef0123456789abcdef"


@pytest.fixture
def hello_message():
    return Message(
        MessageType.HELLO,
        {
            "node_id": "node-1",
            "network_id": "sacrypt-devnet",
            "listen_port": 5001,
            "chain_height": 0,
            "connection_attempt_id": VALID_ATTEMPT_ID,
        },
    )


@pytest.fixture
def valid_messages():
    return [
        Message(
            MessageType.HELLO,
            {
                "node_id": "node-1",
                "network_id": "sacrypt-devnet",
                "listen_port": 5001,
                "chain_height": 10,
                "connection_attempt_id": VALID_ATTEMPT_ID,
            },
        ),
        Message(
            MessageType.HELLO_ACK,
            {
                "node_id": "node-2",
                "network_id": "sacrypt-devnet",
                "listen_port": 5002,
                "chain_height": 12,
                "connection_attempt_id": VALID_ATTEMPT_ID,
            },
        ),
        Message(MessageType.PING, {"nonce": 12345}),
        Message(MessageType.PONG, {"nonce": 12345}),
        Message(MessageType.GET_PEERS, {}),
        Message(
            MessageType.PEERS,
            {
                "peers": [
                    {"host": "127.0.0.1", "port": 5001},
                    {"host": "localhost", "port": 5002},
                ]
            },
        ),
        Message(
            MessageType.NEW_TX,
            {"transaction": {"id": "tx-001", "amount": 100}},
        ),
        Message(
            MessageType.NEW_BLOCK,
            {"block": {"index": 1, "hash": "abc123"}},
        ),
        Message(MessageType.GET_BLOCKS, {"from_index": 10}),
        Message(
            MessageType.BLOCKS,
            {"blocks": [{"index": 1}, {"index": 2}]},
        ),
    ]


def test_round_trip_all_message_types(valid_messages):
    for message in valid_messages:
        assert decode_message(encode_message(message)) == message


def test_protocol_version():
    assert PROTOCOL_VERSION == 1


def test_encoding_is_deterministic():
    first = Message(MessageType.PING, {"nonce": 123})
    second = Message(MessageType.PING, {"nonce": 123})

    assert encode_message(first) == encode_message(second)


def test_utf8_encoding():
    message = Message(
        MessageType.HELLO,
        {
            "node_id": "nœud-1",
            "network_id": "sacrypt-devnet",
            "listen_port": 5001,
            "chain_height": 0,
            "connection_attempt_id": VALID_ATTEMPT_ID,
        },
    )

    encoded = encode_message(message)

    assert "nœud-1".encode() in encoded
    assert decode_message(encoded) == message


@pytest.mark.parametrize(
    "raw",
    [b"\xff\xfe", b"{bad", b'{"version":', b""],
)
def test_invalid_encoding(raw):
    with pytest.raises(InvalidEncodingError):
        decode_message(raw)


@pytest.mark.parametrize(
    "raw",
    [b"[1,2,3]", b'"hello"', b"null", b"42", b"true"],
)
def test_non_object_envelope(raw):
    with pytest.raises(InvalidMessageError):
        decode_message(raw)


@pytest.mark.parametrize(
    "constant",
    [b"NaN", b"Infinity", b"-Infinity"],
)
def test_non_standard_json_constants(constant):
    raw = (
        b'{"version":1,"type":"PING","payload":{"nonce":'
        + constant
        + b"}}"
    )

    with pytest.raises(InvalidEncodingError):
        decode_message(raw)


def test_duplicate_json_keys():
    raw = (
        b'{"version":1,"type":"PING",'
        b'"payload":{"nonce":1,"nonce":2}}'
    )

    with pytest.raises(InvalidEncodingError):
        decode_message(raw)


def test_extra_envelope_key():
    raw = (
        b'{"version":1,"type":"PING",'
        b'"payload":{"nonce":1},"admin":true}'
    )

    with pytest.raises(InvalidMessageError):
        decode_message(raw)


def test_missing_envelope_key():
    raw = b'{"version":1,"type":"PING"}'

    with pytest.raises(InvalidMessageError):
        decode_message(raw)


def test_unsupported_version():
    raw = b'{"version":99,"type":"PING","payload":{"nonce":1}}'

    with pytest.raises(UnsupportedVersionError):
        decode_message(raw)


def test_boolean_version():
    raw = b'{"version":true,"type":"PING","payload":{"nonce":1}}'

    with pytest.raises(InvalidMessageError):
        decode_message(raw)


def test_string_version():
    raw = b'{"version":"1","type":"PING","payload":{"nonce":1}}'

    with pytest.raises(InvalidMessageError):
        decode_message(raw)


def test_unknown_message_type():
    raw = b'{"version":1,"type":"DROP_TABLE","payload":{}}'

    with pytest.raises(UnknownMessageTypeError):
        decode_message(raw)


def test_non_string_message_type():
    raw = b'{"version":1,"type":123,"payload":{}}'

    with pytest.raises(InvalidMessageError):
        decode_message(raw)


def test_outgoing_unsupported_version():
    with pytest.raises(UnsupportedVersionError):
        Message(MessageType.PING, {"nonce": 1}, version=99)


def test_outgoing_boolean_version():
    with pytest.raises(InvalidMessageError):
        Message(MessageType.PING, {"nonce": 1}, version=True)


def test_outgoing_unknown_type():
    with pytest.raises(UnknownMessageTypeError):
        Message("UNKNOWN", {})


def test_outgoing_invalid_payload_type():
    with pytest.raises(InvalidMessageError):
        Message(MessageType.PING, [])


def test_outgoing_nan():
    with pytest.raises(InvalidMessageError):
        Message(
            MessageType.NEW_TX,
            {"transaction": {"amount": float("nan")}},
        )


def test_payload_defensive_copy():
    original = {"nonce": 123}
    message = Message(MessageType.PING, original)

    original["nonce"] = 999

    assert message.payload["nonce"] == 123


def test_payload_immutable():
    message = Message(MessageType.PING, {"nonce": 123})

    with pytest.raises(TypeError):
        message.payload["nonce"] = 456


def test_nested_payload_immutable():
    message = Message(
        MessageType.PEERS,
        {"peers": [{"host": "localhost", "port": 5001}]},
    )

    with pytest.raises(TypeError):
        message.payload["peers"][0]["host"] = "evil"


@pytest.mark.parametrize(
    "port",
    [0, -1, 65536, True, "5001", None],
)
def test_invalid_hello_port(port):
    with pytest.raises(InvalidMessageError):
        Message(
            MessageType.HELLO,
            {
                "node_id": "node-1",
                "network_id": "sacrypt-devnet",
                "listen_port": port,
                "chain_height": 0,
                "connection_attempt_id": VALID_ATTEMPT_ID,
            },
        )


def test_missing_hello_node_id():
    with pytest.raises(InvalidMessageError):
        Message(
            MessageType.HELLO,
            {
                "network_id": "sacrypt-devnet",
                "listen_port": 5001,
                "chain_height": 0,
                "connection_attempt_id": VALID_ATTEMPT_ID,
            },
        )


@pytest.mark.parametrize("node_id", ["", " ", None, 123])
def test_invalid_node_id(node_id):
    with pytest.raises(InvalidMessageError):
        Message(
            MessageType.HELLO,
            {
                "node_id": node_id,
                "network_id": "sacrypt-devnet",
                "listen_port": 5001,
                "chain_height": 0,
                "connection_attempt_id": VALID_ATTEMPT_ID,
            },
        )


@pytest.mark.parametrize("height", [-1, True, "10", None])
def test_invalid_chain_height(height):
    with pytest.raises(InvalidMessageError):
        Message(
            MessageType.HELLO,
            {
                "node_id": "node-1",
                "network_id": "sacrypt-devnet",
                "listen_port": 5001,
                "chain_height": height,
                "connection_attempt_id": VALID_ATTEMPT_ID,
            },
        )


def test_extra_hello_payload_field():
    with pytest.raises(InvalidMessageError):
        Message(
            MessageType.HELLO,
            {
                "node_id": "node-1",
                "network_id": "sacrypt-devnet",
                "listen_port": 5001,
                "chain_height": 0,
                "connection_attempt_id": VALID_ATTEMPT_ID,
                "admin": True,
            },
        )


@pytest.mark.parametrize("msg_type", [MessageType.HELLO, MessageType.HELLO_ACK])
def test_missing_connection_attempt_id_rejected(msg_type):
    with pytest.raises(InvalidMessageError):
        Message(
            msg_type,
            {
                "node_id": "node-1",
                "network_id": "sacrypt-devnet",
                "listen_port": 5001,
                "chain_height": 0,
            },
        )


@pytest.mark.parametrize("msg_type", [MessageType.HELLO, MessageType.HELLO_ACK])
@pytest.mark.parametrize(
    "bad_attempt_id",
    [
        "",
        "0123456789abcdef",
        "0123456789abcdef0123456789abcdef00",
        "0123456789ABCDEF0123456789abcdef",
        "0x0123456789abcdef0123456789abcd",
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        " 123456789abcdef0123456789abcdef",
        12345,
        None,
    ],
)
def test_invalid_connection_attempt_id_rejected(msg_type, bad_attempt_id):
    with pytest.raises(InvalidMessageError):
        Message(
            msg_type,
            {
                "node_id": "node-1",
                "network_id": "sacrypt-devnet",
                "listen_port": 5001,
                "chain_height": 0,
                "connection_attempt_id": bad_attempt_id,
            },
        )


@pytest.mark.parametrize("nonce", [-1, True, "123", None, 1.5])
def test_invalid_nonce(nonce):
    with pytest.raises(InvalidMessageError):
        Message(MessageType.PING, {"nonce": nonce})


def test_missing_nonce():
    with pytest.raises(InvalidMessageError):
        Message(MessageType.PING, {})


def test_extra_nonce_field():
    with pytest.raises(InvalidMessageError):
        Message(MessageType.PING, {"nonce": 123, "extra": True})


def test_get_peers_requires_empty_payload():
    with pytest.raises(InvalidMessageError):
        Message(MessageType.GET_PEERS, {"unexpected": True})


def test_peers_requires_list():
    with pytest.raises(InvalidMessageError):
        Message(MessageType.PEERS, {"peers": "localhost"})


def test_peer_requires_host_and_port():
    with pytest.raises(InvalidMessageError):
        Message(
            MessageType.PEERS,
            {"peers": [{"host": "localhost"}]},
        )


def test_peer_invalid_port():
    with pytest.raises(InvalidMessageError):
        Message(
            MessageType.PEERS,
            {"peers": [{"host": "localhost", "port": 70000}]},
        )


def test_peer_extra_field():
    with pytest.raises(InvalidMessageError):
        Message(
            MessageType.PEERS,
            {
                "peers": [
                    {
                        "host": "localhost",
                        "port": 5001,
                        "trusted": True,
                    }
                ]
            },
        )


def test_peer_non_object():
    with pytest.raises(InvalidMessageError):
        Message(MessageType.PEERS, {"peers": ["localhost"]})


@pytest.mark.parametrize(
    "msg_type,field",
    [
        (MessageType.NEW_TX, "transaction"),
        (MessageType.NEW_BLOCK, "block"),
    ],
)
def test_transaction_and_block_require_objects(msg_type, field):
    with pytest.raises(InvalidMessageError):
        Message(msg_type, {field: "invalid"})


def test_new_tx_extra_field():
    with pytest.raises(InvalidMessageError):
        Message(
            MessageType.NEW_TX,
            {"transaction": {}, "extra": True},
        )


def test_new_block_missing_field():
    with pytest.raises(InvalidMessageError):
        Message(MessageType.NEW_BLOCK, {})


@pytest.mark.parametrize("index", [-1, True, "1", None])
def test_invalid_get_blocks_index(index):
    with pytest.raises(InvalidMessageError):
        Message(MessageType.GET_BLOCKS, {"from_index": index})


def test_blocks_requires_list():
    with pytest.raises(InvalidMessageError):
        Message(MessageType.BLOCKS, {"blocks": {}})


def test_blocks_reject_non_object_entries():
    with pytest.raises(InvalidMessageError):
        Message(
            MessageType.BLOCKS,
            {"blocks": [{"index": 1}, "invalid"]},
        )


def test_blocks_extra_field():
    with pytest.raises(InvalidMessageError):
        Message(
            MessageType.BLOCKS,
            {"blocks": [], "extra": True},
        )


def test_real_tcp_message_exchange(hello_message):
    client, server = socket.socketpair()

    received = []
    errors = []

    hello_ack = Message(
        MessageType.HELLO_ACK,
        {
            "node_id": "server-node",
            "network_id": "sacrypt-devnet",
            "listen_port": 5002,
            "chain_height": 0,
            "connection_attempt_id": VALID_ATTEMPT_ID,
        },
    )

    ping = Message(MessageType.PING, {"nonce": 987654})
    pong = Message(MessageType.PONG, {"nonce": 987654})

    def server_worker():
        try:
            received.append(recv_message(server))
            send_message(server, hello_ack)

            received.append(recv_message(server))
            send_message(server, pong)

        except Exception as exc:
            errors.append(exc)

        finally:
            server.close()

    thread = threading.Thread(target=server_worker, daemon=True)
    thread.start()

    try:
        send_message(client, hello_message)
        assert recv_message(client) == hello_ack

        send_message(client, ping)
        assert recv_message(client) == pong

    finally:
        client.close()
        thread.join(timeout=3)

    assert not thread.is_alive()
    assert errors == []
    assert received == [hello_message, ping]


def test_clean_eof():
    client, server = socket.socketpair()

    try:
        client.close()
        assert recv_message(server) is None
    finally:
        server.close()


def test_oversized_frame_propagates():
    client, server = socket.socketpair()

    def sender():
        try:
            send_frame(client, b"x" * 100)
        finally:
            client.close()

    thread = threading.Thread(target=sender, daemon=True)
    thread.start()

    try:
        with pytest.raises(MessageTooLargeError):
            recv_message(server, max_message_size=10)
    finally:
        server.close()
        thread.join(timeout=3)


def test_truncated_frame_propagates():
    client, server = socket.socketpair()

    try:
        client.sendall(b"\x00\x00\x00\x0aabc")
        client.close()

        with pytest.raises(IncompleteReadError):
            recv_message(server)
    finally:
        server.close()


def test_encode_rejects_non_message():
    with pytest.raises(TypeError):
        encode_message("invalid")


def test_decode_rejects_non_bytes():
    with pytest.raises(TypeError):
        decode_message('{"version":1}')


def test_round_trip_preserves_version(hello_message):
    decoded = decode_message(encode_message(hello_message))
    assert decoded.version == PROTOCOL_VERSION


def test_round_trip_preserves_type(hello_message):
    decoded = decode_message(encode_message(hello_message))
    assert decoded.msg_type == MessageType.HELLO


def test_encoded_message_is_valid_json(hello_message):
    parsed = json.loads(encode_message(hello_message))

    assert parsed["version"] == 1
    assert parsed["type"] == "HELLO"
    assert isinstance(parsed["payload"], dict)


def test_message_rejects_top_level_non_string_dict_key():
    with pytest.raises(InvalidMessageError):
        Message(MessageType.PING, {1: 123})


def test_message_rejects_nested_non_string_dict_key():
    with pytest.raises(InvalidMessageError):
        Message(
            MessageType.NEW_TX,
            {"transaction": {"inputs": [{1: "bad_key"}]}},
        )
