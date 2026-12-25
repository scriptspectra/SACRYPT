from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Any

from sacrypt.network.framing import (
    DEFAULT_MAX_MESSAGE_SIZE,
    recv_frame,
    send_frame,
)

PROTOCOL_VERSION = 1

CONNECTION_ATTEMPT_ID_BYTES = 16
CONNECTION_ATTEMPT_ID_HEX_LENGTH = CONNECTION_ATTEMPT_ID_BYTES * 2
_LOWERCASE_HEX_CHARS = frozenset("0123456789abcdef")

MAX_NODE_ID_LENGTH = 128
MAX_NETWORK_ID_LENGTH = 128
MAX_PEERS_PER_MESSAGE = 1000
MAX_BLOCKS_PER_MESSAGE = 500
MAX_HOST_LENGTH = 255


class MessageType(str, Enum):
    HELLO = "HELLO"
    HELLO_ACK = "HELLO_ACK"
    PING = "PING"
    PONG = "PONG"
    GET_PEERS = "GET_PEERS"
    PEERS = "PEERS"
    NEW_TX = "NEW_TX"
    NEW_BLOCK = "NEW_BLOCK"
    GET_BLOCKS = "GET_BLOCKS"
    BLOCKS = "BLOCKS"


class ProtocolError(Exception):
    pass


class InvalidEncodingError(ProtocolError):
    pass


class UnsupportedVersionError(ProtocolError):
    pass


class UnknownMessageTypeError(ProtocolError):
    pass


class InvalidMessageError(ProtocolError):
    pass


def _require_exact_keys(
    value: dict[str, Any],
    expected: set[str],
    context: str,
) -> None:
    actual = set(value)

    if actual != expected:
        missing = expected - actual
        unexpected = actual - expected

        raise InvalidMessageError(
            f"{context}: missing={sorted(missing)}, "
            f"unexpected={sorted(unexpected)}"
        )


def _require_non_empty_string(
    value: Any,
    field_name: str,
    max_length: int,
) -> None:
    if not isinstance(value, str):
        raise InvalidMessageError(f"{field_name} must be a string")

    if not value.strip():
        raise InvalidMessageError(f"{field_name} cannot be empty")

    if len(value) > max_length:
        raise InvalidMessageError(f"{field_name} is too long")


def _require_non_negative_integer(
    value: Any,
    field_name: str,
) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise InvalidMessageError(f"{field_name} must be an integer")

    if value < 0:
        raise InvalidMessageError(f"{field_name} cannot be negative")


def _require_port(value: Any, field_name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise InvalidMessageError(f"{field_name} must be an integer")

    if not 1 <= value <= 65535:
        raise InvalidMessageError(f"{field_name} must be between 1 and 65535")


def _require_connection_attempt_id(value: Any, field_name: str) -> None:
    """Validate a canonical 128-bit connection-attempt ID encoded as lowercase hex."""
    if not isinstance(value, str):
        raise InvalidMessageError(f"{field_name} must be a string")

    if len(value) != CONNECTION_ATTEMPT_ID_HEX_LENGTH:
        raise InvalidMessageError(
            f"{field_name} must be exactly {CONNECTION_ATTEMPT_ID_HEX_LENGTH} "
            "lowercase hexadecimal characters"
        )

    if any(ch not in _LOWERCASE_HEX_CHARS for ch in value):
        raise InvalidMessageError(
            f"{field_name} must contain only lowercase hexadecimal characters"
        )


def _validate_peer(peer: Any, index: int) -> None:
    if not isinstance(peer, dict):
        raise InvalidMessageError(f"peers[{index}] must be an object")

    _require_exact_keys(
        peer,
        {"host", "port"},
        f"peers[{index}]",
    )

    _require_non_empty_string(
        peer["host"],
        f"peers[{index}].host",
        MAX_HOST_LENGTH,
    )

    _require_port(peer["port"], f"peers[{index}].port")


def _validate_payload(
    msg_type: MessageType,
    payload: Any,
) -> None:
    if not isinstance(payload, dict):
        raise InvalidMessageError("Payload must be an object")

    if msg_type in {MessageType.HELLO, MessageType.HELLO_ACK}:
        _require_exact_keys(
            payload,
            {
                "node_id",
                "network_id",
                "listen_port",
                "chain_height",
                "connection_attempt_id",
            },
            msg_type.value,
        )

        _require_non_empty_string(
            payload["node_id"],
            "node_id",
            MAX_NODE_ID_LENGTH,
        )

        _require_non_empty_string(
            payload["network_id"],
            "network_id",
            MAX_NETWORK_ID_LENGTH,
        )

        _require_port(payload["listen_port"], "listen_port")

        _require_non_negative_integer(
            payload["chain_height"],
            "chain_height",
        )

        _require_connection_attempt_id(
            payload["connection_attempt_id"],
            "connection_attempt_id",
        )

    elif msg_type in {MessageType.PING, MessageType.PONG}:
        _require_exact_keys(payload, {"nonce"}, msg_type.value)
        _require_non_negative_integer(payload["nonce"], "nonce")

    elif msg_type == MessageType.GET_PEERS:
        _require_exact_keys(payload, set(), msg_type.value)

    elif msg_type == MessageType.PEERS:
        _require_exact_keys(payload, {"peers"}, msg_type.value)

        peers = payload["peers"]

        if not isinstance(peers, list):
            raise InvalidMessageError("peers must be a list")

        if len(peers) > MAX_PEERS_PER_MESSAGE:
            raise InvalidMessageError("Too many peers")

        for index, peer in enumerate(peers):
            _validate_peer(peer, index)

    elif msg_type == MessageType.NEW_TX:
        _require_exact_keys(payload, {"transaction"}, msg_type.value)

        if not isinstance(payload["transaction"], dict):
            raise InvalidMessageError("transaction must be an object")

    elif msg_type == MessageType.NEW_BLOCK:
        _require_exact_keys(payload, {"block"}, msg_type.value)

        if not isinstance(payload["block"], dict):
            raise InvalidMessageError("block must be an object")

    elif msg_type == MessageType.GET_BLOCKS:
        _require_exact_keys(payload, {"from_index"}, msg_type.value)

        _require_non_negative_integer(
            payload["from_index"],
            "from_index",
        )

    elif msg_type == MessageType.BLOCKS:
        _require_exact_keys(payload, {"blocks"}, msg_type.value)

        blocks = payload["blocks"]

        if not isinstance(blocks, list):
            raise InvalidMessageError("blocks must be a list")

        if len(blocks) > MAX_BLOCKS_PER_MESSAGE:
            raise InvalidMessageError("Too many blocks")

        if any(not isinstance(block, dict) for block in blocks):
            raise InvalidMessageError("Every block must be an object")

    else:
        raise UnknownMessageTypeError(
            f"Unsupported message type: {msg_type!r}"
        )


def _freeze(value: Any) -> Any:
    if isinstance(value, dict):
        return MappingProxyType({
            key: _freeze(item)
            for key, item in value.items()
        })

    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)

    return value


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {
            key: _thaw(item)
            for key, item in value.items()
        }

    if isinstance(value, tuple):
        return [_thaw(item) for item in value]

    return value


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON constant: {value}")


def _reject_duplicate_keys(
    pairs: list[tuple[str, Any]],
) -> dict[str, Any]:
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")

        result[key] = value

    return result


def _validate_json_keys(value: Any) -> None:
    """Recursively reject non-string dict keys before JSON serialization."""
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise InvalidMessageError(
                    f"JSON object keys must be strings, got {type(key).__name__}"
                )
            _validate_json_keys(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _validate_json_keys(item)


@dataclass(frozen=True)
class Message:
    msg_type: MessageType
    payload: dict[str, Any]
    version: int = PROTOCOL_VERSION

    def __post_init__(self) -> None:
        if isinstance(self.version, bool) or not isinstance(self.version, int):
            raise InvalidMessageError("Version must be an integer")

        if self.version != PROTOCOL_VERSION:
            raise UnsupportedVersionError(
                f"Unsupported version: {self.version}"
            )

        if not isinstance(self.msg_type, MessageType):
            raise UnknownMessageTypeError(
                f"Unknown message type: {self.msg_type!r}"
            )

        if not isinstance(self.payload, dict):
            raise InvalidMessageError("Payload must be a dictionary")

        try:
            _validate_json_keys(self.payload)
            copied_payload = json.loads(
                json.dumps(
                    self.payload,
                    allow_nan=False,
                    ensure_ascii=False,
                )
            )
        except (TypeError, ValueError, RecursionError) as exc:
            raise InvalidMessageError(
                "Payload contains invalid JSON values"
            ) from exc

        _validate_payload(self.msg_type, copied_payload)

        object.__setattr__(
            self,
            "payload",
            _freeze(copied_payload),
        )


def encode_message(message: Message) -> bytes:
    if not isinstance(message, Message):
        raise TypeError("message must be a Message instance")

    envelope = {
        "version": message.version,
        "type": message.msg_type.value,
        "payload": _thaw(message.payload),
    }

    try:
        encoded = json.dumps(
            envelope,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )

        return encoded.encode("utf-8")

    except (
        TypeError,
        ValueError,
        UnicodeEncodeError,
        RecursionError,
    ) as exc:
        raise InvalidMessageError("Message encoding failed") from exc


def decode_message(raw_bytes: bytes) -> Message:
    if not isinstance(raw_bytes, bytes):
        raise TypeError("raw_bytes must be bytes")

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InvalidEncodingError("Invalid UTF-8") from exc

    try:
        envelope = json.loads(
            text,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except (
        json.JSONDecodeError,
        ValueError,
        RecursionError,
    ) as exc:
        raise InvalidEncodingError("Invalid JSON") from exc

    if not isinstance(envelope, dict):
        raise InvalidMessageError("Message must be a JSON object")

    _require_exact_keys(
        envelope,
        {"version", "type", "payload"},
        "Message envelope",
    )

    version = envelope["version"]

    if isinstance(version, bool) or not isinstance(version, int):
        raise InvalidMessageError("Version must be an integer")

    if version != PROTOCOL_VERSION:
        raise UnsupportedVersionError(
            f"Unsupported version: {version}"
        )

    raw_type = envelope["type"]

    if not isinstance(raw_type, str):
        raise InvalidMessageError("Message type must be a string")

    try:
        msg_type = MessageType(raw_type)
    except ValueError as exc:
        raise UnknownMessageTypeError(
            f"Unknown message type: {raw_type}"
        ) from exc

    return Message(
        msg_type=msg_type,
        payload=envelope["payload"],
        version=version,
    )


def send_message(
    sock: Any,
    message: Message,
    *,
    max_message_size: int = DEFAULT_MAX_MESSAGE_SIZE,
    write_lock: Any = None,
) -> None:
    raw_message = encode_message(message)

    send_frame(
        sock,
        raw_message,
        max_message_size=max_message_size,
        write_lock=write_lock,
    )


def recv_message(
    sock: Any,
    *,
    max_message_size: int = DEFAULT_MAX_MESSAGE_SIZE,
) -> Message | None:
    raw_message = recv_frame(
        sock,
        max_message_size=max_message_size,
    )

    if raw_message is None:
        return None

    return decode_message(raw_message)
