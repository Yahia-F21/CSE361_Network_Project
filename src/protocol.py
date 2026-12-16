"""FleetGuard-RJDAP: compact, standard-library-only UDP packet protocol.

Course project prototype; not intended for untrusted/public networks.
"""
from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass
from enum import IntEnum

PROTOCOL_NAME = "FleetGuard-RJDAP"
MAGIC = b"FG"
VERSION = 1
MAX_DATAGRAM_SIZE = 512
HEADER_FORMAT = "!2sBBIHHI"  # magic, version, type, task_id, worker_id, attempt, crc32(payload)
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)
MAX_PAYLOAD_SIZE = MAX_DATAGRAM_SIZE - HEADER_SIZE
TASK_FORMAT = "!III"  # start (inclusive), end (exclusive), hash target
RESULT_FORMAT = "!BI"  # found (0/1), matching value (uint32)
CREDIT_FORMAT = "!B"  # free worker slots; phase 1 values 0 or 1
ACK_FORMAT = "!I"  # result receipt tag


class MsgType(IntEnum):
    WORKER_JOIN = 1
    HEARTBEAT = 2
    TASK_DISPATCH = 3
    TASK_RESULT = 4
    ACK_RESULT = 5


@dataclass(frozen=True)
class Packet:
    message_type: MsgType
    task_id: int
    worker_id: int
    attempt: int
    payload: bytes
    checksum: int


class ProtocolError(ValueError):
    pass


def checksum(payload: bytes) -> int:
    return zlib.crc32(payload) & 0xFFFFFFFF


def encode_packet(message_type: MsgType, task_id: int, worker_id: int,
                  attempt: int = 0, payload: bytes = b"") -> bytes:
    if not isinstance(payload, bytes):
        raise ProtocolError("Payload must be bytes")
    if not (0 <= task_id <= 0xFFFFFFFF and 0 <= worker_id <= 0xFFFF and 0 <= attempt <= 0xFFFF):
        raise ProtocolError("Header integer exceeds its field size")
    if HEADER_SIZE + len(payload) > MAX_DATAGRAM_SIZE:
        raise ProtocolError("UDP application datagram exceeds 512 bytes")
    if not isinstance(message_type, MsgType):
        message_type = MsgType(message_type)
    return (struct.pack(HEADER_FORMAT, MAGIC, VERSION, int(message_type),
                        task_id, worker_id, attempt, checksum(payload)) + payload)


def decode_packet(data: bytes) -> Packet:
    if len(data) < HEADER_SIZE or len(data) > MAX_DATAGRAM_SIZE:
        raise ProtocolError("Invalid datagram length")
    magic, version, raw_type, task_id, worker_id, attempt, received_crc = struct.unpack(
        HEADER_FORMAT, data[:HEADER_SIZE]
    )
    payload = data[HEADER_SIZE:]
    if magic != MAGIC:
        raise ProtocolError("Incorrect magic bytes")
    if version != VERSION:
        raise ProtocolError("Unsupported protocol version")
    try:
        message_type = MsgType(raw_type)
    except ValueError as exc:
        raise ProtocolError("Unknown message type") from exc
    if checksum(payload) != received_crc:
        raise ProtocolError("CRC32 payload mismatch")
    return Packet(message_type, task_id, worker_id, attempt, payload, received_crc)


def hash_value(number: int) -> int:
    """Simple, deterministic synthetic workload; NOT a cryptographic hash."""
    return (number * 2654435761) & 0xFFFFFFFF


def task_values(task_id: int) -> tuple[int, int, int]:
    if not (1 <= task_id <= 1000000):
        raise ValueError("Task ID outside the demonstration range")
    start = 100 + (task_id - 1) * 64
    end = start + 64
    target = hash_value(start + 17)
    return start, end, target


def pack_task(task_id: int) -> bytes:
    return struct.pack(TASK_FORMAT, *task_values(task_id))


def solve_task(payload: bytes) -> bytes:
    if len(payload) != struct.calcsize(TASK_FORMAT):
        raise ProtocolError("Incorrect task payload size")
    start, end, target = struct.unpack(TASK_FORMAT, payload)
    if end < start or end - start > 100000:
        raise ProtocolError("Invalid task range")
    for candidate in range(start, end):
        if hash_value(candidate) == target:
            return struct.pack(RESULT_FORMAT, 1, candidate)
    return struct.pack(RESULT_FORMAT, 0, 0)


def expected_result(task_id: int) -> bytes:
    start, _, _ = task_values(task_id)
    return struct.pack(RESULT_FORMAT, 1, start + 17)


def pack_credit(free_slots: int) -> bytes:
    if free_slots not in (0, 1):
        raise ValueError("Phase 1 credit must be 0 or 1")
    return struct.pack(CREDIT_FORMAT, free_slots)


def unpack_credit(payload: bytes) -> int:
    if len(payload) != 1:
        raise ProtocolError("Incorrect credit payload length")
    value = struct.unpack(CREDIT_FORMAT, payload)[0]
    if value not in (0, 1):
        raise ProtocolError("Credit must be 0 or 1")
    return value


def result_receipt_tag(task_id: int, result_payload: bytes) -> int:
    """Novel mechanism: binds ACK to both task identity and precise result bytes."""
    return checksum(struct.pack("!I", task_id) + result_payload)


def pack_ack(task_id: int, result_payload: bytes) -> bytes:
    return struct.pack(ACK_FORMAT, result_receipt_tag(task_id, result_payload))


def unpack_ack(payload: bytes) -> int:
    if len(payload) != struct.calcsize(ACK_FORMAT):
        raise ProtocolError("Incorrect ACK payload size")
    return struct.unpack(ACK_FORMAT, payload)[0]
