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
LARGE_TASK_SIZE = 1203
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


def pack_task(task_id: int, payload_size: int = 12) -> bytes:
    core = struct.pack(TASK_FORMAT, *task_values(task_id))
    if payload_size < len(core):
        raise ValueError("payload_size must be at least 12")
    if payload_size == len(core):
        return core
    pad_len = payload_size - len(core)
    pattern = struct.pack("!I", task_id)
    padding = bytearray()
    while len(padding) < pad_len:
        padding.extend(pattern)
    return core + bytes(padding[:pad_len])


def solve_task(payload: bytes) -> bytes:
    task_size = struct.calcsize(TASK_FORMAT)
    if len(payload) < task_size:
        raise ProtocolError("Incorrect task payload size")
    start, end, target = struct.unpack(TASK_FORMAT, payload[:task_size])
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


# --- Phase 2: try_decode and task fragmentation / reassembly ---

FRAG_FORMAT = "!BBH"  # frag_index (1 B), frag_count (1 B), total_job_len (2 B)
FRAG_HEADER_SIZE = struct.calcsize(FRAG_FORMAT)  # 4 bytes
FRAG_DATA_MAX = MAX_DATAGRAM_SIZE - HEADER_SIZE - FRAG_HEADER_SIZE  # 492 bytes


def try_decode(data: bytes) -> Packet | None:
    """Decode a datagram and return None instead of raising on invalid packets."""
    try:
        return decode_packet(data)
    except ProtocolError:
        return None


def build_task_packets(task_id: int, worker_id: int, attempt: int, job: bytes) -> list[bytes]:
    """Split a job payload into UDP packets <= 512 bytes with fragment headers."""
    if not isinstance(job, bytes):
        raise ProtocolError("Job payload must be bytes")
    if len(job) > 0xFFFF:
        raise ProtocolError("Job payload exceeds 65535 bytes")

    chunks = []
    if len(job) == 0:
        chunks.append(b"")
    else:
        offset = 0
        while offset < len(job):
            chunks.append(job[offset:offset + FRAG_DATA_MAX])
            offset += FRAG_DATA_MAX

    count = len(chunks)
    if count > 255:
        raise ProtocolError("Job too large")

    packets = []
    total_len = len(job)
    for index in range(count):
        frag_header = struct.pack(FRAG_FORMAT, index, count, total_len)
        frag_payload = frag_header + chunks[index]
        datagram = encode_packet(MsgType.TASK_DISPATCH, task_id, worker_id, attempt, frag_payload)
        packets.append(datagram)
    return packets


def read_fragment(payload: bytes) -> tuple[int, int, int, bytes]:
    """Unpack fragment header (index, count, total_len) and return fragment data."""
    if len(payload) < FRAG_HEADER_SIZE:
        raise ProtocolError("Fragment payload too short")
    index, count, total_len = struct.unpack(FRAG_FORMAT, payload[:FRAG_HEADER_SIZE])
    if count == 0 or index >= count:
        raise ProtocolError("Invalid fragment index or count")
    return index, count, total_len, payload[FRAG_HEADER_SIZE:]


class Reassembler:
    """Rebuilds fragmented TASK_DISPATCH jobs and tracks out-of-order/duplicate fragments."""

    def __init__(self, timeout: float = 2.0):
        self.timeout = timeout
        self.jobs: dict[int, dict] = {}
        self.out_of_order = 0
        self.duplicates = 0
        self.expired = 0

    def add(self, packet: Packet, now: float) -> bytes | None:
        """Add one fragment; returns full job bytes once all fragments arrive, else None."""
        index, count, total_len, data = read_fragment(packet.payload)
        task_id = packet.task_id

        state = self.jobs.get(task_id)
        if state is not None:
            if packet.attempt < state["attempt"]:
                return None  # Ignore stale attempt
            if packet.attempt > state["attempt"]:
                state = None  # Newer attempt resets partial reassembly
            elif count != state["count"] or total_len != state["total_len"]:
                raise ProtocolError("Inconsistent fragment header")

        if state is None:
            state = {
                "count": count,
                "total_len": total_len,
                "attempt": packet.attempt,
                "first_seen": now,
                "next_expected": 0,
                "parts": {},
            }
            self.jobs[task_id] = state

        if index in state["parts"]:
            self.duplicates += 1
            return None

        if index != state["next_expected"]:
            self.out_of_order += 1

        state["parts"][index] = data
        while state["next_expected"] in state["parts"]:
            state["next_expected"] += 1

        if len(state["parts"]) == state["count"]:
            result = bytearray()
            for i in range(state["count"]):
                result.extend(state["parts"][i])
            del self.jobs[task_id]
            if len(result) != state["total_len"]:
                raise ProtocolError("Reassembled length mismatch")
            return bytes(result)

        return None

    def expire(self, now: float) -> int:
        """Drop incomplete jobs older than self.timeout and return how many expired."""
        expired_ids = []
        for task_id, state in self.jobs.items():
            if now - state["first_seen"] >= self.timeout:
                expired_ids.append(task_id)
        for task_id in expired_ids:
            del self.jobs[task_id]
            self.expired += 1
        return len(expired_ids)
