"""Cross-platform UDP endpoint, deterministic impairment emulator, and CSV packet logger.

Owns:
- PacketLog (Ahmed Hashem): CSV datagram logger plugged into UdpEndpoint.
- Impairment (Yahia): deterministic seeded packet loss, delay, and jitter emulator.
- UdpEndpoint (Yahia): wraps a standard-library UDP socket with async delayed sending,
  impairment injection, optional packet-log hook, and Windows/Linux error handling.
"""
from __future__ import annotations

import csv
import heapq
import random
import socket
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from log_utils import EventLogger
from protocol import MsgType, Packet, ProtocolError, read_fragment


class PacketLog:
    """CSV datagram logger (one row per sent or received UDP datagram)."""

    FIELDNAMES = [
        "time",
        "monotonic_s",
        "direction",
        "msg_type",
        "task_id",
        "worker_id",
        "attempt",
        "frag_index",
        "frag_count",
        "bytes",
        "crc32",
        "peer",
        "note",
    ]

    def __init__(self, path: Path | str):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self.file = path.open("w", encoding="utf-8", newline="", buffering=1)
        self.writer = csv.writer(self.file)
        self.writer.writerow(self.FIELDNAMES)
        self.file.flush()

    def write(
        self,
        direction: str,
        packet: Packet,
        addr: tuple[str, int],
        bytes_count: int,
        note: str = "",
        now_monotonic: Optional[float] = None,
    ) -> None:
        timestamp = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        if now_monotonic is not None:
            mono = f"{now_monotonic:.6f}"
        else:
            mono = ""

        frag_index: object = ""
        frag_count: object = ""
        if packet.message_type == MsgType.TASK_DISPATCH:
            try:
                index, count, _, _ = read_fragment(packet.payload)
                frag_index = index
                frag_count = count
            except ProtocolError:
                pass

        peer = f"{addr[0]}:{addr[1]}"
        crc_hex = f"0x{packet.checksum:08x}"
        self.writer.writerow([
            timestamp,
            mono,
            direction,
            packet.message_type.name,
            packet.task_id,
            packet.worker_id,
            packet.attempt,
            frag_index,
            frag_count,
            bytes_count,
            crc_hex,
            peer,
            note,
        ])
        self.file.flush()

    def close(self) -> None:
        self.file.close()


class Impairment:
    """Deterministic outbound packet loss, delay, and jitter emulator."""

    def __init__(
        self,
        loss_rate: float = 0.0,
        delay_ms: float = 0.0,
        jitter_ms: float = 0.0,
        seed: Optional[int] = None,
    ):
        if not (0.0 <= loss_rate <= 1.0):
            raise ValueError("loss_rate must be between 0.0 and 1.0")
        if delay_ms < 0.0 or jitter_ms < 0.0:
            raise ValueError("delay_ms and jitter_ms must be non-negative")
        self.loss_rate = float(loss_rate)
        self.delay_ms = float(delay_ms)
        self.jitter_ms = float(jitter_ms)
        self.seed = seed
        self.rng = random.Random(seed)
        self.dropped_count = 0
        self.delayed_count = 0

    @property
    def enabled(self) -> bool:
        return self.loss_rate > 0.0 or self.delay_ms > 0.0 or self.jitter_ms > 0.0

    def should_drop(self) -> bool:
        if self.loss_rate <= 0.0:
            return False
        if self.rng.random() < self.loss_rate:
            self.dropped_count += 1
            return True
        return False

    def sample_delay(self) -> float:
        """Return outbound delivery delay in seconds."""
        if self.delay_ms <= 0.0 and self.jitter_ms <= 0.0:
            return 0.0
        jitter = self.rng.uniform(-self.jitter_ms, self.jitter_ms) if self.jitter_ms > 0.0 else 0.0
        delay_sec = max(0.0, (self.delay_ms + jitter) / 1000.0)
        if delay_sec > 0.0:
            self.delayed_count += 1
        return delay_sec


class UdpEndpoint:
    """UDP socket wrapper with optional impairment queue and logging hooks."""

    def __init__(
        self,
        bind_addr: tuple[str, int],
        event_logger: Optional[EventLogger] = None,
        packet_log=None,
        impairment: Optional[Impairment] = None,
        recv_bufsize: int = 2048,
    ):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(bind_addr)
        self.event_logger = event_logger
        self.packet_log = packet_log
        self.impairment = impairment
        self.recv_bufsize = recv_bufsize
        self._queue: list[tuple[float, int, bytes, tuple[str, int]]] = []
        self._seq = 0
        self.packets_sent = 0
        self.packets_received = 0

    @property
    def local_addr(self) -> tuple[str, int]:
        return self.sock.getsockname()

    @property
    def queued_count(self) -> int:
        return len(self._queue)

    def _raw_sendto(self, data: bytes, addr: tuple[str, int]) -> None:
        try:
            self.sock.sendto(data, addr)
        except OSError:
            # Peer may have closed or crashed; UDP treats unreachable sends as best-effort.
            pass

    def send(
        self,
        data: bytes,
        addr: tuple[str, int],
        packet: Optional[Packet] = None,
        note: str = "",
        now: Optional[float] = None,
    ) -> None:
        send_time = now if now is not None else time.monotonic()
        self.packets_sent += 1
        if packet is not None:
            if self.packet_log is not None:
                self.packet_log.write("send", packet, addr, len(data), note, now_monotonic=send_time)
            if self.event_logger is not None:
                self.event_logger.packet("send", packet, addr, len(data), note)

        if self.impairment is not None and self.impairment.enabled:
            if self.impairment.should_drop():
                if self.event_logger is not None and packet is not None:
                    self.event_logger.log(
                        "impairment_drop",
                        message_type=packet.message_type.name,
                        task_id=packet.task_id,
                        worker_id=packet.worker_id,
                        attempt=packet.attempt,
                        note=note,
                    )
                return
            delay = self.impairment.sample_delay()
            if delay > 0.0:
                self._seq += 1
                heapq.heappush(self._queue, (send_time + delay, self._seq, data, addr))
                return

        self._raw_sendto(data, addr)

    def flush(self, now: Optional[float] = None) -> int:
        """Transmit all queued delayed packets whose release time has passed."""
        current = now if now is not None else time.monotonic()
        sent = 0
        while self._queue and self._queue[0][0] <= current:
            _, _, data, addr = heapq.heappop(self._queue)
            self._raw_sendto(data, addr)
            sent += 1
        return sent

    def recv(self, timeout: float = 0.01) -> Optional[tuple[bytes, tuple[str, int]]]:
        """Receive one UDP datagram while keeping delayed outbound packets on schedule."""
        now = time.monotonic()
        self.flush(now)
        wait = max(0.001, timeout)
        if self._queue:
            until_next = self._queue[0][0] - now
            if until_next <= 0.0:
                self.flush()
                wait = 0.001
            else:
                wait = min(wait, max(0.001, until_next))
        self.sock.settimeout(wait)
        try:
            data, addr = self.sock.recvfrom(self.recv_bufsize)
        except socket.timeout:
            self.flush()
            return None
        except (ConnectionResetError, OSError):
            # On Windows, ICMP Port Unreachable raises WinError 10054 on UDP recvfrom.
            self.flush()
            return None
        self.flush()
        return data, addr

    def log_receive(
        self,
        packet: Packet,
        addr: tuple[str, int],
        datagram_bytes: int,
        note: str = "",
        now: Optional[float] = None,
    ) -> None:
        self.packets_received += 1
        if self.packet_log is not None:
            self.packet_log.write("recv", packet, addr, datagram_bytes, note, now_monotonic=now)
        if self.event_logger is not None:
            self.event_logger.packet("receive", packet, addr, datagram_bytes, note)

    def drain_outbound(self, max_wait: float = 1.0) -> int:
        """Flush all pending delayed outbound packets before shutting down the socket."""
        deadline = time.monotonic() + max_wait
        total_sent = 0
        while self._queue and time.monotonic() < deadline:
            now = time.monotonic()
            total_sent += self.flush(now)
            if self._queue:
                sleep_for = min(0.005, max(0.001, self._queue[0][0] - time.monotonic()))
                time.sleep(sleep_for)
        total_sent += self.flush()
        return total_sent

    def close(self) -> None:
        self.sock.close()

    def __enter__(self) -> "UdpEndpoint":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
