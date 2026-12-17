"""RJDAP UDP worker: registers, solves deterministic tasks, caches results, and adapts RTO.

Yahia's Phase 2 worker reliability part (on top of Phase 1 worker.py):
- rto, add_rtt: Jacobson/Karels adaptive RTO (SRTT + max(G, 4 * RTTVAR)) + Karn's rule.
- send_result, wait_for_ack, on_task: per-worker result cache (never recompute a task).
- resend_unacked: bounded exponential backoff capped at 6 resends.
"""
from __future__ import annotations

import argparse
import signal
import time
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from log_utils import EventLogger
from netlog import Impairment, PacketLog, UdpEndpoint
from protocol import (
    MsgType,
    Packet,
    ProtocolError,
    Reassembler,
    decode_packet,
    encode_packet,
    pack_credit,
    result_receipt_tag,
    solve_task,
    unpack_ack,
)

ALPHA = 0.125
BETA = 0.25
CLOCK_GRANULARITY = 0.025  # RFC 6298 clock granularity G (25 ms)
INITIAL_RTO = 0.10
MIN_RTO = 0.05
MAX_RTO = 2.0
MAX_RESENDS = 6


@dataclass
class PendingResult:
    task_id: int
    attempt: int
    first_sent: float
    last_sent: float
    timeout: float
    resends: int = 0


class Worker:
    def __init__(
        self,
        worker_id: int,
        server_address: tuple[str, int],
        log_file: Path | str,
        heartbeat_interval: float = 0.3,
        initial_rto: float = INITIAL_RTO,
        min_rto: float = MIN_RTO,
        max_rto: float = MAX_RTO,
        max_resends: int = MAX_RESENDS,
        impairment: Optional[Impairment] = None,
    ):
        self.worker_id = worker_id
        self.server_address = server_address
        self.logger = EventLogger(log_file, f"worker_{worker_id}")
        self.packet_log = PacketLog(Path(log_file).parent / f"w{worker_id}_packets.csv")
        self.reassembler = Reassembler()
        self.heartbeat_interval = heartbeat_interval
        self.initial_rto = initial_rto
        self.min_rto = min_rto
        self.max_rto = max_rto
        self.max_resends = max_resends
        self.impairment = impairment

        # Adaptive RTO state (Jacobson/Karels + Karn's backoff persistence)
        self.srtt: Optional[float] = None
        self.rttvar: Optional[float] = None
        self.backed_off_rto: Optional[float] = None
        self.rtt_samples = 0

        # Worker result cache and unacknowledged result tracking
        self.results: dict[int, bytes] = {}
        self.to_compute: OrderedDict[int, tuple[int, bytes]] = OrderedDict()  # oldest job first
        self.pending: dict[int, PendingResult] = {}
        self.acknowledged: set[int] = set()

        self.executions = 0
        self.cache_hits = 0
        self.retransmissions = 0
        self.abandoned_acks = 0
        self.has_received_task = False
        self.received_packets = 0
        self.sent_packets = 0

    # --- Yahia core: adaptive RTO & RTT estimator ---

    def rto(self) -> float:
        """Compute current retransmission timeout: RTO = SRTT + max(G, 4 * RTTVAR)."""
        if self.srtt is None or self.rttvar is None:
            estimate = self.initial_rto
        else:
            estimate = self.srtt + max(CLOCK_GRANULARITY, 4.0 * self.rttvar)
        estimate = max(self.min_rto, min(self.max_rto, estimate))
        if self.backed_off_rto is not None:
            estimate = min(self.max_rto, max(estimate, self.backed_off_rto))
        return estimate

    def add_rtt(self, sample: float) -> float:
        """Update SRTT and RTTVAR from an unambiguous (non-retransmitted) RTT sample."""
        rtt = max(0.0, float(sample))
        if self.srtt is None or self.rttvar is None:
            self.srtt = rtt
            self.rttvar = rtt / 2.0
        else:
            self.rttvar = (1.0 - BETA) * self.rttvar + BETA * abs(self.srtt - rtt)
            self.srtt = (1.0 - ALPHA) * self.srtt + ALPHA * rtt
        self.backed_off_rto = None
        self.rtt_samples += 1
        return self.rto()

    def send(
        self,
        endpoint: UdpEndpoint,
        message_type: MsgType,
        task_id: int = 0,
        attempt: int = 0,
        payload: bytes = b"",
        note: str = "",
        now: Optional[float] = None,
    ) -> None:
        data = encode_packet(message_type, task_id, self.worker_id, attempt, payload)
        endpoint.send(data, self.server_address, packet=decode_packet(data), note=note, now=now)
        self.sent_packets += 1

    # --- Yahia core: result caching, ACK tracking, and bounded retransmissions ---

    def send_result(
        self,
        endpoint: UdpEndpoint,
        task_id: int,
        attempt: int,
        payload: bytes,
        note: str = "",
        now: Optional[float] = None,
    ) -> None:
        self.send(endpoint, MsgType.TASK_RESULT, task_id, attempt, payload, note=note, now=now)

    def wait_for_ack(self, task_id: int, attempt: int, now: float) -> None:
        existing = self.pending.get(task_id)
        if existing is not None:
            # Preserve resend history so duplicate dispatches never bypass Karn's rule or the cap.
            existing.attempt = max(existing.attempt, attempt)
            existing.last_sent = now
            return
        self.pending[task_id] = PendingResult(
            task_id=task_id,
            attempt=attempt,
            first_sent=now,
            last_sent=now,
            timeout=self.rto(),
            resends=0,
        )

    def on_task(self, endpoint: UdpEndpoint, packet: Packet, now: float) -> None:
        self.has_received_task = True
        task_id = packet.task_id
        if task_id in self.results:
            payload = self.results[task_id]
            self.cache_hits += 1
            self.logger.log("cached_result_used", task_id=task_id, attempt=packet.attempt)
            if task_id in self.acknowledged:
                self.send_result(endpoint, task_id, packet.attempt, payload, note="cached", now=now)
                return
            self.send_result(endpoint, task_id, packet.attempt, payload, note="cached_reused", now=now)
            self.wait_for_ack(task_id, packet.attempt, now)
            return

        # A repeated dispatch only updates the attempt; the job is queued once.
        self.to_compute[task_id] = (packet.attempt, packet.payload)

    # --- Youssef core: one job per loop turn, so heartbeats continue between jobs ---

    def compute_next(self, endpoint: UdpEndpoint) -> None:
        """Compute the oldest queued job and send its result."""
        if not self.to_compute:
            return
        task_id, (attempt, task_payload) = self.to_compute.popitem(last=False)
        self.logger.log("compute_start", task_id=task_id, attempt=attempt)
        try:
            payload = solve_task(task_payload)
        except ProtocolError as exc:
            self.logger.log("invalid_task", task_id=task_id, reason=str(exc))
            return
        self.results[task_id] = payload
        self.executions += 1
        self.logger.log("compute_finished", task_id=task_id, attempt=attempt)
        send_now = time.monotonic()
        self.send_result(endpoint, task_id, attempt, payload, note="computed", now=send_now)
        self.wait_for_ack(task_id, attempt, send_now)

    def on_ack(self, packet: Packet, now: float) -> None:
        result = self.results.get(packet.task_id)
        if result is None:
            return
        try:
            received_tag = unpack_ack(packet.payload)
        except ProtocolError:
            return
        expected_tag = result_receipt_tag(packet.task_id, result)
        if received_tag != expected_tag:
            self.logger.log("wrong_receipt_tag", task_id=packet.task_id)
            return

        entry = self.pending.pop(packet.task_id, None)
        resends = entry.resends if entry is not None else -1
        rtt_ms: Optional[float] = None
        if entry is not None and entry.resends == 0:
            # Karn's algorithm: never sample RTT from retransmitted packets.
            sample = max(0.0, now - entry.first_sent)
            self.add_rtt(sample)
            rtt_ms = round(sample * 1000.0, 3)

        self.acknowledged.add(packet.task_id)
        self.logger.log(
            "result_acknowledged",
            task_id=packet.task_id,
            receipt_tag=received_tag,
            resends=resends,
            rtt_ms=rtt_ms,
            srtt_ms=round(self.srtt * 1000.0, 3) if self.srtt is not None else None,
            rttvar_ms=round(self.rttvar * 1000.0, 3) if self.rttvar is not None else None,
            rto_ms=round(self.rto() * 1000.0, 3),
        )

    def resend_unacked(self, endpoint: UdpEndpoint, now: float) -> int:
        """Retransmit timed-out results with exponential backoff up to max_resends."""
        sent_count = 0
        for task_id, entry in list(self.pending.items()):
            if now - entry.last_sent < entry.timeout:
                continue
            if entry.resends >= self.max_resends:
                self.pending.pop(task_id, None)
                self.abandoned_acks += 1
                self.logger.log(
                    "max_resends_reached",
                    task_id=task_id,
                    attempt=entry.attempt,
                    max_resends=self.max_resends,
                )
                continue

            entry.resends += 1
            self.retransmissions += 1
            entry.timeout = min(self.max_rto, entry.timeout * 2.0)
            self.backed_off_rto = min(self.max_rto, max(self.backed_off_rto or 0.0, entry.timeout))
            entry.last_sent = now
            self.send_result(
                endpoint,
                task_id,
                entry.attempt,
                self.results[task_id],
                note=f"retransmission {entry.resends}",
                now=now,
            )
            self.logger.log(
                "retransmit_result",
                task_id=task_id,
                attempt=entry.attempt,
                resend_num=entry.resends,
                next_timeout_ms=round(entry.timeout * 1000.0, 3),
            )
            sent_count += 1
        return sent_count

    def receive(self, endpoint: UdpEndpoint) -> None:
        item = endpoint.recv(timeout=0.001 if self.to_compute else 0.02)
        if item is None:
            return
        data, addr = item
        if addr != self.server_address:
            self.logger.log("ignored_packet", reason="wrong server address")
            return
        try:
            packet = decode_packet(data)
        except ProtocolError as exc:
            self.logger.log("invalid_packet", reason=str(exc))
            return
        now = time.monotonic()
        endpoint.log_receive(packet, addr, len(data), now=now)
        self.received_packets += 1
        if packet.worker_id != self.worker_id:
            self.logger.log("ignored_packet", reason="packet assigned to other worker")
            return
        if packet.message_type == MsgType.TASK_DISPATCH:
            try:
                full_job = self.reassembler.add(packet, now)
            except ProtocolError as exc:
                self.logger.log("invalid_fragment", task_id=packet.task_id, reason=str(exc))
                return
            if full_job is not None:
                full_packet = Packet(
                    packet.message_type,
                    packet.task_id,
                    packet.worker_id,
                    packet.attempt,
                    full_job,
                    packet.checksum,
                )
                self.on_task(endpoint, full_packet, now)
        elif packet.message_type == MsgType.ACK_RESULT:
            self.on_ack(packet, now)

    def run(self) -> None:
        with UdpEndpoint(
            ("127.0.0.1", 0),
            event_logger=self.logger,
            packet_log=self.packet_log,
            impairment=self.impairment,
        ) as endpoint:
            self.logger.log("worker_start", worker_id=self.worker_id, local_port=endpoint.local_addr[1])
            self.send(endpoint, MsgType.WORKER_JOIN, payload=pack_credit(1))
            last_heartbeat = time.monotonic()
            last_join = last_heartbeat
            while True:
                self.receive(endpoint)
                self.compute_next(endpoint)
                now = time.monotonic()
                endpoint.flush(now)
                # UDP has no delivery guarantee: resend JOIN until dispatched work.
                if not self.has_received_task and now - last_join >= 1.0:
                    self.send(endpoint, MsgType.WORKER_JOIN, payload=pack_credit(1), note="join_retry")
                    last_join = now
                if now - last_heartbeat >= self.heartbeat_interval:
                    self.send(endpoint, MsgType.HEARTBEAT, payload=pack_credit(1))
                    last_heartbeat = now
                self.resend_unacked(endpoint, now)
                self.reassembler.expire(now)


def _install_sigterm_handler() -> None:
    def _handle(_signum, _frame):
        raise KeyboardInterrupt()

    try:
        signal.signal(signal.SIGTERM, _handle)
    except (ValueError, AttributeError):
        pass


def main() -> int:
    parser = argparse.ArgumentParser(description="FleetGuard-RJDAP worker client")
    parser.add_argument("--id", type=int, required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--log", type=Path, default=None)
    parser.add_argument("--initial-rto", type=float, default=INITIAL_RTO)
    parser.add_argument("--max-resends", type=int, default=MAX_RESENDS)
    parser.add_argument("--loss", type=float, default=0.0)
    parser.add_argument("--delay-ms", type=float, default=0.0)
    parser.add_argument("--jitter-ms", type=float, default=0.0)
    parser.add_argument("--seed", type=int, default=None)
    args = parser.parse_args()
    if not 1 <= args.id <= 65535:
        parser.error("Worker ID must be between 1 and 65535")
    log_file = args.log or Path(f"results/manual/logs/worker_{args.id}.jsonl")
    impairment = (
        Impairment(loss_rate=args.loss, delay_ms=args.delay_ms, jitter_ms=args.jitter_ms, seed=args.seed)
        if (args.loss > 0.0 or args.delay_ms > 0.0 or args.jitter_ms > 0.0)
        else None
    )
    worker = Worker(
        args.id,
        (args.host, args.port),
        log_file,
        initial_rto=args.initial_rto,
        max_resends=args.max_resends,
        impairment=impairment,
    )
    _install_sigterm_handler()
    try:
        worker.run()
    except KeyboardInterrupt:
        pass
    finally:
        worker.logger.log(
            "worker_end",
            executions=worker.executions,
            cache_hits=worker.cache_hits,
            retransmissions=worker.retransmissions,
            abandoned_acks=worker.abandoned_acks,
            packets_sent=worker.sent_packets,
            packets_received=worker.received_packets,
            fragments_out_of_order=worker.reassembler.out_of_order,
            duplicate_fragments=worker.reassembler.duplicates,
            expired_fragments=worker.reassembler.expired,
        )
        worker.logger.close()
        worker.packet_log.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
