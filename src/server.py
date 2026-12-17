"""RJDAP central dispatcher / Command Hub (one task at a time, round-robin)."""
from __future__ import annotations

import argparse
import csv
import json
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from protocol import (LARGE_TASK_SIZE, MsgType, Packet, ProtocolError, build_task_packets,
                      decode_packet, encode_packet, expected_result, pack_ack, pack_task,
                      unpack_credit)
from log_utils import EventLogger
from netlog import Impairment, PacketLog, UdpEndpoint

RESEND_ROOM = 0.4        # time for a worker to resend a lost result (initial RTO 0.1 s, doubling)
LEASE_MIN_MARGIN = 0.05  # absorbs timer granularity when the measured deviation is near 0
LEASE_MAX = 2.0
MAX_JOBS_IN_FLIGHT = 1   # sequential dispatch, as in Phase 1


@dataclass
class WorkerInfo:
    address: tuple[str, int]
    last_seen: float
    credit: int
    on_probation: bool = False  # a lease expired; no jobs until we hear from it again
    dead: bool = False          # silent for worker_timeout seconds
    turnaround: float | None = None  # smoothed dispatch -> result time, seconds
    deviation: float = 0.0

    # --- Youssef core: adaptive lease timeout ---

    def add_sample(self, seconds: float) -> None:
        """Feed one measured dispatch -> result time (network time + job time)."""
        if self.turnaround is None:
            self.turnaround = seconds
            self.deviation = seconds / 2
        else:
            self.deviation = 0.75 * self.deviation + 0.25 * abs(self.turnaround - seconds)
            self.turnaround = 0.875 * self.turnaround + 0.125 * seconds

    def lease_timeout(self, initial: float) -> float:
        """Seconds this worker may hold a job: network + job time + room for one resend."""
        if self.turnaround is None:
            return initial
        margin = max(LEASE_MIN_MARGIN, 4 * self.deviation)
        return min(LEASE_MAX, self.turnaround + margin + RESEND_ROOM)


@dataclass
class Job:
    """One unfinished job. It is either leased to worker_id or waiting in put_back_queue."""
    task_id: int
    first_sent: float
    worker_id: int = 0
    attempt: int = 0
    lease_until: float = 0.0
    leased: bool = False
    reassignments: int = 0
    sent_at: dict[int, float] = field(default_factory=dict)  # attempt -> dispatch time


class Dispatcher:
    def __init__(self, host: str, port: int, total_tasks: int, output: Path,
                 min_workers: int, reassign_timeout: float, worker_timeout: float,
                 startup_timeout: float, finish_grace: float = 0.6,
                 impairment: Optional[Impairment] = None,
                 task_size: int = LARGE_TASK_SIZE):
        self.host, self.port = host, port
        self.total_tasks = total_tasks
        self.output = output
        self.min_workers = min_workers
        self.reassign_timeout = reassign_timeout
        self.worker_timeout = worker_timeout
        self.startup_timeout = startup_timeout
        self.finish_grace = max(0.0, finish_grace)
        self.impairment = impairment
        self.task_size = task_size
        (output / "logs").mkdir(parents=True, exist_ok=True)
        (output / "metrics").mkdir(parents=True, exist_ok=True)
        self.logger = EventLogger(output / "logs" / "server.jsonl", "server")
        self.packet_log = PacketLog(output / "logs" / "server_packets.csv")
        self.workers: dict[int, WorkerInfo] = {}
        self.seen_worker_ids: set[int] = set()
        self.completed: dict[int, bytes] = {}
        self.task_rows: list[dict] = []
        self.jobs: dict[int, Job] = {}  # unfinished jobs that were sent at least once
        self.put_back_queue: deque[int] = deque()  # task IDs waiting for another worker
        self.next_task_id = 1
        self.round_robin_index = 0
        self.reassigned_task_count = 0
        self.lease_timeout_count = 0
        self.workers_declared_dead = 0
        self.duplicate_results_dropped = 0
        self.late_reacks_sent = 0
        self.invalid_packets_dropped = 0
        self.packets_sent = 0
        self.packets_received = 0
        self.started_at = 0.0
        self._in_finish_grace = False

    def send(self, endpoint: UdpEndpoint, message_type: MsgType, task_id: int,
             worker_id: int, attempt: int, payload: bytes, destination, note=""):
        data = encode_packet(message_type, task_id, worker_id, attempt, payload)
        packet = decode_packet(data)
        endpoint.send(data, destination, packet=packet, note=note)
        self.packets_sent += 1

    def eligible_workers(self, now):
        return [worker_id for worker_id in sorted(self.workers)
                if self.workers[worker_id].credit > 0
                and not self.workers[worker_id].on_probation
                and not self.workers[worker_id].dead]

    def select_worker(self, now, exclude=None):
        ready = self.eligible_workers(now)
        if not ready:
            return None
        alternatives = [x for x in ready if x != exclude]
        choices = alternatives if alternatives else ready
        # Deterministic round-robin with worker exclusion on retry.
        value = choices[self.round_robin_index % len(choices)]
        self.round_robin_index += 1
        return value

    def dispatch(self, endpoint: UdpEndpoint, job: Job, worker_id: int, now: float):
        """Send a job and start its lease."""
        worker = self.workers[worker_id]
        if job.attempt > 0 and worker_id != job.worker_id:
            job.reassignments += 1
            if job.reassignments == 1:  # the metric counts tasks, not packets
                self.reassigned_task_count += 1
        job.attempt += 1
        job.worker_id = worker_id
        job.sent_at[job.attempt] = now
        lease = worker.lease_timeout(self.reassign_timeout)
        job.lease_until = now + lease
        job.leased = True
        if job.attempt == 1:
            base_note = "new"
        else:
            base_note = "reassigned"
        job_bytes = pack_task(job.task_id, self.task_size)
        datagrams = build_task_packets(job.task_id, worker_id, job.attempt, job_bytes)
        frag_count = len(datagrams)
        for frag_index in range(frag_count):
            datagram = datagrams[frag_index]
            packet = decode_packet(datagram)
            frag_note = f"{base_note} frag {frag_index}/{frag_count}"
            endpoint.send(datagram, worker.address, packet=packet, note=frag_note)
            self.packets_sent += 1
        self.logger.log("dispatch", task_id=job.task_id, worker_id=worker_id,
                        attempt=job.attempt, lease_ms=round(lease * 1000, 1),
                        fragments=frag_count)

    def dispatch_next(self, endpoint: UdpEndpoint, now: float):
        """Send one job if a slot and a worker are free. Jobs that were put back go first."""
        if sum(job.leased for job in self.jobs.values()) >= MAX_JOBS_IN_FLIGHT:
            return
        if self.put_back_queue:
            job = self.jobs[self.put_back_queue[0]]
            worker_id = self.select_worker(now, exclude=job.worker_id)
            if worker_id is not None:
                self.put_back_queue.popleft()
                self.dispatch(endpoint, job, worker_id, now)
        elif self.next_task_id <= self.total_tasks:
            worker_id = self.select_worker(now)
            if worker_id is not None:
                job = self.jobs[self.next_task_id] = Job(self.next_task_id, first_sent=now)
                self.next_task_id += 1
                self.dispatch(endpoint, job, worker_id, now)

    # --- Youssef core: reassignment ---

    def put_back(self, job: Job, reason: str):
        """End a lease and queue the job for another worker."""
        job.leased = False
        self.put_back_queue.append(job.task_id)
        self.logger.log("task_put_back", task_id=job.task_id, worker_id=job.worker_id,
                        attempt=job.attempt, reason=reason)

    def check_timers(self, now: float):
        """Declare silent workers dead and take back every job whose lease is over."""
        for worker_id, worker in self.workers.items():
            if not worker.dead and now - worker.last_seen >= self.worker_timeout:
                worker.dead = True
                self.workers_declared_dead += 1
                self.logger.log("worker_dead", worker_id=worker_id,
                                silent_ms=round((now - worker.last_seen) * 1000, 1))
        for job in self.jobs.values():
            if not job.leased:
                continue
            if self.workers[job.worker_id].dead:
                self.put_back(job, "worker_dead")
            elif now >= job.lease_until:
                self.lease_timeout_count += 1
                self.workers[job.worker_id].on_probation = True
                self.put_back(job, "lease_timeout")

    def heard_from(self, worker_id: int, now: float):
        """Any valid packet proves the worker is alive, so it may receive jobs again."""
        worker = self.workers[worker_id]
        worker.last_seen = now
        if worker.on_probation or worker.dead:
            self.logger.log("worker_back", worker_id=worker_id, was_dead=worker.dead)
            worker.on_probation = worker.dead = False

    def receive(self, endpoint: UdpEndpoint):
        item = endpoint.recv(timeout=0.01)
        if item is None:
            return
        data, addr = item
        now = time.monotonic()
        try:
            packet = decode_packet(data)
        except ProtocolError as exc:
            self.invalid_packets_dropped += 1
            self.logger.log("invalid_packet", address=f"{addr[0]}:{addr[1]}", reason=str(exc))
            return
        endpoint.log_receive(packet, addr, len(data), now=now)
        self.packets_received += 1
        worker_id = packet.worker_id
        if not 1 <= worker_id <= 65535:
            self.logger.log("ignored_packet", reason="invalid worker id")
            return
        if packet.message_type in (MsgType.WORKER_JOIN, MsgType.HEARTBEAT):
            try:
                credit = unpack_credit(packet.payload)
            except ProtocolError as exc:
                self.logger.log("ignored_packet", reason=str(exc))
                return
            # JOIN creates or refreshes registration; heartbeat only refreshes known IDs.
            if packet.message_type == MsgType.WORKER_JOIN or worker_id in self.workers:
                known = self.workers.get(worker_id)
                if known is None or known.address != addr:
                    self.workers[worker_id] = WorkerInfo(addr, now, credit)
                else:  # keep the lease estimate of a worker we already know
                    known.credit = credit
                    self.heard_from(worker_id, now)
                self.seen_worker_ids.add(worker_id)
                if packet.message_type == MsgType.WORKER_JOIN:
                    self.logger.log("worker_registered", worker_id=worker_id,
                                    address=f"{addr[0]}:{addr[1]}", credit=credit)
            return
        state = self.workers.get(worker_id)
        if not state or state.address != addr:
            self.logger.log("ignored_packet", reason="unregistered worker/address", worker_id=worker_id)
            return
        self.heard_from(worker_id, now)
        if packet.message_type != MsgType.TASK_RESULT:
            return
        task_id = packet.task_id
        if not 1 <= task_id <= self.total_tasks or packet.payload != expected_result(task_id):
            self.logger.log("ignored_result", task_id=task_id, reason="invalid task or result")
            return
        # Re-acknowledge a retried result, but never count the result a second time.
        if task_id in self.completed:
            self.duplicate_results_dropped += 1
            if self._in_finish_grace:
                self.late_reacks_sent += 1
            self.logger.log("duplicate_result_dropped", task_id=task_id, worker_id=worker_id,
                            in_finish_grace=self._in_finish_grace)
            self.send(endpoint, MsgType.ACK_RESULT, task_id, worker_id, packet.attempt,
                      pack_ack(task_id, packet.payload), addr,
                      note="late_reack" if self._in_finish_grace else "repeated ACK")
            return
        # A late result is still welcome while its job waits for, or runs on, another worker.
        job = self.jobs.pop(task_id, None)
        if job is None:
            self.logger.log("ignored_result", task_id=task_id, reason="task was never dispatched")
            return
        if not job.leased:
            self.put_back_queue.remove(task_id)
        # Attempt_Num is echoed, so each result is timed against its own dispatch.
        if packet.attempt in job.sent_at:
            state.add_sample(now - job.sent_at[packet.attempt])
        self.completed[task_id] = packet.payload
        elapsed_ms = round((now - job.first_sent) * 1000, 3)
        self.task_rows.append({
            "task_id": task_id,
            "accepted_worker_id": worker_id,
            "attempts": job.attempt,
            "reassignments": job.reassignments,
            "elapsed_ms": elapsed_ms,
            "result_value": 100 + (task_id - 1) * 64 + 17,
        })
        self.logger.log("task_completed", task_id=task_id, worker_id=worker_id,
                        elapsed_ms=elapsed_ms, attempt=packet.attempt)
        self.send(endpoint, MsgType.ACK_RESULT, task_id, worker_id, packet.attempt,
                  pack_ack(task_id, packet.payload), addr)
        if len(self.completed) % 100 == 0 or len(self.completed) == self.total_tasks:
            print(f"Completed {len(self.completed)}/{self.total_tasks} tasks", flush=True)

    def write_results(self, duration_seconds, success):
        metrics = self.output / "metrics"
        rows_path = metrics / "tasks.csv"
        with rows_path.open("w", encoding="utf-8", newline="") as file:
            writer = csv.DictWriter(file, fieldnames=[
                "task_id", "accepted_worker_id", "attempts", "reassignments", "elapsed_ms", "result_value"
            ])
            writer.writeheader()
            writer.writerows(self.task_rows)
        summary = {
            "protocol": "FleetGuard-RJDAP v1",
            "status": "PASS" if success else "FAIL",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "requested_tasks": self.total_tasks,
            "completed_tasks": len(self.completed),
            "unique_results_counted": len(self.completed),
            "registered_worker_count": len(self.seen_worker_ids),
            "total_completion_time_s": round(duration_seconds, 4),
            "reassigned_task_count": self.reassigned_task_count,
            "lease_timeout_count": self.lease_timeout_count,
            "workers_declared_dead": self.workers_declared_dead,
            "duplicate_results_dropped": self.duplicate_results_dropped,
            "late_reacks_sent": self.late_reacks_sent,
            "invalid_packets_dropped": self.invalid_packets_dropped,
            "packets_sent": self.packets_sent,
            "packets_received": self.packets_received,
            "worker_idle_time_ms": "Phase 2 metric - not measured in prototype",
        }
        (metrics / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        with (metrics / "summary.csv").open("w", encoding="utf-8", newline="") as file:
            writer = csv.DictWriter(file, fieldnames=summary.keys())
            writer.writeheader()
            writer.writerow(summary)
        return summary

    # --- Yahia core (server side): late re-ACK loop in finish ---

    def finish(self, endpoint: UdpEndpoint, duration: float, passed: bool, failure: str) -> dict:
        """Keep answering late/retransmitted TASK_RESULT packets before closing the hub."""
        if len(self.completed) == self.total_tasks and self.finish_grace > 0.0:
            self._in_finish_grace = True
            self.logger.log("late_reack_loop_start", grace_s=self.finish_grace)
            grace_end = time.monotonic() + self.finish_grace
            while time.monotonic() < grace_end:
                self.receive(endpoint)
                endpoint.flush()
            self._in_finish_grace = False
            self.logger.log("late_reack_loop_end", late_reacks_sent=self.late_reacks_sent)

        # Ensure any delayed outbound ACKs still queued in UdpEndpoint leave before close.
        endpoint.drain_outbound(max_wait=max(0.5, self.finish_grace))
        summary = self.write_results(duration, passed)
        self.logger.log("run_end", **summary)
        self.logger.close()
        self.packet_log.close()
        print(json.dumps(summary, indent=2), flush=True)
        if failure:
            print("ERROR:", failure, flush=True)
        return summary

    def run(self) -> int:
        print(f"FleetGuard command hub on UDP {self.host}:{self.port}; waiting for {self.min_workers} workers", flush=True)
        start = time.monotonic()
        self.started_at = start
        failure = ""
        with UdpEndpoint((self.host, self.port), event_logger=self.logger,
                         packet_log=self.packet_log,
                         impairment=self.impairment) as endpoint:
            while len(self.completed) < self.total_tasks:
                self.receive(endpoint)
                if len(self.completed) >= self.total_tasks:
                    break
                now = time.monotonic()
                endpoint.flush(now)
                if len(self.seen_worker_ids) < self.min_workers:
                    if now - start > self.startup_timeout:
                        failure = "Not enough workers joined before startup deadline"
                        break
                    continue
                if now - start > self.startup_timeout + max(30, self.total_tasks * 0.25):
                    failure = "Baseline run exceeded task processing deadline"
                    break
                self.check_timers(now)
                self.dispatch_next(endpoint, now)
            duration = time.monotonic() - start
            passed = len(self.completed) == self.total_tasks and len(self.seen_worker_ids) >= self.min_workers
            self.finish(endpoint, duration, passed, failure)
        return 0 if passed else 2


def main():
    parser = argparse.ArgumentParser(description="FleetGuard-RJDAP UDP Command Hub")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--tasks", type=int, default=1000)
    parser.add_argument("--min-workers", type=int, default=4)
    parser.add_argument("--output", type=Path, default=Path("results/manual"))
    parser.add_argument("--reassign-timeout", type=float, default=0.5,
                        help="Lease in seconds for a worker with no measurements yet")
    parser.add_argument("--worker-timeout", type=float, default=1.0,
                        help="Silence in seconds before a worker is declared dead")
    parser.add_argument("--startup-timeout", type=float, default=15)
    parser.add_argument("--finish-grace", type=float, default=0.6)
    parser.add_argument("--loss", type=float, default=0.0)
    parser.add_argument("--delay-ms", type=float, default=0.0)
    parser.add_argument("--jitter-ms", type=float, default=0.0)
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--task-size", type=int, default=LARGE_TASK_SIZE)
    args = parser.parse_args()
    if not 1 <= args.tasks <= 1000000:
        parser.error("Tasks must be from 1 to 1,000,000")
    impairment = (
        Impairment(loss_rate=args.loss, delay_ms=args.delay_ms, jitter_ms=args.jitter_ms, seed=args.seed)
        if (args.loss > 0.0 or args.delay_ms > 0.0 or args.jitter_ms > 0.0)
        else None
    )
    return Dispatcher(args.host, args.port, args.tasks, args.output,
                      args.min_workers, args.reassign_timeout,
                      args.worker_timeout, args.startup_timeout,
                      finish_grace=args.finish_grace,
                      impairment=impairment,
                      task_size=args.task_size).run()


if __name__ == "__main__":
    raise SystemExit(main())
