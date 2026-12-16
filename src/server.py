"""RJDAP central dispatcher / Command Hub (one task at a time, round-robin)."""
from __future__ import annotations

import argparse
import csv
import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from protocol import (MsgType, Packet, ProtocolError, decode_packet, encode_packet,
                      expected_result, pack_ack, pack_task, unpack_credit)
from log_utils import EventLogger
from netlog import Impairment, UdpEndpoint


@dataclass
class WorkerInfo:
    address: tuple[str, int]
    last_seen: float
    credit: int


class Dispatcher:
    def __init__(self, host: str, port: int, total_tasks: int, output: Path,
                 min_workers: int, reassign_timeout: float, worker_timeout: float,
                 startup_timeout: float, finish_grace: float = 0.6,
                 impairment: Optional[Impairment] = None):
        self.host, self.port = host, port
        self.total_tasks = total_tasks
        self.output = output
        self.min_workers = min_workers
        self.reassign_timeout = reassign_timeout
        self.worker_timeout = worker_timeout
        self.startup_timeout = startup_timeout
        self.finish_grace = max(0.0, finish_grace)
        self.impairment = impairment
        (output / "logs").mkdir(parents=True, exist_ok=True)
        (output / "metrics").mkdir(parents=True, exist_ok=True)
        self.logger = EventLogger(output / "logs" / "server.jsonl", "server")
        self.workers: dict[int, WorkerInfo] = {}
        self.seen_worker_ids: set[int] = set()
        self.completed: dict[int, bytes] = {}
        self.task_rows: list[dict] = []
        self.active: dict | None = None
        self.next_task_id = 1
        self.round_robin_index = 0
        self.reassigned_task_count = 0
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
                and now - self.workers[worker_id].last_seen < self.worker_timeout]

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

    def dispatch(self, sock, task_id: int, worker_id: int, attempt: int, now: float,
                 previous_active: dict | None):
        payload = pack_task(task_id)
        if previous_active is None:
            self.active = {
                "task_id": task_id,
                "first_send_monotonic": now,
                "current_worker": worker_id,
                "last_send_monotonic": now,
                "attempt": attempt,
                "reassignments": 0,
            }
        else:
            self.active = previous_active
            self.active["current_worker"] = worker_id
            self.active["last_send_monotonic"] = now
            self.active["attempt"] = attempt
            self.active["reassignments"] += 1
        worker = self.workers[worker_id]
        self.send(sock, MsgType.TASK_DISPATCH, task_id, worker_id, attempt,
                  payload, worker.address, note="new" if attempt == 1 else "reassigned")
        self.logger.log("dispatch", task_id=task_id, worker_id=worker_id, attempt=attempt)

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
                self.workers[worker_id] = WorkerInfo(addr, now, credit)
                self.seen_worker_ids.add(worker_id)
                if packet.message_type == MsgType.WORKER_JOIN:
                    self.logger.log("worker_registered", worker_id=worker_id,
                                    address=f"{addr[0]}:{addr[1]}", credit=credit)
            return
        state = self.workers.get(worker_id)
        if not state or state.address != addr:
            self.logger.log("ignored_packet", reason="unregistered worker/address", worker_id=worker_id)
            return
        state.last_seen = now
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
        if not self.active or self.active["task_id"] != task_id:
            self.logger.log("ignored_result", task_id=task_id, reason="not current task")
            return
        self.completed[task_id] = packet.payload
        elapsed_ms = round((now - self.active["first_send_monotonic"]) * 1000, 3)
        self.task_rows.append({
            "task_id": task_id,
            "accepted_worker_id": worker_id,
            "attempts": self.active["attempt"],
            "reassignments": self.active["reassignments"],
            "elapsed_ms": elapsed_ms,
            "result_value": 100 + (task_id - 1) * 64 + 17,
        })
        self.logger.log("task_completed", task_id=task_id, worker_id=worker_id,
                        elapsed_ms=elapsed_ms, attempt=packet.attempt)
        self.send(endpoint, MsgType.ACK_RESULT, task_id, worker_id, packet.attempt,
                  pack_ack(task_id, packet.payload), addr)
        self.active = None
        self.next_task_id += 1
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
                if self.active is None:
                    worker_id = self.select_worker(now)
                    if worker_id is not None:
                        self.dispatch(endpoint, self.next_task_id, worker_id, 1, now, None)
                elif now - self.active["last_send_monotonic"] >= self.reassign_timeout:
                    worker_id = self.select_worker(now, exclude=self.active["current_worker"])
                    if worker_id is not None:
                        attempt = self.active["attempt"] + 1
                        self.reassigned_task_count += 1
                        self.dispatch(endpoint, self.active["task_id"], worker_id, attempt,
                                      now, self.active)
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
    parser.add_argument("--reassign-timeout", type=float, default=0.5)
    parser.add_argument("--worker-timeout", type=float, default=2.0)
    parser.add_argument("--startup-timeout", type=float, default=15)
    parser.add_argument("--finish-grace", type=float, default=0.6)
    parser.add_argument("--loss", type=float, default=0.0)
    parser.add_argument("--delay-ms", type=float, default=0.0)
    parser.add_argument("--jitter-ms", type=float, default=0.0)
    parser.add_argument("--seed", type=int, default=None)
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
                      impairment=impairment).run()


if __name__ == "__main__":
    raise SystemExit(main())
