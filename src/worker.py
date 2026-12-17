"""RJDAP UDP worker: registers, solves deterministic tasks, retries until ACK."""
from __future__ import annotations

import argparse
import socket
import time
from collections import OrderedDict
from pathlib import Path

from protocol import (MsgType, ProtocolError, decode_packet, encode_packet,
                      pack_credit, result_receipt_tag, solve_task, unpack_ack)
from log_utils import EventLogger


class Worker:
    def __init__(self, worker_id, server_address, log_file,
                 heartbeat_interval=0.3, retry_interval=0.4):
        self.worker_id = worker_id
        self.server_address = server_address
        self.logger = EventLogger(log_file, f"worker_{worker_id}")
        self.heartbeat_interval = heartbeat_interval
        self.retry_interval = retry_interval
        self.results = {}  # task_id -> cached result bytes (never recompute on repeats)
        self.to_compute = OrderedDict()  # task_id -> (attempt, task payload), oldest first
        self.pending = {}  # task_id -> (attempt, most recent send time)
        self.acknowledged = set()
        self.executions = 0
        self.has_received_task = False
        self.received_packets = 0
        self.sent_packets = 0

    def send(self, sock, message_type, task_id=0, attempt=0, payload=b"", note=""):
        data = encode_packet(message_type, task_id, self.worker_id, attempt, payload)
        sock.sendto(data, self.server_address)
        self.logger.packet("send", decode_packet(data), self.server_address, len(data), note)
        self.sent_packets += 1

    def receive(self, sock):
        try:
            data, addr = sock.recvfrom(2048)
        except socket.timeout:
            return
        if addr != self.server_address:
            self.logger.log("ignored_packet", reason="wrong server address")
            return
        try:
            packet = decode_packet(data)
        except ProtocolError as exc:
            self.logger.log("invalid_packet", reason=str(exc))
            return
        self.logger.packet("receive", packet, addr, len(data))
        self.received_packets += 1
        if packet.worker_id != self.worker_id:
            self.logger.log("ignored_packet", reason="packet assigned to other worker")
            return
        now = time.monotonic()
        if packet.message_type == MsgType.TASK_DISPATCH:
            self.has_received_task = True
            if packet.task_id in self.results:
                self.logger.log("cached_result_used", task_id=packet.task_id)
                self.send_result(sock, packet.task_id, packet.attempt, now)
            else:  # a repeated dispatch only updates the attempt; the job is queued once
                self.to_compute[packet.task_id] = (packet.attempt, packet.payload)
        elif packet.message_type == MsgType.ACK_RESULT:
            result = self.results.get(packet.task_id)
            if result is None:
                return
            try:
                received_tag = unpack_ack(packet.payload)
            except ProtocolError:
                return
            expected_tag = result_receipt_tag(packet.task_id, result)
            if received_tag == expected_tag:
                self.acknowledged.add(packet.task_id)
                self.pending.pop(packet.task_id, None)
                self.logger.log("result_acknowledged", task_id=packet.task_id, receipt_tag=received_tag)
            else:
                self.logger.log("wrong_receipt_tag", task_id=packet.task_id)

    def send_result(self, sock, task_id, attempt, now):
        acknowledged = task_id in self.acknowledged
        self.send(sock, MsgType.TASK_RESULT, task_id, attempt, self.results[task_id],
                  note="cached" if acknowledged else "computed_or_reused")
        if not acknowledged:
            self.pending[task_id] = (attempt, now)

    # --- Youssef core: one job per loop turn, so heartbeats continue between jobs ---

    def compute_next(self, sock):
        """Compute the oldest queued job and send its result."""
        if not self.to_compute:
            return
        task_id, (attempt, payload) = self.to_compute.popitem(last=False)
        self.logger.log("compute_start", task_id=task_id, attempt=attempt)
        try:
            self.results[task_id] = solve_task(payload)
        except ProtocolError as exc:
            self.logger.log("invalid_task", task_id=task_id, reason=str(exc))
            return
        self.executions += 1
        self.logger.log("compute_finished", task_id=task_id, attempt=attempt)
        self.send_result(sock, task_id, attempt, time.monotonic())

    def run(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            self.logger.log("worker_start", worker_id=self.worker_id, local_port=sock.getsockname()[1])
            self.send(sock, MsgType.WORKER_JOIN, payload=pack_credit(1))
            last_heartbeat = time.monotonic()
            last_join = last_heartbeat
            while True:
                sock.settimeout(0.001 if self.to_compute else 0.02)
                self.receive(sock)
                self.compute_next(sock)
                now = time.monotonic()
                # UDP has no delivery guarantee: resend JOIN until dispatched work.
                if not self.has_received_task and now - last_join >= 1.0:
                    self.send(sock, MsgType.WORKER_JOIN, payload=pack_credit(1), note="join_retry")
                    last_join = now
                if now - last_heartbeat >= self.heartbeat_interval:
                    self.send(sock, MsgType.HEARTBEAT, payload=pack_credit(1))
                    last_heartbeat = now
                for task_id, (attempt, last_send) in list(self.pending.items()):
                    if now - last_send >= self.retry_interval:
                        self.send(sock, MsgType.TASK_RESULT, task_id, attempt,
                                  self.results[task_id], note="retry_unacked_result")
                        self.pending[task_id] = (attempt, now)


def main():
    parser = argparse.ArgumentParser(description="FleetGuard-RJDAP worker client")
    parser.add_argument("--id", type=int, required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--log", type=Path, default=None)
    args = parser.parse_args()
    if not 1 <= args.id <= 65535:
        parser.error("Worker ID must be between 1 and 65535")
    log_file = args.log or Path(f"results/manual/logs/worker_{args.id}.jsonl")
    worker = Worker(args.id, (args.host, args.port), log_file)
    try:
        worker.run()
    except KeyboardInterrupt:
        pass
    finally:
        worker.logger.log("worker_end", executions=worker.executions,
                          packets_sent=worker.sent_packets, packets_received=worker.received_packets)
        worker.logger.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
