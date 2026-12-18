"""Unit tests for lease timeout, probation, crash detection and reassignment."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import server
from protocol import MsgType, encode_packet, expected_result, pack_credit
from server import LEASE_MAX, RESEND_ROOM, Dispatcher, WorkerInfo


class FakeEndpoint:
    """Records sent packets and hands over one incoming datagram at a time."""

    def __init__(self):
        self.sent, self.inbox = [], []

    def send(self, data, addr, packet=None, note=""):
        self.sent.append(packet)

    def recv(self, timeout):
        return self.inbox.pop(0)

    def log_receive(self, *args, **kwargs):
        pass


class LeaseFormulaTests(unittest.TestCase):
    def test_initial_then_measured(self):
        worker = WorkerInfo(("127.0.0.1", 1), 0.0, 1)
        self.assertEqual(worker.lease_timeout(0.5), 0.5)
        worker.add_sample(0.1)  # deviation starts at half the sample
        self.assertAlmostEqual(worker.lease_timeout(0.5), 0.1 + 4 * 0.05 + RESEND_ROOM)

    def test_limits(self):
        worker = WorkerInfo(("127.0.0.1", 1), 0.0, 1)
        for _ in range(100):
            worker.add_sample(0.001)
        self.assertAlmostEqual(worker.lease_timeout(0.5), 0.001 + 0.05 + RESEND_ROOM, places=3)
        worker.add_sample(60)
        self.assertEqual(worker.lease_timeout(0.5), LEASE_MAX)


class ReassignmentTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.hub = Dispatcher("127.0.0.1", 0, 10, Path(folder.name), 2, 0.5, 1.0, 5)
        self.addCleanup(self.hub.logger.close)
        self.net = FakeEndpoint()
        for worker_id in (1, 2):
            self.receive(0.0, MsgType.WORKER_JOIN, 0, worker_id, 0, pack_credit(1))

    def receive(self, now, kind, task_id, worker_id, attempt, payload):
        self.net.inbox.append((encode_packet(kind, task_id, worker_id, attempt, payload),
                               ("127.0.0.1", worker_id)))
        with mock.patch.object(server.time, "monotonic", return_value=now):
            self.hub.receive(self.net)

    def result(self, now, task_id, worker_id, attempt):
        self.receive(now, MsgType.TASK_RESULT, task_id, worker_id, attempt,
                     expected_result(task_id))

    def heartbeat(self, now, worker_id):
        self.receive(now, MsgType.HEARTBEAT, 0, worker_id, 0, pack_credit(1))

    def tick(self, now):
        self.hub.check_timers(now)
        self.hub.dispatch_next(self.net, now)

    def last(self):
        packet = self.net.sent[-1]
        return packet.task_id, packet.worker_id, packet.attempt

    def test_expired_lease_moves_job_and_starts_probation(self):
        self.tick(0.0)
        self.assertEqual(self.last(), (1, 1, 1))
        self.tick(0.49)
        self.assertEqual(len(self.net.sent), 1)
        self.tick(0.5)
        self.assertEqual(self.last(), (1, 2, 2))
        self.assertEqual(self.hub.reassigned_task_count, 1)
        self.assertEqual(self.hub.eligible_workers(0.5), [2])
        self.heartbeat(0.6, 1)
        self.assertEqual(self.hub.eligible_workers(0.6), [1, 2])

    def test_silent_worker_is_dead_until_heard_again(self):
        self.tick(0.0)
        self.hub.jobs[1].lease_until = 99.0  # a long lease must not delay crash recovery
        self.heartbeat(0.9, 2)
        self.tick(1.0)
        self.assertEqual(self.hub.workers_declared_dead, 1)
        self.assertEqual(self.last(), (1, 2, 2))
        self.tick(1.1)
        self.assertEqual(self.hub.workers_declared_dead, 1)
        self.heartbeat(1.2, 1)
        self.assertFalse(self.hub.workers[1].dead)

    def test_all_pending_jobs_of_a_dead_worker_are_moved(self):
        with mock.patch.object(server, "MAX_JOBS_IN_FLIGHT", 4):
            for _ in range(4):
                self.hub.dispatch_next(self.net, 0.0)
            for job in self.hub.jobs.values():
                job.lease_until = 99.0
            mine = [job.task_id for job in self.hub.jobs.values() if job.worker_id == 1]
            self.heartbeat(0.9, 2)
            self.hub.check_timers(1.0)
            self.assertEqual(list(self.hub.put_back_queue), mine)
            for _ in mine:
                self.hub.dispatch_next(self.net, 1.0)
            self.assertTrue(all(self.hub.jobs[t].worker_id == 2 for t in mine))

    def test_late_result_is_counted_once_and_stops_the_waiting_job(self):
        self.tick(0.0)
        self.hub.check_timers(0.5)
        self.assertEqual(list(self.hub.put_back_queue), [1])
        self.result(0.55, 1, 1, 1)
        self.assertFalse(self.hub.put_back_queue)
        self.assertEqual(list(self.hub.completed), [1])
        self.assertAlmostEqual(self.hub.workers[1].turnaround, 0.55)
        self.tick(0.56)
        self.assertEqual(self.last()[0], 2)

    def test_both_workers_answer_but_one_result_counts(self):
        self.tick(0.0)
        self.tick(0.5)
        self.result(0.6, 1, 1, 1)
        self.result(0.7, 1, 2, 2)
        self.assertEqual(len(self.hub.task_rows), 1)
        self.assertEqual(self.hub.duplicate_results_dropped, 1)
        self.assertAlmostEqual(self.hub.workers[1].turnaround, 0.6)

    def test_heartbeat_keeps_the_estimate(self):
        self.tick(0.0)
        self.result(0.1, 1, 1, 1)
        self.heartbeat(0.2, 1)
        self.assertAlmostEqual(self.hub.workers[1].turnaround, 0.1)


if __name__ == "__main__":
    unittest.main()
