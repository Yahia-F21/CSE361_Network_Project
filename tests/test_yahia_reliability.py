"""Unit tests strictly for Yahia's Phase 2 reliability, RTO, cache, netlog, and late re-ACK code."""
from __future__ import annotations

import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netlog import Impairment, UdpEndpoint
from protocol import (
    MsgType,
    decode_packet,
    encode_packet,
    expected_result,
    pack_ack,
    pack_credit,
    pack_task,
)
from server import Dispatcher
from worker import ALPHA, BETA, CLOCK_GRANULARITY, MAX_RESENDS, Worker


class FakeEndpoint:
    """In-memory endpoint stub for deterministic unit testing of Worker methods."""

    def __init__(self):
        self.sent: list[tuple[bytes, tuple[str, int], object, str]] = []

    def send(self, data, addr, packet=None, note="", now=None):
        self.sent.append((data, addr, packet, note))

    def flush(self, now=None):
        return 0


class NetlogTests(unittest.TestCase):
    def test_impairment_deterministic_with_seed(self):
        a = Impairment(loss_rate=0.25, delay_ms=50.0, jitter_ms=10.0, seed=42)
        b = Impairment(loss_rate=0.25, delay_ms=50.0, jitter_ms=10.0, seed=42)
        self.assertEqual([a.should_drop() for _ in range(50)], [b.should_drop() for _ in range(50)])
        self.assertGreater(a.dropped_count, 0)

        delays_a = [a.sample_delay() for _ in range(50)]
        delays_b = [b.sample_delay() for _ in range(50)]
        self.assertEqual(delays_a, delays_b)
        for d in delays_a:
            self.assertGreaterEqual(d, 0.040 - 1e-9)
            self.assertLessEqual(d, 0.060 + 1e-9)

    def test_udp_endpoint_delayed_send(self):
        imp = Impairment(loss_rate=0.0, delay_ms=60.0, jitter_ms=0.0, seed=1)
        with UdpEndpoint(("127.0.0.1", 0)) as receiver, UdpEndpoint(
            ("127.0.0.1", 0), impairment=imp
        ) as sender:
            raw = encode_packet(MsgType.TASK_RESULT, 7, 1, 1, expected_result(7))
            pkt = decode_packet(raw)
            t0 = time.monotonic()
            sender.send(raw, receiver.local_addr, packet=pkt, note="retransmission 1", now=t0)
            self.assertEqual(sender.queued_count, 1)
            self.assertIsNone(receiver.recv(timeout=0.015))
            got = None
            deadline = t0 + 0.5
            while got is None and time.monotonic() < deadline:
                sender.flush()
                got = receiver.recv(timeout=0.01)
            elapsed = time.monotonic() - t0
            self.assertIsNotNone(got)
            self.assertGreaterEqual(elapsed, 0.045)
            self.assertEqual(got[0], raw)


class WorkerReliabilityTests(unittest.TestCase):
    def _make_worker(self, tmp: str, initial_rto: float = 0.10) -> Worker:
        return Worker(
            worker_id=1,
            server_address=("127.0.0.1", 9000),
            log_file=Path(tmp) / "w1.jsonl",
            initial_rto=initial_rto,
        )

    def test_jacobson_karels_rto_formula(self):
        with tempfile.TemporaryDirectory() as tmp:
            w = self._make_worker(tmp, initial_rto=0.10)
            self.assertAlmostEqual(w.rto(), 0.10, places=6)

            # First sample: SRTT = R, RTTVAR = R / 2, RTO = SRTT + 4 * RTTVAR
            w.add_rtt(0.15)
            self.assertAlmostEqual(w.srtt, 0.15, places=6)
            self.assertAlmostEqual(w.rttvar, 0.075, places=6)
            self.assertAlmostEqual(w.rto(), 0.15 + 4.0 * 0.075, places=6)

            # Second sample: R = 0.17
            expected_rttvar = (1.0 - BETA) * 0.075 + BETA * abs(0.15 - 0.17)
            expected_srtt = (1.0 - ALPHA) * 0.15 + ALPHA * 0.17
            w.add_rtt(0.17)
            self.assertAlmostEqual(w.rttvar, expected_rttvar, places=6)
            self.assertAlmostEqual(w.srtt, expected_srtt, places=6)
            self.assertAlmostEqual(w.rto(), expected_srtt + 4.0 * expected_rttvar, places=6)

            # Constant RTT collapses RTTVAR -> 0; RFC 6298 clock granularity G keeps a safety margin.
            for _ in range(40):
                w.add_rtt(0.156)
            self.assertGreaterEqual(w.rto(), 0.156 + CLOCK_GRANULARITY - 1e-4)
            w.logger.close()

    def test_karns_rule_ignores_retransmitted_rtt_and_adapts_on_clean_ack(self):
        with tempfile.TemporaryDirectory() as tmp:
            w = self._make_worker(tmp, initial_rto=0.10)
            ep = FakeEndpoint()
            t0 = 100.0
            dispatch1 = decode_packet(encode_packet(MsgType.TASK_DISPATCH, 1, 1, 1, pack_task(1)))
            w.on_task(ep, dispatch1, t0)
            w.pending[1].first_sent = t0
            w.pending[1].last_sent = t0

            # Trigger retransmission 1 at t0 + 0.105
            sent = w.resend_unacked(ep, t0 + 0.105)
            self.assertEqual(sent, 1)
            self.assertEqual(ep.sent[-1][3], "retransmission 1")
            self.assertAlmostEqual(w.backed_off_rto, 0.20, places=6)

            # Late ACK arrives at t0 + 0.15 -> Karn's rule MUST NOT initialize SRTT
            ack1 = decode_packet(
                encode_packet(MsgType.ACK_RESULT, 1, 1, 1, pack_ack(1, expected_result(1)))
            )
            w.on_ack(ack1, t0 + 0.15)
            self.assertIsNone(w.srtt)
            self.assertNotIn(1, w.pending)
            self.assertIn(1, w.acknowledged)
            self.assertAlmostEqual(w.rto(), 0.20, places=6)

            # Next fresh task succeeds without resend -> valid RTT sample initializes SRTT
            dispatch2 = decode_packet(encode_packet(MsgType.TASK_DISPATCH, 2, 1, 1, pack_task(2)))
            w.on_task(ep, dispatch2, t0 + 0.20)
            w.pending[2].first_sent = t0 + 0.20
            w.pending[2].last_sent = t0 + 0.20
            ack2 = decode_packet(
                encode_packet(MsgType.ACK_RESULT, 2, 1, 1, pack_ack(2, expected_result(2)))
            )
            w.on_ack(ack2, t0 + 0.35)
            self.assertAlmostEqual(w.srtt, 0.15, places=6)
            self.assertAlmostEqual(w.rttvar, 0.075, places=6)
            self.assertIsNone(w.backed_off_rto)
            self.assertAlmostEqual(w.rto(), 0.45, places=6)
            w.logger.close()

    def test_worker_stops_after_six_resends(self):
        with tempfile.TemporaryDirectory() as tmp:
            w = self._make_worker(tmp, initial_rto=0.10)
            ep = FakeEndpoint()
            now = 50.0
            dispatch = decode_packet(encode_packet(MsgType.TASK_DISPATCH, 9, 1, 1, pack_task(9)))
            w.on_task(ep, dispatch, now)
            w.pending[9].first_sent = now
            w.pending[9].last_sent = now

            for _ in range(15):
                now += 5.0
                w.resend_unacked(ep, now)
            notes = [item[3] for item in ep.sent if item[3].startswith("retransmission ")]
            self.assertEqual(notes, [f"retransmission {i}" for i in range(1, MAX_RESENDS + 1)])
            self.assertNotIn(9, w.pending)
            self.assertEqual(w.abandoned_acks, 1)
            w.logger.close()

    def test_worker_result_cache_never_recomputes(self):
        with tempfile.TemporaryDirectory() as tmp:
            w = self._make_worker(tmp)
            ep = FakeEndpoint()
            dispatch1 = decode_packet(encode_packet(MsgType.TASK_DISPATCH, 4, 1, 1, pack_task(4)))
            dispatch2 = decode_packet(encode_packet(MsgType.TASK_DISPATCH, 4, 1, 2, pack_task(4)))
            w.on_task(ep, dispatch1, 10.0)
            w.on_task(ep, dispatch2, 10.1)
            self.assertEqual(w.executions, 1)
            self.assertEqual(w.cache_hits, 1)

            ack = decode_packet(
                encode_packet(MsgType.ACK_RESULT, 4, 1, 2, pack_ack(4, expected_result(4)))
            )
            w.on_ack(ack, 10.2)
            # Even after ACK, a stale duplicate dispatch must not recompute or re-arm pending
            w.on_task(ep, dispatch2, 10.3)
            self.assertEqual(w.executions, 1)
            self.assertEqual(w.cache_hits, 2)
            self.assertNotIn(4, w.pending)
            w.logger.close()


class ServerFinishLateReackTests(unittest.TestCase):
    def test_finish_late_reack_loop_answers_duplicate_result_without_double_counting(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "run"
            hub = Dispatcher(
                host="127.0.0.1",
                port=0,
                total_tasks=1,
                output=out,
                min_workers=1,
                reassign_timeout=0.5,
                worker_timeout=2.0,
                startup_timeout=5.0,
                finish_grace=0.25,
            )
            with UdpEndpoint(("127.0.0.1", 0), event_logger=hub.logger) as hub_ep, UdpEndpoint(
                ("127.0.0.1", 0)
            ) as worker_ep:
                join_raw = encode_packet(MsgType.WORKER_JOIN, 0, 1, 0, pack_credit(1))
                worker_ep.send(join_raw, hub_ep.local_addr)
                hub.receive(hub_ep)
                hub.completed[1] = expected_result(1)

                dup_raw = encode_packet(MsgType.TASK_RESULT, 1, 1, 1, expected_result(1))
                worker_ep.send(dup_raw, hub_ep.local_addr)

                summary = hub.finish(hub_ep, duration=0.1, passed=True, failure="")
                reply = worker_ep.recv(timeout=0.2)

                self.assertIsNotNone(reply)
                ack_pkt = decode_packet(reply[0])
                self.assertEqual(ack_pkt.message_type, MsgType.ACK_RESULT)
                self.assertEqual(ack_pkt.task_id, 1)
                self.assertEqual(summary["completed_tasks"], 1)
                self.assertEqual(summary["unique_results_counted"], 1)
                self.assertEqual(summary["duplicate_results_dropped"], 1)
                self.assertEqual(summary["late_reacks_sent"], 1)


if __name__ == "__main__":
    unittest.main()
