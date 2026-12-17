"""Unit tests for wire encoding, corruption rejection, task math and receipt binding."""
from __future__ import annotations

import csv
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from netlog import PacketLog
from protocol import (HEADER_SIZE, LARGE_TASK_SIZE, MAX_DATAGRAM_SIZE, MsgType, ProtocolError,
                      Reassembler, build_task_packets, decode_packet, encode_packet,
                      expected_result, pack_ack, pack_task, result_receipt_tag,
                      solve_task, try_decode, unpack_ack)


class ProtocolTests(unittest.TestCase):
    def test_header_size(self):
        self.assertEqual(HEADER_SIZE, 16)

    def test_encode_decode(self):
        encoded = encode_packet(MsgType.TASK_DISPATCH, 25, 3, 2, pack_task(25))
        decoded = decode_packet(encoded)
        self.assertEqual(decoded.message_type, MsgType.TASK_DISPATCH)
        self.assertEqual((decoded.task_id, decoded.worker_id, decoded.attempt), (25, 3, 2))
        self.assertEqual(len(encoded), 28)

    def test_checksums_reject_corruption(self):
        encoded = bytearray(encode_packet(MsgType.TASK_DISPATCH, 1, 1, 1, pack_task(1)))
        encoded[-1] ^= 0x01
        with self.assertRaises(ProtocolError):
            decode_packet(bytes(encoded))

    def test_datagram_limit(self):
        self.assertEqual(MAX_DATAGRAM_SIZE, 512)
        with self.assertRaises(ProtocolError):
            encode_packet(MsgType.TASK_DISPATCH, 1, 1, 1, b"a" * 497)

    def test_task_answer_matches(self):
        for task_id in (1, 3, 1000):
            self.assertEqual(solve_task(pack_task(task_id)), expected_result(task_id))

    def test_receipt_tag_depends_on_task_id(self):
        result = expected_result(1)
        original = result_receipt_tag(1, result)
        self.assertEqual(unpack_ack(pack_ack(1, result)), original)
        self.assertNotEqual(result_receipt_tag(2, result), original)

    def test_try_decode_returns_none_on_corruption(self):
        encoded = bytearray(encode_packet(MsgType.TASK_DISPATCH, 1, 1, 1, pack_task(1)))
        self.assertIsNotNone(try_decode(bytes(encoded)))
        encoded[-1] ^= 0x01
        self.assertIsNone(try_decode(bytes(encoded)))

    def test_build_task_packets_1203_bytes(self):
        job = b"abcdefghij" * 120 + b"123"
        self.assertEqual(len(job), 1203)
        packets = build_task_packets(10, 2, 1, job)
        self.assertEqual(len(packets), 3)
        for datagram in packets:
            self.assertLessEqual(len(datagram), MAX_DATAGRAM_SIZE)
            self.assertIsNotNone(try_decode(datagram))

    def test_reassembler_out_of_order(self):
        job = b"abcdefghij" * 120 + b"123"
        raw_packets = build_task_packets(11, 2, 1, job)
        decoded = []
        for datagram in raw_packets:
            decoded.append(try_decode(datagram))

        reassembler = Reassembler()
        self.assertIsNone(reassembler.add(decoded[2], 0.1))
        self.assertIsNone(reassembler.add(decoded[0], 0.2))
        rebuilt = reassembler.add(decoded[1], 0.3)
        self.assertEqual(rebuilt, job)
        self.assertGreater(reassembler.out_of_order, 0)

    def test_reassembler_duplicate_fragment(self):
        job = b"abcdefghij" * 120 + b"123"
        raw_packets = build_task_packets(12, 2, 1, job)
        decoded = []
        for datagram in raw_packets:
            decoded.append(try_decode(datagram))

        reassembler = Reassembler()
        self.assertIsNone(reassembler.add(decoded[0], 0.1))
        self.assertIsNone(reassembler.add(decoded[0], 0.15))
        self.assertIsNone(reassembler.add(decoded[1], 0.2))
        rebuilt = reassembler.add(decoded[2], 0.3)
        self.assertEqual(rebuilt, job)
        self.assertEqual(reassembler.duplicates, 1)

    def test_reassembler_missing_fragment_expires(self):
        job = b"abcdefghij" * 120 + b"123"
        raw_packets = build_task_packets(13, 2, 1, job)
        decoded = []
        for datagram in raw_packets:
            decoded.append(try_decode(datagram))

        reassembler = Reassembler(timeout=2.0)
        self.assertIsNone(reassembler.add(decoded[0], 0.0))
        self.assertIsNone(reassembler.add(decoded[1], 0.1))
        expired_count = reassembler.expire(2.5)
        self.assertEqual(expired_count, 1)
        self.assertEqual(reassembler.expired, 1)
        self.assertEqual(len(reassembler.jobs), 0)

    def test_small_job_single_fragment(self):
        job = pack_task(1)
        raw_packets = build_task_packets(14, 1, 1, job)
        self.assertEqual(len(raw_packets), 1)
        decoded = try_decode(raw_packets[0])
        self.assertIsNotNone(decoded)

        reassembler = Reassembler()
        rebuilt = reassembler.add(decoded, 0.1)
        self.assertEqual(rebuilt, job)
        self.assertEqual(reassembler.out_of_order, 0)

    def test_large_task_pack_and_solve(self):
        job = pack_task(5, LARGE_TASK_SIZE)
        self.assertEqual(len(job), 1203)
        raw_packets = build_task_packets(5, 1, 1, job)
        self.assertEqual(len(raw_packets), 3)

        decoded = []
        for datagram in raw_packets:
            decoded.append(try_decode(datagram))

        reassembler = Reassembler()
        self.assertIsNone(reassembler.add(decoded[2], 0.1))
        self.assertIsNone(reassembler.add(decoded[0], 0.2))
        rebuilt = reassembler.add(decoded[1], 0.3)
        self.assertEqual(rebuilt, job)
        self.assertEqual(solve_task(rebuilt), expected_result(5))

    def test_packet_log_writes_csv_rows(self):
        job = pack_task(7, LARGE_TASK_SIZE)
        frag_packets = build_task_packets(7, 2, 1, job)
        ack_bytes = encode_packet(MsgType.ACK_RESULT, 7, 2, 1, pack_ack(7, expected_result(7)))

        with tempfile.TemporaryDirectory() as tmp_dir:
            csv_path = Path(tmp_dir) / "w2_packets.csv"
            log = PacketLog(csv_path)
            pkt0 = decode_packet(frag_packets[0])
            pkt_ack = decode_packet(ack_bytes)
            log.write("send", pkt0, ("127.0.0.1", 9000), len(frag_packets[0]), "new frag 0/3", now_monotonic=1.25)
            log.write("recv", pkt_ack, ("127.0.0.1", 9000), len(ack_bytes), "", now_monotonic=1.30)
            log.close()

            with csv_path.open("r", encoding="utf-8", newline="") as file:
                rows = list(csv.DictReader(file))

        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["direction"], "send")
        self.assertEqual(rows[0]["msg_type"], "TASK_DISPATCH")
        self.assertEqual(rows[0]["task_id"], "7")
        self.assertEqual(rows[0]["frag_index"], "0")
        self.assertEqual(rows[0]["frag_count"], "3")
        self.assertEqual(rows[0]["note"], "new frag 0/3")
        self.assertEqual(rows[1]["direction"], "recv")
        self.assertEqual(rows[1]["msg_type"], "ACK_RESULT")
        self.assertEqual(rows[1]["frag_index"], "")
        self.assertEqual(rows[1]["frag_count"], "")


if __name__ == "__main__":
    unittest.main()
