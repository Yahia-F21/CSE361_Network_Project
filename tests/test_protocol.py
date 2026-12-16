"""Unit tests for wire encoding, corruption rejection, task math and receipt binding."""
from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from protocol import (HEADER_SIZE, MAX_DATAGRAM_SIZE, MsgType, ProtocolError,
                      decode_packet, encode_packet, expected_result, pack_ack, pack_task,
                      result_receipt_tag, solve_task, unpack_ack)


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


if __name__ == "__main__":
    unittest.main()
