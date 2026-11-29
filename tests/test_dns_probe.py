# Tests for scripts/dns_probe.py: packet build, stat math, arguments. No network.
import struct
import unittest

from helpers import load_script

dp = load_script("dns_probe")


class PacketTest(unittest.TestCase):
    def test_query(self):
        q = dp.build_query(0x1234, "ads.example.com")
        self.assertEqual(struct.unpack(">HHHHHH", q[:12]), (0x1234, 0x0100, 1, 0, 0, 0))
        self.assertEqual(q[12:], b"\x03ads\x07example\x03com\x00\x00\x01\x00\x01")

    def test_reply_id(self):
        self.assertEqual(dp.reply_id(b"\x12\x34\x81\x80" + b"\0" * 8), 0x1234)
        self.assertIsNone(dp.reply_id(b"\x12\x34\x01\x00" + b"\0" * 8))   # a query, not an answer
        self.assertIsNone(dp.reply_id(b"\x12\x34"))


class StatTest(unittest.TestCase):
    def test_percentile(self):
        v = list(range(1, 101))
        self.assertEqual(dp.percentile(v, 50), 50)
        self.assertEqual(dp.percentile(v, 99), 99)
        self.assertEqual(dp.percentile(v, 100), 100)
        self.assertEqual(dp.percentile([7], 99), 7)
        self.assertIsNone(dp.percentile([], 50))

    def test_stats(self):
        sent = {1: 0.0, 2: 0.0, 3: 0.0}
        ans = {1: 0.010, 2: 0.030}
        n, lost, p50, p99 = dp.stats(sent, ans)
        self.assertEqual((n, lost), (2, 1))
        self.assertAlmostEqual(p50, 10.0)
        self.assertAlmostEqual(p99, 30.0)


class ArgsTest(unittest.TestCase):
    def test_default_rates(self):
        self.assertEqual(dp.parse_args(["burst"]).rate, 40.0)
        self.assertEqual(dp.parse_args(["slowexport"]).rate, 20.0)
        self.assertEqual(dp.parse_args(["burst", "--rate", "5"]).rate, 5.0)

    def test_bad_rate(self):
        with self.assertRaises(SystemExit):
            dp.parse_args(["burst", "--rate", "0"])


if __name__ == "__main__":
    unittest.main()
