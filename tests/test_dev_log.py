# Tests for the event log helpers of scripts/dev.py: line parsing and crash address extraction.
import unittest

from helpers import load_script

dev = load_script("dev")

LOG = """\
    0.341 I sys  ---- previous run: last 724 bytes ----
   38.132 W net  uplink lost, reason 8
    0.343 I sys  boot #7, reset: panic (4), fw v0.2.0, heap 291772 B, PSRAM 2061308 B
    0.343 E sys  crash: StoreProhibited, PC 0x42023c8d
    0.343 E sys  backtrace: 0x42023c8a 0x42027d50 0x4201459d 0x42023C8A
    1.001 I ota  job 3 start, largest internal block 0x40001234 B
garbage line 0x42000000
"""


class DevLogTest(unittest.TestCase):
    def test_parse_line(self):
        self.assertEqual(dev.parse_line("   38.132 W net  uplink lost, reason 8"),
                         (38.132, "W", "net", "uplink lost, reason 8"))
        self.assertEqual(dev.parse_line("12345.000 E list x"), (12345.0, "E", "list", "x"))
        self.assertIsNone(dev.parse_line("garbage line"))
        self.assertIsNone(dev.parse_line(""))

    def test_crash_addrs(self):
        # Only the crash and backtrace lines count; each address one time, lower case
        self.assertEqual(dev.crash_addrs(LOG), ["0x42023c8d", "0x42023c8a", "0x42027d50", "0x4201459d"])
        self.assertEqual(dev.crash_addrs("    1.000 I sys  boot #1\n"), [])

    def test_restarted(self):
        self.assertFalse(dev.restarted("3", "3", 100, 150, "    9.000 I net  internet up\n"))
        self.assertTrue(dev.restarted("3", "3", 100, 50, ""))
        self.assertTrue(dev.restarted("3", "4", 100, 150, ""))
        self.assertTrue(dev.restarted(None, None, 100, 150, "    0.343 I sys  boot #4, reset: panic\n"))
        self.assertFalse(dev.restarted("3", "4", 0, 150, ""))


if __name__ == "__main__":
    unittest.main()
