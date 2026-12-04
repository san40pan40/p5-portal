# Tests for the build and TODO helpers of scripts/dev.py: flash delta and the next open TODO section.
import unittest

from helpers import load_script

dev = load_script("dev")

TODO = """\
# TODO
## Done
- [x] old item
## Next
### Release v0.4.0
- [x] done item
### Batch 8. Devices
Files: a, b.
- [ ] 8.1 step one
- [x] 8.0 step zero
### Batch 9. DNS
- [ ] later item
## Ideas
- [ ] not a batch
"""


class DevHelpersTest(unittest.TestCase):
    def test_flash_used(self):
        lines = ["RAM:   [=] 15.2% (used 49800 bytes from 327680 bytes)",
                 "Flash: [=========] 90.9% (used 1429801 bytes from 1572864 bytes)"]
        self.assertEqual(dev.flash_used(lines), 1429801)
        self.assertIsNone(dev.flash_used(["SUCCESS"]))

    def test_flash_delta(self):
        self.assertEqual(dev.flash_delta(1024 * 13, 1024 * 10), "+3.0 KB")
        self.assertEqual(dev.flash_delta(1024 * 10, 1024 * 13), "-3.0 KB")
        self.assertEqual(dev.flash_delta(1000, None), "first build")
        self.assertEqual(dev.flash_delta(1040, 1000), "+40 B")
        self.assertEqual(dev.flash_delta(1000, 1030), "-30 B")

    def test_todo_next(self):
        sec = dev.todo_next(TODO)
        self.assertTrue(sec.startswith("### Batch 8. Devices"))
        self.assertIn("- [ ] 8.1 step one", sec)
        self.assertNotIn("Batch 9", sec)
        self.assertEqual(dev.todo_next("# TODO\n### A\n- [x] done\n"), "")
        # An open item directly under "## Next" counts too
        self.assertIn("- [ ] fix X", dev.todo_next("## Done\n- [x] a\n## Next\n- [ ] fix X\n### B\n- [ ] b\n"))


if __name__ == "__main__":
    unittest.main()
