# Tests for scripts/release_notes.py.
import os
import subprocess
import sys
import unittest

from helpers import SCRIPTS, load_script

rn = load_script("release_notes")

CHANGELOG = """# Changelog

## [Unreleased]
- Work in progress.

## [0.3.0] - 2026-12-01
### Added
- Feature three.

## [0.2.0] - 2026-11-27
### Added
- Feature two.

[0.3.0]: https://example.com/v0.3.0
"""


class ReleaseNotesTest(unittest.TestCase):
    def test_section(self):
        self.assertEqual(rn.section(CHANGELOG, "0.3.0"), "### Added\n- Feature three.")
        self.assertEqual(rn.section(CHANGELOG, "0.2.0"), "### Added\n- Feature two.")

    def test_missing(self):
        self.assertIsNone(rn.section(CHANGELOG, "9.9.9"))
        self.assertIsNone(rn.notes(CHANGELOG, "9.9.9"))
        # A section without items is not "missing": notes() gives "", not None
        self.assertEqual(rn.notes("## [1.0.0] - 2026-01-01\n\n## [0.9.0]\n- x\n", "1.0.0"), "")

    def test_install_appended(self):
        text = rn.notes(CHANGELOG, "0.2.0")
        self.assertTrue(text.startswith("### Added\n- Feature two.\n\n"))
        self.assertTrue(text.endswith(rn.INSTALL))
        self.assertIn("### How to install", text)

    def test_missing_exit_code(self):
        r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "release_notes.py"), "v99.99.99"],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 1)
        self.assertIn("99.99.99", r.stderr)


if __name__ == "__main__":
    unittest.main()
