# Tests for scripts/version.py. The import does not run git and does not write src/version_gen.h.
import unittest

from helpers import load_script

ver = load_script("version")


class VersionTest(unittest.TestCase):
    def test_info(self):
        cases = {
            # describe string: (FW_VER_NUM, FW_IS_RELEASE, FW_IS_PRERELEASE)
            "v0.2.0": (2000, 1, 0),
            "v1.12.3": (1012003, 1, 0),
            "v0.3.0-rc1": (3000, 0, 1),
            "v0.3.0-rc1-2-gdeadbee": (3000, 0, 1),
            "v0.2.0-13-gabc": (2000, 0, 0),
            "v0.2.0-13-gabc-dirty": (2000, 0, 0),
            "v0.2.0-dirty": (2000, 0, 0),
            "abc1234": (0, 0, 0),
            "dev": (0, 0, 0),
        }
        for s, expect in cases.items():
            with self.subTest(describe=s):
                self.assertEqual(ver.version_info(s), expect)


if __name__ == "__main__":
    unittest.main()
