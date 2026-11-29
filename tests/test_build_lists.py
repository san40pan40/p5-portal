# Tests for scripts/build_lists.py. Local data only, no network.
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

from helpers import SCRIPTS, TESTS, load_script

bl = load_script("build_lists")


def read_vectors():
    out = []
    with open(os.path.join(TESTS, "hash_vectors.txt"), encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                domain, hexval = line.split()
                out.append((domain, int(hexval, 16)))
    return out


class HashTest(unittest.TestCase):
    def test_vectors(self):
        vectors = read_vectors()
        self.assertGreaterEqual(len(vectors), 3)
        for domain, value in vectors:
            with self.subTest(domain=domain):
                self.assertEqual(bl.h48(domain), value)

    def test_48_bits(self):
        self.assertLess(bl.h48("a.very.long.subdomain.example.org"), 1 << 48)


class ParseTest(unittest.TestCase):
    def names(self, text, fmt):
        return [d for d in (bl.normalize(n) for n in bl.parse(text, fmt)) if d]

    def test_hosts(self):
        text = ("# comment\n0.0.0.0 ads.example.com tracker.example.net\n127.0.0.1 localhost\n"
                "0.0.0.0 0.0.0.0\n::1 ip6-localhost\n0.0.0.0 x.example.org # tail comment\n0.0.0.0\n")
        self.assertEqual(self.names(text, "hosts"),
                         ["ads.example.com", "tracker.example.net", "x.example.org"])

    def test_domains(self):
        text = "Ads.Example.COM.\n\n# skip\ncom\nbad_label-.example.com\n1.2.3.4\nok.example.com extra\n"
        self.assertEqual(self.names(text, "domains"), ["ads.example.com", "ok.example.com"])

    def test_adblock(self):
        text = ("[Adblock Plus 2.0]\n! comment\n||ads.example.com^\n@@||good.example.com^\n"
                "||path.example.com/ad^\n||mod.example.com^$third-party\n||*.wild.com^\n|http://x.com^\n")
        self.assertEqual(self.names(text, "adblock"), ["ads.example.com"])

    def test_idna(self):
        self.assertEqual(bl.normalize("Bücher.example"), "xn--bcher-kva.example")

    def test_unknown_format(self):
        with self.assertRaises(ValueError):
            list(bl.parse("a.com", "csv"))


class FilterTest(unittest.TestCase):
    def test_protected(self):
        domains = {"github.com", "api.github.com", "githubusercontent.com", "raw.githubusercontent.com",
                   "notgithub.com", "github.com.evil.net", "ads.example.com"}
        kept, dropped = bl.drop_protected(domains)
        self.assertEqual(dropped, 4)
        self.assertEqual(kept, {"notgithub.com", "github.com.evil.net", "ads.example.com"})

    def test_drop_children(self):
        domains = {"example.com", "ads.example.com", "a.b.example.com", "other.net"}
        self.assertEqual(sorted(bl.drop_children(domains)), ["example.com", "other.net"])

    def test_count_guard(self):
        self.assertIsNone(bl.count_error(150, 100))
        self.assertIsNone(bl.count_error(50, 100))
        self.assertIsNotNone(bl.count_error(151, 100))
        self.assertIsNotNone(bl.count_error(49, 100))
        self.assertIsNone(bl.count_error(10, 100, force=True))
        self.assertIsNone(bl.count_error(10, None))
        self.assertIsNone(bl.count_error(10, 0))

    def test_bin_header(self):
        data, crc = bl.bin_data([1, 2, 0xFFFFFFFFFFFF])
        magic, ver, bits, res, count, crc2 = struct.unpack("<4sBBHII", data[:16])
        self.assertEqual((magic, ver, bits, res, count), (b"P5BL", 1, 48, 0, 3))
        self.assertEqual(crc2, crc)
        self.assertEqual(crc, zlib.crc32(data[16:]) & 0xffffffff)
        self.assertEqual(len(data), 16 + 3 * 6)


class BuildTest(unittest.TestCase):
    """Run the full script on local files."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.local = os.path.join(d, "local")
        self.out = os.path.join(d, "out")
        os.makedirs(self.local)
        sources = [
            {"id": "h", "name": "H", "url": "x", "homepage": "x", "license": "MIT", "format": "hosts"},
            {"id": "a", "name": "A", "url": "x", "homepage": "x", "license": "CC0", "format": "adblock"},
        ]
        self.sources = os.path.join(d, "sources.json")
        with open(self.sources, "w", encoding="utf-8") as f:
            json.dump(sources, f)
        with open(os.path.join(self.local, "h.txt"), "w", encoding="utf-8") as f:
            f.write("0.0.0.0 doubleclick.net ad.de.doubleclick.net example.com\n"
                    "0.0.0.0 github.com raw.githubusercontent.com\n0.0.0.0 b.example.org\n")
        with open(os.path.join(self.local, "a.txt"), "w", encoding="utf-8") as f:
            f.write("||example.com^\n||api.github.com^\n||c.example.org^\n")

    def tearDown(self):
        self.tmp.cleanup()

    def run_script(self, *extra):
        cmd = [sys.executable, os.path.join(SCRIPTS, "build_lists.py"), "--sources", self.sources,
               "--local", self.local, "--out", self.out, "--sample"] + list(extra)
        env = dict(os.environ)
        env.pop("GITHUB_OUTPUT", None)
        return subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=30)

    def write_prev(self, count):
        path = os.path.join(self.tmp.name, "prev.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"v": 1, "gen": "old", "lists": [{"id": "p5", "count": count, "src": "old"}]}, f)
        return path

    def test_output(self):
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("protected domains dropped: 3", r.stdout)
        with open(os.path.join(self.out, "p5.bin"), "rb") as f:
            data = f.read()
        magic, ver, bits, _, count, crc = struct.unpack("<4sBBHII", data[:16])
        self.assertEqual((magic, ver, bits), (b"P5BL", 1, 48))
        payload = data[16:]
        self.assertEqual(crc, zlib.crc32(payload) & 0xffffffff)
        hashes = [int.from_bytes(payload[i:i + 6], "little") for i in range(0, len(payload), 6)]
        self.assertEqual(hashes, sorted(set(hashes)))
        expect = {bl.h48(d) for d in ("doubleclick.net", "example.com", "b.example.org", "c.example.org")}
        self.assertEqual(set(hashes), expect)
        self.assertEqual(count, 4)
        with open(os.path.join(self.out, "index.json"), encoding="utf-8") as f:
            index = json.load(f)
        self.assertEqual(index["lists"][0]["count"], 4)
        self.assertEqual(index["lists"][0]["bytes"], len(data))

    def test_count_guard_stops(self):
        r = self.run_script("--prev", self.write_prev(100))
        self.assertEqual(r.returncode, 1)
        self.assertIn("--force", r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.out, "p5.bin")))

    def test_count_guard_force(self):
        r = self.run_script("--prev", self.write_prev(100), "--force")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_count_guard_small_change(self):
        r = self.run_script("--prev", self.write_prev(5))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
