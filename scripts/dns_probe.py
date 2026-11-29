#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
# DNS load probes for the board. Stdlib only; works on Windows and macOS.
#   uv run scripts/dns_probe.py burst      [--ip 192.168.50.62] [--count 200] [--rate 40] [--local]
#   uv run scripts/dns_probe.py slowexport [--ip ...] [--rate 20] [--path /dns/export] [--kbps 1]
# burst: send --count queries at --rate per second. Print answered, timeouts, p50 and p99.
# --local asks only blocked names: then the upstream does not count.
# slowexport: read an HTTP page very slowly and send queries at the same time.
# It asks only blocked names: the board answers them itself, so the upstream speed does not count.
# Every answer must come in less than --limit ms. A slow web client must not stop DNS.
# Exit code 1: a check failed.
import argparse
import os
import random
import select
import socket
import struct
import sys
import time

NAMES = ["example.com", "wikipedia.org", "github.com", "cloudflare.com", "python.org",
         "doubleclick.net", "adnxs.com", "mozilla.org", "debian.org", "iana.org"]
BLOCKED = ["doubleclick.net", "ads.doubleclick.net", "adnxs.com", "x.taboola.com"]   # default blocklist


def build_query(qid, name, qtype=1):
    """A DNS query with one question and RD=1."""
    hdr = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    q = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split(".")) + b"\0"
    return hdr + q + struct.pack(">HH", qtype, 1)


def reply_id(pkt):
    """The ID of a DNS answer, or None if it is no answer."""
    if len(pkt) < 12 or not pkt[2] & 0x80:
        return None
    return struct.unpack(">H", pkt[:2])[0]


def percentile(values, p):
    """Nearest-rank percentile (p in 0..100) of values; None for an empty list."""
    if not values:
        return None
    s = sorted(values)
    k = max(1, -(-len(s) * p // 100))            # ceil(n * p / 100), at least 1
    return s[min(k, len(s)) - 1]


def stats(sent, answers):
    """sent: {id: send time}, answers: {id: receive time}. Returns (answered, timeouts, p50 ms, p99 ms)."""
    lat = [(answers[i] - t) * 1000 for i, t in sent.items() if i in answers]
    return len(lat), len(sent) - len(lat), percentile(lat, 50), percentile(lat, 99)


class Prober:
    """Sends queries on one UDP socket and collects the answers by ID."""

    def __init__(self, ip, names=NAMES, port=53):
        self.addr, self.names = (ip, port), names
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setblocking(False)
        self.sent, self.answers = {}, {}
        self.ids = random.sample(range(65536), 65536)

    def send(self):
        qid = self.ids.pop()
        self.sent[qid] = time.perf_counter()
        self.sock.sendto(build_query(qid, random.choice(self.names)), self.addr)

    def poll(self, timeout):
        """Read all answers that arrive within timeout seconds."""
        end = time.perf_counter() + timeout
        while True:
            left = end - time.perf_counter()
            r, _, _ = select.select([self.sock], [], [], max(0.0, left))
            if not r:
                if left <= 0:
                    return
                continue
            try:
                pkt = self.sock.recv(2048)
            except (BlockingIOError, ConnectionResetError):   # Windows: ICMP port unreachable
                continue
            now = time.perf_counter()
            qid = reply_id(pkt)
            if qid in self.sent and qid not in self.answers:
                self.answers[qid] = now

    def run(self, count, rate, tick=None):
        """Send count queries at rate per second; tick() runs between the sends."""
        t0 = time.perf_counter()
        for n in range(count):
            self.poll(max(0.0, t0 + n / rate - time.perf_counter()))
            if tick:
                tick()
            self.send()
        self.poll(3.0)                           # wait for the late answers

    def result(self):
        return stats(self.sent, self.answers)


def fmt(ans, to, p50, p99):
    ms = lambda v: "-" if v is None else f"{v:.0f} ms"
    return f"answered {ans}, timeouts {to}, p50 {ms(p50)}, p99 {ms(p99)}"


def cmd_burst(a):
    p = Prober(a.ip, BLOCKED if a.local else NAMES)
    p.run(a.count, a.rate)
    ans, to, p50, p99 = p.result()
    print("BURST " + fmt(ans, to, p50, p99))
    return to == 0


def cmd_slowexport(a):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)   # a small window: the board must wait for us
    s.connect((a.ip, 80))
    s.sendall(f"GET {a.path} HTTP/1.1\r\nHost: {a.ip}\r\nConnection: close\r\n\r\n".encode())
    s.setblocking(False)
    got, done, head = 0, False, b""
    last = time.perf_counter()

    def tick():                                  # read about kbps KB each second
        nonlocal got, done, last, head
        now = time.perf_counter()
        if done or now - last < 1.0 / 4:
            return
        want = int(a.kbps * 1024 * (now - last))
        last = now
        try:
            b = s.recv(max(1, want))
            if len(head) < 64:
                head += b[:64]
            got += len(b)
            done = not b
        except BlockingIOError:
            pass
        except OSError:                          # the board closed the connection
            done = True

    p = Prober(a.ip, BLOCKED)
    p.run(int(a.rate * a.seconds), a.rate, tick)
    s.close()
    ans, to, p50, p99 = p.result()
    lat = sorted((p.answers[i] - t) * 1000 for i, t in p.sent.items() if i in p.answers)
    worst = lat[-1] if lat else None
    ok = to == 0 and worst is not None and worst < a.limit
    status = head.split(b"\r\n", 1)[0].decode("ascii", "replace")
    print(f"SLOWEXPORT {a.path}: '{status}', read {got} bytes{' (closed)' if done else ''}; " + fmt(ans, to, p50, p99) +
          f", max {'-' if worst is None else f'{worst:.0f} ms'} -> {'OK' if ok else 'FAIL'} (limit {a.limit} ms)")
    return ok


def parse_args(argv=None):
    ap = argparse.ArgumentParser(description="DNS load probes for the board")
    ap.add_argument("cmd", choices=["burst", "slowexport"])
    ap.add_argument("--ip", default=os.environ.get("P5_IP", "192.168.50.62"))
    ap.add_argument("--count", type=int, default=200, help="burst: queries")
    ap.add_argument("--rate", type=float, default=None, help="queries per second (burst 40, slowexport 20)")
    ap.add_argument("--local", action="store_true", help="burst: blocked names only (answered by the board)")
    ap.add_argument("--path", default="/dns/export", help="slowexport: the page to read slowly")
    ap.add_argument("--kbps", type=float, default=1.0, help="slowexport: read speed in KB/s")
    ap.add_argument("--seconds", type=float, default=15.0, help="slowexport: duration")
    ap.add_argument("--limit", type=float, default=100.0, help="slowexport: longest answer time in ms")
    a = ap.parse_args(argv)
    if a.rate is None:
        a.rate = 40.0 if a.cmd == "burst" else 20.0
    if a.rate <= 0 or a.count <= 0:
        ap.error("--rate and --count must be above 0")
    return a


def main(argv=None):
    a = parse_args(argv)
    ok = cmd_burst(a) if a.cmd == "burst" else cmd_slowexport(a)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
