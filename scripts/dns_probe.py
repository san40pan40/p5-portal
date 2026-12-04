#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
# DNS load probes for the board. Stdlib only; works on Windows and macOS.
#   uv run scripts/dns_probe.py burst      [--ip 192.168.50.62] [--count 200] [--rate 40] [--local] [--at-once]
#   uv run scripts/dns_probe.py slowexport [--ip ...] [--rate 20] [--path /dns/export] [--kbps 1]
#   uv run scripts/dns_probe.py spray      [--ip ...] [--rounds 1] [--pps 3000]
#   uv run scripts/dns_probe.py blackhole  [--ip ...] [--count 60] [--rate 10]
#   uv run scripts/dns_probe.py ttl        [--ip ...] [--names example.com,github.com]
# burst: send --count queries at --rate per second. Print answered, timeouts, p50 and p99.
# --local asks only blocked names: then the upstream does not count.
# --at-once sends all queries without a pause: the client rate limit must drop some ("limited").
# spray: send forged answers (source port 53) to all ports 49152-65535 and real queries meanwhile.
# Every answer must be real, and the board must count the forged packets ("spoof").
# blackhole: set the upstream to 192.0.2.1 (no answer), run a burst, then always restore the upstream.
# The first answers take about 0.9 s (fallback); after 3 misses the fallback server goes first.
# burst and spray print the change of the "limited" and "spoof" counters from /api/status.
# ttl: ask each name twice. The second answer must come from the cache: under 5 ms, with a lower TTL.
# slowexport: read an HTTP page very slowly and send queries at the same time.
# It asks only blocked names: the board answers them itself, so the upstream speed does not count.
# Every answer must come in less than --limit ms. A slow web client must not stop DNS.
# The panel password (blackhole, spray, burst, slowexport: they call the web API) comes from
# --pass or from the environment variable P5_PASS, same as dev.py.
# Exit code 1: a check failed.
import argparse
import os
import random
import select
import socket
import struct
import sys
import time
import re
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dev   # same scripts/ dir: reuse its DNS answer walk and its authenticated HTTP helpers

BLACKHOLE = "192.0.2.1"                           # TEST-NET-1: nobody answers
SPRAY_IP = bytes([6, 6, 6, 6])                   # the address in the forged answers

NAMES = ["example.com", "wikipedia.org", "github.com", "cloudflare.com", "python.org",
         "doubleclick.net", "adnxs.com", "mozilla.org", "debian.org", "iana.org"]
BLOCKED = ["doubleclick.net", "ads.doubleclick.net", "adnxs.com", "x.taboola.com"]   # default blocklist


def build_query(qid, name, qtype=1):
    """A DNS query with one question and RD=1."""
    hdr = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    q = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split(".")) + b"\0"
    return hdr + q + struct.pack(">HH", qtype, 1)


def forged_reply(qid, name, qtype=1):
    """A forged answer to build_query(qid, name): one A record with SPRAY_IP."""
    q = build_query(qid, name, qtype)
    hdr = struct.pack(">HHHHHH", qid, 0x8180, 1, 1, 0, 0)
    return hdr + q[12:] + struct.pack(">HHHIH", 0xC00C, 1, 1, 60, 4) + SPRAY_IP


def walk_answers(pkt):
    """Yields (rtype, ttl, rdata) for each answer record of one question, after the question.
    Shared by answer_ips and answer_ttls below; reuses dev.skip_name for the name skip instead
    of a second hand-written copy of it. Raises on a malformed packet; the callers below turn
    that into an empty result, same as before.
    """
    an = struct.unpack(">H", pkt[6:8])[0]
    i = dev.skip_name(pkt, 12) + 4             # past the one question (name + qtype + qclass)
    for _ in range(an):
        i = dev.skip_name(pkt, i)
        rtype, _cls, ttl, rdlen = struct.unpack(">HHIH", pkt[i:i + 10])
        i += 10
        yield rtype, ttl, pkt[i:i + rdlen]
        i += rdlen


def answer_ips(pkt):
    """The A record addresses of an answer to one question."""
    try:
        return [rdata for rtype, _ttl, rdata in walk_answers(pkt) if rtype == 1 and len(rdata) == 4]
    except (IndexError, struct.error):
        return []


def answer_ttls(pkt):
    """The TTLs of the answer records."""
    try:
        return [ttl for _rtype, ttl, _rdata in walk_answers(pkt)]
    except (IndexError, struct.error):
        return []


def ask(ip, name, timeout=3.0):
    """One query. Returns (latency ms, answer TTLs) or (None, []) on timeout."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    qid = random.randrange(65536)
    try:
        t0 = time.perf_counter()
        s.sendto(build_query(qid, name), (ip, 53))
        while True:
            pkt = s.recv(2048)
            if reply_id(pkt) == qid:
                return (time.perf_counter() - t0) * 1000, answer_ttls(pkt)
    except (socket.timeout, ConnectionResetError):
        return None, []
    finally:
        s.close()


def cmd_ttl(a):
    ok = True
    for name in a.names.split(","):
        ms1, t1 = ask(a.ip, name)
        time.sleep(1.1)                          # one second later: the cached TTL must be lower
        ms2, t2 = ask(a.ip, name)
        good = ms1 is not None and ms2 is not None and ms2 < 5 and t1 and t2 and min(t2) < min(t1)
        ok &= bool(good)
        f = lambda v: "-" if v is None else f"{v:.1f} ms"
        print(f"TTL {name}: first {f(ms1)} ttl {t1}, second {f(ms2)} ttl {t2} -> {'OK' if good else 'FAIL'}")
    return ok


def counters(ip, auth):
    """(limited, spoof) from /api/status, or None if the page does not answer."""
    j = dev.get_json("/api/status", ip=ip, auth=auth)
    return (j.get("limited", 0), j.get("spoof", 0)) if j else None


def delta(before, after):
    if before is None or after is None:
        return "limited ?, spoof ? (no /api/status)"
    return f"limited +{after[0] - before[0]}, spoof +{after[1] - before[1]}"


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
        if not self.ids:                         # a long run: use the IDs again
            self.ids = random.sample(range(65536), 65536)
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
        """Send count queries at rate per second (None = no pause); tick() runs between the sends."""
        t0 = time.perf_counter()
        for n in range(count):
            if rate:
                self.poll(max(0.0, t0 + n / rate - time.perf_counter()))
            if tick:
                tick()
            try:
                self.send()
            except BlockingIOError:              # the local send buffer is full: wait a little
                self.poll(0.005)
        self.poll(4.0)                           # wait for the late answers (SERVFAIL comes after 3 s)

    def result(self):
        return stats(self.sent, self.answers)


def fmt(ans, to, p50, p99):
    ms = lambda v: "-" if v is None else f"{v:.0f} ms"
    return f"answered {ans}, timeouts {to}, p50 {ms(p50)}, p99 {ms(p99)}"


def cmd_burst(a):
    before = counters(a.ip, a.auth)
    p = Prober(a.ip, BLOCKED if a.local else NAMES)
    p.run(a.count, None if a.at_once else a.rate)
    ans, to, p50, p99 = p.result()
    after = counters(a.ip, a.auth)
    print(f"BURST{' at once' if a.at_once else ''} " + fmt(ans, to, p50, p99) + "; " + delta(before, after) +
          f"; panel {'ok' if after is not None else 'NO ANSWER'}")
    if a.at_once:                                # the rate limit and the socket queue drop part
        return after is not None and ans > 0
    return to == 0


def cmd_spray(a):
    before = counters(a.ip, a.auth)
    q = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    q.setblocking(False)
    f = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    f.bind(("", 53))                             # the forged answers come from port 53
    f.setblocking(False)
    names = [n for n in NAMES if n not in BLOCKED]
    sent, real, forged = {}, 0, 0

    def read():
        nonlocal real, forged
        while True:
            try:
                pkt = q.recv(2048)
            except (BlockingIOError, ConnectionResetError):
                return
            qid = reply_id(pkt)
            if sent.pop(qid, None) is None:
                continue
            if SPRAY_IP in answer_ips(pkt):
                forged += 1
            else:
                real += 1

    # Each round sprays all 16384 ports at --pps. A real query goes out every 0.2 s,
    # and the forged answers carry the name of the last query.
    for _ in range(a.rounds):
        t0, nextq, name = time.perf_counter(), 0.0, names[0]
        for n, port in enumerate(range(49152, 65536)):
            now = time.perf_counter()
            if now >= nextq:
                nextq, name = now + 0.2, random.choice(names)
                qid = random.randrange(65536)
                sent[qid] = name
                q.sendto(build_query(qid, name), (a.ip, 53))
                fake = forged_reply(random.randrange(65536), name)
            read()
            try:
                f.sendto(fake, (a.ip, port))
            except (BlockingIOError, OSError):
                pass
            delay = t0 + (n + 1) / a.pps - time.perf_counter()
            if delay > 0:
                time.sleep(delay)
    end = time.perf_counter() + 4.0              # late answers
    while sent and time.perf_counter() < end:
        read()
        time.sleep(0.05)
    q.close()
    f.close()
    after = counters(a.ip, a.auth)
    print(f"SPRAY real {real}, forged {forged}, no answer {len(sent)}; " + delta(before, after))
    return forged == 0 and real > 0 and before is not None and after is not None and after[1] > before[1]


def cmd_slowexport(a):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)   # a small window: the board must wait for us
    s.settimeout(5)                                            # do not wait for the OS TCP timeout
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


def get_upstream(ip, auth):
    """The upstream from the /dns page (the value of the "up" field)."""
    _code, _hd, body = dev.request("/dns", ip=ip, auth=auth, timeout=10)
    m = re.search(r"name=up value='([0-9.]+)'", body.decode("utf-8", "replace"))
    if not m:
        raise RuntimeError("no upstream field on /dns")
    return m.group(1)


def set_upstream(ip, auth, up):
    """The same POST as the Save button on /dns."""
    data = urllib.parse.urlencode({"up": up}).encode()
    dev.request("/dns/upstream", data=data, ip=ip, auth=auth, timeout=10)


def status(ip, auth):
    return dev.get_json("/api/status", ip=ip, auth=auth)


def cmd_blackhole(a):
    old = get_upstream(a.ip, a.auth)
    print(f"upstream {old} -> {BLACKHOLE}")
    try:
        set_upstream(a.ip, a.auth, BLACKHOLE)
        st0 = status(a.ip, a.auth) or {}
        p = Prober(a.ip)
        p.run(a.count, a.rate)
        st1 = status(a.ip, a.auth) or {}
    finally:
        set_upstream(a.ip, a.auth, old)
        print(f"upstream restored: {get_upstream(a.ip, a.auth)}")
    lat = [(p.answers[i] - t) * 1000 if i in p.answers else None for i, t in p.sent.items()]
    ms = lambda v: "-" if v is None else f"{v:.0f}"
    late = [v for v in lat[len(lat) // 2:] if v is not None]
    ans, to, p50, p99 = p.result()
    print("first 12 answers (ms): " + " ".join(ms(v) for v in lat[:12]))
    print(f"BLACKHOLE " + fmt(ans, to, p50, p99) + f"; second half p50 {ms(percentile(late, 50))} ms; "
          f"fallback +{st1.get('fallback', 0) - st0.get('fallback', 0)}, primary down {st1.get('pdown')}")
    return to == 0 and st1.get("pdown") == 1 and get_upstream(a.ip, a.auth) == old


def parse_args(argv=None):
    ap = argparse.ArgumentParser(description="DNS load probes for the board")
    ap.add_argument("cmd", choices=["burst", "slowexport", "spray", "blackhole", "ttl"])
    ap.add_argument("--ip", default=os.environ.get("P5_IP", "192.168.50.62"))
    ap.add_argument("--pass", dest="password", default=os.environ.get("P5_PASS", ""),
                    help="panel password (default: env P5_PASS)")
    ap.add_argument("--user", default="admin", help="panel login, used with --pass (default admin)")
    ap.add_argument("--count", type=int, default=200, help="burst: queries")
    ap.add_argument("--rate", type=float, default=None, help="queries per second (burst 40, slowexport 20)")
    ap.add_argument("--local", action="store_true", help="burst: blocked names only (answered by the board)")
    ap.add_argument("--at-once", action="store_true", help="burst: send without a pause (rate limit test)")
    ap.add_argument("--rounds", type=int, default=1, help="spray: full sprays of all ports 49152-65535")
    ap.add_argument("--pps", type=float, default=3000.0, help="spray: forged packets per second")
    ap.add_argument("--path", default="/dns/export", help="slowexport: the page to read slowly")
    ap.add_argument("--kbps", type=float, default=1.0, help="slowexport: read speed in KB/s")
    ap.add_argument("--seconds", type=float, default=15.0, help="slowexport: duration")
    ap.add_argument("--names", default="example.com,github.com", help="ttl: names, comma-separated")
    ap.add_argument("--limit", type=float, default=100.0, help="slowexport: longest answer time in ms")
    a = ap.parse_args(argv)
    if a.rate is None:
        a.rate = {"burst": 40.0, "blackhole": 10.0}.get(a.cmd, 20.0)
    if a.rate <= 0 or a.count <= 0:
        ap.error("--rate and --count must be above 0")
    a.auth = dev.basic_auth(a.user, a.password)
    return a


def main(argv=None):
    a = parse_args(argv)
    ok = {"burst": cmd_burst, "slowexport": cmd_slowexport, "spray": cmd_spray, "blackhole": cmd_blackhole,
          "ttl": cmd_ttl}[a.cmd](a)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
