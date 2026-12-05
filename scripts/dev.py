#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
# Builds the firmware, sends it to the board over Wi-Fi (OTA) and does a smoke test.
# The script prints only the important lines, so the logs stay short.
#   uv run scripts/dev.py [all|build|ota|check|usb|size|log|test|next] [--ip <board address>] [--pass <panel password>] [--user admin]
# "all" is the default. It does build, then ota, then check.
# "test" runs the Python tests and the native C++ tests and prints only the summary and the failures.
# "next" prints only the first TODO.md section that has an open item.
# "log" prints the last 40 lines of the event log (--tail N, 0 = all): -f follows the new lines,
# --decode decodes crash addresses.
# The panel password comes from --pass or from the environment variable P5_PASS.
# The board address comes from --ip, from the environment variable P5_IP, or from a search:
# the script tries the last found address, then all hosts of the local /24 network.
# Exit code 1: a step failed.
import argparse
import base64
import heapq
import json
import os
import random
import re
import shutil
import socket
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, ".pio", "build", "esp32-s3-zero", "firmware.bin")
ELF = os.path.join(ROOT, ".pio", "build", "esp32-s3-zero", "firmware.elf")
FLASH_LAST = os.path.join(ROOT, ".pio", "flash_last.txt")
BOARD_LAST = os.path.join(ROOT, ".pio", "board_ip.txt")   # the last found board address
TODO = os.path.join(ROOT, "TODO.md")
PAGES = ("/", "/dns", "/bypass", "/config", "/log", "/app.js")   # /style.css: see the gzip check

# esptool prints Unicode progress bars. In a cp1251 console, the output thread of PIO stops
# with an error and the upload does not end. UTF-8 mode prevents this.
PIO_ENV = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")

ip = ""
auth = ""


def out(line):
    print(line, flush=True)


def fail(line):
    out(line)
    sys.exit(1)


PIO_HOME = os.path.join(os.path.expanduser("~"), ".platformio")
EXE = ".exe" if os.name == "nt" else ""


def find_exe(name, *paths):
    """Returns the first file of paths that exists, else name from PATH. Stops if neither exists."""
    for p in paths:
        if os.path.isfile(p):
            return p
    p = shutil.which(name)
    if not p:
        fail(f"{name} not found: install PlatformIO")
    return p


def find_pio():
    return find_exe("pio", os.path.join(PIO_HOME, "penv", "Scripts" if EXE else "bin", "pio" + EXE))


def run(cmd, **kw):
    """Runs a program and captures its output as text. Keyword arguments go to subprocess.run."""
    kw.setdefault("stderr", subprocess.PIPE)
    return subprocess.run(cmd, stdout=subprocess.PIPE, encoding="utf-8", errors="replace", **kw)


def run_pio(args, keep, lines_out=None, env=None):
    """Runs pio and prints the lines that match the regex keep. Returns the exit code.
    If no printed line names an error after a failure, prints the last 25 lines of the output.
    If lines_out is a list, the function puts all matching lines into it (also those after the first 40)."""
    r = run([find_pio(), *args], cwd=ROOT, env=env or PIO_ENV, stderr=subprocess.STDOUT)
    lines = [s.strip() for s in r.stdout.splitlines() if re.search(keep, s, re.I)]
    for s in lines[:40]:
        out(s)
    if r.returncode and not any(re.search(r"error", s, re.I) for s in lines):
        out("---- last pio lines ----")
        for s in r.stdout.splitlines()[-25:]:
            out(s.rstrip())
    if lines_out is not None:
        lines_out.extend(lines)
    return r.returncode


def flash_used(lines):
    """Returns the used flash bytes from the pio "Flash:" line, or None."""
    for s in lines:
        m = re.search(r"Flash:.*used (\d+) bytes", s)
        if m:
            return int(m.group(1))
    return None


def flash_delta(used, last):
    """Returns the change against the last build as text, for example "+3.2 KB"."""
    if used is None or last is None:
        return "first build"
    d = used - last
    if abs(d) < 1024:
        return f"{d:+d} B"
    return f"{d / 1024:+.1f} KB"


def todo_next(text):
    """Returns the first "##" or "###" section of TODO.md that has an open item "- [ ]", or ""."""
    sec = []
    for line in text.splitlines():
        if line.startswith("## ") or line.startswith("### "):
            if any(s.lstrip().startswith("- [ ]") for s in sec):
                break
            sec = [line]
        elif sec:
            sec.append(line)
    if not any(s.lstrip().startswith("- [ ]") for s in sec):
        return ""
    return "\n".join(sec).rstrip()


def basic_auth(user, password):
    """HTTP Basic auth header value for user/password, or "" if password is empty."""
    if not password:
        return ""
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


# ---------------------------------------------------------------- HTTP
def request(path, data=None, headers=None, timeout=5, ip=None, auth=None):
    """Sends one request to a board. ip/auth default to this module's --ip/--pass (set in main()),
    so another script can import this function and pass its own ip/auth instead.
    Returns (status, headers, body). Status 0: no answer."""
    if ip is None:
        ip = globals()["ip"]
    if auth is None:
        auth = globals()["auth"]
    h = dict(headers or {})
    if auth:
        h["Authorization"] = auth
    if data is not None:
        h["Origin"] = f"http://{ip}"   # the browser sends this header with each POST
    req = urllib.request.Request(f"http://{ip}{path}", data=data, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()
    except (OSError, ValueError):
        return 0, {}, b""


def get_json(path, ip=None, auth=None):
    code, _, body = request(path, ip=ip, auth=auth)
    if code != 200:
        return None
    try:
        return json.loads(body)
    except ValueError:
        return None


# ---------------------------------------------------------------- DNS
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


def skip_name(r, i):
    while i < len(r):
        n = r[i]
        if n == 0:
            return i + 1
        if n & 0xC0 == 0xC0:   # compression pointer: 2 bytes
            return i + 2
        i += n + 1
    return i


def walk_answers(pkt):
    """Yields (rtype, ttl, rdata) for each answer record of one question.
    Raises IndexError or struct.error on a malformed packet."""
    an = struct.unpack(">H", pkt[6:8])[0]
    i = skip_name(pkt, 12) + 4             # past the one question (name + qtype + qclass)
    for _ in range(an):
        i = skip_name(pkt, i)
        rtype, _cls, ttl, rdlen = struct.unpack(">HHIH", pkt[i:i + 10])
        i += 10
        yield rtype, ttl, pkt[i:i + rdlen]
        i += rdlen


def answer_ips(pkt):
    """The A record addresses (4 raw bytes each) of an answer to one question."""
    try:
        return [rdata for rtype, _ttl, rdata in walk_answers(pkt) if rtype == 1 and len(rdata) == 4]
    except (IndexError, struct.error):
        return []


def dns_query(ip, name, timeout=3.0, tries=2):
    """Sends an A query to ip on UDP port 53. Returns the reply packet, or None if no answer."""
    qid = random.randrange(65536)
    q = build_query(qid, name)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        for _ in range(tries):
            try:
                s.sendto(q, (ip, 53))
                while True:
                    r = s.recv(2048)
                    if reply_id(r) == qid:
                        return r
            except OSError:
                continue
    return None


def dns_a(name):
    """Sends an A query to the board. Returns the IPv4 answers, or None if no answer."""
    r = dns_query(ip, name)
    return None if r is None else [socket.inet_ntoa(a) for a in answer_ips(r)]


# ---------------------------------------------------------------- commands
def cmd_build():
    lines = []
    if run_pio(["run", "-d", ROOT], r"error|warning: unused|RAM:|Flash:|SUCCESS|FAILED", lines):
        fail("BUILD FAILED")
    used = flash_used(lines)
    if used is None:
        return
    last = None
    try:
        with open(FLASH_LAST) as f:
            last = int(f.read().strip())
    except (OSError, ValueError):
        pass
    out(f"FLASH DELTA {flash_delta(used, last)} (now {used / 1024:.1f} KB)")
    with open(FLASH_LAST, "w") as f:
        f.write(str(used))


def cmd_test():
    bad = 0
    r = run([sys.executable, "-m", "unittest", "discover", "-s", "tests"], cwd=ROOT, stderr=subprocess.STDOUT)
    keep = [s for s in r.stdout.splitlines() if re.match(r"(FAIL|ERROR):|Ran \d+|OK|FAILED|\w*Error\b", s)]
    for s in keep[:30]:
        out("py: " + s)
    bad |= r.returncode
    # Own build folder: pio removes the build of the other envs when it runs one env in the same folder
    native = dict(PIO_ENV, PLATFORMIO_BUILD_DIR=os.path.join(ROOT, ".pio", "build-native"))
    bad |= run_pio(["test", "-e", "native", "-d", ROOT], env=native, keep=r"FAIL|error:|test cases|Error|Undefined symbols|^\s+\"|ld: ")
    out("TESTS FAILED" if bad else "TESTS OK")
    if bad:
        sys.exit(1)


def cmd_next():
    with open(TODO, encoding="utf-8") as f:
        sec = todo_next(f.read())
    out(sec or "No open items in TODO.md.")


def wait_board():
    end = time.time() + 30
    while time.time() < end:
        if request("/", timeout=2)[0] == 200:
            return True
        time.sleep(0.5)
    return False


def cmd_ota():
    if not os.path.isfile(BIN):
        fail(f"no {BIN} - build first")
    t = time.time()
    with open(BIN, "rb") as f:
        fw = f.read()
    # The form on /config sends the file in the multipart field "fw"
    boundary = f"----p5dev{random.randrange(1 << 48):x}"
    head = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"fw\"; filename=\"firmware.bin\"\r\n"
            "Content-Type: application/octet-stream\r\n\r\n")
    body = b"".join((head.encode(), fw, f"\r\n--{boundary}--\r\n".encode()))
    # The board refuses updates for 60 s after a new firmware starts, and while a list download runs: retry.
    for _ in range(18):
        _, _, resp = request("/update", body, {"Content-Type": f"multipart/form-data; boundary={boundary}"}, 120)
        txt = resp.decode("utf-8", "replace")
        if "still being checked" not in txt and "still running" not in txt:
            break
        out("board is busy (firmware check or download), retry in 5 s")
        time.sleep(5)
    if "url=/'" not in txt:   # only the restart page has this redirect
        txt = re.sub(r"<style[\s\S]*?</style>", "", txt)
        txt = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", txt)).strip()
        fail(f"OTA FAILED: {txt[:300] or 'no answer'}")
    time.sleep(3)
    if not wait_board():
        fail("OTA sent, board did not come back in 30 s")
    out(f"OTA OK in {time.time() - t:.0f} s")


def dns_switch_on(html, action):
    """True if the switch form with this action is on (its checkbox has "checked")."""
    a = html.find(f"action='{action}'")
    return a >= 0 and " checked" in html[a:html.find("</form>", a)]


def check_dns_extras(blocked):
    """Pause, SafeSearch and the preset allowlist. The board must end in the state it started in.
    Returns the failure count."""
    bad = 0
    post = lambda path, body="": request(path, data=body.encode())[0]
    page = lambda: request("/dns")[2].decode("utf-8", "replace")
    name = "p5-check.invalid"
    was_on = dns_switch_on(page(), "/dns/safe")
    try:
        # Pause: while paused doubleclick.net resolves; after Resume it is blocked again
        if blocked and "0.0.0.0" in blocked:
            post("/dns/pause", "min=10")
            paused = dns_a("doubleclick.net")
            post("/dns/resume")
            again = dns_a("doubleclick.net")
            if not paused or "0.0.0.0" in paused or not again or "0.0.0.0" not in again:
                out("FAIL DNS: pause did not unblock, or resume did not block again")
                bad += 1
        # SafeSearch: www.google.com gets the address of forcesafesearch.google.com
        if not was_on:
            post("/dns/safe")
        safe = dns_a("www.google.com")
        if safe != ["216.239.38.120"]:
            out(f"FAIL DNS: SafeSearch answer for www.google.com is {safe}")
            bad += 1
        # Preset allowlist: a rule can be added, is listed and can be removed
        post("/dns/pa/add", "domains=" + name)
        if name not in page():
            out("FAIL /dns: preset allowlist add")
            bad += 1
    finally:
        post("/dns/resume")
        post("/dns/pa/del", "domain=" + name)
        if dns_switch_on(page(), "/dns/safe") != was_on:
            post("/dns/safe")
        html = page()
        if name in html or dns_switch_on(html, "/dns/safe") != was_on or "action='/dns/resume'" in html:
            out("FAIL /dns: the board is not back in its start state")
            bad += 1
    return bad


def cmd_check():
    bad = 0
    for p in PAGES:
        code = request(p)[0]
        if code != 200:
            out(f"FAIL {p} -> {code}")
            bad += 1
    # Live values API: valid JSON with the uptime key
    j = get_json("/api/status")
    if not isinstance(j, dict) or not j.get("up"):
        out("FAIL /api/status: no JSON")
        bad += 1
    lk = j.get("lk") if isinstance(j, dict) else None
    # Chart history API: both sets are valid JSON with the interval key
    for s in ("sys", "dns"):
        h = get_json(f"/api/hist?set={s}")
        if not isinstance(h, dict) or not h.get("iv"):
            out(f"FAIL /api/hist?set={s}: no JSON")
            bad += 1
    # The board keeps the static files gzipped and sends them gzipped
    code, hd, _ = request("/style.css", headers={"Accept-Encoding": "gzip"})
    if code != 200 or (hd.get("Content-Encoding") or "").lower() != "gzip":
        out(f"FAIL /style.css: {code}, not gzip")
        bad += 1
    ads = dns_a("doubleclick.net")
    if not ads or "0.0.0.0" not in ads:
        # The filter switch is the /dns/toggle form: its checkbox has "checked" when the filter is on.
        html = request("/dns")[2].decode("utf-8", "replace")
        if "action='/dns/toggle'" in html and not dns_switch_on(html, "/dns/toggle"):
            out("WARN DNS: filter is switched OFF in the panel - blocking not tested")
        else:
            out("FAIL DNS: doubleclick.net not blocked")
            bad += 1
    ok = dns_a("example.com")
    if not ok or "0.0.0.0" in ok:
        out("FAIL DNS: example.com not resolved")
        bad += 1
    bad += check_dns_extras(ads)
    # Event log: plain text that starts with log lines (the boot line, or the tail of the previous run)
    code, _, body = request("/api/log")
    if code != 200 or not any(parse_line(s) for s in body.decode("utf-8", "replace").splitlines()[:5]):
        out(f"FAIL /api/log: no log lines ({code})")
        bad += 1
    if bad:
        sys.exit(1)
    out(f"CHECK OK ({len(PAGES) + 1} pages 200, api + hist + log, gzip css, DNS blocks + resolves, pause, SafeSearch, allowlist" + (f", lock waits {lk}" if lk is not None else "") + ")")


def cmd_usb(port, dry_run):
    args = ["run", "-d", ROOT, "-t", "upload"] + (["--upload-port", port] if port else [])
    if dry_run:
        out(" ".join([find_pio(), *args]))
        return
    if run_pio(args, r"error|SUCCESS|FAILED|Hard resetting"):
        fail("USB UPLOAD FAILED")


def find_tool(name):
    """Returns the path of a toolchain program, for example "nm" or "addr2line"."""
    exe = "xtensa-esp32s3-elf-" + name
    pkgs = ("toolchain-xtensa-esp-elf", "toolchain-xtensa-esp32s3")   # new and old package names
    return find_exe(exe, *(os.path.join(PIO_HOME, "packages", d, "bin", exe + EXE) for d in pkgs))


# ---------------------------------------------------------------- event log
# A log line: "  12.345 W net  text" (uptime in seconds, level E/W/I/D, tag, text).
# After NTP the time is a UTC date: "2026-12-05T14:03:22 W net  text"
LOG_LINE = re.compile(r"^\s*(\d+\.\d{3}|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d) ([EWID?]) (\S+) +(.*)$")
# Code addresses of the ESP32-S3 (IRAM 0x403..., flash 0x42...)
CODE_ADDR = re.compile(r"\b0x4[0-9a-fA-F]{7}\b")


def parse_line(s):
    """Returns (uptime or date text, level, tag, text) of a log line, or None for another line."""
    m = LOG_LINE.match(s)
    if not m:
        return None
    t = m.group(1)
    return (t if "-" in t else float(t), m.group(2), m.group(3), m.group(4))


def crash_addrs(text):
    """Returns the code addresses of the crash lines ("crash: ..." and "backtrace: ..."), each one time."""
    found = []
    for s in text.splitlines():
        p = parse_line(s)
        if p and p[3].startswith(("crash", "backtrace")):
            for a in CODE_ADDR.findall(p[3]):
                if a.lower() not in found:
                    found.append(a.lower())
    return found


def decode(text):
    addrs = crash_addrs(text)
    if not addrs:
        out("No crash lines with addresses in the log.")
        return
    if not os.path.isfile(ELF):
        fail("No firmware.elf. Run: dev.py build (the build must match the firmware on the board)")
    r = run([find_tool("addr2line"), "-pfiaC", "-e", ELF, *addrs])
    if r.returncode:
        fail("addr2line failed: " + r.stderr.strip()[:200])
    out("---- decoded crash addresses ----")
    for s in r.stdout.splitlines():
        out(s)


def restarted(boot, new_boot, pos, end, text):
    """True when the board started a new run since the last read (pos > 0)."""
    if pos == 0:
        return False
    if end < pos or (boot and new_boot and boot != new_boot):
        return True
    for s in text.splitlines():               # the first lines of a run: boot line or restart mark
        p = parse_line(s)
        if p and p[2] == "sys" and (p[3].startswith("boot #") or "previous run" in p[3]):
            return True
    return False


def cmd_log(follow, dec, tail):
    code, hd, body = request("/api/log", timeout=10)
    if code != 200:
        fail(f"FAIL /api/log -> {code}")
    text = body.decode("utf-8", "replace")
    lines = text.splitlines(keepends=True)
    if tail and len(lines) > tail:
        out(f"---- last {tail} of {len(lines)} lines (--tail 0 prints all) ----")
        lines = lines[-tail:]
    print("".join(lines), end="", flush=True)
    if dec:
        decode(text)
    if not follow:
        return
    pos = int(hd.get("X-End") or 0)
    boot = hd.get("X-Boot")
    try:
        while True:
            time.sleep(2)
            code, hd, body = request(f"/api/log?from={pos}")
            if code != 200 or not hd.get("X-End"):
                continue                      # the board restarts: try again
            end = int(hd["X-End"])
            text = body.decode("utf-8", "replace")
            if restarted(boot, hd.get("X-Boot"), pos, end, text):
                out("---- board restarted ----")
                boot = hd.get("X-Boot")
                code, hd, body = request("/api/log")   # the saved lines come first: print only the new run
                if code == 200:
                    lines = body.decode("utf-8", "replace").splitlines(keepends=True)
                    mark = max([i for i, x in enumerate(lines) if "---- restart" in x] or [0])
                    print("".join(lines[mark:]), end="", flush=True)
                    pos = int(hd.get("X-End") or 0)
                else:
                    pos = 0
                continue
            print(text, end="", flush=True)
            pos = end
    except KeyboardInterrupt:
        pass


def cmd_size(top, include_ram):
    """Prints the largest flash symbols and the size totals of the last build."""
    if not os.path.isfile(ELF):
        fail("No firmware.elf. Run: dev.py build")
    r = run([find_tool("nm"), "-S", "-C", "--radix=d", ELF])
    if r.returncode:
        fail("nm failed: " + r.stderr.strip()[:200])
    syms = []
    kinds = "TRDB" if include_ram else "TR"
    for line in r.stdout.splitlines():
        # Line format: <address> <size> <type> <name>
        p = line.split(None, 3)
        if len(p) < 4 or len(p[2]) != 1 or not p[1].isdigit():
            continue
        size, typ, name = int(p[1]), p[2], p[3]
        if typ.upper() in kinds:
            syms.append((size, typ, name))
    for size, typ, name in heapq.nlargest(top, syms, key=lambda s: s[0]):
        out(f"{size:8d} {typ} {name if len(name) <= 90 else name[:87] + '...'}")
    # nm does not tell flash rodata from RAM data on this chip: take the totals from the sections
    r = run([find_tool("size"), "-A", ELF])
    if r.returncode:
        fail("size failed: " + r.stderr.strip()[:200])
    groups = {"flash code": (".flash.text",), "flash rodata": (".flash.rodata", ".flash.appdesc"),
              "IRAM": (".iram0",), "DRAM data": (".dram0.data",), "DRAM bss": (".dram0.bss",)}
    totals = dict.fromkeys(groups, 0)
    for line in r.stdout.splitlines():
        p = line.split()
        if len(p) >= 2 and p[1].isdigit():
            for k, prefixes in groups.items():
                if p[0].startswith(prefixes):
                    totals[k] += int(p[1])
    out("TOTAL " + "  ".join(f"{k} {v / 1024:.1f} KB" for k, v in totals.items()))


# ---------------------------------------------------------------- board address
def is_board(host, timeout=2):
    """True if host serves the P5 Portal panel (open, or behind its Basic auth realm).
    The scan sends many ARP requests at once, so a short time limit can miss the board."""
    code, h, body = request("/", timeout=timeout, ip=host, auth="")
    return (code == 200 and b"P5 Portal" in body) or \
        (code == 401 and "P5 Portal" in (h.get("WWW-Authenticate") or ""))


def local_ip():
    """The IPv4 address of the interface with the default route. No packet is sent."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("10.255.255.255", 1))
            return s.getsockname()[0]
        except OSError:
            return ""


def find_board(given=""):
    """Returns the board address: --ip or P5_IP as given, else the last found one, else a /24 scan."""
    if given:
        return given
    last = ""
    if os.path.isfile(BOARD_LAST):
        with open(BOARD_LAST, encoding="utf-8") as f:
            last = f.read().strip()
    if last and is_board(last):
        return last
    me = local_ip()
    if not me:
        fail("no network: give the board address with --ip")
    net = me.rsplit(".", 1)[0]
    out(f"searching for the board in {net}.0/24 ...")
    from concurrent.futures import ThreadPoolExecutor
    hosts = [f"{net}.{i}" for i in range(1, 255) if f"{net}.{i}" != me]
    def port80(h):   # the TCP stack answers even when the single-thread web server is busy
        try:
            socket.create_connection((h, 80), timeout=1.5).close()
            return True
        except OSError:
            return False
    with ThreadPoolExecutor(64) as ex:
        web = [h for h, ok in zip(hosts, ex.map(port80, hosts)) if ok]
    found = [h for h in web if is_board(h, 4) or is_board(h, 4)]   # one retry for a busy board
    if not found:
        fail(f"no board found in {net}.0/24: give its address with --ip")
    if len(found) > 1:
        out(f"several boards: {', '.join(found)}. Using {found[0]} (select one with --ip)")
    os.makedirs(os.path.dirname(BOARD_LAST), exist_ok=True)
    with open(BOARD_LAST, "w", encoding="utf-8") as f:
        f.write(found[0])
    out(f"board at {found[0]}")
    return found[0]


def add_board_args(ap):
    """The board address and panel login options. dns_probe.py uses them too."""
    ap.add_argument("--ip", default=os.environ.get("P5_IP", ""),
                    help="board address (default: env P5_IP, else the last found one, else a search)")
    ap.add_argument("--pass", dest="password", default=os.environ.get("P5_PASS", ""),
                    help="panel password (default: env P5_PASS)")
    ap.add_argument("--user", default="admin", help="panel login, used with --pass (default admin)")


def main():
    global ip, auth
    # pio lines can contain characters that a cp1251 console cannot show
    for s in (sys.stdout, sys.stderr):
        s.reconfigure(errors="replace")
    cmds = {
        "all": lambda a: (cmd_build(), cmd_ota(), cmd_check()),
        "build": lambda a: cmd_build(),
        "ota": lambda a: cmd_ota(),
        "check": lambda a: cmd_check(),
        "usb": lambda a: cmd_usb(a.port, a.dry_run),
        "size": lambda a: cmd_size(a.top, a.all),
        "log": lambda a: cmd_log(a.follow, a.decode, a.tail),
        "test": lambda a: cmd_test(),
        "next": lambda a: cmd_next(),
    }
    ap = argparse.ArgumentParser(description="Build, flash (OTA or USB) and smoke-test the P5 Portal board.")
    ap.add_argument("cmd", nargs="?", default="all", choices=tuple(cmds))
    ap.add_argument("-f", "--follow", action="store_true", help="log: print the new lines every 2 s (Ctrl+C stops)")
    ap.add_argument("--decode", action="store_true", help="log: decode the crash addresses with addr2line and firmware.elf")
    ap.add_argument("--tail", type=int, default=40, help="log: print only the last N lines first (default 40, 0 = all)")
    ap.add_argument("--top", type=int, default=30, help="size: number of symbols to print (default 30)")
    ap.add_argument("--all", action="store_true", help="size: include RAM symbols (D, B) in the list")
    add_board_args(ap)
    ap.add_argument("--port", default="", help="usb: serial port (default: auto)")
    ap.add_argument("--dry-run", action="store_true", help="usb: print the pio command, do not run it")
    a = ap.parse_args()
    auth = basic_auth(a.user, a.password)
    if a.cmd in ("all", "ota", "check", "log"):
        ip = find_board(a.ip)
    cmds[a.cmd](a)


if __name__ == "__main__":
    main()
