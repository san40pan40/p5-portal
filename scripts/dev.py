#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
# Builds the firmware, sends it to the board over Wi-Fi (OTA) and does a smoke test.
# The script prints only the important lines, so the logs stay short.
#   uv run scripts/dev.py [all|build|ota|check|usb|size|log|test|next] [--ip 192.168.50.62] [--pass <panel password>] [--user admin]
# "all" is the default. It does build, then ota, then check.
# "test" runs the Python tests and the native C++ tests and prints only the summary and the failures.
# "next" prints only the first TODO.md section that has an open item.
# "log" prints the event log of the board: -f follows the new lines, --decode decodes crash addresses.
# The panel password comes from --pass or from the environment variable P5_PASS.
# Exit code 1: a step failed.
import argparse
import base64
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
TODO = os.path.join(ROOT, "TODO.md")
PAGES = ("/", "/dns", "/bypass", "/config", "/log", "/style.css", "/app.js")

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


def find_pio():
    home = os.path.expanduser("~")
    for p in (os.path.join(home, ".platformio", "penv", "Scripts", "pio.exe"),
              os.path.join(home, ".platformio", "penv", "bin", "pio")):
        if os.path.isfile(p):
            return p
    p = shutil.which("pio") or shutil.which("platformio")
    if not p:
        fail("pio not found: install PlatformIO")
    return p


def run_pio(args, keep, lines_out=None):
    """Runs pio and prints the lines that match the regex keep. Returns the exit code.
    If lines_out is a list, the function puts all matching lines into it (also those after the first 40)."""
    r = subprocess.run([find_pio(), *args], cwd=ROOT, env=PIO_ENV, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, encoding="utf-8", errors="replace")
    lines = [s.strip() for s in r.stdout.splitlines() if re.search(keep, s, re.I)]
    for s in lines[:40]:
        out(s)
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
def dns_a(name):
    """Sends an A query to the board on UDP port 53. Returns the IPv4 answers, or None if no answer."""
    qid = random.randrange(65536)
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    q += struct.pack(">HH", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        for _ in range(2):
            try:
                s.sendto(q, (ip, 53))
                r, _ = s.recvfrom(1500)
            except OSError:
                continue
            if len(r) >= 12 and struct.unpack(">H", r[:2])[0] == qid:
                return parse_a(r)
    return None


def skip_name(r, i):
    while i < len(r):
        n = r[i]
        if n == 0:
            return i + 1
        if n & 0xC0 == 0xC0:   # compression pointer: 2 bytes
            return i + 2
        i += n + 1
    return i


def parse_a(r):
    qd, an = struct.unpack(">HH", r[4:8])
    i = 12
    for _ in range(qd):
        i = skip_name(r, i) + 4
    ips = []
    for _ in range(an):
        i = skip_name(r, i)
        if i + 10 > len(r):
            break
        rtype, _, _, rdlen = struct.unpack(">HHIH", r[i:i + 10])
        i += 10
        if rtype == 1 and rdlen == 4:
            ips.append(socket.inet_ntoa(r[i:i + 4]))
        i += rdlen
    return ips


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
    r = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests"], cwd=ROOT,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8", errors="replace")
    keep = [s for s in r.stdout.splitlines() if re.match(r"(FAIL|ERROR):|Ran \d+|OK|FAILED|\w*Error\b", s)]
    for s in keep[:30]:
        out("py: " + s)
    bad |= r.returncode
    bad |= run_pio(["test", "-e", "native", "-d", ROOT], r"FAIL|error:|test cases|Error|Undefined symbols|^\s+\"|ld: ")
    out("TESTS FAILED" if bad else "TESTS OK")
    if bad:
        sys.exit(1)


def cmd_next():
    with open(TODO, encoding="utf-8") as f:
        sec = todo_next(f.read())
    out(sec or "No open items in TODO.md.")


def wait_board():
    for _ in range(30):
        if request("/", timeout=2)[0] == 200:
            return True
        time.sleep(1)
    return False


def cmd_ota():
    if not os.path.isfile(BIN):
        fail(f"no {BIN} - build first")
    t = time.time()
    with open(BIN, "rb") as f:
        fw = f.read()
    # The form on /config sends the file in the multipart field "fw"
    boundary = f"----p5dev{random.randrange(1 << 48):x}"
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"fw\"; filename=\"firmware.bin\"\r\n"
            "Content-Type: application/octet-stream\r\n\r\n").encode() + fw + f"\r\n--{boundary}--\r\n".encode()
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
    # Chart history API: both sets are valid JSON with the interval key
    for s in ("sys", "dns"):
        h = get_json(f"/api/hist?set={s}")
        if not isinstance(h, dict) or not h.get("iv"):
            out(f"FAIL /api/hist?set={s}: no JSON")
            bad += 1
    # The board keeps the static files gzipped and sends them gzipped
    _, hd, _ = request("/style.css", headers={"Accept-Encoding": "gzip"})
    if (hd.get("Content-Encoding") or "").lower() != "gzip":
        out("FAIL /style.css: not gzip")
        bad += 1
    ads = dns_a("doubleclick.net")
    if not ads or "0.0.0.0" not in ads:
        # The filter switch is the /dns/toggle form: its checkbox has "checked" when the filter is on.
        html = request("/dns")[2].decode("utf-8", "replace")
        a = html.find("action='/dns/toggle'")
        b = html.find("</form>", a)
        if a >= 0 and b > a and " checked" not in html[a:b]:
            out("WARN DNS: filter is switched OFF in the panel - blocking not tested")
        else:
            out("FAIL DNS: doubleclick.net not blocked")
            bad += 1
    ok = dns_a("example.com")
    if not ok or "0.0.0.0" in ok:
        out("FAIL DNS: example.com not resolved")
        bad += 1
    # Event log: plain text that starts with log lines (the boot line, or the tail of the previous run)
    code, _, body = request("/api/log")
    if code != 200 or not any(parse_line(s) for s in body.decode("utf-8", "replace").splitlines()[:5]):
        out(f"FAIL /api/log: no log lines ({code})")
        bad += 1
    if bad:
        sys.exit(1)
    out("CHECK OK (7 pages 200, api + hist + log, gzip css, DNS blocks + resolves)")


def cmd_usb(port, dry_run):
    args = ["run", "-d", ROOT, "-t", "upload"] + (["--upload-port", port] if port else [])
    if dry_run:
        out(" ".join([find_pio(), *args]))
        return
    if run_pio(args, r"error|SUCCESS|FAILED|Hard resetting"):
        fail("USB UPLOAD FAILED")


def find_tool(name):
    """Returns the path of a toolchain program, for example "nm" or "addr2line"."""
    home = os.path.expanduser("~")
    exe = "xtensa-esp32s3-elf-" + name + (".exe" if os.name == "nt" else "")
    p = os.path.join(home, ".platformio", "packages", "toolchain-xtensa-esp32s3", "bin", exe)
    if os.path.isfile(p):
        return p
    p = shutil.which("xtensa-esp32s3-elf-" + name)
    if not p:
        fail(f"xtensa-esp32s3-elf-{name} not found: install PlatformIO")
    return p


def find_nm():
    return find_tool("nm")


# ---------------------------------------------------------------- event log
# A log line: "  12.345 W net  text" (uptime in seconds, level E/W/I/D, tag, text)
LOG_LINE = re.compile(r"^\s*(\d+\.\d{3}) ([EWID?]) (\S+) +(.*)$")
# Code addresses of the ESP32-S3 (IRAM 0x403..., flash 0x42...)
CODE_ADDR = re.compile(r"\b0x4[0-9a-fA-F]{7}\b")


def parse_line(s):
    """Returns (uptime, level, tag, text) of a log line, or None for another line."""
    m = LOG_LINE.match(s)
    return (float(m.group(1)), m.group(2), m.group(3), m.group(4)) if m else None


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
    r = subprocess.run([find_tool("addr2line"), "-pfiaC", "-e", ELF, *addrs], stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, encoding="utf-8", errors="replace")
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


def cmd_log(follow, dec):
    code, hd, body = request("/api/log", timeout=10)
    if code != 200:
        fail(f"FAIL /api/log -> {code}")
    text = body.decode("utf-8", "replace")
    print(text, end="", flush=True)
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
                pos = 0                       # read the new run from the start
                continue
            print(text, end="", flush=True)
            pos = end
    except KeyboardInterrupt:
        pass


def cmd_size(top, include_ram):
    """Prints the largest flash symbols and the size totals of the last build."""
    if not os.path.isfile(ELF):
        fail("No firmware.elf. Run: dev.py build")
    r = subprocess.run([find_nm(), "--size-sort", "-S", "-C", "--radix=d", ELF],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8", errors="replace")
    if r.returncode:
        fail("nm failed: " + r.stderr.strip()[:200])
    syms = []
    kinds = "TRDB"
    for line in r.stdout.splitlines():
        # Line format: <address> <size> <type> <name>
        p = line.split(None, 3)
        if len(p) < 4 or len(p[2]) != 1 or not p[1].isdigit():
            continue
        size, typ, name = int(p[1]), p[2], p[3]
        if typ.upper() not in kinds:
            continue
        if typ.upper() in "TR" or include_ram:
            syms.append((size, typ, name))
    syms.sort(key=lambda s: -s[0])
    for size, typ, name in syms[:top]:
        out(f"{size:8d} {typ} {name if len(name) <= 90 else name[:87] + '...'}")
    # nm does not tell flash rodata from RAM data on this chip: take the totals from the sections
    sz = find_nm()[::-1].replace("mn-", "ezis-", 1)[::-1]   # ...-elf-nm(.exe) -> ...-elf-size(.exe)
    r = subprocess.run([sz, "-A", ELF], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       encoding="utf-8", errors="replace")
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


def main():
    global ip, auth
    # pio lines can contain characters that a cp1251 console cannot show
    for s in (sys.stdout, sys.stderr):
        s.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(description="Build, flash (OTA or USB) and smoke-test the P5 Portal board.")
    ap.add_argument("cmd", nargs="?", default="all", choices=("all", "build", "ota", "check", "usb", "size", "log", "test", "next"))
    ap.add_argument("-f", "--follow", action="store_true", help="log: print the new lines every 2 s (Ctrl+C stops)")
    ap.add_argument("--decode", action="store_true", help="log: decode the crash addresses with addr2line and firmware.elf")
    ap.add_argument("--top", type=int, default=30, help="size: number of symbols to print (default 30)")
    ap.add_argument("--all", action="store_true", help="size: include RAM symbols (D, B) in the list")
    ap.add_argument("--ip", default="192.168.50.62", help="board address (default 192.168.50.62)")
    ap.add_argument("--pass", dest="password", default=os.environ.get("P5_PASS", ""),
                    help="panel password (default: env P5_PASS)")
    ap.add_argument("--user", default="admin", help="panel login, used with --pass (default admin)")
    ap.add_argument("--port", default="", help="usb: serial port (default: auto)")
    ap.add_argument("--dry-run", action="store_true", help="usb: print the pio command, do not run it")
    a = ap.parse_args()
    ip = a.ip
    auth = basic_auth(a.user, a.password)
    if a.cmd == "build":
        cmd_build()
    elif a.cmd == "ota":
        cmd_ota()
    elif a.cmd == "check":
        cmd_check()
    elif a.cmd == "usb":
        cmd_usb(a.port, a.dry_run)
    elif a.cmd == "size":
        cmd_size(a.top, a.all)
    elif a.cmd == "log":
        cmd_log(a.follow, a.decode)
    elif a.cmd == "test":
        cmd_test()
    elif a.cmd == "next":
        cmd_next()
    else:
        cmd_build()
        cmd_ota()
        cmd_check()


if __name__ == "__main__":
    main()
