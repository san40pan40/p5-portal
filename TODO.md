# TODO

Do the items in **Next** in their order. Each item lists its files, its flash cost and its test.
Flash budget: the app partition is 1.5 MB. The firmware now uses 88.9 %. Stop and ask the user before the use goes above 92 %.

## Done
- [x] Refactor into modules, English comments, README, MIT license
- [x] OTA upload from the browser (verified over the home network)
- [x] Several uplink networks: list of known networks with per-network static IP, strongest-network pick, roaming, nearby scan
- [x] Settings redesign (one form per card, restart only for AP changes), one layout and component system, switches
- [x] Lighter UI: live status via `/api/status`, pages sent in parts, gzip CSS/JS. 1-hour graphs (CPU, RAM, clients, RSSI, DNS) and top 10 tables
- [x] Releases and update check: version from `git describe`, release workflow on `v*` tags, installation over HTTPS from the panel
- [x] New partition table (2 × 1.5 MB app, 960 KB LittleFS), rule export and import
- [x] Preset blocklist: one merged 48-bit list from StevenBlack and HaGeZi Light. A manual workflow builds it. The board keeps it in PSRAM and checks for updates each day.
- [x] English-only UI (no Ukrainian text, to save flash)
- [x] CHANGELOG.md and release notes from it
- [x] Dev script in Python (`uv run scripts/dev.py`) for Windows and macOS
- [x] Simplify pass A (96f8123): one preset list with a state machine and a generic download job.
  The board checks a new list file before it replaces the old file.
- [x] Simplify pass B: shared page helpers, one upload handler interface, one line splitter, LED activity priority, integer version compare.

## Next

### 1. Cleanup and cheap optimizations
- [ ] **Pass C (safe optimizations):**
  - CPU at 160 MHz. Test: NAPT speed and CPU graph before and after.
  - No modem sleep on the STA link (`WiFi.setSleep(false)`).
  - DNS log ring with `char` arrays, not `String`.
  - Register the Guard RX hook on the AP start event, not every 5 s.
  - Check the pending DNS queries every 100 ms, not on each loop.
  - Smaller stack for the internet check task (check the high-water mark first).
  - `dev.py size`: print the 30 largest symbols of `firmware.elf`.

### 2. Logging (do it before the fixes: it helps to test them)
Design:
- One API for all modules: `LOGE / LOGW / LOGI / LOGD(tag, fmt, ...)`. Tag = module (`net`, `dns`, `web`, `ota`, `list`, `sys`). Each line: uptime, level, tag, text.
- Ring buffer in PSRAM: 32 KB (about 300 lines). Writes are thread-safe (`portMUX`), never block, never allocate. Old lines are overwritten.
- Crash tail: the last 4 KB of the log also go to an `RTC_NOINIT` buffer. It stays after a panic, a watchdog reset or a software restart (not after a power loss). After the restart, the log starts with the old tail and a "previous run" mark.
- Boot line: reset reason (`esp_reset_reason`), boot count, firmware version, free heap and PSRAM. A panic handler wrap (`-Wl,--wrap=esp_panic_handler`) adds the exception PC and the backtrace (decode with `addr2line`).
- IDF and Arduino core messages: `esp_log_set_vprintf` copies them into the same ring (level Warning and higher), so Wi-Fi driver warnings are visible.
- Level filter at run time (setting, NVS key `loglv`, default Info). `LOGD` is not compiled into release builds (`FW_IS_RELEASE`).
- Serial output stays on. Without a USB host it costs nothing.

Output:
- Page `/log`: the last lines with a level and tag filter, auto-refresh, a "Download" button (`/api/log`, plain text) and a "Clear" button.
- Status page: "Last restart: <reason>" and a link to the log when the reason is panic, watchdog or brownout.
- Optional remote syslog over UDP (RFC 5424) to one IP:port from the settings, for long tests on a PC.
- `dev.py log`: prints `/api/log`. `dev.py log -f` follows the new lines.

What to log (no log in the DNS hot path, only counters and errors):
- Wi-Fi: connect, disconnect with the reason code, roam decisions, scan results (count), NAPT state.
- DNS: upstream timeouts and changes, a list load and its errors, rate limit hits (one line per client per minute).
- Updates and downloads: start, size, result, HTTP codes, crc errors.
- Web: login failures, refused requests (Host or Origin), upload errors.
- System: heap low marks, task stack high-water marks once each hour.

- [ ] 2.1 `log.h/.cpp`: ring, levels, tags, `RTC_NOINIT` tail, boot line, reset reason, IDF capture. Replace the current `Serial.printf` calls.
- [ ] 2.2 `/log` page, `/api/log`, status-page restart reason, `dev.py log`.
- [ ] 2.3 Panic handler wrap with PC and backtrace. `dev.py log --decode` runs `addr2line` on the addresses.
- [ ] 2.4 Optional syslog target.
- Cost: about 4–6 KB flash, 32 KB PSRAM, 4 KB RTC RAM.

### 3. Fixes from the best-practice review (2026-11-29)
Security (panel and updates):
- [ ] Panel: refuse a request when the Host header is not an IP address (stops DNS rebinding). Allow `p5.local` if mDNS comes later.
- [ ] Panel headers: `X-Frame-Options: DENY`, CSP `frame-ancestors 'none'; form-action 'self'; base-uri 'none'`, `X-Content-Type-Options: nosniff`.
- [ ] No panel password: show a warning on each page (user decision: warning only, no other limits).
- [ ] Login limit: after 5 wrong passwords from one IP, answer 429 for 30 s (table of 4 IPs, no `delay()`).
- [ ] Online install downloads the checked tag (`releases/download/<tag>/firmware.bin`), not `latest`.
- [ ] After a firmware upload, check the project name in `esp_app_desc` of the new image.
- [ ] `build_lists.py`: never put github.com or *.githubusercontent.com in the list. Stop the build when the count changes by more than 50 %.
- [ ] Workflows: pin the actions by SHA, set `permissions` per job. Pin the pioarduino platform release in `platformio.ini` (not `stable`).
System:
- [ ] `WiFi.persistent(false)`: the driver stops writing its Wi-Fi copy to NVS on each roam.
- [ ] Loop watchdog: 30 s (`esp_task_wdt_reconfigure` + `enableLoopWDT()`).
- [ ] OTA rollback: `verifyRollbackLater()` returns true. Mark the image valid after 60 s with the AP up and the web server answering.
- [ ] Metrics: largest free internal block and minimum free heap.
- [ ] AP client limit 4 → 8 (user decision). The DHCP server has 8 leases.. Show "x/8 clients".
- [ ] Uplink lost: own reconnect backoff 30 → 60 → 120 → 300 s (`setAutoReconnect(false)`). AP clients then keep a stable channel.
- [ ] Roam scan: 120 ms per channel.
- [ ] `NetFetch::Status.state` as `std::atomic` (the download task writes it, `loop()` reads it).
DNS (small):
- [ ] SERVFAIL to the client when the upstream does not answer. Not silent.
- [ ] Answer locally: private reverse zones (RFC 6303) and `home.arpa` with NXDOMAIN, `localhost` with 127.0.0.1 / ::1, `_dns.resolver.arpa` with NODATA.
- [ ] Private Relay: `mask.icloud.com` and `mask-h2.icloud.com` get NXDOMAIN. This and the Firefox canary apply when the DNS filter is on, not only with the Guard (user decision).
- [ ] `parseName`: a label with `.` or a byte below 0x21 gives FORMERR.
- [ ] SOA in NXDOMAIN and NODATA answers (negative caching). ANY gets a minimal answer (RFC 8482).

### 4. Tests and CI
- [ ] Move the pure logic to headers: `dns_wire.h` (name parser), `json_min.h`, `list_hash.h` (48-bit hash, search). Split `RuleList` into a core part and a LittleFS part.
- [ ] `[env:native]` with Unity tests for rules, DNS names and JSON. Python `unittest` for `build_lists.py` (same hash vectors as the firmware) and `release_notes.py`.
- [ ] `.github/workflows/build.yml` on push and PR: build, fail above 92 % flash, native tests, Python tests.
- [ ] `.clang-format` check, `pio check` (cppcheck) as a job that does not block.

### 5. DNS engine (one step: all changes are in `dns_filter.*` and `main.cpp`)
- [ ] DNS in its own FreeRTOS task with raw lwIP sockets (`WiFiUDP` is not thread-safe). One `select()` on all sockets, timeout = next pending deadline. Stack about 6 KB, priority below tcpip.
  - Locks: one mutex for rule matching, rule edits, `load()` and the preset list swap. Never hold it during a LittleFS write: build a copy, then swap the pointer. The log ring and the metrics get a `portMUX`. `RuleList::_key` becomes a buffer per call.
- [ ] Upstream security (before the cache): random source ports (pool of 4 sockets, new ports each 60 s). Match the reply question (name hash + type) to the pending query.
- [ ] Per-client limit: accept only the AP and STA subnets. Token bucket 50 queries/s, burst 100. At most 16 pending queries per client.
- [ ] Upstream fallback: after 800–1000 ms, send the query one time to a second resolver of a different operator (for example 9.9.9.9). Accept the first valid reply. SERVFAIL after 2.5 s. After 3 timeouts in a row, mark the primary down for 60 s.
- [ ] DNS answer cache in PSRAM: 128 × 512 B. Key = 48-bit name hash + type + DO/CD bits.
  - On a hit: compare the stored question, put back the client ID and question bytes, lower the TTLs by the age.
  - TTL limits: minimum 30 s, maximum 24 h, negative answers at most 300 s, SERVFAIL at most 5 s. Never cache TC or REFUSED. Clear the cache when the upstream changes.
  - Serve-stale (RFC 8767): when all upstreams fail, answer from an expired entry with TTL 30 s.
- Cost: about 4 KB flash, 70 KB PSRAM. Test: `dev.py check`, burst of 200 queries, "failed" counter, page load during a large export.

### 6. Wi-Fi TX power
- [ ] Setting on the access point card: Normal / Auto / Low. NVS key `txp`. Default: Auto (user decision).
  - Normal: maximum power, as now. Low: 15 dBm (cooler, shorter range).
  - Auto: each 30 s, compare the weakest AP client and the uplink signal. All clients above −55 dBm and the uplink above −60 dBm: one step lower (20 → 17 → 15 dBm, not below 15). A client below −67 dBm or the uplink below −70 dBm: back to maximum at once.
  - One radio serves the AP and the uplink, so the power applies to both.

### 7. Devices and per-device access
Design (architect plan, 2026-11-29):
- Storage: NVS key `devs`, blob `[ver=1][n]` + n × `{mac[6], mode, name[25]}`, max 24 devices. Mode: 0 normal, 1 no internet, 2 allowed domains only.
- IP to device: each 5 s from `esp_wifi_ap_get_sta_list` and the DHCP server leases. Table by the last IP byte (the AP network is /24).
- "No internet": the Guard RX hook drops all frames from that MAC. Exceptions: to the AP IP, broadcast, DHCP (UDP 67/68). DNS answers 0.0.0.0.
- "Allowed domains only": one shared allowlist (`/allow_only.txt`). DNS answers 0.0.0.0 for other names. The hook always drops DoT (:853) and DoH IPs for these devices.
- New, unknown devices get normal access.
- Limits (show a hint in the panel): phones use a private MAC per network. A new private MAC makes a new, unrestricted device. The feature does not stop mobile data. It controls only clients of the access point.

Steps (one coder run each):
- [ ] 7.1 `devices.h/.cpp`: device table, NVS, remember / rename / forget / set mode, connect time, kick (`esp_wifi_deauth_sta`), `nameForIp`, `modeForIp`.
- [ ] 7.2 Page `/devices`: "Connected" table (name or MAC, IP, signal, time, Remember, Kick) and "Remembered" table (name, mode, Forget). Menu entry.
- [ ] 7.3 Enforcement in `anti_bypass.*`: modes 1 and 2. Test: a phone in mode 1 cannot ping 1.1.1.1, the panel still opens.
- [ ] 7.4 Allowlist for mode 2 in `dns_filter.*`, rule table on `/devices`.
- [ ] 7.5 Device names in the DNS log and the top 10 tables. "Remember" link in the DNS log.
- Cost: about 18 KB flash, 1.5 KB RAM plus the allowlist.

### 8. DNS page extras
- [ ] Pause the DNS filter for 10 or 60 minutes, with a "Resume" button and a countdown. Not saved: a restart ends the pause. Device modes and the Guard stay on.
- [ ] "Allow" button for preset list hits in the DNS log: user list `/allow.txt`, checked before the preset list. The user blocklist still wins.
- [ ] SafeSearch switch: fixed A answers for Google, YouTube and Bing (forcesafesearch / restrict / strict IPs), empty AAAA answer. NVS key `safesrch`.
- Cost: about 4 KB flash.

### 9. Release v0.3.0
- [ ] Update README (devices, pause, SafeSearch, TX power). Rename `[Unreleased]` in CHANGELOG.md. Ask the user, then push the tag `v0.3.0`.

## Ideas / known gaps
- Firmware signature (ECDSA P-256): sign in `release.yml`, check on the board (Arduino-ESP32 ≥ 3.3 `Updater_Signing`). Covers the file upload too.
- DNS rebinding protection: drop public answers that point to private IPs (exceptions for router names).
- CNAME cloaking check: block an answer when a CNAME target is on a blocklist.
- Port forwarding (lwIP `ip_portmap_add`, max 32) and DHCP reservations by MAC (use the devices table).
- Downloadable DoH server list as a second preset list.
- DNS over TCP (large answers > 1232 bytes)
- "Allowed domains only": also drop traffic to IPs that no allowed DNS answer returned (blocks apps with built-in IPs). Risk: shared CDN IPs. About 3 KB flash, 2 KB RAM.
- User rule lists in PSRAM (frees internal RAM for the network). Then the 40 KB heap floor limits the lists less.
- Panel security: Digest auth instead of Basic, option "panel only from the access point", delay after failed logins. HTTPS for the panel is not planned: self-signed certificate warnings, about 40 KB RAM per connection. For this item, consider ESPAsyncWebServer (Digest auth, WebSocket), about +30–50 KB flash.
- Export and import of the settings (networks, access point, DNS)
- `p5.local` name through mDNS (about 5–10 KB flash)
- Notifications through Telegram or ntfy: internet lost, uplink changed, new device
- `/metrics` page for Prometheus or Home Assistant
- Other chips: classic ESP32 with PSRAM is easy. C3/C6 (no PSRAM, one core) need a list lookup in flash.
- `.vscode/extensions.json.optional` is a PlatformIO artifact. It can be removed from the repo.
