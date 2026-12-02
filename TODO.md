# TODO

Do the items in **Next** in their order. Each item lists its files, its flash cost and its test.
Flash budget: the app partition is 1.5 MB. The firmware now uses 90.9 %. Stop and ask the user before the use goes above 92 %.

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
- [x] Pass C: CPU 160 MHz (about 2 °C cooler, DNS +1 ms), no STA modem sleep, no driver Wi-Fi writes to NVS.
  DNS log without `String`, Guard hook on AP start, `dev.py size`.
- [x] Batch 1, UI consistency: settings redesign (networks list, scan, Change password), one switch pattern.
  UI rules in CLAUDE.md, audit fixes on all pages, readable charts.
- [x] Batch 4, robustness: loop watchdog 30 s, OTA rollback with a 60 s check, 8 AP clients.
  Own reconnect back-off, 120 ms scan per channel, heap numbers on the status page.
- [x] Batch 3, panel and update security: Host must be an IP address, frame and type headers, login lockout per IP.
  The online installation uses the checked tag. The board installs only an image with the P5 marker.
- [x] Batch 2, logging: `log.*` ring in PSRAM with a crash tail in RTC RAM, `/log` page, restart reason, panic PC and backtrace, `dev.py log` (`-f`, `--decode`).
- [x] Batch 7, Wi-Fi TX power: Normal / Auto / Low, applied without a restart, logged on change.
- [x] Panel login switch (default off, admin / admin). A password reset turns it off.
- [x] Simplify pass B: shared page helpers, one upload handler interface, one line splitter, LED activity priority, integer version compare.

## Next
Work in batches. One batch = one coder run (or a few, in order), one review, one commit.
Each batch lists its files. A later batch does not redo the work of an earlier batch.
Releases: v0.3.0 after batch 4, v0.4.0 after batch 7, v0.5.0 after batch 9.

Status on 2026-12-02: v0.4.0 is out. Development on this PC stops here.
The next session picks up **Batch 8** below. Its design is already written out. No step of it started yet.

### Release v0.3.0 (done, tag pushed and published)
- [x] README, CHANGELOG. Tag **v0.3.0** pushed and released.

### Release v0.4.0 (done, tag pushed and published)
- [x] Batch 7, Wi-Fi TX power (Normal / Auto / Low). README, CHANGELOG, tag **v0.4.0** pushed and released.
- [x] `/code-review` on the whole DNS engine (batches 5-7): 9 findings, 2 of them real silent-drop bugs. Fixed.
- [x] `/simplify` on the same diff: 10 findings (duplication, timers, a bitfield, per-query strlen). Fixed.

### Batch 8. Devices and per-device access
Files: new `devices.*`, new `web/page_devices.cpp`, `anti_bypass.*`, `dns_filter.*`, `app_config.*`, `web/page_dns.cpp`, `web/page_status.cpp`, `web/page_guard.cpp`.
Design (architect plan, checked against the current code on 2026-12-02):
- Storage: NVS key `devs` (helpers in `app_config.cpp`), blob `[ver=1][n]` + n × `{mac[6], mode, name[25]}`, max 24 devices (the AP allows 8 connected at once). Mode: 0 normal, 1 no internet, 2 allowed domains only. A bad version or length gives an empty table.
- IP to device: each 5 s, reuse the join the status page already does (`esp_wifi_ap_get_sta_list` + DHCP leases). Do not build a second one.
  Mode lookup is lock-free: `std::atomic<uint8_t> s_ipMode[256]` by the last IP byte, written by `loopTask`.
- Device write path: `Devices::` in `loopTask` only. The DNS task reads `s_ipMode` without a lock. The allowlist `RuleList` already takes `DnsLock` by itself.
- "No internet": the Guard RX hook checks devices before the Guard on/off gate. Device modes then work even with the Guard off.
  The hook keys this on the source MAC, not the IP, so a static IP cannot dodge it. Exceptions: ARP, to the AP IP, broadcast, DHCP (UDP 67/68). Everything else drops, including ICMP, IPv6 and fragments. DNS answers 0.0.0.0.
- "Allowed domains only": one shared allowlist (`/allow_only.txt`), default entries are the captive-portal check names (`connectivitycheck.gstatic.com`, `captive.apple.com`, `www.msftconnecttest.com`, `detectportal.firefox.com` — without them, a phone decides the Wi-Fi has no internet). DNS answers 0.0.0.0 for other names. The hook always drops DoT (:853) and DoH IPs for these devices.
- New, unknown devices get normal access.
- The device check in `handleQuery` runs after `localZone`, before the cache lookup. The board applies it while the DNS filter is off, and for a cached name.
- Limits (show a hint in the panel): phones use a private MAC per network. A new private MAC makes a new, unrestricted device. The feature does not stop mobile data. It controls only clients of the access point. Kick does not ban a device — it can rejoin at once.
- Decision made: the Status page client table becomes "n of 8 connected" plus a link to `/devices`, instead of two client tables.
- Decision deferred to Ideas: an IP allowlist learned from DNS answers (blocks apps with a hard-coded IP) for mode 2 — not in this batch.

Steps (in order). Each of 8.3 and 8.4 needs 8.1, but not the other:
- [ ] 8.1 `devices.h/.cpp`: device table, NVS load/save, `remember` / `rename` / `forget` / `setMode`, connect time.
  Add `kick` (`esp_wifi_ap_get_sta_aid` + `esp_wifi_deauth_sta`), `nameForIp`, `modeForIp`, rebuild of `s_ipMode`.
  Call `begin()`/`loop()` from `main.cpp`. Native test for the NVS blob parser.
- [ ] 8.2 Page `/devices` + menu entry: "Connected (n)" table (name or MAC, IP, signal, time, one ghost action: Remember or Kick).
  Add a "Remembered (n)" table (name, mode select with its own Save, rename in a closed `<details>`, Forget). Empty states per UI rule 10.
  Status page: replace its client table with "n of 8 connected" + a link.
- [ ] 8.3 Enforcement in `anti_bypass.*`: a device check ahead of the Guard gate, keyed by MAC, for modes 1 and 2.
  Test: a phone in mode 1 cannot ping 1.1.1.1 or open a site. The panel still opens. Mode 0 works again without a reconnect.
- [ ] 8.4 Allowlist for mode 2: new `RuleList` in `dns_filter.*` with the captive-portal defaults above, rule table on `/devices` (reuse `ruleAdd`/`ruleDel`/`ruleExport`/`routeRuleImport`). New `RuleSource::Device` (page_dns.cpp log label + block button). Test: a mode-2 phone opens an allowed site, gets 0.0.0.0 for others, and this still applies with the DNS filter off.
- [ ] 8.5 Device names in the DNS log and the top 10 tables (`Devices::nameForIp`). "Remember" link on an unknown AP-subnet IP in the DNS log.
- Cost estimate: about 13 KB flash (the 2026-11-29 estimate of 18 KB was high), 1.5 KB RAM plus the allowlist. Run `dev.py size` after each step. Flash is at 90.9% now: **stop and ask the user if a step would push it past 92 %.**

### Batch 9. DNS page extras
Files: `dns_filter.*`, `web/page_dns.cpp`, `app_config.*`.
- [ ] Pause the DNS filter for 10 or 60 minutes, with a "Resume" button and a countdown. Not saved: a restart ends the pause. Device modes and the Guard stay on.
- [ ] "Allow" button for preset list hits in the DNS log: user list `/allow.txt`, checked before the preset list. The user blocklist still wins.
- [ ] SafeSearch switch: constant A answers for Google, YouTube and Bing (forcesafesearch / restrict / strict IPs), empty AAAA answer. NVS key `safesrch`.
- Cost: about 4 KB flash.
- [ ] Then: README, CHANGELOG, ask the user, tag **v0.5.0**.

### Last. Polish before the final release (user decision: CI comes last)
- [ ] `.github/workflows/build.yml` on push and PR: build, fail above 92 % flash, native tests, Python tests. `.clang-format` check, `pio check` (cppcheck) as a job that does not block.
- [ ] Workflows: pin the actions by SHA, set `permissions` per job. Pin the pioarduino platform release in `platformio.ini` (not `stable`).

## Ideas / known gaps
- `RuleList::add()`/`load()` mutate the live rule set in place under a chunked lock. `PresetLists` instead builds the new table off to the side and swaps it in under one short lock. Moving `RuleList` to the same pattern would remove the whole class of chunk-size/line-split bugs (found by `/simplify`, 2026-12-02).
- `dns_probe.py blackhole` uses a small fixed name list. The cache can absorb it in 1-2 s, so the test does not always show a reliable "primary down" count. Widen the name pool or bypass the cache in the script.
- Serve-stale is not tested on the board: it needs both upstreams down without a settings change (an upstream change clears the cache).
- Rule list reload or a replace import: the DNS task sees an empty or partly filled list for a short time. Build the new set apart and swap it under the lock.
- A client that sends a request body very slowly holds the web server (single thread). Add a time limit for one upload in `routeUpload`.
- Log: IDF warnings need a core built with `CONFIG_LOG_MAXIMUM_LEVEL` = Warning (now Error). Run-time log level setting (`loglv`).
- Remote syslog over UDP (RFC 5424) for long tests on a PC.
- Save flash: the page handlers are 7–9 KB each (`dev.py size`). printf and scanf take about 40 KB.
- Firmware signature (ECDSA P-256): sign in `release.yml`, check on the board (Arduino-ESP32 ≥ 3.3 `Updater_Signing`). Covers the file upload too.
- DNS rebinding protection: drop public answers that point to private IPs (exceptions for router names).
- CNAME cloaking check: block an answer when a CNAME target is on a blocklist.
- Port forwarding (lwIP `ip_portmap_add`, max 32) and DHCP reservations by MAC (use the devices table).
- Downloadable DoH server list as a second preset list.
- DNS over TCP (large answers > 1232 bytes)
- "Allowed domains only": also drop traffic to IPs that no allowed DNS answer returned (blocks apps with built-in IPs). Risk: shared CDN IPs. About 3 KB flash, 2 KB RAM.
- User rule lists in PSRAM (frees internal RAM for the network). Then the 40 KB heap floor limits the lists less.
- Panel security: Digest auth instead of Basic, option "panel only from the access point". HTTPS for the panel is not planned: self-signed certificate warnings, about 40 KB RAM per connection. For this item, consider ESPAsyncWebServer (Digest auth, WebSocket), about +30–50 KB flash.
- Export and import of the settings (networks, access point, DNS)
- `p5.local` name through mDNS (about 5–10 KB flash)
- Notifications through Telegram or ntfy: internet lost, uplink changed, new device
- `/metrics` page for Prometheus or Home Assistant
- Other chips: classic ESP32 with PSRAM is easy. C3/C6 (no PSRAM, one core) need a list lookup in flash.
- `.vscode/extensions.json.optional` is a PlatformIO artifact. It can be removed from the repo.
