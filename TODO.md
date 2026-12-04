# TODO

Do the items in **Next** in their order. Each item lists its files, its flash cost and its test.
Flash budget: the app partition is 1.5 MB. The firmware now uses 90.9 % (v0.4.0). Stop and ask the user before the use goes above 92 %.

## Done
Released: v0.4.0 (batches 1–7, simplify passes A–C). See CHANGELOG.md and the git log for details.

## Next
Work in batches. One batch = one coder run (or a few, in order), one review, one commit.
Each batch lists its files. A later batch does not redo the work of an earlier batch.
Releases: v0.3.0 after batch 4, v0.4.0 after batch 7, v0.5.0 after batch 9.

Status on 2026-12-04: development continues on the Mac. Start with **Batch 8**. Its design is ready. No step started yet.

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
- New, unknown devices get mode 1 (no internet) by default. The user allows each device one by one (user decision, 2026-12-04).
- The device check in `handleQuery` runs after `localZone`, before the cache lookup. The board applies it while the DNS filter is off, and for a cached name.
- Limits (show a hint in the panel): phones use a private MAC per network. A new private MAC makes a new, unrestricted device. The feature does not stop mobile data. It controls only clients of the access point. Kick does not ban a device — it can rejoin at once.
- Decision made: the Status page client table becomes "n of 8 connected" plus a link to `/devices`, instead of two client tables.
- Decision deferred to Ideas: an IP allowlist learned from DNS answers (blocks apps with a hard-coded IP) for mode 2 — not in this batch.

Steps (in order). Each of 8.3 and 8.4 needs 8.1, but not the other:
- [x] 8.1 `devices.h/.cpp`: device table, NVS load/save, `remember` / `rename` / `forget` / `setMode`, connect time.
  Add `kick` (`esp_wifi_ap_get_sta_aid` + `esp_wifi_deauth_sta`), `nameForIp`, `modeForIp`, rebuild of `s_ipMode`.
  Call `begin()`/`loop()` from `main.cpp`. Native test for the NVS blob parser.
- [x] 8.2 Page `/devices` + menu entry: "Connected (n)" table (name or MAC, IP, signal, time, one ghost action: Remember or Kick).
  Add a "Remembered (n)" table (name, mode select with its own Save, rename in a closed `<details>`, Forget). Empty states per UI rule 10.
  Status page: replace its client table with "n of 8 connected" + a link.
- [x] 8.3 Enforcement in `anti_bypass.*`: a device check ahead of the Guard gate, keyed by MAC, for modes 1 and 2.
  Test: a phone in mode 1 cannot ping 1.1.1.1 or open a site. The panel still opens. Mode 0 works again without a reconnect.
- [x] 8.4 Allowlist for mode 2: new `RuleList` in `dns_filter.*` with the captive-portal defaults above, rule table on `/devices` (reuse `ruleAdd`/`ruleDel`/`ruleExport`/`routeRuleImport`). New `RuleSource::Device` (page_dns.cpp log label + block button). Test: a mode-2 phone opens an allowed site, gets 0.0.0.0 for others, and this still applies with the DNS filter off.
- [x] 8.5 Device names in the DNS log and the top 10 tables (`Devices::nameForIp`). "Remember" link on an unknown AP-subnet IP in the DNS log.
- Cost estimate: about 13 KB flash (the 2026-11-29 estimate of 18 KB was high), 1.5 KB RAM plus the allowlist. Run `dev.py size` after each step. Flash is at 90.9% now: **stop and ask the user if a step would push it past 92 %.**

### Batch 9. DNS page extras
Files: `dns_filter.*`, `web/page_dns.cpp`, `app_config.*`.
- [ ] Pause the DNS filter for 10 or 60 minutes, with a "Resume" button and a countdown. Not saved: a restart ends the pause. Device modes and the Guard stay on.
- [ ] "Allow" button for preset list hits in the DNS log: user list `/allow.txt`, checked before the preset list. The user blocklist still wins.
- [ ] SafeSearch switch: constant A answers for Google, YouTube and Bing (forcesafesearch / restrict / strict IPs), empty AAAA answer. NVS key `safesrch`.
- Cost: about 4 KB flash.
- [ ] Then: README, CHANGELOG, ask the user, tag **v0.5.0**.

### Batch 10. Full audit after all features (user decision, 2026-12-04)
Do it after Batch 9. Look at each feature again, write the findings to a list, then fix the real problems.
Use p5-architect for the analysis and p5-coder for the fixes. Measure before and after each change.
- [ ] Feature review: for each page and module, check the design against its use. Find bugs, edge cases and dead code.
- [ ] Code size: `dev.py size`, the largest symbols, duplicate strings. Page handlers are 7–9 KB each, printf and scanf take about 40 KB. Goal: get back below 88 % flash.
- [ ] Refactoring: shared helpers, long functions, module borders, globals. No behavior changes in this step.
- [ ] Rule list swap: `RuleList` load and import change the live set in place. The DNS task then sees an empty or partial list for a short time. Build the new set apart and swap it under one short lock, as `PresetLists` does. Check the heap peak during the swap.
- [ ] Speed: DNS answer time (`dns_probe.py`), page load time, NAT throughput (iperf through the AP), lock wait times.
- [ ] Heat and power: measure the current and the chip temperature (internal sensor). Try CPU 160 MHz or 80 MHz, Wi-Fi TX power, LED brightness, idle task wakeups. Keep the settings that do not reduce the speed.
- [ ] Memory: free heap and the largest free block over 24 h, task stack high-water marks, PSRAM use. Remove leaks and fragmentation. If internal RAM is low, move the user rule lists to PSRAM.
- [ ] Stability: 24 h soak test with clients (uplink loss, upstream DNS down, roaming, OTA). Check watchdog resets and crash logs. Test serve-stale: disconnect the home router from the internet.
- [ ] Security: panel auth, input checks on all forms and uploads, request size limits, CSRF on POST, OTA file check. Add a time limit for one upload in `routeUpload`: a slow client now holds the single-thread web server.
- [ ] Flash wear: count NVS and LittleFS writes per day. Do not write when the value did not change.
- [ ] UI consistency: every page against `docs/ui-rules.md`, empty states, error messages, phone screen width.
- [ ] Tests: add native tests for pure code that has none. Add board checks to `dev.py check` for each new feature. `dns_probe.py blackhole`: use a larger name pool, because the cache absorbs the small list in 1–2 s.

### Last. Polish before the final release (user decision: CI comes last)
- [ ] `.github/workflows/build.yml` on push and PR: build, fail above 92 % flash, native tests, Python tests. `.clang-format` check, `pio check` (cppcheck) as a job that does not block.
- [ ] Workflows: pin the actions by SHA, set `permissions` per job. Pin the pioarduino platform release in `platformio.ini` (not `stable`).
- [ ] Last step: clean up all documentation. Check README, CHANGELOG, `docs/`, CLAUDE.md, code comments and the in-panel hints against the final code. Remove `.vscode/extensions.json.optional`. Run the STE linter.

## Not planned (user decision, 2026-12-04: the project has all the features it needs)
The known gaps moved to Batch 10. Open one of these items again only if a real need comes up.
- Firmware signature (ECDSA): the panel has a password, and updates come from GitHub over HTTPS.
- DNS rebinding protection, CNAME cloaking check, DoH server preset list, DNS over TCP: small gain for a home network.
- "Allowed domains only" IP filter: shared CDN IPs make it unreliable.
- Digest auth, panel access from the AP only, HTTPS panel: Basic auth on the own network is sufficient.
- IDF warning log level (needs a custom core), run-time log level, remote syslog: `dev.py log` is sufficient.
- Port forwarding, DHCP reservations, settings export and import, mDNS name, notifications, `/metrics`, other chips.
