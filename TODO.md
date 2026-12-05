# TODO

Do the items in **Next** in their order. Each item lists its files, its flash cost and its test.
Flash budget: the app partition is 1.5 MB. The firmware now uses 90.9 % (v0.4.0). Stop and ask the user before the use goes above 92 %.

## Done
Released: v0.4.0 (batches 1–7, simplify passes A–C). See CHANGELOG.md and the git log for details.

## Next
Work in batches. One batch = one coder run (or a few, in order), one review, one commit.
Each batch lists its files. A later batch does not redo the work of an earlier batch.
Releases: v0.3.0 after batch 4, v0.4.0 after batch 7. The next release comes after the final polish.

Status on 2026-12-05: Batches 10, 10b, 10c and 11 are complete. Flash is at 90.2 %. Development paused by the user on 2026-12-05. Next: Batch 12 run 3.

### Batch 8. Devices and per-device access — done 2026-12-04
Not tested with a phone on the AP yet. Manual test (the user, a phone on the AP):
- [ ] A new phone gets DHCP and opens the panel. A site and `ping 1.1.1.1` fail. The DNS log shows the "device" tag and an "Allow" link.
- [ ] Allow it (mode 0): sites work at once. Set mode 1: sites fail in 5 s, the panel still opens. A static IP on the phone does not help.
- [ ] Mode 2: no "no internet" warning on the phone. A name that is not on the list gets 0.0.0.0. Add it, and it opens. The same with the DNS filter off.
- [ ] Mode 2: Android "Private DNS" and a manual DNS 8.8.8.8 fail. Mode 0 with the Guard off: a manual DNS 8.8.8.8 works.
- [ ] The device name shows in the DNS log and the top 10. Allowlist import and export work.

### Batch 9. DNS page extras — done 2026-12-04 (pause, allow list for preset hits, SafeSearch)
No v0.5.0 (user decision, 2026-12-04): release once after Batch 10 and the final polish.

### Batch 10. Full audit after all features (user decision, 2026-12-04)
Do it after Batch 9. Look at each feature again, write the findings to a list, then fix the real problems.
Use p5-architect for the analysis and p5-coder for the fixes. Measure before and after each change.
- [x] Feature review: architect audit done, all findings fixed (`fa3ca70`, `a69d9e0`).
- [x] Code size step 1: sscanf removed (`parse_min.h`), −15.9 KB, now 91.0 %. A bit-bang LED driver saved nothing (the core keeps RMT linked), reverted.
- Decision (2026-12-04, the user left it to Claude): no `custom_sdkconfig` (core rebuild). It saves 65–100 KB, but slows every build and the CI. The project has all its features, so 91 % is sufficient.
- [x] Code size step 2: page handlers with `cat`/`join` (−8.3 KB), Basic auth only (−11.4 KB). Now 89.8 %.
- [x] Refactoring: `cat`/`join`, `saveProblem`, `logFilter`/`jsPager`, one AP-subnet helper, one LittleFS usage cache, dead code removed.
- [x] Rule list swap: a replace import and a reload build apart and swap under one lock. Rules use internal RAM (about 52 B each). Rules in PSRAM: only if a user needs more than about 1500 rules.
- [x] Speed: DNS p50 6 ms, p99 111 ms at 50 queries/s. Pages 67–96 ms, `/dns` 263 ms (26 KB). Lock waits 0. NAT throughput with iperf through the AP: not measured (needs a laptop on the AP).
- [ ] Heat and power: idle chip temperature is 68 °C at 5 % CPU, with no clients. A 60 s DNS burst adds only 2 °C, so the radio makes the heat, not the CPU.
  Next: measure the idle temperature for 4 setups (HEAD, CPU 80 MHz, HT20, both), 10 min each. Use the median of the last 5 min. The user stopped the first run on 2026-12-04.
  Add a "Power mode" setting (Performance / Auto / Eco) only if a setup gives at least 5 °C less without a speed loss.
  Optional (user): the board surface temperature (IR thermometer) and the current (USB meter).
- [ ] Memory: at 60 s after boot: heap 209 KB free (minimum 136 KB), largest block 108 KB, PSRAM 1.2 MB free. Stack left: loop 4.5 KB, dns 3.1 KB, netcheck 1.9 KB. Next: read the 6 h log line after 24 h and compare.
- [x] Review fixes from the Batch 10 review: built and tested on the Mac, not on the board yet. Check on the board:
  - [ ] A large hosts file imports 5000 rules and shows the limit message (no 413).
  - [ ] A replace import with low heap replaces the list and does not fail.
  - [ ] A scan during a join, then a real join failure: the log and the Status page show the failure.
- [ ] Stability: 24 h soak test with clients (uplink loss, upstream DNS down, roaming, OTA). Check watchdog resets and crash logs. Test serve-stale: disconnect the home router from the internet.
- [x] Security: upload time and size limits, server-side field checks, Basic auth only. CSRF check and login rate limit were already there.
- [x] Flash wear: NVS skips equal values. One rule change rewrites one LittleFS file. This is one write per click, so no debounce.
- [x] UI consistency: all pages against `docs/ui-rules.md` (`fa3ca70`). Still to do: look at each page on a phone (360 px).
- [x] Tests: native tests for `parse_min.h` and the rule swap. `dev.py check` tests pause, SafeSearch and the allowlist, and shows lock waits. `dns_probe.py blackhole` uses random names.

### Batch 10c. Better device management — done 2026-12-05
"Remember" without internet, DHCP host names, the "random" MAC tag, online and last seen. Check with a phone on the AP.

### Batch 10b. Event log in flash — done 2026-12-05
2 × 32 KB in LittleFS, NTP time (UTC), 7 days maximum, the "Store in the log" setting, exact level filter. A real power loss is not tested yet.

### Batch 11. UI fixes from two external UI audits — done 2026-12-05
Allowlist button text, offline chip, AP save confirmation, one router signal value, +/− chart change, tiles as links, "Found N of M". Check in a browser.

### Batch 12. Simplify the whole project (user request, 2026-12-05) — paused by the user
- [x] Run 1, web layer and i18n (`5cea032`). Run 2, system modules (restartNow, dropUplink, fsRemove, JsonMin::array, NetFetch::fwEnd, saveFlag, one cpu byte).
- [ ] Run 3, DNS and speed: `RuleCore::match` skips the `*.` probe when a list has no wildcard rules. dns_wire `ttl()` helper, drop the `validate` flag of `rewriteTtls`, move `rd16` above `hasOpt`. One `sockaddr` helper in dns_filter.cpp. Start DNS and the web server before the preset list loads. Append the saved log in chunks at boot (not byte by byte). `idfHook` checks the level before `vsnprintf`. `page_log.cpp` `addRow` without String copies. Reuse the station list and RSSI of `Devices::refresh` in txTick, metrics, /api/status and beginPage.
- [ ] Then: one p5-reviewer run on Batch 12, then `/security-review` on Batch 12.
- [ ] Then: check all 6 pages with the `guide` design and editorial topics and the `dataviz` skill. Take Chrome screenshots at desktop width and at 360 px. Fix the findings.
- Not done (risk or small gain): the `Ask`/`Pending` refactor in the DNS hot path and one IPv4 parse in the RX hook. Also the single-network retry policy, `?since=` for /api/hist and a longer idle delay in `loop()`.
- `.github/workflows/build.yml` is ready but not committed (see Last).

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
- NAT management (user decision, 2026-12-05): no port forwarding and no client isolation for now. Client isolation is cheap (one check in the RX hook) if a need comes up.
- Port forwarding, DHCP reservations, settings export and import, mDNS name, notifications, `/metrics`, other chips.
