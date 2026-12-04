# TODO

Do the items in **Next** in their order. Each item lists its files, its flash cost and its test.
Flash budget: the app partition is 1.5 MB. The firmware now uses 90.9 % (v0.4.0). Stop and ask the user before the use goes above 92 %.

## Done
Released: v0.4.0 (batches 1–7, simplify passes A–C). See CHANGELOG.md and the git log for details.

## Next
Work in batches. One batch = one coder run (or a few, in order), one review, one commit.
Each batch lists its files. A later batch does not redo the work of an earlier batch.
Releases: v0.3.0 after batch 4, v0.4.0 after batch 7. The next release comes after the final polish.

Status on 2026-12-04: Batches 8 and 9 complete. Flash is at 92.0 %. Next: **Batch 10**.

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
- [ ] Feature review: for each page and module, check the design against its use. Find bugs, edge cases and dead code.
- [x] Code size step 1: sscanf removed (`parse_min.h`), −15.9 KB, now 91.0 %. A bit-bang LED driver saved nothing (the core keeps RMT linked), reverted.
- Decision (2026-12-04, the user left it to Claude): no `custom_sdkconfig` (core rebuild). It saves 65–100 KB, but slows every build and the CI. The project has all its features, so 91 % is sufficient.
- [ ] Code size step 2: page handlers (`page_config/dns/status/devices.cpp`, 3.5–9.5 KB each): replace chained `String +` expressions with `p +=`. Optional: Basic auth without `WebServer::authenticate` (MD5/digest, 3–5 KB).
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
