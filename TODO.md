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

## Next

### 1. Cleanup and cheap optimizations
- [ ] **Simplify pass B (in progress):**
  - Shared `card()` and `redirect()` helpers. One upload handler interface.
  - One line splitter for rule load and import.
  - LED activity priority. Integer version compare.
  - Firmware installation through the built-in `HTTPUpdate`. Pip cache in `release.yml`.
- [ ] **Pass C (safe optimizations):**
  - CPU at 160 MHz. Test: NAPT speed and CPU graph before and after.
  - No modem sleep on the STA link (`WiFi.setSleep(false)`).
  - DNS log ring with `char` arrays, not `String`.
  - Register the Guard RX hook on the AP start event, not every 5 s.
  - Check the pending DNS queries every 100 ms, not on each loop.
  - Smaller stack for the internet check task (check the high-water mark first).
  - Serial log text only with the build flag `P5_LOG`.
  - `dev.py size`: print the 30 largest symbols of `firmware.elf`.

### 2. DNS engine (one step: all changes are in `dns_filter.*` and `main.cpp`)
- [ ] DNS in its own FreeRTOS task. The task waits in `select()` on both sockets, so the 1 ms poll in `loop()` stops. A mutex protects the rule lists and the preset list during changes.
- [ ] Upstream fallback: when the upstream does not answer in about 1 s, send the query one time to a second resolver.
- [ ] DNS answer cache in PSRAM: 128 entries, key = 48-bit name hash + type, TTL from the answer.
- Cost: about 4 KB flash, 70 KB PSRAM. Test: `dev.py check`, burst of 200 queries, "failed" counter, page load during a large export.

### 3. Wi-Fi TX power
- [ ] Setting on the access point card: "Normal" (as now) or "Low, 15 dBm" (cooler, shorter range). NVS key `txp`.

### 4. Devices and per-device access
Design (architect plan, 2026-11-29):
- Storage: NVS key `devs`, blob `[ver=1][n]` + n × `{mac[6], mode, name[25]}`, max 24 devices. Mode: 0 normal, 1 no internet, 2 allowed domains only.
- IP to device: each 5 s from `esp_wifi_ap_get_sta_list` and the DHCP server leases. Table by the last IP byte (the AP network is /24).
- "No internet": the Guard RX hook drops all frames from that MAC. Exceptions: to the AP IP, broadcast, DHCP (UDP 67/68). DNS answers 0.0.0.0.
- "Allowed domains only": one shared allowlist (`/allow_only.txt`). DNS answers 0.0.0.0 for other names. The hook always drops DoT (:853) and DoH IPs for these devices.
- New, unknown devices get normal access.
- Limits (show a hint in the panel): phones use a private MAC per network. A new private MAC makes a new, unrestricted device. The feature does not stop mobile data. It controls only clients of the access point.

Steps (one coder run each):
- [ ] 4.1 `devices.h/.cpp`: device table, NVS, remember / rename / forget / set mode, connect time, kick (`esp_wifi_deauth_sta`), `nameForIp`, `modeForIp`.
- [ ] 4.2 Page `/devices`: "Connected" table (name or MAC, IP, signal, time, Remember, Kick) and "Remembered" table (name, mode, Forget). Menu entry.
- [ ] 4.3 Enforcement in `anti_bypass.*`: modes 1 and 2. Test: a phone in mode 1 cannot ping 1.1.1.1, the panel still opens.
- [ ] 4.4 Allowlist for mode 2 in `dns_filter.*`, rule table on `/devices`.
- [ ] 4.5 Device names in the DNS log and the top 10 tables. "Remember" link in the DNS log.
- Cost: about 18 KB flash, 1.5 KB RAM plus the allowlist.

### 5. DNS page extras
- [ ] Pause the DNS filter for 10 or 60 minutes, with a "Resume" button and a countdown. Not saved: a restart ends the pause. Device modes and the Guard stay on.
- [ ] "Allow" button for preset list hits in the DNS log: user list `/allow.txt`, checked before the preset list. The user blocklist still wins.
- [ ] SafeSearch switch: fixed A answers for Google, YouTube and Bing (forcesafesearch / restrict / strict IPs), empty AAAA answer. NVS key `safesrch`.
- Cost: about 4 KB flash.

### 6. Release v0.3.0
- [ ] Update README (devices, pause, SafeSearch, TX power). Rename `[Unreleased]` in CHANGELOG.md. Ask the user, then push the tag `v0.3.0`.

## Ideas / known gaps
- DNS over TCP (large answers > 1232 bytes)
- "Allowed domains only": also drop traffic to IPs that no allowed DNS answer returned (blocks apps with built-in IPs). Risk: shared CDN IPs. About 3 KB flash, 2 KB RAM.
- User rule lists in PSRAM (frees internal RAM for the network). Then the 40 KB heap floor limits the lists less.
- Panel security: Digest auth instead of Basic, option "panel only from the access point", delay after failed logins. HTTPS for the panel is not planned: self-signed certificate warnings, about 40 KB RAM per connection. For this item, consider ESPAsyncWebServer (Digest auth, WebSocket), about +30–50 KB flash.
- Export and import of the settings (networks, access point, DNS)
- `p5.local` name through mDNS (about 5–10 KB flash)
- Notifications through Telegram or ntfy: internet lost, uplink changed, new device
- `/metrics` page for Prometheus or Home Assistant
- Other chips: classic ESP32 with PSRAM is easy. C3/C6 (no PSRAM, one core) need a list lookup in flash.
- Unit tests for `RuleList` on the PC (`pio test -e native`)
- `.vscode/extensions.json.optional` is a PlatformIO artifact. It can be removed from the repo.
