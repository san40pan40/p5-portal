# Changelog

This file lists the changes in each release of P5 Portal.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The version numbers follow [Semantic Versioning](https://semver.org/).

The release workflow copies the section of a version into the notes of its GitHub release. Add each change to **Unreleased** first. Before you push a version tag, rename **Unreleased** to that version.

## [Unreleased]

### Added
- The board keeps the event log in flash (64 KB). It stays after a restart or a power loss.
- The event log shows the UTC date and time after the board gets the time by NTP.
- Config page: "Store in the log" sets the log level (errors, warnings or info).
- Log page: the level filter shows exactly one level.
- Devices page: "Remember" keeps a new device without internet. "Allow" keeps it with internet.
- Devices page: the DHCP host name of each device, a "random" tag for private MAC addresses, the online state and the last seen time. The DNS log also shows the host name.
- Status page: chip temperature in the system card. It updates every 10 s.
- DNS page: pause the filter for 10 minutes or 1 hour, with a Resume button. A restart ends the pause. Device modes and the Guard stay on.
- DNS log: an "Allow" button for names that a preset list blocks. The allowed names have their own list with import and export. Your own blocklist still wins.
- SafeSearch switch on the DNS page for Google, YouTube and Bing.
- Page "Devices": connected clients, and remembered devices with a name and an access mode. A new device has no internet until you allow it. You can also kick a client. The Status page shows only the client count and a link.
- The board applies the device modes. "No internet" drops all traffic of the device except the panel, ARP and DHCP, and this works with the Guard off. It follows the MAC address, so a static IP does not help.
- Mode "allowed domains only": the device resolves only the names of an allowlist (editable on the Devices page, with import and export). DoT and DoH servers are always blocked for it.
- The DNS log and the top clients table show device names. A new device has an "Allow" link to the Devices page.
- After this update, each device on the access point has no internet until you allow it on the Devices page.
- Settings, System card: a switch for the status LED. When it is off, the LED works for 30 s after the start and then goes dark.

### Changed
- UI: the header shows "offline" when the board does not answer. The Status tiles are links. The router card shows the live signal. Charts show the change as +3 or −38. A blocklist search shows "Found N of M".
- Static IP on the network in use: the form shows the address, mask and gateway from DHCP. Tick "Static IP" and save to keep them.
- UI terms: "Static IP", "Access point", "Subnet mask", "Disconnect" (was "Kick"), "Maximum" (Tx power), "Software restart", "Board IP", "CPU load (busiest core)" and "Upstream response time".

### Fixed
- The allowed domains form says "Add to allowlist". Saving the access point asks for confirmation first.
- A manual scan while the board joins a network no longer shows a failed join ("left (8)") on the Status page.
- Tx power Auto: with no client connected, the board uses full power, so a new device at the edge of the range can join.
- A replace import or a list reload no longer shows the DNS filter an empty or partial list. The board builds the new list apart and swaps it in at once. If memory is short for both lists, the new rules replace the old list while the file loads.
- Rule import: a large hosts or AdBlock file is no longer refused. The list takes the first 5000 rules, as before.
- An upload (firmware or rule list) stops after 60 s or when the file is too large. A slow client can no longer hold the web server.
- The panel rejects a device access mode above 255, a device name over 96 bytes and a rule text over 16 KB.
- The Status page and the log now show a failed join to the router, for example a wrong password. The text is "wrong password?", "not found", or the reason. The Settings list marks the network to fix.
- The failed-join text on the Status page ends when you fix or delete the network. The log shows a new failure again.
- Replace import: when memory is short, the board no longer loses the rules around the switch point.
- After a firmware downgrade, the panel refuses to change the saved networks. It no longer says "Saved" and then loses the change.

## [0.4.0] - 2026-12-02

### Added
- Setting "Transmit power" on the access point card: Normal, Auto (default) or Low (15 dBm). Auto lowers the power in steps while all clients and the uplink have a strong signal. The change applies without a restart.
- The board answers local names itself and does not forward them to the upstream:
  - Private reverse zones (RFC 6303) and `home.arpa` get "does not exist" (NXDOMAIN).
  - `localhost` and names under it get 127.0.0.1 and ::1.
  - `_dns.resolver.arpa` gets an empty answer.
- When the upstream DNS does not answer in 0.9 seconds, the board asks a second server (9.9.9.9, or 1.1.1.1 for a Quad9 upstream). After 3 misses in a row, the board asks the second server first for 60 seconds. Misses less than 1 second apart count as one miss. A private (LAN) upstream has no second server.
- The board keeps DNS answers in a cache of 128 entries and answers a repeated query at once. The cache keeps an answer for its TTL. When both servers fail, the board returns an expired answer from the cache. The DNS page shows the cache size and the hit rate.
- The DNS filter blocks iCloud Private Relay (`mask.icloud.com`, `mask-h2.icloud.com`). The device then uses the board for DNS.

### Changed
- DNS runs in its own task. A slow page, an export or a list reload no longer delays DNS answers.
- The Firefox canary (`use-application-dns.net`) applies when the DNS filter is on. Before, it applied only with the Guard.
- When no upstream answers in 2.5 seconds, the client gets SERVFAIL. Before, the client got no answer.
- Negative answers from the board contain an SOA record, so clients keep them in the cache for 60 seconds.
- Answers from the board repeat the EDNS0 record of the query. An ANY query for a blocked or local name gets a short answer (RFC 8482).

### Fixed
- The board no longer counts a late answer as spoofed when it arrives just after the other server already answered the same query.
- DNS no longer silently drops a query under heavy load. A query evicted from a full queue, or one that finds no free slot at all, now gets SERVFAIL instead of no answer.

### Security
- DNS queries to the upstream go out from 4 random source ports. Each port changes every 60 seconds.
- The board accepts an upstream answer only if the socket, server, port, ID and question match the query. It drops all other answers.
- Each client can make 50 DNS queries per second (bursts of 100) and can have 16 open upstream queries. The board drops queries from outside its own subnets.

## [0.3.0] - 2026-11-29

### Important
- The panel cannot install firmware older than 0.3.0. To install an older version, use USB.
- After an update, the new firmware must run for 60 seconds. During this time, the panel refuses a new update.
- If the new firmware restarts in these 60 seconds, the board starts the previous firmware again.
- Open the panel with its IP address. A request with a host name gets "403 Forbidden".
- The panel login is off by default. Turn it on in **Settings** and change the default login admin / admin.

### Added
- Preset blocklist. One switch on the DNS page turns on a merged list of about 115,000 domains (StevenBlack and HaGeZi Light).
  - The board downloads the list from the `lists` release and keeps it in PSRAM.
  - The board checks for a new version of the list each day. During the update, the old list continues to block.
  - The DNS page shows the download progress and the share of blocked queries.
  - The list never blocks github.com or githubusercontent.com, so updates always work.
- Login switch for the web panel. The default login and password are admin / admin.
- Event log page (**Log** in the menu). It shows the last events of all modules, with filters for level, module and text.
  - **Download** gives the log as a text file.
  - After a crash, the log shows the last lines of the previous run, the crash reason and the backtrace.
- The status page shows the reason of the last restart. After a crash, it links to the log.
- The status page shows the largest free block and the lowest free RAM since boot.
- Loop watchdog. If the main loop stops for 30 seconds, the board restarts.
- Firmware rollback. If a new firmware fails in its first 60 seconds, the board starts the previous firmware again.
- `dev.py log` prints the log of the board. `dev.py size` shows the largest parts of the firmware.

### Changed
- Charts have constant scales with good, weak and bad bands. They show the current value, a time grid and a value on hover.
- Settings, known networks: **Scan for networks** is the main action. **Add** asks for the password of that network only.
- Passwords: the panel shows "Password: saved" and a **Change password** section. An empty field no longer keeps the password.
- All pages use the same layout rules and one switch style.
- The access point accepts 8 clients (before: 4).
- Uplink lost: the board tries again after 30, 60, 120 and then every 300 seconds.
- Network scans are shorter, so clients see shorter pauses.
- A password reset with the BOOT button also turns off the panel login and sets admin / admin.
- The panel is in English only. This makes the firmware 15 KB smaller.
- The update check shows "older than this build" when the running firmware is newer than the latest release.
- A pre-release build (for example `v0.3.0-rc1`) offers the final release as an update.
- The development script is `scripts/dev.py`. It operates on Windows and macOS.

### Fixed
- After **Scan for networks**, the page stayed at "Scanning…" and did not show the networks.
- When you added a saved network again, the board cleared its static IP settings.
- When you removed a network during a network change, the board could connect to the wrong network.
- When free RAM was low, the board sometimes loaded a rule list only partly. Then it did not save changes to that list.
- When the board cannot save a rule list, the message now tells you that the change is not saved.

### Security
- The panel accepts only requests to an IP address. This stops DNS rebinding attacks.
- Other sites cannot show the panel in a frame.
- After 5 wrong passwords from one address, the panel refuses the login from that address for 30 seconds.
- The online update installs the release that the check found, not a later one.
- The board checks that an uploaded or downloaded file is P5 Portal firmware. If it is not, the board keeps the current firmware.

## [0.2.0] - 2026-11-27

### Important
- This version changes the partition table: 2 × 1.5 MB for firmware, 960 KB for files.
- A board with older firmware needs one installation over USB. OTA cannot change the partition table.
- The USB installation removes the rule lists. The settings stay.

### Added
- Several uplink networks (up to 5). Each network has its own password and its own static-IP settings.
- Roaming: the board connects to the strongest known network. On a weak signal it moves to a stronger known network.
- Scan for nearby networks on the settings page. Add a network with one click.
- Update check and installation of the latest GitHub release over HTTPS.
- Firmware version on the settings and status pages.
- Export and import of rule lists (plain, hosts and AdBlock format).
- Graphs for the last hour: CPU load, free memory, clients, signal, DNS queries.
- Top 10 blocked domains and top 10 clients on the DNS page.

### Changed
- New settings page. Each card has its own **Save** button. Only a change of the access point restarts the board.
- One layout system for all pages: equal spacing, equal control height, switches instead of on/off buttons.
- The status page updates live and does not reload.
- The board sends pages in parts and sends compressed CSS and JS. This uses less memory.

### Fixed
- The uptime counter no longer goes back to zero after 49.7 days.
- A very large rule list no longer causes a restart loop. The limit is 5000 rules.

## 0.1.0

First version (no tag): access point with NAT, DNS filter, Guard, web panel, OTA upload from the browser.

[Unreleased]: https://github.com/san40pan40/p5-portal/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/san40pan40/p5-portal/releases/tag/v0.4.0
[0.3.0]: https://github.com/san40pan40/p5-portal/releases/tag/v0.3.0
[0.2.0]: https://github.com/san40pan40/p5-portal/releases/tag/v0.2.0
