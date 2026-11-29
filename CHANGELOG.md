# Changelog

This file lists the changes in each release of P5 Portal.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The version numbers follow [Semantic Versioning](https://semver.org/).

The release workflow copies the section of a version into the notes of its GitHub release. Add each change to **Unreleased** first. Before you push a version tag, rename **Unreleased** to that version.

## [Unreleased]

### Added
- Event log page (**Log** in the menu). It shows the last events of all modules, with filters for level, module and text.
  - The page adds new lines every 5 seconds. **Download** gives the log as a text file (`/api/log`).
  - After a crash or a software restart, the log starts with the last lines of the previous run.
- The status page shows the reason of the last restart. After a panic, a watchdog reset or a brownout, it links to the log.
- After a crash, the log shows the crash reason, the program address and the backtrace.
- `dev.py log` prints the log of the board. `dev.py log -f` follows the new lines. `dev.py log --decode` shows the source lines of the crash addresses.
- Preset blocklist. One switch on the DNS page turns on a merged list of about 115,000 domains (StevenBlack and HaGeZi Light).
  - The board downloads the list from the `lists` release and keeps it in PSRAM.
  - The board checks for a new version of the list each day.
- `CHANGELOG.md`. The release workflow uses it for the release notes.
- Login switch for the web panel. The default login and password are admin / admin. The login is off by default.
- Loop watchdog. If the main loop stops for 30 seconds, the board restarts. The log then shows "task watchdog".
- Firmware rollback. A new firmware must run for 60 seconds with the access point and DNS on. If the board restarts before that, it starts the previous firmware again. The status page then shows "rolled back" as the restart reason.
- Status page, System card: the largest free block and the lowest free RAM since boot.

### Changed
- Status tags show their text in upper case, centred on the coloured background.
- Settings, known networks: the saved networks come first. **Scan for networks** is the main action, and **Add** opens a password field for that network only. Manual add is in a closed section.
- Passwords: the panel shows "Password: saved" and a **Change password** section. An empty field no longer means "keep the password".
- All pages follow one set of UI rules: one page width, one primary button per card, pager below the list, rare actions in closed sections.
- Charts: constant scales with good / weak / bad bands, the current value with its unit and a status word, a grid with time labels, a value on hover or tap. CPU shows the busier core. DNS shows bars per minute.
- Switches: one style on all pages. The switch alone shows the state, with no on/off text next to it.
- The access point accepts 8 clients (before: 4). The status page shows the clients as "3/8".
- Uplink lost: the board tries again after 30, 60, 120 and then every 300 seconds. Fewer scans keep the access point channel stable for clients.
- Network scans use 120 ms for each channel, so clients see shorter pauses.
- The preset blocklist never blocks github.com or githubusercontent.com, so firmware and list updates always work. The list build stops when the domain count changes by more than 50 %.
- The panel is in English only. The panel has no language switch now. This makes the firmware 15 KB smaller.
- During a daily update of the preset blocklist, the old list continues to block. If the download fails, the board tries again after 1 hour.
- The DNS page shows the download progress of the preset blocklist without a manual reload.
- The update check shows "older than this build" when the running firmware is newer than the latest release.
- A password reset (BOOT button for 5 s) also turns the panel login off and sets admin / admin.
- README: new text that describes the current features.
- The board loads the preset blocklist in parts. DNS answers continue during the load.
- The "blocked" tile on the DNS page shows the share of blocked queries and updates live.
- A pre-release build (for example `v0.3.0-rc1`) now offers the final release as an update.
- The development script is `scripts/dev.py` now. It replaces `scripts/dev.ps1` and operates on Windows and macOS. It has the same commands: `all`, `build`, `ota`, `check` and `usb`.

### Fixed
- After **Scan for networks**, the page stayed at "Scanning…" and did not show the networks.
- A preset list download deleted the result of an online firmware update. The "installed, restart" message and the automatic restart did not occur, and the old firmware continued to operate.
- When you added a saved network again, the board cleared its static IP settings. Now the board keeps them and changes only the password.
- Sometimes there was not sufficient PSRAM for the old and the new data of a preset list. Then the board downloaded the list again each hour. Now the board frees the old data first.
- A rule list was sometimes loaded only partly when free RAM was low for a short time (for example during an HTTPS download). Until a restart, the board did not save changes to that list.
- When you add or delete a rule and the board cannot save the list, the message now tells you that the change is not saved.
- When you deleted a network while the board changed to a different network, the board could connect to the wrong network.

### Security
- The panel accepts only requests to an IP address. A request with a different host name gets "403 Forbidden". This stops DNS rebinding attacks.
- The panel pages and API answers tell the browser not to show them in a frame of a different site.
- After 5 wrong passwords from one address, the panel refuses the login from that address for 30 s.
- The online update installs the release that the check found. Before, it installed the release that was the latest at the time of the download.
- After a firmware upload or an online update, the board checks that the file is P5 Portal firmware. If it is not, the board keeps the current firmware and shows an error.
  - The check looks for a marker that is in this version and all later versions. Thus you cannot install an older version from the panel. To install an older version, use USB.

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

[Unreleased]: https://github.com/san40pan40/p5-portal/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/san40pan40/p5-portal/releases/tag/v0.2.0
