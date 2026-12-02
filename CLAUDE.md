# P5 Portal — notes for Claude

ESP32-S3 Wi-Fi AP + NAT + DNS ad filter + web panel. Board: Waveshare ESP32-S3-Zero (4 MB flash, 2 MB PSRAM, WS2812 on GPIO21).
Public repo: github.com/san40pan40/p5-portal (MIT). Plan / roadmap: `TODO.md` — read it only when picking the next task.

## Rules
- Reply to the user in **Ukrainian**; code, comments, docs, commits in **English**.
- UI is **English only** (Ukrainian was dropped to save flash; no downloadable languages). Never hard-code text in pages — add it to `src/i18n_strings.h` and use `T(ID)`.
- Never commit or read `dump/`, `tools/`, `.pio/` (third-party firmware dumps, backups, build output). Exception: `dev.py size` (and an agent that writes or runs it) may read `.pio/build/*/firmware.elf` through the toolchain `nm`.
- Commit identity is repo-local (already set). **Claude pushes** after each commit (`GIT_TERMINAL_PROMPT=0 git push`). Tags / GitHub releases / running workflows publish things — ask first.
- Local scripts: **Python, run with `uv run scripts/<x>.py`** (PEP 723 header, stdlib), must work on Windows and macOS (the user will continue on a Mac). No new PowerShell/bash scripts.
- GitHub CLI: `gh` (Windows: `C:\Program Files\GitHub CLI\gh.exe`), logged in as the repo owner.
- Keep changes small and in the existing style; no new libraries without asking.
- Docs and code comments: **ASD-STE100 Simplified Technical English** (short sentences: ≤ 20 words for instructions, ≤ 25 for descriptions; active voice; imperative for instructions; one topic per sentence; one meaning per word; no idioms).
  - README and release notes: load the `/asd-ste100` skill.
  - TODO, CLAUDE.md, CHANGELOG and other docs: do not load the skill (saves tokens). Run the linter and fix what it reports: `python ~/.claude/skills/asd-ste100/scripts/ste-lint.py <file>`.
  - Code comments: follow the rules above; no skill, no linter.
- **CHANGELOG.md** (Keep a Changelog): add every user-visible change to `## [Unreleased]` in the same commit. Before a version tag, rename Unreleased to `## [X.Y.Z] - date`. The release workflow uses that section as the release notes (Markdown, one item per line — never one long line).
- When the user states a lasting rule or preference ("from now on", "always", tooling, language, workflow), record it here in Rules right away.

## Decisions (keep unless the user changes them)
- Partition table `partitions_p5.csv`: 2 × 1.5 MB app, 960 KB LittleFS, no coredump. Changing it needs a USB flash and wipes LittleFS (export rules first).
- Updates: HTTPS from GitHub releases (`/releases/latest` redirect), built-in Mozilla CA bundle. Releases are built by `.github/workflows/release.yml` on `v*` tags.
- Preset blocklist: one merged list `p5.bin` (48-bit hashes) built by `scripts/build_lists.py` via the manual `blocklists` workflow, published to the `lists` pre-release (never "latest"); rebuilt only when an upstream list changed. Board keeps it in PSRAM.
- No ArduinoJson: own minimal JSON reader. Own small UI component system in `src/web/style.css` (spacing scale, tags, switches, button roles) — reuse it, keep pages consistent.

## UI rules (all pages, components in `src/web/style.css`)
1. A switch (`toggleRow`) shows its own state. Never repeat the state as a tag or text next to it. Tags show read-only state only.
2. One primary (blue) button per card at most. Other actions are `.g` (secondary) or `.gh` (ghost, for actions on each row).
3. Red `.r` is only for destructive actions. Put it last and apart from the primary button, or inside `<details>`.
4. Rare or advanced actions go into `<details>`: export/import, restore defaults, recovery, static IP, manual add, file upload.
5. Label above the field, hint below it (`.hint`). A textarea or input always has a label, not only a placeholder.
6. One way to save per form. A switch saves on change. A form has one Save button. The button text names the result ("Save and restart").
7. Card header is one `h3`. Do not repeat it as a bold title under it. A count goes in the header: "Blocklist (34)".
8. State words are tags in fixed colours: ok = green, warn = amber, bad = red, neutral = grey. CSS shows them in uppercase. Write the strings in lowercase.
9. Numbers always with a unit and in one format ("217 of 327 KB", "-71 dBm", "7 ms"). Number columns align right.
10. An empty state tells the next action ("No saved networks. Scan to add one.").
11. Sentence case for labels, buttons and hints. One word for one thing (always "blocklist", never also "list" or "rules").
12. A hint is one sentence of 25 words or fewer. Longer help goes into a "How it works" `<details>`.
13. A table row has at most one ghost action, at the right. An icon-only button has `aria-label` and `title`.
14. Mobile: tap targets ≥ 40 px (`--h`), no sideways scroll, a filter row wraps as input first, controls below.
15. Same page structure everywhere: tiles, charts, cards. One `main` width on all pages. A pager goes below its list, with Prev and Next.
16. Passwords: never "leave empty to keep". Show "Password: saved" and a "Change password" `<details>` with a required field.

## Workflow (the main session is the curator — the user should not need to manage models)
When the user says "далі", "next", "зроби пункт N" or describes a feature:
1. Pick the task (next unchecked item in `TODO.md` if not named). Do not read the code yourself beyond what is needed to split it.
2. Non-trivial (several modules, new storage format, networking, tight flash/RAM) → **p5-architect** (Opus) for a plan. Trivial → skip.
3. Each step → **p5-coder** (Sonnet): pass the step text + the relevant plan lines; it builds, flashes and checks.
   Independent steps may run in parallel only if they touch different files.
4. Feature finished → **p5-reviewer** once; send real findings back to p5-coder.
5. Commit (English message), update `TODO.md` (tick the item), push, tell the user in Ukrainian in ≤ 8 lines what changed.
Small questions, one-line fixes, explanations → answer directly, no agents.
Escalate to the user only for real decisions (UX choice, breaking settings format, flash space running out).
When a feature is done, suggest `/clear` before the next one (fresh context is cheaper).

## Build / flash / test (use the script — it prints only what matters)
```
uv run scripts/dev.py            # build + OTA + smoke test (default)
uv run scripts/dev.py build      # compile only (errors + RAM/Flash summary)
uv run scripts/dev.py ota        # send the last build to the board, wait for the reboot
uv run scripts/dev.py check      # smoke test only: pages 200, API JSON, gzip css, DNS blocks doubleclick.net
uv run scripts/dev.py usb        # first flash / recovery over USB (--port COMx, --dry-run)
uv run scripts/dev.py size       # 30 largest symbols of firmware.elf + section totals
```
Without uv, `python scripts/dev.py ...` works the same (stdlib only).
Python tests for the scripts: `python -m unittest discover -s tests`. C++ tests: `pio test -e native` (needs gcc or clang on the PC).
Board on the home LAN: `192.168.50.62` (override `--ip`); panel password via `--pass` or env `P5_PASS` (none now).
pio: found at `~/.platformio/penv/Scripts/pio.exe` (Windows), `~/.platformio/penv/bin/pio` (macOS/Linux) or on PATH. Flash use ≈ 90% of the 1.5 MB app partition — watch it.

## Code map (`src/`, ~4.5k lines; read only the files a task needs)
| File | What |
|---|---|
| `main.cpp` | `setup()`/`loop()` only; globals `server`, `dns` (declared in `app.h`) |
| `app_config.*` | `Config::settings` (NVS ns "portal"), nets blob, defaults, `save`, static-IP check, preset-list flag |
| `app_network.*` | `Net::` AP/STA, NAPT, Wi-Fi events, known networks, scan, roaming (`pickAndConnect`), internet check task |
| `app_board.*` | `Board::` LED (`setActivity`, only `Board::loop` writes it), BOOT 5 s → reset passwords |
| `dns_filter.*` | DNS in its own FreeRTOS task (lwIP sockets, `select`), rule/preset/canary/local-zone match, upstream pool + fallback resolver, answer cache in PSRAM, `Ring<DnsLogEntry,60>`, stats |
| `dns_wire.h` | Pure DNS wire helpers: name parse, RR walk, TTL rewrite, EDNS/SOA, canary and local-zone names — has Unity tests in `test/` |
| `dns_lock.h/.cpp` | One mutex between the DNS task (reader) and `loopTask` (writer) for rule/preset changes |
| `json_min.h`, `list_hash.h` | Pure JSON reader and the 48-bit hash + search for the preset list — have Unity tests in `test/` |
| `rule_core.*` | `RuleCore`: pure rule-list logic (set, wildcards, match, normalize, `splitLines`) — has Unity tests in `test/` |
| `rule_list.*` | `RuleList : RuleCore` — adds LittleFS save (`fsReplace`/`fsFree`), import/export, the web `page()` |
| `preset_lists.*` | preset list `p5`: state machine, `index.json` reader, 48-bit hash table in PSRAM, `match()` |
| `net_fetch.*` | `NetFetch::` HTTPS job task: release check, firmware install, GET to a file |
| `metrics.*` | 10 s samples × 360, CPU load, top 10 tables, `writeHist` |
| `anti_bypass.*` | Wi-Fi RX hook on AP: drop :53/:853 to foreign IPs, optional DoH-IP :443 |
| `log.*` | Event log ring in PSRAM, RTC crash tail, panic PC/backtrace, reset reason |
| `i18n*` | UI text (English only): `X(ID, "text")` in `i18n_strings.h`, `T(ID)` |
| `web/web.*` | HTML helpers (`beginPage`/`card`/`tile`/`row`/`postBtn`/`ruleTable`/`redirect`), `Web::Upload`, auth (`route`/`guarded`) |
| `web/page_*.cpp` | `/` status, `/dns` filter, `/bypass` guard, `/config` settings + OTA + update check, `/log` event log |
| `web/style.css`, `web/app.js` | UI components and live updates; gzipped into `assets_gz.h` at build |
| `scripts/` | `dev.py` (build/ota/check/usb/size/log), `dns_probe.py` (board DNS tests: burst/spray/blackhole/ttl), `build_lists.py`, `release_notes.py`, `version.py`, `embed_assets.py` |

Adding a page: `page_x.cpp` with `registerXPage()` → declare in `web.h`, call in `Web::begin`, menu entry in `pageStart` (web.cpp).
