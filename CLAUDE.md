# P5 Portal — notes for Claude

ESP32-S3 Wi-Fi AP + NAT + DNS ad filter + web panel. Board: Waveshare ESP32-S3-Zero (4 MB flash, 2 MB PSRAM, WS2812 on GPIO21).
Public repo: github.com/san40pan40/p5-portal (MIT). Plan / roadmap: `TODO.md` — `dev.py next` prints the part you need.

## Rules
- Reply to the user in **Ukrainian**. Code, comments, docs, commits in **English**.
- UI is **English only**. We removed Ukrainian to save flash. There are no downloadable languages. Never hard-code text in pages — add it to `src/i18n_strings.h` and use `T(ID)`.
- Never commit or read `dump/`, `tools/`, `.pio/` (third-party firmware dumps, backups, build output). Exception: `dev.py size` (and an agent that writes or runs it) may read `.pio/build/*/firmware.elf` through the toolchain `nm`. `dev.py build` keeps its last flash size in `.pio/flash_last.txt`.
- The PlatformIO IDE rewrites `.gitignore` with its template when `platformio.ini` changes. Before each commit, check `git diff .gitignore` and restore it. `.git/info/exclude` keeps a local copy of the protective lines.
- Commit identity is repo-local (already set). **Claude pushes** after each commit (`GIT_TERMINAL_PROMPT=0 git push`). Tags / GitHub releases / running workflows publish things — ask first.
- Local scripts: **Python, stdlib only**, PEP 723 header, must work on Windows and macOS. Run them with `python3 scripts/<x>.py` (this Mac has no uv). No new PowerShell/bash scripts.
- GitHub CLI: `gh`, logged in as the repo owner.
- pre-commit hooks (`.pre-commit-config.yaml`): standard file checks and gitleaks. Run `pre-commit install` once per clone. If a hook fixes a file, add the file again and commit again.
- Keep changes small and in the existing style. No new libraries without asking.
- Docs and code comments: **ASD-STE100 Simplified Technical English**.
  Sentence length: ≤ 20 words for instructions, ≤ 25 for descriptions.
  Use active voice and the imperative for instructions. One topic per sentence, one meaning per word, no idioms.
  - README and release notes: see the `/release` skill.
  - TODO, CLAUDE.md, CHANGELOG, agents, skills and other docs: do not load the skill. Run the linter and fix what it reports:
    `python3 ~/.claude/skills/asd-ste100/scripts/ste-lint.py <file>` (install: clone github.com/danyuchn/asd-ste100-skill into `~/.claude/skills/asd-ste100`).
  - Code comments: follow the rules above. No skill, no linter.
- **CHANGELOG.md** (Keep a Changelog): add every user-visible change to `## [Unreleased]` in the same commit. One item per line (the section becomes the release notes). Releases: use the `/release` skill.
- When the user states a lasting rule or preference ("from now on", "always", tooling, language, workflow), record it here in Rules right away.

## Decisions (keep unless the user changes them)
- Partition table `partitions_p5.csv`: 2 × 1.5 MB app, 960 KB LittleFS, no coredump. Changing it needs a USB flash and wipes LittleFS (export rules first).
- Updates: HTTPS from GitHub releases (`/releases/latest` redirect), built-in Mozilla CA bundle. `.github/workflows/release.yml` builds a release for each `v*` tag.
- Preset blocklist: one merged list `p5.bin` (48-bit hashes). `scripts/build_lists.py` builds it in the manual `blocklists` workflow.
  The workflow publishes it to the `lists` pre-release (never "latest"), and only when an upstream list changed. The board keeps it in PSRAM.
- No ArduinoJson: own minimal JSON reader. Own small UI component system in `src/web/style.css` (spacing scale, tags, switches, button roles) — reuse it, keep pages consistent.

## UI rules
Read `docs/ui-rules.md` before you change a page, `style.css` or `app.js`. Skip it for other work.

## Workflow (the main session is the curator — the user should not need to manage models)
When the user says "далі", "next", "зроби пункт N" or describes a feature:
1. Pick the task. If the user did not name one, run `python3 scripts/dev.py next`. Do not read all of `TODO.md`. Read only the code that you need to split the task.
2. Non-trivial (several modules, new storage format, networking, tight flash/RAM) → **p5-architect** (Opus) for a plan. Trivial → skip.
3. **p5-coder** (Sonnet): pass the step text + the relevant plan lines. It builds, flashes and checks.
   Give one coder run several steps when they touch the same files (each run starts cold and re-reads them).
   Use one run per step only when a step must be checked on the board before the next one starts.
   Independent steps may run in parallel only if they touch different files.
4. Feature finished → **p5-reviewer** (Opus) once. Send real findings back to p5-coder. Trivial fixes: do them yourself.
5. Commit (English message), update `TODO.md` (tick the item, replace long done text with one line), push, tell the user in Ukrainian in ≤ 8 lines what changed.
Small questions, one-line fixes, explanations → answer directly, no agents.
Escalate to the user only for real decisions (UX choice, breaking settings format, flash space running out).
When a feature is complete, suggest `/clear` before the next one (fresh context is cheaper).

## Build / flash / test (use the script — it prints only what matters)
```
python3 scripts/dev.py            # build + OTA + smoke test (default)
python3 scripts/dev.py build      # compile only (errors + RAM/Flash summary)
python3 scripts/dev.py ota        # send the last build to the board, wait for the reboot
python3 scripts/dev.py check      # smoke test only: pages 200, API JSON, gzip css, DNS blocks doubleclick.net
python3 scripts/dev.py usb        # first flash / recovery over USB (--port /dev/cu.usbmodem*, --dry-run)
python3 scripts/dev.py size       # 30 largest symbols of firmware.elf + section totals
python3 scripts/dev.py test       # Python + native C++ tests, summary and failures only
python3 scripts/dev.py next       # print only the next open TODO.md section
```
`build` also prints `FLASH DELTA` against the last build: use it, do not run `size` for each step.
Run tests with `dev.py test`, not with `unittest` or `pio test` directly (their output is long).
Board address: no default, it changes between networks. `dev.py` finds the board on the local /24 (last found address first), or use `--ip` / env `P5_IP`. Panel password via `--pass` or env `P5_PASS` (none now).
pio: `~/.platformio/penv/bin/pio` (not on PATH, `dev.py` finds it). Flash use ≈ 91% of the 1.5 MB app partition — ask the user above 92%.

## Code map (`src/`, ~4.5k lines)
Read only the files a task needs.

| File | What |
|---|---|
| `main.cpp` | `setup()`/`loop()` only. Globals `server`, `dns` (declared in `app.h`) |
| `app_config.*` | `Config::settings` (NVS ns "portal"), nets blob, defaults, `save`, static-IP check, preset-list flag |
| `app_network.*` | `Net::` AP/STA, NAPT, Wi-Fi events, known networks, scan, roaming (`pickAndConnect`), internet check task |
| `app_board.*` | `Board::` LED (`setActivity`, only `Board::loop` writes it), BOOT 5 s → reset passwords |
| `dns_filter.*` | DNS in its own FreeRTOS task (lwIP sockets, `select`), rule/preset/canary/local-zone match, upstream pool + fallback resolver, answer cache in PSRAM, `Ring<DnsLogEntry,60>`, stats |
| `dns_wire.h` | Pure DNS wire helpers: name parse, RR walk, TTL rewrite, EDNS/SOA, canary and local-zone names — has Unity tests in `test/` |
| `dns_lock.h` | One mutex between the DNS task (reader) and `loopTask` (writer) for rule/preset changes |
| `json_min.h`, `list_hash.h` | Pure JSON reader and the 48-bit hash + search for the preset list — have Unity tests in `test/` |
| `rule_core.*` | `RuleCore`: pure rule-list logic (set, wildcards, match, normalize, `splitLines`) — has Unity tests in `test/` |
| `rule_list.*` | `RuleList : RuleCore` — adds LittleFS save (`fsReplace`/`fsFree`), import/export, the web `page()` |
| `preset_lists.*` | preset list `p5`: state machine, `index.json` reader, 48-bit hash table in PSRAM, `match()` |
| `net_fetch.*` | `NetFetch::` HTTPS job task: release check, firmware install, GET to a file |
| `metrics.*` | 10 s samples × 360, CPU load, top 10 tables, `writeHist` |
| `anti_bypass.*` | Wi-Fi RX hook on AP: drop :53/:853 to foreign IPs, optional DoH-IP :443 |
| `log.*` | Event log ring in PSRAM, RTC crash tail, panic PC/backtrace, reset reason |
| `i18n.h`, `i18n_strings.h` | UI text (English only): `X(ID, "text")` in `i18n_strings.h`, `T(ID)` is a constant string. Grep the page's ID prefix and add near it. Do not read the whole file |
| `web/web.*` | HTML helpers (`beginPage`/`card`/`tile`/`row`/`postBtn`/`ruleTable`/`redirect`), `Web::Upload`, auth (`route`/`guarded`) |
| `web/page_*.cpp` | `/` status, `/dns` filter, `/bypass` guard, `/config` settings + OTA + update check, `/log` event log |
| `web/style.css`, `web/app.js` | UI components and live updates. Gzipped into `assets_gz.h` at build |
| `scripts/` | `dev.py` (build/ota/check/usb/size/log/test/next), `dns_probe.py` (board DNS tests: burst/spray/blackhole/ttl), `build_lists.py`, `release_notes.py`, `version.py`, `embed_assets.py` |

Adding a page: `page_x.cpp` with `registerXPage()` → declare in `web.h`, call in `Web::begin`, menu entry in `pageStart` (web.cpp).
