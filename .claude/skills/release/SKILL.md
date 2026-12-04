---
name: release
description: Make a P5 Portal release (vX.Y.Z) — CHANGELOG section, README check, release notes check, tag push, workflow check. Use when the user asks to release, tag or publish a version.
---

# Release P5 Portal vX.Y.Z

A tag push publishes a GitHub release and the boards see it as an update. Ask the user before step 5.

1. Make sure the tree is clean and pushed: `git status --short`, `git log @{upstream}..`.
2. Run `python3 scripts/dev.py test` and `python3 scripts/dev.py` (build + OTA + check). Stop on a failure.
3. CHANGELOG.md: rename `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD`. Add a new empty `## [Unreleased]` above it.
   Keep one item per line (the release notes use them as they are).
4. README: update only what the release changed (features, screenshots text, flash numbers).
   Load the `/asd-ste100` skill for README. If the skill is not available, apply the STE rules from CLAUDE.md by hand.
   Check the notes: `python3 scripts/release_notes.py vX.Y.Z` must print the section and exit 0.
5. Commit "Release vX.Y.Z", push. After the user says yes: `git tag vX.Y.Z && GIT_TERMINAL_PROMPT=0 git push origin vX.Y.Z`.
   A tag with "-" (`v0.5.0-rc1`) makes a pre-release.
6. Watch the workflow: `gh run list -w release -L 1`, then `gh run view <id>` once it ends. Report the release URL.
7. TODO.md: tick the release item. Commit and push.
