#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
# Prints the release notes (Markdown) for one version tag.
# The notes are the section "## [X.Y.Z]" of CHANGELOG.md plus the installation steps.
# The release workflow runs it. By hand: uv run scripts/release_notes.py v0.2.0
# Exit code 1: CHANGELOG.md has no section for this version.
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

INSTALL = """### How to install
- **Online:** in the panel, go to **Settings → System**. Push **Check for updates**, then **Install**.
- **File:** download `firmware.bin` below. In the panel, go to **Settings → System** and upload the file.
- **First installation, or a board with firmware older than 0.2.0:** install over USB once.
  OTA cannot change the partition table. Export your rule lists first, because the USB installation removes them.
- **Older version:** the panel installs only version 0.3.0 or newer. To go back to an older version, install over USB.
- After an update, wait 60 s before the next update. The board checks the new firmware during that time.
"""


def section(text, version):
    """Return the body of the section "## [version]" without its heading, or None."""
    m = re.search(r"^## \[%s\][^\n]*\n(.*?)(?=^## |^\[[^\]]+\]: |\Z)" % re.escape(version), text, re.M | re.S)
    return m.group(1).strip() if m else None


def notes(text, version):
    """Return the release notes (section + INSTALL) for version, None if the section is missing,
    or "" if the section has no text."""
    body = section(text, version)
    if body is None:
        return None
    return body + "\n\n" + INSTALL if body else ""


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: release_notes.py <tag>, for example v0.2.0")
    version = sys.argv[1].lstrip("v")
    with open(os.path.join(ROOT, "CHANGELOG.md"), encoding="utf-8") as f:
        body = notes(f.read(), version)
    if body == "":
        sys.exit("CHANGELOG.md section '## [%s]' is empty. Add its items before you push the tag." % version)
    if body is None:
        sys.exit("CHANGELOG.md has no section '## [%s]'. Add it before you push the tag." % version)
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")  # Windows consoles default to a legacy code page
    sys.stdout.write(body)


if __name__ == "__main__":
    main()
