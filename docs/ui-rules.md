# UI rules

These rules apply to all pages. The components are in `src/web/style.css`. Reuse them.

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
