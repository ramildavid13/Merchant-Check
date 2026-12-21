# Exploratory sessions: 21.12.2026, release 2026.12.21-1723

How the sessions ran:
- Tester: Claude.
- The real app window was placed off-screen and driven by a script, because the analyst was using the PC at the time.
- Each run used its own empty data folder, so it did not touch the analyst's history.
- `ui.json` was restored afterwards.
- Harness: a session script in the scratchpad (not part of the repo).

## E1: live language switch

**Charter:** Explore the live AZ / EN / RU switch on every page (Check, Watchlist, Bulk, History, Settings), using a text snapshot of all widgets before and after, to discover crashes, untranslated text and texts that do not come back to Azerbaijani.

| Time | Tag | Observation |
|---|---|---|
| 2.5 s | NOTE | 146 texts on the start page. After opening every page: 273. |
| 8.1–12.3 s | NOTE | EN on each of the 5 pages: window stays, page stays. 0 texts with Azerbaijani letters left. |
| 13.5–17.6 s | NOTE | RU on each of the 5 pages: same result, 0 left. |
| 18.6 s | NOTE | Back to AZ: 1 text differs from the start. It is the clock (17:44:29 → 17:44:40), which is expected. |
| 29.4 s | NOTE | No callback exception came from the language switch. |
| earlier session (screenshots) | QUESTION | RU: "Phishing 0", "Real 0" and "risk score" stay in English. These words were never in the tables (not new). |
| earlier session (screenshots) | QUESTION | The shortcut line next to the buttons ("Esc təmizlə · F5 yenidən · F1 bü…") is cut in every language (not new). |

**Debrief: covered.** No bugs. The two questions are cosmetic and were already there before.

## E2: bulk check and history

**Charter:** Explore the bulk check with 110 lines (105 domains, a phishing-like site, a site whose history save fails, a name, a separator line, a card number), switching the language while it runs, to discover lost rows, limits, card data and save errors.

| Time | Tag | Observation |
|---|---|---|
| 19.0 s | NOTE | 108 merchants found. The card number is removed from the box at once. The separator and card lines are reported as skipped. |
| 20.5 s | NOTE | Switched to EN while the check was running: no error, the rows kept updating. |
| 26.8 s | NOTE | 108 / 108 done. No 100 limit. The info line is in English. |
| 26.8 s | NOTE | `fail-save.com`: the verdict is kept in the row although saving to history failed. |
| 27.3 s | NOTE | History has 107 `[toplu]` records. The failed one is missing, as expected. |
| 27.3 s | IDEA → fixed | Nothing in the row shows that the save failed: the analyst cannot see it (only app.log). Now the row says "tarixçəyə yazılmadı". |
| 29.4 s | NOTE | `AttributeError` in `bulk_values` for the name "Lola Speak". **Not a product bug:** the session's fake analysis returned a check without a domain. The real `analyze()` returns `None` in that case (merchant_check.py:4178-4189). |

**Debrief: covered.** No product bugs. One UX gap, now fixed.

## Not explored (deferred)

- A real network share (SMB): locks over the network and a share going offline during a write. This needs the bank network.
- Mouse and keyboard on the real screen (focus, tooltips, right-click menus). The analyst was using the PC.

## Summary

- 2 sessions run, 0 product bugs.
- 1 UX gap found and fixed (bulk row now shows a failed history save).
- 2 cosmetic questions, both from before this release.
- 2 areas deferred.
