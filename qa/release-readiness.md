# Release readiness: Merchant Check 2026.12.21-1747

| | |
|---|---|
| Candidate | commit `ab5bfad` on `main`, Setup version `2026.12.21-1747` (`setup.sha256` in the same commit) |
| Already on GitHub | `101079f` (2026.12.21-1649) |
| Not pushed yet | `fc8de9d` (live language switch), `ab5bfad` (QA work, nslookup fix) |
| What "release" means | `git push`: every PC that updates from GitHub then offers "Yenilə" (update) within an hour |
| Reviewed | 21.12.2026 17:47 by Claude (QA recommendation) |
| Approver | Ramil: **decision not given yet** |

## Evidence

| Check | Environment | Command / report | Time | Result | Gap |
|---|---|---|---|---|---|
| Automated suite (20 tests, incl. the 3 moved suites with 57 cases) | Windows 11, Python 3.12, no network | `python tests/run.py` | 17:47 | **20 passed, 0 failed**, 3 s; first attempt, no retries | Coverage not measured: `coverage` is not installed |
| Installer payload imports | extracted Setup in TEMP | import check script | 17:47 | all modules import, PSL works | Setup itself not run (it would create desktop icons) |
| GUI smoke: start, 5 pages, AZ→EN→RU→AZ, 110-line bulk check | real window off-screen, temporary data folder | exploratory session script | 17:48 | window stays open, 0 untranslated texts, 108 / 108 rows, failed save kept | One `AttributeError` came from the fake analysis in the script (see exploratory-sessions.md); not reachable in the product |
| Live checks with real network | this PC, PowerShell | `analyze("wikipedia.org")`, `analyze("kapitalbank.az")` | 16:4x, on `101079f` | ✅ REAL / ❔ NOT CHECKED as expected | Not repeated on `ab5bfad`: only host-name validation changed in the engine since then |
| Live language switch by real clicks | off-screen, Settings | click test | 17:3x, on `fc8de9d` | stays on Settings, no error | none |
| Open P0 / P1 bugs | n/a | qa/security-review.md, qa/exploratory-sessions.md | 17:45 | **0 open.** BUG-1 (low) fixed and guarded | none |
| Security review | static review + tests | qa/security-review.md | 17:45 | no high or critical findings | Semgrep / OSV not installed; 3 risks accepted (R-1 Edge JS, R-2 DNS rebinding, R-3 no code signing) |
| Third-party dependencies | import inventory | n/a | 17:45 | none (standard library only) | none |

Checks not run:
- Real SMB network share: deferred, because it needs the bank network.
- The app with real API keys (GSB, OTX, URLhaus, ThreatFox, Cloudflare): there are no keys on this PC.
- A manual check by an analyst on screen: the PC was in use.

## Risk of this release

- **Change scope: medium.**
  - New behaviour: live language switch; a host name starting with "-" is now refused.
  - New files: tests and documents.
  - There are no data migrations.
  - The history and watchlist formats are the same as in `101079f`.
- **Blast radius:** every PC that updates. The only data the change touches is the user's own `ui.json` (language).
- **Revert complexity: low.** See the rollback section.

## Rollback (decided before release)

- **Triggers (any one):**
  - the app does not start, or closes, after the update on 1 PC;
  - a verdict regression is reported (a known phishing site shows ✅);
  - the language switch shows an error on a page.
- **Procedure:**
  1. `git revert` the bad commit(s).
  2. Run `python tests/run.py` (must be green).
  3. Run `python build_setup.py`. It gives a **newer** version number, which matters because the updater only takes a higher version.
  4. Commit and push.
  5. Each PC is offered the fixed version within an hour.
- **Practised: no.** The updater path has been tested by its own tests (bad / missing / good checksum), but a real revert-and-update cycle has not been run.

## Post-release verification (after the push)

1. On this PC, confirm that "Yenilə" appears in Settings → Version within 1 hour.
2. Update one PC first, then open the app and do one check (e.g. `wikipedia.org` → ✅ REAL).
3. On that PC, switch AZ → EN → AZ: the window stays open.
4. Only then tell the other analysts to update.

## Recommendation

**GO (conditional).**

The candidate passes all automated checks and the off-screen GUI smoke test. It has no open P0 / P1 bugs and adds no new dependencies.

The conditions:
- update one PC first (post-release steps 1-3);
- test the network share on the bank network at the first chance.

The push needs Ramil's explicit yes. That is not given in this document.
