# Merchant Check: risk matrix

Assessed: 21.12.2026. Release in scope: 2026.12.21-1723. Score = Impact (1-5) × Probability (1-5).

## Context

- Users: ABB anti-fraud analysts. They decide whether to block a merchant and reply to card schemes.
- The worst failure is a false ✅ REAL on a phishing site: cards keep being charged, and the scheme letter is wrong.
- Shared state: history, watchlist and updates in a network folder used by the whole team.
- External sources: phishing lists, RDAP, crt.sh, urlscan, Cloudflare, GSB, OTX, URLhaus and ThreatFox. All of them can fail.
- Churn (last 3 months, commits): `Merchant Check.pyw` 52, Setup 52, `i18n*.py` 21/20, `merchant_check.py` 20, `build_setup.py` 15, `pdf_report.py` 13.

## Scored items

| # | Risk | Impact | Prob. | Score | Zone |
|---|------|:-:|:-:|:-:|---|
| R1 | Verdict wrong: phishing shown as ✅ REAL (sources failed, shared hosting, look-alike missed) | 5 | 3 | 15 | CRITICAL |
| R2 | Card number (PAN) saved in history, log, PDF or sent to an outside service | 5 | 3 | 15 | CRITICAL |
| R3 | Shared watchlist / history lost or overwritten by two analysts at once | 4 | 3 | 12 | HIGH |
| R4 | Update installs a broken or replaced Setup on every PC | 5 | 2 | 10 | HIGH |
| R5 | GUI crash or freeze (5,400-line pyw, highest churn), incl. live language and theme switch | 3 | 4 | 12 | HIGH |
| R6 | Request to a private IP / file share from a pasted URL (SSRF) | 4 | 2 | 8 | MEDIUM |
| R7 | Scheme letter claims checks that did not run | 4 | 2 | 8 | MEDIUM |
| R8 | Bulk check loses rows, stops at a limit or drops names | 3 | 2 | 6 | MEDIUM |
| R9 | Translation wrong or missing (EN / RU), text cut | 2 | 4 | 8 | MEDIUM |
| R10 | PDF / CSV export wrong (currency, formula injection) | 3 | 2 | 6 | MEDIUM |
| R11 | Slow check (> 60 s) on huge or hostile pages | 2 | 2 | 4 | LOW |
| R12 | Cosmetic: borders, alignment, light mode | 1 | 3 | 3 | LOW |

## Heatmap

```
                Rare(1)  Unlikely(2)      Possible(3)   Likely(4)  Frequent(5)
Catastrophic(5)          R4               R1 R2
Major(4)                 R6 R7            R3
Moderate(3)              R8 R10                         R5
Minor(2)                 R11                            R9
Negligible(1)                             R12
```

## Failure mode analysis (score ≥ 10)

**R1: wrong verdict (15)**
- FM1: phishing lists did not load → no hit → REAL.
  - Trigger: GitHub outage, proxy.
  - Blast radius: every check that day.
  - Detection: `failed` line, ❔ verdict.
  - Mitigation: `incomplete()` gives ❔; `feed_status()`.
  - Gap: no automated test against a real proxy failure (only simulated).
- FM2: phishing on `pages.dev` / `github.io` gets the old-domain -20.
  - Trigger: age is read from the platform.
  - Blast radius: all free-hosting phishing.
  - Detection: tests.
  - Mitigation: PSL `on_shared_host()`, `age_na`.
  - Gap: PSL file ages; no refresh policy.
- FM3: look-alike brand not matched.
  - Trigger: new brand / TLD.
  - Blast radius: one bank's customers.
  - Detection: analyst.
  - Mitigation: `brand()` tests.
  - Gap: brand list maintained by hand.

**R2: card data (15)**
- FM1: a new separator form slips past `PAN_RE`.
  - Trigger: pasted from an e-mail.
  - Blast radius: PCI incident.
  - Detection: none at run time.
  - Mitigation: `netsafe.mask_pans` used in input, history, log, bulk.
  - Gap: no property-based test over many formats.
- FM2: a new code path writes raw input.
  - Trigger: a future feature.
  - Blast radius: same.
  - Detection: review.
  - Mitigation: one shared helper.
  - Gap: no test that scans the written files for PANs.

**R3: shared folder (12)**
- FM1: lost update.
  - Trigger: two analysts add at once.
  - Blast radius: whole team.
  - Detection: entries missing.
  - Mitigation: `file_lock`, `_change()`, 80-thread test.
  - Gap: not tested on a real SMB share (locks over network).
- FM2: stale lock blocks everyone.
  - Trigger: PC crash while holding the lock.
  - Blast radius: whole team.
  - Detection: `WatchError` message.
  - Mitigation: 120 s stale-lock rule.
  - Gap: no test of the stale path.

**R4: updates (10)**
- FM1: half-copied Setup.
  - Trigger: network drop.
  - Blast radius: one PC.
  - Detection: SHA-256 check.
  - Mitigation: `setup.sha256`.
  - Gap: no test of `run_update` with a bad hash.
- FM2: replaced Setup together with its hash.
  - Trigger: someone with write access.
  - Blast radius: every PC.
  - Detection: none.
  - Mitigation: folder rights.
  - Gap: no code signing (accepted risk).

**R5: GUI (12)**
- FM1: exception during the language switch on a page not tested.
  - Trigger: History / Bulk open.
  - Blast radius: one analyst.
  - Detection: `report_callback_exception`, app.log.
  - Mitigation: off-screen click test on Settings.
  - Gap: other pages not covered.
- FM2: a source text stored in English after `cget` → wrong text when switching back.
  - Trigger: code that reads and sets a text again.
  - Blast radius: cosmetic.
  - Detection: exploratory testing.
  - Mitigation: `_keep_src`.
  - Gap: exploratory session needed.

## Coverage alignment

| Item | Zone | Required | Current | Gap | Priority | Owner | Target |
|---|---|---|---|---|---|---|---|
| R1 | CRITICAL | unit + offline integration + exploratory | `test_offline`, `test_pages` (27 cases) | proxy failure, PSL age | P0 | Ramil | this release |
| R2 | CRITICAL | unit over many formats + file scan | `test_store` PAN cases | many-format test, file scan | P0 | Ramil | this release |
| R3 | HIGH | concurrency + stale lock | 80 / 600 thread tests | stale lock, SMB | P1 | Ramil | this release (stale) / next (SMB) |
| R4 | HIGH | bad-hash test | none | `run_update` bad hash | P1 | Ramil | this release |
| R5 | HIGH | GUI smoke on every page | Settings language click | all pages | P1 | Ramil | this release |
| R6-R10 | MEDIUM | happy path + key errors | covered in suites | none blocking | P2 | Ramil | next |
| R11-R12 | LOW | manual on release | manual | none | P3 | none | none |

## Reassessment

- Re-score within 48 h after any wrong verdict reported by an analyst or scheme.
- Re-score when a new source / API is added, or when the Python version changes.
- Quarterly at minimum. Next review: 21.03.2027.
