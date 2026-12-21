# Release test plan: Merchant Check 2026.12.21-1723

- Risk input: [risk-matrix.md](risk-matrix.md).
- Window: one working session (about 4 h).
- Testers:
  - Claude (automation, exploratory, security review)
  - Ramil (manual check on the real PC and the network share)

## Scope

| Change | Type | Risk items |
|---|---|---|
| ❔ NOT CHECKED verdict, source tracking, -20 only with answered sources | changed | R1, R7 |
| netsafe: safe opener, TLS, PAN masking | new | R2, R6 |
| Shared history per user, file lock, watchlist safety | changed | R3 |
| Setup SHA-256 check, update error reporting | new | R4 |
| Live language switch (no restart) | new | R5, R9 |
| Bulk check without a limit, line by line | changed | R8 |
| CSV formula guard, PDF currency | changed | R10 |
| Unchanged: theme switch, PDF layout, Cloudflare tab | none | smoke only |

## Scenarios and coverage

| Req. | Scenario (pass = …) | Category | Test | Status |
|---|---|---|---|---|
| R1 | Network down → ❔, no -20, letter not "LEGITIMATE" | error | `tests/test_offline.py` | automated |
| R1 | Healthy site → ✅ REAL still possible | happy | `tests/test_pages.py` | automated |
| R1 | HTTP 500 / challenge page → not ✅ | error | `tests/test_pages.py` | automated |
| R1 | `pages.dev`, `github.io` tenant gets no -20 | edge | `tests/test_offline.py` | automated |
| R1 | Look-alike brands (`arnazon`, `kapitalbank.az.secure-login.com`) | edge | `tests/test_qa_gaps.py` | new |
| R2 | PAN with spaces, dots, dashes, NBSP, unicode dashes masked everywhere | edge | `tests/test_store.py`, `tests/test_qa_gaps.py` | new (many-format) |
| R2 | Written history / log files contain no PAN | integration | `tests/test_qa_gaps.py` | new |
| R3 | 80 / 600 parallel writes, nothing lost | concurrency | `tests/test_store.py` | automated |
| R3 | Stale lock (> 120 s) is taken over | concurrency | `tests/test_qa_gaps.py` | new |
| R3 | Real SMB share | integration | manual (Ramil) | **deferred**: needs the bank network |
| R4 | Bad SHA-256 → update refused, Setup not run | error | `tests/test_qa_gaps.py` | new |
| R4 | Missing `setup.sha256` → refused | error | `tests/test_qa_gaps.py` | new |
| R5 | Language switch on every page, no exception, page kept | happy / error | exploratory session E1 | new |
| R5 | AZ → EN → AZ gives the same texts as before | edge | exploratory session E1 | new |
| R6 | `file:`, `127.0.0.1`, `10.x`, `localhost`, redirect to private IP refused | security | `tests/test_store.py` + security review | automated |
| R7 | Letter lists only sources that answered | happy | `tests/test_offline.py` | automated |
| R8 | 301 names kept, skipped lines counted | edge | `tests/test_qa_gaps.py` | new |
| R10 | `=cmd()` cell exported with apostrophe | security | `tests/test_qa_gaps.py` | new |
| R11 | 143 KB unclosed `<script` < 0.5 s | edge | `tests/test_pages.py` | automated |
| R12 | Light mode borders | cosmetic | manual on release | accepted (LOW) |

There are no unexplained GAP rows. The SMB share is deferred because it needs the bank network. R12 is accepted as LOW.

## Effort (4 h window)

| Activity | Estimate |
|---|---|
| Setup: move scratch tests into `tests/`, pytest config | 0.5 h |
| New gap tests (`test_qa_gaps.py`, about 12 cases) | 1.0 h |
| Exploratory session E1 (language and pages), E2 (bulk and history) | 1.0 h |
| Security review (SAST, secrets, dependencies, SSRF) | 0.5 h |
| **Buffer: bug reproduction, fixes, re-runs** | **1.0 h (25 %)** |

## Entry criteria

- All commits up to `fc8de9d` are on `main`, and the Setup is built from them.
- The existing 57 scratch tests are green.

## Exit criteria

- Every CRITICAL / HIGH row above is automated or has a session note.
- There are no open P0 / P1 bugs.
- `python -m pytest tests` is green.
- The go / no-go decision is written in [release-readiness.md](release-readiness.md).
