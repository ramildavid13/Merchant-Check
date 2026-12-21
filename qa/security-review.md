# Security review: Merchant Check 2026.12.21-1723 (21.12.2026)

Scope:
- A desktop app on the bank network that fetches and renders **untrusted phishing sites**.
- It writes a shared network folder, stores API keys, and updates itself.
- There is no web server, no login and no database, so OWASP web-auth items (JWT, CSRF tokens, sessions) do not apply.

How it was reviewed:
- Static review by grep: process calls, eval / pickle, TLS settings, HTML escaping, secrets.
- A secret scan over the current tree and the full git history.
- An import inventory.
- Tests in `tests/test_qa_gaps.py`, `tests/check_store.py` and `tests/check_offline.py`.

Tools not run: Semgrep, OSV-Scanner, TruffleHog and ZAP are not installed on this PC, and ZAP does not apply because there is no web service. The pattern searches below stand in for them.

## OWASP Top 10 (2025) mapping

| Category | Applies | Result | Evidence |
|---|---|---|---|
| A01 Access control / SSRF | yes | **Mitigated.** URLs from pasted text and pages go through `netsafe.open_url`: http/https only, no `file:`; private, loopback and link-local IPs and `localhost` / `.local` / `.corp` names are refused, also on redirects. | `tests/check_store.py` (private URLs) |
| A01 Shared folder | yes | **Mitigated.** File lock, read-modify-write, history file per user, "seen" per user. | `tests/check_store.py`, `test_qa_gaps.py` (stale lock) |
| A02 Misconfiguration | yes | **OK.** TLS verification is on (only `VERIFY_X509_STRICT` is cleared for corporate CAs); no `CERT_NONE`, no `verify=False`. | grep: 0 hits |
| A03 Supply chain | yes | **OK.** No third-party Python packages, only the standard library, so there is nothing for OSV to scan. The Setup is a self-built zip. The Public Suffix List file is bundled and dated. | import inventory |
| A04 Crypto / secrets | yes | **OK.** API keys are stored with Windows DPAPI (`apikeys.py` → `cf._dpapi`). No keys in the tree or in git history (secret pattern scan: 0). `team_keys.json` and the team Setup are git-ignored. | grep, `git log -p` |
| A05 Injection: command | yes | **1 bug found and fixed (BUG-1 below).** Other process calls take argument lists, not a shell. The toast text goes through environment variables and an XML escape, never into the script. Edge gets the URL as one argument after the flags. | `test_qa_gaps.py` |
| A05 Injection: HTML (PDF) | yes | **OK.** Every site-derived value in `pdf_report.py` passes through `html.escape` (`e()`): domain, input, reasons, facts, PSPs, subscription text, linked sites. | review of every `{…}` in the HTML |
| A05 Injection: CSV / Excel | yes | **Fixed earlier.** `=`, `+`, `-`, `@` cells get an apostrophe (history and log export). | `test_qa_gaps.py` |
| A06 Insecure design | yes | **Accepted risk (R-1, R-2 below).** | n/a |
| A07 Authentication | no | No login. Windows user name only. | n/a |
| A08 Integrity of updates | yes | **Partly mitigated.** The Setup runs only when its SHA-256 matches `setup.sha256`. Anyone who can write both files can still replace them (no code signing). | `test_qa_gaps.py` (bad hash, missing hash, good hash) |
| A09 Logging | yes | **OK.** Card numbers are masked before history, log, bulk box and PDF. Pasted URLs send only host + path to Google Safe Browsing (no query, no `user@`). | `test_qa_gaps.py` (files scanned for PANs) |
| A10 Exceptional conditions | yes | **Mitigated.** A failed source gives ❔ NOT CHECKED, never ✅ REAL (fail closed). An update check failure is shown as an error, not "up to date". | `tests/check_offline.py` |

## BUG-1: host name starting with "-" accepted and passed to nslookup (fixed)

1. **Minimal repro:** `python -I -c "import merchant_check as m; print(m.extract_domain('http://--x.com/'))"` printed `'--x.com'`. The DNS step then ran `nslookup -type=NS --x.com`. nslookup reads arguments that start with `-` as options, which is argument injection. The impact is low: nslookup has no dangerous option, and no shell is used.
2. **Build:** `fc8de9d` (main), Windows 11, Python 3.12.
3. **Expected vs actual:** expected `None` (not a valid host name, RFC 1123). Actual: `'--x.com'`.
4. **Introducing commit:** `101079f` ("Detection accuracy, bulk, updates…"). Checked: `7b5ff07` → `None`, `cbdc847` → `None`, `101079f` → `'--x.com'`. The new `parse_url()` did not check labels.
5. **Regression tests:** `tests/test_qa_gaps.py::test_should_reject_hostnames_that_start_or_end_with_a_dash` and `::test_should_never_pass_an_option_like_host_to_nslookup`.
6. **Evidence:** with the fix reverted, both tests fail: `('http://--x.com/', '--x.com')` and `[['nslookup', '-type=NS', '--x.com']]`. With the fix, both pass in 3 of 3 runs.
7. **Determinism:** no network, and `subprocess.run` is replaced by a recorder in the second test.

**Fix:**
- `valid_hostname()` in `merchant_check.py`: labels of 1–63 characters, no leading or trailing `-`. It is used by `parse_url()`.
- `_nslookup()` also refuses a host that is not valid, as defence in depth.

## Accepted risks / recommendations

- **R-1: Edge renders untrusted pages with JavaScript inside the bank network.**
  - The headless render (screenshot, DOM of JS phishing kits) runs on the analyst's PC.
  - It uses a fresh temporary profile, with the Chromium sandbox on (no `--no-sandbox`) and extensions off.
  - A page's script can still send requests to intranet addresses (blind CSRF), and an Edge 0-day would run on that PC.
  - *Recommendation:* send the render through the corporate proxy with a block on private ranges, or run it on an isolated VM. As an alternative, keep "render" off for routine checks. This needs a network or IT decision, so no code change was made.
- **R-2: DNS rebinding (time of check / time of use).**
  - `netsafe` checks the resolved IPs, then urllib resolves the name again.
  - A hostile DNS server could answer with a public IP first and a private IP second.
  - Impact is limited: GET only, and the response is only read as page text.
  - *Recommendation:* pin the checked IP in the connection. This is low priority.
- **R-3: no code signing for updates.** The SHA-256 check stops corrupt or partial files, not a person who can write the shared folder. Keep write access to that folder to the people who publish updates.
