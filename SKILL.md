---
name: merchant-check
description: Anti-fraud merchant / website investigation. Use when the user gives a website, URL, domain or merchant name (often sent by Mastercard or Visa) and wants to know whether it is a phishing / fraudulent site or a real merchant. Runs a fixed checklist (domain age, DNS, SSL history, typosquatting, page content, reputation) and returns a standard risk report in Azerbaijani.
---

# Merchant / Website Check (Anti-Fraud)

The user is a Digital Fraud Analyst on a bank's 24/7 anti-fraud monitoring team.
Mastercard and Visa send them merchants, and the team decides whether each one is a real merchant or a phishing or fraud site.
Input: `$ARGUMENTS` = a URL, domain, or merchant name. If empty, ask for it.

Answer in **Azerbaijani**, in simple language. Keep technical terms in English.

## Safety rules (always)

- Work only with the domain, URL or merchant name. If the input contains a PAN, MID, customer name, account number or transaction details, do NOT send them anywhere: tell the user and continue with the domain or merchant name only.
- Only the domain or merchant name may go to outside services (rdap.org, crt.sh, urlscan.io, web search).
- Never open the site in the user's own Chrome. Use the built-in browser pane (`mcp__Claude_Browser__*`) only.
- On the suspicious site: never type into fields, never submit forms, never click "pay / verify / login", never download files. Read only.
- If the site asks to download an app/APK/.exe, note it as a strong red flag; do not download.

## Step 1. Normalize the input

- URL → domain (strip `https://`, path, query). Keep the full URL too, for the content check.
- If it starts with `xn--` it is punycode: decode it and note which letters imitate others.
- If the input is a merchant name (no domain): go to Step 7 first to find its domains, then check the main one(s).

## Step 2. Domain registration (RDAP)

```powershell
$d = "example.com"
$r = Invoke-RestMethod "https://rdap.org/domain/$d"
$r.events | Select-Object eventAction, eventDate
($r.entities | Where-Object { $_.roles -contains 'registrar' }).vcardArray[1] | Where-Object { $_[0] -eq 'fn' }
$r.status
```

Record: creation date → **age in days**, expiry date (1-year registration = more suspicious), registrar, status, privacy/redacted contacts.
Some ccTLDs (for example `.az`) have no RDAP: use web search or `whois` sites instead and note "WHOIS məlumatı əlçatan deyil".

## Step 3. DNS

```powershell
Resolve-DnsName $d -Type A  -ErrorAction SilentlyContinue | Select-Object Name, Type, NameHost, IPAddress   # CNAME rows show NameHost
Resolve-DnsName $d -Type NS -ErrorAction SilentlyContinue | Select-Object NameHost
Resolve-DnsName $d -Type MX -ErrorAction SilentlyContinue | Select-Object NameExchange
```

Note whether it resolves and which hosting or CDN it uses (Cloudflare hides the real host). A "shop" with no MX record is a weak signal.

## Step 4. SSL certificate history (crt.sh)

```powershell
$c = Invoke-RestMethod "https://crt.sh/?q=$d&output=json" -TimeoutSec 60
$c | Sort-Object not_before | Select-Object -First 1 not_before, issuer_name
$c.name_value -split "`n" | Sort-Object -Unique
```

Record: first certificate date (very recent = suspicious), issuer, subdomains such as `login.`, `secure.`, `verify.`, `3ds.`, `pay.`, bank or brand names.
crt.sh is often slow: retry once; if it still fails, note it and move on.

## Step 5. Typosquatting / brand imitation

Compare the domain against brands it may imitate:
- AZ banks and payments: ABB, Kapital Bank (Birbank), PASHA Bank, Leobank, Unibank, Xalq Bank, Bank Respublika, AccessBank, Yelo, m10, MilliÖN, GoldenPay, Azericard.
- Card schemes: Visa, Mastercard. Government: e-gov.az, ASAN, Vergi (taxes.gov.az), Azərpoçt, DYP / fines.
- Global: Amazon, AliExpress, Temu, PayPal, Apple, Booking, Wildberries, OLX / Tap.az, delivery companies (DHL, FedEx, UPS).

Red flags: letter swaps (`rn`→`m`, `0`→`o`, `l`→`1`), extra words (`-secure`, `-verify`, `-az`, `-pay`, `-bonus`, `-gift`), brand + cheap TLD, punycode homoglyphs.
Cheap / abused TLDs: `.xyz .top .shop .online .click .site .icu .buzz .live .vip .cfd .sbs`.

## Step 6. Page content (built-in browser, read only)

1. Open with `mcp__Claude_Browser__preview_start` (url) or `navigate`.
2. Read with `get_page_text` and `read_page`; take one screenshot for the report.
3. Look for:
   - Forms asking for **card number + CVV + expiry**, **OTP / SMS / 3DS code**, **PIN**, internet-banking login → very strong phishing signal.
   - Copied bank / scheme / government logos, "kartınızı təsdiqləyin", "bonus / hədiyyə / cərimə ödəyin", "çatdırılma haqqı" pages.
   - No company name, address, registration number, phone; copied Terms / Privacy; fake reviews; prices far too low.
   - Redirects to another domain, APK download, Telegram / WhatsApp-only contact.
   - Does the content match what a real business of this kind would show?
4. If the page does not open: record the error (DNS, timeout, blocked). Phishing sites are often already down by the time we check.

## Step 7. Reputation and merchant identity

- urlscan.io search (read-only, does not create a public scan):
  `Invoke-RestMethod "https://urlscan.io/api/v1/search/?q=domain:$d"` → past scans, verdicts, first seen.
  Never submit a new public scan.
- Web search: `"<domain>"`, `"<domain>" scam OR phishing OR fraud`, `"<merchant name>" fırıldaq OR şikayət`, Trustpilot / ScamAdviser pages.
- Merchant name: is it a real registered company? Official website? Does the domain belong to it? Does its country match the claimed merchant?
- List what the analyst should check by hand in internal tools (Claude doesn't do this): VirusTotal, Safer Payments / Way4 history for this merchant (MCC vs content, test transactions, decline / 3DS-fail rate, fraud reports / chargebacks).

## DEEP MODE (only when the input starts with `deep`, e.g. `/merchant-check deep site.com`)

Run Steps 1–7 first, then D1–D4. The same safety rules apply: read only, never type card data, an email or anything else, and never pay.

### D1. Payment flow (PSP / acquirer)
1. In the built-in browser, follow the site's own buttons toward pricing / checkout ("Try now", "Get started", "Pricing", "Buy"). Clicking plain navigation and quiz answer buttons is allowed; **stop** at any page that needs typed input (email, name, card) and analyse that page as it is.
2. `read_network_requests` (and `find` / `read_page` for `iframe`) → list third-party domains. Identify the PSP:
   stripe.com · solidgate.com · checkout.com · paddle.com · adyen.com · braintreegateway.com · paypal.com · primer.io · chargebee.com · recurly.com · fastspring.com · 2checkout / verifone · xsolla.com · unlimint / cardpay · nuvei / safecharge · rapyd.net · worldpay · ecommpay · payop · fondy · tranzzo · azericard · goldenpay · cloudpayments.
3. Record: PSP name; are card fields inside the **PSP's iframe** (normal) or a plain form on the merchant's own domain (risky if PSP unknown); price, trial length / price, auto-renew terms; does the descriptor match the brand / domain / company.

### D2. Pivoting (related sites, transaction laundering)
1. Extract tracking IDs from the page (javascript_tool, read only):
   `(document.documentElement.innerHTML.match(/\b(G-[A-Z0-9]{8,12}|UA-\d{4,10}-\d{1,4}|GTM-[A-Z0-9]{5,8}|AW-\d{6,12})\b/g)||[]).concat([...document.documentElement.innerHTML.matchAll(/fbq\(\s*['"]init['"]\s*,\s*['"](\d{10,20})/g)].map(m=>'FB:'+m[1]))`
2. Web search each ID in quotes → other domains with the same owner. Any of them phishing / scam → strong signal.
3. Web search the company name → its other brands / apps.
4. Wayback Machine:
   `Invoke-RestMethod "https://web.archive.org/cdx/search/cdx?url=$d&output=json&fl=timestamp,statuscode&filter=statuscode:200&collapse=timestamp:4"` → first snapshot and one per year.
   Open the oldest snapshot (`https://web.archive.org/web/<timestamp>/https://$d/`) in the browser: was the domain something else before (repurposed / bought domain)?
5. Transaction laundering signs: the site sells something other than the claimed MCC, several unrelated sites share IDs / company, the checkout redirects to a different brand.

### D3. Company verification
- From Terms / Privacy / footer: legal name, registration number, address, country.
- Look it up in the official registry for that country (Cyprus: efiling.drcor.mcit.gov.cy, UK: find-and-update.company-information.service.gov.uk, Estonia: ariregister.rik.ee, otherwise opencorporates.com). Record: exists?, registration date, status, directors.
- Web search: `"<company>" sanctions`, `"<company>" fraud OR scam OR lawsuit`; OpenSanctions search page.

### D4. Deep reputation
- App Store: `Invoke-RestMethod "https://itunes.apple.com/search?term=<brand>&entity=software&limit=10"` → app whose sellerUrl is this domain: seller name, rating, rating count, release date.
  Recent reviews: `Invoke-RestMethod "https://itunes.apple.com/us/rss/customerreviews/page=1/id=<trackId>/sortby=mostrecent/json"` → count reviews mentioning unauthorized / charged / cancel / refund / scam / fraud.
- Google Play, Trustpilot (`https://www.trustpilot.com/review/<domain>`), Reddit, ScamAdviser via browser / web search: rating, number of reviews, main complaint types, dates.
- Watch for fake-review signs: many 5-star reviews with generic text in a short period.

### Deep scoring additions (add to Step 8)

| Finding | Points |
|---|---|
| Card fields on merchant's own domain with no known PSP | +20 |
| Tracking ID / company shared with a known scam or phishing site | +30 |
| Descriptor or company does not match the site | +15 |
| Domain repurposed (content changed to a different business in the last year) | +10 |
| Company not found in the official registry | +15 |
| Sanctions or serious adverse media | +30 |
| Company found in registry, active, matches the site | −10 |

**Dispute risk (separate from phishing score):** Aşağı / Orta / Yüksək, based on subscription / trial model and the share of "unauthorized charge / can't cancel / refund" complaints. A real subscription merchant can be ✅ REAL with ⚠️ high dispute risk; say so clearly.

In the report, add after "Yoxlama detalları":

```
### Deep analiz
| Yoxlama | Nəticə | Risk |
|---|---|---|
| PSP / ödəniş axını | ... | +.. |
| Tracking ID-lər və əlaqəli saytlar | ... | +.. |
| Wayback tarixçəsi | ... | +.. |
| Şirkət reyestri | ... | +.. |
| Sanksiya / mənfi xəbər | ... | +.. |
| App Store / Play / Trustpilot | ... | +.. |

Dispute riski: Aşağı / Orta / Yüksək — səbəb
```

## Step 8. Risk score

Add points only for findings you have evidence for:

| Finding | Points |
|---|---|
| Form asks for CVV + OTP / 3DS code / PIN / bank login | +40 |
| Imitates a bank, card scheme, government or known brand | +30 |
| Domain age < 30 days | +25 |
| Domain age 30–180 days | +10 |
| Reported as phishing / scam (urlscan verdict, blocklists, news, complaints) | +30 |
| Typosquatting or punycode homoglyph | +20 |
| First SSL cert < 30 days | +10 |
| Suspicious subdomains (login / verify / 3ds / bank names) | +10 |
| Cheap / abused TLD | +5 |
| No company / contact / legal info | +10 |
| Content does not match the claimed business / MCC | +15 |
| APK / exe download or messenger-only contact | +15 |
| WHOIS hidden + 1-year registration | +5 |
| Domain age > 3 years and clean reputation | −20 |
| Verified real company, domain matches official site | −30 |

Verdict:
- **0–29 → ✅ REAL (aşağı risk)**
- **30–59 → ⚠️ ŞÜBHƏLİ (əlavə yoxlama)**
- **60+ → ❌ PHISHING / FRAUD (yüksək risk)**

A single +40 finding (card + OTP harvesting form) alone is enough for ❌ regardless of total.

## Step 9. Report (always this format)

```
## Merchant Check: <domain / merchant>
Tarix: <YYYY-MM-DD HH:MM>   Analitik: Claude (avtomatik), yoxlayan: ____

### Nəticə: ✅ REAL / ⚠️ ŞÜBHƏLİ / ❌ PHISHING   —   Risk score: NN

### Əsas səbəblər
- 3–5 ən vacib tapıntı, hər birinin sübutu ilə

### Yoxlama detalları
| Yoxlama | Nəticə | Risk |
|---|---|---|
| Domen yaşı | ... gün (yaradılıb: ...) | +.. |
| Registrar / WHOIS | ... | +.. |
| DNS / Hosting | ... | +.. |
| SSL tarixçəsi | ilk sertifikat: ..., subdomainlər: ... | +.. |
| Brend təqlidi | ... | +.. |
| Saytın məzmunu | ... | +.. |
| Reputasiya | urlscan / axtarış nəticələri | +.. |
| Merchant identifikasiyası | ... | +.. |

### Tövsiyə
- ❌: merchant / domeni blok siyahısına əlavə et, scheme-ə (Mastercard/Visa) fraud kimi cavab ver, bu merchant-dan keçən kartları yoxla (CPP), lazım olsa kartları blokla/reissue et.
- ⚠️: monitorinqə al, Safer Payments-də bu merchant üçün rule / watchlist, tranzaksiya pattern-lərini yoxla.
- ✅: real merchant, qeyd et və bağla.

### Daxili sistemlərdə əl ilə yoxlanmalı
- VirusTotal, Safer Payments / Way4 tarixçəsi (MCC, test əməliyyatları, decline / 3DS fail rate, fraud report / chargeback)

### Yoxlanıla bilmədi
- (alınmayan yoxlamalar və səbəbi; yoxdursa "—")
```

Keep the report short and factual. Never invent data: if a check failed, write it under "Yoxlanıla bilmədi" and give it 0 points.
If several domains/merchants are given at once, check each and end with a summary table: domain | nəticə | score.
