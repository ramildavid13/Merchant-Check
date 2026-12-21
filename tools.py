"""
Merchant Check — köməkçi alətlər (GUI-siz məntiq):
  * mətndən / Excel-dən domen və descriptor tapmaq (toplu yoxlama)
  * komanda tarixçəsində eyni IP / izləmə kodu / email / şirkət ilə bağlı saytlar
  * scheme-ə (Mastercard, Visa) ingiliscə cavab mətni
  * növbə hesabatı (HTML → PDF)
  * Windows sistem tray ikonu (ctypes, əlavə paket yoxdur)
Heç bir funksiya kart nömrəsi və ya müştəri məlumatı xaricə göndərmir.
"""
import ctypes
import datetime as dt
import html
import queue
import re
import threading
import zipfile
from collections import Counter
from pathlib import Path

import history
from merchant_check import extract_domain, clean_descriptor, registrable, SHARED_NETS, PSP_HOSTS, SINKHOLE_IPS

# ---------------------------------------------------------------- 1 + 19: domains from any text / file

DOMAIN_RE = re.compile(r"(?<![@\w.-])((?:https?://)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
                       r"(?:xn--[a-z0-9-]{2,59}|[a-z]{2,24}))(?![\w-])", re.I)
FILE_TLDS = {"exe", "dll", "png", "jpg", "jpeg", "gif", "pdf", "doc", "docx", "xls", "xlsx", "csv", "txt", "zip",
             "rar", "htm", "html", "php", "js", "css", "json", "xml", "msg", "eml", "py", "ps1", "bat", "cmd"}
# addresses that appear in every scheme e-mail / ticket and are never the merchant
NOISE = {"mastercard.com", "mastercard.us", "visa.com", "visaonline.com", "abb-bank.az", "abb.az", "outlook.com",
         "office.com", "office365.com", "microsoft.com", "gmail.com", "google.com", "live.com", "hotmail.com",
         "yahoo.com", "mail.ru", "yandex.ru", "w3.org", "schemas.microsoft.com", "aka.ms", "linkedin.com"}
from netsafe import PAN_RE, mask_pans  # noqa: E402,F401  (one card-number rule for the whole app)


def extract_domains(text):
    """All merchant-like domains in free text (e-mail, ticket), in order, without duplicates."""
    out = []
    for m in DOMAIN_RE.finditer(text or ""):
        d = extract_domain(m.group(1))
        if not d or d.rsplit(".", 1)[-1].lower() in FILE_TLDS:
            continue
        if d in NOISE or d in PSP_HOSTS or registrable(d) in NOISE or d in out:
            continue
        out.append(d)
    return out


def items_from_text(text, stats=None):
    """Decided line by line: a short line is one merchant (domain, name or descriptor); a long line (an e-mail
    sentence, a ticket) gives only the domains in it. stats (dict) gets 'lines' and 'skipped' counts."""
    text, pans = mask_pans(text)
    lines = [ln.strip(" \t,;") for ln in text.splitlines() if ln.strip(" \t,;")]
    items, seen, skipped = [], set(), 0

    def put(it):
        if it and it.lower() not in seen and re.search(r"[A-Za-z]", it):
            seen.add(it.lower())
            items.append(it)
            return True
        return False
    for ln in lines:
        if "[kart nömrəsi silindi]" in ln:
            skipped += 1
            continue
        doms = extract_domains(ln)
        if len(ln) <= 70 and len(doms) <= 1:
            got = put(doms[0] if doms else clean_descriptor(ln))
        else:
            got = sum(put(d) for d in doms) > 0
        if not got and not (doms and all(d.lower() in seen for d in doms)):
            skipped += 1
    if stats is not None:
        stats.update(lines=len(lines), skipped=skipped)
    return items, pans


def read_file(path):
    """Text of a .txt / .csv / .xlsx file (Excel cells one per line). Old .xls is not supported."""
    p = Path(path)
    ext = p.suffix.lower()
    if ext in (".xlsx", ".xlsm"):
        cells = []
        with zipfile.ZipFile(p) as z:
            for name in z.namelist():
                if name == "xl/sharedStrings.xml" or (name.startswith("xl/worksheets/") and name.endswith(".xml")):
                    x = z.read(name).decode("utf-8", "replace")
                    cells += [html.unescape(v) for v in re.findall(r"<(?:t|v)(?:\s[^>]*)?>([^<]*)</(?:t|v)>", x)]
        return "\n".join(cells)
    if ext == ".xls":
        raise ValueError("Köhnə .xls formatı dəstəklənmir: faylı Excel-də .xlsx və ya .csv kimi saxlayın")
    raw = p.read_bytes()
    for enc in ("utf-8-sig", "cp1251", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", "replace")


# ---------------------------------------------------------------- 12: links inside the team's own history

def fingerprint(c):
    """What links two merchants: real IP (not a shared CDN), tracking / pixel IDs, e-mails, company names."""
    d = c.data
    owner = ((d.get("network") or {}).get("org") or (d.get("network") or {}).get("name") or "").lower()
    ns = " ".join((d.get("dns") or {}).get("NS", [])).lower()
    shared = any(s in owner for s in SHARED_NETS) or "cloudflare" in ns
    # the bank DNS answers every blocked domain with the same sinkhole IP: that IP links nothing
    ips = [] if shared else [ip for ip in (d.get("dns") or {}).get("A", []) if ip not in SINKHOLE_IPS][:4]
    ids = [i for i in (d.get("tracking_ids") or []) if not i.startswith("GTM-")][:12]   # GTM containers get reused
    emails = [e.lower() for e in (d.get("emails") or []) if not e.lower().split("@")[-1] in NOISE][:6]
    comps = [re.sub(r"\s+", " ", x).strip() for x in (d.get("companies") or [])][:3]
    pay = [x for _, x in (d.get("pay_ids") or [])][:10]
    return {"ips": ips, "ids": ids, "emails": emails, "companies": comps, "pay_ids": pay}


def team_links(c, records=None, limit=8):
    """Other domains in the shared history with the same IP / tracking ID / e-mail / company."""
    fp = fingerprint(c)
    keys = {("IP", x) for x in fp["ips"]} | {("izləmə kodu", x) for x in fp["ids"]} | \
           {("email", x) for x in fp["emails"]} | {("şirkət", x.lower()) for x in fp["companies"] if len(x) > 4} | \
           {("ödəniş hesabı", x) for x in fp["pay_ids"]}
    if not keys:
        return []
    found = {}
    for r in records if records is not None else history.load():
        dom = r.get("domain")
        if not dom or dom == c.domain or registrable(dom) == registrable(c.domain):
            continue
        rk = {("IP", x) for x in r.get("ips") or [] if x not in SINKHOLE_IPS} | \
             {("izləmə kodu", x) for x in r.get("ids") or []} | \
             {("email", x) for x in r.get("emails") or []} | {("şirkət", x.lower()) for x in r.get("companies") or []} | \
             {("ödəniş hesabı", x) for x in r.get("pay_ids") or []}
        common = keys & rk
        if common:
            f = found.setdefault(dom, {"domain": dom, "why": set(), "verdict": r.get("verdict") or "",
                                       "ts": r.get("ts") or ""})
            f["why"] |= {f"eyni {k}" for k, _ in common}
            if (r.get("ts") or "") > f["ts"]:
                f["verdict"], f["ts"] = r.get("verdict") or "", r.get("ts") or ""
    rows = sorted(found.values(), key=lambda f: (not f["verdict"].startswith("❌"), f["domain"]))
    for f in rows:
        f["why"] = sorted(f["why"])
    return rows[:limit]


# ---------------------------------------------------------------- 2: reply text for the card schemes

def _age_text(d):
    if d.get("age_days") is None:
        return None
    days = d["age_days"]
    when = f"{d['created']:%d %b %Y}" if d.get("created") else ""
    span = f"{days / 365:.1f} years" if days >= 365 else f"{days} days"
    return f"Domain registered on {when} ({span} ago)" + (f", registrar {d['registrar']}" if d.get("registrar") else "")


def scheme_reply(c, scheme="Mastercard", ref="", analyst=""):
    """Short, factual English reply for Mastercard / Visa built only from what the check found."""
    d = c.data
    v = c.verdict
    fraud, susp = v.startswith("❌"), v.startswith("⚠")
    unchecked = not fraud and not susp and not v.startswith("✅")
    concl = ("CONFIRMED FRAUD — phishing / fraudulent website" if fraud else
             "SUSPICIOUS — under monitoring, investigation ongoing" if susp else
             "ASSESSMENT INCOMPLETE — key checks could not be completed, investigation ongoing" if unchecked else
             "LEGITIMATE MERCHANT — no fraud indicators found")
    facts = []
    a = _age_text(d)
    if a:
        facts.append(a)
    if d.get("first_cert"):
        facts.append(f"First SSL certificate issued on {d['first_cert']:%d %b %Y}")
    hits = list(d.get("feed_hits") or [])
    for flag, name in (("gsb_bad", "Google Safe Browsing"), ("abusech_bad", "abuse.ch"), ("otx_bad", "AlienVault OTX")):
        if d.get(flag):
            hits.append(name)
    from merchant_check import rep_answered
    answered = rep_answered(d)                     # only the sources that really answered for this check
    if hits:
        facts.append("Listed in threat intelligence feeds: " + ", ".join(dict.fromkeys(hits)))
    elif answered:
        facts.append("Not listed in the threat intelligence sources checked (" + ", ".join(answered) + ")")
    else:
        facts.append("Threat intelligence sources could not be checked")
    if "card_otp" in d.get("counted", set()):
        facts.append("The website collects card details together with OTP / PIN codes (credential harvesting)")
    elif d.get("own_card_form"):
        facts.append("The website hosts its own card payment form")
    if any(k in t for p_, t in c.findings if p_ > 0 for k in ("Brend təqlidi", "bank / scheme", "favicon", "3-D Secure")):
        facts.append("The website imitates a known brand / financial institution")
    if d.get("linked"):
        bad = [r["domain"] for r in d["linked"] if r.get("feed") or r.get("malicious")]
        if bad:
            facts.append("Linked to known phishing domains via shared infrastructure: " + ", ".join(bad[:5]))
    comp = d.get("companies") or []
    facts.append(("Merchant entity identified: " + ", ".join(comp[:2])) if comp else
                 "No legal entity / company details published on the website")
    if d.get("countries"):
        facts.append("Country: " + ", ".join(d["countries"][:2]))
    if d.get("app"):
        facts.append(f"Official iOS app: {d['app'].get('name')} by {d['app'].get('seller')}")
    if d.get("gplay"):
        facts.append(f"Official Android app: {d['gplay'].get('name')} by {d['gplay'].get('developer')}")
    pay = d.get("payment") or {}
    if pay.get("psps"):
        facts.append("Payment processor(s) observed: " + ", ".join(n.replace(" (JS kodunda)", "") for n, _, _ in pay["psps"]))
    if fraud:
        action = ("We recommend blocking this merchant URL. Cards used at this merchant should be reviewed as "
                  "potentially compromised and blocked / reissued where required.")
    elif susp:
        action = ("The merchant has been placed under monitoring and a watchlist rule has been set. "
                  "We will update you if further fraud indicators are identified.")
    elif unchecked:
        action = ("Our automated checks could not be completed. The merchant will be reviewed manually and "
                  "we will update you with the outcome.")
    else:
        action = "No further action is required from our side."
    team = "Mastercard Fraud Management team" if scheme == "Mastercard" else "Visa Risk / Fraud team"
    lines = [f"Dear {team},", "",
             f"Please find below our assessment of the merchant{(' (ref. ' + ref + ')') if ref else ''}.", "",
             f"Merchant website: {c.domain}",
             f"Assessment date: {dt.datetime.now():%d %b %Y %H:%M}",
             f"Conclusion: {concl} (risk score {c.total})", "", "Findings:"]
    lines += [f"  - {f}" for f in facts]
    lines += ["", "Action taken:", f"  {action}", "", "Kind regards,",
              (analyst + "\n" if analyst else "") + "ABB Bank — Anti-Fraud Monitoring (24/7)"]
    return "\n".join(lines)


# ---------------------------------------------------------------- 3: shift report

PERIODS = (("12h", "Son 12 saat"), ("today", "Bu gün"), ("24h", "Son 24 saat"), ("week", "Son 7 gün"))


def period_records(period, records=None):
    now = dt.datetime.now()
    start = {"12h": now - dt.timedelta(hours=12), "24h": now - dt.timedelta(hours=24),
             "week": now - dt.timedelta(days=7)}.get(period, now.replace(hour=0, minute=0, second=0, microsecond=0))
    out = []
    for r in records if records is not None else history.load():
        try:
            t = dt.datetime.fromisoformat(r.get("ts", ""))
        except ValueError:
            continue
        if t >= start:
            out.append(r)
    out.sort(key=lambda r: r.get("ts", ""))
    return start, now, out


def shift_html(period, records=None):
    import pdf_report
    start, end, recs = period_records(period, records)
    label = dict(PERIODS).get(period, period)
    cnt = Counter((r.get("verdict") or "?").split()[0] for r in recs)
    users = Counter(r.get("user") or "—" for r in recs)
    tlds = Counter("." + (r.get("domain") or "").rsplit(".", 1)[-1] for r in recs
                   if (r.get("verdict") or "").startswith(("❌", "⚠")) and r.get("domain"))
    esc = html.escape
    color = {"❌": "#E5484D", "⚠️": "#D98A00", "✅": "#12A36B"}
    rows = "".join(
        f"<tr><td>{esc(history.when(r))}</td><td><b>{esc(r.get('domain') or r.get('input') or '')}</b></td>"
        f"<td style='color:{color.get((r.get('verdict') or '?').split()[0], '#333')};font-weight:700'>"
        f"{esc(r.get('verdict') or '')}</td><td>{esc(str(r.get('score', '')))}</td>"
        f"<td>{esc(r.get('psp') or '')}</td><td>{esc(r.get('user') or '')}</td></tr>" for r in recs)
    bad = [r for r in recs if (r.get("verdict") or "").startswith("❌")]
    badlist = "".join(f"<li>{esc(r.get('domain') or '')} — {esc(history.when(r))}</li>" for r in bad) or "<li>yoxdur</li>"
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><style>{pdf_report._font_css()}
body {{ font-family: MCFont, "Segoe UI", sans-serif; color: #111118; font-size: 9.5pt; margin: 0; }}
@page {{ margin: 0 0 12mm; }} * {{ -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
.band {{ background: #0F0F14; color: #F5F5F7; padding: 12mm 16mm 8mm; }}
.band .t {{ font-size: 17pt; font-weight: 700; }} .band .s {{ color: #A1A1AE; }}
.grad {{ height: 4px; background: linear-gradient(90deg, #6E5BFF, #3D8BFF); }}
.wrap {{ padding: 7mm 16mm; }}
.kpis {{ display: flex; gap: 10px; }} .kpi {{ flex: 1; border-radius: 14px; padding: 10px 14px; background: #F4F4F8; }}
.kpi span {{ color: #5E5E6E; font-size: 8.5pt; }} .kpi b {{ display: block; font-size: 20pt; }}
h2 {{ font-size: 9pt; color: #4A3AD9; text-transform: uppercase; letter-spacing: .8px; margin: 16px 0 6px; }}
table {{ width: 100%; border-collapse: collapse; font-size: 8.5pt; }}
th {{ text-align: left; background: #4A3AD9; color: #fff; padding: 6px 8px; }}
td {{ padding: 5px 8px; border-bottom: 1px solid #EAEAF0; }}
</style></head><body>
<div class="band"><div class="t">Merchant Check — növbə hesabatı</div>
<div class="s">{esc(label)}: {start:%d.%m.%Y %H:%M} — {end:%d.%m.%Y %H:%M} · ABB Anti-Fraud</div></div>
<div class="grad"></div><div class="wrap">
<div class="kpis"><div class="kpi"><span>Yoxlanıb</span><b>{len(recs)}</b></div>
<div class="kpi"><span>Phishing</span><b style="color:#E5484D">{cnt.get('❌', 0)}</b></div>
<div class="kpi"><span>Şübhəli</span><b style="color:#D98A00">{cnt.get('⚠️', 0)}</b></div>
<div class="kpi"><span>Real</span><b style="color:#12A36B">{cnt.get('✅', 0)}</b></div></div>
<h2>Phishing tapılan saytlar</h2><ul>{badlist}</ul>
<h2>Analitiklər</h2><p>{esc(', '.join(f'{u}: {n}' for u, n in users.most_common())) or '—'}</p>
<h2>Riskli saytlarda ən çox domen sonluğu</h2><p>{esc(', '.join(f'{t} ({n})' for t, n in tlds.most_common(6))) or '—'}</p>
<h2>Bütün yoxlamalar</h2><table><tr><th>Vaxt</th><th>Merchant</th><th>Nəticə</th><th>Bal</th><th>PSP</th>
<th>Yoxlayan</th></tr>{rows or '<tr><td colspan=6>Bu müddətdə yoxlama yoxdur</td></tr>'}</table>
</div></body></html>""", recs


# ---------------------------------------------------------------- 9: system tray icon (Windows)

class Tray:
    """Notification-area icon. Clicks come back through .events (a queue) so Tk stays in its own thread."""
    WM_TRAY = 0x0400 + 20
    WM_STOP = 0x0400 + 21

    def __init__(self, icon_path, tip="Merchant Check", menu=(("open", "Aç"), ("quit", "Çıx"))):
        self.icon_path, self.tip, self.menu = str(icon_path), tip, menu
        self.events = queue.Queue()
        self.hwnd = None
        self._ready = threading.Event()
        threading.Thread(target=self._run, daemon=True).start()
        self._ready.wait(3)

    def _run(self):
        from ctypes import wintypes as W
        u32, s32, k32 = ctypes.WinDLL("user32"), ctypes.WinDLL("shell32"), ctypes.WinDLL("kernel32")
        LRESULT = ctypes.c_ssize_t
        WNDPROC = ctypes.WINFUNCTYPE(LRESULT, W.HWND, W.UINT, W.WPARAM, W.LPARAM)

        class WNDCLASSW(ctypes.Structure):
            _fields_ = [("style", W.UINT), ("lpfnWndProc", WNDPROC), ("cbClsExtra", ctypes.c_int),
                        ("cbWndExtra", ctypes.c_int), ("hInstance", W.HINSTANCE), ("hIcon", W.HICON),
                        ("hCursor", W.HANDLE), ("hbrBackground", W.HBRUSH), ("lpszMenuName", W.LPCWSTR),
                        ("lpszClassName", W.LPCWSTR)]

        class NID(ctypes.Structure):
            _fields_ = [("cbSize", W.DWORD), ("hWnd", W.HWND), ("uID", W.UINT), ("uFlags", W.UINT),
                        ("uCallbackMessage", W.UINT), ("hIcon", W.HICON), ("szTip", W.WCHAR * 128),
                        ("dwState", W.DWORD), ("dwStateMask", W.DWORD), ("szInfo", W.WCHAR * 256),
                        ("uVersion", W.UINT), ("szInfoTitle", W.WCHAR * 64), ("dwInfoFlags", W.DWORD),
                        ("guidItem", ctypes.c_byte * 16), ("hBalloonIcon", W.HICON)]

        u32.DefWindowProcW.argtypes = [W.HWND, W.UINT, W.WPARAM, W.LPARAM]
        u32.DefWindowProcW.restype = LRESULT
        u32.CreateWindowExW.restype = W.HWND
        u32.CreateWindowExW.argtypes = [W.DWORD, W.LPCWSTR, W.LPCWSTR, W.DWORD, ctypes.c_int, ctypes.c_int,
                                        ctypes.c_int, ctypes.c_int, W.HWND, W.HMENU, W.HINSTANCE, W.LPVOID]
        u32.LoadImageW.restype = W.HANDLE
        u32.LoadImageW.argtypes = [W.HINSTANCE, W.LPCWSTR, W.UINT, ctypes.c_int, ctypes.c_int, W.UINT]
        u32.CreatePopupMenu.restype = W.HMENU
        u32.AppendMenuW.argtypes = [W.HMENU, W.UINT, ctypes.c_size_t, W.LPCWSTR]
        u32.TrackPopupMenu.argtypes = [W.HMENU, W.UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int, W.HWND, W.LPVOID]
        u32.PostMessageW.argtypes = [W.HWND, W.UINT, W.WPARAM, W.LPARAM]
        u32.SetForegroundWindow.argtypes = [W.HWND]
        u32.DestroyMenu.argtypes = [W.HMENU]
        u32.DestroyWindow.argtypes = [W.HWND]
        u32.GetMessageW.argtypes = [ctypes.POINTER(W.MSG), W.HWND, W.UINT, W.UINT]
        u32.TranslateMessage.argtypes = [ctypes.POINTER(W.MSG)]
        u32.DispatchMessageW.argtypes = [ctypes.POINTER(W.MSG)]
        s32.Shell_NotifyIconW.argtypes = [W.DWORD, ctypes.POINTER(NID)]
        k32.GetModuleHandleW.restype = W.HMODULE

        hinst = k32.GetModuleHandleW(None)
        hicon = u32.LoadImageW(None, self.icon_path, 1, 16, 16, 0x10) or None    # IMAGE_ICON, LR_LOADFROMFILE
        nid = NID()
        nid.cbSize = ctypes.sizeof(NID)
        nid.uID = 1
        nid.uFlags = 0x1 | 0x2 | 0x4                                            # MESSAGE | ICON | TIP
        nid.uCallbackMessage = self.WM_TRAY
        nid.hIcon = hicon
        nid.szTip = self.tip[:127]

        def show_menu(hwnd):
            m = u32.CreatePopupMenu()
            for i, (_, text) in enumerate(self.menu, 1):
                if text == "-":
                    u32.AppendMenuW(m, 0x800, 0, None)
                else:
                    u32.AppendMenuW(m, 0, i, text)
            pt = W.POINT()
            u32.GetCursorPos(ctypes.byref(pt))
            u32.SetForegroundWindow(hwnd)
            cmd = u32.TrackPopupMenu(m, 0x100 | 0x2, pt.x, pt.y, 0, hwnd, None)   # RETURNCMD | RIGHTBUTTON
            u32.PostMessageW(hwnd, 0, 0, 0)
            u32.DestroyMenu(m)
            if 1 <= cmd <= len(self.menu):
                self.events.put(self.menu[cmd - 1][0])

        def proc(hwnd, msg, wp, lp):
            if msg == self.WM_TRAY:
                if lp in (0x0202, 0x0203):                                      # left click / double click
                    self.events.put("open")
                elif lp == 0x0205:                                              # right click
                    show_menu(hwnd)
                return 0
            if msg == self.WM_STOP:
                s32.Shell_NotifyIconW(2, ctypes.byref(nid))                     # NIM_DELETE
                u32.DestroyWindow(hwnd)
                return 0
            if msg == 0x0002:                                                   # WM_DESTROY
                u32.PostQuitMessage(0)
                return 0
            return u32.DefWindowProcW(hwnd, msg, wp, lp)

        self._proc = WNDPROC(proc)                                              # keep a reference
        wc = WNDCLASSW()
        wc.lpfnWndProc = self._proc
        wc.hInstance = hinst
        wc.lpszClassName = "MerchantCheckTray"
        u32.RegisterClassW(ctypes.byref(wc))
        hwnd = u32.CreateWindowExW(0, wc.lpszClassName, "Merchant Check tray", 0, 0, 0, 0, 0, None, None, hinst, None)
        nid.hWnd = hwnd
        self.hwnd = hwnd
        ok = s32.Shell_NotifyIconW(0, ctypes.byref(nid))                        # NIM_ADD
        self.ok = bool(ok)
        self._ready.set()
        msg = W.MSG()
        while u32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            u32.TranslateMessage(ctypes.byref(msg))
            u32.DispatchMessageW(ctypes.byref(msg))

    def stop(self):
        if self.hwnd:
            ctypes.windll.user32.PostMessageW(ctypes.c_void_p(self.hwnd), self.WM_STOP, 0, 0)
            self.hwnd = None


# ---------------------------------------------------------------- smart search by name (like a search engine, but facts)

NOT_COMPANY = re.compile(r"\b(commune|municipality|village|town|city|county|province|region|district|river|mountain|"
                        r"lake|island|human|given name|family name|surname|film|album|song|novel|band|"
                        r"football club|school|university|church|parish)\b", re.I)
WIKI_UA = {"User-Agent": "MerchantCheck/1.0 (internal anti-fraud tool; python-urllib)"}


def _wikidata(query, limit=5):
    """Companies / brands from Wikidata: label, description, official website, country, founded."""
    import urllib.parse as up
    from merchant_check import get_json
    out = []
    j = get_json("https://www.wikidata.org/w/api.php?" + up.urlencode(
        {"action": "wbsearchentities", "search": query, "language": "en", "uselang": "en", "format": "json",
         "limit": limit, "type": "item"}), timeout=15, extra=WIKI_UA)
    ids = [x["id"] for x in j.get("search", [])]
    try:                                          # full text (description, aliases), only items with a website
        f = get_json("https://www.wikidata.org/w/api.php?" + up.urlencode(
            {"action": "query", "list": "search", "srsearch": f"{query} haswbstatement:P856", "srlimit": limit,
             "format": "json"}), timeout=15, extra=WIKI_UA)
        ids += [x["title"] for x in f.get("query", {}).get("search", []) if x["title"] not in ids]
    except Exception:
        pass
    ids = ids[:2 * limit]
    if not ids:
        return out
    e = get_json("https://www.wikidata.org/w/api.php?" + up.urlencode(
        {"action": "wbgetentities", "ids": "|".join(ids), "props": "claims|labels|descriptions", "languages": "en",
         "format": "json"}), timeout=15, extra=WIKI_UA).get("entities", {})
    countries = {}
    for qid in ids:
        ent = e.get(qid) or {}
        cl = ent.get("claims", {})

        def val(p):
            try:
                return cl[p][0]["mainsnak"]["datavalue"]["value"]
            except (KeyError, IndexError, TypeError):
                return None
        site = val("P856")
        desc_en = ent.get("descriptions", {}).get("en", {}).get("value", "")
        if not site or NOT_COMPANY.search(desc_en):
            continue
        country = (val("P17") or {}).get("id") if isinstance(val("P17"), dict) else None
        inc = val("P571")
        year = inc.get("time", "")[1:5] if isinstance(inc, dict) else ""
        out.append({"title": ent.get("labels", {}).get("en", {}).get("value", qid),
                    "desc": ent.get("descriptions", {}).get("en", {}).get("value", ""),
                    "url": site, "country_id": country, "year": year, "src": "Wikidata"})
        if country:
            countries[country] = None
    if countries:
        try:
            c = get_json("https://www.wikidata.org/w/api.php?" + up.urlencode(
                {"action": "wbgetentities", "ids": "|".join(countries), "props": "labels|claims", "languages": "en",
                 "format": "json"}), timeout=15, extra=WIKI_UA).get("entities", {})
            for cid, ce in c.items():
                iso = None
                try:
                    iso = ce["claims"]["P297"][0]["mainsnak"]["datavalue"]["value"]
                except (KeyError, IndexError, TypeError):
                    pass
                countries[cid] = (ce.get("labels", {}).get("en", {}).get("value", ""), (iso or "").lower())
        except Exception:
            pass
    for r in out:
        name, iso = countries.get(r.pop("country_id"), None) or ("", "")
        r.update(country=name, cc=iso)
    return out


def _appstore(query, limit=6):
    import urllib.parse as up
    from merchant_check import get_json
    j = get_json("https://itunes.apple.com/search?" + up.urlencode({"term": query, "entity": "software", "limit": limit}),
                 timeout=15)
    out = []
    for a in j.get("results", []):
        out.append({"title": a.get("trackName", ""), "seller": a.get("sellerName", ""),
                    "url": a.get("sellerUrl") or "", "rating": a.get("averageUserRating"),
                    "count": a.get("userRatingCount") or 0, "genre": a.get("primaryGenreName", ""), "src": "App Store"})
    return out


def _gplay(query, limit=3):
    """Google Play search: app name, developer, official website, rating. Only the name is sent."""
    import urllib.parse as up
    import html as _h
    from concurrent.futures import ThreadPoolExecutor
    from merchant_check import http_get
    st, _, page = http_get("https://play.google.com/store/search?" + up.urlencode(
        {"q": query, "c": "apps", "hl": "en", "gl": "US"}), timeout=12)
    ids = list(dict.fromkeys(re.findall(r"/store/apps/details\?id=([\w.]+)", page)))[:limit]

    def one(app_id):
        try:
            st, _, ap = http_get(f"https://play.google.com/store/apps/details?id={app_id}&hl=en&gl=US", timeout=12)
        except Exception:
            return None
        site = re.search(r'aria-label="Website (https?://[^" ]+)', ap)
        name = re.search(r"<title[^>]*>(.*?)( - Apps on Google Play)?</title>", ap, re.S)
        dev = re.search(r'"author":\{[^}]*"name":"([^"]+)"', ap)
        rating = re.search(r'"ratingValue":"([\d.]+)"', ap)
        count = re.search(r'"ratingCount":"(\d+)"', ap)
        return {"title": _h.unescape(name.group(1)).strip() if name else app_id,
                "seller": _h.unescape(dev.group(1)) if dev else "", "url": site.group(1) if site else "",
                "rating": float(rating.group(1)) if rating else None, "count": int(count.group(1)) if count else 0,
                "src": "Google Play"}
    with ThreadPoolExecutor(max_workers=limit or 1) as ex:
        return [a for a in ex.map(one, ids) if a]


def _page_meta(d):
    """Title + description of the home page, like the snippet under a search result. Read only."""
    import html as _h
    from merchant_check import http_get, registrable
    try:
        st, final, b = http_get(f"https://{d}/", timeout=5, max_bytes=250_000)
    except Exception:
        return None
    if st != 200:
        return None

    def meta(*names):
        for n in names:
            m = (re.search(r'<meta[^>]+(?:name|property)=["\']' + re.escape(n) + r'["\'][^>]*content=["\']([^"\']{3,400})', b, re.I)
                 or re.search(r'<meta[^>]+content=["\']([^"\']{3,400})["\'][^>]*(?:name|property)=["\']' + re.escape(n) + '["\']', b, re.I))
            if m:
                return _h.unescape(m.group(1)).strip()
        return ""
    title = meta("og:title") or _h.unescape(re.sub(r"\s+", " ", (re.search(r"<title[^>]*>(.*?)</title>", b, re.I | re.S)
                                                                or [None, ""])[1])).strip()
    import urllib.parse as up
    moved = registrable((up.urlparse(final).hostname or d).lower())
    return {"page_title": title[:110], "snippet": meta("description", "og:description")[:220],
            "site_name": meta("og:site_name")[:60], "moved_to": moved if moved != registrable(d) else ""}


def _history_like(toks, joined, recs):
    """Earlier checks whose domain or merchant name looks like the query (typos allowed)."""
    import difflib
    out = {}
    for r in recs:
        d = (r.get("domain") or "").lower()
        if not d:
            continue
        lbl = d.split(".")[0].replace("-", "")
        name = re.sub(r"[^a-z0-9]", "", (r.get("input") or "").lower())
        sim = max(difflib.SequenceMatcher(None, joined, lbl).ratio(),
                  difflib.SequenceMatcher(None, joined, name).ratio() if name else 0)
        if sim >= 0.8 or (len(joined) >= 4 and (joined in lbl or joined in name)):
            out[d] = max(out.get(d, 0), sim)
    return out


def _domain_age(d):
    from merchant_check import get_json, parse_date
    import datetime as _dt
    import time as _t
    for attempt in range(2):
        try:
            r = get_json(f"https://rdap.org/domain/{d}", timeout=25, accept="application/rdap+json, application/json")
            break
        except Exception as e:
            if "429" not in str(e) or attempt:
                return None
            _t.sleep(2.5)
    try:
        ev = {e.get("eventAction"): e.get("eventDate") for e in r.get("events", [])}
        c = parse_date(ev.get("registration"))
        if c:
            return (_dt.datetime.now(c.tzinfo) - c).days
    except Exception:
        pass
    return None


def smart_search(text, records=None):
    """Name / descriptor -> list of candidate merchants with facts, best first.
    Only the name goes out (Wikidata, App Store); then the found domains (RDAP, DNS)."""
    import urllib.parse as up
    from concurrent.futures import ThreadPoolExecutor
    from merchant_check import _name_tokens, _resolves, registrable, NOT_MERCHANT, clean_descriptor
    import history
    query = clean_descriptor(text).strip() or text.strip()
    toks = _name_tokens(text)
    if not toks:
        return query, []
    joined = "".join(toks)
    cand = {}

    def host(u):
        try:
            h = up.urlparse(u if "://" in u else "https://" + u).hostname or ""
        except ValueError:
            return ""
        return registrable(h.lower()) if h else ""

    def add(d, score, src, **info):
        if not d or "." not in d or any(d == x or d.endswith("." + x) for x in NOT_MERCHANT):
            return
        if d.split(".")[0] in ("gov", "go", "gob", "gouv", "edu", "ac", "mil", "co", "com", "org", "net"):
            return                                # public suffix (gov.uk, com.az …), not a merchant site
        lbl = d.split(".")[0].replace("-", "")
        if src in ("Wikidata", "App Store", "Google Play") and not any(t in lbl or lbl in t for t in toks if len(t) >= 3):
            score = 1                             # the name matches, the website does not: keep it low
        c = cand.setdefault(d, {"domain": d, "score": 0, "src": [], "title": "", "desc": "", "facts": []})
        c["score"] += score
        if src not in c["src"]:
            c["src"].append(src)
        for k, v in info.items():
            if v and not c.get(k):
                c[k] = v

    labels = {joined, "-".join(toks), toks[0]}
    if len(toks) >= 2:
        labels.add("".join(toks[-2:]))
    typos = set()
    if len(toks) == 1 and len(joined) >= 5:
        typos = {joined[:i] + joined[i + 1:] for i in range(len(joined))} - {joined}
        typos = {x for x in typos if len(x) >= 4}
    guesses = [f"{x}.com" for x in sorted(typos)] + [f"{l}.{t}" for l in labels if len(l) >= 3 for t in ("com", "net", "io", "app", "co", "az", "org", "shop", "eu")]
    with ThreadPoolExecutor(max_workers=16) as ex:
        f_wd = ex.submit(_wikidata, query)
        f_as = ex.submit(_appstore, query)
        f_gp = ex.submit(_gplay, query)
        res = dict(zip(guesses, ex.map(_resolves, guesses)))
        try:
            wd = f_wd.result()
        except Exception:
            wd = []
        try:
            apps = f_as.result()
        except Exception:
            apps = []
        try:
            gplay = f_gp.result()
        except Exception:
            gplay = []
    for w in wd:
        d = host(w["url"])
        add(d, 6, "Wikidata", title=w["title"], desc=w["desc"], country=w["country"], cc=w["cc"], year=w["year"])
    for a in apps:
        d = host(a["url"])
        nm = re.sub(r"[^a-z0-9]", "", (a["title"] + a["seller"]).lower())
        if d and any(t in nm for t in toks if len(t) >= 3):
            add(d, 4, "App Store", title=a["title"], app=a)
    for a in gplay:
        d = host(a["url"])
        nm = re.sub(r"[^a-z0-9]", "", (a["title"] + a["seller"]).lower())
        if d and any(t in nm for t in toks if len(t) >= 3):
            add(d, 4, "Google Play", title=a["title"], gapp=a)
    for d, ok in res.items():
        if ok:
            if d.split(".")[0] in typos:
                add(registrable(d), 2, "Yazı səhvi?", typo_of=query)
            else:
                add(registrable(d), 1, "DNS")
    recs = records if records is not None else history.load()
    for d, sim in _history_like(toks, joined, recs).items():
        add(registrable(d), 3 if sim >= 0.95 else 2, "Tarixçə")
    for c in cand.values():
        lbl = c["domain"].split(".")[0].replace("-", "")
        if lbl == joined:
            c["score"] += 4
        elif any(len(t) >= 4 and t in lbl for t in toks):
            c["score"] += 2
        prev = [r for r in recs if r.get("domain") == c["domain"]]
        if prev:
            c["history"] = prev[0].get("verdict", "")          # history is newest first
            c["score"] += 1
    import difflib
    for c in cand.values():                       # typo-tolerant: "bolt" ~ "boltt", "wolt" ~ "wollt"
        lbl = c["domain"].split(".")[0].replace("-", "")
        if lbl != joined and len(joined) >= 4 and difflib.SequenceMatcher(None, joined, lbl).ratio() >= 0.85:
            c["score"] += 1
    best = sorted(cand.values(), key=lambda c: -c["score"])[:8]
    with ThreadPoolExecutor(max_workers=8) as ex:
        ages = ex.map(_domain_age, [c["domain"] for c in best[:6]])
        metas = ex.map(_page_meta, [c["domain"] for c in best])
        for c, age in zip(best, ages):
            c["age_days"] = age
        for c, mt in zip(best, metas):
            if not mt:
                c["offline"] = True
                c["score"] -= 4                   # the site does not open: to the bottom, like a search engine
                continue
            c.update({k: v for k, v in mt.items() if v})
            if mt["moved_to"]:                    # bolttaxi.net -> bolt.eu: count it for the real site
                tgt = cand.get(mt["moved_to"])
                if tgt:
                    tgt["score"] += 1
                    c["drop"] = True
            words = re.sub(r"[^a-z0-9]", "", (mt["page_title"] + mt["site_name"]).lower())
            lbl = c["domain"].split(".")[0].replace("-", "")
            if joined and joined in words:
                c["score"] += 2                   # the page itself carries the name
            elif c.get("typo_of") and lbl in words:
                c["score"] += 4                   # "wollt" -> wolt.com, and the page says "Wolt"
            elif any(len(t) >= 4 and t in words for t in toks):
                c["score"] += 1
    best = [c for c in best if not c.get("drop")]
    if best and "Yazı səhvi?" in best[0]["src"] and best[0]["score"] < 4:
        best = [c for c in best if c.get("page_title")] or best
    for c in best:
        if c["src"] == ["DNS"] and (c.get("age_days") or 9999) < 365:
            c["score"] -= 1                       # a young domain that only matches by name: keep it low
    best.sort(key=lambda c: -c["score"])
    online = [c for c in best if not c.get("offline")]
    offline = [c for c in best if c.get("offline")]
    return query, online + offline[:max(0, 3 - len(online))]   # dead sites only when little else was found
