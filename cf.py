"""
Merchant Check — Cloudflare inteqrasiyası (Radar + URL Scanner).

Cloudflare-ə YALNIZ domen / sayt ünvanı göndərilir. URL Scanner skanları "Unlisted" rejimdədir (ictimai siyahıda görünmür).

Token haradan götürülür (birinci tapılan):
  1. Windows mühit dəyişənləri: CLOUDFLARE_API_TOKEN və CLOUDFLARE_ACCOUNT_ID
  2. %LOCALAPPDATA%\\MerchantCheck\\cloudflare.dat — proqramdakı "⚙ Cloudflare" pəncərəsindən saxlanır,
     Windows DPAPI ilə şifrələnir: yalnız həmin Windows istifadəçisi aça bilir. Setup-a və git-ə düşmür.
Token icazələri (yalnız oxuma kifayətdir): Account > URL Scanner > Edit (skan göndərmək üçün), Account > Radar > Read.
"""
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

import netsafe
from pathlib import Path

API = "https://api.cloudflare.com/client/v4"
UA = "MerchantCheck/1.0"


def secrets_file():
    base = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "MerchantCheck"
    base.mkdir(parents=True, exist_ok=True)
    return base / "cloudflare.dat"


# ---------------------------------------------------------------- Windows DPAPI (per-user encryption)
def _dpapi(data, protect):
    import ctypes
    from ctypes import wintypes

    class BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]
    buf = ctypes.create_string_buffer(data, len(data))
    inp, out = BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), BLOB()
    fn = ctypes.windll.crypt32.CryptProtectData if protect else ctypes.windll.crypt32.CryptUnprotectData
    if not fn(ctypes.byref(inp), None, None, None, None, 0x01, ctypes.byref(out)):   # 0x01 = no UI
        raise OSError("DPAPI xətası")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out.pbData)


def save_creds(account_id, token):
    raw = json.dumps({"account_id": account_id.strip(), "token": token.strip()}).encode()
    secrets_file().write_bytes(_dpapi(raw, True))


def delete_creds():
    secrets_file().unlink(missing_ok=True)


def load_creds():
    """(account_id, token, source) or (None, None, None)."""
    tok, acc = os.environ.get("CLOUDFLARE_API_TOKEN"), os.environ.get("CLOUDFLARE_ACCOUNT_ID")
    if tok and acc:
        return acc.strip(), tok.strip(), "mühit dəyişəni"
    f = secrets_file()
    if f.exists():
        try:
            j = json.loads(_dpapi(f.read_bytes(), False))
            if j.get("token") and j.get("account_id"):
                return j["account_id"], j["token"], "şifrəli fayl"
        except Exception:
            pass
    return None, None, None


def enabled():
    return load_creds()[1] is not None


# ---------------------------------------------------------------- HTTP
class CFError(Exception):
    def __init__(self, status, msg):
        super().__init__(f"HTTP {status}: {msg}")
        self.status = status


def _call(method, path, body=None, timeout=15, raw=False, creds=None):
    acc, tok, _ = creds or load_creds()
    if not tok:
        raise CFError(0, "Cloudflare token təyin olunmayıb")
    url = API + path.replace("{account_id}", urllib.parse.quote(acc or ""))
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": f"Bearer {tok}", "User-Agent": UA,
        **({"Content-Type": "application/json"} if data else {})})
    try:
        with netsafe.open_url(req, timeout=timeout) as r:
            payload = r.read(20_000_000)
            return payload if raw else json.loads(payload or b"{}")
    except urllib.error.HTTPError as e:
        try:
            j = json.loads(e.read() or b"{}")
            msg = (j.get("errors") or [{}])[0]
            msg = msg.get("detail") or msg.get("message") or j.get("message") or e.reason
        except Exception:
            msg = e.reason
        raise CFError(e.code, str(msg)[:160]) from None


def verify(account_id, token):
    """Checks a token before saving. Returns a list of what works, e.g. ['Radar', 'URL Scanner']."""
    creds = (account_id.strip(), token.strip(), "test")
    ok, errors = [], []
    try:
        _call("GET", "/radar/ranking/domain/cloudflare.com", creds=creds, timeout=12)
        ok.append("Radar")
    except CFError as e:
        errors.append(f"Radar: {e}")
    try:
        _call("GET", "/accounts/{account_id}/urlscanner/v2/search?" + urllib.parse.urlencode(
            {"q": "page.domain:cloudflare.com", "size": 1}), creds=creds, timeout=15)
        ok.append("URL Scanner")
    except CFError as e:
        errors.append(f"URL Scanner: {e}")
    return ok, errors


# ---------------------------------------------------------------- Radar
def radar_domain(domain):
    j = _call("GET", f"/radar/ranking/domain/{urllib.parse.quote(domain)}")
    det = (j.get("result") or {}).get("details_0") or {}
    return {"rank": det.get("rank"), "bucket": det.get("bucket"),
            "categories": [c.get("name") for c in det.get("categories", []) if c.get("name")]}


# ---------------------------------------------------------------- URL Scanner
def _items(j):
    """Search results come as a list somewhere in the answer; be tolerant about the exact shape."""
    if isinstance(j, list):
        return j
    for key in ("results", "result", "tasks", "items"):
        v = j.get(key) if isinstance(j, dict) else None
        if isinstance(v, list):
            return v
        if isinstance(v, dict):
            inner = _items(v)
            if inner:
                return inner
    return []


def _scan_id(item):
    t = item.get("task") or {}
    return item.get("_id") or item.get("uuid") or t.get("uuid") or item.get("id")


def search(domain, size=10):
    """Scans of this domain: public ones by domain, plus this account's own (unlisted) scans.
    Domains with '-' or digits are not always found by the domain query, so own scans are filtered here."""
    items = []
    for q in (f"page.domain:{domain}", "apikey:me"):
        try:
            items += _items(_call("GET", "/accounts/{account_id}/urlscanner/v2/search?" + urllib.parse.urlencode(
                {"q": q, "size": size if q.startswith("page") else 100})))
        except CFError:
            if q.startswith("page"):
                raise
    out, seen = [], set()
    for it in items:
        sid = _scan_id(it)
        url = (it.get("task") or {}).get("url") or (it.get("page") or {}).get("url") or ""
        host = (urllib.parse.urlparse(url).hostname or "").lower()
        if not (host == domain or host.endswith("." + domain)) or sid in seen:
            continue
        seen.add(sid)
        if sid:
            out.append({"id": sid, "host": host, "time": (it.get("task") or {}).get("time") or it.get("time") or "",
                        "malicious": bool(((it.get("verdicts") or {}).get("overall") or it.get("verdicts") or {})
                                          .get("malicious"))})
    return sorted(out, key=lambda x: x["time"], reverse=True)


def submit(url):
    j = _call("POST", "/accounts/{account_id}/urlscanner/v2/scan",
              {"url": url, "visibility": "Unlisted", "screenshotsResolutions": ["desktop"]})
    return j.get("uuid") or (j.get("result") or {}).get("uuid")


def result(scan_id, wait=40, cancel=None, every=4):
    """Waits for the scan (404 = not finished) and returns the result JSON, or None after `wait` seconds."""
    t0 = time.time()
    while True:
        if cancel is not None and cancel.is_set():
            return None
        try:
            return _call("GET", f"/accounts/{{account_id}}/urlscanner/v2/result/{scan_id}", timeout=15)
        except CFError as e:
            if e.status != 404 or time.time() - t0 > wait:
                if e.status == 404:
                    return None
                raise
        time.sleep(every)


def dom(scan_id):
    return _call("GET", f"/accounts/{{account_id}}/urlscanner/v2/dom/{scan_id}", raw=True, timeout=20).decode(
        "utf-8", "replace")


def screenshot(scan_id, out_path):
    png = _call("GET", f"/accounts/{{account_id}}/urlscanner/v2/screenshots/{scan_id}.png", raw=True, timeout=20)
    Path(out_path).write_bytes(png)
    return Path(out_path)
