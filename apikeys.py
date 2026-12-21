"""
Merchant Check — pulsuz təhdid kəşfiyyatı API-ları: urlscan.io, abuse.ch (URLhaus + ThreatFox), AbuseIPDB,
Google Safe Browsing, AlienVault OTX.
Shodan InternetDB açarsız işləyir, burada saxlanmır.

Bu servislərə YALNIZ domen və ya saytın IP ünvanı göndərilir.

Açarlar haradan götürülür (birinci tapılan):
  1. Windows mühit dəyişənləri: URLSCAN_API_KEY, ABUSECH_AUTH_KEY, ABUSEIPDB_API_KEY, GSB_API_KEY, OTX_API_KEY
  2. %LOCALAPPDATA%\\MerchantCheck\\apikeys.dat — proqramdakı "⚙ API açarları" pəncərəsindən saxlanır,
     Windows DPAPI ilə şifrələnir (yalnız həmin Windows istifadəçisi aça bilir). Setup-a və git-ə düşmür.
"""
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import netsafe
from cf import _dpapi

UA = "MerchantCheck/1.0"

SERVICES = {
    "urlscan": {"title": "urlscan.io", "env": "URLSCAN_API_KEY", "site": "urlscan.io → Settings & API → API Keys",
                "gives": "köhnə skanlarda səhifənin kodu (DOM), daha çox axtarış limiti"},
    "abusech": {"title": "abuse.ch (URLhaus + ThreatFox)", "env": "ABUSECH_AUTH_KEY",
                "site": "auth.abuse.ch → giriş → Optional → Auth-Key",
                "gives": "zərərli URL və phishing / malware infrastrukturu bazaları"},
    "abuseipdb": {"title": "AbuseIPDB", "env": "ABUSEIPDB_API_KEY", "site": "abuseipdb.com → Account → API → Create Key",
                  "gives": "saytın IP ünvanına gələn şikayətlər (fraud, hücum, spam)"},
    "gsb": {"title": "Google Safe Browsing", "env": "GSB_API_KEY",
            "site": "console.cloud.google.com → Safe Browsing API → Enable → Credentials → API key",
            "gives": "Google-un phishing və zərərli sayt siyahısı (Chrome-un qırmızı xəbərdarlığı)"},
    "otx": {"title": "AlienVault OTX", "env": "OTX_API_KEY", "site": "otx.alienvault.com → Settings → OTX Key",
            "gives": "domen haqqında təhdid hesabatları (pulse), əlaqəli zərərli fayllar"},
}


def secrets_file():
    base = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "MerchantCheck"
    base.mkdir(parents=True, exist_ok=True)
    return base / "apikeys.dat"


def _load_file():
    f = secrets_file()
    if f.exists():
        try:
            return json.loads(_dpapi(f.read_bytes(), False))
        except Exception:
            return {}
    return {}


def get(name):
    """The key for a service, or None."""
    env = os.environ.get(SERVICES[name]["env"])
    if env:
        return env.strip()
    return _load_file().get(name) or None


def source(name):
    if os.environ.get(SERVICES[name]["env"]):
        return "mühit dəyişəni"
    return "şifrəli fayl" if _load_file().get(name) else None


def save(name, key):
    data = _load_file()
    data[name] = key.strip()
    secrets_file().write_bytes(_dpapi(json.dumps(data).encode(), True))


def delete(name):
    data = _load_file()
    data.pop(name, None)
    if data:
        secrets_file().write_bytes(_dpapi(json.dumps(data).encode(), True))
    else:
        secrets_file().unlink(missing_ok=True)


# ---------------------------------------------------------------- HTTP
class APIError(Exception):
    def __init__(self, status, msg=""):
        super().__init__(f"HTTP {status}" + (f": {msg}" if msg else ""))
        self.status = status


def call(url, headers=None, data=None, json_body=None, timeout=20):
    h = {"User-Agent": UA, "Accept": "application/json"}
    h.update(headers or {})
    body = None
    if json_body is not None:
        body = json.dumps(json_body).encode()
        h["Content-Type"] = "application/json"
    elif data is not None:
        body = urllib.parse.urlencode(data).encode()
        h["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=body, headers=h, method="POST" if body is not None else "GET")
    try:
        with netsafe.open_url(req, timeout=timeout) as r:
            raw = r.read(5_000_000).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        msg = ""
        try:
            msg = e.read(2000).decode("utf-8", errors="replace")[:160]
        except Exception:
            pass
        raise APIError(e.code, msg) from None
    try:
        return json.loads(raw)
    except ValueError:
        return raw


# ---------------------------------------------------------------- services
def urlscan_headers():
    k = get("urlscan")
    return {"API-Key": k} if k else {}


def urlscan_dom(uuid):
    """Saved page code of an existing urlscan scan (read only, no new scan)."""
    req = urllib.request.Request(f"https://urlscan.io/dom/{uuid}/", headers={"User-Agent": UA, **urlscan_headers()})
    try:
        with netsafe.open_url(req, timeout=20) as r:
            return r.read(3_000_000).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        raise APIError(e.code) from None


def urlhaus_host(host):
    return call("https://urlhaus-api.abuse.ch/v1/host/", headers={"Auth-Key": get("abusech")}, data={"host": host})


def threatfox_search(term):
    return call("https://threatfox-api.abuse.ch/api/v1/", headers={"Auth-Key": get("abusech")},
                json_body={"query": "search_ioc", "search_term": term, "exact_match": False})


def abuseipdb_check(ip):
    j = call("https://api.abuseipdb.com/api/v2/check?" + urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90}),
             headers={"Key": get("abuseipdb")})
    return (j or {}).get("data") or {}


GSB_TYPES = ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"]


def gsb_lookup(urls):
    """Google Safe Browsing v4 Lookup API. Only the URLs are sent. Returns the list of matches ([] = clean)."""
    body = {"client": {"clientId": "merchantcheck", "clientVersion": "1.0"},
            "threatInfo": {"threatTypes": GSB_TYPES, "platformTypes": ["ANY_PLATFORM"],
                           "threatEntryTypes": ["URL"], "threatEntries": [{"url": u} for u in urls]}}
    j = call("https://safebrowsing.googleapis.com/v4/threatMatches:find?key=" + urllib.parse.quote(get("gsb") or ""),
             json_body=body)
    return (j or {}).get("matches") or [] if isinstance(j, dict) else []


def otx_domain(domain):
    """AlienVault OTX: pulses (threat reports) that mention the domain + allow-list validation."""
    return call(f"https://otx.alienvault.com/api/v1/indicators/domain/{urllib.parse.quote(domain)}/general",
                headers={"X-OTX-API-KEY": get("otx") or ""}, timeout=25)


def internetdb(ip):
    """Shodan InternetDB: open ports, tags, known vulnerabilities. No key. None when Shodan has nothing."""
    try:
        j = call(f"https://internetdb.shodan.io/{ip}")
    except APIError as e:
        if e.status == 404:
            return None
        if "<html" in str(e).lower() or "<!doctype" in str(e).lower():
            raise Blocked() from None
        raise
    if not isinstance(j, dict):                          # an HTML page instead of JSON: a web filter answered
        raise Blocked()
    return j


class Blocked(Exception):
    """The bank's web filter blocked the service."""


def verify(name, key):
    """Tests a key with a harmless request. Returns (ok, message)."""
    old = os.environ.get(SERVICES[name]["env"])
    os.environ[SERVICES[name]["env"]] = key.strip()       # use the new key for this test only
    try:
        if name == "urlscan":
            j = call("https://urlscan.io/user/quotas/", headers=urlscan_headers())
            ok = isinstance(j, dict) and ("limits" in j or "source" in j)
            return ok, "işləyir" if ok else "gözlənilməz cavab"
        if name == "abusech":
            j = urlhaus_host("example.com")
            ok = isinstance(j, dict) and j.get("query_status") in ("ok", "no_results")
            return ok, "işləyir" if ok else f"cavab: {(j or {}).get('query_status') if isinstance(j, dict) else j}"[:120]
        if name == "abuseipdb":
            abuseipdb_check("1.1.1.1")
            return True, "işləyir"
        if name == "gsb":
            gsb_lookup(["http://example.com/"])
            return True, "işləyir"
        if name == "otx":
            j = call("https://otx.alienvault.com/api/v1/user/me", headers={"X-OTX-API-KEY": get("otx") or ""})
            ok = isinstance(j, dict) and bool(j.get("username"))
            return ok, "işləyir" if ok else "açar qəbul olunmadı"
    except APIError as e:
        return False, ("açar qəbul olunmadı" if e.status in (401, 403) else str(e))[:160]
    except Exception as e:
        return False, str(e)[:160]
    finally:
        if old is None:
            os.environ.pop(SERVICES[name]["env"], None)
        else:
            os.environ[SERVICES[name]["env"]] = old
    return False, "naməlum servis"


def import_team_keys(folder=None):
    """Team Setup: team_keys.json (keys the team lead shared) is moved into this user's encrypted files and deleted.
    A key the user already saved is kept."""
    import cf
    f = Path(folder or Path(__file__).resolve().parent) / "team_keys.json"
    if not f.exists():
        return []
    done = []
    try:
        keys = json.loads(f.read_text(encoding="utf-8"))
        c = keys.pop("cloudflare", None)
        if c and c.get("token") and not cf.load_creds()[1]:
            cf.save_creds(c.get("account_id", ""), c["token"])
            done.append("Cloudflare")
        for name, k in keys.items():
            if name in SERVICES and k and not get(name):
                save(name, k)
                done.append(SERVICES[name]["title"])
    finally:
        f.unlink(missing_ok=True)                       # never leave the plain keys on disk
    return done
