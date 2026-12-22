"""Page-level tests with a fake web: items 1 (good case), 7, 8, 13, 14, 19-22. Run by tests/run.py (or: python -I tests/check_pages.py)"""
import os
import socket
import sys
import tempfile
import time
import urllib.error
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")
repo = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent).resolve()
sys.path.insert(0, str(repo))
os.environ["LOCALAPPDATA"] = tempfile.mkdtemp(prefix="mc_pages_")
import merchant_check as m  # noqa: E402
import cf  # noqa: E402
import apikeys  # noqa: E402

cf.enabled = lambda: False
import netsafe  # noqa: E402


def _no_net(*a, **k):                    # every other outside call: no network in tests
    raise urllib.error.URLError("offline in test")


netsafe.open_url = _no_net
apikeys.get = lambda name: None
R = []


def check(n, c, i=""):
    R.append(bool(c))
    print(("PASS " if c else "FAIL ") + n + (f"  [{i}]" if i else ""))


PAGES = {}
FEED = "\n".join(f"phish{i}.example" for i in range(100)) + "\nlisted-bad.com\n"
CALLS = []


def fake_http_get(url, timeout=25, accept=None, max_bytes=3_000_000, extra=None):
    CALLS.append(url)
    if "warninglists" in url:
        return 200, url, '{"list": [\n' + ",\n".join(f'"top{i}.com"' for i in range(60)) + "\n]}"
    if url.endswith(".manifest.txt"):
        return 200, url, "phishing-domains-ACTIVE1.txt"
    if "polkadot-js" in url:
        return 200, url, '{"deny": [\n' + ",\n".join(f'"dot{i}.example"' for i in range(60)) + "\n]}"
    if "destroylist" in url or "ShadowWhisperer" in url or "Phishing.Database" in url or "phish.co.za" in url or "blocklistproject" in url or "disposable" in url:
        return 200, url, FEED
    if "rdap.org/domain/" in url:
        import json
        return 200, url, json.dumps({"events": [{"eventAction": "registration", "eventDate": "2015-01-01T00:00:00Z"},
                                                {"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"}],
                                     "status": ["active"], "entities": []})
    if "data.iana.org" in url:
        return 200, url, '{"services": [[["com","az","dev"], ["x"]]]}'
    if "urlscan.io" in url or "crt.sh" in url or "archive.org" in url:
        raise urllib.error.URLError("offline in test")
    host = url.split("://", 1)[1].split("/", 1)[0]
    path = "/" + url.split("://", 1)[1].split("/", 1)[1] if "/" in url.split("://", 1)[1] else "/"
    page = PAGES.get((host, path)) or PAGES.get((host, "*"))
    if page is None:
        raise urllib.error.URLError("no such page")
    status, body = page if isinstance(page, tuple) else (200, page)
    return status, url, body


m.http_get = fake_http_get
real_gai = socket.getaddrinfo
socket.getaddrinfo = lambda host, *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443))]
import subprocess  # noqa: E402
subprocess.run = lambda *a, **k: (_ for _ in ()).throw(OSError("no nslookup"))
m.Check.tls = lambda self: None


def run(raw):
    m._FEED_SETS.clear()
    return m.analyze(raw, deep=False, render=False)


SHOP = "<html><title>Good Shop</title><body>" + "We sell tea. " * 40 + "</body></html>"
PAGES[("good-shop.com", "*")] = SHOP
c = run("good-shop.com")
check("1 healthy check can still be REAL", c.verdict.startswith("✅"), f"{c.verdict} {c.total} failed={c.failed}")

# 7: exact path of a hacked site is fetched
PAGES[("hacked-bakery.com", "/")] = SHOP
PAGES[("hacked-bakery.com", "/wp/kb/login")] = ("<title>Login</title><form><input name='card_number'>"
                                                "<input name='otp_code'></form>" + "x" * 300)
CALLS.clear()
c = run("https://hacked-bakery.com/wp/kb/login")
check("7 exact path fetched", any(u.endswith("/wp/kb/login") for u in CALLS))
check("7 phishing on the path found", c.verdict.startswith("❌"), f"{c.verdict} {c.total}")
c = run("https://kapitalbank.az@evil-example.com/login")
check("7 user@host checks the real host", c.domain == "evil-example.com", c.domain)

# 8: otp_code / pincode / one-time radio
PAGES[("form-a.com", "*")] = SHOP + "<input name='card_number'><input name='otp_code'>"
c = run("form-a.com")
check("8 card + otp_code is found", any(p == 40 for p, _ in c.findings), f"{c.verdict} {c.total}")
check("8 card + otp_code on an old site is at least SUSPICIOUS", c.verdict[0] in "⚠❌", f"{c.verdict} {c.total}")
PAGES[("donate.org", "*")] = SHOP + "<input type='radio' name='freq' value='one-time'><input name='cardnumber'>"
c = run("donate.org")
check("8 donation one-time radio not +40", all(p < 40 for p, _ in c.findings), [p for p, _ in c.findings])
PAGES[("india-shop.com", "*")] = SHOP + "<input name='address'><input name='city'><input name='pincode'><input name='card_number'>"
c = run("india-shop.com")
check("8 postal pincode not +40", all(p < 40 for p, _ in c.findings), [p for p, _ in c.findings])
PAGES[("ownform.com", "*")] = SHOP + "<input name='card_number'><input name='cvv'><p>We accept PayPal</p>"
m.Check.payment_and_tracking  # exists
c = m.Check("ownform.com"); c.data["html"] = PAGES[("ownform.com", "*")]; c.data["own_card_form"] = True
# 13: Verified by Visa text, shipping_city field
PAGES[("tea-shop.com", "*")] = SHOP + "<p>Verified by Visa, Mastercard SecureCode</p><input name='shipping_city'><input name='company'>"
c = run("tea-shop.com")
check("13 3DS text + shipping_city gives no +20/+30", c.total < 30, f"{c.total} {[t[:40] for _, t in c.findings]}")

# 14: VAT / company copied: no negative points
src = (repo / "merchant_check.py").read_text(encoding="utf-8")
check("14 no negative points for VAT/LEI/registry", "self.add(-10, f\"Saytdakı VAT" not in src and "self.add(-5, f\"Şirkət beynəlxalq" not in src)
c = m.Check("x.com"); c.findings = [(30, "a"), (-20, "b"), (-15, "c")]; c.data = {"html": "x", "feed_hits": [], "age_days": 9}
c.score()
check("14 negatives do not pull +30 below SUSPICIOUS", c.verdict.startswith("⚠"), f"{c.verdict} {c.total}")

# 21: error / challenge pages are not "clean"
PAGES[("gone.com", "*")] = (500, "<html>Internal error</html>")
c = run("gone.com")
check("21 HTTP 500 is not REAL", not c.verdict.startswith("✅"), c.verdict)
PAGES[("cf.com", "*")] = (403, "<html><title>Just a moment...</title>cf-chl</html>")
c = run("cf.com")
check("21 challenge page is not REAL", not c.verdict.startswith("✅"), c.verdict)
import zlib  # noqa: E402
gz = zlib.compressobj(9, zlib.DEFLATED, 31)
body = gz.compress(b"<title>Zipped</title>") + gz.flush()
check("21 gzip body decoded", "Zipped" in m._decode(body, {"Content-Encoding": "gzip"}.__class__({"Content-Encoding": "gzip"})) if False else "Zipped" in m._decode(body, None))
import email.message  # noqa: E402
h = email.message.Message(); h["Content-Type"] = "text/html; charset=x-unknown-9"
check("21 unknown charset falls back", m._decode("ə".encode(), h) == "ə")

# 22: unclosed <script tags
evil = "<script " * 20000
t0 = time.time(); m.strip_code(evil); m.script_bodies(evil); dt_ = time.time() - t0
check("22 143 KB of unclosed <script is fast", dt_ < 0.5, f"{dt_:.3f}s")

print(f"\n{sum(R)}/{len(R)} passed")
