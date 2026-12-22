"""Accuracy tests with a fake web: ordinary merchants must not be called phishing, real phishing must still be caught.
Run by tests/run.py (or: python -I tests/check_accuracy.py)"""
import datetime as dt
import json
import os
import socket
import subprocess
import sys
import tempfile
import urllib.error
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")
repo = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent).resolve()
sys.path.insert(0, str(repo))
os.environ["LOCALAPPDATA"] = tempfile.mkdtemp(prefix="mc_acc_")
import merchant_check as m  # noqa: E402
import cf  # noqa: E402
import apikeys  # noqa: E402
import netsafe  # noqa: E402

cf.enabled = lambda: False
apikeys.get = lambda name: None
R = []


def _no_net(*a, **k):
    raise urllib.error.URLError("offline in test")


netsafe.open_url = _no_net
socket.getaddrinfo = lambda host, *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443))]
subprocess.run = lambda *a, **k: (_ for _ in ()).throw(OSError("no nslookup"))
m.Check.tls = lambda self: None

PAGES, AGE_DAYS, LISTED = {}, {}, set()


def fake_http_get(url, timeout=25, accept=None, max_bytes=3_000_000, extra=None):
    if any(x in url for x in ("Phishing.Database", "phish.co.za", "blocklistproject", "disposable")):
        return 200, url, "\n".join([f"phish{i}.example" for i in range(100)] + sorted(LISTED)) + "\n"
    if "rdap.org/domain/" in url:
        days = AGE_DAYS.get(url.rsplit("/", 1)[1], 3000)
        if days is None:
            raise RuntimeError("HTTP 404")
        born = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)
        return 200, url, json.dumps({"events": [{"eventAction": "registration", "eventDate": born.isoformat()}],
                                     "status": ["active"], "entities": []})
    if "data.iana.org" in url:
        return 200, url, '{"services": [[["com","shop","org"], ["x"]]]}'
    host = url.split("://", 1)[1].split("/", 1)[0]
    if host in PAGES:
        return 200, url, PAGES[host]
    raise urllib.error.URLError("offline in test")


m.http_get = fake_http_get


def run(host, page, days=3000, listed=False):
    PAGES[host], AGE_DAYS[host] = page, days
    LISTED.clear()
    if listed:
        LISTED.add(host)
    m._FEED_SETS.clear()
    for f in m.cache_dir().glob("feed_*"):
        f.unlink()
    return m.analyze(host, deep=False, render=False)


def expect(name, c, marks):
    ok = c.verdict[0] in marks
    R.append(ok)
    print(("PASS " if ok else "FAIL ") + f"{name}  [{c.verdict.split(' (')[0]} {c.total} " +
          "; ".join(f"{p:+} {t[:45]}" for p, t in c.findings) + "]")


TEXT = "<p>Telefon, noutbuk, məişət texnikası. Bütün məhsullara rəsmi zəmanət verilir.</p>" * 90
LOGIN = "<form><input type='email' name='email'><input type='password' name='password'></form>"
CONTACT = "<p>Good Shop MMC, info@goodshop.az</p>"
SHOP = (f"<html><title>Good Shop</title><body>{TEXT}{LOGIN}{CONTACT}"
        "<p>Birbank və Leobank kartları ilə hissəli ödəniş. Hədiyyə kartları. Çatdırılma haqqı 5 AZN.</p>"
        "<footer>Verified by Visa, Mastercard SecureCode, 3-D Secure</footer></body></html>")

# ---- ordinary merchants: never PHISHING, normally not SUSPICIOUS either
expect("clean: old shop, login + bank instalments + 3DS logos", run("goodshop.com", SHOP), "✅")
expect("clean: same shop, .az (no RDAP, age unknown)", run("goodshop.az", SHOP, days=None), "✅❔")
expect("clean: same shop, new domain is not PHISHING", run("newshop.com", SHOP, days=100), "✅⚠")
expect("clean: phone login by SMS code + 3DS logos",
       run("smsshop.com", SHOP.replace("</form>", "<input name='sms_code'></form>")), "✅")
expect("clean: isBot() in the code", run("botshop.com", SHOP + "<script>if(isBot(ua)){x()}</script>"), "✅")
expect("clean: 'account has been suspended' only inside a script",
       run("i18nshop.com", SHOP + "<script>var t={a:'Your account has been suspended'}</script>"), "✅")
expect("clean: old site with card + SMS code form needs a person, not PHISHING",
       run("wallet-old.com", SHOP + "<input name='card_number'><input name='otp_code'>"), "⚠")
expect("clean: .az shop with WhatsApp only + gift cards, age unknown",
       run("wa-shop.az", SHOP.replace(CONTACT, "<a href='https://wa.me/994'>WhatsApp</a>"), days=None), "✅❔")
c = m.Check("many-weak.com")
c.findings = [(10, "a"), (10, "b"), (15, "c"), (20, "d"), (15, "e")]
c.data = {"html": "x", "feed_hits": [], "age_days": 400}
c.score()
expect("clean: weak signals alone never add up to PHISHING", c, "⚠")

# ---- real phishing: must stay PHISHING
KB = "<html><title>Kapital Bank</title><body><form><input name='card_number'><input name='cvv'></form></body></html>" + " " * 300
expect("phishing: listed in a phishing feed", run("listed-bad.com", SHOP, listed=True), "❌")
expect("phishing: new domain, card + SMS code", run("pay-check.com", KB.replace("cvv", "otp_code"), days=5), "❌")
expect("phishing: age unknown, card + SMS code", run("pay-check.az", KB.replace("cvv", "otp_code"), days=None), "❌")
expect("phishing: new domain imitating a bank, login form",
       run("kapitalbank-giris.com", "<title>Giriş</title>" + LOGIN + "x" * 300, days=4), "❌")
expect("phishing: old domain imitating a bank, card + SMS code",
       run("kapitalbank-kart.com", KB.replace("cvv", "otp_code"), days=3000), "❌")
expect("phishing: fake 3-D Secure page on a new domain",
       run("acs-check.shop", "<title>Təsdiq</title><p>Verified by Visa. SMS kodu daxil edin</p>"
                             "<form><input name='otp'></form>" + "x" * 300, days=3), "❌")
expect("suspicious: bank name in the title of a foreign domain", run("kredit-onlayn.com", KB, days=800), "⚠❌")
expect("suspicious: Telegram-only new site with gift bait",
       run("hediyye-ver.shop", "<title>Hədiyyə</title><p>Hədiyyə qazandınız</p><a href='https://t.me/x'>yaz</a>" + "x" * 300,
           days=3), "⚠❌")

# ---- the site's own old name is not "another site"
if hasattr(m, "same_site_title"):
    for old, new, want in [
            ("Əsas ::: PAŞABank", "PAŞA Bank | Biznes və Fərdi Bank Xidmətləri", True),
            ("İrşad Electronics", "Irshad | Telefon və aksesuarlar", True),
            ("Joe's Fishing Blog", "Cheap Luxury Watches", False),
            ("Magic Wedding Photos", "Crypto Invest Pro", False)]:
        ok = m.same_site_title(old, new) == want
        R.append(ok)
        print(("PASS " if ok else "FAIL ") + f"title: «{old}» / «{new}» same={want}")
else:
    R.append(False)
    print("FAIL title comparison helper is missing")
print(f"\n{sum(R)}/{len(R)} passed")
sys.exit(0 if all(R) else 1)
