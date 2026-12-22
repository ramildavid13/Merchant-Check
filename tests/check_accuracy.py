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
import signs  # noqa: E402

cf.enabled = lambda: False
apikeys.get = lambda name: None
R = []


def _no_net(*a, **k):
    raise urllib.error.URLError("offline in test")


netsafe.open_url = _no_net
signs.dns_query = _no_net                         # the security DNS is never asked in tests
socket.getaddrinfo = lambda host, *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443))]
subprocess.run = lambda *a, **k: (_ for _ in ()).throw(OSError("no nslookup"))
m.Check.tls = lambda self: None

PAGES, AGE_DAYS, LISTED, SOFT, JUMPS, DOWN = {}, {}, set(), set(), {}, set()


def fake_http_get(url, timeout=25, accept=None, max_bytes=3_000_000, extra=None):
    if "warninglists" in url:
        return 200, url, json.dumps({"list": ["famous.com"] + [f"top{i}.com" for i in range(60)]}, indent=1)
    if "polkadot-js" in url:
        return 200, url, json.dumps({"allow": [], "deny": [f"dot{i}.example" for i in range(60)] +
                                     ["mooo.com", "metam\u0105sk.io"]}, indent=1, ensure_ascii=False)
    if "scam-database" in url:
        return 200, url, json.dumps([f"drain{i}.example" for i in range(60)] + ["listed-drainer.com"], indent=1)
    if "scamblocklist" in url:
        return 200, url, "\n".join(["# hosts"] + [f"0.0.0.0 scam{i}.example" for i in range(60)] + ["0.0.0.0 listed-scam.com"])
    if "drop_v4" in url:
        return 200, url, "\n".join('{"cidr":"%d.0.2.0/24","sblid":"SBL1"}' % i for i in range(100, 160))
    if "phishunt" in url:
        return 200, url, "\n".join(f"https://hunt{i}.example/login" for i in range(99)) + "\nhttps://www.listed-hunt.com/a/b\n"
    if "cert.pl" in url or "-onlydomains" in url:
        return 200, url, "\n".join(f"cert{i}.example" for i in range(100)) + "\n"
    if "destroylist" in url or "ShadowWhisperer" in url:
        return 200, url, "\n".join([f"soft{i}.example" for i in range(100)] + sorted(SOFT)) + "\n"
    if url in JUMPS:
        return 200, JUMPS[url], fake_http_get(JUMPS[url])[2]
    if url.endswith(".manifest.txt"):
        return 200, url, "phishing-domains-ACTIVE1.txt\nphishing-domains-ACTIVE1.txt\nphishing-domains-ACTIVE2.txt\n"
    if url in DOWN:
        return 403, url, "<html>403</html>"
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
    if url in PAGES:
        return 200, url, PAGES[url]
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


def paste(text, soft=()):
    """Checks a pasted address as it is (pages and ages are set before)."""
    SOFT.clear()
    SOFT.update(soft)
    LISTED.clear()
    m._FEED_SETS.clear()
    for f in [*m.cache_dir().glob("feed_*"), *m.cache_dir().glob("known_*")]:
        f.unlink()
    return m.analyze(text, deep=False, render=False)


def fact(name, cond, info=""):
    R.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + f"{name}  [{info}]")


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
expect("phishing: a new site in a phishing feed", run("listed-bad.com", SHOP, days=200, listed=True), "❌")
expect("clean: an old ordinary shop still in a feed (hacked once): by hand", run("listed-old.com", SHOP, listed=True), "⚠")
expect("phishing: an old site in a feed that asks for card + code",
       run("listed-old2.com", SHOP + "<input name='card_number'><input name='otp_code'>", listed=True), "❌")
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

# ---------------------------------------------------------------- checks taken from other open projects
PLAIN = f"<html><title>Good Shop</title><body>{TEXT}{CONTACT}</body></html>"
CARD = "<input name='card_number'><input name='cvv'>"
PAGES.update({"goodshop.com": SHOP, "famous.com": PLAIN, "listed.com": PLAIN})

# 1 site builders
c = run("kapitalbank-login.weeblysite.com", "<title>Giris</title>" + LOGIN)
expect("builder: bank name on weeblysite is not trusted", c, "⚠❌")
fact("builder: the platform's age is not used", c.data.get("age_days") is None and not any(p < 0 for p, _ in c.findings))
expect("builder clean: a small shop on a builder", run("goodshop.jimdosite.com", PLAIN), "✅❔")

# 2 short links
JUMPS["https://bit.ly/abc"] = "https://evil-pay.com/card"
PAGES["evil-pay.com"], AGE_DAYS["evil-pay.com"] = f"<title>Odenis</title><form>{CARD}<input name='otp_code'></form>", 4
c = paste("https://bit.ly/abc")
expect("short link: the site behind it is checked", c, "❌")
fact("short link: domain is the target", c.domain == "evil-pay.com", c.domain)
JUMPS["https://bit.ly/shop"] = "https://goodshop.com/x"
expect("short link clean: leads to an ordinary shop", paste("bit.ly/shop"), "✅")
expect("short link: a dead link is never REAL", paste("https://bit.ly/dead"), "❔")
fact("short link: g.co in a card statement text is not a link", not m.is_short_link("GOOGLE *APP G.CO/HELPPAY#"))

# 3 brands
for host, want in (("netflix-odenis.com", True), ("faceb00k-login.com", True), ("instagram-verify-help.com", True),
                   ("instagrarn.com", True), ("steamcommunlty.com", True), ("binance-airdrop.net", True),
                   ("finance.com", False), ("google.de", False), ("telegraf.az", False), ("netflix.az", False),
                   ("steam-cleaning-baku.az", False), ("killedbygoogle.com", False), ("whatsapp-crm.com", False),
                   ("facebook.com", False), ("microsoft.com", False), ("amazonaws.com", False), ("bigbank.ee", False),
                   ("birbamk.az", True), ("amazon-verify.com", True), ("modern-shop.az", False), ("returns.com", False)):
    c = m.Check(host)
    c.brand()
    fact(f"brand: {host} imitation={want}", any(p >= 30 for p, _ in c.findings) == want, str(c.findings)[:90])

# 4 forms that post elsewhere
for name, form, want in (
        ("card to an unknown site", f"<form action='https://collect-x.ru/a'>{CARD}</form>", ["kart"]),
        ("password to an unknown site", "<form action='//collect-x.ru/a'><input type=password></form>", ["parol"]),
        ("card to a payment company", f"<form action='https://checkout.stripe.com/p'>{CARD}</form>", []),
        ("card to the bank's gateway", f"<form action='https://mpi.azericard.com/x'>{CARD}</form>", []),
        ("own subdomain", f"<form action='https://pay.goodshop.com/x'>{CARD}</form>", []),
        ("own name in another zone", f"<form action='https://goodshop.az/x'>{CARD}</form>", []),
        ("newsletter to a mail service", "<form action='https://x.list-manage.com/s'><input name=email></form>", []),
        ("relative address", f"<form action='/pay'>{CARD}</form>", [])):
    got = [w for w, _ in m.foreign_forms(form, "https://goodshop.com/")]
    fact(f"form: {name}", got == want, str(got))
expect("form clean: old shop whose login posts elsewhere",
       run("oldlogin.com", PLAIN + "<form action='https://sso-x.com/a'><input type=password></form>"), "✅")

# 5 hacked WordPress
AGE_DAYS["hacked.com"] = 4000
PAGES["hacked.com"] = PLAIN
PAGES["https://hacked.com/wp-content/uploads/bank/"] = f"<title>Sign in</title>{LOGIN}"
expect("wordpress: login form in a system folder", paste("https://hacked.com/wp-content/uploads/bank/"), "❌")
PAGES["https://hacked.com/wp-login.php"] = LOGIN
expect("wordpress clean: the normal login page", paste("https://hacked.com/wp-login.php"), "✅")

# 6 recovery phrase
seed = "<textarea placeholder='Enter your 12-word recovery phrase'></textarea>"
expect("seed phrase: a new site asks for it", run("wallet-sync.com", seed, days=5), "❌")
expect("seed phrase clean: an article only mentions it",
       run("cryptoblog.com", PLAIN + "<p>Never share your seed phrase or recovery phrase.</p><input name='search'>"), "✅")

# 7 hidden redirect, Cloudflare warning
c = run("jumper.com", "<meta http-equiv='refresh' content='0;url=https://other-x.com/a'>", days=1000)
fact("redirect: a meta refresh to another site is reported", c.data.get("page_jump") == "other-x.com", str(c.findings)[:120])
c = run("bigshop.com", PLAIN + "<script>if(x){location.href='https://other-x.com'}</script>")
fact("redirect clean: a link inside a normal page's script", not c.data.get("page_jump"))
c = run("flagged.com", "<html><title>Suspected phishing site | Cloudflare</title></html>")
expect("cloudflare warning page", c, "❌")

# 8 the @ trick
c = paste("https://paypal.com@evil-pay2.com/login")
fact("@ trick is reported", c.domain == "evil-pay2.com" and any("@" in t for _, t in c.findings), str(c.findings)[:100])
fact("@ trick clean: an e-mail address", not m.Check("john.smith@goodshop.com").shown_host and
   not m.Check("https://goodshop.com/@user.name").shown_host)

# 9, 10 the extra list and the well-known sites
AGE_DAYS["listed.com"] = 3000
expect("extra list only: check by hand", paste("listed.com", soft=["listed.com"]), "⚠")
AGE_DAYS["famous.com"] = 3000
SOFT.clear()
LISTED.add("famous.com")
m.FEEDS = {k: v for k, v in m.FEEDS.items() if k != "BlockList Project"}
m._FEED_SETS.clear()
for f in m.cache_dir().glob("feed_*"):
    f.unlink()
expect("very popular site in a list is not PHISHING at once", m.analyze("famous.com", deep=False, render=False), "⚠")
fact("a customer page on a platform is never well-known", not m.known_good("famous.github.io"))

# 11 lookalike domains
import lookalike  # noqa: E402
names = [n for n, _ in lookalike.variants("abb-bank.az")]
fact("lookalike: typical imitations are made", {"abb-bank.com", "abb-bank-login.com", "abbbank.az"} <= set(names), len(names))
fact("lookalike: official domains are left out", "abb-bank.az" not in names and len(names) <= lookalike.MAX_NAMES)
real = lookalike._resolve
lookalike._resolve = lambda n: ["1.2.3.4"] if n in ("abb-bank.com", "abbbank.az") else []
fact("lookalike: only existing ones are shown", {r["domain"] for r in lookalike.search("https://www.abb-bank.az/x")} == {"abb-bank.com", "abbbank.az"})
lookalike._resolve = lambda n: ["1.2.3.4"]
try:
    lookalike.search("abb-bank.az")
    fact("lookalike: a network that answers everything is noticed", False)
except ValueError:
    fact("lookalike: a network that answers everything is noticed", True)
lookalike._resolve = real

sets = m.feed_sets()
fact("json list is read, a platform itself is left out", "dot7.example" in sets["polkadot-js"] and
     "mooo.com" not in sets["polkadot-js"])
fact("a name with foreign letters is found by its punycode", "metam\u0105sk.io".encode("idna").decode() in sets["polkadot-js"])
for code, name, cats in (("5816", True, ["games"]), ("0742", True, None), ("3058", True, ["travel"]), ("3999", None, None),
                         ("0001", False, None), ("_source", False, None)):
    if name is not None:
        fact(f"mcc {code}", bool(m.mcc_name(code)) == name and m.mcc_cats(code) == cats, m.mcc_name(code))
for code, want in (("0742", "Veterinary"), ("0001", "belə MCC siyahıda yoxdur")):
    c = m.Check(f"goodshop.com mcc {code}")
    c.data["all_text"] = "vet clinic"
    c.mcc_match()
    fact(f"mcc {code} in the result", want in c.deep["MCC uyğunluğu"][0] and not c.findings, c.deep["MCC uyğunluğu"][0][:80])

base = m.FEEDS["Phishing.Database"].rsplit("/", 1)[0]
for f in m.cache_dir().glob("feed_*"):
    f.unlink()
got = m._cached_text("feed_Phishing.Database.txt", m.FEEDS["Phishing.Database"])
fact("list in parts: both parts are joined", got.count("phish7.example") == 2 and "\n\n" not in got)
(m.cache_dir() / "feed_Phishing.Database.txt").unlink()
DOWN.add(base + "/phishing-domains-ACTIVE2.txt")
got = m._cached_text("feed_Phishing.Database.txt", m.FEEDS["Phishing.Database"])
fact("list in parts: a missing part means the spare address, never half a list", got.count("phish7.example") == 1)
DOWN.add(m.FEED_FALLBACK["Phishing.Database"])
(m.cache_dir() / "feed_Phishing.Database.txt").unlink()
fact("list: both addresses refuse", m._cached_text("feed_Phishing.Database.txt", m.FEEDS["Phishing.Database"]) == "")

# ---- a page made to freeze the check: 300 000 characters of one broken tag (the old code needed minutes)
import time  # noqa: E402
for bad in ("<", "<meta ", "<form ", "<link rel=icon ", "<title>", "a"):
    big = bad * (300_000 // len(bad))
    t0 = time.monotonic()
    m.strip_tags(big), m.page_jump(big), m.page_title(big), m.KIT_PHP_RE.search(big), m.EMAIL_RE.findall(big)
    m.foreign_forms(big, "https://x.com/"), m.seed_form(big), m.form_fields(big), m.parse_url(big), m.extract_domain(big)
    fact(f"hostile page is quick: {bad!r}", time.monotonic() - t0 < 5, f"{time.monotonic() - t0:.1f} s")
fact("tags and titles are still read", m.strip_tags("<p>a</p> 1 < 2").split() == ["a", "1", "<", "2"] and
     m.page_title("<html><TITLE lang=az>Good Shop</TITLE>") == "Good Shop" and
     m.EMAIL_RE.findall("Mail: info@good-shop.co.uk, x") == ["info@good-shop.co.uk"])

for name, dom, want in (("another page for the browser", "<title>Bank login</title><p>x</p>", True),
                        ("the same page", "<title>Good Shop - home</title><p>x</p>", False)):
    c = m.Check("goodshop.com")
    c.data.update(html=PLAIN, dom=dom, title="Good Shop", age_days=3000)
    c.fakeshop()
    fact(f"cloaking: {name}", any("cloaking" in t for _, t in c.findings) == want, str(c.findings)[:80])

# ---- found on live phishing pages (December 2026)
AGE_DAYS["google.com"] = 10000
PAGES["sites.google.com"] = "<title>Google Sites</title>" + TEXT
PAGES["https://sites.google.com/view/coinbase-help"] = "<title>Coinbase Pro Exchange - Google Sites</title><p>Sign in</p>"
c = paste("https://sites.google.com/view/coinbase-help")
expect("live: a page on sites.google.com does not get Google's age", c, "⚠❔")
ok_age = c.data.get("age_days") is None and not any(p < 0 for p, _ in c.findings)
fact("live: ... and no trust points", ok_age, str(c.findings)[:100])
expect("live: a closed page on sites.google.com", paste("https://sites.google.com/view/closed-one"), "❔✅")
expect("live: Meta Center on workers.dev with a login",
       run("info-0b2d.2122244.workers.dev", "<title>Meta Center</title>" + LOGIN, days=None), "⚠❌")
expect("live: an unknown page on free hosting is never REAL", run("abc123.pages.dev", PLAIN, days=None), "❔")
expect("live: new wallet page", run("rabby-w1.com", "<title>Rabby Wallet</title>" + LOGIN, days=5), "❌")
for title, host, want in (("Coinbase - Sign In", "x-y.com", True), ("Coinbase - Sign In", "coinbase.com", False),
                          ("How to connect MetaMask wallet to your shop", "blog.com", False),
                          ("Amazon login", "amazon.de", False), ("Telegram bot for your support team | Botly", "botly.com", True),
                          ("Good Shop - login", "goodshop.com", False), ("Outlook on business 2027 - Daily News", "news.com", True)):
    fact(f"title: {title} @ {host}", bool(m.title_brand(title, host)) == want, m.title_brand(title, host))
expect("live clean: new shop whose title starts with Telegram", run("botly.com", "<title>Telegram support bot</title>" + PLAIN, days=200), "✅⚠")
expect("live clean: old site with such a title", run("oldbotly.com", "<title>Telegram support bot</title>" + PLAIN), "✅")
SOFT.clear()
SOFT.add("evilpages.com/one/login")
AGE_DAYS["evilpages.com"] = 3000
PAGES["evilpages.com"] = PLAIN
m._FEED_SETS.clear()
for f in m.cache_dir().glob("feed_*"):
    f.unlink()
fact("list: one bad page is not the whole site", not m.analyze("evilpages.com", deep=False, render=False).data["feed_hits"])
fact("list: the bad page itself is found", bool(m.analyze("https://evilpages.com/one/login", deep=False, render=False).data["feed_hits"]))

for host, want in (("institutoamazonico.edu.pe", False), ("amazonia-tours.com", False), ("amazon-login.com", True),
                   ("amazonsupport.net", True), ("amazonassistance.com", True), ("amazonia-amazon-login.com", True)):
    c = m.Check(host)
    c.brand()
    fact(f"brand: {host}", any("Brend" in t for _, t in c.findings) == want, str(c.findings)[:80])

# ---- rdap.org is busy: the zone's own registry answers; "not registered" is never asked twice
asked = []
real = m.get_json, m._cached_json


def busy(url, **k):
    asked.append(url)
    if "rdap.org" in url:
        raise RuntimeError("HTTP 404" if "gone" in url else "HTTP 429")
    return {"ldhName": "x"}


m.get_json, m._cached_json = busy, lambda *a, **k: {"services": [[["com"], ["https://rdap.registry.example/com/v1/"]]]}
fact("rdap: busy -> registry", m.rdap_lookup("shop.com") == {"ldhName": "x"} and
     asked[-1] == "https://rdap.registry.example/com/v1/domain/shop.com", str(asked))
for host in ("gone.com", "shop.az"):
    asked.clear()
    try:
        m.rdap_lookup(host)
        ok = False
    except RuntimeError:
        ok = len(asked) == 1
    fact(f"rdap: {host} is not asked twice", ok, str(asked))
m.get_json, m._cached_json = real

expect("live: a site its hosting closed", run("closed-1.com", "<title>This service is suspended. Powered by X</title>" + TEXT), "❔")
expect("live clean: a shop that writes about suspended things",
       run("lampshop.com", "<title>Suspended ceilings and lamps | Lamp shop</title>" + PLAIN), "✅")

# ---- fraud scenarios, new lists and title brands (December 2026)
SCAM = '<input name="card_number"><input name="cvv"><input name="balance" placeholder="Kartın balansı">'
expect("scenario: a card form that asks for the balance", run("pay-x1.com", "<title>Ödəniş</title><form>" + SCAM + "</form>", days=10), "❌")
expect("scenario clean: an old shop with the same words", run("oldshop1.com", PLAIN + "<p>balance, FIN, receive payment</p>"), "✅")
expect("scenario: new airdrop page", run("flr-x1.com", "<title>FLR</title><p>Airdrop: claim your tokens</p><p>Connect Wallet</p>", days=20), "⚠")
expect("scenario clean: a new honest shop", run("newshop1.com", PLAIN, days=120), "✅")
expect("list: ScamSniffer is read (soft list)", run("listed-drainer.com", PLAIN), "⚠")
m._FEED_SETS.clear()
PAGES["https://listed-hunt.com/a/b"], PAGES["listed-hunt.com"], AGE_DAYS["listed-hunt.com"] = PLAIN, PLAIN, 3000
expect("list: phishunt page is read (soft list)", m.analyze("https://listed-hunt.com/a/b", deep=False, render=False), "⚠")


def held(status, a=(), host="held-1.shop"):
    c = m.Check(host)
    c.data.update(status=status, dns={"A": list(a)}, age_days=405, feed_hits=[])
    c.score()
    return c


PAY = "<form><input name='card_number'><input name='cvv'></form>"
PAGES["oldstore-1.shop"], AGE_DAYS["oldstore-1.shop"] = PLAIN, 900
PAGES["https://oldstore-1.shop/ChatGPT/"] = "<title>ChatGPT Plus - update your payment method</title><p>Your plan</p>" + PAY
PAGES["https://oldstore-1.shop/blog/gpt"] = "<title>ChatGPT login problems explained</title>" + PLAIN
expect("hacked shop: a ChatGPT payment page in a folder", paste("https://oldstore-1.shop/ChatGPT/"), "⚠❌")
expect("hacked shop clean: the shop itself", run("oldstore-1.shop", PLAIN, days=900), "✅")
expect("hacked shop clean: an article about ChatGPT", paste("https://oldstore-1.shop/blog/gpt"), "✅")
for host, want in (("chatgpt-billing.com", True), ("openai-login.top", True), ("chatgpt.com", False), ("chatgptguide.com", False)):
    c = m.Check(host)
    c.brand()
    fact(f"brand: {host}", any("Brend" in t for _, t in c.findings) == want, str(c.findings)[:80])
expect("registration: a domain its registrar switched off", held("client hold, client transfer prohibited"), "⚠")
expect("registration: ... or the registry", held("serverHold"), "⚠")
for name, c in (("a site that works", held("client hold", ["1.2.3.4"])), ("ordinary locks", held("client transfer prohibited, client delete prohibited"))):
    fact(f"registration clean: {name}", not any("söndürülüb" in t for _, t in c.findings), str(c.findings))
for lang in ("en", "ru"):
    import i18n
    fact(f"registration: text in {lang}", not set("əğış") & set(i18n.tr(held("client hold").findings[0][1], lang)), i18n.tr(held("client hold").findings[0][1], lang))
expect("list: DurableNapkin hosts format is read (soft list)", run("listed-scam.com", PLAIN), "⚠")
for title, host, want in (("coolboy - Roblox", "g5-x.lu", True), ("coolboy - Roblox", "roblox.com", False), ("Netflix", "x-1.com", True),
                          ("Coinbase\u00ae Extension | Coinbase Wallet", "x-1.com", True), ("KuC\u014din login", "x-1.com", True),
                          ("Lola shop | Bakı", "lola.com", False), ("How we use Google", "blog-x.com", False)):
    fact(f"title: {title} @ {host}", bool(m.title_brand(title, host)) == want, m.title_brand(title, host))

print(f"\n{sum(R)}/{len(R)} passed")
sys.exit(0 if all(R) else 1)
