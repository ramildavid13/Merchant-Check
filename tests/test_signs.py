"""signs.py and the ready-made rules: every fraud scenario is found, and an honest page that looks like it is not."""
import base64
import re
import socket
import struct
import sys
import time
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import merchant_check as m  # noqa: E402
import rules  # noqa: E402
import signs  # noqa: E402

CARD = '<form><input name="card_number" placeholder="Kart nömrəsi"><input name="cvv" placeholder="CVV">'
LOGIN = '<form><input name="email"><input type="password" name="pass"></form>'
PHONE = '<form><input name="name"><input type="tel" name="phone"></form>'
SHOP = ("<title>Lola geyim mağazası</title><p>Paltar və ayaqqabı satışı. Çatdırılma 1-3 gün. Lola MMC, Bakı, Nizami 10. "
        "info@lola.com, +994 12 555 55 55</p>")


def points(page, host="new-site.com", title="", fresh=True):
    return max([p for p, _ in signs.page_signs(page, host, title, fresh)], default=0)


PROOF = {        # name: (scam page, an honest page that looks like it). The command in the first one is harmless on purpose
    "clickfix": ("<title>Verify you are human</title><p>Press Windows key + R, then Ctrl + V and press Enter</p>"
                 "<script>navigator.clipboard.writeText('cmd /c echo test')</script>",
                 "<title>Docs</title><p>Press Windows key + R to verify the setup</p><code>cmd /c echo test</code>"
                 "<script>navigator.clipboard.writeText(btn.dataset.code)</script>"),
    "balance": (CARD + '<input name="balance" placeholder="Kartın balansı"></form>',
                CARD + "</form><p>Kartınızın balansı kifayət etməlidir</p>"),
    "fin": (CARD + '<input name="fin" placeholder="FIN kod"></form>', CARD + '<input name="final_price"></form>'),
    "receive": (CARD + "</form><p>Pulu almaq üçün kart məlumatlarını yazın</p>",
                CARD + "</form><p>Sifarişi ödəyin. " + "Paltar və ayaqqabı. " * 400 + "</p>"),
    "support": ("<p>Windows Defender alert: your computer is blocked. Call +1 888 555 01 02 33</p><script>"
                "document.documentElement.requestFullscreen()</script>",
                "<p>Is your computer infected? We repair laptops. Call +1 888 555 01 02 33</p>"),
    "drainer": ("<p>Mint</p><script>const x = inferno_drainer; drainWallet(a)</script>", "<p>Sink drainer basket, 5 AZN</p>"),
    "letters": ("<title>P\u0430yP\u0430l</title>" + LOGIN, "<title>PayPal qəbul edirik</title>" + LOGIN),
    "copied": ("<!-- saved from url=(0024)https://www.dhl.com/az/home.html -->" + CARD + "</form>",
               "<!-- saved from url=(0024)https://www.old-site.com/ -->" + CARD + "</form>"),
}


def test_scenarios_that_are_proof():
    for name, (bad, good) in PROOF.items():
        t = m.page_title(bad)
        assert points(bad, title=t) >= 45, (name, signs.page_signs(bad, "new-site.com", t, True))
        assert points(good, title=m.page_title(good)) < 40, (name, signs.page_signs(good, "new-site.com", "", True))
    assert points(PROOF["balance"][0], fresh=False) == 45                 # proof does not depend on the age
    assert points(PROOF["receive"][1], fresh=False) == 0


def test_scenarios_on_new_sites_only():
    for page in ("<p>$FLR airdrop: claim your tokens</p><button>Connect Wallet</button>",
                 "<p>SOCAR investisiya layihəsi: qeydiyyatdan keçin</p>" + PHONE,
                 "<p>Ayda 5000 AZN qazan!</p>" + PHONE, "<p>Spin the wheel!</p>" + PHONE,
                 "<p>Like videos and get paid $50</p>",
                 '<link rel="canonical" href="https://www.dhl.com/track">' + CARD + "</form>",
                 CARD + "</form>" + '<img src="https://kapitalbank.az/a.png">' * 3):
        found = signs.page_signs(page, "new-site.com", "", True)
        assert found and max(p for p, _ in found) < 40, (page[:60], found)              # a sign, never proof
        assert not signs.page_signs(page, "new-site.com", "", False), page[:60]           # an established site: nothing
    assert not signs.page_signs(SHOP + CARD + "</form>", "lola.com", "Lola geyim mağazası", True)
    assert not signs.page_signs("<p>SOCAR investisiya layihələri</p>" + PHONE, "socar.az", "SOCAR", True)


def test_hidden_layers_are_read_and_never_freeze():
    form = "<html><body>" + CARD + '<input name="otp"></form></body></html>'
    b64 = base64.b64encode(form.encode()).decode()
    twice = base64.b64encode(f'<script>document.write(atob("{b64}"))</script>'.encode()).decode()
    for page in (f'<script>document.write(unescape("{urllib.parse.quote(form)}"))</script>',
                 f'<script>document.write(atob("{b64}"))</script>', f'<iframe src="data:text/html;base64,{b64}"></iframe>',
                 f'<script>x(atob("{twice}"))</script>'):
        assert any(m.form_fields(x)["otp"] for x in signs.hidden_layers(page)), page[:60]
    assert not signs.hidden_layers('<script>var logo = atob("' + "QUJD" * 100 + '")</script>')       # ordinary data
    slow = []
    for bad in ("%41", "unescape('", "atob('" + "A" * 50, "%", "<img src=", "<form ", "call 1", "win ", "Ayda 1", "curl ", "<link "):
        big = bad * (300_000 // len(bad))
        for page in (big, "unescape('" + big, "<script>" + big + "</script>"):
            t0 = time.monotonic()
            signs.hidden_layers(page)
            signs.page_signs(page, "x.com", big[:200], True)
            if time.monotonic() - t0 > 5:
                slow.append((bad, page[:12], round(time.monotonic() - t0, 1)))
    assert not slow, slow


def test_domain_names():
    m._KNOWN.add("wolt.com")
    for host, want in (("paypal.com.verify-id.top", 35), ("e-gov.az.login.xyz", 35), ("wolt.com.az-pay.info", 35),
                       ("dhl.com-track.info", 35), ("x7f9k2p4q8.top", 10), ("xkzvbnmtrw.com", 10), ("a.b.c.d.shop-x.com", 10),
                       ("paypal.com", 0), ("www.paypal.com", 0), ("shop.trendyol.com", 0), ("azercell.com", 0), ("kontakt.az", 0),
                       ("bakuelectronics.az", 0), ("360training.com", 0), ("4u2shop.com", 0), ("com-tur.az", 0)):
        got = max([p for p, _ in signs.domain_signs(host, True)], default=0)
        assert got == want, (host, got)
    assert not signs.domain_signs("x7f9k2p4q8.top", False)


def test_security_dns_verdicts():
    real, cf, q9 = signs.dns_query, signs.RESOLVERS["Cloudflare"], signs.RESOLVERS["Quad9"]
    m._KNOWN.add("famous.com")
    ok, zero, none = (0, ["5.5.5.5"], 0), (0, ["0.0.0.0"], 0), (3, [], 0)

    def guard(host, answers):
        def fake(server, name, timeout=2.0):
            if answers is None:
                raise OSError("no answer")
            return ok if server == signs.PLAIN_DNS else answers[server]
        signs.dns_query = fake
        c = m.Check(host)
        c.data.update(_blocked=False, _private=False)
        c.dns_guard()
        return c
    try:
        for host, a, b, pts in (("bad.top", zero, none, 45), ("one.top", zero, ok, 30), ("good.com", ok, ok, 0),
                                ("new.com", (3, [], 1), (3, [], 1), 0),            # really unknown there: not a block
                                ("famous.com", zero, ok, 0), ("famous.com", zero, none, 30)):
            c = guard(host, {cf: a, q9: b})
            assert sum(p for p, _ in c.findings) == pts, (host, c.findings)
        c = guard("good.com", None)                       # the network does not let DNS out: nothing is claimed
        assert not c.findings and "dns_guard" not in c.data
    finally:
        signs.dns_query = real


def test_dns_answer_is_parsed():
    class Sock:
        def __init__(self, *a): pass
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def settimeout(self, t): pass
        def connect(self, a): pass
        def send(self, d): self.q = d
        def recv(self, n): return Sock.make(self.q)
    real = signs.socket.socket
    signs.socket.socket = Sock
    try:
        rr = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton("1.2.3.4")
        Sock.make = lambda q: q[:2] + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0) + q[12:] + rr
        assert signs.dns_query("1.1.1.1", "shop.com") == (0, ["1.2.3.4"], 0)
        for bad in (lambda q: q[:2] + struct.pack(">HHHHH", 0x8180, 1, 5, 0, 0) + q[12:] + rr, lambda q: b"xx" + q[2:], lambda q: b""):
            Sock.make = bad
            try:
                signs.dns_query("1.1.1.1", "shop.com")
            except OSError:
                continue
            raise AssertionError("a broken answer was accepted")
    finally:
        signs.socket.socket = real


def rule_hits(host, page, age=20):
    c = m.Check(host)
    txt = m.strip_tags(m.strip_code(page))
    c.data.update(html=page, title=m.page_title(page), age_days=age, emails=m.EMAIL_RE.findall(txt), companies=m.extract_companies(txt))
    f = rules.facts(c)
    return {b["id"] for b in rules.BUILTIN if rules.matches(rules.clean(b), f)}


def test_ready_made_rules_find_their_scheme():
    for want, host, page in (
            ("b-n-bank", "kapitalbank-online.top", SHOP), ("b-n-state", "kompensasiya-az.com", PHONE), ("b-n-market", "tap-az-pay.com", SHOP),
            ("b-t-parcel", "a1.com", CARD + "</form>Bağlamanız anbardadır"), ("b-t-fine", "a1.com", "Ödənilməmiş cərimə var" + PHONE),
            ("b-t-loan", "a1.com", "Zaminsiz kredit 5 dəqiqəyə" + PHONE), ("b-t-suspend", "a1.com", "Your page will be deleted"),
            ("b-t-aid", "a1.com", "Birdəfəlik yardım 500 AZN" + PHONE), ("b-t-receive", "a1.com", CARD + "</form>Ödənişi qəbul et"),
            ("b-t-support", "a1.com", "<title>Coinbase Live Chat Support Number</title>"), ("b-t-mixer", "a1.com", "<title>Best Bitcoin Mixer</title>"),
            ("b-t-aitrade", "a1.com", "<title>Nexo | AI Trading Platform | Official</title>"), ("b-t-casino", "a1.com", "Onlayn kazino, 100% bonus"),
            ("b-s-freecard", "shop1.pages.dev", CARD + "</form>"), ("b-s-nocontact", "a1.com", CARD + "</form>"),
            ("b-s-week", "a1.com", LOGIN), ("b-t-double", "a1.com", "Send BTC to the address and get 2x")):
        got = rule_hits(host, page, age=3)
        assert want in got, (want, got)


def test_ready_made_rules_leave_honest_sites_alone():
    contacts = "<p>Lola MMC, Lola LLC, info@lola.com</p>"
    assert not rule_hits("lola.com", SHOP + contacts + CARD + "</form>", age=200)                      # a new honest shop
    everything = " ".join(v for b in rules.BUILTIN for c in b["conditions"] for v in rules.values(c["value"]))
    for host in ("kapitalbank.az", "azercell.com", "trezor.io", "lalafo.az"):
        got = rule_hits(host, f"<title>{everything[:3000]}</title>{everything}" + CARD + LOGIN, age=4000)
        assert not got, (host, got)                       # an established site never matches, whatever it says


def test_every_rule_needs_a_new_site_and_has_a_translation():
    import i18n
    for b in rules.BUILTIN:
        r = rules.clean(b)
        assert any(c["field"] in ("fresh", "age") for c in r["conditions"]), b["id"]
        for c, d in zip(r["conditions"], b["conditions"]):
            assert len(rules.values(c["value"])) == len(rules.values(d["value"])), b["id"]      # nothing was cut off
        assert r["action"] == "points" and r["points"] <= 25
        for lang in ("en", "ru"):
            assert i18n.tr(b["name"], lang) != b["name"], b["name"]
    assert len({b["id"] for b in rules.BUILTIN}) == len(rules.BUILTIN) >= 60


def test_new_texts_are_translated():
    import i18n
    texts = [t for bad, _ in PROOF.values() for _, t in signs.page_signs(bad, "new-site.com", m.page_title(bad), True)]
    texts += [t for h in ("paypal.com.verify-id.top", "dhl.com-track.info", "x7f9k2p4q8.top", "a.b.c.d.shop-x.com")
              for _, t in signs.domain_signs(h, True)]
    for t in texts:
        for lang in ("en", "ru"):
            left = re.sub(r"«[^»]*»|`[^`]*`", "", i18n.tr(t, lang))
            assert not re.search("[əğışƏĞİŞ]", left), (lang, i18n.tr(t, lang))


def test_drop_network():
    real = m._cached_text
    m._cached_text = lambda *a, **k: '{"cidr":"203.0.113.0/24","sblid":"S1"}\n{"type":"metadata"}\n'
    try:
        assert m.drop_net("203.0.113.9") == "203.0.113.0/24" and not m.drop_net("93.184.216.34") and not m.drop_net("bad")
    finally:
        m._cached_text = real
