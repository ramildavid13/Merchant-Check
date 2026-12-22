"""
Merchant Check — fırıldaq ssenarilərinin əlamətləri (signs).
Səhifənin mətnindən və kodundan, domenin adından hazır fırıldaq ssenarilərini tanıyır. Heç bir kod işlədilmir,
heç nə göndərilmir: yalnız artıq oxunmuş səhifə mətni yoxlanır.

Səhv həyəcanın qarşısı: PROOF (45) yalnız həqiqi saytın heç vaxt etmədiyi işdir (kartın balansını soruşmaq, pul almaq
üçün CVV istəmək, ziyarətçiyə Win+R əmri işlətdirmək). Qalan əlamətlər yalnız yeni domendə və ya pulsuz hostinqdə sayılır.
"""
import base64
import html
import random
import re
import socket
import struct
import urllib.parse

import merchant_check as m

PROOF = "Fırıldaq ssenarisi: "          # every proof-level finding starts with this (merchant_check.PAGE_SIGN)
FRESH_DAYS = 365

# ---------------------------------------------------------------- hidden page layers
_LAYER = re.compile(r"(?:unescape|decodeURIComponent|decodeURI)\(\s*([\"'`])([^\"'`\\]{80,})\1|"
                    r"atob\(\s*([\"'`])([A-Za-z0-9+/=\s]{120,})\3|"
                    r"data:text/html[^,\"'<>]{0,40};base64,([A-Za-z0-9+/=]{120,})", re.I)


def hidden_layers(page, limit=8):
    """HTML that the page keeps encoded (unescape, atob, data:) and writes out in the browser: decoded, not executed."""
    out, src = [], page or ""
    for _ in range(2):                               # a layer inside a layer
        found = []
        for x in _LAYER.finditer(src[:3_000_000]):
            try:
                if x.group(2):
                    t = urllib.parse.unquote(x.group(2), errors="replace") if "%" in x.group(2) else ""
                else:
                    raw = re.sub(r"\s", "", x.group(4) or x.group(5))
                    t = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8", "replace")
                    if re.match(r"(?:%[0-9a-fA-F]{2}){5}", t):
                        t = urllib.parse.unquote(t, errors="replace")
            except (ValueError, TypeError):
                continue
            if re.search(r"<(?:form|input|html|body|script|iframe|div)\b", t, re.I) or m.TG_API_RE.search(t):
                found.append(t[:1_000_000])
            if len(out) + len(found) >= limit:
                break
        if not found:
            break
        out += found
        src = "\n".join(found)
    return out


# ---------------------------------------------------------------- the domain name
def _official():
    out = set()
    for group in (m.BRANDS, m.OFFICIAL_SITES, m.GLOBAL_BRANDS):
        for v in group.values():
            out.update(v)
    return out


FAKE_ZONE = re.compile(r"^(?:com|gov|net|org|az|ru|tr|ge|co)-[a-z0-9]{2,20}$")


def domain_signs(host, fresh):
    """[(points, text)] from the name alone."""
    host, out = (host or "").lower().strip("."), []
    if not host or re.fullmatch(r"[\d.]+|.*:.*", host):
        return out
    reg, suffix = m.registrable(host), m.public_suffix(host)
    subs = host[:-len(reg) - 1].split(".") if host != reg else []
    label = reg.split(".")[0]
    official = _official()
    for i in range(len(subs)):                       # paypal.com.verify-id.top, e-gov.az.login.xyz
        for j in (2, 3):
            part = ".".join(subs[i:i + j])
            if len(subs[i:i + j]) == j and (part in official or m.known_good(part)) and part != reg \
                    and part.split(".")[0] != label and part not in m.SHARED_HOSTS:
                out.append((35, f"Rəsmi ünvan başqa domenin içində gizlədilib: `{part}` yazılıb, amma əsl domen `{reg}`-dir"))
                break
        if out:
            break
    if not out and FAKE_ZONE.match(label) and subs and subs[-1] not in ("www", "m") and fresh:
        out.append((35, f"Domen rəsmi ünvan kimi oxunsun deyə bölünüb: `{subs[-1]}.{label.split('-')[0]}` kimi görünür, "
                        f"amma əsl domen `{reg}`-dir"))
    if fresh and not label.startswith("xn--"):
        letters = re.sub(r"[^a-z]", "", label)
        digits = sum(ch.isdigit() for ch in label)
        cons = max((len(x) for x in re.findall(r"[bcdfghjklmnpqrstvwxz]+", letters)), default=0)
        swaps = len(re.findall(r"(?<=[a-z])\d|(?<=\d)[a-z]", label))
        if len(label) >= 9 and (cons >= 6 and len(letters) >= 9 or digits >= 3 and swaps >= 4):
            out.append((10, f"Domen adı təsadüfi hərf / rəqəm yığınıdır: `{label[:40]}`"))
        if len(subs) >= 4 and suffix:
            out.append((10, f"Ünvanda həddən çox subdomain var ({len(subs)}): real domen gözdən gizlədilir"))
    return out


# ---------------------------------------------------------------- the page
_CMD = re.compile(r"powershell(?:\.exe)?\s+[-\w]|\bmshta(?:\.exe)?\s+\S|cmd(?:\.exe)?\s*/c|\bmsiexec\s+/|\bbitsadmin\b|"
                  r"\bcertutil\b.{0,40}http|curl\s[^\"'`]{0,200}\|\s*(?:ba)?sh\b|\biex\s*\(|Invoke-Expression", re.I)
_CLIP = re.compile(r"clipboard\.writeText|execCommand\(\s*[\"']copy", re.I)
_RUNBOX = re.compile(r"\bwin(?:dows)?\s*(?:key|button|logo)?\s*\+?\s*(?:[^\w]{0,12})r\b|\bctrl\s*\+?\s*v\b.{0,200}\benter\b|"
                     r"open (?:the )?(?:terminal|run dialog)", re.I | re.S)
_HUMAN = re.compile(r"not a robot|(?:are|you'?re|you are) (?:a )?human|verif(?:y|ication)|captcha|robot deyil|не робот", re.I)
_BALANCE = re.compile(r"\b(?:card ?balance|current ?balance|account ?balance|balance|balans|qal[ıi]q|остаток|баланс|bakiye)\b", re.I)
_FIN = re.compile(r"\bfin(?: ?k?od[u]?)?\b|\bfin ?code\b|фин ?код", re.I)
_RECEIVE = re.compile(
    r"pulu?(?:nuzu)? (?:almaq|qəbul et)|ödənişi? (?:almaq|qəbul et)|vəsaiti? (?:almaq|qəbul)|məbləği? (?:almaq|qəbul)|"
    r"получ(?:ить|ение|ите) (?:денег|деньги|средств\w*|оплат\w*|перевод\w*|выплат\w*)|"
    r"(?:receive|get|accept) (?:your |the )?(?:payment|funds|money|payout|transfer)|parayı al|ödemeyi al", re.I)
_SUPPORT = re.compile(
    r"(?:your|this) (?:computer|pc|windows|mac|device|system).{0,60}(?:infected|blocked|locked|disabled|compromised)|"
    r"windows (?:defender|firewall|security).{0,40}(?:alert|warning|blocked|detected)|"
    r"(?:trojan|spyware|pegasus).{0,40}(?:alert|detected|found)|"
    r"(?:kompüteriniz|cihazınız).{0,40}(?:virus|bloklan)|(?:ваш компьютер|устройство).{0,40}(?:заблокирован|заражен)", re.I)
_CALL = re.compile(r"(?:call|contact|zəng|позвоните|dial).{0,80}?\+?\d[\d\s().-]{8,17}\d", re.I | re.S)
_TRAP = re.compile(r"requestFullscreen|webkitRequestFullScreen|onbeforeunload|<audio\b[^>]{0,200}autoplay|keyboard\.lock|"
                   r"navigator\.vibrate", re.I)
_DRAIN = re.compile(r"(?:inferno|pink|angel|monkey|venom|ms|pussy|medusa|ace|cerberus|rainbow)[\s_-]?drainer|"
                    r"drainer[_-]?(?:config|settings|id|key)|seaport[_-]?drain|drain(?:All|Wallet|Tokens|Nft)s?\s*\(", re.I)
_CONNECT = re.compile(r"connect (?:your )?wallet|cüzdanı? (?:qoş|bağla)|подключ(?:ить|ите) кошел", re.I)
_AIRDROP = re.compile(r"\bairdrop\b|claim (?:your )?(?:\$?[a-z]{2,8} )?(?:tokens?|rewards?|allocation|airdrop|nft)|"
                      r"check (?:your )?eligib|migrat\w+ (?:your )?tokens?|token migration|wallet (?:validation|rectif|synchroni)", re.I)
_BIGNAME = re.compile(r"\bsocar\b|azərneft|azerneft|neft fondu|\bsofaz\b|\bbp azerbaijan|\bbp azərbaycan|gazprom|газпром|"
                      r"kapital bank|abb bank|pasha bank|mərkəzi bank|elon musk|илон маск|\btesla\b|prezident|президент|"
                      r"tinkoff|тинькофф", re.I)
_INVEST = re.compile(r"investisiya|sərmayə|passiv gəlir|инвест\w+|пассивн\w+ доход|invest(?:ment|ing)? platform|trading platform|"
                     r"auto-?trading|quantum ai|immediate (?:edge|connect|momentum)|yatırım platform", re.I)
_EARN = re.compile(
    r"(?:gündə|ayda|həftədə|gün ərzində)[^.]{0,40}\d[\d\s.,]{0,12}\s?(?:azn|manat|₼|\$|usd|dollar)[^.]{0,30}(?:qazan|gəlir)|"
    r"(?:qazan|gəlir)[^.]{0,40}(?:gündə|ayda|həftədə)[^.]{0,30}\d[\d\s.,]{0,12}\s?(?:azn|manat|₼|\$)|"
    r"(?:зарабатыва\w+|доход|заработ\w+)[^.]{0,40}\d[\d\s.,]{0,12}\s?(?:₽|руб|\$|манат|azn)[^.]{0,20}"
    r"(?:в день|в неделю|в месяц|ежедневно)|"
    r"(?:earn|make)[^.]{0,30}[$€£]\s?\d[\d,]*[^.]{0,20}(?:a day|per day|daily|per week|weekly)", re.I)
_TASKJOB = re.compile(r"(?:like|subscribe|bəyən|abunə ol|лайк\w*|подпис\w*)[^.]{0,60}(?:earn|get paid|qazan|pul al|зарабатыва\w+|"
                      r"получа\w+)[^.]{0,40}(?:\$|azn|manat|₽|руб|money|pul)|"
                      r"task commission|tapşırıq(?:lar)?[^.]{0,30}(?:komissiya|qazan)", re.I)
_SPIN = re.compile(r"spin (?:the )?wheel|çarxı? (?:fırlat|çevir)|крут(?:и|ите) (?:колесо|барабан)|колесо фортуны|"
                   r"you(?:'ve| have) (?:been selected|won)|qalib oldunuz|вы выиграли|"
                   r"congratulations[^.]{0,40}(?:won|winner|selected)", re.I)
_DEVTOOLS = re.compile(r"(?:keyCode|which|\.key)\s*={2,3}\s*(?:123|[\"']F12[\"'])|disable-?devtool|devtools-?detect", re.I)
_NOMENU = re.compile(r"oncontextmenu\s*=\s*[\"']?\s*return false|addEventListener\(\s*[\"']contextmenu[\"']", re.I)
_SAVED = re.compile(r"saved from url=\(\d+\)\s*https?://([^/\s>]+)|mirrored from\s+(?:https?://)?([a-z0-9.-]+\.[a-z]{2,})|"
                    r"Page saved with SingleFile[^>]{0,40}?url:\s*https?://([^/\s>]+)", re.I | re.S)
_TEMPLATE = re.compile(r"lorem ipsum dolor|your (?:company|store|shop) name|\binfo@(?:example|yourdomain|yourstore|domain)\.com|"
                       r"123 (?:main|fake) st(?:reet)?\b|\b234[ )-]*567[ -]*8\d{2,3}\b|123[- ]456[- ]7890", re.I)
_LATIN, _OTHER = re.compile(r"[a-z]", re.I), re.compile(r"[\u0370-\u03ff\u0400-\u04ff]")
_ZERO = re.compile(r"\w[\u200b\u2060\ufeff]\w")
# widgets, maps, pixels, payment badges: honest sites load pictures and scripts from these too
_NO_HOTLINK = {"google.com", "google.az", "googleapis.com", "facebook.com", "fb.com", "messenger.com", "t.me", "telegram.org",
               "telegram.me", "instagram.com", "whatsapp.com", "tiktok.com", "paypal.com", "paypal.me", "visa.com",
               "mastercard.com", "booking.com", "spotify.com", "apple.com", "amazon.com", "trendyol.com", "discord.com",
               "discord.gg", "goldenpay.az", "azericard.com", "microsoft.com", "live.com", "million.az", "m10.az",
               "asan.gov.az", "temu.com"}


def _input_words(page):
    out = []
    for tag in re.findall(r"<(?:input|textarea|select)\b[^>]{0,2000}>", page or "", re.I):
        if re.search(r"\btype\s*=\s*[\"']?(?:hidden|submit|button|image|checkbox|radio)", tag, re.I):
            continue
        out.append(" ".join(m._field_words(html.unescape(v)) for _, v in re.findall(
            r"\b(name|id|placeholder|aria-label)\s*=\s*[\"']([^\"']{0,120})[\"']", tag, re.I)))
    return out


def fake_letters(text):
    """'PаyPal' written with a Cyrillic а: the famous name it imitates, or ''."""
    names = set(m.BRANDS) | set(m.GLOBAL_BRANDS)
    for w in re.findall(r"[^\W\d_]{4,30}", text or ""):
        if _LATIN.search(w) and _OTHER.search(w):
            skel = w.lower().translate(m.CONFUSABLE)
            hit = next((n for n in names if len(n) >= 5 and n in skel), "")
            if hit:
                return hit
    return ""


def page_signs(page, host, title="", fresh=False):
    """[(points, text)]: what this page does that an honest site does not."""
    page = (page or "")[:4_000_000]
    if not page.strip():
        return []
    out = []
    ff = m.form_fields(page)
    text = html.unescape(m.strip_tags(m.strip_code(page)))
    text = re.sub(r"[ \t\r\f\v]+", " ", text)[:300_000]
    code = "\n".join(m.script_bodies(page))[:3_000_000]
    words = _input_words(page)
    card = ff["card"] or ff["cvv"]
    asks = ff["sensitive"] or m.seed_form(page)
    phone = any(re.search(r"\b(?:phone|tel|telefon|mobile|nömrə|телефон)\b", w) for w in words) or \
        bool(re.search(r"<input\b[^>]{0,500}type\s*=\s*[\"']?tel\b", page, re.I))
    reg = m.registrable(host)
    official = _official()

    # ---- proof: an honest site never does this
    if _CMD.search(code) and _CLIP.search(code) and _RUNBOX.search(text) and _HUMAN.search(text + " " + title):
        out.append((45, PROOF + "saxta «robot deyiləm» yoxlaması ziyarətçiyə kompüterində əmr işlətdirir (ClickFix, virus yükləmə)"))
    if ff["card"] and ff["cvv"] and any(_BALANCE.search(w) for w in words):
        out.append((45, PROOF + "forma kart nömrəsi və CVV ilə yanaşı kartın balansını soruşur"))
    if ff["cvv"] and any(_FIN.search(w) for w in words):
        out.append((45, PROOF + "forma CVV ilə yanaşı FIN kodu istəyir"))
    got = _RECEIVE.search(text)
    if ff["card"] and ff["cvv"] and got and (fresh or len(text) < 6000):
        out.append((45, PROOF + f"pul ALMAQ üçün kartın CVV kodunu istəyir («{got.group(0)[:40]}»), halbuki pul almaq üçün "
                    "CVV heç vaxt lazım deyil"))
    if _SUPPORT.search(text) and _CALL.search(text) and _TRAP.search(page) and len(text) < 20_000:
        out.append((45, PROOF + "saxta virus xəbərdarlığı ekranı bağlamağa qoymur və telefona zəng etdirir (saxta texniki dəstək)"))
    drain = _DRAIN.search(code)
    if drain:
        out.append((45, PROOF + f"kodda kripto cüzdan boşaldan proqramın izi var («{drain.group(0)[:30]}»)"))
    fake = fake_letters(title) or (fake_letters(text[:20_000]) if asks else "")
    if fake and reg not in official:
        out.append((45 if asks else 30, (PROOF if asks else "") +
                    f"məşhur ad ({fake}) oxşar yad hərflərlə yazılıb ki, filtrlər tanımasın"))

    # ---- a copy of somebody else's page
    copied = _SAVED.search(page[:20_000]) or _SAVED.search(page[-5000:])
    if copied:
        src = m.registrable(next(g for g in copied.groups() if g).lower())
        if src and src != reg and src.split(".")[0] != reg.split(".")[0]:
            if (src in official or m.known_good(src)) and asks:
                out.append((45 if fresh else 25, (PROOF if fresh else "") + f"köçürülmüş səhifə (mənbə: {src}) məlumat istəyir"))
            elif fresh:
                out.append((15, f"Səhifə başqa saytdan köçürülüb: {src}"))
    if fresh and asks:
        canon = re.search(r"<link\b[^>]{0,300}rel\s*=\s*[\"']?canonical[^>]{0,300}>", page, re.I)
        links = ([re.search(r"href\s*=\s*[\"']?\s*(https?://[^\"'\s>]+)", canon.group(0), re.I)] if canon else []) + \
            [re.search(r"property\s*=\s*[\"']og:url[\"'][^>]{0,200}content\s*=\s*[\"'](https?://[^\"'\s>]+)", page, re.I)]
        for x in links:
            src = m.registrable((urllib.parse.urlparse(x.group(1)).hostname or "").lower()) if x else ""
            if src and src != reg and src.split(".")[0] != reg.split(".")[0] and (src in official or m.known_good(src)):
                out.append((30, f"Səhifə özünü {src} səhifəsi kimi təqdim edir (kodda onun ünvanı qalıb), amma domen başqadır"))
                break
        hot = {}
        for u in re.findall(r"<(?:img|link|script|source)\b[^>]{0,800}?(?:src|href)\s*=\s*[\"']?(?:https?:)?//([a-z0-9.-]+)", page, re.I):
            h = m.registrable(u.lower())
            if h in official and h != reg and h not in _NO_HOTLINK and h not in m.NOT_IMITATION:
                hot[h] = hot.get(h, 0) + 1
        top = max(hot, key=hot.get, default="")
        if top and hot[top] >= 3:
            out.append((25, f"Şəkilləri və dizaynı birbaşa {top} saytından götürür və məlumat istəyir"))

    # ---- only on a new domain or free hosting
    if fresh:
        if _CONNECT.search(text) and _AIRDROP.search(text):
            out.append((25, "Yeni saytda «pulsuz token» vədi və kripto cüzdanı qoşma düyməsi var (cüzdan boşaltma sxemi)"))
        big, earn = _BIGNAME.search(text[:60_000]), _EARN.search(text[:60_000])
        if big and (earn or _INVEST.search(text[:60_000])) and phone and reg not in official and \
                re.sub(r"\W", "", big.group(0).lower()) not in reg.replace("-", ""):
            out.append((25, f"Məşhur adla («{big.group(0)}») investisiya / qazanc vədi verib telefon nömrəsi toplayır"))
        elif earn:
            out.append((20, f"Asan qazanc vədi: «{earn.group(0)[:60].strip()}»"))
        if _TASKJOB.search(text):
            out.append((20, "«Bəyən, abunə ol, pul qazan» tipli saxta iş təklifi"))
        spin = _SPIN.search(text)
        if spin and (asks or phone):
            out.append((20, f"Uduş / hədiyyə çarxı ilə məlumat toplayır: «{spin.group(0)[:40]}»"))
        if asks and _DEVTOOLS.search(code) and _NOMENU.search(page):
            out.append((15, "Səhifə kodunun açılmasını (F12, sağ klik) qadağan edir və məlumat istəyir"))
        tpl = _TEMPLATE.search(text)
        if tpl and (card or re.search(r"add to cart|səbətə|в корзину", text, re.I)):
            out.append((10, f"Mağazada hazır şablonun mətni qalıb: «{tpl.group(0)[:30]}»"))
        if _ZERO.search(title):
            out.append((15, "Səhifə başlığında görünməyən simvollar var (filtrlərdən gizlənmə)"))
        if ff["card"] and not ff["cvv"] and any(_FIN.search(w) for w in words):
            out.append((20, "Yeni sayt FIN kodu ilə yanaşı kart nömrəsi istəyir"))
        if any(m.form_fields(x)["sensitive"] for x in hidden_layers(page)):
            out.append((25, "Məlumat istəyən forma kodda şifrələnib gizlədilib"))
        if (card or ff["password"]) and re.search(r"<form\b[^>]{0,500}action\s*=\s*[\"']?http://", page, re.I):
            out.append((10, "Forma kart / parol məlumatını şifrəsiz (http) göndərir"))
    return out


# ---------------------------------------------------------------- security DNS (free, no key)
RESOLVERS = {"Cloudflare": "1.1.1.2", "Quad9": "9.9.9.9"}      # answer "no such site" for known malicious sites
PLAIN_DNS = "1.1.1.1"


def dns_query(server, host, timeout=2.0):
    """(rcode, [A addresses], authority records) from one DNS server; raises OSError when it does not answer."""
    qid = random.randrange(65536)
    name = b"".join(bytes([len(x)]) + x for x in host.encode("ascii").split(b"."))
    msg = struct.pack(">HHHHHH", qid, 0x100, 1, 0, 0, 0) + name + b"\0\0\1\0\1"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.connect((server, 53))                      # answers from anybody else are dropped
        s.send(msg)
        d = s.recv(4096)
    try:
        if struct.unpack(">H", d[:2])[0] != qid:
            raise OSError("wrong answer")
        an, ns = struct.unpack(">HH", d[6:10])
        i = 12
        while d[i]:
            i += d[i] + 1
        i, ips = i + 5, []
        for _ in range(an):
            while d[i] and d[i] < 192:
                i += d[i] + 1
            i += 2 if d[i] >= 192 else 1
            typ, _c, _t, ln = struct.unpack(">HHIH", d[i:i + 10])
            i += 10
            if typ == 1 and ln == 4:
                ips.append(socket.inet_ntoa(d[i:i + 4]))
            i += ln
        return d[3] & 15, ips, ns
    except (IndexError, struct.error) as e:
        raise OSError("bad answer") from e


def blocked_by(host):
    """({resolvers that block the site}, {resolvers that answered}). Both empty when the ordinary DNS does not know
    the site or the network does not let DNS out."""
    def ask(server):
        for _ in range(2):
            try:
                return dns_query(server, host)
            except (OSError, UnicodeError, ValueError):
                continue
        return None
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=3) as ex:
        plain, *rest = ex.map(ask, [PLAIN_DNS, *RESOLVERS.values()])
    if not plain or plain[0] != 0 or not [ip for ip in plain[1] if ip != "0.0.0.0"]:
        return set(), set()
    bad, seen = set(), set()
    for name, r in zip(RESOLVERS, rest):
        if r is None:
            continue
        seen.add(name)
        rc, ips, ns = r
        if ips and set(ips) == {"0.0.0.0"} or rc == 3 and not ips and ns == 0:   # a real "no such name" carries an SOA
            bad.add(name)
    return bad, seen
