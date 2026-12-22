"""
Merchant Check — banka oxşar domenlərin axtarışı.
Bir domenin (məs. abb-bank.az) mümkün saxta yazılışlarını düzəldir və hansıların real mövcud olduğunu tapır.
Yazılış variantlarını dnstwist düzəldir (github.com/elceef/dnstwist, Apache-2.0, dnstwist-LICENSE.txt).
Yalnız DNS sorğusu göndərilir, tapılan saytlar açılmır.
"""
import random
import socket
from concurrent.futures import ThreadPoolExecutor

from merchant_check import (BRANDS, OFFICIAL_SITES, SINKHOLE_IPS, feed_sets, is_ip, parse_url, public_suffix, registrable,
                            valid_hostname)

ZONES = ("az", "com", "net", "org", "info", "online", "site", "shop", "top", "xyz", "click", "app", "io", "co", "ru",
         "com.az", "live", "icu", "cfd", "sbs", "pro", "store", "website", "help", "support", "link", "vip", "biz", "me", "eu")
WORDS = ("login", "online", "mobile", "secure", "verify", "card", "kart", "kredit", "bonus", "giris", "tesdiq", "odenis",
         "destek", "support", "help", "az", "baku", "3ds", "cashback", "hediyye")
KIND = {"addition": "artıq hərf", "bitsquatting": "bir hərf fərqli", "homoglyph": "oxşar görünən hərf", "cyrillic": "kiril hərfi",
        "hyphenation": "əlavə defis", "insertion": "artıq hərf", "omission": "hərf düşüb", "plural": "sonda s",
        "repetition": "təkrar hərf", "replacement": "bir hərf fərqli", "subdomain": "nöqtə əlavə olunub",
        "transposition": "hərflər yer dəyişib", "vowel-swap": "sait dəyişib", "various": "zona ada yapışıb",
        "tld-swap": "başqa zona", "dictionary": "əlavə söz"}
MAX_NAMES = 2500


def clean_domain(text):
    text = (text or "").strip().lower()
    pu = parse_url(text if "://" in text else "https://" + text)
    d = registrable(pu[0]) if pu else ""
    if not d or is_ip(d) or "." not in d or not valid_hostname(d) or d == public_suffix(d):
        raise ValueError("Domen yazın, məs. abb-bank.az")
    return d


def official_of(domain):
    """Every official domain of the same brand: they are not imitations."""
    out = {domain}
    for table in (BRANDS, OFFICIAL_SITES):
        for doms in table.values():
            if domain in doms:
                out.update(doms)
    return out


def variants(domain):
    """[(name, kind)] of possible imitations, the most telling kinds first."""
    import dnstwist
    fz = dnstwist.Fuzzer(domain, dictionary=list(WORDS), tld_dictionary=[z for z in ZONES])
    fz.generate()
    skip, best = official_of(domain), {}
    order = ["tld-swap", "dictionary", "various", "omission", "transposition", "repetition", "vowel-swap", "homoglyph", "cyrillic",
             "hyphenation", "plural", "addition", "replacement", "insertion", "subdomain", "bitsquatting"]
    for p in fz.domains:
        kind, name = p["fuzzer"], p["domain"].lower()
        if kind == "*original" or name in skip or not valid_hostname(name) or registrable(name) == domain:
            continue
        rank = order.index(kind) if kind in order else len(order)
        if name not in best or rank < best[name][0]:
            best[name] = (rank, kind)
    label = domain.split(".")[0]
    for w in WORDS:                                 # abb-bank-login.com, not only abb-bank-login.az
        for z in ("com", "online", "top", "site", "shop"):
            best.setdefault(f"{label}-{w}.{z}", (1, "dictionary"))
    names = sorted(best, key=lambda n: (best[n][0], n))[:MAX_NAMES]
    return [(n, KIND.get(best[n][1], best[n][1])) for n in names]


def _resolve(name):
    try:
        return sorted({a[4][0] for a in socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)})
    except (OSError, UnicodeError):
        return []


def search(domain, on_progress=None, cancel=None):
    """[{domain, kind, ip, listed, blocked}] of the imitations that exist now, the riskiest first."""
    domain = clean_domain(domain)
    todo = variants(domain)
    probe = [f"mc{random.randrange(16 ** 10):010x}.{z}" for z in ("com", "az")]
    if all(_resolve(p) for p in probe):
        raise ValueError("Bu şəbəkə mövcud olmayan domenlərə də cavab verir, ona görə axtarış düzgün nəticə verməz.")
    sets, out, done = feed_sets(), [], [0]

    def one(item):
        if cancel is not None and cancel.is_set():
            return None
        ips = _resolve(item[0])
        done[0] += 1
        if on_progress and done[0] % 25 == 0:
            on_progress(done[0], len(todo))
        return ips
    with ThreadPoolExecutor(max_workers=24) as ex:
        for (name, kind), ips in zip(todo, ex.map(one, todo)):
            if not ips:
                continue
            out.append({"domain": name, "kind": kind, "ip": ips[0],
                        "listed": [n for n, s in sets.items() if name in s or registrable(name) in s],
                        "blocked": any(i in SINKHOLE_IPS for i in ips)})
    out.sort(key=lambda r: (not r["listed"], not r["blocked"]))       # otherwise keeps the order of variants()
    return out
