"""
Merchant Check — qaydalar (rules).
Komanda kod yazmadan öz qaydasını yaradır: şərtlər (hamısı ödənməlidir) → nəticə.
Fayl: tarixçə ilə eyni qovluqda rules.json (ortaq qovluq təyin olunubsa, bütün komanda üçün ortaqdır).

Səhv həyəcanın qarşısı: qaydanın balı təkbaşına PHISHING yaratmır (ən çoxu ŞÜBHƏLİ). PHISHING və "etibarlı"
yalnız dəqiq domen üçün verilə bilər. Fayldan heç bir kod və ya regex işlədilmir: yalnız sadə müqayisələr.
"""
import datetime as dt
import getpass
import json
import os
import random
import re
import tempfile
import threading

import history
from merchant_check import SHARED_HOSTS, _fold, form_fields, registrable, strip_code
from netsafe import mask_pans

PREFIX = "Qayda «"               # every finding made by a rule starts with this
MAX_POINTS = 30                  # all point rules together: at most this much for one check
FIELDS = {                       # key -> (label, kind)
    "domain": ("Domen", "text"), "tld": ("Zona (.com, .shop…)", "text"), "age": ("Domen yaşı (gün)", "num"),
    "hyphens": ("Domendə defis sayı", "num"), "title": ("Səhifənin başlığı", "text"),
    "text": ("Səhifədəki mətn", "text"), "country": ("Şirkətin ölkəsi", "text"),
    "host_country": ("Hostinq ölkəsi (kod)", "text"), "registrar": ("Registrar", "text"), "psp": ("Ödəniş sistemi (PSP)", "text"),
    "company": ("Şirkət adı", "text"), "email": ("E-poçt", "text"),
    "card_form": ("Kart forması", "bool"), "login_form": ("Login forması", "bool"),
}
OPS = {
    "text": {"contains": "içində var", "word": "ayrıca söz kimi var", "is": "bərabərdir", "not_contains": "içində yoxdur"},
    "num": {"lt": "azdır", "gt": "çoxdur"},
    "bool": {"yes": "var", "no": "yoxdur"},
}
ACTIONS = {"points": "Bal əlavə et", "suspicious": "⚠️ ŞÜBHƏLİ et", "trusted": "✅ Etibarlı say", "phishing": "❌ Blokla (PHISHING)"}


def _c(field, op, value=""):
    return {"field": field, "op": op, "value": value}


BUILTIN = [                      # ready-made rules: all need a new domain, so established merchants never match
    {"id": "b-card", "name": "Yeni domendə kart forması", "action": "points", "points": 20,
     "conditions": [_c("age", "lt", "30"), _c("card_form", "yes")]},
    {"id": "b-gov", "name": "Yeni domendə dövlət / poçt / cərimə adı", "action": "points", "points": 20,
     "conditions": [_c("age", "lt", "90"), _c("domain", "contains", "azerpoct, azerpost, cerime, asanxidmet, asan-xidmet, e-gov")]},
    {"id": "b-words", "name": "Yeni domenin adında bank / kart sözü", "action": "points", "points": 15,
     "conditions": [_c("age", "lt", "90"), _c("domain", "word", "bank, kart, card, odenis, verify, secure, 3ds, refund, giris, tesdiq")]},
    {"id": "b-profit", "name": "Zəmanətli qazanc vədi", "action": "points", "points": 20,
     "conditions": [_c("age", "lt", "365"), _c("text", "contains", "guaranteed profit, guaranteed return, zəmanətli gəlir, "
                                                "zəmanətli qazanc, гарантированный доход")]},
    {"id": "b-recovery", "name": "İtirilmiş pulu qaytarma vədi", "action": "points", "points": 20,
     "conditions": [_c("age", "lt", "365"), _c("text", "contains", "recover your lost, recover your stolen, crypto recovery, "
                                                "itirilmiş pulunuzu")]},
    {"id": "b-login", "name": "Yeni domen, ucuz zona və login forması", "action": "points", "points": 15,
     "conditions": [_c("age", "lt", "30"), _c("login_form", "yes"),
                    _c("tld", "is", "top, xyz, icu, cfd, sbs, click, shop, online, site, live")]},
    {"id": "b-hyphen", "name": "Yeni domenin adında çox defis", "action": "points", "points": 10,
     "conditions": [_c("age", "lt", "90"), _c("hyphens", "gt", "2")]},
]
_LOCK = threading.RLock()


class RuleError(ValueError):
    """The rule is not valid, or the file could not be read / saved. The text is shown to the analyst."""


# ---------------------------------------------------------------- file
def rules_file():
    return history.history_dir() / "rules.json"


def _read():
    p = rules_file()
    try:
        if not p.exists():
            return {"rules": [], "off": []}
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:            # never saved over: a change on top of it is refused
        raise RuleError(f"qaydalar faylı oxunmadı: {e}") from e
    doc = doc if isinstance(doc, dict) else {}
    good = []
    for r in doc.get("rules") if isinstance(doc.get("rules"), list) else []:
        try:
            good.append(clean(r))                 # a hand-edited bad rule is ignored, not run
        except RuleError:
            continue
    off = doc.get("off")
    return {"rules": good, "off": [str(x) for x in off] if isinstance(off, list) else []}


def _change(fn):
    with _LOCK:
        try:
            with history.file_lock(rules_file()):
                doc = _read()
                fn(doc)
                p = rules_file()
                fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=".rules_", suffix=".tmp")
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as f:
                        json.dump(doc, f, ensure_ascii=False, indent=1)
                    os.replace(tmp, p)
                except BaseException:
                    try:
                        os.remove(tmp)
                    except OSError:
                        pass
                    raise
        except (OSError, TimeoutError) as e:
            raise RuleError(f"qayda yadda saxlanmadı: {e}") from e


def load():
    """Every rule, the team's first, then the ready-made ones: dicts with 'on' and 'builtin'."""
    with _LOCK:
        doc = _read()
    return [dict(r, builtin=False) for r in doc["rules"]] + \
           [dict(r, builtin=True, on=r["id"] not in doc["off"], by="Merchant Check") for r in BUILTIN]


def save(rule):
    """Adds the rule, or replaces the one with the same id."""
    r = clean(rule)
    r["by"], r["ts"] = getpass.getuser(), dt.datetime.now().isoformat(timespec="seconds")

    def fn(doc):
        for n, x in enumerate(doc["rules"]):
            if x["id"] == r["id"]:
                doc["rules"][n] = r
                return
        doc["rules"].append(r)
    _change(fn)
    return r


def delete(rule_id):
    _change(lambda doc: doc.update(rules=[r for r in doc["rules"] if r["id"] != rule_id]))


def set_on(rule_id, on):
    def fn(doc):
        if any(b["id"] == rule_id for b in BUILTIN):
            doc["off"] = [x for x in doc["off"] if x != rule_id] + ([] if on else [rule_id])
        for r in doc["rules"]:
            if r["id"] == rule_id:
                r["on"] = bool(on)
    _change(fn)


# ---------------------------------------------------------------- validation
def values(text):
    return [v.strip() for v in str(text or "").split(",") if v.strip()]


def _host(v):
    v = re.sub(r"^[a-z]+://", "", v.strip().lower()).split("/")[0]
    return v[4:] if v.startswith("www.") else v


def clean(rule):
    """A checked copy of the rule; RuleError says what is wrong."""
    if not isinstance(rule, dict):
        raise RuleError("qayda düzgün deyil")
    name = mask_pans(re.sub(r"\s+", " ", str(rule.get("name") or "")).strip())[0].replace("«", "").replace("»", "")[:60]
    if not name:
        raise RuleError("Qaydaya ad yazın.")
    conds = []
    for c in rule.get("conditions") if isinstance(rule.get("conditions"), list) else []:
        if not isinstance(c, dict) or c.get("field") not in FIELDS:
            raise RuleError("Şərt düzgün deyil.")
        label, kind = FIELDS[c["field"]]
        op, val = c.get("op"), mask_pans(str(c.get("value") or "").strip())[0][:400]
        if op not in OPS[kind]:
            raise RuleError(f"«{label}»: şərt düzgün deyil.")
        if kind == "num":
            if not re.fullmatch(r"\d{1,6}", val):
                raise RuleError(f"«{label}»: rəqəm yazın.")
        elif kind == "text":
            vs = values(val)
            if c["field"] == "domain" and op == "is":
                vs = [_host(v) for v in vs]
            if c["field"] == "tld":
                vs = [v.lstrip(".").lower() for v in vs]
            if not vs:
                raise RuleError(f"«{label}»: dəyər yazın.")
            if op in ("contains", "not_contains") and any(len(v) < 3 for v in vs):
                raise RuleError(f"«{label}»: ən azı 3 hərf yazın, yoxsa qayda çox sayta düşər.")
            val = ", ".join(vs)
        else:
            val = ""
        conds.append({"field": c["field"], "op": op, "value": val})
    if not conds:
        raise RuleError("Ən azı bir şərt lazımdır.")
    action = rule.get("action")
    if action not in ACTIONS:
        raise RuleError("Nəticəni seçin.")
    if action in ("trusted", "phishing"):
        exact = [v for c in conds if c["field"] == "domain" and c["op"] == "is" for v in values(c["value"])]
        if not exact:
            raise RuleError("Bu nəticə yalnız dəqiq domen üçündür: «Domen» «bərabərdir» şərtini əlavə edin.")
        if any(v in SHARED_HOSTS or "." not in v or registrable(f"x.{v}") == f"x.{v}" for v in exact):   # co.uk
            raise RuleError("Tam domeni yazın (məs. lolaspeak.com). Ümumi hostinq platforması olmaz.")
    try:
        pts = int(rule.get("points") or 0)
    except (TypeError, ValueError):
        pts = 0
    if action == "points" and not 1 <= pts <= 25:
        raise RuleError("Bal 1 ilə 25 arasında olmalıdır.")
    rid = str(rule.get("id") or "")
    if not re.fullmatch(r"r-[0-9a-f]{8}", rid):
        rid = f"r-{random.randrange(16 ** 8):08x}"
    return {"id": rid, "name": name, "on": rule.get("on", True) is not False, "conditions": conds, "action": action,
            "points": pts if action == "points" else 0, "by": str(rule.get("by") or "")[:60], "ts": str(rule.get("ts") or "")[:25]}


# ---------------------------------------------------------------- matching
def facts(c):
    """What the rules can see about a check. None = not known: a condition on it is never met."""
    d = c.data
    kept = d.get("rule_facts")                    # a saved result keeps the page facts, not the page itself
    kept = kept if isinstance(kept, dict) else {}
    host = (c.domain or "").lower()
    out = {"domain": host, "tld": host.rsplit(".", 1)[-1], "age": d.get("age_days"),
           "hyphens": registrable(host).split(".")[0].count("-"), "title": d.get("title") or None,
           "country": d.get("countries") or None, "host_country": (d.get("network") or {}).get("country") or None,
           "registrar": d.get("registrar") or None, "psp": d.get("psp") or None, "company": d.get("companies") or None,
           "email": d.get("emails") or None, "text": None, "card_form": None, "login_form": None}
    if kept:
        out.update({k: kept.get(k) for k in ("card_form", "login_form")})
        return out
    page = (d.get("html") or "") + "\n" + (d.get("dom") or "")
    if page.strip() and "[saxlanmayıb" not in page[:40]:
        ff = form_fields(page)
        out["card_form"], out["login_form"] = bool(ff["card"] or ff["cvv"]), bool(ff["password"] or ff["login"])
        out["text"] = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", strip_code(page)))[:400_000]
    return out


def _met(cond, f):
    have, op = f.get(cond["field"]), cond["op"]
    if have is None:
        return False
    if op == "yes":
        return have is True
    if op == "no":
        return have is False
    if op in ("lt", "gt"):
        return have < int(cond["value"]) if op == "lt" else have > int(cond["value"])
    texts = [_fold(str(x)) for x in (have if isinstance(have, (list, tuple, set)) else [have])]
    want = [_fold(v) for v in values(cond["value"])]
    if op == "is":
        if cond["field"] == "domain":             # the domain itself and its subdomains
            return any(t == v or t.endswith("." + v) for t in texts for v in want)
        return any(t.strip() == v for t in texts for v in want)
    if op == "word":
        return any(re.search(rf"(?<!\w){re.escape(v)}(?!\w)", t) for t in texts for v in want)
    hit = any(v in t for t in texts for v in want)
    return not hit if op == "not_contains" else hit


def matches(rule, f):
    return all(_met(c, f) for c in rule["conditions"])


def describe(rule):
    out = []
    for c in rule["conditions"]:
        label, kind = FIELDS[c["field"]]
        out.append(f"{label} {OPS[kind][c['op']]}" + (f": {c['value']}" if c["value"] else ""))
    return "  +  ".join(out)


def result_text(rule):
    return f"+{rule['points']} bal" if rule["action"] == "points" else ACTIONS[rule["action"]]


def apply(c):
    """Runs the active rules on a finished check, before the score. Returns the rules that matched."""
    f = facts(c)
    c.data["rule_facts"] = {"card_form": f["card_form"], "login_form": f["login_form"]}
    try:
        active = [r for r in load() if r["on"]]
    except RuleError as e:
        c.failed.append(f"Qaydalar ({e})")
        active = [dict(r, builtin=True, on=True) for r in BUILTIN]
    hits, left = [r for r in active if matches(r, f)], MAX_POINTS
    for r in hits:
        why = f"{PREFIX}{r['name']}»: "
        if r["action"] == "points":
            pts = min(r["points"], left)
            left -= pts
            if pts:
                c.add(pts, why + describe(r)[:140])
        elif r["action"] == "suspicious":
            c.add(30, why + "komanda bu halda əl ilə yoxlama tələb edir")
        elif r["action"] == "phishing":
            c.add(60, why + "komanda bu domeni bloklayıb")
            c.data["rule_block"] = True
        else:
            c.data["rule_trusted"] = r["name"]
    if hits:
        c.data["rule_hits"] = [r["name"] for r in hits]
        c.deep["Qaydalar"] = ("; ".join(f"{r['name']} ({result_text(r)})" for r in hits), 0)
    return hits


def try_on_history(rule, limit=300):
    """How the rule would have worked on the saved results (newest result of each site).
    Returns (tested, [(domain, verdict)], text_skipped)."""
    r, seen, hits, n = clean(rule), set(), [], 0
    skipped = any(c["field"] == "text" for c in r["conditions"])       # page texts are not kept in saved results
    for rec in history.load():
        d = rec.get("domain")
        if not d or d in seen or not rec.get("result"):
            continue
        c = history.load_result(rec)
        if c is None:
            continue
        seen.add(d)
        n += 1
        if matches(r, facts(c)):
            hits.append((d, c.verdict))
        if n >= limit:
            break
    return n, hits, skipped
