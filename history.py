"""
Merchant Check — yoxlama tarixçəsi.
Hər yoxlama bir sətir kimi history.jsonl faylına yazılır.
Fayl harada saxlanır:
  - config.json-da "history_dir" boşdursa: %LOCALAPPDATA%\\MerchantCheck\\history.jsonl (yalnız sizin kompüter)
  - "history_dir": "\\\\server\\share\\MerchantCheck" yazılsa: bütün komanda eyni tarixçəni görür
Yalnız merchant / domen və nəticə saxlanır — müştəri məlumatı yox.
"""
import csv
import functools
import datetime as dt
import getpass
import json
import os
import re
import threading
from pathlib import Path

from merchant_check import load_config

_LOCK = threading.Lock()                        # several threads append (check, bulk, watch re-check)
PAN_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")


def looks_like_pan(text):
    """True if the input contains a 13–19 digit number (possible card number)."""
    return bool(PAN_RE.search(text or ""))


def history_file():
    shared = (load_config().get("history_dir") or "").strip()
    if shared:
        try:
            Path(shared).mkdir(parents=True, exist_ok=True)
            return Path(shared) / "history.jsonl"
        except OSError:
            pass                                    # shared folder not reachable: fall back to local
    base = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "MerchantCheck"
    base.mkdir(parents=True, exist_ok=True)
    return base / "history.jsonl"


@functools.lru_cache(maxsize=100000)
def key_of(text):
    """Domain if the text has one, otherwise the lower-cased name."""
    t = (text or "").strip().lower()
    try:                                         # same rule as the check itself (look-alike letters -> punycode)
        from merchant_check import extract_domain
        d = extract_domain(text or "")
    except Exception:
        m = re.search(r"([a-z0-9-]+\.)+[a-z]{2,}", t)
        d = m.group(0) if m else None
        d = d[4:] if d and d.startswith("www.") else d
    if d:
        return d
    return re.sub(r"\s+", " ", t)


def add(c, raw):
    """Save one finished check."""
    s = c.summary()
    pay = s.get("payment") or {}
    rec = {
        "ts": dt.datetime.now().isoformat(timespec="seconds"),
        "user": getpass.getuser(),
        "input": (raw or "").strip()[:120],
        "domain": c.domain,
        "verdict": c.verdict,
        "score": c.total,
        "dispute": c.dispute,
        "psp": ", ".join(n for n, _, _ in pay.get("psps", [])) or "",
        "subscription": s.get("sub_text") or "",
        "reasons": [t for _, t in sorted(c.findings, key=lambda x: -abs(x[0]))[:3]],
        "failed": len(getattr(c, "failed", []) or []),
    }
    try:                                         # IP / tracking IDs / e-mails / company: links between merchants
        from tools import fingerprint
        rec.update(fingerprint(c))
    except Exception:
        pass
    with _LOCK, open(history_file(), "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return rec


_TEXT = ("ts", "user", "input", "domain", "verdict", "dispute", "psp", "subscription")
_LISTS = ("reasons", "ips", "ids", "emails", "companies", "pay_ids")


def _clean(r):
    """One record with the types the window expects (a hand-edited or damaged line could stop the app opening)."""
    for k in _TEXT:
        v = r.get(k)
        r[k] = "" if v is None else str(v)
    try:
        r["score"] = int(float(r.get("score")))
    except (TypeError, ValueError):
        r["score"] = 0
    for k in _LISTS:
        if k in r:
            v = r[k]
            r[k] = [str(x) for x in v if x is not None] if isinstance(v, list) else ([] if v is None else [str(v)])
    return r


def load():
    """All records, newest first."""
    p = history_file()
    if not p.exists():
        return []
    out = []
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if isinstance(r, dict):                  # a stray line must not break the whole history page
            out.append(_clean(r))
    out.sort(key=lambda r: str(r.get("ts") or ""), reverse=True)
    return out


def find(text, records=None):
    """Earlier checks of the same merchant (by domain or by the typed name), newest first."""
    k = key_of(text)
    if not k:
        return []
    recs = records if records is not None else load()
    return [r for r in recs if r.get("domain") == k or key_of(r.get("input")) == k]


def search(q, records=None):
    q = (q or "").strip().lower()
    recs = records if records is not None else load()
    if not q:
        return recs
    return [r for r in recs if q in (r.get("domain") or "").lower() or q in (r.get("input") or "").lower()
            or q in (r.get("user") or "").lower() or q in (r.get("verdict") or "").lower()]


def when(rec):
    try:
        return dt.datetime.fromisoformat(rec["ts"]).strftime("%d.%m.%Y %H:%M")
    except Exception:
        return str(rec.get("ts") or "")


def export_csv(records, folder=None):
    """Write the records to a CSV (opens in Excel). Returns the path."""
    folder = Path(folder) if folder else Path.home() / "Downloads" / "Merchant Reports"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"MerchantCheck_tarixce_{dt.datetime.now():%Y%m%d_%H%M%S}.csv"
    with open(path, "w", newline="", encoding="utf-8-sig") as f:     # BOM: Excel shows Azerbaijani letters
        w = csv.writer(f, delimiter=";")
        w.writerow(["Tarix", "Yoxlayan", "Daxil edilən", "Domen", "Nəticə", "Score", "Dispute riski",
                    "PSP", "Abunəlik", "Əsas səbəblər"])
        for r in records:
            w.writerow([when(r), r.get("user"), r.get("input"), r.get("domain"), r.get("verdict"), r.get("score"),
                        r.get("dispute"), r.get("psp"), r.get("subscription"), " | ".join(r.get("reasons", []))])
    return path
