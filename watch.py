"""
Merchant Check — nəzarət siyahısı (watchlist).
Şübhəli merchant-lar siyahıya alınır və proqram açıq olanda hər 24 saatda bir avtomatik yenidən yoxlanır.
Dəyişiklik olsa (nəticə, score, phishing bazası, sayt bağlanıb, PSP dəyişib) xəbərdarlıq göstərilir.
Fayl: tarixçə ilə eyni qovluqda watchlist.json (ortaq qovluq təyin olunubsa, bütün komanda üçün ortaqdır).
"""
import datetime as dt
import getpass
import json
import os
import tempfile
import threading
from pathlib import Path

import history

RECHECK_HOURS = 24
_LOCK = threading.RLock()     # the background re-check, bulk check and the window all write this file
SCORE_JUMP = 15


def watch_file():
    return history.history_file().with_name("watchlist.json")


def load():
    with _LOCK:                                  # Windows: replacing a file while another thread reads it fails
        return _load()


def _load():
    p = watch_file()
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except OSError:
        return []
    except ValueError:                           # damaged file: keep a copy, or the next save would wipe the list
        try:
            os.replace(p, p.with_name(f"watchlist.broken-{dt.datetime.now():%Y%m%d-%H%M%S}.json"))
        except OSError:
            pass
        return []
    return [_clean(i) for i in data if isinstance(i, dict) and i.get("domain")] if isinstance(data, list) else []


def _clean(i):
    """Types the window and the re-check expect, whatever an old or hand-edited file holds."""
    i["domain"] = str(i["domain"])
    if not isinstance(i.get("last"), dict):
        i["last"] = {}
    ch = i.get("changes")
    i["changes"] = [str(x) for x in ch if x is not None] if isinstance(ch, list) else ([str(ch)] if ch else [])
    try:
        i["every_h"] = float(i["every_h"]) if i.get("every_h") not in (None, "") else None
    except (TypeError, ValueError):
        i["every_h"] = None
    return i


def save(items):
    with _LOCK:
        _save(items)


def _save(items):
    p = watch_file()
    fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=".watch_", suffix=".tmp")   # write then rename: no half files
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(items, f, ensure_ascii=False, indent=1)
        os.replace(tmp, p)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def is_watched(domain):
    return any(i.get("domain") == domain for i in load())


def snapshot(c):
    """The facts we compare between checks."""
    pay = c.data.get("payment") or {}
    return {
        "verdict": c.verdict,
        "score": c.total,
        "feeds": bool(c.data.get("feed_hits")),
        "resolves": bool((c.data.get("dns") or {}).get("A")),
        "psp": ", ".join(sorted(n.replace(" (JS kodunda)", "") for n, _, _ in pay.get("psps", []))),
        "ts": dt.datetime.now().isoformat(timespec="seconds"),
    }


def add(c, raw, every_h=None, auto=False):
    with _LOCK:
        items = [i for i in load() if i.get("domain") != c.domain]
        items.append({"domain": c.domain, "input": (raw or "").strip()[:120], "every_h": every_h, "auto": auto,
                      "added": dt.datetime.now().isoformat(timespec="seconds"), "by": getpass.getuser(),
                      "last": snapshot(c), "changes": [], "changed_at": None})
        save(items)


def remove(domain):
    with _LOCK:
        save([i for i in load() if i.get("domain") != domain])


def due(items=None):
    """Watched merchants whose last check is older than RECHECK_HOURS."""
    now = dt.datetime.now()
    out = []
    for i in items if items is not None else load():
        try:
            last = dt.datetime.fromisoformat((i.get("last") or {}).get("ts"))
        except (TypeError, ValueError):
            last = None
        if last is None or (now - last).total_seconds() >= (i.get("every_h") or RECHECK_HOURS) * 3600:
            out.append(i)
    return out


def compare(old, new):
    """List of human-readable changes between two snapshots."""
    ch = []
    if (old.get("verdict") or "").split()[:1] != (new.get("verdict") or "").split()[:1]:
        ch.append(f"Nəticə: {old.get('verdict') or '—'} → {new.get('verdict') or '—'}")
    try:
        if abs(int(new["score"]) - int(old["score"])) >= SCORE_JUMP:
            ch.append(f"Score: {old['score']} → {new['score']}")
    except (KeyError, TypeError, ValueError):
        pass
    if new.get("feeds") and not old.get("feeds"):
        ch.append("Phishing bazasına düşüb")
    if old.get("resolves") and not new.get("resolves"):
        ch.append("Sayt artıq açılmır (DNS cavab vermir)")
    if new.get("resolves") and not old.get("resolves"):
        ch.append("Sayt yenidən açılır")
    if (old.get("psp") or "") != (new.get("psp") or "") and (old.get("psp") or new.get("psp")):
        ch.append(f"PSP: {old.get('psp') or '—'} → {new.get('psp') or '—'}")
    return ch


def record(domain, c):
    """Store a fresh check of a watched merchant. Returns the list of changes (empty = nothing changed)."""
    with _LOCK:
        return _record(domain, c)


def _record(domain, c):
    items = load()
    for i in items:
        if i.get("domain") == domain:
            new = snapshot(c)
            changes = compare(i.get("last") or {}, new)
            i["last"] = new
            if changes:                              # keep piling up until the analyst has seen them
                stamp = dt.datetime.now().strftime("%d.%m %H:%M")
                i["changes"] = ((i.get("changes") or []) + [f"{stamp}: {x}" for x in changes])[-30:]
                i["changed_at"] = new["ts"]
                i["unseen"] = True                   # new: shown as a number on Watchlist until opened
            save(items)
            return changes
    return []


def acknowledge(domain=None):
    """Mark changes as read (one merchant, or all). The change history itself is kept."""
    with _LOCK:
        items = load()
        hit = False
        for i in items:
            if (domain is None or i.get("domain") == domain) and is_unseen(i):
                i["unseen"] = False
                hit = True
        if hit:
            save(items)


def is_unseen(i):
    return bool(i.get("unseen", bool(i.get("changes"))))   # old files: a change list meant "not read yet"


def unseen(items=None):
    return [i for i in (items if items is not None else load()) if is_unseen(i)]
