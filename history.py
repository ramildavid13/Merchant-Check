"""
Merchant Check — yoxlama tarixçəsi.
Hər yoxlama bir sətir kimi history.jsonl faylına yazılır.
Fayl harada saxlanır:
  - config.json-da "history_dir" boşdursa: %LOCALAPPDATA%\\MerchantCheck\\history.jsonl (yalnız sizin kompüter)
  - "history_dir": "\\\\server\\share\\MerchantCheck" yazılsa: bütün komanda eyni tarixçəni görür
Yalnız merchant / domen və nəticə saxlanır — müştəri məlumatı yox.
"""
import contextlib
import csv
import functools
import datetime as dt
import getpass
import json
import os
import re
import random
import threading
import time
from pathlib import Path

from merchant_check import load_config

_LOCK = threading.Lock()                        # several threads append (check, bulk, watch re-check)
from netsafe import PAN_RE, looks_like_pan, mask_pans  # noqa: E402,F401  (one rule for the whole app)


def history_dir():
    shared = (load_config().get("history_dir") or "").strip()
    if shared:
        try:
            Path(shared).mkdir(parents=True, exist_ok=True)
            return Path(shared)
        except OSError:
            pass                                    # shared folder not reachable: fall back to local
    base = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "MerchantCheck"
    base.mkdir(parents=True, exist_ok=True)
    return base


def _user_tag():
    return re.sub(r"[^A-Za-z0-9._-]", "_", getpass.getuser() or "user")[:40] or "user"


def history_file():
    """This user's own history file. One file per user: analysts never write into the same file."""
    return history_dir() / f"history-{_user_tag()}.jsonl"


def history_files():
    """Every history file in the folder: all users' files plus the old shared history.jsonl."""
    d = history_dir()
    return sorted(p for p in d.glob("history*.jsonl") if p.is_file())


@contextlib.contextmanager
def file_lock(path, timeout=20, stale=120):
    """Lock between processes and PCs (works on a network share): a .lock file created exclusively.
    A lock older than `stale` seconds is left over from a crash and is taken over."""
    lock = Path(str(path) + ".lock")
    t0 = time.monotonic()
    while True:
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            try:
                os.write(fd, f"{getpass.getuser()} {os.getpid()} {dt.datetime.now().isoformat()}".encode())
            finally:
                os.close(fd)
            break
        except (FileExistsError, PermissionError):
            try:
                if time.time() - lock.stat().st_mtime > stale:
                    lock.unlink()
                    continue
            except OSError:
                pass
            if time.monotonic() - t0 > timeout:
                raise TimeoutError(f"fayl məşğuldur, kilid alınmadı: {lock}")
            time.sleep(0.03 + random.random() * 0.07)
    try:
        yield
    finally:
        try:
            lock.unlink()
        except OSError:
            pass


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
        "input": mask_pans((raw or "").strip())[0][:120],      # a card number never reaches the history file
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
    p = history_file()
    with _LOCK, file_lock(p), open(p, "a", encoding="utf-8") as f:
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
    out = []
    for p in history_files():                    # every analyst's file + the old shared one, merged
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if isinstance(r, dict):              # a stray line must not break the whole history page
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


def csv_safe(v):
    """A cell that Excel would run as a formula (=, +, -, @, tab, CR) gets a leading apostrophe."""
    if isinstance(v, (int, float)):
        return v
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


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
            w.writerow([csv_safe(x) for x in (
                when(r), r.get("user"), r.get("input"), r.get("domain"), r.get("verdict"), r.get("score"),
                r.get("dispute"), r.get("psp"), r.get("subscription"), " | ".join(r.get("reasons", [])))])
    return path
