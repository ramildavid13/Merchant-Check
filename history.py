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
    try:                                         # the full result card, to open it later without a new check
        rec["result"] = save_result(c)
    except Exception:
        pass
    try:                                         # IP / tracking IDs / e-mails / company: links between merchants
        from tools import fingerprint
        rec.update(fingerprint(c))
    except Exception:
        pass
    p = history_file()
    with _LOCK, file_lock(p), open(p, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return rec


_TEXT = ("ts", "user", "input", "domain", "verdict", "dispute", "psp", "subscription", "result")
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


# ---------------------------------------------------------------- full results (open an old check as it was)
RESULT_MAX_STR = 20_000          # raw page texts (MBs) are not kept: only what the result card shows
_SAFE_NAME = re.compile(r"^\d{4}-\d{2}/[A-Za-z0-9._-]{1,120}\.json\.gz$")


SHOT_KEEP_DAYS = 180             # screenshots (about 100 KB each) are removed after this; the result itself stays
_PRUNED = []


def results_dir():
    return history_dir() / "results"


def prune_results(days=SHOT_KEEP_DAYS):
    """Removes saved screenshots older than `days` (once per app run). Returns how many were removed."""
    if _PRUNED:
        return 0
    _PRUNED.append(True)
    n, limit = 0, time.time() - days * 86400
    try:
        for f in results_dir().glob("*/*.png"):
            try:
                if f.stat().st_mtime < limit:
                    f.unlink()
                    n += 1
            except OSError:
                pass
    except OSError:
        pass
    return n


def _pack(v):
    """JSON-safe copy; tuples / sets keep their type; long texts and objects that cannot be stored are left out.
    A card number in any text is masked."""
    if isinstance(v, str):
        if len(v) > RESULT_MAX_STR:              # kept as a short note: "was there" still reads as true
            return f"[saxlanmayıb: {len(v):,} simvol]"
        return mask_pans(v)[0]
    if v is None or isinstance(v, (bool, int, float)):
        return v
    if isinstance(v, (list, tuple, set, frozenset)):
        items = [x for x in (_pack(i) for i in v) if x is not _SKIP]
        return items if isinstance(v, list) else {"__t" if isinstance(v, tuple) else "__s": items}
    if isinstance(v, dict):
        out = {}
        for k, x in v.items():
            x = _pack(x)
            if x is not _SKIP:
                out[str(k)] = x
        return out
    if isinstance(v, (dt.datetime, dt.date)):
        return {"__d": v.isoformat()}
    return _SKIP


def _unpack(v):
    if isinstance(v, list):
        return [_unpack(x) for x in v]
    if isinstance(v, dict):
        if set(v) == {"__t"}:
            return tuple(_unpack(x) for x in v["__t"])
        if set(v) == {"__s"}:
            return set(_unpack(x) for x in v["__s"])
        if set(v) == {"__d"}:
            try:
                return dt.datetime.fromisoformat(v["__d"])
            except (TypeError, ValueError):
                return None
        return {k: _unpack(x) for k, x in v.items()}
    return v


class _Skip:
    pass


_SKIP = _Skip()


def save_result(c):
    """Writes the finished check (and its screenshot) next to the history. Returns the name kept in the record."""
    import gzip
    import shutil
    now = dt.datetime.now()
    sub = now.strftime("%Y-%m")
    base = re.sub(r"[^A-Za-z0-9.-]", "_", str(c.domain or "x"))[:60]
    name = f"{now:%Y%m%d_%H%M%S}_{base}_{random.randrange(16**6):06x}"
    folder = results_dir() / sub
    folder.mkdir(parents=True, exist_ok=True)
    state = {k: v for k, v in c.__dict__.items() if not k.startswith("_") and k not in ("cancel",)}
    state = _pack(state)
    shot = c.data.get("screenshot")
    if shot and Path(str(shot)).is_file():
        shutil.copyfile(str(shot), folder / f"{name}.png")
        state["data"]["screenshot"] = f"{name}.png"
    tmp = folder / f"{name}.json.gz.tmp"
    # no file name / time in the gzip header: a "20261221_184645" name can look like a card number to a scanner
    with open(tmp, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as z:
        z.write(json.dumps({"v": 1, "check": state}, ensure_ascii=False).encode("utf-8"))
    os.replace(tmp, folder / f"{name}.json.gz")
    prune_results()
    return f"{sub}/{name}.json.gz"


def load_result(rec):
    """The saved Check of a history record, or None (old record, file removed or unreadable)."""
    import gzip
    name = str((rec or {}).get("result") or "")
    if not _SAFE_NAME.match(name):               # only our own file names: no path from the record is trusted
        return None
    p = results_dir() / name
    try:
        with gzip.open(p, "rt", encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, ValueError, EOFError):
        return None
    st = doc.get("check") if isinstance(doc, dict) else None
    if not isinstance(st, dict) or not st.get("domain"):
        return None
    from merchant_check import Check
    c = Check.__new__(Check)
    c.__dict__.update({"findings": [], "rows": {}, "deep": {}, "failed": [], "notes": [], "data": {},
                       "dispute_signals": [], "cancel": None, "total": 0, "verdict": "", "dispute": ""})
    c.__dict__.update(_unpack(st))
    c._js_lock = threading.Lock()
    c.findings = [tuple(x) for x in c.findings if isinstance(x, (list, tuple)) and len(x) == 2]
    c.rows = {k: tuple(v) if isinstance(v, list) else v for k, v in (c.rows or {}).items()}
    c.deep = {k: tuple(v) if isinstance(v, list) else v for k, v in (c.deep or {}).items()}
    shot = c.data.get("screenshot")
    if shot:
        sp = p.parent / Path(str(shot)).name
        c.data["screenshot"] = str(sp) if sp.is_file() else None
    c.saved_from = rec
    return c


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
