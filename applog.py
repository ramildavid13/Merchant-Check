"""Application log: what the program did and what went wrong, in a local file (app.log, 3 x 1 MB).

Only local. Card numbers are masked before a line is written. Lines look like:
2026-12-21 06:10:02 | ERROR | xəta | Text: ... (traceback follows on the next lines)
"""
import logging
import logging.handlers
import os
import re
import sys
import threading
import traceback
from pathlib import Path

_PAN = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_LOG = logging.getLogger("merchantcheck")
_READY = {"on": False}

# kinds shown on the Logs page
KINDS = {"start": "başlanğıc", "check": "yoxlama", "service": "xidmət", "error": "xəta", "pdf": "PDF",
         "bulk": "toplu", "watch": "nəzarət", "update": "yeniləmə", "settings": "ayarlar"}


def log_dir():
    return Path(os.environ.get("LOCALAPPDATA", Path.home())) / "MerchantCheck"


def log_file():
    return log_dir() / "app.log"


def _mask(text):
    def one(m):
        d = re.sub(r"\D", "", m.group(0))
        return d[:6] + "*" * (len(d) - 10) + d[-4:] if 13 <= len(d) <= 19 else m.group(0)
    return _PAN.sub(one, str(text))


def setup():
    if _READY["on"]:
        return
    try:
        log_dir().mkdir(parents=True, exist_ok=True)
        h = logging.handlers.RotatingFileHandler(log_file(), maxBytes=1_000_000, backupCount=2, encoding="utf-8")
        h.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(message)s", "%Y-%m-%d %H:%M:%S"))
        _LOG.addHandler(h)
        _LOG.setLevel(logging.INFO)
        _LOG.propagate = False
        _READY["on"] = True
    except Exception:
        return
    sys.excepthook = lambda t, v, tb: error("Gözlənilməz xəta", (t, v, tb))
    threading.excepthook = lambda a: error(f"Arxa fon xətası ({a.thread.name if a.thread else '?'})",
                                           (a.exc_type, a.exc_value, a.exc_traceback))


def _write(level, kind, text, exc=None):
    if not _READY["on"]:
        setup()
    msg = f"{KINDS.get(kind, kind)} | {_mask(text)}".replace("\n", " ⏎ ")
    if exc:
        tb = "".join(traceback.format_exception(*exc)) if isinstance(exc, tuple) else traceback.format_exc()
        msg += "\n" + _mask(tb).rstrip()
    try:
        _LOG.log(level, msg)
    except Exception:
        pass


def info(kind, text):
    _write(logging.INFO, kind, text)


def warn(kind, text):
    _write(logging.WARNING, kind, text)


def error(text, exc=None, kind="error"):
    """exc: sys.exc_info() tuple, or True inside an except block."""
    _write(logging.ERROR, kind, text, exc if exc is not True else sys.exc_info())


LINE_RE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) \| (\w+) \| ([^|]+?) \| (.*)$")


def read(limit=3000):
    """Newest first: [{"ts", "level", "kind", "text", "detail"}]; the traceback lines go to detail."""
    out = []
    files = [log_file().with_name(f"app.log.{i}") for i in (2, 1)] + [log_file()]
    for f in files:
        try:
            lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for ln in lines:
            m = LINE_RE.match(ln)
            if m:
                out.append({"ts": m.group(1), "level": m.group(2), "kind": m.group(3).strip(),
                            "text": m.group(4), "detail": ""})
            elif out:
                out[-1]["detail"] += ln + "\n"
    return list(reversed(out[-limit:]))


def clear():
    for h in _LOG.handlers:
        try:
            h.flush()
        except Exception:
            pass
    for f in [log_file()] + [log_file().with_name(f"app.log.{i}") for i in (1, 2)]:
        try:
            if f == log_file():
                f.write_text("", encoding="utf-8")
            elif f.exists():
                f.unlink()
        except OSError:
            pass
