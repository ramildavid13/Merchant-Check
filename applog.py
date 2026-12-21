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

from netsafe import PAN_RE as _PAN, _is_pan
_LOG = logging.getLogger("merchantcheck")
_READY = {"on": False}

# kinds shown on the Logs page
KINDS = {"start": "Başlanğıc", "check": "Yoxlama", "service": "Xidmət", "error": "Xəta", "pdf": "PDF",
         "bulk": "Toplu", "watch": "Nəzarət", "update": "Yeniləmə", "settings": "Ayarlar"}


def log_dir():
    return Path(os.environ.get("LOCALAPPDATA", Path.home())) / "MerchantCheck"


def log_file():
    return log_dir() / "app.log"


def _cap(text):
    """Every log line starts with a capital letter (domains such as wolt.com stay as written)."""
    s = str(text)
    for i, ch in enumerate(s):
        if ch.isalpha():
            if ch.islower() and not re.match(r"[a-z0-9][a-z0-9-]*\.[a-z]{2,}", s[i:]):
                return s[:i] + ("İ" if ch == "i" else ch.upper()) + s[i + 1:]
            return s
    return s


def _mask(text):
    def one(m):
        d = re.sub(r"\D", "", m.group(0))
        return d[:6] + "*" * (len(d) - 10) + d[-4:] if _is_pan(m.group(0)) else m.group(0)
    return _PAN.sub(one, str(text))


def _csv_safe(v):
    """A cell that Excel would run as a formula (=, +, -, @) gets a leading apostrophe."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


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
    msg = f"{KINDS.get(kind, kind)} | {_mask(_cap(text))}".replace("\n", " ⏎ ")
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


# ---------------------------------------------------------------- export (Settings → Logs)
def _reports_dir():
    d = Path.home() / "Downloads" / "Merchant Reports"
    d.mkdir(parents=True, exist_ok=True)
    return d


_BAD_XML = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _x(s):
    s = _BAD_XML.sub("", str(s))[:32000]                   # Excel cell limit
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def export_xlsx(errors_only=False, folder=None):
    """The log as a real Excel file (.xlsx, no extra package): one row per entry, newest first. Returns the path."""
    import datetime as dt
    import zipfile
    rows = [r for r in read(limit=100000) if not errors_only or r["level"] == "ERROR"]
    lv = {"INFO": "Info", "WARNING": "Xəbərdarlıq", "ERROR": "XƏTA"}
    head = ["Vaxt", "Səviyyə", "Növ", "Məlumat", "Texniki detal"]
    widths = [20, 13, 13, 90, 90]

    def cell(col, r, v, style=0):
        ref = "ABCDE"[col] + str(r)
        st = f' s="{style}"' if style else ""
        return f'<c r="{ref}" t="inlineStr"{st}><is><t xml:space="preserve">{_x(v)}</t></is></c>'

    sheet = ['<row r="1">' + "".join(cell(i, 1, h, 1) for i, h in enumerate(head)) + "</row>"]
    for n, r in enumerate(rows, start=2):
        st = 2 if r["level"] == "ERROR" else 3 if r["level"] == "WARNING" else 0
        vals = [r["ts"], lv.get(r["level"], r["level"]), r["kind"], r["text"].replace(" ⏎ ", "\n"), r["detail"].rstrip()]
        sheet.append(f'<row r="{n}">' + "".join(cell(i, n, v, st) for i, v in enumerate(vals)) + "</row>")
    cols = "".join(f'<col min="{i + 1}" max="{i + 1}" width="{w}" customWidth="1"/>' for i, w in enumerate(widths))
    ws = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
          '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
          '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>'
          f'</sheetView></sheetViews><cols>{cols}</cols><sheetData>{"".join(sheet)}</sheetData>'
          f'<autoFilter ref="A1:E{max(1, len(rows) + 1)}"/></worksheet>')
    styles = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
              '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
              '<fonts count="4"><font><sz val="10"/><name val="Calibri"/></font>'
              '<font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>'
              '<font><sz val="10"/><color rgb="FFC0392B"/><name val="Calibri"/></font>'
              '<font><sz val="10"/><color rgb="FFB9770E"/><name val="Calibri"/></font></fonts>'
              '<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>'
              '<fill><patternFill patternType="solid"><fgColor rgb="FF1F4E9C"/></patternFill></fill></fills>'
              '<borders count="1"><border/></borders><cellStyleXfs count="1"><xf/></cellStyleXfs>'
              '<cellXfs count="4"><xf fontId="0" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>'
              '<xf fontId="1" fillId="2" applyFont="1" applyFill="1"/>'
              '<xf fontId="2" applyFont="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>'
              '<xf fontId="3" applyFont="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf></cellXfs>'
              '</styleSheet>')
    files = {
        "[Content_Types].xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>',
        "_rels/.rels": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>',
        "xl/workbook.xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<sheets><sheet name="Log" sheetId="1" r:id="rId1"/></sheets>'
            '<definedNames><definedName name="_xlnm._FilterDatabase" localSheetId="0" hidden="1">Log!$A$1:$E$'
            f'{max(1, len(rows) + 1)}</definedName></definedNames></workbook>',
        "xl/_rels/workbook.xml.rels": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
            '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>',
        "xl/worksheets/sheet1.xml": ws,
        "xl/styles.xml": styles,
    }
    folder = Path(folder) if folder else _reports_dir()
    path = folder / f"MerchantCheck_log{'_xetalar' if errors_only else ''}_{dt.datetime.now():%Y%m%d_%H%M%S}.xlsx"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return path, len(rows)


def export_txt(folder=None):
    """The raw log (all 3 files, oldest first) as one .txt for IT. Returns the path."""
    import datetime as dt
    for h in _LOG.handlers:
        try:
            h.flush()
        except Exception:
            pass
    parts = []
    for f in [log_file().with_name(f"app.log.{i}") for i in (2, 1)] + [log_file()]:
        try:
            parts.append(f.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            pass
    folder = Path(folder) if folder else _reports_dir()
    path = folder / f"MerchantCheck_log_{dt.datetime.now():%Y%m%d_%H%M%S}.txt"
    path.write_text("".join(parts), encoding="utf-8-sig")
    return path


def stats():
    rows = read(limit=100000)
    return len(rows), sum(1 for r in rows if r["level"] == "ERROR"), sum(1 for r in rows if r["level"] == "WARNING")


def _rows(errors_only):
    return [r for r in read(limit=100000) if not errors_only or r["level"] == "ERROR"]


def export(fmt, errors_only=False, folder=None):
    """One call for every format: xlsx, csv, pdf, json, txt. Returns (path, number of entries or None)."""
    import csv
    import datetime as dt
    import json
    if fmt == "xlsx":
        return export_xlsx(errors_only, folder)
    if fmt == "txt" and not errors_only:
        return export_txt(folder), None
    rows = _rows(errors_only)
    folder = Path(folder) if folder else _reports_dir()
    base = folder / f"MerchantCheck_log{'_xetalar' if errors_only else ''}_{dt.datetime.now():%Y%m%d_%H%M%S}"
    lv = {"INFO": "Info", "WARNING": "Xəbərdarlıq", "ERROR": "XƏTA"}
    if fmt == "csv":
        path = base.with_suffix(".csv")
        with open(path, "w", newline="", encoding="utf-8-sig") as f:          # BOM: Excel shows ə, ş, ğ
            w = csv.writer(f, delimiter=";")
            w.writerow(["Vaxt", "Səviyyə", "Növ", "Məlumat", "Texniki detal"])
            for r in rows:
                w.writerow([_csv_safe(x) for x in (r["ts"], lv.get(r["level"], r["level"]), r["kind"], r["text"],
                                                     r["detail"].rstrip())])
        return path, len(rows)
    if fmt == "json":
        path = base.with_suffix(".json")
        path.write_text(json.dumps([{"time": r["ts"], "level": r["level"], "kind": r["kind"], "message": r["text"],
                                     "detail": r["detail"].rstrip()} for r in rows], ensure_ascii=False, indent=1),
                        encoding="utf-8")
        return path, len(rows)
    if fmt == "txt":
        path = base.with_suffix(".txt")
        path.write_text("".join(f"{r['ts']} | {r['level']} | {r['kind']} | {r['text']}\n{r['detail']}" for r in rows),
                        encoding="utf-8-sig")
        return path, len(rows)
    if fmt == "pdf":
        import html as H
        from pdf_report import render_pdf
        color = {"ERROR": "#C0392B", "WARNING": "#B9770E"}
        trs = "".join(
            f'<tr style="color:{color.get(r["level"], "#222")}"><td>{H.escape(r["ts"])}</td>'
            f'<td>{lv.get(r["level"], r["level"])}</td><td>{H.escape(r["kind"])}</td>'
            f'<td>{H.escape(r["text"])}{"<pre>" + H.escape(r["detail"].rstrip()[:3000]) + "</pre>" if r["detail"] else ""}</td></tr>'
            for r in rows[:5000])
        page = ('<!DOCTYPE html><html><head><meta charset="utf-8"><style>'
                'body{font-family:Segoe UI,Arial;font-size:9pt;margin:18px}h1{font-size:14pt;margin:0 0 4px}'
                'p{color:#555;margin:0 0 10px}table{border-collapse:collapse;width:100%}'
                'th{background:#1F4E9C;color:#fff;text-align:left;padding:4px}td{border-bottom:1px solid #ddd;padding:3px 4px;'
                'vertical-align:top}pre{white-space:pre-wrap;font-size:7.5pt;color:#444;margin:3px 0 0}'
                '@page{size:A4 landscape;margin:10mm}</style></head><body>'
                f'<h1>Merchant Check — jurnal{" (yalnız xətalar)" if errors_only else ""}</h1>'
                f'<p>{dt.datetime.now():%d.%m.%Y %H:%M} · {len(rows)} qeyd · daxili istifadə üçün</p>'
                '<table><tr><th style="width:120px">Vaxt</th><th style="width:70px">Səviyyə</th>'
                f'<th style="width:70px">Növ</th><th>Məlumat</th></tr>{trs}</table></body></html>')
        return render_pdf(page, base), len(rows)
    raise ValueError(f"naməlum format: {fmt}")
