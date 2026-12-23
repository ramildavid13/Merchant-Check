"""
Merchant Check — korporativ pəncərə (ABB rəngləri).
Sayt, descriptor və ya merchant adını yaz, Enter bas, nəticəni gör.
"PDF report" qısa reportu Downloads\\Merchant Reports qovluğuna saxlayır.
Yalnız domen / ad yoxlanır — PAN / MID / müştəri məlumatı yazmayın.
"""
import base64
import ctypes
import datetime as dt
import inspect
import json
import math
import os
import re
import subprocess
import sys
import threading
import time
import tkinter as tk
import tkinter.font as tkfont
from tkinter import ttk, messagebox
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from merchant_check import analyze, STEP_NAMES, extract_domain, cap_first, cap_lines, sweep_temp  # noqa: E402
from pdf_report import save_pdf  # noqa: E402
import history  # noqa: E402
import cf  # noqa: E402
import apikeys  # noqa: E402
try:
    apikeys.import_team_keys()      # keys shared via the team Setup → this user's encrypted files
except Exception:
    pass
import updater  # noqa: E402
import watch  # noqa: E402
import rules  # noqa: E402
import tools  # noqa: E402
import pdf_report  # noqa: E402
import applog  # noqa: E402
applog.setup()

try:                                    # sharp text on high-DPI screens
    ctypes.windll.shcore.SetProcessDpiAwareness(1)
except Exception:
    pass
for _ttf in ("Rubik-Regular.ttf", "Rubik-Medium.ttf", "Rubik-Bold.ttf",
             "IBMPlexSans-Regular.ttf", "IBMPlexSans-Medium.ttf", "IBMPlexSans-SemiBold.ttf", "IBMPlexMono-Regular.ttf"):
    try:                                # private to this process (FR_PRIVATE): no install, no admin rights
        ctypes.windll.gdi32.AddFontResourceExW(str(Path(__file__).resolve().parent / _ttf), 0x10, 0)
    except Exception:
        pass
try:                                    # own taskbar button and icon (not the Python one)
    ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("ABB.AntiFraud.MerchantCheck")
except Exception:
    pass
if os.name == "nt" and not os.environ.get("MC_MULTI") and not os.environ.pop("MC_RELAUNCH", None):
    try:                                # already running (maybe hidden in the tray): show it instead of a 2nd copy
        _other = ctypes.windll.user32.FindWindowW("MerchantCheckTray", None)
        if _other:
            ctypes.windll.user32.PostMessageW(ctypes.c_void_p(_other), 0x0400 + 20, 0, 0x0202)
            sys.exit(0)
    except SystemExit:
        raise
    except Exception:
        pass

# Modern dark palette (neutral surfaces, ABB blue as the only accent) — easy on the eyes for 24/7 monitoring
ABB = "#6E5BFF"          # accent (violet → blue gradient, fintech style)
ABB2 = "#3D8BFF"         # gradient end
ABB_DARK = "#5A47F0"
ABB_DEEP = "#3A2DB0"
ABB_LIGHT = "#A99EFF"
ABB_TINT = "#24223A"     # hover / selected
HEAD = "#0F0F14"         # header
BG = "#0B0B10"           # page
CARD = "#1C1C24"         # panels
CARD2 = "#26262F"        # inputs, inner tiles
INK = "#F5F5F7"
TEXT2 = "#A1A1AE"
MUTED = "#6E6E7C"
LINE = "#25252E"
LINE2 = "#34343F"
GREEN, AMBER, RED = "#3DDC97", "#FFB547", "#FF5C5C"
TINT_G, TINT_A, TINT_R = "#12291F", "#2E2414", "#33191B"

# user interface preferences (theme, notifications, animations): ui.json next to the app
UI_FILE = Path(__file__).resolve().parent / "ui.json"
UI = {"theme": "dark", "notify": True, "anim": True, "compact": False}
try:
    UI.update(json.loads(UI_FILE.read_text(encoding="utf-8")))
except Exception:
    pass


def save_ui():
    try:
        UI_FILE.write_text(json.dumps(UI, ensure_ascii=False, indent=1), encoding="utf-8")
    except Exception:
        pass


# ---------------------------------------------------------------- 2: language (AZ / EN / RU)
# The hooks below are always on: every text given to a widget is remembered in Azerbaijani (the source) and
# shown through T(). Switching the language (set_lang) only re-applies the remembered texts: no restart.
LANG = UI.get("lang", "az")
try:
    import i18n
except Exception:
    i18n = None


def T(s):
    if LANG in ("en", "ru") and i18n is not None and isinstance(s, str) and s:
        try:
            return i18n.tr(s, LANG)
        except Exception:
            return s
    return s


def _keep_src(store, key, val):
    """Remember the source text; a text read back with cget() and set again (already translated) keeps the old one."""
    old = store.get(key)
    if not (isinstance(old, str) and T(old) == val):
        store[key] = val


def _tr_opts(d, store=None):
    if d:
        for k in ("text", "label"):
            if isinstance(d.get(k), str):
                if store is not None:
                    _keep_src(store, k, d[k])
                d[k] = T(d[k])
    return d


_base_init = tk.BaseWidget.__init__


def _bw_init(self, master, widgetName, cnf={}, kw={}, extra=()):
    src = {}
    _base_init(self, master, widgetName, _tr_opts(dict(cnf), src) if cnf else cnf,
               _tr_opts(dict(kw), src) if kw else kw, extra)
    if src:
        self._mc_src = src


tk.BaseWidget.__init__ = _bw_init
_misc_conf = tk.Misc.configure


def _conf(self, cnf=None, **kw):
    if not (isinstance(cnf, dict) or kw):
        return _misc_conf(self, cnf)
    src = self.__dict__.setdefault("_mc_src", {})
    return _misc_conf(self, _tr_opts(dict(cnf), src) if isinstance(cnf, dict) else cnf, **_tr_opts(kw, src))


tk.Misc.configure = tk.Misc.config = _conf
_i18n_ct, _i18n_ic = tk.Canvas.create_text, tk.Canvas.itemconfigure


def _create_text(self, *a, **kw):
    src = kw.get("text")
    item = _i18n_ct(self, *a, **_tr_opts(kw))
    if isinstance(src, str) and src:
        self.__dict__.setdefault("_mc_items", {})[item] = src
    return item


def _itemconf(self, tag, cnf=None, **kw):
    if isinstance(kw.get("text"), str) and isinstance(tag, (int, str)):
        _keep_src(self.__dict__.setdefault("_mc_items", {}), tag, kw["text"])
    return _i18n_ic(self, tag, cnf, **_tr_opts(kw))


tk.Canvas.create_text = _create_text
tk.Canvas.itemconfigure = tk.Canvas.itemconfig = _itemconf
_title = tk.Wm.title


def _wm_title(self, s=None):
    if s:
        self.__dict__["_mc_title"] = s
    return _title(self, T(s) if s else s)


tk.Wm.title = tk.Wm.wm_title = _wm_title
_heading = ttk.Treeview.heading


def _tv_heading(self, col, option=None, **kw):
    if isinstance(kw.get("text"), str):
        self.__dict__.setdefault("_mc_heads", {})[col] = kw["text"]
    return _heading(self, col, option, **_tr_opts(kw))


ttk.Treeview.heading = _tv_heading
_tv_ins, _tv_item = ttk.Treeview.insert, ttk.Treeview.item


def _vals(self, iid, kw):
    v = kw.get("values")
    if isinstance(v, (list, tuple)):
        if iid is not None:
            self.__dict__.setdefault("_mc_rows", {})[iid] = list(v)
        kw["values"] = [T(x) if isinstance(x, str) else x for x in v]
    return kw


def _tv_insert(self, parent, index, iid=None, **kw):
    v = kw.get("values")
    out = _tv_ins(self, parent, index, iid, **_vals(self, None, kw))
    if isinstance(v, (list, tuple)):
        self.__dict__.setdefault("_mc_rows", {})[out] = list(v)
    return out


ttk.Treeview.insert = _tv_insert
ttk.Treeview.item = lambda self, item, option=None, **kw: _tv_item(self, item, option, **_vals(self, item, kw))


def retranslate(w):
    """Shows every remembered source text of w and its children in the current language."""
    if isinstance(w, RoundButton):
        w._layout()
    elif isinstance(w, SelLabel):
        w._set(w._src)
    else:
        src = w.__dict__.get("_mc_src")
        if src:
            try:
                _conf(w, **src)
            except tk.TclError:
                pass
        for item, txt in list((w.__dict__.get("_mc_items") or {}).items()):
            try:
                _i18n_ic(w, item, text=T(txt))
            except tk.TclError:
                w._mc_items.pop(item, None)
    if isinstance(w, ttk.Treeview):
        for col, txt in (w.__dict__.get("_mc_heads") or {}).items():
            try:
                _heading(w, col, text=T(txt))
            except tk.TclError:
                pass
        rows = w.__dict__.get("_mc_rows") or {}
        for iid in list(rows):
            if w.exists(iid):
                _tv_item(w, iid, values=[T(x) if isinstance(x, str) else x for x in rows[iid]])
            else:
                rows.pop(iid, None)
    if w.__dict__.get("_mc_title"):
        _title(w, T(w._mc_title))
    for ch in w.winfo_children():
        retranslate(ch)
def set_lang(v):
    """Changes the language in place: the window stays open, the current result and lists stay."""
    global LANG
    if v == UI.get("lang", "az"):
        return
    UI["lang"] = v
    save_ui()
    LANG = v
    root.config(cursor="watch")
    try:
        retranslate(root)
    finally:
        root.config(cursor="")
    for fn in LANG_HOOKS:
        try:
            fn()
        except Exception:
            applog.error("Dil dəyişəndə panel yenilənmədi", True, kind="ui")
    toast({"az": "Dil: Azərbaycanca", "en": "Language: English", "ru": "Язык: русский"}[v], "ok", 2200)


LANG_HOOKS = []          # panels that draw their own texts register a redraw here


PURPLE, PURPLE_TINT = "#B79CFF", "#221B38"           # header badges (Live 24/7, ABB ANTI-FRAUD)
CYAN, CYAN_TINT = "#22D3EE", "#0C2329"                # header clock
PAL_NAMES = ("ABB", "ABB2", "ABB_DARK", "ABB_DEEP", "ABB_LIGHT", "ABB_TINT", "HEAD", "BG", "CARD", "CARD2", "INK", "TEXT2",
             "MUTED", "LINE", "LINE2", "GREEN", "AMBER", "RED", "TINT_G", "TINT_A", "TINT_R",
             "PURPLE", "PURPLE_TINT", "CYAN", "CYAN_TINT")
GLASS = bool(UI.get("glass", True))                    # 41: frosted-glass cards (bright top edge, tinted panels)
if GLASS:
    CARD, CARD2, LINE = "#1D1C2A", "#272637", "#2C2B3A"
RADIUS_K = {"sharp": 0.35, "normal": 1.0, "round": 1.6}.get(UI.get("corners", "normal"), 1.0)   # 56: corner style
IBM = True                              # IBM Carbon design (the only design): square corners, flat layers, IBM Blue 60, Gray 100 theme
IBM_DARK = dict(
    ABB="#0F62FE", ABB2="#0F62FF", ABB_DARK="#0353E9", ABB_DEEP="#002D9C", ABB_LIGHT="#78A9FF", ABB_TINT="#1C2A40",
    HEAD="#171717", BG="#161616", CARD="#262626", CARD2="#393939",
    INK="#F4F4F4", TEXT2="#C6C6C6", MUTED="#8D8D8D", LINE="#333333", LINE2="#525252",
    GREEN="#42BE65", AMBER="#F1C21B", RED="#FA4D56", TINT_G="#122A1A", TINT_A="#2E2A10", TINT_R="#3A1416",
    PURPLE="#A56EFF", PURPLE_TINT="#2A1E40", CYAN="#33B1FF", CYAN_TINT="#0B2438")
IBM_LIGHT = dict(
    ABB="#0F62FD", ABB2="#0F62FC", ABB_DARK="#0050E6", ABB_DEEP="#002D9B", ABB_LIGHT="#0043CE", ABB_TINT="#EDF5FF",
    HEAD="#FFFFFD", BG="#F4F4F4", CARD="#FFFFFF", CARD2="#F2F2F2",
    INK="#161616", TEXT2="#525252", MUTED="#6F6F6F", LINE="#C2C2C2", LINE2="#A8A8A9",
    GREEN="#24A148", AMBER="#8E6A00", RED="#DA1E28", TINT_G="#DEFBE6", TINT_A="#FCF4D6", TINT_R="#FFF1F1",
    PURPLE="#8A3FFC", PURPLE_TINT="#F6F2FF", CYAN="#0072C3", CYAN_TINT="#E5F6FF")
if IBM:
    GLASS = False
    RADIUS_K = 0
    globals().update(IBM_DARK)
PAL_DARK = {k: globals()[k] for k in PAL_NAMES}
PAL_LIGHT = dict(                           # light palette for day shifts (every value unique: the live switch maps them)
    ABB="#5B4BFF", ABB2="#3B7BFF", ABB_DARK="#4A3AE6", ABB_DEEP="#2E2399", ABB_LIGHT="#4A3AD9", ABB_TINT="#EEEBFF",
    HEAD="#FFFFFF", BG="#F4F4F8", CARD="#FFFFFE", CARD2="#F0F0F5",
    INK="#111118", TEXT2="#5E5E6E", MUTED="#9292A0", LINE="#EAEAF0", LINE2="#DCDCE4",
    GREEN="#12A36B", AMBER="#D98A00", RED="#E5484D", TINT_G="#E4F7EE", TINT_A="#FFF4E0", TINT_R="#FDECEC",
    PURPLE="#7C3AED", PURPLE_TINT="#F1EBFE", CYAN="#0891B2", CYAN_TINT="#E0F7FB")
if IBM:
    PAL_LIGHT = IBM_LIGHT
LIGHT = UI.get("theme") == "light"
if LIGHT:
    globals().update(PAL_LIGHT)


def make_theme():  # color, tint, label, word
    return {"✅": (GREEN, TINT_G, "REAL", "aşağı risk"),
            "⚠️": (AMBER, TINT_A, "ŞÜBHƏLİ", "əlavə yoxlama lazımdır"),
            "❌": (RED, TINT_R, "PHISHING", "yüksək risk"),
            "❔": (TEXT2, CARD2, "YOXLANMADI", "yoxlamalar alınmadı")}


THEME = make_theme()
F = FD = "Segoe UI"     # text / headings; set to the Windows 11 fonts below when installed
MONO = "Consolas"
FM = F                  # regular text: Rubik Medium when shipped (looks modern, not thin)
state = {"check": None, "busy": False, "raw": "", "prev": [], "scan": 0, "cancel": None, "t0": None}


def hover(btn, normal, over):
    btn._hv = (normal, over)
    btn.bind("<Enter>", lambda e: btn["state"] != "disabled" and btn.config(bg=btn._hv[1]))
    btn.bind("<Leave>", lambda e: btn["state"] != "disabled" and btn.config(bg=btn._hv[0]))


# ---------------------------------------------------------------- modern widgets: rounded cards, buttons, icons
ICON_FONT = "Segoe MDL2 Assets"          # set to Segoe Fluent Icons (Windows 11) after the window exists
ICONS = {"search": "\uE721", "pdf": "\uE896", "history": "\uE81C", "eye": "\uE890", "check": "\uE73E",
         "list": "\uE8FD", "settings": "\uE713", "key": "\uE8D7", "cloud": "\uE753", "close": "\uE711",
         "shield": "\uEA18", "refresh": "\uE72C", "excel": "\uE9F9", "save": "\uE74E", "delete": "\uE74D",
         "copy": "\uE8C8", "clock": "\uE823", "globe": "\uE774", "warn": "\uE7BA", "alarm": "\uEA8F",
         "remove": "\uE738", "done": "\uE930", "chart": "\uE9D2",
         "cut": "\uE8C6", "paste": "\uE77F", "selectall": "\uE8B3", "undo": "\uE7A7", "redo": "\uE7A6", "doc": "\uE8A5", "back": "\uE72B", "forward": "\uE72A", "open": "\uE8E5", "blank": " ", "menu": "\uE700", "collapse": "\uE76B", "expand": "\uE76C",
         "moon": "\uE708", "sun": "\uE706", "keyboard": "\uE765", "info": "\uE946", "bell": "\uEA8F",
         "play": "\uE768", "rules": "\uE9D5", "add": "\uE710", "edit": "\uE70F"}


_BLENDS = {}


def blend(c1, c2, a):
    """Mix two #rrggbb colours: a=1 → c1, a=0 → c2."""
    x = [int(c1[i:i + 2], 16) for i in (1, 3, 5)]
    y = [int(c2[i:i + 2], 16) for i in (1, 3, 5)]
    r = "#" + "".join(f"{round(p * a + q * (1 - a)):02x}" for p, q in zip(x, y))
    if r.lower() not in (c1.lower(), c2.lower()):     # (a mix equal to one of its inputs would point at itself)
        _BLENDS.setdefault(r.lower(), (c1, c2, a))    # remembered so a live theme switch can redo the mix
    return r


def round_pts(x1, y1, x2, y2, r):
    r = max(0, min(r, (x2 - x1) / 2, (y2 - y1) / 2))
    return [x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r, x2, y2 - r, x2, y2, x2 - r, y2, x1 + r, y2,
            x1, y2, x1, y2 - r, x1, y1 + r, x1, y1]


_RR = {}


def _rgb(c):
    r, g, b = root.winfo_rgb(c)
    return r >> 8, g >> 8, b >> 8


def _cov(px, py, x1, y1, x2, y2, r):
    """Share of pixel (px, py) inside a rounded rectangle: signed distance from the pixel centre,
    so curves get a smooth 1-pixel edge instead of steps."""
    x, y = px + 0.5, py + 0.5
    hw, hh = (x2 - x1) / 2, (y2 - y1) / 2
    r = min(r, hw, hh)
    qx = abs(x - (x1 + hw)) - (hw - r)
    qy = abs(y - (y1 + hh)) - (hh - r)
    d = math.hypot(max(qx, 0.0), max(qy, 0.0)) + min(max(qx, qy), 0.0) - r
    return max(0.0, min(1.0, 0.5 - d))


def rr_image(w, h, r, fill, border=None, bg=None, fill2=None, knob=None):
    """Anti-aliased rounded rectangle (optional left→right gradient, 1 px border, round knob) as a PhotoImage."""
    bg = bg or BG
    key = (w, h, r, fill, border, bg, fill2, knob)
    if key in _RR:
        return _RR[key]
    w, h = max(2, int(w)), max(2, int(h))
    r = max(0, min(r, w // 2, h // 2))
    F1, G = _rgb(fill), _rgb(bg)
    F2 = _rgb(fill2) if fill2 else F1
    B = _rgb(border) if border else None
    K = (knob[0], knob[1], knob[2], _rgb(knob[3])) if knob else None
    hexs = lambda c: "#%02x%02x%02x" % tuple(max(0, min(255, int(round(v)))) for v in c)
    grad = [tuple(F1[i] + (F2[i] - F1[i]) * (x / (w - 1)) for i in range(3)) for x in range(w)]

    def pixel(px, py):
        fc = grad[px]
        corner = (px < r or px >= w - r) and (py < r or py >= h - r)
        edge = px == 0 or py == 0 or px == w - 1 or py == h - 1
        if corner or (edge and B):
            a = _cov(px, py, 0, 0, w, h, r)
            b = _cov(px, py, 1, 1, w - 1, h - 1, max(r - 1, 0)) if B else a
            bc = B or fc
            c = tuple(G[i] * (1 - a) + bc[i] * (a - b) + fc[i] * b for i in range(3))
        else:
            c = fc
        if K and abs(px + 0.5 - K[0]) <= K[2] + 1 and abs(py + 0.5 - K[1]) <= K[2] + 1:
            k = _cov(px, py, K[0] - K[2], K[1] - K[2], K[0] + K[2], K[1] + K[2], K[2])
            c = tuple(c[i] * (1 - k) + K[3][i] * k for i in range(3))
        return hexs(c)
    plain = None
    rows = []
    for py in range(h):
        if r <= py < h - r and py not in (0, h - 1) and not (K and abs(py + 0.5 - K[1]) <= K[2] + 1):
            if plain is None:
                plain = "{" + " ".join(pixel(px, py) for px in range(w)) + "}"
            rows.append(plain)
        else:
            rows.append("{" + " ".join(pixel(px, py) for px in range(w)) + "}")
    img = tk.PhotoImage(width=w, height=h)
    img.put(" ".join(rows))
    _RR[key] = img
    return img


def rr_corners(r, fill, border, bg):
    """The four corners of a rounded card (top-left, top-right, bottom-left, bottom-right)."""
    key = ("q", r, fill, border, bg)
    if key not in _RR:
        full = rr_image(2 * r, 2 * r, r, fill, border, bg)
        qs = []
        for x, y in ((0, 0), (r, 0), (0, r), (r, r)):
            q = tk.PhotoImage(width=r, height=r)
            q.tk.call(q, "copy", full, "-from", x, y, x + r, y + r)
            qs.append(q)
        _RR[key] = qs
    return _RR[key]


def parent_bg(w):
    try:
        return w.cget("bg")
    except tk.TclError:
        return BG


class Card(tk.Canvas):
    """Rounded panel. Children go into .body (a Frame); the card grows with its content."""

    def __init__(self, master, fill=CARD, border=LINE, radius=16, fit_width=False, cursor="", **kw):
        super().__init__(master, bg=parent_bg(master), highlightthickness=0, bd=0, height=8, width=8,
                         cursor=cursor, **kw)
        if IBM:
            radius = 0                               # Carbon: square tiles and buttons
        elif radius >= 8:
            radius = max(3, round(radius * RADIUS_K))
        self.fill, self.border, self.radius, self.fit_width = fill, border, radius, fit_width
        self.inset = int(radius * 0.3) + 2           # keeps the body off the rounded corners
        self.body = tk.Frame(self, bg=fill, cursor=cursor)
        self._win = self.create_window(self.inset, self.inset, window=self.body, anchor="nw")
        self.bind("<Configure>", self._redraw)
        self.body.bind("<Configure>", self._fit)
        # start taller than the margins: a body placed fully outside the canvas is never shown and never grows
        super().configure(height=2 * self.inset + 8, width=2 * self.inset + 8)
        self.after_idle(self._fit)

    def _fit(self, e=None):
        h = self.body.winfo_reqheight() + 2 * self.inset
        if int(float(self.cget("height"))) != h:
            super().configure(height=h)
        if self.fit_width:
            w = self.body.winfo_reqwidth() + 2 * self.inset
            if int(float(self.cget("width"))) != w:
                super().configure(width=w)

    def _redraw(self, e=None):
        w, h = self.winfo_width(), self.winfo_height()
        self.delete("shape")
        if w > 4 and h > 4:
            r = int(min(self.radius, w // 2, h // 2))
            fill, bd = self.fill, (self.border if self.border and self.border != self.fill else None)
            self.create_rectangle(r, 0, w - r, h, fill=fill, outline="", tags="shape")
            self.create_rectangle(0, r, w, h - r, fill=fill, outline="", tags="shape")
            hi = None
            if bd and GLASS and h > 24:
                hi = "#FFFFFF" if LIGHT else blend("#FFFFFF", bd, 0.2)   # light catching the top edge of the glass
            if bd:
                self.create_line(r, 0, w - r, 0, fill=hi or bd, tags="shape")
                self.create_line(r, h - 1, w - r, h - 1, fill=bd, tags="shape")
                if hi:
                    seg = max(1, (h - 2 * r) * 0.45 / 6)
                    for k in range(6):
                        y0, y1 = r + k * seg, r + (k + 1) * seg
                        c_ = blend(bd, hi, (k + 1) / 7)
                        self.create_line(0, y0, 0, y1, fill=c_, tags="shape")
                        self.create_line(w - 1, y0, w - 1, y1, fill=c_, tags="shape")
                    top = r + 6 * seg
                else:
                    top = r
                self.create_line(0, top, 0, h - r, fill=bd, tags="shape")
                self.create_line(w - 1, top, w - 1, h - r, fill=bd, tags="shape")
            if r:
                q = list(rr_corners(r, fill, bd, self.cget("bg")))
                if hi:
                    q[:2] = rr_corners(r, fill, hi, self.cget("bg"))[:2]
                for img, x, y in zip(q, (0, w - r, 0, w - r), (0, 0, h - r, h - r)):
                    self.create_image(x, y, image=img, anchor="nw", tags="shape")
            self.tag_lower("shape")
        if not self.fit_width:
            self.itemconfigure(self._win, width=max(1, w - 2 * self.inset))

    def set_colors(self, fill=None, border=None):
        if fill:
            self.fill = fill
            self.body.config(bg=fill)
        if border:
            self.border = border
        self._redraw()

    def refit(self):
        self.body.update_idletasks()
        self._fit()


def make_btn_kinds():  # fill, hover fill, text, border
    return {
        "primary": (ABB, ABB_DARK, "white", None),
        "secondary": (CARD2, LINE2, INK, LINE2),
        "ghost": (None, CARD2, TEXT2, None),
        "danger": (None, TINT_R, RED, LINE2),
        "success": (GREEN, blend(GREEN, "#000000", 0.85), "#08140E", None),
        "warning": (AMBER, blend(AMBER, "#000000", 0.85), "#1A1306", None),
    }


BTN_KINDS = make_btn_kinds()


class RoundButton(tk.Canvas):
    """Flat rounded button with an optional Segoe icon. config(text=, icon=, state=, command=) like tk.Button."""

    def __init__(self, master, text="", icon=None, kind="secondary", command=None, size=10, bold=True,
                 padx=16, pady=8, radius=12, state="normal"):
        super().__init__(master, bg=parent_bg(master), highlightthickness=0, bd=0, cursor="hand2")
        if IBM:
            radius = 0                               # Carbon: square tiles and buttons
        elif radius >= 8:
            radius = max(3, round(radius * RADIUS_K))
        self._text, self._icon, self._kind, self._cmd, self._state = text, icon, kind, command, state
        self._src = text
        self._padx, self._pady, self._radius, self._hover, self._fixed_h = padx, pady, radius, False, None
        self._ht = 0.0                     # 0 = normal … 1 = hover colour (animated)
        self.font = tkfont.Font(root=master, family=F if bold else FM, size=size, weight="bold" if bold else "normal")
        self.ifont = tkfont.Font(root=master, family=ICON_FONT, size=size)
        self._shape = self.create_image(0, 0, anchor="nw")
        self._ic = self.create_text(0, 0, font=self.ifont, anchor="w")
        self._tx = self.create_text(0, 0, font=self.font, anchor="w")
        self.bind("<Enter>", lambda e: self._set_hover(True))
        self.bind("<Leave>", lambda e: self._set_hover(False))
        self.bind("<ButtonRelease-1>", self._click)
        self._layout()

    def _set_hover(self, on):
        self._hover = on
        start = self._ht

        def step(x):
            if not self.winfo_exists():
                return
            self._ht = start + ((1.0 if on else 0.0) - start) * x
            self._paint()
        animate(("btn", id(self)), 6, step)

    def _click(self, e):
        if self._state != "disabled" and self._cmd and 0 <= e.x <= self.winfo_width() and 0 <= e.y <= self.winfo_height():
            self._cmd()

    def invoke(self):
        if self._state != "disabled" and self._cmd:
            self._cmd()

    def _layout(self):
        self._text = T(self._src)
        ic = ICONS.get(self._icon, self._icon or "")
        tw = self.font.measure(self._text) if self._text else 0
        iw = self.ifont.measure(ic) if ic else 0
        gap = 8 if (tw and iw) else 0
        h = self._fixed_h or (self.font.metrics("linespace") + 2 * self._pady)
        w = tw + iw + gap + 2 * self._padx
        super().configure(width=w, height=h)
        x = self._padx
        self.itemconfigure(self._ic, text=ic)
        self.coords(self._ic, x, h / 2 + 1)
        self.itemconfigure(self._tx, text=self._text)
        self.coords(self._tx, x + iw + gap, h / 2)
        self._wh = (w, h)
        self._paint()

    def _paint(self):
        fill, hov, fg, border = BTN_KINDS[self._kind]
        bg = parent_bg(self.master)
        if self._state == "disabled":
            f, o, c = (CARD2 if fill else bg), (LINE if (fill or border) else bg), MUTED
            super().configure(cursor="arrow")
        else:
            t_ = max(0.0, min(1.0, self._ht))
            f = blend(hov or bg, fill or bg, t_) if t_ > 0 else (fill or bg)
            o, c = (border or f), (blend(INK, fg, t_) if self._kind == "ghost" and t_ > 0 else fg)
            super().configure(cursor="hand2")
        w, h = getattr(self, "_wh", (0, 0))
        if w > 4 and (f != bg or o != bg):
            f2 = None
            if self._kind == "primary" and self._state != "disabled":
                t_ = max(0.0, min(1.0, self._ht))
                f, f2 = blend(blend(ABB, "#FFFFFF", 0.86), ABB, t_), blend(blend(ABB2, "#FFFFFF", 0.86), ABB2, t_)
                o = f
            self._img = rr_image(w, h, self._radius, f, o if o != f else None, bg, f2)
            self.itemconfigure(self._shape, image=self._img)
        else:
            self.itemconfigure(self._shape, image="")
        self.itemconfigure(self._ic, fill=c)
        self.itemconfigure(self._tx, fill=c)

    def set_height(self, h):
        if h > 10 and h != self._fixed_h:
            self._fixed_h = h
            self._layout()

    def configure(self, cnf=None, **kw):
        if cnf:
            kw.update(cnf)
        relayout = False
        for k, attr in (("text", "_src"), ("icon", "_icon"), ("kind", "_kind")):
            if k in kw:
                val = kw.pop(k)
                if not (k == "text" and val == self._text and val != self._src):     # cget() value set back
                    setattr(self, attr, val)
                relayout = True
        if "command" in kw:
            self._cmd = kw.pop("command")
        if "state" in kw:
            self._state = kw.pop("state")
            relayout = True
        if "bg" in kw:
            super().configure(bg=kw.pop("bg"))
            relayout = True
        if kw:
            super().configure(**kw)
        if relayout:
            self._layout()

    config = configure

    def cget(self, key):
        return {"text": self._text, "state": self._state, "command": self._cmd}.get(key) if key in (
            "text", "state", "command") else super().cget(key)


def field(parent, textvariable=None, show="", font_size=10, icon=None):
    """Rounded input box. Returns (card, entry); the border turns blue while typing."""
    box = Card(parent, fill=CARD2, border=LINE2, radius=8)
    if icon:
        tk.Label(box.body, text=ICONS[icon], font=(ICON_FONT, font_size), bg=CARD2, fg=MUTED).pack(side="left", padx=(8, 0))
    e = tk.Entry(box.body, textvariable=textvariable, show=show, font=(FM, font_size), relief="flat", bd=0,
                 bg=CARD2, fg=INK, insertbackground=INK, highlightthickness=0, selectbackground=ABB)
    e.pack(side="left", fill="x", expand=True, padx=8, ipady=4)
    e.bind("<FocusIn>", lambda ev: box.set_colors(border=ABB), add="+")
    e.bind("<FocusOut>", lambda ev: box.set_colors(border=LINE2), add="+")
    return box, e


class PopupMenu:
    """Context menu drawn in the app's own style (rounded, icons, smooth hover) instead of the
    old Windows menu, which looks blocky on a dark theme. Same calls as tk.Menu: add_command / add_separator / tk_popup."""
    KEY = "#010203"                                   # transparent colour → rounded corners

    def __init__(self, master, **_):
        self.master, self.items = master, []

    def add_command(self, label, command=None, state="normal", icon=None):
        self.items.append((T(label), command, state, icon))

    def add_separator(self):
        self.items.append(None)

    def grab_release(self):
        pass

    def tk_popup(self, x, y):
        PopupMenu.close_open()
        win = tk.Toplevel(self.master)
        win.overrideredirect(True)
        win.configure(bg=self.KEY)
        try:
            win.wm_attributes("-transparentcolor", self.KEY)
            win.wm_attributes("-topmost", True)
        except tk.TclError:
            pass
        PopupMenu.current = win
        card_ = Card(win, fill=CARD2, border=LINE2, radius=10, fit_width=True)
        card_.configure(bg=self.KEY)
        card_.pack()
        box = tk.Frame(card_.body, bg=CARD2)
        box.pack(padx=4, pady=4)
        fnt = (FM, 10)
        for it in self.items:
            if it is None:
                tk.Frame(box, bg=LINE2, height=1).pack(fill="x", padx=8, pady=4)
                continue
            label, cmd, st, icon = it
            on = st != "disabled"
            row_ = tk.Frame(box, bg=CARD2, cursor="hand2" if on else "arrow")
            row_.pack(fill="x")
            ic = tk.Label(row_, text=ICONS.get(icon, ""), font=(ICON_FONT, 9), width=2, bg=CARD2,
                          fg=TEXT2 if on else LINE2)
            ic.pack(side="left", padx=(8, 4), pady=6)
            lb = tk.Label(row_, text=label, font=fnt, bg=CARD2, fg=INK if on else MUTED, anchor="w")
            lb.pack(side="left", fill="x", expand=True, padx=(0, 18), pady=6)
            parts = (row_, ic, lb)
            if on:
                def enter(e, parts=parts):
                    for w in parts:
                        w.config(bg=ABB_TINT)
                    parts[1].config(fg=ABB_LIGHT)

                def leave(e, parts=parts):
                    for w in parts:
                        w.config(bg=CARD2)
                    parts[1].config(fg=TEXT2)

                def click(e, cmd=cmd):
                    PopupMenu.close_open()
                    try:
                        self.master.focus_set()       # back to the field / text the menu belongs to
                    except tk.TclError:
                        pass
                    if cmd:
                        cmd()
                for w in parts:
                    w.bind("<Enter>", enter)
                    w.bind("<Leave>", leave)
                    w.bind("<ButtonRelease-1>", click)
        win.update_idletasks()
        card_.refit()
        win.update_idletasks()
        w_, h_ = win.winfo_reqwidth(), win.winfo_reqheight()
        sw, sh = win.winfo_screenwidth(), win.winfo_screenheight()
        x = min(x, sw - w_ - 4)
        y = y if y + h_ < sh - 40 else y - h_
        win.geometry(f"+{x}+{y}")
        win.bind("<Escape>", lambda e: PopupMenu.close_open())
        win.bind("<FocusOut>", lambda e: win.after(80, lambda: PopupMenu.close_if_unfocused(win)))
        win.focus_force()

    current = None

    @staticmethod
    def close_open():
        w = PopupMenu.current
        PopupMenu.current = None
        if w is not None:
            try:
                w.destroy()
            except tk.TclError:
                pass

    @staticmethod
    def close_if_unfocused(win):
        try:
            f = win.focus_get()
        except (tk.TclError, KeyError):
            f = None
        if f is None or str(f).split(".")[1:2] != str(win).split(".")[1:2]:
            if PopupMenu.current is win:
                PopupMenu.close_open()


_anim_ids = {}


def animate(key, frames, fn, ms=16):
    """Calls fn(t) with t going 0→1 (ease-out) over `frames` steps; a newer animation with the same key wins.
    When animations are turned off in Settings, fn(1) runs at once."""
    _anim_ids[key] = token = _anim_ids.get(key, 0) + 1
    if not UI.get("anim", True):
        fn(1.0)
        return

    def step(i):
        if _anim_ids.get(key) != token:
            return
        try:
            fn(1 - (1 - i / frames) ** 3)
        except tk.TclError:
            return
        if i < frames:
            root.after(ms, step, i + 1)
    step(1)


def hover_card(card, over=None, lift=True):
    """Under the mouse the card glows: the border fades to the accent colour and the fill gets a touch lighter."""
    card._hover_over = over
    card._hov = None                      # (fill, border) before the hover

    def inside():
        try:
            w = card.winfo_containing(*card.winfo_pointerxy())
        except (tk.TclError, KeyError):
            return False
        while w is not None:
            if w is card:
                return True
            w = getattr(w, "master", None)
        return False

    def fade(on):
        if on and card._hov is None:
            card._hov = (card.fill, card.border)
        if card._hov is None:
            return
        f0, b0 = card._hov
        b0 = b0 or f0
        b1 = card._hover_over or blend(ABB, b0 if b0.startswith("#") else LINE, 0.55)
        f1 = blend(INK, f0, 0.045) if lift and f0.startswith("#") else f0

        def step(x):
            if not card.winfo_exists():
                return
            k = round((x if on else 1 - x) * 4) / 4      # 5 fixed colour levels: the rounded pictures come from cache
            fill = blend(f1, f0, k) if f1 != f0 else f0
            border = blend(b1, b0, k) if b0.startswith("#") else b1
            if getattr(card, "_hv_last", None) == (fill, border) and x < 1:
                return                                    # nothing changed in this frame: no repaint
            card._hv_last = (fill, border)
            card.set_colors(fill=fill, border=border)
            if f1 != f0:
                paint_bg(card.body, fill)
            if not on and x >= 1:
                card.set_colors(fill=f0, border=b0)
                if f1 != f0:
                    paint_bg(card.body, f0)
                card._hov = None
        animate(("hc", id(card)), 7, step)

    def leave(e):
        root.after(15, lambda: (not inside()) and fade(False))

    def bind_all_children(w):
        w.bind("<Enter>", lambda e: fade(True), add="+")
        w.bind("<Leave>", leave, add="+")
        for ch in w.winfo_children():
            if not isinstance(ch, RoundButton):
                bind_all_children(ch)
    bind_all_children(card)


class Tooltip:
    """Small hint under a widget after the mouse rests on it (shows the keyboard shortcut)."""

    def __init__(self, widget, text):
        self.w, self.text, self.tip, self.job = widget, text, None, None
        widget.bind("<Enter>", self._sched, add="+")
        widget.bind("<Leave>", self._hide, add="+")
        widget.bind("<ButtonPress>", self._hide, add="+")

    def _sched(self, e=None):
        self._cancel()
        self.job = self.w.after(550, self._show)

    def _cancel(self):
        if self.job:
            try:
                self.w.after_cancel(self.job)
            except tk.TclError:
                pass
            self.job = None

    def _show(self):
        self.job = None
        if self.tip or not self.w.winfo_exists():
            return
        tw = tk.Toplevel(self.w)
        tw.overrideredirect(True)
        try:
            tw.wm_attributes("-topmost", True)
        except tk.TclError:
            pass
        fr = tk.Frame(tw, bg=LINE2)
        fr.pack()
        tk.Label(fr, text=self.text, bg=CARD2, fg=INK, font=(FM, 9), padx=9, pady=4).pack(padx=1, pady=1)
        tw.update_idletasks()
        x = self.w.winfo_rootx() + self.w.winfo_width() // 2 - tw.winfo_reqwidth() // 2
        y = self.w.winfo_rooty() + self.w.winfo_height() + 6
        if y + tw.winfo_reqheight() > self.w.winfo_screenheight() - 40:
            y = self.w.winfo_rooty() - tw.winfo_reqheight() - 6
        tw.geometry(f"+{max(0, x)}+{y}")
        self.tip = tw

    def _hide(self, e=None):
        self._cancel()
        if self.tip:
            try:
                self.tip.destroy()
            except tk.TclError:
                pass
            self.tip = None


class SlimScrollbar(tk.Canvas):
    """Thin rounded scrollbar like Windows 11 / macOS: a slim thumb that widens on hover; hidden when not needed.
    Same interface as a Tk scrollbar: command=widget.yview, widget.configure(yscrollcommand=bar.set)."""

    def __init__(self, master, command, bg=None):
        super().__init__(master, width=14, bg=bg or parent_bg(master), highlightthickness=0, bd=0, cursor="arrow")
        self.command, self.first, self.last = command, 0.0, 1.0
        self._hover, self._drag, self._hw = False, None, 0.0
        self.bind("<Configure>", lambda e: self._draw())
        self.bind("<Enter>", lambda e: self._set_hover(True))
        self.bind("<Leave>", lambda e: self._set_hover(False))
        self.bind("<Button-1>", self._press)
        self.bind("<B1-Motion>", self._motion)
        self.bind("<ButtonRelease-1>", lambda e: (setattr(self, "_drag", None), self._draw()))

    def set(self, first, last):
        self.first, self.last = float(first), float(last)
        self._draw()

    def needed(self):
        return self.last - self.first < 0.999

    def _set_hover(self, on):
        self._hover = on
        start = self._hw

        def step(x):
            if self.winfo_exists():
                self._hw = start + ((1.0 if on else 0.0) - start) * x
                self._draw()
        animate(("sb", id(self)), 6, step)

    def _thumb(self):
        h = self.winfo_height()
        y0 = self.first * h
        y1 = max(y0 + 28, self.last * h)
        if y1 > h:
            y0, y1 = h - (y1 - y0), h
        return y0, y1

    def _draw(self):
        self.delete("all")
        if not self.needed() or self.winfo_height() < 20:
            return
        w = self.winfo_width()
        k = 1.0 if self._drag else self._hw
        tw = 4 + 4 * k                                   # 4 px thin, 8 px under the mouse
        col = blend(INK, self.cget("bg"), 0.26 + 0.3 * k)
        if k > 0.05:                                     # faint track while hovering
            self.create_line(w - 7, 6, w - 7, self.winfo_height() - 6, width=tw, capstyle="round",
                             fill=blend(INK, self.cget("bg"), 0.06 * k))
        y0, y1 = self._thumb()
        self.create_line(w - 7, y0 + 2 + tw / 2, w - 7, y1 - 2 - tw / 2, width=tw, capstyle="round", fill=col)

    def _press(self, e):
        if not self.needed():
            return
        y0, y1 = self._thumb()
        if y0 <= e.y <= y1:
            self._drag = (e.y, self.first)
        else:
            self.command("scroll", -1 if e.y < y0 else 1, "pages")
        self._draw()

    def _motion(self, e):
        if self._drag:
            y, f0 = self._drag
            self.command("moveto", f0 + (e.y - y) / max(1, self.winfo_height()))


class ScrollFrame(tk.Frame):
    """Vertically scrolling area: smooth mouse-wheel / touchpad scrolling, Page Up / Page Down,
    and a slim scrollbar floating over the right edge (shown only when the content is taller). Children go into .inner."""

    def __init__(self, master, bg=BG):
        super().__init__(master, bg=bg)
        self.canvas = tk.Canvas(self, bg=bg, highlightthickness=0, bd=0)
        self.sb = SlimScrollbar(self, command=self.canvas.yview, bg=bg)
        self.inner = tk.Frame(self.canvas, bg=bg)
        self._win = self.canvas.create_window(0, 0, window=self.inner, anchor="nw")
        self.canvas.configure(yscrollcommand=self.sb.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.sb.place(relx=1.0, rely=0, relheight=1, anchor="ne")
        self.canvas.configure(yscrollincrement=1)
        self._target, self._t_at = 0.0, 0.0
        self.inner.bind("<Configure>", lambda e: (self.canvas.configure(scrollregion=self.canvas.bbox("all")),
                                                  self._auto_sb()))
        self.canvas.bind("<Configure>", lambda e: (self.canvas.itemconfigure(self._win, width=e.width), self._auto_sb()))
        ScrollFrame.ensure_wheel(self)

    @staticmethod
    def ensure_wheel(w):
        if not getattr(ScrollFrame, "_wheel_on", False):
            w.bind_all("<MouseWheel>", ScrollFrame._global_wheel, add="+")
            w.bind_all("<Prior>", lambda e: ScrollFrame._page_key(e, -1), add="+")
            w.bind_all("<Next>", lambda e: ScrollFrame._page_key(e, 1), add="+")
            ScrollFrame._wheel_on = True

    @staticmethod
    def _under_pointer(widget, x, y):
        """The ScrollFrame under the mouse, or None when a list / text box there scrolls by itself."""
        try:
            w = widget.winfo_containing(x, y)
        except (tk.TclError, AttributeError, KeyError):
            return None
        while w is not None and not isinstance(w, ScrollFrame):
            try:
                if w.winfo_class() in ("Treeview", "Text", "Listbox"):
                    return None
            except tk.TclError:
                return None
            w = w.master
        return w if w is not None and w.winfo_exists() else None

    @staticmethod
    def _global_wheel(e):
        w = ScrollFrame._under_pointer(e.widget, e.x_root, e.y_root)
        if w is not None:
            w.scroll_by(-e.delta * 0.9)                  # one wheel notch (120) ≈ 108 px; touchpads send small steps

    @staticmethod
    def _page_key(e, sign):
        try:
            if e.widget.winfo_class() in ("Text", "Treeview", "Entry", "TEntry"):
                return
            x, y = e.widget.winfo_pointerxy()
        except (tk.TclError, AttributeError):
            return
        w = ScrollFrame._under_pointer(e.widget, x, y)
        if w is not None:
            w.scroll_by(sign * w.canvas.winfo_height() * 0.85)

    def scroll_by(self, px):
        """Smooth scroll: the view glides to the new position; fast wheel turns add up."""
        total = self.inner.winfo_reqheight()
        view = self.canvas.winfo_height()
        if total <= view + 1:
            return
        now = time.perf_counter()
        cur = self.canvas.canvasy(0)
        base = self._target if now - self._t_at < 0.25 else cur
        self._target = max(0.0, min(float(total - view), base + px))
        self._t_at = now
        tgt = self._target

        def step(t):
            if self.winfo_exists():
                self.canvas.yview_moveto((cur + (tgt - cur) * t) / total)
        animate(("scroll", id(self)), 10, step, ms=12)

    def to_top(self):
        self._target = 0.0
        self.canvas.yview_moveto(0)

    def _auto_sb(self):
        if self.inner.winfo_reqheight() <= self.canvas.winfo_height() + 1:
            self.canvas.yview_moveto(0)
        self.sb.tk.call("raise", self.sb._w)          # (Canvas.lift means tag_raise)
        self.sb._draw()


class Switch(tk.Canvas):
    """On / off toggle like in Windows 11 settings."""

    def __init__(self, master, value, command):
        super().__init__(master, width=42, height=22, bg=parent_bg(master), highlightthickness=0, bd=0,
                         cursor="hand2")
        self.value, self.command = bool(value), command
        self.bind("<ButtonRelease-1>", self.toggle)
        self.draw()

    def draw(self):
        self.delete("all")
        x = 31 if self.value else 11
        self._img = rr_image(42, 22, 11, ABB if self.value else LINE2, None, self.cget("bg"),
                             ABB2 if self.value else None, (x, 11, 8, "white"))
        self.create_image(0, 0, image=self._img, anchor="nw")

    def toggle(self, e=None):
        self.value = not self.value
        self.draw()
        self.command(self.value)


class Gauge(tk.Canvas):
    """Risk score: a big coloured number and a thin green→amber→red bar with a dot at the score.
    0–29 green, 30–59 amber, 60+ red. The number counts up and the dot slides in."""
    W, H, BW, BH = 168, 92, 148, 6

    def __init__(self, master, bg=CARD):
        super().__init__(master, width=self.W, height=self.H, bg=bg, highlightthickness=0, bd=0)
        self.score, self.color, self.shown, self._spin, self._t = None, MUTED, 1.0, None, 0.0
        self.redraw()

    def _bar(self, dim):
        """The gradient bar as a picture (soft rounded ends), cached per background."""
        bg = self.cget("bg")
        key = ("gbar", bg, dim, GREEN, AMBER, RED)
        if key not in _RR:
            w, h = self.BW, self.BH
            img = tk.PhotoImage(width=w, height=h)
            rows = []
            for py in range(h):
                row = []
                for px in range(w):
                    f = px / (w - 1)
                    c = blend(AMBER, GREEN, f / 0.5) if f < 0.5 else blend(RED, AMBER, (f - 0.5) / 0.5)
                    if dim:
                        c = blend(c, bg, 0.28)
                    a = _cov(px, py, 0, 0, w, h, h / 2)
                    row.append(c if a >= 1 else blend(c, bg, a))
                rows.append("{" + " ".join(row) + "}")
            img.put(" ".join(rows))
            _RR[key] = img
        return _RR[key]

    def redraw(self, shown=None, sweep=None):
        if shown is not None:
            self.shown = shown
        self.delete("all")
        bg = self.cget("bg")
        x0 = (self.W - self.BW) / 2
        by = 60
        known = self.score is not None and sweep is None
        self.create_image(x0, by, image=self._bar(dim=not known), anchor="nw")
        cy = by + self.BH / 2
        if sweep is not None:                                  # still checking: a dot glides along the bar
            f = (math.sin(sweep) + 1) / 2
            x = x0 + 3 + f * (self.BW - 6)
            self.create_oval(x - 6, cy - 6, x + 6, cy + 6, fill=ABB, outline=bg, width=2)
            self.create_text(self.W / 2, 22, text="…", font=(FD, 24, "bold"), fill=ABB_LIGHT)
        elif known:
            f = max(0.0, min(1.0, self.score / 100.0)) * self.shown
            x = x0 + 3 + f * (self.BW - 6)
            self.create_oval(x - 7, cy - 7, x + 7, cy + 7, fill="#FFFFFF", outline=self.color, width=3)
            self.create_text(self.W / 2, 22, text=str(round(self.score * self.shown)), font=(FD, 28, "bold"),
                             fill=self.color)
        else:
            self.create_text(self.W / 2, 22, text="—", font=(FD, 24, "bold"), fill=MUTED)
        self.create_text(self.W / 2, 45, text="risk score", font=(FM, 8), fill=MUTED)
        self.create_text(x0, by + 20, text="Aşağı", font=(FM, 8), fill=MUTED, anchor="w")
        self.create_text(x0 + self.BW, by + 20, text="Yüksək", font=(FM, 8), fill=MUTED, anchor="e")

    def show(self, score, color):
        self.stop_spin()
        self.score, self.color = score, color
        animate("gauge", 40, lambda t: self.redraw(shown=t))

    def reset(self):
        self.stop_spin()
        self.score = None
        self.redraw()

    def start_spin(self):
        self.stop_spin()
        self.score = None
        if not UI.get("anim", True):
            self.redraw(sweep=1.2)
            return

        def frame():
            self._t += 0.09
            self.redraw(sweep=self._t)
            self._spin = self.after(30, frame)
        frame()

    def stop_spin(self):
        if self._spin:
            self.after_cancel(self._spin)
            self._spin = None


class NavItem(tk.Canvas):
    """One row of the left menu: icon + label side by side, accent bar on the left when active."""

    def __init__(self, master, icon, label, command):
        self.W, self.H = NAV_W - 20, 38
        super().__init__(master, width=self.W, height=self.H, bg=HEAD, highlightthickness=0, bd=0, cursor="hand2")
        self.active = self.hover = False
        self.mini = False
        self._badge_n = 0
        self.command = command
        self.shape = self.create_image(0, 0, anchor="nw")
        self.ic = self.create_text(20, self.H / 2, text=ICONS.get(icon, ""), font=(ICON_FONT, 12), fill=TEXT2)
        self.lb = self.create_text(40, self.H / 2, text=label, font=(F, 10, "bold"), fill=TEXT2, anchor="w")
        self.bind("<Enter>", lambda e: self._set(hover=True))
        self.bind("<Leave>", lambda e: self._set(hover=False))
        self.bind("<ButtonRelease-1>", lambda e: self.command())

    def _set(self, active=None, hover=None):
        if active is not None:
            self.active = active
        if hover is not None:
            self.hover = hover
        fill = ABB_TINT if self.active else (CARD2 if self.hover else HEAD)
        col = ABB_LIGHT if self.active else (INK if self.hover else TEXT2)
        self.configure(bg=HEAD)
        self._img = rr_image(self.W, self.H, 0 if IBM else 12, fill, None, HEAD) if fill != HEAD else ""
        self.itemconfigure(self.shape, image=self._img)
        if IBM:                                    # Carbon side nav: 3 px blue bar on the selected item
            self.delete("bar")
            if self.active:
                self.create_rectangle(0, 0, 3, self.H, fill=ABB, width=0, tags="bar")
        self.itemconfigure(self.ic, fill=col)
        self.itemconfigure(self.lb, fill=col)
        self._fill_now = fill
        self.set_badge(self._badge_n)

    def set_mini(self, mini):
        """Collapsed menu: icon only, centred; the label is in the tooltip."""
        self.mini = mini
        self.W = (NAV_MINI_W - 16) if mini else (NAV_W - 20)
        self.configure(width=self.W)
        self.coords(self.ic, self.W / 2 if mini else 20, self.H / 2)
        self.itemconfigure(self.lb, state="hidden" if mini else "normal")
        self._set()

    def set_icon(self, icon, label):
        self.itemconfigure(self.ic, text=ICONS.get(icon, ""))
        self.itemconfigure(self.lb, text=label)

    def set_badge(self, n):
        """Small count pill after the label. Its round edges are smoothed against the colour really behind it
        (plain menu, hover or the selected item, dark or light mode), so no dark pixels show at the corners."""
        self._badge_n = n
        self.delete("badge")
        if not n:
            return
        s = str(n) if n < 100 else "99+"
        h = 14 if self.mini else 18
        w = max(h, (6 if self.mini else 8) + 7 * len(s))
        y = 9 if self.mini else round(self.H / 2)
        if self.mini:                                              # collapsed: small pill on the icon's corner
            x0 = int(min(self.W - w - 1, self.W / 2 + 3))
        else:
            bb = self.bbox(self.lb)
            x1 = min(self.W - 6, (bb[2] + 8 + w) if bb else self.W - 8)   # right after the label, never on it
            x0 = int(x1 - w)
        behind = getattr(self, "_fill_now", HEAD) or HEAD
        if not self.mini and (x0 < (0 if IBM else 12) or x0 + w > self.W - (0 if IBM else 12)):
            behind = HEAD
        self._bimg = rr_image(w, h, h // 2, ABB, None, behind)
        self.create_image(x0, y - h // 2, image=self._bimg, anchor="nw", tags="badge")
        self.create_text(x0 + w / 2, y, text=s, font=(F, 7 if self.mini else 8, "bold"), fill="white", tags="badge")


NAV_GROUPS = []


def nav_group(text):
    lb = tk.Label(nav, text=text, bg=HEAD, fg=MUTED, font=(F, 8, "bold"), anchor="w")
    lb.pack(fill="x", padx=14, pady=(12, 4))
    NAV_GROUPS.append((lb, text))


def paint_bg(w, bg):
    """Give every plain widget inside w the background bg (rounded cards keep their own fill)."""
    # Rounded shapes are pictures whose corners are painted in the colour behind them: every one of them
    # is redrawn here, otherwise the old colour stays in the corners and looks like a cut edge.
    for ch in w.winfo_children():
        try:
            if isinstance(ch, Card):
                tk.Canvas.configure(ch, bg=bg)
                ch._redraw()
                continue
            if isinstance(ch, RoundButton):
                ch.configure(bg=bg)               # repaints with the new colour behind it
                continue
            if isinstance(ch, SlimScrollbar):
                tk.Canvas.configure(ch, bg=bg)
                ch._draw()
                continue
            if isinstance(ch, Switch):
                tk.Canvas.configure(ch, bg=bg)
                ch.draw()
                continue
            ch.configure(bg=bg)
            if hasattr(ch, "_repaint"):
                ch._repaint()
        except tk.TclError:
            pass
        paint_bg(ch, bg)


def section_title(parent, text, bg=BG, icon=None):
    row_ = tk.Frame(parent, bg=bg)
    if icon:
        tk.Label(row_, text=ICONS[icon], font=(ICON_FONT, 9), bg=bg, fg=MUTED).pack(side="left", padx=(0, 6))
    tk.Label(row_, text=text, bg=bg, fg=MUTED, font=(F, 9, "bold"), anchor="w").pack(side="left")
    return row_


# ---------------------------------------------------------------- selectable text (copy with mouse / Ctrl+C)
TOASTS = []


def toast(text, kind="ok", ms=2800):
    """Small notice sliding in at the bottom right of the window ("PDF hazırdır", "Kopyalandı")."""
    text = cap_first(text)
    col, ic = {"ok": (GREEN, "done"), "info": (ABB, "info"), "warn": (AMBER, "warn"), "err": (RED, "close")}[kind]
    if len(TOASTS) >= 3:
        try:
            TOASTS[0].destroy()
        except tk.TclError:
            pass
        TOASTS.pop(0)
    tc = Card(root, fill=CARD2, border=blend(col, CARD2, 0.55), radius=14, fit_width=True)
    row_ = tk.Frame(tc.body, bg=CARD2)
    row_.pack(padx=14, pady=10)
    badge = Card(row_, fill=blend(col, CARD2, 0.2), border=None, radius=11, fit_width=True)
    badge.pack(side="left")
    tk.Label(badge.body, text=ICONS.get(ic, "✓"), font=(ICON_FONT, 10), bg=blend(col, CARD2, 0.2), fg=col).pack(padx=6, pady=5)
    tk.Label(row_, text=text, bg=CARD2, fg=INK, font=(F, 10, "bold"), justify="left", wraplength=360).pack(side="left", padx=(10, 4))
    TOASTS.append(tc)

    def layout():
        y = -42
        for w in reversed(TOASTS):
            try:
                w.update_idletasks()
                w.place_configure(y=y)
                y -= w.winfo_reqheight() + 8
            except tk.TclError:
                pass
    tc.place(relx=1.0, rely=1.0, x=-22, y=-20, anchor="se")
    tc.tk.call("raise", tc._w)
    layout()
    animate(("toast", id(tc)), 10, lambda x: tc.winfo_exists() and tc.place_configure(x=-22 + int(40 * (1 - x))))

    def close():
        def step(x):
            if tc.winfo_exists():
                tc.place_configure(x=-22 + int(60 * x))
                if x >= 1:
                    tc.destroy()
                    if tc in TOASTS:
                        TOASTS.remove(tc)
                    layout()
        animate(("toast", id(tc)), 8, step)
    for w in (tc, tc.body, row_):
        w.bind("<Button-1>", lambda e: close())
    root.after(ms, close)


def copy_text(s):
    root.clipboard_clear()
    root.clipboard_append(s)
    toast("Kopyalandı")


def result_text():
    """The whole result as plain text, for pasting into a ticket (JIRA / OTRS)."""
    c = state.get("check")
    if not c:
        return ""
    lines = [f"Merchant Check: {c.domain}", f"Nəticə: {c.verdict}   Risk score: {c.total}   Dispute riski: {c.dispute}"]
    reasons = [txt for pts, txt in sorted(c.findings, key=lambda x: -x[0]) if pts > 0][:6]
    if reasons:
        lines.append("Əsas səbəblər:")
        lines += [f"- {r}" for r in reasons]
    return "\n".join(lines)


def wrap_label(lb):
    """A label packed with fill="x": long text goes to the next line instead of being cut off at the edge."""
    def fit(e):
        room = max(60, e.width - 2 * int(str(lb.cget("padx"))) - 4)
        if int(str(lb.cget("wraplength"))) != room:
            lb.config(wraplength=room)
    lb.config(justify="left", anchor="w")
    lb.bind("<Configure>", fit, add="+")
    return lb


def hint_label(bar, texts, side="right", padx=(16, 0), **kw):
    """A hint beside buttons: the longest of the texts that fits is shown, none when there is no room for any."""
    lb = tk.Label(bar, text=texts[0], **kw)
    font = tkfont.Font(root=bar, font=lb.cget("font"))
    pads = sum(padx) if isinstance(padx, tuple) else 2 * padx
    state_ = {"text": None}

    def fit(e=None):
        if not lb.winfo_exists() or bar.winfo_width() < 50:
            return
        used = 0
        for ch in bar.pack_slaves():
            if ch is not lb:
                p = ch.pack_info()["padx"]
                used += ch.winfo_reqwidth() + (sum(p) if isinstance(p, tuple) else 2 * int(p))
        room = bar.winfo_width() - used - pads - 12
        best = next((t for t in texts if font.measure(T(t)) <= room), None)
        if best == state_["text"] and bool(best) == bool(lb.winfo_manager()):
            return
        state_["text"] = best
        if best:
            lb.config(text=best)
            lb.pack(side=side, padx=padx)
        else:
            lb.pack_forget()
    bar.bind("<Configure>", fit, add="+")
    for ch in bar.winfo_children():
        if ch is not lb:
            ch.bind("<Configure>", fit, add="+")              # a button got a longer text
    LANG_HOOKS.append(fit)
    return lb


def fit_columns(tree):
    """Columns wider than the window: they get narrower together, so the last one is not outside the table."""
    def cols():
        shown = tree["displaycolumns"]
        return list(tree["columns"]) if not shown or shown[0] == "#all" else list(shown)
    want = {c: tree.column(c, "width") for c in tree["columns"]}
    soft = [c for c in tree["columns"] if tree.column(c, "stretch")]

    def fit(e):
        cs = cols()
        over = sum(want[c] for c in cs) - (e.width - 4)
        flex = [c for c in cs if c in soft]
        total = sum(want[c] for c in flex) or 1
        for c in cs:
            w = want[c] - over * want[c] / total if c in flex else want[c]
            tree.column(c, width=max(60, int(w)) if c in flex else want[c])
    tree.bind("<Configure>", fit, add="+")
    # a width the user dragged stays
    tree.bind("<ButtonRelease-1>", lambda e: tree.identify_region(e.x, e.y) == "separator" and
              want.update({c: tree.column(c, "width") for c in cols()}), add="+")


class SelLabel(tk.Text):
    """Looks like a Label, but the text can be selected with the mouse and copied (Ctrl+C or right click)."""
    instances = []

    def __init__(self, master, text="", wraplength=0, anchor=None, justify="left", font=None, width=None, **kw):
        self._font = tkfont.Font(root=master, font=font or (FM, 10))
        self._wrap_px, self._text, self._src = wraplength, "", ""
        kw.setdefault("bg", CARD)
        kw.setdefault("fg", INK)
        super().__init__(master, font=self._font, relief="flat", bd=0, highlightthickness=0, padx=0, pady=0,
                         height=1, width=1, wrap="word" if wraplength else "none", cursor="xterm", takefocus=0,
                         insertwidth=0, selectbackground=ABB, selectforeground="white",
                         inactiveselectbackground=ABB_DEEP, **kw)
        self.tag_configure("j", justify=justify)
        SelLabel.instances.append(self)
        self.bind("<Destroy>", lambda e: e.widget is self and self in SelLabel.instances and SelLabel.instances.remove(self))
        self.bind("<Button-3>", self._menu)
        self.bind("<Button-1>", lambda e: self.focus_set(), add="+")    # disabled Text gets no focus by itself
        self.bind("<Control-c>", self._copy_sel)
        self.bind("<Control-C>", self._copy_sel)
        self.bind("<Control-a>", lambda e: (self.tag_add("sel", "1.0", "end-1c"), "break")[1])
        self.bind("<Configure>", lambda e: self._fit_height())
        self.bind("<FocusOut>", lambda e: self._menu_open or PopupMenu.current is not None or self.clear_sel())
        self._menu_open = False
        self._set(text)

    def _set(self, text):
        if not (text == self._text and text != self._src):
            self._src = text
        text = T(self._src)
        self._text = "" if text is None else str(text)
        super().configure(state="normal")
        self.delete("1.0", "end")
        self.insert("1.0", self._text, "j")
        if getattr(self, "blue_keys", False):              # "1. Müştəri ödəyir: Google Pay" → the part up to ":" in blue
            self.tag_configure("k", foreground=ABB_LIGHT)
            self.tag_raise("k")
            for n, line in enumerate(self._text.split("\n"), 1):
                pos = line.find(": ")
                if 0 < pos < 60:
                    self.tag_add("k", f"{n}.0", f"{n}.{pos + 1}")
        super().configure(state="disabled")
        self._fit()

    def _fit(self):
        zero = max(1, self._font.measure("0"))
        widest = max((self._font.measure(l) for l in self._text.split("\n")), default=0)
        px = min(widest, self._wrap_px) if self._wrap_px else widest
        super().configure(width=max(1, -(-px // zero) + 1))
        if self._wrap_px:                           # estimate now, exact count once laid out
            rows = 0
            for para in self._text.split("\n"):
                cur, n = 0, 1
                for w in para.split(" "):
                    ww = self._font.measure(w + " ")
                    if cur and cur + ww > px + zero:
                        n, cur = n + 1, ww
                    else:
                        cur += ww
                rows += n
            super().configure(height=max(1, rows))
        else:
            super().configure(height=max(1, self._text.count("\n") + 1))

    def _fit_height(self):
        if self._wrap_px and self.winfo_width() > 20:
            try:
                n = self.count("1.0", "end", "displaylines")
                n = n[0] if isinstance(n, tuple) else n
                if n and int(self.cget("height")) != n:
                    super().configure(height=n)
            except tk.TclError:
                pass

    def clear_sel(self):
        self.tag_remove("sel", "1.0", "end")

    def _copy_sel(self, e=None):
        try:
            copy_text(self.get("sel.first", "sel.last"))
        except tk.TclError:
            pass
        self.after(500, self.clear_sel)                 # brief highlight, then the selection goes away
        return "break"

    def _menu(self, e):
        m = PopupMenu(self)
        try:
            sel = self.get("sel.first", "sel.last")
        except tk.TclError:
            sel = ""
        if sel:
            m.add_command(label="Seçiləni kopyala", icon="copy", command=lambda: (copy_text(sel), self.after(500, self.clear_sel)))
        m.add_command(label="Bu mətni kopyala", icon="copy", command=lambda: copy_text(self._text))
        if state.get("check"):
            m.add_command(label="Bütün nəticəni kopyala (ticket üçün)", icon="list", command=lambda: copy_text(result_text()))
        self._menu_open = True
        try:
            m.tk_popup(e.x_root, e.y_root)
        finally:
            m.grab_release()
            self._menu_open = False

    def configure(self, cnf=None, **kw):
        if cnf:
            kw.update(cnf)
        text = kw.pop("text", None)
        kw.pop("anchor", None)
        if "justify" in kw:
            self.tag_configure("j", justify=kw.pop("justify"))
        refit = False
        if "font" in kw:
            self._font = tkfont.Font(root=self, font=kw.pop("font"))
            super().configure(font=self._font)
            refit = True
        if "wraplength" in kw:
            self._wrap_px = kw.pop("wraplength")
            super().configure(wrap="word" if self._wrap_px else "none")
            refit = True
        if kw:
            super().configure(**kw)
        if text is not None:
            self._set(text)
        elif refit:
            self._fit()

    config = configure

    def cget(self, key):
        return self._text if key == "text" else super().cget(key)


# ---------------------------------------------------------------- Windows notification when a result is ready
TOAST_PS = r"""
$ErrorActionPreference = 'Stop'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$e = [Security.SecurityElement]
$x = New-Object Windows.Data.Xml.Dom.XmlDocument
$x.LoadXml("<toast><visual><binding template='ToastGeneric'><text>$($e::Escape($env:MC_TOAST_T))</text><text>$($e::Escape($env:MC_TOAST_B))</text></binding></visual><audio src='ms-winsoundevent:Notification.Default'/></toast>")
$app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show([Windows.UI.Notifications.ToastNotification]::new($x))
"""


def notify(title, body):
    """Windows toast (bottom right) + blinking taskbar button when the window is not in front."""
    title, body = T(title), T(body)
    try:
        if not UI.get("notify", True):
            raise RuntimeError("toast off")
        env = dict(os.environ, MC_TOAST_T=title, MC_TOAST_B=body)       # text goes in env vars, never into the script
        enc = base64.b64encode(TOAST_PS.encode("utf-16-le")).decode()
        subprocess.Popen(["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc], env=env,
                         creationflags=0x08000000, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass
    try:
        if root.focus_displayof() is None:
            class FLASHWINFO(ctypes.Structure):
                _fields_ = [("cbSize", ctypes.c_uint), ("hwnd", ctypes.c_void_p), ("dwFlags", ctypes.c_uint),
                            ("uCount", ctypes.c_uint), ("dwTimeout", ctypes.c_uint)]
            hwnd = int(root.wm_frame(), 16)
            fi = FLASHWINFO(ctypes.sizeof(FLASHWINFO), hwnd, 0x3 | 0xC, 0, 0)    # flash until the window is focused
            ctypes.windll.user32.FlashWindowEx(ctypes.byref(fi))
    except Exception:
        pass


def set_result(color, tint, title, sub):
    result.set_colors(fill=tint)
    paint_bg(result.body, tint)
    gauge.redraw()
    target, start_col = blend(color, tint, 0.45), result.border
    animate("res_border", 18, lambda t: result.set_colors(border=blend(target, start_col, t)))
    res_dot.config(fg=color)
    verdict_lbl.config(text=title, fg=color)
    sub_lbl.config(text=sub)
    root.after_idle(fit_verdict)
    tint_header(color if color in (GREEN, AMBER, RED) else None)


def tint_header(color=None):
    """42: the header takes a soft shade of the verdict (red / amber / green), back to normal on a new search."""
    if IBM:
        color = None                               # Carbon: the shell header stays neutral
    target = blend(color, HEAD, 0.11) if color else HEAD
    line_to = blend(color, HEAD, 0.8) if color else LINE
    start, line_from = head.cget("bg"), accent.cget("bg")
    if start == target and line_from == line_to:
        return
    accent.configure(height=2 if color else 1)

    def step(t):
        c_ = target if t >= 1 else blend(target, start, t)
        head.configure(bg=c_)
        paint_bg(head, c_)
        accent.configure(bg=line_to if t >= 1 else blend(line_to, line_from, t))
    animate("head_tint", 14, step, ms=22)


def fit_verdict(e=None):
    """Long verdicts (other languages, screenshot shown next to them) get a smaller font instead of being cut."""
    avail = res_body.winfo_width() - res_dot.winfo_width() - 14
    if avail < 60:
        return
    text = verdict_lbl._text
    probe = tkfont.Font(family=FD, size=19, weight="bold")
    size = 19
    while size > 12 and probe.measure(text) > avail:
        size -= 1
        probe.configure(size=size)
    wrap = 0
    if probe.measure(text) > avail:                      # too long even so: two lines
        size, wrap = 14, avail
    if int(verdict_lbl._font.cget("size")) != size or verdict_lbl._wrap_px != wrap:
        verdict_lbl._font.configure(size=size)
        verdict_lbl._wrap_px = wrap
        tk.Text.configure(verdict_lbl, wrap="word" if wrap else "none")
        verdict_lbl._fit()


def az_cap(s):
    """First letter capital, Azerbaijani rules (i → İ)."""
    return cap_first(str(s))


def set_tiles(values):
    """Fact cards: the whole card takes the colour of its result (green clean, amber, red), a short note below."""
    for tl, item in zip(tiles, values):
        name, val, col = item[:3]
        sub = item[3] if len(item) > 3 else ""
        on = col not in (MUTED, TEXT2)
        fill = blend(col, CARD, 0.12) if on else CARD
        tl["card"].set_colors(fill=fill, border=blend(col, CARD, 0.5) if on else LINE)
        paint_bg(tl["card"].body, fill)
        tl["icon"].config(fg=col if on else MUTED)
        tl["name"].config(text=name, fg=col if on else TEXT2)
        tl["val"].config(text=az_cap(val), fg=col)
        tl["sub"].config(text=cap_first(sub), fg=blend(col, INK, 0.45) if on else MUTED)


def tile_values(c):
    d = c.data
    age = d.get("age_days")
    age_txt = (f"{age / 365:.1f} il" if age >= 365 else f"{age} gün") if age is not None else "—"
    age_col = RED if age is not None and age < 30 else AMBER if age is not None and age < 180 else ABB
    created = d.get("created")
    try:
        age_sub = (f"yaradılıb {created:%d.%m.%Y}" if age is not None and age < 365 else f"yaradılıb {created:%Y}")
    except Exception:
        age_sub = "WHOIS məlumatı yoxdur"
    hits = list(d.get("feed_hits") or [])
    for flag, name in (("gsb_bad", "Google"), ("abusech_bad", "abuse.ch"), ("otx_bad", "OTX")):
        if d.get(flag):
            hits.append(name)
    loaded = d.get("feed_hits") is not None
    feed_txt, feed_col = ("var", RED) if hits else ("təmiz", GREEN) if loaded else ("—", MUTED)
    n_bases = 2 + sum(1 for k in ("Təhdid bazaları (abuse.ch)", "Google Safe Browsing", "AlienVault OTX") if k in c.deep)
    feed_sub = (", ".join(hits)[:26] if hits else f"{n_bases} bazada yoxdur" if loaded else "yüklənmədi")
    brand_bad = any(k in t for _, t in c.findings for k in ("Brend təqlidi", "bank / scheme", "favicon", "3-D Secure"))
    brand_txt, brand_col = ("var", RED) if brand_bad else ("yoxdur", GREEN)
    brand_sub = "brend təqlidi əlaməti" if brand_bad else "oxşar brend tapılmadı"
    if "card_otp" in d.get("counted", set()):
        form_txt, form_col, form_sub = "kart + OTP", RED, "kart və OTP sahəsi var"
    elif d.get("own_card_form"):
        form_txt, form_col, form_sub = "kart", AMBER, "saytın öz kart forması var"
    elif d.get("dom") or d.get("html"):
        form_txt, form_col, form_sub = "yoxdur", GREEN, "kart sahəsi tapılmadı"
    else:
        form_txt, form_col, form_sub = "—", MUTED, "səhifə oxunmadı"
    return [("Domen yaşı", age_txt, age_col, age_sub), ("Phishing bazaları", feed_txt, feed_col, feed_sub),
            ("Brend təqlidi", brand_txt, brand_col, brand_sub), ("Kart/OTP forması", form_txt, form_col, form_sub)]


# ---------------------------------------------------------------- actions
SKEL = {"on": False, "pos": 0.0, "bars": []}


def _skel_shape(cv, x0, y0, x1, y1, r):
    if r <= 0 or IBM:
        return cv.create_rectangle(x0, y0, x1, y1, width=0)
    pts = [x0 + r, y0, x1 - r, y0, x1, y0, x1, y0 + r, x1, y1 - r, x1, y1, x1 - r, y1, x0 + r, y1, x0, y1,
           x0, y1 - r, x0, y0 + r, x0, y0]
    return cv.create_polygon(pts, smooth=True, width=0)


def skeleton_start():
    """88: grey bars where the reasons will appear, and in the four fact tiles; a soft light wave runs over them."""
    bg = res_body.cget("bg")
    skel.configure(bg=bg)
    skel.delete("all")
    SKEL["bars"] = []
    w = max(skel.winfo_width(), 420)
    SKEL["bars"].append((_skel_shape(skel, 0, 12, 92, 20, 4), 0))
    for i, frac in enumerate((0.92, 0.74, 0.83)):
        y = 34 + i * 28
        SKEL["bars"].append((_skel_shape(skel, 0, y, 34, y + 16, 5), 0))
        SKEL["bars"].append((_skel_shape(skel, 44, y + 2, 44 + (w - 60) * frac, y + 14, 6), 44))
    skel.pack(fill="x", pady=(2, 0))
    for tl in tiles:
        tl["val"].config(text="▬▬▬▬")
        tl["sub"].config(text="▬▬▬▬▬▬▬▬")
    if not SKEL["on"]:
        SKEL.update(on=True, pos=-0.3)
        _skel_tick()


def _skel_tick():
    if not SKEL["on"]:
        return
    bg = skel.cget("bg")
    base, hi = blend(INK, bg, 0.07), blend(INK, bg, 0.16)
    SKEL["pos"] = SKEL["pos"] + 0.035 if SKEL["pos"] < 1.3 else -0.3
    w = max(skel.winfo_width(), 1)
    import math
    for item, x in SKEL["bars"]:
        k = max(0.0, 1 - abs(x / w - SKEL["pos"]) / 0.35)
        skel.itemconfigure(item, fill=blend(hi, base, 0.5 - 0.5 * math.cos(math.pi * k)))
    k = 0.5 - 0.5 * math.cos(math.pi * 2 * SKEL["pos"])
    tcol = blend(hi, base, k)
    for tl in tiles:
        if tl["val"].cget("text").startswith("▬"):
            tl["val"].config(fg=tcol)
            tl["sub"].config(fg=tcol)
    root.after(45, _skel_tick)


def skeleton_stop():
    SKEL["on"] = False
    skel.pack_forget()


def start(event=None):
    raw = entry.get().strip()
    if not raw or ph["on"]:
        return
    if state["busy"] and raw == state["raw"]:
        return                                   # same search is already running
    if history.looks_like_pan(raw):
        entry.delete(0, "end")
        new_search()                             # nothing of the previous merchant stays under the warning
        s = _undo_state(entry)                   # and Ctrl+Z never brings the card number back
        s["back"][:] = [x for x in s["back"] if not history.looks_like_pan(x)]
        s["fwd"][:] = [x for x in s["fwd"] if not history.looks_like_pan(x)]
        s["last"] = ""
        set_result(RED, THEME["❌"][1], "Kart nömrəsi yazmayın",
                   "Yazılan mətndə 13–19 rəqəmli nömrə var. Yalnız sayt və ya merchant adı yazın.")
        verdict_lbl.config(fg=RED)
        return
    direct = state.pop("direct", False)
    if not direct and extract_domain(raw) is None:
        sr = state.get("sr")
        if sr and sr[0] == raw and sr[1] and sr_box.winfo_manager():
            rerun(sr[1][0]["domain"])            # Enter again: check the best match
        else:
            open_search(raw)
        return
    sr_box.pack_forget()
    show_gauge()
    main_sf.to_top()
    try:
        prev = history.find(raw)
    except Exception:
        prev = []
    if state["cancel"] is not None:
        state["cancel"].set()                    # stop the previous search (wrong merchant typed)
    cancel = threading.Event()
    state.update(check=None, busy=True, raw=raw, prev=prev, scan=state["scan"] + 1, cancel=cancel,
                 t0=time.perf_counter())
    show_prev(prev, None)
    apps_lbl.config(text="")
    show_geo(None)
    pdf_btn.config(state="disabled")
    scheme_btn.config(state="disabled")
    update_watch_btn(None)
    status.config(text="")
    set_result(ABB, ABB_TINT, "Yoxlanır…", "Analiz təxminən 10 saniyə çəkir")
    reasons_box.pack_forget()
    shot_box.pack_forget()
    welcome.pack_forget()
    grid.pack(fill="x", padx=24, pady=(12, 0), after=apps_lbl)
    steps_reset()
    gauge.start_spin()
    set_tiles([(n, "…", MUTED) for n, _, _ in tile_values_empty()])
    details.pack_forget()
    more_bar.pack_forget()
    root.after_idle(skeleton_start)
    progress.pack(fill="x", padx=24, pady=(0, 6), before=result)
    progress.start(12)
    tick(state["scan"])
    threading.Thread(target=work, args=(raw, state["scan"], cancel), daemon=True).start()


def show_gauge():
    if not gauge.winfo_manager():
        gauge.pack(side="right", anchor="n", padx=(6, 12), pady=(10, 8), before=shot_box if shot_box.winfo_manager() else res_body)


def open_search(raw):
    """Name / descriptor typed: find the real candidates first (like a search engine, but facts only)."""
    if state["cancel"] is not None:
        state["cancel"].set()
    state.update(check=None, busy=False, raw=raw, prev=[], scan=state["scan"] + 1, cancel=None,
                 t0=time.perf_counter(), sr=None)
    sid = state["scan"]
    main_sf.to_top()
    prev_lbl.config(text="")
    apps_lbl.config(text="")
    show_geo(None)
    pdf_btn.config(state="disabled")
    scheme_btn.config(state="disabled")
    update_watch_btn(None)
    status.config(text="")
    skeleton_stop()
    set_result(ABB, CARD, "Axtarılır…", f"“{raw}”  ·  şirkət bazaları, App Store, Google Play, tarixçə və saytların özündə axtarılır")
    for w in (reasons_box, shot_box, welcome, grid, details, steps_wrap, sr_box, gauge):
        w.pack_forget()
    progress.pack(fill="x", padx=24, pady=(0, 6), before=result)
    progress.start(12)
    timer_lbl.config(text="⏱  Yoxlanır… ", fg=ABB)

    def job():
        try:
            _, res = tools.smart_search(raw)
            err = None
        except Exception as e:
            res, err = [], str(e)
        root.after(0, show_search, raw, res, err, sid)
    threading.Thread(target=job, daemon=True).start()


def show_search(raw, res, err, sid):
    if sid != state["scan"]:
        return
    progress.stop()
    progress.pack_forget()
    secs = time.perf_counter() - state["t0"] if state["t0"] else 0
    timer_lbl.config(text=f"⏱  {secs:.1f} saniyədə " + ("tapıldı" if res else "bitdi"), fg=GREEN if res else MUTED)
    if not res:
        set_result(MUTED, CARD, "Heç nə tapılmadı", err[:90] if err else "Domeni özünüz yazın, məs. wolt.com")
        return
    # the best match is checked at once: the analyst does not have to choose (the result says which site it was)
    best = res[0]["domain"]
    applog.info("check", f"ada görə tapıldı: {raw[:80]} → {best}")
    rerun(best)
    state["found_from"] = (state["scan"], raw)
    return
    res = res[:4 if COMPACT else 6]
    state["sr"] = (raw, res)
    typo = res[0].get("typo_of")
    set_result(ABB, CARD, f"{len(res)} nəticə", (f"Bunu nəzərdə tuturdunuz: {res[0]['domain']}?   " if typo else "")
               + "Başlığa klikləyin və ya Enter basın: birinci sayt yoxlanacaq")
    for w in sr_box.winfo_children():
        w.destroy()
    for i, c in enumerate(res):
        search_row(c, best=(i == 0), last=(i == len(res) - 1))
    sr_box.pack(fill="x", padx=24, pady=(0, 14))


def search_row(c, best=False, last=False):
    """One result, like a search engine: domain line, blue title, the site's own description, small facts."""
    d = c["domain"]
    bg = CARD
    b = tk.Frame(sr_box, bg=bg, cursor="hand2")
    b.pack(fill="x", pady=(6, 6))
    top = tk.Frame(b, bg=bg)
    top.pack(fill="x")
    img = flag_img(c.get("cc"))
    if img:
        tk.Label(top, image=img, bg=bg, bd=0).pack(side="left", padx=(0, 7))
    tk.Label(top, text=d, font=(FM, 9), bg=bg, fg=GREEN if best else TEXT2).pack(side="left")
    src = "  ·  ".join(c.get("src") or [])
    if src:
        tk.Label(top, text="   ·  " + src, font=(F, 8), bg=bg, fg=MUTED).pack(side="left")
    RoundButton(top, text="Yoxla", icon="search", kind="primary" if best else "secondary", size=8, padx=10, pady=2,
                command=lambda: rerun(d)).pack(side="right")
    title = c.get("page_title") or c.get("title") or d
    tl = tk.Label(b, text=title, font=(FD, 12, "bold"), bg=bg, fg=ABB_LIGHT, anchor="w", justify="left",
                  wraplength=640)
    tl.pack(fill="x", pady=(1, 0))
    tl.bind("<Enter>", lambda e: tl.config(font=(FD, 12, "bold", "underline")))
    tl.bind("<Leave>", lambda e: tl.config(font=(FD, 12, "bold")))
    snip = c.get("snippet") or c.get("desc") or ""
    if c.get("offline"):
        snip = "Sayt açılmır (domen var, amma səhifə cavab vermir)"
    if snip:
        tk.Label(b, text=snip, font=(F, 9), bg=bg, fg=MUTED if c.get("offline") else TEXT2, anchor="w",
                 justify="left", wraplength=640).pack(fill="x", pady=(1, 0))
    facts = []
    if c.get("country"):
        facts.append((c["country"], TEXT2))
    if c.get("year"):
        facts.append((f"yaradılıb {c['year']}", TEXT2))
    if c.get("age_days") is not None:
        yrs = c["age_days"] / 365.25
        facts.append((f"domen {yrs:.1f} il" if yrs >= 1 else f"domen {c['age_days']} gün", TEXT2 if yrs >= 1 else AMBER))
    for k, nm in (("app", "App Store"), ("gapp", "Google Play")):
        a = c.get(k)
        if a and a.get("rating"):
            facts.append((f"{nm} ★ {a['rating']:.1f} ({a['count']:,})".replace(",", " "), TEXT2))
    if c.get("moved_to"):
        facts.append((f"→ {c['moved_to']} saytına yönləndirir", AMBER))
    v = c.get("history") or ""
    if v[:2] in THEME or v[:1] in THEME:
        col, _, label, _ = THEME.get(v[:2]) or THEME[v[:1]]
        facts.append((f"Əvvəl: {label}", col))
    if facts:
        fr = tk.Frame(b, bg=bg)
        fr.pack(fill="x", pady=(3, 0))
        for i, (txt, col) in enumerate(facts):
            if i:
                tk.Label(fr, text="·", font=(F, 8), bg=bg, fg=MUTED).pack(side="left", padx=5)
            tk.Label(fr, text=txt, font=(F, 8), bg=bg, fg=col).pack(side="left")
    if not last:
        tk.Frame(sr_box, bg=LINE, height=1).pack(fill="x")

    def bind_all(w):
        if isinstance(w, RoundButton):
            return
        w.bind("<Button-1>", lambda e: rerun(d), add="+")
        for ch in w.winfo_children():
            bind_all(ch)
    bind_all(b)


def tick(scan):
    """Live timer at the bottom while a search runs."""
    if not state["busy"] or scan != state["scan"]:
        return
    timer_lbl.config(text=f"⏱  Yoxlanır… {time.perf_counter() - state['t0']:.1f} san", fg=ABB)
    root.after(100, tick, scan)


def show_shot(c):
    """Small picture of the page (taken by headless Edge): the analyst never has to open the site."""
    path = c.data.get("screenshot") if c is not None else None
    shot_state.update(path=None, img=None)
    if not path or not Path(path).exists():
        shot_box.pack_forget()
        return
    try:
        img = tk.PhotoImage(file=str(path))
        k = max(1, -(-img.width() // 170))
        small = img.subsample(k, k)
    except Exception:
        shot_box.pack_forget()
        return
    shot_state.update(path=path, img=small)
    shot_lbl.config(image=small)
    shot_box.pack(side="right", anchor="n", padx=(6, 0), pady=(14, 8), before=res_body)


def open_shot(e=None):
    path = shot_state.get("path")
    if not path:
        return
    w = tk.Toplevel(root)
    w.title("Saytın görünüşü — " + (state["check"].domain if state.get("check") else ""))
    w.configure(bg=BG)
    try:
        img = tk.PhotoImage(file=str(path))
        k = max(1, -(-img.width() // int(root.winfo_screenwidth() * 0.8)), -(-img.height() // int(root.winfo_screenheight() * 0.8)))
        img = img.subsample(k, k)
    except Exception:
        w.destroy()
        return
    lbl = tk.Label(w, image=img, bg=BG, bd=0)
    lbl.image = img
    lbl.pack(padx=12, pady=(12, 6))
    tk.Label(w, text="Təcrid olunmuş brauzerdə avtomatik çəkilib  ·  Esc bağlayır", bg=BG, fg=MUTED,
             font=(FM, 9)).pack(pady=(0, 10))
    w.bind("<Escape>", lambda e: w.destroy())
    w.focus_set()


def new_search(event=None):
    """Clear everything and start fresh (Esc or the ✕ button)."""
    if state["cancel"] is not None:
        state["cancel"].set()
    state.update(check=None, busy=False, raw="", prev=[], scan=state["scan"] + 1, cancel=None, t0=None)
    progress.stop()
    progress.pack_forget()
    undo_note(entry)
    entry.delete(0, "end")
    undo_note(entry)                             # Ctrl+Z brings the cleared text back
    entry.config(fg=INK)
    ph["on"] = False
    entry.focus_set()
    skeleton_stop()
    set_result(LINE, CARD, "Hazırdır", "Saytı və ya adı yazıb Enter basın")
    verdict_lbl.config(fg=ABB)
    sr_box.pack_forget()
    state["sr"] = None
    show_gauge()
    reasons_box.pack_forget()
    steps_wrap.pack_forget()
    gauge.reset()
    shot_box.pack_forget()
    set_tiles(tile_values_empty())
    details.pack_forget()
    more_bar.pack_forget()
    grid.pack_forget()
    welcome.pack(fill="x", padx=24, pady=(12, 0), before=bottom)
    prev_lbl.config(text="")
    apps_lbl.config(text="")
    show_geo(None)
    pdf_btn.config(state="disabled")
    scheme_btn.config(state="disabled")
    update_watch_btn(None)
    status.config(text="")
    timer_lbl.config(text="")


def short_reason(txt, limit=96):
    """One short line for the result card; the full text stays in "Bütün səbəblər", the PDF and the tabs."""
    s = str(txt)
    for cut in (" — ", " - ", "; "):
        if cut in s and s.index(cut) > 20:
            s = s[:s.index(cut)]
    if len(s) > limit and "(" in s and s.index("(") > 20:
        s = s[:s.index("(")].rstrip(" :,")
    if len(s) > limit and ":" in s and s.index(":") > 20:
        s = s[:s.index(":")]
    return s if len(s) <= limit else s[:limit - 1].rstrip(" ,.:") + "…"


REASONS = {"open": False}


def show_reasons(c, tint):
    """The 3 most important findings as short lines; the rest behind "Bütün səbəblər (N)"."""
    for w in reasons_box.winfo_children():
        w.destroy()
    pos = sorted([f for f in c.findings if f[0] > 0], key=lambda x: -x[0])
    neg = sorted([f for f in c.findings if f[0] < 0], key=lambda x: x[0])
    every = pos + neg                            # risks first, then what speaks for the merchant
    failed = [str(f) for f in (getattr(c, "failed", None) or [])]
    if not every and not failed:
        reasons_box.pack_forget()
        return
    top = pos[:3] + neg[:1 if pos else 3] if not pos[:3] or len(pos) < 3 else pos[:3]
    full = REASONS["open"]
    items = every if full else top
    for pts, txt in items:
        col = RED if pts >= 30 else AMBER if pts >= 10 else GREEN if pts < 0 else TEXT2
        r = tk.Frame(reasons_box, bg=tint)
        r.pack(fill="x", pady=1)
        tk.Label(r, text=f"{int(pts):+d}".replace("-", "−"), bg=tint, fg=col, font=(MONO, 9, "bold"),
                 width=4, anchor="e").pack(side="left", anchor="n")
        lbl = SelLabel(r, text=str(txt) if full else short_reason(txt), bg=tint, fg=INK, font=(FM, 10),
                       anchor="w", justify="left", wraplength=820)
        lbl.pack(side="left", fill="x", padx=(8, 0))
        if not full and short_reason(txt) != str(txt):
            Tooltip(lbl, str(txt))
    if len(every) > len(top):
        more = tk.Label(reasons_box, text=("▴ Qısa göstər" if full else f"▾ Bütün səbəblər ({len(every)})"),
                        bg=tint, fg=ABB_LIGHT, font=(FM, 9), cursor="hand2")
        more.pack(anchor="w", padx=(44, 0), pady=(3, 0))

        def flip(e=None):
            REASONS["open"] = not REASONS["open"]
            show_reasons(c, tint)
        more.bind("<Button-1>", flip)
    if failed:                                   # checks that did not run: shown on the card, not only in the log
        r = tk.Frame(reasons_box, bg=tint)
        r.pack(fill="x", pady=(4, 1))
        tk.Label(r, text="!", bg=tint, fg=AMBER, font=(MONO, 9, "bold"), width=4, anchor="e").pack(side="left", anchor="n")
        txt = (f"{len(failed)} yoxlama alınmadı: " + "; ".join(f.split(" (")[0].split(" — ")[0].split(": ")[0][:40]
                                                         for f in failed[:4])
               + (" …" if len(failed) > 4 else ""))
        lbl = SelLabel(r, text=txt, bg=tint, fg=AMBER, font=(FM, 10), anchor="w", justify="left", wraplength=820)
        lbl.pack(side="left", fill="x", padx=(8, 0))
        Tooltip(lbl, "\n".join(failed))
    reasons_box.pack(fill="x", padx=(12, 16), pady=(0, 10), after=res_row)


steps_state = {"rows": {}}


def steps_reset():
    for w in steps_box.winfo_children():
        w.destroy()
    steps_state["rows"] = {}
    steps_state["fg"] = ABB_LIGHT
    steps_title.config(text="●  Yoxlanır…", fg=ABB_LIGHT)
    steps_toggle(open_=False)
    steps_wrap.pack(fill="x", padx=16, pady=(0, 12))


def step_event(name):
    """Live checklist while a search runs: ● running, ✓ finished."""
    done = name.endswith(":done")
    key = name.split(":")[0]
    rows = steps_state["rows"]
    if key != "find_domain" and "find_domain" in rows:
        rows["find_domain"].config(text="✓  " + rows["find_domain"].cget("text")[3:], fg=GREEN)
    if key not in rows:
        n = len(rows)
        lb = tk.Label(steps_box, text="", bg=steps_box.cget("bg"), font=(FM, 9), anchor="w")
        lb.grid(row=n // 3, column=n % 3, sticky="w", padx=(0, 10), pady=1)
        rows[key] = lb
    txt = STEP_NAMES.get(key, key)
    if len(txt) > 27:
        txt = txt[:26].rstrip() + "…"
    rows[key].config(text=("✓  " if done else "●  ") + txt, fg=GREEN if done else ABB_LIGHT)
    fin = sum(1 for w in rows.values() if w.cget("text").startswith("✓"))
    running = [k for k, w in rows.items() if w.cget("text").startswith("●")]
    cur = STEP_NAMES.get(running[-1], running[-1]) if running else ""
    steps_title.config(text=(f"●  Yoxlanır: {cur}" if cur else "●  Yoxlanır…") + f"   ·   {fin} / {len(rows)}")


def tile_values_empty():
    return [("Domen yaşı", "—", MUTED), ("Phishing bazaları", "—", MUTED),
            ("Brend təqlidi", "—", MUTED), ("Kart/OTP forması", "—", MUTED)]


def work(raw, scan, cancel):
    def on_step(name):
        if scan == state["scan"]:
            root.after(0, lambda: scan == state["scan"] and state["busy"] and
                       step_event(name))
    try:
        c = analyze(raw, deep=True, on_step=on_step, cancel=cancel)
        err = None
    except Exception as e:
        c, err = None, str(e)
        applog.error(f"Yoxlama alınmadı: {raw[:120]}", True, kind="check")
    if not cancel.is_set():
        root.after(0, show, c, err, scan)


def show(c, err, scan=None, record=True):
    if scan is not None and scan != state["scan"]:
        return                                   # result of an old, cancelled search
    if c is not None and not grid.winfo_manager():
        # opened from Bulk check / a tab before any check on this page: set up the result layout first
        for w in (sr_box, welcome, steps_wrap):
            w.pack_forget()
        show_gauge()
        grid.pack(fill="x", padx=24, pady=(12, 0), after=apps_lbl)
    state["busy"] = False
    progress.stop()
    progress.pack_forget()
    secs = time.perf_counter() - state["t0"] if state["t0"] else 0
    n_steps = len(steps_state.get("rows") or {})
    if n_steps:
        for w in steps_state["rows"].values():           # anything still running is finished now
            if w.cget("text").startswith("●"):
                w.config(text="✓" + w.cget("text")[1:], fg=GREEN)
        steps_state["fg"] = TEXT2
        steps_title.config(text=f"✓  {n_steps} addım yoxlandı   ·   {secs:.1f} s", fg=TEXT2)
    else:
        steps_wrap.pack_forget()
    if state["t0"]:
        timer_lbl.config(text=f"⏱  {secs:.1f} saniyədə " + ("tapıldı" if c else "bitdi"), fg=GREEN if c else MUTED)
    else:
        timer_lbl.config(text="")                # an earlier result opened from its tab: no time to show
    skeleton_stop()
    if record:
        if c is not None:
            applog.info("check", f"{c.domain} · {c.verdict} · score {c.total} · {secs:.0f} san. · giriş: {state['raw'][:80]}")
            if c.failed:
                applog.warn("service", f"{c.domain}: " + "; ".join(map(str, c.failed))[:600])
        elif not err:
            applog.info("check", f"sayt tapılmadı · giriş: {state['raw'][:80]}")
    if c is None:
        set_result(MUTED, CARD, "Sayt tapılmadı" if not err else "Xəta",
                   err[:90] if err else "Ada uyğun sayt tapılmadı — domeni özünüz yazın")
        set_tiles(tile_values_empty())
        reasons_box.pack_forget()
        gauge.reset()
        notify("Merchant Check: sayt tapılmadı", state.get("raw") or "")
        return
    ff = state.pop("found_from", None)
    if ff and ff[0] == scan and not getattr(c, "found_by_name", None):
        c.found_by_name = ff[1]                  # typed a name: the best site was picked by itself
        c.notes.append(f"Sayt ada görə tapıldı: \"{ff[1]}\" → {c.domain}. Düzgün sayt olduğunu yoxlayın.")
    state["check"] = c
    key = (c.verdict.split() or ["?"])[0]
    color, tint, label, word = THEME.get(key, (INK, CARD, c.verdict, ""))
    prefix = "Tapılan sayt: " if getattr(c, "found_by_name", None) else ""
    set_result(color, tint, f"{label} — {word}",
               f"{prefix}{c.domain}   ·   risk score {c.total}   ·   dispute riski: {c.dispute}")
    set_tiles(tile_values(c))
    gauge.show(c.total, color)
    show_reasons(c, tint)
    show_shot(c)
    show_details(c)
    show_geo(c)
    if record:
        notify(f"Merchant Check: {key} {label}", f"{c.domain} · risk score {c.total} · {secs:.0f} san.")
        tab_add(c, state["raw"])
    prev = state["prev"] or history.find(c.domain)
    at = getattr(c, "checked_at", "")
    if at:                                       # an old tab: compare only with checks made before it
        prev = [r for r in prev if str(r.get("ts") or "") < at]
    if record:
        try:
            with BULK_LOCK:
                history.add(c, state["raw"])
        except Exception as e:
            status.config(text=f"Tarixçəyə yazılmadı: {str(e)[:60]}", fg=AMBER)
    show_prev(prev, c)
    show_apps(c)
    lt, bad = team_links_text(c)
    if lt:
        apps_lbl.config(text=(apps_lbl.cget("text") + "\n" if apps_lbl.cget("text") else "") + lt,
                        fg=RED if bad else TEXT2)
    try:
        if record and auto_watch(c, state["raw"]):          # opening an old tab never changes the watchlist
            toast("Şübhəli sayt nəzarətə alındı · 7 gün sonra yenidən yoxlanacaq", "warn", 4200)
            update_watch_count()
    except Exception:
        pass
    pdf_btn.config(state="normal")
    scheme_btn.config(state="normal")
    try:
        if record and watch.is_watched(c.domain):
            changes = watch.record(c.domain, c)
            if changes:
                refresh_watch_notice()
    except Exception:
        pass
    update_watch_btn(c)
    refresh_side()
    entry.select_range(0, "end")
    entry.focus_set()


def show_apps(c):
    """One line about the merchant's mobile apps (App Store + Google Play)."""
    parts = []
    for key, store, who in (("app", "App Store", "seller"), ("gplay", "Google Play", "developer")):
        a = c.data.get(key)
        if not a:
            continue
        r = f" {a['rating']:.1f}★" if a.get("rating") else ""
        parts.append(f"{store} ✓{r}" if a.get("official") else f"{store}: «{str(a.get('name'))[:30]}» (təsdiqlənmədi)")
    apps_lbl.config(text=("📱 " + "  ·  ".join(parts)) if parts else "", fg=TEXT2)


def show_prev(prev, c):
    """Line under the result: was this merchant checked before, and did the verdict change?"""
    if not prev:
        prev_lbl.config(text="", fg=TEXT2, bg=BG)
        return
    last = prev[0]
    txt = f"⟲ Əvvəl {len(prev)} dəfə yoxlanıb · son: {history.when(last)}"
    color = ABB
    if c is not None:
        old, new = (last.get("verdict") or "?").split()[0], (c.verdict or "?").split()[0]
        if old != new:
            txt = f"⚠ Nəticə dəyişib: əvvəl {old} {(last.get('verdict') or '').split(' ')[1] if ' ' in (last.get('verdict') or '') else ''} → indi {new} {c.verdict.split(' ')[1] if ' ' in c.verdict else ''} · {history.when(last)}"
            color = AMBER
    prev_lbl.config(text=txt, fg=color, bg=BG)


def open_history():
    show_page("history")


def _sort_key(v):
    """Sort key for a table cell: date, then number, then text; empty cells always go last."""
    s = str(v).strip()
    if s in ("", "—", "None"):
        return (1, 0, "")
    for fmt in ("%d.%m.%Y %H:%M", "%d.%m.%Y", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return (0, dt.datetime.strptime(s, fmt).timestamp(), "")
        except ValueError:
            pass
    try:
        return (0, float(s.replace(",", ".").replace("+", "")), "")
    except ValueError:
        return (0, 0, s.lower().lstrip("✅❌⚠️ "))


def sortable(tree):
    """Click a column header: sort by it (▼ newest / largest first), click again: reverse (▲)."""
    tree._sort = None
    names = {c: tree.heading(c, "text") for c in tree["columns"]}

    def apply(col, desc):
        items = [(_sort_key(tree.set(i, col)), i) for i in tree.get_children("")]
        empty = [i for k, i in items if k[0] == 1]
        full = sorted((x for x in items if x[0][0] == 0), key=lambda x: x[0], reverse=desc)
        for n, i in enumerate([i for _, i in full] + empty):
            tree.move(i, "", n)
        for c in tree["columns"]:
            tree.heading(c, text=names[c] + ("   ▼" if desc else "   ▲") * (c == col))
        tree._sort = (col, desc)
        if getattr(tree, "_key", None):
            UI[f"sort_{tree._key}"] = [col, desc]
            save_ui()

    def click(col):
        cur = tree._sort
        if cur and cur[0] == col:
            apply(col, not cur[1])
            return
        keys = [_sort_key(tree.set(i, col)) for i in tree.get_children("")[:50]]
        is_text = any(k[0] == 0 and k[2] for k in keys)
        apply(col, not is_text)              # text: A→Z first; dates and numbers: newest / largest first

    for c in tree["columns"]:
        tree.heading(c, command=lambda c=c: click(c), anchor="w")   # header over its values, not centred
    tree._resort = lambda: tree._sort and apply(*tree._sort)
    saved = UI.get(f"sort_{getattr(tree, '_key', '')}") if getattr(tree, "_key", None) else None
    if saved and saved[0] in tree["columns"]:
        tree._sort = (saved[0], bool(saved[1]))
    return tree


def table_columns(tree, key, hidden=()):
    """Like Excel / Outlook: right-click a column header to show or hide columns, move them, or reset.
    Which columns, their order and their widths are remembered (ui.json)."""
    allc = list(tree["columns"])
    cfg = UI.get(f"cols_{key}") or {}
    shown = [c for c in cfg.get("show", []) if c in allc] or [c for c in allc if c not in hidden]
    for c, w in (cfg.get("w") or {}).items():
        if c in allc:
            tree.column(c, width=int(w))
    tree["displaycolumns"] = shown

    def save():
        UI[f"cols_{key}"] = {"show": list(tree["displaycolumns"]),
                             "w": {c: tree.column(c, "width") for c in allc}}
        save_ui()

    def set_shown(cols):
        if cols:
            tree["displaycolumns"] = cols
            save()

    def menu(e):
        if tree.identify_region(e.x, e.y) != "heading":
            return
        cur = list(tree["displaycolumns"])
        if cur == ["#all"]:
            cur = allc[:]
        col_id = tree.identify_column(e.x)
        try:
            here = cur[int(col_id[1:]) - 1]
        except (ValueError, IndexError):
            here = None
        m = PopupMenu(tree)
        for c in allc:
            on = c in cur
            name = tree.heading(c, "text").replace("   ▼", "").replace("   ▲", "")

            def flip(c=c, on=on):
                if on:
                    set_shown([x for x in cur if x != c])
                else:
                    set_shown([x for x in allc if x in cur or x == c])
            m.add_command(label=name, icon="check" if on else "blank",
                          state="disabled" if on and len(cur) == 1 else "normal", command=flip)
        if here:
            i = cur.index(here)
            m.add_separator()
            m.add_command(label="Sütunu sola köçür", icon="back", state="normal" if i > 0 else "disabled",
                          command=lambda: set_shown(cur[:i - 1] + [here, cur[i - 1]] + cur[i + 1:]))
            m.add_command(label="Sütunu sağa köçür", icon="forward", state="normal" if i < len(cur) - 1 else "disabled",
                          command=lambda: set_shown(cur[:i] + [cur[i + 1], here] + cur[i + 2:]))
        m.add_separator()
        m.add_command(label="Sütunları sıfırla", icon="refresh",
                      command=lambda: (UI.pop(f"cols_{key}", None), set_shown([c for c in allc if c not in hidden])))
        m.tk_popup(e.x_root, e.y_root)
        return "break"

    tree.bind("<Button-3>", menu, add="+")
    tree.bind("<ButtonRelease-1>", lambda e: tree.identify_region(e.x, e.y) == "separator" and save(), add="+")
    return tree


HIST_PRESET = {}                 # set by the SHIFT tiles just before History opens: "total" / "phish" / "susp"
HIST_PRESETS = {"total": ("Bu gün · bütün yoxlamalar", "", "INK"),
                "phish": ("Bu gün · Phishing", "❌", "RED"),
                "susp": ("Bu gün · Şübhəli", "⚠", "AMBER")}


def build_history(win):
    top = tk.Frame(win, bg=BG)
    top.pack(fill="x", padx=12, pady=10)
    tk.Label(top, text="Axtar:", bg=BG, fg=TEXT2, font=(FM, 10)).pack(side="left")
    q_box, q = field(top, icon="search")
    q_box.pack(side="left", fill="x", expand=True, padx=(6, 8))
    RoundButton(top, text="Növbə hesabatı", icon="chart", kind="primary", size=9,
                command=open_shift_report).pack(side="right")
    foot_bar = tk.Frame(win, bg=BG)
    foot_bar.pack(side="bottom", fill="x", padx=12, pady=(0, 6))
    info = tk.Label(foot_bar, text="", bg=BG, fg=MUTED, font=(FM, 9), anchor="w")
    wrap_label(info).pack(fill="x")
    wrap_label(tk.Label(foot_bar, text="İki dəfə klik: köhnə nəticə  ·  sağ klik: yenidən yoxla",
                        bg=BG, fg=MUTED, font=(FM, 9))).pack(fill="x")
    cols = ("Tarix", "Merchant", "Nəticə", "Score", "PSP", "Yoxlayan", "Dispute", "Giriş", "Şirkət", "Əsas səbəb")
    tree = ttk.Treeview(win, columns=cols, show="headings", height=16)
    for col, w in zip(cols, (120, 212, 170, 78, 162, 118, 90, 200, 180, 320)):
        tree.heading(col, text=col)
        tree.column(col, width=int(w * 0.88) if COMPACT else w, anchor="w")
    for key, (color, tint, _, _) in THEME.items():
        tree.tag_configure(key, foreground=color)
    tree._key = "history"
    sortable(tree)
    table_columns(tree, "history", hidden=("Dispute", "Giriş", "Şirkət", "Əsas səbəb"))
    sb = SlimScrollbar(win, command=tree.yview)
    tree.configure(yscrollcommand=sb.set)
    data = {"recs": [], "shown": [], "preset": None}
    chip = tk.Label(top, text="", bg=CARD2, font=(F, 9, "bold"), padx=10, pady=3, cursor="hand2",
                    highlightthickness=1, highlightbackground=LINE2)
    Tooltip(chip, "Filtri götür")

    def show_chip():
        kind = data["preset"]
        if kind in HIST_PRESETS:
            label, _, col = HIST_PRESETS[kind]
            chip.config(text=f"Filtr: {label}   ✕", fg=globals()[col], bg=CARD2)
            chip.pack(side="left", padx=(0, 8), before=q_box)
        else:
            chip.pack_forget()

    def clear_preset(_=None):
        data["preset"] = None
        show_chip()
        fill()

    chip.bind("<Button-1>", clear_preset)

    def preset_recs():
        kind = data["preset"]
        if kind not in HIST_PRESETS:
            return data["recs"]
        today = dt.date.today().isoformat()
        mark = HIST_PRESETS[kind][1]
        return [r for r in data["recs"] if (r.get("ts") or "").startswith(today)
                and (r.get("verdict") or "").startswith(mark)]

    def fill(*_):
        tree.delete(*tree.get_children())
        data["shown"] = history.search(q.get(), preset_recs())
        for i, r in enumerate(data["shown"][:2000]):
            v = r.get("verdict") or ""
            tree.insert("", "end", iid=str(i), tags=(v.split()[0] if v else "",),
                        values=(history.when(r), r.get("domain") or r.get("input"), v, r.get("score"),
                                r.get("psp", ""), r.get("user", ""), r.get("dispute", ""), r.get("input", ""),
                                ", ".join((r.get("companies") or [])[:2]),
                                ((r.get("reasons") or [""])[0] or "")[:120]))
        info.config(text=f"{len(data['shown'])} yoxlama · qovluq: {history.history_dir()}")
        tree._resort()

    def selected():
        sel = tree.selection()
        return data["shown"][int(sel[0])] if sel else None

    def open_saved(_=None):
        r = selected()
        if not r:
            return
        if state["busy"]:
            toast("Yoxlama gedir: bitəndən sonra açın", "warn")
            return
        c = history.load_result(r)
        if c is None:
            toast("Bu yoxlamanın tam nəticəsi saxlanmayıb (köhnə qeyd) · yenidən yoxlanır", "warn", 3200)
            rerun()
            return
        show_saved(c, r)

    def row_menu(e):
        iid = tree.identify_row(e.y)
        if not iid or tree.identify_region(e.x, e.y) == "heading":
            return
        tree.selection_set(iid)
        r = selected()
        m = PopupMenu(root)
        m.add_command(label="Köhnə nəticəni aç", icon="open", command=open_saved,
                      state="normal" if r and r.get("result") else "disabled")
        m.add_command(label="Yenidən yoxla", icon="refresh", command=rerun)
        m.tk_popup(e.x_root, e.y_root)

    def rerun(_=None):
        r = selected()
        if not r:
            return
        ph_in(None)
        entry.delete(0, "end")
        entry.insert(0, r.get("domain") or r.get("input"))
        show_page("check")
        start()

    def export():
        path = history.export_csv(data["shown"])
        toast(f"Excel faylı hazırdır: {path.name}")
        try:
            os.startfile(path)
        except Exception:
            pass

    RoundButton(top, text="Excel-ə çıxar", icon="excel", kind="primary", size=9, command=export).pack(side="left")
    tree.pack(side="left", fill="both", expand=True, padx=(12, 0), pady=(0, 4))
    sb.pack(side="left", fill="y", pady=(0, 4), padx=(0, 12))
    q.bind("<KeyRelease>", fill)
    tree.bind("<Double-1>", open_saved)
    tree.bind("<Return>", open_saved)
    tree.bind("<Button-3>", row_menu, add="+")    # "+": the column menu on the header stays
    RoundButton(top, text="Yenidən yoxla", icon="refresh", size=9, command=rerun).pack(side="right", padx=8)
    data["recs"] = history.load()
    data["preset"] = HIST_PRESET.pop("kind", None)
    show_chip()
    fill()
    q.focus_set()

    def refresh():
        data.update(recs=history.load(), preset=HIST_PRESET.pop("kind", None))   # menu / Ctrl+H: no filter
        show_chip()
        fill()
        q.focus_set()
    win._refresh = refresh
    win._search = q
    win._export = export
    win._find = lambda s: (q.delete(0, "end"), q.insert(0, s), fill(), q.focus_set())


# ---------------------------------------------------------------- watchlist + updates
watch_state = {"running": False}


def update_watch_btn(c):
    if c is None:
        watch_btn.config(state="disabled", text="Nəzarətə al", icon="eye")
        return
    on = watch.is_watched(c.domain)
    watch_btn.config(state="normal", text="Nəzarətdədir — çıxar" if on else "Nəzarətə al", icon="check" if on else "eye")
    update_watch_count()


def toggle_watch():
    c = state["check"]
    if not c:
        return
    try:
        if watch.is_watched(c.domain):
            watch.remove(c.domain)
            toast(f"{c.domain} nəzarətdən çıxarıldı", "info")
        else:
            watch.add(c, state["raw"])
            toast(f"{c.domain} nəzarətə alındı · hər 24 saatda bir yoxlanacaq", "info")
    except Exception as e:
        status.config(text=f"Nəzarət siyahısına yazılmadı: {str(e)[:60]}", fg=RED)
    update_watch_btn(c)


def update_watch_count():
    try:
        n = len(watch.load())
    except Exception:
        n = 0
    list_btn.config(text=f"Nəzarət siyahısı ({n})")
    try:
        new = len(watch.unseen())
    except Exception:
        new = 0
    try:
        NAV["watch"].set_badge(new)                 # only unread changes, like a mail app; opening the page reads them
    except (NameError, KeyError):
        pass
    try:
        stat_lbls["watch"].config(text=str(n))
    except (NameError, KeyError):
        pass


def show_bar(bar, label, btn, text, btn_text, cmd, color):
    label.config(text=text, bg=color)
    bar.config(bg=color)
    btn.config(text=btn_text, command=cmd)
    if not bar.winfo_ismapped():
        bar.pack(fill="x", after=accent)


def refresh_watch_notice():
    try:
        ch = watch.unseen()
    except Exception:
        ch = []
    if ch:
        names = ", ".join(i["domain"] for i in ch[:3]) + ("…" if len(ch) > 3 else "")
        show_bar(watch_bar, watch_lbl, watch_bar_btn, f"👁  Nəzarət: {len(ch)} merchant-da dəyişiklik var ({names})",
                 "Bax", open_watchlist, TINT_A)
    else:
        watch_bar.pack_forget()
    update_watch_count()


def recheck_due(force=False):
    """Re-check watched merchants in the background, one by one."""
    if watch_state["running"]:
        return
    try:
        items = watch.load() if force else watch.due()
    except Exception:
        items = []
    if not items:
        return
    watch_state["running"] = True

    def job():
        for i in items:
            try:
                c = analyze(i["domain"], deep=True)
                if c is not None:
                    try:
                        history.add(c, f"[nəzarət] {i.get('input') or i['domain']}")
                    except Exception:
                        applog.error(f"Tarixçəyə yazılmadı: {i.get('domain')}", True, kind="watch")
                    ch = watch.record(i["domain"], c)
                    if ch:
                        applog.info("watch", f"{i['domain']} dəyişib: " + "; ".join(map(str, ch))[:300])
                        root.after(0, notify, f"Merchant Check: {i['domain']} dəyişib", "; ".join(map(str, ch))[:150])
            except Exception:
                applog.error(f"Nəzarət yoxlaması alınmadı: {i.get('domain')}", True, kind="watch")
        watch_state["running"] = False
        root.after(0, refresh_watch_notice)
        root.after(0, lambda: watch_win["refresh"] and watch_win["refresh"]())
    threading.Thread(target=job, daemon=True).start()


def check_update(manual=None):
    def job():
        try:
            ver = updater.available()
        except Exception as e:                      # a failed check is not "up to date"
            applog.warn("update", f"yeniləmə yoxlanmadı: {e}")
            if manual is not None:
                why = str(e)[:80]                   # Python drops 'e' before the window gets to show it
                root.after(0, lambda: manual.winfo_exists() and manual.config(
                    text=f"⚠ Yeniləmə yoxlanmadı: {why}", fg=AMBER))
            return
        if manual is not None:
            root.after(0, lambda: manual.winfo_exists() and manual.config(
                text=f"⬆ Yeni versiya var: {ver} — yuxarıdakı “Yenilə” düyməsinə basın" if ver else
                "✓ Ən son versiya quraşdırılıb", fg=AMBER if ver else GREEN))
        if ver:
            root.after(0, lambda: UPDATE_HIDDEN["on"] or show_bar(update_bar, update_lbl, update_bar_btn,
                                           f"⬆  Yeni versiya var: {ver} (sizdə: {updater.installed_version() or '—'})",
                                           "Yenilə", do_update, TINT_G))
    threading.Thread(target=job, daemon=True).start()


def do_update():
    try:
        updater.run_update()
        applog.info("update", f"yeniləmə başladı ({updater.installed_version() or '—'} → yeni versiya)")
        update_lbl.config(text="⬆  Yenilənir… proqram bağlanıb yenidən açılacaq")
        root.after(60_000, lambda: report_update(min_age=55))   # the Setup closes this window in seconds
    except Exception as e:
        applog.error("Yeniləmə alınmadı", True, kind="update")
        update_lbl.config(text=f"Yeniləmə alınmadı: {str(e)[:70]}")


def report_update(min_age=0):
    """Tells whether the last started update really happened (on start, and 60 s after starting one)."""
    try:
        res = updater.pending_result(min_age)
    except Exception:
        return
    if not res:
        return
    if res[0] == "ok":
        applog.info("update", f"yeniləndi: versiya {res[1]}")
        toast(f"Yeniləndi: versiya {res[1]}", "ok", 4000)
        return
    applog.warn("update", "yeniləmə alınmadı: Setup yarımçıq dayandı (təhlükəsizlik proqramı dayandırmış ola bilər)"
                + (f" · Setup çıxışı: {res[1]}" if res[1] else ""))
    UPDATE_HIDDEN["on"] = False
    show_bar(update_bar, update_lbl, update_bar_btn,
             "⚠  Əvvəlki yeniləmə alınmadı: köhnə versiya qaldı. Yenidən cəhd edin",
             "Yenidən cəhd et", do_update, TINT_A)


def periodic():
    check_update()
    recheck_due()
    try:
        refresh_watch_notice()                             # changes found by another analyst's PC
        update_watch_count()
    except Exception:
        pass
    threading.Thread(target=sweep_temp, daemon=True).start()     # old Edge profiles left in %TEMP%
    root.after(3600 * 1000, periodic)                      # every hour while the program is open


watch_win = {"refresh": None}


WATCH_FRESH = set()        # changes that were unread when the Watchlist was opened: still highlighted on that visit


def watch_mark_read():
    """Opening the Watchlist page reads its new changes: the number disappears, the rows stay marked for this visit."""
    try:
        new = watch.unseen()
    except Exception:
        return
    if not new:
        return
    WATCH_FRESH.update(i["domain"] for i in new)
    watch.acknowledge()
    refresh_watch_notice()


def open_watchlist():
    show_page("watch")


def open_lookalike():
    """Domains that imitate the bank's own name and exist now. Only DNS questions are sent; no site is opened."""
    win = dialog("Oxşar domenlər", 860, 600)
    top = tk.Frame(win, bg=BG)
    top.pack(fill="x", padx=20)
    box, ent = field(top, icon="globe")
    box.pack(side="left", fill="x", expand=True)
    ent.insert(0, UI.get("lookalike", "abb-bank.az"))
    msg = tk.Label(win, text="Domenin mümkün saxta yazılışları düzəldilir və hansıların mövcud olduğu yoxlanır. Saytlar açılmır.",
                   bg=BG, fg=TEXT2, font=(FM, 10), anchor="w", justify="left", wraplength=810)
    msg.pack(fill="x", padx=20, pady=8)
    bar = tk.Frame(win, bg=BG)
    bar.pack(side="bottom", fill="x", padx=20, pady=(8, 16))
    cols = ("Domen", "Fərq", "IP", "Qeyd")
    tree = ttk.Treeview(win, columns=cols, show="headings", height=12)
    for col, w in zip(cols, (270, 190, 130, 220)):
        tree.heading(col, text=col)
        tree.column(col, width=w, anchor="w")
    tree.tag_configure("bad", foreground=RED)
    tree.pack(fill="both", expand=True, padx=20)
    st = {"cancel": None, "rows": []}

    def finish(res):
        go.config(state="normal")
        st["cancel"] = None
        if isinstance(res, Exception):
            msg.config(text=str(res), fg=RED)
            return
        st["rows"] = res
        for r in res:
            note = "phishing bazasında: " + ", ".join(r["listed"]) if r["listed"] else \
                "bankın DNS qoruması bloklayıb" if r["blocked"] else ""
            tree.insert("", "end", iid=r["domain"], tags=("bad",) if r["listed"] else (),
                        values=(r["domain"], r["kind"], r["ip"], note))
        msg.config(text=f"{len(res)} oxşar domen mövcuddur. Mövcud olması hələ phishing demək deyil: yoxlamaq üçün iki dəfə klikləyin.",
                   fg=INK)

    def run():
        import lookalike
        try:
            dom = lookalike.clean_domain(ent.get())
        except ValueError as e:
            msg.config(text=str(e), fg=RED)
            return
        UI["lookalike"] = dom
        save_ui()
        tree.delete(*tree.get_children())
        go.config(state="disabled")
        cancel = st["cancel"] = threading.Event()
        prog, box_ = [0, 0], []

        def job():
            try:
                box_.append(lookalike.search(dom, lambda a, b: prog.__setitem__(slice(None), [a, b]), cancel))
            except Exception as e:
                box_.append(e)

        def poll():
            if not win.winfo_exists():
                cancel.set()
                return
            if box_:
                finish(box_[0])
                return
            msg.config(text=f"Yoxlanır: {prog[0]} / {prog[1]}" if prog[1] else "Siyahılar hazırlanır…", fg=TEXT2)
            win.after(200, poll)
        threading.Thread(target=job, daemon=True).start()
        poll()

    def check(_=None):
        sel = tree.selection()
        if not sel:
            return
        win.destroy()
        ph_in(None)
        entry.delete(0, "end")
        entry.insert(0, sel[0])
        show_page("check")
        start()
    go = RoundButton(top, text="Axtar", icon="search", kind="primary", size=10, command=run)
    go.pack(side="left", padx=(8, 0))
    RoundButton(bar, text="Seçilmiş domeni yoxla", icon="search", kind="secondary", size=10, command=check).pack(side="left")
    RoundButton(bar, text="Kopyala", icon="copy", kind="secondary", size=10, command=lambda: copy_text(
        "\n".join(f"{r['domain']}\t{r['ip']}\t{', '.join(r['listed'])}" for r in st["rows"]))).pack(side="left", padx=8)
    RoundButton(bar, text="Bağla", kind="secondary", size=10, command=win.destroy).pack(side="right")
    tree.bind("<Double-1>", lambda e: tree.identify_row(e.y) and check())
    ent.bind("<Return>", lambda e: st["cancel"] is None and run())
    win._parts = {"run": run, "msg": msg, "tree": tree}
    return win


def build_watchlist(win):
    top = tk.Frame(win, bg=BG)
    top.pack(fill="x", padx=12, pady=10)
    tk.Label(top, text="Nəzarətdəki merchant-lar hər 24 saatda bir avtomatik yoxlanır (proqram açıq olanda).",
             bg=BG, fg=TEXT2, font=(FM, 10)).pack(side="left")
    cols = ("Merchant", "Nəticə", "Score", "Son yoxlama", "Dəyişiklik", "Əlavə edən")
    tree = ttk.Treeview(win, columns=cols, show="headings", height=12)
    for col, w in zip(cols, (180, 215, 80, 194, 300, 125)):
        tree.heading(col, text=col)
        tree.column(col, width=w, anchor="w", stretch=col in ("Merchant", "Nəticə", "Dəyişiklik"))
    tree.tag_configure("changed", background=TINT_A)
    sortable(tree)
    for key, (color, _, _, _) in THEME.items():
        tree.tag_configure(key, foreground=color)
    fit_columns(tree)
    btns = tk.Frame(win, bg=BG)                      # packed before the table: a low window shortens the table, not the buttons
    btns.pack(side="bottom", fill="x", padx=12, pady=8)
    detail = SelLabel(win, text="", bg=BG, fg=INK, font=(FM, 10), anchor="w", justify="left", wraplength=920)
    detail.pack(side="bottom", fill="x", padx=12, pady=(6, 0))
    tree.pack(fill="both", expand=True, padx=12)
    data = {"items": []}

    def fill():
        tree.delete(*tree.get_children())
        data["items"] = watch.load()
        for n, i in enumerate(data["items"]):
            last = i.get("last") or {}
            v = last.get("verdict") or ""
            tags = [v.split()[0]] if v else []
            fresh = i["domain"] in WATCH_FRESH or watch.is_unseen(i)
            if fresh:
                tags.append("changed")
            when = history.when({"ts": last.get("ts")}) if last.get("ts") else "—"
            ch_txt = cap_first(i["changes"][-1]) if i.get("changes") else "—"
            tree.insert("", "end", iid=str(n), tags=tags,
                        values=(("● " if fresh else "") + i["domain"], v, last.get("score"), when,
                                ch_txt, i.get("by", "")))
        running = " · yoxlanır…" if watch_state["running"] else ""
        detail.config(text=f"{len(data['items'])} merchant · fayl: {watch.watch_file()}{running}")
        tree._resort()

    def selected():
        sel = tree.selection()
        return data["items"][int(sel[0])] if sel else None

    def on_select(_=None):
        i = selected()
        if i:
            detail.config(text=("Dəyişikliklər:\n" + "\n".join(i["changes"][-5:])) if i.get("changes")
                          else f"{i['domain']}: dəyişiklik yoxdur · əlavə edilib {history.when({'ts': i.get('added')})}")

    def remove_sel():
        i = selected()
        if i:
            try:
                watch.remove(i["domain"])
            except Exception as e:
                messagebox.showerror("Nəzarət siyahısı", f"Siyahı yadda saxlanmadı, heç nə dəyişmədi.\n\n{e}", parent=win)
                return
            fill()
            refresh_watch_notice()

    def ack():
        watch.acknowledge()
        WATCH_FRESH.clear()
        fill()
        refresh_watch_notice()

    def check_now():
        recheck_due(force=True)
        fill()

    def open_in_main(_=None):
        i = selected()
        if not i:
            return
        ph_in(None)
        entry.delete(0, "end")
        entry.insert(0, i["domain"])
        show_page("check")
        start()

    for text, cmd, primary in (("İndi hamısını yoxla", check_now, True), ("Dəyişiklikləri gördüm", ack, False),
                               ("Siyahıdan çıxar", remove_sel, False)):
        RoundButton(btns, text=text, icon={"İndi hamısını yoxla": "refresh", "Dəyişiklikləri gördüm": "check"}.get(text, "remove"),
                    kind="primary" if primary else "secondary", size=9, padx=12, command=cmd).pack(side="left", padx=(0, 8))
    RoundButton(btns, text="Oxşar domenlər", icon="globe", kind="secondary", size=9, padx=12, command=open_lookalike).pack(side="left")
    # its own line: beside four buttons it was cut off in Russian
    tk.Label(win, text="Əsas pəncərədə yoxlamaq üçün iki dəfə klikləyin", bg=BG, fg=MUTED, font=(FM, 9), anchor="w").pack(
        side="bottom", fill="x", padx=btns.pack_info()["padx"], before=btns)
    tree.bind("<<TreeviewSelect>>", on_select)
    tree.bind("<Double-1>", open_in_main)
    watch_win["refresh"] = lambda: win.winfo_exists() and fill()
    win.bind("<Destroy>", lambda e: e.widget is win and watch_win.update(refresh=None))
    fill()
    win._refresh = fill


def show_net(c):
    """Third tab: phishing kit traces, linked sites, registry, review complaints."""
    d = c.data
    alarm = False
    kit = d.get("kit")
    if d.get("sinkhole") and kit is None:
        net_rows["kit"].config(text="⛔ Bankın DNS qoruması domeni bloklayıb — saytın kodu oxunmadı", fg=RED)
        alarm = True
    elif kit is None:
        net_rows["kit"].config(text="yoxlanmadı (sayt açılmadı)", fg=MUTED)
    else:
        net_rows["kit"].config(text="\n".join("⚠ " + x for x in kit) if kit else "tapılmadı", fg=RED if kit else INK)
        alarm = alarm or bool(kit)
    lk = d.get("linked")
    if lk:
        lines = []
        lk = sorted(lk, key=lambda r: not (r["feed"] or r["malicious"] or r.get("team_bad") or r["bait"]))
        for r in lk[:3]:
            tag = f"  ⛔ {r['feed']}" if r["feed"] else "  ⛔ malicious" if r["malicious"] else \
                "  ⛔ əvvəl PHISHING" if r.get("team_bad") else "  ⚠ brend/tələ" if r["bait"] else \
                f"  ({r['verdict'].split(' ', 1)[-1].split(' (')[0]})" if r.get("verdict") else ""
            lines.append(f"{r['domain']} — {r['why'][0]}{tag}")
        if len(lk) > 3:
            lines.append(f"… daha {len(lk) - 3} domen — xəritədə və PDF-də")
        bad = any(r["feed"] or r["malicious"] or r.get("team_bad") for r in lk)
        net_rows["linked"].config(text="\n".join(lines), fg=RED if bad else INK)
        alarm = alarm or bad
    else:
        net_rows["linked"].config(text=(c.deep.get("Bağlı saytlar (şəbəkə)") or ("tapılmadı",))[0][:160]
                                  if "linked" in d else "yoxlanmadı", fg=INK)
    draw_link_map(c.domain, lk or [])
    for key, name in (("mcc", "MCC uyğunluğu"), ("payid", "Ödəniş hesabları (ID)"), ("hist", "Wayback tarixçəsi"), ("addr", "Ünvan (OpenStreetMap)"),
                      ("pages", "Saytın səhifələri")):
        v = c.deep.get(name)
        net_rows[key].config(text=v[0][:260] if v else "yoxlanmadı", fg=RED if v and v[1] > 0 else (INK if v else MUTED))
        alarm = alarm or bool(v and v[1] > 0)
    cf_lines = [c.deep[k][0] for k in ("Cloudflare URL Scanner", "Cloudflare Radar") if k in c.deep]
    cf_bad = bool((d.get("cf_scan") or {}).get("malicious")) or any(
        p > 0 for k in ("Cloudflare URL Scanner", "Cloudflare Radar") for p in [c.deep.get(k, ("", 0))[1]])
    net_rows["cf"].config(text="\n".join(x[:200] for x in cf_lines) if cf_lines else
                          ("qoşulmayıb — ⚙ Cloudflare düyməsi ilə token əlavə edin" if not cf.enabled() else "nəticə yoxdur"),
                          fg=RED if cf_bad else (INK if cf_lines else MUTED))
    alarm = alarm or cf_bad
    if d.get("kit_source"):
        net_rows["kit"].config(text=net_rows["kit"].cget("text") + f"\n(mənbə: {d['kit_source']})")
    intel = [c.deep[k] for k in ("Google Safe Browsing", "AlienVault OTX", "Təhdid bazaları (abuse.ch)", "IP reputasiyası")
             if k in c.deep]
    intel_bad = any(p > 0 for _, p in intel)
    if intel:
        net_rows["intel"].config(text="\n".join(x[:220] for x, _ in intel), fg=RED if intel_bad else INK)
    else:
        net_rows["intel"].config(text="nəticə yoxdur" + ("" if any(apikeys.get(n) for n in apikeys.SERVICES)
                                                         else " — ⚙ API açarları ilə açar əlavə edin"), fg=MUTED)
    alarm = alarm or intel_bad
    regs = [(k.split("(")[-1].rstrip(")"), c.deep[k]) for k in ("Şirkət reyestri (UK)", "VAT nömrəsi (EU VIES)",
                                                                   "Şirkət (GLEIF LEI)") if k in c.deep]
    net_rows["reg"].config(text="\n".join(f"{src}: {v[0][:200]}" for src, v in regs) if regs else "yoxlanmadı",
                           fg=RED if any(v[1] > 0 for _, v in regs) else INK)
    ct = c.deep.get("Əlaqə məlumatları")
    net_rows["contact"].config(text=ct[0][:220] if ct else "yoxlanmadı", fg=RED if ct and ct[1] > 0 else INK)
    alarm = alarm or any(v[1] > 0 for _, v in regs) or bool(ct and ct[1] > 0)
    net_rows["rev"].config(text=(c.deep.get("Rəylərdə şikayətlər") or ("rəy tapılmadı",))[0][:220], fg=INK)
    tabs["net"][0].config(text="Şəbəkə və kit  ●" if alarm else "Şəbəkə və kit")


LINK_KIND = (("ödəniş", "Ödəniş"), ("SSL", "SSL"), ("IP", "IP"), ("JS", "JS kod"), ("ikon", "İkon"),
             ("izləmə", "Tracker"), ("email", "E-poçt"), ("şirkət", "Şirkət"))


def draw_link_map(me, rows):
    """The checked site in the middle, linked sites around it; red = phishing, amber = brand bait. Click = check it."""
    cv = link_map
    cv.delete("all")
    rows = rows[:10]
    if not rows:
        cv.configure(height=0)
        return
    W = max(cv.winfo_width(), 560)
    H = 230 if len(rows) > 4 else 170
    cv.configure(height=H)
    cx, cy = W // 2, H // 2
    import math
    rx, ry = W * 0.36, H * 0.36
    for i, r in enumerate(rows):
        a = -math.pi / 2 + 2 * math.pi * i / len(rows)
        x, y = cx + rx * math.cos(a), cy + ry * math.sin(a)
        bad = r.get("feed") or r.get("malicious") or r.get("team_bad")
        col = RED if bad else AMBER if r.get("bait") else MUTED
        why = " ".join(r.get("why") or [])
        kind = next((lab for key, lab in LINK_KIND if key in why), "")
        cv.create_line(cx, cy, x, y, fill=blend(col, CARD, 0.55), width=2 if bad else 1)
        cv.create_text((cx + x) / 2, (cy + y) / 2, text=kind, font=(F, 7), fill=MUTED)
        tag = f"n{i}"
        cv.create_oval(x - 5, y - 5, x + 5, y + 5, fill=col, outline="", tags=tag)
        cv.create_text(x, y + (14 if y >= cy else -14), text=r["domain"][:26], font=(F, 8, "bold"),
                       fill=RED if bad else INK, tags=tag)
        cv.tag_bind(tag, "<Button-1>", lambda e, d=r["domain"]: rerun(d))
        cv.tag_bind(tag, "<Enter>", lambda e: cv.configure(cursor="hand2"))
        cv.tag_bind(tag, "<Leave>", lambda e: cv.configure(cursor=""))
    cv.create_oval(cx - 8, cy - 8, cx + 8, cy + 8, fill=ABB, outline="")
    cv.create_text(cx, cy + 18, text=me, font=(F, 9, "bold"), fill=ABB_LIGHT)


# ---------------------------------------------------------------- Cloudflare settings
def open_cf_settings():
    show_page("settings", "cf")


def build_cf(win):
    tk.Label(win, text="Cloudflare Radar + URL Scanner", bg=BG, fg=INK, font=(FD, 13, "bold")).pack(anchor="w", padx=18, pady=(14, 4))
    steps = ("1. dash.cloudflare.com-da pulsuz hesab açın (və ya mövcud hesaba girin).\n"
             "2. Account ID: dashboard-un sağ tərəfində (Account Home → ⋯ → Copy account ID).\n"
             "3. My Profile → API Tokens → Create Token → Custom token. İcazələr:\n"
             "      Account › URL Scanner › Edit      Account › Radar › Read\n"
             "4. Tokeni aşağıya yapışdırın və \"Yoxla və saxla\" basın.\n\n"
             "Token bu kompüterdə Windows-un şifrələməsi (DPAPI) ilə saxlanır: yalnız sizin Windows istifadəçiniz "
             "aça bilir, Setup faylına və GitHub-a düşmür. Cloudflare-ə yalnız domen göndərilir, skanlar \"Unlisted\"-dir.")
    tk.Label(win, text=steps, bg=BG, fg=TEXT2, font=(FM, 10), justify="left", wraplength=560).pack(anchor="w", padx=18)
    form_card = Card(win, radius=12)
    form_card.pack(fill="x", padx=18, pady=12)
    form = tk.Frame(form_card.body, bg=CARD)
    form.pack(fill="x", padx=6, pady=6)
    form.columnconfigure(1, weight=1)
    acc_var, tok_var = tk.StringVar(), tk.StringVar()
    acc, _, src = cf.load_creds()
    if acc:
        acc_var.set(acc)
    for row, (label, var, secret) in enumerate((("Account ID", acc_var, False), ("API token", tok_var, True))):
        tk.Label(form, text=label, bg=CARD, fg=INK, font=(F, 10, "bold")).grid(row=row, column=0, sticky="w", padx=12, pady=8)
        fbox, e = field(form, textvariable=var, show="•" if secret else "")
        fbox.grid(row=row, column=1, sticky="we", padx=(0, 12), pady=6)
    state_lbl = tk.Label(win, text=(f"✓ Qoşulub ({src}). Yeni token yazsanız, köhnəsi əvəz olunacaq." if src
                                    else "Hələ qoşulmayıb."),
                         bg=BG, fg=GREEN if src else TEXT2, font=(F, 10, "bold"), anchor="w", justify="left", wraplength=560)
    state_lbl.pack(fill="x", padx=18)
    btns = tk.Frame(win, bg=BG)
    btns.pack(fill="x", padx=18, pady=12)

    def do_save():
        a, k = acc_var.get().strip(), tok_var.get().strip()
        if not a or not k:
            state_lbl.config(text="Account ID və tokeni yazın.", fg=AMBER)
            return
        state_lbl.config(text="Yoxlanır…", fg=TEXT2)

        def job():
            try:
                ok, errors = cf.verify(a, k)
            except Exception as e:
                ok, errors = [], [str(e)[:120]]

            def done():
                if not win.winfo_exists():
                    return
                if ok:
                    try:
                        cf.save_creds(a, k)
                    except Exception as e:
                        state_lbl.config(text=f"Saxlanmadı: {e}", fg=RED)
                        return
                    tok_var.set("")
                    msg = f"✓ Saxlandı. İşləyir: {', '.join(ok)}."
                    if errors:
                        msg += "\nİşləmir: " + "; ".join(errors) + "\n(tokenə çatışmayan icazəni əlavə edin)"
                    state_lbl.config(text=msg, fg=GREEN if not errors else AMBER)
                else:
                    state_lbl.config(text="Token işləmədi, saxlanmadı:\n" + "\n".join(errors), fg=RED)
            root.after(0, done)
        threading.Thread(target=job, daemon=True).start()

    def do_delete():
        cf.delete_creds()
        acc_var.set("")
        tok_var.set("")
        state_lbl.config(text="Token bu kompüterdən silindi.", fg=TEXT2)

    RoundButton(btns, text="Yoxla və saxla", icon="save", kind="primary", command=do_save).pack(side="left")
    RoundButton(btns, text="Tokeni sil", icon="delete", kind="danger", size=9, command=do_delete).pack(side="left", padx=8)


# ---------------------------------------------------------------- other API keys (urlscan, abuse.ch, AbuseIPDB)
def open_api_settings():
    show_page("settings", "api")


def build_api(win):
    tk.Label(win, text="Pulsuz API açarları", bg=BG, fg=INK, font=(FD, 13, "bold")).pack(anchor="w", padx=18, pady=(14, 4))
    tk.Label(win, text="Hər servisdə pulsuz hesab açın, açarı yaradın və aşağıya yapışdırın. Açarlar bu kompüterdə "
                       "Windows şifrələməsi (DPAPI) ilə saxlanır, Setup faylına və GitHub-a düşmür. Servislərə yalnız "
                       "domen və ya saytın IP-si göndərilir. Shodan InternetDB açarsızdır (bank şəbəkəsində bloklanıb, evdən işləyir).",
             bg=BG, fg=TEXT2, font=(FM, 10), justify="left", wraplength=620).pack(anchor="w", padx=18)
    for name, info in apikeys.SERVICES.items():
        box_card = Card(win, radius=12)
        box_card.pack(fill="x", padx=18, pady=(10, 0))
        box = box_card.body
        top = tk.Frame(box, bg=CARD)
        top.pack(fill="x", padx=12, pady=(8, 0))
        tk.Label(top, text=info["title"], bg=CARD, fg=INK, font=(F, 11, "bold")).pack(side="left")
        src = apikeys.source(name)
        st = tk.Label(top, text=f"✓ Qoşulub ({src})" if src else "Qoşulmayıb", bg=CARD,
                      fg=GREEN if src else MUTED, font=(F, 10, "bold"))
        st.pack(side="right")
        tk.Label(box, text=f"Verir: {info['gives']}\nAçar: {info['site']}", bg=CARD, fg=TEXT2, font=(FM, 9),
                 justify="left", anchor="w").pack(fill="x", padx=12)
        row = tk.Frame(box, bg=CARD)
        row.pack(fill="x", padx=12, pady=8)
        var = tk.StringVar()
        kbox, _ = field(row, textvariable=var, show="•", icon="key")
        kbox.pack(side="left", fill="x", expand=True)

        def do_save(name=name, var=var, st=st):
            k = var.get().strip()
            if not k:
                st.config(text="Açarı yazın", fg=AMBER)
                return
            st.config(text="Yoxlanır…", fg=TEXT2)

            def job():
                ok, msg = apikeys.verify(name, k)

                def done():
                    if not win.winfo_exists():
                        return
                    if ok:
                        try:
                            apikeys.save(name, k)
                        except Exception as e:
                            st.config(text=f"Saxlanmadı: {e}"[:60], fg=RED)
                            return
                        var.set("")
                        st.config(text="✓ Saxlandı, işləyir", fg=GREEN)
                    else:
                        st.config(text=f"✗ {msg}"[:70], fg=RED)
                root.after(0, done)
            threading.Thread(target=job, daemon=True).start()

        def do_delete(name=name, var=var, st=st):
            apikeys.delete(name)
            var.set("")
            st.config(text="silindi", fg=TEXT2)

        RoundButton(row, text="Yoxla və saxla", icon="save", kind="primary", size=9, command=do_save).pack(side="left", padx=(8, 0))
        RoundButton(row, text="Sil", icon="delete", kind="danger", size=9, padx=10, command=do_delete).pack(side="left", padx=(6, 0))


def select_tab(name):
    for key, (btn, frame) in tabs.items():
        on = key == name
        btn.config(fg=INK if on else TEXT2, font=(F, 10, "bold") if on else (FM, 10))
        tab_lines[key].config(bg=ABB if on else CARD)
        frame.pack_forget()
    tabs[name][1].pack(fill="x", padx=16, pady=(10, 12))


def show_details(c):
    """Details card with two tabs: payment system / subscription."""
    p = (c.data.get("payment") if c else None) or None
    s = (c.data.get("subscription") if c else None) or {}
    net_info = c is not None and any(k in c.data for k in ("kit", "linked", "sinkhole", "mcc"))
    if not p and not s.get("detected") and not net_info:
        details.pack_forget()
        more_bar.pack_forget()
        return
    show_net(c)
    # payment tab
    if p:
        if p["psps"]:
            head = "  ·  ".join(f"{n} — {k}" for n, k, _ in p["psps"][:3])
        else:
            head = "PSP saytdan görünmür"
        pay_head.config(text=head, fg=RED if p["capture"] == "own" else INK)
        pay_steps.config(text="\n".join(f"{i}. {x}" for i, x in enumerate(p["steps"], 1)))
        pay_hint.config(text=p["check"])
    else:
        pay_head.config(text="Ödəniş səhifəsi yoxlanmadı (sayt açılmadı)", fg=MUTED)
        pay_steps.config(text="")
        pay_hint.config(text="")
    # subscription tab
    if s.get("detected"):
        extra = ["auto-renew: var" if s.get("auto_renew") or s.get("hidden_terms") else "auto-renew: göstərilməyib"]
        srcs = []
        for pl in s.get("plans", []):
            if pl["src"] not in srcs:
                srcs.append(pl["src"])
        if srcs:
            extra.append("mənbə: " + ", ".join(srcs[:4]))
        if s.get("refund_days"):
            extra.append(f"refund: {s['refund_days']} gün")
        if s.get("cancel"):
            extra.append("ləğv qaydası: var")
        sub_price.config(text=c.subscription_summary() or "qiymət göstərilmir")
        sub_info.config(text="  ·  ".join(extra))
        warn = ["⚠ " + x for x in s.get("signals", []) if not x.lower().startswith("şərtlərdə avtomatik ödəniş")]
        if s.get("hidden_terms"):
            warn.append("\nŞərtlərdə yazılan avtomatik ödəniş (sübut kimi köçürə bilərsiniz):")
            warn += [f"«{x}»" for x in s["hidden_terms"]]
        sub_warn.config(text="\n".join(warn))
        tabs["sub"][0].config(text="Abunəlik  ●")
    else:
        sub_price.config(text="Abunəlik modeli tapılmadı")
        sub_info.config(text="")
        sub_warn.config(text="")
        tabs["sub"][0].config(text="Abunəlik")
    for w_ in (pay_head, pay_steps, pay_hint, sub_price, sub_info, sub_warn, *net_rows.values()):
        w_.config(text=cap_lines(w_.cget("text")))       # every line starts with a capital letter
    select_tab("pay" if p else "net")
    map_info = link_map.pack_info() if link_map.winfo_manager() else None
    for v in net_rows.values():                     # empty network rows are hidden, the rest keep their order
        v.master.pack_forget()
    link_map.pack_forget()
    clean = []
    for key, v in net_rows.items():
        txt_ = v.cget("text").strip()
        if txt_ in ("", "—", "-"):
            continue
        if "\n" not in txt_ and re.search(r"(tapılmadı|yoxdur)\s*$", txt_, re.I) and v.cget("fg") != RED:
            clean.append(NET_TITLES[key])            # "nothing found" rows: one short line at the end
            continue
        v.master.pack(fill="x", anchor="w", pady=(0, 6))
        if key == "linked" and map_info is not None:
            link_map.pack(fill="x", pady=(0, 6))
    net_clean.config(text=("✓ Problem tapılmadı: " + ", ".join(clean)) if clean else "")
    net_clean.pack_forget()
    if clean:
        net_clean.pack(anchor="w", pady=(2, 4))
    risky = not str(c.verdict).startswith("✅")
    DETAILS["c"] = c
    set_details(risky or DETAILS["open"])


DETAILS = {"open": False, "c": None}


def set_details(show, user=False):
    """The tabs card (payment / subscription / network) is closed for a REAL result: one line opens it."""
    if user:
        DETAILS["open"] = show
    anchor = {"after": grid} if grid.winfo_manager() else {}
    if show:
        details.pack(fill="x", padx=24, pady=(12, 0), **anchor)
        more_bar.config(text="▴ Ətraflı məlumatı gizlət")
    else:
        details.pack_forget()
        more_bar.config(text="▾ Ətraflı məlumat: ödəniş sistemi · abunəlik · şəbəkə və kit")
    more_bar.pack(anchor="w", padx=28, pady=(10, 0), **anchor)


def make_pdf():
    c = state["check"]
    if not c:
        return
    pdf_btn.config(state="disabled")
    status.config(text="PDF hazırlanır…", fg=TEXT2)

    def job():
        try:
            path = save_pdf(c.summary())
            applog.info("pdf", f"{c.domain}: {path.name}")
            root.after(0, done, path, None)
        except Exception as e:
            applog.error(f"PDF alınmadı: {c.domain}", True, kind="pdf")
            root.after(0, done, None, str(e))
    threading.Thread(target=job, daemon=True).start()


def done(path, err):
    pdf_btn.config(state="normal")
    if err:
        status.config(text="")
        toast(f"PDF alınmadı: {err[:70]}", "err")
        return
    status.config(text="")
    toast(f"PDF hazırdır: {path.name}")
    try:
        os.startfile(path)
    except Exception:
        pass


# ---------------------------------------------------------------- layout
root = tk.Tk()
root.withdraw()


def _tk_error(*exc):
    """A button or page that fails: written to the Logs page with the traceback, and a short note on screen."""
    applog.error("Pəncərədə xəta", exc)
    try:
        toast("Xəta baş verdi və jurnala yazıldı (Settings → Logs)", "err", 4000)
    except Exception:
        pass


root.report_callback_exception = _tk_error
applog.info("start", f"proqram açıldı · versiya {updater.installed_version() or 'dev'} · istifadəçi {os.environ.get('USERNAME', '?')}")                         # shown when everything is built; a splash covers the wait
_fams = set(tkfont.families(root))
# semibold cuts: the regular Segoe weights look too thin on a dark background
if "Segoe UI Variable Text Semibold" in _fams:        # Windows 11
    F = "Segoe UI Variable Text Semibold"
    FD = "Segoe UI Variable Display Semib" if "Segoe UI Variable Display Semib" in _fams else F
elif "Segoe UI Semibold" in _fams:                    # Windows 10
    F = FD = "Segoe UI Semibold"
if "Verdana" in _fams:                                # wide, very readable letters (ə, ş, ç, ğ, ı)
    F = FD = "Verdana"
if "Rubik" in _fams:                                # one modern font for everything, shipped with the program
    F = FD = "Rubik"
    FM = "Rubik Medium" if "Rubik Medium" in _fams else F
    if not UI.get("compact"):                         # Rubik looks ~1 pt smaller than Verdana: scale all fonts 10 %
        root.tk.call("tk", "scaling", float(root.tk.call("tk", "scaling")) * 1.1)
if "Cascadia Mono" in _fams:
    MONO = "Cascadia Mono"
if IBM:                                             # Carbon type: IBM Plex when shipped, else the Windows UI font
    if "IBM Plex Sans" in _fams:
        F = FD = "IBM Plex Sans SemiBold" if "IBM Plex Sans SemiBold" in _fams else "IBM Plex Sans"
        FM = "IBM Plex Sans Medium" if "IBM Plex Sans Medium" in _fams else "IBM Plex Sans"
        MONO = "IBM Plex Mono" if "IBM Plex Mono" in _fams else MONO
    else:
        F = FD = "Segoe UI Semibold" if "Segoe UI Semibold" in _fams else F
        FM = "Segoe UI"
        MONO = "Consolas" if "Consolas" in _fams else MONO
elif F == "Rubik":                                    # the user wants a single font: numbers / clock too
    MONO = F
if "Segoe Fluent Icons" in _fams:
    ICON_FONT = "Segoe Fluent Icons"
elif "Segoe MDL2 Assets" not in _fams:                 # very old Windows: plain symbols
    ICON_FONT = F
    ICONS.update({k: "" for k in ICONS})
for _n in ("TkDefaultFont", "TkTextFont", "TkHeadingFont", "TkMenuFont"):
    tkfont.nametofont(_n).configure(family=FM, size=10)
root.title("Merchant Check — ABB Anti-Fraud")
def _load_icon():
    """Window + taskbar icon. The .ico holds a separately drawn PNG for every size (16…256 px), so Windows
    never has to stretch a small one (that is what made the taskbar icon blurry at 125–150 % scaling)."""
    import base64
    import struct
    ico = Path(__file__).resolve().parent / "merchant_check.ico"
    try:
        root.iconbitmap(default=str(ico))
        raw = ico.read_bytes()
        n = struct.unpack_from("<H", raw, 4)[0]
        imgs = []
        for i in range(n):
            size, off = struct.unpack_from("<II", raw, 6 + 16 * i + 8)
            png = raw[off:off + size]
            if png[:4] == b"\x89PNG":
                imgs.append(tk.PhotoImage(data=base64.b64encode(png).decode()))
        imgs.sort(key=lambda im: -im.width())       # biggest first: Tk picks the best one per use
        if imgs:
            root.iconphoto(True, *imgs)
            root._mc_icons = imgs                   # keep references
    except Exception:
        pass


def _sharp_icon():
    """Gives Windows the icon in the exact size the taskbar draws (24 px at 100 %, 30 at 125 %, 36 at 150 %…).
    Tk hands over a 32 px one, which the taskbar shrinks: that is what looked blurry."""
    try:
        u = ctypes.WinDLL("user32")
        u.LoadImageW.restype = ctypes.c_void_p
        u.LoadImageW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint, ctypes.c_int, ctypes.c_int, ctypes.c_uint]
        u.SendMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_void_p]
        dpi = u.GetDpiForSystem() or 96
        hwnd = int(root.wm_frame(), 16)
        ico = str(Path(__file__).resolve().parent / "merchant_check.ico")
        for which, base in ((1, 24), (0, 16)):                  # ICON_BIG = taskbar, ICON_SMALL = title bar
            px = round(base * dpi / 96)
            h = SHARP_ICONS.get(which) or u.LoadImageW(None, ico, 1, px, px, 0x10)    # IMAGE_ICON, LR_LOADFROMFILE
            if h:
                SHARP_ICONS[which] = h
                u.SendMessageW(hwnd, 0x80, which, h)            # WM_SETICON
    except Exception:
        pass


SHARP_ICONS = {}
_load_icon()
root.bind("<Map>", lambda e: root.after(50, _sharp_icon) if e.widget is root else None, add="+")


def logo_image(px):
    """The MC icon, drawn for exactly this size (None if the .ico could not be read)."""
    return next((im for im in getattr(root, "_mc_icons", ()) if im.width() == px), None)


def draw_wordmark(cv, x, y, px, bg):
    """The name as the logo: Merchant + Check in a blue box. x = left edge, y = middle, px = text height. Returns the width.
    Drawn with the plain Tk call: a name is not translated."""
    f = tkfont.Font(root=root, family=FD, size=-px, weight="bold")
    m, c = f.measure("Merchant"), f.measure("Check")
    pad, gap = round(px * 0.36), round(px * 0.34)
    bw, bh = c + 2 * pad, round(px * 1.42)
    cv.delete("mark")
    cv._mark = rr_image(bw, bh, max(3, round(px * 0.25)), ABB, None, bg)
    _i18n_ct(cv, x, y, text="Merchant", font=f, fill=INK, anchor="w", tags="mark")
    cv.create_image(x + m + gap, y - bh // 2, image=cv._mark, anchor="nw", tags="mark")
    _i18n_ct(cv, x + m + gap + bw / 2, y, text="Check", font=f, fill="#FFFFFF", tags="mark")
    return m + gap + bw


def wordmark(master, px):
    """The name logo as a widget; follows the light / dark switch."""
    cv = tk.Canvas(master, bg=master.cget("bg"), highlightthickness=0, bd=0, height=round(px * 1.42) + 2, width=10)
    cv._repaint = lambda: cv.configure(width=draw_wordmark(cv, 0, round(px * 1.42) // 2 + 1, px, cv.cget("bg")) + 1)
    cv._repaint()
    return cv


def _make_splash():
    key = "#010203"
    s = tk.Toplevel(root, bg=key)
    s.overrideredirect(True)
    try:
        s.attributes("-transparentcolor", key)
    except tk.TclError:
        pass
    w, h = 380, 214
    s.geometry(f"{w}x{h}+{(root.winfo_screenwidth() - w) // 2}+{(root.winfo_screenheight() - h) // 3}")
    cv = tk.Canvas(s, width=w, height=h, bg=key, highlightthickness=0)
    cv.pack()
    s._imgs = [rr_image(w, h, 20, CARD, LINE2, "#0B0B10"), logo_image(64), rr_image(220, 5, 2, ABB, None, CARD, ABB2)]
    cv.create_image(0, 0, image=s._imgs[0], anchor="nw")
    if s._imgs[1]:
        cv.create_image(w // 2 - 32, 26, image=s._imgs[1], anchor="nw")
    cv.move("mark", (w - draw_wordmark(cv, 0, 118, 22, CARD)) // 2, 0)
    cv.create_text(w // 2, 148, text="ABB ANTI-FRAUD  ·  yüklənir…", font=(F, -12, "bold"), fill=PURPLE)
    cv.create_image(w // 2 - 110, 176, image=s._imgs[2], anchor="nw")
    s.update()
    return s


try:
    _splash = _make_splash()
except Exception:
    _splash = None
root.configure(bg=BG)
COMPACT = bool(UI.get("compact"))
root.geometry("1120x780" if COMPACT else "1260x900")
root.minsize(*((960, 640) if COMPACT else (1100, 740)))

# header
def setup_options():
    root.option_add("*Entry.Background", CARD2)
    root.option_add("*Entry.Foreground", INK)
    root.option_add("*Entry.insertBackground", INK)
    root.option_add("*Entry.selectBackground", ABB)


setup_options()
head = tk.Frame(root, bg=HEAD)            # height follows the text (works at 125 % / 150 % Windows scaling)
head.pack(fill="x")
logo = tk.Label(head, bg=HEAD, bd=0, image=logo_image(40) or "")
logo.pack(side="left", padx=(22, 12))
brand = tk.Frame(head, bg=HEAD)
brand.pack(side="left", pady=(9, 10))
_bt = tk.Frame(brand, bg=HEAD)
_bt.pack(anchor="w")
wordmark(_bt, round(root.winfo_fpixels("15p"))).pack(side="left")
_bs = tk.Frame(brand, bg=HEAD)
_bs.pack(anchor="w", pady=(4, 0))
_pill = Card(_bs, fill=ABB_TINT if IBM else PURPLE_TINT, border=blend(ABB if IBM else PURPLE, HEAD, 0.45), radius=6,
             fit_width=True)
_pill.pack(side="left")
tk.Label(_pill.body, text="ABB ANTI-FRAUD", bg=_pill.fill, fg=ABB_LIGHT if IBM else PURPLE,
         font=(F, 8, "bold")).pack(padx=7)
tk.Label(_bs, text="Merchant & website check", bg=HEAD, fg=TEXT2, font=(F, 9, "bold")).pack(side="left", padx=(8, 0))
clock_box = Card(head, fill=CYAN_TINT, border=blend(CYAN, CYAN_TINT, 0.45), radius=10, fit_width=True)
clock_box.pack(side="right", padx=(10, 22))
clock_lbl = tk.Label(clock_box.body, text="", bg=CYAN_TINT, fg=CYAN, font=(MONO, 10, "bold"), width=19)   # fixed width: no jumping
clock_lbl.pack(padx=10, pady=1)
live_box = Card(head, fill=PURPLE_TINT, border=blend(PURPLE, PURPLE_TINT, 0.45), radius=10, fit_width=True)
live_box.pack(side="right")
live = tk.Label(live_box.body, text="●", bg=PURPLE_TINT, fg=PURPLE, font=(FM, 9))
live.pack(side="left", padx=(8, 4))
tk.Label(live_box.body, text="CANLI  ·  24/7", bg=PURPLE_TINT, fg=PURPLE, font=(F, 9, "bold")).pack(side="left", padx=(0, 10), pady=1)
accent = tk.Frame(root, bg=LINE, height=1)
accent.pack(fill="x")
update_bar = tk.Frame(root, bg=TINT_G)
update_lbl = tk.Label(update_bar, text="", bg=TINT_G, fg=INK, font=(F, 10, "bold"), anchor="w")
update_lbl.pack(side="left", padx=(24, 8), pady=8)
update_bar_btn = RoundButton(update_bar, text="Yenilə", icon="refresh", kind="success", size=9, padx=12, pady=4)
update_bar_btn.pack(side="right", padx=(0, 6))
watch_bar = tk.Frame(root, bg=TINT_A)
watch_lbl = tk.Label(watch_bar, text="", bg=TINT_A, fg=INK, font=(F, 10, "bold"), anchor="w")
watch_lbl.pack(side="left", padx=(24, 8), pady=8)
watch_bar_btn = RoundButton(watch_bar, text="Bax", icon="eye", kind="warning", size=9, padx=12, pady=4)
watch_bar_btn.pack(side="right", padx=(0, 6))


def bar_close(bar, btn, on_close=None):
    """✕ at the right end of a notice bar: hides it (like closing a notification in other apps)."""
    x = tk.Label(bar, text=ICONS.get("close", "✕"), font=(ICON_FONT, 9), bg=bar.cget("bg"), fg=TEXT2,
                 cursor="hand2", padx=8, pady=4)
    x.pack(side="right", padx=(4, 14), before=btn)       # the far right, after the action button
    x.bind("<Enter>", lambda e: x.config(fg=INK))
    x.bind("<Leave>", lambda e: x.config(fg=TEXT2))
    x.bind("<Button-1>", lambda e: (bar.pack_forget(), on_close and on_close()))
    Tooltip(x, "Bağla")
    return x


def _watch_bar_closed():
    try:
        watch.acknowledge()                          # closed = read: the Watchlist number goes too
    except Exception:
        pass
    update_watch_count()


def _update_bar_closed():
    UPDATE_HIDDEN["on"] = True                       # not shown again until the app is restarted


UPDATE_HIDDEN = {"on": False}
bar_close(watch_bar, watch_bar_btn, _watch_bar_closed)
bar_close(update_bar, update_bar_btn, _update_bar_closed)

foot = tk.Frame(root, bg=BG)
foot.pack(side="bottom", fill="x")
shell = tk.Frame(root, bg=BG)
shell.pack(fill="both", expand=True)
NAV_W = 170 if COMPACT else 188
NAV_MINI_W = 60
nav = tk.Frame(shell, bg=HEAD, width=NAV_W)
nav.pack(side="left", fill="y")
nav.pack_propagate(False)
tk.Frame(shell, bg=LINE, width=1).pack(side="left", fill="y")
content = tk.Frame(shell, bg=BG)
content.pack(side="left", fill="both", expand=True)
body = tk.Frame(content, bg=BG)
body.pack(fill="both", expand=True)
side = tk.Frame(body, bg=BG, width=300 if COMPACT else 340)
side.pack(side="right", fill="y", padx=(0, 22), pady=(20, 0))
side.pack_propagate(False)
main_sf = ScrollFrame(body)                    # mouse wheel scrolls the check page when it is taller than the window
main_sf.pack(side="left", fill="both", expand=True)
main = main_sf.inner

# input
card = Card(main, radius=14)
card.pack(fill="x", padx=24, pady=(20, 14))
section_title(card.body, "NEW CHECK", bg=CARD, icon="search").pack(anchor="w", padx=14, pady=(10, 2))
wrap_label(tk.Label(card.body, text="Sayt ünvanı, kart çıxarışındakı descriptor və ya merchant adı", bg=CARD, fg=TEXT2,
                    font=(FM, 10))).pack(fill="x", padx=14, pady=(0, 8))
row = tk.Frame(card.body, bg=CARD)
row.pack(fill="x", padx=14, pady=(0, 12))
search_box = Card(row, fill=CARD2, border=LINE2, radius=10)
search_box.pack(side="left", fill="x", expand=True)
tk.Label(search_box.body, text=ICONS["globe"], font=(ICON_FONT, 12), bg=CARD2, fg=MUTED).pack(side="left", padx=(10, 2))
entry = tk.Entry(search_box.body, font=(FM, 13), relief="flat", bd=0, bg=CARD2, fg=INK, insertbackground=INK,
                 highlightthickness=0, selectbackground=ABB)
entry.pack(side="left", fill="x", expand=True, ipady=7, padx=(6, 10))
check_btn = RoundButton(row, text="Yoxla", icon="search", kind="primary", size=11, padx=22, radius=10, command=start)
check_btn.pack(side="left", padx=(10, 0))
clear_btn = RoundButton(row, icon="close", kind="secondary", size=10, padx=13, radius=10, command=new_search)
clear_btn.pack(side="left", padx=(8, 0))
search_box.bind("<Configure>", lambda e: (check_btn.set_height(e.height), clear_btn.set_height(e.height)), add="+")
Tooltip(check_btn, "Yoxla  ·  Enter")
Tooltip(clear_btn, "Təmizlə, yeni yoxlama  ·  Esc")

PLACEHOLDER = "Məs. lolaspeak.com  ·  ENGLISH LOLASPEAK.COM  ·  Lola Speak  ·  site.com mcc 5816"
ph = {"on": True}
entry.insert(0, T(PLACEHOLDER))
entry.config(fg=MUTED)


def ph_lang():
    if ph["on"]:                                  # the hint text follows the language; a typed text is kept
        entry.delete(0, "end")
        entry.insert(0, T(PLACEHOLDER))


LANG_HOOKS.append(ph_lang)


def ph_in(_):
    if ph["on"]:
        entry.delete(0, "end")
        entry.config(fg=INK)
        ph["on"] = False


def ph_out(_):
    if not entry.get():
        entry.insert(0, T(PLACEHOLDER))
        entry.config(fg=MUTED)
        ph["on"] = True


entry.bind("<FocusIn>", ph_in)
entry.bind("<FocusOut>", ph_out)
entry.bind("<Return>", start)
entry.bind("<FocusIn>", lambda e: search_box.set_colors(border=ABB), add="+")
entry.bind("<FocusOut>", lambda e: search_box.set_colors(border=LINE2), add="+")
root.bind("<Escape>", new_search)


# ---------------------------------------------------------------- copy / paste everywhere
def entry_menu(e):
    """Right click in any input field (one line or a text box): undo / cut / copy / paste / select all."""
    w = e.widget
    if isinstance(w, SelLabel):
        return
    is_text = isinstance(w, tk.Text)
    if w is entry:
        ph_in(None)
    w.focus_set()
    secret = False if is_text else bool(w.cget("show"))
    try:
        has_sel = bool(w.tag_ranges("sel")) if is_text else w.selection_present()
    except tk.TclError:
        has_sel = False
    try:
        has_clip = bool(root.clipboard_get())
    except tk.TclError:
        has_clip = False
    m = PopupMenu(w)
    if is_text:
        m.add_command(label="Geri qaytar", icon="undo", command=lambda: _text_undo(w, False))
        m.add_command(label="Təkrarla", icon="redo", command=lambda: _text_undo(w, True))
    else:
        s = _undo_state(w)
        undo_note(w)
        m.add_command(label="Geri qaytar", icon="undo", state="normal" if s["back"] else "disabled",
                      command=lambda: entry_undo(w))
        m.add_command(label="Təkrarla", icon="redo", state="normal" if s["fwd"] else "disabled",
                      command=lambda: entry_undo(w, True))
    m.add_separator()
    m.add_command(label="Kəs", icon="cut", state="normal" if has_sel and not secret else "disabled",
                  command=lambda: clip_action(w, "<<Cut>>"))
    m.add_command(label="Kopyala", icon="copy", state="normal" if has_sel and not secret else "disabled",
                  command=lambda: clip_action(w, "<<Copy>>"))
    m.add_command(label="Yapışdır", icon="paste", state="normal" if has_clip else "disabled",
                  command=lambda: clip_action(w, "<<Paste>>"))
    if w is entry and has_clip:
        m.add_command(label="Yapışdır və yoxla", icon="search", command=lambda: paste_and_check())
    m.add_separator()
    m.add_command(label="Hamısını seç", icon="selectall", command=lambda: clip_action(w, "select"))
    m.tk_popup(e.x_root, e.y_root)


def _text_undo(w, redo):
    try:
        w.edit_redo() if redo else w.edit_undo()
    except tk.TclError:
        pass


def clip_action(w, action):
    """Cut / copy / paste / select all in an Entry or a Text box (the same for every keyboard layout)."""
    if isinstance(w, tk.Text):
        if action == "select":
            w.tag_add("sel", "1.0", "end-1c")
            w.mark_set("insert", "end-1c")
            return
        if action == "<<Paste>>":
            try:
                w.edit_separator()
            except tk.TclError:
                pass
        w.event_generate(action)
        return
    if action == "select":
        w.select_range(0, "end")
        w.icursor("end")
        return
    if w is entry and action == "<<Paste>>":
        ph_in(None)
    w.event_generate(action)
    root.after_idle(undo_note, w)


root.bind_class("Entry", "<Button-3>", entry_menu)
root.bind_class("Text", "<Button-3>", entry_menu)


def paste_clean(e):
    """Search box: pasted text from Excel / a ticket comes with spaces and line breaks; keep one clean line."""
    try:
        clip = root.clipboard_get()
    except tk.TclError:
        return "break"
    ph_in(None)
    undo_note(entry)                                 # "break" below skips the class bindings: note it here
    clip = " ".join(clip.split())
    if entry.selection_present():
        entry.delete("sel.first", "sel.last")
    entry.insert("insert", clip)
    undo_note(entry)
    return "break"


entry.bind("<<Paste>>", paste_clean)
root.bind_class("Entry", "<Control-a>", lambda e: (e.widget.select_range(0, "end"), e.widget.icursor("end"), "break")[2])

# Ctrl+C / V / X / A by key position, so they also work with the Russian (or any non-Latin) keyboard layout
VK_EVENTS = {67: "<<Copy>>", 86: "<<Paste>>", 88: "<<Cut>>", 65: "select"}


def focus_search():
    show_page("check")
    ph_in(None)
    entry.focus_set()
    entry.select_range(0, "end")
    entry.icursor("end")


def pdf_shortcut():
    if state["check"] and not state["busy"]:
        show_page("check")
        make_pdf()


# ---------------------------------------------------------------- keyboard shortcuts (any keyboard layout)
UNDO = {}                                       # Entry -> {"last": text, "back": [...], "fwd": [...]}


def _undo_state(w):
    return UNDO.setdefault(str(w), {"last": "" if (w is entry and ph["on"]) else w.get(), "back": [], "fwd": []})


def undo_note(w):
    """Remember the text of an input field after a change, so Ctrl+Z / Ctrl+Y can walk back and forward."""
    try:
        cur = "" if (w is entry and ph["on"]) else w.get()
    except tk.TclError:
        return
    s = _undo_state(w)
    if cur != s["last"]:
        s["back"].append(s["last"])
        del s["back"][:-100]
        s["fwd"].clear()
        s["last"] = cur


def _entry_set(w, text):
    if w is entry:
        ph_in(None)
    w.delete(0, "end")
    w.insert(0, text)
    w.icursor("end")
    _undo_state(w)["last"] = text
    w.event_generate("<<UndoMoved>>")


def entry_undo(w, redo=False):
    s = _undo_state(w)
    undo_note(w)
    src, dst = (s["fwd"], s["back"]) if redo else (s["back"], s["fwd"])
    if not src:
        return
    dst.append(s["last"])
    _entry_set(w, src.pop())


root.bind_class("Entry", "<KeyPress>", lambda e: root.after_idle(undo_note, e.widget), add="+")
root.bind_class("Entry", "<<Paste>>", lambda e: root.after_idle(undo_note, e.widget), add="+")
root.bind_class("Entry", "<<Cut>>", lambda e: root.after_idle(undo_note, e.widget), add="+")
root.bind_class("Entry", "<FocusIn>", lambda e: _undo_state(e.widget), add="+")


def entry_del_word(e):
    """Ctrl+Backspace: delete the word before the cursor (like Word / browsers)."""
    w = e.widget
    i = w.index("insert")
    s = w.get()[:i]
    j = len(s.rstrip())
    while j and not s[j - 1].isspace() and s[j - 1] not in "./-:@":
        j -= 1
    if j == i and i:
        j = i - 1
    w.delete(j, i)
    root.after_idle(undo_note, w)
    return "break"


root.bind_class("Entry", "<Control-BackSpace>", entry_del_word)

NAV_HIST = {"back": [], "fwd": [], "moving": False}


def nav_go(back=True):
    """Alt+← / Alt+→ (and Ctrl+Z outside a text field): previous / next page, like a browser."""
    src, dst = (NAV_HIST["back"], NAV_HIST["fwd"]) if back else (NAV_HIST["fwd"], NAV_HIST["back"])
    if not src:
        return
    dst.append(page_state["current"])
    NAV_HIST["moving"] = True
    try:
        show_page(src.pop())
    finally:
        NAV_HIST["moving"] = False


def focus_find():
    """Ctrl+F: the search box of the page you are on (History filter, or the main search)."""
    f = PAGES.get(page_state["current"])
    if page_state["current"] != "check" and f is not None and getattr(f, "_search", None):
        f._search.focus_set()
        f._search.select_range(0, "end")
    else:
        focus_search()


def paste_and_check():
    """Ctrl+Shift+V: put the clipboard in the search box and check it at once."""
    try:
        s = root.clipboard_get().strip()
    except tk.TclError:
        return
    if not s:
        return
    show_page("check")
    _entry_set(entry, s.splitlines()[0][:300])
    start()


def paste_anywhere():
    """Ctrl+V while no input field has the cursor (after a click on the result, a list…): the text goes into the
    search box of the page you are on, like in other apps. It is not checked until you press Enter."""
    try:
        s = " ".join(root.clipboard_get().split())
    except tk.TclError:
        return
    if not s:
        return
    f = PAGES.get(page_state["current"])
    target = f._search if page_state["current"] != "check" and f is not None and getattr(f, "_search", None) else None
    if target is None:
        show_page("check")
        target = entry
    undo_note(target)
    _entry_set(target, s[:300])
    target.focus_set()
    if target is not entry:
        target.event_generate("<KeyRelease>")             # the History filter updates while typing


def export_shortcut():
    show_page("history")
    f = PAGES.get("history")
    if f is not None and getattr(f, "_export", None):
        f._export()


def cycle_tab(step):
    keys = [k for k in ("pay", "sub", "net")]
    cur = next((k for k in keys if tabs[k][1].winfo_ismapped()), None)
    if cur is None or not details.winfo_ismapped():
        return
    select_tab(keys[(keys.index(cur) + step) % len(keys)])


def scroll_edge(top):
    sf = main_sf
    sf._target = 0.0 if top else 1.0
    sf.canvas.yview_moveto(sf._target)


def toggle_zoom():
    root.state("normal" if root.state() == "zoomed" else "zoomed")


def when_check(fn):
    return lambda: (state["check"] and not state["busy"]) and (show_page("check"), fn())


def recheck():
    if state["check"] and not state["busy"]:
        show_page("check")
        rerun(state["check"].domain)


# (key, shift, function, text for the F1 list). Windows key codes: the same physical key in every layout.
SHORTCUT_LIST = [
    ("Ctrl+L / Ctrl+K", "Axtarış qutusuna keç", None),
    ("Ctrl+F", "Bu səhifədə axtar (Tarixçədə filtr)", None),
    ("Enter", "Yoxla", None),
    ("Ctrl+V", "Yapışdır (yazı sahəsindən kənarda basılsa, səhifənin axtarış qutusuna)", None),
    ("Ctrl+Shift+V", "Buferdəki mətni yapışdır və dərhal yoxla", None),
    ("Ctrl+Shift+B", "Sol menyunu yığ / aç", None),
    ("Esc", "Təmizlə, yeni yoxlama", None),
    ("Ctrl+Z / Ctrl+Y", "Yazını geri qaytar / təkrarla (yazı sahəsində); sahədən kənarda: əvvəlki səhifə", None),
    ("Ctrl+Shift+Z", "Təkrarla (Ctrl+Y kimi)", None),
    ("Ctrl+Backspace", "Əvvəlki sözü sil", None),
    ("Ctrl+A / C / V / X", "Hamısını seç / kopyala / yapışdır / kəs (rus klaviaturasında da)", None),
    ("F5 / Ctrl+R", "Eyni saytı yenidən yoxla", None),
    ("Ctrl+P / Ctrl+S", "PDF hesabat", None),
    ("Ctrl+M", "Scheme cavabı (Mastercard / Visa)", None),
    ("Ctrl+D", "Nəzarətə al / nəzarətdən çıxar", None),
    ("Ctrl+Shift+C", "Bütün nəticəni kopyala (ticket üçün)", None),
    ("Ctrl+E", "Tarixçəni Excel-ə çıxar", None),
    ("Ctrl+Tab / Ctrl+Shift+Tab", "Ödəniş / Abunəlik / Şəbəkə tabları arasında keç", None),
    ("Ctrl+1 … 4", "Yoxla / Tarixçə / Nəzarət / Ayarlar", None),
    ("Ctrl+H / Ctrl+B / Ctrl+,", "Tarixçə / Bulk check / Ayarlar", None),
    ("Alt+← / Alt+→", "Əvvəlki / növbəti səhifə", None),
    ("Ctrl+N", "Yeni yoxlama", None),
    ("Ctrl+Home / Ctrl+End", "Səhifənin əvvəlinə / sonuna", None),
    ("PgUp / PgDn", "Səhifəni sürüşdür", None),
    ("Ctrl+T", "Tünd / açıq tema", None),
    ("F11", "Tam ekran / normal pəncərə", None),
    ("Ctrl+W", "Pəncərəni gizlət (tray-də işləməyə davam edir)", None),
    ("Ctrl+Q", "Proqramdan çıx", None),
    ("F1 / Ctrl+/", "Bu siyahı", None),
]


def show_shortcuts():
    win = dialog("Klaviatura qısa yolları", 780, min(700, max(480, root.winfo_height())))
    sf = ScrollFrame(win)                            # the list is longer than the window
    sf.pack(fill="both", expand=True, padx=(20, 6), pady=(0, 16))
    box = sf.inner
    box.columnconfigure(1, weight=1)
    for i, (k, what, _) in enumerate(SHORTCUT_LIST):
        tk.Label(box, text=k, bg=BG, fg=ABB_LIGHT, font=(MONO, 9, "bold"), anchor="w").grid(row=i, column=0, sticky="w",
                                                                                         pady=2, padx=(0, 18))
        wrap_label(tk.Label(box, text=what, bg=BG, fg=INK, font=(FM, 10))).grid(row=i, column=1, sticky="ew", pady=2, padx=(0, 16))
    win.focus_set()


SHORTCUTS = {                                    # Ctrl + key (no Shift)
    76: focus_search, 75: focus_search, 70: focus_find, 80: pdf_shortcut, 83: pdf_shortcut,
    72: lambda: show_page("history"), 66: lambda: show_page("bulk"), 188: lambda: show_page("settings"),
    78: lambda: (show_page("check"), new_search()),
    49: lambda: show_page("check"), 50: lambda: show_page("history"),
    51: lambda: show_page("watch"), 52: lambda: show_page("settings"), 53: lambda: show_page("rules"),
    82: recheck, 77: when_check(lambda: open_scheme_reply()), 68: when_check(lambda: toggle_watch()), 69: export_shortcut,
    84: lambda: toggle_theme(), 81: lambda: quit_app(), 87: lambda: on_close(), 191: show_shortcuts,
    36: lambda: scroll_edge(True), 35: lambda: scroll_edge(False),
}


def ctrl_any_layout(e):
    w = e.widget
    shift = bool(e.state & 0x1)
    if e.keycode == 67 and shift:                       # Ctrl+Shift+C: whole result for a ticket
        if state["check"]:
            copy_text(result_text())
        return "break"
    if e.keycode == 66 and shift:                       # Ctrl+Shift+B: collapse / open the left menu
        set_nav_mini(not nav_toggle.mini)
        return "break"
    if e.keycode == 86 and shift:                       # Ctrl+Shift+V: paste and check
        paste_and_check()
        return "break"
    if e.keycode in (90, 89):                           # Ctrl+Z / Ctrl+Shift+Z / Ctrl+Y
        redo = e.keycode == 89 or shift
        if isinstance(w, tk.Entry):
            entry_undo(w, redo)
        elif isinstance(w, tk.Text) and not isinstance(w, SelLabel):
            if (e.keysym or "").lower() not in ("z", "y"):     # Latin layout: the Text widget already did it
                try:
                    w.edit_redo() if redo else w.edit_undo()
                except tk.TclError:
                    pass
        else:
            nav_go(back=not redo)
        return "break"
    if e.keycode == 86 and not shift and (not isinstance(w, (tk.Entry, tk.Text)) or isinstance(w, SelLabel)):
        paste_anywhere()                                 # Ctrl+V outside a field: into the page's search box
        return "break"
    if e.keycode in SHORTCUTS and not shift:
        if e.keycode == 72 and isinstance(w, tk.Entry):
            pass                                        # Ctrl+H in a field is handled by its own binding
        SHORTCUTS[e.keycode]()
        return "break"
    action = VK_EVENTS.get(e.keycode)
    if not action or (e.keysym or "").lower() in ("c", "v", "x", "a"):
        return                                   # Latin layout: the normal bindings already did it
    if isinstance(w, SelLabel):
        if action == "<<Copy>>":
            return w._copy_sel()
        if action == "select":
            w.tag_add("sel", "1.0", "end-1c")
        return "break"
    if isinstance(w, (tk.Entry, tk.Text)):
        clip_action(w, action)
        return "break"


root.bind_all("<Control-KeyPress>", ctrl_any_layout)
root.bind_class("Entry", "<Control-h>", lambda e: (show_page("history"), "break")[1])   # not backspace
root.bind_all("<F5>", lambda e: recheck())
root.bind_all("<F1>", lambda e: show_shortcuts())
root.bind_all("<F11>", lambda e: toggle_zoom())
root.bind_all("<Alt-Left>", lambda e: (nav_go(True), "break")[1])
root.bind_all("<Alt-Right>", lambda e: (nav_go(False), "break")[1])
root.bind_all("<Control-Tab>", lambda e: (cycle_tab(1), "break")[1])
for _seq in ("<Control-Shift-Tab>", "<Control-ISO_Left_Tab>"):
    try:
        root.bind_all(_seq, lambda e: (cycle_tab(-1), "break")[1])
    except tk.TclError:
        pass


def clear_selections(e):
    if PopupMenu.current is not None and not str(e.widget).startswith(str(PopupMenu.current)):
        PopupMenu.close_open()
    if isinstance(e.widget, (SelLabel, tk.Entry, tk.Menu)):
        return
    for w in SelLabel.instances:
        w.clear_sel()


root.bind_all("<Button-1>", clear_selections, add="+")

# progress
style = ttk.Style()
style.theme_use("clam")
def setup_style():
    style.configure("Treeview", background=CARD, fieldbackground=CARD, foreground=INK, bordercolor=CARD,
                    lightcolor=CARD, darkcolor=CARD, borderwidth=0, rowheight=32, font=(FM, 10))
    style.configure("Treeview.Heading", background=CARD2, foreground=TEXT2, bordercolor=LINE, lightcolor=CARD2,
                    darkcolor=CARD2, relief="flat", font=(F, 10, "bold"), padding=(8, 7))
    style.map("Treeview", background=[("selected", ABB_TINT)], foreground=[("selected", INK)])
    style.map("Treeview.Heading", background=[("active", LINE2)])
    style.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])     # no outer border
    style.configure("Vertical.TScrollbar", background=LINE2, troughcolor=CARD, bordercolor=CARD, arrowcolor=TEXT2,
                    lightcolor=LINE2, darkcolor=LINE2, gripcount=0, arrowsize=12)
    style.map("Vertical.TScrollbar", background=[("active", MUTED)])
    style.configure("ABB.Horizontal.TProgressbar", troughcolor=BG, background=ABB, bordercolor=BG,
                    lightcolor=ABB, darkcolor=ABB, thickness=3)


setup_style()
progress = ttk.Progressbar(main, mode="indeterminate", style="ABB.Horizontal.TProgressbar")

# result card with colored left strip
result = Card(main, radius=14)
result.pack(fill="x", padx=24)
res_row = tk.Frame(result.body, bg=CARD)
res_row.pack(fill="x")
gauge = Gauge(res_row, bg=CARD)
gauge.pack(side="right", anchor="n", padx=(6, 12), pady=(10, 8))
shot_box = tk.Frame(res_row, bg=CARD)
shot_lbl = tk.Label(shot_box, bg=CARD2, bd=0, highlightthickness=1, highlightbackground=LINE2, cursor="hand2")
shot_lbl.pack()
tk.Label(shot_box, text="Saytın görünüşü  ·  böyüt", bg=CARD, fg=MUTED, font=(FM, 8), cursor="hand2").pack(pady=(3, 0))
shot_state = {"path": None, "img": None}
for _w in (shot_box, *shot_box.winfo_children()):
    _w.bind("<Button-1>", lambda e: open_shot())
res_body = tk.Frame(res_row, bg=CARD)
res_body.pack(side="left", fill="x", expand=True, anchor="n", padx=16, pady=(12, 14))
res_head = tk.Frame(res_body, bg=CARD)
res_head.pack(fill="x")
res_body.bind("<Configure>", lambda e: root.after_idle(fit_verdict), add="+")
res_dot = tk.Label(res_head, text="●", font=(FM, 15), bg=CARD, fg=ABB)
res_dot.pack(side="left", padx=(0, 8))
verdict_lbl = SelLabel(res_head, text="Hazırdır", font=(FD, 19, "bold"), bg=CARD, fg=ABB, anchor="w")
verdict_lbl.pack(side="left", anchor="w")
sub_lbl = SelLabel(res_body, text="Saytı və ya adı yazıb Enter basın", font=(FM, 10), bg=CARD, fg=TEXT2,
                   anchor="w", justify="left", wraplength=470)
sub_lbl.pack(anchor="w", pady=(4, 0))
reasons_box = tk.Frame(result.body, bg=CARD)          # full card width, under the verdict row
skel = tk.Canvas(res_body, bg=CARD, height=118, highlightthickness=0, bd=0)   # 88: placeholder while a check runs
sr_box = tk.Frame(result.body, bg=CARD)
steps_wrap = tk.Frame(result.body, bg=CARD)
steps_head = tk.Frame(steps_wrap, bg=CARD, cursor="hand2")      # like Claude's "Thought for 9s ›": one line, click opens
steps_head.pack(anchor="w")
steps_title = tk.Label(steps_head, text="", bg=CARD, fg=TEXT2, font=(F, 9, "bold"), anchor="w", cursor="hand2")
steps_title.pack(side="left")
steps_arrow = tk.Label(steps_head, text="\uE76C", bg=CARD, fg=MUTED, font=(ICON_FONT, 8), cursor="hand2")
steps_arrow.pack(side="left", padx=(8, 0), pady=(2, 0))
steps_box = tk.Frame(steps_wrap, bg=CARD)


def steps_toggle(e=None, open_=None):
    steps_state["open"] = (not steps_state.get("open")) if open_ is None else open_
    if steps_state["open"]:
        steps_box.pack(fill="x", pady=(8, 0))
        steps_arrow.config(text="\uE70D")
    else:
        steps_box.pack_forget()
        steps_arrow.config(text="\uE76C")


def _steps_hover(on):
    steps_title.config(fg=INK if on else steps_state.get("fg", TEXT2))
    steps_arrow.config(fg=INK if on else MUTED)


for _w in (steps_head, steps_title, steps_arrow):
    _w.bind("<Button-1>", steps_toggle)
    _w.bind("<Enter>", lambda e: _steps_hover(True))
    _w.bind("<Leave>", lambda e: _steps_hover(False))
for _i in range(3):
    steps_box.columnconfigure(_i, weight=1, uniform="steps")
prev_lbl = SelLabel(main, text="", bg=BG, fg=TEXT2, font=(FM, 10), anchor="w", justify="left", wraplength=640)
prev_lbl.pack(fill="x", padx=28, pady=(8, 0))
apps_lbl = SelLabel(main, text="", bg=BG, fg=TEXT2, font=(FM, 10), anchor="w", justify="left", wraplength=660)
apps_lbl.pack(fill="x", padx=28, pady=(2, 0))
geo_row = tk.Frame(main, bg=BG)
tabstrip = tk.Frame(main, bg=BG)

# ---------------------------------------------------------------- 23: country flags  ·  18: result tabs

FLAG_CODES = "ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bl bm bn bo bq br bs bt bv bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg eh er es et eu fi fj fk fm fo fr ga gb gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mf mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sj sk sl sm sn so sr ss st sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug um us uy uz va vc ve vg vi vn vu wf ws xk ye yt za zm zw".split()
FLAG_NAMES = {"cyprus": "cy", "united kingdom": "gb", "estonia": "ee", "united states": "us", "uae": "ae",
              "azerbaijan": "az", "lithuania": "lt", "latvia": "lv", "ireland": "ie", "netherlands": "nl"}
_FLAGS = {}


def flag_img(code):
    """30×20 flag picture from flags.png (one sheet, 16 per row). None when unknown."""
    code = (code or "").strip().lower()
    code = FLAG_NAMES.get(code, code)
    if code == "uk":
        code = "gb"
    if code not in FLAG_CODES:
        return None
    if code not in _FLAGS:
        try:
            if "sheet" not in _FLAGS:
                _FLAGS["sheet"] = tk.PhotoImage(file=str(Path(sys.modules["merchant_check"].__file__).resolve().parent
                                                          / "flags.png"))
            i = FLAG_CODES.index(code)
            x, y = (i % 16) * 40, (i // 16) * 30
            img = tk.PhotoImage(width=30, height=20)
            img.tk.call(img, "copy", _FLAGS["sheet"], "-from", x, y, x + 30, y + 20, "-to", 0, 0)
            _FLAGS[code] = img
        except Exception:
            return None
    return _FLAGS[code]


def geo_items(c):
    """[(flag code, label, value)] for the hosting and company country."""
    d = c.data
    out = []
    net = d.get("network") or {}
    if net.get("country"):
        out.append((net["country"], "Hosting", f"{net.get('org') or net.get('name') or ''}  ·  {net['country'].upper()}"))
    for name in (d.get("countries") or [])[:2]:
        out.append((name, "Şirkət", name))
    return out


def show_geo(c):
    for w in geo_row.winfo_children():
        w.destroy()
    items = [x for x in (geo_items(c) if c is not None else []) if flag_img(x[0])]
    if not items:
        geo_row.pack_forget()
        return
    for code, label, value in items:
        chip = Card(geo_row, fill=CARD2, border=LINE2, radius=10, fit_width=True)
        chip.pack(side="left", padx=(0, 8))
        tk.Label(chip.body, image=flag_img(code), bg=CARD2, bd=0).pack(side="left", padx=(8, 8), pady=5)
        tk.Label(chip.body, text=label, bg=CARD2, fg=MUTED, font=(F, 9, "bold")).pack(side="left")
        tk.Label(chip.body, text=value[:48], bg=CARD2, fg=INK, font=(F, 10, "bold")).pack(side="left", padx=(6, 10))
    geo_row.pack(fill="x", padx=28, pady=(8, 0), before=prev_lbl)


TABS = {"list": [], "active": None}


def tab_add(c, raw):
    lst = [x for x in TABS["list"] if x["c"].domain != c.domain]
    lst.append({"c": c, "raw": raw})
    TABS["list"] = lst[-8:]
    TABS["active"] = c.domain
    draw_tabs()


def show_saved(c, rec):
    """A saved result from History, as it was on that day (no new check)."""
    raw = rec.get("input") or c.domain
    if raw.startswith("[toplu] "):
        raw = raw[8:]
    show_page("check")
    tab_add(c, raw)
    tab_open(len(TABS["list"]) - 1)
    who = rec.get("user") or ""
    timer_lbl.config(text=f"📁  Saxlanmış nəticə · {history.when(rec)}" + (f" · {who}" if who else "")
                     + "   ·   F5: indi yenidən yoxla", fg=AMBER)


def tab_open(i):
    if state["busy"] or i >= len(TABS["list"]):
        return
    tb = TABS["list"][i]
    TABS["active"] = tb["c"].domain
    state.update(raw=tb["raw"], prev=[], t0=None, scan=state["scan"] + 1, sr=None)
    # the result layout, as a fresh check would set it up (after ✕ the welcome block is there; after a name search the list)
    for w in (sr_box, welcome, steps_wrap):
        w.pack_forget()
    show_gauge()
    if not grid.winfo_manager():
        grid.pack(fill="x", padx=24, pady=(12, 0), after=apps_lbl)
    show(tb["c"], None, record=False)
    ph_in(None)
    entry.delete(0, "end")
    entry.insert(0, tb["raw"])
    draw_tabs()


def tab_close(i):
    if i < len(TABS["list"]):
        gone = TABS["list"].pop(i)
        if gone["c"].domain == TABS["active"] and TABS["list"]:
            tab_open(len(TABS["list"]) - 1)
            return
    draw_tabs()


def draw_tabs():
    for w in tabstrip.winfo_children():
        w.destroy()
    if len(TABS["list"]) < 2:
        tabstrip.pack_forget()
        return
    for i, tb in enumerate(TABS["list"]):
        c = tb["c"]
        on = c.domain == TABS["active"]
        key = (c.verdict.split() or ["?"])[0]
        col = THEME.get(key, (MUTED,))[0]
        fill = blend(ABB, CARD, 0.22) if on else CARD
        pill = Card(tabstrip, fill=fill, border=ABB if on else LINE2, radius=12, fit_width=True, cursor="hand2")
        pill.pack(side="left", padx=(0, 6))
        dot = tk.Label(pill.body, text="●", bg=fill, fg=col, font=(F, 9), cursor="hand2")
        dot.pack(side="left", padx=(10, 4), pady=4)
        name = tk.Label(pill.body, text=c.domain[:24], bg=fill, fg=INK if on else TEXT2, font=(F, 9, "bold"), cursor="hand2")
        name.pack(side="left")
        x = tk.Label(pill.body, text=ICONS.get("close", "×"), bg=fill, fg=MUTED, font=(ICON_FONT, 7), cursor="hand2")
        x.pack(side="left", padx=(8, 10))
        for w in (pill, pill.body, dot, name):
            w.bind("<Button-1>", lambda e, i=i: tab_open(i))
        x.bind("<Button-1>", lambda e, i=i: tab_close(i))
        x.bind("<Enter>", lambda e, w=x: w.config(fg=RED))
        x.bind("<Leave>", lambda e, w=x: w.config(fg=MUTED))
        if not on:
            hover_card(pill, lift=False)
    tabstrip.pack(fill="x", padx=24, pady=(0, 10), after=card)

# fact tiles
grid = tk.Frame(main, bg=BG)
grid.pack(fill="x", padx=24, pady=(12, 0))
tiles = []
for i, ((name, val, col), ic) in enumerate(zip(tile_values_empty(), ("clock", "shield", "warn", "key"))):
    tcard = Card(grid, radius=12)
    tcard.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 10, 0))
    grid.columnconfigure(i, weight=1, uniform="tiles")
    top_ = tk.Frame(tcard.body, bg=CARD)
    top_.pack(fill="x", padx=8, pady=(10, 0))
    ic_l = tk.Label(top_, text=ICONS[ic], font=(ICON_FONT, 8), bg=CARD, fg=MUTED, padx=0)
    ic_l.pack(side="left", padx=(1, 3))
    n = tk.Label(top_, text=name, bg=CARD, fg=TEXT2, font=(F, 8, "bold"), anchor="w")
    n.pack(side="left")
    v = SelLabel(tcard.body, text=val, bg=CARD, fg=col, font=(FD, 17, "bold"), anchor="w")
    v.pack(anchor="w", padx=10, pady=(2, 0))
    sb_ = SelLabel(tcard.body, text="", bg=CARD, fg=MUTED, font=(FM, 8), anchor="w", wraplength=400)
    sb_.pack(fill="x", padx=10, pady=(0, 10))
    tiles.append({"card": tcard, "icon": ic_l, "name": n, "val": v, "sub": sb_})
    hover_card(tcard)


def tiles_layout(e=None):
    """Four fact cards in a row; two rows of two when the names would not fit."""
    need = max(tl["name"].winfo_reqwidth() + tl["icon"].winfo_reqwidth() + 28 for tl in tiles)
    cols = 4 if grid.winfo_width() >= 4 * need + 30 else 2
    if getattr(grid, "_cols", 4) == cols:
        return
    grid._cols = cols
    for i, tl in enumerate(tiles):
        tl["card"].grid(row=i // cols, column=i % cols, padx=(0 if i % cols == 0 else 10, 0), pady=(0 if i < cols else 10, 0))
    for i in range(4):
        grid.columnconfigure(i, weight=1 if i < cols else 0, uniform="tiles" if i < cols else "")


grid.bind("<Configure>", tiles_layout)
for tl in tiles:
    tl["name"].bind("<Configure>", tiles_layout)          # another language, longer names

# details card: payment system / subscription (tabs)
details = Card(main, radius=14)
tabbar = tk.Frame(details.body, bg=CARD)
tabbar.pack(fill="x", padx=10, pady=(6, 0))
tk.Frame(details.body, bg=LINE, height=1).pack(fill="x")
pay_frame = tk.Frame(details.body, bg=CARD)
sub_frame = tk.Frame(details.body, bg=CARD)
net_frame = tk.Frame(details.body, bg=CARD)
tabs, tab_lines = {}, {}
for key, label, frame in (("pay", "Ödəniş sistemi və axın", pay_frame), ("sub", "Abunəlik", sub_frame),
                          ("net", "Şəbəkə və kit", net_frame)):
    holder = tk.Frame(tabbar, bg=CARD, cursor="hand2")
    holder.pack(side="left", padx=(0, 4))
    b = tk.Label(holder, text=label, bg=CARD, fg=TEXT2, font=(FM, 10), padx=8, pady=6, cursor="hand2")
    b.pack()
    line_ = tk.Frame(holder, bg=CARD, height=2)
    line_.pack(fill="x", padx=6)
    for w in (holder, b, line_):
        w.bind("<Button-1>", lambda e, k=key: select_tab(k))
    tabs[key] = (b, frame)
    tab_lines[key] = line_

pay_head = SelLabel(pay_frame, text="", bg=CARD, fg=INK, font=(F, 11, "bold"), anchor="w",
                    justify="left", wraplength=570)
pay_head.pack(anchor="w")
pay_steps = SelLabel(pay_frame, text="", bg=CARD, fg=INK, font=(F, 10, "bold"), anchor="w", justify="left",
                     wraplength=570)
pay_steps.blue_keys = True
pay_steps.pack(anchor="w", pady=(4, 0))
pay_hint = SelLabel(pay_frame, text="", bg=CARD, fg=ABB_LIGHT, font=(F, 9, "bold"), anchor="w", justify="left",
                    wraplength=570)
pay_hint.pack(anchor="w", pady=(4, 0))

sub_price = SelLabel(sub_frame, text="", bg=CARD, fg=INK, font=(F, 12, "bold"), anchor="w",
                     justify="left", wraplength=570)
sub_price.pack(anchor="w")
sub_info = SelLabel(sub_frame, text="", bg=CARD, fg=TEXT2, font=(F, 10, "bold"), anchor="w")
sub_info.blue_keys = True
sub_info.pack(anchor="w")
sub_warn = SelLabel(sub_frame, text="", bg=CARD, fg=AMBER, font=(F, 10, "bold"), anchor="w", justify="left",
                    wraplength=570)
sub_warn.pack(anchor="w")

net_rows, NET_TITLES = {}, {}
for key, title in (("mcc", "MCC / məzmun"), ("kit", "Phishing kit izləri"), ("linked", "Bağlı saytlar"), ("payid", "Ödəniş hesabları"),
                   ("hist", "Domen tarixçəsi"), ("cf", "Cloudflare"), ("intel", "Təhdid bazaları / IP"),
                   ("reg", "Şirkət reyestrləri"), ("addr", "Ünvan (xəritə)"), ("contact", "Əlaqə məlumatları"),
                   ("pages", "Oxunan səhifələr"), ("rev", "Rəylərdə şikayətlər")):
    row = tk.Frame(net_frame, bg=CARD)
    row.pack(fill="x", anchor="w", pady=(0, 6))
    tk.Label(row, text=title, bg=CARD, fg=ABB_LIGHT, font=(F, 10, "bold"), width=20, anchor="nw").pack(side="left", anchor="n", pady=(1, 0))
    v = SelLabel(row, text="—", bg=CARD, fg=INK, font=(F, 10, "bold"), anchor="w", justify="left", wraplength=420)
    v.pack(side="left", anchor="w")
    net_rows[key] = v
    NET_TITLES[key] = title
    if key == "linked":                         # 9: a small clickable map of the linked sites under the list
        link_map = tk.Canvas(net_frame, bg=CARD, height=0, highlightthickness=0, bd=0)
        link_map.pack(fill="x", pady=(0, 6))

net_clean = SelLabel(net_frame, text="", bg=CARD, fg=GREEN, font=(F, 9), anchor="w", justify="left", wraplength=600)
more_bar = tk.Label(main, text="", bg=BG, fg=ABB_LIGHT, font=(FM, 10), cursor="hand2")
more_bar.bind("<Button-1>", lambda e: set_details(not details.winfo_manager(), user=True))

# bottom
welcome = Card(main, radius=14)
welcome.pack(fill="x", padx=24, pady=(12, 0))
grid.pack_forget()                       # fact tiles appear with the first check; until then the guide is shown
_wb = tk.Frame(welcome.body, bg=CARD)
_wb.pack(fill="x", padx=18, pady=(14, 16))
section_title(_wb, "HOW IT WORKS", bg=CARD, icon="info").pack(anchor="w")
_steps = tk.Frame(_wb, bg=CARD)
_steps.pack(fill="x", pady=(10, 4))
for _i, (_ic, _t1, _t2) in enumerate((("search", "1. Yazın", "Sayt, descriptor\nvə ya merchant adı"),
                                       ("play", "2. Enter basın", "Analiz təxminən\n10 saniyə çəkir"),
                                       ("done", "3. Nəticəni oxuyun", "Nəticə, səbəblər\nvə PDF report"))):
    _s = Card(_steps, fill=CARD2, border=LINE2, radius=12)
    root.after(0, lambda c_=_s: hover_card(c_))
    _s.grid(row=0, column=_i, sticky="nsew", padx=(0 if _i == 0 else 10, 0))
    _steps.columnconfigure(_i, weight=1, uniform="wsteps")
    tk.Label(_s.body, text=ICONS[_ic], bg=CARD2, fg=ABB_LIGHT, font=(ICON_FONT, 15)).pack(anchor="w", padx=12, pady=(10, 2))
    wrap_label(tk.Label(_s.body, text=_t1, bg=CARD2, fg=INK, font=(F, 10, "bold"))).pack(fill="x", padx=10)
    wrap_label(tk.Label(_s.body, text=_t2, bg=CARD2, fg=ABB_LIGHT, font=(FM, 9))).pack(fill="x", padx=10, pady=(2, 12))
_ex = tk.Frame(_wb, bg=CARD)
_ex.pack(fill="x", pady=(10, 0))
tk.Label(_ex, text="Nümunə:", bg=CARD, fg=MUTED, font=(F, 9, "bold")).pack(side="left", padx=(0, 6))
for _d in ("lolaspeak.com", "bolt.eu", "Wolt"):
    _chip = Card(_ex, fill=ABB_TINT, border=blend(ABB, CARD, 0.5), radius=9, fit_width=True, cursor="hand2")
    _chip.pack(side="left", padx=(0, 6))
    _cl = tk.Label(_chip.body, text=_d, bg=ABB_TINT, fg=ABB_LIGHT, font=(F, 9, "bold"), cursor="hand2")
    _cl.pack(padx=9, pady=2)
    for _w in (_chip, _chip.body, _cl):
        _w.bind("<Button-1>", lambda e, d=_d: rerun(d))

bottom = tk.Frame(main, bg=BG)
bottom.pack(fill="x", padx=24, pady=(14, 0))
pdf_btn = RoundButton(bottom, text="PDF report", icon="pdf", kind="primary", state="disabled", command=make_pdf)
pdf_btn.pack(side="left")
scheme_btn = RoundButton(bottom, text="Scheme cavabı", icon="copy", kind="secondary", state="disabled",
                         command=lambda: open_scheme_reply())
scheme_btn.pack(side="left", padx=(8, 0))
hist_btn = RoundButton(bottom, text="Tarixçə", icon="history", kind="secondary", command=open_history)
Tooltip(pdf_btn, "PDF report yarat  ·  Ctrl+P")
watch_btn = RoundButton(bottom, text="Nəzarətə al", icon="eye", kind="secondary", state="disabled", command=toggle_watch)
watch_btn.pack(side="left", padx=(8, 0))
Tooltip(watch_btn, "Merchant-ı hər 24 saatda bir avtomatik yoxla")
list_btn = RoundButton(bottom, text="Nəzarət siyahısı (0)", icon="list", kind="ghost", size=9, bold=False,
                       padx=10, command=open_watchlist)
hint_label(bottom, ("Enter yoxla  ·  Esc təmizlə  ·  F5 yenidən  ·  F1 bütün qısa yollar", "F1 bütün qısa yollar", "F1"),
           bg=BG, fg=MUTED, font=(FM, 9))
cf_btn = RoundButton(bottom, text="Cloudflare", icon="cloud", kind="ghost", size=9, bold=False, padx=10,
                     command=open_cf_settings)
api_btn = RoundButton(bottom, text="API açarları", icon="key", kind="ghost", size=9, bold=False, padx=10,
                      command=open_api_settings)
status = tk.Label(main, text="", bg=BG, fg=TEXT2, font=(FM, 10), anchor="w")
status.pack(fill="x", padx=24, pady=(8, 0))

timer_lbl = tk.Label(main, text="", bg=BG, fg=ABB_LIGHT, font=(MONO, 9), anchor="w")
timer_lbl.pack(side="bottom", fill="x", padx=24, pady=(0, 4))
tk.Frame(foot, bg=LINE, height=1).pack(fill="x")
foot_row = tk.Frame(foot, bg=BG)
foot_row.pack(pady=8)
tk.Label(foot_row, text=ICONS["shield"], font=(ICON_FONT, 8), bg=BG, fg=MUTED).pack(side="left", padx=(0, 6))
tk.Label(foot_row, text="Daxili istifadə üçün  ·  yalnız domen və ya ad yazın  ·  PAN, MID, müştəri məlumatı yazmayın",
         bg=BG, fg=MUTED, font=(FM, 9)).pack(side="left")

# ---------------------------------------------------------------- SOC side panel
def side_title(text, icon):
    w = section_title(side, text, icon=icon)
    w.pack(fill="x", pady=(0, 8))
    return w


stats_title = side_title("SHIFT  ·  TODAY", "chart")
stats = tk.Frame(side, bg=BG)
stats.pack(fill="x", pady=(0, 10))
stat_lbls = {}
for i, (key, label, col, ic) in enumerate((("total", "Yoxlanıb", INK, "done"), ("phish", "Phishing", RED, "alarm"),
                                           ("susp", "Şübhəli", AMBER, "warn"), ("watch", "Nəzarətdə", ABB_LIGHT, "eye"))):
    box = Card(stats, radius=12)
    box.grid(row=i // 2, column=i % 2, sticky="nsew", padx=(0 if i % 2 == 0 else 10, 0), pady=(0, 10))
    stats.columnconfigure(i % 2, weight=1, uniform="stats")
    top_ = tk.Frame(box.body, bg=CARD)
    top_.pack(fill="x", padx=12, pady=(10, 0))
    tk.Label(top_, text=label, bg=CARD, fg=TEXT2, font=(F, 10, "bold"), anchor="w").pack(side="left")
    tk.Label(top_, text=ICONS[ic], bg=CARD, fg=col, font=(ICON_FONT, 10)).pack(side="right")
    v = tk.Label(box.body, text="0", bg=CARD, fg=col, font=(FD, 26, "bold"), anchor="w")
    v.pack(anchor="w", padx=12, pady=(0, 8))
    stat_lbls[key] = v
    hover_card(box)

    def open_tile(_=None, key=key):
        if key == "watch":
            show_page("watch")
            return
        HIST_PRESET["kind"] = key
        show_page("history")
    for w_ in (box, box.body, top_, v, *top_.winfo_children()):
        w_.configure(cursor="hand2")
        w_.bind("<Button-1>", open_tile, add="+")
    Tooltip(box, {"total": "Bugünkü bütün yoxlamaları göstər", "phish": "Bugünkü phishing nəticələrini göstər",
                  "susp": "Bugünkü şübhəli nəticələri göstər", "watch": "Nəzarət siyahısını aç"}[key])
week_card = Card(stats, radius=12)
week_card.grid(row=2, column=0, columnspan=2, sticky="nsew")
_wh = tk.Frame(week_card.body, bg=CARD)
_wh.pack(fill="x", padx=12, pady=(10, 0))
tk.Label(_wh, text="Last 7 days", bg=CARD, fg=TEXT2, font=(F, 10, "bold")).pack(side="left")
week_legend = tk.Label(_wh, text="", bg=CARD, fg=MUTED, font=(FM, 8))
week_legend.pack(side="right")
week_cv = tk.Canvas(week_card.body, height=92, bg=CARD, highlightthickness=0, bd=0)
week_cv.pack(fill="x", padx=10, pady=(4, 8))
week_data = {"days": []}
AZ_DAYS = ("B.e", "Ç.a", "Çər", "C.a", "Cüm", "Şən", "Baz")


def draw_week(e=None):
    cv = week_cv
    cv.delete("all")
    days = week_data["days"]
    w = cv.winfo_width()
    if not days or w < 50:
        return
    h, top, base = 92, 14, 72
    n = len(days)
    slot = w / n
    bw = min(22, slot * 0.5)
    peak = max([d["total"] for d in days] + [1])
    for i, d in enumerate(days):
        x = slot * i + slot / 2
        full = (base - top) * d["total"] / peak
        cv.create_rectangle(x - bw / 2, base - max(full, 2), x + bw / 2, base, fill=LINE2 if d["total"] else LINE, outline="")
        y = base
        for part, col in ((d["phish"], RED), (d["susp"], AMBER)):
            if part:
                hh = (base - top) * part / peak
                cv.create_rectangle(x - bw / 2, y - hh, x + bw / 2, y, fill=col, outline="")
                y -= hh
        if d["total"]:
            cv.create_text(x, base - full - 7, text=str(d["total"]), fill=INK if d["today"] else TEXT2, font=(F, 8, "bold"))
        day = cv.create_text(x, base + 11, text="Bu gün" if d["today"] else d["name"], fill=ABB_LIGHT if d["today"] else MUTED,
                             font=(F, 8, "bold" if d["today"] else "normal"))
        x0, _, x1, _ = cv.bbox(day)
        if x1 - x0 > slot + 4 or x1 > w:                  # "Сегодня" is wider than its slot: the day's name, still in blue
            cv.itemconfigure(day, text=d["name"])


week_cv.bind("<Configure>", draw_week)

feed_head = tk.Frame(side, bg=BG)
feed_head.pack(fill="x", pady=(0, 8))
section_title(feed_head, "RECENT CHECKS", icon="history").pack(side="left")
feed_state = {"open": False}


def toggle_feed(e=None):
    """One click: the list takes the whole side panel (statistics hide); again: back to normal."""
    feed_state["open"] = not feed_state["open"]
    if feed_state["open"]:
        stats_title.pack_forget()
        stats.pack_forget()
        feed_toggle.config(text="Yığ  ⌃")
    else:
        stats_title.pack(fill="x", pady=(0, 8), before=feed_head)
        stats.pack(fill="x", pady=(0, 10), before=feed_head)
        feed_toggle.config(text="Hamısı  ⌄")
    feed_box.to_top()


feed_toggle = tk.Label(feed_head, text="Hamısı  ⌄", bg=BG, fg=ABB_LIGHT, font=(F, 9, "bold"), cursor="hand2")
feed_toggle.pack(side="right")
feed_toggle.bind("<Button-1>", toggle_feed)
Tooltip(feed_toggle, "Siyahını bütün panel boyu aç  ·  siçanın təkəri ilə sürüşdürün")
feed_filter = {"k": "all"}
filter_row = tk.Frame(side, bg=BG)
filter_row.pack(fill="x", pady=(0, 8))
filter_chips = {}


def set_filter(k):
    feed_filter["k"] = k
    refresh_side()


for _k, _name in (("all", "Hamısı"), ("❌", "Phishing"), ("⚠", "Şübhəli"), ("✅", "Real")):
    _c = Card(filter_row, fill=CARD2, border=LINE2, radius=9, fit_width=True, cursor="hand2")
    _c.pack(side="left", padx=(0, 4))
    _l = tk.Label(_c.body, text=_name, bg=CARD2, fg=TEXT2, font=(F, 8, "bold"), cursor="hand2")
    _l.pack(padx=5, pady=2)
    for _w in (_c, _c.body, _l):
        _w.bind("<Button-1>", lambda e, k=_k: set_filter(k))
    filter_chips[_k] = (_c, _l, _name)
feed_box = ScrollFrame(side)
feed_box.pack(fill="both", expand=True)
feed = feed_box.inner


def rerun(domain):
    ph_in(None)
    entry.delete(0, "end")
    entry.insert(0, domain)
    state["direct"] = bool(domain) and extract_domain(domain) is not None
    start()


def feed_menu(e, domain):
    m = PopupMenu(root)
    m.add_command(label="Domeni kopyala", icon="copy", command=lambda: copy_text(domain or ""))
    m.add_command(label="Yenidən yoxla", icon="refresh", command=lambda: rerun(domain))
    try:
        m.tk_popup(e.x_root, e.y_root)
    finally:
        m.grab_release()


def feed_hover(card, acts, time_lbl, on):
    """86: quick actions on a Recent checks card while the mouse is over it."""
    def apply():
        try:
            x, y = card.winfo_pointerxy()
            inside = card.winfo_rootx() <= x < card.winfo_rootx() + card.winfo_width() and \
                card.winfo_rooty() <= y < card.winfo_rooty() + card.winfo_height()
        except tk.TclError:
            return
        if inside and not acts.winfo_ismapped():
            card.set_colors(border=ABB)
            time_lbl.pack_forget()
            acts.pack(side="right")
        elif not inside and acts.winfo_ismapped():
            card.set_colors(border=LINE)
            acts.pack_forget()
            time_lbl.pack(side="right")
    card.after(15 if on else 40, apply)          # moving between the card's parts must not flicker


def history_find(text):
    show_page("history")
    f = PAGES.get("history")
    if f is not None and getattr(f, "_find", None):
        f._find(text)


FEED_MAX = 12                                             # cards in "Recent checks"; every card is ~9 widgets


def refresh_side():
    try:
        recs = history.load()
    except Exception:
        recs = []
    today = dt.date.today().isoformat()
    tod = [r for r in recs if (r.get("ts") or "").startswith(today)]
    stat_lbls["total"].config(text=str(len(tod)))
    stat_lbls["phish"].config(text=str(sum(1 for r in tod if (r.get("verdict") or "").startswith("❌"))))
    stat_lbls["susp"].config(text=str(sum(1 for r in tod if (r.get("verdict") or "").startswith("⚠"))))
    try:
        stat_lbls["watch"].config(text=str(len(watch.load())))
    except Exception:
        pass
    days = []
    for back in range(6, -1, -1):
        day = dt.date.today() - dt.timedelta(days=back)
        rs = [r for r in recs if (r.get("ts") or "").startswith(day.isoformat())]
        days.append({"name": AZ_DAYS[day.weekday()], "today": back == 0, "total": len(rs),
                     "phish": sum(1 for r in rs if (r.get("verdict") or "").startswith("❌")),
                     "susp": sum(1 for r in rs if (r.get("verdict") or "").startswith("⚠"))})
    week_data["days"] = days
    week_legend.config(text=f"{sum(d['total'] for d in days)} yoxlama  ·  {sum(d['phish'] for d in days)} phishing")
    draw_week()
    counts = {"all": len(recs)}
    for k in ("❌", "⚠", "✅"):
        counts[k] = sum(1 for r in recs if (r.get("verdict") or "").startswith(k))
    for k, (chip, lbl, name) in filter_chips.items():
        on = feed_filter["k"] == k
        chip.set_colors(fill=ABB if on else CARD2, border=ABB if on else LINE2)
        lbl.config(text=f"{name} {counts[k]}", bg=ABB if on else CARD2, fg="white" if on else TEXT2)
    if feed_filter["k"] != "all":
        recs = [r for r in recs if (r.get("verdict") or "").startswith(feed_filter["k"])]
    for w in feed.winfo_children():
        w.destroy()
    if not recs:
        tk.Label(feed, text="Hələ yoxlama yoxdur" if feed_filter["k"] == "all" else "Bu filtrdə yoxlama yoxdur",
                 bg=BG, fg=MUTED, font=(FM, 10)).pack(anchor="w")
        return
    feed_box.to_top()
    for r in recs[:FEED_MAX]:
        v = (r.get("verdict") or "").split()
        color, tint, label, _ = THEME.get(v[0] if v else "", (TEXT2, CARD, "?", ""))
        row_ = Card(feed, radius=10, cursor="hand2")
        row_.pack(fill="x", pady=(0, 6), padx=(0, 6))
        inner = tk.Frame(row_.body, bg=CARD, cursor="hand2")
        inner.pack(fill="x", padx=10, pady=6)
        top = tk.Frame(inner, bg=CARD, cursor="hand2")
        top.pack(fill="x")
        badge = Card(top, fill=tint, border=tint, radius=7, fit_width=True)
        badge.pack(side="left")
        tk.Label(badge.body, text=f"{label}  {r.get('score', '')}", bg=tint, fg=color, font=(F, 9, "bold")).pack(padx=5)
        try:
            hhmm = dt.datetime.fromisoformat(r["ts"]).strftime("%H:%M" if r["ts"].startswith(today) else "%d.%m")
        except Exception:
            hhmm = ""
        tl_ = tk.Label(top, text=hhmm, bg=CARD, fg=MUTED, font=(MONO, 8))
        tl_.pack(side="right")
        acts = tk.Frame(top, bg=CARD)                     # 86: shown instead of the time while the mouse is on the card
        dom_ = r.get("domain") or r.get("input") or ""
        for ic, tip, cmd in (("refresh", "Yenidən yoxla", lambda d=dom_: rerun(d)),
                             ("copy", "Domeni kopyala", lambda d=dom_: copy_text(d)),
                             ("history", "Tarixçədə göstər", lambda d=dom_: history_find(d))):
            b_ = tk.Label(acts, text=ICONS[ic], font=(ICON_FONT, 10), bg=CARD, fg=TEXT2, cursor="hand2", padx=3)
            b_.pack(side="left")
            b_.bind("<Button-1>", lambda e, c_=cmd: (c_(), "break")[1])
            b_.bind("<Enter>", lambda e, w_=b_: w_.config(fg=ABB_LIGHT), add="+")
            b_.bind("<Leave>", lambda e, w_=b_: w_.config(fg=TEXT2), add="+")
            Tooltip(b_, tip)
        tk.Label(inner, text=(r.get("domain") or r.get("input") or "")[:30], bg=CARD, fg=INK, font=(F, 10, "bold"),
                 anchor="w").pack(fill="x", pady=(4, 0))
        ws = [row_, row_.body, inner, top, badge, badge.body, *inner.winfo_children(), *top.winfo_children(),
              *badge.body.winfo_children()]
        for w in ws:
            w.bind("<Button-1>", lambda e, d=r.get("domain") or r.get("input"): rerun(d))
            w.bind("<Button-3>", lambda e, d=r.get("domain") or r.get("input"): feed_menu(e, d))
            w.bind("<Enter>", lambda e, f=row_, a=acts, h=tl_: feed_hover(f, a, h, True))
            w.bind("<Leave>", lambda e, f=row_, a=acts, h=tl_: feed_hover(f, a, h, False))
        for w in acts.winfo_children():
            w.bind("<Enter>", lambda e, f=row_, a=acts, h=tl_: feed_hover(f, a, h, True), add="+")
            w.bind("<Leave>", lambda e, f=row_, a=acts, h=tl_: feed_hover(f, a, h, False), add="+")
    if len(recs) > FEED_MAX:                              # the rest lives on the History page (fewer widgets = no lag)
        more = tk.Label(feed, text=f"Bütün tarixçə ({len(recs)})  ›", bg=BG, fg=ABB_LIGHT, font=(F, 9, "bold"),
                        cursor="hand2", anchor="w")
        more.pack(fill="x", pady=(4, 8), padx=(4, 0))
        more.bind("<Button-1>", lambda e: show_page("history"))
        more.bind("<Enter>", lambda e: more.config(fg=INK))
        more.bind("<Leave>", lambda e: more.config(fg=ABB_LIGHT))


# ---------------------------------------------------------------- left navigation rail and pages
PAGES = {}
page_state = {"current": "check"}


COLOR_OPTS = ("bg", "fg", "highlightbackground", "highlightcolor", "activebackground", "activeforeground",
              "insertbackground", "selectbackground", "selectforeground", "disabledforeground", "troughcolor",
              "readonlybackground", "disabledbackground", "inactiveselectbackground")


def toggle_theme():
    """Switch dark <-> light in place, like other apps: every colour is mapped to its twin in the other palette."""
    global LIGHT
    old, new = (PAL_LIGHT, PAL_DARK) if LIGHT else (PAL_DARK, PAL_LIGHT)
    cmap = {old[k].lower(): new[k] for k in PAL_NAMES}
    cache = {}

    def m(c):
        if not isinstance(c, str) or not c.startswith("#"):
            return c
        k = c.lower()
        if k not in cache:
            cache[k] = c                              # guard: a loop in _BLENDS ends here
            r = cmap.get(k)
            if r is None and k in _BLENDS:
                c1, c2, a = _BLENDS[k]
                r = blend(m(c1), m(c2), a)
            cache[k] = r or c
        return cache[k]

    def mv(v):
        if isinstance(v, tuple):
            return tuple(mv(x) for x in v)
        if isinstance(v, list):
            return [mv(x) for x in v]
        return m(v)

    globals().update(new)
    LIGHT = not LIGHT
    UI["theme"] = "light" if LIGHT else "dark"
    save_ui()
    THEME.clear(); THEME.update(make_theme())
    BTN_KINDS.clear(); BTN_KINDS.update(make_btn_kinds())
    setup_options()
    setup_style()
    for obj in list(globals().values()):         # default arguments such as bg=BG were fixed at definition time
        fns = [obj] if inspect.isfunction(obj) else (
            [f for f in vars(obj).values() if inspect.isfunction(f)]
            if inspect.isclass(obj) and obj.__module__ == __name__ else [])
        for f in fns:
            if f.__defaults__:
                f.__defaults__ = mv(f.__defaults__)
            if f.__kwdefaults__:
                f.__kwdefaults__ = {k: mv(v) for k, v in f.__kwdefaults__.items()}
    own = (Card, RoundButton, Switch, Gauge, NavItem)

    def walk(w):
        try:
            keys = w.keys()
        except Exception:
            keys = []
        for o in COLOR_OPTS:
            if o in keys:
                try:
                    v = str(w.cget(o))
                    n = m(v)
                    if n != v:
                        w.tk.call(w._w, "configure", "-" + o, n)
                except tk.TclError:
                    pass
        if isinstance(w, tk.Canvas):
            for it in w.find_all():
                for o in ("fill", "outline", "activefill"):
                    try:
                        v = w.itemcget(it, o)
                        if v and m(v) != v:
                            w.itemconfigure(it, **{o: m(v)})
                    except tk.TclError:
                        pass
        if isinstance(w, tk.Text):
            for tag in w.tag_names():
                for o in ("foreground", "background"):
                    v = w.tag_cget(tag, o)
                    if v and m(str(v)) != str(v):
                        w.tag_configure(tag, **{o: m(str(v))})
        for k, v in list(vars(w).items()):
            if isinstance(v, (str, tuple)) and not k.startswith("_w") and k not in ("_name", "widgetName"):
                nv = mv(v)
                if nv != v:
                    setattr(w, k, nv)
        if hasattr(w, "_repaint") and not isinstance(w, own):
            try:
                w._repaint()
            except Exception:
                pass
        if isinstance(w, own):
            for meth in ("_redraw", "draw", "_paint", "_set"):
                fn = getattr(w, meth, None)
                if callable(fn):
                    try:
                        fn()
                    except Exception:
                        pass
        for ch in w.winfo_children():
            walk(ch)

    walk(root)
    theme_btn.set_icon("sun" if not LIGHT else "moon", "Light mode" if not LIGHT else "Dark mode")
    theme_tip.text = "İşıqlı rejimə keç" if not LIGHT else "Tünd rejimə keç"
    for fn in ("refresh_side", "draw_week"):
        try:
            globals()[fn]()
        except Exception:
            pass
    cur = next((k for k, it in NAV.items() if it.active), "check")
    for k in list(PAGES):                       # kept pages hold theme-dependent state: build them again
        PAGES.pop(k).destroy()
    if cur != "check":
        show_page(cur)


def _shrink_pad(v, k=0.6):
    if isinstance(v, (tuple, list)):
        return tuple(int(int(x) * k) for x in v)
    try:
        return int(int(v) * k)
    except Exception:
        return v


def compactify(w):
    """Compact mode: paddings ~40 % tighter (fonts are 1 pt smaller through the Tk scaling set at start)."""
    if not COMPACT:
        return
    for ch in w.winfo_children():
        try:
            mgr = ch.winfo_manager()
            if mgr == "pack":
                i = ch.pack_info()
                ch.pack_configure(padx=_shrink_pad(i.get("padx", 0), 0.75), pady=_shrink_pad(i.get("pady", 0)))
            elif mgr == "grid":
                i = ch.grid_info()
                ch.grid_configure(padx=_shrink_pad(i.get("padx", 0), 0.75), pady=_shrink_pad(i.get("pady", 0)))
        except Exception:
            pass
        compactify(ch)


def toggle_compact(v):
    if state["busy"]:
        return
    UI["compact"] = bool(v)
    save_ui()
    restart_app()


def restart_app():
    if TRAY["icon"]:
        TRAY["icon"].stop()
    subprocess.Popen([sys.executable, str(Path(__file__).resolve())], env=dict(os.environ, MC_RELAUNCH="1"))
    root.destroy()


def settings_card(parent, title, icon):
    c = Card(parent, radius=12)
    c.pack(fill="x", padx=18, pady=(0, 12))
    section_title(c.body, title, bg=CARD, icon=icon).pack(anchor="w", padx=14, pady=(10, 6))
    inner = tk.Frame(c.body, bg=CARD)
    inner.pack(fill="x", padx=14, pady=(0, 12))
    return inner


def setting_row(parent, title, sub, widget_fn):
    r = tk.Frame(parent, bg=CARD)
    r.pack(fill="x", pady=5)
    txt = tk.Frame(r, bg=CARD)
    txt.pack(side="left", fill="x", expand=True)
    tk.Label(txt, text=title, bg=CARD, fg=INK, font=(FM, 11), anchor="w").pack(fill="x")
    tk.Label(txt, text=sub, bg=CARD, fg=TEXT2, font=(FM, 9), anchor="w", justify="left", wraplength=520).pack(fill="x")
    widget_fn(r).pack(side="right", padx=(12, 0))


_settings_goto = [lambda k: None]          # set by build_settings: opens the Cloudflare / API tab


def _tile(parent, accent=None, border=None):
    t = Card(parent, border=border or CARD, radius=16)
    body = tk.Frame(t.body, bg=CARD)
    body.pack(fill="both", expand=True, padx=10, pady=8)
    if accent:
        tk.Label(body, text="●", bg=CARD, fg=accent, font=(FM, 14)).pack(side="left", padx=(0, 10))
    root.after(50, lambda: t.winfo_exists() and hover_card(t))
    return t, body


def _grid_cols(f, n):
    for i in range(n):
        f.grid_columnconfigure(i, weight=1, uniform="c")


def build_general(win):
    tk.Frame(win, bg=BG, height=4).pack()

    # ---- status board: every data source with a traffic light
    srcs = [("Cloudflare", "Radar + URL Scanner", cf.enabled(), "cf")]
    short = {"gsb": "Phishing siyahısı", "otx": "Təhdid hesabatları", "abusech": "URLhaus + ThreatFox",
             "abuseipdb": "IP şikayətləri", "urlscan": "Köhnə skanlar, DOM"}
    for k in ("gsb", "otx", "abusech", "abuseipdb", "urlscan"):
        s = apikeys.SERVICES[k]
        srcs.append((s["title"].split(" (")[0], short[k], bool(apikeys.get(k)), "api"))
    srcs += [("Shodan InternetDB", "Açıq portlar, açarsız", True, None), ("RDAP + crt.sh", "Domen yaşı, SSL, açarsız", True, None)]
    n_on = sum(1 for s in srcs if s[2])
    head = tk.Frame(win, bg=BG)
    head.pack(fill="x", padx=18, pady=(0, 6))
    section_title(head, "CONNECTIONS", bg=BG, icon="shield" if "shield" in ICONS else "key").pack(side="left")
    full = n_on == len(srcs)
    tk.Label(head, text=f"●  {n_on} / {len(srcs)} işləyir", bg=blend(GREEN if full else AMBER, BG, 0.16), fg=GREEN if full else AMBER,
             font=(F, 9, "bold"), padx=8, pady=2).pack(side="right")
    board = tk.Frame(win, bg=BG)
    board.pack(fill="x", padx=18, pady=(0, 16))
    _grid_cols(board, 4)
    for i, (name, desc, on, goto) in enumerate(srcs):
        col = GREEN if on else AMBER
        t, b = _tile(board, border=LINE if on else blend(AMBER, CARD, 0.45))
        t.grid(row=i // 4, column=i % 4, sticky="nsew", padx=(0 if i % 4 == 0 else 8, 0), pady=(0, 8))
        top = tk.Frame(b, bg=CARD)
        top.pack(fill="x")
        tk.Label(top, text="●", bg=CARD, fg=col, font=(FM, 11)).pack(side="right", anchor="n")
        wrap_label(tk.Label(top, text=name, bg=CARD, fg=INK, font=(F, 10, "bold"))).pack(side="left", fill="x", expand=True)
        wrap_label(tk.Label(b, text=desc, bg=CARD, fg=ABB_LIGHT, font=(F, 9, "bold"))).pack(fill="x")
        tk.Label(b, text="Qoşulub" if on else "Açar gözləyir  ›", bg=CARD, fg=col, font=(F, 9, "bold"), anchor="w").pack(fill="x", pady=(4, 0))
        if goto:
            for w in [t, b, top] + list(b.winfo_children()) + list(top.winfo_children()):
                w.configure(cursor="hand2")
                w.bind("<Button-1>", lambda e, g=goto: _settings_goto[0](g))

    # ---- settings as coloured tiles, 2 columns
    section_title(win, "PREFERENCES", bg=BG, icon="settings").pack(anchor="w", padx=18, pady=(0, 6))
    sg = tk.Frame(win, bg=BG)
    sg.pack(fill="x", padx=18, pady=(0, 16))
    _grid_cols(sg, 2)

    def lang_buttons(r):
        f = tk.Frame(r, bg=CARD)

        def draw():
            if not f.winfo_exists():
                return
            for ch in f.winfo_children():
                ch.destroy()
            cur = UI.get("lang", "az")
            for key in ("az", "en", "ru"):
                on = key == cur
                RoundButton(f, text=key.upper(), kind="primary" if on else "secondary", size=9, padx=12,
                            command=(lambda: None) if on else (lambda k=key: set_lang(k))).pack(side="left", padx=(4, 0))
        draw()
        LANG_HOOKS.append(draw)
        return f

    def theme_buttons(r):
        f = tk.Frame(r, bg=CARD)
        for key, text, ic in (("dark", "Dark", "moon"), ("light", "Light", "sun")):
            on = (key == "light") == LIGHT
            RoundButton(f, text=text, icon=ic, kind="primary" if on else "secondary", size=9, padx=10,
                        command=(lambda: None) if on else toggle_theme).pack(side="left", padx=(4, 0))
        return f
    rows = [(PURPLE, "Tema", "Gecə tünd, gündüz işıqlı", theme_buttons),
            (CYAN, "Animasiyalar", "Risk şkalası, nəticə kartı, yükləmə",
             lambda r: Switch(r, UI.get("anim", True), lambda v: (UI.update(anim=v), save_ui()))),
            (AMBER, "Yığcam görünüş", "Noutbuk üçün; proqram yenidən açılır", lambda r: Switch(r, COMPACT, toggle_compact)),
            (GREEN, "Windows bildirişi", "Yoxlama bitəndə nəticə ekranın küncündə görünür",
             lambda r: Switch(r, UI.get("notify", True), lambda v: (UI.update(notify=v), save_ui()))),
            (ABB, "Arxa planda işləsin", "Bağlayanda saatın yanında qalır və nəzarəti davam etdirir",
             lambda r: Switch(r, UI.get("tray", True), lambda v: (UI.update(tray=v), save_ui()))),
            (CYAN, "Dil / Language", "Proqramın dili; dərhal dəyişir", lang_buttons)]
    for i, (acc, title, sub, fn) in enumerate(rows):
        t, b = _tile(sg, accent=acc)
        t.grid(row=i // 2, column=i % 2, sticky="nsew", padx=(0 if i % 2 == 0 else 8, 0), pady=(0, 8))
        fn(b).pack(side="right", padx=(10, 0))
        tx = tk.Frame(b, bg=CARD)
        tx.pack(side="left", fill="x", expand=True)
        tk.Label(tx, text=title, bg=CARD, fg=INK, font=(F, 10, "bold"), anchor="w").pack(fill="x")
        wrap_label(tk.Label(tx, text=sub, bg=CARD, fg=ABB_LIGHT, font=(F, 9, "bold"))).pack(fill="x")

    # ---- about
    at, ab = _tile(win)
    at.pack(fill="x", padx=18, pady=(0, 12))
    ver = updater.installed_version() or "dev"
    tk.Label(ab, bg=CARD, bd=0, image=logo_image(48) or "").pack(side="left", padx=(0, 12))
    RoundButton(ab, text="Yeniləməni yoxla", icon="refresh", kind="secondary", size=9,
                command=lambda: (up_lbl.config(text="Yoxlanır…", fg=MUTED), check_update(up_lbl))).pack(side="right", padx=(10, 0))
    tx = tk.Frame(ab, bg=CARD)
    tx.pack(side="left", fill="x", expand=True)
    nm = tk.Frame(tx, bg=CARD)
    nm.pack(anchor="w", pady=(0, 3))
    wordmark(nm, round(root.winfo_fpixels("11p"))).pack(side="left")
    tk.Label(nm, text=f"versiya {ver}", bg=CARD, fg=INK, font=(F, 10, "bold")).pack(side="left", padx=(10, 0))
    SelLabel(tx, text=str(history.history_file()), bg=CARD, fg=ABB_LIGHT, font=(F, 9, "bold"), anchor="w", wraplength=900).pack(fill="x")
    up_lbl = tk.Label(tx, text="", bg=CARD, fg=MUTED, font=(F, 9, "bold"), anchor="w")
    up_lbl.pack(fill="x")


def build_logs_tab(win):
    """Settings → Logs: the app's log is not shown in the app, it is downloaded as a file."""
    tk.Frame(win, bg=BG, height=14).pack()
    # ---- logs: not shown in the app, downloaded as a file when IT / the team lead needs them
    lt, lb_ = _tile(win)
    lt.pack(fill="x", padx=18, pady=(0, 16))
    n_all, n_err, n_warn = applog.stats()
    tk.Label(lb_, text="Proqramın jurnalı: yoxlamalar, cavab verməyən xidmətlər və xətalar", bg=CARD, fg=INK,
             font=(F, 10, "bold"), anchor="w").pack(fill="x")
    tk.Label(lb_, text=f"{n_all} qeyd · {n_err} xəta · {n_warn} xidmət xəbərdarlığı  ·  yalnız bu kompüterdə saxlanır, "
                       f"kart nömrələri maskalanır", bg=CARD, fg=ABB_LIGHT, font=(F, 9, "bold"), anchor="w").pack(fill="x", pady=(2, 8))
    lrow = tk.Frame(lb_, bg=CARD)
    lrow.pack(fill="x")

    only_err = {"v": False}

    def log_export(fmt):
        def job():
            try:
                path, n = applog.export(fmt, errors_only=only_err["v"])
            except Exception as e:
                applog.error("Log faylı yaradılmadı", True)
                root.after(0, toast, f"Fayl yaradılmadı: {str(e)[:60]}", "err")
                return
            applog.info("settings", f"loglar yükləndi: {path.name}")

            def done():
                toast(f"Hazırdır: {path.name}" + (f" · {n} qeyd" if n is not None else ""))
                try:
                    os.startfile(path)
                except Exception:
                    pass
            root.after(0, done)
        toast("Log faylı hazırlanır…", "info", 1500)
        threading.Thread(target=job, daemon=True).start()     # PDF needs Edge: a few seconds, the window stays free

    tk.Label(lrow, text="Yüklə:", bg=CARD, fg=TEXT2, font=(F, 9, "bold")).pack(side="left", padx=(0, 8))
    for fmt, text, icon, kind in (("xlsx", "Excel", "excel", "primary"), ("csv", "CSV", "doc", "secondary"),
                                  ("pdf", "PDF", "doc", "secondary"), ("json", "JSON", "doc", "secondary"),
                                  ("txt", "TXT", "doc", "secondary")):
        RoundButton(lrow, text=text, icon=icon, kind=kind, size=9, padx=10,
                    command=lambda f=fmt: log_export(f)).pack(side="left", padx=(0, 6))
    Switch(lrow, False, lambda v: only_err.update(v=v)).pack(side="right")
    tk.Label(lrow, text="Yalnız xətalar", bg=CARD, fg=TEXT2, font=(F, 9, "bold")).pack(side="right", padx=8)
    tk.Label(lb_, text="Fayl Downloads\\Merchant Reports qovluğuna yazılır və açılır.", bg=CARD, fg=MUTED,
             font=(FM, 9), anchor="w").pack(fill="x", pady=(8, 0))



def build_settings(win, sub=None):
    bar = tk.Frame(win, bg=BG)
    bar.pack(fill="x", padx=18, pady=(0, 10))
    holder = tk.Frame(win, bg=BG)
    holder.pack(fill="both", expand=True)
    items = (("general", "General", "settings"), ("cf", "Cloudflare", "cloud"), ("api", "API keys", "key"),
             ("logs", "Logs", "doc"))
    btns = {}

    def pick(k):
        for kk, (lb, ln) in btns.items():
            on = kk == k
            lb.config(fg=INK if on else TEXT2)
            ln.config(bg=ABB if on else BG)
        for w in holder.winfo_children():
            w.destroy()
        cover = page_cover(holder)
        sf = ScrollFrame(holder)
        sf.pack(fill="both", expand=True)
        {"general": build_general, "cf": build_cf, "api": build_api, "logs": build_logs_tab}[k](sf.inner)
        if cover is not None:
            cover.tk.call("raise", cover._w)
        page_reveal(cover)

    for k, text, ic in items:
        col = tk.Frame(bar, bg=BG, cursor="hand2")
        col.pack(side="left", padx=(0, 18))
        lb = tk.Label(col, text=f"{ICONS.get(ic, '')}", font=(ICON_FONT, 9), bg=BG, fg=TEXT2, cursor="hand2")
        lb.pack(side="left", padx=(0, 6))
        tx = tk.Label(col, text=text, font=(F, 11, "bold"), bg=BG, fg=TEXT2, cursor="hand2")
        tx.pack(side="left")
        ln = tk.Frame(col, bg=BG, height=2)
        ln.place(relx=0, rely=1.0, relwidth=1, anchor="sw")
        col.configure(pady=6)
        btns[k] = (tx, ln)
        for w in (col, lb, tx):
            w.bind("<Button-1>", lambda e, k=k: pick(k))
    tk.Frame(win, bg=LINE, height=1).place(in_=bar, relx=0, rely=1.0, relwidth=1, y=1)
    _settings_goto[0] = pick
    pick(sub if sub in ("general", "cf", "api", "logs") else "general")


# ---------------------------------------------------------------- suspicious merchants: automatic re-check in 7 days

AUTO_WATCH_HOURS = 168
BULK_LOCK = threading.Lock()


def auto_watch(c, raw):
    """A ⚠️ result is put on the watch list by itself and checked again after 7 days."""
    if not c.verdict.startswith("⚠"):
        return False
    with BULK_LOCK:
        if watch.is_watched(c.domain):
            return False
        watch.add(c, raw, every_h=AUTO_WATCH_HOURS, auto=True)
    return True


def team_links_text(c):
    """One line about other merchants in the team history with the same IP / tracking code / e-mail / company."""
    try:
        rows = tools.team_links(c)
    except Exception:
        return "", False
    if not rows:
        return "", False
    bad = any(r["verdict"].startswith("❌") for r in rows)
    parts = [f"{r['domain']} ({', '.join(r['why'])}; {(r['verdict'] or '?').split(' ', 1)[-1].split(' (')[0]})"
             for r in rows[:4]]
    more = f" və daha {len(rows) - 4}" if len(rows) > 4 else ""
    return "🔗  Komanda tarixçəsində bağlı saytlar: " + "  ·  ".join(parts) + more, bad


# ---------------------------------------------------------------- 2: reply text for Mastercard / Visa

def dialog(title, w=720, h=560):
    win = tk.Toplevel(root)
    win.title(title)
    win.configure(bg=BG)
    win.transient(root)
    x = root.winfo_rootx() + max(0, (root.winfo_width() - w) // 2)
    y = root.winfo_rooty() + max(0, (root.winfo_height() - h) // 3)
    win.geometry(f"{w}x{h}+{x}+{y}")
    win.bind("<Escape>", lambda e: win.destroy())
    tk.Label(win, text=title, bg=BG, fg=INK, font=(FD, 15, "bold")).pack(anchor="w", padx=20, pady=(16, 8))
    return win


def segmented(parent, options, value, on_change):
    """Row of buttons, one selected (like a tab switch)."""
    f = tk.Frame(parent, bg=parent_bg(parent))
    btns = {}

    def pick(k):
        value[0] = k
        for kk, b in btns.items():
            b.config(kind="primary" if kk == k else "secondary")
        on_change(k)
    for k, text in options:
        b = RoundButton(f, text=text, kind="primary" if k == value[0] else "secondary", size=9, padx=12,
                        command=lambda k=k: pick(k))
        b.pack(side="left", padx=(0, 6))
        btns[k] = b
    return f


def open_scheme_reply():
    c = state.get("check")
    if c is None:
        return
    win = dialog("Scheme-ə cavab mətni", 760, 640)
    top = tk.Frame(win, bg=BG)
    top.pack(fill="x", padx=20)
    row2 = tk.Frame(win, bg=BG)
    row2.pack(fill="x", padx=20, pady=(8, 0))
    scheme = [UI.get("scheme", "Mastercard")]
    ref_box, ref = field(row2, icon="key")
    ana_box, ana = field(row2, icon="info")
    ana.insert(0, UI.get("analyst", ""))
    txt = tk.Text(win, undo=True, maxundo=200, bg=CARD2, fg=INK, insertbackground=INK, relief="flat", font=(FM, 10), wrap="word",
                  highlightthickness=1, highlightbackground=LINE2, highlightcolor=ABB, padx=12, pady=10)

    def regen(*_):
        r, pans = tools.mask_pans(ref.get())
        if pans:                                          # never keep a card number in the reply
            ref.delete(0, "end")
            ref.insert(0, r.strip())
        UI.update(scheme=scheme[0], analyst=ana.get().strip())
        txt.delete("1.0", "end")
        txt.insert("1.0", tools.scheme_reply(c, scheme[0], ref.get().strip(), ana.get().strip()))
    segmented(top, (("Mastercard", "Mastercard"), ("Visa", "Visa")), scheme, regen).pack(side="left")
    tk.Label(row2, text="Case / ref:", bg=BG, fg=TEXT2, font=(F, 9, "bold")).pack(side="left", padx=(0, 6))
    ref_box.pack(side="left", fill="x", expand=True)
    tk.Label(row2, text="Analitik:", bg=BG, fg=TEXT2, font=(F, 9, "bold")).pack(side="left", padx=(12, 6))
    ana_box.pack(side="left", fill="x", expand=True)
    for w_ in (ref, ana):
        w_.bind("<KeyRelease>", regen)
    bar = tk.Frame(win, bg=BG)
    bar.pack(side="bottom", fill="x", padx=20, pady=(0, 16))
    txt.pack(fill="both", expand=True, padx=20, pady=12)
    tk.Label(bar, text="Mətni dəyişə bilərsiniz. Kart nömrəsi yazmayın.", bg=BG, fg=MUTED, font=(FM, 9)).pack(side="left")
    RoundButton(bar, text="Bağla", kind="secondary", size=10, command=win.destroy).pack(side="right")
    RoundButton(bar, text="Kopyala", icon="copy", kind="primary", size=10,
                command=lambda: (copy_text(txt.get("1.0", "end").strip()), save_ui())).pack(side="right", padx=(0, 8))
    regen()


# ---------------------------------------------------------------- 3: shift report

def open_shift_report():
    win = dialog("Növbə hesabatı", 640, 330)
    period = ["12h"]
    info = tk.Label(win, text="", bg=BG, fg=TEXT2, font=(F, 11, "bold"), justify="left", anchor="w")

    def upd(*_):
        start_, end_, recs = tools.period_records(period[0])
        n = {k: sum(1 for r in recs if (r.get("verdict") or "").startswith(k)) for k in ("❌", "⚠", "✅")}
        info.config(text=f"{start_:%d.%m %H:%M} — {end_:%d.%m %H:%M}\n{len(recs)} yoxlama  ·  ❌ phishing {n['❌']}"
                         f"  ·  ⚠ şübhəli {n['⚠']}  ·  ✅ real {n['✅']}")
    segmented(win, tools.PERIODS, period, upd).pack(anchor="w", padx=20)
    info.pack(fill="x", padx=20, pady=16)
    msg = tk.Label(win, text="", bg=BG, fg=MUTED, font=(FM, 9))
    bar = tk.Frame(win, bg=BG)
    bar.pack(fill="x", padx=20)

    def pdf():
        msg.config(text="PDF hazırlanır…", fg=MUTED)

        def job():
            try:
                page, _ = tools.shift_html(period[0])
                folder = pdf_report.reports_dir()
                path = pdf_report.render_pdf(page, folder / f"MerchantCheck_novbe_{dt.datetime.now():%Y%m%d_%H%M%S}")
                root.after(0, lambda: (msg.config(text=""), toast("Növbə hesabatı (PDF) hazırdır"), os.startfile(path)))
            except Exception as e:
                root.after(0, lambda err=str(e): msg.config(text=f"Alınmadı: {err[:80]}", fg=RED))
        threading.Thread(target=job, daemon=True).start()

    def csv_():
        try:
            path = history.export_csv(tools.period_records(period[0])[2])
            msg.config(text="")
            toast("Növbə hesabatı (Excel) hazırdır")
            os.startfile(path)
        except Exception as e:
            msg.config(text=f"Alınmadı: {str(e)[:80]}", fg=RED)
    RoundButton(bar, text="PDF hesabat", icon="pdf", kind="primary", size=10, command=pdf).pack(side="left")
    RoundButton(bar, text="Excel (CSV)", icon="excel", kind="secondary", size=10, command=csv_).pack(side="left", padx=8)
    msg.pack(fill="x", padx=20, pady=12)
    upd()


# ---------------------------------------------------------------- 1 + 19: bulk check

BULK = {"text": "", "items": [], "rows": [], "running": False, "cancel": None, "deep": True, "tree": None,
        "info": None, "found": None}


def bulk_values(i, r):
    c = r.get("c")
    if c is None:
        return (i + 1, r["item"], {"wait": "Gözləyir", "run": "Yoxlanır…"}.get(r["status"], r["status"]), "", "", "", "")
    key = (c.verdict.split() or ["?"])[0]
    label = THEME.get(key, (0, 0, c.verdict, ""))[2]
    name = c.domain if c.domain.lower() == r["item"].lower() else f"{r['item']}  →  {c.domain}"
    comp = ", ".join((c.data.get("companies") or [])[:1])
    pay = c.data.get("payment") or {}
    psp = ", ".join(n.replace(" (JS kodunda)", "") for n, _, _ in pay.get("psps", []))[:40]
    links = r.get("links") or []
    lk = (f"{len(links)}" + (" (phishing!)" if any(x["verdict"].startswith("❌") for x in links) else "")) if links else ""
    return (i + 1, name, f"{key} {label}" + (" · tarixçəyə yazılmadı" if r.get("save_err") else ""),
            c.total, comp, psp, lk)


def bulk_row(i):
    tree = BULK["tree"]
    if not tree or not tree.winfo_exists() or i >= len(BULK["rows"]):
        return
    r = BULK["rows"][i]
    c = r.get("c")
    tag = (c.verdict.split() or [""])[0] if c else ("run" if r["status"] == "run" else "")
    if tree.exists(str(i)):
        tree.item(str(i), values=bulk_values(i, r), tags=(tag,))
    else:
        tree.insert("", "end", iid=str(i), values=bulk_values(i, r), tags=(tag,))


def bulk_info():
    rows = BULK["rows"]
    done = sum(1 for r in rows if r["status"] not in ("wait", "run"))
    n = {k: sum(1 for r in rows if r.get("c") and r["c"].verdict.startswith(k)) for k in ("❌", "⚠", "✅", "❔")}
    txt = (f"{done} / {len(rows)} yoxlanıb  ·  ❌ {n['❌']}  ·  ⚠ {n['⚠']}  ·  ✅ {n['✅']}"
           + (f"  ·  ❔ {n['❔']} yoxlanmadı" if n["❔"] else "") if rows else
           "Nəticələr burada görünəcək. Tam nəticəni açmaq üçün iki dəfə klikləyin")
    if BULK["info"] and BULK["info"].winfo_exists():
        BULK["info"].config(text=txt + ("   ·   yoxlanır…" if BULK["running"] else ""))
    NAV["bulk"].set_badge(len(rows) - done if BULK["running"] else 0)
    return n


def bulk_parse(*_):
    box = BULK.get("text_w")
    if not box or not box.winfo_exists():
        return
    text = box.get("1.0", "end")
    st = {}
    items, pans = tools.items_from_text(text, st)
    if pans:                                              # card numbers are removed from the box at once
        clean, _ = tools.mask_pans(text)
        box.delete("1.0", "end")
        box.insert("1.0", clean.rstrip("\n"))
        text = clean
    BULK.update(text=text, items=items)
    lbl = BULK["found"]
    if lbl and lbl.winfo_exists():
        s = f"{len(items)} merchant tapıldı" if items else "Merchant tapılmadı"
        if items:
            s += ": " + ", ".join(items[:5]) + (" …" if len(items) > 5 else "")
        if pans:
            s += f"   ·   ⚠ {pans} kart nömrəsi silindi"
        if st.get("skipped"):
            s += f"   ·   {st['skipped']} sətirdə merchant tapılmadı"
        lbl.config(text=s, fg=AMBER if pans or st.get("skipped") else (ABB_LIGHT if items else MUTED))


def bulk_run():
    if BULK["running"]:
        return
    bulk_parse()
    items = list(BULK["items"])                    # every merchant, not only the first 100
    if not items:
        return
    ev = threading.Event()
    rows = [{"item": it, "status": "wait"} for it in items]
    BULK.update(rows=rows, running=True, cancel=ev)
    if BULK["tree"] and BULK["tree"].winfo_exists():
        BULK["tree"].delete(*BULK["tree"].get_children())
    for i in range(len(rows)):
        bulk_row(i)
    bulk_info()
    deep = BULK["deep"]

    def one(i):
        r = rows[i]
        if ev.is_set():
            r["status"] = "Dayandırıldı"
            root.after(0, bulk_row, i)
            return
        r["status"] = "run"
        root.after(0, bulk_row, i)
        try:
            c = analyze(r["item"], deep=deep, cancel=ev)
            if c is None:
                r["status"] = "Dayandırıldı" if ev.is_set() else "Sayt tapılmadı"
            else:
                r["c"], r["status"] = c, "done"          # the verdict is kept even if saving fails below
                try:
                    with BULK_LOCK:
                        r["rec"] = history.add(c, "[toplu] " + r["item"])
                except Exception as e:
                    r["status"], r["save_err"] = "done", True
                    applog.error(f"Toplu: tarixçəyə yazılmadı: {r['item'][:80]} ({e})", kind="bulk")
                try:
                    r["links"] = tools.team_links(c)
                    auto_watch(c, r["item"])
                except Exception:
                    applog.error(f"Toplu: bağlı saytlar / nəzarət alınmadı: {r['item'][:80]}", True, kind="bulk")
        except Exception as e:
            r["status"] = "Xəta: " + str(e)[:40]
            applog.error(f"Toplu yoxlama alınmadı: {r['item'][:80]}", True, kind="bulk")
        root.after(0, bulk_row, i)
        root.after(0, bulk_info)

    def job():
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(one, range(len(rows))))
        BULK["running"] = False

        def fin():
            n = bulk_info()
            applog.info("bulk", f"{len(rows)} merchant · ❌ {n['❌']} · ⚠ {n['⚠']} · ✅ {n['✅']}")
            toast(f"Toplu yoxlama bitdi · ❌ {n['❌']}  ⚠ {n['⚠']}  ✅ {n['✅']}"
                  + (f"  ❔ {n['❔']}" if n["❔"] else ""), "ok", 4500)
            refresh_side()
            update_watch_count()
            notify("Merchant Check: toplu yoxlama bitdi",
                   f"{len(rows)} merchant · ❌ {n['❌']} · ⚠ {n['⚠']} · ✅ {n['✅']}")
        root.after(0, fin)
    threading.Thread(target=job, daemon=True).start()


def bulk_stop():
    if BULK["cancel"] is not None:
        BULK["cancel"].set()


def bulk_open(e=None):
    tree = BULK["tree"]
    sel = tree.selection() if tree else ()
    if not sel:
        return
    r = BULK["rows"][int(sel[0])]
    if r.get("c") is None:
        return
    show_page("check")
    state.update(raw=r["item"], prev=[], t0=None, busy=False, scan=state["scan"] + 1)
    show(r["c"], None, record=False)
    tab_add(r["c"], r["item"])


def bulk_export():
    recs = [r["rec"] for r in BULK["rows"] if r.get("rec")]
    if not recs:
        return
    try:
        path = history.export_csv(recs)
        os.startfile(path)
    except Exception as e:
        if BULK["info"]:
            BULK["info"].config(text=f"Excel alınmadı: {str(e)[:70]}")


def bulk_load_file(paths=None):
    """From the "Fayldan yüklə" button, or files dropped onto the window (several files are joined)."""
    if not paths:
        from tkinter import filedialog
        path = filedialog.askopenfilename(parent=root, title="Merchant siyahısı",
                                          filetypes=[("Excel / CSV / TXT", "*.xlsx *.xlsm *.csv *.txt"),
                                                     ("Bütün fayllar", "*.*")])
        if not path:
            return
        paths = [path]
    texts = []
    for path in paths:
        try:
            texts.append(tools.read_file(path))
        except Exception as e:
            BULK["found"].config(text=f"Fayl oxunmadı ({Path(path).name}): {str(e)[:90]}", fg=RED)
            return
    box = BULK["text_w"]
    box.delete("1.0", "end")
    box.insert("1.0", "\n".join(texts)[:300000])
    bulk_parse()
    applog.info("bulk", "fayl yükləndi: " + ", ".join(Path(x).name for x in paths))


DROP_EXT = (".xlsx", ".xlsm", ".csv", ".txt", ".eml", ".log", ".tsv")


def on_files_dropped(files):
    """Files dragged from Explorer / the desktop onto the window: their merchants go to Bulk check."""
    ok = [f for f in files if Path(f).suffix.lower() in DROP_EXT and Path(f).is_file()]
    bad = [Path(f).name for f in files if f not in ok]
    if bad:
        toast(f"Bu fayl növü oxunmur: {', '.join(bad)[:60]} — Excel (.xlsx), CSV və ya TXT atın", "warn", 4500)
    if not ok:
        return
    root.deiconify()
    show_page("bulk")
    bulk_load_file(ok)
    n = len(BULK.get("items") or [])
    toast(f"{len(ok)} fayl yükləndi · {n} merchant tapıldı · \"Hamısını yoxla\" basın", "ok" if n else "warn", 4500)


DROP = {"cb": None, "old": None, "queue": []}


def poll_drop():
    while DROP["queue"]:
        try:
            on_files_dropped(DROP["queue"].pop(0))
        except Exception:
            applog.error("Atılan fayl açılmadı", True)
    root.after(250, poll_drop)


def enable_file_drop():
    """Windows' own drag-and-drop of files (WM_DROPFILES) on the main window; no extra package needed."""
    if sys.platform != "win32" or DROP["cb"] is not None:
        return
    try:
        from ctypes import wintypes
        user32, shell32 = ctypes.windll.user32, ctypes.windll.shell32
        hwnd = int(root.wm_frame(), 16)
        LRESULT = ctypes.c_ssize_t
        WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
        user32.CallWindowProcW.restype = LRESULT
        user32.CallWindowProcW.argtypes = [ctypes.c_void_p, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user32.SetWindowLongPtrW.restype = ctypes.c_void_p
        user32.SetWindowLongPtrW.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_void_p]
        shell32.DragQueryFileW.restype = wintypes.UINT
        shell32.DragQueryFileW.argtypes = [ctypes.c_void_p, wintypes.UINT, ctypes.c_wchar_p, wintypes.UINT]
        shell32.DragFinish.argtypes = [ctypes.c_void_p]
        shell32.DragAcceptFiles.argtypes = [wintypes.HWND, wintypes.BOOL]

        def proc(h, msg, wp, lp):
            if msg == 0x0233:                                  # WM_DROPFILES
                try:
                    n = shell32.DragQueryFileW(wp, 0xFFFFFFFF, None, 0)
                    files = []
                    for i in range(n):
                        ln = shell32.DragQueryFileW(wp, i, None, 0)
                        buf = ctypes.create_unicode_buffer(ln + 1)
                        shell32.DragQueryFileW(wp, i, buf, ln + 1)
                        files.append(buf.value)
                    shell32.DragFinish(wp)
                    DROP["queue"].append(files)                # no Tk calls here: Tk is locked while Windows
                except Exception:                              # runs this, poll_drop() picks the files up
                    applog.error("Fayl atma xətası", True)
                return 0
            return user32.CallWindowProcW(DROP["old"], h, msg, wp, lp)

        DROP["cb"] = WNDPROC(proc)                             # kept: Windows calls it for the window's lifetime
        DROP["old"] = user32.SetWindowLongPtrW(hwnd, -4, ctypes.cast(DROP["cb"], ctypes.c_void_p))
        shell32.DragAcceptFiles(hwnd, True)
        poll_drop()
    except Exception:
        applog.error("Fayl atma (drag & drop) qoşulmadı", True)


def build_bulk(win):
    top = Card(win, radius=16)
    top.pack(fill="x", padx=12, pady=(4, 10))
    wrap_label(tk.Label(top.body, text="Domenləri, kart descriptor-larını, Excel siyahısını və ya bütöv email / ticket mətnini "
                                       "yapışdırın: merchant-lar avtomatik tapılır", bg=CARD, fg=ABB_LIGHT,
                        font=(F, 9, "bold"))).pack(fill="x", padx=12, pady=(10, 6))
    box = tk.Text(top.body, height=6, bg=CARD2, fg=INK, insertbackground=INK, relief="flat", font=(FM, 10), wrap="word",
                  highlightthickness=1, highlightbackground=LINE2, highlightcolor=ABB, padx=10, pady=8, undo=True)
    box.pack(fill="x", padx=12)
    if BULK["text"].strip():
        box.insert("1.0", BULK["text"].rstrip("\n"))
    BULK["text_w"] = box
    job_ = {"id": None}

    def later(e=None):
        if job_["id"]:
            root.after_cancel(job_["id"])
        job_["id"] = root.after(400, bulk_parse)
    box.bind("<KeyRelease>", later)
    box.bind("<<Paste>>", lambda e: root.after(50, bulk_parse))
    bar = tk.Frame(top.body, bg=CARD)
    bar.pack(fill="x", padx=12, pady=(10, 4))
    RoundButton(bar, text="Hamısını yoxla", icon="play", kind="primary", size=10, command=bulk_run).pack(side="left")
    RoundButton(bar, text="Dayandır", icon="close", kind="secondary", size=10, command=bulk_stop).pack(side="left", padx=8)
    RoundButton(bar, text="Fayldan yüklə", icon="excel", kind="secondary", size=10,
                command=bulk_load_file).pack(side="left")
    sw = Switch(bar, BULK["deep"], lambda v: BULK.update(deep=v))
    sw.pack(side="right")
    tk.Label(bar, text="Dərin yoxlama (API, tətbiqlər)", bg=CARD, fg=TEXT2, font=(F, 9, "bold")).pack(side="right", padx=8)
    hint_label(bar, ("və ya faylı pəncərəyə sürükləyib atın",), side="left", padx=8, bg=CARD, fg=MUTED, font=(FM, 9))
    BULK["found"] = tk.Label(top.body, text="", bg=CARD, fg=MUTED, font=(F, 9, "bold"), anchor="w", justify="left",
                             wraplength=900)
    BULK["found"].pack(fill="x", padx=12, pady=(2, 10))
    foot_ = tk.Frame(win, bg=BG)
    foot_.pack(side="bottom", fill="x", padx=12, pady=(4, 6))
    BULK["info"] = tk.Label(foot_, text="", bg=BG, fg=TEXT2, font=(F, 9, "bold"), anchor="w")
    BULK["info"].pack(side="left")
    RoundButton(foot_, text="Excel-ə çıxar", icon="excel", kind="secondary", size=9, command=bulk_export).pack(side="right")
    cols = ("#", "Merchant", "Nəticə", "Bal", "Şirkət", "PSP", "Bağlı")
    tree = ttk.Treeview(win, columns=cols, show="headings", height=12)
    for col, w in zip(cols, (40, 270, 150, 78, 170, 150, 90)):
        tree.heading(col, text=col)
        tree.column(col, width=w, anchor="w", stretch=col in ("Merchant", "Şirkət"))
    for key, (color, tint, _, _) in THEME.items():
        tree.tag_configure(key, foreground=color)
    tree.tag_configure("run", foreground=ABB_LIGHT)
    sortable(tree)
    fit_columns(tree)
    sb = SlimScrollbar(win, command=tree.yview)
    tree.configure(yscrollcommand=sb.set)
    sb.pack(side="right", fill="y", padx=(0, 12))
    tree.pack(fill="both", expand=True, padx=(12, 0))
    tree.bind("<Double-1>", bulk_open)
    tree.bind("<Return>", bulk_open)
    BULK["tree"] = tree
    for i in range(len(BULK["rows"])):
        bulk_row(i)
    bulk_info()
    if BULK["text"].strip():
        bulk_parse()
    box.focus_set()


# ---------------------------------------------------------------- 9: system tray

TRAY = {"icon": None}


def show_window():
    if root.state() in ("withdrawn", "iconic") and not state["busy"]:
        # closed with ✕ (tray) or minimized, then opened again from the icon: start on a clean Check page
        try:
            show_page("check")
            new_search()
            TABS["active"] = None
            draw_tabs()
        except Exception:
            applog.error("pəncərəni təmiz açmaq alınmadı", True)
    root.deiconify()
    if root.state() == "iconic":
        root.state("normal")
    root.lift()
    root.attributes("-topmost", True)
    root.after(200, lambda: root.attributes("-topmost", False))
    root.focus_force()


def quit_app():
    applog.info("start", "proqram bağlandı")
    try:
        if TRAY["icon"]:
            TRAY["icon"].stop()
    except Exception:
        pass
    root.destroy()


def on_close():
    t = TRAY["icon"]
    if UI.get("tray", True) and t is not None and getattr(t, "ok", False):
        root.withdraw()
        if not UI.get("tray_hint"):
            UI["tray_hint"] = True
            save_ui()
            notify("Merchant Check arxa planda işləyir",
                   "Saatın yanındakı MC ikonuna klikləyin. Tam bağlamaq: sağ klik → Çıx")
    else:
        quit_app()


def poll_tray():
    t = TRAY["icon"]
    while t is not None and not t.events.empty():
        ev = t.events.get()
        if ev == "open":
            show_window()
        elif ev == "watch":
            recheck_due(force=True)
            notify("Merchant Check", "Nəzarət siyahısı yoxlanır…")
        elif ev == "quit":
            quit_app()
            return
    root.after(300, poll_tray)


def start_tray():
    if os.environ.get("MC_MULTI"):
        return
    try:
        TRAY["icon"] = tools.Tray(Path(__file__).resolve().parent / "merchant_check.ico", "Merchant Check — ABB Anti-Fraud",
                                  (("open", "Merchant Check-i aç"), ("watch", "Nəzarət siyahısını indi yoxla"),
                                   ("sep", "-"), ("quit", "Çıx")))
    except Exception:
        TRAY["icon"] = None
    root.protocol("WM_DELETE_WINDOW", on_close)
    poll_tray()


# ---------------------------------------------------------------- rules page

def pick_button(parent, options, value, on_change=None):
    """A drop-down in the app's own style. options: {key: text}; value is a one-item list with the chosen key."""
    def pick(k):
        value[0] = k
        b.config(text=options[k])
        if on_change:
            on_change()

    def drop():
        m = PopupMenu(root)
        for k, text in options.items():
            m.add_command(label=text, command=lambda k=k: pick(k), icon="check" if k == value[0] else "blank")
        m.tk_popup(b.winfo_rootx(), b.winfo_rooty() + b.winfo_height() + 2)
    b = RoundButton(parent, text=options[value[0]], icon="menu", kind="secondary", size=9, padx=10, command=drop)
    return b


def open_rule(rule=None, done=None):
    """Create or change one rule. A ready-made rule opens as a copy."""
    rule = json.loads(json.dumps(rule)) if rule else {}
    win = dialog("Qaydanı dəyiş" if rule.get("id") else "Yeni qayda", 820, 600)
    msg = tk.Label(win, text="", bg=BG, fg=TEXT2, font=(FM, 10), anchor="w", justify="left", wraplength=770)
    bar = tk.Frame(win, bg=BG)
    bar.pack(side="bottom", fill="x", padx=20, pady=(0, 16))
    msg.pack(side="bottom", fill="x", padx=20, pady=(4, 10))

    def head(text):
        tk.Label(win, text=text, bg=BG, fg=TEXT2, font=(F, 9, "bold")).pack(anchor="w", padx=20, pady=(8, 4))
    head("Qaydanın adı")
    nbox, name = field(win)
    nbox.pack(fill="x", padx=20)
    name.insert(0, rule.get("name", ""))
    head("Şərtlər (hamısı ödənməlidir; bir neçə dəyəri vergüllə ayırın, biri kifayətdir)")
    area = tk.Frame(win, bg=BG)
    area.pack(fill="x", padx=20)
    conds = []

    def add_cond(c=None):
        if len(conds) >= 5:
            return
        c = c or {"field": "domain", "op": "contains", "value": ""}
        fr = tk.Frame(area, bg=BG)
        fr.pack(fill="x", pady=3)
        it = {"field": [c["field"]], "op": [c["op"]], "frame": fr}
        holder = tk.Frame(fr, bg=BG)

        def show_op():
            for w in holder.winfo_children():
                w.destroy()
            ops = rules.OPS[rules.FIELDS[it["field"][0]][1]]
            if it["op"][0] not in ops:
                it["op"][0] = next(iter(ops))
            pick_button(holder, ops, it["op"]).pack(side="left")
            if rules.FIELDS[it["field"][0]][1] == "bool":
                vbox.pack_forget()
            else:
                vbox.pack(side="left", fill="x", expand=True, padx=(6, 0))
        pick_button(fr, {k: v[0] for k, v in rules.FIELDS.items()}, it["field"], show_op).pack(side="left", padx=(0, 6))
        holder.pack(side="left")

        def drop():
            conds.remove(it)
            fr.destroy()
        RoundButton(fr, text="", icon="remove", kind="secondary", size=9, padx=8, command=drop).pack(side="right", padx=(6, 0))
        vbox, it["value"] = field(fr)
        it["value"].insert(0, c.get("value", ""))
        show_op()
        conds.append(it)
    for c in rule.get("conditions") or [None]:
        add_cond(c)
    RoundButton(win, text="Şərt əlavə et", icon="add", kind="secondary", size=9, command=add_cond).pack(anchor="w", padx=20, pady=(6, 0))
    head("Nəticə")
    act = [rule.get("action", "points")]
    arow = tk.Frame(win, bg=BG)
    arow.pack(fill="x", padx=20)
    pbox, pts = field(arow)
    pbox.config(width=70)
    pts.insert(0, str(rule.get("points") or 10))
    note = tk.Label(win, text="", bg=BG, fg=MUTED, font=(FM, 9), anchor="w", justify="left", wraplength=770)
    note.pack(fill="x", padx=20, pady=(6, 0))
    NOTES = {"points": "1–25 bal. Bütün qaydalar birlikdə ən çoxu 30 bal verir və təkbaşına PHISHING yaratmır.",
             "suspicious": "Sayt ən azı ⚠️ ŞÜBHƏLİ olur, əl ilə yoxlama üçün.",
             "trusted": "Yalnız dəqiq domen üçün. Zəif siqnallar sayılmır; qara siyahı və kart + OTP forması yenə sayılır.",
             "phishing": "Yalnız dəqiq domen üçün. Bu domen həmişə ❌ PHISHING olur."}

    def on_act():
        note.config(text=NOTES[act[0]])
        if act[0] == "points":
            pbox.pack(side="left", padx=(8, 0))
        else:
            pbox.pack_forget()
    pick_button(arow, rules.ACTIONS, act, on_act).pack(side="left")
    on_act()

    def collect():
        return {"id": rule.get("id"), "on": rule.get("on", True), "name": name.get(), "action": act[0],
                "points": re.sub(r"\D", "", pts.get())[:4],
                "conditions": [{"field": i["field"][0], "op": i["op"][0], "value": i["value"].get()} for i in conds]}

    def try_it():
        try:
            r = rules.clean(collect())
        except rules.RuleError as e:
            msg.config(text=str(e), fg=RED)
            return
        msg.config(text="Saxlanmış nəticələrdə yoxlanır…", fg=TEXT2)
        box = []

        def job():
            try:
                box.append(rules.try_on_history(r))
            except Exception as e:
                box.append(e)

        def poll():
            if not win.winfo_exists():
                return
            if not box:
                win.after(120, poll)
                return
            if isinstance(box[0], Exception):
                msg.config(text=f"Yoxlanmadı: {box[0]}", fg=RED)
                return
            n, hits, skipped = box[0]
            clean_ = sum(1 for _, v in hits if str(v).startswith("✅"))
            if not n:
                msg.config(text="Hələ saxlanmış nəticə yoxdur, qayda yeni yoxlamalarda işləyəcək.", fg=TEXT2)
                return
            text = f"{n} saxlanmış saytdan {len(hits)} saytda işləyərdi."
            if clean_ and r["action"] in ("points", "suspicious", "phishing"):
                text += f" Onlardan {clean_} sayt indi REAL-dır: səhv həyəcan ola bilər."
            if hits:
                text += "\n" + ", ".join(d for d, _ in hits[:8]) + (" …" if len(hits) > 8 else "")
            if skipped:
                text += "\nSəhifə mətni saxlanmır: «Səhifədəki mətn» şərti yalnız yeni yoxlamalarda işləyir."
            msg.config(text=text, fg=AMBER if clean_ and r["action"] != "trusted" else INK)
        threading.Thread(target=job, daemon=True).start()
        poll()

    def save_it():
        try:
            r = rules.save(collect())
        except rules.RuleError as e:
            msg.config(text=str(e), fg=RED)
            return
        applog.info("rules", f"Qayda saxlandı: {r['name']}")
        win.destroy()
        toast("Qayda saxlandı")
        if done:
            done()
    RoundButton(bar, text="Köhnə nəticələrdə sına", icon="play", kind="secondary", size=10, command=try_it).pack(side="left")
    RoundButton(bar, text="Bağla", kind="secondary", size=10, command=win.destroy).pack(side="right")
    RoundButton(bar, text="Yadda saxla", icon="save", kind="primary", size=10, command=save_it).pack(side="right", padx=(0, 8))
    name.focus_set()
    win._parts = {"name": name, "conds": conds, "act": act, "pts": pts, "msg": msg, "save": save_it, "try": try_it}
    return win


def build_rules(win):
    tk.Label(win, text="Qaydalar hər yeni yoxlamada işləyir. Hazır qaydalar yalnız yeni domenlərə aiddir.",
             bg=BG, fg=TEXT2, font=(FM, 10)).pack(anchor="w", padx=12, pady=10)
    cols = ("Vəziyyət", "Qayda", "Şərtlər", "Nəticə", "Əlavə edən")
    tree = ttk.Treeview(win, columns=cols, show="headings", height=12)
    for col, w in zip(cols, (105, 300, 370, 150, 125)):
        tree.heading(col, text=col, anchor="w")
        tree.column(col, width=w, anchor="w", stretch=col in ("Qayda", "Şərtlər"))
    tree.tag_configure("off", foreground=MUTED)
    fit_columns(tree)
    btns = tk.Frame(win, bg=BG)
    btns.pack(side="bottom", fill="x", padx=12, pady=8)
    detail = SelLabel(win, text="", bg=BG, fg=INK, font=(FM, 10), anchor="w", justify="left", wraplength=920)
    detail.pack(side="bottom", fill="x", padx=12, pady=(6, 0))
    tree.pack(fill="both", expand=True, padx=12)
    data = {"items": []}

    def fill():
        keep = tree.selection()
        tree.delete(*tree.get_children())
        try:
            data["items"] = rules.load()
        except rules.RuleError as e:
            data["items"] = []
            detail.config(text=str(e))
            return
        for r in data["items"]:
            tree.insert("", "end", iid=r["id"], tags=() if r["on"] else ("off",),
                        values=("Aktiv" if r["on"] else "Söndürülüb", r["name"], rules.describe(r),
                                rules.result_text(r), r.get("by", "")))
        if keep and tree.exists(keep[0]):
            tree.selection_set(keep[0])
        else:
            detail.config(text=f"{len(data['items'])} qayda · fayl: {rules.rules_file()}")

    def selected():
        sel = tree.selection()
        r = next((r for r in data["items"] if sel and r["id"] == sel[0]), None)
        if r is None:
            toast("Əvvəlcə siyahıdan qayda seçin", "warn")
        return r

    def on_select(_=None):
        sel = tree.selection()
        r = next((r for r in data["items"] if sel and r["id"] == sel[0]), None)
        if r:
            detail.config(text=rules.describe(r))

    def change(fn, *a):
        try:
            fn(*a)
        except rules.RuleError as e:
            messagebox.showerror("Qaydalar", str(e), parent=win)
        fill()

    def edit(_=None):
        r = selected()
        if r and r["builtin"]:                     # ready-made: the analyst changes a copy
            r = {k: v for k, v in r.items() if k not in ("id", "builtin", "by")}
        if r:
            open_rule(r, fill)

    def toggle():
        r = selected()
        if r:
            change(rules.set_on, r["id"], not r["on"])

    def remove():
        r = selected()
        if not r:
            return
        if r["builtin"]:
            toast("Hazır qayda silinmir, onu söndürə bilərsiniz", "warn")
        elif messagebox.askyesno("Qaydalar", f"«{r['name']}» silinsin? Geri qaytarmaq olmur.", parent=win):
            change(rules.delete, r["id"])
    for text, icon, cmd, kind in (("Yeni qayda", "add", lambda: open_rule(None, fill), "primary"),
                                  ("Dəyiş", "edit", edit, "secondary"),
                                  ("Yandır / söndür", "check", toggle, "secondary"),
                                  ("Sil", "delete", remove, "secondary")):
        RoundButton(btns, text=text, icon=icon, kind=kind, size=9, command=cmd).pack(side="left", padx=(0, 8))
    tree.bind("<<TreeviewSelect>>", on_select)
    tree.bind("<Double-1>", lambda e: tree.identify_row(e.y) and edit())
    win._refresh, win._tree = fill, tree
    fill()


PAGE_INFO = {
    "history": ("History", "Bütün yoxlamalar: axtarış, yenidən yoxlama və Excel", build_history),
    "bulk": ("Bulk check", "Siyahı, Excel faylı və ya email / ticket mətnindən bir neçə merchant-ı birdən yoxlayın",
             build_bulk),
    "watch": ("Watchlist", "Bu merchant-lar hər 24 saatda bir avtomatik yoxlanır", build_watchlist),
    "rules": ("Rules", "Öz qaydalarınız və hazır qaydalar: şərt və nəticə, kod lazım deyil", build_rules),
    "settings": ("Settings", "Tema, bildirişlər, API qoşulmaları və loglar", build_settings),
}


def page_cover(parent):
    """Neat page change: a sheet in the page colour covers the area while the new page is built
    (so nothing is seen half-drawn), then it is wiped away. The content itself never moves."""
    if not UI.get("anim", True) or page_state.get("current") is None:
        return None
    cv = tk.Canvas(parent, bg=parent_bg(parent), highlightthickness=0, bd=0)
    cv.place(x=0, rely=0, relwidth=1, relheight=1)
    cv.tk.call("raise", cv._w)
    return cv


def page_reveal(cv):
    if cv is None:
        return
    cv.tk.call("raise", cv._w)                   # widgets made after the sheet would sit on top of it
    cv.update_idletasks()

    def step(t):
        if not cv.winfo_exists():
            return
        if t >= 1:
            cv.destroy()
        else:
            cv.place_configure(rely=t, relheight=1 - t)
    animate(("page_wipe", id(cv)), 9, step, ms=14)


def show_page(key, sub=None):
    PopupMenu.close_open()
    if not NAV_HIST["moving"] and page_state.get("current") != key:
        NAV_HIST["back"].append(page_state.get("current", "check"))
        del NAV_HIST["back"][:-30]
        NAV_HIST["fwd"].clear()
    cover = page_cover(content)
    body.pack_forget()
    for f in PAGES.values():                    # pages are kept, only hidden: coming back is instant
        f.pack_forget()
    if key == "settings" and sub is not None and "settings" in PAGES:
        PAGES.pop("settings").destroy()         # opened on a given tab: build it fresh on that tab
    if key == "check":
        body.pack(fill="both", expand=True)
    elif key in PAGES:
        f = PAGES[key]
        f.pack(fill="both", expand=True)
        if getattr(f, "_refresh", None):
            try:
                f._refresh()                    # History / Watchlist: fresh data, same widgets
            except Exception:
                pass
    else:
        title, subt, builder = PAGE_INFO[key]
        f = tk.Frame(content, bg=BG)
        PAGES[key] = f
        hdr = tk.Frame(f, bg=BG)
        hdr.pack(fill="x", padx=30, pady=(20, 12))
        tk.Label(hdr, text=title, font=(FD, 21, "bold"), bg=BG, fg=INK).pack(anchor="w")
        tk.Label(hdr, text=subt, font=(FM, 10), bg=BG, fg=TEXT2).pack(anchor="w")
        inner = tk.Frame(f, bg=BG)
        inner.pack(fill="both", expand=True, padx=12, pady=(0, 10))
        if key == "settings":
            builder(inner, sub)
        else:
            builder(inner)
        for k_ in ("_refresh", "_search", "_export", "_find"):
            setattr(f, k_, getattr(inner, k_, None))
        compactify(f)
        f.pack(fill="both", expand=True)
    page_reveal(cover)
    if page_state.get("current") == "watch" and key != "watch":
        WATCH_FRESH.clear()                          # leaving the page: highlights go, like read mail
    page_state["current"] = key
    if key == "watch":
        watch_mark_read()
        f_ = PAGES.get("watch")
        if f_ is not None and getattr(f_, "_refresh", None):
            f_._refresh()
    for k, it in NAV.items():
        it._set(active=(k == key))
    if key == "check":
        entry.focus_set()


NAV = {}
for _grp, _k, _ic, _lb, _tip in (("ANALYSIS", "check", "search", "Check", "Yoxlama  ·  Ctrl+1"),
                                 (None, "watch", "eye", "Watchlist", "Nəzarət siyahısı  ·  Ctrl+3"),
                                 (None, "bulk", "list", "Bulk check", "Bir neçə merchant birdən: siyahı, Excel, email"),
                                 (None, "rules", "rules", "Rules", "Qaydalar: öz qaydanızı yaradın  ·  Ctrl+5"),
                                 ("RECORDS", "history", "history", "History", "Tarixçə  ·  Ctrl+H"),
                                 ("SYSTEM", "settings", "settings", "Settings", "Ayarlar: tema, Cloudflare, API  ·  Ctrl+4")):
    if _grp:
        nav_group(_grp)
    NAV[_k] = NavItem(nav, _ic, _lb, lambda k=_k: show_page(k))
    NAV[_k].pack(pady=(0, 2))
    Tooltip(NAV[_k], _tip)
theme_btn = NavItem(nav, "sun" if not LIGHT else "moon", "Light mode" if not LIGHT else "Dark mode", toggle_theme)
theme_btn.pack(side="bottom", pady=(0, 12))
theme_tip = Tooltip(theme_btn, "İşıqlı rejimə keç" if not LIGHT else "Tünd rejimə keç")


def set_nav_mini(mini, save=True):
    """Collapse the left menu to icons only (like Outlook / VS Code) or open it again; remembered."""
    nav.configure(width=NAV_MINI_W if mini else NAV_W)
    for lb, text in NAV_GROUPS:
        lb.config(text="" if mini else text, font=(F, 3 if mini else 8, "bold"))
    for it in (*NAV.values(), theme_btn, nav_toggle):
        it.set_mini(mini)
    nav_toggle.set_icon("expand" if mini else "collapse", "Menyunu aç" if mini else "Menyunu yığ")
    nav_toggle_tip.text = "Menyunu aç  ·  Ctrl+Shift+B" if mini else "Menyunu yığ (yalnız ikonlar)  ·  Ctrl+Shift+B"
    if save:
        UI["nav_mini"] = mini
        save_ui()


nav_toggle = NavItem(nav, "collapse", "Menyunu yığ", lambda: set_nav_mini(not nav_toggle.mini))
nav_toggle.pack(side="bottom", pady=(0, 2))
nav_toggle_tip = Tooltip(nav_toggle, "Menyunu yığ (yalnız ikonlar)  ·  Ctrl+Shift+B")
if UI.get("nav_mini"):
    set_nav_mini(True, save=False)
NAV["check"]._set(active=True)


def tick_clock():
    clock_lbl.config(text=dt.datetime.now().strftime("%d.%m.%Y  %H:%M:%S"))
    live.config(fg=PURPLE if int(time.time()) % 2 else blend(PURPLE, PURPLE_TINT, 0.45))
    root.after(1000, tick_clock)


compactify(root)
refresh_side()
tick_clock()

entry.focus_set()
update_watch_count()
refresh_watch_notice()
root.after(1500, report_update)         # did the update started last time really happen?
root.after(2000, periodic)              # updates + due watchlist checks, then every hour
start_tray()
root.deiconify()
root.update_idletasks()
enable_file_drop()
if _splash is not None:
    _splash.destroy()
# ---------------------------------------------------------------- smooth window resizing
# On Windows every Tk widget is a native window, so a resize moves ~360 of them (~0.2 s a step).
# While the edge is being dragged the page is taken out and laid out once when the resize stops.
_rz = {"size": None, "job": None, "hidden": None}


def _rz_end():
    _rz["job"] = None
    h, _rz["hidden"] = _rz["hidden"], None
    if h and h[0].winfo_exists() and not h[0].winfo_manager():
        cur = page_state.get("current", "check")
        if h[0] is (body if cur == "check" else PAGES.get(cur)):   # still the page on screen
            h[0].pack(**h[1])


def _on_root_configure(e):
    if e.widget is not root:
        return
    size = (e.width, e.height)
    if _rz["size"] is None or size == _rz["size"]:        # first event, or the window only moved
        _rz["size"] = size
        return
    _rz["size"] = size
    if _rz["hidden"] is None:
        cur = page_state.get("current", "check")
        w = body if cur == "check" else PAGES.get(cur)
        if w is not None and w.winfo_manager() == "pack":
            _rz["hidden"] = (w, w.pack_info())
            w.pack_forget()
    if _rz["job"]:
        root.after_cancel(_rz["job"])
    _rz["job"] = root.after(160, _rz_end)


root.after(2500, lambda: root.bind("<Configure>", _on_root_configure, add="+"))
def _lang_refresh():
    """Texts that are measured or counted after they are set: fit them again in the new language."""
    for fn in (fit_verdict, refresh_side, update_watch_count, refresh_watch_notice, bulk_info):
        try:
            fn()
        except Exception:
            pass


LANG_HOOKS.append(_lang_refresh)
root.mainloop()
