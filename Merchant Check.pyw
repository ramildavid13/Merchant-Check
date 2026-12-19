"""
Merchant Check — korporativ pəncərə (ABB rəngləri).
Sayt, descriptor və ya merchant adını yaz, Enter bas, nəticəni gör.
"PDF report" qısa reportu Downloads\\Merchant Reports qovluğuna saxlayır.
Yalnız domen / ad yoxlanır — PAN / MID / müştəri məlumatı yazmayın.
"""
import ctypes
import datetime as dt
import os
import sys
import threading
import time
import tkinter as tk
import tkinter.font as tkfont
from tkinter import ttk
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from merchant_check import analyze, STEP_NAMES  # noqa: E402
from pdf_report import save_pdf  # noqa: E402
import history  # noqa: E402
import cf  # noqa: E402
import updater  # noqa: E402
import watch  # noqa: E402

try:                                    # sharp text on high-DPI screens
    ctypes.windll.shcore.SetProcessDpiAwareness(1)
except Exception:
    pass

# SOC palette: dark, easy on the eyes for 24/7 monitoring; ABB blue as the accent
ABB = "#2F80ED"          # accent (ABB blue, brighter for a dark background)
ABB_DARK = "#2569C9"
ABB_DEEP = "#1B4F99"
ABB_LIGHT = "#58A5EB"
ABB_TINT = "#1A2C45"     # hover / tab bar
HEAD = "#08111F"         # header
BG = "#0B1626"           # page
CARD = "#12223A"         # panels
CARD2 = "#172A46"        # inner tiles
INK = "#E6EEF8"
TEXT2 = "#9DB0C8"
MUTED = "#61748D"
LINE = "#22374F"
LINE2 = "#2E4766"
GREEN, AMBER, RED = "#4ADE80", "#FBBF24", "#F87171"
TINT_G, TINT_A, TINT_R = "#10301F", "#33280E", "#3A161B"
THEME = {  # color, tint, label, word
    "✅": (GREEN, TINT_G, "REAL", "aşağı risk"),
    "⚠️": (AMBER, TINT_A, "ŞÜBHƏLİ", "əlavə yoxlama lazımdır"),
    "❌": (RED, TINT_R, "PHISHING", "yüksək risk"),
}
F = FD = "Segoe UI"     # text / headings; set to the Windows 11 fonts below when installed
MONO = "Consolas"
state = {"check": None, "busy": False, "raw": "", "prev": [], "scan": 0, "cancel": None, "t0": None}


def hover(btn, normal, over):
    btn.bind("<Enter>", lambda e: btn["state"] != "disabled" and btn.config(bg=over))
    btn.bind("<Leave>", lambda e: btn["state"] != "disabled" and btn.config(bg=normal))


def set_result(color, tint, title, sub):
    for w in (res_body, verdict_lbl, sub_lbl):
        w.config(bg=tint)
    res_strip.config(bg=color)
    verdict_lbl.config(text=title, fg=color)
    sub_lbl.config(text=sub)


def set_tiles(values):
    for (lbl_val, lbl_name), (name, val, col) in zip(tiles, values):
        lbl_name.config(text=name)
        lbl_val.config(text=val, fg=col)


def tile_values(c):
    d = c.data
    age = d.get("age_days")
    age_txt = (f"{age / 365:.1f} il" if age >= 365 else f"{age} gün") if age is not None else "—"
    age_col = RED if age is not None and age < 30 else AMBER if age is not None and age < 180 else ABB
    hits = d.get("feed_hits")
    feed_txt, feed_col = ("var", RED) if hits else ("təmiz", GREEN) if hits is not None else ("—", MUTED)
    brand_bad = any(k in t for _, t in c.findings for k in ("Brend təqlidi", "bank / scheme", "favicon", "3-D Secure"))
    brand_txt, brand_col = ("var", RED) if brand_bad else ("yoxdur", GREEN)
    form_txt, form_col = (("kart + OTP", RED) if "card_otp" in d.get("counted", set())
                          else ("yoxdur", GREEN) if d.get("dom") or d.get("html") else ("—", MUTED))
    return [("Domen yaşı", age_txt, age_col), ("Phishing bazaları", feed_txt, feed_col),
            ("Brend təqlidi", brand_txt, brand_col), ("Kart / OTP forması", form_txt, form_col)]


# ---------------------------------------------------------------- actions
def start(event=None):
    raw = entry.get().strip()
    if not raw or ph["on"]:
        return
    if state["busy"] and raw == state["raw"]:
        return                                   # same search is already running
    if history.looks_like_pan(raw):
        set_result(RED, THEME["❌"][1], "Kart nömrəsi yazmayın",
                   "Yazılan mətndə 13–19 rəqəmli nömrə var. Yalnız sayt və ya merchant adı yazın.")
        entry.delete(0, "end")
        return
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
    pdf_btn.config(state="disabled")
    update_watch_btn(None)
    status.config(text="")
    set_result(ABB, ABB_TINT, "Yoxlanır…", "Analiz təxminən 10 saniyə çəkir")
    set_tiles([(n, "…", MUTED) for n, _, _ in tile_values_empty()])
    details.pack_forget()
    progress.pack(fill="x", padx=24, pady=(0, 6), before=result)
    progress.start(12)
    tick(state["scan"])
    threading.Thread(target=work, args=(raw, state["scan"], cancel), daemon=True).start()


def tick(scan):
    """Live timer at the bottom while a search runs."""
    if not state["busy"] or scan != state["scan"]:
        return
    timer_lbl.config(text=f"⏱  Yoxlanır… {time.perf_counter() - state['t0']:.1f} san", fg=ABB)
    root.after(100, tick, scan)


def new_search(event=None):
    """Clear everything and start fresh (Esc or the ✕ button)."""
    if state["cancel"] is not None:
        state["cancel"].set()
    state.update(check=None, busy=False, raw="", prev=[], scan=state["scan"] + 1, cancel=None, t0=None)
    progress.stop()
    progress.pack_forget()
    entry.delete(0, "end")
    entry.config(fg=INK)
    ph["on"] = False
    entry.focus_set()
    set_result(LINE, CARD, "Hazırdır", "Saytı və ya adı yazıb Enter basın")
    verdict_lbl.config(fg=ABB)
    set_tiles(tile_values_empty())
    details.pack_forget()
    prev_lbl.config(text="")
    apps_lbl.config(text="")
    pdf_btn.config(state="disabled")
    update_watch_btn(None)
    status.config(text="")
    timer_lbl.config(text="")


def tile_values_empty():
    return [("Domen yaşı", "—", MUTED), ("Phishing bazaları", "—", MUTED),
            ("Brend təqlidi", "—", MUTED), ("Kart / OTP forması", "—", MUTED)]


def work(raw, scan, cancel):
    def on_step(name):
        if scan == state["scan"]:
            root.after(0, lambda: scan == state["scan"] and state["busy"] and
                       sub_lbl.config(text=f"Yoxlanır: {STEP_NAMES.get(name, name)}"))
    try:
        c = analyze(raw, deep=True, on_step=on_step, cancel=cancel)
        err = None
    except Exception as e:
        c, err = None, str(e)
    if not cancel.is_set():
        root.after(0, show, c, err, scan)


def show(c, err, scan=None):
    if scan is not None and scan != state["scan"]:
        return                                   # result of an old, cancelled search
    state["busy"] = False
    progress.stop()
    progress.pack_forget()
    secs = time.perf_counter() - state["t0"] if state["t0"] else 0
    timer_lbl.config(text=f"⏱  {secs:.1f} saniyədə " + ("tapıldı" if c else "bitdi"), fg=GREEN if c else MUTED)
    if c is None:
        set_result(MUTED, CARD, "Sayt tapılmadı" if not err else "Xəta",
                   err[:90] if err else "Ada uyğun sayt tapılmadı — domeni özünüz yazın")
        set_tiles(tile_values_empty())
        return
    state["check"] = c
    key = (c.verdict.split() or ["?"])[0]
    color, tint, label, word = THEME.get(key, (INK, CARD, c.verdict, ""))
    prefix = "tapılan sayt: " if getattr(c, "found_by_name", None) else ""
    set_result(color, tint, f"{label} — {word}",
               f"{prefix}{c.domain}   ·   risk score {c.total}   ·   dispute riski: {c.dispute}")
    set_tiles(tile_values(c))
    show_details(c)
    prev = state["prev"] or history.find(c.domain)
    try:
        history.add(c, state["raw"])
    except Exception as e:
        status.config(text=f"Tarixçəyə yazılmadı: {str(e)[:60]}", fg=AMBER)
    show_prev(prev, c)
    show_apps(c)
    pdf_btn.config(state="normal")
    try:
        if watch.is_watched(c.domain):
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
        extra = f" · {a['installs']}" if a.get("installs") else ""
        mark = "✓ rəsmi" if a.get("official") else "rəsmi olduğu təsdiqlənmədi"
        parts.append(f"{store}: {a.get('name')} ({a.get(who)}){r}{extra} — {mark}")
    apps_lbl.config(text=("📱 " + "   |   ".join(parts)) if parts else "", fg=TEXT2)


def show_prev(prev, c):
    """Line under the result: was this merchant checked before, and did the verdict change?"""
    if not prev:
        prev_lbl.config(text="Bu merchant əvvəl yoxlanmayıb" if c else "", fg=TEXT2, bg=BG)
        return
    last = prev[0]
    txt = (f"⟲ Əvvəl {len(prev)} dəfə yoxlanıb · son: {history.when(last)} · {last.get('verdict', '')} "
           f"(score {last.get('score')}) · {last.get('user', '')}")
    color = ABB
    if c is not None:
        old, new = (last.get("verdict") or "?").split()[0], (c.verdict or "?").split()[0]
        if old != new:
            txt += f"\n⚠ Nəticə dəyişib: əvvəl {last.get('verdict')}  →  indi {c.verdict}"
            color = AMBER
    prev_lbl.config(text=txt, fg=color, bg=BG)


def open_history():
    win = tk.Toplevel(root)
    win.title("Merchant Check — tarixçə")
    win.configure(bg=BG)
    win.geometry("900x480")
    top = tk.Frame(win, bg=BG)
    top.pack(fill="x", padx=12, pady=10)
    tk.Label(top, text="Axtar:", bg=BG, fg=TEXT2, font=(F, 9)).pack(side="left")
    q = tk.Entry(top, font=(F, 10), relief="flat", highlightthickness=1, highlightbackground=LINE2)
    q.pack(side="left", fill="x", expand=True, padx=(6, 8), ipady=3)
    foot_bar = tk.Frame(win, bg=BG)
    foot_bar.pack(side="bottom", fill="x", padx=12, pady=(0, 6))
    info = tk.Label(foot_bar, text="", bg=BG, fg=MUTED, font=(F, 8), anchor="w")
    info.pack(side="left")
    tk.Label(foot_bar, text="İki dəfə klikləyin: yenidən yoxla", bg=BG, fg=MUTED, font=(F, 8)).pack(side="right")
    cols = ("Tarix", "Merchant", "Nəticə", "Score", "PSP", "Yoxlayan")
    tree = ttk.Treeview(win, columns=cols, show="headings", height=16)
    for col, w in zip(cols, (120, 230, 170, 60, 180, 100)):
        tree.heading(col, text=col)
        tree.column(col, width=w, anchor="w")
    for key, (color, tint, _, _) in THEME.items():
        tree.tag_configure(key, foreground=color)
    sb = ttk.Scrollbar(win, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=sb.set)
    data = {"recs": [], "shown": []}

    def fill(*_):
        tree.delete(*tree.get_children())
        data["shown"] = history.search(q.get(), data["recs"])
        for i, r in enumerate(data["shown"][:2000]):
            v = r.get("verdict") or ""
            tree.insert("", "end", iid=str(i), tags=(v.split()[0] if v else "",),
                        values=(history.when(r), r.get("domain") or r.get("input"), v, r.get("score"),
                                r.get("psp", ""), r.get("user", "")))
        info.config(text=f"{len(data['shown'])} yoxlama · fayl: {history.history_file()}")

    def rerun(_=None):
        sel = tree.selection()
        if not sel:
            return
        r = data["shown"][int(sel[0])]
        ph_in(None)
        entry.delete(0, "end")
        entry.insert(0, r.get("domain") or r.get("input"))
        win.destroy()
        start()

    def export():
        path = history.export_csv(data["shown"])
        info.config(text=f"✓ Excel faylı: Downloads\\Merchant Reports\\{path.name}")
        try:
            os.startfile(path)
        except Exception:
            pass

    tk.Button(top, text="Excel-ə çıxar", font=(F, 9, "bold"), bg=ABB, fg="white", relief="flat", bd=0,
              padx=12, pady=4, cursor="hand2", command=export).pack(side="left")
    tree.pack(side="left", fill="both", expand=True, padx=(12, 0), pady=(0, 4))
    sb.pack(side="left", fill="y", pady=(0, 4), padx=(0, 12))
    q.bind("<KeyRelease>", fill)
    tree.bind("<Double-1>", rerun)
    tree.bind("<Return>", rerun)
    data["recs"] = history.load()
    fill()
    q.focus_set()


# ---------------------------------------------------------------- watchlist + updates
watch_state = {"running": False}


def update_watch_btn(c):
    if c is None:
        watch_btn.config(state="disabled", text="👁  Nəzarətə al")
        return
    on = watch.is_watched(c.domain)
    watch_btn.config(state="normal", text="✓  Nəzarətdədir — çıxar" if on else "👁  Nəzarətə al")
    update_watch_count()


def toggle_watch():
    c = state["check"]
    if not c:
        return
    try:
        if watch.is_watched(c.domain):
            watch.remove(c.domain)
            status.config(text=f"{c.domain} nəzarətdən çıxarıldı", fg=TEXT2)
        else:
            watch.add(c, state["raw"])
            status.config(text=f"👁 {c.domain} nəzarətə alındı: hər 24 saatdan bir avtomatik yoxlanacaq", fg=ABB)
    except Exception as e:
        status.config(text=f"Nəzarət siyahısına yazılmadı: {str(e)[:60]}", fg=RED)
    update_watch_btn(c)


def update_watch_count():
    try:
        n = len(watch.load())
    except Exception:
        n = 0
    list_btn.config(text=f"Nəzarət siyahısı ({n})")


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
                    watch.record(i["domain"], c)
                    history.add(c, f"[nəzarət] {i.get('input') or i['domain']}")
            except Exception:
                pass
        watch_state["running"] = False
        root.after(0, refresh_watch_notice)
        root.after(0, lambda: watch_win["refresh"] and watch_win["refresh"]())
    threading.Thread(target=job, daemon=True).start()


def check_update():
    def job():
        ver = updater.available()
        if ver:
            root.after(0, lambda: show_bar(update_bar, update_lbl, update_bar_btn,
                                           f"⬆  Yeni versiya var: {ver} (sizdə: {updater.installed_version() or '—'})",
                                           "Yenilə", do_update, TINT_G))
    threading.Thread(target=job, daemon=True).start()


def do_update():
    try:
        updater.run_update()
        update_lbl.config(text="⬆  Yenilənir… proqram bağlanıb yenidən açılacaq")
    except Exception as e:
        update_lbl.config(text=f"Yeniləmə alınmadı: {str(e)[:70]}")


def periodic():
    check_update()
    recheck_due()
    root.after(3600 * 1000, periodic)                      # every hour while the program is open


watch_win = {"refresh": None}


def open_watchlist():
    win = tk.Toplevel(root)
    win.title("Merchant Check — nəzarət siyahısı")
    win.configure(bg=BG)
    win.geometry("960x520")
    top = tk.Frame(win, bg=BG)
    top.pack(fill="x", padx=12, pady=10)
    tk.Label(top, text="Nəzarətdəki merchant-lar hər 24 saatdan bir avtomatik yoxlanır (proqram açıq olanda).",
             bg=BG, fg=TEXT2, font=(F, 9)).pack(side="left")
    cols = ("Merchant", "Nəticə", "Score", "Son yoxlama", "Dəyişiklik", "Əlavə edən")
    tree = ttk.Treeview(win, columns=cols, show="headings", height=12)
    for col, w in zip(cols, (180, 170, 55, 115, 300, 90)):
        tree.heading(col, text=col)
        tree.column(col, width=w, anchor="w")
    tree.tag_configure("changed", background=TINT_A)
    for key, (color, _, _, _) in THEME.items():
        tree.tag_configure(key, foreground=color)
    tree.pack(fill="both", expand=True, padx=12)
    detail = tk.Label(win, text="", bg=BG, fg=INK, font=(F, 9), anchor="w", justify="left", wraplength=920)
    detail.pack(fill="x", padx=12, pady=(6, 0))
    btns = tk.Frame(win, bg=BG)
    btns.pack(fill="x", padx=12, pady=8)
    data = {"items": []}

    def fill():
        tree.delete(*tree.get_children())
        data["items"] = watch.load()
        for n, i in enumerate(data["items"]):
            last = i.get("last") or {}
            v = last.get("verdict") or ""
            tags = [v.split()[0]] if v else []
            if i.get("changes"):
                tags.append("changed")
            when = history.when({"ts": last.get("ts")}) if last.get("ts") else "—"
            tree.insert("", "end", iid=str(n), tags=tags,
                        values=(i["domain"], v, last.get("score"), when,
                                (i["changes"][-1] if i.get("changes") else "—"), i.get("by", "")))
        running = " · yoxlanır…" if watch_state["running"] else ""
        detail.config(text=f"{len(data['items'])} merchant · fayl: {watch.watch_file()}{running}")

    def selected():
        sel = tree.selection()
        return data["items"][int(sel[0])] if sel else None

    def on_select(_=None):
        i = selected()
        if i:
            detail.config(text=("Dəyişikliklər:\n" + "\n".join(i["changes"])) if i.get("changes")
                          else f"{i['domain']}: dəyişiklik yoxdur · əlavə edilib {history.when({'ts': i.get('added')})}")

    def remove_sel():
        i = selected()
        if i:
            watch.remove(i["domain"])
            fill()
            refresh_watch_notice()

    def ack():
        watch.acknowledge()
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
        win.destroy()
        start()

    for text, cmd, primary in (("İndi hamısını yoxla", check_now, True), ("Dəyişiklikləri gördüm", ack, False),
                               ("Siyahıdan çıxar", remove_sel, False)):
        tk.Button(btns, text=text, font=(F, 9, "bold"), bg=ABB if primary else CARD, fg="white" if primary else ABB,
                  relief="flat", bd=0, highlightthickness=0 if primary else 1, highlightbackground=ABB,
                  padx=12, pady=5, cursor="hand2", command=cmd).pack(side="left", padx=(0, 8))
    tk.Label(btns, text="İki dəfə klikləyin: əsas pəncərədə yoxla", bg=BG, fg=MUTED, font=(F, 8)).pack(side="right")
    tree.bind("<<TreeviewSelect>>", on_select)
    tree.bind("<Double-1>", open_in_main)
    watch_win["refresh"] = lambda: win.winfo_exists() and fill()
    win.bind("<Destroy>", lambda e: e.widget is win and watch_win.update(refresh=None))
    fill()


def show_net(c):
    """Third tab: phishing kit traces, linked sites, registry, review complaints."""
    d = c.data
    alarm = False
    kit = d.get("kit")
    if d.get("sinkhole") and kit is None:
        net_rows["kit"].config(text="⛔ bankın DNS qoruması domeni bloklayıb — saytın kodu oxunmadı", fg=RED)
        alarm = True
    elif kit is None:
        net_rows["kit"].config(text="yoxlanmadı (sayt açılmadı)", fg=MUTED)
    else:
        net_rows["kit"].config(text="\n".join("⚠ " + x for x in kit) if kit else "tapılmadı", fg=RED if kit else INK)
        alarm = alarm or bool(kit)
    lk = d.get("linked")
    if lk:
        lines = []
        for r in lk[:6]:
            tag = f"  ⛔ {r['feed']}" if r["feed"] else "  ⛔ malicious" if r["malicious"] else "  ⚠ brend/tələ" if r["bait"] else ""
            lines.append(f"{r['domain']} — {r['why'][0]}{tag}")
        if len(lk) > 6:
            lines.append(f"… daha {len(lk) - 6} domen (PDF-də)")
        bad = any(r["feed"] or r["malicious"] for r in lk)
        net_rows["linked"].config(text="\n".join(lines), fg=RED if bad else INK)
        alarm = alarm or bad
    else:
        net_rows["linked"].config(text=(c.deep.get("Bağlı saytlar (şəbəkə)") or ("tapılmadı",))[0][:160]
                                  if "linked" in d else "yoxlanmadı", fg=INK)
    cf_lines = [c.deep[k][0] for k in ("Cloudflare URL Scanner", "Cloudflare Radar") if k in c.deep]
    cf_bad = bool((d.get("cf_scan") or {}).get("malicious")) or any(
        p > 0 for k in ("Cloudflare URL Scanner", "Cloudflare Radar") for p in [c.deep.get(k, ("", 0))[1]])
    net_rows["cf"].config(text="\n".join(x[:200] for x in cf_lines) if cf_lines else
                          ("qoşulmayıb — ⚙ Cloudflare düyməsi ilə token əlavə edin" if not cf.enabled() else "nəticə yoxdur"),
                          fg=RED if cf_bad else (INK if cf_lines else MUTED))
    alarm = alarm or cf_bad
    if d.get("kit_source"):
        net_rows["kit"].config(text=net_rows["kit"].cget("text") + f"\n(mənbə: {d['kit_source']})")
    net_rows["reg"].config(text=(c.deep.get("Şirkət reyestri (UK)") or ("yoxlanmadı",))[0][:220], fg=INK)
    net_rows["rev"].config(text=(c.deep.get("Rəylərdə şikayətlər") or ("rəy tapılmadı",))[0][:220], fg=INK)
    tabs["net"][0].config(text="Şəbəkə və kit  ●" if alarm else "Şəbəkə və kit")


# ---------------------------------------------------------------- Cloudflare settings
def open_cf_settings():
    win = tk.Toplevel(root)
    win.title("Merchant Check — Cloudflare")
    win.configure(bg=BG)
    win.geometry("600x470")
    win.resizable(False, False)
    tk.Label(win, text="Cloudflare Radar + URL Scanner", bg=BG, fg=INK, font=(FD, 13, "bold")).pack(anchor="w", padx=18, pady=(14, 4))
    steps = ("1. dash.cloudflare.com-da pulsuz hesab açın (və ya mövcud hesaba girin).\n"
             "2. Account ID: dashboard-un sağ tərəfində (Account Home → ⋯ → Copy account ID).\n"
             "3. My Profile → API Tokens → Create Token → Custom token. İcazələr:\n"
             "      Account › URL Scanner › Edit      Account › Radar › Read\n"
             "4. Tokeni aşağıya yapışdırın və \"Yoxla və saxla\" basın.\n\n"
             "Token bu kompüterdə Windows-un şifrələməsi (DPAPI) ilə saxlanır: yalnız sizin Windows istifadəçiniz "
             "aça bilir, Setup faylına və GitHub-a düşmür. Cloudflare-ə yalnız domen göndərilir, skanlar \"Unlisted\"-dir.")
    tk.Label(win, text=steps, bg=BG, fg=TEXT2, font=(F, 9), justify="left", wraplength=560).pack(anchor="w", padx=18)
    form = tk.Frame(win, bg=CARD, highlightthickness=1, highlightbackground=LINE)
    form.pack(fill="x", padx=18, pady=12)
    acc_var, tok_var = tk.StringVar(), tk.StringVar()
    acc, _, src = cf.load_creds()
    if acc:
        acc_var.set(acc)
    for row, (label, var, secret) in enumerate((("Account ID", acc_var, False), ("API token", tok_var, True))):
        tk.Label(form, text=label, bg=CARD, fg=INK, font=(F, 9, "bold")).grid(row=row, column=0, sticky="w", padx=12, pady=8)
        e = tk.Entry(form, textvariable=var, font=(F, 10), width=46, relief="flat", highlightthickness=1,
                     highlightbackground=LINE, highlightcolor=ABB, show="•" if secret else "")
        e.grid(row=row, column=1, sticky="we", padx=(0, 12), pady=8)
    state_lbl = tk.Label(win, text=(f"✓ Qoşulub ({src}). Yeni token yazsanız, köhnəsi əvəzlənəcək." if src
                                    else "Hələ qoşulmayıb."),
                         bg=BG, fg=GREEN if src else TEXT2, font=(F, 9, "bold"), anchor="w", justify="left", wraplength=560)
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

    tk.Button(btns, text="Yoxla və saxla", font=(F, 10, "bold"), bg=ABB, fg="white", relief="flat", bd=0,
              padx=16, pady=6, cursor="hand2", command=do_save).pack(side="left")
    tk.Button(btns, text="Tokeni sil", font=(F, 9), bg=CARD, fg=RED, relief="flat", bd=0, highlightthickness=1,
              highlightbackground=LINE, padx=12, pady=5, cursor="hand2", command=do_delete).pack(side="left", padx=8)


def select_tab(name):
    for key, (btn, frame) in tabs.items():
        on = key == name
        btn.config(bg=CARD if on else ABB_TINT, fg=ABB if on else TEXT2,
                   font=(F, 9, "bold") if on else (F, 9))
        frame.pack_forget()
    tabs[name][1].pack(fill="x", padx=12, pady=(6, 8))


def show_details(c):
    """Details card with two tabs: payment system / subscription."""
    p = (c.data.get("payment") if c else None) or None
    s = (c.data.get("subscription") if c else None) or {}
    net_info = c is not None and any(k in c.data for k in ("kit", "linked", "sinkhole"))
    if not p and not s.get("detected") and not net_info:
        details.pack_forget()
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
        extra = ["auto-renew: var" if s.get("auto_renew") else "auto-renew: göstərilməyib"]
        if s.get("refund_days"):
            extra.append(f"refund: {s['refund_days']} gün")
        if s.get("cancel"):
            extra.append("ləğv qaydası: var")
        sub_price.config(text=c.subscription_summary() or "qiymət göstərilmir")
        sub_info.config(text="  ·  ".join(extra))
        sub_warn.config(text="\n".join("⚠ " + x for x in s.get("signals", [])))
        tabs["sub"][0].config(text="Abunəlik  ●")
    else:
        sub_price.config(text="Abunəlik modeli tapılmadı")
        sub_info.config(text="")
        sub_warn.config(text="")
        tabs["sub"][0].config(text="Abunəlik")
    select_tab("pay" if p else "net")
    details.pack(fill="x", padx=24, pady=(12, 0), after=grid)


def make_pdf():
    c = state["check"]
    if not c:
        return
    pdf_btn.config(state="disabled")
    status.config(text="PDF hazırlanır…", fg=TEXT2)

    def job():
        try:
            path = save_pdf(c.summary())
            root.after(0, done, path, None)
        except Exception as e:
            root.after(0, done, None, str(e))
    threading.Thread(target=job, daemon=True).start()


def done(path, err):
    pdf_btn.config(state="normal")
    if err:
        status.config(text=f"PDF alınmadı: {err[:70]}", fg=RED)
        return
    status.config(text=f"✓ Saxlanıldı: Downloads\\Merchant Reports\\{path.name}", fg=GREEN)
    try:
        os.startfile(path)
    except Exception:
        pass


# ---------------------------------------------------------------- layout
root = tk.Tk()
_fams = set(tkfont.families(root))
if "Segoe UI Variable Text" in _fams:                 # Windows 11: cleaner, more modern Segoe
    F, FD = "Segoe UI Variable Text", "Segoe UI Variable Display"
if "Cascadia Mono" in _fams:
    MONO = "Cascadia Mono"
for _n in ("TkDefaultFont", "TkTextFont", "TkHeadingFont", "TkMenuFont"):
    tkfont.nametofont(_n).configure(family=F, size=9)
root.title("Merchant Check — ABB Anti-Fraud")
root.configure(bg=BG)
root.geometry("1100x880")
root.minsize(960, 700)

# header
root.option_add("*Entry.Background", CARD2)
root.option_add("*Entry.Foreground", INK)
root.option_add("*Entry.insertBackground", INK)
root.option_add("*Entry.selectBackground", ABB)
head = tk.Frame(root, bg=HEAD, height=58)
head.pack(fill="x")
head.pack_propagate(False)
tk.Label(head, text="◆", bg=HEAD, fg=ABB_LIGHT, font=(FD, 14)).pack(side="left", padx=(22, 6))
tk.Label(head, text="MERCHANT CHECK", bg=HEAD, fg=INK, font=(FD, 14, "bold")).pack(side="left")
clock_lbl = tk.Label(head, text="", bg=HEAD, fg=TEXT2, font=(MONO, 11))
clock_lbl.pack(side="right", padx=22)
live = tk.Label(head, text="● CANLI", bg=HEAD, fg=GREEN, font=(F, 9, "bold"))
live.pack(side="right")
tk.Label(head, text="ABB Anti-Fraud  ·  24/7", bg=HEAD, fg=MUTED, font=(F, 9)).pack(side="right", padx=16)
accent = tk.Frame(root, bg=ABB_LIGHT, height=3)
accent.pack(fill="x")
update_bar = tk.Frame(root, bg=TINT_G)
update_lbl = tk.Label(update_bar, text="", bg=TINT_G, fg=INK, font=(F, 9, "bold"), anchor="w")
update_lbl.pack(side="left", padx=(24, 8), pady=6)
update_bar_btn = tk.Button(update_bar, text="Yenilə", font=(F, 9, "bold"), bg=GREEN, fg="white", relief="flat",
                           bd=0, padx=12, pady=3, cursor="hand2")
update_bar_btn.pack(side="right", padx=24)
watch_bar = tk.Frame(root, bg=TINT_A)
watch_lbl = tk.Label(watch_bar, text="", bg=TINT_A, fg=INK, font=(F, 9, "bold"), anchor="w")
watch_lbl.pack(side="left", padx=(24, 8), pady=6)
watch_bar_btn = tk.Button(watch_bar, text="Bax", font=(F, 9, "bold"), bg=AMBER, fg="white", relief="flat",
                          bd=0, padx=12, pady=3, cursor="hand2")
watch_bar_btn.pack(side="right", padx=24)

foot = tk.Frame(root, bg=BG)
foot.pack(side="bottom", fill="x")
body = tk.Frame(root, bg=BG)
body.pack(fill="both", expand=True)
side = tk.Frame(body, bg=BG, width=330)
side.pack(side="right", fill="y", padx=(0, 20), pady=(16, 0))
side.pack_propagate(False)
main = tk.Frame(body, bg=BG)
main.pack(side="left", fill="both", expand=True)

# input
card = tk.Frame(main, bg=CARD, highlightthickness=1, highlightbackground=LINE)
card.pack(fill="x", padx=24, pady=(18, 12))
tk.Label(card, text="Sayt, descriptor və ya merchant adı", bg=CARD, fg=TEXT2,
         font=(F, 9)).pack(anchor="w", padx=16, pady=(12, 4))
row = tk.Frame(card, bg=CARD)
row.pack(fill="x", padx=16, pady=(0, 14))
wrap = tk.Frame(row, bg=CARD, highlightthickness=1, highlightbackground=LINE2, highlightcolor=ABB)
wrap.pack(side="left", fill="x", expand=True)
entry = tk.Entry(wrap, font=(F, 12), relief="flat", bg=CARD, fg=INK, insertbackground=INK)
entry.pack(fill="x", ipady=7, padx=8)
check_btn = tk.Button(row, text="Yoxla", font=(F, 11, "bold"), bg=ABB, fg="white", relief="flat", bd=0,
                      activebackground=ABB_DEEP, activeforeground="white", disabledforeground="white",
                      cursor="hand2", padx=24, pady=6, command=start)
check_btn.pack(side="left", padx=(10, 0))
hover(check_btn, ABB, ABB_DARK)
clear_btn = tk.Button(row, text="✕", font=(F, 11, "bold"), bg=CARD, fg=TEXT2, relief="flat", bd=0,
                      highlightthickness=1, highlightbackground=LINE, activebackground=ABB_TINT,
                      cursor="hand2", padx=12, pady=6, command=new_search)
clear_btn.pack(side="left", padx=(6, 0))
hover(clear_btn, CARD, ABB_TINT)

PLACEHOLDER = "məs. lolaspeak.com  ·  ENGLISH LOLASPEAK.COM  ·  Lola Speak"
ph = {"on": True}
entry.insert(0, PLACEHOLDER)
entry.config(fg=MUTED)


def ph_in(_):
    if ph["on"]:
        entry.delete(0, "end")
        entry.config(fg=INK)
        ph["on"] = False


def ph_out(_):
    if not entry.get():
        entry.insert(0, PLACEHOLDER)
        entry.config(fg=MUTED)
        ph["on"] = True


entry.bind("<FocusIn>", ph_in)
entry.bind("<FocusOut>", ph_out)
entry.bind("<Return>", start)
root.bind("<Escape>", new_search)

# progress
style = ttk.Style()
style.theme_use("clam")
style.configure("Treeview", background=CARD, fieldbackground=CARD, foreground=INK, bordercolor=LINE, rowheight=26, font=(F, 9))
style.configure("Treeview.Heading", background=ABB_TINT, foreground=INK, bordercolor=LINE, relief="flat")
style.map("Treeview", background=[("selected", ABB_DEEP)], foreground=[("selected", "white")])
style.map("Treeview.Heading", background=[("active", LINE2)])
style.configure("Vertical.TScrollbar", background=CARD2, troughcolor=BG, bordercolor=LINE, arrowcolor=TEXT2)
style.configure("ABB.Horizontal.TProgressbar", troughcolor=LINE, background=ABB, bordercolor=LINE,
                lightcolor=ABB, darkcolor=ABB, thickness=4)
progress = ttk.Progressbar(main, mode="indeterminate", style="ABB.Horizontal.TProgressbar")

# result card with colored left strip
result = tk.Frame(main, bg=CARD, highlightthickness=1, highlightbackground=LINE)
result.pack(fill="x", padx=24)
res_strip = tk.Frame(result, bg=LINE, width=6)
res_strip.pack(side="left", fill="y")
res_body = tk.Frame(result, bg=CARD)
res_body.pack(side="left", fill="both", expand=True)
verdict_lbl = tk.Label(res_body, text="Hazırdır", font=(FD, 19, "bold"), bg=CARD, fg=ABB, anchor="w")
verdict_lbl.pack(anchor="w", padx=16, pady=(14, 0))
sub_lbl = tk.Label(res_body, text="Saytı və ya adı yazıb Enter basın", font=(F, 9), bg=CARD, fg=TEXT2,
                   anchor="w", justify="left", wraplength=520)
sub_lbl.pack(anchor="w", padx=16, pady=(2, 14))
prev_lbl = tk.Label(main, text="", bg=BG, fg=TEXT2, font=(F, 9), anchor="w", justify="left", wraplength=620)
prev_lbl.pack(fill="x", padx=26, pady=(4, 0))
apps_lbl = tk.Label(main, text="", bg=BG, fg=TEXT2, font=(F, 9), anchor="w", justify="left", wraplength=660)
apps_lbl.pack(fill="x", padx=26, pady=(2, 0))

# fact tiles
grid = tk.Frame(main, bg=BG)
grid.pack(fill="x", padx=24, pady=(12, 0))
tiles = []
for i, (name, val, col) in enumerate(tile_values_empty()):
    t = tk.Frame(grid, bg=CARD, highlightthickness=1, highlightbackground=LINE)
    t.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 8, 0))
    grid.columnconfigure(i, weight=1)
    n = tk.Label(t, text=name, bg=CARD, fg=TEXT2, font=(F, 8), anchor="w")
    n.pack(anchor="w", padx=10, pady=(8, 0))
    v = tk.Label(t, text=val, bg=CARD, fg=col, font=(FD, 13, "bold"), anchor="w")
    v.pack(anchor="w", padx=10, pady=(0, 8))
    tiles.append((v, n))

# details card: payment system / subscription (tabs)
details = tk.Frame(main, bg=CARD, highlightthickness=1, highlightbackground=LINE)
tabbar = tk.Frame(details, bg=ABB_TINT)
tabbar.pack(fill="x")
pay_frame = tk.Frame(details, bg=CARD)
sub_frame = tk.Frame(details, bg=CARD)
net_frame = tk.Frame(details, bg=CARD)
tabs = {}
for key, label, frame in (("pay", "Ödəniş sistemi və axın", pay_frame), ("sub", "Abunəlik", sub_frame),
                          ("net", "Şəbəkə və kit", net_frame)):
    b = tk.Label(tabbar, text=label, bg=ABB_TINT, fg=TEXT2, font=(F, 9), padx=12, pady=5, cursor="hand2")
    b.pack(side="left")
    b.bind("<Button-1>", lambda e, k=key: select_tab(k))
    tabs[key] = (b, frame)

pay_head = tk.Label(pay_frame, text="", bg=CARD, fg=INK, font=(F, 10, "bold"), anchor="w",
                    justify="left", wraplength=570)
pay_head.pack(anchor="w")
pay_steps = tk.Label(pay_frame, text="", bg=CARD, fg=INK, font=(F, 9), anchor="w", justify="left",
                     wraplength=570)
pay_steps.pack(anchor="w", pady=(4, 0))
pay_hint = tk.Label(pay_frame, text="", bg=CARD, fg=ABB, font=(F, 8), anchor="w", justify="left",
                    wraplength=570)
pay_hint.pack(anchor="w", pady=(4, 0))

sub_price = tk.Label(sub_frame, text="", bg=CARD, fg=INK, font=(F, 11, "bold"), anchor="w",
                     justify="left", wraplength=570)
sub_price.pack(anchor="w")
sub_info = tk.Label(sub_frame, text="", bg=CARD, fg=TEXT2, font=(F, 9), anchor="w")
sub_info.pack(anchor="w")
sub_warn = tk.Label(sub_frame, text="", bg=CARD, fg=AMBER, font=(F, 9), anchor="w", justify="left",
                    wraplength=570)
sub_warn.pack(anchor="w")

net_rows = {}
for key, title in (("kit", "Phishing kit izləri"), ("linked", "Bağlı saytlar"), ("cf", "Cloudflare"),
                   ("reg", "Şirkət reyestri (UK)"), ("rev", "Rəylərdə şikayətlər")):
    row = tk.Frame(net_frame, bg=CARD)
    row.pack(fill="x", anchor="w", pady=(0, 3))
    tk.Label(row, text=title, bg=CARD, fg=TEXT2, font=(F, 8, "bold"), width=18, anchor="nw").pack(side="left", anchor="n")
    v = tk.Label(row, text="—", bg=CARD, fg=INK, font=(F, 9), anchor="w", justify="left", wraplength=440)
    v.pack(side="left", anchor="w")
    net_rows[key] = v

# bottom
bottom = tk.Frame(main, bg=BG)
bottom.pack(fill="x", padx=24, pady=(14, 0))
pdf_btn = tk.Button(bottom, text="⭳  PDF report yüklə", font=(F, 10, "bold"), bg=CARD, fg=ABB,
                    relief="flat", bd=0, highlightthickness=1, highlightbackground=ABB,
                    activebackground=ABB_TINT, activeforeground=ABB, disabledforeground=MUTED,
                    cursor="hand2", padx=16, pady=7, state="disabled", command=make_pdf)
pdf_btn.pack(side="left")
hover(pdf_btn, CARD, ABB_TINT)
hist_btn = tk.Button(bottom, text="⟲  Tarixçə", font=(F, 10, "bold"), bg=CARD, fg=ABB,
                     relief="flat", bd=0, highlightthickness=1, highlightbackground=ABB,
                     activebackground=ABB_TINT, activeforeground=ABB, cursor="hand2", padx=16, pady=7,
                     command=open_history)
hist_btn.pack(side="left", padx=(8, 0))
hover(hist_btn, CARD, ABB_TINT)
watch_btn = tk.Button(bottom, text="👁  Nəzarətə al", font=(F, 10, "bold"), bg=CARD, fg=ABB,
                      relief="flat", bd=0, highlightthickness=1, highlightbackground=ABB,
                      activebackground=ABB_TINT, activeforeground=ABB, disabledforeground=MUTED,
                      cursor="hand2", padx=14, pady=7, state="disabled", command=toggle_watch)
watch_btn.pack(side="left", padx=(8, 0))
hover(watch_btn, CARD, ABB_TINT)
list_btn = tk.Button(bottom, text="Nəzarət siyahısı (0)", font=(F, 9, "underline"), bg=BG, fg=ABB,
                     relief="flat", bd=0, activebackground=BG, activeforeground=ABB_DARK, cursor="hand2",
                     command=open_watchlist)
list_btn.pack(side="right")
cf_btn = tk.Button(bottom, text="⚙ Cloudflare", font=(F, 9, "underline"), bg=BG, fg=ABB, relief="flat", bd=0,
                   activebackground=BG, activeforeground=ABB_DARK, cursor="hand2", command=open_cf_settings)
cf_btn.pack(side="right", padx=(0, 10))
status = tk.Label(main, text="", bg=BG, fg=TEXT2, font=(F, 9), anchor="w")
status.pack(fill="x", padx=24, pady=(8, 0))

timer_lbl = tk.Label(main, text="", bg=BG, fg=ABB_LIGHT, font=(MONO, 10, "bold"), anchor="w")
timer_lbl.pack(side="bottom", fill="x", padx=24, pady=(0, 4))
tk.Frame(foot, bg=LINE, height=1).pack(fill="x")
tk.Label(foot, text="Daxili istifadə üçün · yalnız domen və ya ad yazın · PAN, MID, müştəri məlumatı yazmayın",
         bg=BG, fg=MUTED, font=(F, 8)).pack(pady=8)

# ---------------------------------------------------------------- SOC side panel
def side_title(text):
    tk.Label(side, text=text, bg=BG, fg=MUTED, font=(F, 8, "bold"), anchor="w").pack(fill="x", pady=(0, 6))


side_title("NÖVBƏ  ·  BU GÜN")
stats = tk.Frame(side, bg=BG)
stats.pack(fill="x")
stat_lbls = {}
for i, (key, label, col) in enumerate((("total", "Yoxlanıb", INK), ("phish", "Phishing", RED),
                                       ("susp", "Şübhəli", AMBER), ("watch", "Nəzarətdə", ABB_LIGHT))):
    box = tk.Frame(stats, bg=CARD, highlightthickness=1, highlightbackground=LINE)
    box.grid(row=i // 2, column=i % 2, sticky="nsew", padx=(0 if i % 2 == 0 else 8, 0), pady=(0, 8))
    stats.columnconfigure(i % 2, weight=1)
    tk.Label(box, text=label, bg=CARD, fg=TEXT2, font=(F, 8), anchor="w").pack(anchor="w", padx=10, pady=(7, 0))
    v = tk.Label(box, text="0", bg=CARD, fg=col, font=(FD, 22, "bold"), anchor="w")
    v.pack(anchor="w", padx=10, pady=(0, 6))
    stat_lbls[key] = v

side_title("SON YOXLAMALAR")
feed = tk.Frame(side, bg=BG)
feed.pack(fill="both", expand=True)


def rerun(domain):
    ph_in(None)
    entry.delete(0, "end")
    entry.insert(0, domain)
    start()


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
    for w in feed.winfo_children():
        w.destroy()
    if not recs:
        tk.Label(feed, text="Hələ yoxlama yoxdur", bg=BG, fg=MUTED, font=(F, 9)).pack(anchor="w")
        return
    for r in recs[:9]:
        v = (r.get("verdict") or "").split()
        color, tint, label, _ = THEME.get(v[0] if v else "", (TEXT2, CARD, "?", ""))
        row_ = tk.Frame(feed, bg=CARD, highlightthickness=1, highlightbackground=LINE, cursor="hand2")
        row_.pack(fill="x", pady=(0, 5))
        tk.Frame(row_, bg=color, width=3).pack(side="left", fill="y")
        inner = tk.Frame(row_, bg=CARD, cursor="hand2")
        inner.pack(side="left", fill="x", expand=True, padx=8, pady=4)
        top = tk.Frame(inner, bg=CARD)
        top.pack(fill="x")
        tk.Label(top, text=f"{label} {r.get('score', '')}", bg=CARD, fg=color, font=(F, 9, "bold")).pack(side="left")
        try:
            hhmm = dt.datetime.fromisoformat(r["ts"]).strftime("%H:%M" if r["ts"].startswith(today) else "%d.%m")
        except Exception:
            hhmm = ""
        tk.Label(top, text=hhmm, bg=CARD, fg=MUTED, font=(MONO, 8)).pack(side="right")
        tk.Label(inner, text=(r.get("domain") or r.get("input") or "")[:36], bg=CARD, fg=INK, font=(F, 9),
                 anchor="w").pack(fill="x")
        for w in (row_, inner, top, *inner.winfo_children(), *top.winfo_children()):
            w.bind("<Button-1>", lambda e, d=r.get("domain") or r.get("input"): rerun(d))
            w.bind("<Enter>", lambda e, f=row_: f.config(highlightbackground=ABB))
            w.bind("<Leave>", lambda e, f=row_: f.config(highlightbackground=LINE))


def tick_clock():
    clock_lbl.config(text=dt.datetime.now().strftime("%d.%m.%Y  %H:%M:%S"))
    live.config(fg=GREEN if int(time.time()) % 2 else "#2E9E5B")
    root.after(1000, tick_clock)


refresh_side()
tick_clock()

entry.focus_set()
update_watch_count()
refresh_watch_notice()
root.after(2000, periodic)              # updates + due watchlist checks, then every hour
root.mainloop()
