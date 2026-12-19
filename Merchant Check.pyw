"""
Merchant Check — korporativ pəncərə (ABB rəngləri).
Sayt, descriptor və ya merchant adını yaz, Enter bas, nəticəni gör.
"PDF report" qısa reportu Downloads\\Merchant Reports qovluğuna saxlayır.
Yalnız domen / ad yoxlanır — PAN / MID / müştəri məlumatı yazmayın.
"""
import ctypes
import os
import sys
import threading
import tkinter as tk
from tkinter import ttk
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from merchant_check import analyze, STEP_NAMES  # noqa: E402
from pdf_report import save_pdf  # noqa: E402
import history  # noqa: E402

try:                                    # sharp text on high-DPI screens
    ctypes.windll.shcore.SetProcessDpiAwareness(1)
except Exception:
    pass

# ABB palette (from abb-bank.az: theme-color #0056C1)
ABB = "#0056C1"
ABB_DARK = "#134FC2"
ABB_DEEP = "#003F8F"
ABB_LIGHT = "#58A5EB"
ABB_TINT = "#E8F1FC"
BG = "#F3F4F6"
CARD = "#FFFFFF"
INK = "#111827"
TEXT2 = "#4B5563"
MUTED = "#9CA3AF"
LINE = "#E5E7EB"
GREEN, AMBER, RED = "#1D8A4A", "#C77700", "#D92D3A"
THEME = {  # color, tint, label, word
    "✅": (GREEN, "#E7F6EC", "REAL", "aşağı risk"),
    "⚠️": (AMBER, "#FEF4E2", "ŞÜBHƏLİ", "əlavə yoxlama lazımdır"),
    "❌": (RED, "#FDECEE", "PHISHING", "yüksək risk"),
}
F = "Segoe UI"
state = {"check": None, "busy": False, "raw": "", "prev": []}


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
    if not raw or ph["on"] or state["busy"]:
        return
    if history.looks_like_pan(raw):
        set_result(RED, THEME["❌"][1], "Kart nömrəsi yazmayın",
                   "Yazılan mətndə 13–19 rəqəmli nömrə var. Yalnız sayt və ya merchant adı yazın.")
        entry.delete(0, "end")
        return
    try:
        prev = history.find(raw)
    except Exception:
        prev = []
    state.update(check=None, busy=True, raw=raw, prev=prev)
    show_prev(prev, None)
    check_btn.config(state="disabled", bg=ABB_LIGHT)
    pdf_btn.config(state="disabled")
    status.config(text="")
    set_result(ABB, ABB_TINT, "Yoxlanır…", "Analiz təxminən 1 dəqiqə çəkir")
    set_tiles([(n, "…", MUTED) for n, _, _ in tile_values_empty()])
    details.pack_forget()
    progress.pack(fill="x", padx=24, pady=(0, 6), before=result)
    progress.start(12)
    threading.Thread(target=work, args=(raw,), daemon=True).start()


def tile_values_empty():
    return [("Domen yaşı", "—", MUTED), ("Phishing bazaları", "—", MUTED),
            ("Brend təqlidi", "—", MUTED), ("Kart / OTP forması", "—", MUTED)]


def on_step(name):
    root.after(0, lambda: sub_lbl.config(text=f"Yoxlanır: {STEP_NAMES.get(name, name)}"))


def work(raw):
    try:
        c = analyze(raw, deep=True, on_step=on_step)
        err = None
    except Exception as e:
        c, err = None, str(e)
    root.after(0, show, c, err)


def show(c, err):
    state["busy"] = False
    progress.stop()
    progress.pack_forget()
    check_btn.config(state="normal", bg=ABB)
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
    pdf_btn.config(state="normal")
    entry.select_range(0, "end")
    entry.focus_set()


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
    q = tk.Entry(top, font=(F, 10), relief="flat", highlightthickness=1, highlightbackground="#C9D3DF")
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
    if not p and not s.get("detected"):
        details.pack_forget()
        return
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
    select_tab("pay")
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
root.title("Merchant Check — ABB Anti-Fraud")
root.configure(bg=BG)
root.geometry("680x820")
root.minsize(640, 640)

# header
head = tk.Frame(root, bg=ABB, height=64)
head.pack(fill="x")
head.pack_propagate(False)
tk.Label(head, text="Merchant Check", bg=ABB, fg="white", font=(F, 16, "bold")).pack(side="left", padx=(24, 0))
tk.Label(head, text="ABB  ·  Anti-Fraud", bg=ABB, fg="#CFE3FA", font=(F, 10)).pack(side="right", padx=24)
tk.Frame(root, bg=ABB_LIGHT, height=3).pack(fill="x")

# input
card = tk.Frame(root, bg=CARD, highlightthickness=1, highlightbackground=LINE)
card.pack(fill="x", padx=24, pady=(18, 12))
tk.Label(card, text="Sayt, descriptor və ya merchant adı", bg=CARD, fg=TEXT2,
         font=(F, 9)).pack(anchor="w", padx=16, pady=(12, 4))
row = tk.Frame(card, bg=CARD)
row.pack(fill="x", padx=16, pady=(0, 14))
wrap = tk.Frame(row, bg=CARD, highlightthickness=1, highlightbackground="#C9D3DF", highlightcolor=ABB)
wrap.pack(side="left", fill="x", expand=True)
entry = tk.Entry(wrap, font=(F, 12), relief="flat", bg=CARD, fg=INK, insertbackground=INK)
entry.pack(fill="x", ipady=7, padx=8)
check_btn = tk.Button(row, text="Yoxla", font=(F, 11, "bold"), bg=ABB, fg="white", relief="flat", bd=0,
                      activebackground=ABB_DEEP, activeforeground="white", disabledforeground="white",
                      cursor="hand2", padx=24, pady=6, command=start)
check_btn.pack(side="left", padx=(10, 0))
hover(check_btn, ABB, ABB_DARK)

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

# progress
style = ttk.Style()
style.theme_use("clam")
style.configure("ABB.Horizontal.TProgressbar", troughcolor=LINE, background=ABB, bordercolor=LINE,
                lightcolor=ABB, darkcolor=ABB, thickness=4)
progress = ttk.Progressbar(root, mode="indeterminate", style="ABB.Horizontal.TProgressbar")

# result card with colored left strip
result = tk.Frame(root, bg=CARD, highlightthickness=1, highlightbackground=LINE)
result.pack(fill="x", padx=24)
res_strip = tk.Frame(result, bg=LINE, width=6)
res_strip.pack(side="left", fill="y")
res_body = tk.Frame(result, bg=CARD)
res_body.pack(side="left", fill="both", expand=True)
verdict_lbl = tk.Label(res_body, text="Hazırdır", font=(F, 19, "bold"), bg=CARD, fg=ABB, anchor="w")
verdict_lbl.pack(anchor="w", padx=16, pady=(14, 0))
sub_lbl = tk.Label(res_body, text="Saytı və ya adı yazıb Enter basın", font=(F, 9), bg=CARD, fg=TEXT2,
                   anchor="w", justify="left", wraplength=520)
sub_lbl.pack(anchor="w", padx=16, pady=(2, 14))
prev_lbl = tk.Label(root, text="", bg=BG, fg=TEXT2, font=(F, 9), anchor="w", justify="left", wraplength=620)
prev_lbl.pack(fill="x", padx=26, pady=(4, 0))

# fact tiles
grid = tk.Frame(root, bg=BG)
grid.pack(fill="x", padx=24, pady=(12, 0))
tiles = []
for i, (name, val, col) in enumerate(tile_values_empty()):
    t = tk.Frame(grid, bg=CARD, highlightthickness=1, highlightbackground=LINE)
    t.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 8, 0))
    grid.columnconfigure(i, weight=1)
    n = tk.Label(t, text=name, bg=CARD, fg=TEXT2, font=(F, 8), anchor="w")
    n.pack(anchor="w", padx=10, pady=(8, 0))
    v = tk.Label(t, text=val, bg=CARD, fg=col, font=(F, 13, "bold"), anchor="w")
    v.pack(anchor="w", padx=10, pady=(0, 8))
    tiles.append((v, n))

# details card: payment system / subscription (tabs)
details = tk.Frame(root, bg=CARD, highlightthickness=1, highlightbackground=LINE)
tabbar = tk.Frame(details, bg=ABB_TINT)
tabbar.pack(fill="x")
pay_frame = tk.Frame(details, bg=CARD)
sub_frame = tk.Frame(details, bg=CARD)
tabs = {}
for key, label, frame in (("pay", "Ödəniş sistemi və axın", pay_frame), ("sub", "Abunəlik", sub_frame)):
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

# bottom
bottom = tk.Frame(root, bg=BG)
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
for color, tint, label, _ in THEME.values():
    tk.Label(bottom, text=f" {label} ", bg=tint, fg=color, font=(F, 8, "bold"),
             padx=6, pady=2).pack(side="right", padx=(6, 0))
status = tk.Label(root, text="", bg=BG, fg=TEXT2, font=(F, 9), anchor="w")
status.pack(fill="x", padx=24, pady=(8, 0))

foot = tk.Frame(root, bg=BG)
foot.pack(side="bottom", fill="x")
tk.Frame(foot, bg=LINE, height=1).pack(fill="x")
tk.Label(foot, text="Daxili istifadə üçün · yalnız domen və ya ad yazın · PAN, MID, müştəri məlumatı yazmayın",
         bg=BG, fg=MUTED, font=(F, 8)).pack(pady=8)

entry.focus_set()
root.mainloop()
