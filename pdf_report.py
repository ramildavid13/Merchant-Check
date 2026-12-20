"""
Qısa bir səhifəlik PDF report.
HTML hazırlayır və Windows-da olan Microsoft Edge ilə PDF-ə çevirir (əlavə proqram lazım deyil).
"""
import datetime as dt
import html
import os
import re
import subprocess
import tempfile
from pathlib import Path

EDGE_PATHS = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\Edge\Application\msedge.exe"),
]
THEME = {"✅": ("#16a34a", "#f0fdf4", "REAL"), "⚠️": ("#d97706", "#fffbeb", "ŞÜBHƏLİ"),
         "❌": ("#dc2626", "#fef2f2", "PHISHING / FRAUD")}


def reports_dir():
    d = Path.home() / "Downloads" / "Merchant Reports"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _font_css():
    """Embeds the app font (Rubik, OFL) so the PDF looks the same on every computer."""
    import base64
    css = ""
    for weight, name in ((400, "Rubik-Regular.ttf"), (700, "Rubik-Bold.ttf")):
        f = Path(__file__).resolve().parent / name
        if f.exists():
            b64 = base64.b64encode(f.read_bytes()).decode()
            css += (f"@font-face {{ font-family: 'MCFont'; font-weight: {weight}; "
                    f"src: url(data:font/ttf;base64,{b64}) format('truetype'); }}\n")
    return css


LOGO = ('<svg width="38" height="38" viewBox="0 0 64 64"><rect x="1.5" y="1.5" width="61" height="61" rx="15" '
        'fill="#141A22" stroke="#3A4656" stroke-width="2"/><text x="32" y="36" text-anchor="middle" '
        'font-family="MCFont, Verdana" font-weight="700" font-size="22" fill="#E8EDF3">MC</text>'
        '<rect x="13" y="45" width="10" height="4" fill="#3FB97A"/><rect x="27" y="45" width="10" height="4" '
        'fill="#E3A93A"/><rect x="41" y="45" width="10" height="4" fill="#F0605A"/></svg>')


def _gauge(score, color):
    """Half-circle risk gauge (0–100; negative scores sit at 0), like the one in the app."""
    import math
    cx, cy, r = 70, 66, 54

    def pt(v):
        a = math.pi * max(0, min(100, v)) / 100
        return f"{cx - r * math.cos(a):.1f} {cy - r * math.sin(a):.1f}"

    def arc(a, b, col, op, w=11):
        return (f'<path d="M {pt(a)} A {r} {r} 0 0 1 {pt(b)}" stroke="{col}" stroke-opacity="{op}" '
                f'stroke-width="{w}" fill="none"/>')
    try:
        v = float(score)
    except Exception:
        v = 0
    segs = arc(0, 29.5, "#16a34a", .22) + arc(30.5, 59.5, "#d97706", .22) + arc(60.5, 100, "#dc2626", .22)
    live = arc(0, max(v, 1.5), color, 1) if v > 0 else ""
    return (f'<svg width="140" height="84" viewBox="0 0 140 84">{segs}{live}'
            f'<text x="{cx}" y="{cy - 6}" text-anchor="middle" font-family="MCFont, Verdana" font-weight="700" '
            f'font-size="24" fill="{color}">{score}</text><text x="{cx}" y="{cy + 12}" text-anchor="middle" '
            f'font-family="MCFont, Verdana" font-size="8" fill="#64748b" letter-spacing=".6">RISK SCORE</text></svg>')


def build_html(s):
    e = html.escape
    key = s["verdict"].split()[0]
    color, tint, label = THEME.get(key, ("#334155", "#f8fafc", s["verdict"]))
    icon = {"✅": "✓", "⚠️": "!", "❌": "✕"}.get(key, "?")
    risk_word = re.search(r"\((.*?)\)", s["verdict"])
    risk_word = risk_word.group(1) if risk_word else ""
    now = dt.datetime.now().strftime("%d.%m.%Y %H:%M")
    found = (f'<div class="found">Sayt ada görə tapıldı: «{e(s["input"])}» → <b>{e(s["domain"])}</b>'
             f' — düzgün sayt olduğunu yoxlayın</div>') if s.get("found_by_name") else ""
    reasons = "".join(f"<li>{e(r)}</li>" for r in s["reasons"])
    facts = "".join(f"<div class='fact'><span>{e(k)}</span><b>{e(str(v))}</b></div>" for k, v in s["facts"])
    dispute_cls = {"Aşağı": "low", "Orta": "mid", "Yüksək": "high"}[s["dispute"]]
    failed = (f'<div class="muted">Qeyd: {s["failed"]} yoxlama alınmadı (şəbəkə və ya servis cavab vermədi).</div>'
              if s.get("failed") else "")
    analyst = ""
    pay = ""
    pm = s.get("payment")
    if pm:
        if pm["psps"]:
            trs = "".join(f"<tr><td><b>{e(n)}</b></td><td>{e(k)}</td><td>{e(how)}</td></tr>" for n, k, how in pm["psps"])
            ptable = f"<table class='subt'><tr><th>PSP</th><th>Növ</th><th>Necə işləyir</th></tr>{trs}</table>"
        else:
            ptable = "<div class='muted'>Saytda tanınmış PSP tapılmadı.</div>"
        steps = "".join((f"<li><b class='k'>{e(x.split(': ', 1)[0])}:</b> {e(x.split(': ', 1)[1])}</li>"
                         if 0 < x.find(": ") < 60 else f"<li>{e(x)}</li>") for x in pm["steps"])
        weak = (f"<div class='muted'>Kodda adı keçir (zəif əlamət): {e(', '.join(pm['weak']))}</div>"
                if pm.get("weak") else "")
        pay = (f"<h2>Ödəniş sistemi və əməliyyat axını</h2>{ptable}{weak}"
               f"<ol class='flow'>{steps}</ol><div class='hint'>{e(pm['check'])}</div>")
    net = ""
    if s.get("linked"):
        def status(r):
            if r["feed"]:
                return f"<b style='color:#D92D3A'>phishing bazasında ({e(r['feed'])})</b>"
            if r["malicious"]:
                return "<b style='color:#D92D3A'>urlscan: malicious</b>"
            return "brend / tələ sözü" if r["bait"] else "—"
        trs = "".join(f"<tr><td><b>{e(r['domain'])}</b></td><td>{e(', '.join(r['why']))}</td><td>{status(r)}</td></tr>"
                      for r in s["linked"][:12])
        net = (f"<h2>Bağlı saytlar (eyni SSL / IP / JS kodu)</h2><table class='subt'><tr><th>Domen</th><th>Əlaqə</th>"
               f"<th>Status</th></tr>{trs}</table>")
    sub = ""
    sb = s.get("subscription") or {}
    if sb.get("detected"):
        rows = []
        for p in sb.get("plans", []):
            if p["trial"]:
                kind = "Trial" + (f" ({p['trial_days']} gün)" if p.get("trial_days") else "")
                rows.append((kind, p["price"], "bir dəfə", "—", p["src"]))
            else:
                monthly = f"{p['price']}" if p["period"] == "ay" else (
                    f"~{p['price'][0]}{p['monthly']:,.2f}" if p.get("monthly") else "—")
                rows.append(("Abunəlik", p["price"], p["period"] or "—", monthly, p["src"]))
        trs = "".join(f"<tr><td>{e(a)}</td><td><b>{e(b)}</b></td><td>{e(c)}</td><td><b>{e(d)}</b></td>"
                      f"<td class='src'>{e(f)}</td></tr>" for a, b, c, d, f in rows)
        table = (f"<table class='subt'><tr><th>Növ</th><th>Qiymət</th><th>Dövr</th><th>Aylıq tutulan</th>"
                 f"<th>Mənbə</th></tr>{trs}</table>") if rows else \
            "<div class='muted'>Saytda dövrlü qiymət tapılmadı.</div>"
        iap = ""
        if sb.get("iap"):
            prices = sorted({p for _, p in sb["iap"]}, key=lambda x: float(re.sub(r"[^\d.]", "", x) or 0))
            iap = (f"<div class='kv'><b>App Store abunə qiymətləri:</b> {e(', '.join(prices))} "
                   f"<span class='muted'>(dövr App Store-da göstərilmir)</span></div>")
        info = []
        info.append("Avtomatik yenilənmə: " + ("<b>var</b>" if sb.get("auto_renew") else "göstərilməyib"))
        if sb.get("refund_days"):
            info.append(f"Refund: {sb['refund_days']} gün ərzində")
        cancel = (f"<div class='kv'><b>Ləğv qaydası:</b> {e(sb['cancel'])}</div>" if sb.get("cancel")
                  else "<div class='kv'><b>Ləğv qaydası:</b> tapılmadı</div>")
        risks = "".join(f"<li>{e(x)}</li>" for x in sb.get("signals", []))
        risks = f"<div class='kv'><b>Dispute riski əlamətləri:</b><ul>{risks}</ul></div>" if risks else ""
        sub = (f"<h2>Abunəlik və aylıq qiymətlər</h2>{table}{iap}"
               f"<div class='kv'>{' · '.join(info)}</div>{cancel}{risks}")
    shot = ""
    if s.get("screenshot") and Path(s["screenshot"]).exists():
        import base64
        b64 = base64.b64encode(Path(s["screenshot"]).read_bytes()).decode()
        shot = (f'<div class="page2"><h2>Əlavə: saytın görünüşü ({e(s["domain"])})</h2>'
                f'<img src="data:image/png;base64,{b64}">'
                f'<div class="muted">Screenshot avtomatik, izolə olunmuş brauzerdə çəkilib · {now}</div></div>')
    return f"""<!DOCTYPE html><html lang="az"><head><meta charset="utf-8">
<style>
{_font_css()}
@page {{ size: A4; margin: 0 0 12mm; }}
* {{ box-sizing: border-box; -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
body {{ font-family: MCFont, "Segoe UI", Arial, sans-serif; color: #0f172a; font-size: 9.6pt; margin: 0; line-height: 1.45; }}
.band {{ background: #0F0F14; color: #E8EDF3; padding: 14mm 16mm 9mm; display: flex; align-items: center; gap: 12px; }}
.band .t {{ font-size: 16pt; font-weight: 700; letter-spacing: -.2px; }}
.band .s {{ color: #9BA7B6; font-size: 8.5pt; }}
.band .meta {{ margin-left: auto; text-align: right; color: #9BA7B6; font-size: 8.5pt; line-height: 1.6; }}
.band .meta b {{ color: #E8EDF3; }}
.risk {{ height: 4px; display: flex; }} .risk i {{ flex: 1; }}
.wrap {{ padding: 7mm 16mm 0; }}
.target {{ font-size: 8pt; color: #64748b; text-transform: uppercase; letter-spacing: .8px; font-weight: 700; }}
.domain {{ font-size: 20pt; font-weight: 700; letter-spacing: -.3px; line-height: 1.2; }}
.input {{ color: #64748b; font-size: 9pt; }}
.found {{ margin-top: 6px; font-size: 9pt; color: #92400e; background: #fffbeb; border: 1px solid #fde68a;
          border-radius: 12px; padding: 6px 10px; }}
.verdict {{ margin: 12px 0 4px; display: flex; align-items: center; gap: 16px; background: {tint};
            border: 1px solid {color}55; border-left: 6px solid {color}; border-radius: 12px; padding: 12px 16px; }}
.badge {{ width: 40px; height: 40px; border-radius: 14px; background: {color}; color: #fff;
          font-size: 20pt; font-weight: 700; display: flex; align-items: center; justify-content: center; }}
.vt {{ font-size: 19pt; font-weight: 700; color: {color}; line-height: 1.1; }}
.vs {{ color: #475569; font-size: 9.5pt; margin-top: 2px; }}
.gauge {{ margin-left: auto; }}
h2 {{ font-size: 8.5pt; text-transform: uppercase; letter-spacing: .9px; color: #4A3AD9; font-weight: 700;
      margin: 16px 0 7px; display: flex; align-items: center; gap: 8px; }}
h2:after {{ content: ""; flex: 1; height: 1px; background: #e2e8f0; }}
ul {{ margin: 0; padding-left: 0; list-style: none; }}
ul li {{ margin: 0 0 5px; padding: 6px 10px 6px 26px; background: #f8fafc; border-radius: 12px; position: relative; }}
ul li:before {{ content: ""; position: absolute; left: 11px; top: 11px; width: 7px; height: 7px; border-radius: 50%; background: {color}; }}
.facts {{ display: grid; grid-template-columns: 1fr 1fr; gap: 6px; }}
.fact {{ border: 1px solid #e2e8f0; border-radius: 14px; padding: 7px 11px; }}
.fact span {{ display: block; font-size: 7.6pt; color: #64748b; text-transform: uppercase; letter-spacing: .5px; font-weight: 700; }}
.fact b {{ font-size: 9.6pt; }}
table {{ width: 100%; border-collapse: separate; border-spacing: 0; }}
td {{ padding: 5px 9px; border-bottom: 1px solid #f1f5f9; vertical-align: top; }}
td:first-child {{ width: 34%; color: #64748b; }}
.pill {{ display: inline-block; padding: 2px 11px; border-radius: 999px; font-weight: 700; font-size: 8.5pt; }}
.low {{ background: #dcfce7; color: #166534; }} .mid {{ background: #fef3c7; color: #92400e; }}
.high {{ background: #fee2e2; color: #991b1b; }}
.rec {{ background: #F1EFFF; border-left: 4px solid #6E5BFF; padding: 9px 13px; border-radius: 12px; }}
.sign {{ margin-top: 22px; display: flex; gap: 40px; font-size: 8.5pt; color: #475569; }}
.sign div {{ flex: 1; border-top: 1px solid #94a3b8; padding-top: 4px; }}
.muted {{ color: #94a3b8; font-size: 8.5pt; margin-top: 6px; }}
.analyst {{ margin-top: 10px; background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 12px; padding: 7px 10px; }}
.subt {{ border: 1px solid #e2e8f0; border-radius: 14px; overflow: hidden; }}
.subt th {{ text-align: left; font-weight: 700; font-size: 8pt; color: #fff; background: #4A3AD9; padding: 6px 9px;
            text-transform: uppercase; letter-spacing: .4px; }}
.subt td:first-child {{ width: auto; color: #0f172a; }}
.subt tr:last-child td {{ border-bottom: 0; }}
.subt .src {{ color: #64748b; font-size: 9pt; }}
.kv {{ margin-top: 6px; }} .kv ul li {{ background: none; padding: 1px 0 1px 16px; }} .kv ul li:before {{ left: 3px; top: 7px; width: 5px; height: 5px; }}
.flow {{ margin: 8px 0 0; padding-left: 20px; }} .flow li {{ margin: 3px 0; }}
.flow .k {{ color: #4A3AD9; }}
.hint {{ margin-top: 6px; font-size: 9pt; color: #4A3AD9; font-weight: 700; }}
.page2 {{ page-break-before: always; padding: 12mm 16mm 0; }}
.page2 img {{ width: 100%; border: 1px solid #cbd5e1; border-radius: 14px; margin-top: 6px; }}
.foot {{ margin-top: 14px; color: #94a3b8; font-size: 7.8pt; border-top: 1px solid #e2e8f0; padding-top: 6px; }}
</style></head><body>
<div class="band">{LOGO}
  <div><div class="t">Merchant Check</div><div class="s">ABB Anti-Fraud · sayt / merchant yoxlama reportu</div></div>
  <div class="meta">Tarix: <b>{now}</b><br>Report №: <b>MC-{dt.datetime.now():%Y%m%d-%H%M%S}</b></div>
</div>
<div class="risk"><i style="background:#3FB97A"></i><i style="background:#E3A93A"></i><i style="background:#F0605A"></i></div>
<div class="wrap">
<div class="target">Yoxlanan merchant</div>
<div class="domain">{e(s["domain"])}</div>
<div class="input">Daxil edilən: {e(s["input"])}</div>
{found}
<div class="verdict">
  <div class="badge">{icon}</div>
  <div><div class="vt">{label}</div><div class="vs">{e(risk_word)} · dispute riski: <span class="pill {dispute_cls}">{e(s["dispute"])}</span></div></div>
  <div class="gauge">{_gauge(s["score"], color)}</div>
</div>
<h2>Əsas səbəblər</h2><ul>{reasons}</ul>
<h2>Əsas faktlar</h2><div class="facts">{facts}</div>
{pay}
{sub}
{net}
<h2>Tövsiyə</h2><div class="rec">{e(s["rec"])}</div>
{analyst}
{failed}
<div class="sign"><div>Yoxlayan analitik</div><div>Tarix / imza</div></div>
<div class="foot">Avtomatik analiz (Merchant Check). Son qərarı analitik verir. Daxili sistemlər (Safer Payments, Way4) ayrıca yoxlanmalıdır.
Score: 0–29 REAL · 30–59 ŞÜBHƏLİ · 60+ PHISHING.</div>
</div>
{shot}
</body></html>"""


def save_pdf(summary, out_dir=None):
    """Returns the path of the created PDF (or HTML if Edge is not available)."""
    out_dir = Path(out_dir) if out_dir else reports_dir()
    safe = re.sub(r"[^A-Za-z0-9.\-]", "_", summary["domain"])
    base = out_dir / f"MerchantCheck_{safe}_{dt.datetime.now():%Y%m%d_%H%M}"
    page = build_html(summary)
    return render_pdf(page, base)


def render_pdf(page, base):
    """HTML page -> base.pdf with headless Edge (base.html when Edge is missing)."""
    edge = next((p for p in EDGE_PATHS if os.path.exists(p)), None)
    if not edge:
        path = Path(str(base) + ".html")
        path.write_text(page, encoding="utf-8")
        return path
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "report.html"
        src.write_text(page, encoding="utf-8")
        pdf = Path(str(base) + ".pdf")
        flags = 0x08000000 if os.name == "nt" else 0          # CREATE_NO_WINDOW
        subprocess.run([edge, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
                        "--print-to-pdf-no-header", f"--user-data-dir={Path(tmp) / 'edge'}",
                        f"--print-to-pdf={pdf}", src.as_uri()],
                       capture_output=True, timeout=90, creationflags=flags)
        if pdf.exists() and pdf.stat().st_size > 0:
            return pdf
    path = Path(str(base) + ".html")
    path.write_text(page, encoding="utf-8")
    return path
