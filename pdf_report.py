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
    facts = "".join(f"<tr><td>{e(k)}</td><td>{e(str(v))}</td></tr>" for k, v in s["facts"])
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
        steps = "".join(f"<li>{e(x)}</li>" for x in pm["steps"])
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
@page {{ size: A4; margin: 16mm 16mm 14mm; }}
* {{ box-sizing: border-box; }}
body {{ font-family: "Segoe UI", Arial, sans-serif; color: #0f172a; font-size: 10pt; margin: 0; }}
.head {{ display: flex; justify-content: space-between; align-items: flex-end;
        border-bottom: 3px solid #0056C1; padding-bottom: 8px; }}
.brand {{ font-size: 17pt; font-weight: 700; letter-spacing: -.3px; }}
.brand span {{ color: #0056C1; }}
.sub {{ color: #64748b; font-size: 9pt; }}
.meta {{ text-align: right; color: #475569; font-size: 9pt; line-height: 1.5; }}
.target {{ margin: 16px 0 4px; font-size: 9pt; color: #64748b; text-transform: uppercase; letter-spacing: .6px; }}
.domain {{ font-size: 19pt; font-weight: 700; }}
.input {{ color: #64748b; font-size: 9.5pt; }}
.found {{ margin-top: 6px; font-size: 9pt; color: #92400e; background: #fffbeb; border: 1px solid #fde68a;
          border-radius: 6px; padding: 5px 8px; }}
.verdict {{ margin: 14px 0; display: flex; align-items: center; gap: 16px; background: {tint};
            border: 1.5px solid {color}; border-radius: 12px; padding: 14px 18px; }}
.badge {{ width: 46px; height: 46px; border-radius: 50%; background: {color}; color: #fff;
          font-size: 24pt; font-weight: 700; display: flex; align-items: center; justify-content: center; }}
.vt {{ font-size: 20pt; font-weight: 800; color: {color}; line-height: 1.1; }}
.vs {{ color: #475569; font-size: 9.5pt; }}
.score {{ margin-left: auto; text-align: center; }}
.score b {{ display: block; font-size: 22pt; color: {color}; line-height: 1; }}
.score span {{ font-size: 8pt; color: #64748b; text-transform: uppercase; letter-spacing: .5px; }}
h2 {{ font-size: 10pt; text-transform: uppercase; letter-spacing: .7px; color: #334155;
      margin: 16px 0 6px; border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; }}
ul {{ margin: 0; padding-left: 18px; }} li {{ margin: 3px 0; }}
table {{ width: 100%; border-collapse: collapse; }}
td {{ padding: 3px 8px; border-bottom: 1px solid #f1f5f9; vertical-align: top; }}
td:first-child {{ width: 34%; color: #64748b; }}
tr:nth-child(even) td {{ background: #f8fafc; }}
.pill {{ display: inline-block; padding: 2px 10px; border-radius: 999px; font-weight: 600; font-size: 9pt; }}
.low {{ background: #dcfce7; color: #166534; }} .mid {{ background: #fef3c7; color: #92400e; }}
.high {{ background: #fee2e2; color: #991b1b; }}
.rec {{ background: #E8F1FC; border-left: 4px solid #0056C1; padding: 8px 12px; border-radius: 4px; }}
.sign {{ margin-top: 22px; display: flex; gap: 40px; font-size: 9pt; color: #475569; }}
.sign div {{ flex: 1; border-top: 1px solid #94a3b8; padding-top: 4px; }}
.muted {{ color: #94a3b8; font-size: 8.5pt; margin-top: 6px; }}
.analyst {{ margin-top: 10px; background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 6px; padding: 7px 10px; }}
.subt th {{ text-align: left; font-weight: 600; font-size: 9pt; color: #fff; background: #0056C1; padding: 5px 8px; }}
.subt td:first-child {{ width: auto; color: #0f172a; }}
.subt .src {{ color: #64748b; font-size: 9pt; }}
.kv {{ margin-top: 6px; }} .kv ul {{ margin: 2px 0 0; }}
.flow {{ margin: 6px 0 0; padding-left: 20px; }} .flow li {{ margin: 2px 0; }}
.hint {{ margin-top: 4px; font-size: 9pt; color: #0056C1; }}
.page2 {{ page-break-before: always; }}
.page2 img {{ width: 100%; border: 1px solid #cbd5e1; border-radius: 6px; margin-top: 6px; }}
.foot {{ margin-top: 14px; color: #94a3b8; font-size: 8pt; border-top: 1px solid #e2e8f0; padding-top: 6px; }}
</style></head><body>
<div class="head">
  <div><div class="brand">Merchant <span>Check</span></div><div class="sub">ABB Anti-Fraud · Sayt / merchant yoxlama reportu</div></div>
  <div class="meta">Tarix: {now}<br>Report №: MC-{dt.datetime.now():%Y%m%d-%H%M%S}</div>
</div>
<div class="target">Yoxlanan merchant</div>
<div class="domain">{e(s["domain"])}</div>
<div class="input">Daxil edilən: {e(s["input"])}</div>
{found}
<div class="verdict">
  <div class="badge">{icon}</div>
  <div><div class="vt">{label}</div><div class="vs">{e(risk_word)}</div></div>
  <div class="score"><b>{s["score"]}</b><span>risk score</span></div>
</div>
<div>Dispute riski: <span class="pill {dispute_cls}">{e(s["dispute"])}</span></div>
<h2>Əsas səbəblər</h2><ul>{reasons}</ul>
<h2>Əsas faktlar</h2><table>{facts}</table>
{pay}
{sub}
{net}
<h2>Tövsiyə</h2><div class="rec">{e(s["rec"])}</div>
{analyst}
{failed}
<div class="sign"><div>Yoxlayan analitik</div><div>Tarix / imza</div></div>
<div class="foot">Avtomatik analiz (Merchant Check). Son qərarı analitik verir. Daxili sistemlər (Safer Payments, Way4) ayrıca yoxlanmalıdır.
Score: 0–29 REAL · 30–59 ŞÜBHƏLİ · 60+ PHISHING.</div>
{shot}
</body></html>"""


def save_pdf(summary, out_dir=None):
    """Returns the path of the created PDF (or HTML if Edge is not available)."""
    out_dir = Path(out_dir) if out_dir else reports_dir()
    safe = re.sub(r"[^A-Za-z0-9.\-]", "_", summary["domain"])
    base = out_dir / f"MerchantCheck_{safe}_{dt.datetime.now():%Y%m%d_%H%M}"
    page = build_html(summary)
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
