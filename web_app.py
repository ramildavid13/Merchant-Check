"""Merchant Check in the browser: the same engine as the desktop app, served as a web page.

Today it runs on this computer (http://127.0.0.1:8765). Later the same file runs on a server
inside the bank network:   python web_app.py --host 0.0.0.0 --port 8765 --allow merchantcheck.bank.local

Only standard Python is used. The page never builds HTML from site data (everything is shown as
text), so a phishing page cannot inject anything into the analyst's browser.
"""
import argparse
import json
import re
import shutil
import sys
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import applog  # noqa: E402
import history  # noqa: E402
from merchant_check import analyze, STEP_NAMES, extract_domain  # noqa: E402
from netsafe import looks_like_pan  # noqa: E402

PAGE = HERE / "web" / "index.html"
MAX_RUNNING = 4                    # checks at the same time (each one may start a headless Edge)
KEEP_S = 2 * 3600                  # finished jobs are forgotten after 2 hours
MAX_INPUT = 300

_jobs = {}
_jobs_lock = threading.Lock()
_slots = threading.BoundedSemaphore(MAX_RUNNING)
WORK = Path(tempfile.mkdtemp(prefix="mc_web_"))


def _job_dir(jid):
    d = WORK / jid
    d.mkdir(exist_ok=True)
    return d


def _forget_old():
    now = time.time()
    with _jobs_lock:
        old = [k for k, j in _jobs.items() if j["done_at"] and now - j["done_at"] > KEEP_S]
        for k in old:
            _jobs.pop(k, None)
    for k in old:
        shutil.rmtree(WORK / k, ignore_errors=True)


def _best_by_name(raw, job):
    """Merchant name typed: the best match of the name search is checked (like the desktop app)."""
    try:
        import tools
        _, res = tools.smart_search(raw)
    except Exception:
        res = []
    if res:
        job["found_from"] = raw
        return res[0]["domain"]
    return raw                      # analyze() still tries to find the site by the name itself


def _tiles(c):
    """The 4 tiles of the desktop app (same rules as tile_values there). Colour = a name, the page picks the shade."""
    d = c.data
    age = d.get("age_days")
    age_txt = (f"{age / 365:.1f} il" if age >= 365 else f"{age} gün") if age is not None else "—"
    age_col = "red" if age is not None and age < 30 else "amber" if age is not None and age < 180 else "blue"
    try:
        created = d.get("created")
        age_sub = f"yaradılıb {created:%d.%m.%Y}" if age is not None and age < 365 else f"yaradılıb {created:%Y}"
    except Exception:
        age_sub = "WHOIS məlumatı yoxdur"
    hits = list(d.get("feed_hits") or [])
    for flag, name in (("gsb_bad", "Google"), ("abusech_bad", "abuse.ch"), ("otx_bad", "OTX")):
        if d.get(flag):
            hits.append(name)
    loaded = d.get("feed_hits") is not None
    feed_txt, feed_col = ("var", "red") if hits else ("təmiz", "green") if loaded else ("—", "muted")
    n_bases = 2 + sum(1 for k in ("Təhdid bazaları (abuse.ch)", "Google Safe Browsing", "AlienVault OTX") if k in c.deep)
    feed_sub = ", ".join(hits)[:26] if hits else f"{n_bases} bazada yoxdur" if loaded else "yüklənmədi"
    brand_bad = any(k in t for _, t in c.findings for k in ("Brend təqlidi", "bank / scheme", "favicon", "3-D Secure"))
    if "card_otp" in d.get("counted", set()):
        form = ("kart + OTP", "red", "kart və OTP sahəsi var")
    elif d.get("own_card_form"):
        form = ("kart", "amber", "saytın öz kart forması var")
    elif d.get("dom") or d.get("html"):
        form = ("yoxdur", "green", "kart sahəsi tapılmadı")
    else:
        form = ("—", "muted", "səhifə oxunmadı")
    return [["Domen yaşı", age_txt, age_col, age_sub], ["Phishing bazaları", feed_txt, feed_col, feed_sub],
            ["Brend təqlidi", "var" if brand_bad else "yoxdur", "red" if brand_bad else "green",
             "brend təqlidi əlaməti" if brand_bad else "oxşar brend tapılmadı"], ["Kart/OTP forması", *form]]


def _safe_tiles(c):
    try:
        return _tiles(c)
    except Exception:
        applog.error("[web] göstərici kartları hesablanmadı", True, kind="check")
        return []


def _step(job, name):
    """Live checklist like the desktop app: "rdap" = running, "rdap:done" = finished."""
    key = name.split(":")[0]
    job["steps"][key] = [STEP_NAMES.get(key, key), name.endswith(":done")]


def _run(jid, raw, save_history):
    job = _jobs[jid]
    with _slots:
        job["state"] = "running"
        t0 = time.perf_counter()
        try:
            target = raw
            if extract_domain(raw) is None:
                _step(job, "find_domain")
                target = _best_by_name(raw, job)
                _step(job, "find_domain:done")
            c = analyze(target, deep=True, on_step=lambda k: _step(job, k), cancel=job["cancel"])
            if c is None:
                job.update(state="error", error="Sayt tapılmadı. Domeni özünüz yazın, məs. wolt.com")
            else:
                if job.get("found_from") and not getattr(c, "found_by_name", None):
                    c.found_by_name = job["found_from"]
                    c.notes.append(f"Sayt ada görə tapıldı: \"{job['found_from']}\" → {c.domain}. "
                                   "Düzgün sayt olduğunu yoxlayın.")
                s = c.summary()
                job["check"] = c
                job["result"] = {
                    "domain": s["domain"], "verdict": s["verdict"], "score": s["score"],
                    "dispute": s["dispute"], "found_by_name": s.get("found_by_name"),
                    "reasons": s["reasons"], "facts": [list(f) for f in s["facts"]],
                    "rec": s["rec"], "failed": list(getattr(c, "failed", []) or []),
                    "notes": list(getattr(c, "notes", []) or []),
                    "shot": bool(s.get("screenshot") and Path(s["screenshot"]).exists()),
                    "secs": round(time.perf_counter() - t0, 1),
                    "tiles": _safe_tiles(c),
                }
                job["shot_path"] = s.get("screenshot")
                job["state"] = "done"
                applog.info("check", f"[web] {c.domain} · {c.verdict} · score {c.total} · giriş: {raw[:80]}")
                if save_history:
                    try:
                        history.add(c, f"[web] {raw}")
                    except Exception:
                        applog.error(f"Tarixçəyə yazılmadı: {c.domain}", True, kind="check")
        except Exception as e:
            applog.error(f"[web] Yoxlama alınmadı: {raw[:120]}", True, kind="check")
            job.update(state="error", error=f"Yoxlama alınmadı: {str(e)[:150]}")
        finally:
            job["done_at"] = time.time()


class Handler(BaseHTTPRequestHandler):
    server_version = "MerchantCheck"
    timeout = 30                    # a client that stops sending mid-request does not keep a thread forever
    allowed_hosts = {"127.0.0.1", "localhost"}
    save_history = True

    def log_message(self, fmt, *args):          # no console spam; errors go to app.log
        pass

    # ---- helpers
    def _host_ok(self):
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]").lower()
        return host in self.allowed_hosts      # blocks DNS-rebinding pages that point a name at us

    def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if "Cache-Control" not in (extra or {}):
            self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                         "script-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'none'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _job(self, q):
        jid = (q.get("id") or [""])[0]
        if not re.fullmatch(r"[0-9a-f]{32}", jid):
            return None
        return _jobs.get(jid)

    # ---- routes
    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (ConnectionError, TimeoutError):
            pass
        except Exception:                       # never a dropped connection without an answer
            applog.error("[web] sorğu xətası", True, kind="error")
            try:
                self._send(500, {"error": "Daxili xəta"})
            except Exception:
                pass

    def do_GET(self):
        if not self._host_ok():
            return self._send(403, {"error": "host"})
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path in ("/", "/index.html"):
            return self._send(200, PAGE.read_bytes(), "text/html; charset=utf-8")
        if u.path == "/favicon.ico":
            return self._send(200, (HERE / "merchant_check.ico").read_bytes(), "image/x-icon")
        if u.path in ("/fonts/IBMPlexSans-Regular.ttf", "/fonts/IBMPlexSans-Medium.ttf",
                      "/fonts/IBMPlexSans-SemiBold.ttf", "/fonts/IBMPlexMono-Regular.ttf"):
            return self._send(200, (HERE / u.path.rsplit("/", 1)[1]).read_bytes(), "font/ttf",
                              {"Cache-Control": "max-age=86400"})
        job = self._job(q)
        if u.path == "/api/job":
            if not job:
                return self._send(404, {"error": "Yoxlama tapılmadı"})
            return self._send(200, {"state": job["state"], "steps": list(job["steps"].values())[:60],
                                    "result": job.get("result"), "error": job.get("error")})
        if u.path == "/api/shot":
            p = job and job.get("shot_path")
            if p and Path(p).exists():
                return self._send(200, Path(p).read_bytes(), "image/png")
            return self._send(404, {"error": "Şəkil yoxdur"})
        if u.path == "/api/pdf":
            if not job or job.get("state") != "done":
                return self._send(404, {"error": "Nəticə yoxdur"})
            try:
                import pdf_report
                path = Path(pdf_report.save_pdf(job["check"].summary(), _job_dir(self._job_id(q))))
            except Exception:
                applog.error("[web] PDF yaradılmadı", True, kind="pdf")
                return self._send(500, {"error": "PDF yaradılmadı"})
            ctype = "application/pdf" if path.suffix == ".pdf" else "text/html; charset=utf-8"
            name = re.sub(r"[^A-Za-z0-9._-]", "_", path.name)
            return self._send(200, path.read_bytes(), ctype,
                              {"Content-Disposition": f'attachment; filename="{name}"'})
        return self._send(404, {"error": "yoxdur"})

    def _job_id(self, q):
        return (q.get("id") or [""])[0]

    def do_POST(self):
        if not self._host_ok():
            return self._send(403, {"error": "host"})
        # a custom header cannot be sent by another site without our permission (we never give it)
        if self.headers.get("X-MC") != "1":
            return self._send(403, {"error": "forbidden"})
        u = urlparse(self.path)
        try:
            n = min(int(self.headers.get("Content-Length") or 0), 4096)
            data = json.loads(self.rfile.read(n) or b"{}")
        except (ValueError, OSError):
            return self._send(400, {"error": "Sorğu oxunmadı"})
        if not isinstance(data, dict):
            return self._send(400, {"error": "Sorğu oxunmadı"})
        if u.path == "/api/check":
            raw = str(data.get("q") or "").strip()[:MAX_INPUT]
            if not raw:
                return self._send(400, {"error": "Sayt və ya merchant adı yazın"})
            if looks_like_pan(raw):         # a card number never leaves this request
                return self._send(400, {"error": "Kart nömrəsi yazmayın. Yalnız sayt və ya merchant adı yazın.",
                                        "pan": True})
            _forget_old()
            jid = uuid.uuid4().hex
            with _jobs_lock:
                _jobs[jid] = {"state": "queued", "steps": {}, "cancel": threading.Event(), "done_at": None}
            threading.Thread(target=_run, args=(jid, raw, self.save_history), daemon=True).start()
            return self._send(200, {"id": jid})
        if u.path == "/api/cancel":
            jid = data.get("id")
            job = _jobs.get(jid) if isinstance(jid, str) else None
            if job:
                job["cancel"].set()
            return self._send(200, {"ok": True})
        return self._send(404, {"error": "yoxdur"})


def main(argv=None):
    ap = argparse.ArgumentParser(description="Merchant Check web")
    ap.add_argument("--host", default="127.0.0.1", help="127.0.0.1 = only this computer")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--allow", action="append", default=[],
                    help="extra host name the browser uses for this server (can repeat)")
    ap.add_argument("--no-history", action="store_true", help="do not write checks to the history")
    ap.add_argument("--open", action="store_true", help="open the page in the default browser")
    a = ap.parse_args(argv)
    applog.setup()
    Handler.allowed_hosts = {"127.0.0.1", "localhost", *(h.lower() for h in a.allow)}
    if a.host not in ("127.0.0.1", "localhost"):
        Handler.allowed_hosts.add(a.host.lower())
    Handler.save_history = not a.no_history
    url = f"http://{'127.0.0.1' if a.host in ('0.0.0.0', '') else a.host}:{a.port}/"
    try:
        srv = ThreadingHTTPServer((a.host, a.port), Handler)
    except OSError:                         # already running (second double-click): just show the page
        if a.open:
            import webbrowser
            webbrowser.open(url)
            return
        raise
    srv.daemon_threads = True
    applog.info("start", f"[web] server açıldı: {url}")
    print(f"Merchant Check web: {url}", flush=True)
    if a.open:
        import webbrowser
        threading.Timer(0.5, webbrowser.open, args=(url,)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        shutil.rmtree(WORK, ignore_errors=True)


if __name__ == "__main__":
    main()
