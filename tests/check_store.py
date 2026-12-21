"""Tests for items 4, 5, 6, 16, 17, 18. Run by tests/run.py (or: python -I tests/check_store.py)"""
import os, sys, tempfile, json, subprocess, getpass
from pathlib import Path
sys.stdout.reconfigure(encoding="utf-8")
repo = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent).resolve(); sys.path.insert(0, str(repo))
tmp = tempfile.mkdtemp(prefix="mc_store_"); os.environ["LOCALAPPDATA"] = tmp
import netsafe, history, watch, applog, tools
R = []
def check(n, c, i=""):
    R.append(bool(c)); print(("PASS " if c else "FAIL ") + n + (f"  [{i}]" if i else ""))

# 6 PAN
for t in ["BOLT 4111111111111111", "BOLT 4111.1111.1111.1111", "BOLT 4111/1111/1111/1111",
          "BOLT 4111  1111  1111  1111", "BOLT 4111 1111 1111 1111", "4111-1111-1111-1111"]:
    check(f"6 blocked: {t!r}", netsafe.looks_like_pan(t))
for t in ["wolt.com", "ENGLISH LOLASPEAK.COM", "185.10.20.30", "+994 50 123 45 67", "2026.12.21-0800", "Order 5816"]:
    check(f"6 allowed: {t!r}", not netsafe.looks_like_pan(t))
check("6 applog masks dotted PAN", "1111.1111" not in applog._mask("x 4111.1111.1111.1111 y"), applog._mask("x 4111.1111.1111.1111 y"))

# 5 private targets
for u in ["file:////attacker.example/share/x.ico", "http://127.0.0.1:8080/admin", "http://192.168.1.1/"]:
    try: netsafe.check_url(u); ok = False
    except Exception: ok = True
    check(f"5 blocked {u}", ok)

class C:  # minimal fake check
    def __init__(self, d, v, ok=True, score=10):
        self.domain, self.verdict, self.total, self.dispute = d, v, score, "Aşağı"
        self.findings, self.failed = [], ([] if ok else ["Sayt açılmadı (x)"])
        self.data = {"html": "<p>x</p>" if ok else "", "feed_hits": [] if ok else None, "age_days": 900,
                     "dns": {"A": ["1.2.3.4"] if ok else []}}
    def summary(self): return {"payment": {}}

# 4 history: per-user file, concurrent writers
code = f"""
import os,sys; os.environ['LOCALAPPDATA']=r'{tmp}'; sys.path.insert(0,r'{repo}')
import history
class C:
    domain='a.com'; verdict='✅ REAL'; total=1; dispute='x'; findings=[]; failed=[]; data={{}}
    def summary(self): return {{'payment':{{}}}}
for i in range(150): history.add(C(), 'a.com')
"""
ps = [subprocess.Popen([sys.executable, "-I", "-c", code]) for _ in range(4)]
for p in ps: p.wait()
recs = history.load()
check("4 600 concurrent history adds all readable", len(recs) == 600, len(recs))
check("4 history file is per user", history.history_file().name.startswith("history-"), history.history_file().name)

# 4 watchlist: unreadable file must not be overwritten
for k in range(5):
    watch.add(C(f"m{k}.com", "⚠️ ŞÜBHƏLİ"), f"m{k}.com")
check("4 five merchants listed", len(watch.load()) == 5)
real = watch._load
watch._load = lambda: (_ for _ in ()).throw(watch.WatchError("share offline"))
try:
    watch.add(C("new.com", "⚠️ ŞÜBHƏLİ"), "new.com"); raised = False
except watch.WatchError:
    raised = True
watch._load = real
check("4 add during read error raises", raised)
check("4 list still has 5 after failed add", len(watch.load()) == 5, len(watch.load()))
code = f"""
import os,sys; os.environ['LOCALAPPDATA']=r'{tmp}'; sys.path.insert(0,r'{repo}')
import watch
class C:
    def __init__(s,d): s.domain=d; s.verdict='⚠️'; s.total=1; s.data={{}}; s.failed=[]
for i in range(20): watch.add(C(f'p{{os.getpid()}}-{{i}}.com'), 'x')
"""
ps = [subprocess.Popen([sys.executable, "-I", "-c", code]) for _ in range(4)]
for p in ps: p.wait()
check("4 80 concurrent watch adds kept", len(watch.load()) == 85, len(watch.load()))

# 17 failed re-check is not a change
ch = watch.record("m1.com", C("m1.com", "❔ YOXLANMADI", ok=False))
check("17 outage gives no change", ch == [], ch)
it = [i for i in watch.load() if i["domain"] == "m1.com"][0]
check("17 last state kept", it["last"]["verdict"].startswith("⚠"), it["last"]["verdict"])
ch = watch.record("m1.com", C("m1.com", "❌ PHISHING", score=70))
check("17 real change recorded", ch and any("Nəticə" in x for x in ch), ch)

# 18 per-user read state
it = [i for i in watch.load() if i["domain"] == "m1.com"][0]
check("18 unseen for me", watch.is_unseen(it))
watch.acknowledge("m1.com")
it = [i for i in watch.load() if i["domain"] == "m1.com"][0]
check("18 seen for me after ack", not watch.is_unseen(it))
check("18 still unseen for another analyst", watch.is_unseen(it, user="analyst_b"))
check("18 old record migrates", not watch.is_unseen({"changes": ["x"], "unseen": False}) and watch.is_unseen({"changes": ["x"], "unseen": True}))

# 16 newest verdict in name search
recs2 = [{"domain": "bolt.eu", "verdict": "❌ PHISHING", "ts": "2026-12-20"}, {"domain": "bolt.eu", "verdict": "✅ REAL", "ts": "2026-01-01"}]
src = open(repo / "tools.py", encoding="utf-8").read()
check("16 uses newest record", 'c["history"] = prev[0]' in src)
print(f"\n{sum(R)}/{len(R)} passed")
