"""Offline tests for Merchant Check fixes. Run by tests/run.py (or: python -I tests/check_offline.py)"""
import os
import io
import socket
import sys
import tempfile
import urllib.error
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")
repo = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent).resolve()
sys.path.insert(0, str(repo))
os.environ["LOCALAPPDATA"] = tempfile.mkdtemp(prefix="mc_test_")
import merchant_check as m  # noqa: E402
import cf  # noqa: E402
import apikeys  # noqa: E402
import signs  # noqa: E402

cf.enabled = lambda: False
signs.dns_query = lambda *a, **k: (_ for _ in ()).throw(OSError("no DNS in tests"))
apikeys.get = lambda name: None
RESULTS = []


def check(name, cond, info=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (f"  [{info}]" if info else ""))


def offline():
    def boom(*a, **k):
        raise urllib.error.URLError("network blocked")
    m.http_get = boom
    real_gai = socket.getaddrinfo

    def gai(*a, **k):
        raise socket.gaierror(socket.EAI_AGAIN, "temporary failure")
    socket.getaddrinfo = gai
    import subprocess
    real_run = subprocess.run
    subprocess.run = lambda *a, **k: (_ for _ in ()).throw(OSError("no nslookup"))
    return lambda: (setattr(socket, "getaddrinfo", real_gai), setattr(subprocess, "run", real_run))


# 1. network blocked: never REAL
undo = offline()
c = m.analyze("wikipedia.org", deep=False, render=False)
undo()
check("1 blocked network is not REAL", c and not c.verdict.startswith("✅"), c and c.verdict)
check("1 blocked network gives YOXLANMADI", c and c.verdict.startswith("❔"), c and f"{c.verdict} score={c.total}")
check("1 no -20 age bonus without reputation", c and all(p != -20 for p, _ in c.findings))
check("1 DNS temporary error is a failed check", c and any("DNS A" in f for f in c.failed))
import tools  # noqa: E402
letter = tools.scheme_reply(c)
check("1 letter does not claim LEGITIMATE", "LEGITIMATE" not in letter)
check("1 letter does not claim feeds were checked", "Not listed in public" not in letter)

# 1b. a full deep check (every step, incl. the final cf_followup / linked) ends without a crash and in time
import time as _time  # noqa: E402
undo = offline()
_t = _time.perf_counter()
try:
    cd, err = m.analyze("wikipedia.org", deep=True, render=False), None
except Exception as e:                       # the step scheduler itself must never raise
    cd, err = None, repr(e)
undo()
check("1b deep check finishes", cd is not None and err is None, err or (cd and cd.verdict))
check("1b deep check does not hang", _time.perf_counter() - _t < 60, f"{_time.perf_counter() - _t:.1f} s")
check("1b no step crashed", cd is not None and not any("Error" in str(f).split(":")[-1][:40] and "KeyError" in str(f)
                                                       for f in cd.failed), cd and cd.failed[:3])

# 3. registrable
for h, want in [("abb-bank.pages.dev", "abb-bank.pages.dev"), ("kapitalbank.net.az", "kapitalbank.net.az"),
                ("shop.co.za", "shop.co.za"), ("www.kapitalbank.az", "kapitalbank.az"),
                ("honest-blog.github.io", "honest-blog.github.io")]:
    check(f"3 registrable({h})", m.registrable(h) == want, m.registrable(h))
check("3 pages.dev tenant is shared host", m.on_shared_host("my-shop.pages.dev"))

print(f"\n{sum(ok for _, ok in RESULTS)}/{len(RESULTS)} passed")
