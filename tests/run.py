"""Runs every test_* function in tests/test_*.py without pytest (pytest also works: python -m pytest tests).
Usage: python tests/run.py [name filter]. Exit code 1 if any test fails."""
import importlib.util
import sys
import time
import traceback
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")
here = Path(__file__).resolve().parent
flt = sys.argv[1] if len(sys.argv) > 1 else ""
passed, failed = 0, []
for f in sorted(here.glob("test_*.py")):
    spec = importlib.util.spec_from_file_location(f.stem, f)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for name in [n for n in vars(mod) if n.startswith("test_") and callable(getattr(mod, n)) and flt in n]:
        t0 = time.time()
        try:
            getattr(mod, name)()
            passed += 1
            print(f"PASS {name}  ({time.time() - t0:.1f}s)")
        except Exception:
            failed.append(name)
            print(f"FAIL {name}\n" + "".join("    " + ln for ln in traceback.format_exc().splitlines(True)[-6:]))
print(f"\n{passed} passed, {len(failed)} failed" + (": " + ", ".join(failed) if failed else ""))
sys.exit(1 if failed else 0)
