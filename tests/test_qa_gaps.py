"""Tests for the gaps listed in qa/test-plan.md. pytest style; tests/run.py runs them without pytest.
No network: every outside call is replaced. Each test uses its own temporary LOCALAPPDATA."""
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
os.environ["LOCALAPPDATA"] = tempfile.mkdtemp(prefix="mc_gaps_")

import netsafe  # noqa: E402

PAN = "4111111111111111"            # Visa test number (passes Luhn)


def _fresh_dir():
    d = Path(tempfile.mkdtemp(prefix="mc_gap_"))
    os.environ["LOCALAPPDATA"] = str(d)
    return d


# ---------------------------------------------------------------- R2: card numbers
PAN_FORMS = [
    PAN,
    "4111 1111 1111 1111",
    "4111-1111-1111-1111",
    "4111.1111.1111.1111",
    "4111 1111 1111 1111",        # no-break space (copied from Outlook / Word)
    "4111–1111–1111–1111",        # en dash
    "4111—1111—1111—1111",        # em dash
    "4111/1111/1111/1111",
    "4111 - 1111 - 1111 - 1111",
    "5500 0000 0000 0004",                       # Mastercard test
    "3782 822463 10005",                         # Amex, 15 digits
    "kart: 4111111111111111, merchant lolaspeak.com",
]
NOT_PANS = ["lolaspeak.com", "+994 50 123 45 67", "2026-12-21 17:20:26", "mcc 5816", "1234 5678",
            "order 202612211720"]


def test_should_mask_every_card_number_format():
    for text in PAN_FORMS:
        masked, n = netsafe.mask_pans(text)
        assert n == 1, (text, n)
        assert not netsafe.looks_like_pan(masked), (text, masked)


def test_should_keep_ordinary_inputs_unmasked():
    for text in NOT_PANS:
        masked, n = netsafe.mask_pans(text)
        assert n == 0 and masked == text, (text, masked)


def test_should_write_no_card_number_to_history_or_log_files():
    d = _fresh_dir()
    import importlib
    import history
    import applog
    import merchant_check as m
    importlib.reload(history)
    importlib.reload(applog)
    c = m.Check("lolaspeak.com")
    c.findings = [(10, "test")]
    c.data = {"html": "x", "feed_hits": [], "age_na": True}
    c.score()
    for form in PAN_FORMS:
        history.add(c, f"lolaspeak.com {form}")
        applog.info("bulk", f"input was {form}")
    found = []
    for f in d.rglob("*"):
        if f.is_file():
            text = f.read_text(encoding="utf-8", errors="replace")
            # line by line: "...1111" at a line end + "2026-12-21 19" on the next line is not a card number
            if any(netsafe.looks_like_pan(line) for line in text.splitlines()):
                found.append(f.name)
    assert not found, found


# ---------------------------------------------------------------- R3: shared folder lock
def test_should_take_over_a_stale_lock_left_by_a_crash():
    import history
    target = _fresh_dir() / "watchlist.json"
    lock = Path(str(target) + ".lock")
    lock.write_text("crashed-pc 123")
    old = time.time() - 600
    os.utime(lock, (old, old))
    t0 = time.monotonic()
    with history.file_lock(target, timeout=5):
        pass
    assert time.monotonic() - t0 < 2
    assert not lock.exists()


def test_should_wait_for_a_fresh_lock_and_then_time_out():
    import history
    target = _fresh_dir() / "watchlist.json"
    Path(str(target) + ".lock").write_text("other-pc 456")
    try:
        with history.file_lock(target, timeout=0.5):
            raise AssertionError("a fresh lock must not be taken")
    except TimeoutError:
        pass


# ---------------------------------------------------------------- R4: updates
def _update_folder(sha):
    d = _fresh_dir() / "share"
    d.mkdir()
    import updater
    (d / updater.SETUP_NAME).write_bytes(b"@echo off\r\n##PS-START\r\nWrite-Host hi\r\n")
    if sha is not None:
        (d / "setup.sha256").write_text(sha, encoding="ascii")
    return d


def _run_update_with(folder):
    import updater
    started = []
    real_popen, real_dir, real_mark = subprocess.Popen, updater.update_dir, updater.PENDING
    subprocess.Popen = lambda *a, **k: started.append(a)
    updater.update_dir = lambda: folder
    updater.PENDING = Path(folder) / "update_pending.json"     # never the app's own folder
    try:
        updater.run_update()
        return None, started
    except RuntimeError as e:
        return str(e), started
    finally:
        subprocess.Popen, updater.update_dir, updater.PENDING = real_popen, real_dir, real_mark


def test_should_refuse_an_update_whose_checksum_does_not_match():
    err, started = _run_update_with(_update_folder("0" * 64))
    assert err and "SHA-256" in err
    assert not started


def test_should_refuse_an_update_without_a_checksum_file():
    err, started = _run_update_with(_update_folder(None))
    assert err and "setup.sha256" in err
    assert not started


def test_should_run_an_update_whose_checksum_matches():
    import hashlib
    import updater
    folder = _update_folder("x")
    sha = hashlib.sha256((folder / updater.SETUP_NAME).read_bytes()).hexdigest()
    (folder / "setup.sha256").write_text(sha, encoding="ascii")
    err, started = _run_update_with(folder)
    assert err is None and started


def test_should_report_an_unreadable_update_folder_as_an_error():
    import updater
    real = updater.update_dir
    updater.update_dir = lambda: Path(tempfile.gettempdir()) / "mc_no_such_share_9f7d"
    try:
        updater.available()
        raise AssertionError("an unreadable folder must not look like 'up to date'")
    except updater.UpdateCheckError:
        pass
    finally:
        updater.update_dir = real


# ---------------------------------------------------------------- R8: bulk check
def test_should_keep_all_301_names_in_a_bulk_list():
    import tools
    st = {}
    items, _ = tools.items_from_text("\n".join(f"Merchant Name {i}" for i in range(301)), st)
    assert len(items) == 301 and st == {"lines": 301, "skipped": 0}


def test_should_count_lines_without_a_merchant():
    import tools
    st = {}
    items, pans = tools.items_from_text(f"wolt.com\n---\n{PAN}\nBOLT EU\n", st)
    assert items == ["wolt.com", "BOLT"] and pans == 1 and st["skipped"] == 2


# ---------------------------------------------------------------- R10: exports
def test_should_neutralise_spreadsheet_formulas_in_csv_export():
    import history
    folder = _fresh_dir()
    rec = {"ts": "2026-12-21T10:00:00", "user": "=HYPERLINK(\"http://x\")", "input": "+cmd|' /C calc'!A0",
           "domain": "@SUM(1)", "verdict": "-1", "score": 30, "reasons": ["=1+1"]}
    path = history.export_csv([rec], folder)
    text = Path(path).read_text(encoding="utf-8-sig")
    for bad in ("=HYPERLINK", "+cmd", "@SUM", "=1+1"):
        assert f";{bad}" not in text and not text.startswith(bad), bad
    assert "'=HYPERLINK" in text and "'+cmd" in text


# ---------------------------------------------------------------- R1: look-alike brands
def test_should_flag_brand_look_alikes_and_spare_ordinary_words():
    import merchant_check as m
    flagged = ["abb-bank.pages.dev", "kapitalbank.az.secure-login.com", "arnazon.com", "paypal-login.co.za"]
    clean = ["cooking-club.com", "pineapple-shop.com", "amazon.de"]
    for d in flagged:
        c = m.Check(d)
        c.brand()
        assert any(p >= 30 for p, _ in c.findings), (d, c.findings)
    for d in clean:
        c = m.Check(d)
        c.brand()
        assert not any(p > 0 for p, _ in c.findings), (d, c.findings)


# ---------------------------------------------------------------- BUG-1: hostnames starting with "-"
def test_should_reject_hostnames_that_start_or_end_with_a_dash():
    """A label may not start or end with '-' (RFC 1123). '--x.com' also reached nslookup as an option."""
    import merchant_check as m
    for raw in ("http://--x.com/", "https://-evil.com/login", "--x.com", "x-.com", "http://a.-b.com/"):
        d = m.extract_domain(raw)
        assert d is None or not any(lab.startswith("-") or lab.endswith("-") for lab in d.split(".")), (raw, d)
    for raw in ("shop-12345678.com", "http://my-shop.co.uk/x", "xn--80ak6aa92e.com"):
        assert m.extract_domain(raw) == raw.split("://")[-1].split("/")[0], raw


def test_should_never_pass_an_option_like_host_to_nslookup():
    import subprocess
    import merchant_check as m
    calls = []
    real = subprocess.run
    subprocess.run = lambda args, **k: calls.append(args) or subprocess.CompletedProcess(args, 0, "", "")
    try:
        c = m.Check("ok.com")
        c.domain = "--x.com"
        c._nslookup("NS")
    finally:
        subprocess.run = real
    assert not any(a.startswith("-") for args in calls for a in args[2:]), calls


# ---------------------------------------------------------------- R9: translations
def test_should_translate_every_new_verdict_text_in_english_and_russian():
    import i18n
    for text in ("❔ YOXLANMADI (əsas yoxlamalar alınmadı)", "YOXLANMADI — yoxlamalar alınmadı",
                 "Proqramın dili; dərhal dəyişir",
                 "Məs. lolaspeak.com  ·  ENGLISH LOLASPEAK.COM  ·  Lola Speak  ·  site.com mcc 5816"):
        for lang in ("en", "ru"):
            out = i18n.tr(text, lang)
            assert out != text and "YOXLANMADI" not in out and "Məs." not in out, (lang, out)


def test_should_have_the_same_keys_in_english_and_russian_tables():
    import i18n
    import i18n_ru
    missing_exact = sorted(set(i18n.EXACT) - set(i18n_ru.EXACT))
    missing_parts = sorted(set(i18n.PARTS) - set(i18n_ru.PARTS))
    assert not missing_exact and not missing_parts, (missing_exact[:10], missing_parts[:10])


# ---------------------------------------------------------------- saved results (open an old check)
def _sample_check():
    import merchant_check as m
    c = m.Check("lolaspeak.com")
    c.findings = [(30, "Brend təqlidi"), (-20, "Köhnə domen")]
    c.rows = {"Domen yaşı": ("9 il", -20), "Brend": ("kapitalbank", 30)}
    c.failed = ["crt.sh SSL tarixçəsi (timeout)"]
    c.data = {"html": "x" * 50_000, "feed_hits": [], "age_na": True, "counted": {"card_otp"},
              "emails": [f"pay {PAN} support@lolaspeak.com"], "dom": "<html>" + "y" * 30_000}
    c.checked_at = "2026-12-21T18:00:00"
    c.score()
    return c


def test_should_reopen_a_saved_check_exactly_as_it_was():
    import importlib
    import history
    _fresh_dir()
    importlib.reload(history)
    c = _sample_check()
    rec = history.add(c, "lolaspeak.com")
    c2 = history.load_result(history.load()[0])
    assert c2 is not None and rec["result"]
    for k in ("domain", "verdict", "total", "dispute", "failed", "findings", "rows", "checked_at"):
        assert getattr(c2, k) == getattr(c, k), k
    assert c2.data["counted"] == {"card_otp"}                     # sets and tuples keep their type
    assert c2.data["dom"]                                          # long page text kept only as a short note
    assert len(c2.data["dom"]) < 100 and len(c2.data["html"]) < 100
    masked = [(k, netsafe.mask_pans(v)[0]) for k, v in c.summary()["facts"]]   # the only change: card numbers
    assert c2.summary()["facts"] == masked


def test_should_mask_card_numbers_inside_a_saved_result():
    import gzip
    import history
    _fresh_dir()
    rec = history.add(_sample_check(), "lolaspeak.com")
    raw = gzip.open(history.results_dir() / rec["result"], "rt", encoding="utf-8").read()
    assert not netsafe.looks_like_pan(raw)


def test_should_not_store_a_card_like_timestamp_inside_a_saved_result():
    # 18:46:45 on 21.12.2026 gives the name 20261221_184645, which passes the card-number (Luhn) check
    import datetime as real_dt
    from unittest import mock
    import history
    _fresh_dir()

    class At(real_dt.datetime):
        @classmethod
        def now(cls, tz=None):
            return real_dt.datetime(2026, 12, 21, 18, 46, 45)
    with mock.patch.object(history.dt, "datetime", At):
        rec = history.add(_sample_check(), "lolaspeak.com")
    raw = (history.results_dir() / rec["result"]).read_bytes().decode("utf-8", "replace")
    assert not netsafe.looks_like_pan(raw)


def test_should_refuse_result_names_that_leave_the_results_folder():
    import history
    _fresh_dir()
    for bad in ("../../secrets.json.gz", "C:/Windows/win.ini", "2026-12/../../x.json.gz", "", None):
        assert history.load_result({"result": bad}) is None, bad


def test_should_return_none_for_a_missing_or_damaged_result():
    import history
    d = _fresh_dir()
    assert history.load_result({"result": "2026-12/nothing_here.json.gz"}) is None
    folder = history.results_dir() / "2026-12"
    folder.mkdir(parents=True)
    (folder / "broken.json.gz").write_bytes(b"not gzip")
    assert history.load_result({"result": "2026-12/broken.json.gz"}) is None


def test_should_remove_only_old_screenshots():
    import history
    _fresh_dir()
    folder = history.results_dir() / "2026-01"
    folder.mkdir(parents=True)
    old, new, res = folder / "old.png", folder / "new.png", folder / "old.json.gz"
    for f in (old, new, res):
        f.write_bytes(b"x")
    t = time.time() - 200 * 86400
    os.utime(old, (t, t))
    os.utime(res, (t, t))
    history._PRUNED.clear()
    assert history.prune_results() == 1
    assert not old.exists() and new.exists() and res.exists()


# ---------------------------------------------------------------- the moved script suites
def _script(name):
    r = subprocess.run([sys.executable, "-I", str(REPO / "tests" / name)], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=600)
    last = (r.stdout.strip().splitlines() or [""])[-1]
    fails = [ln for ln in r.stdout.splitlines() if ln.startswith("FAIL")]
    assert r.returncode == 0 and not fails and last.endswith("passed"), (last, fails, r.stderr[-800:])
    a, b = last.split()[0].split("/")
    assert a == b, last


def test_offline_suite():
    _script("check_offline.py")


def test_store_suite():
    _script("check_store.py")


def test_pages_suite():
    _script("check_pages.py")


def test_accuracy_suite():
    _script("check_accuracy.py")


def test_setup_in_git_matches_its_checksum():
    """GitHub serves the bytes git stores. If git changes the line ends, every update from GitHub is refused."""
    import hashlib
    import subprocess
    from pathlib import Path
    repo = Path(__file__).resolve().parent.parent
    if not (repo / ".git").exists():
        return
    blob = subprocess.run(["git", "show", ":Merchant Check Setup.cmd"], cwd=repo, capture_output=True, check=True).stdout
    want = subprocess.run(["git", "show", ":setup.sha256"], cwd=repo, capture_output=True, check=True).stdout.decode().strip()
    assert hashlib.sha256(blob).hexdigest() == want


def test_icon_has_a_sharp_picture_for_every_taskbar_size():
    """Windows must never stretch the icon: taskbar 24 px and title bar 16 px at 100, 125, 150, 175, 200 and 250 %."""
    import struct
    from pathlib import Path
    raw = (Path(__file__).resolve().parent.parent / "merchant_check.ico").read_bytes()
    sizes = set()
    for i in range(struct.unpack_from("<H", raw, 4)[0]):
        size, off = struct.unpack_from("<II", raw, 6 + 16 * i + 8)
        assert raw[off:off + 4] == b"\x89PNG"
        sizes.add(struct.unpack_from(">I", raw, off + 16)[0])
    for scale in (1, 1.25, 1.5, 1.75, 2, 2.5):
        assert round(24 * scale) in sizes and round(16 * scale) in sizes, scale
    assert {40, 48, 64} <= sizes                    # header, about box, splash
