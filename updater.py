"""
Merchant Check — avtomatik yenilənmə.
Ortaq qovluqda (config.json: "update_dir", boşdursa "history_dir") bu fayllar olur:
    Merchant Check Setup.cmd   — yeni versiyanın quraşdırıcısı
    version.txt                — onun versiyası (məs. 2026.12.19-1500)
Proqram açılanda bu versiyanı öz version.txt-si ilə müqayisə edir; daha yenidirsə "Yenilə" təklif edir.
Ortaq qovluğu yeniləmək:  python build_setup.py --publish "\\\\server\\share\\MerchantCheck"
Təhlükəsizlik: həmin qovluğa yazmaq hüququ yalnız proqramı yeniləyən şəxsdə olmalıdır.
"""
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import netsafe
from merchant_check import load_config

APP_DIR = Path(__file__).resolve().parent
SETUP_NAME = "Merchant Check Setup.cmd"


GITHUB_RAW = "https://raw.githubusercontent.com/ramildavid13/Merchant-Check/main/"


def _github_on():
    return load_config().get("update_github", True)


def _github_version():
    import urllib.request
    req = urllib.request.Request(GITHUB_RAW + "version.txt", headers={"User-Agent": "MerchantCheck-updater"})
    with netsafe.open_url(req, timeout=8) as r:
        v = r.read(64).decode("utf-8", "replace").strip()
    return v if len(v) == 15 and v[4] == "." and v[10] == "-" else ""


def update_dir():
    cfg = load_config()
    d = (cfg.get("update_dir") or cfg.get("history_dir") or "").strip()
    return Path(d) if d else None


def installed_version():
    try:
        return (APP_DIR / "version.txt").read_text(encoding="utf-8-sig").strip()
    except OSError:
        return ""


class UpdateCheckError(RuntimeError):
    """The update source could not be read: this is not the same as "up to date"."""


def available():
    """Newer version in the shared folder (or, without one, on GitHub), or None when up to date.
    Raises UpdateCheckError when the source cannot be read."""
    d = update_dir()
    if not d:
        if not _github_on():
            return None
        try:
            remote = _github_version()
        except Exception as e:
            raise UpdateCheckError(f"GitHub oxunmadı: {e}") from None
        if not remote:
            raise UpdateCheckError("GitHub-dakı version.txt tanınmadı")
        mine = installed_version()
        return remote if not mine or remote > mine else None
    try:
        remote = (d / "version.txt").read_text(encoding="utf-8-sig").strip()
    except OSError as e:
        raise UpdateCheckError(f"ortaq qovluq oxunmadı: {e}") from None
    if not (d / SETUP_NAME).exists():
        raise UpdateCheckError(f"ortaq qovluqda {SETUP_NAME} yoxdur")
    mine = installed_version()
    return remote if remote and (not mine or remote > mine) else None   # versions look like 2026.12.19-1500


def run_update():
    """Copies the shared Setup to TEMP and runs it; the Setup closes this window, installs and reopens the app."""
    d = update_dir()
    import hashlib
    tmp = Path(tempfile.mkdtemp(prefix="mc_update_")) / SETUP_NAME
    if d:
        data = (d / SETUP_NAME).read_bytes()
        try:
            want = (d / "setup.sha256").read_text(encoding="ascii").strip().lower()
        except OSError:
            raise RuntimeError("ortaq qovluqda setup.sha256 yoxdur: Setup yoxlanmadan işə salınmır") from None
    else:                                        # public Setup from GitHub: has no keys, installed keys are kept
        import urllib.request
        import urllib.parse

        def fetch(name, limit):
            req = urllib.request.Request(GITHUB_RAW + urllib.parse.quote(name),
                                         headers={"User-Agent": "MerchantCheck-updater"})
            with netsafe.open_url(req, timeout=60) as r:
                return r.read(limit)
        data = fetch(SETUP_NAME, 50_000_000)
        want = fetch("setup.sha256", 200).decode("ascii", "replace").strip().lower()
    if not data.startswith(b"@") or b"##PS-START" not in data:
        raise RuntimeError("yüklənən fayl Merchant Check Setup deyil")
    if hashlib.sha256(data).hexdigest() != want:
        # a damaged or half-copied file, or one replaced without its checksum: never run it
        raise RuntimeError("Setup faylının SHA-256 yoxlaması alınmadı: fayl işə salınmadı")
    tmp.write_bytes(data)
    # pythonw has no console: the Setup needs real output handles, otherwise PowerShell stops silently
    log_path = tmp.parent / "update_log.txt"
    log = open(log_path, "w", encoding="utf-8", errors="replace")
    _mark_pending(log_path)
    subprocess.Popen(["cmd", "/c", str(tmp)], cwd=str(tmp.parent), stdin=subprocess.DEVNULL, stdout=log,
                     stderr=subprocess.STDOUT,
                     creationflags=0x08000000 | 0x00000200 if os.name == "nt" else 0)   # no window, own group


# ---- did the last update really happen? The Setup can be stopped from outside (for example by the
#      security agent) together with this program: then nothing tells the analyst that the old version stayed.
PENDING = APP_DIR / "update_pending.json"


def _mark_pending(log_path):
    import json
    import time
    try:
        PENDING.write_text(json.dumps({"from": installed_version(), "ts": time.time(), "log": str(log_path)}),
                           encoding="utf-8")
    except OSError:
        pass


def _read_log(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()[-600:]
    except (OSError, TypeError):
        return ""


def pending_result(min_age=0):
    """After an update was started: ("ok", new version), ("failed", Setup output) or None.
    min_age: seconds the Setup gets before a still-unchanged version counts as failed."""
    import json
    import time
    try:
        rec = json.loads(PENDING.read_text(encoding="utf-8"))
    except OSError:
        return None
    except ValueError:
        rec = {}                                     # damaged marker: report as failed and remove it
    if not isinstance(rec, dict):
        rec = {}
    now_v = installed_version()
    if rec.get("from") and now_v and now_v != rec.get("from"):
        res = ("ok", now_v)
    elif time.time() - float(rec.get("ts") or 0) < min_age:
        return None                                 # the Setup may still be working
    else:
        res = ("failed", _read_log(rec.get("log")))
    try:
        PENDING.unlink()
    except OSError:
        pass
    return res
