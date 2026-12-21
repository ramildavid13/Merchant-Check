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


def available():
    """Newer version in the shared folder (or, without one, on GitHub), or None. Never raises."""
    d = update_dir()
    if not d:
        if not _github_on():
            return None
        try:
            remote = _github_version()
        except Exception:
            return None
        mine = installed_version()
        return remote if remote and (not mine or remote > mine) else None
    try:
        remote = (d / "version.txt").read_text(encoding="utf-8-sig").strip()
        if not (d / SETUP_NAME).exists():
            return None
    except OSError:
        return None
    mine = installed_version()
    return remote if remote and (not mine or remote > mine) else None   # versions look like 2026.12.19-1500


def run_update():
    """Copies the shared Setup to TEMP and runs it; the Setup closes this window, installs and reopens the app."""
    d = update_dir()
    tmp = Path(tempfile.mkdtemp(prefix="mc_update_")) / SETUP_NAME
    if d:
        shutil.copyfile(d / SETUP_NAME, tmp)
    else:                                        # public Setup from GitHub: has no keys, installed keys are kept
        import urllib.request
        import urllib.parse
        req = urllib.request.Request(GITHUB_RAW + urllib.parse.quote(SETUP_NAME),
                                     headers={"User-Agent": "MerchantCheck-updater"})
        with netsafe.open_url(req, timeout=60) as r:
            data = r.read()
        if not data.startswith(b"@") or b"##PS-START" not in data:
            raise RuntimeError("yüklənən fayl Merchant Check Setup deyil")
        tmp.write_bytes(data)
    # pythonw has no console: the Setup needs real output handles, otherwise PowerShell stops silently
    log = open(tmp.parent / "update_log.txt", "w", encoding="utf-8", errors="replace")
    subprocess.Popen(["cmd", "/c", str(tmp)], cwd=str(tmp.parent), stdin=subprocess.DEVNULL, stdout=log,
                     stderr=subprocess.STDOUT,
                     creationflags=0x08000000 | 0x00000200 if os.name == "nt" else 0)   # no window, own group
