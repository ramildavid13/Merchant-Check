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

from merchant_check import load_config

APP_DIR = Path(__file__).resolve().parent
SETUP_NAME = "Merchant Check Setup.cmd"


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
    """Newer version in the shared folder, or None. Never raises."""
    d = update_dir()
    if not d:
        return None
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
    src = d / SETUP_NAME
    tmp = Path(tempfile.mkdtemp(prefix="mc_update_")) / SETUP_NAME
    shutil.copyfile(src, tmp)
    # pythonw has no console: the Setup needs real output handles, otherwise PowerShell stops silently
    log = open(tmp.parent / "update_log.txt", "w", encoding="utf-8", errors="replace")
    subprocess.Popen(["cmd", "/c", str(tmp)], cwd=str(tmp.parent), stdin=subprocess.DEVNULL, stdout=log,
                     stderr=subprocess.STDOUT,
                     creationflags=0x08000000 | 0x00000200 if os.name == "nt" else 0)   # no window, own group
