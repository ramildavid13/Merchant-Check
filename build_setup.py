"""
Tək faylda quraşdırıcı düzəldir: "Merchant Check Setup.cmd".
Bütün proqram faylları bu .cmd faylının içinə (zip + base64) yerləşdirilir.
Əməkdaş faylı iki dəfə klikləyir: proqram quraşdırılır, ikon yaranır və proqram açılır.

İstifadə:
    python build_setup.py
    python build_setup.py --shared "\\\\server\\share\\MerchantCheck"
        ortaq qovluq: komanda eyni tarixçəni və nəzarət siyahısını görür, yeniləmələr oradan gəlir
    python build_setup.py --publish "\\\\server\\share\\MerchantCheck"
        yeni versiyanı ortaq qovluğa qoyur: hamının proqramı "Yenilə" təklif edəcək
    python build_setup.py --team-keys
        "Merchant Check Setup (komanda).cmd" düzəldir: içində SİZİN Cloudflare / API açarlarınız var,
        əməkdaş klikləyən kimi hamısı işləyir. Bu fayl yalnız bank daxilində paylaşılır, GitHub-a düşmür (.gitignore).
"""
import shutil
import argparse
import base64
import datetime as dt
import hashlib
import io
import json
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
TEAM_SETUP = "Merchant Check Setup (komanda).cmd"     # contains keys: never commit (see .gitignore)
FILES = ["merchant_check.py", "netsafe.py", "applog.py", "pdf_report.py", "history.py", "watch.py", "rules.py", "signs.py", "lookalike.py", "dnstwist.py", "dnstwist-LICENSE.txt", "short_links.txt", "mcc_codes.json", "updater.py", "cf.py", "apikeys.py", "tools.py", "qrgen.py", "i18n.py", "i18n_ru.py", "flags.png",
         "Merchant Check.pyw",
         "README.md", "TELIMAT.md", "merchant_check.ico",
         "Rubik-Regular.ttf", "Rubik-Medium.ttf", "Rubik-Bold.ttf", "Rubik-OFL.txt",
         "IBMPlexSans-Regular.ttf", "IBMPlexSans-Medium.ttf", "IBMPlexSans-SemiBold.ttf", "IBMPlexMono-Regular.ttf",
         "IBMPlex-OFL.txt", "public_suffix_list.txt"]

PS = r'''
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Windows.Forms
$ver = "__VERSION__"
$dst = Join-Path $env:LOCALAPPDATA "MerchantCheck"

# 1. Python var?
$pyw = (Get-Command pythonw.exe -ErrorAction SilentlyContinue).Source
if (-not $pyw) {
    [System.Windows.Forms.MessageBox]::Show(
        "Bu kompüterdə Python tapılmadı.`n`nIT-dən (və ya Software Center-dən) Python 3 quraşdırılmasını istəyin, sonra bu faylı yenidən açın.",
        "Merchant Check", "OK", "Error") | Out-Null
    exit 1
}

# 2. Açıq Merchant Check-i bağla (yenilənmə üçün). Pəncərə başlığına görə yox, əmr sətrinə görə:
#    tray-də gizlənmiş proqramın başlığı boşdur
Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' OR Name='python.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -like "*Merchant Check.pyw*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

# 3. Faylları çıxar
New-Item -ItemType Directory -Force -Path $dst | Out-Null
$tmp = Join-Path $env:TEMP ("mc_setup_" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$zip = Join-Path $tmp "mc.zip"
[IO.File]::WriteAllBytes($zip, [Convert]::FromBase64String($payload))
Expand-Archive -LiteralPath $zip -DestinationPath (Join-Path $tmp "x") -Force
Get-ChildItem (Join-Path $tmp "x") | ForEach-Object {
    $target = Join-Path $dst $_.Name
    if ($_.Name -eq "config.json" -and (Test-Path $target)) {
        # öz ayarlarını saxla, yalnız yeni ayarları əlavə et
        try {
            $old = Get-Content -LiteralPath $target -Raw -Encoding UTF8 | ConvertFrom-Json
            $new = Get-Content -LiteralPath $_.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($prop in $new.PSObject.Properties) {
                $cur = $old.PSObject.Properties[$prop.Name]
                if (-not $cur) { $old | Add-Member -NotePropertyName $prop.Name -NotePropertyValue $prop.Value }
                elseif ([string]::IsNullOrWhiteSpace([string]$cur.Value) -and $prop.Value) { $cur.Value = $prop.Value }
            }
            [IO.File]::WriteAllText($target, ($old | ConvertTo-Json), (New-Object Text.UTF8Encoding $false))
        } catch { }
        return
    }
    Copy-Item -LiteralPath $_.FullName -Destination $target -Force
}
Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath (Join-Path $dst "__pycache__") -Recurse -Force -ErrorAction SilentlyContinue
foreach ($f in "feedback.py", "calibrate.py", "feedback.csv") {
    Remove-Item -LiteralPath (Join-Path $dst $f) -Force -ErrorAction SilentlyContinue
}
Set-Content -LiteralPath (Join-Path $dst "version.txt") -Value $ver -Encoding UTF8

# 4. İkonlar (Masaüstü + Start menyusu)
# Windows ikonu fayl adına görə yadda saxlayır: ikon dəyişəndə adı da dəyişir ki, köhnə şəkil qalmasın
$src = Join-Path $dst "merchant_check.ico"
$icoName = "icon-" + (Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash.Substring(0, 8).ToLower() + ".ico"
$ico = Join-Path $dst $icoName
Copy-Item -LiteralPath $src -Destination $ico -Force
$shell = New-Object -ComObject WScript.Shell
foreach ($p in @([Environment]::GetFolderPath("Desktop"), [Environment]::GetFolderPath("Programs"))) {
    $lnk = $shell.CreateShortcut((Join-Path $p "Merchant Check.lnk"))
    $lnk.TargetPath = $pyw
    $lnk.Arguments = "`"$dst\Merchant Check.pyw`""
    $lnk.WorkingDirectory = $dst
    $lnk.IconLocation = "$ico,0"
    $lnk.Description = "Merchant / sayt yoxlama (Anti-Fraud)"
    $lnk.Save()
}
# taskbara bərkidilmiş qısayol da yeni ikonu göstərsin
$pins = Join-Path $env:APPDATA "Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar"
Get-ChildItem -LiteralPath $pins -Filter "*.lnk" -ErrorAction SilentlyContinue | ForEach-Object {
    try {
        $lnk = $shell.CreateShortcut($_.FullName)
        if ($lnk.IconLocation -like "$dst\*.ico,*") { $lnk.IconLocation = "$ico,0"; $lnk.Save() }
    } catch { }
}
Get-ChildItem -LiteralPath $dst -Filter "icon-????????.ico" -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -ne $icoName } | Remove-Item -Force -ErrorAction SilentlyContinue
if (-not $env:MC_SILENT) { try { Start-Process ie4uinit.exe -ArgumentList "-show" -WindowStyle Hidden } catch { } }

# 5. Proqramı aç
if ($env:MC_SILENT) { "installed $ver"; return }
Start-Process -FilePath $pyw -ArgumentList "`"$dst\Merchant Check.pyw`"" -WorkingDirectory $dst
[System.Windows.Forms.MessageBox]::Show(
    "Hazırdır! (versiya $ver)`n`nMerchant Check açıldı. Növbəti dəfə Masaüstündəki 'Merchant Check' ikonuna klikləyin.",
    "Merchant Check", "OK", "Information") | Out-Null
'''

CMD_HEAD = (
    "@echo off\r\n"
    "title Merchant Check - qurasdirma\r\n"
    "echo Merchant Check qurasdirilir, bir nece saniye gozleyin...\r\n"
    "powershell -NoProfile -ExecutionPolicy Bypass -Command \"$t=[IO.File]::ReadAllText('%~f0',[Text.Encoding]::UTF8);"
    " $s=$t.Substring($t.LastIndexOf('#'+'#PS-START')); iex $s\"\r\n"
    "exit /b\r\n"
)


def team_keys():
    """The builder's own keys (from this PC's encrypted files) for the team Setup."""
    import sys
    sys.path.insert(0, str(HERE))
    import apikeys
    import cf
    keys = {}
    acc, tok, _ = cf.load_creds()
    if tok:
        keys["cloudflare"] = {"account_id": acc, "token": tok}
    for name in apikeys.SERVICES:
        if apikeys.get(name):
            keys[name] = apikeys.get(name)
    return keys


def build(shared="", out=None, keys=None):
    cfg_path = HERE / "config.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8")) if cfg_path.exists() else {"render": True}
    if shared:
        cfg["history_dir"] = shared
        cfg["update_dir"] = shared
    cfg.setdefault("history_dir", "")
    cfg.setdefault("update_dir", "")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for f in FILES:
            z.write(HERE / f, f)
        z.writestr("config.json", json.dumps(cfg, ensure_ascii=False, indent=2))
        if keys:                          # imported into each user's DPAPI file on first start, then deleted
            z.writestr("team_keys.json", json.dumps(keys))
    payload = base64.b64encode(buf.getvalue()).decode()
    version = dt.datetime.now().strftime("%Y.%m.%d-%H%M")
    lines = "\r\n".join(payload[i:i + 76] for i in range(0, len(payload), 76))
    script = (PS.replace("__VERSION__", version)
              .replace("$ErrorActionPreference", "$payload = @'\r\n" + lines + "\r\n'@ -replace '\\s',''\r\n"
                       "$ErrorActionPreference", 1))
    out = Path(out) if out else HERE / (TEAM_SETUP if keys else "Merchant Check Setup.cmd")
    if keys and out.name == "Merchant Check Setup.cmd":
        raise SystemExit("Açarlı Setup bu adla saxlanmaz: bu fayl GitHub-a gedir.")
    data = (CMD_HEAD + "##PS-START\r\n" + script.replace("\r\n", "\n").replace("\n", "\r\n")).encode("utf-8")
    out.write_bytes(data)
    if not keys and out.parent == HERE:
        (HERE / "version.txt").write_text(version, encoding="utf-8")    # read by updater.py from GitHub
        (HERE / "setup.sha256").write_text(hashlib.sha256(data).hexdigest(), encoding="ascii")
    return out, version


def publish(setup_path, version, folder):
    """Puts the Setup + version.txt into the shared folder (version.txt last, so nobody sees a half copy)."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    # always the name the clients download (updater.SETUP_NAME), also for the team Setup with keys:
    # that folder is internal; only the people who publish may write it, and its read access must be limited
    shutil.copyfile(setup_path, folder / "Merchant Check Setup.cmd")
    (folder / "setup.sha256").write_text(hashlib.sha256(Path(setup_path).read_bytes()).hexdigest(), encoding="ascii")
    (folder / "version.txt").write_text(version, encoding="utf-8")
    return folder


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Tək faylda Merchant Check quraşdırıcısı düzəldir")
    ap.add_argument("--shared", "--history-dir", dest="shared", default="",
                    help="ortaq qovluq: tarixçə, nəzarət siyahısı və yeniləmələr (məs. \\\\server\\share\\MerchantCheck)")
    ap.add_argument("--publish", default="", help="yeni versiyanı bu ortaq qovluğa qoy")
    ap.add_argument("--out", default=None)
    ap.add_argument("--team-keys", action="store_true", help="açarlarınızı komanda Setup-ına əlavə et (yalnız bank daxili)")
    a = ap.parse_args()
    keys = team_keys() if a.team_keys else None
    if a.team_keys and not keys:
        raise SystemExit("Bu kompüterdə saxlanmış açar yoxdur (⚙ Cloudflare / ⚙ API açarları).")
    path, ver = build(a.shared or a.publish, a.out, keys)
    if keys:
        print("Açarlar daxildir:", ", ".join(keys), "— faylı yalnız bank daxilində paylaşın.")
    print(f"Hazırdır: {path}  (versiya {ver}, {path.stat().st_size // 1024} KB)")
    if a.publish:
        print(f"Ortaq qovluğa qoyuldu: {publish(path, ver, a.publish)}")
