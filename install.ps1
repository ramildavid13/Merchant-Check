# Merchant Check — quraşdırma
# Faylları istifadəçinin öz qovluğuna köçürür və Masaüstü + Start menyusunda "Merchant Check" ikonu yaradır.
# Admin hüququ lazım deyil.

Add-Type -AssemblyName System.Windows.Forms
$src = Split-Path -Parent $MyInvocation.MyCommand.Path
$dst = Join-Path $env:LOCALAPPDATA "MerchantCheck"

# 1. Python var?
$pyw = (Get-Command pythonw.exe -ErrorAction SilentlyContinue).Source
if (-not $pyw) {
    [System.Windows.Forms.MessageBox]::Show(
        "Bu kompüterdə Python tapılmadı.`n`nIT-dən Python 3 quraşdırılmasını istəyin, sonra yenidən Install.bat-ı açın.",
        "Merchant Check", "OK", "Error") | Out-Null
    exit 1
}

# 2. Faylları köçür
New-Item -ItemType Directory -Force -Path $dst | Out-Null
foreach ($f in "merchant_check.py", "pdf_report.py", "history.py", "watch.py", "updater.py", "cf.py", "apikeys.py", "tools.py", "qrgen.py", "i18n.py", "i18n_ru.py", "flags.png", "Merchant Check.pyw", "README.md", "config.json", "merchant_check.ico", "Rubik-Regular.ttf", "Rubik-Medium.ttf", "Rubik-Bold.ttf", "Rubik-OFL.txt") {
    Copy-Item -LiteralPath (Join-Path $src $f) -Destination $dst -Force
}
# köhnə versiyadan qalan fayllar
foreach ($f in "feedback.py", "calibrate.py", "feedback.csv") {
    Remove-Item -LiteralPath (Join-Path $dst $f) -Force -ErrorAction SilentlyContinue
}

# 3. İkonlar (Masaüstü + Start menyusu)
$shell = New-Object -ComObject WScript.Shell
$places = @(
    [Environment]::GetFolderPath("Desktop"),
    (Join-Path ([Environment]::GetFolderPath("Programs")) "")
)
foreach ($p in $places) {
    $lnk = $shell.CreateShortcut((Join-Path $p "Merchant Check.lnk"))
    $lnk.TargetPath = $pyw
    $lnk.Arguments = "`"$dst\Merchant Check.pyw`""
    $lnk.WorkingDirectory = $dst
    $lnk.IconLocation = "$dst\merchant_check.ico,0"
    $lnk.Description = "Merchant / sayt yoxlama (Anti-Fraud)"
    $lnk.Save()
}

[System.Windows.Forms.MessageBox]::Show(
    "Hazırdır!`n`nMasaüstündə 'Merchant Check' ikonu yarandı.`nOna iki dəfə klikləyin, saytı və ya adı yazın, Enter basın.",
    "Merchant Check", "OK", "Information") | Out-Null
