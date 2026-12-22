# Merchant Check: əməkdaşlar üçün təlimat

Mastercard / Visa-dan gələn merchant-ın **real**, yoxsa **phishing** olduğunu ~15 saniyəyə yoxlayan proqram.
Nəticə: ✅ REAL / ⚠️ ŞÜBHƏLİ / ❌ PHISHING / ❔ YOXLANMADI, PDF və ya Markdown (`.md`) report.

---

## Addım 1. Python var?

PowerShell açın (Start → `PowerShell` yazın) və bunu yazın:

```powershell
python --version
```

| Nəticə | Nə etməli |
|---|---|
| `Python 3.9` və ya daha yeni | **Addım 3**-ə keçin |
| Xəta və ya Microsoft Store açılır | **Addım 2** |

---

## Addım 2. Python quraşdırmaq (yoxdursa)

**Yol A (tövsiyə):** IT / Software Center-dən **Python 3** quraşdırılmasını istəyin.

**Yol B (IT icazə verirsə, admin lazım deyil):**
1. Rəsmi saytdan Windows installer-i yükləyin: https://www.python.org/downloads/windows/
2. Installer-in ilk ekranında:
   - ☑ **Add python.exe to PATH**: mütləq işarələyin
   - ☐ "Use admin privileges" işarəsini **götürün** (öz istifadəçiniz üçün quraşdırılır)
3. **Customize installation** seçsəniz **tcl/tk and IDLE** işarəli qalsın (pəncərə üçün lazımdır).
4. Quraşdırmadan sonra PowerShell-i bağlayıb yenidən açın və `python --version` yoxlayın.

> VS Code olması kifayət deyil: Python-un özü quraşdırılmalıdır.

---

## Addım 3. Proqramı quraşdırmaq

**`Merchant Check Setup.cmd`** faylına iki dəfə klikləyin (faylı komanda rəhbərindən alın: ortaq qovluq / Teams).

- Windows "Windows protected your PC" desə: **More info → Run anyway**
- Masaüstündə **Merchant Check** ikonu yaranır və proqram açılır.
- Yeni versiya gələndə eyni faylı yenidən açın: tarixçə silinmir.

---

## Addım 4. İstifadə: pəncərə

1. Masaüstündə **Merchant Check** ikonuna klikləyin.
2. Sayt, descriptor və ya merchant adını yazın, Enter basın:
   - `lolaspeak.com`
   - `ENGLISH LOLASPEAK.COM`
   - `Lola Speak` (yalnız ad: proqram saytı özü tapır, **tapılan saytı yoxlayın**)
3. Nəticə ekranda: domen yaşı, phishing bazaları, brend təqlidi, kart/OTP forması, ödəniş sistemi, abunəlik qiymətləri.
4. **⭳ PDF report yüklə**: `Downloads\Merchant Reports` qovluğuna saxlanır.
5. **⟲ Tarixçə**: əvvəlki yoxlamalar, axtarış, Excel-ə çıxarış.
6. **👁 Nəzarətə al**: şübhəli merchant hər 24 saatdan bir avtomatik yenidən yoxlanır (proqram açıq olanda). Dəyişiklik olsa, yuxarıda sarı zolaq çıxır. Siyahıya baxmaq: **Nəzarət siyahısı** linki.
7. Yuxarıda yaşıl **"⬆ Yeni versiya var — Yenilə"** zolağı çıxsa, **Yenilə** basın: proqram özü yenilənib yenidən açılır.
8. **Şəbəkə və kit** tabı: phishing kit izləri (Telegram bot, webhook), eyni şəbəkədəki başqa saytlar, UK şirkət reyestri, rəylərdəki şikayətlər. Qırmızı nöqtə (●) varsa, oraya mütləq baxın.
9. **⚙ Cloudflare** (istəyə bağlı): Cloudflare tokeni əlavə etsəniz, bank şəbəkəsindən açılmayan saytlar da Cloudflare-in serverində yoxlanır. Qaydası README-dədir, tokeni heç kimə göndərməyin.
10. **⚙ API açarları** (istəyə bağlı): urlscan, abuse.ch və AbuseIPDB-nin pulsuz açarlarını yazsanız, phishing bazaları və IP şikayətləri də yoxlanır. Hər əməkdaş öz açarını yaradır, açarı heç kimə göndərməyin.
11. **Kopyalamaq**: nəticədəki istənilən mətni mouse ilə seçib **Ctrl+C** basın (seçim özü itir). Axtarış sahəsində sağ klik → **Yapışdır** və ya **Yapışdır və yoxla**. Sağ paneldə yoxlamaya sağ klik → **Domeni kopyala**. Ctrl+C / Ctrl+V rus klaviaturasında da işləyir. Sağ klik → **Bütün nəticəni kopyala** ticket (JIRA / OTRS) üçün hazır mətn verir.
12. **Bildiriş**: yoxlama bitəndə ekranın sağ aşağısında Windows bildirişi çıxır. Başqa pəncərədə olsanız, tapşırıq panelindəki ikon yanıb-sönür.
13. Səhv merchant yazmısınızsa: yenisini yazıb Enter basın və ya **✕** (Esc). Köhnə axtarış dərhal dayanır.
14. **Sol menyu**: Yoxlama · Tarixçə · Nəzarət · Ayarlar. Hamısı eyni pəncərədə açılır. Cloudflare və API açarları **Ayarlar**-dadır.
15. **Nəticə kartı**: risk şkalası (yaşıl → sarı → qırmızı) və **əsas səbəblər** (məs. +40 kart + OTP forması). Yoxlama gedərkən addımlar canlı görünür.
16. **Qısayollar**: Ctrl+L axtarış · Ctrl+P PDF · Ctrl+H tarixçə · F5 yenidən yoxla · Ctrl+Shift+C bütün nəticəni kopyala · Ctrl+1…4 səhifələr. Rus klaviaturasında da işləyir.
17. **İşıqlı / tünd rejim**: sol menyunun aşağısındakı ☀ / 🌙 düyməsi və ya Ayarlar → Ümumi. Bildirişi və animasiyaları da orada söndürmək olar.

---

## Addım 5. İstifadə: Markdown (.md) report

Pəncərə əvəzinə md report lazımdırsa, PowerShell-də proqram qovluğuna keçin:

```powershell
cd "$env:LOCALAPPDATA\MerchantCheck"
```

Bir merchant:

```powershell
python merchant_check.py lolaspeak.com
```

Bir neçə merchant birdən:

```powershell
python merchant_check.py lolaspeak.com example-shop.xyz "Lola Speak"
```

Siyahı faylından (hər sətirdə bir merchant):

```powershell
python merchant_check.py --file merchants.txt
```

Sürətli yoxlama (ödəniş, Wayback, App Store olmadan):

```powershell
python merchant_check.py --quick lolaspeak.com
```

Reportlar `reports\` qovluğuna yazılır, məs. `reports\lolaspeak.com_20261219_1256.md`.
Bir neçə merchant yoxlananda əlavə olaraq ümumi cədvəl yaranır: `reports\summary_<tarix>.md` (merchant | nəticə | score).
Başqa qovluq üçün: `--out "C:\Users\<ad>\Documents\Reports"`.

---

## Nəticəni necə oxumalı

| Score | Nəticə | Nə etməli |
|---|---|---|
| 0–29 | ✅ REAL | Qeyd et və bağla |
| 30–59 | ⚠️ ŞÜBHƏLİ | Monitorinqə al, Safer Payments-də rule / watchlist |
| 60+ və güclü əlamət | ❌ PHISHING | Blok, scheme-ə fraud kimi cavab, kartları yoxla (CPP) |
| — | ❔ YOXLANMADI | Əsas yoxlamalar alınmadı: REAL sayma. Yenidən yoxla və ya saytı əl ilə yoxla |

Proqram köməkçidir: **son qərarı analitik verir.** Safer Payments / Way4 tarixçəsini (MCC, ECI, decline, chargeback) ayrıca yoxlayın.

---

## Təhlükəsizlik qaydaları

- Yalnız **sayt və ya merchant adı** yazın. **PAN, MID, müştəri adı, hesab nömrəsi yazmayın.** Proqram 13–19 rəqəmli nömrəni qəbul etmir.
- Şübhəli saytı öz brauzerinizdə açmayın: proqram onu izolə olunmuş, görünməz Edge pəncərəsində yoxlayır.
- Saytdakı formalara heç nə yazmayın, heç nə yükləməyin.

---

## Problem olsa

| Problem | Həll |
|---|---|
| "Python tapılmadı" | Addım 2 |
| İkon yoxdur | `Merchant Check Setup.cmd`-i yenidən açın |
| "Sayt tapılmadı" | Domeni özünüz yazın (məs. `lolaspeak.com`) |
| Bəzi yoxlamalar alınmadı | Şəbəkə / servis müvəqqəti cavab vermədi, bir az sonra təkrar edin |
| Başqa sual | Komanda rəhbərinə müraciət edin |

18. **Yeni görünüş (2026-12-19):**
    - Şrift: Rubik (pulsuz, OFL lisenziyası), bütün proqramda tək şrift. Proqramla birlikdə gəlir, kompüterə quraşdırılmır.
    - Proqram ilk açılanda qısa təlimat və nümunələr göstərilir. Nümunəyə klikləsəniz, yoxlama başlayır.
    - Nəticə kartında saytın kiçik ekran şəkli görünür. Klikləyin: böyük açılır. Saytı brauzerdə açmağa ehtiyac yoxdur.
    - Sağ paneldə "Son 7 gün" qrafiki: hər gün neçə yoxlama, neçəsi phishing (qırmızı) və şübhəli (sarı).
    - Son yoxlamaların üstündə filtrlər: Hamısı · Phishing · Şübhəli · Real.
    - Ayarlar → Görünüş → **Yığcam görünüş**: noutbuk və kiçik ekranlar üçün.
    - PDF report proqramla eyni üslubdadır: MC loqosu, risk şkalası, faktlar kartlarda.

