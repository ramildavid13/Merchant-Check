# Merchant Check — Anti-Fraud sayt yoxlama aləti

Mastercard / Visa-dan gələn merchant və ya saytın **real**, yoxsa **phishing / fraud** olduğunu avtomatik yoxlayır və hər sayt üçün Markdown (`.md`) report yazır.

## Ən sadə yol

**Bir dəfə:** **`Merchant Check Setup.cmd`** faylına iki dəfə klikləyin. Bu tək fayldır, qovluq lazım deyil. Proqram quraşdırılır, Masaüstündə və Start menyusunda **"Merchant Check"** ikonu yaranır və proqram dərhal açılır (admin hüququ lazım deyil).

- Faylı əməkdaşlara ortaq şəbəkə qovluğu və ya Teams vasitəsilə göndərin (e-poçt `.cmd` fayllarını çox vaxt bloklayır).
- Windows "Windows protected your PC" desə: **More info → Run anyway**.
- Yeni versiya çıxanda eyni faylı yenidən açmaq kifayətdir: tarixçə və `config.json` silinmir.
- `Install.bat` da eyni quraşdırıcını (`Merchant Check Setup.cmd`) işə salır.

**Hər dəfə:** masaüstündəki ikona iki dəfə klikləyin. Pəncərəni ✕ ilə bağlasanız, proqram saatın yanındakı MC ikonunda işləməyə davam edir (nəzarət siyahısı yoxlanır). Yenidən açanda təmiz **Check** səhifəsi ilə açılır, son baxdığınız səhifə ilə yox. Yoxlama gedirsə, o qalır. Tam bağlamaq: MC ikonuna sağ klik → **Çıx**. Açılan pəncərədə sayt, descriptor və ya merchant adını yazın (məs. `lolaspeak.com`, `ENGLISH LOLASPEAK.COM`, `Lola Speak`) və Enter basın. Analiz ~15 saniyə çəkir. Nəticə: ✅ REAL / ⚠️ ŞÜBHƏLİ / ❌ PHISHING / ❔ YOXLANMADI.

Kart nömrəsinə oxşayan rəqəm (13–19 rəqəm) yazılsa, proqram yoxlamanı başlatmır.

Yalnız ad yazılanda proqram uyğun saytı özü tapır (internet axtarışı, App Store, ehtimal olunan domenlər) və tapdığı saytı nəticənin altında göstərir. **Tapılan saytın düzgün olduğuna baxın.**

Nəticədən sonra:
- **⭳ PDF report yüklə**: qısa report (1-ci səhifə) + saytın screenshot-u (2-ci səhifə) `Downloads\Merchant Reports` qovluğuna saxlanılır.

## Tarixçə

Hər yoxlama avtomatik yadda saxlanır.
- Eyni merchant yenidən yoxlananda nəticənin altında görünür: **"⟲ Əvvəl 2 dəfə yoxlanıb · son: 12.12.2026 14:20 · ✅ REAL · analitik"**. Nəticə dəyişibsə: **"⚠ Nəticə dəyişib: əvvəl ⚠️ → indi ❌"**.
- **⟲ Tarixçə** düyməsi: bütün yoxlamaların siyahısı (tarix, merchant, nəticə, score, PSP, yoxlayan), axtarış, **Excel-ə çıxar** (CSV, `Downloads\Merchant Reports`).
- **Köhnə nəticəyə baxmaq:** Tarixçədə sətrə iki dəfə klikləyin. O günkü tam nəticə saytı yenidən yoxlamadan açılır: səbəblər, plitələr, saytın görünüşü, PDF və scheme cavabı. Altda "📁 Saxlanmış nəticə · tarix · analitik" yazılır. Saytı indi yenidən yoxlamaq üçün **Yenidən yoxla** düyməsini, sağ kliki və ya F5-i istifadə edin. Bu imkan bu versiyadan sonrakı yoxlamalar üçün işləyir; köhnə qeydlər yenidən yoxlanır.
- Tam nəticələr tarixçə ilə eyni qovluqda, `results\` alt qovluğunda saxlanır. Bir yoxlama təxminən 10 KB tutur, saytın şəkli isə təxminən 100 KB. Şəkillər 180 gündən sonra avtomatik silinir, nəticənin özü qalır.
- Yalnız merchant / domen və nəticə saxlanır, müştəri məlumatı saxlanmır. Mətnlərdəki kart nömrələri saxlanmadan əvvəl silinir. Səhifələrin xam mətni saxlanmır.

**Ortaq qovluq (bütün komanda üçün):** `config.json`-da ortaq qovluğu yazın:
```json
{ "render": true, "history_dir": "\\\\server\\share\\MerchantCheck", "update_dir": "\\\\server\\share\\MerchantCheck" }
```
və ya quraşdırıcını bu ayarla düzəldin: `python build_setup.py --shared "\\server\share\MerchantCheck"`.
Ortaq qovluqda tarixçə, nəzarət siyahısı və yeniləmələr saxlanır. Qovluq əlçatan olmasa, proqram tarixçəni öz kompüterdə saxlayır.

## Nəzarət siyahısı (watchlist)

Şübhəli merchant-ı yoxladıqdan sonra **👁 Nəzarətə al** basın.
- Proqram açıq olanda nəzarətdəki merchant-lar **hər 24 saatdan bir avtomatik yenidən yoxlanır** (arxa planda, işinizə mane olmur).
- Dəyişiklik olsa, yuxarıda sarı zolaq çıxır: **"👁 Nəzarət: 1 merchant-da dəyişiklik var"**. İzlənən dəyişikliklər:
  - nəticə dəyişib (məs. ⚠️ → ❌)
  - score 15+ bal dəyişib
  - domen phishing bazasına düşüb
  - sayt bağlanıb və ya yenidən açılıb
  - PSP dəyişib
- **Nəzarət siyahısı** linki: bütün siyahı, son nəticə, dəyişikliklər, kim əlavə edib. Düymələr: *İndi hamısını yoxla*, *Dəyişiklikləri gördüm*, *Siyahıdan çıxar*. İki dəfə klik: əsas pəncərədə yoxla.
- Ortaq qovluq təyin olunubsa, siyahı bütün komanda üçün ortaqdır (`watchlist.json`).

## Avtomatik yenilənmə

Ortaq qovluq təyin olunubsa, proqram açılanda (və saatda bir) orada yeni versiya olub-olmadığını yoxlayır.
Yeni versiya varsa, yuxarıda yaşıl zolaq çıxır: **"⬆ Yeni versiya var — Yenilə"**. Basanda proqram bağlanır, yenilənir və yenidən açılır. Ayarlar (`config.json`) və tarixçə qorunur.

**Yeni versiyanı hamıya göndərmək** (proqramı yeniləyən şəxs):
```powershell
python build_setup.py --publish "\\server\share\MerchantCheck"
```
Bu əmr yeni `Merchant Check Setup.cmd` düzəldir və onu `version.txt` ilə birlikdə ortaq qovluğa qoyur.
⚠️ Həmin qovluğa **yazmaq** hüququ yalnız proqramı yeniləyən şəxsdə olmalıdır: oraya qoyulan fayl hamının kompüterində işə düşür.

## Cloudflare (Radar + URL Scanner) — istəyə bağlı

Token əlavə edilsə, iki yoxlama da işə düşür:
- **Cloudflare Radar**: domen dünyanın ən populyar saytları arasındadırmı (top 100 000-dədirsə −10) və onun kateqoriyası. "Phishing / Malware" kateqoriyası varsa +30.
- **Cloudflare URL Scanner**: sayt Cloudflare-in serverində açılır. **Bankın DNS-i saytı bloklayanda belə** səhifənin kodu, screenshot-u, real IP-si və "malicious" hökmü alınır (malicious: +30). Kart / OTP forması və phishing kit izləri bu surətdə yoxlanır.
  - Yeni skan yalnız sayt bank şəbəkəsindən açılmayanda və ya şübhəli əlamət olanda göndərilir (skan 10–40 saniyə çəkir). Əks halda yalnız son skanlara baxılır.
  - Skanlar **Unlisted** rejimindədir. Cloudflare-ə yalnız sayt ünvanı gedir.
  - **Pulsuz hesabın məhdudiyyətləri:** səhifə kodu (DOM) verilmir, yalnız hökm (malicious), real IP, başlıq və screenshot gəlir. Skan sayı limitlidir: limit dolanda proqram bunu yazır, bir neçə dəqiqə sonra yenidən yoxlayın. Son 7 gündə skan olunmuş saytda yeni skan göndərilmir, köhnəsi götürülür.

**Qoşmaq:**
1. dash.cloudflare.com-da pulsuz hesab açın.
2. Account ID-ni kopyalayın (Account Home → ⋯ → Copy account ID).
3. My Profile → API Tokens → Create Token → Custom token. İcazələr: *Account › URL Scanner › Edit* və *Account › Radar › Read*.
4. Proqramda **⚙ Cloudflare** linkini basın, Account ID və tokeni yazın, **Yoxla və saxla** basın.

Token `%LOCALAPPDATA%\MerchantCheck\cloudflare.dat` faylında Windows DPAPI ilə şifrəli saxlanır: yalnız həmin Windows istifadəçisi aça bilir, Setup-a və GitHub-a düşmür. Alternativ: `CLOUDFLARE_API_TOKEN` və `CLOUDFLARE_ACCOUNT_ID` mühit dəyişənləri.
⚠️ Xarici servisə domen göndərilməsini IT security ilə razılaşdırın.

## Pulsuz təhdid API-ları (urlscan, abuse.ch, AbuseIPDB, Shodan) — istəyə bağlı

Proqramda **⚙ API açarları** linkini basın, açarı yapışdırıb **Yoxla və saxla** basın. Servislərə yalnız domen və ya saytın IP-si gedir.

| Servis | Açar haradan | Nə verir | Bal |
|---|---|---|---|
| **urlscan.io** | urlscan.io → Settings & API → API Keys | Sayt bankdan açılmayanda köhnə urlscan skanındakı **səhifə kodu** oxunur: kart / OTP forması, phishing kit izləri (+40-a qədər) | — |
| **abuse.ch** (URLhaus + ThreatFox) | auth.abuse.ch → Optional → Auth-Key | URLhaus-da zərərli URL-lər və ya Spamhaus/SURBL: +30. ThreatFox-da təhdid göstəricisi (IOC): +40 | +30 / +40 |
| **AbuseIPDB** | abuseipdb.com → Account → API | Saytın IP-sinə gələn şikayətlər: risk ≥50%: +20, ≥10% və 5+ şikayət: +10, Tor: +10 | +10 / +20 |
| **Shodan InternetDB** | açar lazım deyil | IP-dəki açıq portlar, teqlər (compromised / malware: +20), məlum zəifliklər. **Bank şəbəkəsində bloklanıb** | +20 |

- Rəsmi bank saytları və 100-dən çox zərərli URL olan böyük platformalar (fayl paylaşma, hosting) bal almır.
- Cloudflare və digər CDN IP-ləri yoxlanmır: o IP minlərlə sayta aiddir.
- Açarlar `%LOCALAPPDATA%\MerchantCheck\apikeys.dat` faylında DPAPI ilə şifrəli saxlanır. Alternativ: `URLSCAN_API_KEY`, `ABUSECH_AUTH_KEY`, `ABUSEIPDB_API_KEY` mühit dəyişənləri.
- Nəticələr **Şəbəkə və kit** tabında, **Təhdid bazaları / IP** sətrindədir.

## Açarları komanda ilə paylaşmaq (bir klik)

Komanda rəhbəri açarları öz proqramında saxlayır (**⚙ Cloudflare**, **⚙ API açarları**), sonra:

```
python build_setup.py --team-keys
```

`Merchant Check Setup (komanda).cmd` yaranır. Əməkdaş onu klikləyir, proqram açılanda açarlar onun Windows profilində DPAPI ilə şifrələnir və açıq mətnli fayl silinir. Heç nə yazmaq lazım deyil.

- ⚠️ Bu faylın içində açarlar var. **Yalnız bank daxilində paylaşın** (ortaq qovluq, daxili poçt). GitHub-a, xarici çata yükləməyin. `.gitignore` onu git-dən kənarda saxlayır.
- Bütün komanda eyni hesabın limitini işlədir (Cloudflare skan limiti, urlscan gündəlik limit).
- Açar sızarsa: Cloudflare-də **Roll** edin, yeni açarı proqramda saxlayın və komanda Setup-ını yenidən düzəldin.
- Əməkdaşın öz açarı varsa, o saxlanılır, üzərinə yazılmır.

## Yeni quraşdırıcı düzəltmək

Kodda dəyişiklik edəndən sonra: `python build_setup.py`. Yeni `Merchant Check Setup.cmd` yaranır.

Quraşdırıcını düzəltməzdən əvvəl testləri işə salın: `python tests/run.py`. Testlər internetə çıxmır və təxminən 5 saniyə çəkir; hamısı keçməlidir. QA sənədləri (risk xəritəsi, test planı, təhlükəsizlik, buraxılış qərarı) `qa/` qovluğundadır.

## Sayt versiyası (brauzerdə)

Eyni yoxlama brauzerdə də işləyir (`web_app.py`). Hələlik yalnız bu kompüterdə açılır:
**Merchant Check Web.bat** faylına iki klik edin: server arxa planda açılır və brauzerdə http://127.0.0.1:8765 özü açılır
(ikinci dəfə klikləsəniz, sadəcə səhifə yenidən açılır). Server kompüter söndürülənə qədər işləyir. Merchant adı və ya domen yazıb **Yoxla** basın; nəticə, şəkil və PDF hesabat pəncərəli proqramdakı kimidir.

Bankın daxili serverinə qoyulanda (IT təsdiqindən sonra):

```powershell
python web_app.py --host 0.0.0.0 --port 8765 --allow merchantcheck.bank.local
```

`--allow`: komandanın brauzerdə yazacağı ünvan. Başqa ünvanla gələn sorğular rədd olunur. Kart nömrəsi yazılsa, sorğu qəbul edilmir; saytdan gələn mətn səhifəyə yalnız mətn kimi qoyulur.

## Tam səhifə yoxlaması (Edge)

Proqram saytı görünməz Edge pəncərəsində (müvəqqəti, təmiz profil) tam yükləyir: JavaScript ilə açılan kart, OTP və login formalarını, ödəniş səhifəsini görür və screenshot çəkir. Söndürmək üçün `config.json`-da `"render": false` yazın.
Edge 7 saniyədə cavab verməsə, ikinci cəhd paralel başlayır (hansı tez bitsə, o götürülür); ən çox 20 saniyə gözlənilir. Yeni axtarış və ya ✕ basanda Edge dərhal bağlanır.

⚠️ Bu zaman şübhəli saytın kodu kompüterdə işləyir (izolə olunmuş profildə). Ən təhlükəsizi aləti ayrıca kompüterdə və ya VM-də işlətməkdir. IT security ilə razılaşdırın.

## Nə lazımdır

- **Python 3.9+** (əlavə kitabxana lazım deyil)
- Yoxlamaq üçün: PowerShell-də `python --version`

## İstifadə

Skriptin olduğu qovluqda PowerShell açın:

```powershell
python merchant_check.py lolaspeak.com
```

Descriptor-u olduğu kimi yazmaq olar, skript domeni özü tapır:

```powershell
python merchant_check.py "ENGLISH LOLASPEAK.COM"
```

Bir neçə sayt birlikdə:

```powershell
python merchant_check.py site1.com site2.xyz "SHOP EXAMPLE.NET"
```

Fayldan (hər sətirdə bir domen):

```powershell
python merchant_check.py --file domains.txt
```

Sürətli rejim (deep yoxlamalar olmadan):

```powershell
python merchant_check.py --quick site.com
```

Report-lar `reports\` qovluğuna yazılır (`--out` ilə dəyişmək olar). Bir neçə sayt yoxlananda əlavə olaraq `summary_*.md` xülasə cədvəli yaranır.

## Nə yoxlanır

| # | Yoxlama | Mənbə |
|---|---|---|
| 1 | Domen yaşı, registrar, qeydiyyat müddəti | rdap.org |
| 2 | DNS, hosting, MX | Windows DNS / nslookup |
| 3 | SSL sertifikatı və tarixçəsi, şübhəli subdomainlər | sayt, crt.sh |
| 4 | Brend təqlidi (bank, scheme, dövlət, məşhur brendlər), typosquatting, punycode, riskli TLD | daxili siyahı |
| 5 | Saytın məzmunu: kart + OTP / PIN formaları, tələ mətnləri, APK linkləri, şirkət adı, e-poçt, ölkə | saytın HTML-i |
| 6 | Reputasiya: köhnə skanlar və "malicious" işarələri | urlscan.io (yalnız axtarış) |
| 6a | **Phishing bazaları**: ~800 000 phishing domeni. Siyahı gündə bir dəfə yüklənir, yoxlama kompüterdə aparılır (domen heç yerə göndərilmir). Tapılsa: ❌. Yalnız əlavə siyahıda (destroylist, polkadot-js, ShadowWhisperer) varsa və ya sayt çox tanınmışdırsa: ⚠️, əl ilə yoxlayın | Phishing.Database, destroylist, polkadot-js, ShadowWhisperer və MISP tanınmış sayt siyahıları (`raw.githubusercontent.com`; ehtiyat: `phish.co.za`), BlockList Project (`blocklistproject.github.io`). Bu ünvanlar bankın proxy-sində açıq olmalıdır |
| 6a² | **Qısa linklər** (bit.ly, t.co…): arxasındakı sayt tapılır və o yoxlanır; tapılmasa nəticə ❔ olur, REAL olmur | qısa linkin özü, `short_links.txt` |
| 6a³ | **Fırıldaq formaları**: kartı və ya parolu başqa sayta göndərən forma, sındırılmış WordPress qovluğunda login, kripto cüzdanın bərpa sözləri, gizli yönləndirmə, Cloudflare phishing xəbərdarlığı, linkdə `@` hiyləsi | saytın HTML-i |
| 6b | **Bank brendi məzmunda**: başlıqda / mətndə AZ bank, e-gov, Visa / Mastercard adı + forma; 3-D Secure səhifəsinin təqlidi; saytın ikonunun (favicon) rəsmi bank ikonu ilə eyni olması | sayt, bankların rəsmi saytları |
| 6c | **Hosting və registrar riski**: IP şəbəkəsi və ölkə, riskli VPS hosting, phishing-də çox istifadə olunan registrar-lar, yalnız pulsuz e-poçt (gmail, mail.ru…) | rdap.org |
| 6d | **Saxta mağaza və cloaking**: gənc domendə 70–99% endirim, saxta taymer, kripto ödəniş, yeni Shopify şablonu; bot və brauzerin fərqli səhifə görməsi | sayt |
| **Deep** | | |
| 7 | Ödəniş axını: PSP (Stripe, Solidgate, Paddle və s.), tracking ID-lər (Google Ads / Analytics, FB Pixel) | sayt və onun ödəniş səhifələri |
| 8 | Wayback tarixçəsi: domen əvvəl başqa məqsədlə işlənibmi | web.archive.org |
| 9 | App Store: rəsmi tətbiq, satıcı şirkət, reytinq, ödəniş şikayətləri | itunes.apple.com |
| 9a | Google Play: Android tətbiqi, tərtibatçı, reytinq, yükləmə sayı; tətbiqin saytı bu domendirsə rəsmi sayılır | play.google.com |
| 11 | **Phishing kit izləri**: kodda Telegram bot (token gizlədilir), Discord webhook, forma məlumatını xarici servisə göndərmə (Formspree, Google Apps Script, ngrok…), `next.php` / `send.php` tipli forma, antibot / skaner bloklama, açıq qovluq (Index of /). Kart və ya login forması ilə birlikdə Telegram/Discord tapılsa: +40 (❌) | saytın HTML-i və öz JS faylları (yalnız mətn kimi oxunur) |
| 12 | **Bağlı saytlar (şəbəkə)**: eyni SSL sertifikatındakı domenlər, eyni IP-dəki saytlar, eyni JS faylı olan saytlar. Qonşu domen phishing bazasındadırsa +25, brend / tələ sözlü qonşular +15. Cloudflare kimi ortaq platformalar və ümumi kitabxanalar nəzərə alınmır | crt.sh, urlscan.io (yalnız axtarış) |
| 13 | **Şirkət reyestri (UK)**: saytdakı şirkət UK Companies House-da axtarılır (növü də uyğun olmalıdır: Ltd ≠ L.P.). Ləğv olunubsa +20, 6 aydan gəncdirsə +10, 3 ildən çox aktivdirsə −5 | find-and-update.company-information.service.gov.uk |
| 14 | **Rəylərdə şikayətlər**: Google Play-də görünən rəylərdə "scam, fraud, refund, unauthorized" kimi şikayətlər | play.google.com |
| — | **Bankın DNS qoruması**: domen bank şəbəkəsində Palo Alto tərəfindən bloklanıbsa (sinkhole), bu ayrıca göstərilir (+30). Bu halda sayt açılmır; real IP urlscan tarixçəsindən götürülür | bankın DNS-i |
| 10 | Şirkət: reyestr və sanksiya üçün hazır linklər | OpenCorporates, OpenSanctions, ölkə reyestri |

## Ödəniş sistemi və əməliyyat axını

Pəncərədə **"Ödəniş sistemi və axın"** tabı, PDF-də isə ayrıca bölmə var. Göstərilir:

- **PSP** və onun növü: adi PSP (Stripe, Adyen, Checkout.com…), **Merchant of Record** (Paddle, FastSpring, 2Checkout, Xsolla — rəsmi satıcı onlardır, saytın özü deyil), orchestration (Primer, Solidgate), subscription billing (Chargebee, Recurly), wallet / BNPL / kripto, yerli (Azericard, GoldenPay).
- **Ödəniş üsulları:** kart, Apple Pay, Google Pay, PayPal, Klarna, kripto, App Store (Apple In-App).
- **Kart məlumatı hara daxil edilir:** PSP iframe-i, PSP-nin ödəniş səhifəsi (redirect), overlay və ya saytın **öz formu** (phishing-də tipik).
- **Əməliyyat zənciri:** PSP → acquirer bank → Visa / Mastercard → issuer (ABB).
- **3-D Secure** kodda görünür, yoxsa yox; abunəlikdə ilk ödəniş CIT, sonrakılar MIT / recurring (3DS-siz).
- **Çıxarışda gözlənilən ad** (məs. `PADDLE.NET*`, `APPLE.COM/BILL`).
- **Sübut:** PSP-nin nəyə görə tapıldığı (məs. kodda `PAYMENT_PROVIDER = "stripe"`, Stripe live public key, Stripe Checkout session).

PSP saytın HTML-ində, açılan səhifədə və saytın **öz JavaScript fayllarında** axtarılır (fayllar yalnız mətn kimi oxunur, işə salınmır).
Acquirer bankı saytdan görünmür: onu Way4-də acquirer BIN / ARN, MCC, ECI və recurring flag ilə yoxlayın.

## Abunəlik (subscription) yoxlaması

Sayt aylıq / həftəlik abunəlik satırsa, pəncərədə ayrıca **"Abunəlik"** kartı çıxır, PDF-də isə cədvəl olur:

| Növ | Qiymət | Dövr | Aylıq tutulan |
|---|---|---|---|
| Trial (7 gün) | $0.99 | bir dəfə | — |
| Abunəlik | $6.99 | həftə | ~$30.29 |

- Qiymətlər saytdan, Terms / Privacy səhifələrindən, ödəniş səhifəsindən və (rəsmi tətbiq varsa) App Store-dan götürülür.
- Həftəlik, 4 həftəlik, 3/6 aylıq və illik qiymət **aylığa çevrilir**.
- Auto-renew, refund müddəti və ləğv qaydası da göstərilir.
- Dispute riski əlamətləri: ucuz trial + yüksək aylıq ödəniş ("trial trap"), həftəlik ödəniş, qiymətin gizlədilməsi, ləğv qaydasının olmaması.
- Qiymət çox vaxt yalnız qeydiyyatdan sonra görünür: onda "saytda dövrlü qiymət tapılmadı" yazılır. Belə halda dəqiq məbləği Way4 / Safer Payments-dəki tranzaksiyalardan yoxlayın.

## Nəticə necə hesablanır

Hər tapıntı bal verir (məs. kart + OTP forması **+40**, brend təqlidi **+30**, domen < 30 gün **+25**, köhnə və təmiz domen **−20**).

| Score | Nəticə |
|---|---|
| 0–29 | ✅ REAL (aşağı risk) |
| 30–59 | ⚠️ ŞÜBHƏLİ (əlavə yoxlama) |
| 60+ və ən azı bir güclü əlamət (30+), yaxud 40+ əlamət (qara siyahı, kart + OTP forması) | ❌ PHISHING / FRAUD |

**Öz qaydalarınız (Rules səhifəsi, Ctrl+5):** şərt (domen, zona, domen yaşı, səhifə mətni, ölkə, PSP, kart forması…) və nəticə seçilir, kod lazım deyil. "Köhnə nəticələrdə sına" düyməsi qaydanın hansı saxlanmış saytlara düşəcəyini əvvəlcədən göstərir.

| Nəticə | Nə edir |
|---|---|
| Bal əlavə et | 1–25 bal; bütün qaydalar birlikdə ən çoxu 30, təkbaşına PHISHING yaratmır |
| ⚠️ ŞÜBHƏLİ et | əl ilə yoxlama tələb edir |
| ✅ Etibarlı say | yalnız dəqiq domen; zəif siqnallar sayılmır, qara siyahı və kart + OTP forması sayılır |
| ❌ Blokla | yalnız dəqiq domen; həmişə PHISHING |

7 hazır qayda var, hamısı yalnız yeni domenlərə aiddir və söndürülə bilər. Qaydalar `rules.json` faylındadır: ortaq qovluq təyin olunubsa, bütün komanda üçün ortaqdır və qovluğa yaza bilən hər kəs onları dəyişə bilər.

**Oxşar domenlər (Watchlist səhifəsində düymə):** bankın domeninin (məs. `abb-bank.az`) mümkün saxta yazılışlarını düzəldir və hansıların hazırda mövcud olduğunu göstərir. Yalnız DNS sorğusu göndərilir, saytlar açılmır. Mövcud olması hələ phishing demək deyil: iki dəfə klikləyib yoxlayın.

**İstifadə olunan açıq layihələr:** [dnstwist](https://github.com/elceef/dnstwist) (Apache-2.0, `dnstwist-LICENSE.txt`), [destroylist](https://github.com/phishdestroy/destroylist) (MIT), [polkadot-js/phishing](https://github.com/polkadot-js/phishing) (Apache-2.0), [ShadowWhisperer/BlockLists](https://github.com/ShadowWhisperer/BlockLists) və [mcc-codes](https://github.com/greggles/mcc-codes) (public domain), [MISP warning lists](https://github.com/MISP/misp-warninglists) (CC0), [ShortURL-Services-List](https://github.com/sambokai/ShortURL-Services-List) (Beerware).

**Səhv həyəcanın qarşısı:** zəif əlamətlər (gənc domen, əlaqə yoxdur, "hədiyyə" sözü) toplansa da, təkbaşına PHISHING vermir, ən çoxu ⚠️ ŞÜBHƏLİ olur. Heç bir brendi təqlid etməyən köhnə (2+ il) saytda kart + OTP forması yeganə güclü əlamətdirsə, nəticə ⚠️ olur: formaya əl ilə baxın. Footer-də "Verified by Visa" yazısı və ya login forması olan mağazada bank adının keçməsi (məs. "Birbank ilə hissəli ödəniş") bal vermir.
| risk az, amma sayt açılmadı, phishing bazaları yüklənmədi və ya domen yaşı bilinmir | ❔ YOXLANMADI: REAL sayılmaz, yenidən və ya əl ilə yoxlayın |

Alınmayan yoxlamalar nəticə kartında sarı sətirdə göstərilir. **−20** (köhnə domen) yalnız reputasiya mənbələri cavab verəndə verilir; VAT, LEI və şirkət reyestri uyğunluğu yalnız məlumatdır (0 bal).

**Dispute riski** ayrıca göstərilir (Aşağı / Orta / Yüksək). Abunəlik modelli real merchant ✅ REAL ola bilər, amma müştəri şikayətləri ("bu əməliyyatı tanımıram") çox olar. Bu fraud deyil, subscription dispute-dur.

## Təhlükəsizlik qaydaları

- Skriptə **yalnız domen və ya descriptor** yazın. PAN, MID, müştəri adı, hesab nömrəsi **yazmayın**.
- Kənar servislərə yalnız domen gedir.
- Skript saytın yalnız HTML-ini oxuyur: **JavaScript işlətmir, forma doldurmur, fayl yükləmir.**
- Şübhəli saytı iş brauzerində açmayın. Əl ilə baxmaq lazımdırsa, izolə olunmuş mühitdən istifadə edin.

## Məhdudiyyətlər

- Trustpilot, Reddit, ScamAdviser və axtarış sistemləri (Google, Bing, DuckDuckGo) avtomatik sorğuları bloklayır. Proqram onlara baxmır, reportda hazır linklər var: əl ilə açıb baxın.
- urlscan səhifə kodunu (DOM) yalnız hesaba giriş edənlərə verir. Bank DNS-i bloklayan saytda kit izləri yoxlanmır.

- Ödəniş səhifəsi JavaScript ilə açılırsa, PSP-ni skript görməyə bilər. Bu halda report-da "əl ilə yoxlayın" yazılır.
- Şirkət reyestri və sanksiya yoxlaması avtomatik deyil, report-da hazır linklər verilir.
- Bankın şəbəkəsində SSL inspection olduğu üçün saytın hazırkı sertifikatı görünmür. SSL tarixçəsi crt.sh-dan alınır.
- `.az` kimi bəzi ölkə domenlərində WHOIS (RDAP) olmur, onda əl ilə yoxlayın.
- Daxili sistemləri (Safer Payments, Way4, VirusTotal) analitik özü yoxlamalıdır.

**Son qərarı həmişə analitik verir. Bu alət yalnız köməkçidir.**

## Claude Code istifadəçiləri üçün

Claude Code-da eyni yoxlamanın daha geniş versiyası var: brauzerlə ödəniş axınını açır və internetdə axtarış edir.

1. `SKILL.md` faylını bu qovluğa qoyun: `C:\Users\<istifadəçi_adı>\.claude\skills\merchant-check\`
2. Claude Code-da yazın: `/merchant-check sayt.com` (adi) və ya `/merchant-check deep sayt.com` (dərin)
