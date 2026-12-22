"""
Merchant Check — qaydalar (rules).
Komanda kod yazmadan öz qaydasını yaradır: şərtlər (hamısı ödənməlidir) → nəticə.
Fayl: tarixçə ilə eyni qovluqda rules.json (ortaq qovluq təyin olunubsa, bütün komanda üçün ortaqdır).

Səhv həyəcanın qarşısı: qaydanın balı təkbaşına PHISHING yaratmır (ən çoxu ŞÜBHƏLİ). PHISHING və "etibarlı"
yalnız dəqiq domen üçün verilə bilər. Fayldan heç bir kod və ya regex işlədilmir: yalnız sadə müqayisələr.
"""
import datetime as dt
import getpass
import json
import os
import random
import re
import tempfile
import threading

import history
from merchant_check import PATH_HOSTS, SHARED_HOSTS, _fold, form_fields, on_shared_host, registrable, seed_form, strip_code, strip_tags
from netsafe import mask_pans

PREFIX = "Qayda «"               # every finding made by a rule starts with this
PAGE_FACTS = ("card_form", "login_form", "asks", "apk")       # kept with a saved result, the page itself is not
MAX_POINTS = 30                  # all point rules together: at most this much for one check
FIELDS = {                       # key -> (label, kind)
    "domain": ("Domen", "text"), "tld": ("Zona (.com, .shop…)", "text"), "age": ("Domen yaşı (gün)", "num"),
    "hyphens": ("Domendə defis sayı", "num"), "title": ("Səhifənin başlığı", "text"),
    "text": ("Səhifədəki mətn", "text"), "country": ("Şirkətin ölkəsi", "text"),
    "host_country": ("Hostinq ölkəsi (kod)", "text"), "registrar": ("Registrar", "text"), "psp": ("Ödəniş sistemi (PSP)", "text"),
    "company": ("Şirkət adı", "text"), "email": ("E-poçt", "text"),
    "card_form": ("Kart forması", "bool"), "login_form": ("Login forması", "bool"),
    "fresh": ("Yeni sayt (1 ildən az və ya pulsuz hostinq)", "bool"),
    "asks": ("Məlumat istəyən forma (kart, login, telefon)", "bool"),
    "free_host": ("Pulsuz hostinqdə səhifə", "bool"),
    "apk": ("APK / EXE yükləmə linki", "bool"),
    "has_company": ("Şirkət adı göstərilib", "bool"),
    "has_email": ("E-poçt göstərilib", "bool"),
    "mx": ("Domenin e-poçt serveri (MX)", "bool"),
    "digits": ("Domendə rəqəm sayı", "num"),
    "subdomains": ("Subdomain sayı", "num"),
}
OPS = {
    "text": {"contains": "içində var", "word": "ayrıca söz kimi var", "is": "bərabərdir", "not_contains": "içində yoxdur"},
    "num": {"lt": "azdır", "gt": "çoxdur"},
    "bool": {"yes": "var", "no": "yoxdur"},
}
ACTIONS = {"points": "Bal əlavə et", "suspicious": "⚠️ ŞÜBHƏLİ et", "trusted": "✅ Etibarlı say", "phishing": "❌ Blokla (PHISHING)"}


def _c(field, op, value=""):
    return {"field": field, "op": op, "value": value}


def _r(rule_id, name, points, *conditions):
    """A ready-made rule that looks only at new sites and free-hosting pages."""
    return {"id": "b-" + rule_id, "name": name, "action": "points", "points": points,
            "conditions": [_c("fresh", "yes"), *conditions]}


BUILTIN = [                      # ready-made rules: all need a new domain, so established merchants never match
    {"id": "b-card", "name": "Yeni domendə kart forması", "action": "points", "points": 20,
     "conditions": [_c("age", "lt", "30"), _c("card_form", "yes")]},
    {"id": "b-gov", "name": "Yeni domendə dövlət / poçt / cərimə adı", "action": "points", "points": 20,
     "conditions": [_c("age", "lt", "90"), _c("domain", "contains", "azerpoct, azerpost, cerime, asanxidmet, asan-xidmet, e-gov")]},
    {"id": "b-words", "name": "Yeni domenin adında bank / kart sözü", "action": "points", "points": 15,
     "conditions": [_c("age", "lt", "90"), _c("domain", "word", "bank, kart, card, odenis, verify, secure, 3ds, refund, giris, tesdiq")]},
    {"id": "b-profit", "name": "Zəmanətli qazanc vədi", "action": "points", "points": 20,
     "conditions": [_c("age", "lt", "365"), _c("text", "contains", "guaranteed profit, guaranteed return, zəmanətli gəlir, "
                                                "zəmanətli qazanc, гарантированный доход")]},
    {"id": "b-recovery", "name": "İtirilmiş pulu qaytarma vədi", "action": "points", "points": 20,
     "conditions": [_c("age", "lt", "365"), _c("text", "contains", "recover your lost, recover your stolen, crypto recovery, "
                                                "itirilmiş pulunuzu")]},
    {"id": "b-login", "name": "Yeni domen, ucuz zona və login forması", "action": "points", "points": 15,
     "conditions": [_c("age", "lt", "30"), _c("login_form", "yes"),
                    _c("tld", "is", "top, xyz, icu, cfd, sbs, click, shop, online, site, live")]},
    {"id": "b-hyphen", "name": "Yeni domenin adında çox defis", "action": "points", "points": 10,
     "conditions": [_c("age", "lt", "90"), _c("hyphens", "gt", "2")]},
    _r("n-bank", "Yeni saytın adında Azərbaycan bankının adı", 25,
       _c("domain", "contains", "kapitalbank, kapital-bank, birbank, leobank, pashabank, pasha-bank, abbbank, abb-bank, abbmobile, unibank, xalqbank, accessbank, yelobank, rabitabank, turanbank, expressbank, bankofbaku, bankrespublika, azerturk, ziraatbank, mpay-az, emanat-, millionaz")),
    _r("n-post", "Yeni saytın adında poçt / kuryer adı və məlumat forması", 20,
       _c("domain", "contains", "azerpost, azerpoct, dhl-, -dhl, fedex, aramex, usps, kargo-, -kargo, posilka, dostavka-, catdirilma, parcel-, -parcel, tracking-, -tracking"), _c("asks", "yes")),
    _r("n-market", "Yeni saytın adında elan / market saytının adı", 20,
       _c("domain", "contains", "tapaz, tap-az, turboaz, turbo-az, binaaz, bina-az, lalafo, umico, birmarket, trendyol, wildberries, blablacar, booking-, -booking, airbnb")),
    _r("n-telecom", "Yeni saytın adında mobil operatorun adı", 20,
       _c("domain", "contains", "azercell, bakcell, narmobile, nar-mobile, azercel-, aztelekom, baktelecom")),
    _r("n-state", "Yeni saytın adında dövlət xidməti sözü və məlumat forması", 20,
       _c("domain", "contains", "asanlogin, mygov, my-gov, egov, dovlet, vergi, dsmf, esosial, e-sosial, yolpolis, yol-polis, gomruk, bnagov, muavinet, kompensasiya"), _c("asks", "yes")),
    _r("n-crypto", "Yeni saytın adında kripto xidmətin adı", 20,
       _c("domain", "contains", "metamask, trustwallet, trust-wallet, ledger-, -ledger, trezor, coinbase, coinbse, binance, uniswap, opensea, walletconnect, pancakeswap, bybit, kucoin, tronlink, exoduswallet, rabbywallet, polymarket, phantomwallet")),
    _r("n-airdrop", "Yeni saytın adında airdrop / pulsuz token sözü", 20,
       _c("domain", "contains", "airdrop, giveaway, freemint, claim-, -claim, tokenclaim, claimtoken, presale-, -presale, advent-event")),
    _r("n-game", "Yeni saytın adında oyunun adı və login forması", 20,
       _c("domain", "contains", "steamcom, steam-, roblox, robux, freefire, pubg, csgo, vbucks, fortnite, garena, minecraft"), _c("login_form", "yes")),
    _r("n-social", "Yeni saytın adında sosial şəbəkənin adı və login forması", 25,
       _c("domain", "contains", "facebook, instagram, whatsapp, telegram, tiktok, snapchat, linkedin, meta-verif, business-partner"), _c("login_form", "yes")),
    _r("n-office", "Yeni saytın adında iş poçtu / fayl xidməti və login forması", 20,
       _c("domain", "contains", "office365, outlook, onedrive, sharepoint, webmail, docusign, microsoft, dropbox, mail-update, mailbox-, wetransfer, zoom-"), _c("login_form", "yes")),
    _r("n-meta", "Meta / Facebook hesab yoxlama ünvanı", 20,
       _c("domain", "contains", "review-center, verification-control, page-appeal, appeal-, -appeal, policy-violation, account-verify, accounts-center, verified-badge, business-partner-center, help-center-")),
    _r("t-parcel", "Bağlama / gömrük haqqı adı ilə kart istənilir", 25,
       _c("text", "contains", "çatdırılma haqqını ödə, gömrük rüsumu, bağlamanız, redelivery fee, your parcel, your package is, unpaid shipping, customs fee, ваша посылка, вашу посылку, таможенная пошлина, kargonuz"), _c("card_form", "yes")),
    _r("t-fine", "Cərimə / yol haqqı ödənişi adı ilə məlumat istənilir", 20,
       _c("text", "contains", "cəriməniz, cərimənizi, ödənilməmiş cərimə, unpaid fine, unpaid toll, outstanding toll, toll balance, неоплаченный штраф, ваш штраф, ödenmemiş ceza"), _c("asks", "yes")),
    _r("t-loan", "Zaminsiz, təcili kredit vədi və məlumat forması", 20,
       _c("text", "contains", "zaminsiz kredit, arayışsız kredit, hər kəsə kredit, instant loan approval, no credit check, guaranteed loan, кредит без отказа, кредит без справок, кредит без проверки, kefilsiz kredi, préstamo inmediato"), _c("asks", "yes")),
    _r("t-advance", "Pulu almaq üçün əvvəlcə ödəniş tələbi", 25,
       _c("text", "contains", "fee to release, release your funds, pay the fee to receive, pay tax to withdraw, withdrawal fee must, pay a small fee to, комиссию для вывода, оплатите комиссию, pulu çıxarmaq üçün ödə, vəsaiti çıxarmaq üçün")),
    _r("t-suspend", "Hesabınız bloklanıb xəbərdarlığı", 20,
       _c("text", "contains", "your account has been suspended, your account has been limited, your account has been restricted, your account will be, your page will be, your page has been, account will be permanently, unusual sign-in, unusual activity on your, hesabınız bloklan, hesabınız dondurul, hesabınız məhdud, ваш аккаунт заблокирован, ваш аккаунт будет, hesabınız askıya, violated our community, violates our community, copyright infringement on your")),
    _r("t-card", "Kartınızı təsdiq edin mətni və məlumat forması", 20,
       _c("text", "contains", "kartınızı təsdiq, kart məlumatlarınızı təsdiq, kartınızı yeniləyin, verify your card, confirm your card, update your payment, update your billing, payment method was declined, подтвердите карту, подтвердите данные карты, обновите платежные, kartınızı doğrulayın"), _c("asks", "yes")),
    _r("t-prize", "Uduş / hədiyyə vədi və məlumat forması", 20,
       _c("text", "contains", "qalib oldunuz, hədiyyə qazandınız, hədiyyənizi alın, you have won, claim your prize, claim your gift, you are the winner, вы выиграли, заберите приз, получите подарок, ödül kazandınız"), _c("asks", "yes")),
    _r("t-survey", "Sorğuya cavab ver, hədiyyə al sxemi", 20,
       _c("text", "contains", "answer a few questions, answer 3 questions, short survey, qısa sorğu, sorğuda iştirak, bir neçə suala cavab, пройдите опрос, ответьте на несколько, ответьте на вопросы, kısa anket"), _c("text", "contains", "iphone, hədiyyə, free gift, reward, приз, подарок, hediye")),
    _r("t-giftcard", "Ödəniş hədiyyə kartı ilə istənilir", 25,
       _c("text", "contains", "pay with gift card, payment by gift card, pay using gift card, buy a gift card and send, scratch the card and send, оплатить подарочной картой itunes, hədiyyə kartı ilə ödə")),
    _r("t-aitrade", "AI trading platforması reklamı", 25,
       _c("title", "contains", "ai trading platform, trading automatisé par ia, plataforma de ia para, inversión inteligente con inteligencia, quantum ai, ai-driven trading, premium ai, piattaforma di trading ia, süni intellekt ilə treyding, immediate edge, immediate connect, торговая платформа ии")),
    _r("t-invest", "Gündəlik gəlir vədi və qeydiyyat forması", 20,
       _c("text", "contains", "gündəlik gəlir, passiv gəlir, sürətli qazanc, daily profit, daily roi, hourly profit, daily returns, investment plans, ежедневная прибыль, пассивный доход, günlük kazanç"), _c("asks", "yes")),
    _r("t-invplan", "Faizli investisiya planları və kripto depozit", 25,
       _c("text", "contains", "investment plan, investisiya planı, инвестиционный план, инвестиционные планы, minimum deposit, minimum invest"), _c("text", "contains", "daily roi, % daily, % weekly, after 24 hours, after 48 hours, capital return, referral commission, referral bonus, ежедневно начисл")),
    _r("t-double", "Bitcoin göndər, ikiqat al sxemi", 25,
       _c("text", "contains", "double your bitcoin, double your btc, double your crypto, doubled back, will be sent back, send btc to the address, send eth to the address, удвоим ваш, bitcoininizi ikiqat")),
    _r("t-wallet", "Cüzdanı doğrula / sinxronlaşdır tələbi", 25,
       _c("text", "contains", "validate your wallet, wallet validation, synchronize your wallet, wallet synchroni, rectify, migrate your wallet, restore your wallet, claim rewards connect wallet, connect wallet to claim, connect wallet to vote, connect your wallet to")),
    _r("t-mixer", "Bitcoin mikser (pulun izini itirən xidmət)", 25,
       _c("title", "contains", "bitcoin mixer, btc mixer, bitcoin tumbler, eth mixer, crypto mixer, биткоин миксер, bitcoin mikser")),
    _r("t-nokyc", "Şəxsiyyət yoxlamasız kripto mübadilə", 20,
       _c("text", "contains", "without kyc, no kyc, kyc-free, без kyc, kyc tələb olunmur"), _c("text", "contains", "exchange, swap, mübadilə, обмен")),
    _r("t-support", "Məşhur xidmətin saxta canlı dəstək səhifəsi", 25,
       _c("title", "contains", "coinbase, kraken, trust wallet, metamask, binance, ledger, exodus, moonpay, paypal, facebook, instagram, microsoft, amazon, robinhood, cash app, gemini, crypto.com"), _c("title", "contains", "support, live chat, customer service, help desk, helpdesk, refund, phone number, recover, contact, dəstək, поддержк")),
    _r("t-extension", "Kripto cüzdanın saxta rəsmi əlavəsi", 25,
       _c("title", "contains", "coinbase, metamask, meta mask, exodus, rabby, phantom, trust wallet, trezor, ledger, kraken, uniswap, okx, keplr"), _c("title", "contains", "extension, getting started, wallet, sign in, login, log in, official, download, web3")),
    _r("t-virus", "Kompüteriniz yoluxub, zəng edin xəbərdarlığı", 25,
       _c("text", "contains", "your computer is infected, your computer has been, your pc is infected, system is infected, windows support, call microsoft, microsoft support alert, virus aşkar edildi, ваш компьютер заражен, ваш компьютер заблокирован"), _c("text", "contains", "call, toll free, zəng, позвон, support number")),
    _r("t-remote", "Uzaqdan idarə proqramı yükləmək tələbi", 20,
       _c("text", "contains", "anydesk, teamviewer, ultraviewer, rustdesk, screenconnect"), _c("text", "word", "bank, refund, wallet, kart, pul, account verification, возврат, банк")),
    _r("t-receive", "Pul qəbul etmək üçün kart məlumatı istənilir", 25,
       _c("text", "contains", "ödənişi qəbul et, ödənişi al, pulu qəbul et, pulu al, vəsaiti al, receive payment, receive the money, receive funds, get your money, получить оплату, получить деньги, получить средства, получение средств, parayı al"), _c("card_form", "yes")),
    _r("t-refund", "Vergi / pul qaytarılması adı ilə kart istənilir", 25,
       _c("text", "contains", "vergi qaytar, pulunuzu geri, geri qaytarma almaq, tax refund, claim your refund, refund is ready, eligible for a refund, возврат налога, возврат средств получить, iadenizi al"), _c("card_form", "yes")),
    _r("t-aid", "Dövlət yardımı / müavinət adı ilə məlumat istənilir", 25,
       _c("text", "contains", "dövlət yardımı, birdəfəlik yardım, müavinət almaq, kompensasiya almaq, sosial ödəniş almaq, government grant, state aid payment, social payment, социальная выплата, государственная выплата, получить выплату, компенсация всем"), _c("asks", "yes")),
    _r("t-job", "Evdən işlə, təcrübə lazım deyil qazanc təklifi", 15,
       _c("text", "contains", "evdən işləyərək, evdən qazan, onlayn qazanc, tapşırıq yerinə yetir, no experience needed, earn money from home, earn from home, simple tasks, работа без опыта, заработок в интернете, заработок без вложений, evden para kazan"), _c("asks", "yes")),
    _r("t-replica", "Saxta brend (replika) satışı", 20,
       _c("text", "contains", "replica watch, replica rolex, replica bag, replica handbag, 1:1 replica, aaa quality, first copy, реплика часов, копия rolex, replika saat, replika çanta")),
    _r("t-docs", "Saxta sənəd satışı", 25,
       _c("text", "contains", "buy fake id, buy fake passport, buy driving licen, buy real passport, registered passport, counterfeit money, купить диплом, купить права, купить паспорт, sürücülük vəsiqəsi satılır, diplom satılır")),
    _r("t-carding", "Oğurlanmış kart satışı", 25,
       _c("text", "contains", "cloned cards, clone cards, cc dumps, fullz, cvv shop, buy cvv, dumps with pin, carding forum, купить дампы, кардинг")),
    _r("t-hacker", "Hesab sındırma xidməti", 25,
       _c("text", "contains", "hire a hacker, hacker for hire, whatsapp hack, instagram hack, hack whatsapp, hack instagram, взлом whatsapp, взлом инстаграм, взлом вконтакте, hesab sındır")),
    _r("t-robux", "Pulsuz oyun pulu vədi", 20,
       _c("text", "contains", "free robux, free v-bucks, free vbucks, free diamonds, robux generator, diamond generator, pulsuz almaz, pulsuz uc, бесплатные робуксы, bedava robux, bedava elmas")),
    _r("t-casino", "Yeni onlayn kazino / mərc saytı", 20,
       _c("text", "contains", "online casino, onlayn kazino, onlayn mərc, онлайн казино, ставки на спорт, mostbet, 1xbet, pin-up casino, pinco casino, slot oyunları, canlı casino, casino bonus")),
    _r("t-adult", "Yeni tanışlıq / böyüklər saytı və kart forması", 15,
       _c("text", "contains", "hookup, meet singles, adult dating, sex dating, live cams, знакомства для секса, вебкам"), _c("card_form", "yes")),
    _r("t-iptv", "Qanunsuz IPTV abunəliyi", 15,
       _c("text", "contains", "iptv subscription, iptv abunə, iptv abonelik, iptv подписка, live channels and vod, premium iptv, best iptv")),
    _r("t-miracle", "Möcüzəli müalicə / arıqlama vədi və məlumat forması", 15,
       _c("text", "contains", "miracle cure, guaranteed weight loss, lose 10 kg, 100% müalicə, həkimlər gizlədir, 10 kq arıqla, чудо-средство, похудеть на 10, врачи скрывают"), _c("asks", "yes")),
    _r("t-trial", "Pulsuz sınaq və kart forması", 15,
       _c("text", "contains", "free trial, pulsuz sınaq, $1 trial, trial for $1, пробный период, ücretsiz deneme"), _c("card_form", "yes")),
    _r("t-clearance", "Mağaza bağlanır, 80–90% endirim reklamı", 15,
       _c("text", "contains", "store closing sale, closing down sale, going out of business, everything must go, up to 90% off, up to 80% off, 90% endirim, 80% endirim, mağaza bağlanır, ликвидация склада, магазин закрывается, скидки до 90%, скидка 90%")),
    _r("t-bankfake", "Yeni bank saytı", 20,
       _c("title", "contains", "online banking, internet banking, private bank, trust bank, credit union, savings bank, internet bankçılıq, интернет-банк"), _c("login_form", "yes")),
    _r("s-freecard", "Pulsuz hostinqdə kart forması", 25,
       _c("free_host", "yes"), _c("card_form", "yes")),
    _r("s-freelogin", "Pulsuz hostinqdə login forması", 15,
       _c("free_host", "yes"), _c("login_form", "yes")),
    _r("s-week", "7 gündən yeni sayt məlumat istəyir", 20,
       _c("age", "lt", "7"), _c("asks", "yes")),
    _r("s-nocontact", "Kart istəyir, amma şirkət və e-poçt göstərmir", 20,
       _c("card_form", "yes"), _c("has_company", "no"), _c("has_email", "no")),
    _r("s-cheapcard", "Ucuz zonada kart forması", 20,
       _c("card_form", "yes"), _c("tld", "is", "top, xyz, icu, cfd, sbs, click, shop, online, site, live, store, vip, bond, cyou, lol, buzz, quest, monster, rest, autos, homes, motorcycles")),
    _r("s-digits", "Ünvanda çox rəqəm və məlumat forması", 15,
       _c("digits", "gt", "3"), _c("asks", "yes")),
    _r("s-subs", "Ünvanda çox subdomain və məlumat forması", 15,
       _c("subdomains", "gt", "2"), _c("asks", "yes")),
    _r("s-nomail", "Kart istəyir, amma domenin e-poçtu yoxdur (MX)", 10,
       _c("card_form", "yes"), _c("mx", "no")),
    _r("s-registrar", "Riskli registrar və məlumat forması", 15,
       _c("registrar", "contains", "nicenic, gname, dominet, webnic, hello internet, west263, alibaba cloud, bizcn"), _c("asks", "yes")),
    _r("s-host", "AZN ilə satır, amma riskli ölkədə yerləşir", 15,
       _c("host_country", "is", "RU, HK, CN, SC, PA, BZ, MD"), _c("text", "contains", "azn, manat"), _c("card_form", "yes")),
    _r("s-apk", "Bank / kart mətni və APK proqram yükləmə", 25,
       _c("apk", "yes"), _c("text", "word", "bank, kart, kartınız, card, карта, банк, wallet, kredit, mobil bankçılıq")),
]
_LOCK = threading.RLock()


class RuleError(ValueError):
    """The rule is not valid, or the file could not be read / saved. The text is shown to the analyst."""


# ---------------------------------------------------------------- file
def rules_file():
    return history.history_dir() / "rules.json"


def _read():
    p = rules_file()
    try:
        if not p.exists():
            return {"rules": [], "off": []}
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:            # never saved over: a change on top of it is refused
        raise RuleError(f"qaydalar faylı oxunmadı: {e}") from e
    doc = doc if isinstance(doc, dict) else {}
    good = []
    for r in doc.get("rules") if isinstance(doc.get("rules"), list) else []:
        try:
            good.append(clean(r))                 # a hand-edited bad rule is ignored, not run
        except RuleError:
            continue
    off = doc.get("off")
    return {"rules": good, "off": [str(x) for x in off] if isinstance(off, list) else []}


def _change(fn):
    with _LOCK:
        try:
            with history.file_lock(rules_file()):
                doc = _read()
                fn(doc)
                p = rules_file()
                fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=".rules_", suffix=".tmp")
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as f:
                        json.dump(doc, f, ensure_ascii=False, indent=1)
                    os.replace(tmp, p)
                except BaseException:
                    try:
                        os.remove(tmp)
                    except OSError:
                        pass
                    raise
        except (OSError, TimeoutError) as e:
            raise RuleError(f"qayda yadda saxlanmadı: {e}") from e


def load():
    """Every rule, the team's first, then the ready-made ones: dicts with 'on' and 'builtin'."""
    with _LOCK:
        doc = _read()
    return [dict(r, builtin=False) for r in doc["rules"]] + \
           [dict(r, builtin=True, on=r["id"] not in doc["off"], by="Merchant Check") for r in BUILTIN]


def save(rule):
    """Adds the rule, or replaces the one with the same id."""
    r = clean(rule)
    r["by"], r["ts"] = getpass.getuser(), dt.datetime.now().isoformat(timespec="seconds")

    def fn(doc):
        for n, x in enumerate(doc["rules"]):
            if x["id"] == r["id"]:
                doc["rules"][n] = r
                return
        doc["rules"].append(r)
    _change(fn)
    return r


def delete(rule_id):
    _change(lambda doc: doc.update(rules=[r for r in doc["rules"] if r["id"] != rule_id]))


def set_on(rule_id, on):
    def fn(doc):
        if any(b["id"] == rule_id for b in BUILTIN):
            doc["off"] = [x for x in doc["off"] if x != rule_id] + ([] if on else [rule_id])
        for r in doc["rules"]:
            if r["id"] == rule_id:
                r["on"] = bool(on)
    _change(fn)


# ---------------------------------------------------------------- validation
def values(text):
    return [v.strip() for v in str(text or "").split(",") if v.strip()]


def _host(v):
    v = re.sub(r"^[a-z]+://", "", v.strip().lower()).split("/")[0]
    return v[4:] if v.startswith("www.") else v


def clean(rule):
    """A checked copy of the rule; RuleError says what is wrong."""
    if not isinstance(rule, dict):
        raise RuleError("qayda düzgün deyil")
    name = mask_pans(re.sub(r"\s+", " ", str(rule.get("name") or "")).strip())[0].replace("«", "").replace("»", "")[:60]
    if not name:
        raise RuleError("Qaydaya ad yazın.")
    conds = []
    for c in rule.get("conditions") if isinstance(rule.get("conditions"), list) else []:
        if not isinstance(c, dict) or c.get("field") not in FIELDS:
            raise RuleError("Şərt düzgün deyil.")
        label, kind = FIELDS[c["field"]]
        op, val = c.get("op"), mask_pans(str(c.get("value") or "").strip())[0][:1000]
        if op not in OPS[kind]:
            raise RuleError(f"«{label}»: şərt düzgün deyil.")
        if kind == "num":
            if not re.fullmatch(r"\d{1,6}", val):
                raise RuleError(f"«{label}»: rəqəm yazın.")
        elif kind == "text":
            vs = values(val)
            if c["field"] == "domain" and op == "is":
                vs = [_host(v) for v in vs]
            if c["field"] == "tld":
                vs = [v.lstrip(".").lower() for v in vs]
            if not vs:
                raise RuleError(f"«{label}»: dəyər yazın.")
            if op in ("contains", "not_contains") and any(len(v) < 3 for v in vs):
                raise RuleError(f"«{label}»: ən azı 3 hərf yazın, yoxsa qayda çox sayta düşər.")
            val = ", ".join(vs)
        else:
            val = ""
        conds.append({"field": c["field"], "op": op, "value": val})
    if not conds:
        raise RuleError("Ən azı bir şərt lazımdır.")
    action = rule.get("action")
    if action not in ACTIONS:
        raise RuleError("Nəticəni seçin.")
    if action in ("trusted", "phishing"):
        exact = [v for c in conds if c["field"] == "domain" and c["op"] == "is" for v in values(c["value"])]
        if not exact:
            raise RuleError("Bu nəticə yalnız dəqiq domen üçündür: «Domen» «bərabərdir» şərtini əlavə edin.")
        if any(v in SHARED_HOSTS or "." not in v or registrable(f"x.{v}") == f"x.{v}" for v in exact):   # co.uk
            raise RuleError("Tam domeni yazın (məs. lolaspeak.com). Ümumi hostinq platforması olmaz.")
    try:
        pts = int(rule.get("points") or 0)
    except (TypeError, ValueError):
        pts = 0
    if action == "points" and not 1 <= pts <= 25:
        raise RuleError("Bal 1 ilə 25 arasında olmalıdır.")
    rid = str(rule.get("id") or "")
    if not re.fullmatch(r"r-[0-9a-f]{8}", rid):
        rid = f"r-{random.randrange(16 ** 8):08x}"
    return {"id": rid, "name": name, "on": rule.get("on", True) is not False, "conditions": conds, "action": action,
            "points": pts if action == "points" else 0, "by": str(rule.get("by") or "")[:60], "ts": str(rule.get("ts") or "")[:25]}


# ---------------------------------------------------------------- matching
def facts(c):
    """What the rules can see about a check. None = not known: a condition on it is never met."""
    d = c.data
    kept = d.get("rule_facts")                    # a saved result keeps the page facts, not the page itself
    kept = kept if isinstance(kept, dict) else {}
    host = (c.domain or "").lower()
    out = {"domain": host, "tld": host.rsplit(".", 1)[-1], "age": d.get("age_days"),
           "hyphens": registrable(host).split(".")[0].count("-"), "title": d.get("title") or None,
           "country": d.get("countries") or None, "host_country": (d.get("network") or {}).get("country") or None,
           "registrar": d.get("registrar") or None, "psp": d.get("psp") or None, "company": d.get("companies") or None,
           "email": d.get("emails") or None, "text": None, "card_form": None, "login_form": None, "asks": None, "apk": None}
    free = on_shared_host(host) or host in PATH_HOSTS
    reg = registrable(host)
    out["free_host"] = free
    out["fresh"] = True if free else None if out["age"] is None else out["age"] < 365
    out["digits"] = sum(ch.isdigit() for ch in reg.split(".")[0])
    out["subdomains"] = len([x for x in host[:-len(reg) - 1].split(".") if x and x != "www"]) if host != reg else 0
    out["has_company"] = bool(d["companies"]) if "companies" in d else None        # the page was not read: not known
    out["has_email"] = bool(d["emails"]) if "emails" in d else None
    dns = d.get("dns") if isinstance(d.get("dns"), dict) and not d.get("sinkhole") else {}
    out["mx"] = bool(dns["MX"]) if dns.get("NS") and "MX" in dns else None          # nslookup did not answer: not known
    if kept:
        out.update({k: kept.get(k) for k in PAGE_FACTS})
        return out
    page = (d.get("html") or "") + "\n" + (d.get("dom") or "")
    if page.strip() and "[saxlanmayıb" not in page[:40]:
        ff = form_fields(page)
        out["card_form"], out["login_form"] = bool(ff["card"] or ff["cvv"]), bool(ff["password"] or ff["login"])
        phone = re.search(r"<input\b[^>]{0,500}(?:type\s*=\s*[\"']?tel\b|(?:name|id|placeholder)\s*=\s*[\"'][^\"']{0,40}"
                          r"(?:phone|telefon|mobil|телефон))", page, re.I)
        out["asks"] = bool(ff["sensitive"] or phone or seed_form(page))
        out["apk"] = bool(re.search(r"href\s*=\s*[\"'][^\"']{1,500}\.(?:apk|exe|msi)\b", page, re.I))
        out["text"] = re.sub(r"\s+", " ", strip_tags(strip_code(page)))[:400_000]
    return out


def _met(cond, f):
    have, op = f.get(cond["field"]), cond["op"]
    if have is None:
        return False
    if op == "yes":
        return have is True
    if op == "no":
        return have is False
    if op in ("lt", "gt"):
        return have < int(cond["value"]) if op == "lt" else have > int(cond["value"])
    texts = [_fold(str(x)) for x in (have if isinstance(have, (list, tuple, set)) else [have])]
    want = [_fold(v) for v in values(cond["value"])]
    if op == "is":
        if cond["field"] == "domain":             # the domain itself and its subdomains
            return any(t == v or t.endswith("." + v) for t in texts for v in want)
        return any(t.strip() == v for t in texts for v in want)
    if op == "word":
        return any(re.search(rf"(?<!\w){re.escape(v)}(?!\w)", t) for t in texts for v in want)
    hit = any(v in t for t in texts for v in want)
    return not hit if op == "not_contains" else hit


def matches(rule, f):
    return all(_met(c, f) for c in rule["conditions"])


def describe(rule):
    out = []
    for c in rule["conditions"]:
        label, kind = FIELDS[c["field"]]
        out.append(f"{label} {OPS[kind][c['op']]}" + (f": {c['value']}" if c["value"] else ""))
    return "  +  ".join(out)


def result_text(rule):
    return f"+{rule['points']} bal" if rule["action"] == "points" else ACTIONS[rule["action"]]


def apply(c):
    """Runs the active rules on a finished check, before the score. Returns the rules that matched."""
    f = facts(c)
    c.data["rule_facts"] = {k: f[k] for k in PAGE_FACTS}
    try:
        active = [r for r in load() if r["on"]]
    except RuleError as e:
        c.failed.append(f"Qaydalar ({e})")
        active = [dict(r, builtin=True, on=True) for r in BUILTIN]
    hits, left = [r for r in active if matches(r, f)], MAX_POINTS
    for r in hits:
        why = f"{PREFIX}{r['name']}»: "
        if r["action"] == "points":
            pts = min(r["points"], left)
            left -= pts
            if pts:
                c.add(pts, why + describe(r)[:140])
        elif r["action"] == "suspicious":
            c.add(30, why + "komanda bu halda əl ilə yoxlama tələb edir")
        elif r["action"] == "phishing":
            c.add(60, why + "komanda bu domeni bloklayıb")
            c.data["rule_block"] = True
        else:
            c.data["rule_trusted"] = r["name"]
    if hits:
        c.data["rule_hits"] = [r["name"] for r in hits]
        c.deep["Qaydalar"] = ("; ".join(f"{r['name']} ({result_text(r)})" for r in hits), 0)
    return hits


def try_on_history(rule, limit=300):
    """How the rule would have worked on the saved results (newest result of each site).
    Returns (tested, [(domain, verdict)], text_skipped)."""
    r, seen, hits, n = clean(rule), set(), [], 0
    skipped = any(c["field"] == "text" for c in r["conditions"])       # page texts are not kept in saved results
    for rec in history.load():
        d = rec.get("domain")
        if not d or d in seen or not rec.get("result"):
            continue
        c = history.load_result(rec)
        if c is None:
            continue
        seen.add(d)
        n += 1
        if matches(r, facts(c)):
            hits.append((d, c.verdict))
        if n >= limit:
            break
    return n, hits, skipped
