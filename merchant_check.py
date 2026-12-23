#!/usr/bin/env python3
"""
Merchant / Website Check (Anti-Fraud)
-------------------------------------
Bir və ya bir neçə domen / merchant descriptor götürür, standart yoxlamaları
edir və hər biri üçün Markdown (.md) report yazır.

İstifadə:
    python merchant_check.py lolaspeak.com
    python merchant_check.py "ENGLISH LOLASPEAK.COM" shop-example.xyz
    python merchant_check.py --file domains.txt --out reports

Yalnız Python standart kitabxanası istifadə olunur (heç nə quraşdırmaq lazım deyil).

Təhlükəsizlik:
- Kənar servislərə YALNIZ domen göndərilir (rdap.org, crt.sh, urlscan.io,
  web.archive.org, itunes.apple.com, cloudflare-dns.com).
- Saytın yalnız HTML-i oxunur: JavaScript işlədilmir, forma doldurulmur,
  fayl yüklənmir.
- PAN, MID, müştəri məlumatını bu skriptə YAZMAYIN.
"""

import argparse
import datetime as dt
import time
try:
    import applog as _applog
except Exception:                                    # the skill can run this file alone
    _applog = None
import hashlib
import html
import json
import os
import re
import unicodedata
import socket
import ssl
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import apikeys
import cf
import netsafe

VERSION = "1.0"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"
TIMEOUT = 25

# ---------------------------------------------------------------- reference data

CHEAP_TLDS = {"xyz", "top", "shop", "online", "click", "site", "icu", "buzz",
              "live", "vip", "cfd", "sbs", "rest", "monster", "lat", "bond"}

# brand token -> official domains

_AZ_ASCII_I = {"ilk", "indi", "iki", "il", "ilə", "ildə", "ildir", "il,"}
_DOMAINISH = __import__("re").compile(r"^[a-z0-9][a-z0-9-]*\.[a-z]{2,}")


def cap_first(s):
    """A sentence starts with a capital letter (Azerbaijani rule i -> İ; English words i -> I).
    Domains and names written in lower case on purpose (crt.sh, urlscan.io) stay as they are."""
    if not isinstance(s, str) or not s or s.lstrip()[:1] in (";", ",", "·", "—", "-", "("):
        return s                                  # a continuation piece, not a sentence
    for i, ch in enumerate(s):
        if ch.isalpha():
            if not ch.islower() or _DOMAINISH.match(s[i:]):
                return s
            if ch == "i":
                word = s[i:].split(" ", 1)[0].lower()
                up = "İ" if (not word.isascii() or word in _AZ_ASCII_I) else "I"
            else:
                up = ch.upper()
            return s[:i] + up + s[i + 1:]
        if ch.isdigit():
            if s[i:i + 3].rstrip(" .").isdigit() and ". " in s[i:i + 4]:
                continue                          # "1. kart ..." -> "1. Kart ..."
            return s                              # "3 gün", "40 rəydən" start with a number: fine
    return s


def cap_lines(text):
    return "\n".join(cap_first(x) for x in str(text).split("\n"))

# letters of other scripts that look like Latin ones (homoglyph domains: аbb-bank.az with a Cyrillic а)
CONFUSABLE = str.maketrans({
    "а": "a", "в": "b", "е": "e", "ё": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p", "с": "c", "т": "t",
    "у": "y", "х": "x", "і": "i", "ї": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l", "ԛ": "q", "ԝ": "w",
    "ɡ": "g", "ı": "i", "ɑ": "a", "ł": "l", "ø": "o", "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v",
    "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "ω": "w", "ә": "e", "ğ": "g", "ş": "s", "ç": "c", "ö": "o", "ü": "u",
})

BRANDS = {
    "abb": ["abb-bank.az"], "kapitalbank": ["kapitalbank.az"], "birbank": ["birbank.az"],
    "pashabank": ["pashabank.az"], "leobank": ["leobank.az"], "unibank": ["unibank.az"],
    "xalqbank": ["xalqbank.az"], "bankrespublika": ["bankrespublika.az"],
    "accessbank": ["accessbank.az"], "yelo": ["yelo.az"], "m10": ["m10.az"],
    "million": ["million.az"], "goldenpay": ["goldenpay.az"], "azericard": ["azericard.com"],
    "visa": ["visa.com"], "mastercard": ["mastercard.com"], "egov": ["e-gov.az"],
    "asan": ["asan.gov.az"], "taxes": ["taxes.gov.az"], "azerpost": ["azerpost.az"],
    "amazon": ["amazon.com", "amazon.de", "amazon.co.uk", "amazon.fr", "amazon.it", "amazon.es", "amazon.nl",
               "amazon.pl", "amazon.se", "amazon.com.tr", "amazon.ca", "amazon.com.mx", "amazon.com.br", "amazon.in",
               "amazon.co.jp", "amazon.com.au", "amazon.ae", "amazon.sa", "amazon.sg", "amazon.com.be", "amazon.eg"],
    "aliexpress": ["aliexpress.com", "aliexpress.ru", "aliexpress.us"], "temu": ["temu.com"],
    "paypal": ["paypal.com", "paypal.me"], "apple": ["apple.com"], "icloud": ["icloud.com"],
    "booking": ["booking.com"], "wildberries": ["wildberries.ru", "wildberries.by", "wildberries.kz", "wildberries.am",
                                                 "wildberries.uz", "wb.ru"], "tapaz": ["tap.az"],
    "olx": ["olx.com", "olx.pl", "olx.ua", "olx.kz", "olx.uz", "olx.ro", "olx.pt", "olx.bg", "olx.in", "olx.com.br"],
    "dhl": ["dhl.com", "dhl.de"], "fedex": ["fedex.com"], "ups": ["ups.com"],
}
# the brands' own other domains, and real companies whose names merely look like a brand: never an imitation
NOT_IMITATION = {
    "amazonaws.com", "amazonaws.com.cn", "amazonsilk.com", "amazonvideo.com", "ssl-images-amazon.com", "amazoncognito.com",
    "amazonses.com", "amazontrust.com", "amazon.dev", "media-amazon.com", "aboutamazon.com", "amazon.jobs", "amazon.ie",
    "amazonalexa.com", "amazon-adsystem.com", "amazon.eu", "amazon.co.za", "amazon-dss.com", "apple.com.cn", "apple.news",
    "cdn-apple.com", "apple.co", "apple-dns.net", "apple-dns.cn", "apple-cloudkit.com", "apple-mapkit.com", "icloud.com.cn",
    "icloud-content.com", "paypal.de", "paypalobjects.com", "mastercard.ae", "visa.cn", "aliexpress-media.com",
    "pashabank.com.tr", "unibank.am", "bigbank.eu", "bigbank.ee", "binbank.ru", "bibank.com", "abb.com", "egov.uz",
    "capitalbank-nc.com"}
# names that are also ordinary words or parts of words ("booking" ~ "cooking", "apple" in "pineapple"):
# only an exact word in the domain counts for them, no "one letter away" or "inside a word" rule
COMMON_WORD_BRANDS = {"booking", "apple", "million", "asan", "taxes", "yelo", "ups", "olx", "dhl", "visa", "abb",
                      "temu", "m10", "egov", "icloud", "tapaz", "fedex", "azerpost", "unibank"}
# worldwide services. Many honest sites carry these names (netflix.az fan sites, "telegram-bot-shop"), so the name alone
# is not a finding: it needs a bait word next to it or a misspelling (faceb00k, instagrarn)
GLOBAL_BRANDS = {
    "netflix": ["netflix.com"], "facebook": ["facebook.com", "fb.com", "messenger.com", "facebookmail.com"],
    "instagram": ["instagram.com"], "whatsapp": ["whatsapp.com", "whatsapp.net"], "tiktok": ["tiktok.com"],
    "telegram": ["telegram.org", "t.me", "telegram.me"], "google": ["google.com", "google.az", "googleapis.com"],
    "microsoft": ["microsoft.com", "microsoftonline.com", "live.com"], "discord": ["discord.com", "discord.gg"],
    "steamcommunity": ["steamcommunity.com"], "steampowered": ["steampowered.com"], "spotify": ["spotify.com"],
    "binance": ["binance.com", "binance.us"], "coinbase": ["coinbase.com"], "metamask": ["metamask.io"],
    "trustwallet": ["trustwallet.com"], "revolut": ["revolut.com"], "trendyol": ["trendyol.com"],
    "chatgpt": ["chatgpt.com", "openai.com"], "openai": ["openai.com"], "deepseek": ["deepseek.com"],
}
GLOBAL_TYPO = {"netflix", "facebook", "instagram", "whatsapp", "microsoft", "steamcommunity", "steampowered", "trendyol"}
GLOBAL_BAIT = {"help", "odenis", "giris", "tesdiq", "security", "unlock", "recover", "recovery", "appeal", "billing",
               "airdrop", "claim", "free", "nitro"}
BAIT_WORDS = {"secure", "verify", "verification", "login", "signin", "account", "update",
              "bonus", "gift", "hediyye", "prize", "refund", "support", "pay", "payment",
              "wallet", "3ds", "otp", "confirm", "cerime", "fine", "delivery", "track"}
SUSPICIOUS_SUBS = {"login", "signin", "secure", "verify", "verification", "3ds", "otp",
                   "bank", "banking", "account", "auth", "confirm", "wallet"}

PSP_DOMAINS = {
    "stripe.com": "Stripe", "stripe.network": "Stripe", "solidgate.com": "Solidgate",
    "checkout.com": "Checkout.com", "paddle.com": "Paddle", "adyen.com": "Adyen",
    "braintreegateway.com": "Braintree", "braintree-api.com": "Braintree",
    "paypal.com": "PayPal", "paypalobjects.com": "PayPal", "primer.io": "Primer",
    "chargebee.com": "Chargebee", "recurly.com": "Recurly", "fastspring.com": "FastSpring",
    "2checkout.com": "2Checkout/Verifone", "xsolla.com": "Xsolla", "unlimint.com": "Unlimint",
    "cardpay.com": "Unlimint (CardPay)", "safecharge.com": "Nuvei", "nuvei.com": "Nuvei",
    "rapyd.net": "Rapyd", "worldpay.com": "Worldpay", "ecommpay.com": "Ecommpay",
    "payop.com": "Payop", "fondy.eu": "Fondy", "tranzzo.com": "Tranzzo",
    "azericard.com": "Azericard", "goldenpay.az": "GoldenPay", "cloudpayments.ru": "CloudPayments",
    "squareup.com": "Square", "shopify.com": "Shopify Payments", "klarna.com": "Klarna",
    "revolut.com": "Revolut Pay", "payu.com": "PayU", "mollie.com": "Mollie",
}

# --- payment flow knowledge base
# (regex on page source, PSP name, how the card is captured: iframe / redirect / overlay / None)
PAY_SIGS = [
    (r"js\.stripe\.com", "Stripe", "iframe"),
    (r"checkout\.stripe\.com|buy\.stripe\.com", "Stripe", "redirect"),
    (r"api\.stripe\.com|m\.stripe\.network", "Stripe", None),
    (r"(cdn|pay|payment-page|gate|api)\.solidgate\.com|solidgate-?(sdk|form)", "Solidgate", "iframe"),
    (r"cdn\.paddle\.com|buy\.paddle\.com|Paddle\.(Checkout|Initialize|Setup)", "Paddle", "overlay"),
    (r"frames\.checkout\.com|cdn\.checkout\.com", "Checkout.com", "iframe"),
    (r"checkoutshopper-(live|test)[a-z-]*\.adyen\.com|adyen-?(web|checkout)", "Adyen", "iframe"),
    (r"js\.braintreegateway\.com|braintree-api\.com|braintree-web", "Braintree", "iframe"),
    (r"paypal\.com/sdk/js|paypalobjects\.com/api", "PayPal", "redirect"),
    (r"sdk\.primer\.io|api\.primer\.io", "Primer", "iframe"),
    (r"js\.chargebee\.com|\.chargebee\.com/hosted", "Chargebee", "overlay"),
    (r"js\.recurly\.com", "Recurly", "iframe"),
    (r"onfastspring\.com|sbl\.onfastspring", "FastSpring", "overlay"),
    (r"secure\.2checkout\.com|2checkout\.com/checkout|secure\.avangate\.com", "2Checkout/Verifone", "redirect"),
    (r"secure\.xsolla\.com|xsolla\.com/paystation", "Xsolla", "overlay"),
    (r"lemonsqueezy\.com", "Lemon Squeezy", "overlay"),
    (r"gumroad\.com/js|gumroad\.com/l/", "Gumroad", "overlay"),
    (r"js\.klarna\.com|x\.klarnacdn\.net", "Klarna", "redirect"),
    (r"commerce\.coinbase\.com|cryptomus\.com|nowpayments\.io|coinpayments\.net|bitpay\.com|plisio\.net",
     "Kripto ödəniş", "redirect"),
    (r"azericard\.com", "Azericard", "redirect"),
    (r"goldenpay\.az", "GoldenPay", "redirect"),
    (r"unlimint\.com|cardpay\.com", "Unlimint", "redirect"),
    (r"nuvei\.com|safecharge\.com", "Nuvei", "iframe"),
    (r"rapyd\.net", "Rapyd", "redirect"),
    (r"ecommpay\.com", "Ecommpay", "iframe"),
    (r"worldpay\.com", "Worldpay", "redirect"),
    (r"squareup\.com|web\.squarecdn\.com", "Square", "iframe"),
    (r"cdn\.shopify\.com|myshopify\.com|shopifycdn", "Shopify checkout", "redirect"),
    (r"mollie\.com", "Mollie", "redirect"),
    (r"secure\.payu\.com|payu\.com/", "PayU", "redirect"),
    (r"merchant\.revolut\.com|revolut\.com/.*checkout", "Revolut Pay", "iframe"),
]
PSP_INFO = {  # name: (type, how it works, what the cardholder sees on the statement)
    "Stripe": ("PSP + acquiring", "Stripe kartı öz formasında qəbul edir və öz / partnyor acquiring-i ilə emal edir; "
               "merchant-ın öz Stripe hesabı olur", "merchant-ın öz adı"),
    "Solidgate": ("Payment gateway / orchestration", "Kart Solidgate formasında daxil edilir, əməliyyat partnyor "
                  "acquirer banklara yönləndirilir; abunəlik tətbiqlərində geniş istifadə olunur",
                  "adətən məhsulun / merchant-ın adı"),
    "Paddle": ("Merchant of Record (MoR)", "Rəsmi satıcı Paddle-dir: kartdan Paddle pul tutur, sonra merchant-a "
               "ödəyir. Scheme-də merchant Paddle görünə bilər", "PADDLE.NET* <məhsul>"),
    "FastSpring": ("Merchant of Record (MoR)", "Rəsmi satıcı FastSpring-dir, merchant onun vasitəsilə satır",
                   "FS *<məhsul>"),
    "2Checkout/Verifone": ("Merchant of Record (MoR)", "Rəsmi satıcı 2Checkout (Verifone)-dur", "2CO.COM*<məhsul>"),
    "Xsolla": ("Merchant of Record (MoR)", "Oyun və rəqəmsal məhsullar üçün rəsmi satıcı Xsolla-dır", "XSOLLA *<məhsul>"),
    "Lemon Squeezy": ("Merchant of Record (MoR)", "Rəsmi satıcı Lemon Squeezy-dir (arxada Stripe)",
                      "adətən Lemon Squeezy adı"),
    "Gumroad": ("Merchant of Record (MoR)", "Rəsmi satıcı Gumroad-dur", "adətən GUMRD.COM*<satıcı>"),
    "Primer": ("Payment orchestration", "Primer özü pul tutmur: əməliyyatı arxadakı PSP-yə (Stripe, Adyen, "
               "Checkout.com və s.) yönləndirir", "arxadakı PSP-dən asılıdır"),
    "Chargebee": ("Subscription billing", "Abunəliyi idarə edir; pulu arxadakı PSP tutur (adətən Stripe / Braintree / Adyen)",
                  "arxadakı PSP-dən asılıdır"),
    "Recurly": ("Subscription billing", "Abunəliyi idarə edir; pulu arxadakı PSP tutur", "arxadakı PSP-dən asılıdır"),
    "PayPal": ("Wallet / PSP", "Müştəri PayPal hesabı ilə ödəyir; kart PayPal-a bağlıdır", "PAYPAL *<merchant>"),
    "Braintree": ("PSP + acquiring (PayPal)", "PayPal-a məxsus PSP", "merchant-ın adı"),
    "Klarna": ("BNPL (hissə-hissə ödəniş)", "Klarna müştəriyə kredit verir, kartdan Klarna tutur", "adətən Klarna adı"),
    "Kripto ödəniş": ("Kripto", "Ödəniş kartla yox, kriptovalyuta ilə: chargeback mümkün deyil", "—"),
    "Azericard": ("Yerli prosessinq (AZ)", "Azərbaycan bankının acquiring-i, ödəniş səhifəsi Azericard-da açılır",
                  "merchant-ın adı"),
    "GoldenPay": ("Yerli PSP (AZ)", "Azərbaycan ödəniş xidməti", "merchant-ın adı"),
    "Shopify checkout": ("E-commerce platforma", "Shopify mağazası: ödəniş Shopify Payments (arxada Stripe) və ya "
                         "qoşulmuş başqa gateway ilə", "mağazanın adı"),
}
PSP_INFO = {k: tuple(cap_first(x) if isinstance(x, str) else x for x in v) for k, v in PSP_INFO.items()}
for _n in ("Checkout.com", "Adyen", "Worldpay", "Nuvei", "Rapyd", "Ecommpay", "Unlimint", "Mollie", "PayU",
           "Square", "Revolut Pay"):
    PSP_INFO.setdefault(_n, ("PSP + acquiring", f"{_n} kartı emal edir və acquirer bank kimi və ya partnyor banklarla işləyir",
                             "merchant-ın adı"))
PAY_METHODS = [  # (label, regex on page source)
    ("Visa", r"\bvisa\b"), ("Mastercard", r"master-?card"), ("Amex", r"american express|\bamex\b"),
    ("Apple Pay", r"apple[\s_-]?pay|applepaysession"), ("Google Pay", r"google[\s_-]?pay|pay\.google\.com|\bgpay\b"),
    ("PayPal", r"paypal"), ("Klarna", r"klarna"), ("Bank köçürməsi", r"bank transfer|wire transfer|\bsepa\b"),
    ("Kripto", r"bitcoin|\busdt\b|crypto(currency)?\b"),
]
CAPTURE_TXT = {
    "iframe": "PSP-nin iframe / hosted fields formasında — sayt kart nömrəsini görmür",
    "redirect": "PSP-nin öz ödəniş səhifəsində (redirect / hosted payment page)",
    "overlay": "PSP-nin checkout pəncərəsində (saytın üstündə açılır)",
    "own": "saytın ÖZ formasında — kart nömrəsi birbaşa sayta gedir (phishing-də tipikdir)",
    None: "görünmədi (ödəniş forması qeydiyyatdan / quizdən sonra açılır)",
}
CAPTURE_TXT = {k: cap_first(v) for k, v in CAPTURE_TXT.items()}
CODE_SIGS = [  # strong signs inside the site's code: (regex, PSP, capture mode, evidence text)
    (r"pk_live_[0-9A-Za-z]{24,}", "Stripe", None, "Stripe live public key (pk_live_…)"),
    (r"\{CHECKOUT_SESSION_ID\}", "Stripe", "redirect", "Stripe Checkout session ({CHECKOUT_SESSION_ID}) — müştəri checkout.stripe.com-a yönləndirilir"),
    (r"PADDLE_VENDOR_ID[\"']?\s*[:=]\s*[\"']?\d{3,}", "Paddle", "overlay", "Paddle vendor ID təyin olunub"),
    (r"[\"']pay\.solidgate\.com|solidgate[^\n]{0,40}merchant", "Solidgate", "iframe", "Solidgate merchant konfiqurasiyası"),
]
PROVIDER_RE = re.compile(r"PAYMENT_PROVIDER[\"']?\s*[:=]\s*[\"']([A-Za-z0-9_.-]{3,30})[\"']", re.I)
PSP_WORDS = re.compile(r"\b(stripe|solidgate|paddle|adyen|braintree|primer|chargebee|recurly|fastspring|xsolla|"
                       r"checkout\.com|unlimint|ecommpay|nuvei|rapyd)\b", re.I)
THREEDS_CODE = re.compile(r"3-?d[\s-]?secure|threeds|three_d_secure|\b3ds2?\b|cardinalcommerce|songbird", re.I)

# card / OTP / PIN fields, matched on field names split into words (otpCode / otp_code / one-time-code -> "otp code", "one time code")
CARD_W = re.compile(r"\b(cc ?num(ber)?|card ?(number|num|no)|cardnumber|cardno|pan|kart ?n(o|ömrə)|credit ?card)\b")
CVV_W = re.compile(r"\b(cvv2?|cvc2?|cc ?csc|csc|cvn|security ?code|card ?code|card ?verification)\b")
OTP_W = re.compile(r"\b(otp|one ?time ?(code|password|pin|passcode)|sms ?(code|kod|kodu)|verification ?code|"
                   r"confirm(ation)? ?code|3ds ?code|təsdiq ?kodu|secure ?code)\b")
PIN_W = re.compile(r"\b(pin|pin ?code|pincode|card ?pin|atm ?pin)\b")
ADDRESS_W = re.compile(r"\b(address|street|city|state|district|landmark|postal|postcode|zip|country|shipping|"
                       r"billing ?address|delivery)\b")
LOGIN_W = re.compile(r"\b(password|passwd|pwd|login|username|user ?name|iban|account ?number)\b")
_SKIP_TYPES = {"radio", "checkbox", "hidden", "submit", "button", "image", "reset", "file", "color", "range"}


def _field_words(v):
    v = re.sub(r"([a-z])([A-Z0-9])", r"\1 \2", v or "")
    v = re.sub(r"([0-9])([a-zA-Z])", r"\1 \2", v)
    return re.sub(r"[_\-.\[\]:/]+", " ", v).lower().strip()


def form_fields(page):
    """What the page's input fields ask for, from their name, id, autocomplete and placeholder only
    (not their value, not radio / checkbox options, not hidden fields). Returns a dict of booleans."""
    out = dict(card=False, cvv=False, otp=False, pin=False, password=False, login=False, address=False)
    pins = []
    for tag in re.findall(r"<input\b[^>]{0,2000}>", page or "", re.I):
        typ = (re.search(r"\btype\s*=\s*[\"']?([\w-]+)", tag, re.I) or [None, "text"])[1].lower()
        if typ in _SKIP_TYPES:
            continue
        if typ == "password":
            out["password"] = True
        words = " ".join(_field_words(m.group(2)) for m in re.finditer(
            r"\b(name|id|autocomplete|placeholder|aria-label|data-testid)\s*=\s*[\"']([^\"']{0,120})[\"']", tag, re.I))
        if not words:
            continue
        if CARD_W.search(words):
            out["card"] = True
        if CVV_W.search(words):
            out["cvv"] = True
        if OTP_W.search(words):
            out["otp"] = True
        if PIN_W.search(words):
            pins.append(words)
        if LOGIN_W.search(words):
            out["login"] = True
        if ADDRESS_W.search(words):
            out["address"] = True
    # "pincode" / "pin code" next to address fields is an Indian postal code, not a card PIN
    out["pin"] = any(not (re.search(r"pin ?code", w) and out["address"]) for w in pins)
    out["sensitive"] = any(out[k] for k in ("card", "cvv", "otp", "pin", "password", "login"))
    return out
BAIT_TEXT = re.compile(r"(kartınızı təsdiq|verify your card|confirm your card|enter the code sent|"
                       r"sms kod|hədiyyə|cərimə|your account (has been|is) (suspended|blocked)|"
                       r"çatdırılma haqqı|delivery fee|claim your (prize|reward|bonus))", re.I)
# free hosting / app platforms: anyone gets a subdomain; the parent domain's age and history say nothing
SHARED_HOSTS = ("appspot.com", "web.app", "firebaseapp.com", "vercel.app", "netlify.app", "github.io", "pages.dev",
                "workers.dev", "herokuapp.com", "onrender.com", "zeabur.app", "glitch.me", "repl.co", "replit.app",
                "weebly.com", "wixsite.com", "blogspot.com", "wordpress.com", "webflow.io", "framer.app", "carrd.co",
                "000webhostapp.com", "azurewebsites.net", "cloudfront.net", "amazonaws.com", "r2.dev", "surge.sh",
                "ngrok.io", "ngrok-free.app", "trycloudflare.com", "square.site", "mystrikingly.com", "godaddysites.com",
                "sites.google.com", "notion.site", "gitbook.io", "freehosting.dev", "translate.goog", "ipfs.io", "fleek.co")

# site builders whose customers get a subdomain but which the Public Suffix List does not know: without this
# kapitalbank-login.weeblysite.com would inherit the builder's age and good name
SITE_BUILDERS = ("weeblysite.com", "jimdofree.com", "jimdosite.com", "site123.me", "webnode.page", "tilda.ws",
                 "durable.co", "canva.site", "my.canva.site", "hostingersite.com", "zyrosite.com", "bigcartel.com",
                 "company.site", "simdif.com", "mooo.com", "myhuaweicloud.com")


# here a customer's page is a path, not a subdomain: sites.google.com/view/anything says nothing about Google
PATH_HOSTS = {"sites.google.com", "docs.google.com", "drive.google.com", "forms.gle", "telegra.ph", "notion.so",
              "canva.com", "forms.office.com", "jotform.com", "form.jotform.com", "linktr.ee", "github.com",
              "medium.com", "s3.amazonaws.com", "storage.googleapis.com", "ipfs.io", "typeform.com"}


def on_shared_host(host):
    """A tenant of a free hosting / app platform (from the list above or the PSL's private section)."""
    h = (host or "").lower().strip(".")
    if any(h != s and h.endswith("." + s) for s in SHARED_HOSTS):
        return True
    suf = public_suffix(h) if h else ""
    return bool(suf) and h != suf and suf in _psl().get("private", ())


WEAK_BAIT = re.compile(r"hədiyyə|cərimə|çatdırılma haqqı|delivery fee", re.I)   # normal words for real shops
SUBSCRIPTION_TEXT = re.compile(r"(free trial|trial|subscription|auto.?renew|per month|/month|"
                               r"per week|/week|billed|abunə)", re.I)
COMPANY_RE = re.compile(
    r"\b((?:[A-Z][A-Za-z0-9&'\-]*\s){1,4}(?:Ltd|LTD|Limited|LLC|L\.L\.C\.|Inc|Corp|GmbH|OÜ|OU|SIA|UAB|"
    r"B\.V\.|S\.A\.|S\.L\.|S\.R\.L\.|MMC|ASC|Pte\.? Ltd|FZ-?LLC|FZE|AG|SAS|Sp\. z o\.o\.))(?![A-Za-z])")
# Corporate SSL-inspection proxies: their certificate replaces the site's real one on the bank network.
# Add your own proxy's issuer name here if it differs.
PROXY_ISSUERS = ["international bank of azerbaijan", "abb", "zscaler", "fortinet", "palo alto",
                 "bluecoat", "forcepoint", "netskope", "kaspersky", "eset ssl filter", "sophos"]
EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,250}\.[A-Za-z]{2,}")
COUNTRY_HINTS = {
    "Cyprus": ["cyprus", "limassol", "nicosia", "larnaca", "kipr"],
    "United Kingdom": ["united kingdom", "england", "london", "companies house"],
    "Estonia": ["estonia", "tallinn"],
    "United States": ["delaware", "united states", "california", "new york", "wyoming"],
    "UAE": ["dubai", "united arab emirates", "abu dhabi"],
    "Azerbaijan": ["azerbaijan", "azərbaycan", "baku", "bakı"],
    "Lithuania": ["lithuania", "vilnius"], "Latvia": ["latvia", "riga"],
    "Ireland": ["ireland", "dublin"], "Netherlands": ["netherlands", "amsterdam"],
}
REVIEW_COMPLAINT = re.compile(r"(unauthori[sz]ed|without (my )?permission|charged|cancel|refund|scam|fraud|rip.?off)", re.I)
TRACKING_RE = re.compile(r"\b(G-[A-Z0-9]{8,12}|UA-\d{4,10}-\d{1,4}|GTM-[A-Z0-9]{5,8}|AW-\d{6,12})\b")
FB_PIXEL_RE = re.compile(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,20})")


# ---------------------------------------------------------------- v2 reference data

FEEDS = {   # open phishing lists, downloaded once a day and checked locally (the domain is not sent anywhere)
    # Only lists whose licence allows use in a bank's security work. OpenPhish was removed: its terms forbid
    # commercial use, security operations included.
    # The project's own GitHub copy, in parts named by a manifest; its site (phish.co.za) sometimes refuses downloads
    "Phishing.Database": "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/"
                         "phishing-domains-ACTIVE/phishing-domains-ACTIVE.manifest.txt",       # MIT
    "BlockList Project": "https://blocklistproject.github.io/Lists/alt-version/phishing-nl.txt",   # Unlicense
    "destroylist": "https://raw.githubusercontent.com/phishdestroy/destroylist/main/list.txt",     # MIT
    "polkadot-js": "https://raw.githubusercontent.com/polkadot-js/phishing/master/all.json",       # Apache-2.0, crypto
    "ShadowWhisperer Scam": "https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Scam",  # public domain
    # the Polish national CERT's own list, checked by people; "for any purpose, including commercial"
    "CERT Polska": "https://hole.cert.pl/domains/v2/domains.txt",
    "HaGeZi Fake": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/fake-onlydomains.txt",  # GPL-3.0, fake shops
    "ScamSniffer": "https://raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/domains.json",     # GPL-3.0, crypto
    "DurableNapkin": "https://raw.githubusercontent.com/durablenapkin/scamblocklist/master/hosts.txt",            # MIT, scams
    "HaGeZi TIF": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt",  # GPL-3.0
    "phishunt": "https://raw.githubusercontent.com/0xDanielLopez/phishunt-feed/main/feed.txt",     # CC0, seen in the last 24 hours
}
FEED_FALLBACK = {"Phishing.Database": "https://phish.co.za/latest/phishing-domains-ACTIVE.txt"}
# a hit only in these asks for a manual check; together with one of the main lists it is proof
# (BlockList Project: in December 2026 most of its sites that still open were ordinary businesses)
SOFT_FEEDS = {"BlockList Project", "destroylist", "polkadot-js", "ShadowWhisperer Scam", "HaGeZi Fake", "ScamSniffer",
              "DurableNapkin", "HaGeZi TIF", "phishunt"}
DROP_URL = "https://www.spamhaus.org/drop/drop_v4.json"     # networks run by criminals (Spamhaus DROP, free for everyone)
KNOWN_LISTS = {   # MISP warning lists (CC0): very popular sites and real banks. A blacklist hit on one is more likely
    # an error of the blacklist than phishing
    "tranco10k": "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/tranco10k/list.json",
    "bank-website": "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/bank-website/list.json",
}
DISPOSABLE_URL = ("https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/main/"
                  "disposable_email_blocklist.conf")                                      # CC0
EU_VAT = {"AT", "BE", "BG", "CY", "CZ", "DE", "DK", "EE", "EL", "ES", "FI", "FR", "HR", "HU", "IE", "IT", "LT",
          "LU", "LV", "MT", "NL", "PL", "PT", "RO", "SE", "SI", "SK", "XI"}
VAT_RE = re.compile(r"\b(?:VAT|V\.A\.T|USt-?Id(?:Nr)?|UID|TVA|IVA|BTW|ALV|KMKR|NIP|P\.?IVA|CIF|NIF|MwSt|Moms|DIČ|DPH|ΑΦΜ)"
                    r"[^A-Za-z0-9]{0,30}((?:AT|BE|BG|CY|CZ|DE|DK|EE|EL|GR|ES|FI|FR|HR|HU|IE|IT|LT|LU|LV|MT|NL|PL|PT|RO|"
                    r"SE|SI|SK|XI)[ .-]?(?:\d{2,4}(?:[ .]\d{2,4}){2,4}|[0-9][0-9A-Z]{7,11}))\b")
PHONE_RE = re.compile(r"(?<![\w+])(\+|00)\s?(\d[\d\s().-]{6,17}\d)(?!\d)")
CALLING_CODES = {  # country calling code -> ISO country (the common ones for card merchants)
    "1": "US/CA", "7": "RU/KZ", "20": "EG", "27": "ZA", "30": "GR", "31": "NL", "32": "BE", "33": "FR", "34": "ES",
    "36": "HU", "39": "IT", "40": "RO", "41": "CH", "43": "AT", "44": "GB", "45": "DK", "46": "SE", "47": "NO",
    "48": "PL", "49": "DE", "51": "PE", "52": "MX", "54": "AR", "55": "BR", "56": "CL", "57": "CO", "60": "MY",
    "61": "AU", "62": "ID", "63": "PH", "64": "NZ", "65": "SG", "66": "TH", "81": "JP", "82": "KR", "84": "VN",
    "86": "CN", "90": "TR", "91": "IN", "92": "PK", "93": "AF", "94": "LK", "95": "MM", "98": "IR", "212": "MA",
    "213": "DZ", "216": "TN", "218": "LY", "233": "GH", "234": "NG", "254": "KE", "351": "PT", "352": "LU",
    "353": "IE", "354": "IS", "356": "MT", "357": "CY", "358": "FI", "359": "BG", "370": "LT", "371": "LV",
    "372": "EE", "373": "MD", "374": "AM", "375": "BY", "380": "UA", "381": "RS", "385": "HR", "386": "SI",
    "420": "CZ", "421": "SK", "423": "LI", "852": "HK", "853": "MO", "855": "KH", "880": "BD", "886": "TW",
    "961": "LB", "962": "JO", "963": "SY", "964": "IQ", "965": "KW", "966": "SA", "968": "OM", "970": "PS",
    "971": "AE", "972": "IL", "973": "BH", "974": "QA", "976": "MN", "992": "TJ", "993": "TM", "994": "AZ",
    "995": "GE", "996": "KG", "998": "UZ",
}
OFFICIAL_SITES = {  # brand -> official domains (favicon + content check)
    "ABB Bank": ["abb-bank.az"], "Kapital Bank": ["kapitalbank.az", "birbank.az"],
    "PASHA Bank": ["pashabank.az"], "Leobank": ["leobank.az"], "Unibank": ["unibank.az"],
    "Xalq Bank": ["xalqbank.az"], "Bank Respublika": ["bankrespublika.az"], "AccessBank": ["accessbank.az"],
    "Yelo Bank": ["yelo.az"], "m10": ["m10.az"], "GoldenPay": ["goldenpay.az"], "Azericard": ["azericard.com"],
    "e-gov": ["e-gov.az", "asan.gov.az"], "Azərpoçt": ["azerpost.az"], "Visa": ["visa.com"],
    "Mastercard": ["mastercard.com"],
}
BRAND_TEXT = re.compile(
    r"(abb[\s\-]?bank|kapital[\s\-]?bank|birbank|pasha[\s\-]?bank|leobank|unibank|xalq[\s\-]?bank|"
    r"bank[\s\-]?respublika|access[\s\-]?bank|yelo[\s\-]?bank|azericard|goldenpay|e-gov\.az|asan[\s\-]?xidmət|"
    r"azərpoçt|azerpost)",                 # 3-D Secure phrases live in THREEDS_TEXT only (no double count)
    re.I)
TITLE_BRANDS = (     # (name in the page title, its own domains): worldwide services that phishing pages copy most
    (r"coinbase", "coinbase.com"), (r"binance", "binance.com binance.us"), (r"metamask", "metamask.io"),
    (r"trust ?wallet", "trustwallet.com"), (r"ledger (?:live|wallet)", "ledger.com"), (r"trezor", "trezor.io"),
    (r"rabby", "rabby.io"), (r"phantom wallet", "phantom.app phantom.com"), (r"exodus wallet", "exodus.com"),
    (r"kraken", "kraken.com"), (r"uniswap", "uniswap.org"), (r"netflix", "netflix.com"),
    (r"facebook", "facebook.com fb.com"), (r"meta (?:business|center|centre|support|privacy|verified)", "meta.com facebook.com"),
    (r"instagram", "instagram.com"), (r"whatsapp", "whatsapp.com"), (r"telegram", "telegram.org t.me"),
    (r"microsoft|office ?365|outlook", "microsoft.com office.com live.com outlook.com microsoftonline.com"),
    (r"paypal", "paypal.com"), (r"apple id|icloud", "apple.com icloud.com"), (r"amazon", ""), (r"steam community", "steamcommunity.com"),
    (r"airbnb", "airbnb.com"), (r"dhl|fedex", "dhl.com dhl.de fedex.com"),
    (r"roblox", "roblox.com"), (r"polymarket", "polymarket.com"), (r"docusign", "docusign.com docusign.net"),
    (r"moonpay", "moonpay.com"), (r"kucoin", "kucoin.com"), (r"bybit", "bybit.com"), (r"okx", "okx.com"),
    (r"robinhood", "robinhood.com"), (r"crypto\.com", "crypto.com"), (r"opensea", "opensea.io"),
    (r"pancake ?swap", "pancakeswap.finance"), (r"exodus", "exodus.com"), (r"phantom", "phantom.app phantom.com"),
    (r"google accounts?", "google.com"), (r"yahoo mail", "yahoo.com"), (r"linkedin", "linkedin.com lnkd.in"),
    (r"onedrive|sharepoint", "microsoft.com live.com sharepoint.com"), (r"dropbox", "dropbox.com"),
    (r"tiktok", "tiktok.com"), (r"spotify", "spotify.com"), (r"accounts? cent(?:er|re) \W? ?meta", "meta.com facebook.com"),
    (r"zoom (?:meeting|workplace)", "zoom.us zoom.com"),
    (r"chat ?gpt|openai", "chatgpt.com openai.com"), (r"claude (?:ai|code|pro|login)", "claude.ai claude.com anthropic.com"),
    (r"deepseek", "deepseek.com"), (r"google gemini", "google.com"))
# these are the name of the whole site when they stand alone or last: "Netflix", "coolboy - Roblox"
SITE_NAMES = {"netflix": "netflix.com", "facebook": "facebook.com fb.com", "instagram": "instagram.com", "roblox": "roblox.com",
              "coinbase": "coinbase.com", "binance": "binance.com binance.us", "metamask": "metamask.io", "paypal": "paypal.com",
              "whatsapp": "whatsapp.com", "tiktok": "tiktok.com", "google": "google.com", "docusign": "docusign.com docusign.net",
              "outlook": "outlook.com live.com microsoft.com", "polymarket": "polymarket.com", "rabby wallet": "rabby.io",
              "meta verified": "meta.com facebook.com", "ledger live": "ledger.com", "kraken": "kraken.com",
              "chatgpt": "chatgpt.com openai.com", "openai": "openai.com chatgpt.com", "deepseek": "deepseek.com"}
TITLE_LURE = re.compile(r"\b(?:sign ?in|log ?in|login|verif\w*|connect|wallet|support|help cent(?:er|re)|business|privacy|cent(?:er|re)|"
                        r"recover\w*|unlock|restore|payment|billing|connexion|anmelden|giriş|вход|войти|exchange|extension|official)\b", re.I)


def title_brand(title, domain):
    """The worldwide brand a page title claims to be ('Coinbase - Sign In') on a domain that is not the brand's own."""
    t = re.sub(r"[®™©*°\u200b-\u200f\u2060\ufeff]", "", html.unescape(title or ""))
    t = "".join(ch for ch in unicodedata.normalize("NFKD", t) if not unicodedata.combining(ch))      # KuCōin = KuCoin
    t = re.sub(r"\s+", " ", t).strip()
    reg = registrable(domain)
    last = re.split(r"\s[-–—|·•:]+\s", t)[-1].strip().lower()
    if len(t) <= 90 and last in SITE_NAMES and reg not in SITE_NAMES[last].split() and reg not in NOT_IMITATION and \
            reg.split(".")[0] != last.replace(" ", ""):
        return last
    if len(t) > 70 or not TITLE_LURE.search(t):
        return ""
    for rx, own in TITLE_BRANDS:
        m = re.match(r"(?:welcome to |log ?in to |sign ?in to |login \W |sign in \W |the )?(?:" + rx + r")\b", t, re.I)
        if m:
            word = re.split(r"\W", re.sub(r"^(?:welcome to |log ?in to |sign ?in to |the )", "", m.group(0), flags=re.I))[0].lower()
            return "" if reg in own.split() or reg.split(".")[0] == word or reg in NOT_IMITATION else m.group(0)
    return ""


THREEDS_TEXT = re.compile(r"(visa secure|verified by visa|mastercard id check|mastercard securecode|"
                          r"identity check|3-?d secure)", re.I)
FREE_MAIL = ("gmail.com", "yahoo.com", "mail.ru", "yandex.ru", "yandex.com", "outlook.com", "hotmail.com",
             "proton.me", "protonmail.com", "icloud.com", "inbox.ru", "bk.ru", "list.ru", "aol.com", "gmx.com")
RISKY_REGISTRARS = ("nicenic", "gname", "dominet", "webnic", "sav.com", "hello internet", "west263",
                    "alibaba cloud", "hichina", "chengdu west", "bizcn")
RISKY_HOSTING = ("stark industries", "aeza", "pq hosting", "4vps", "vdsina", "alexhost", "proton66",
                 "bulletproof", "frantech", "ponynet", "m247", "flyservers", "hostinger international")
DISCOUNT_RE = re.compile(r"(?:-|save\s|up to\s|endirim\s?)(7\d|8\d|9\d)\s?%|(7\d|8\d|9\d)\s?%\s?(off|endirim)", re.I)
URGENCY_RE = re.compile(r"(only today|today only|limited time|hurry|ends in|offer ends|son \d+ saat|"
                        r"yalnız bu gün|tələsin|stock is running out|only \d+ left)", re.I)
CRYPTO_RE = re.compile(r"\b(bc1[a-z0-9]{25,59}|T[1-9A-HJ-NP-Za-km-z]{33}|0x[a-fA-F0-9]{40})\b")


# --- subscription / pricing
# ---------------------------------------------------------------- phishing kit / network / registry
TG_TOKEN_RE = re.compile(r"(?<!\d)(\d{8,10}):(AA[A-Za-z0-9_-]{33})(?![A-Za-z0-9_-])")          # Telegram bot token
TG_API_RE = re.compile(r"api\.telegram\.org/bot", re.I)
DISCORD_RE = re.compile(r"discord(?:app)?\.com/api/webhooks/\d{5,}", re.I)
EXFIL_SERVICES = [  # services that receive form data from a browser without the site's own server
    (r"script\.google\.com/macros/s/", "Google Apps Script"), (r"formspree\.io/f/", "Formspree"),
    (r"getform\.io/f/", "Getform"), (r"webhook\.site/", "webhook.site"), (r"\.pipedream\.net", "Pipedream"),
    (r"ngrok(-free)?\.(app|io|dev)", "ngrok tunel"), (r"api\.emailjs\.com|emailjs\.send\(", "EmailJS"),
    (r"formsubmit\.co/", "FormSubmit"), (r"sheetdb\.io/api", "SheetDB"), (r"hooks\.zapier\.com/hooks", "Zapier webhook"),
    (r"requestcatcher\.com|requestbin", "RequestBin"), (r"submit-form\.com/", "submit-form.com"),
]
KIT_PHP_RE = re.compile(r"<form[^<>]{1,1000}?action=[\"'][^\"'<>]{0,500}?\b(next|send|post|mail(er)?|login|verify|card|cc|otp|sms|"
                        r"step\d?|process|submit|res(ult)?|billing|confirm|pay)\.php", re.I)
ANTIBOT_RE = re.compile(r"anti-?bot|blocker\.php|\bbots?\.php|crawlerdetect|killbot|phishtank|netcraft|"
                        r"\bisbot\s*\(|blacklist(ed)?_ips?|banned_ips", re.I)
# a list of search-engine / SEO crawler names (isbot, Next.js, Vercel…): ordinary sites have it, it is not a kit
CRAWLER_LIST_RE = re.compile(r"googlebot|bingbot|yandexbot|ahrefsbot|semrushbot|baiduspider|duckduckbot|slurp|"
                             r"facebookexternalhit|twitterbot|applebot|petalbot|mj12bot|screaming frog", re.I)


def antibot_hit(code):
    """An anti-bot / scanner-blocking trace that is NOT just a crawler user-agent list (those are everywhere)."""
    for m in ANTIBOT_RE.finditer(code):
        around = code[max(0, m.start() - 400):m.end() + 400]
        if len(set(x.lower() for x in CRAWLER_LIST_RE.findall(around))) >= 3:
            continue                                   # inside a list like ["googlebot","yandexbot","bot.php",…]
        return m
    return None


GEOIP_RE = re.compile(r"ipapi\.co/json|ip-api\.com/json|ipinfo\.io/json|api\.ipify\.org|geoplugin\.net|ipwho\.is", re.I)
OPENDIR_RE = re.compile(r"<title>\s*Index of /", re.I)
SINKHOLE_IPS = {"198.135.184.22", "72.5.65.111"}   # Palo Alto DNS Security sinkhole (the bank's DNS blocks the domain)
SHARED_NETS = ("cloudflare", "akamai", "fastly", "amazon", "aws", "google", "microsoft", "azure", "vercel", "netlify",
               "shopify", "wix", "squarespace", "github", "automattic", "wordpress", "incapsula", "imperva",
               "sucuri", "stackpath", "bunny", "cdn77", "edgecast", "limelight", "tilda", "webflow")
CO_TYPES = [("llp", r"\bl\.?l\.?p\b"), ("lp", r"\bl\.?p\b|limited partnership"), ("plc", r"\bp\.?l\.?c\b"),
            ("llc", r"\bl\.?l\.?c\b"), ("ltd", r"\bltd\b|\blimited\b"), ("inc", r"\binc\b|\bcorp(oration)?\b")]
REVIEW_FRAUD = re.compile(r"\b(scam|fraud|unauthori[sz]ed|without (my )?(permission|consent)|charged me|double charged|"
                          r"refund|stole|rip.?off|hidden (fee|charge)|took my money|can'?t cancel|cannot cancel)", re.I)
CO_SUFFIX = re.compile(r"\b(ltd|limited|llc|l\.l\.c|inc|plc|gmbh|corp|corporation|co|company|lp|l\.p|llp|mmc|sia|oü|ou|bv|"
                       r"s\.a|sa|srl|s\.r\.o|sp\.? z o\.?o)\b\.?", re.I)


PRICE_RE = re.compile(
    r"(?P<sym>[$€£₼₽₺])\s?(?P<a1>\d{1,4}(?:[.,]\d{1,2})?)(?!\d)"
    r"|(?<![\d.,])(?P<a2>\d{1,4}(?:[.,]\d{1,2})?)\s?(?P<code>USD|EUR|GBP|AZN|RUB|TRY|manat|₼|€|\$)", re.I)
PERIODS = [  # (key, label, months per period, regex)
    ("week4", "4 həftə", 12 / 13, re.compile(r"(every|per|each)\s+4\s+weeks|4[-\s]week", re.I)),
    ("week", "həftə", 12 / 52, re.compile(r"per\s+week|/\s?w(ee)?k\b|weekly|every\s+week|a\s+week|həftəlik|həftədə|в\s+неделю", re.I)),
    ("month3", "3 ay", 3, re.compile(r"(every|per)\s+3\s+months|3[-\s]months?|quarter(ly)?|3\s?aylıq", re.I)),
    ("month6", "6 ay", 6, re.compile(r"(every|per)\s+6\s+months|6[-\s]months?|semi[-\s]annual|6\s?aylıq", re.I)),
    ("month", "ay", 1, re.compile(r"per\s+month|/\s?mo(nth)?\b|a\s+month|monthly|every\s+month|each\s+month|/\s?ay\b|ayda|aylıq|в\s+месяц|/\s?мес", re.I)),
    ("year", "il", 12, re.compile(r"per\s+year|/\s?y(ea)?r\b|annual(ly)?|yearly|a\s+year|every\s+year|illik|ildə|в\s+год", re.I)),
    ("day", "gün", 1 / 30, re.compile(r"per\s+day|/\s?day\b|a\s+day|daily|gündə", re.I)),
]
TRIAL_RE = re.compile(r"trial|for\s+(the\s+)?first|intro(ductory)?|\b\d+[-\s]?days?\b|sınaq|первые", re.I)
THEN_RE = re.compile(r"\b(then|after(wards)?|thereafter|sonra|затем|далее)\b[^$€£₼₽₺\d]{0,25}$", re.I)
AUTORENEW_RE = re.compile(r"auto(matic(ally)?)?[-\s]?renew|renews?\s+automatically|recurring\s+(payment|charge|billing)|"
                          r"avtomatik\s+yenil|автопродлен", re.I)
CANCEL_RE = re.compile(r"[^.]{0,80}\bcancel[^.]{0,160}\.", re.I)
REFUND_RE = re.compile(r"(\d{1,3})[-\s]?(calendar\s+)?days?[^.]{0,60}refund|refund[^.]{0,80}?(\d{1,3})[-\s]?(calendar\s+)?days?", re.I)


# ---- deeper look: internal pages, postal address, payment account IDs, repurposed domains
CRAWL_RE = re.compile(r"about|company|who-?we-?are|our-?story|contact|imprint|impressum|legal|shipping|delivery|"
                      r"returns?|refund|faq|help|support|terms|privacy|pricing|plans?|billing|cancel", re.I)
CRAWL_SKIP = re.compile(r"login|signin|sign-in|signup|register|account|admin|cart/add|logout|\.(?:pdf|jpe?g|png|gif|"
                        r"svg|webp|zip|apk|exe|mp4|css|js)(?:$|\?)", re.I)
PAY_ID_RES = [
    ("Stripe", re.compile(r"\b(pk_live_[A-Za-z0-9]{20,110})\b")),
    ("Stripe hesab", re.compile(r"\b(acct_[A-Za-z0-9]{16})\b")),
    ("PayPal", re.compile(r"client-id=([A-Za-z0-9_-]{60,90})")),
    ("Paddle", re.compile(r"\b(live_[a-f0-9]{27})\b")),
    ("Braintree", re.compile(r"\b(production_[a-z0-9]{8}_[a-z0-9]{16})\b")),
    ("Adyen", re.compile(r"\b(live_[A-Z0-9]{32})\b")),
    ("Checkout.com", re.compile(r"\b(pk_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b")),
    ("Square", re.compile(r"\b(sq0idp-[A-Za-z0-9_-]{22})\b")),
    ("Solidgate", re.compile(r"\b(api_pk_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b")),
]
PADDLE_VENDOR_RE = re.compile(r"Paddle\.(?:Setup|Initialize)\(\s*\{[^}]{0,200}?(?:vendor|seller)\s*:\s*[\"']?(\d{3,8})", re.S)
ADDR_LABEL_RE = re.compile(r"(?:registered (?:office|address)|business address|head office|office address|"
                           r"postal address|mailing address|our address|address|anschrift|adresse|adres|"
                           r"located at|sitz)\s*[:\-–]?\s+(.{12,160})", re.I)
ADDR_CUT_RE = re.compile(r"\s(?:phone|tel\.?|telephone|e-?mail|vat|reg(?:istration|istered)? (?:no|number)|company "
                         r"(?:no|number)|©|copyright|all rights|hours|opening|fax|www\.|https?:)", re.I)
VIRTUAL_OFFICE_RE = re.compile(r"\b(?:virtual office|regus|wework|spaces|mail ?box|p\.?\s?o\.?\s?box|postfach|"
                               r"c/o|care of|registered agent|formation house|kemp house|"
                               r"20-22 wenlock road|71-75 shelton street|128 city road)\b", re.I)
PARKED_RE = re.compile(r"domain (?:is )?for sale|buy this domain|this domain (?:may be|is) for sale|parked|"
                       r"sedo|dan\.com|afternic|hugedomains|domain ?name ?for ?sale|coming soon|under construction|"
                       r"website is under|future home of|default web site page|index of /|account suspended", re.I)
NOMINATIM_UA = {"User-Agent": "MerchantCheck/1.0 (internal anti-fraud tool; light use)"}


SEED_W = re.compile(r"\b(seed|recovery|secret|backup|secret recovery)[ _-]?(phrase|words)\b|\bmnemonic\b", re.I)
WP_SYSTEM_RE = re.compile(r"/wp-(?:content|includes)/|/wp-admin/(?:css|js|images|includes|maint|network)/|/\.well-known/", re.I)
CF_PHISHING_RE = re.compile(r"<title>[^<]{0,40}suspected phishing", re.I)
# where an honest login or card form may post to besides its own server
FORM_OK = ("google.com", "facebook.com", "apple.com", "microsoftonline.com", "live.com", "auth0.com", "okta.com",
           "shopify.com", "myshopify.com", "salesforce.com", "force.com", "amazoncognito.com", "wordpress.com", "wix.com",
           "zendesk.com", "bitrix24.com", "tilda.cc", "tildacdn.com", "epoint.az", "payriff.com", "kapitalbank.az",
           "pashabank.az", "abb-bank.az", "millikart.az", "e-gov.az", "asan.gov.az", "iyzico.com", "iyzipay.com", "paytr.com")


def seed_form(page):
    """True when an input box of the page asks for a crypto wallet's recovery phrase (not when a text mentions it)."""
    for tag in re.findall(r"<(?:input|textarea)\b[^>]{0,2000}>", page or "", re.I):
        words = " ".join(_field_words(x) for _, x in re.findall(
            r"\b(name|id|placeholder|aria-label)\s*=\s*[\"']([^\"']{0,120})[\"']", tag, re.I))
        if SEED_W.search(words):
            return True
    return False


def foreign_forms(page, page_url):
    """[(what, host)]: forms that ask for card data, a code or a password and send it to another site."""
    base, out = (urllib.parse.urlparse(page_url).hostname or "").lower(), []
    own = registrable(base)
    for m in re.finditer(r"<form\b([^<>]{0,3000})>(.*?)(?=</form|<form\b|\Z)", (page or "")[:3_000_000], re.I | re.S):
        act = re.search(r"\baction\s*=\s*[\"']?\s*((?:https?:)?//[^\"'>\s]+)", m.group(1), re.I)
        host = (urllib.parse.urlparse(act.group(1) if act.group(1)[0] != "/" else "https:" + act.group(1)).hostname
                or "").lower() if act else ""
        if not host or not own or registrable(host) == own or registrable(host).split(".")[0] == own.split(".")[0]:
            continue
        reg = registrable(host)
        if reg in FORM_OK or reg in PSP_DOMAINS or any(reg in v for v in (*BRANDS.values(), *OFFICIAL_SITES.values())) or \
                any(re.search(rx[0], act.group(1), re.I) for rx in PAY_SIGS):
            continue
        ff = form_fields(m.group(2))
        what = "kart" if ff["card"] or ff["cvv"] or ff["pin"] else "kod" if ff["otp"] else "parol" if ff["password"] else ""
        if what:
            out.append((what, host))
    return out


def extract_companies(all_text):
    """Company names ("Wiseport Ltd", "Bolt Operations OÜ") in page text."""
    companies = []
    for c in COMPANY_RE.findall(all_text):
        c = re.sub(r"\s+", " ", c).strip(" .,")
        c = re.sub(r"^(?:(?:The|This|That|Our|Welcome|Copyright|Platform|Service|Services|App|By|With|"
                   r"Contact|Terms|Privacy|Policy|Agreement|All|Rights|Reserved)\s+)+", "", c)
        words = c.split()
        while len(words) > 2 and words[0].isupper() and len(words[0]) > 1:   # drop SHOUTED legal text
            words.pop(0)
        c = " ".join(words)
        if 3 < len(c) < 60 and c not in companies:
            companies.append(c)
    companies = [c for c in companies if not any(o != c and c.endswith(" " + o) for o in companies)]
    third_party = ("apple", "google", "meta platforms", "facebook", "microsoft", "amazon", "stripe",
                   "paypal", "cloudflare", "visa", "mastercard")
    return [c for c in companies if not c.lower().startswith(third_party)]


def extract_addresses(raw_html, text):
    """Postal addresses: schema.org PostalAddress first (exact), then "Address: ..." lines in the text."""
    out = []
    for m in re.finditer(r'"streetAddress"\s*:\s*"([^"]{3,120})"', raw_html):
        blob = raw_html[max(0, m.start() - 400):m.end() + 400]

        def f(k):
            x = re.search(r'"' + k + r'"\s*:\s*(?:"([^"]{1,80})"|\{[^}]*?"name"\s*:\s*"([^"]{1,60})")', blob)
            return (x.group(1) or x.group(2)) if x else ""
        parts = [m.group(1), f("postalCode"), f("addressLocality"), f("addressCountry")]
        a = ", ".join(html.unescape(x).strip() for x in parts if x and x.strip())
        if a not in out:
            out.append(a)
    for m in ADDR_LABEL_RE.finditer(text):
        a = re.sub(r"\s+", " ", m.group(1)).strip()
        a = ADDR_CUT_RE.split(" " + a)[0].strip(" ,.;:-")
        a = re.sub(r"^(?:is|at|in|of|our|the)\s+", "", a, flags=re.I)
        a = re.split(r"\.\s+(?=[A-Z][a-z])", a)[0].strip(" ,.;:-")   # stop at the end of the sentence
        if len(a) < 12 or not re.search(r"\d", a) or "," not in a or "@" in a:
            continue
        if re.search(r'["{}<>\\]|\bnull\b|nodeType|[a-z][A-Z][a-z]+[A-Z]', a):
            continue                                   # a piece of JSON / code, not an address
        if re.search(r"\b(?:ip|e-?mail|billing address|shipping address|your|you|enter|must|will|please)\b", a, re.I):
            continue                                   # form labels and sentences, not an address
        if a not in out:
            out.append(a[:140])
    return out[:4]


def _short_id(x):
    return x if len(x) <= 22 else f"{x[:14]}…{x[-5:]}"


def strip_tags(text, repl=" "):
    """Tags out of the text. '<' signs after the last '>' cannot be tags: without the cut, a page with 100 000 of them
    (a trap, or a broken page) makes the search start over at each one and takes minutes."""
    text = text or ""
    cut = text.rfind(">") + 1
    return re.sub(r"<[^>]+>", repl, text[:cut]) + text[cut:]


def page_title(page):
    """The text of the first <title>, '' without one."""
    m = re.search(r"<title\b[^<>]{0,500}>", page or "", re.I)
    if not m:
        return ""
    part = page[m.end():m.end() + 5000]
    end = re.search(r"</title", part, re.I)
    return part[:end.start()] if end else ""


def strip_code(text, repl=" "):
    """Removes <script>…</script> and <style>…</style> with a linear scan. The regex '<script.*?</script>' takes
    seconds on a page with many unclosed <script tags (and freezes the window, the regex holds the GIL)."""
    text = text or ""
    low = text.lower()
    out, i, n = [], 0, len(text)
    while i < n:
        js, cs = low.find("<script", i), low.find("<style", i)
        cands = [x for x in (js, cs) if x >= 0]
        if not cands:
            out.append(text[i:])
            break
        start = min(cands)
        out.append(text[i:start])
        end_tag = "</script>" if start == js else "</style>"
        end = low.find(end_tag, start)
        if end < 0:                      # unclosed: the rest is code
            break
        out.append(repl)
        i = end + len(end_tag)
    return "".join(out)


def script_bodies(text):
    """Contents of inline <script> tags (linear scan, see strip_code)."""
    text = text or ""
    low = text.lower()
    out, i = [], 0
    while True:
        start = low.find("<script", i)
        if start < 0:
            break
        gt = low.find(">", start)
        if gt < 0:
            break
        end = low.find("</script>", gt)
        if end < 0:
            break
        out.append(text[gt + 1:end])
        i = end + 9
    return out


def _plain(html_text):
    t = strip_code(html_text or "")
    return re.sub(r"\s+", " ", html.unescape(strip_tags(t)))


def _amount(s):
    s = s.replace(",", ".")
    try:
        return float(s)
    except ValueError:
        return None


def money(cur, amount):
    cur = {"usd": "$", "eur": "€", "gbp": "£", "azn": "₼", "manat": "₼", "rub": "₽", "try": "₺"}.get(cur.lower(), cur)
    return f"{cur}{amount:,.2f}"


def extract_prices(text, source):
    """Prices that come with a billing period or a trial, e.g. '$0.99 for 7 days, then $29.99 per month'."""
    out = []
    for m in PRICE_RE.finditer(text):
        amount = _amount(m.group("a1") or m.group("a2") or "")
        cur = m.group("sym") or m.group("code") or ""
        if amount is None or amount <= 0 or amount > 2000:
            continue
        after = text[m.end():m.end() + 45]
        nxt = PRICE_RE.search(after)                      # stop at the next price
        if nxt:
            after = after[:nxt.start()]
        before = text[max(0, m.start() - 35):m.start()]
        prv = list(PRICE_RE.finditer(before))             # start after the previous price
        if prv:
            before = before[prv[-1].end():]
        period, first = None, None
        for key, label, months, rx in PERIODS:            # 1) nearest after the price: "$9.99 per month"
            mm = rx.search(after)
            if mm and (first is None or mm.start() < first):
                first, period = mm.start(), (key, label, months)
        if not period:                                   # 2) label just before: "Monthly $9.99"
            best = None
            for key, label, months, rx in PERIODS:
                for mm in rx.finditer(before[-20:]):
                    if best is None or mm.end() > best[0]:
                        best = (mm.end(), (key, label, months))
            period = best[1] if best else None
        after_then = bool(THEN_RE.search(before))          # "... then $29.99 per month" = the real charge
        trial = bool(TRIAL_RE.search(before) or TRIAL_RE.search(after[:25])) and not after_then
        if not period and not trial:
            continue
        days = re.search(r"(\d+)[-\s]?(day|gün)", before + " " + after[:25])
        out.append({
            "amount": amount, "cur": cur, "price": money(cur, amount),
            "period": period[1] if period and not trial else None,
            "monthly": round(amount / period[2], 2) if period and not trial else None,
            "trial": trial,
            "trial_days": int(days.group(1)) if days and trial else None,
            "src": source,
            "context": text[max(0, m.start() - 60):m.end() + 60].strip(),
        })
    return out


# ---------------------------------------------------------------- hidden subscription plans
# Quiz-funnel sites keep their plans in code / data, not in the page text: "price: 29.99, interval: 'month'".
PLAN_PRICE_RE = re.compile(
    r"[\"']?(?P<key>(?:trial_?|intro(?:ductory)?_?|discount(?:ed)?_?|full_?|original_?|regular_?|sale_?|first_?|"
    r"renewal_?|recurring_?)?(?:price|amount|unit_amount|cost|charge)(?:_?(?:amount|value|cents|usd|eur|gbp))?)"
    r"[\"']?\s*[:=]\s*[\"']?(?P<val>\d{1,6}(?:\.\d{1,2})?)\b", re.I)
PLAN_INTERVAL_RE = re.compile(
    r"[\"']?(?:interval|period|billing_?period|billing_?cycle|billing_?interval|recurring|duration|billingDuration|"
    r"subscription_?period|renew(?:al)?_?period|frequency|plan_?type)[\"']?\s*[:=]\s*[\"']?"
    r"(?P<n>\d{1,2}\s*[-_ ]?)?(?P<u>P\d{1,2}[DWMY]|days?|weeks?|months?|years?|monthly|weekly|annual(?:ly)?|yearly|"
    r"quarterly|daily)\b", re.I)
PLAN_COUNT_RE = re.compile(r"[\"']?(?:interval_?count|period_?count|billing_?period_?count|count)[\"']?\s*[:=]\s*(\d{1,2})\b", re.I)
PLAN_CUR_RE = re.compile(r"[\"']?currency(?:_?code)?[\"']?\s*[:=]\s*[\"']([A-Za-z]{3})[\"']", re.I)
PLAN_TRIAL_DAYS_RE = re.compile(r"[\"']?trial_?(?:period_?)?(?:days|duration|length)[\"']?\s*[:=]\s*[\"']?(\d{1,3})", re.I)
HIDDEN_PATH_RE = re.compile(r"/(?:[a-z0-9_-]+/)?(paywall|checkout|plans?|pricing|subscribe|subscription|membership|"
                            r"selling-?page|offer|upsell|trial|get-?plan|choose-?plan|payment|billing|money-?back|refund)[a-z0-9-]*"
                            r"(?:\.html?)?(?:[/?#][^\s\"'<>]*)?$", re.I)
HIDDEN_TERMS_RE = re.compile(      # the phrase only; the sentence around it is found by _sentence()
    r"unless (?:you )?cancel|auto-?renew(?:ed|s)? (?:at|for|until|every)|"
    r"(?:subscription|plan|membership) (?:will|shall) (?:then )?(?:be )?(?:auto(?:matically)?-? ?)?renew|"
    r"will (?:then )?(?:automatically )?(?:be )?(?:charged|billed|renew)|"
    r"automatically (?:be )?(?:charged|billed|converted|renew|extended)|at the end of (?:the|your) (?:trial|introductory)|"
    r"(?:continue|continues) to be (?:charged|billed)|converts? (?:in)?to a (?:paid|full|monthly|weekly)|"
    r"charged? [^.]{0,40}every \d+ (?:days|weeks|months)", re.I)
_SENT_END = re.compile(r"\.(?!\d)")
RECUR_CTX = re.compile(r"\b(?:every|each|per) (?:\d+[- ])?(?:days?|weeks?|months?|years?|period|billing)|\{period\}|"
                       r"monthly|weekly|annual|renew|recurring|subscription|membership|trial|introductory|"
                       r"until (?:you )?cancel", re.I)


def _sentence(text, start, end):
    """The sentence around text[start:end] (a '.' inside a price such as $29.99 does not end it)."""
    lo = max(0, start - 160)
    prev = [m.end() for m in _SENT_END.finditer(text, lo, start)]
    a = prev[-1] if prev else lo
    nxt = _SENT_END.search(text, end, end + 240)
    return text[a: nxt.end() if nxt else end + 240]


_UNIT = {"d": ("day", 1), "w": ("week", 1), "m": ("month", 1), "y": ("year", 1)}


def _period_of(n, unit):
    """(count, unit word) -> PERIODS entry, e.g. (4, 'week') -> 4-week period."""
    u = unit.lower()
    if u.startswith("p") and len(u) > 2:                    # ISO 8601: P1M, P4W
        n, u = int(re.sub(r"\D", "", u) or 1), {"d": "day", "w": "week", "m": "month", "y": "year"}[u[-1]]
    u = {"monthly": "month", "weekly": "week", "daily": "day", "annual": "year", "annually": "year",
         "yearly": "year", "quarterly": "month"}.get(u, u.rstrip("s"))
    if unit.lower() == "quarterly":
        n = 3
    n = int(n or 1)
    key = {("week", 4): "week4", ("week", 1): "week", ("month", 1): "month", ("month", 3): "month3",
           ("month", 6): "month6", ("year", 1): "year", ("month", 12): "year", ("day", 1): "day",
           ("day", 7): "week", ("day", 28): "week4", ("day", 30): "month", ("day", 90): "month3",
           ("day", 365): "year"}.get((u, n))
    return next(((k, lbl, m) for k, lbl, m, _ in PERIODS if k == key), None)


def extract_code_plans(code, source, cap=12):
    """Plans written as data in JS / JSON: price + billing interval (or a trial) inside one small object."""
    out, seen = [], set()
    for m in PLAN_PRICE_RE.finditer(code or ""):
        key, val = m.group("key").lower(), m.group("val")
        lo = code.rfind("{", max(0, m.start() - 400), m.start())
        hi = code.find("}", m.end(), m.end() + 400)
        win = code[lo if lo >= 0 else max(0, m.start() - 250): hi if hi >= 0 else m.end() + 250]
        iv = PLAN_INTERVAL_RE.search(win)
        trial_key = key.startswith(("trial", "intro", "first"))
        tdays = PLAN_TRIAL_DAYS_RE.search(win)
        if not iv and not trial_key:
            continue
        amount = float(val)
        if "cents" in key or "unit_amount" in key or (re.search(r"cents|unit_amount|in_?cents", win, re.I) and "." not in val):
            amount /= 100
        elif "." not in val and amount > 500:
            continue                                         # an id or a count, not a price
        if not 0 < amount <= 2000:
            continue
        cm = PLAN_CUR_RE.search(win)
        sym = re.search(r"[\"']?(?:currency_?symbol|symbol|currencySign)[\"']?\s*[:=]\s*[\"']([$€£₼₽₺])", win)
        cur = cm.group(1).upper() if cm else (sym.group(1) if sym else "")
        cnt = PLAN_COUNT_RE.search(win)
        period = _period_of((iv.group("n") or "").strip("-_ ") or (cnt.group(1) if cnt else 1), iv.group("u")) if iv else None
        trial = trial_key
        if not period and not trial:
            continue
        sig = (round(amount, 2), cur, period[0] if period and not trial else None, trial)
        if sig in seen:
            continue
        seen.add(sig)
        days = int(tdays.group(1)) if tdays else (int(re.sub(r"\D", "", iv.group("n") or "") or 0) or None
                                                  if trial and iv and iv.group("u").lower().startswith("day") else None)
        out.append({"amount": amount, "cur": cur, "price": money(cur, amount) if cur else f"{amount:.2f}",
                    "period": period[1] if period and not trial else None,
                    "monthly": round(amount / period[2], 2) if period and not trial else None,
                    "trial": trial, "trial_days": days if trial else None, "src": source,
                    "context": re.sub(r"\s+", " ", win)[:160]})
        if len(out) >= cap:
            break
    return out


def appstore_iap(track_id):
    """In-App Purchases list from the public App Store page: [(name, price)]."""
    _, _, page = http_get(f"https://apps.apple.com/us/app/id{track_id}", timeout=30)
    i = page.find("In-App Purchase")
    if i < 0:
        return []
    block = page[i:i + 8000]
    pairs = re.findall(r"<span[^>]*>([^<]{2,80})</span>\s*<span[^>]*>\s*([$€£][\d.,]+)\s*</span>", block)
    if not pairs:  # older markup
        names = re.findall(r"list-with-numbers__item__title[^>]*>(?:<[^>]+>)*([^<]+)", block)
        prices = re.findall(r"list-with-numbers__item__price[^>]*>([^<]+)", block)
        pairs = list(zip(names, prices))
    return [(html.unescape(n).strip(), p.strip()) for n, p in pairs]


def cache_dir():
    import os
    d = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "MerchantCheck" / "cache"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _plausible_list(text, min_lines=50):
    """A downloaded domain list, not an HTML block / login page answered with HTTP 200."""
    head = text.lstrip()[:200].lower()
    if head.startswith("<") or "<html" in head or "<!doctype" in head:
        return False
    return sum(1 for ln in text.splitlines() if ln.strip() and not ln.startswith("#")) >= min_lines


def _get_list(url, max_bytes):
    """(status, text) of a list. '….manifest.txt' names the parts of a big list: all of them, or nothing."""
    status, _, text = http_get(url, timeout=90, max_bytes=max_bytes)
    if status != 200 or not url.endswith(".manifest.txt"):
        return status, text
    parts = list(dict.fromkeys(re.findall(r"[\w.-]+\.txt\b", text)))[:20]     # the real file names one part twice
    out = []
    for part in parts:
        status, _, body = http_get(url.rsplit("/", 1)[0] + "/" + part, timeout=90, max_bytes=max_bytes)
        if status != 200 or not _plausible_list(body, 1):
            return 502, ""
        out.append(body.rstrip("\n"))
    return 200, "\n".join(out)


def _cached_text(name, url, max_age_h=24, max_bytes=60_000_000, min_lines=50):
    """Downloads url once per max_age_h hours into the cache; returns the text ('' if unavailable).
    A download that does not look like a list (block page, error page) never replaces the cached copy."""
    p = cache_dir() / name
    fresh = p.exists() and (dt.datetime.now().timestamp() - p.stat().st_mtime) < max_age_h * 3600
    if not fresh:
        try:
            try:
                status, text = _get_list(url, max_bytes)
            except Exception:
                status, text = 0, ""
            spare = FEED_FALLBACK.get(name[5:-4]) if name.startswith("feed_") else None
            if spare and not (status == 200 and _plausible_list(text, min_lines)):
                status, text = _get_list(spare, max_bytes)
            if status == 200 and _plausible_list(text, min_lines):
                tmp = p.with_name(p.name + f".{os.getpid()}.tmp")
                tmp.write_text(text, encoding="utf-8")
                os.replace(tmp, p)                      # never a half-written list
                return text
        except Exception:
            pass
    if not p.exists():
        return ""
    text = p.read_text(encoding="utf-8", errors="replace")
    return text if _plausible_list(text, min_lines) else ""


def _file_age_days(name):
    try:
        return (dt.datetime.now().timestamp() - (cache_dir() / name).stat().st_mtime) / 86400
    except OSError:
        return None


def _cached_json(name, url, timeout=10, max_age_h=24):
    """JSON from url, kept in the cache for max_age_h hours (repeat checks of a domain are instant)."""
    p = cache_dir() / name
    if p.exists() and (dt.datetime.now().timestamp() - p.stat().st_mtime) < max_age_h * 3600:
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except ValueError:
            pass
    data = get_json(url, timeout=timeout)
    try:
        p.write_text(json.dumps(data), encoding="utf-8")
    except OSError:
        pass
    return data


_FEED_SETS = {}
_FEED_STATUS = {}
_FEED_LOADED = [0.0]
_FEED_LOCK = threading.Lock()
_DISPOSABLE = set()


def disposable_domains():
    """Set of throw-away e-mail domains (downloaded once a day, checked locally)."""
    if not _DISPOSABLE:
        text = _cached_text("disposable_email.txt", DISPOSABLE_URL)
        _DISPOSABLE.update(x.strip().lower() for x in text.splitlines() if x.strip() and not x.startswith("#"))
    return _DISPOSABLE


def feed_status():
    """{feed name: problem text} — '' when the list is loaded and fresh."""
    feed_sets()
    return dict(_FEED_STATUS)


_KNOWN = set()


def known_good(host):
    """A very popular site or a real bank (MISP warning lists). Never true for a customer page on a platform."""
    return bool(host) and not on_shared_host(host) and registrable(host) in _KNOWN


def _load_known(texts):
    out = set()
    for text in texts:
        try:
            out.update(str(x).strip().lower().lstrip(".") for x in json.loads(text)["list"])
        except (ValueError, KeyError, TypeError):
            continue                                # not available: the check simply works without it
    if out:
        _KNOWN.clear()
        _KNOWN.update(out)


def drop_net(ip):
    """The Spamhaus DROP network the address belongs to, or '' (also when the list is not available)."""
    import ipaddress
    try:
        addr = ipaddress.ip_address(ip)
        for line in (_cached_text("spamhaus_drop.txt", DROP_URL) or "").splitlines():
            x = re.search(r'"cidr"\s*:\s*"([\d./]+)"', line)
            if x and addr in ipaddress.ip_network(x.group(1), strict=False):
                return x.group(1)
    except Exception:
        return ""
    return ""


def feed_sets():
    """{feed name: set(domains)} — reloaded every 24 hours (a window left open gets the daily update too),
    and after 5 minutes when a list could not be loaded."""
    with _FEED_LOCK:
        age_h = (time.monotonic() - _FEED_LOADED[0]) / 3600
        empty = not _FEED_SETS or not all(_FEED_SETS.values())
        if _FEED_SETS and age_h < 24 and not (empty and age_h > 5 / 60):
            return _FEED_SETS
        try:
            (cache_dir() / "feed_OpenPhish.txt").unlink(missing_ok=True)   # removed list: drop the old copy
        except OSError:
            pass
        from concurrent.futures import ThreadPoolExecutor
        jobs = [(f"feed_{n}.txt", u) for n, u in FEEDS.items()] + [(f"known_{n}.json", u) for n, u in KNOWN_LISTS.items()]
        with ThreadPoolExecutor(max_workers=len(jobs)) as ex:
            texts = dict(zip([n for n, _ in jobs], ex.map(lambda x: _cached_text(*x), jobs)))
        _load_known(texts[f"known_{n}.json"] for n in KNOWN_LISTS)
        platforms = _psl().get("private", set()) | set(SHARED_HOSTS)
        for name in FEEDS:
            text = texts[f"feed_{name}.txt"]
            old = _file_age_days(f"feed_{name}.txt")
            _FEED_STATUS[name] = ("yüklənmədi" if not text else
                                  f"köhnədir ({old:.0f} gün əvvəl yüklənib)" if old is not None and old > 3 else "")
            s, lines = set(), text.splitlines()
            if FEEDS[name].endswith(".json"):
                try:
                    doc = json.loads(text) if text else {}
                    lines = [str(x) for x in (doc if isinstance(doc, list) else doc.get("deny", []))]
                except (ValueError, AttributeError):
                    lines, _FEED_STATUS[name] = [], "yüklənmədi"
            for line in lines:
                line = line.strip().lower().rstrip(".")
                if line.startswith(("0.0.0.0 ", "127.0.0.1 ")):      # hosts file format
                    line = line.split()[1]
                if not line.isascii():                     # metamąsk.io is checked as xn--metamsk-…
                    try:
                        line = line.encode("idna").decode("ascii")
                    except UnicodeError:
                        continue
                if not line or line.startswith("#"):
                    continue
                host, _, page = re.sub(r"^[a-z]+://", "", line).partition("/")
                host = host.split("@")[-1].split(":")[0]
                host = host[4:] if host.startswith("www.") else host
                if host:                                   # one bad page is not the whole site
                    s.add(f"{host}/{page}" if page else host)
            s -= platforms                                 # mooo.com itself: a platform, not a phishing site
            _FEED_SETS[name] = s
        _FEED_LOADED[0] = time.monotonic()
        return _FEED_SETS


def favicon_bytes(domain, html_text=None):
    """Favicon of a site: <link rel=icon> or /favicon.ico. Returns bytes or None."""
    import hashlib  # noqa: F401  (used by callers)
    urls = []
    if html_text:
        for tag in re.findall(r"<link\b[^<>]{0,3000}>", html_text, re.I):
            if re.search(r"rel=[\"'][^\"']*icon", tag, re.I):
                m = re.search(r"href=[\"']([^\"']+)[\"']", tag, re.I)
                if m and not m.group(1).startswith("data:"):
                    urls.append(urllib.parse.urljoin(f"https://{domain}/", m.group(1)))
    urls.append(f"https://{domain}/favicon.ico")
    for u in urls[:3]:
        try:
            req = urllib.request.Request(u, headers={"User-Agent": UA})
            with netsafe.open_url(req, timeout=15) as r:      # http(s) to a public address only, also on redirects
                b = netsafe.read_limited(r, 500_000, time.monotonic() + 30)
                if r.status == 200 and len(b) > 64 and not b.lstrip()[:15].lower().startswith((b"<!doctype", b"<html")):
                    return b
        except Exception:
            continue
    return None


def official_favicons():
    """{sha256: brand} of official bank / scheme favicons; refreshed weekly."""
    import hashlib
    p = cache_dir() / "official_favicons.json"
    if p.exists() and (dt.datetime.now().timestamp() - p.stat().st_mtime) < 7 * 86400:
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            pass
    out = {}
    from concurrent.futures import ThreadPoolExecutor

    def one(item):
        brand, dom = item
        try:
            _, _, h = http_get(f"https://{dom}/", timeout=15, max_bytes=400_000)
        except Exception:
            h = None
        b = favicon_bytes(dom, h)
        return (hashlib.sha256(b).hexdigest(), brand) if b else None
    items = [(b, d) for b, ds in OFFICIAL_SITES.items() for d in ds]
    with ThreadPoolExecutor(max_workers=8) as ex:
        for r in ex.map(one, items):
            if r:
                out[r[0]] = r[1]
    if out:
        p.write_text(json.dumps(out, ensure_ascii=False), encoding="utf-8")
    return out


# ---------------------------------------------------------------- config

APP_DIR = Path(__file__).resolve().parent


def load_config():
    """config.json next to the script: {"render": true, "feedback_csv": ""}"""
    cfg = {"render": True, "feedback_csv": ""}
    try:
        cfg.update(json.loads((APP_DIR / "config.json").read_text(encoding="utf-8-sig")))
    except Exception:
        pass
    return cfg


# ---------------------------------------------------------------- Edge (headless) rendering

EDGE_PATHS = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
]


def edge_path():
    import os
    extra = os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\Edge\Application\msedge.exe")
    return next((p for p in EDGE_PATHS + [extra] if Path(p).exists()), None)


EDGE_FLAGS = ["--headless=new", "--disable-gpu", "--no-first-run", "--disable-extensions", "--disable-sync",
              "--mute-audio", "--hide-scrollbars", "--disable-notifications", "--window-size=1280,860",
              "--virtual-time-budget=3000",
              # faster, quieter start with a fresh profile
              "--disable-background-networking", "--disable-component-update", "--no-default-browser-check",
              "--disable-breakpad", "--disable-crash-reporter", "--disable-domain-reliability",
              "--no-service-autorun", "--disable-default-apps", "--metrics-recording-only",
              "--disable-features=msEdgeStartupBoost,Translate,OptimizationHints,MediaRouter"]




_JOB = {"h": None, "tried": False}


def _kill_on_exit_job():
    """Windows job object: every Edge we start is put in it, and Windows stops them all when this program ends
    in any way (closed in the middle of a check, killed, crashed). Without it a hung Edge can run for days."""
    if os.name != "nt":
        return None
    if _JOB["tried"]:
        return _JOB["h"]
    _JOB["tried"] = True
    try:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateJobObjectW.restype = wintypes.HANDLE

        class BASIC(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                        ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                        ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
                        ("SchedulingClass", wintypes.DWORD)]

        class IO(ctypes.Structure):
            _fields_ = [(n, ctypes.c_uint64) for n in ("r", "w", "o", "rb", "wb", "ob")]

        class EXT(ctypes.Structure):
            _fields_ = [("Basic", BASIC), ("Io", IO), ("ProcessMemoryLimit", ctypes.c_size_t),
                        ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t),
                        ("PeakJobMemoryUsed", ctypes.c_size_t)]
        h = k32.CreateJobObjectW(None, None)
        if not h:
            return None
        info = EXT()
        info.Basic.LimitFlags = 0x2000                       # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not k32.SetInformationJobObject(h, 9, ctypes.byref(info), ctypes.sizeof(info)):
            return None
        _JOB["h"] = h
    except Exception:
        _JOB["h"] = None
    return _JOB["h"]


def popen_edge(args, **kw):
    """subprocess.Popen for Edge: started paused, put in the job, then let go (so its child processes are in it too)."""
    import subprocess
    job = _kill_on_exit_job()
    if job is None:
        return subprocess.Popen(args, **kw)
    kw["creationflags"] = kw.get("creationflags", 0) | 0x4      # CREATE_SUSPENDED
    proc = subprocess.Popen(args, **kw)
    try:
        import ctypes
        ctypes.windll.kernel32.AssignProcessToJobObject(ctypes.c_void_p(job), ctypes.c_void_p(int(proc._handle)))
    finally:
        import ctypes
        ctypes.windll.ntdll.NtResumeProcess(ctypes.c_void_p(int(proc._handle)))
    return proc


def remove_dirs_later(dirs):
    """Edge keeps its profile files locked for a moment after it is stopped: retry in the background
    (each left-over profile is 20-30 MB in %TEMP%)."""
    import os
    import shutil

    def job():
        for _ in range(20):
            left = [d for d in dirs if os.path.exists(d)]
            for d in left:
                shutil.rmtree(d, ignore_errors=True)
            if not any(os.path.exists(d) for d in left):
                return
            time.sleep(1.5)
    threading.Thread(target=job, daemon=True).start()


def sweep_temp(max_age_h=2):
    """Left-overs of earlier runs (the program closed in the middle of a check): Edge profiles and PDF folders."""
    import tempfile
    tmp = Path(tempfile.gettempdir())
    old = []
    for d in list(tmp.glob("mc_edge_*")) + list(tmp.glob("mc_pdf_*")):
        try:
            if d.is_dir() and time.time() - d.stat().st_mtime > max_age_h * 3600:
                old.append(str(d))
        except OSError:
            pass
    if old:
        remove_dirs_later(old)
    return len(old)


def _kill_tree(proc):
    """Stops Edge and all its child processes."""
    import os
    import subprocess
    if proc.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True,
                       creationflags=0x08000000)
    else:
        proc.kill()


def edge_run(url, mode, out_png=None, timeout=20, cancel=None, hedge_after=7.0):
    """mode='dom' -> rendered HTML (after JavaScript), mode='shot' -> saves PNG,
    mode='both' -> (HTML, PNG path) from one Edge process. Isolated temp profile.
    Edge sometimes hangs at start: if there is no answer after hedge_after seconds a second Edge is started
    and the first one to finish wins. cancel (threading.Event) stops all Edge processes at once."""
    import os
    import shutil
    import subprocess
    import tempfile
    import time as _time
    edge = edge_path()
    if not edge:
        raise RuntimeError("Microsoft Edge tapılmadı")
    attempts = []                                     # (proc, tmpdir, stdout_path, png_path, stdout_file)

    def launch():
        tmp = tempfile.mkdtemp(prefix="mc_edge_")
        out_path = os.path.join(tmp, "dom.html")
        png = os.path.join(tmp, "shot.png")
        args = [edge] + EDGE_FLAGS + [f"--user-data-dir={os.path.join(tmp, 'profile')}"]
        if mode in ("dom", "both"):
            args.append("--dump-dom")
        if mode in ("shot", "both"):
            args.append(f"--screenshot={png}")
        f = open(out_path, "w", encoding="utf-8", errors="replace")
        proc = popen_edge(args + [url], stdout=f, stderr=subprocess.DEVNULL,
                          creationflags=0x08000000 if os.name == "nt" else 0)
        attempts.append((proc, tmp, out_path, png, f))

    def cleanup():
        for proc, tmp, _, _, f in attempts:
            _kill_tree(proc)
            try:
                f.close()
            except Exception:
                pass
        remove_dirs_later([tmp for _, tmp, _, _, _ in attempts])

    t0 = _time.time()
    launch()
    try:
        while True:
            if cancel is not None and cancel.is_set():
                raise RuntimeError("axtarış ləğv olundu")
            for proc, tmp, out_path, png, f in attempts:
                if proc.poll() is not None:
                    f.close()
                    dom = Path(out_path).read_text(encoding="utf-8", errors="replace")
                    shot = None
                    if mode in ("shot", "both") and Path(png).exists():
                        dest = Path(out_png) if out_png else Path(tempfile.gettempdir()) / f"mc_{int(t0)}.png"
                        shutil.copyfile(png, dest)
                        shot = dest
                    if mode == "both":
                        return dom, shot
                    return dom if mode == "dom" else shot
            elapsed = _time.time() - t0
            if len(attempts) == 1 and elapsed > hedge_after:
                launch()                              # backup attempt
            if elapsed > timeout:
                raise TimeoutError(f"Edge {timeout} saniyədə cavab vermədi")
            _time.sleep(0.1)
    finally:
        cleanup()


# ---------------------------------------------------------------- helpers

def http_get(url, timeout=TIMEOUT, accept=None, max_bytes=3_000_000, extra=None):
    """Returns (status, final_url, text). Raises on network error."""
    headers = {"User-Agent": UA, "Accept-Language": "en-US,en;q=0.8"}
    if accept:
        headers["Accept"] = accept
    headers.update(extra or {})
    req = urllib.request.Request(url, headers=headers)
    deadline = time.monotonic() + max(timeout, 20) * 2          # whole download, not only each read
    try:
        with netsafe.open_url(req, timeout=timeout) as r:
            raw = netsafe.read_limited(r, max_bytes, deadline)
            return r.status, r.geturl(), _decode(raw, r.headers)
    except urllib.error.HTTPError as e:
        body = _decode(e.read(200_000), e.headers) if e.fp else ""
        return e.code, url, body


def _decode(raw, headers):
    """Body bytes to text: undoes gzip / deflate, unknown charsets fall back to UTF-8."""
    enc = ((headers.get("Content-Encoding") if headers else "") or "").lower()
    if raw[:2] == b"\x1f\x8b" or "gzip" in enc or "deflate" in enc:
        import zlib
        try:
            raw = zlib.decompressobj(zlib.MAX_WBITS | 32).decompress(raw, 20_000_000)
        except zlib.error:
            pass
    charset = (headers.get_content_charset() if headers else None) or "utf-8"
    try:
        return raw.decode(charset, errors="replace")
    except LookupError:
        return raw.decode("utf-8", errors="replace")


def get_json(url, timeout=TIMEOUT, accept="application/json", extra=None):
    status, _, text = http_get(url, timeout=timeout, accept=accept, extra=extra)
    if status in (429, 503):                       # "too many requests": wait a little, try once more
        time.sleep(2.5)
        status, _, text = http_get(url, timeout=timeout, accept=accept, extra=extra)
    if status != 200:
        raise RuntimeError(f"HTTP {status}")
    return json.loads(text)


def rdap_tld_supported(domain):
    """True / False from IANA's RDAP bootstrap list (cached for a week); None when the list is unavailable."""
    tld = domain.rsplit(".", 1)[-1].lower()
    try:
        j = _cached_json("iana_rdap_dns.json", "https://data.iana.org/rdap/dns.json", timeout=15, max_age_h=24 * 7)
        tlds = {t.lower() for svc in j.get("services", []) for t in (svc[0] if svc else [])}
        return tld in tlds if tlds else None
    except Exception:
        return None


def rdap_lookup(domain):
    """The registration record from rdap.org; when it is busy (many checks in a row), from the zone's own registry."""
    kind = "application/rdap+json, application/json"
    try:
        return get_json(f"https://rdap.org/domain/{domain}", accept=kind)
    except Exception as first:
        if "404" in str(first) or not rdap_tld_supported(domain):
            raise
        tld = domain.rsplit(".", 1)[-1].lower()
        j = _cached_json("iana_rdap_dns.json", "https://data.iana.org/rdap/dns.json", timeout=15, max_age_h=24 * 7)
        base = next((u for svc in j.get("services", []) if len(svc) > 1 and tld in [t.lower() for t in svc[0]]
                     for u in svc[1] if u.startswith("https://")), None)
        if not base:
            raise
        return get_json(f"{base.rstrip('/')}/domain/{domain}", accept=kind)


CHALLENGE_RE = re.compile(r"cf-chl|challenge-platform|just a moment\.\.\.|attention required! \| cloudflare|"
                          r"ddos-guard|checking your browser|sgcaptcha|_incapsula_resource|px-captcha|"
                          r"verify you are human", re.I)


EDGE_ERROR_RE = re.compile(r'id="main-frame-error"|class="neterror"|chrome-error://|edge-error|'
                           r"ERR_(?:NAME_NOT_RESOLVED|CONNECTION_\w+|TIMED_OUT|ADDRESS_UNREACHABLE|CERT_\w+|"
                           r"SSL_\w+|INTERNET_DISCONNECTED|TUNNEL_CONNECTION_FAILED|PROXY_\w+)|"
                           r"Hmmm\W+can.t reach this page", re.I)


def is_challenge(body):
    return bool(CHALLENGE_RE.search((body or "")[:20000]))


def is_error_page(status, body):
    """HTTP 400+ or a bot-challenge page: not the merchant's own page."""
    return (status or 0) >= 400 or is_challenge(body)


def parse_date(s):
    if not s:
        return None
    s = s.strip().replace("Z", "+00:00")
    for fmt in (None, "%Y-%m-%dT%H:%M:%S", "%b %d %H:%M:%S %Y %Z", "%Y%m%d%H%M%S"):
        try:
            d = dt.datetime.fromisoformat(s) if fmt is None else dt.datetime.strptime(s, fmt)
            return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)
        except ValueError:
            continue
    return None


def now():
    return dt.datetime.now(dt.timezone.utc)


_PSL = {}


def _psl():
    """Public Suffix List shipped with the app (public_suffix_list.txt, including its private section:
    pages.dev, github.io, vercel.app …). {'rules', 'wild', 'exc', 'private'} sets; empty when the file is missing."""
    if _PSL:
        return _PSL
    rules, wild, exc, private = set(), set(), set(), set()
    in_private = False
    try:
        text = (Path(__file__).resolve().parent / "public_suffix_list.txt").read_text(encoding="utf-8")
    except OSError:
        text = ""
    for line in text.splitlines():
        line = line.strip()
        if "===BEGIN PRIVATE DOMAINS===" in line:
            in_private = True
        if not line or line.startswith("//"):
            continue
        rule = line.split()[0].lower()
        forms = {rule}
        try:
            forms.add(rule.lstrip("!*.").encode("idna").decode("ascii") if not rule.isascii() else rule.lstrip("!*."))
        except UnicodeError:
            pass
        for f in forms:
            f = f.lstrip("!").lstrip("*").lstrip(".")
            if rule.startswith("!"):
                exc.add(f)
            elif rule.startswith("*."):
                wild.add(f)
            else:
                rules.add(f)
                if in_private:
                    private.add(f)
    if rules:
        rules.update(SITE_BUILDERS)
        private.update(SITE_BUILDERS)
    _PSL.update(rules=rules, wild=wild, exc=exc, private=private)
    return _PSL


def public_suffix(host):
    """The public suffix of host by the PSL algorithm ('' when unknown)."""
    psl = _psl()
    labels = host.lower().strip(".").split(".")
    if not psl.get("rules"):
        two_level = {"co.uk", "com.az", "org.az", "gov.az", "net.az", "edu.az", "co.za", "com.tr", "com.au", "co.jp",
                     "com.br", "com.cy"}
        return ".".join(labels[-2:]) if len(labels) >= 3 and ".".join(labels[-2:]) in two_level else labels[-1]
    for i in range(len(labels)):                 # longest matching rule wins; exceptions first
        cand = ".".join(labels[i:])
        if cand in psl["exc"]:
            return ".".join(labels[i + 1:])
        if cand in psl["rules"]:
            return cand
        if i + 1 < len(labels) and ".".join(labels[i + 1:]) in psl["wild"]:
            return cand
    return labels[-1]                            # default rule "*"


def registrable(host):
    """eTLD+1 by the Public Suffix List: abb-bank.pages.dev, kapitalbank.net.az, shop.co.za."""
    h = (host or "").lower().strip(".")
    if not h or is_ip(h):
        return h
    suf = public_suffix(h)
    if h == suf:
        return h
    labels = h.split(".")
    return ".".join(labels[-(suf.count(".") + 2):])


def levenshtein(a, b):
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


# Card statement descriptors start with the payment company, not the merchant: "PAYPAL *SHOP", "PADDLE.NET* APP"
DESCRIPTOR_PREFIX = re.compile(
    r"^\s*(?:paypal|pp|sq|sp|tst|fs|in|dlo|dlocal|py|ezi|izi|sumup|zettle|clp|sms|ec|lsp|bt|pg|"
    r"google|goog|apple\.com/bill|apple\.com|itunes\.com/bill|amzn\s*mktp\s*\w*|amazon\s*\w*|"
    r"paddle\.net|paddle|2co\.com|2checkout|fastspring|fsprg|xsolla|digitalriver|dri|"
    r"stripe|steam\s*purchase|steamgames\.com|microsoft|msft|patreon|wl|wpy|nyx|ppro)\s*[*#]\s*", re.I)
PSP_HOSTS = {"paddle.net", "2co.com", "apple.com", "itunes.com", "g.co", "paypal.com", "steamgames.com",
             "fastspring.com", "xsolla.com", "sq.com", "squareup.com", "stripe.com", "google.com"}


def clean_descriptor(text):
    """'PADDLE.NET* LOLASPEAK 800-123-4567 CY' -> 'LOLASPEAK' (payment company prefix, phone and country removed)."""
    t = (text or "").strip()
    for _ in range(2):                                         # "PAYPAL *GOOGLE *APP" has two prefixes
        t = DESCRIPTOR_PREFIX.sub("", t)
    t = re.sub(r"\b(?:g\.co/helppay#?|apple\.com/bill|itunes\.com/bill)\S*", " ", t, flags=re.I)
    t = re.sub(r"(?<![\w.-])\+?\d[\d\s().-]{6,}\d(?![\w-]|\.\w)", " ", t)   # phone numbers (not shop-12345678.com)
    t = re.sub(r"\s+(?:[A-Z]{2}|[A-Z]{3})\s*$", "", t.strip())    # trailing country code: CY, GBR
    return re.sub(r"\s+", " ", t).strip(" *#-") or (text or "").strip()


# ---- 10: MCC vs site content (transaction laundering: a "shop" MCC in front of gambling / adult / crypto…)
MCC_CATS = {
    "games": ("Rəqəmsal oyunlar", r"\bgames?\b|gaming|play now|in-game|coins?\b|gems?\b|top[- ]?up|skins?\b"),
    "media": ("Rəqəmsal media (kitab, film, musiqi)", r"\bmovies?\b|\bfilms?\b|streaming|watch online|music|e-?books?|audiobooks?|podcast"),
    "software": ("Proqram / tətbiq / SaaS", r"\bsoftware\b|\bapp\b|\bsaas\b|download (?:the )?app|\bplugin\b|\bai\b|vpn\b|antivirus"),
    "education": ("Təhsil / kurslar", r"\bcourses?\b|\blessons?\b|online learning|\btutors?\b|academy|certificat|students?\b"),
    "fitness": ("Fitness / sağlamlıq proqramı", r"workout|fitness|\bdiet\b|weight loss|meal plan|yoga|calorie|muscle"),
    "dating": ("Tanışlıq / video-chat", r"\bdating\b|singles|meet (?:new )?(?:people|girls|women|men)|video ?chat|soulmate|flirt|hookup"),
    "adult": ("Adult məzmun", r"\badult\b|\bporn|\bxxx\b|nsfw|\bsex(?:y|ual)?\b|webcam (?:girls|models)|onlyfans|escort|18\+"),
    "gambling": ("Qumar / kazino / bahis", r"casino|\bslots?\b|jackpot|\bbet(?:ting|s)?\b|sportsbook|poker|roulette|bookmaker|free spins|lottery"),
    "crypto": ("Kripto / forex / investisiya", r"crypto|bitcoin|\bbtc\b|\busdt\b|blockchain|\bforex\b|trading platform|invest(?:ment)? plan|exchange rate|\bwallet\b|\btoken\b"),
    "pharma": ("Dərman / qida əlavəsi", r"pharmacy|prescription|\bpills?\b|viagra|cialis|\bcbd\b|\brx\b|tramadol|xanax|without prescription"),
    "vape": ("Tütün / vape", r"\bvape\b|e-?cig|tobacco|nicotine|e-?liquid"),
    "taxi": ("Taksi / nəqliyyat / çatdırılma", r"\btaxi\b|\bride\b|\brides\b|driver|courier|delivery|scooter"),
    "travel": ("Səyahət / hotel / aviabilet", r"\bflights?\b|airline|\bhotels?\b|booking|travel|tours?\b|vacation|airport"),
    "food": ("Restoran / yemək", r"restaurant|\bmenu\b|\bfood\b|pizza|burger|groceries|order food"),
    "retail": ("Mağaza (geyim, elektronika, ümumi)", r"add to cart|\bcart\b|\bshop\b|free shipping|\bsale\b|clothing|dress|shoes|electronics|smartphone"),
    "money": ("Pul köçürməsi / maliyyə", r"money transfer|send money|remittance|\bloan\b|credit card|\bbank\b|payday"),
    "telecom": ("Telekom / internet", r"mobile plan|\bsim\b|e-?sim|data plan|internet provider|top up your phone"),
    "charity": ("Xeyriyyə", r"\bdonat(?:e|ion)|charity|non-?profit|fundrais"),
}
MCC_MAP = {
    "5815": ["media"], "5816": ["games"], "5817": ["software", "media", "games"], "5818": ["media", "games", "software"],
    "5734": ["software"], "7372": ["software"], "8299": ["education"], "8220": ["education"], "8211": ["education"],
    "7997": ["fitness"], "7298": ["fitness"], "7273": ["dating"], "5967": ["adult", "dating"], "7841": ["media", "adult"],
    "7995": ["gambling"], "7800": ["gambling"], "7801": ["gambling"], "7802": ["gambling"], "6051": ["crypto", "money"],
    "6211": ["crypto", "money"], "6012": ["money"], "4829": ["money"], "5122": ["pharma"], "5912": ["pharma"],
    "5499": ["food", "pharma", "retail"], "5993": ["vape"], "4121": ["taxi"], "4111": ["taxi"], "4215": ["taxi"],
    "4722": ["travel"], "4511": ["travel"], "7011": ["travel"], "3000": ["travel"], "5812": ["food"],
    "5814": ["food"], "5411": ["food", "retail"], "5311": ["retail"], "5399": ["retail"], "5651": ["retail"],
    "5691": ["retail"], "5699": ["retail"], "5732": ["retail"], "5945": ["retail", "games"], "5999": ["retail"],
    "5964": ["retail"], "5969": ["retail"], "5968": ["software", "media", "fitness", "dating", "education", "retail"],
    "4814": ["telecom"], "4899": ["media", "telecom"], "8398": ["charity"], "5966": ["retail", "money"],
}
MCC_NAMES = {"5815": "digital media", "5816": "digital games", "5817": "digital apps", "5818": "digital goods (large)",
             "5734": "software store", "7372": "programming / IT", "8299": "schools, education", "7997": "clubs / fitness",
             "7273": "dating services", "5967": "inbound teleservices (adult)", "7995": "betting / casino",
             "6051": "quasi-cash / crypto", "6211": "securities brokers", "4829": "money transfer",
             "5122": "drugs", "5912": "pharmacy", "5993": "tobacco", "4121": "taxi / rideshare", "4722": "travel agency",
             "7011": "hotels", "5812": "restaurants", "5814": "fast food", "5411": "grocery", "5311": "department store",
             "5691": "clothing", "5699": "apparel", "5732": "electronics", "5999": "misc retail", "5964": "catalog merchant",
             "5968": "subscription / continuity", "4814": "telecom", "4899": "cable / streaming", "8398": "charity",
             "5966": "outbound telemarketing", "5499": "misc food / supplements"}
HIGH_RISK_CATS = {"adult", "gambling", "crypto", "pharma", "dating"}
_MCC_LIST = {}


def mcc_name(code):
    """The name of any MCC ('' when there is no such code): our short names first, then the full public list."""
    if not _MCC_LIST:
        try:
            _MCC_LIST.update(json.loads((Path(__file__).resolve().parent / "mcc_codes.json").read_text(encoding="utf-8")))
        except (OSError, ValueError):
            _MCC_LIST["_source"] = ""
    return MCC_NAMES.get(code) or _MCC_LIST.get(code, "") if code != "_source" else ""


def mcc_cats(code):
    """What a site with this MCC should sell. 3000-3999 are single airlines, car rentals and hotels."""
    return MCC_MAP.get(code) or (["travel"] if re.fullmatch(r"3\d{3}", code or "") and mcc_name(code) else None)


MCC_IN_TEXT = re.compile(r"\bmcc\s*[:=#-]?\s*(\d{4})\b|(?<![\d*])(\d{4})(?![\d*])\s*$", re.I)


URL_TOKEN = re.compile(r"(?:[a-z][a-z0-9+.-]*://\S+|(?<!\S)[^\s/@]+(?:@[^\s/]+)?\.[a-z0-9-]+(?::\d{1,5})?/\S*)", re.I)


MAX_INPUT = 4000                 # no real address or descriptor is longer; longer text only slows the search down


def parse_url(text):
    """A pasted URL: (host, port, path) by the URL rules (user@host, IP hosts, ports); None if there is none.
    'https://kapitalbank.az@evil-example.com/login' -> ('evil-example.com', None, '/login')."""
    m = URL_TOKEN.search((text or "").strip()[:MAX_INPUT])
    if not m:
        return None
    u = m.group(0).rstrip(".,;)")
    if "://" not in u:
        u = "http://" + u
    try:
        sp = urllib.parse.urlsplit(u)
        host, port = sp.hostname, sp.port
    except ValueError:
        return None
    if not host or "." not in host and ":" not in host:
        return None
    host = host.rstrip(".")
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    if not is_ip(host) and not valid_hostname(host):     # '--x.com': not a host name (and never an nslookup option)
        return None
    return host[4:] if host.startswith("www.") else host, port, sp.path or "/"


_LABEL = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$", re.I)


def valid_hostname(host):
    """RFC 1123 host name: labels of 1-63 letters, digits and '-', never starting or ending with '-'."""
    h = (host or "").rstrip(".")
    return 0 < len(h) <= 253 and all(_LABEL.match(lab) for lab in h.split("."))


def is_ip(host):
    try:
        import ipaddress
        ipaddress.ip_address((host or "").strip("[]"))
        return True
    except ValueError:
        return False


_DEFANG = [(re.compile(r"\bhxxp(s?)(?=\[?:)", re.I), r"http\1"), (re.compile(r"\[:\]"), ":"),
           (re.compile(r"\s*(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\})\s*", re.I), ".")]


def refang(text):
    """Links written safe in tickets and alerts: hxxps://evil[.]com, evil(dot)com -> https://evil.com."""
    for rx, rep in _DEFANG:
        text = rx.sub(rep, text)
    return text


def _real_zone(host):
    """False for 'invoice.docx' / 'file.pdf': the last part is no domain zone (when the list is shipped)."""
    psl = _psl()
    if "tlds" not in psl:                       # "za" is only listed as co.za, org.za …: every rule's last label
        psl["tlds"] = {r.rsplit(".", 1)[-1] for r in psl["rules"] | psl["wild"]}
    return not psl["tlds"] or host.rsplit(".", 1)[-1] in psl["tlds"]


def extract_domain(text):
    """'ENGLISH LOLASPEAK.COM' / 'https://x.com/a?b' -> 'lolaspeak.com'. Payment company prefixes are skipped.
    A pasted URL is read by the URL rules: the host after 'user@', IP hosts, and never a file name from the path."""
    text = refang((text or "")[:MAX_INPUT])
    pu = parse_url(text)
    if pu and (is_ip(pu[0]) or "://" in text or "@" in text.split("/")[0] or pu[1]):
        return pu[0]
    t = text.strip().lower()
    if not re.match(r"^[a-z]+://", t):
        t = clean_descriptor(text).lower()
    t = re.sub(r"^[a-z]+://", "", t)
    t = re.sub(r"[\u00ad\u200b-\u200f\u2060\ufeff]", "", t)          # invisible characters inside a pasted name
    t = t.replace("\u3002", ".").replace("\uff0e", ".").replace("\uff61", ".")    # other scripts' "dots"
    # letters of any script: a look-alike Cyrillic "а" in "аbb-bank.az" must not be dropped (that would check bb-bank.az)
    m = re.findall(r"(?<![\w-])((?:[^\W_](?:[\w-]{0,61}[^\W_])?\.)+(?:xn--[a-z0-9-]{2,59}|[^\W\d_]{2,24}))(?![\w-])", t)
    hosts = []
    for h in m:
        h = h.strip(".")
        if not h.isascii():
            try:
                h = h.encode("idna").decode("ascii")      # пример.рф -> xn--e1afmkfd.xn--p1ai (checked as punycode)
            except UnicodeError:
                continue
        hosts.append(h)
    if not hosts:
        return None
    hosts = [h[4:] if h.startswith("www.") else h for h in hosts]
    hosts = [h for h in hosts if "." in h and _real_zone(h)]   # "Inf*www.conferencefora" (cut), "invoice.docx": no zone
    if not hosts:
        return None
    hosts = [h for h in hosts if h not in PSP_HOSTS] or ([] if DESCRIPTOR_PREFIX.match(text) else hosts)
    return hosts[0] if hosts else None


# ---------------------------------------------------------------- checks

INCOMPLETE_VERDICT = "❔ YOXLANMADI (əsas yoxlamalar alınmadı)"


def _fold(text):
    """Lower case, Azerbaijani / accented letters as plain Latin: PAŞABank -> pasabank."""
    t = (text or "").replace("ə", "e").replace("Ə", "e").replace("ı", "i").replace("İ", "i").lower()
    t = "".join(ch for ch in unicodedata.normalize("NFKD", t) if not unicodedata.combining(ch))
    return t.replace("sh", "s").replace("ch", "c")       # İrşad = Irshad


# strong signs read from the page itself (not from a blacklist): real wallets and small shops can show them too
PAGE_SIGN = re.compile(r"^Fırıldaq ssenarisi|seed phrase|kart nömrəsi (ilə yanaşı|\+) OTP|birbaşa Telegram-a|Discord webhook")


def same_site_title(old, new):
    """True when two page titles belong to the same business (or when it cannot be told)."""
    stop = {"the", "and", "for", "com", "www", "home", "page", "official", "esas", "sehife", "ana", "ve"}
    a = set(re.findall(r"[a-z]{3,}", _fold(old))) - stop
    b = set(re.findall(r"[a-z]{3,}", _fold(new))) - stop
    if not a or not b or a & b:
        return True
    ja, jb = re.sub(r"[^a-z]", "", _fold(old)), re.sub(r"[^a-z]", "", _fold(new))
    # "PAŞABank" and "PAŞA Bank"
    return any(len(w) >= 5 and w in jb for w in a) or any(len(w) >= 5 and w in ja for w in b)


CLOSED_TITLE = re.compile(r"^\W*(?:this |your )?(?:service|account|web ?site|site|domain|hosting)(?: is| has been| was)?(?: \w+)? "
                          r"suspended\b", re.I)


def incomplete(c):
    """True when the main checks did not run: the page did not open, the phishing lists did not load, or the
    domain age is unknown. Such a check must never end as REAL."""
    d = c.data
    if d.get("short_unresolved"):
        return True                                  # only the shortening service was seen, not the site
    if d.get("age_na"):
        return True                                  # a free page on a platform: nothing says who is behind it
    if CLOSED_TITLE.search(d.get("title") or ""):
        return True                                  # the hosting company closed it: there is no site to judge
    page_ok = bool((d.get("html") or "").strip() or d.get("dom") or d.get("cf_dom"))
    if not page_ok and (d.get("rule_trusted") or (d.get("dns_blocked") and known_good(c.domain))):
        page_ok = True          # trusted by the team / a world-famous site the bank's filter blocks: the page is not needed
    feeds_ok = d.get("feed_hits") is not None
    age_ok = d.get("age_days") is not None or bool(d.get("first_cert")) or \
        bool(d.get("wayback_first"))                 # the archive shows since when the site exists (.az, .eu: no RDAP)
    return not (page_ok and feeds_ok and age_ok)


def rep_answered(d):
    """Reputation sources that really answered for this check (for the -20 bonus and the scheme letter)."""
    return list(dict.fromkeys(d.get("rep_sources") or []))


class Check:
    cancel = None   # threading.Event set by analyze(); stops Edge when the search is cancelled

    def __init__(self, raw):
        self.raw = (raw or "")[:MAX_INPUT]
        raw = refang(self.raw)                  # hxxps://evil[.]com/login: the page path is kept too
        pu = parse_url(raw or "")
        self.port = pu[1] if pu else None
        # https://paypal.com@evil.com/ : the reader sees paypal.com, the browser opens evil.com
        um = re.search(r"https?://([a-z0-9.-]+\.[a-z]{2,24})(?::[^@/\s]*)?@", raw or "", re.I)
        self.shown_host = um.group(1).lower() if um and pu and registrable(um.group(1)) != registrable(pu[0]) else None
        self.path = pu[2] if pu and pu[2] not in ("", "/") else None      # exact page of a pasted URL
        mm = MCC_IN_TEXT.search(URL_TOKEN.sub(" ", raw or ""))             # never a number from the URL path
        self.mcc = (mm.group(1) or (mm.group(2) if mm.group(2) in MCC_MAP else None)) if mm else None
        if self.mcc:
            raw = MCC_IN_TEXT.sub(" ", raw, count=1).strip() if not pu else re.sub(
                r"\bmcc\s*[:=#-]?\s*\d{4}\b|(?<=\s)\d{4}\s*$", " ", raw, flags=re.I).strip()
        self.domain = extract_domain(raw)
        self.findings = []          # (points, text)
        self.rows = {}              # table rows: name -> (result, points)
        self.deep = {}              # deep rows
        self.failed = []            # could not check
        self.notes = []
        self.data = {}
        self.dispute_signals = []
        self._js_lock = threading.Lock()

    def add(self, points, text):
        self.findings.append((points, text))

    def tidy_text(self):
        """After scoring: every shown text starts with a capital letter (reasons, table, details, PDF, history)."""
        cap = cap_first
        self.findings = [(p, cap(t_)) for p, t_ in self.findings]
        self.rows = {k: ((cap(v[0]),) + tuple(v[1:]) if isinstance(v, tuple) and v else v) for k, v in self.rows.items()}
        self.failed = [cap(x) for x in self.failed]
        self.dispute_signals = [cap(x) for x in self.dispute_signals]
        self.deep = {k: ((cap(v[0]),) + tuple(v[1:]) if isinstance(v, tuple) and v and isinstance(v[0], str) else v)
                     for k, v in self.deep.items()}
        sub = self.data.get("subscription")
        if isinstance(sub, dict) and isinstance(sub.get("signals"), list):
            sub["signals"] = [cap(x) for x in sub["signals"]]
        pay = self.data.get("payment")
        if isinstance(pay, dict) and isinstance(pay.get("steps"), list):
            pay["steps"] = [cap(x) for x in pay["steps"]]

    def shared(self):
        """Somebody's page on a platform where anyone can open one: the platform's age and good name do not count."""
        return on_shared_host(self.domain) or bool(self.domain in PATH_HOSTS and getattr(self, "path", None))

    # --- 1. punycode
    def normalize(self):
        d = self.domain
        if getattr(self, "shown_host", None):
            self.add(30, f"Linkdə @ hiyləsi: `{self.shown_host}` kimi görünür, amma əslində `{d}` açılır")
        if any(lbl.startswith("xn--") for lbl in d.split(".")):
            try:
                uni = d.encode("ascii").decode("idna")
                self.data["unicode"] = uni
                self.add(20, f"Punycode domen: `{d}` brauzerdə `{uni}` kimi görünür (homoglyph təqlidi ola bilər)")
            except Exception:
                self.data["unicode"] = None

    # --- 2. RDAP
    def rdap(self):
        d = registrable(self.domain)
        if self.shared():
            # a tenant of a hosting platform has no registration of its own; the platform's age says nothing
            self.data["age_na"] = True
            self.failed.append("Səhifə hamının pulsuz səhifə aça bildiyi platformadadır: sahibi və yaşı məlum deyil, əl ilə yoxlayın")
            self.rows["Domen yaşı"] = ("paylaşılan hostinq platformasıdır: saytın öz domen qeydiyyatı yoxdur", 0)
            return
        try:
            r = rdap_lookup(d)
        except Exception as e:
            if "404" in str(e) and rdap_tld_supported(d) is False:
                # rdap.org answers 404 for zones without RDAP (.az and others): unknown, not "unregistered"
                self.failed.append(f"RDAP/WHOIS: .{d.rsplit('.', 1)[-1]} zonasında RDAP yoxdur — domen yaşını əl ilə "
                                   f"WHOIS-də yoxlayın")
                self.rows["Domen yaşı"] = ("yoxlanıla bilmədi (bu zonada RDAP yoxdur)", 0)
                return
            if "404" in str(e):
                self.rows["Domen yaşı"] = ("domen qeydiyyatda deyil (mövcud deyil və ya silinib)", 0)
                self.data["unregistered"] = True
                self.notes.append("Domen qeydiyyat bazasında yoxdur: ya silinib, ya da heç alınmayıb.")
                return
            self.failed.append(f"RDAP/WHOIS ({e}). Bəzi ccTLD-lərdə (.az və s.) RDAP yoxdur — əl ilə WHOIS yoxlayın.")
            self.rows["Domen yaşı"] = ("yoxlanıla bilmədi", 0)
            return
        ev = {e.get("eventAction"): e.get("eventDate") for e in r.get("events", [])}
        created = parse_date(ev.get("registration"))
        expires = parse_date(ev.get("expiration"))
        registrar = "?"
        for ent in r.get("entities", []):
            if "registrar" in ent.get("roles", []):
                for item in (ent.get("vcardArray") or [None, []])[1]:
                    if item and item[0] == "fn":
                        registrar = item[3]
        self.data.update(created=created, expires=expires, registrar=registrar,
                         status=", ".join(r.get("status", [])))
        pts = 0
        if created:
            age = (now() - created).days
            self.data["age_days"] = age
            if age < 30:
                pts = 25
                self.add(25, f"Domen çox gəncdir: {age} gün (yaradılıb {created:%Y-%m-%d})")
            elif age < 180:
                pts = 10
                self.add(10, f"Domen gəncdir: {age} gün (yaradılıb {created:%Y-%m-%d})")
            self.rows["Domen yaşı"] = (f"{age} gün (yaradılıb: {created:%Y-%m-%d}, bitir: "
                                       f"{expires:%Y-%m-%d})" if expires else f"{age} gün", pts)
        else:
            self.rows["Domen yaşı"] = ("qeydiyyat tarixi tapılmadı", 0)
        reg_pts = 0
        if created and expires and (expires - created).days <= 400:
            reg_pts = 5
            self.add(5, "Domen cəmi 1 il müddətinə qeydiyyata alınıb")
        self.rows["Registrar / WHOIS"] = (f"{registrar}; status: {self.data['status'] or '—'}", reg_pts)

    # --- 3. DNS (system resolver + nslookup; works on corporate networks)
    def _nslookup(self, rtype):
        import subprocess
        if not valid_hostname(self.domain):              # never hand nslookup something that reads as an option
            return None
        try:
            p = subprocess.run(["nslookup", f"-type={rtype}", self.domain], capture_output=True,
                               text=True, timeout=20, errors="replace")
        except Exception:
            return None
        txt = p.stdout
        if rtype == "NS":
            return sorted({m.lower().rstrip(".") for m in re.findall(r"nameserver\s*=\s*(\S+)", txt)})
        if rtype == "MX":
            return sorted({m.lower().rstrip(".") for m in re.findall(r"mail exchanger\s*=\s*(\S+)", txt)})
        if rtype == "A":                                 # the answer part only (after "Name:"), not the DNS server
            ans = txt.split("Name:", 1)[1] if "Name:" in txt else ""
            return sorted(set(re.findall(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])", ans)))
        return []

    def dns(self):
        out = {}
        try:
            infos = socket.getaddrinfo(self.domain, 443, socket.AF_INET, socket.SOCK_STREAM)
            out["A"] = sorted({i[4][0] for i in infos})
            a_ok = True
        except socket.gaierror as e:
            # only "no such name" / "no data" mean the host does not exist; a temporary error is a failed check
            nohost = {getattr(socket, n) for n in ("EAI_NONAME", "EAI_NODATA") if hasattr(socket, n)} | {11001, 11004}
            if e.errno in nohost:
                out["A"], a_ok = [], True
                if "0.0.0.0" in (self._nslookup("A") or []):     # Windows hides a 0.0.0.0 answer (bank DNS filter)
                    out["A"] = ["0.0.0.0"]
            else:
                out["A"], a_ok = [], False
                self.failed.append(f"DNS A (müvəqqəti xəta: {e})")
        except Exception as e:
            out["A"], a_ok = [], False
            self.failed.append(f"DNS A ({e})")
        for t in ("NS", "MX"):
            r = self._nslookup(t)
            if r is None:
                self.failed.append(f"DNS {t} (nslookup işləmədi)")
                r = []
            out[t] = r
        self.data["dns"] = out
        a = out.get("A", [])
        ns = out.get("NS", []) or []
        host = "Cloudflare (real host gizlidir)" if any("cloudflare" in n for n in ns) else ", ".join(ns[:2]) or "—"
        mx = ", ".join(out.get("MX", [])[:3]) or "MX yoxdur"
        if a and set(a) <= {"0.0.0.0"}:
            # the bank's DNS filter (streaming, games…): not a sign of fraud, but the page cannot be opened from here
            self.data["dns_blocked"] = True
            self.notes.append("Bankın DNS-i bu saytı kateqoriyaya görə bloklayıb (0.0.0.0): sayt bank şəbəkəsindən "
                              "açılmır. Bu, zərərli olması demək deyil.")
            self.rows["DNS / Hosting"] = ("bankın DNS filtri bloklayıb (0.0.0.0); real IP görünmür", 0)
            return
        if a_ok and not a:
            self.notes.append("Domen IP-yə resolve olmur (sayt bağlı və ya silinib ola bilər).")
        if set(a) & SINKHOLE_IPS:
            self.data["sinkhole"] = True
            self.add(30, "Bankın DNS qoruması (Palo Alto) bu domeni zərərli kimi bloklayıb: domen sinkhole ünvanına "
                         "yönləndirilir, sayt bank şəbəkəsindən açılmır")
            self.data["dns"]["NS"], self.data["dns"]["MX"] = [], []     # these belong to the sinkhole, not the site
            self.rows["DNS / Hosting"] = (f"⛔ bankın DNS qoruması bloklayıb (sinkhole {', '.join(a[:2])}); "
                                          f"real NS / MX bank şəbəkəsindən görünmür", 30)
            return
        self.rows["DNS / Hosting"] = (f"A: {', '.join(a[:3]) or 'yoxdur'}; NS: {host}; MX: {mx}", 0)

    # --- 4a. live TLS certificate
    def _blocked(self):
        """True when the bank's DNS sends this domain to the sinkhole (then the site cannot be opened from here)."""
        if "_blocked" not in self.data:
            try:
                ips = {i[4][0] for i in socket.getaddrinfo(self.domain, 443, socket.AF_INET, socket.SOCK_STREAM)}
            except Exception:
                ips = set()
            self.data["_blocked"] = bool(ips & SINKHOLE_IPS)
        return self.data["_blocked"]

    def _private(self):
        """True when the domain resolves to a private / internal address (never contacted from the bank's PC)."""
        if "_private" not in self.data:
            self.data["_private"] = not netsafe.is_public_host(self.domain)
        return self.data["_private"]

    def tls(self):
        if self._blocked():
            self.data["tls"] = {"error": "bankın DNS qoruması bloklayıb"}
            return
        if self._private():
            self.data["tls"] = {"error": "domen daxili / şəxsi IP ünvanına yönəlir — qoşulmadı"}
            self.failed.append("Domen daxili / şəxsi IP ünvanına yönəlir — sayta qoşulmadı")
            return
        try:
            ctx = netsafe.ssl_context()
            with socket.create_connection((self.domain, 443), timeout=15) as s:
                with ctx.wrap_socket(s, server_hostname=self.domain) as ss:
                    cert = ss.getpeercert()
            issuer = dict(x[0] for x in cert.get("issuer", ()))
            org = issuer.get("organizationName", issuer.get("commonName", "?"))
            if any(p in org.lower() for p in PROXY_ISSUERS):
                self.data["tls"] = {"error": f"korporativ SSL inspection ({org}) — saytın real sertifikatı "
                                             f"görünmür, crt.sh tarixçəsinə baxın"}
                return
            nb = parse_date(cert.get("notBefore"))
            self.data["tls"] = {"issuer": org,
                                "not_before": nb, "not_after": parse_date(cert.get("notAfter"))}
        except ssl.SSLCertVerificationError as e:
            self.data["tls"] = {"error": f"etibarsız sertifikat: {e.verify_message}"}
            self.add(10, f"SSL sertifikatı etibarsızdır ({e.verify_message})")
        except Exception as e:
            self.data["tls"] = {"error": str(e)}

    # --- 4b. crt.sh history
    def _wait(self, *names, timeout=90):
        """Inside analyze(): wait until these steps have finished (outside it there is nothing to wait for)."""
        done = getattr(self, "_done", None) or {}
        for n in names:
            ev = done.get(n)
            if ev is not None:
                ev.wait(timeout)

    def crtsh(self):
        d = registrable(self.domain)
        certs, err = None, None
        try:
            certs = _cached_json(f"crtsh_{re.sub(r'[^a-z0-9.-]', '_', d)}.json",
                                 f"https://crt.sh/?q={d}&output=json", timeout=10)
        except Exception as e:
            err = "cavab 10 saniyədə gəlmədi" if "timed out" in str(e).lower() else e
        self._wait("tls")                            # started before tls: the live certificate is needed below
        live = self.data.get("tls", {})
        live_txt = (f"hazırkı: {live.get('issuer')} ({live['not_before']:%Y-%m-%d} tarixindən)"
                    if live.get("not_before") else f"hazırkı: {live.get('error', '?')}")
        if certs is None:
            self.failed.append(f"crt.sh SSL tarixçəsi ({err})")
            self.rows["SSL tarixçəsi"] = (live_txt + "; crt.sh cavab vermədi", 0)
            return
        firsts = sorted(parse_date(c.get("not_before")) for c in certs if c.get("not_before"))
        names = sorted({n.strip().lower() for c in certs for n in c.get("name_value", "").split("\n") if n.strip()})
        self.data["crt_names"] = names
        subs = sorted({n[:-len(d)].rstrip(".") for n in names if n.endswith(d) and n != d} - {"", "*", "www"})
        pts = 0
        first = firsts[0] if firsts else None
        if first and (now() - first).days < 30:
            pts += 10
            self.add(10, f"İlk SSL sertifikatı cəmi {(now() - first).days} gün əvvəl verilib")
        bad_subs = [s for s in subs if any(w in re.split(r"[.\-]", s) for w in SUSPICIOUS_SUBS)]
        if bad_subs:
            pts += 10
            self.add(10, f"Şübhəli subdomainlər: {', '.join(bad_subs[:8])}")
        self.data["subdomains"] = subs
        self.data["first_cert"] = first
        self.data["bad_subs"] = bad_subs
        ssl_txt = f"{live_txt}; ilk sertifikat: {first:%Y-%m-%d}" if first else live_txt
        ssl_txt += f"; {len(certs)} sertifikat; subdomainlər: {', '.join(subs[:12]) or '—'}"
        self.rows["SSL tarixçəsi"] = (ssl_txt, pts)

    # --- 5. typosquatting / brand
    def brand(self):
        d = registrable(self.domain)
        suffix = public_suffix(self.domain)
        host_labels = self.domain.lower()[:-len(suffix) - 1].split(".") if self.domain.lower() != suffix else []
        sub_labels = [x for x in host_labels[:-1] if x not in ("www", "m")]     # kapitalbank.az.secure-login.com
        label = d.split(".")[0]
        tld = d.split(".")[-1]
        shown = label
        if label.startswith("xn--"):                 # аbb-bank (Cyrillic а) is read as abb-bank for the brand check
            try:
                uni = label.encode("ascii").decode("idna")
            except Exception:
                uni = ""
            skel = "".join(ch for ch in unicodedata.normalize("NFKD", uni.translate(CONFUSABLE).lower())
                           if not unicodedata.combining(ch))
            if skel and re.fullmatch(r"[a-z0-9-]+", skel):
                shown, label = uni, skel
        norm = label.replace("rn", "m").replace("vv", "w").replace("0", "o").replace("1", "l")
        tokens = [t for t in re.split(r"[^a-z0-9]", label) if t]
        sub_tokens = [t for x in sub_labels for t in re.split(r"[^a-z0-9]", x) if t]
        found, swapped = [], []
        for b, official in BRANDS.items():
            if d in NOT_IMITATION:
                break
            if d in official:
                self.data["is_official_brand"] = b
                continue
            if b == "amazon" and "amazon" not in re.sub(r"amazon(?:ia|ic[ao]|as(?!s))", "", " ".join([label] + sub_labels)) \
                    and re.search(r"amazon(?:ia|ic[ao]|as(?!s))", " ".join([label] + sub_labels)):
                continue                              # the river and the region: amazonia, amazonico, amazonas
            plain_hit = b in tokens or b in sub_tokens or any(x.replace("-", "") == b for x in sub_labels)
            hit = plain_hit
            if not hit and b not in COMMON_WORD_BRANDS and len(b) >= 5:
                if b in label.replace("-", "") or any(b in x.replace("-", "") for x in sub_labels):
                    hit = True
                elif any(levenshtein(t, b) == 1 for t in tokens + sub_tokens + [label.replace("-", "")]):
                    hit = True
                elif b in norm.replace("-", ""):              # only after a letter swap: rn -> m, 0 -> o …
                    hit = True
                    swapped.append(b)
            if hit:
                found.append(b)
        words = set(tokens + sub_tokens)
        joined = [x.replace("-", "") for x in [label] + sub_labels]
        for b, official in GLOBAL_BRANDS.items():
            if found or d in official or d in NOT_IMITATION or b == "google" and label == "google":     # google.de, google.com.tr
                continue
            inside = [x for x in joined if b in x]
            rest = " ".join(x.replace(b, " ") for x in inside)
            lure = bool(words & (BAIT_WORDS | GLOBAL_BAIT)) or \
                any(len(w) >= 5 and w in rest for w in BAIT_WORDS | GLOBAL_BAIT)
            if inside and lure:
                found.append(b)
            elif not inside and b in norm.replace("-", ""):
                found.append(b)
                swapped.append(b)
            elif not inside and b in GLOBAL_TYPO and any(levenshtein(t, b) == 1 for t in tokens + joined):
                found.append(b)
        pts = 0
        txt = []
        if found:
            pts += 30
            self.add(30, f"Brend təqlidi ola bilər: domen `{', '.join(found)}` brendinə bənzəyir, amma rəsmi domen deyil")
            txt.append("bənzəyir: " + ", ".join(found))
            if shown != label:                      # the punycode step already gave +20 for the look-alike letters
                txt.append(f"homoglyph: {shown} → {label}")
            elif swapped:                           # the brand appears only after the swap (not "returns" -> "retums")
                pts += 20
                self.add(20, f"Hərf əvəzlənməsi (typosquatting): `{label}` → `{norm}`")
        bait = [w for w in tokens if w in BAIT_WORDS]
        if bait and found:
            txt.append("tələ sözləri: " + ", ".join(bait))
        if tld in CHEAP_TLDS:
            pts += 5
            self.add(5, f"Ucuz / tez-tez sui-istifadə olunan TLD: .{tld}")
            txt.append(f"TLD .{tld} riskli")
        self.rows["Brend təqlidi / TLD"] = ("; ".join(txt) or "brend təqlidi tapılmadı", pts)

    # --- 6. page content (static HTML only)
    def _fetch(self, path="/"):
        """The page over https, then http. Returns (status, final_url, body)."""
        host = self.domain + (f":{self.port}" if getattr(self, "port", None) else "")
        hosts = [host] if getattr(self, "port", None) or self.domain.startswith("www.") else [host, "www." + host]
        if self.data.get("www_only"):
            hosts = hosts[1:]
        first = None
        for h in hosts:                     # some sites answer only on www. (ecutbrasil.com.br has no address itself)
            for scheme in ("https", "http"):
                try:
                    res = http_get(f"{scheme}://{h}{path}")
                except Exception as e:
                    first = first or e
                    continue
                if h != host and not self.data.get("www_only"):
                    self.data["www_only"] = True
                    self.notes.append(f"Sayt yalnız www.{self.domain} ünvanında açılır (domenin özünün ünvanı yoxdur).")
                return res
        raise first

    def content(self):
        if self._blocked():
            self.failed.append("Sayt açılmadı (sinkhole)")
            self.rows["Saytın məzmunu"] = ("bankın DNS qoruması bloklayıb, məzmun yoxlanmadı", 0)
            return
        try:
            status, final, body = self._fetch("/")
        except Exception as e:
            status, final, body, err = None, None, "", e
        exact = None
        if getattr(self, "path", None):             # a pasted URL: phishing often sits on one page of a hacked site
            try:
                exact = self._fetch(self.path)
            except Exception:
                exact = None
        if self.domain in PATH_HOSTS and getattr(self, "path", None):
            # only the pasted page itself: not the platform's home page, and not its sign-in page
            same = exact and (urllib.parse.urlparse(exact[1] or "").hostname or "") in (self.domain, "www." + self.domain)
            status, final, body = exact if same else (None, None, "")
            err, exact = "platformadakı səhifə açılmadı və ya bağlıdır", None
        if status is None and not exact:
            self._wait("dns")
            if self.data.get("dns_blocked"):
                self.failed.append("Sayt açılmadı: bankın DNS filtri bloklayıb (0.0.0.0). Saytı bank şəbəkəsindən "
                                   "kənarda əl ilə yoxlayın.")
                self.rows["Saytın məzmunu"] = ("bankın DNS filtri bloklayıb, məzmun yoxlanmadı", 0)
                return
            self.failed.append(f"Sayt açılmadı ({err}). Phishing saytları tez bağlanır — bunun özü də siqnaldır.")
            self.rows["Saytın məzmunu"] = ("sayt açılmadı", 0)
            return
        if any(b and CF_PHISHING_RE.search(b) for b in (body, exact[2] if exact else "")):
            self.add(45, "Cloudflare bu saytı phishing kimi işarələyib (sayt əvəzinə xəbərdarlıq səhifəsi açılır)")
            self.data["cf_warning"] = True
        page = exact or (status, final, body)           # the page the analyst asked about, on its own
        where = urllib.parse.urlparse(page[1] or "").path if not is_error_page(page[0], page[2]) else ""
        if WP_SYSTEM_RE.search(where):
            fx = form_fields(page[2])
            if fx["card"] or fx["cvv"] or fx["otp"] or fx["pin"] or fx["password"] or seed_form(page[2]):
                self.add(40, f"Saytın sistem qovluğunda məlumat istəyən forma var ({where[:60]}): sındırılmış saytda phishing "
                             f"səhifəsinin tipik yeri")
        if status is None:
            status, final, body = exact
            exact = None
        if is_error_page(status, body) and not (exact and not is_error_page(exact[0], exact[2])):
            # an error or bot-challenge page is not the merchant's page: "not checked", never "clean"
            self.data["final_url"] = final
            self.data["error_status"] = status
            self.failed.append(f"Saytın səhifəsi alınmadı (HTTP {status}"
                               f"{', bot qoruması' if is_challenge(body) else ''}) — məzmun yoxlanmadı")
            self.rows["Saytın məzmunu"] = (f"HTTP {status}: xəta / bot qoruması səhifəsi, məzmun yoxlanmadı", 0)
            if is_challenge(body):
                self.notes.append("Sayt bot qorumasına görə skriptə məzmunu göstərmədi — brauzerdə əl ilə baxın.")
            return
        if exact and not is_error_page(exact[0], exact[2]):
            self.data["exact_url"] = exact[1]
            body = exact[2] + "\n" + (body if not is_error_page(status, body) else "")
        import signs
        layers = signs.hidden_layers(body)          # a page written out from encoded text: read what the visitor sees
        if layers:
            body += "\n" + "\n".join(layers)
        self.data["final_url"] = final
        self.data["html"] = body
        final_host = urllib.parse.urlparse(final).hostname or ""
        title = html.unescape(page_title(body)).strip()
        self.data["title"] = re.sub(r"\s+", " ", title)[:150]
        pts = 0
        txt = [f"HTTP {status}, başlıq: \"{self.data['title'] or '—'}\""]
        if status in (403, 503) and "cloudflare" in body.lower():
            self.notes.append("Sayt bot qorumasına görə skriptə məzmunu göstərmədi — brauzerdə əl ilə baxın.")
        jump = page_jump(body)
        jump_host = ((parse_url(jump) or ("",))[0] or "") if jump else ""
        if registrable(final_host) == registrable(self.domain) and jump_host and \
                registrable(jump_host).split(".")[0] != registrable(self.domain).split(".")[0]:
            pts += 10
            self.data["page_jump"] = jump_host
            self.add(10, f"Səhifə ziyarətçini özü başqa sayta atır: {jump_host} — həmin saytı da yoxlayın")
            txt.append(f"gizli yönləndirmə → {jump_host}")
        if registrable(final_host) != registrable(self.domain):
            pts += 10
            self.add(10, f"Sayt başqa domenə yönləndirir: {final_host}")
            txt.append(f"yönləndirmə → {final_host}")

        # forms
        ff = form_fields(body)
        has_card, has_cvv, has_otp, has_pin, has_pwd = ff["card"], ff["cvv"], ff["otp"], ff["pin"], ff["password"]
        counted = self.data.setdefault("counted", set())
        if has_card and (has_otp or has_pin or has_cvv and has_otp):
            pts += 40
            counted.add("card_otp")
            self.add(40, "Saytda kart nömrəsi ilə yanaşı OTP / PIN istəyən forma var (klassik phishing)")
            txt.append("kart + OTP/PIN forması")
        elif has_card or has_cvv:
            txt.append("kart sahələri var")
            self.data["own_card_form"] = True
        if has_pwd and self.rows.get("Brend təqlidi / TLD", ("", 0))[1] >= 30:
            pts += 10
            counted.add("pwd")
            self.add(10, "Brend təqlid edən saytda login/parol forması var")
        bait = BAIT_TEXT.search(strip_code(body))       # what the visitor sees, not message lists inside scripts
        if bait:
            pts += 10
            counted.add("bait")
            m = bait.group(0)
            self.add(10, f"Tələ mətni tapıldı: \"{m}\"")
        # apk / messenger
        if re.search(r"href=[\"'][^\"']+\.apk\b", body, re.I) or re.search(r"href=[\"'][^\"']+\.exe\b", body, re.I):
            pts += 15
            counted.add("apk")
            self.add(15, "Saytda APK / EXE yükləmə linki var")
            txt.append("APK/EXE linki")
        messengers = re.findall(r"(t\.me/|wa\.me/|api\.whatsapp\.com)", body, re.I)
        # legal / contact
        legal_links = self._legal_links(body, final)
        legal_text, raw_html = "", body
        for link in legal_links[:4]:
            try:
                st, _, b = http_get(link, timeout=20)
                if st == 200:
                    raw_html += "\n" + b
                    legal_text += "\n" + strip_tags(b)
            except Exception:
                pass
        plain = strip_code(body)
        plain = html.unescape(strip_tags(plain))
        all_text = plain + "\n" + html.unescape(legal_text)
        self.data["legal_text"] = re.sub(r"\s+", " ", html.unescape(legal_text))
        companies = extract_companies(all_text)
        self.data["legal_raw"] = raw_html
        cf = []
        for hexs in re.findall(r"data-cfemail=[\"']([0-9a-fA-F]+)[\"']", raw_html) + \
                re.findall(r"email-protection#([0-9a-fA-F]+)", raw_html):
            try:
                k = int(hexs[:2], 16)
                cf.append("".join(chr(int(hexs[i:i + 2], 16) ^ k) for i in range(2, len(hexs), 2)))
            except ValueError:
                pass
        mail_src = all_text + "\n" + " ".join(re.findall(r"mailto:([^\"'?>\s]+)", raw_html, re.I) + cf)
        emails = sorted({e for e in EMAIL_RE.findall(mail_src)
                         if not e.lower().endswith((".png", ".jpg", ".webp", ".svg", ".gif"))
                         and "sentry" not in e.lower() and "example" not in e.lower()})
        low = all_text.lower()
        countries = [k for k, words in COUNTRY_HINTS.items() if any(w in low for w in words)]
        self.data.update(companies=companies[:5], emails=emails[:6], countries=countries,
                         legal_pages=legal_links[:4], all_text=all_text,
                         tel_links=re.findall(r"tel:([+\d][\d\s().-]{6,20})", raw_html, re.I)[:6])
        chat_only = bool(messengers and not emails and not companies and not self.data["tel_links"])
        if not companies and not emails and not chat_only:      # one fact, counted once
            pts += 10
            self.add(10, "Şirkət adı və əlaqə məlumatı tapılmadı")
        if chat_only:
            pts += 15
            self.add(15, "Əlaqə yalnız Telegram / WhatsApp vasitəsilədir")
        txt.append("şirkət: " + (", ".join(companies[:2]) or "tapılmadı"))
        txt.append("e-poçt: " + (", ".join(emails[:3]) or "tapılmadı"))
        if countries:
            txt.append("ölkə işarəsi: " + ", ".join(countries))
        if SUBSCRIPTION_TEXT.search(all_text):
            self.dispute_signals.append("abunəlik / trial modeli (saytda subscription, trial, auto-renew sözləri)")
        self.rows["Saytın məzmunu"] = ("; ".join(txt), pts)

    def crawl(self):
        """#4 Read up to 10 more pages of the site (About, Contact, Shipping, Refund, Pricing…): more company names,
        e-mails, addresses and terms for the later checks. Read only, same site only."""
        body, final = self.data.get("html"), self.data.get("final_url")
        if not body or not final:
            return
        me = registrable(urllib.parse.urlparse(final).hostname or self.domain)
        seen = {final.rstrip("/")} | {u.rstrip("/") for u in self.data.get("legal_pages", [])}
        cand = []
        for href in re.findall(r"href=[\"']([^\"'#]+)", body, re.I):
            u = urllib.parse.urljoin(final, html.unescape(href))
            pu = urllib.parse.urlparse(u)
            if pu.scheme not in ("http", "https") or registrable(pu.hostname or "") != me:
                continue
            path = pu.path or "/"
            if path == "/" or CRAWL_SKIP.search(u) or not CRAWL_RE.search(path):
                continue
            u = u.split("#")[0].rstrip("/")
            if u not in seen and len(cand) < 10:
                seen.add(u)
                cand.append(u)
        if not cand:
            self.deep["Saytın səhifələri"] = ("ana səhifədə əlavə səhifə linki tapılmadı", 0)
            return

        def get(u):
            try:
                st, _, b = http_get(u, timeout=8, max_bytes=700_000)
                return (u, b) if st == 200 else None
            except Exception:
                return None
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=6) as ex:
            pages = [x for x in ex.map(get, cand) if x]
        self.data["crawl_html"] = [b for _, b in pages]
        self.data["crawled"] = [urllib.parse.urlparse(u).path for u, _ in pages]
        if not pages:
            self.deep["Saytın səhifələri"] = (f"{len(cand)} səhifə açılmadı", 0)
            return
        extra = "\n".join(html.unescape(strip_tags(strip_code(b))) for _, b in pages)
        raw = "\n".join(b for _, b in pages)
        d = self.data
        d["all_text"] = (d.get("all_text") or "") + "\n" + extra
        d["legal_text"] = (d.get("legal_text") or "") + " " + re.sub(r"\s+", " ", extra)
        d["legal_raw"] = (d.get("legal_raw") or "") + "\n" + raw
        new_comp = [c for c in extract_companies(extra) if c not in d.get("companies", [])]
        new_mail = sorted({e for e in EMAIL_RE.findall(extra + " " + " ".join(re.findall(r"mailto:([^\"'?>\s]+)", raw, re.I)))
                           if not e.lower().endswith((".png", ".jpg", ".webp", ".svg", ".gif"))
                           and "sentry" not in e.lower() and "example" not in e.lower()} - set(d.get("emails", [])))
        d["companies"] = (d.get("companies", []) + new_comp)[:6]
        d["emails"] = (d.get("emails", []) + new_mail)[:8]
        d["tel_links"] = (d.get("tel_links", []) + re.findall(r"tel:([+\d][\d\s().-]{6,20})", raw, re.I))[:8]
        low = extra.lower()
        d["countries"] = list(dict.fromkeys(d.get("countries", []) +
                                            [k for k, words in COUNTRY_HINTS.items() if any(w in low for w in words)]))
        if (new_comp or new_mail) and any(t_ == "Şirkət adı və əlaqə məlumatı tapılmadı" for _, t_ in self.findings):
            self.findings = [f for f in self.findings if f[1] != "Şirkət adı və əlaqə məlumatı tapılmadı"]
            r = self.rows.get("Saytın məzmunu")
            if r:
                self.rows["Saytın məzmunu"] = (r[0] + "; daxili səhifələrdə əlaqə tapıldı", r[1] - 10)
        txt = f"{len(pages)} səhifə oxundu: " + ", ".join(d["crawled"][:6]) + ("…" if len(pages) > 6 else "")
        if new_comp:
            txt += f"; yeni şirkət adı: {', '.join(new_comp[:2])}"
        if new_mail:
            txt += f"; yeni e-poçt: {', '.join(new_mail[:2])}"
        self.deep["Saytın səhifələri"] = (txt, 0)

    # --- 6b. full page in headless Edge (JavaScript runs in an isolated temp profile) + screenshot
    def render(self):
        from concurrent.futures import ThreadPoolExecutor
        import tempfile
        url = self.data.get("exact_url") or self.data.get("final_url") or f"https://{self.domain}/"
        if self._blocked():
            self.data["render_note"] = "bankın DNS qoruması bloklayıb — render edilmədi"
            return
        if not self.data.get("dns", {}).get("A"):
            self.data["render_note"] = "sayt resolve olmur — render edilmədi"
            return
        if self._private() or not netsafe.is_public_host(urllib.parse.urlsplit(url).hostname):
            self.failed.append("Sayt daxili / şəxsi IP ünvanına yönəlir — təhlükəsizlik üçün açılmadı")
            self.data["render_note"] = "daxili ünvan — render edilmədi"
            return
        if not edge_path():
            self.failed.append("Edge tapılmadı — tam səhifə (JavaScript) yoxlanmadı")
            return
        tmpdir = Path(tempfile.gettempdir())
        for old in tmpdir.glob("mc_*.png"):                     # clean screenshots older than 1 day
            try:
                if dt.datetime.now().timestamp() - old.stat().st_mtime > 86400:
                    old.unlink()
            except Exception:
                pass
        png = tmpdir / f"mc_{re.sub(r'[^a-z0-9]', '_', self.domain)}_{dt.datetime.now():%H%M%S}.png"
        try:
            dom, self.data["screenshot"] = edge_run(url, "both", str(png), cancel=self.cancel)   # one Edge for both
        except Exception as e:
            dom = ""
            self.failed.append(f"Tam səhifə render ({e})")
        if not dom or len(dom) < 200:
            return
        if EDGE_ERROR_RE.search(dom[:30000]) or is_challenge(dom):
            # Edge's own "can't reach this page" screen or a bot challenge: not the site's content
            self.failed.append("Tam səhifə render: Edge saytı aça bilmədi və ya bot qoruması göstərildi")
            self.data.pop("screenshot", None)
            return
        self.data["dom"] = dom
        self._scan_dom(dom, "ana səhifə")

    def _scan_dom(self, dom, where):
        """Checks a JavaScript-rendered page; adds only what the static check did not already count."""
        counted = self.data.setdefault("counted", set())
        ff = form_fields(dom)
        has_card, has_cvv, has_otp, has_pin = ff["card"], ff["cvv"], ff["otp"], ff["pin"]
        if has_card and (has_otp or has_pin) and "card_otp" not in counted:
            counted.add("card_otp")
            self.add(40, f"Tam səhifədə ({where}) kart nömrəsi + OTP / PIN forması var (klassik phishing)")
        elif has_card or has_cvv:
            self.data["own_card_form"] = True
            self.data.setdefault("card_form_where", where)
        bait = BAIT_TEXT.search(strip_code(dom))
        if "bait" not in counted and bait:
            counted.add("bait")
            self.add(10, f"Tam səhifədə tələ mətni: \"{bait.group(0)}\"")
        if "apk" not in counted and re.search(r"href=[\"'][^\"']+\.(apk|exe)\b", dom, re.I):
            counted.add("apk")
            self.add(15, f"Tam səhifədə ({where}) APK / EXE yükləmə linki var")
        if "pwd" not in counted and ff["password"] \
                and self.rows.get("Brend təqlidi / TLD", ("", 0))[1] >= 30:
            counted.add("pwd")
            self.add(10, "Brend təqlid edən saytda login/parol forması var")
        if SUBSCRIPTION_TEXT.search(dom) and not self.dispute_signals:
            self.dispute_signals.append("abunəlik / trial modeli (səhifədə subscription, trial, auto-renew sözləri)")

    def _legal_links(self, body, base):
        links = []
        for href in re.findall(r"href=[\"']([^\"'#]+)[\"']", body, re.I):
            if re.search(r"(terms|privacy|legal|about|contact|imprint|impressum|policy|refund)", href, re.I):
                full = urllib.parse.urljoin(base, href)
                host = urllib.parse.urlparse(full).hostname or ""
                if registrable(host) == registrable(self.domain) and full not in links:
                    links.append(full)
        return links

    # --- 7. urlscan (search only, never submit)
    def urlscan(self):
        """urlscan.io search (never submits). Search results have no verdicts for anonymous users, so the
        newest scans of this exact site are opened one by one; a missing verdict is "unknown", not "clean"."""
        host = self.domain.lower()
        reg = registrable(host)
        try:
            j = get_json(f"https://urlscan.io/api/v1/search/?q=page.domain:{urllib.parse.quote(host)}&size=50",
                         extra=apikeys.urlscan_headers())
        except Exception as e:
            self.failed.append(f"urlscan.io axtarışı ({e})")
            self.rows["Reputasiya (urlscan)"] = ("yoxlanıla bilmədi", 0)
            return

        def own(r):                      # only scans of this site, not of sites that merely loaded it
            h = ((r.get("page") or {}).get("domain") or "").lower()
            return h == host or h == reg or h.endswith("." + reg)
        res = [r for r in j.get("results", []) if own(r)]
        newest = sorted(res, key=lambda r: (r.get("task") or {}).get("time", ""), reverse=True)
        known, mal = 0, []
        for r in newest:
            v = (r.get("verdicts") or {})
            if "malicious" in v or "overall" in v:
                known += 1
                if v.get("malicious") or (v.get("overall") or {}).get("malicious"):
                    mal.append(r)
        if not known:
            for r in newest[:3]:         # read the full result of the newest scans
                uid = r.get("_id") or (r.get("task") or {}).get("uuid")
                if not uid:
                    continue
                try:
                    full = get_json(f"https://urlscan.io/api/v1/result/{uid}/", extra=apikeys.urlscan_headers())
                except Exception:
                    continue
                ov = ((full or {}).get("verdicts") or {}).get("overall") or {}
                if "malicious" in ov:
                    known += 1
                    if ov.get("malicious"):
                        mal.append(r)
        times = sorted(r["task"]["time"][:10] for r in res if (r.get("task") or {}).get("time"))
        pts = 0
        if mal:
            pts = 30
            self.add(30, f"urlscan.io-da {len(mal)} skan 'malicious' kimi işarələnib")
        if known:
            self.data["urlscan_bad"] = bool(mal) or bool(self.data.get("urlscan_bad"))
            self.data.setdefault("rep_sources", []).append("urlscan.io")
        elif mal:
            self.data["urlscan_bad"] = True
        seen = {}
        for r in res:
            pg = r.get("page") or {}
            if pg.get("ip") and pg["ip"] not in SINKHOLE_IPS:
                seen.setdefault(pg["ip"], pg.get("asnname", ""))
        self.data["urlscan_ips"] = list(seen.items())[:3]
        self.data["urlscan_scans"] = [r.get("_id") or r["task"].get("uuid") for r in newest
                                      if (r.get("_id") or (r.get("task") or {}).get("uuid"))][:5]
        verdict = f"malicious: {len(mal)}" if known else "malicious: naməlum (nəticə verilmədi)"
        self.rows["Reputasiya (urlscan)"] = (
            f"{len(res)} köhnə skan" + (f", ilk: {times[0]}" if times else "") + f", {verdict}", pts)

    # ------------------------------------------------------------ v2 checks

    def _official_brand(self):
        d = registrable(self.domain)
        for brand, doms in OFFICIAL_SITES.items():
            if d in doms:
                return brand
        return None

    # 1. open phishing feeds (checked locally)
    def feeds(self):
        try:
            sets = feed_sets()
        except Exception as e:
            self.failed.append(f"Phishing bazaları ({e})")
            return
        if not any(sets.values()):
            self.failed.append("Phishing bazaları yüklənmədi (internet / proxy)")
            self.rows["Phishing bazaları"] = ("yüklənmədi", 0)
            return
        for n, st in feed_status().items():
            if st:
                self.failed.append(f"Phishing bazası {n}: {st}")
        host = self.domain.lower()
        reg = registrable(host)
        page = f"{host}/{(getattr(self, 'path', None) or '').strip('/').lower()}"
        hits = [n for n, s in sets.items() if host in s or reg in s or not page.endswith("/") and page in s]
        sizes = ", ".join(f"{n}: {len(s):,}" for n, s in sets.items() if s)
        self.data["feed_hits"] = hits
        self.data.setdefault("rep_sources", []).extend(n for n, st in sets.items() if st)
        if hits:
            pts = 60
            if known_good(host) and len(hits) == 1:
                pts = 30
                self.add(30, f"Çox tanınmış sayt phishing bazasındadır: {', '.join(hits)} — bazanın səhvi ola bilər, əl ilə yoxlayın")
            elif set(hits) <= SOFT_FEEDS:
                pts = 35
                self.add(35, f"Domen yalnız əlavə siyahıda var: {', '.join(hits)} — əl ilə yoxlayın")
            else:
                self.add(60, f"Domen açıq phishing bazalarında var: {', '.join(hits)}")
            self.rows["Phishing bazaları"] = (f"TAPILDI: {', '.join(hits)} ({sizes} domen)", pts)
        else:
            self.rows["Phishing bazaları"] = (f"tapılmadı ({sizes} domen yoxlandı)", 0)

    def dns_guard(self):
        """Cloudflare and Quad9 run free security DNS: they refuse to open sites known as phishing or malware."""
        if self._blocked() or self._private():
            return
        import signs
        bad, seen = signs.blocked_by(self.domain)
        if not seen:
            self.rows["Təhlükəsizlik DNS-i"] = ("cavab alınmadı (sayt açılmır və ya şəbəkə icazə vermir)", 0)
            return
        self.data["dns_guard"] = sorted(bad)
        pts, names = 0, ", ".join(sorted(bad))
        if len(bad) >= 2:
            pts = 30 if known_good(self.domain) else 45
            self.add(pts, f"İki müstəqil təhlükəsizlik DNS-i bu saytı zərərli kimi bloklayır: {names}")
        elif bad and not known_good(self.domain):
            pts = 30
            self.add(pts, f"Təhlükəsizlik DNS-i bu saytı zərərli kimi bloklayır: {names}")
        self.rows["Təhlükəsizlik DNS-i"] = ("; ".join(f"{n}: {'⛔ bloklayır' if n in bad else 'təmiz'}" for n in sorted(seen)), pts)

    def scenarios(self):
        """Ready-made fraud scenarios: the domain name and what the page does (signs.py)."""
        import signs
        d = self.data
        if d.get("is_official_brand") or self._official_brand():
            return
        age = d.get("age_days")
        fresh = self.shared() or (age is not None and age < signs.FRESH_DAYS)
        found = signs.domain_signs(self.domain, fresh)
        if self.rows.get("Brend təqlidi / TLD", ("", 0))[1] >= 30:      # the brand in the name was already counted
            found = [(10 if p == 35 else p, t) for p, t in found]
        seen = {}
        for page in (d.get("html"), d.get("dom")):
            for p, t in signs.page_signs(page, self.domain, d.get("title") or "", fresh):
                key = t[:45]
                if key not in seen or seen[key][0] < p:
                    seen[key] = (p, t)
        found += seen.values()
        weak = [f for f in found if f[0] < 25]
        found = [f for f in found if f[0] >= 25] + sorted(weak, reverse=True)[:3]        # small signs never pile up
        for p, t in found:
            self.add(p, t)
        self.rows["Fırıldaq ssenariləri"] = ("; ".join(t.removeprefix(signs.PROOF) for _, t in found) or "tapılmadı",
                                             sum(p for p, _ in found))

    # 3. hosting network (IP RDAP) + registrar
    def hosting(self):
        ips = self.data.get("dns", {}).get("A", [])
        if self.data.get("sinkhole"):                # the IP is the bank's sinkhole, not the real host
            self._wait("urlscan")                    # runs beside this step: its IPs are the real host
            real = [ip for ip, _ in self.data.get("urlscan_ips", [])]
            ips = real[:1]
        pts, txt = 0, []
        reg = (self.data.get("registrar") or "").lower()
        if reg and any(r in reg for r in RISKY_REGISTRARS):
            pts += 5
            self.add(5, f"Phishing-də tez-tez istifadə olunan registrar: {self.data.get('registrar')}")
            txt.append("registrar riskli")
        if ips:
            try:
                j = get_json(f"https://rdap.org/ip/{ips[0]}", accept="application/rdap+json, application/json")
                net = j.get("name") or "?"
                country = j.get("country") or ""
                org = ""
                for ent in j.get("entities", []):
                    for item in (ent.get("vcardArray") or [None, []])[1]:
                        if item and item[0] == "fn":
                            org = org or item[3]
                self.data["network"] = {"name": net, "org": org, "country": country}
                txt.insert(0, f"{org or net} ({net}{', ' + country if country else ''})")
                blob = f"{net} {org}".lower()
                if any(h in blob for h in RISKY_HOSTING):
                    pts += 10
                    self.add(10, f"Riskli / ucuz VPS hosting: {org or net}")
                    txt.append("riskli hosting")
            except Exception as e:
                self.failed.append(f"IP şəbəkə məlumatı ({e})")
        net_ = drop_net(ips[0]) if ips else ""
        if net_:
            pts += 25
            self.add(25, f"Sayt cinayətkarların işlətdiyi şəbəkədə yerləşir: {ips[0]} (Spamhaus DROP, {net_})")
            txt.append("⛔ Spamhaus DROP")
        emails = self.data.get("emails") or []
        if emails and all(e.lower().split("@")[-1] in FREE_MAIL for e in emails):
            pts += 10
            self.add(10, f"Şirkət əlaqəsi yalnız pulsuz poçtdur: {', '.join(emails[:2])}")
            txt.append("pulsuz e-poçt")
        if txt:
            self.rows["Hosting şəbəkəsi"] = ("; ".join(txt), pts)

    # 2. bank / scheme brand in page content + favicon match
    def brand_content(self):
        import hashlib
        official = self._official_brand()
        if official:
            return
        page = (self.data.get("html") or "") + "\n" + (self.data.get("dom") or "")
        if not page.strip():
            return
        pts, txt = 0, []
        title = self.data.get("title", "")
        plain = strip_tags(strip_code(page))
        brand_counted = self.rows.get("Brend təqlidi / TLD", ("", 0))[1] >= 30
        m_title = BRAND_TEXT.search(title)
        m_text = BRAND_TEXT.search(plain)
        ff = form_fields(page)
        has_form = ff["sensitive"]
        if m_title and not brand_counted:
            pts += 30
            self.add(30, f"Səhifə başlığında bank / scheme adı var, domen rəsmi deyil: \"{m_title.group(0)}\"")
            txt.append(f"başlıqda: {m_title.group(0)}")
        # a shop with a login box that names banks ("Birbank ilə hissəli ödəniş") is ordinary: the page must ask for
        # card / code data, or the domain must be new
        elif m_text and has_form and not brand_counted and (
                ff["card"] or ff["cvv"] or ff["pin"] or 0 <= (self.data.get("age_days") or 9999) < 60):
            pts += 20
            self.add(20, f"Səhifədə \"{m_text.group(0)}\" adı və məlumat forması var, domen rəsmi deyil")
            txt.append(f"mətndə: {m_text.group(0)} + forma")
        elif m_text:
            txt.append(f"mətndə adı keçir: {m_text.group(0)} (forma yoxdur — zəif siqnal)")
        age = self.data.get("age_days")
        tb = "" if brand_counted or m_title else title_brand(title, self.domain)
        # one pasted page of an old site: phishing often sits in a folder of a hacked shop (shop.com/ChatGPT/)
        hacked = tb and bool((getattr(self, "path", None) or "").strip("/")) and (ff["card"] or ff["cvv"] or ff["password"])
        if tb and (self.shared() or age is not None and age < 365 or hacked):
            asks = has_form or seed_form(page)
            p = 30 if asks else 25             # without a form it may be an article or a fan page: never proof
            pts += p
            self.add(p, f"Səhifə başlığı məşhur xidmətin adını daşıyır, domen onun deyil: \"{title[:60]}\"")
            txt.append(f"başlıqda: {tb}")
        m3 = THREEDS_TEXT.search(plain)
        # A 3-D Secure page is one short page that asks for a code. A full shop page with "Verified by Visa" logos in
        # the footer and a login box is not one.
        short = max(len(re.sub(r"\s+", " ", strip_tags(strip_code(self.data.get(k) or ""))))
                    for k in ("html", "dom")) < 3000
        if m3 and (ff["otp"] or ff["password"]) and short:      # card + code on a longer page already counts +40
            pts += 30
            self.add(30, f"Sayt 3-D Secure (\"{m3.group(0)}\") səhifəsini təqlid edir — real merchant 3DS səhifəsini "
                         f"öz domenində göstərmir")
            txt.append(f"3DS təqlidi: {m3.group(0)}")
        # favicon
        try:
            fav = favicon_bytes(self.domain, self.data.get("html"))
            if fav:
                h = hashlib.sha256(fav).hexdigest()
                self.data["favicon_hash"] = h
                brand = official_favicons().get(h)
                if brand:
                    pts += 30
                    self.add(30, f"Saytın ikonu (favicon) rəsmi {brand} ikonu ilə eynidir — brend təqlidi")
                    txt.append(f"favicon = {brand}")
        except Exception as e:
            self.failed.append(f"Favicon müqayisəsi ({e})")
        self.rows["Brend (məzmun / favicon)"] = ("; ".join(txt) or "bank / scheme təqlidi tapılmadı", pts)

    # 4. fake shop signals + cloaking
    def fakeshop(self):
        static = self.data.get("html") or ""
        dom = self.data.get("dom") or ""
        page = static + "\n" + dom
        if not page.strip():
            return
        pts, txt = 0, []
        plain = strip_tags(strip_code(page))
        age = self.data.get("age_days")
        young = age is not None and age < 180
        discounts = DISCOUNT_RE.findall(plain)
        urgency = URGENCY_RE.search(plain)
        if len(discounts) >= 2 and young:
            pts += 15
            self.add(15, f"Gənc domendə hədsiz endirimlər ({len(discounts)} yerdə 70–99%)")
            txt.append("hədsiz endirim")
        if urgency and young:
            pts += 5
            self.add(5, f"Saxta tələsdirmə mətni: \"{urgency.group(0)}\"")
            txt.append("tələsdirmə")
        if CRYPTO_RE.search(plain) or re.search(r"(pay|ödə)\w*\s+(only\s+)?(with|by|ilə)?\s*(usdt|bitcoin|crypto)", plain, re.I):
            pts += 15
            self.add(15, "Ödəniş kriptovalyuta ilə istənilir (kripto cüzdan ünvanı / USDT)")
            txt.append("kripto ödəniş")
        if "cdn.shopify.com" in page and young:
            txt.append("yeni Shopify mağazası")
            if discounts:
                pts += 5
                self.add(5, "Yeni açılmış Shopify mağazası + böyük endirimlər (saxta mağaza şablonu)")
        # cloaking: the script (bot) and the browser see different pages
        if dom and static:
            st_title = self.data.get("title", "").lower()
            dom_title = html.unescape(page_title(dom)).strip().lower()
            a = set(re.findall(r"[a-zəğıöüşç]{3,}", st_title))
            b = set(re.findall(r"[a-zəğıöüşç]{3,}", dom_title))
            static_small = len(re.sub(r"\s+", "", strip_tags(repl="", text=static))) < 200
            if (a and b and not (a & b)) or (static_small and len(dom) > 5000 and not re.search(r"__next|root|app", static, re.I)):
                pts += 10
                self.add(10, "Skript və brauzer fərqli səhifə görür (cloaking — bot yoxlamasından gizlənmə)")
                txt.append("cloaking")
        self.rows["Saxta mağaza / cloaking"] = ("; ".join(txt) or "əlamət tapılmadı", pts)

    # 6. payment system + how the transaction goes
    def payment_flow(self):
        d = self.data
        base = d.get("final_url", f"https://{self.domain}/")
        pages = d.get("pay_pages") or [(base, d.get("html", "")), (base, d.get("dom", ""))]
        src = "\n".join(b or "" for _, b in pages)
        if not src.strip():
            d["payment"] = None
            return
        # the site's own JavaScript bundles (read as text, never executed): PSP SDKs often load from there
        js_text, bundles = self._site_js(pages)
        psps, modes, in_js = {}, [], []
        for rx, name, mode in PAY_SIGS:
            if re.search(rx, src, re.I):
                psps.setdefault(name, mode)
                if mode:
                    modes.append(mode)
            elif js_text and re.search(rx, js_text, re.I):
                psps.setdefault(name, mode)
                in_js.append(name)
                if mode:
                    modes.append(mode)
        evidence = []
        code = src + "\n" + js_text
        for rx, name, mode, why in CODE_SIGS:
            if re.search(rx, code):
                psps.setdefault(name, mode)
                evidence.append(why)
                if mode:
                    modes.append(mode)
                if not re.search(rx, src) and name not in in_js:
                    in_js.append(name)
        prov = PROVIDER_RE.search(code)
        if prov:
            val = prov.group(1).lower()
            name = next((n for n in PSP_INFO if n.lower().split()[0].split(".")[0] == val.split(".")[0]), None)
            evidence.insert(0, f"kodda ödəniş provayderi açıq yazılıb: PAYMENT_PROVIDER = \"{prov.group(1)}\"")
            if name:
                psps.setdefault(name, None)
                psps = {name: psps[name], **{k: v for k, v in psps.items() if k != name}}   # declared one first
        if js_text and re.search(r"applepaysession|apple[_-]?pay", js_text, re.I):
            in_js.append("Apple Pay")
        if js_text and re.search(r"pay\.google\.com|google[_-]?pay", js_text, re.I):
            in_js.append("Google Pay")
        for name in d.get("psp", []):                      # from payment_and_tracking (domains / names in code)
            clean = name.replace(" (kodda adı keçir)", "")
            if clean not in psps and not name.endswith("(kodda adı keçir)"):
                psps[clean] = None
        weak = [n.replace(" (kodda adı keçir)", "") for n in d.get("psp", []) if n.endswith("(kodda adı keçir)")
                and n.replace(" (kodda adı keçir)", "") not in psps]
        for w in PSP_WORDS.findall(js_text):
            nm = next((n for n in PSP_INFO if n.lower() == w.lower()), w.capitalize())
            if nm not in psps and nm not in weak:
                weak.append(nm)
        low = src.lower()
        methods = [lbl for lbl, rx in PAY_METHODS if re.search(rx, low)]
        methods += [m for m in ("Apple Pay", "Google Pay") if m in in_js and m not in methods]
        sub = d.get("subscription") or {}
        if sub.get("iap"):
            methods.append("App Store (Apple In-App)")
        if d.get("own_card_form") and not psps:
            capture = "own"
        elif modes:
            capture = next(m for m in ("iframe", "overlay", "redirect") if m in modes)
        else:
            capture = None
        threeds = bool(THREEDS_CODE.search(src))
        mor = [n for n in psps if PSP_INFO.get(n, ("",))[0].startswith("Merchant of Record")]
        declared = [n for n in psps if prov and n.lower().split()[0].split(".")[0] == prov.group(1).lower().split(".")[0]]
        main = (declared or mor or [n for n in psps if PSP_INFO.get(n, ("",))[0].startswith(("PSP", "Payment gateway"))]
                or list(psps) or [None])[0]
        info = PSP_INFO.get(main, ("—", "", "merchant-ın adı"))

        card_psp = main and PSP_INFO.get(main, ("",))[0].startswith(("PSP", "Payment gateway", "Merchant of Record", "E-commerce"))
        if card_psp and not {"Visa", "Mastercard"} & set(methods):
            methods.insert(0, f"Kart ({main} vasitəsilə)")
        steps = []
        if methods:
            steps.append("Müştəri ödəyir: " + ", ".join(methods))
        steps.append("Kart məlumatı daxil edilir: " + CAPTURE_TXT[capture])
        if capture == "own":
            steps.append("Əməliyyat getmir: kart məlumatı saytın öz serverinə gedir — fırıldaqçı onu sonra başqa "
                         "merchant-da istifadə edə bilər (PSP yoxdur)")
        elif main:
            chain = f"{main} ({info[0].replace(' (MoR)', '')})"
            if main in ("Primer", "Chargebee", "Recurly"):
                chain += " → arxadakı PSP"
            steps.append(f"Əməliyyat gedir: {chain} → acquirer bank → Visa / Mastercard → issuer (ABB)")
        else:
            steps.append("Əməliyyat gedir: PSP saytdan görünmür → acquirer bank → Visa / Mastercard → issuer (ABB)")
        if evidence:
            steps.append("Sübut: " + "; ".join(evidence))
        if mor:
            steps.append(f"Diqqət: rəsmi satıcı (Merchant of Record) saytın özü deyil, {mor[0]}")
        steps.append("3-D Secure: " + ("kodda 3DS inteqrasiyası görünür" if threeds else
                     "kodda görünmədi — tranzaksiyada ECI ilə yoxlayın"))
        if sub.get("detected"):
            steps.append("Abunəlik: ilk ödəniş CIT (müştəri özü, adətən 3DS ilə); sonrakı tutulmalar "
                         "MIT / recurring — 3DS-siz, müştəri iştirakı olmadan keçir")
        if sub.get("iap"):
            steps.append("Tətbiq içində ödənişlər Apple vasitəsilə: çıxarışda APPLE.COM/BILL görünür, merchant Apple olur")
        steps.append("Çıxarışda gözlənilən ad: " + (info[2] if main else "merchant-ın adı (PSP bilinmir)"))

        d["payment"] = {"psps": [(n + (" (JS kodunda)" if n in in_js else ""), PSP_INFO.get(n, ("—", "", ""))[0],
                                  PSP_INFO.get(n, ("", "", ""))[1]) for n in psps],
                        "bundles": len(bundles[:10]), "evidence": evidence,
                        "weak": weak, "main": main, "methods": methods, "capture": capture,
                        "capture_txt": CAPTURE_TXT[capture], "threeds": threeds, "mor": mor, "steps": steps,
                        "check": "Way4-də yoxla: acquirer BIN / ölkə, MCC, ECI (05/06/07 = 3DS nəticəsi), "
                                 "POS entry mode, recurring / MIT flag, descriptor"}

    # 5. subscription model + prices charged per period
    def hidden_plans(self):
        """Plans the visible page does not show: site JS, hidden funnel pages, embedded data, Terms wording.
        Read-only GET requests to the merchant's own site; nothing is clicked or submitted."""
        d = self.data
        base = d.get("final_url", f"https://{self.domain}/")
        pages = d.get("pay_pages") or [(base, d.get("html", "")), (base, d.get("dom", ""))]
        plans, found_by = [], []
        # 3) data embedded in the page: __NEXT_DATA__, __NUXT__, initial state, JSON-LD, inline config
        inline = "\n".join(s for _, b in pages for s in script_bodies(b or ""))
        p3 = extract_code_plans(inline, "saytın daxili məlumatı")
        root_ = f"{urllib.parse.urlparse(base).scheme or 'https'}://{urllib.parse.urlparse(base).hostname or self.domain}"

        def get_text(u, timeout=6, max_bytes=2_000_000):
            try:
                st, _, b = http_get(u, timeout=timeout, max_bytes=max_bytes)
                return b if st == 200 else ""
            except Exception:
                return ""
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=3) as pool:          # 1) site JS + 2) robots.txt + sitemap, at once
            f_js = pool.submit(lambda: self._site_js(pages)[0])
            f_rb = pool.submit(get_text, root_ + "/robots.txt", 6, 200_000)
            f_sm = pool.submit(get_text, root_ + "/sitemap.xml")
            try:
                js = f_js.result()
            except Exception:
                js = ""
            rb, sm_text = f_rb.result(), f_sm.result()
        p1 = extract_code_plans(js, "JS kodu")
        cands, known = [], {u.split("#")[0].rstrip("/") for u, _ in pages}

        def add_cand(u):
            full = urllib.parse.urljoin(root_ + "/", u.strip())
            h = urllib.parse.urlparse(full).hostname or ""
            path_ = urllib.parse.urlparse(full).path or ""
            if re.search(r"admin|account|login|sign-?in|log-?in|dashboard|/api/|my-|profile|cabinet|wp-", path_, re.I):
                return                                   # never touch private / back-office paths
            if registrable(h) == registrable(self.domain) and HIDDEN_PATH_RE.search(path_) \
                    and full.rstrip("/") not in known and full not in cands:
                cands.append(full)
        other_maps = []
        for ln in rb.splitlines():
            k, _, v = ln.partition(":")
            if k.strip().lower() in ("allow", "disallow") and "*" not in v:
                add_cand(v)
            elif k.strip().lower() == "sitemap" and v.strip() and "sitemap.xml" not in v.strip().rstrip("/")[-12:]:
                other_maps.append(v.strip() if v.strip().startswith("http") else "https:" + v.strip())
        if not sm_text and other_maps:
            sm_text = get_text(other_maps[0])
        for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", sm_text)[:800]:
            add_cand(html.unescape(loc))
        for path in re.findall(r"[\"'`](/[a-z0-9_/-]{3,60})[\"'`?#]", js + inline, re.I)[:3000]:
            add_cand(path)
        p2, opened, hidden_texts = [], [], []

        def fetch(u):
            return u, get_text(u, 6, 1_500_000)
        with ThreadPoolExecutor(max_workers=5) as pool:
            for u, b in pool.map(fetch, cands[:5]):
                if not b:
                    continue
                path = urllib.parse.urlparse(u).path
                opened.append(path)
                p2 += extract_prices(_plain(b), f"gizli səhifə {path}")
                hidden_texts.append(_plain(b))
                p2 += extract_code_plans("\n".join(script_bodies(b)),
                                         f"gizli səhifə {path} (daxili məlumat)")
        # 3b) Shopify: subscription "selling plans" in the public product feed
        p3b = []
        if re.search(r"cdn\.shopify\.com|Shopify\.shop", d.get("html", "") or ""):
            try:
                st, _, pj = http_get(root_ + "/products.json?limit=100", timeout=10, max_bytes=5_000_000)
                for prod in (json.loads(pj).get("products", []) if st == 200 else []):
                    for g in prod.get("selling_plan_groups") or []:
                        for sp in g.get("selling_plans") or []:
                            per = next(((k, lbl, mo) for k, lbl, mo, rx in PERIODS
                                        if rx.search(re.sub(r"\b1\s+", "", sp.get("name", "")))), None)
                            price = _amount(str((prod.get("variants") or [{}])[0].get("price", "")))
                            if per and price:
                                p3b.append({"amount": price, "cur": "", "price": f"{price:.2f}", "period": per[1],
                                            "monthly": round(price / per[2], 2), "trial": False, "trial_days": None,
                                            "src": "Shopify abunəlik planı", "context": f"{prod.get('title', '')}: {sp.get('name', '')}"})
            except Exception:
                pass
        # 4) Terms / page wording that promises automatic charges
        strings = " . ".join(re.findall(r'"((?:[^"\\]|\\.){40,600})"', inline.replace('\\"', '"')))  # texts in page data
        text = " . ".join([d.get("legal_text") or "", _plain(d.get("dom") or d.get("html") or "")] + hidden_texts
                          + [strings])
        terms = []
        for m in HIDDEN_TERMS_RE.finditer(text):
            if len(terms) >= 40:
                break
            s = re.sub(r"\\u([0-9a-fA-F]{4})", lambda u: chr(int(u.group(1), 16)), _sentence(text, m.start(), m.end()))
            s = re.sub(r"<[^>]{0,40}>", "", html.unescape(s))
            if not RECUR_CTX.search(s):
                continue                                 # a one-time charge ("your card will be charged") is normal
            s = re.sub(r"\{(\w{1,15})\}", r"⟨\1⟩", s)                     # keep {price} / {period} templates
            s = re.sub(r'\\+"|"\s*[,:\]\[{}]+\s*"?|[\[\]{}]|\$"|\bnull\b|\bchildren\b|"li"', " ", s)
            s = re.sub(r"\s+", " ", s).strip(" .,\"'") + "."
            s = re.sub(r"⟨(\w+)⟩", r"{\1}", s)
            s = re.sub(r"^.*?(?:[:•|]|\s{2,})\s*(?=[A-Z])", "", s) if len(s) > 200 else s
            key = re.sub(r"[^a-z0-9{}]+", "", s.lower())[-90:]
            if len(s) > 25 and not any(key in re.sub(r"[^a-z0-9{}]+", "", x.lower()) for x in terms):
                terms.append(s[:260])

        def weight(s):                      # the sentence that names an amount or a charge comes first
            return (bool(re.search(r"[$€£₼]\s?\d|\{price\}|\d\s?(?:USD|EUR|GBP)", s)),
                    bool(re.search(r"charg|bill", s, re.I)), -len(s))
        terms = sorted(terms, key=weight, reverse=True)[:3]
        p4 = extract_prices(" ".join(terms), "gizli şərt mətni")
        for name, lst in (("JS kodu", p1), ("gizli səhifələr", p2), ("daxili məlumat", p3 + p3b), ("şərt mətni", p4)):
            if lst:
                found_by.append(f"{name}: {len(lst)}")
            plans += lst
        d["hidden_subscription"] = {"plans": plans, "terms": terms, "pages": opened, "found_by": found_by}
        return plans, terms

    def subscription(self):
        d = self.data
        sources = [("sayt", _plain(d.get("html"))), ("sayt (tam səhifə)", _plain(d.get("dom"))),
                   ("Terms / Privacy", d.get("legal_text", ""))]
        sources += [("ödəniş səhifəsi", _plain(h)) for h in d.get("funnel_html", [])]
        try:
            hidden, terms = self.hidden_plans()
        except Exception as e:
            hidden, terms = [], []
            self.failed.append(f"gizli abunəlik axtarışı ({e})")
        plans, seen = [], set()
        for src, text in sources + [("__hidden__", None)]:
            for p in (hidden if text is None else extract_prices(text, src)):
                key = (p["price"], p["period"], p["trial"])
                if key not in seen:
                    seen.add(key)
                    plans.append(p)
        iap = []
        app = d.get("app") or {}
        if "iap" in app:
            iap = app["iap"]
        elif app.get("id") and app.get("official"):
            try:
                iap = appstore_iap(app["id"])
            except Exception as e:
                self.failed.append(f"App Store qiymətləri ({e})")
        all_text = " ".join(t for _, t in sources)
        auto = bool(AUTORENEW_RE.search(all_text))
        cancel = CANCEL_RE.search(d.get("legal_text", "") or all_text)
        if not cancel and terms:
            cancel = CANCEL_RE.search(" ".join(terms))
        refund = REFUND_RE.search(all_text)
        refund_days = int(refund.group(1) or refund.group(3)) if refund else None
        detected = bool(plans or iap or auto or terms or SUBSCRIPTION_TEXT.search(all_text))
        signals = []
        visible_srcs = {s for s, _ in sources}
        hidden_only = [p for p in plans if p["src"] not in visible_srcs]
        if hidden_only and not any(p["src"] in ("sayt", "sayt (tam səhifə)") for p in plans):
            pr = ", ".join(sorted({(f"{p['price']}/{p['period']}" if p["period"] else f"trial {p['price']}")
                                   for p in hidden_only})[:4])
            signals.append(f"qiymət saytda görünmür, gizli yerdə tapıldı ({hidden_only[0]['src']}): {pr}")
            self.add(10, f"Abunəlik qiyməti ana səhifədə yoxdur, yalnız {hidden_only[0]['src']} içində tapıldı: {pr}")
        if terms:
            signals.append(f"şərtlərdə avtomatik ödəniş: «{terms[0][:140]}»")
        trials = [p for p in plans if p["trial"]]
        recurring = [p for p in plans if p["monthly"]]
        max_month = max((p["monthly"] for p in recurring), default=0)
        if trials and min(p["amount"] for p in trials) < 3 and max_month >= 20:
            signals.append(f"ucuz trial ({min(trials, key=lambda p: p['amount'])['price']}) sonra yüksək aylıq ödəniş "
                           f"(~{money(recurring[0]['cur'], max_month)}/ay) — 'trial trap'")
        if any(p["period"] in ("həftə", "gün") and not p["trial"] for p in plans):
            signals.append("həftəlik / günlük ödəniş — müştərilər tez-tez fərq etmir")
        if detected and not plans and not iap:
            signals.append("abunəlik var, amma qiymət saytda açıq göstərilmir")
        if detected and not cancel:
            signals.append("ləğv qaydası tapılmadı")
        for s in signals:
            if s not in self.dispute_signals:
                self.dispute_signals.append(s)
        if detected and not self.dispute_signals:
            self.dispute_signals.append("abunəlik modeli")
        d["subscription"] = {"detected": detected, "plans": plans[:12], "iap": iap[:15], "auto_renew": auto,
                             "cancel": cancel.group(0).strip().replace("[email protected]", "e-mail")[:220] if cancel else None,
                             "refund_days": refund_days, "signals": signals, "hidden_terms": terms,
                             "hidden_pages": (d.get("hidden_subscription") or {}).get("pages", [])}
        if detected:
            parts = [f"{len(plans) - len(hidden_only)} plan saytda"] + \
                    ([f"{len(hidden_only)} gizli plan ({', '.join((d.get('hidden_subscription') or {}).get('found_by', []))})"]
                     if hidden_only else []) + ([f"{len(iap)} App Store qiyməti"] if iap else [])
            self.rows["Abunəlik"] = ("var — " + ", ".join(parts) + ("; auto-renew" if auto else "")
                                     + (f"; refund {refund_days} gün" if refund_days else ""), 0)
        else:
            self.rows["Abunəlik"] = ("abunəlik modeli tapılmadı", 0)

    def subscription_summary(self):
        """Short text: monthly charges, e.g. '$9.99/ay · $4.99/həftə (~$21.62/ay) · trial $0.99 (7 gün)'."""
        s = self.data.get("subscription") or {}
        if not s.get("detected"):
            return None
        out = []
        for p in s.get("plans", []):
            if p["trial"]:
                out.append(f"trial {p['price']}" + (f" ({p['trial_days']} gün)" if p.get("trial_days") else ""))
            elif p["period"] == "ay":
                out.append(f"{p['price']}/ay")
            elif p["monthly"]:
                out.append(f"{p['price']}/{p['period']} (~{money(p['cur'], p['monthly'])}/ay)")
        if s.get("iap"):
            prices = sorted({pr for _, pr in s["iap"]}, key=lambda x: _amount(re.sub(r"[^\d.,]", "", x)) or 0)
            out.append("App Store: " + ", ".join(prices))
        return " · ".join(out) or "qiymət göstərilmir"

    # ------------------------------------------------------------ DEEP

    # D1 payment flow (static) + tracking IDs
    def payment_and_tracking(self):
        body = self.data.get("html", "")
        if not body:
            self.deep["PSP / ödəniş axını"] = ("sayt açılmadığı üçün yoxlanmadı", 0)
            self.deep["Tracking ID-lər"] = ("—", 0)
            return
        base = self.data.get("final_url", f"https://{self.domain}/")
        pages = [(base, body)]
        cand = []
        for href in re.findall(r"href=[\"']([^\"'#]+)[\"']", body, re.I):
            if re.search(r"(pricing|plans|checkout|pay|subscribe|buy|cart|start|try|get|premium|order)", href, re.I):
                full = urllib.parse.urljoin(base, href)
                host = urllib.parse.urlparse(full).hostname or ""
                if registrable(host) == registrable(self.domain) and full not in cand and full != base:
                    cand.append(full)
        dom = self.data.get("dom")
        if dom:
            for href in re.findall(r"href=[\"']([^\"'#]+)[\"']", dom, re.I):
                if re.search(r"(pricing|plans|checkout|pay|subscribe|buy|cart|start|try|get|premium|order)", href, re.I):
                    full = urllib.parse.urljoin(base, href)
                    host = urllib.parse.urlparse(full).hostname or ""
                    if registrable(host) == registrable(self.domain) and full not in cand and full != base:
                        cand.append(full)
            pages.append((base, dom))
        from concurrent.futures import ThreadPoolExecutor

        def fetch(link):
            try:
                st, fin, b = http_get(link, timeout=10)
                return (fin, b) if st == 200 else None
            except Exception:
                return None

        def render_funnel():
            # the first funnel page (pricing / start / checkout) with JavaScript too
            try:
                return edge_run(cand[0], "dom", timeout=20, cancel=self.cancel)
            except Exception as e:
                self.failed.append(f"Ödəniş səhifəsi render ({e})")
                return None

        with ThreadPoolExecutor(max_workers=6) as ex:
            f_render = ex.submit(render_funnel) if dom and cand and edge_path() else None
            fetched = list(ex.map(fetch, cand[:5]))
            fdom = f_render.result() if f_render else None
        pages += [x for x in fetched if x]
        if fdom and len(fdom) > 200:
            pages.append((cand[0], fdom))
            self._scan_dom(fdom, urllib.parse.urlparse(cand[0]).netloc + urllib.parse.urlparse(cand[0]).path)
        psps, ids, third = {}, set(), set()
        for url, b in pages:
            for src in re.findall(r"(?:src|href|action)=[\"']([^\"']+)[\"']", b, re.I):
                host = (urllib.parse.urlparse(urllib.parse.urljoin(url, src)).hostname or "").lower()
                if not host or registrable(host) == registrable(self.domain):
                    continue
                third.add(registrable(host))
                for dom, name in PSP_DOMAINS.items():
                    if host == dom or host.endswith("." + dom):
                        psps.setdefault(name, set()).add(urllib.parse.urlparse(url).path or "/")
            for m in re.finditer(r"\b(stripe|solidgate|paddle|checkout\.com|adyen|braintree|primer|chargebee|"
                                 r"recurly|fastspring|xsolla|paypal)\b", b, re.I):
                name = {"checkout.com": "Checkout.com"}.get(m.group(1).lower(), m.group(1).capitalize())
                psps.setdefault(name + " (kodda adı keçir)", set())
            ids.update(TRACKING_RE.findall(b))
            ids.update("FB:" + x for x in FB_PIXEL_RE.findall(b))
        self.data["tracking_ids"] = sorted(ids)
        self.data["funnel_pages"] = [u for u, _ in pages[1:]]
        self.data["funnel_html"] = [b for _, b in pages[1:]]
        self.data["pay_pages"] = pages
        pts = 0
        if psps:
            psp_txt = ", ".join(sorted(psps))
        elif dom:
            psp_txt = "PSP tapılmadı (ödəniş forması email və ya qeydiyyatdan sonra açılır)"
        else:
            psp_txt = "statik HTML-də PSP tapılmadı (ödəniş səhifəsi JavaScript ilə açılır — brauzerdə əl ilə yoxlayın)"
        if self.data.get("own_card_form") and not [n for n in psps if not n.endswith("(kodda adı keçir)")]:
            pts = 20
            self.add(20, "Kart sahələri saytın öz formasındadır, tanınmış PSP tapılmadı")
        self.data["psp"] = sorted(psps)
        self.deep["PSP / ödəniş axını"] = (
            f"{psp_txt}; yoxlanan səhifələr: {len(pages)}", pts)
        self.deep["Tracking ID-lər"] = (
            (", ".join(sorted(ids)) or "tapılmadı") +
            ("; eyni ID-li başqa saytları axtarmaq üçün aşağıdakı linklərə baxın" if ids else ""), 0)

    # D2 Wayback history
    def wayback(self):
        """#12 Domain history: was this (old) domain parked / for sale or another business until recently?
        An old domain bought for fraud keeps its age, so the age must not count as trust then."""
        d = registrable(self.domain)
        if self.shared():
            self.deep["Wayback tarixçəsi"] = (f"{d} ortaq hostinq platformasıdır: onun tarixçəsi bu sayta aid deyil", 0)
            return
        try:
            j = _cached_json(f"wayback6_{re.sub(r'[^a-z0-9.-]', '_', d)}.json",
                             f"https://web.archive.org/cdx/search/cdx?url={d}&output=json&fl=timestamp,statuscode"
                             f"&filter=statuscode:200&collapse=timestamp:6", timeout=12)
        except Exception as e:
            self.failed.append(f"Wayback Machine ({e})")
            self.deep["Wayback tarixçəsi"] = ("yoxlanıla bilmədi", 0)
            return
        rows = j[1:] if j and j[0] and j[0][0] == "timestamp" else j
        if not rows:
            self.deep["Wayback tarixçəsi"] = ("arxivdə snapshot yoxdur", 0)
            self.data["wayback_first"] = None
            return
        ts = [r[0] for r in rows]
        first_ts = ts[0]
        today = now()

        def months_ago(t_):
            return (today.year - int(t_[:4])) * 12 + today.month - int(t_[4:6])
        older = [x for x in ts if months_ago(x) >= 12]          # a year or more ago
        recent = [x for x in ts if 2 <= months_ago(x) < 12]
        picks = list(dict.fromkeys([first_ts] + older[-1:] + recent[:1]))

        def title_of(t_):
            try:
                _, _, b = http_get(f"https://web.archive.org/web/{t_}id_/http://{d}/", timeout=10, max_bytes=400_000)
            except Exception:
                return t_, None
            tt = re.sub(r"\s+", " ", html.unescape(page_title(b))).strip()[:120]
            parked = bool(PARKED_RE.search(tt) or PARKED_RE.search(b[:20000]) and len(strip_tags(repl="", text=b)) < 6000)
            return t_, (tt, parked)
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=3) as ex:
            titles = dict(ex.map(title_of, picks))
        self._wait("content", "rdap")                # started with them: today's title and the domain age
        cur = self.data.get("title", "")

        def same(tt):
            return same_site_title(tt, cur)
        fmt = lambda t_: f"{t_[:4]}-{t_[4:6]}"
        parts = [f"ilk snapshot: {fmt(first_ts)}; {len(ts)} ay arxivdə"]
        pts = 0
        a_year = older[-1] if older else None
        info = titles.get(a_year) if a_year else None
        gap = (self.data.get("age_days") or 0) > 3 * 365 and not older
        if info:
            tt, parked = info
            parts.append(f"{fmt(a_year)}: «{tt or '—'}»")
            if parked and not PARKED_RE.search(cur):
                pts += 15
                self.data["repurposed"] = "parked"
                self.add(15, f"Domen köhnədir, amma {fmt(a_year)} tarixində satılıq / boş səhifə idi: yaxın vaxtda alınıb "
                             f"(domen yaşı etibar sayılmır)")
            elif tt and cur and not same(tt):
                pts += 10
                self.data["repurposed"] = "other"
                self.add(10, f"Domen {fmt(a_year)} tarixində başqa sayt idi («{tt[:50]}»), indi «{cur[:50]}» "
                             f"(köhnə domen yeni biznesə keçib, domen yaşı etibar sayılmır)")
        elif gap:
            pts += 10
            self.data["repurposed"] = "gap"
            self.add(10, "Domen 3 ildən köhnədir, amma sayt arxivdə yalnız son 1 ildə görünür (domen yaşı etibar sayılmır)")
            parts.append("son 1 ildən əvvəl arxivdə sayt yoxdur")
        if recent and titles.get(recent[0]) and titles[recent[0]][0]:
            parts.append(f"{fmt(recent[0])}: «{titles[recent[0]][0] or '—'}»")
        self.data["wayback_first"] = first_ts
        self.data["wayback_titles"] = {k: v[0] for k, v in titles.items() if v}
        self.deep["Wayback tarixçəsi"] = ("; ".join(parts), pts)

    # D4 App Store
    def appstore(self):
        d = registrable(self.domain)
        label = d.split(".")[0]
        terms = [label]
        t = self.data.get("title", "")
        if t:
            terms.append(re.split(r"[:|\-–]", t)[0].strip())
        found = None
        for term in terms:
            if not term:
                continue
            try:
                j = get_json("https://itunes.apple.com/search?" + urllib.parse.urlencode(
                    {"term": term, "entity": "software", "limit": 15}))
            except Exception as e:
                self.failed.append(f"App Store axtarışı ({e})")
                break
            for app in j.get("results", []):
                su_host = (urllib.parse.urlsplit(app.get("sellerUrl") or "").hostname or "").lower()
                if (su_host and registrable(su_host) == d) or label in app.get("trackName", "").lower().replace(" ", ""):
                    found = app
                    break
            if found:
                break
        if not found:
            self.deep["App Store"] = ("bu domenə aid tətbiq tapılmadı", 0)
            return
        complaints, total = 0, 0
        try:
            r = get_json(f"https://itunes.apple.com/us/rss/customerreviews/page=1/id={found['trackId']}/sortby=mostrecent/json")
            entries = r.get("feed", {}).get("entry", [])
            entries = [e for e in entries if "content" in e]
            total = len(entries)
            for e in entries:
                text = e.get("title", {}).get("label", "") + " " + e.get("content", {}).get("label", "")
                if REVIEW_COMPLAINT.search(text):
                    complaints += 1
        except Exception:
            pass
        seller_host = (urllib.parse.urlsplit(found.get("sellerUrl") or "").hostname or "").lower()
        seller_match = bool(seller_host) and registrable(seller_host) == d and not self.shared()
        pts = -15 if seller_match else 0
        if seller_match:
            self.add(-15, f"App Store-da rəsmi tətbiq var: \"{found['trackName']}\" (satıcı: {found.get('sellerName')})")
        self.data["company_from_app"] = found.get("sellerName")
        self.data["app"] = {"name": found.get("trackName"), "seller": found.get("sellerName"),
                            "rating": found.get("averageUserRating"), "count": found.get("userRatingCount", 0),
                            "official": seller_match, "id": found.get("trackId")}
        if seller_match and found.get("trackId"):
            try:
                self.data["app"]["iap"] = appstore_iap(found["trackId"])
            except Exception as e:
                self.failed.append(f"App Store qiymətləri ({e})")
        rating = found.get("averageUserRating")
        txt = (f"\"{found['trackName']}\", satıcı: {found.get('sellerName')}, reytinq: "
               f"{rating:.1f} ({found.get('userRatingCount', 0)} rəy), buraxılış: {found.get('releaseDate', '')[:10]}"
               if rating else f"\"{found['trackName']}\", satıcı: {found.get('sellerName')}")
        if total:
            txt += f"; son {total} ABŞ rəyindən {complaints} ədədi ödəniş/ləğv şikayətidir"
            if complaints / total >= 0.25:
                self.dispute_signals.append(f"App Store rəyləri: {complaints}/{total} ödəniş, ləğv, refund şikayətidir")
        self.deep["App Store"] = (txt, pts)

    # Google Play (Android) — public store pages, read only
    def googleplay(self):
        d = registrable(self.domain)
        label = d.split(".")[0]
        terms = [label]
        title = self.data.get("title", "")
        if title:
            terms.append(re.split(r"[:|\-–]", title)[0].strip())
        found = None
        for term in dict.fromkeys(x for x in terms if x):
            try:
                st, _, page = http_get("https://play.google.com/store/search?" + urllib.parse.urlencode(
                    {"q": term, "c": "apps", "hl": "en", "gl": "US"}), timeout=12)
            except Exception as e:
                self.failed.append(f"Google Play axtarışı ({e})")
                break
            ids = list(dict.fromkeys(re.findall(r"/store/apps/details\?id=([\w.]+)", page)))[:4]
            for app_id in ids:
                try:
                    st, _, ap = http_get(f"https://play.google.com/store/apps/details?id={app_id}&hl=en&gl=US", timeout=12)
                except Exception:
                    continue
                if st != 200:
                    continue
                site = re.search(r'aria-label="Website (https?://[^" ]+)', ap)
                site_host = (urllib.parse.urlparse(site.group(1)).hostname or "") if site else ""
                official = (registrable(site_host) == d and not self.shared()) if site_host else False
                if not official and label not in app_id.lower().split("."):
                    continue
                name = re.search(r"<title[^>]*>(.*?)( - Apps on Google Play)?</title>", ap, re.S)
                dev = re.search(r'"author":\{[^}]*"name":"([^"]+)"', ap)
                rating = re.search(r'"ratingValue":"([\d.]+)"', ap)
                count = re.search(r'"ratingCount":"(\d+)"', ap)
                installs = re.search(r"([\d,.]+[KMB]?\+)\s*</div>\s*<div[^>]*>\s*Downloads", ap)
                found = {"id": app_id, "name": html.unescape(name.group(1)).strip() if name else app_id,
                         "developer": html.unescape(dev.group(1)) if dev else "",
                         "rating": float(rating.group(1)) if rating else None,
                         "count": int(count.group(1)) if count else 0,
                         "installs": installs.group(1) if installs else "", "website": site_host,
                         "official": official}
                self.data["gplay_html"] = ap
                break
            if found:
                break
        if not found:
            self.deep["Google Play"] = ("bu domenə aid Android tətbiqi tapılmadı", 0)
            return
        self.data["gplay"] = found
        pts = 0
        if found["official"]:
            if (self.data.get("app") or {}).get("official"):
                pts = -5
                self.add(-5, f"Google Play-də də rəsmi tətbiq var: \"{found['name']}\" ({found['installs']} yükləmə)")
            else:
                pts = -15
                self.add(-15, f"Google Play-də rəsmi tətbiq var: \"{found['name']}\" (tərtibatçı: {found['developer']})")
        r = f"{found['rating']:.1f}★ ({found['count']:,} rəy)" if found.get("rating") else ""
        self.deep["Google Play"] = (f"\"{found['name']}\", tərtibatçı: {found['developer']} {r}, "
                                    f"{found['installs']} yükləmə" + ("" if found["official"] else
                                    " — sayt linki bu domenə uyğun deyil"), pts)

    # D3 company (links for manual registry check)
    def company(self):
        comps = self.data.get("companies", [])
        app_c = self.data.get("company_from_app")
        if app_c and app_c not in comps:
            comps = comps + [app_c]
        self.data["companies"] = comps
        countries = self.data.get("countries", [])
        txt = ("şirkət: " + ", ".join(comps[:3])) if comps else "saytda hüquqi şirkət adı tapılmadı"
        if countries:
            txt += f"; ölkə: {', '.join(countries)}"
        txt += " — reyestrdə əl ilə təsdiqləyin (linklər aşağıda)"
        self.deep["Şirkət reyestri"] = (txt, 0)

    # ---------------------------------------------------------------- Cloudflare (Radar + URL Scanner)
    def cf_radar(self):
        if not cf.enabled():
            return
        try:
            r = cf.radar_domain(registrable(self.domain))
        except Exception as e:
            self.failed.append(f"Cloudflare Radar ({str(e)[:70]})")
            return
        self.data["cf_radar"] = r
        bad = [c for c in r["categories"] if re.search(r"phish|malware|spyware|command and control|botnet|"
                                                       r"crypto ?min|spam|security (risk|threat)", c, re.I)]
        pts = 0
        if bad:
            pts = 30
            self.add(30, f"Cloudflare Radar domeni təhlükəli kateqoriyaya salıb: {', '.join(bad)}")
        try:
            bucket = int(r.get("bucket") or 0)
        except ValueError:
            bucket = 0
        if (r.get("rank") or (bucket and bucket <= 100_000)) and self.shared():
            self.notes.append("Cloudflare Radar reytinqi platformanındır (paylaşılan hostinq), bal verilmədi.")
        elif r.get("rank") or (bucket and bucket <= 100_000):
            if not bad:
                pts -= 10
                self.add(-10, f"Cloudflare Radar: dünyanın ən populyar {r.get('rank') or bucket:,} saytı arasındadır")
        rank_txt = (f"top {r['rank']}" if r.get("rank") else f"top {bucket:,}" if bucket else "reytinqdə yoxdur")
        cats = ", ".join(r["categories"]) or "kateqoriya yoxdur"
        self.deep["Cloudflare Radar"] = (f"{rank_txt}; {cats}", pts)

    def cf_scan(self):
        """Cloudflare opens the site on its own servers (works even when the bank's DNS blocks it)."""
        if not cf.enabled():
            return
        d = self.data
        dom_ = registrable(self.domain)
        self._wait("urlscan", "feeds", "cf_radar", "abusech", "gsb", "otx")   # their points count below
        unreadable = d.get("_blocked") or not (d.get("html") or "").strip()
        suspicious = unreadable or sum(p for p, _ in self.findings) >= 30
        try:
            old = cf.search(dom_)
        except Exception as e:
            self.failed.append(f"Cloudflare URL Scanner axtarışı ({str(e)[:70]})")
            old = []
        me = self.domain.lower().removeprefix("www.")
        old = [s_ for s_ in old if (s_.get("host") or "").removeprefix("www.") == me]   # only scans of this exact site
        fresh = [s for s in old if s["time"] and (now() - parse_date(s["time"])).days <= 7] if old else []
        sid, how = (fresh[0]["id"], "son 7 gündəki skan") if fresh else (None, "")
        why_none = "sayt şübhəli görünmədi, yeni skan göndərilmədi"
        if not sid and suspicious:
            try:
                sid, how = cf.submit(f"https://{self.domain}/"), "yeni skan (unlisted)"
            except cf.CFError as e:
                if e.status == 409 and old:                       # recently scanned: take the newest one
                    sid, how = old[0]["id"], "son skan"
                elif e.status == 429:
                    why_none = "Cloudflare skan limiti doldu (pulsuz hesab) — bir neçə dəqiqə sonra yenidən yoxlayın"
                    self.failed.append("Cloudflare skan limiti doldu (429)")
                else:
                    self.failed.append(f"Cloudflare URL Scanner skanı ({str(e)[:70]})")
        if not sid and old:
            sid, how = old[0]["id"], "köhnə skan"
        if not sid:
            self.deep["Cloudflare URL Scanner"] = (f"skan yoxdur ({why_none})", 0)
            return
        try:
            res = cf.result(sid, wait=40, cancel=self.cancel)
        except Exception as e:
            self.failed.append(f"Cloudflare URL Scanner nəticəsi ({str(e)[:70]})")
            return
        if not res:
            self.deep["Cloudflare URL Scanner"] = (f"skan 40 saniyədə bitmədi ({how})", 0)
            return
        page = res.get("page") or {}
        task = res.get("task") or {}
        ov = (res.get("verdicts") or {}).get("overall") or {}
        try:                                          # Cloudflare gives UTC; show local time
            local = parse_date(task.get("time")).astimezone().strftime("%Y-%m-%d %H:%M")
        except Exception:
            local = (task.get("time") or "")[:16].replace("T", " ")
        info = {"id": sid, "how": how, "time": local,
                "malicious": bool(ov.get("malicious")), "categories": ov.get("categories") or [],
                "ip": page.get("ip"), "asn": page.get("asnname") or page.get("asn"), "country": page.get("country"),
                "final_url": page.get("url"), "title": page.get("title"), "status": page.get("status"),
                "success": task.get("success", True)}
        d["cf_scan"] = info
        if info["ip"] and info["ip"] not in SINKHOLE_IPS:
            ips = d.setdefault("urlscan_ips", [])
            if info["ip"] not in [ip for ip, _ in ips]:
                ips.insert(0, (info["ip"], info["asn"] or ""))
        pts = 0
        if info["malicious"]:
            pts = 30
            self.add(30, "Cloudflare URL Scanner saytı zərərli (malicious) sayıb" +
                     (f": {', '.join(info['categories'])}" if info["categories"] else ""))
        final_host = urllib.parse.urlparse(info["final_url"] or "").hostname or ""
        if final_host and registrable(final_host) != dom_:
            info["redirect"] = final_host
        if unreadable and info["success"]:
            try:
                d["cf_dom"] = cf.dom(sid)
            except Exception as e:
                if "not available" in str(e).lower():
                    info["no_dom"] = True                 # free Cloudflare plan: no page code, screenshot only
            if not d.get("screenshot"):
                try:
                    import tempfile
                    d["screenshot"] = cf.screenshot(sid, Path(tempfile.gettempdir()) / f"mc_cf_{dom_}.png")
                except Exception:
                    pass
        if not info["success"] and not info["malicious"]:
            self.deep["Cloudflare URL Scanner"] = (f"Cloudflare da saytı aça bilmədi (domen yoxdur və ya bağlıdır) · "
                                                   f"{how}, {info['time']}", 0)
            return
        txt = (f"{'⛔ MALICIOUS' if info['malicious'] else 'zərərli sayılmayıb'} · {how}, {info['time']}"
               + (f" · IP {info['ip']} ({info['asn']}, {info['country']})" if info["ip"] else "")
               + (f" · yönləndirir: {info['redirect']}" if info.get("redirect") else "")
               + (f" · başlıq: \"{info['title'][:60]}\"" if info.get("title") else "")
               + (" · səhifə kodu pulsuz hesabda verilmir (yalnız screenshot)" if info.get("no_dom") else ""))
        self.deep["Cloudflare URL Scanner"] = (txt, pts)

    # ------------------------------------------------------------ threat intel APIs (free keys)
    def abusech(self):
        """URLhaus (malicious URLs, Spamhaus/SURBL) + ThreatFox (phishing / malware infrastructure)."""
        if not apikeys.get("abusech"):
            return
        reg = registrable(self.domain)
        if any(reg in doms for doms in OFFICIAL_SITES.values()):
            self.deep["Təhdid bazaları (abuse.ch)"] = ("rəsmi bank / brend saytıdır, yoxlanmadı", 0)
            return
        parts, pts = [], 0
        try:
            j = apikeys.urlhaus_host(reg)
            n = int((j or {}).get("url_count") or 0) if isinstance(j, dict) else 0
            if n > 100:                                  # big platform (hosting, file sharing): info only
                parts.append(f"URLhaus: {n} URL — paylaşılan platformadır, bal verilmədi")
            elif n:
                online = sum(1 for u in j.get("urls", []) if u.get("url_status") == "online")
                parts.append(f"URLhaus: {n} zərərli URL (indi aktiv: {online})")
                pts += 30
                self.add(30, f"URLhaus bazasında bu domendə {n} zərərli URL var (aktiv: {online})")
            bl = (j or {}).get("blacklists") or {} if isinstance(j, dict) else {}
            listed = [f"{k.replace('_', ' ').upper()}: {v}" for k, v in bl.items() if v and v != "not listed"]
            if listed and n <= 100:
                parts.append("blok siyahısı: " + ", ".join(listed))
                if pts < 30:
                    pts = 30
                    self.add(30, "Domen blok siyahısındadır: " + ", ".join(listed))
            if not n and not listed:
                parts.append("URLhaus: tapılmadı")
            self.data.setdefault("rep_sources", []).append("URLhaus")
        except Exception as e:
            self.failed.append(f"URLhaus ({e})"[:120])
        try:
            j = apikeys.threatfox_search(reg)
            hits = []
            if isinstance(j, dict) and j.get("query_status") == "ok":
                for it in j.get("data") or []:
                    ioc = str(it.get("ioc", "")).lower()
                    host = urllib.parse.urlparse(ioc if "://" in ioc else "//" + ioc).hostname or ""
                    if host and registrable(host) == reg:
                        hits.append(f"{it.get('threat_type_desc') or it.get('threat_type')}"
                                    f"{' (' + it['malware_printable'] + ')' if it.get('malware_printable') else ''}")
            if hits:
                kinds = sorted(set(hits))[:3]
                parts.append("ThreatFox: " + "; ".join(kinds))
                pts += 40
                self.add(40, "ThreatFox bazasında bu domen təhdid göstəricisi (IOC) kimi qeydə alınıb: " + "; ".join(kinds))
            else:
                parts.append("ThreatFox: tapılmadı")
            if isinstance(j, dict) and j.get("query_status") in ("ok", "no_result"):
                self.data.setdefault("rep_sources", []).append("ThreatFox")
        except Exception as e:
            self.failed.append(f"ThreatFox ({e})"[:120])
        self.data["abusech_bad"] = pts > 0
        if pts:
            self.data["urlscan_bad"] = True               # no "old clean domain" bonus
        self.deep["Təhdid bazaları (abuse.ch)"] = ("; ".join(parts) or "yoxlanmadı", pts)

    def gsb(self):
        """Google Safe Browsing: is the site on Google's phishing / malware list (the red Chrome warning)?"""
        if not apikeys.get("gsb"):
            return
        d = self.domain
        urls = [f"http://{d}/", f"https://{d}/"]
        if getattr(self, "path", None):        # the exact page too, but only host + path: no query, no user@,
            urls.append(f"http://{d}{self.path}")     # so no e-mail or token from the pasted URL leaves the bank
        try:
            matches = apikeys.gsb_lookup(urls)
        except Exception as e:
            self.failed.append(f"Google Safe Browsing ({e})"[:120])
            return
        self.data.setdefault("rep_sources", []).append("Google Safe Browsing")
        names = {"SOCIAL_ENGINEERING": "phishing (aldadıcı sayt)", "MALWARE": "zərərli proqram (malware)",
                 "UNWANTED_SOFTWARE": "arzuolunmaz proqram", "POTENTIALLY_HARMFUL_APPLICATION": "zərərli tətbiq"}
        kinds = sorted({names.get(m.get("threatType"), m.get("threatType", "?")) for m in matches})
        if kinds:
            self.add(40, "Google Safe Browsing bu saytı təhlükəli kimi siyahıya alıb: " + ", ".join(kinds))
            self.data["urlscan_bad"] = True               # no "old clean domain" bonus
            self.data["gsb_bad"] = True
            self.deep["Google Safe Browsing"] = ("siyahıdadır: " + ", ".join(kinds) + " (Chrome xəbərdarlıq göstərir)", 40)
        else:
            self.deep["Google Safe Browsing"] = ("siyahıda yoxdur", 0)

    def otx(self):
        """AlienVault OTX: community threat reports (pulses) that list this domain."""
        if not apikeys.get("otx"):
            return
        reg = registrable(self.domain)
        if any(reg in doms for doms in OFFICIAL_SITES.values()):
            self.deep["AlienVault OTX"] = ("rəsmi bank / brend saytıdır, yoxlanmadı", 0)
            return
        try:
            j = apikeys.otx_domain(reg)
        except Exception as e:
            self.failed.append(f"AlienVault OTX ({e})"[:120])
            return
        if not isinstance(j, dict):
            return
        self.data.setdefault("rep_sources", []).append("AlienVault OTX")
        info = j.get("pulse_info") or {}
        n = int(info.get("count") or 0)
        pulses = info.get("pulses") or []
        allow = [v.get("name") or v.get("source") for v in (j.get("validation") or []) if isinstance(v, dict)]
        tags = sorted({str(t).lower() for p in pulses for t in (p.get("tags") or [])})
        phishy = [t for t in tags if any(k in t for k in ("phish", "scam", "fraud", "carding", "skimm", "fake"))]
        names = "; ".join(str(p.get("name", ""))[:60] for p in pulses[:2])
        self._wait("feeds")                             # the popular-sites list is loaded there
        if not n:
            self.deep["AlienVault OTX"] = ("təhdid hesabatı yoxdur", 0)
        elif known_good(self.domain):                   # temu.com: named in reports about scams that imitate it
            self.deep["AlienVault OTX"] = (f"{n} hesabatda adı keçir, amma dünyanın ən populyar saytlarındandır "
                                           "(adətən onu təqlid edən kampaniyalarda çəkilir) — bal verilmədi", 0)
        elif allow:                                         # popular / allow-listed domain: info only
            self.deep["AlienVault OTX"] = (f"{n} hesabatda adı keçir, amma domen etibarlı siyahıdadır "
                                           f"({', '.join(map(str, allow[:2]))}) — bal verilmədi", 0)
        elif n > 50:                                        # shared platform mentioned everywhere
            self.deep["AlienVault OTX"] = (f"{n} hesabatda adı keçir — böyük / paylaşılan platformadır, bal verilmədi", 0)
        else:
            # one community report is a weak signal: big IOC dumps often list ordinary domains too
            if n == 1:
                pts = 10 if phishy else 5
            elif n <= 3:
                pts = 20 if phishy else 10
            else:
                pts = 30 if phishy else 15
            what = f"phishing / fraud teqləri: {', '.join(phishy[:3])}" if phishy else "zərərli infrastruktur kimi"
            weak = " — tək hesabat, zəif siqnal: hesabatı açıb baxın" if n == 1 else ""
            self.add(pts, f"AlienVault OTX-də {n} təhdid hesabatında qeyd olunub ({what}){weak}")
            if n >= 2:
                self.data["urlscan_bad"] = True
                self.data["otx_bad"] = True
            self.deep["AlienVault OTX"] = (f"{n} təhdid hesabatı ({what}): {names}{weak}", pts)

    def ipintel(self):
        """The site's IP: AbuseIPDB reports (key) + Shodan InternetDB open ports / tags (no key)."""
        d = self.data
        ips = [ip for ip in d.get("dns", {}).get("A", []) if ip not in SINKHOLE_IPS]
        if d.get("sinkhole") or not ips:
            ips = [ip for ip, _ in d.get("urlscan_ips", [])]
        if not ips:
            return
        ip = ips[0]
        net = d.get("network") or {}
        blob = f"{net.get('name', '')} {net.get('org', '')}".lower()
        if any(s in blob for s in SHARED_NETS):
            self.deep["IP reputasiyası"] = (f"{ip}: paylaşılan CDN / platforma ({net.get('org') or net.get('name')}), "
                                            "IP reputasiyası sayta aid deyil", 0)
            return
        parts, pts = [], 0
        if apikeys.get("abuseipdb"):
            try:
                a = apikeys.abuseipdb_check(ip)
                sc, rep_n = int(a.get("abuseConfidenceScore") or 0), int(a.get("totalReports") or 0)
                parts.append(f"AbuseIPDB: risk {sc}%, {rep_n} şikayət" + (f", {a['usageType']}" if a.get("usageType") else "")
                             + (", Tor" if a.get("isTor") else ""))
                d["abuseipdb"] = {"score": sc, "reports": rep_n}
                if sc >= 50:
                    pts += 20
                    self.add(20, f"Saytın IP-si ({ip}) AbuseIPDB-də yüksək riskli: {sc}%, {rep_n} şikayət")
                elif sc >= 10 and rep_n >= 5:
                    pts += 10
                    self.add(10, f"Saytın IP-si ({ip}) haqqında AbuseIPDB-də {rep_n} şikayət var")
                if a.get("isTor"):
                    pts += 10
                    self.add(10, f"Sayt Tor çıxış nöqtəsində yerləşir ({ip})")
            except Exception as e:
                self.failed.append(f"AbuseIPDB ({e})"[:120])
        try:
            s = apikeys.internetdb(ip)
            if s:
                ports = s.get("ports") or []
                tags = s.get("tags") or []
                vulns = s.get("vulns") or []
                names = s.get("hostnames") or []
                parts.append(f"Shodan: portlar {', '.join(map(str, ports[:8])) or '—'}"
                             + (f"; teqlər: {', '.join(tags)}" if tags else "")
                             + (f"; {len(vulns)} məlum zəiflik" if vulns else "")
                             + (f"; bu IP-də {len(names)} ad" if len(names) > 1 else ""))
                bad_tags = [t for t in tags if t in ("malware", "c2", "compromised", "botnet")]
                if bad_tags:
                    pts += 20
                    self.add(20, f"Shodan IP-ni '{', '.join(bad_tags)}' kimi işarələyib ({ip})")
                d["internetdb"] = {"ports": ports, "tags": tags, "vulns": len(vulns)}
            else:
                parts.append("Shodan: məlumat yoxdur")
        except apikeys.Blocked:
            parts.append("Shodan: bank şəbəkəsində bloklanıb")
        except Exception as e:
            self.failed.append(f"Shodan InternetDB ({e})"[:120])
        if parts:
            self.deep["IP reputasiyası"] = (f"{ip} — " + "; ".join(parts), pts)

    def cf_followup(self):
        """When the site could not be opened from the bank: check Cloudflare's copy of the page."""
        d = self.data
        dom_, where = d.get("cf_dom"), "Cloudflare skanı"
        unreadable = d.get("_blocked") or not (d.get("html") or "").strip()
        if not dom_ and unreadable and apikeys.get("urlscan"):
            for uuid in d.get("urlscan_scans", [])[:3]:      # newest first; read only, no new scan
                try:
                    dom_ = apikeys.urlscan_dom(uuid)
                except Exception:
                    continue
                if dom_ and len(dom_) > 200:
                    where = "urlscan skanı"
                    d["us_dom_scan"] = uuid
                    break
                dom_ = None
        if not dom_:
            return
        self._scan_dom(dom_, where)
        self.kit(pages=[(f"https://{self.domain}/", dom_)])
        if d.get("kit") is not None:
            d["kit_source"] = f"{where}ndan"

    # ---------------------------------------------------------------- shared: the site's own JS bundles
    def _site_js(self, pages):
        """Downloads the site's own JavaScript files once (read as text, never executed). Returns (text, urls)."""
        with self._js_lock:
            if "js_text" in self.data:
                return self.data["js_text"], self.data["js_bundles"]
            bundles, parts, hashes = [], [], {}
            for url, b in pages:
                for s in re.findall(r"<script[^<>]{1,2000}?src=[\"']([^\"']+)[\"']", b or "", re.I):
                    full = urllib.parse.urljoin(url, s)
                    host = urllib.parse.urlparse(full).hostname or ""
                    if registrable(host) == registrable(self.domain) and full not in bundles:
                        bundles.append(full)

            def one(js):
                try:
                    st, _, body = http_get(js, timeout=10)
                    return js, (body if st == 200 else "")
                except Exception:
                    return js, ""
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=8) as pool:
                for js, body in pool.map(one, bundles[:14]):
                    if body:
                        parts.append(body[:3_000_000])
                        if len(body) > 2000:            # tiny files are too generic to pivot on
                            hashes[js] = hashlib.sha256(body.encode("utf-8", "surrogateescape")).hexdigest()
            self.data["js_text"] = "\n".join(parts)
            self.data["js_bundles"] = bundles
            self.data["js_hashes"] = hashes
            return self.data["js_text"], bundles

    # ---------------------------------------------------------------- phishing kit traces
    def _kit_add(self, points, text):
        """kit() runs twice (own pages, then Cloudflare / urlscan pages): the same trace is counted once."""
        keys = self.data.setdefault("kit_keys", set())
        key = re.sub(r"\W+", " ", str(text)).strip().lower()[:60]
        if key in keys:
            return
        keys.add(key)
        self.add(points, text)

    def kit(self, pages=None):
        d = self.data
        base = d.get("final_url", f"https://{self.domain}/")
        pages = pages or d.get("pay_pages") or [(base, d.get("html", "")), (base, d.get("dom", ""))]
        src = "\n".join(b or "" for _, b in pages)
        if not src.strip():
            self.rows["Phishing kit izləri"] = ("sayt açılmadı, yoxlanmadı", 0)
            return
        js, _ = self._site_js(pages)
        code = src + "\n" + js
        form = bool(d.get("own_card_form") or "card_otp" in d.get("counted", set())
                    or re.search(r"type=[\"']password", src, re.I))
        what_form = "kart" if d.get("own_card_form") or "card_otp" in d.get("counted", set()) else "login/parol"
        found, pts = [], 0
        tok = TG_TOKEN_RE.search(code)
        if tok or TG_API_RE.search(code):
            label = f"bot id {tok.group(1)[:4]}…, token gizlədildi" if tok else "Telegram Bot API"
            found.append(f"Telegram ({label})" if tok else label)
            if form:
                pts += 40
                self._kit_add(40, f"Saytın kodu məlumatı birbaşa Telegram-a göndərir ({label}) və saytda {what_form} "
                             f"forması var (phishing kit əlaməti: oğurlanan məlumat Telegram-a gedir)")
            else:
                pts += 15
                self._kit_add(15, f"Saytın kodu məlumatı brauzerdən birbaşa Telegram-a göndərir ({label}) "
                             f"(kiçik mağazalar bundan sifariş bildirişi üçün də istifadə edir)")
        if DISCORD_RE.search(code):
            found.append("Discord webhook")
            p = 40 if form else 15
            pts += p
            self._kit_add(p, "Saytın kodu məlumatı Discord webhook-a göndərir" +
                     (f" və saytda {what_form} forması var (phishing kit əlaməti)" if form else ""))
        ex = [name for rx, name in EXFIL_SERVICES if re.search(rx, code, re.I)]
        if ex:
            found.append("forma məlumatı xarici servisə: " + ", ".join(ex))
            if form:
                pts += 25
                self._kit_add(25, f"{what_form.capitalize()} forması məlumatı öz serverinə yox, xarici servisə göndərir: "
                             f"{', '.join(ex)}")
        away = {w: h for u, b in pages for w, h in foreign_forms(b, u)}
        for what, host in away.items():
            found.append(f"{what} forması başqa sayta göndərir: {host}")
            p = 10 if what == "parol" else 25
            pts += p
            self._kit_add(p, f"{what.capitalize()} istəyən forma məlumatı başqa sayta göndərir: {host}")
        if any(seed_form(b) for _, b in pages):
            found.append("kripto cüzdanın bərpa sözlərini istəyir")
            pts += 40
            self._kit_add(40, "Səhifə kripto cüzdanın bərpa sözlərini (seed phrase) istəyir: həqiqi xidmət bunu heç vaxt istəmir")
        php = KIT_PHP_RE.search(src)
        if php:
            found.append(f"forma {php.group(1)}.php faylına göndərilir")
            if d.get("own_card_form"):
                pts += 15
                self._kit_add(15, f"Kart forması {php.group(1)}.php faylına göndərilir (phishing kit-lərdə tipik ad)")
        bot = antibot_hit(code)
        if bot:
            found.append(f"antibot / skaner bloklama kodu (\"{bot.group(0)}\")")
            pts += 15
            self._kit_add(5 if re.match(r"isbot", bot.group(0), re.I) else 15, f"Saytda bot və təhlükəsizlik skanerlərini bloklayan kod var (\"{bot.group(0)}\") — "
                         f"phishing kit-lərdə tipikdir")
        geo = GEOIP_RE.search(code)
        if geo:
            found.append(f"ziyarətçinin IP/ölkəsini öyrənir ({geo.group(0).split('/')[0]})")
        if OPENDIR_RE.search(src):
            found.append("açıq qovluq siyahısı (Index of /)")
            pts += 10
            self._kit_add(10, "Saytda açıq qovluq siyahısı (Index of /) görünür")
        d["kit"] = found
        self.rows["Phishing kit izləri"] = ("; ".join(found) if found else "tapılmadı", pts)

    # ---------------------------------------------------------------- linked sites (same network)
    def linked(self):
        d = self.data
        me = registrable(self.domain)
        links = {}                                           # domain -> set(reasons)

        def put(dom, why):
            dom = registrable((dom or "").lower().lstrip("*.").strip("."))
            if dom and dom != me and "." in dom:
                links.setdefault(dom, set()).add(why)
        # 1) same SSL certificate (crt.sh names that are not this domain)
        for n in d.get("crt_names", []):
            put(n, "eyni SSL sertifikatı")
        # 2) same IP (only when the IP is not a big shared CDN / hosting platform)
        net = d.get("network") or {}
        live = [ip for ip in (d.get("dns") or {}).get("A", []) if ip not in SINKHOLE_IPS][:2]
        cand = [(ip, f"{net.get('name', '')} {net.get('org', '')}") for ip in live]
        if not cand:                                  # blocked by the bank's DNS or dead: urlscan history
            cand = list(d.get("urlscan_ips", []))[:2]
        notes, malicious = [], set()
        queries = []
        for ip, owner in cand:
            if any(s in (owner or "").lower() for s in SHARED_NETS):
                notes.append(f"IP {ip} ortaq platformadadır ({owner.strip()[:40]}): IP ilə axtarılmadı")
            else:
                queries.append((f'page.ip:"{ip}"', "eyni IP " + ip))
        # 3) the same JavaScript file (identical code = same kit / same developer)
        for js, h in list((d.get("js_hashes") or {}).items())[:3]:
            queries.append((f"hash:{h}", "eyni JS fayl (" + js.rsplit("/", 1)[-1][:40] + ")"))
        if d.get("favicon_hash") and d["favicon_hash"] not in official_favicons():
            queries.append((f"hash:{d['favicon_hash']}", "eyni ikon (favicon)"))   # same logo on another domain

        def search(q):
            try:
                return q, get_json("https://urlscan.io/api/v1/search/?" + urllib.parse.urlencode({"q": q[0], "size": 100}),
                                   timeout=15, extra=apikeys.urlscan_headers())
            except Exception as e:
                return q, {"error": str(e)}
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=4) as pool:
            for (q, why), j in pool.map(search, queries):
                if "error" in j:
                    self.failed.append(f"urlscan şəbəkə axtarışı ({j['error'][:60]})")
                    continue
                doms = {registrable((r.get("page") or {}).get("domain", "") or "") for r in j.get("results", [])}
                doms.discard(me)
                doms.discard("")
                if len(doms) > 40:                           # shared hosting or a common library: not a real link
                    notes.append(f"{why}: {len(doms)}+ sayt (ortaq hosting / kitabxana), nəzərə alınmadı")
                    continue
                for r in j.get("results", []):
                    dom = registrable((r.get("page") or {}).get("domain", "") or "")
                    if dom and dom != me:
                        put(dom, why)
                        if (r.get("verdicts") or {}).get("malicious"):
                            malicious.add(dom)
        verdicts = {}
        try:                                               # the team's own history: same payment account, tracker, e-mail
            from tools import team_links
            for r in team_links(self, limit=15):
                for w in r["why"]:
                    put(r["domain"], "tarixçə: " + w)
                verdicts[registrable(r["domain"])] = r.get("verdict") or ""
        except Exception:
            pass
        if not links:
            self.deep["Bağlı saytlar (şəbəkə)"] = ("eyni SSL / IP / JS kodu ilə başqa sayt tapılmadı" +
                                                   (" · " + "; ".join(notes) if notes else ""), 0)
            d["linked"] = []
            return
        sets = feed_sets()
        brand_words = {w for v in BRANDS for w in re.split(r"[^a-z0-9]+", v.lower()) if len(w) >= 4} | BAIT_WORDS
        rows = []
        for dom, why in links.items():
            feed = next((f for f, s in sets.items() if f not in SOFT_FEEDS and dom in s), None)
            bait = any(w in re.split(r"[.\-]", dom) for w in brand_words)
            v = verdicts.get(dom, "")
            rows.append({"domain": dom, "why": sorted(why), "feed": feed, "malicious": dom in malicious, "bait": bait,
                         "verdict": v, "team_bad": v.startswith("❌")})
        rows.sort(key=lambda r: (not (r["feed"] or r["malicious"] or r["team_bad"]), not r["bait"], r["domain"]))
        d["linked"] = rows[:30]
        bad = [r for r in rows if r["feed"] or r["malicious"] or r["team_bad"]]
        own = registrable(self.domain).split(".")[0]    # login--binance.com next to an old binance.com is its own
        own = own if len(own) >= 5 and (d.get("age_days") or 0) > 2 * 365 else None
        baity = [r for r in rows if r["bait"] and r not in bad and not (own and own in r["domain"])]
        pts = 0
        if bad:
            pts += 25
            self.add(25, f"Bu saytla eyni şəbəkədə (SSL / IP / JS / ödəniş hesabı) phishing domenləri var: "
                         f"{', '.join(r['domain'] for r in bad[:5])}")
        if len(baity) >= 2:
            pts += 15
            self.add(15, f"Eyni şəbəkədə brend / tələ sözlü domenlər: {', '.join(r['domain'] for r in baity[:5])}")
        txt = f"{len(rows)} bağlı domen" + (f", {len(bad)} phishing" if bad else "") + ": " + \
              ", ".join(f"{r['domain']} ({r['why'][0]})" for r in rows[:6]) + ("…" if len(rows) > 6 else "")
        if notes:
            txt += " · " + "; ".join(notes)
        self.deep["Bağlı saytlar (şəbəkə)"] = (txt, pts)

    def address(self):
        """#5 The postal address on the site, checked on OpenStreetMap (Nominatim). Only the public address goes out."""
        d = self.data
        raw = (d.get("html") or "") + "\n" + (d.get("legal_raw") or "") + "\n" + (d.get("dom") or "")
        addrs = extract_addresses(raw, d.get("all_text") or "")
        if not addrs:
            self.deep["Ünvan (OpenStreetMap)"] = ("saytda poçt ünvanı tapılmadı", 0)
            d["address"] = None
            return
        a = addrs[0]
        res = None
        parts_ = [x.strip() for x in a.split(",") if x.strip() and not re.match(
            r"(?:suite|unit|floor|fl\.?|office|apt\.?|room|level|building|\d+(?:st|nd|rd|th) floor)\b", x.strip(), re.I)
            and not CO_SUFFIX.search(x)]                       # map search knows streets, not suites or company names
        queries = list(dict.fromkeys([", ".join(parts_), ", ".join(parts_[1:]), ", ".join(parts_[-3:])]))
        level = 0
        for level, q in enumerate([x for x in queries if len(x) >= 6][:3]):   # whole address, then less and less
            try:
                j = get_json("https://nominatim.openstreetmap.org/search?" + urllib.parse.urlencode(
                    {"q": q, "format": "jsonv2", "limit": 1, "addressdetails": 1}), timeout=12, extra=NOMINATIM_UA)
            except Exception as e:
                self.failed.append(f"OpenStreetMap ({str(e)[:50]})")
                self.deep["Ünvan (OpenStreetMap)"] = (f"ünvan: {a} — xəritədə yoxlanıla bilmədi", 0)
                d["address"] = {"text": a}
                return
            if j:
                res = j[0]
                break
            time.sleep(1.1)                                    # Nominatim: at most 1 request a second
        pts, notes = 0, []
        virt = VIRTUAL_OFFICE_RE.search(a)
        if virt:
            pts += 5
            notes.append(f"virtual ofis / qeydiyyat agenti ünvanı ola bilər («{virt.group(0)}»)")
            self.add(5, f"Saytdakı ünvan virtual ofis və ya qeydiyyat agenti ünvanına bənzəyir («{virt.group(0)}»)")
        if not res:
            pts += 5
            self.add(5, f"Saytdakı ünvan xəritədə tapılmadı: {a[:45]}")
            txt = f"ünvan: {a} — OpenStreetMap-də tapılmadı"
            d["address"] = {"text": a, "found": False}
        else:
            cc = ((res.get("address") or {}).get("country_code") or "").upper()
            country = (res.get("address") or {}).get("country", "")
            kind = f"{res.get('category') or res.get('class', '')}/{res.get('type', '')}"
            txt = f"ünvan: {a} — xəritədə var: {country or cc} ({kind})" if level == 0 else \
                f"ünvan: {a} — tam ünvan xəritədə yoxdur, yalnız şəhər / poçt kodu tapıldı: {country or cc}"
            d["address"] = {"text": a, "found": True, "cc": cc, "country": country, "lat": res.get("lat"),
                            "lon": res.get("lon"), "kind": kind}
            claimed = {x.upper() for x in [(d.get("vat") or {}).get("cc", "")] if x}
            claimed |= {c.upper() for c in d.get("company_cc", []) if c}
            if claimed and cc and cc not in claimed and not (cc == "GB" and "UK" in claimed):
                pts += 5
                notes.append(f"ünvanın ölkəsi ({cc}) şirkətin qeydiyyat ölkəsi ilə ({', '.join(sorted(claimed))}) uyğun deyil")
                self.add(5, f"Saytdakı ünvanın ölkəsi ({cc}) şirkətin qeydiyyat ölkəsindən fərqlidir")
        if len(addrs) > 1:
            notes.append("başqa ünvanlar: " + " | ".join(x[:60] for x in addrs[1:3]))
        self.deep["Ünvan (OpenStreetMap)"] = ("; ".join([txt] + notes), pts)

    def mcc_match(self):
        """10 What the site really sells, by its text, against the MCC the analyst typed (e.g. "site.com mcc 5816").
        Hidden gambling / adult / crypto / pharma content is shown even without an MCC."""
        d = self.data
        text = " ".join([d.get("title", ""), d.get("all_text") or "", strip_tags(d.get("dom") or "")])[:600_000]
        low = text.lower()
        hits = {}
        for k, (_, rx) in MCC_CATS.items():
            n = len(re.findall(rx, low))
            if n:
                hits[k] = n
        top = sorted(hits.items(), key=lambda x: -x[1])
        cats = [k for k, n in top if n >= 3][:4] or [k for k, _ in top[:2]]
        d["content_cats"] = cats
        names = ", ".join(f"{MCC_CATS[k][0]} ({hits[k]})" for k in cats) or "müəyyən olunmadı"
        risky = [k for k in cats if k in HIGH_RISK_CATS and hits[k] >= 5]
        pts, parts = 0, [f"saytın məzmunu: {names}"]
        if self.mcc:
            want, name = mcc_cats(self.mcc), mcc_name(self.mcc)
            label = f"MCC {self.mcc}" + (f" ({name})" if name else "")
            if not name and len(_MCC_LIST) > 1 and not want:
                parts.insert(0, f"{label}: belə MCC siyahıda yoxdur, rəqəmi yoxlayın")
            elif not want:
                parts.insert(0, f"{label}: bu MCC üçün qayda yoxdur, məzmunu özünüz müqayisə edin")
            elif any(k in cats[:3] for k in want):
                parts.insert(0, f"{label}: məzmun uyğundur")
                hidden = [k for k in risky if k not in want]
                if hidden:
                    pts += 20
                    self.add(20, f"{label} uyğundur, amma saytda {', '.join(MCC_CATS[k][0] for k in hidden)} məzmunu da var "
                                 f"(transaction laundering ola bilər)")
            else:
                hidden = [k for k in risky if k not in want]
                pts += 25 if hidden else 15
                what = ", ".join(MCC_CATS[k][0] for k in (hidden or cats[:2])) or "başqa məzmun"
                self.add(pts, f"{label} saytın məzmunu ilə uyğun deyil: saytda {what}" +
                         (" — transaction laundering əlaməti" if hidden else ""))
                parts.insert(0, f"{label}: UYĞUN DEYİL")
                self.dispute_signals.append(f"MCC {self.mcc} məzmunla uyğun deyil (BRAM / VDMP riski)")
        elif risky:
            parts.append("yüksək riskli məzmun: " + ", ".join(MCC_CATS[k][0] for k in risky) +
                         " — merchant-ın MCC-si ilə müqayisə edin (BRAM)")
        else:
            parts.append("MCC yazılmayıb (məs.: domen.com mcc 5816)")
        d["mcc"] = {"mcc": self.mcc, "cats": cats, "risky": risky}
        self.deep["MCC uyğunluğu"] = ("; ".join(parts), pts)

    def pay_accounts(self):
        """#8 Payment account IDs in the site code (Stripe pk_live / acct_, PayPal client-id, Paddle, Adyen…).
        The same account on two sites = the same merchant behind them."""
        d = self.data
        blobs = [d.get("html") or "", d.get("dom") or "", d.get("legal_raw") or ""] + \
                list(d.get("funnel_html") or []) + list(d.get("crawl_html") or []) + [d.get("js_text") or ""]
        found = {}
        for b in blobs:
            for name, rx in PAY_ID_RES:
                for x in rx.findall(b):
                    found.setdefault(x, name)
            if "paddle" in b.lower():
                for x in PADDLE_VENDOR_RE.findall(b):
                    found.setdefault("paddle_vendor_" + x, "Paddle vendor")
        ids = [(n, x) for x, n in found.items()][:10]
        d["pay_ids"] = ids
        if not ids:
            self.deep["Ödəniş hesabları (ID)"] = ("saytın kodunda ödəniş hesabı ID-si tapılmadı", 0)
            return
        txt = ", ".join(f"{n}: {_short_id(x)}" for n, x in ids[:5])
        pts = 0
        try:                                                   # the same account on other sites in the team history
            import history as _h
            mine = {x for _, x in ids}
            other = {}
            for r in _h.load():
                if registrable(r.get("domain") or "") == registrable(self.domain):
                    continue
                common = mine & set(r.get("pay_ids") or [])
                if common:
                    other.setdefault(r["domain"], r.get("verdict") or "")
            if other:
                bad = [dm for dm, v in other.items() if v.startswith("❌")]
                txt += "; eyni hesab bu saytlarda da: " + ", ".join(
                    f"{dm} ({(v or '?').split(' ', 1)[-1][:12]})" for dm, v in list(other.items())[:5])
                d["pay_links"] = other
                if bad:
                    pts = 30
                    self.add(30, f"Eyni ödəniş hesabı əvvəl phishing kimi işarələnən saytda görünüb: {', '.join(bad[:3])}")
        except Exception:
            pass
        self.deep["Ödəniş hesabları (ID)"] = (txt, pts)

    # ---------------------------------------------------------------- company registry (UK Companies House)
    def registry(self):
        comps = [c for c in self.data.get("companies", []) if c and len(c) >= 4][:2]
        if not comps:
            self.deep["Şirkət reyestri (UK)"] = ("şirkət adı tapılmadı, reyestrdə axtarılmadı", 0)
            return

        def norm(s):
            return re.sub(r"[^a-z0-9]+", " ", CO_SUFFIX.sub(" ", html.unescape(s).lower())).strip()

        def kind(s):
            s = html.unescape(s).lower()
            return next((k for k, rx in CO_TYPES if re.search(rx, s)), None)
        out, pts = [], 0
        for comp in comps:
            try:
                st, _, b = http_get("https://find-and-update.company-information.service.gov.uk/search/companies?" +
                                    urllib.parse.urlencode({"q": comp}), timeout=12)
            except Exception as e:
                self.failed.append(f"UK Companies House ({e})")
                continue
            match = None
            for li in re.findall(r'<li class="type-company">(.*?)</li>', b, re.S)[:10]:
                name = re.search(r'title="View company">\s*(.*?)\s*</a>', li, re.S)
                meta = re.search(r'<p class="meta crumbtrail">\s*([A-Z0-9]{6,10})\s*-\s*(.*?)\s*</p>', li, re.S)
                if not name or not meta:
                    continue
                k1, k2 = kind(name.group(1)), kind(comp)
                if norm(name.group(1)) == norm(comp) and (k1 == k2 or not k1 or not k2):
                    addr = re.findall(r"<p>(.*?)</p>", li, re.S)
                    match = {"name": html.unescape(name.group(1)).strip(), "number": meta.group(1),
                             "status": re.sub(r"\s+", " ", meta.group(2)), "address": html.unescape(addr[-1]).strip() if addr else ""}
                    break
            if not match:
                out.append(f"{comp}: UK reyestrində tapılmadı (başqa ölkədə qeydiyyatda ola bilər)")
                continue
            info = f"{match['name']} (№ {match['number']}) — {match['status']}"
            dissolved = re.search(r"dissolved|liquidation|struck off", match["status"], re.I)
            inc = re.search(r"(Incorporated|Registered) on (\d{1,2} \w+ \d{4})", match["status"])
            if dissolved:
                pts += 20
                self.add(20, f"Saytdakı şirkət UK reyestrində ləğv olunub: {info}")
            elif inc:
                try:
                    age = (dt.datetime.now() - dt.datetime.strptime(inc.group(2), "%d %B %Y")).days
                except ValueError:
                    age = None
                if age is not None and age < 180:
                    pts += 10
                    self.add(10, f"Şirkət cəmi {age} gün əvvəl qeydiyyatdan keçib: {info}")
                elif age is not None and age > 3 * 365:
                    # proves the company exists, not that it owns this site: information, 0 points
                    self.notes.append(f"Şirkət UK reyestrində {age // 365} ildir aktivdir: {match['name']} "
                                      f"(saytın bu şirkətə aid olduğunu sübut etmir)")
            out.append(info + (f", ünvan: {match['address']}" if match["address"] else ""))
            self.data.setdefault("registry", []).append(match)
        self.deep["Şirkət reyestri (UK)"] = ("; ".join(out) or "yoxlanıla bilmədi", pts)

    # ---------------------------------------------------------------- contacts: e-mail + phone
    def contacts(self):
        emails = self.data.get("emails") or []
        text = self.data.get("all_text") or ""
        if not emails and not text:
            return
        out, pts = [], 0
        try:
            disp = disposable_domains()
        except Exception:
            disp = set()
        bad = [e for e in emails if e.split("@")[-1].lower() in disp]
        if bad:
            pts += 15
            self.add(15, f"Saytın əlaqə e-poçtu birdəfəlik (müvəqqəti) ünvandır: {', '.join(bad[:2])}")
            out.append("birdəfəlik e-poçt: " + ", ".join(bad[:2]))
        elif emails:
            out.append(f"{len(emails)} e-poçt, birdəfəlik deyil" if disp else "e-poçt siyahısı yüklənmədi")
        phones = []
        for m in list(PHONE_RE.finditer(text)) + [PHONE_RE.search(x if x.startswith("+") else "+" + x)
                                                   for x in self.data.get("tel_links", [])]:
            if not m:
                continue
            digits = re.sub(r"\D", "", m.group(2))
            if not 8 <= len(digits) <= 15:
                continue
            cc = next((digits[:k] for k in (3, 2, 1) if digits[:k] in CALLING_CODES), None)
            if cc and ("+" + digits) not in [x[0] for x in phones]:
                phones.append(("+" + digits, CALLING_CODES[cc]))
        if phones:
            out.append("telefon: " + ", ".join(f"{n} ({c})" for n, c in phones[:3]))
            self.data["phones"] = phones
            tld = self.domain.rsplit(".", 1)[-1].upper()
            tld = {"UK": "GB"}.get(tld, tld)
            countries = {c for _, cs in phones for c in cs.split("/")}
            if len(tld) == 2 and tld not in countries and tld not in ("IO", "CO", "ME", "TV", "AI", "AZ"):
                out.append(f"telefonların ölkəsi domenin ölkəsi ({tld}) ilə uyğun gəlmir")
        elif text:
            out.append("beynəlxalq formatda telefon tapılmadı")
        self.deep["Əlaqə məlumatları"] = ("; ".join(out) or "—", pts)

    # ---------------------------------------------------------------- company: EU VAT (VIES) + LEI (GLEIF)
    def vat_check(self):
        text = self.data.get("all_text") or ""
        found = []
        for m in VAT_RE.finditer(text):
            v = re.sub(r"[\s.-]", "", m.group(1)).upper()
            cc, num = v[:2], v[2:]
            cc = "EL" if cc == "GR" else cc
            if cc in EU_VAT and 8 <= len(num) <= 12 and (cc, num) not in found:
                found.append((cc, num))
        if not found:
            return
        out, pts = [], 0
        comps = [re.sub(r"[^a-z0-9]", "", CO_SUFFIX.sub("", c.lower())) for c in self.data.get("companies", [])]
        for cc, num in found[:2]:
            try:
                r = get_json(f"https://ec.europa.eu/taxation_customs/vies/rest-api/ms/{cc}/vat/{num}", timeout=15)
            except Exception as e:
                self.failed.append(f"EU VIES ({e})")
                continue
            if r.get("userError") not in ("VALID", "INVALID"):
                out.append(f"{cc}{num}: VIES cavab vermədi ({r.get('userError')})")
                continue
            if r.get("isValid"):
                name = (r.get("name") or "").strip()
                key = re.sub(r"[^a-z0-9]", "", CO_SUFFIX.sub("", name.lower()))
                match = bool(key) and any(c and (c in key or key in c) for c in comps)
                if match or not comps:
                    self.notes.append(f"Saytdakı VAT nömrəsi EU VIES-də aktivdir: {cc}{num} — {name or 'ad gizlidir'} "
                                      f"(şirkət mövcuddur, saytın sahibi olduğunu sübut etmir; bal verilmədi)")
                    self.data.setdefault("company_cc", []).append("GR" if cc == "EL" else cc)
                    out.append(f"{cc}{num}: aktiv — {name or 'ad gizlidir'}")
                else:
                    pts += 10
                    self.add(10, f"Saytdakı VAT nömrəsi başqa şirkətə məxsusdur: {cc}{num} → {name}")
                    out.append(f"{cc}{num}: aktiv, amma başqa şirkətindir — {name}")
            else:
                pts += 15
                self.add(15, f"Saytda yazılan VAT nömrəsi EU VIES-də yoxdur (saxta ola bilər): {cc}{num}")
                out.append(f"{cc}{num}: VIES-də tapılmadı")
        if out:
            self.deep["VAT nömrəsi (EU VIES)"] = ("; ".join(out), pts)

    def lei(self):
        comps = [c for c in self.data.get("companies", []) if c and len(c) >= 4][:2]
        if not comps:
            return

        def norm(s):
            return re.sub(r"[^a-z0-9]+", "", CO_SUFFIX.sub(" ", html.unescape(s).lower()))
        out, pts = [], 0
        for comp in comps:
            try:
                r = get_json("https://api.gleif.org/api/v1/lei-records?" + urllib.parse.urlencode(
                    {"filter[fulltext]": comp, "page[size]": 10}), timeout=15, accept="application/vnd.api+json")
            except Exception as e:
                self.failed.append(f"GLEIF ({e})")
                continue
            hit = None
            for rec in r.get("data", []):
                a = rec.get("attributes", {})
                ent = a.get("entity", {})
                if norm(ent.get("legalName", {}).get("name", "")) == norm(comp):
                    hit = (rec.get("id"), ent, a.get("registration", {}))
                    break
            if not hit:
                out.append(f"{comp}: LEI reyestrində yoxdur (kiçik şirkətlərdə normaldır)")
                continue
            lei_id, ent, reg = hit
            name = ent.get("legalName", {}).get("name", comp)
            country = (ent.get("legalAddress") or {}).get("country", "")
            status = ent.get("status", "")
            reg_st = reg.get("status", "")
            since = (reg.get("initialRegistrationDate") or "")[:10]
            info = f"{name} ({country}) — LEI {lei_id}, {status.lower()}, qeydiyyat {since}"
            if status == "ACTIVE" and reg_st == "ISSUED":
                self.notes.append(f"Şirkət beynəlxalq LEI reyestrində aktivdir: {name} ({country}) "
                                  f"(saytın sahibi olduğunu sübut etmir; bal verilmədi)")
                if country:
                    self.data.setdefault("company_cc", []).append(country.upper())
            elif status == "INACTIVE":
                pts += 10
                self.add(10, f"Saytdakı şirkət LEI reyestrində fəaliyyətsizdir: {name}")
                info += " — FƏALİYYƏTSİZ"
            else:
                info += f" — qeydiyyat statusu {reg_st.lower()}"
            out.append(info)
        if out:
            self.deep["Şirkət (GLEIF LEI)"] = ("; ".join(out), pts)

    # ---------------------------------------------------------------- complaints in app store reviews
    def complaints(self):
        page = self.data.get("gplay_html")
        if not page:
            return
        revs = re.findall(r'aria-label="Rated (\d) stars? out of five stars".{0,2500}?<div class="h3YV2d">([^<]+)</div>',
                          page, re.S)
        if not revs:
            return
        bad = [html.unescape(t) for s, t in revs if int(s) <= 2 and REVIEW_FRAUD.search(html.unescape(t))]
        self.data["gplay_complaints"] = (len(bad), len(revs))
        txt = f"Google Play-də görünən {len(revs)} rəydən {len(bad)} ədədi pul / fırıldaq şikayətidir"
        if bad:
            txt += f": \"{bad[0][:120]}…\""
        if len(revs) >= 3 and len(bad) >= 2:
            self.dispute_signals.append(f"Google Play rəyləri: {len(bad)}/{len(revs)} ödəniş, ləğv, fırıldaq şikayətidir")
        self.deep["Rəylərdə şikayətlər"] = (txt, 0)

    # ------------------------------------------------------------ score / report

    def score(self):
        # A domain that is not registered and does not resolve is not a "real merchant": often a phishing site
        # that was already taken down, or a wrong / made-up descriptor. Never let it end as REAL.
        if self.data.get("unregistered") and not (self.data.get("dns") or {}).get("A") and \
                not any("mövcud deyil" in t_ for _, t_ in self.findings):
            self.add(30, "Domen qeydiyyatda deyil və heç bir IP-yə yönəlmir: sayt mövcud deyil "
                         "(silinmiş phishing və ya yanlış descriptor ola bilər) — əl ilə yoxlayın")
        held = re.search(r"(client|server) ?hold", self.data.get("status") or "", re.I)
        if held and not (self.data.get("dns") or {}).get("A") and not self.data.get("sinkhole"):
            # switched off by the registrar / registry: abuse, false owner data or an unpaid bill. No working shop looks so
            self.data["on_hold"] = True
            self.add(30, f"Domen {'registrar' if held.group(1).lower() == 'client' else 'zonanın reyestri'} tərəfindən "
                         f"söndürülüb ({held.group(0)}): şikayət, yalan sahib məlumatı və ya ödənilməmiş haqq səbəbi ilə. "
                         f"Bağlanmış phishing ola bilər, işlək mağaza deyil — əl ilə yoxlayın")
        if self.data.get("sinkhole"):
            self.failed = [("Sayt açılmadı: bankın DNS qoruması bu domeni bloklayıb (sinkhole), səhifənin məzmunu "
                            "yoxlanmadı" if f.startswith("Sayt açılmadı") else f) for f in self.failed]
        # An old, established domain that does not imitate a brand: weak signals that real companies also show
        # ("delivery fee" on a delivery site, verification. / account. subdomains of a big company) do not count.
        age = self.data.get("age_days")
        fc = self.data.get("first_cert")
        cert_days = (now() - fc).days if fc else 0
        wb = str(self.data.get("wayback_first") or "")
        wb_days = (now() - parse_date(f"{wb[:4]}-{wb[4:6]}-01")).days if re.match(r"\d{6}", wb) else 0
        # RDAP is exact when it answers; the certificate and the web archive fill in for zones without it
        known_age = age if age is not None else max(cert_days, wb_days)
        established = known_age > 2 * 365 and not self.data.get("repurposed") and \
            not self.shared()
        brand_pts = self.rows.get("Brend təqlidi / TLD", ("", 0))[1]
        # Lists keep hacked sites long after they were cleaned, and domains that have a new owner. An old site with
        # nothing else against it is "check by hand", not PHISHING.
        listed = next((f for f in self.findings if f[0] == 60 and f[1].startswith("Domen açıq phishing")), None)
        if listed and established and brand_pts < 30 and not getattr(self, "path", None) and \
                self.data.get("feed_hits") and \
                set(self.data["feed_hits"]) <= {"Phishing.Database", "BlockList Project", "CERT Polska"} and \
                not any(p >= 20 for p, t_ in self.findings if (p, t_) != listed and not t_.startswith("Qayda «")):
            i = self.findings.index(listed)
            self.findings[i] = (35, listed[1] + " — amma sayt köhnədir və başqa əlamət yoxdur: siyahı köhnəlmiş ola "
                                                "bilər, əl ilə yoxlayın")
            if "Phishing bazaları" in self.rows:
                self.rows["Phishing bazaları"] = (self.rows["Phishing bazaları"][0], 35)
        if established and brand_pts < 30:
            def weak(f):
                p_, t_ = f
                if t_.startswith("Şübhəli subdomainlər") or "skanerlərini bloklayan kod" in t_:
                    return True
                return "tələ mətni" in t_.lower() and bool(WEAK_BAIT.search(t_))
            dropped = [f for f in self.findings if weak(f)]
            if dropped:
                self.findings = [f for f in self.findings if not weak(f)]
                for name in ("Saytın məzmunu", "SSL tarixçəsi", "Saytın tam görünüşü (JS)"):
                    if name in self.rows:
                        txt_, p_ = self.rows[name]
                        minus = sum(p for p, t_ in dropped if (name == "SSL tarixçəsi") == t_.startswith("Şübhəli subdomain"))
                        if minus and name != "Saytın tam görünüşü (JS)":
                            self.rows[name] = (txt_ + " (köhnə domen: zəif siqnal, bal verilmədi)", max(0, p_ - minus))
                if any("bloklayan kod" in t_ for _, t_ in dropped) and "Phishing kit izləri" in self.rows:
                    txt_, p_ = self.rows["Phishing kit izləri"]
                    minus = sum(p for p, t_ in dropped if "bloklayan kod" in t_)
                    self.rows["Phishing kit izləri"] = (txt_ + " (köhnə domen: zəif siqnal, bal verilmədi)",
                                                        max(0, p_ - minus))
                self.notes.append("Köhnə domen olduğu üçün zəif siqnallar sayılmadı: " +
                                  "; ".join(t_[:60] for _, t_ in dropped))
        if self.data.get("rule_trusted"):
            # trusted by the team: weak signs do not count; a blacklist or a card + code form still does
            gone = [f for f in self.findings if 0 < f[0] < 25]
            self.findings = [f for f in self.findings if f not in gone]
            self.notes.append(f"Komandanın etibarlı saydığı sayt (qayda: {self.data['rule_trusted']})" +
                              (f": {len(gone)} zəif siqnal sayılmadı." if gone else "."))
        if CLOSED_TITLE.search(self.data.get("title") or ""):
            self.failed.append("Sayt hostinq tərəfindən bağlanıb (suspended): yoxlanacaq səhifə yoxdur")
        s = sum(p for p, _ in self.findings)
        rep_ok = self.data.get("feed_hits") is not None and bool(rep_answered(self.data))
        if age and age > 3 * 365 and rep_ok and not self.data.get("urlscan_bad") and \
                not self.data.get("repurposed") and not self.shared() and s < 30:
            self.add(-20, f"Domen {age // 365} ildən çoxdur ki, aktivdir və mənfi reputasiya tapılmadı")
            self.rows["Domen yaşı"] = (self.rows["Domen yaşı"][0], self.rows["Domen yaşı"][1] - 20)
            s -= 20
        if any(p >= 30 for p, _ in self.findings):
            # trust points (old domain, app, popularity) never pull a strong risk finding below its verdict
            s = max(s, sum(p for p, _ in self.findings if p > 0))
        # PHISHING needs proof. Weak signs (new domain, no contacts, bait words) never add up to it on their own, and on
        # an old site that imitates nobody one page-level sign is not enough: that is "check by hand", not a verdict.
        # A team rule adds points or asks for a manual check; it is not proof (only its exact-domain block, 60, is).
        heavy = [(p, t_) for p, t_ in self.findings if p >= 25 and (p >= 60 or not t_.startswith("Qayda «"))]
        solid = [(p, t_) for p, t_ in self.findings if p >= 40]
        page_only = all(PAGE_SIGN.search(t_) for _, t_ in solid)
        phishing = bool(solid) or (s >= 60 and any(p >= 30 for p, _ in heavy))
        if phishing and solid and page_only and established and brand_pts < 30 and len(heavy) == 1 and \
                not getattr(self, "path", None):       # a pasted exact page (hacked old site) keeps the full verdict
            phishing = False
            self.notes.append("Köhnə sayt, başqa phishing əlaməti yoxdur: nəticə PHISHING yox, ŞÜBHƏLİ verildi. "
                              "Formanı əl ilə yoxlayın.")
        if not phishing:
            s = min(s, 59)
        self.total = s
        if phishing:
            self.verdict = "❌ PHISHING / FRAUD (yüksək risk)"
        elif s >= 30:
            self.verdict = "⚠️ ŞÜBHƏLİ (əlavə yoxlama)"
        elif incomplete(self):
            self.verdict = INCOMPLETE_VERDICT
        else:
            self.verdict = "✅ REAL (aşağı risk)"
        n = len(self.dispute_signals)
        self.dispute = "Yüksək" if n >= 2 else "Orta" if n == 1 else "Aşağı"

    def summary(self):
        """Short, concrete facts for the PDF report."""
        d = self.data
        facts = []
        if d.get("age_days") is not None:
            y = d["age_days"] / 365
            age = f"{y:.1f} il" if y >= 1 else f"{d['age_days']} gün"
            facts.append(("Domen yaşı", f"{age} (qeydiyyat: {d['created']:%d.%m.%Y})"))
        else:
            facts.append(("Domen yaşı", self.rows.get("Domen yaşı", ("—", 0))[0]))
        if d.get("registrar"):
            facts.append(("Registrar", d["registrar"]))
        if "feed_hits" in d:
            facts.insert(0, ("Phishing bazaları", ("TAPILDI: " + ", ".join(d["feed_hits"])) if d["feed_hits"]
                             else "tapılmadı (11 açıq siyahı)"))
        dns = d.get("dns", {})
        if dns:
            ns = dns.get("NS", [])
            host = "Cloudflare" if any("cloudflare" in n for n in ns) else (ns[0] if ns else "—")
            net = d.get("network")
            if net:
                host = f"{net.get('org') or net.get('name')}{' (' + net['country'] + ')' if net.get('country') else ''}"
            facts.append(("Hosting / IP", f"{host} · {', '.join(dns.get('A', [])[:2]) or 'IP yoxdur'}"))
        bc = self.rows.get("Brend (məzmun / favicon)")
        if bc:
            facts.append(("Bank brendi (məzmun / ikon)", bc[0]))
        fs = self.rows.get("Saxta mağaza / cloaking")
        if fs and fs[1] > 0:
            facts.append(("Saxta mağaza / cloaking", fs[0]))
        if d.get("first_cert"):
            facts.append(("İlk SSL sertifikatı", f"{d['first_cert']:%d.%m.%Y}"))
        comp = d.get("companies") or []
        facts.append(("Şirkət", ", ".join(comp[:2]) or "tapılmadı"))
        if d.get("countries"):
            facts.append(("Ölkə", ", ".join(d["countries"][:2])))
        facts.append(("Əlaqə", ", ".join((d.get("emails") or [])[:2]) or "tapılmadı"))
        app = d.get("app")
        if app:
            r = f"{app['rating']:.1f}★ ({app['count']:,} rəy)" if app.get("rating") else ""
            facts.append(("App Store", f"{app['name']} — {app['seller']} {r}".strip()))
        gp = d.get("gplay")
        if gp:
            r = f"{gp['rating']:.1f}★ ({gp['count']:,} rəy)" if gp.get("rating") else ""
            facts.append(("Google Play", f"{gp['name']} — {gp['developer']} {r} · {gp['installs']} yükləmə".strip()))
        if d.get("payment") and d["payment"]["psps"]:
            facts.append(("Ödəniş sistemi (PSP)", ", ".join(f"{n} ({k})" for n, k, _ in d["payment"]["psps"])))
        elif "psp" in d:
            psp = ", ".join(d["psp"]) or ("görünmədi (forma qeydiyyatdan sonra açılır)" if d.get("dom")
                                         else "statik səhifədə görünmədi")
            facts.append(("Ödəniş sistemi (PSP)", psp))
        if d.get("dom"):
            if "card_otp" in d.get("counted", set()):
                form = "kart + OTP / PIN forması VAR"
            elif d.get("own_card_form"):
                form = f"kart sahələri var ({d.get('card_form_where', 'sayt')})"
            else:
                form = "kart / OTP forması yoxdur"
            facts.append(("Səhifədəki formalar", form))
        srcs = rep_answered(d)
        facts.append(("Reputasiya", "phishing kimi işarələnib" if d.get("urlscan_bad") else
                      ("mənfi qeyd tapılmadı (" + ", ".join(srcs) + ")") if srcs else "yoxlanıla bilmədi"))
        if self.failed:
            facts.append(("Alınmayan yoxlamalar", f"{len(self.failed)}: " + "; ".join(f[:50] for f in self.failed[:3])))
        if d.get("sinkhole"):
            facts.append(("Bankın DNS qoruması", "⛔ domeni bloklayıb (Palo Alto sinkhole) — sayt bank şəbəkəsindən açılmır"))
        if "kit" in d:
            facts.append(("Phishing kit izləri", "; ".join(d["kit"]) or "tapılmadı"))
        if "linked" in d:
            lk = d["linked"]
            bad = [r["domain"] for r in lk if r["feed"] or r["malicious"]]
            facts.append(("Bağlı saytlar (şəbəkə)", (f"{len(lk)} domen" + (f", {len(bad)} phishing" if bad else "") + ": " +
                                                     ", ".join(r["domain"] for r in lk[:5])) if lk else "tapılmadı"))
        for key in ("Cloudflare Radar", "Cloudflare URL Scanner", "Google Safe Browsing", "AlienVault OTX",
                    "Təhdid bazaları (abuse.ch)", "IP reputasiyası",
                    "Şirkət reyestri (UK)", "Rəylərdə şikayətlər"):
            if key in self.deep:
                facts.append((key, self.deep[key][0]))
        if self.verdict.startswith("❌"):
            rec = "Merchant/domeni blokla, scheme-ə fraud kimi cavab ver, bu merchant-dan keçən kartları yoxla (CPP)."
        elif self.verdict.startswith("⚠️"):
            rec = "Monitorinqə al, Safer Payments-də watchlist/rule qur, tranzaksiya pattern-lərini əl ilə yoxla."
        elif self.verdict.startswith("❔"):
            rec = ("Əsas yoxlamalar alınmadı (sayt, phishing bazaları və ya domen yaşı): nəticə REAL sayılmaz. "
                   "Şəbəkəni yoxlayıb yenidən yoxla və ya saytı əl ilə yoxla.")
        else:
            rec = "Real merchant. Qeyd et və bağla."
        if self.dispute != "Aşağı":
            rec += " Abunəlik modelidir: şikayətlər çox vaxt fraud deyil, subscription dispute-dur."
        reasons = [t for p, t in sorted(self.findings, key=lambda x: -abs(x[0]))[:4]]
        return {"input": self.raw, "domain": self.domain, "verdict": self.verdict, "score": self.total,
                "dispute": self.dispute, "found_by_name": getattr(self, "found_by_name", None),
                "reasons": reasons or ["Risk əlaməti tapılmadı"], "facts": facts, "rec": rec,
                "failed": len(self.failed), "screenshot": d.get("screenshot"),
                "subscription": d.get("subscription"), "sub_text": self.subscription_summary(),
                "payment": d.get("payment"), "linked": d.get("linked") or [], "kit": d.get("kit"),
                "analyst": getattr(self, "analyst_verdict", None)}

    def links(self):
        d = registrable(self.domain)
        q = urllib.parse.quote
        out = [
            f"- VirusTotal: https://www.virustotal.com/gui/domain/{d}",
            f"- urlscan.io: https://urlscan.io/domain/{d}",
            f"- ScamAdviser: https://www.scamadviser.com/check-website/{d}",
            f"- Trustpilot: https://www.trustpilot.com/review/{d}",
            f"- Reddit: https://www.reddit.com/search/?q={q(chr(34) + d + chr(34))}",
            f"- Google: https://www.google.com/search?q={q(chr(34) + d + chr(34) + ' scam OR fraud OR phishing')}",
            f"- Wayback: https://web.archive.org/web/*/{d}",
        ]
        for tid in self.data.get("tracking_ids", [])[:6]:
            v = tid.replace("FB:", "")
            out.append(f"- Tracking ID `{tid}` ilə başqa saytlar: https://www.google.com/search?q={q(chr(34) + v + chr(34))} · "
                       f"https://publicwww.com/websites/{q(chr(34) + v + chr(34))}/")
        for c in self.data.get("companies", [])[:3]:
            out.append(f"- Şirkət `{c}`: OpenCorporates https://opencorporates.com/companies?q={q(c)} · "
                       f"OpenSanctions https://www.opensanctions.org/search/?q={q(c)}")
        cs = self.data.get("countries", [])
        if "Cyprus" in cs:
            out.append("- Kipr şirkət reyestri: https://efiling.drcor.mcit.gov.cy/DrcorPublic/SearchForm.aspx?sc=0")
        if "United Kingdom" in cs:
            out.append("- UK Companies House: https://find-and-update.company-information.service.gov.uk/")
        if "Estonia" in cs:
            out.append("- Estoniya reyestri: https://ariregister.rik.ee/eng")
        return out

    def report(self, deep):
        ts = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
        L = []
        name = self.raw if self.raw.lower().strip() == self.domain else f"{self.raw} ({self.domain})"
        L.append(f"## Merchant Check: {name}")
        L.append(f"Tarix: {ts}   Alət: merchant_check.py v{VERSION}   Yoxlayan: ____\n")
        L.append(f"### Nəticə: {self.verdict} — Risk score: {self.total}")
        if deep:
            L.append(f"Dispute riski: **{self.dispute}**" +
                     (f" — {'; '.join(self.dispute_signals)}" if self.dispute_signals else ""))
        L.append("\n### Əsas səbəblər")
        top = sorted(self.findings, key=lambda x: -abs(x[0]))[:6]
        L += [f"- ({'+' if p > 0 else ''}{p}) {t}" for p, t in top] or ["- Risk əlaməti tapılmadı"]
        L.append("\n### Yoxlama detalları")
        L.append("| Yoxlama | Nəticə | Risk |\n|---|---|---|")
        for k, (v, p) in self.rows.items():
            L.append(f"| {k} | {v.replace('|', '/')} | {'+' if p > 0 else ''}{p} |")
        if deep:
            L.append("\n### Deep analiz")
            L.append("| Yoxlama | Nəticə | Risk |\n|---|---|---|")
            for k, (v, p) in self.deep.items():
                L.append(f"| {k} | {v.replace('|', '/')} | {'+' if p > 0 else ''}{p} |")
        if self.notes:
            L.append("\n### Qeydlər")
            L += [f"- {n}" for n in self.notes]
        L.append("\n### Tövsiyə")
        if self.verdict.startswith("❌"):
            L.append("- Merchant / domeni blok siyahısına əlavə et, scheme-ə (Mastercard/Visa) fraud kimi cavab ver.")
            L.append("- Bu merchant-dan keçən kartları yoxla (CPP); lazım olsa kartları blokla / reissue et.")
        elif self.verdict.startswith("⚠️"):
            L.append("- Monitorinqə al; Safer Payments-də bu merchant üçün rule / watchlist; tranzaksiya pattern-lərini yoxla.")
            L.append("- Saytı brauzerdə əl ilə (və ya Claude `/merchant-check deep`) yoxla.")
        elif self.verdict.startswith("❔"):
            L.append("- Əsas yoxlamalar alınmadı: nəticə REAL sayılmaz. Yenidən yoxla və ya saytı əl ilə yoxla.")
            L += [f"- Alınmadı: {f}" for f in self.failed[:8]]
        else:
            L.append("- Real merchant görünür; qeyd et və bağla.")
        if self.dispute != "Aşağı":
            L.append("- Abunəlik modelli merchant: müştəri şikayətləri çox vaxt unudulmuş abunəlikdəndir — "
                     "fraud yox, recurring / cancelled subscription dispute kimi bax.")
        L.append("\n### Əl ilə yoxlanmalı")
        L.append("- Daxili: Safer Payments / Way4 tarixçəsi (MCC vs sayt, test əməliyyatları, decline / 3DS fail rate, "
                 "fraud report / chargeback)")
        L.append("- Ödəniş səhifəsi (JavaScript ilə açılan funnel), şirkət reyestri, sanksiya yoxlaması")
        L += self.links()
        L.append("\n### Yoxlanıla bilmədi")
        L += [f"- {f}" for f in self.failed] or ["- —"]
        L.append("\n> Avtomatik analizdir. Son qərarı analitik verir. Skript yalnız HTML oxuyur, JavaScript işlətmir və forma doldurmur.")
        return "\n".join(L) + "\n"


# ---------------------------------------------------------------- find domain by merchant name

NOT_MERCHANT = ("facebook.com", "instagram.com", "linkedin.com", "twitter.com", "x.com", "youtube.com",
                "wikipedia.org", "apple.com", "google.com", "play.google.com", "trustpilot.com",
                "scamadviser.com", "reddit.com", "tiktok.com", "amazon.com", "bing.com", "duckduckgo.com",
                "pinterest.com", "glassdoor.com", "crunchbase.com", "opencorporates.com", "bloomberg.com",
                "yelp.com", "tripadvisor.com", "medium.com", "github.com", "justuseapp.com", "apptail.io",
                "sikayetvar.com", "joinchargeback.com", "dnb.com", "zoominfo.com", "similarweb.com")
NAME_STOP = {"llc", "ltd", "limited", "inc", "corp", "gmbh", "mmc", "asc", "the", "com", "www", "co",
             "net", "org", "online", "payment", "pay", "store", "shop"}


def _name_tokens(name):
    t = clean_descriptor(name)
    toks = [w.lower() for w in re.findall(r"[A-Za-z0-9]+", t)]
    return [w for w in toks if w not in NAME_STOP and len(w) > 1]


def _resolves(domain):
    try:
        socket.getaddrinfo(domain, 443, socket.AF_INET, socket.SOCK_STREAM)
        return True
    except Exception:
        return False


def find_domain(name):
    """Merchant name / descriptor -> (best_domain or None, note). Only the name goes to search services."""
    from concurrent.futures import ThreadPoolExecutor
    toks = _name_tokens(name)
    if not toks:
        return None, "ad boşdur"
    cand = {}                                   # domain -> score

    def bump(d, s):
        d = registrable(d.lower())
        if any(d == x or d.endswith("." + x) for x in NOT_MERCHANT):
            return
        cand[d] = cand.get(d, 0) + s

    # 1) web search (DuckDuckGo HTML, no key)
    try:
        q = urllib.parse.urlencode({"q": " ".join(toks) + " official site"})
        _, _, b = http_get(f"https://html.duckduckgo.com/html/?{q}", timeout=20)
        urls = [urllib.parse.unquote(u) for u in re.findall(r"uddg=([^&\"']+)", b)]
        seen = []
        for u in urls:
            h = urllib.parse.urlparse(u).hostname
            if h and registrable(h) not in seen:
                seen.append(registrable(h))
        for i, d in enumerate(seen[:8]):
            bump(d, 4 - min(i, 3))              # 4,3,2,1,1...
    except Exception:
        pass
    # 2) App Store seller websites
    try:
        j = get_json("https://itunes.apple.com/search?" + urllib.parse.urlencode(
            {"term": " ".join(toks), "entity": "software", "limit": 10}))
        for app in j.get("results", []):
            su = app.get("sellerUrl") or ""
            h = urllib.parse.urlparse(su).hostname
            nm = re.sub(r"[^a-z0-9]", "", (app.get("trackName", "") + app.get("sellerName", "")).lower())
            if h and any(t in nm for t in toks if len(t) >= 4):
                bump(h, 3)
    except Exception:
        pass
    # 3) guessed domains from the name
    joined = "".join(toks)
    labels = {joined, "-".join(toks), toks[-1], toks[0]}
    if len(toks) >= 2:
        labels.add("".join(toks[-2:]))
    labels = {l for l in labels if len(l) >= 4}
    guesses = [f"{l}.{t}" for l in labels for t in ("com", "net", "io", "app", "co", "az", "org", "shop")]
    with ThreadPoolExecutor(max_workers=12) as ex:
        for d, ok in zip(guesses, ex.map(_resolves, guesses)):
            if ok:
                bump(d, 1)
    if not cand:
        return None, "uyğun sayt tapılmadı"
    # name similarity of the domain itself
    for d in list(cand):
        lbl = d.split(".")[0].replace("-", "")
        if lbl == joined:
            cand[d] += 4
        elif any(len(t) >= 4 and t in lbl for t in toks):
            cand[d] += 2
    # confirm top candidates by page title
    top = sorted(cand, key=lambda d: -cand[d])[:4]

    def title_hit(d):
        try:
            _, _, b = http_get(f"https://{d}/", timeout=15)
            t = page_title(b).lower()
            t = re.sub(r"[^a-z0-9]", "", t)
            return sum(1 for x in toks if len(x) >= 3 and x in t)
        except Exception:
            return 0
    with ThreadPoolExecutor(max_workers=4) as ex:
        for d, hits in zip(top, ex.map(title_hit, top)):
            cand[d] += 2 * hits
    best = max(cand, key=lambda d: cand[d])
    if cand[best] < 5:
        return None, "etibarlı uyğunluq tapılmadı"
    return best, f"ada görə tapıldı (uyğunluq: {cand[best]})"


STEP_NAMES = {
    "find_domain": "merchant adı → domen axtarışı", "normalize": "target normalize", "rdap": "WHOIS / RDAP lookup",
    "dns": "DNS resolve", "tls": "TLS handshake", "crtsh": "SSL sertifikat tarixçəsi (crt.sh)",
    "brand": "typosquatting / brend scan", "content": "HTML fetch + legal səhifələr",
    "render": "headless Edge render + screenshot", "urlscan": "urlscan.io reputasiya",
    "feeds": "phishing bazaları (11 açıq siyahı)", "hosting": "hosting / ASN / registrar",
    "brand_content": "bank brendi: məzmun + favicon", "fakeshop": "saxta mağaza / cloaking",
    "payment_and_tracking": "ödəniş axını / PSP / tracker ID", "wayback": "domen tarixçəsi (Wayback: satılıq idi? başqa biznes idi?)",
    "appstore": "App Store yoxlaması", "company": "şirkət məlumatı",
    "subscription": "abunəlik və aylıq qiymətlər",
    "googleplay": "Google Play yoxlaması",
    "payment_flow": "ödəniş sistemi və əməliyyat axını",
    "kit": "phishing kit izləri (Telegram bot, webhook, antibot)",
    "dns_guard": "təhlükəsizlik DNS-ləri (Cloudflare, Quad9)",
    "scenarios": "fırıldaq ssenariləri (saxta ödəniş, investisiya, ClickFix…)",
    "linked": "bağlı saytlar: eyni SSL / IP / JS kodu",
    "registry": "şirkət reyestri (UK Companies House)",
    "complaints": "rəylərdə şikayətlər",
    "contacts": "əlaqə: birdəfəlik e-poçt + telefon ölkəsi",
    "vat_check": "VAT nömrəsi (EU VIES)",
    "lei": "şirkət LEI reyestri (GLEIF)",
    "mcc_match": "MCC ilə saytın məzmunu (transaction laundering)",
    "crawl": "saytın daxili səhifələri (About, Contact, Refund…)",
    "address": "ünvan xəritədə (OpenStreetMap)",
    "pay_accounts": "ödəniş hesabı ID-ləri (Stripe, PayPal, Paddle…)",
    "cf_radar": "Cloudflare Radar (populyarlıq, kateqoriya)",
    "cf_scan": "Cloudflare URL Scanner (sayt Cloudflare-də açılır)",
    "cf_followup": "Cloudflare / urlscan skanında kart / kit yoxlaması",
    "abusech": "abuse.ch: URLhaus + ThreatFox",
    "gsb": "Google Safe Browsing",
    "otx": "AlienVault OTX təhdid hesabatları",
    "ipintel": "IP reputasiyası: AbuseIPDB + Shodan",
}
STEP_NAMES = {k: cap_first(v) for k, v in STEP_NAMES.items()}


_SHORT = set()


def is_short_link(raw):
    """(host, path) when the text is a link of a shortening service (bit.ly/abc), else None."""
    pu = parse_url(refang(raw or ""))
    if not pu or pu[2] in ("", "/") or pu[0] in PSP_HOSTS:
        return None
    if not _SHORT:
        try:
            text = (Path(__file__).resolve().parent / "short_links.txt").read_text(encoding="utf-8")
        except OSError:
            text = "bit.ly\ntinyurl.com\nt.co\nis.gd\ncutt.ly\nrb.gy"
        _SHORT.update(x.strip() for x in text.splitlines() if x.strip() and not x.startswith("#"))
    return pu[0] if pu[0] in _SHORT else None


META_REFRESH_RE = re.compile(r"<meta\b(?=[^<>]{0,1000}http-equiv\s*=\s*[\"']?refresh)[^<>]{0,1000}?\burl\s*=\s*[\"']?\s*(https?://[^\"'>\s]+)", re.I)
JS_JUMP_RE = re.compile(r"(?:window\.|document\.|top\.|self\.)?location(?:\.href)?\s*(?:=|\.replace\(|\.assign\()\s*"
                        r"[\"'](https?://[^\"'\s]+)", re.I)


def page_jump(body):
    """The address a page sends its visitor on to by itself: a meta refresh, or a script on an almost empty page."""
    m = META_REFRESH_RE.search(body or "")
    if not m and len(re.sub(r"\s+", " ", strip_tags(strip_code(body or "")))) < 300:
        m = JS_JUMP_RE.search(body or "")
    return html.unescape(m.group(1)) if m else None


def open_short_link(raw):
    """Follows a short link to the site behind it. Returns the final address, or None when it cannot be found."""
    url = URL_TOKEN.search(raw.strip()).group(0).rstrip(".,;)")
    url = url if "://" in url else "https://" + url
    first = parse_url(url)[0]
    for _ in range(4):
        try:
            status, final, body = http_get(url, timeout=15)
        except Exception:
            return None
        host = (parse_url(final) or ("",))[0]
        nxt = page_jump(body)
        if nxt and parse_url(nxt) and registrable(parse_url(nxt)[0]) != registrable(host):
            url = nxt
            continue
        if host and registrable(host) != registrable(first) and not is_short_link(final):
            return final
        text = re.sub(r"\s+", " ", strip_tags(strip_code(body)))
        return raw if status == 200 and len(text) > 2000 else None      # an ordinary page of its own, not a jump
    return None


def analyze(raw, deep=True, render=None, on_step=None, cancel=None):
    """Runs all checks and returns the Check object (no file is written). None if no domain.
    If the input has no domain, the site is first found by the merchant name.
    render=True opens the page in headless Edge (JavaScript + screenshot); default from config.json.
    cancel: threading.Event — when set, the remaining checks are skipped and None is returned."""
    if render is None:
        render = load_config().get("render", True)
    step_cb = on_step or (lambda name: None)
    raw = netsafe.mask_pans(raw, " ")[0]           # a card number never goes into a search or a report
    c = Check(raw)
    short = is_short_link(raw)
    if short:                                      # bit.ly says nothing about itself: the site behind it is checked
        target = open_short_link(raw)
        t_ = Check(target) if target else None
        if target == raw:
            pass
        elif t_ is not None and t_.domain:
            t_.raw, t_.mcc = c.raw, c.mcc
            c = t_
            c.data["short_link"] = short
            c.notes.append(f"Qısa link açıldı: {short} → {c.domain}. Yoxlanan sayt {c.domain}-dir.")
        else:
            c.data["short_unresolved"] = True
            c.failed.append(f"Qısa link ({short}) açılmadı: arxasındakı sayt məlum deyil, linki yoxlamaq mümkün olmadı")
    if not c.domain:
        step_cb("find_domain")
        found, note = find_domain(raw)
        if cancel is not None and cancel.is_set():
            return None
        if not found:
            return None
        c.domain = found
        c.found_by_name = note
        c.notes.append(f"Sayt ada görə tapıldı: \"{raw}\" → {found}. Düzgün sayt olduğunu yoxlayın.")
    if not c.domain:
        return None
    c.cancel = cancel
    # Checks run in waves; the checks inside one wave do not depend on each other and run in parallel.
    # crt.sh and Wayback are slow outside services: they run in the background and never hold up the rest.
    # The archive lookups (crt.sh, Wayback) start with the first wave and wait inside for the data they need.
    # The reputation lookups run beside wave 2 (screenshot, crawl), which does not use them; they finish before wave 3.
    early = [c.crtsh] + ([c.wayback] if deep else [])
    reputation = [c.urlscan, c.feeds, c.dns_guard, c.cf_radar, c.abusech, c.gsb, c.otx]
    background = [c.cf_scan] if deep else []
    waves = [
        [c.normalize],
        [c.rdap, c.dns, c.tls, c.brand, c.content],
        [c.hosting] + ([c.render] if render else []) + ([c.appstore, c.crawl] if deep else []),
        [c.brand_content, c.fakeshop, c.ipintel] + ([c.payment_and_tracking, c.company, c.googleplay] if deep else []),
        [c.subscription, c.kit, c.scenarios, c.contacts] + ([c.registry, c.complaints, c.vat_check, c.lei] if deep else []),
        [c.payment_flow] + ([c.address] if deep else []),
        [c.pay_accounts, c.mcc_match],
    ]

    every = [s for w in waves for s in w] + early + reputation + background
    c._done = {s.__name__: threading.Event() for s in every}

    def run_step(step):
        try:
            if cancel is not None and cancel.is_set():
                return
            try:
                step_cb(step.__name__)
            except Exception:
                pass
            try:
                step()
            except Exception as e:
                c.failed.append(f"{step.__name__}: {e}")
                if _applog:                           # a bug in a step: keep the traceback for the Logs page
                    _applog.error(f"{c.domain}: addım '{step.__name__}' xəta verdi", True)
            try:
                step_cb(step.__name__ + ":done")
            except Exception:
                pass
        finally:
            ev = c._done.get(step.__name__)
            if ev is not None:                      # also when skipped: nothing may wait for it forever
                ev.set()

    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=16) as pool:
        bg, rep = [], []
        for i, wave in enumerate(waves):
            if i == 1:
                bg = [pool.submit(run_step, s) for s in early]
                rep = [pool.submit(run_step, s) for s in reputation]
            if i == 3:                              # brand_content, fakeshop, ... use the reputation results
                for f in rep:
                    f.result()
            list(pool.map(run_step, wave))
            if i == 1:                              # cf_scan waits inside for the reputation results
                bg += [pool.submit(run_step, s) for s in background]
        for f in rep + bg:
            f.result()
        if deep:                                    # needs crt.sh names + JS hashes + Cloudflare IP
            run_step(c.cf_followup)
            run_step(c.linked)
    if cancel is not None and cancel.is_set():
        return None
    c.checked_at = dt.datetime.now().isoformat(timespec="seconds")
    try:                                            # the team's own rules and the ready-made ones (rules.json)
        import rules
        rules.apply(c)
    except Exception as e:
        c.failed.append(f"Qaydalar ({e})")
        if _applog:
            _applog.error(f"{c.domain}: qaydalar işləmədi", True)
    c.score()
    c.tidy_text()
    return c


def run(raw, deep, out_dir):
    print(f"[*] {raw} yoxlanır{' (deep)' if deep else ''}...")
    c = analyze(raw, deep)
    if c is None:
        print(f"[!] '{raw}' üçün sayt tapılmadı — buraxıldı.")
        return None
    md = c.report(deep)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{c.domain}_{dt.datetime.now():%Y%m%d_%H%M}.md"
    path.write_text(md, encoding="utf-8")
    print(f"    {c.verdict} | score {c.total} | report: {path}")
    return c, path


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    ap = argparse.ArgumentParser(description="Anti-fraud merchant / website check → Markdown report")
    ap.add_argument("targets", nargs="*", help="domen, URL və ya descriptor (məs. \"ENGLISH LOLASPEAK.COM\")")
    ap.add_argument("--file", help="hər sətirdə bir domen olan fayl")
    ap.add_argument("--out", default="reports", help="report qovluğu (default: reports)")
    ap.add_argument("--quick", action="store_true", help="yalnız əsas yoxlamalar (deep olmadan)")
    a = ap.parse_args()
    targets = list(a.targets)
    if a.file:
        targets += [l.strip() for l in Path(a.file).read_text(encoding="utf-8").splitlines()
                    if l.strip() and not l.startswith("#")]
    if not targets:
        ap.print_help()
        return 1
    out = Path(a.out)
    results = [r for r in (run(t, not a.quick, out) for t in targets) if r]
    if len(results) > 1:
        lines = ["# Merchant Check — xülasə", f"Tarix: {dt.datetime.now():%Y-%m-%d %H:%M}\n",
                 "| Domen | Nəticə | Score | Report |", "|---|---|---|---|"]
        lines += [f"| {c.domain} | {c.verdict} | {c.total} | {p.name} |" for c, p in results]
        sp = out / f"summary_{dt.datetime.now():%Y%m%d_%H%M}.md"
        sp.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"[*] Xülasə: {sp}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
