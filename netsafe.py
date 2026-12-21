"""
Merchant Check — safe network access, shared by every module.

- ssl_context(): Python 3.13+ turns on VERIFY_X509_STRICT, which rejects many corporate TLS inspection CAs
  ("Missing Authority Key Identifier") even when Windows trusts them. Only that flag is cleared:
  the chain, host name and expiry are still checked.
- open_url(): only http / https, never file: / ftp:, and never a private, loopback or link-local address
  (also after every redirect). A hostile page can then not make the PC open a Windows file share or send
  requests into the bank's internal network.
- read_limited(): a total time limit for the whole download, not only for each read.
"""
import ipaddress
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request


def ssl_context():
    ctx = ssl.create_default_context()
    strict = getattr(ssl, "VERIFY_X509_STRICT", 0)
    if strict:
        ctx.verify_flags &= ~strict          # chain, host name and expiry are still checked
    return ctx


class UnsafeURL(urllib.error.URLError):
    pass


def _ip_ok(ip):
    try:
        return ipaddress.ip_address(ip.split("%")[0]).is_global
    except ValueError:
        return False


def is_public_host(host):
    """True when every address of host is a public internet address.
    When the name cannot be resolved here (explicit corporate proxy without local DNS), a normal domain name
    is allowed (the proxy resolves it), but IP literals, 'localhost' and single-label names are not."""
    if not host:
        return False
    h = host.strip("[]").rstrip(".").lower()
    try:
        ipaddress.ip_address(h.split("%")[0])
        return _ip_ok(h)
    except ValueError:
        pass
    if "." not in h or h == "localhost" or h.endswith((".localhost", ".local", ".internal", ".lan", ".corp",
                                                         ".home", ".intranet")):
        return False
    try:
        infos = socket.getaddrinfo(h, None)
    except OSError:
        return True
    ips = {i[4][0] for i in infos}
    return bool(ips) and all(_ip_ok(ip) for ip in ips)


def check_url(url):
    p = urllib.parse.urlsplit(url)
    if p.scheme not in ("http", "https"):
        raise UnsafeURL(f"icazəsiz ünvan sxemi: {p.scheme or '?'}")
    if not is_public_host(p.hostname):
        raise UnsafeURL(f"daxili / şəxsi ünvana sorğu bloklandı: {p.hostname or '?'}")
    return url


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(urllib.parse.urljoin(req.full_url, newurl))
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _build(ctx):
    """Opener without FileHandler / FTPHandler / DataHandler: only http and https."""
    od = urllib.request.OpenerDirector()
    for h in (urllib.request.ProxyHandler(), urllib.request.UnknownHandler(), urllib.request.HTTPHandler(),
              urllib.request.HTTPSHandler(context=ctx), urllib.request.HTTPDefaultErrorHandler(),
              _SafeRedirect(), urllib.request.HTTPErrorProcessor()):
        od.add_handler(h)
    return od


def open_url(req, timeout=25, context=None, check=True):
    """urlopen() that refuses file:, ftp:, private and internal addresses (also on redirects)."""
    url = req.full_url if isinstance(req, urllib.request.Request) else req
    if check:
        check_url(url)
    return _build(context or ssl_context()).open(req, timeout=timeout)


def read_limited(resp, max_bytes, deadline):
    """Reads at most max_bytes; stops with TimeoutError once time.monotonic() passes deadline."""
    out = bytearray()
    while len(out) < max_bytes:
        if time.monotonic() > deadline:
            raise TimeoutError("yükləmə vaxtı bitdi")
        rd = getattr(resp, "read1", None) or resp.read      # read1: returns what has arrived, does not wait for 64 KB
        chunk = rd(min(65536, max_bytes - len(out)))
        if not chunk:
            break
        out += chunk
    return bytes(out)


# ---------------------------------------------------------------- card numbers (one rule for every module)
import re as _re

# 13–19 digits; between digits up to 3 separators: spaces (also non-breaking), . _ / \ - and dashes
PAN_RE = _re.compile(r"(?<!\d)\d(?:[\s ._/\\\-‐-―]{0,3}\d){12,18}(?!\d)")


def _luhn(digits):
    total, alt = 0, False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _is_pan(match_text):
    digits = "".join(ch for ch in match_text if ch.isdigit())
    return 13 <= len(digits) <= 19 and (_luhn(digits) or len(digits) == 16)   # mistyped 16-digit numbers too


def looks_like_pan(text):
    """True if the text contains a possible card number (any separators)."""
    return any(_is_pan(m.group(0)) for m in PAN_RE.finditer(str(text or "")))


def mask_pans(text, repl=" [kart nömrəsi silindi] "):
    """Card numbers replaced. Returns (clean_text, how_many)."""
    n = 0

    def one(m):
        nonlocal n
        if not _is_pan(m.group(0)):
            return m.group(0)
        n += 1
        return repl
    return PAN_RE.sub(one, str(text or "")), n
