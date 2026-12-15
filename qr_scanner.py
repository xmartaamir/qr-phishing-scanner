#!/usr/bin/env python3
"""
QR Phishing Scanner — check before you scan.

Paste the link hidden inside a QR code (or any suspicious URL) and get a
trust score out of 100 with the red flags behind it.

How it works: the score starts at 100 and points are subtracted for every
phishing signal found in the URL itself — no network calls, no tracking,
nothing leaves your machine. A low score is a warning, not proof; a high
score is not a guarantee. When in doubt, do not open the link.

Usage:
    python3 qr_scanner.py "https://example.com"
    python3 qr_scanner.py --image qr-photo.png   # decode a QR image, then check its link
    python3 qr_scanner.py            # runs the built-in demos

The --image mode needs one optional dependency for QR decoding:
    pip install opencv-python-headless     (or: pip install pyzbar pillow)
Without it, --image explains what to install; URL checking always works
with the standard library alone. The browser tool (index.html) scans with
the camera or a photo with no install at all.
"""

import json
import re
import sys
from urllib.parse import urlparse

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "cutt.ly", "is.gd", "v.gd",
    "ow.ly", "rebrand.ly", "bl.ink", "tiny.cc", "s.id", "shorturl.at",
    "qr.ae", "t.ly", "clck.ru", "gg.gg",
}

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "link", "zip",
    "mov", "work", "buzz", "icu", "rest", "quest", "cam", "monster",
    "online", "site", "fun", "live", "shop",
}

# Brand names phishers love to impersonate. If the brand appears in the
# subdomain or path but the real domain is not the brand's own, that is
# impersonation.
BRANDS = {
    "paypal": {"paypal.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.de", "amazon.in"},
    "google": {"google.com", "google.co.uk", "google.com.pk"},
    "microsoft": {"microsoft.com", "live.com", "office.com"},
    "apple": {"apple.com", "icloud.com"},
    "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com", "wa.me"},
    "netflix": {"netflix.com"},
    "easypaisa": {"easypaisa.com.pk"},
    "jazzcash": {"jazzcash.com.pk"},
    "binance": {"binance.com"},
    "coinbase": {"coinbase.com"},
    "linkedin": {"linkedin.com"},
    "github": {"github.com"},
}

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "secure", "update", "confirm", "wallet", "prize",
    "free", "gift", "claim", "password", "otp", "account", "signin",
    "banking", "suspended", "urgent", "winner", "reward",
]

IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


SECOND_LEVEL = {"com", "co", "org", "net", "gov", "edu", "ac"}


def registrable_domain(host):
    """Registrable domain, handling endings like .com.pk and .co.uk."""
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in SECOND_LEVEL and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def scan_url(raw_url):
    """Return (score, band, flags) for one URL. flags = [(points, text)]."""
    url = raw_url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "https://" + url
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    domain = registrable_domain(host)
    subdomain = host[: -(len(domain) + 1)] if host.endswith("." + domain) else ""
    path = (parsed.path or "").lower()
    full = url.lower()

    score = 100
    flags = []

    def deduct(points, text):
        nonlocal score
        score -= points
        flags.append((points, text))

    if IP_RE.match(host):
        deduct(30, "Link goes to a raw IP address, not a real domain")
    if domain in SHORTENERS:
        deduct(20, f"Shortened link ({domain}) hides the real destination")
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in SUSPICIOUS_TLDS:
        deduct(15, f"Suspicious domain ending (.{tld}) often used by scammers")
    if parsed.scheme != "https":
        deduct(15, "No HTTPS — connection is not encrypted")
    if "@" in url.split("://", 1)[-1].split("/", 1)[0]:
        deduct(20, "'@' in the address hides the real destination")
    if host.startswith("xn--") or ".xn--" in host:
        deduct(15, "Punycode domain (xn--) can fake a trusted name")

    for brand, official in BRANDS.items():
        if domain in official:
            continue
        if brand in subdomain or brand in path or brand in domain.split(".")[0]:
            deduct(25, f"Pretends to be {brand.title()} but the domain is {domain}")
            break

    if host.count(".") >= 4:
        deduct(10, "Too many subdomains — a classic hiding trick")
    label = domain.split(".")[0]
    if label.count("-") >= 3:
        deduct(8, "Domain stuffed with hyphens")
    if any(ch.isdigit() for ch in label) and not IP_RE.match(host):
        deduct(5, "Numbers inside the domain name")
    if len(url) > 75:
        deduct(8, "Unusually long link")
    if parsed.port and parsed.port not in (80, 443):
        deduct(10, f"Non-standard port ({parsed.port})")

    hits = [kw for kw in SUSPICIOUS_KEYWORDS if kw in path or kw in subdomain]
    if hits:
        deduct(min(5 * len(hits), 15),
               "Pressure words in the link: " + ", ".join(hits[:3]))

    score = max(0, score)
    band = "LOW RISK" if score >= 70 else "MEDIUM RISK" if score >= 40 else "HIGH RISK"
    return score, band, flags


def report(url):
    score, band, flags = scan_url(url)
    print(f"\nURL: {url}")
    print(f"Trust score: {score}/100 — {band}")
    if flags:
        print("Red flags:")
        for points, text in flags:
            print(f"  -{points:<3} {text}")
    else:
        print("No red flags found in the link itself.")
    return score, band, flags


DEMOS = [
    "http://paypal-secure-login.qr-link.tk/verify",
    "https://bit.ly/free-prize-claim",
    "https://www.google.com",
]

def decode_qr_image(path):
    """Decode the first QR code in an image file. Optional dependency:
    OpenCV (cv2) or pyzbar+Pillow. Returns the decoded text, or None if no
    QR code is found. Raises RuntimeError if no decoder is installed."""
    try:
        import cv2
    except ImportError:
        cv2 = None
    if cv2 is not None:
        img = cv2.imread(path)
        if img is None:
            raise RuntimeError(f"Could not read image: {path}")
        text, _points, _straight = cv2.QRCodeDetector().detectAndDecode(img)
        return text or None
    try:
        from PIL import Image
        from pyzbar.pyzbar import decode as _zbar_decode
    except ImportError:
        raise RuntimeError(
            "QR image decoding needs one optional package:\n"
            "    pip install opencv-python-headless\n"
            "or: pip install pyzbar pillow\n"
            "URL checking works without it: python3 qr_scanner.py \"<url>\""
        )
    results = _zbar_decode(Image.open(path))
    return results[0].data.decode("utf-8", "replace") if results else None


def report_image(path):
    try:
        text = decode_qr_image(path)
    except RuntimeError as e:
        print(e)
        return
    if not text:
        print(f"No QR code found in {path}. Try a sharper, straighter photo.")
        return
    print(f"\nQR code contains: {text}")
    if re.match(r"^https?://\S+$", text.strip()) or \
            re.match(r"^[\w-]+(\.[\w-]+)+([/?#]\S*)?$", text.strip()):
        report(text.strip())
    else:
        print("This QR code does not contain a web link, so there is no link "
              "to score. Read it carefully before acting on it.")


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "--image":
        report_image(sys.argv[2])
    elif len(sys.argv) > 1:
        report(sys.argv[1])
    else:
        print("QR Phishing Scanner — demo mode (pass a URL to check your own)")
        for demo in DEMOS:
            report(demo)
