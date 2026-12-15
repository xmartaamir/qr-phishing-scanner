# QR Phishing Scanner

**Check before you scan.**

QR codes are everywhere now — restaurant menus, parking payments, shop counters. Scammers stick fake QR codes over real ones, and one scan can take you to a fake bank or wallet page that steals your money.

This tool reads the QR code itself and checks the hidden link **before** you open it. Two ways in, same check:

1. **Scan QR Code** — point your camera at the code, or upload a photo of it. The link is extracted and scored instantly.
2. **Paste Link** — already have the link? Paste it and get the same trust score out of 100 with the red flags behind it.

If a QR code contains plain text instead of a web link (Wi-Fi details, a phone number…), the tool shows you the text and warns you — it never invents a score.

## Live tool

Open `index.html` in any browser — or use the hosted version linked from my LinkedIn post. No install, no commands, no sign-up.

The live tool has a premium enterprise look: a living Earth modelled on how Earth really looks from space (vivid blue oceans with sun glint, cloud swirls, thin blue atmosphere rim, white polar ice), lit by the **real sun for your current time** across the full 24-hour cycle (actual solar-position math — sunrise angle in the morning, sun high at midday, terminator at sunset, golden city lights glowing on the night side), 36 realistic satellites (gold-foil bodies, blue solar wings, dishes) circulating in real orbital planes — LEO, ISS-type 51.6°, sun-synchronous polar, MEO GPS-type and GEO equatorial — with Kepler relative speeds (higher orbits move slower), a metallic shield, glass trust-score and red-flag panels, and a premium camera scanning frame. A small LIVE EARTH pill shows your local time and whether your side of Earth is in day, sunrise, sunset or night. Everything — including the jsQR decoding library — is embedded in the single HTML file, so it works offline too.

**Privacy:** camera frames, uploaded photos and links are processed only inside your browser. Nothing is uploaded anywhere, ever. Camera access is asked only when you tap “Start Camera”, and you can stop it any time.

## Free vs Pro

| Free (live now) | Pro (unlocks after payment — coming soon) |
|---|---|
| Camera QR scan | **Automatic Scanner — automatically checks QR codes and links for phishing in the background** |
| Upload a QR photo | Bulk link checking |
| Paste-a-link check | Downloadable PDF / branded report |
| Trust score + red flags | Scan history |

Pro features are shown locked in the tool so you can see what is coming. No payment is taken on the page yet.

## Run the Python version

```bash
python3 qr_scanner.py "http://paypal-secure-login.qr-link.tk/verify"
# Trust score: 30/100 — HIGH RISK

python3 qr_scanner.py --image qr-photo.png   # decode a QR image, then check its link
python3 qr_scanner.py                        # demo mode
```

URL checking is Python 3 standard library only, no network calls. The `--image` mode needs one optional package for QR decoding (`pip install opencv-python-headless`, or `pip install pyzbar pillow`); without it, the tool tells you exactly what to install.

## How the score works

The score starts at 100 and points are subtracted for every phishing signal in the link itself:

| Signal | Points |
|---|---|
| Raw IP address instead of a domain | −30 |
| Brand impersonation (says PayPal, domain is not PayPal) | −25 |
| Shortened link hiding the destination | −20 |
| `@` in the address hiding the real site | −20 |
| Suspicious domain ending (.tk, .xyz, .click…) | −15 |
| No HTTPS | −15 |
| Punycode domain (xn--) faking a trusted name | −15 |
| Too many subdomains | −10 |
| Non-standard port | −10 |
| Hyphen-stuffed domain / very long link | −8 |
| Numbers in the domain | −5 |
| Pressure words (login, verify, prize, claim…) | −5 each, max −15 |

**70–100 LOW RISK · 40–69 MEDIUM RISK · 0–39 HIGH RISK**

## Honest limits

This checks the link itself, in your browser, with zero network calls. A low score is a warning, not proof of a scam. A high score is not a guarantee of safety. When in doubt, do not open the link — type the official website yourself instead.
