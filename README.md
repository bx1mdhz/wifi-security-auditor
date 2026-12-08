# Wi-Fi Security Auditor v1

**Is your own Wi-Fi safe? Answer 6 questions and get a score + fixes
in simple English and French.**

A defensive Python tool for a small business or home owner. You type in
the details of your own Wi-Fi (name, encryption type, password, WPS on/off,
channel, connected devices, nearby network names) and it scores the setup
and tells you exactly what to fix — in English and in French.

> ⚠️ **Legal warning — read this first.**
> Only audit a Wi-Fi network **you own** or have **written permission** to
> test. This tool never captures packets, never cracks anything, never
> attacks any network and never tries to connect to one. Your password is
> checked locally only (length + character classes + a bundled list of
> common passwords) and is **never stored, sent or logged**.

## What it checks (6 checks, 0–100 score)

| Check | Weight | What it means |
|---|---|---|
| Encryption type | 40 | WPA3 (40) > WPA2 (30) > WPA (15) > WEP / open (0) |
| Password strength | 25 | Length + mixed characters; common passwords (like `12345678`, `password`, `maroc123`) score 0 |
| WPS disabled | 15 | WPS has a known PIN weakness — turn it off |
| Wi-Fi channel | 5 | On 2.4 GHz use 1, 6 or 11 (no overlap); 5 GHz any channel |
| Unknown connected devices | 10 | Any connected MAC you do not recognise is flagged |
| Rogue access point | 5 | Another network nearby with the same name as yours may be a fake copy |

## Run it

```bash
cd wifi-security-auditor
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
# Open http://127.0.0.1:3131
```

1. Click **Audit my Wi-Fi** in Demo mode first — it uses the bundled sample
   (a café network with a weak password, WPS on, a bad channel, an unknown
   phone and a fake copy of the network).
2. For a real audit, choose **Audit my own Wi-Fi** and fill in your network
   details. Find the channel and connected devices in your router's admin
   page, and the nearby network names in your phone's Wi-Fi list.

## CLI

```bash
python wifi_auditor.py demo
python wifi_auditor.py audit --ssid "Shop-WiFi" --encryption WPA2 --password "YourPass123!" --wps off --channel 6 --clients 50:C7:BF:12:34:56 --known-clients 50:C7:BF:12:34:56
python wifi_auditor.py list
python wifi_auditor.py report 1 --output report.md
```

## Files

| File | What it does |
|---|---|
| `app.py` | Flask web UI (port 3131) |
| `wifi_auditor.py` | Command-line interface |
| `auditor.py` | 6 checks, password strength, scoring, bilingual fixes |
| `db.py` | SQLite audit history (`wifi_auditor.db`) |
| `data/common_passwords.txt` | Bundled list of common weak passwords (check only) |
| `templates/`, `static/` | Web UI |
| `tests/test_wifi_auditor.py` | Unit tests (pytest) |

## Test it

```bash
pip install pytest
pytest -q
```

## License

MIT — Mohamed Kadim, 2026. Defensive use only.

---

![Signature — KADIM Mohamed](static/signature.svg)

**BY: KADIM Mohamed**
