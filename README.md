# DECEPTA

**See Through Deception.**

Decepta helps ordinary people answer one question: _"Is this real?"_
Paste a suspicious link, SMS, WhatsApp message or email, and Decepta explains,
in plain language, what looks wrong and what to do next.

**Live:** https://decepta-8aaa2.web.app

![A Decepta result showing the risk score and the clues it found](docs/screenshot.png)

## Why

Phishing and scam messages (fake bank alerts, "verify your BVN", fake jobs
that ask for fees, loan-app threats) reach millions of people in Nigeria
every day. Most scam checkers give a bare "safe / unsafe" answer. Decepta
shows its reasoning, so people learn to spot the tricks themselves.

## What it does

- **Checks links**: 14 structural checks, including IP-address hosts, "@"
  tricks, brand impersonation, look-alike domains (`paypa1.com`, `rnicrosoft`),
  punycode, URL shorteners, redirect parameters and login pages on free hosting.
- **Checks messages**: 16 scam patterns, such as urgency, requests for
  OTP/PIN/passwords, threats of account loss, fake prizes, unusual payment
  requests, and Nigeria-specific scams (BVN/NIN requests, "mistaken transfer",
  job fees, loan-app shaming).
- **Checks the sender** of pasted emails: look-alike sender domains, a display
  name that doesn't match the domain, organisations writing from free email,
  and a Reply-To that differs from the sender.
- **Reads the context**: single weak signals stay low, and dangerous
  combinations score higher (for example "asks for your password AND gives a
  link to type it in"). It also catches link text that shows one website but
  goes to another.
- **Explains every result**: each clue has a severity, a plain-English
  explanation, and the exact words in the message highlighted.
- **Learn section**: short guides to common Nigerian scams and where to
  report them.

## How it works

A rule-based, explainable engine. Each clue adds points, and the total
(0–100) maps to a level:

| Score | Level |
|---|---|
| 0–14 | Low risk |
| 15–34 | Caution |
| 35–59 | Suspicious |
| 60–100 | High risk |

I chose rules over machine learning on purpose: every score can be traced
back to the exact clues behind it.

## Accuracy (measured, not guessed)

The engine is tested against a labelled set of real-style scam and genuine
messages, plus a **held-out set** written after the rules were finished, to
check that it works on messages it was not tuned on.

| Test set | Cases | Precision | Recall |
|---|---|---|---|
| Main set | 53 | 1.00 | 0.93 |
| Held-out set | 15 | 0.88 | 1.00 |

Reproduce it yourself:

```powershell
python -m backend.tests.detection_metrics
python -m backend.tests.detection_holdout
```

The misses are documented as known limitations in the test files, not hidden.

## Security and privacy

Decepta is a security tool, so it was built to be safe itself:

- **Nothing is stored.** There is no database, and no text is sent to third parties.
  See [docs/privacy.md](docs/privacy.md).
- **Links are never opened.** They are only read as text.
- **XSS protection**: results are rendered with `textContent` only, never `innerHTML`.
- **Strict Content Security Policy** and security headers on the website
  (no inline scripts, no framing, no referrer).
- **API hardening**: a CORS allow-list, a 40 KB request limit, input length
  limits, and a rate limit of 20 checks per minute per visitor.
- **A rate-limit bypass I found and fixed**: the API runs behind Cloudflare
  and Render's router, so the visitor's address arrives in the
  `X-Forwarded-For` header. Trusting the first entry let anyone dodge the
  limit by faking a new address on every request. I proved this on the live
  server, then fixed it by reading the entry added by the trusted proxies
  ([backend/app/client_ip.py](backend/app/client_ip.py)). Regression tests
  stop it from coming back.
- **No visitor IPs in the server logs.**

## Tech stack

- **Backend:** Python, FastAPI, Pydantic, slowapi, hosted on Render and Vercel
- **Frontend:** plain HTML, CSS and JavaScript (no framework), hosted on Firebase Hosting and Vercel
- **Tests:** pytest, 129 tests

## Run it locally

```powershell
git clone https://github.com/Joshua225-debug/decepta.git
cd decepta
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn backend.app.main:app --reload
```

In a second terminal:

```powershell
cd public
python -m http.server 5500
```

Open http://127.0.0.1:5500

## Run the tests

```powershell
python -m pytest backend/tests -v
```

## Project structure

- `backend/app/analyzers/`: link, message, sender and context rules, and the email parser
- `backend/app/client_ip.py`: safe visitor-address detection for rate limiting
- `backend/app/schemas/`: request and response models
- `backend/tests/`: the pytest suite and the labelled detection test sets
- `public/`: the web interface (served by Firebase and Vercel)
- `index.py`, `vercel.json`, `backend/app/vercel_app.py`: the Vercel setup (API under `/api`)
- `docs/`: privacy information and notes

## Honest limits

Decepta gives an **assessment, not a guarantee**. A "Low risk" result does not mean safe.

- The rules are pattern based, so scammers who reword carefully can evade them.
- Some genuine messages are flagged (for example a real CBN notice that mentions BVN).
- It cannot follow redirect chains or check whether a domain is new.
- It does not check email authentication (SPF/DKIM/DMARC).
- The list of known brands is small (no OPay, Moniepoint or DHL yet).

## Roadmap

- Raw email header analysis (SPF/DKIM/DMARC)
- More Nigerian brands and banks
- An optional AI second opinion, opt-in and disclosed in the privacy notice first
- A browser extension

## Author

Built by Joshua Abiamowei as a cybersecurity portfolio project.
