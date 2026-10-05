# DECEPTA

**See Through Deception.**

Decepta helps ordinary people answer one question: _"Is this real?"_
Paste a suspicious link or message and Decepta explains, in plain language,
what looks wrong and what to do next.

## What it does today

- **Check a link**: analyzes the structure of a URL using 9 rules
  (HTTPS, IP address hosts, "@" tricks, brand impersonation, look-alike
  characters, suspicious endings, and more).
- **Check a message**: finds scam language (urgency, requests for OTP/PIN,
  fake prizes, fee requests, unrealistic earnings) and analyzes any links inside.
- **Explains every result**: each finding says what we found and why it matters.
- **Technical details** are available but hidden by default.

## What it does NOT do (yet)

- It does not open or visit links. It analyzes the text only.
- No threat-intelligence lookups, domain-age checks, or machine learning yet.
- No email, screenshot, or phone-number analysis.
- It is an assessment tool, not a guarantee. A "Low risk" result does not mean safe.

## Tech stack

Python, FastAPI, Pydantic, pytest, plain HTML/CSS/JavaScript.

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
cd frontend
python -m http.server 5500
```

Open http://127.0.0.1:5500

## Run the tests

```powershell
python -m pytest backend/tests -v
```

## Project structure

- `backend/app/analyzers/`: URL and message detection rules
- `backend/app/schemas/`: request and response models
- `backend/tests/`: pytest suite (27 tests)
- `frontend/`: the web interface
- `docs/`: notes and privacy information

## Known limitations

- Rules are keyword and pattern based, so they can be evaded with rewording or misspellings.
- Some genuine messages may be flagged, and some scams will be missed.
- Scores and thresholds are starting estimates, not yet validated on a large dataset.

## Roadmap

Threat intelligence, machine learning, email and screenshot analysis,
Nigeria-focused scam patterns, browser extension.
