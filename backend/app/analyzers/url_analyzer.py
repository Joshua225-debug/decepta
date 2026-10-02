from urllib.parse import urlparse

from backend.app.analyzers.url_rules import ALL_RULES
from backend.app.schemas.analysis import AnalyzeResponse

# (minimum score, level, summary, recommended action), checked from the top
LEVELS = [
    (60, "High risk",
     "We found several strong warning signs. This looks like it could be deceptive.",
     "Don't click or enter any personal details. If it claims to be from an organization, contact them through their official website or app."),
    (35, "Suspicious",
     "We found several warning signs.",
     "Be careful. Don't enter passwords, card details or OTPs until you have verified this through an official channel."),
    (15, "Caution",
     "Some things look unusual.",
     "Take a moment to double-check before continuing."),
    (0, "Low risk",
     "We didn't detect obvious warning signs in the address itself.",
     "This is not a guarantee of safety. Stay alert, especially if you are asked for personal information."),
]


def analyze_url(raw_url: str) -> AnalyzeResponse:
    url = raw_url.strip()
    if "://" not in url:
        url = "https://" + url  # people paste "example.com" without a scheme

    try:
        parts = urlparse(url)
    except ValueError:
        raise ValueError("That doesn't look like a valid link.")
    if not parts.hostname:
        raise ValueError("That doesn't look like a valid link.")

    findings = [f for rule in ALL_RULES if (f := rule(url, parts)) is not None]
    score = min(100, sum(f.points for f in findings))

    for minimum, level, summary, action in LEVELS:
        if score >= minimum:
            break

    return AnalyzeResponse(
        url=url,
        risk_score=score,
        risk_level=level,
        summary=summary,
        findings=findings,
        recommended_action=action,
    )