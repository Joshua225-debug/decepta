import re

from backend.app.analyzers.message_rules import MESSAGE_RULES
from backend.app.analyzers.url_analyzer import LEVELS, analyze_url
from backend.app.schemas.analysis import AnalyzeResponse, Finding

URL_PATTERN = re.compile(r"(https?://[^\s<>\"']+|www\.[^\s<>\"']+)", re.IGNORECASE)
MAX_LINKS = 5  # cap work per request


def extract_urls(text: str) -> list[str]:
    urls = [u.rstrip(".,;:!?)") for u in URL_PATTERN.findall(text)]
    return list(dict.fromkeys(urls))[:MAX_LINKS]  # dedupe, keep order


def analyze_message(raw_text: str) -> AnalyzeResponse:
    text = raw_text.strip()
    if not text:
        raise ValueError("Please paste a message to check.")

    findings = [f for rule in MESSAGE_RULES if (f := rule(text)) is not None]

    worst_link_score = 0
    for url in extract_urls(text):
        try:
            result = analyze_url(url)
        except ValueError:
            continue
        worst_link_score = max(worst_link_score, result.risk_score)
        for f in result.findings:
            findings.append(Finding(
                points=0,  # link points are counted via worst_link_score
                title=f"Link: {f.title}",
                why_it_matters=f.why_it_matters,
                technical_detail=f"{url} | {f.technical_detail}",
                matched_phrases=[url],
            ))

    message_points = sum(f.points for f in findings)
    score = min(100, message_points + worst_link_score)

    for minimum, level, summary, action in LEVELS:
        if score >= minimum:
            break

    return AnalyzeResponse(
        url="(message)",
        risk_score=score,
        risk_level=level,
        summary=summary,
        findings=findings,
        recommended_action=action,
    )