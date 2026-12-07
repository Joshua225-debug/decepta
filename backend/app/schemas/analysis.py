from pydantic import BaseModel, Field, model_validator


class AnalyzeRequest(BaseModel):
    # max_length stops someone sending a 10 MB "URL" to our server
    url: str = Field(min_length=1, max_length=2048)


class Finding(BaseModel):
    points: int             # contribution to the score (negative = reduces it)
    title: str              # plain language, shown to everyday users
    why_it_matters: str     # shown under "Why did Decepta say this?"
    technical_detail: str   # shown in the expandable technical section
    # Exact pieces of the user's text that triggered this finding.
    # The frontend highlights these. Empty for findings with nothing to point at.
    matched_phrases: list[str] = []
    # "high" | "medium" | "low" | "info". Worked out from points if not given.
    severity: str = ""
    # What the clue is about: "content", "sender", "links" or "context".
    category: str = "content"

    @model_validator(mode="after")
    def _default_severity(self):
        if not self.severity:
            if self.points >= 25:
                self.severity = "high"
            elif self.points >= 12:
                self.severity = "medium"
            elif self.points > 0:
                self.severity = "low"
            else:
                self.severity = "info"
        return self


class AnalyzeResponse(BaseModel):
    url: str
    risk_score: int
    risk_level: str
    summary: str
    findings: list[Finding]
    recommended_action: str


class MessageRequest(BaseModel):
    text: str = Field(min_length=1, max_length=5000)
