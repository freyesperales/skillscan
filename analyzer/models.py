from pydantic import BaseModel


class Finding(BaseModel):
    id: str
    category: str
    severity: str          # critical | high | medium | low | info
    title: str
    description: str
    match: str
    offset_start: int
    offset_end: int
    remediation: str


class AnalysisResult(BaseModel):
    score: int
    risk_level: str        # safe | low | moderate | high | critical
    findings: list[Finding]
    stats: dict
    input_type: str        # prompt | mcp
