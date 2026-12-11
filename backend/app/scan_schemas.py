from pydantic import BaseModel, ConfigDict, Field


class ScanFileInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str = Field(..., min_length=1, max_length=1024)
    content: str = Field(..., max_length=1_000_000)
    language: str = Field(default="unknown", max_length=40)


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    project_id: int = Field(..., gt=0)
    files: list[ScanFileInput] = Field(..., max_length=200)


class FindingResponse(BaseModel):
    rule_id: str
    category: str
    title: str
    algorithm: str
    severity: str
    confidence: str
    risk_score: int
    risk_tier: str
    file_path: str
    line_number: int
    evidence: str
    explanation: str
    recommendation: str
    suggested_pqc: str
    fingerprint: str


class ScanResponse(BaseModel):
    project_id: int
    files_scanned: int
    total_findings: int
    severity_counts: dict[str, int]
    project_risk_score: int
    project_risk_tier: str
    findings: list[FindingResponse]
