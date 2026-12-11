from typing import Literal
from pydantic import BaseModel, Field


class RefactorRequest(BaseModel):
    rule_ids: list[str] = Field(..., min_length=1, max_length=50)


class RefactorAdviceResponse(BaseModel):
    rule_id: str
    migration_type: str
    recommended_action: str
    target_standard: str
    requires_manual_review: bool
    reason: str


class RefactorResponse(BaseModel):
    total_recommendations: int
    manual_review_required: bool
    recommendations: list[RefactorAdviceResponse]


class MigrateRequest(BaseModel):
    project_id: int | None = None
    apply: bool = False
    create_pr: bool = False
    base_branch: str = "main"


class CorrectedFileOut(BaseModel):
    file_path: str
    original_code: str
    corrected_code: str
    patch_diff: str
    is_wrapper: bool = False


class MigrationPatchOut(BaseModel):
    file_path: str
    rule_id: str
    old_crypto: str
    new_crypto: str
    status: str
    patch_diff: str
    notes: str


class MigrateResponse(BaseModel):
    project_id: int
    applied: bool
    files_modified: int
    wrapper_files_created: list[str]
    pr_url: str | None = None
    pr_payload: dict | None = None
    migrations: list[MigrationPatchOut]
    corrected_files: list[CorrectedFileOut] = []


class FixSnippetRequest(BaseModel):
    path: str = Field(default="snippet.py", min_length=1, max_length=512)
    language: str = Field(default="python", max_length=40)
    content: str = Field(..., min_length=1, max_length=200_000)


class FixSnippetResponse(BaseModel):
    path: str
    language: str
    total_findings: int
    findings: list[dict]
    original_code: str
    corrected_code: str
    patch_diff: str
    wrapper_files: list[CorrectedFileOut] = []


class GitHubSendRequest(BaseModel):
    action: Literal["issue", "pr"] = "pr"
    repo_url: str | None = None
    github_token: str = Field(..., min_length=1, max_length=500)
    base_branch: str = Field(default="main", min_length=1, max_length=100)
    title: str | None = None


class GitHubSendResponse(BaseModel):
    project_id: int
    action: Literal["issue", "pr"]
    repo: str
    url: str
    branch: str | None = None
    files_pushed: int = 0
    message: str
