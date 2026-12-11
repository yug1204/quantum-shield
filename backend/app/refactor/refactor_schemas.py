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
