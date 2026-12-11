"""Pydantic response schemas for Phase 6 migration impact."""

from pydantic import BaseModel


class AffectedFunction(BaseModel):
    name: str
    line: int | None = None
    end_line: int | None = None


class AffectedCaller(BaseModel):
    file_path: str
    function: str | None = None
    line: int | None = None


class DependencyImpact(BaseModel):
    affected_caller_count: int
    affected_callers: list[AffectedCaller]
    analysis_type: str


class FileMigrationImpact(BaseModel):
    file_path: str
    source_match_status: str
    finding_count: int
    rule_ids: list[str]
    severities: list[str]
    affected_functions: list[AffectedFunction]
    dependency_impact: DependencyImpact
    migration_complexity: str
    migration_priority: str


class MigrationSummary(BaseModel):
    total_findings: int
    affected_file_count: int
    unmatched_file_count: int
    complexity_counts: dict[str, int]


class RoadmapStep(BaseModel):
    step: int
    action: str


class MigrationImpactResponse(BaseModel):
    project_id: int
    summary: MigrationSummary
    files: list[FileMigrationImpact]
    migration_roadmap: list[RoadmapStep]
    limitations: list[str]
