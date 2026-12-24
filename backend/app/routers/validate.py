"""Phase 6 endpoints: POST /projects/{id}/validate and POST /validate."""
from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import MigrationHistory, Project, ValidationRun, Vulnerability
from ..validation.validator import validate_repository

router = APIRouter(tags=["Validation Engine"])


class ValidateRequest(BaseModel):
    project_id: int | None = None
    run_tests: bool = True


def _execute_validation(project_id: int, run_tests: bool, db: Session) -> dict:
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")
    if not project.repositories:
        raise HTTPException(status_code=400, detail="Project has no repositories.")

    repo = project.repositories[0]
    if repo.source.startswith("website:"):
        raise HTTPException(
            status_code=400,
            detail="This project is a website target. Re-scan it from the Website Scanner tab.",
        )
    root = Path(repo.local_path)
    if not root.is_dir():
        raise HTTPException(status_code=410, detail="Repository files unavailable on server.")

    prior_count = len(
        db.scalars(select(Vulnerability).where(Vulnerability.project_id == project_id)).all()
    )
    files = [{"path": f.path, "language": f.language, "kind": f.kind} for f in repo.files]
    result = validate_repository(
        repo_root=root,
        files=files,
        findings_before=prior_count,
        run_tests=run_tests,
    )

    db.add(
        ValidationRun(
            project_id=project_id,
            syntax_ok=result["syntax_ok"],
            tests_passed=result["tests_passed"],
            tests_failed=result["tests_failed"],
            findings_before=result["findings_before"],
            findings_after=result["findings_after"],
            benchmark_ms=result["benchmark_ms"],
            memory_kb=result["memory_kb"],
            details={
                "files_checked": result["files_checked"],
                "syntax_errors": result["syntax_errors"],
                "findings_reduced_by": result["findings_reduced_by"],
            },
        )
    )

    if result["syntax_ok"] and result["tests_failed"] == 0:
        applied_rows = db.scalars(
            select(MigrationHistory).where(
                MigrationHistory.project_id == project_id,
                MigrationHistory.status == "applied",
            )
        ).all()
        for row in applied_rows:
            row.status = "validated"

    db.commit()
    return {"project_id": project_id, **result}


@router.post("/projects/{project_id}/validate")
def validate_project(project_id: int, body: ValidateRequest | None = None, db: Session = Depends(get_db)):
    run_tests = body.run_tests if body else True
    return _execute_validation(project_id, run_tests, db)


@router.post("/validate")
def validate_root(body: ValidateRequest, db: Session = Depends(get_db)):
    if not body.project_id:
        raise HTTPException(status_code=422, detail="project_id is required.")
    return _execute_validation(body.project_id, body.run_tests, db)
