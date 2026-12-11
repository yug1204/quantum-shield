"""Phase 4 & 6 endpoints: GET /projects/{id}/risk, GET /risk, GET /history."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import (
    AuditReport,
    Certificate,
    Dependency,
    File,
    MigrationHistory,
    Project,
    Repository,
    RiskScore,
    ValidationRun,
    Vulnerability,
)
from ..risk.risk_engine import compute_project_risk

router = APIRouter(tags=["Quantum Risk & History"])


def evaluate_and_record_risk(db: Session, project_id: int, *, persist: bool = True) -> dict:
    vulns = db.scalars(select(Vulnerability).where(Vulnerability.project_id == project_id)).all()
    certs = db.scalars(
        select(Certificate).join(Repository).where(Repository.project_id == project_id)
    ).all()
    deps = db.scalars(
        select(Dependency).join(Repository).where(Repository.project_id == project_id)
    ).all()
    file_count = len(
        db.scalars(select(File.id).join(Repository).where(Repository.project_id == project_id)).all()
    )

    assessment = compute_project_risk(
        vulnerabilities=[
            {
                "rule_id": v.rule_id,
                "severity": v.severity,
                "algorithm": v.algorithm,
                "title": v.title,
                "file_path": v.file_path,
                "line_number": v.line_number,
                "status": v.status,
            }
            for v in vulns
        ],
        certificates=[
            {
                "file_path": c.file_path,
                "quantum_vulnerable": c.quantum_vulnerable,
                "notes": c.notes,
            }
            for c in certs
        ],
        dependencies=[
            {"name": d.name, "is_crypto_library": d.is_crypto_library}
            for d in deps
        ],
        total_files=max(file_count, 1),
    )
    payload = assessment.to_dict()
    if persist:
        db.add(
            RiskScore(
                project_id=project_id,
                severity_score=assessment.severity,
                exposure_score=assessment.exposure,
                quantum_impact_score=assessment.quantum_impact,
                business_criticality_score=assessment.business_criticality,
                migration_cost_score=assessment.migration_cost,
                risk_score=assessment.risk_score,
                readiness_score=assessment.readiness_score,
                level=assessment.readiness_band,
                details={
                    "risk_tier": assessment.risk_tier,
                    "open_vulnerabilities": assessment.open_vulnerabilities,
                    "vulnerable_certificates": assessment.vulnerable_certificates,
                    "crypto_dependencies": assessment.crypto_dependencies,
                },
            )
        )
        db.commit()
    return {"project_id": project_id, **payload}


@router.get("/projects/{project_id}/risk")
def get_project_risk(project_id: int, db: Session = Depends(get_db)):
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")
    return evaluate_and_record_risk(db, project_id, persist=True)


@router.get("/risk")
def list_all_project_risks(db: Session = Depends(get_db)):
    projects = db.scalars(select(Project).order_by(Project.id.desc())).all()
    return [evaluate_and_record_risk(db, p.id, persist=False) for p in projects]


@router.get("/history")
def get_audit_history(project_id: int | None = None, db: Session = Depends(get_db)):
    """Combined timeline of risk snapshots, migrations, validations, and audit reports."""
    q_risk = select(RiskScore)
    q_mig = select(MigrationHistory)
    q_val = select(ValidationRun)
    q_rep = select(AuditReport)
    if project_id is not None:
        q_risk = q_risk.where(RiskScore.project_id == project_id)
        q_mig = q_mig.where(MigrationHistory.project_id == project_id)
        q_val = q_val.where(ValidationRun.project_id == project_id)
        q_rep = q_rep.where(AuditReport.project_id == project_id)

    risks = db.scalars(q_risk.order_by(RiskScore.id.desc()).limit(50)).all()
    migrations = db.scalars(q_mig.order_by(MigrationHistory.id.desc()).limit(50)).all()
    validations = db.scalars(q_val.order_by(ValidationRun.id.desc()).limit(50)).all()
    reports = db.scalars(q_rep.order_by(AuditReport.id.desc()).limit(50)).all()

    return {
        "risk_history": [
            {
                "id": r.id,
                "project_id": r.project_id,
                "risk_score": r.risk_score,
                "readiness_score": r.readiness_score,
                "level": r.level,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in risks
        ],
        "migrations": [
            {
                "id": m.id,
                "project_id": m.project_id,
                "file_path": m.file_path,
                "old_crypto": m.old_crypto,
                "new_crypto": m.new_crypto,
                "status": m.status,
                "pr_url": m.pr_url,
                "created_at": m.created_at.isoformat() if m.created_at else None,
            }
            for m in migrations
        ],
        "validations": [
            {
                "id": v.id,
                "project_id": v.project_id,
                "syntax_ok": v.syntax_ok,
                "tests_passed": v.tests_passed,
                "tests_failed": v.tests_failed,
                "findings_before": v.findings_before,
                "findings_after": v.findings_after,
                "benchmark_ms": v.benchmark_ms,
                "created_at": v.created_at.isoformat() if v.created_at else None,
            }
            for v in validations
        ],
        "reports": [
            {
                "id": rep.id,
                "project_id": rep.project_id,
                "report_format": rep.report_format,
                "report_path": rep.report_path,
                "generated_at": rep.generated_at.isoformat() if rep.generated_at else None,
            }
            for rep in reports
        ],
    }
