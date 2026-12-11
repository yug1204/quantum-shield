"""Phase 6 endpoints: GET /projects/{id}/report, GET /report, GET /dashboard, GET/POST /users."""
from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..db import get_db
from ..models import (
    AuditReport,
    Certificate,
    Dependency,
    MigrationHistory,
    Project,
    Repository,
    User,
    ValidationRun,
    Vulnerability,
)
from ..services.pdf_report import render_audit_pdf
from .risk import evaluate_and_record_risk

router = APIRouter(tags=["Reports, Dashboard & Users"])


class UserCreateRequest(BaseModel):
    name: str
    email: str
    role: str = "analyst"


def _collect_report_data(db: Session, project: Project) -> dict:
    risk = evaluate_and_record_risk(db, project.id, persist=False)
    vulns = db.scalars(select(Vulnerability).where(Vulnerability.project_id == project.id)).all()
    certs = db.scalars(
        select(Certificate).join(Repository).where(Repository.project_id == project.id)
    ).all()
    deps = db.scalars(
        select(Dependency).join(Repository).where(Repository.project_id == project.id)
    ).all()
    migrations = db.scalars(
        select(MigrationHistory).where(MigrationHistory.project_id == project.id).order_by(MigrationHistory.id.desc())
    ).all()
    latest_val = db.scalars(
        select(ValidationRun).where(ValidationRun.project_id == project.id).order_by(ValidationRun.id.desc()).limit(1)
    ).first()

    return {
        "project_id": project.id,
        "project_name": project.name,
        "risk": risk,
        "vulnerabilities": [
            {
                "rule_id": v.rule_id,
                "algorithm": v.algorithm,
                "severity": v.severity,
                "status": v.status,
                "file_path": v.file_path,
                "line_number": v.line_number,
                "suggested_pqc": v.suggested_pqc,
            }
            for v in vulns
        ],
        "certificates": [
            {
                "file_path": c.file_path,
                "kind": c.kind,
                "key_algorithm": c.key_algorithm,
                "key_size": c.key_size,
                "quantum_vulnerable": c.quantum_vulnerable,
                "notes": c.notes,
            }
            for c in certs
        ],
        "dependencies": [
            {
                "ecosystem": d.ecosystem,
                "name": d.name,
                "version_spec": d.version_spec,
                "manifest_path": d.manifest_path,
                "is_crypto_library": d.is_crypto_library,
            }
            for d in deps
        ],
        "migrations": [
            {
                "file_path": m.file_path,
                "old_crypto": m.old_crypto,
                "new_crypto": m.new_crypto,
                "status": m.status,
            }
            for m in migrations
        ],
        "latest_validation": (
            {
                "syntax_ok": latest_val.syntax_ok,
                "tests_passed": latest_val.tests_passed,
                "tests_failed": latest_val.tests_failed,
                "findings_before": latest_val.findings_before,
                "findings_after": latest_val.findings_after,
                "benchmark_ms": latest_val.benchmark_ms,
                "memory_kb": latest_val.memory_kb,
            }
            if latest_val
            else None
        ),
    }


def _generate_project_report(project_id: int, fmt: str, db: Session):
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")

    data = _collect_report_data(db, project)
    settings.reports_dir.mkdir(parents=True, exist_ok=True)

    if fmt == "json":
        report_path = (settings.reports_dir / f"project_{project_id}_audit.json").as_posix()
        db.add(
            AuditReport(
                project_id=project_id,
                report_format="json",
                report_path=report_path,
                summary=data["risk"],
            )
        )
        db.commit()
        return data

    pdf_bytes = render_audit_pdf(data)
    out_file = settings.reports_dir / f"project_{project_id}_audit.pdf"
    out_file.write_bytes(pdf_bytes)
    db.add(
        AuditReport(
            project_id=project_id,
            report_format="pdf",
            report_path=out_file.as_posix(),
            summary=data["risk"],
        )
    )
    db.commit()

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="quantum_shield_project_{project_id}.pdf"'},
    )


@router.get("/projects/{project_id}/report")
def get_project_report(
    project_id: int,
    format: str = Query(default="pdf", pattern="^(pdf|json)$"),
    db: Session = Depends(get_db),
):
    return _generate_project_report(project_id, format, db)


@router.get("/report")
def get_report_root(
    project_id: int = Query(..., gt=0),
    format: str = Query(default="pdf", pattern="^(pdf|json)$"),
    db: Session = Depends(get_db),
):
    return _generate_project_report(project_id, format, db)


@router.get("/dashboard")
def get_dashboard(db: Session = Depends(get_db)):
    projects = db.scalars(select(Project).order_by(Project.id.desc())).all()
    project_cards = []
    readiness_values = []
    total_vulns = 0
    total_certs = 0
    total_migrations = 0

    for p in projects:
        risk = evaluate_and_record_risk(db, p.id, persist=False)
        readiness_values.append(risk["readiness_score"])
        total_vulns += risk["open_vulnerabilities"]
        total_certs += risk["vulnerable_certificates"]
        mig_count = len(db.scalars(select(MigrationHistory.id).where(MigrationHistory.project_id == p.id)).all())
        total_migrations += mig_count
        project_cards.append({
            "project_id": p.id,
            "name": p.name,
            "risk_score": risk["risk_score"],
            "readiness_score": risk["readiness_score"],
            "readiness_band": risk["readiness_band"],
            "risk_tier": risk["risk_tier"],
            "open_vulnerabilities": risk["open_vulnerabilities"],
            "vulnerable_certificates": risk["vulnerable_certificates"],
            "migrations": mig_count,
            "file_heatmap": risk["file_heatmap"][:5],
        })

    avg_readiness = round(sum(readiness_values) / len(readiness_values), 2) if readiness_values else 100.0
    return {
        "total_projects": len(projects),
        "average_readiness_score": avg_readiness,
        "total_open_vulnerabilities": total_vulns,
        "total_vulnerable_certificates": total_certs,
        "total_migrations": total_migrations,
        "projects": project_cards,
    }


@router.get("/users")
def list_users(db: Session = Depends(get_db)):
    users = db.scalars(select(User).order_by(User.id)).all()
    return [
        {"id": u.id, "name": u.name, "email": u.email, "role": u.role, "created_at": u.created_at.isoformat()}
        for u in users
    ]


@router.post("/users", status_code=201)
def create_user(body: UserCreateRequest, db: Session = Depends(get_db)):
    existing = db.scalars(select(User).where(User.email == body.email)).first()
    if existing:
        raise HTTPException(status_code=409, detail="Email already registered.")
    user = User(name=body.name, email=body.email, role=body.role)
    db.add(user)
    db.commit()
    db.refresh(user)
    return {"id": user.id, "name": user.name, "email": user.email, "role": user.role}
