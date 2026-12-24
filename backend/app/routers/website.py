"""Defensive Website Vulnerability & PQC Scanner API endpoints."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
import httpx
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import Certificate, Project, Repository, RiskScore, Vulnerability
from ..services.website_scanner import WebsiteScanError, scan_website
from .risk import evaluate_and_record_risk

router = APIRouter(prefix="/website", tags=["Website Vulnerability Scanner"])


class WebsiteScanRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=1000, examples=["https://example.com"])
    project_name: str | None = Field(default=None, max_length=200)
    save_as_project: bool = True
    scan_scripts: bool = True


@router.post("/scan")
def scan_website_endpoint(req: WebsiteScanRequest, db: Session = Depends(get_db)):
    try:
        result = scan_website(req.url, scan_scripts=req.scan_scripts)
    except WebsiteScanError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except (httpx.HTTPError, OSError) as exc:
        raise HTTPException(status_code=502, detail=f"Failed to reach website '{req.url}': {exc}")

    if req.save_as_project:
        project = Project(
            name=req.project_name.strip() if req.project_name and req.project_name.strip() else result["host"],
            description=f"Website scan: {result['final_url']}",
        )
        tls_meta = result.get("tls") or {}
        repo = Repository(
            project=project,
            source=f"website:{result['final_url']}",
            local_path="",
            summary={
                "kind": "website",
                "security_score": result["security_score"],
                "grade": result["grade"],
                "http_status": result["http_status"],
                "total_findings": result["total_findings"],
                "tls_version": tls_meta.get("tls_version"),
                "hybrid_pqc_kex": tls_meta.get("hybrid_pqc_kex", False),
            },
        )

        cert_meta = tls_meta.get("certificate") if isinstance(tls_meta, dict) else None
        if cert_meta:
            notes: list[str] = []
            if cert_meta.get("quantum_vulnerable"):
                notes.append(f"{cert_meta.get('key_algorithm')} is vulnerable to Shor's algorithm")
            if isinstance(cert_meta.get("expires_in_days"), int) and cert_meta["expires_in_days"] < 0:
                notes.append("Certificate has expired")
            repo.certificates.append(
                Certificate(
                    file_path=f"tls://{result['host']}:{result['port']}",
                    kind="x509_certificate",
                    key_algorithm=cert_meta.get("key_algorithm"),
                    key_size=cert_meta.get("key_size"),
                    curve=cert_meta.get("curve"),
                    subject=cert_meta.get("subject"),
                    issuer=cert_meta.get("issuer"),
                    signature_hash=cert_meta.get("signature_hash"),
                    fingerprint_sha256=cert_meta.get("fingerprint_sha256"),
                    quantum_vulnerable=bool(cert_meta.get("quantum_vulnerable")),
                    notes=notes,
                )
            )

        db.add(project)
        db.flush()

        seen_fingerprints: set[str] = set()
        for f in result["findings"]:
            fp = f["fingerprint"]
            if fp in seen_fingerprints:
                continue
            seen_fingerprints.add(fp)
            db.add(
                Vulnerability(
                    project_id=project.id,
                    rule_id=f["rule_id"],
                    category=f["category"],
                    title=f["title"],
                    algorithm=f["algorithm"],
                    severity=f["severity"],
                    confidence=f["confidence"],
                    source="website",
                    file_path=f["file_path"],
                    line_number=f["line_number"],
                    evidence=f["evidence"],
                    explanation=f["explanation"],
                    recommendation=f["recommendation"],
                    suggested_pqc=f["suggested_pqc"],
                    fingerprint=fp,
                )
            )

        db.commit()
        evaluate_and_record_risk(db, project.id, persist=True)
        result["project_id"] = project.id
    else:
        result["project_id"] = None

    return result


@router.get("/scans")
def list_website_scans(db: Session = Depends(get_db)):
    rows = db.execute(
        select(Repository, Project)
        .join(Project, Repository.project_id == Project.id)
        .where(Repository.source.like("website:%"))
        .order_by(Repository.id.desc())
        .limit(30)
    ).all()

    items: list[dict] = []
    for repo, project in rows:
        latest_risk = db.scalars(
            select(RiskScore)
            .where(RiskScore.project_id == project.id)
            .order_by(RiskScore.id.desc())
            .limit(1)
        ).first()
        items.append({
            "project_id": project.id,
            "name": project.name,
            "url": repo.source.removeprefix("website:"),
            "summary": repo.summary or {},
            "created_at": repo.created_at.isoformat() if repo.created_at else None,
            "risk_score": latest_risk.risk_score if latest_risk else None,
            "readiness_score": latest_risk.readiness_score if latest_risk else None,
            "level": latest_risk.level if latest_risk else None,
        })
    return items
