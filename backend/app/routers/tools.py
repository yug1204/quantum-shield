"""Advanced tools router: Live TLS scanner, CycloneDX CBOM, Mosca HNDL calculator, CI gate."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import Certificate, Dependency, Project, Repository, Vulnerability
from ..services.advanced_tools import (
    build_cyclonedx_cbom,
    calculate_mosca_hndl,
    generate_ci_gate_yaml,
    scan_live_tls,
)

router = APIRouter(tags=["Advanced Security Tools"])


class TlsScanRequest(BaseModel):
    host: str = Field(..., min_length=1, max_length=300, examples=["github.com"])
    port: int = Field(default=443, ge=1, le=65535)


class HndlRequest(BaseModel):
    data_shelf_life_years: float = Field(default=10.0, ge=0.0, le=100.0)
    migration_time_years: float = Field(default=3.0, ge=0.0, le=50.0)
    crqc_horizon_years: float = Field(default=8.0, ge=0.5, le=50.0)


class CiGateRequest(BaseModel):
    project_name: str = Field(default="quantum-shield-target", min_length=1, max_length=200)
    min_readiness_score: int = Field(default=70, ge=0, le=100)
    block_quantum_vulnerable: bool = True


@router.post("/tools/tls-scan")
def tls_scan_endpoint(req: TlsScanRequest):
    try:
        return scan_live_tls(req.host, req.port)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"TLS handshake failed for {req.host}:{req.port}: {exc}")


@router.post("/tools/hndl-calculator")
def hndl_calculator_endpoint(req: HndlRequest):
    return calculate_mosca_hndl(
        data_shelf_life_years=req.data_shelf_life_years,
        migration_time_years=req.migration_time_years,
        crqc_horizon_years=req.crqc_horizon_years,
    )


@router.post("/tools/ci-gate")
def ci_gate_endpoint(req: CiGateRequest):
    return generate_ci_gate_yaml(
        project_name=req.project_name,
        min_readiness_score=req.min_readiness_score,
        block_quantum_vulnerable=req.block_quantum_vulnerable,
    )


@router.get("/projects/{project_id}/cbom")
def get_project_cbom(
    project_id: int,
    download: bool = Query(default=False),
    db: Session = Depends(get_db),
):
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")

    vulns = db.scalars(select(Vulnerability).where(Vulnerability.project_id == project_id)).all()
    certs = db.scalars(select(Certificate).join(Repository).where(Repository.project_id == project_id)).all()
    deps = db.scalars(select(Dependency).join(Repository).where(Repository.project_id == project_id)).all()

    cbom = build_cyclonedx_cbom(
        project_id=project_id,
        project_name=project.name,
        vulnerabilities=[
            {
                "rule_id": v.rule_id,
                "algorithm": v.algorithm,
                "category": v.category,
                "file_path": v.file_path,
                "line_number": v.line_number,
            }
            for v in vulns
        ],
        certificates=[
            {
                "file_path": c.file_path,
                "kind": c.kind,
                "key_algorithm": c.key_algorithm,
                "key_size": c.key_size,
            }
            for c in certs
        ],
        dependencies=[
            {
                "ecosystem": d.ecosystem,
                "name": d.name,
                "version_spec": d.version_spec,
                "is_crypto_library": d.is_crypto_library,
            }
            for d in deps
        ],
    )
    if download:
        return JSONResponse(
            content=cbom,
            headers={"Content-Disposition": f'attachment; filename="project_{project_id}_cbom.cyclonedx.json"'},
        )
    return cbom
