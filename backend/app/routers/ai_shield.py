"""AI Web Dev Shield endpoints: project scan, instant pasted-files scan, and 1-click AI Fix Prompt."""
from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..ai.detector import CryptoDetector, SourceFile
from ..db import get_db
from ..models import Dependency, Project, Repository, Vulnerability
from ..services.ai_dev_shield import (
    build_ai_fix_prompt,
    get_plain_english,
    run_full_ai_dev_shield_scan,
)
from ..services.dependencies import parse_manifest
from ..services.file_filter import is_dependency_manifest
from .risk import evaluate_and_record_risk

router = APIRouter(tags=["AI Web Dev Shield"])

MAX_FILES = 250
MAX_FILE_BYTES = 1_000_000


class ProjectAiShieldRequest(BaseModel):
    verify_registry: bool = False


class QuickFileItem(BaseModel):
    path: str = Field(..., min_length=1, max_length=512)
    content: str = Field(..., max_length=300_000)


class QuickAiShieldRequest(BaseModel):
    project_name: str = Field(default="My AI Web App", max_length=200)
    files: list[QuickFileItem] = Field(..., min_length=1, max_length=30)
    verify_registry: bool = False


class FixPromptFindingItem(BaseModel):
    rule_id: str = "ISSUE"
    severity: str = "high"
    title: str = ""
    file_path: str = "unknown"
    line_number: int = 1
    evidence: str = ""
    recommendation: str = ""


class FixPromptRequest(BaseModel):
    project_name: str = Field(default="My Web App", max_length=200)
    target_tool: str = Field(default="Cursor / Claude / ChatGPT", max_length=100)
    findings: list[FixPromptFindingItem] = Field(..., min_length=1, max_length=50)


@router.post("/projects/{project_id}/ai-shield")
def scan_project_ai_shield(
    project_id: int,
    body: ProjectAiShieldRequest | None = None,
    db: Session = Depends(get_db),
):
    project = db.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found.")

    verify_reg = bool(body.verify_registry) if body else False

    existing_vulns = db.scalars(
        select(Vulnerability).where(Vulnerability.project_id == project_id)
    ).all()
    existing_dicts = [
        {
            "rule_id": v.rule_id,
            "category": v.category,
            "title": v.title,
            "algorithm": v.algorithm,
            "severity": v.severity,
            "confidence": v.confidence,
            "file_path": v.file_path,
            "line_number": v.line_number,
            "evidence": v.evidence,
            "explanation": v.explanation,
            "recommendation": v.recommendation,
            "suggested_pqc": v.suggested_pqc,
            "fingerprint": v.fingerprint,
            "plain_english": get_plain_english(v.rule_id, v.title, v.recommendation),
        }
        for v in existing_vulns
    ]

    deps = db.scalars(
        select(Dependency).join(Repository).where(Repository.project_id == project_id)
    ).all()
    dep_dicts = [
        {
            "ecosystem": d.ecosystem,
            "name": d.name,
            "version_spec": d.version_spec,
            "manifest_path": d.manifest_path,
        }
        for d in deps
    ]

    file_inputs: list[dict[str, str]] = []
    for repo in project.repositories:
        if repo.source.startswith("website:"):
            continue
        root = Path(repo.local_path)
        if not root.is_dir():
            continue
        root_resolved = root.resolve()
        for f in repo.files:
            if len(file_inputs) >= MAX_FILES:
                break
            if f.kind not in ("source", "config", "manifest"):
                continue
            full = (root_resolved / f.path).resolve()
            if root_resolved not in full.parents or not full.is_file():
                continue
            try:
                if full.stat().st_size > MAX_FILE_BYTES:
                    continue
                text = full.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            file_inputs.append({"path": f.path, "content": text})

    result = run_full_ai_dev_shield_scan(
        project_name=project.name,
        files=file_inputs,
        dependencies=dep_dicts,
        existing_findings=existing_dicts,
        verify_registry=verify_reg,
    )

    # Persist newly discovered AIDEV* findings into Vulnerability table
    existing_fps = {v.fingerprint for v in existing_vulns}
    added = 0
    for finding in result["findings"]:
        if not str(finding.get("rule_id", "")).startswith("AIDEV"):
            continue
        if finding["fingerprint"] in existing_fps:
            continue
        existing_fps.add(finding["fingerprint"])
        db.add(
            Vulnerability(
                project_id=project_id,
                rule_id=finding["rule_id"],
                category=finding["category"],
                title=finding["title"],
                algorithm=finding["algorithm"],
                severity=finding["severity"],
                confidence=finding["confidence"],
                source="ai_shield",
                file_path=finding["file_path"],
                line_number=finding["line_number"],
                evidence=finding["evidence"],
                explanation=finding["explanation"],
                recommendation=finding["recommendation"],
                suggested_pqc=finding["suggested_pqc"],
                fingerprint=finding["fingerprint"],
            )
        )
        added += 1

    if added > 0:
        db.commit()
        evaluate_and_record_risk(db, project_id, persist=True)

    return {"project_id": project_id, **result}


@router.post("/ai-shield/quick-scan")
def quick_scan_ai_shield(req: QuickAiShieldRequest):
    """Instant browser paste-and-scan across .env, code, SQL/Firestore rules, and package manifests."""
    raw_files = [{"path": f.path, "content": f.content} for f in req.files]

    # Parse any pasted manifest files (package.json, requirements.txt, pyproject.toml, etc.)
    parsed_deps: list[dict] = []
    source_for_crypto: list[SourceFile] = []
    for f in raw_files:
        if is_dependency_manifest(f["path"]):
            for d in parse_manifest(f["path"], f["content"]):
                parsed_deps.append({
                    "ecosystem": d.ecosystem,
                    "name": d.name,
                    "version_spec": d.version_spec,
                    "manifest_path": f["path"],
                })
        clean_path = f["path"].replace("\\", "/").lstrip("/") or "snippet.js"
        source_for_crypto.append(SourceFile(path=clean_path, content=f["content"]))

    crypto_findings = [
        {
            **cf.to_dict(),
            "plain_english": get_plain_english(cf.rule_id, cf.title, cf.recommendation),
        }
        for cf in CryptoDetector().scan_files(source_for_crypto)
    ]

    return run_full_ai_dev_shield_scan(
        project_name=req.project_name,
        files=raw_files,
        dependencies=parsed_deps,
        existing_findings=crypto_findings,
        verify_registry=req.verify_registry,
    )


@router.post("/ai-shield/fix-prompt")
def generate_fix_prompt_endpoint(req: FixPromptRequest):
    prompt = build_ai_fix_prompt(
        project_name=req.project_name,
        target_tool=req.target_tool,
        findings=[f.model_dump() for f in req.findings],
    )
    return {
        "project_name": req.project_name,
        "target_tool": req.target_tool,
        "issues_included": len(req.findings),
        "prompt": prompt,
    }
