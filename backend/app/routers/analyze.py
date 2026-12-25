
from collections import Counter
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from parsers import parse_project

from ..ai.detector import CryptoDetector, SourceFile, enrich_finding_with_llm
from ..config import settings
from ..db import get_db
from ..models import Project
from ..models_vulnerability import Vulnerability
from ..risk.risk_engine import calculate_risk, get_risk_tier
from ..services.ai_dev_shield import get_plain_english
from .parse import persist_parse_graph
from .risk import evaluate_and_record_risk


router = APIRouter(tags=["Project Analysis"])

detector = CryptoDetector()

MAX_FILES = 200
MAX_FILE_BYTES = 1_000_000
MAX_REQUEST_BYTES = 20_000_000


@router.post("/projects/{project_id}/analyze")
def analyze_project(
    project_id: int,
    db: Session = Depends(get_db),
):
    project = db.get(Project, project_id)

    if project is None:
        raise HTTPException(
            status_code=404,
            detail="Project not found.",
        )

    parsed_repositories = []
    source_files = []
    total_bytes = 0

    for repo in project.repositories:
        if repo.source.startswith("website:"):
            raise HTTPException(
                status_code=400,
                detail="This project is a website target. Re-scan it from the Website Scanner tab.",
            )
        root = Path(repo.local_path).resolve()

        if not root.is_dir():
            raise HTTPException(
                status_code=410,
                detail=f"Repository {repo.id} source files are unavailable.",
            )

        metadata = [
            {
                "path": file.path,
                "language": file.language,
                "kind": file.kind,
            }
            for file in repo.files
        ]

        parse_result = parse_project(root, metadata)
        file_id_map = {file.path: file.id for file in repo.files}
        persist_parse_graph(db, project_id, file_id_map, parse_result)

        parsed_repositories.append(
            {
                "repository_id": repo.id,
                **parse_result,
            }
        )

        for file in repo.files:
            if file.kind not in ("source", "config"):
                continue

            if file.kind == "source" and file.language not in (
                "python", "java", "c", "cpp", "javascript", "typescript"
            ):
                continue

            if len(source_files) >= MAX_FILES:
                raise HTTPException(
                    status_code=413,
                    detail=f"Maximum {MAX_FILES} source files allowed.",
                )

            full_path = (root / file.path).resolve()

            if root not in full_path.parents:
                continue

            try:
                if not full_path.is_file():
                    continue

                size = full_path.stat().st_size

                if size > MAX_FILE_BYTES:
                    continue

                total_bytes += size

                if total_bytes > MAX_REQUEST_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail="Total source size exceeded.",
                    )

                content = full_path.read_text(
                    encoding="utf-8",
                    errors="replace",
                )

            except OSError:
                continue

            source_files.append(
                SourceFile(
                    path=file.path,
                    content=content,
                    language=file.language,
                )
            )

    raw_findings = detector.scan_files(source_files)
    parsed_files_all = [
        pf for repo_res in parsed_repositories for pf in repo_res.get("files", [])
    ]
    ast_findings = detector.scan_parsed_files(parsed_files_all)

    # Deduplicate by (file_path, line_number, rule_id) keeping rule findings and AST-only findings
    seen_keys = {(f.file_path, f.line_number, f.rule_id) for f in raw_findings}
    findings = list(raw_findings)
    finding_sources: dict[str, str] = {f.fingerprint: "rule" for f in raw_findings}
    for af in ast_findings:
        key = (af.file_path, af.line_number, af.rule_id)
        if key not in seen_keys:
            seen_keys.add(key)
            findings.append(af)
            finding_sources[af.fingerprint] = "ast"

    if settings.llm_endpoint:
        enriched = []
        for f in findings[:10]:
            ef = enrich_finding_with_llm(
                f,
                endpoint=settings.llm_endpoint,
                api_key=settings.llm_api_key,
                model=settings.llm_model,
            )
            if ef.explanation != f.explanation:
                finding_sources[ef.fingerprint] = "llm"
            enriched.append(ef)
        findings = enriched + findings[10:]

    severity_counts = Counter(
        finding.severity.lower()
        for finding in findings
    )

    response_findings = []
    risk_scores = []

    try:
        for finding in findings:
            risk = calculate_risk(finding.severity)
            risk_scores.append(risk["risk_score"])

            existing = (
                db.query(Vulnerability)
                .filter(
                    Vulnerability.project_id == project_id,
                    Vulnerability.fingerprint == finding.fingerprint,
                )
                .first()
            )

            if existing:
                existing.status = "open"
            else:
                db.add(
                    Vulnerability(
                        project_id=project_id,
                        rule_id=finding.rule_id,
                        category=finding.category,
                        title=finding.title,
                        algorithm=finding.algorithm,
                        severity=finding.severity,
                        confidence=finding.confidence,
                        source=finding_sources.get(finding.fingerprint, "rule"),
                        file_path=finding.file_path,
                        line_number=finding.line_number,
                        evidence=finding.evidence,
                        explanation=finding.explanation,
                        recommendation=finding.recommendation,
                        suggested_pqc=finding.suggested_pqc,
                        fingerprint=finding.fingerprint,
                    )
                )

            response_findings.append(
                {
                    **finding.to_dict(),
                    "source": finding_sources.get(finding.fingerprint, "rule"),
                    "risk_score": risk["risk_score"],
                    "risk_tier": risk["risk_tier"],
                    "plain_english": get_plain_english(
                        finding.rule_id,
                        finding.title,
                        finding.recommendation,
                    ),
                }
            )

        db.commit()

    except Exception:
        db.rollback()
        raise

    risk_assessment = evaluate_and_record_risk(db, project_id, persist=True)
    project_risk_score = max(risk_scores, default=0)

    return {
        "project_id": project_id,
        "repositories_analyzed": len(parsed_repositories),
        "files_scanned": len(source_files),
        "total_findings": len(response_findings),
        "severity_counts": dict(severity_counts),
        "project_risk_score": project_risk_score,
        "project_risk_tier": get_risk_tier(project_risk_score),
        "quantum_risk": risk_assessment,
        "repositories": parsed_repositories,
        "findings": response_findings,
    }
