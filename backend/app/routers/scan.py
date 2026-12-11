
from collections import Counter

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..ai.detector import CryptoDetector, SourceFile
from ..db import get_db
from ..models import Project
from ..models_vulnerability import Vulnerability
from ..risk.risk_engine import calculate_risk, get_risk_tier
from ..scan_schemas import ScanRequest, ScanResponse


router = APIRouter(tags=["cryptography scanning"])

detector = CryptoDetector()

MAX_FILES = 200
MAX_FILE_BYTES = 1_000_000
MAX_REQUEST_BYTES = 20_000_000


@router.post("/scan", response_model=ScanResponse)
def scan_project(
    payload: ScanRequest,
    db: Session = Depends(get_db),
):
    # Validate project exists
    project = db.query(Project).filter(
        Project.id == payload.project_id
    ).first()

    if project is None:
        raise HTTPException(
            status_code=404,
            detail=f"Project {payload.project_id} not found.",
        )

    # Validate number of files
    if len(payload.files) > MAX_FILES:
        raise HTTPException(
            status_code=413,
            detail=f"Maximum {MAX_FILES} files allowed per scan.",
        )

    # Validate total request size
    total_bytes = sum(
        len(file.content.encode("utf-8"))
        for file in payload.files
    )

    if total_bytes > MAX_REQUEST_BYTES:
        raise HTTPException(
            status_code=413,
            detail="Total scan request size exceeded.",
        )

    # Validate individual file sizes
    for file in payload.files:
        if len(file.content.encode("utf-8")) > MAX_FILE_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"File too large: {file.path}",
            )

    # Convert request files into detector input
    source_files = [
        SourceFile(
            path=file.path,
            content=file.content,
            language=file.language,
        )
        for file in payload.files
    ]

    # Run cryptographic vulnerability detection
    findings = detector.scan_files(source_files)

    # Calculate severity counts
    severity_counts = Counter(
        finding.severity.lower()
        for finding in findings
    )

    response_findings = []
    risk_scores = []

    try:
        for finding in findings:
            # Calculate risk for this finding
            risk = calculate_risk(finding.severity)
            risk_scores.append(risk["risk_score"])

            existing = (
                db.query(Vulnerability)
                .filter(
                    Vulnerability.project_id == payload.project_id,
                    Vulnerability.fingerprint == finding.fingerprint,
                )
                .first()
            )

            if existing:
                # Reopen an existing finding
                existing.status = "open"

            else:
                # Save new finding to database
                db.add(
                    Vulnerability(
                        project_id=payload.project_id,
                        rule_id=finding.rule_id,
                        category=finding.category,
                        title=finding.title,
                        algorithm=finding.algorithm,
                        severity=finding.severity,
                        confidence=finding.confidence,
                        file_path=finding.file_path,
                        line_number=finding.line_number,
                        evidence=finding.evidence,
                        explanation=finding.explanation,
                        recommendation=finding.recommendation,
                        suggested_pqc=finding.suggested_pqc,
                        fingerprint=finding.fingerprint,
                    )
                )

            # Convert Finding object into response dictionary
            response_findings.append(
                {
                    "rule_id": finding.rule_id,
                    "category": finding.category,
                    "title": finding.title,
                    "algorithm": finding.algorithm,
                    "severity": finding.severity,
                    "confidence": finding.confidence,
                    "risk_score": risk["risk_score"],
                    "risk_tier": risk["risk_tier"],
                    "file_path": finding.file_path,
                    "line_number": finding.line_number,
                    "evidence": finding.evidence,
                    "explanation": finding.explanation,
                    "recommendation": finding.recommendation,
                    "suggested_pqc": finding.suggested_pqc,
                    "fingerprint": finding.fingerprint,
                }
            )

        # Project score = highest individual finding score
        project_risk_score = max(risk_scores, default=0)
        project_risk_tier = get_risk_tier(project_risk_score)

        # Commit database changes
        db.commit()

    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="A duplicate finding was detected. Please retry the scan.",
        )

    except Exception:
        db.rollback()
        raise

    # Return API response
    return ScanResponse(
        project_id=payload.project_id,
        files_scanned=len(payload.files),
        total_findings=len(response_findings),
        severity_counts=dict(severity_counts),
        project_risk_score=project_risk_score,
        project_risk_tier=project_risk_tier,
        findings=response_findings,
    )
