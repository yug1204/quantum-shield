"""Phase 6 endpoint: PQC migration impact analysis."""

import sys
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

PROJECT_ROOT = Path(__file__).resolve().parents[3]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from parsers import parse_project

from ..db import get_db
from ..migration.impact_engine import analyze_migration_impact
from ..migration.migration_schemas import MigrationImpactResponse
from ..models import Project
from ..models_vulnerability import Vulnerability


router = APIRouter(tags=["migration impact"])


@router.post(
    "/projects/{project_id}/migration-impact",
    response_model=MigrationImpactResponse,
)
def migration_impact(
    project_id: int,
    db: Session = Depends(get_db),
):
    """Analyze the migration impact of persisted cryptographic findings."""

    project = db.get(Project, project_id)

    if not project:
        raise HTTPException(
            status_code=404,
            detail="Project not found.",
        )

    findings = (
        db.query(Vulnerability)
        .filter(Vulnerability.project_id == project_id)
        .all()
    )

    finding_data = [
        {
            "rule_id": finding.rule_id,
            "severity": finding.severity,
            "file_path": finding.file_path,
            "line_number": finding.line_number,
        }
        for finding in findings
    ]

    parsed_files = []
    graph_nodes = []
    graph_edges = []

    for repo in project.repositories:
        root = Path(repo.local_path)

        if not root.is_dir():
            raise HTTPException(
                status_code=410,
                detail=(
                    "Source files are no longer on the server. "
                    "Ingest the project again."
                ),
            )

        files = [
            {
                "path": file.path,
                "language": file.language,
                "kind": file.kind,
            }
            for file in repo.files
        ]

        parsed_result = parse_project(root, files)

        parsed_files.extend(parsed_result.get("files", []))

        call_graph = parsed_result.get("call_graph", {})
        graph_nodes.extend(call_graph.get("nodes", []))
        graph_edges.extend(call_graph.get("edges", []))

    combined_graph = {
        "nodes": graph_nodes,
        "edges": graph_edges,
    }

    analysis = analyze_migration_impact(
        findings=finding_data,
        parsed_files=parsed_files,
        call_graph=combined_graph,
    )

    return {
        "project_id": project_id,
        **analysis,
    }
