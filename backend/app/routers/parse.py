"""Phase 2 endpoints: Parse an ingested project, persist AST/Graph DB, and query/export graph."""
from __future__ import annotations

import sys
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

PROJECT_ROOT = Path(__file__).resolve().parents[3]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from parsers import parse_project  # noqa: E402

from ..config import settings
from ..db import get_db
from ..models import ASTRecord, GraphEdge, GraphNode, Project
from ..services.graph_sync import sync_graph_to_neo4j

router = APIRouter(tags=["AST & Graph"])


def persist_parse_graph(db: Session, project_id: int, file_id_map: dict[str, int], parsed_result: dict) -> None:
    """Persist AST summary, call graph nodes, and edges into relational Graph tables."""
    db.execute(delete(GraphEdge).where(GraphEdge.project_id == project_id))
    db.execute(delete(GraphNode).where(GraphNode.project_id == project_id))
    db.execute(delete(ASTRecord).where(ASTRecord.project_id == project_id))

    ast_by_path: dict[str, ASTRecord] = {}
    for pf in parsed_result.get("files", []):
        rec = ASTRecord(
            project_id=project_id,
            file_id=file_id_map.get(pf["path"]),
            file_path=pf["path"],
            language=pf["language"],
            ast_json=pf,
        )
        db.add(rec)
        db.flush()
        ast_by_path[pf["path"]] = rec

    call_graph = parsed_result.get("call_graph", {})
    for node in call_graph.get("nodes", []):
        rec = ast_by_path.get(node.get("path", ""))
        db.add(
            GraphNode(
                project_id=project_id,
                ast_id=rec.id if rec else None,
                node_key=node["id"],
                node_type="function",
                label=node["qualname"],
                file_path=node.get("path", ""),
                line_no=node.get("line", 0),
            )
        )

    for edge in call_graph.get("edges", []):
        db.add(
            GraphEdge(
                project_id=project_id,
                from_node=edge["from"],
                to_node=edge.get("to_node") or edge.get("resolved") or edge.get("to", ""),
                edge_type=edge.get("kind", "call"),
                line_no=edge.get("line", 0),
            )
        )


@router.post("/projects/{project_id}/parse")
def parse_project_endpoint(project_id: int, db: Session = Depends(get_db)):
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")

    results = []
    for repo in project.repositories:
        if repo.source.startswith("website:"):
            raise HTTPException(
                status_code=400,
                detail="This project is a website target. Re-scan it from the Website Scanner tab.",
            )
        root = Path(repo.local_path)
        if not root.is_dir():
            raise HTTPException(
                status_code=410,
                detail="Source files are no longer on the server. Ingest the project again.",
            )

        files = [
            {"path": file.path, "language": file.language, "kind": file.kind}
            for file in repo.files
        ]
        file_id_map = {file.path: file.id for file in repo.files}
        parsed_result = parse_project(root, files)
        persist_parse_graph(db, project_id, file_id_map, parsed_result)
        results.append({"repository_id": repo.id, **parsed_result})

    db.commit()
    return {"project_id": project_id, "repositories": results}


@router.get("/projects/{project_id}/graph")
def get_project_graph(
    project_id: int,
    format: str = Query(default="json", pattern="^(json|cypher)$"),
    db: Session = Depends(get_db),
):
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")

    nodes = db.scalars(select(GraphNode).where(GraphNode.project_id == project_id)).all()
    edges = db.scalars(select(GraphEdge).where(GraphEdge.project_id == project_id)).all()

    if format == "cypher":
        def _esc(val: str) -> str:
            return val.replace("\\", "\\\\").replace("'", "\\'")

        lines = [
            f"MERGE (:CodeNode {{key: '{_esc(n.node_key)}', label: '{_esc(n.label)}', "
            f"type: '{_esc(n.node_type)}', path: '{_esc(n.file_path)}', line: {n.line_no}}});"
            for n in nodes
        ]
        for e in edges:
            lines.append(
                f"MATCH (a:CodeNode {{key: '{_esc(e.from_node)}'}}), (b:CodeNode {{key: '{_esc(e.to_node)}'}}) "
                f"MERGE (a)-[:{e.edge_type.upper()} {{line: {e.line_no}}}]->(b);"
            )
        return PlainTextResponse("\n".join(lines), media_type="text/plain")

    return {
        "project_id": project_id,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "nodes": [
            {
                "id": n.node_key,
                "type": n.node_type,
                "label": n.label,
                "file_path": n.file_path,
                "line_no": n.line_no,
            }
            for n in nodes
        ],
        "edges": [
            {
                "from": e.from_node,
                "to": e.to_node,
                "type": e.edge_type,
                "line_no": e.line_no,
            }
            for e in edges
        ],
    }


@router.post("/projects/{project_id}/graph/sync")
def sync_project_graph_neo4j(project_id: int, db: Session = Depends(get_db)):
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")

    nodes = db.scalars(select(GraphNode).where(GraphNode.project_id == project_id)).all()
    edges = db.scalars(select(GraphEdge).where(GraphEdge.project_id == project_id)).all()

    return sync_graph_to_neo4j(
        neo4j_url=settings.neo4j_url,
        user=settings.neo4j_user,
        password=settings.neo4j_password,
        nodes=[
            {
                "node_key": n.node_key,
                "label": n.label,
                "node_type": n.node_type,
                "file_path": n.file_path,
                "line_no": n.line_no,
            }
            for n in nodes
        ],
        edges=[
            {
                "from_node": e.from_node,
                "to_node": e.to_node,
                "edge_type": e.edge_type,
                "line_no": e.line_no,
            }
            for e in edges
        ],
    )
