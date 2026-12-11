"""Neo4j Graph DB sync over HTTP transactional Cypher API (zero extra dependencies)."""
from __future__ import annotations

from typing import Iterable, Mapping

import httpx


def build_cypher_statements(
    nodes: Iterable[Mapping[str, object]],
    edges: Iterable[Mapping[str, object]],
) -> list[dict]:
    statements: list[dict] = []
    node_list = [
        {
            "key": str(n.get("node_key") or n.get("id", "")),
            "label": str(n.get("label", "")),
            "type": str(n.get("node_type") or n.get("type", "function")),
            "path": str(n.get("file_path", "")),
            "line": int(n.get("line_no") or 0),
        }
        for n in nodes
    ]
    if node_list:
        statements.append({
            "statement": (
                "UNWIND $rows AS row "
                "MERGE (n:CodeNode {key: row.key}) "
                "SET n.label = row.label, n.type = row.type, n.path = row.path, n.line = row.line"
            ),
            "parameters": {"rows": node_list},
        })

    edge_list = [
        {
            "from_key": str(e.get("from_node") or e.get("from", "")),
            "to_key": str(e.get("to_node") or e.get("to", "")),
            "edge_type": str(e.get("edge_type") or e.get("type", "call")),
            "line": int(e.get("line_no") or 0),
        }
        for e in edges
    ]
    if edge_list:
        statements.append({
            "statement": (
                "UNWIND $rows AS row "
                "MATCH (a:CodeNode {key: row.from_key}) "
                "MERGE (b:CodeNode {key: row.to_key}) "
                "MERGE (a)-[r:CALLS {type: row.edge_type, line: row.line}]->(b)"
            ),
            "parameters": {"rows": edge_list},
        })
    return statements


def sync_graph_to_neo4j(
    *,
    neo4j_url: str | None,
    user: str,
    password: str,
    nodes: list[dict],
    edges: list[dict],
) -> dict:
    statements = build_cypher_statements(nodes, edges)
    if not neo4j_url:
        return {
            "synced": False,
            "reason": "NEO4J_URL not configured; returning prepared Cypher batch.",
            "statement_count": len(statements),
            "node_count": len(nodes),
            "edge_count": len(edges),
            "statements": statements,
        }

    endpoint = neo4j_url.rstrip("/") + "/db/neo4j/tx/commit"
    resp = httpx.post(
        endpoint,
        auth=(user, password),
        json={"statements": statements},
        timeout=10.0,
    )
    resp.raise_for_status()
    data = resp.json()
    errors = data.get("errors") or []
    return {
        "synced": len(errors) == 0,
        "endpoint": endpoint,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "errors": errors,
    }
