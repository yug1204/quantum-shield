"""Intraprocedural CFG and DFG builders for brace-delimited languages (Java, C, C++, JS, TS)."""
from __future__ import annotations

import re
from typing import Any

from .java_parser import _mask

_BRANCH_RE = re.compile(r"^\s*(?:if|else\s+if|switch)\s*\(")
_LOOP_RE = re.compile(r"^\s*(?:for|while|do)\b")
_RETURN_RE = re.compile(r"^\s*(?:return|throw)\b")
_ASSIGN_RE = re.compile(
    r"^\s*(?:(?:const|let|var|final|auto|unsigned|signed|int|long|char|void|String|byte|var)\s+)*"
    r"([A-Za-z_$][\w$]*)\s*(?:\[[^\]]*\])?\s*(?:=|\+=|-=|\*=|/=)"
)
_IDENT_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\b")
_KEYWORDS = {
    "if", "else", "for", "while", "do", "switch", "case", "default", "break", "continue",
    "return", "throw", "try", "catch", "finally", "new", "const", "let", "var", "function",
    "class", "struct", "void", "int", "long", "char", "float", "double", "boolean", "bool",
    "public", "private", "protected", "static", "final", "true", "false", "null", "nullptr",
    "this", "super", "import", "export", "from", "sizeof", "typeof", "async", "await",
}


def build_clike_flow_graphs(
    source: str,
    path: str,
    functions: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build best-effort CFG and DFG for each parsed function in a C-like/Java/JS file."""
    masked = _mask(source)
    raw_lines = source.splitlines()
    masked_lines = masked.splitlines()

    cfg_graphs: list[dict[str, Any]] = []
    dfg_graphs: list[dict[str, Any]] = []

    for fn in functions:
        fn_id = f"{path}::{fn['id']}"
        start = max(1, int(fn.get("line", 1)))
        end = min(len(raw_lines), int(fn.get("end_line", start)))
        if start > end:
            continue

        # Build CFG nodes & edges over statements in [start, end]
        cfg_nodes: list[dict[str, Any]] = [
            {"id": f"{fn_id}::entry", "kind": "entry", "label": "ENTRY", "line": start},
        ]
        exit_id = f"{fn_id}::exit"
        cfg_edges: list[dict[str, Any]] = []
        prev_ids = [f"{fn_id}::entry"]

        # Track DFG defs & uses
        definitions: list[dict[str, Any]] = []
        usages: list[dict[str, Any]] = []
        dfg_edges: list[dict[str, Any]] = []
        last_def: dict[str, dict[str, Any]] = {}

        for param in fn.get("params", []):
            p_def = {"id": f"{fn_id}::def::{param}@{start}", "name": param, "line": start, "kind": "param"}
            definitions.append(p_def)
            last_def[param] = p_def

        node_idx = 0
        for line_no in range(start, end + 1):
            stmt = raw_lines[line_no - 1].strip()
            m_stmt = masked_lines[line_no - 1].strip()
            if not m_stmt or m_stmt in ("{", "}", "};"):
                continue

            node_idx += 1
            nid = f"{fn_id}::n{node_idx}"
            if _LOOP_RE.match(m_stmt):
                kind = "loop_condition"
            elif _BRANCH_RE.match(m_stmt):
                kind = "condition"
            elif _RETURN_RE.match(m_stmt):
                kind = "return"
            else:
                kind = "statement"

            cfg_nodes.append({"id": nid, "kind": kind, "label": stmt[:200], "line": line_no})
            for prev in prev_ids:
                edge_kind = "true" if prev.endswith("cond") else "normal"
                cfg_edges.append({"from": prev, "to": nid, "kind": edge_kind})

            if kind == "loop_condition":
                cfg_edges.append({"from": nid, "to": nid, "kind": "loop_back"})
                prev_ids = [nid]
            elif kind == "return":
                cfg_edges.append({"from": nid, "to": exit_id, "kind": "return"})
                prev_ids = []
            else:
                prev_ids = [nid]

            # DFG extraction for this line
            assigned_var = None
            m_assign = _ASSIGN_RE.match(m_stmt)
            rhs_text = m_stmt
            if m_assign:
                assigned_var = m_assign.group(1)
                rhs_text = m_stmt[m_assign.end() :]

            for ident_match in _IDENT_RE.finditer(rhs_text):
                name = ident_match.group(1)
                if name in _KEYWORDS or name == assigned_var:
                    continue
                use_node = {"id": f"{fn_id}::use::{name}@{line_no}", "name": name, "line": line_no}
                usages.append(use_node)
                if name in last_def:
                    dfg_edges.append({
                        "from": last_def[name]["id"],
                        "to": use_node["id"],
                        "variable": name,
                    })

            if assigned_var and assigned_var not in _KEYWORDS:
                d_node = {"id": f"{fn_id}::def::{assigned_var}@{line_no}", "name": assigned_var, "line": line_no, "kind": "assign"}
                definitions.append(d_node)
                last_def[assigned_var] = d_node

        cfg_nodes.append({"id": exit_id, "kind": "exit", "label": "EXIT", "line": end})
        for prev in prev_ids:
            cfg_edges.append({"from": prev, "to": exit_id, "kind": "normal"})

        cfg_graphs.append({
            "function_id": fn_id,
            "name": fn.get("qualname") or fn.get("name"),
            "nodes": cfg_nodes,
            "edges": cfg_edges,
        })
        dfg_graphs.append({
            "function_id": fn_id,
            "name": fn.get("qualname") or fn.get("name"),
            "definitions": definitions,
            "usages": usages,
            "edges": dfg_edges,
        })

    return {
        "cfg": {"path": path, "graphs": cfg_graphs, "errors": []},
        "dfg": {"path": path, "graphs": dfg_graphs, "errors": []},
    }
