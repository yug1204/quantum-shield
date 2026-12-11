"""Phase 6: PQC migration impact analysis engine."""

from collections import defaultdict


SEVERITY_PRIORITY = {
    "critical": 1,
    "high": 2,
    "medium": 3,
    "low": 4,
    "info": 5,
}


def _normalize_path(path: str) -> str:
    return path.replace("\\", "/").lstrip("./")


def _get_affected_functions(file_result: dict, findings: list[dict]) -> list[dict]:
    functions = file_result.get("functions", [])
    affected = {}

    for finding in findings:
        line = finding.get("line_number")

        if not isinstance(line, int):
            continue

        candidates = [
            function
            for function in functions
            if isinstance(function.get("line"), int)
            and function["line"] <= line
            and (
                not isinstance(function.get("end_line"), int)
                or line <= function["end_line"]
            )
        ]

        if candidates:
            function = min(
                candidates,
                key=lambda item: (
                    (item.get("end_line") or item["line"]) - item["line"]
                ),
            )

            key = function.get("id") or function.get("qualname") or function.get("name")

            affected[key] = {
                "name": function.get("qualname") or function.get("name", "unknown"),
                "line": function.get("line"),
                "end_line": function.get("end_line"),
            }

    return list(affected.values())


def _get_dependency_impact(
    file_path: str,
    affected_functions: list[dict],
    call_graph: dict,
) -> dict:
    nodes = call_graph.get("nodes", [])
    edges = call_graph.get("edges", [])

    affected_names = {function["name"] for function in affected_functions}

    target_nodes = {
        node.get("id")
        for node in nodes
        if _normalize_path(node.get("path", "")) == _normalize_path(file_path)
        and (
            node.get("qualname") in affected_names
            or node.get("name") in affected_names
        )
    }

    node_by_id = {node.get("id"): node for node in nodes}
    affected_callers = {}

    for edge in edges:
        if edge.get("to_node") not in target_nodes:
            continue

        caller = node_by_id.get(edge.get("from"))

        if not caller:
            continue

        item = {
            "file_path": caller.get("path", ""),
            "function": caller.get("qualname") or caller.get("name"),
            "line": edge.get("line"),
        }

        key = (item["file_path"], item["function"], item["line"])
        affected_callers[key] = item

    return {
        "affected_caller_count": len(affected_callers),
        "affected_callers": list(affected_callers.values()),
        "analysis_type": "best_effort_call_graph",
    }


def _estimate_complexity(
    finding_count: int,
    affected_function_count: int,
    dependency_count: int,
) -> str:
    score = finding_count * 2 + affected_function_count + dependency_count * 2

    if score >= 12:
        return "high"
    if score >= 5:
        return "medium"
    return "low"


def _calculate_priority(findings: list[dict], dependency_count: int) -> str:
    severities = [
        str(finding.get("severity", "info")).lower()
        for finding in findings
    ]

    if "critical" in severities:
        return "critical"
    if "high" in severities:
        return "high"
    if "medium" in severities or dependency_count >= 5:
        return "medium"
    return "low"


def analyze_migration_impact(
    findings: list[dict],
    parsed_files: list[dict],
    call_graph: dict,
) -> dict:
    """Build file-level and project-level PQC migration impact."""

    findings_by_file = defaultdict(list)

    for finding in findings:
        path = _normalize_path(finding.get("file_path", ""))
        findings_by_file[path].append(finding)

    parsed_by_file = {
        _normalize_path(item.get("path", "")): item
        for item in parsed_files
    }

    file_impacts = []

    for file_path, file_findings in findings_by_file.items():
        source_matched = file_path in parsed_by_file
        parsed_file = parsed_by_file.get(file_path, {})

        functions = (
            _get_affected_functions(parsed_file, file_findings)
            if source_matched
            else []
        )

        dependency = (
            _get_dependency_impact(file_path, functions, call_graph)
            if source_matched
            else {
                "affected_caller_count": 0,
                "affected_callers": [],
                "analysis_type": "unavailable_source_not_matched",
            }
        )

        complexity = _estimate_complexity(
            finding_count=len(file_findings),
            affected_function_count=len(functions),
            dependency_count=dependency["affected_caller_count"],
        )

        priority = _calculate_priority(
            file_findings,
            dependency["affected_caller_count"],
        )

        file_impacts.append({
            "file_path": file_path,
            "source_match_status": "matched" if source_matched else "unmatched",
            "finding_count": len(file_findings),
            "rule_ids": sorted({
                finding.get("rule_id", "unknown")
                for finding in file_findings
            }),
            "severities": sorted(
                {
                    str(finding.get("severity", "info")).lower()
                    for finding in file_findings
                },
                key=lambda value: SEVERITY_PRIORITY.get(value, 99),
            ),
            "affected_functions": functions,
            "dependency_impact": dependency,
            "migration_complexity": complexity,
            "migration_priority": priority,
        })

    file_impacts.sort(
        key=lambda item: (
            SEVERITY_PRIORITY.get(
                item["severities"][0] if item["severities"] else "info",
                99,
            ),
            -item["dependency_impact"]["affected_caller_count"],
            item["file_path"],
        )
    )

    total_findings = sum(item["finding_count"] for item in file_impacts)

    complexity_counts = {
        level: sum(
            item["migration_complexity"] == level
            for item in file_impacts
        )
        for level in ("low", "medium", "high")
    }

    unmatched_file_count = sum(
        item["source_match_status"] == "unmatched"
        for item in file_impacts
    )

    roadmap = [
        {"step": 1, "action": "Review critical and high severity cryptographic findings."},
        {"step": 2, "action": "Match finding files with the correct ingested repository."},
        {"step": 3, "action": "Review affected functions and dependent callers where source is available."},
        {"step": 4, "action": "Plan algorithm-specific post-quantum replacements."},
        {"step": 5, "action": "Implement changes with manual review and compatibility testing."},
        {"step": 6, "action": "Run cryptographic scans and regression tests again."},
    ]

    limitations = [
        "Complexity and priority are heuristic estimates, not measured effort.",
        "Dependency analysis relies on the existing best-effort call graph.",
        "Unresolved call graph edges cannot be counted as confirmed dependencies.",
        "Unmatched source files cannot receive function-level or dependency analysis.",
        "The analysis does not modify source code automatically.",
    ]

    if unmatched_file_count:
        limitations.append(
            f"{unmatched_file_count} finding file(s) were not found in the ingested project repositories."
        )

    return {
        "summary": {
            "total_findings": total_findings,
            "affected_file_count": len(file_impacts),
            "unmatched_file_count": unmatched_file_count,
            "complexity_counts": complexity_counts,
        },
        "files": file_impacts,
        "migration_roadmap": roadmap,
        "limitations": limitations,
    }
