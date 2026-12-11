"""Phase 6: Validation Engine (syntax/compile, tests, static re-scan, latency/memory benchmark)."""
from __future__ import annotations

import ast
from pathlib import Path
import re
import subprocess
import sys
import time
import tracemalloc
from typing import Iterable, Mapping

from parsers import parse_source

from ..ai.detector import CryptoDetector, SourceFile


def validate_repository(
    *,
    repo_root: Path,
    files: Iterable[Mapping[str, object]],
    findings_before: int = 0,
    run_tests: bool = True,
) -> dict:
    root = repo_root.resolve()
    detector = CryptoDetector()

    tracemalloc.start()
    t0 = time.perf_counter()

    syntax_errors: list[dict] = []
    files_checked = 0
    source_inputs: list[SourceFile] = []

    for f in files:
        if f.get("kind") != "source":
            continue
        rel = str(f.get("path", ""))
        lang = str(f.get("language", "unknown"))
        full = (root / rel).resolve()
        if root not in full.parents or not full.is_file():
            continue

        content = full.read_text(encoding="utf-8", errors="replace")
        files_checked += 1
        source_inputs.append(SourceFile(path=rel, content=content, language=lang))

        if lang == "python":
            try:
                ast.parse(content, filename=rel)
            except SyntaxError as exc:
                syntax_errors.append({"file_path": rel, "error": f"SyntaxError: {exc.msg} (line {exc.lineno})"})
        elif lang in ("java", "c", "cpp", "javascript", "typescript"):
            parsed = parse_source(content, rel, lang)
            for err in parsed.get("errors", []):
                syntax_errors.append({"file_path": rel, "error": err})

    current_findings = detector.scan_files(source_inputs)

    tests_passed = 0
    tests_failed = 0
    test_output = ""
    has_tests = any(root.rglob("test_*.py")) or any(root.rglob("*_test.py"))
    if run_tests and has_tests:
        try:
            proc = subprocess.run(
                [sys.executable, "-m", "pytest", "-q"],
                cwd=root,
                capture_output=True,
                text=True,
                timeout=15,
            )
            test_output = (proc.stdout or "") + (proc.stderr or "")
            m_pass = re.search(r"(\d+)\s+passed", test_output)
            m_fail = re.search(r"(\d+)\s+(?:failed|error)", test_output)
            tests_passed = int(m_pass.group(1)) if m_pass else 0
            tests_failed = int(m_fail.group(1)) if m_fail else (1 if proc.returncode != 0 else 0)
        except Exception as exc:
            tests_failed = 1
            test_output = str(exc)

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    memory_kb = round(peak_bytes / 1024.0, 2)

    return {
        "syntax_ok": len(syntax_errors) == 0,
        "files_checked": files_checked,
        "syntax_errors": syntax_errors,
        "tests_passed": tests_passed,
        "tests_failed": tests_failed,
        "test_output": test_output.strip()[:1000],
        "findings_before": findings_before,
        "findings_after": len(current_findings),
        "findings_reduced_by": max(0, findings_before - len(current_findings)),
        "benchmark_ms": elapsed_ms,
        "memory_kb": memory_kb,
    }
