"""Pure-Python PDF 1.4 Audit Report Generator (stdlib only, no native dependencies)."""
from __future__ import annotations

from datetime import datetime, timezone
import textwrap


def _pdf_escape(text: str) -> str:
    ascii_safe = text.encode("latin-1", errors="replace").decode("latin-1")
    return ascii_safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_pdf_bytes(pages_commands: list[str]) -> bytes:
    """Assemble a valid multi-page PDF 1.4 document from content stream strings."""
    objects: list[bytes] = []

    # 1: Catalog, 2: Pages, 3: Font Regular (Helvetica), 4: Font Bold (Helvetica-Bold)
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    page_ids = [5 + i * 2 for i in range(len(pages_commands))]
    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects.append(f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("ascii"))
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")

    for idx, stream_str in enumerate(pages_commands):
        page_obj_id = 5 + idx * 2
        content_obj_id = page_obj_id + 1
        page_dict = (
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
            f"/Contents {content_obj_id} 0 R >>"
        ).encode("ascii")
        stream_bytes = stream_str.encode("latin-1", errors="replace")
        content_dict = (
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream"
        )
        objects.append(page_dict)
        objects.append(content_dict)

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for obj_num, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out.extend(f"{obj_num} 0 obj\n".encode("ascii"))
        out.extend(body)
        out.extend(b"\nendobj\n")

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(out)


def render_audit_pdf(report_data: dict) -> bytes:
    """Render a Quantum Shield PQC Audit Report into PDF bytes."""
    lines: list[tuple[str, int, str]] = []  # (font: F1|F2, size, text)

    def add_heading(title: str) -> None:
        lines.append(("F2", 13, ""))
        lines.append(("F2", 13, title))
        lines.append(("F1", 9, "-" * 88))

    def add_line(text: str, *, bold: bool = False, size: int = 10, indent: int = 0) -> None:
        prefix = " " * indent
        for wrapped in textwrap.wrap(text, width=max(40, 88 - indent)) or [""]:
            lines.append(("F2" if bold else "F1", size, prefix + wrapped))

    lines.append(("F2", 18, "QUANTUM SHIELD - PQC AUDIT REPORT"))
    lines.append(("F1", 10, f"Project: {report_data.get('project_name', 'Unknown')} (ID: {report_data.get('project_id')})"))
    lines.append(("F1", 10, f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}"))

    risk = report_data.get("risk", {})
    add_heading("1. EXECUTIVE SUMMARY & QUANTUM READINESS")
    add_line(
        f"Quantum Readiness Score: {risk.get('readiness_score', 100)} / 100 "
        f"({risk.get('readiness_band', 'Excellent')}) | Risk Score: {risk.get('risk_score', 0)} / 100 "
        f"[{risk.get('risk_tier', 'low').upper()}]",
        bold=True,
    )
    add_line(
        f"5-Factor Breakdown -> Severity: {risk.get('severity', 0)} | Exposure: {risk.get('exposure', 0)} | "
        f"Quantum Impact: {risk.get('quantum_impact', 0)} | Business Criticality: {risk.get('business_criticality', 0)} | "
        f"Migration Cost: {risk.get('migration_cost', 0)}"
    )
    add_line(
        f"Open Vulnerabilities: {risk.get('open_vulnerabilities', 0)} | "
        f"Quantum-Vulnerable Certificates: {risk.get('vulnerable_certificates', 0)} | "
        f"Crypto Dependencies: {risk.get('crypto_dependencies', 0)}"
    )

    vulns = report_data.get("vulnerabilities", [])
    add_heading(f"2. DETECTED CRYPTOGRAPHIC VULNERABILITIES ({len(vulns)})")
    if not vulns:
        add_line("No cryptographic vulnerabilities recorded.")
    for v in vulns[:30]:
        add_line(
            f"[{v.get('severity', '').upper()}] {v.get('rule_id')} {v.get('algorithm')} - "
            f"{v.get('file_path')}:{v.get('line_number')} ({v.get('status', 'open')})",
            bold=True,
        )
        add_line(f"Suggested PQC: {v.get('suggested_pqc', '')}", indent=2, size=9)

    certs = report_data.get("certificates", [])
    add_heading(f"3. CERTIFICATES & KEYS ({len(certs)})")
    if not certs:
        add_line("No certificates or keys discovered.")
    for c in certs[:15]:
        add_line(
            f"{c.get('file_path')} [{c.get('kind')}] alg={c.get('key_algorithm')} "
            f"bits={c.get('key_size')} quantum_vulnerable={c.get('quantum_vulnerable')}",
            size=9,
        )

    deps = report_data.get("dependencies", [])
    crypto_deps = [d for d in deps if d.get("is_crypto_library")]
    add_heading(f"4. CRYPTOGRAPHIC DEPENDENCIES ({len(crypto_deps)} crypto / {len(deps)} total)")
    for d in crypto_deps[:20]:
        add_line(
            f"{d.get('ecosystem')}: {d.get('name')} {d.get('version_spec') or ''} ({d.get('manifest_path')})",
            size=9,
        )

    migrations = report_data.get("migrations", [])
    add_heading(f"5. PQC MIGRATION & VALIDATION STATUS ({len(migrations)} actions)")
    if not migrations:
        add_line("No migration patches generated yet.")
    for m in migrations[:20]:
        add_line(
            f"[{m.get('status', 'proposed').upper()}] {m.get('file_path')}: "
            f"{m.get('old_crypto')} -> {m.get('new_crypto')}",
            size=9,
        )

    val = report_data.get("latest_validation")
    if val:
        add_line(
            f"Latest Validation: syntax_ok={val.get('syntax_ok')}, tests_passed={val.get('tests_passed')}, "
            f"tests_failed={val.get('tests_failed')}, findings_before={val.get('findings_before')}, "
            f"findings_after={val.get('findings_after')}, benchmark={val.get('benchmark_ms')}ms",
            bold=True,
        )

    # Paginate into 792pt-tall US Letter pages
    pages: list[str] = []
    cmds: list[str] = ["BT"]
    y = 752
    for font, size, text in lines:
        step = size + 4
        if y - step < 48:
            cmds.append("ET")
            pages.append("\n".join(cmds))
            cmds = ["BT"]
            y = 752
        cmds.append(f"/{font} {size} Tf 1 0 0 1 44 {y} Tm ({_pdf_escape(text)}) Tj")
        y -= step
    cmds.append("ET")
    pages.append("\n".join(cmds))
    return _build_pdf_bytes(pages)
