"""Phase 4: Quantum Risk Scoring Engine (QS-PQC-ME-102).

Formula from schematic QS-PQC-ME-102:
    Risk Score = 0.30 * Severity
               + 0.20 * Exposure
               + 0.20 * Quantum Impact
               + 0.15 * Business Criticality
               + 0.15 * Migration Cost

Quantum Readiness Score = 100 - Risk Score (0-100, higher = safer):
    0-20   : Critical
    20-40  : Poor
    40-60  : Moderate
    60-80  : Good
    80-100 : Excellent
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Iterable, Mapping

SEVERITY_SCORES: dict[str, int] = {
    "critical": 100,
    "high": 75,
    "medium": 50,
    "low": 25,
    "info": 10,
}

_QUANTUM_IMPACT_BY_RULE: dict[str, float] = {
    "QS001": 100.0,  # RSA broken by Shor
    "QS002": 100.0,  # ECDSA broken by Shor
    "QS003": 100.0,  # ECDH broken by Shor
    "QS004": 100.0,  # DH broken by Shor
    "QS010": 100.0,  # Weak classical public key
    "QS009": 80.0,   # Obsolete TLS/SSL
    "QS006": 70.0,   # DES/3DES
    "QS007": 65.0,   # AES-ECB
    "QS008": 60.0,   # Non-CSPRNG
    "QS005": 45.0,   # MD5/SHA-1 (Grover / classical collisions)
    # Website passive scan rules
    "WEB001": 100.0,  # Unencrypted HTTP
    "WEB002": 95.0,   # Obsolete TLS protocol
    "WEB003": 95.0,   # Classical TLS KEX (HNDL)
    "WEB004": 100.0,  # Quantum-vulnerable TLS cert
    "WEB005": 90.0,   # Weak MD5/SHA-1 cert signature hash
    "WEB006": 85.0,   # TLS handshake / verification failure
    "WEB010": 45.0,   # HSTS missing/weak
    "WEB011": 35.0,   # CSP missing
    "WEB012": 30.0,   # CSP permissive
    "WEB013": 25.0,   # X-Frame-Options missing
    "WEB014": 20.0,   # X-Content-Type-Options missing
    "WEB015": 20.0,   # Referrer-Policy missing
    "WEB016": 15.0,   # Permissions-Policy missing
    "WEB017": 15.0,   # COOP missing
    "WEB018": 15.0,   # Server/tech header disclosure
    "WEB020": 45.0,   # Cookie missing Secure
    "WEB021": 30.0,   # Cookie missing HttpOnly
    "WEB022": 20.0,   # Cookie missing SameSite
    "WEB030": 45.0,   # Mixed content
    "WEB031": 30.0,   # Missing SRI
    "WEB032": 45.0,   # Insecure HTTP form
    # AI Web Dev Shield rules
    "AIDEV001": 65.0,
    "AIDEV002": 65.0,
    "AIDEV003": 55.0,
    "AIDEV010": 80.0,
    "AIDEV011": 75.0,
    "AIDEV012": 70.0,
    "AIDEV013": 45.0,
    "AIDEV014": 35.0,
    "AIDEV015": 45.0,
    "AIDEV020": 75.0,
    "AIDEV021": 70.0,
    "AIDEV022": 75.0,
    "AIDEV023": 80.0,
    "AIDEV030": 55.0,
    "AIDEV031": 60.0,
}

_MIGRATION_COST_BY_RULE: dict[str, float] = {
    "QS001": 75.0,
    "QS002": 75.0,
    "QS003": 80.0,
    "QS004": 80.0,
    "QS009": 70.0,
    "QS010": 70.0,
    "QS006": 50.0,
    "QS007": 40.0,
    "QS008": 25.0,
    "QS005": 30.0,
    # Website passive scan rules
    "WEB001": 40.0,
    "WEB002": 50.0,
    "WEB003": 55.0,
    "WEB004": 65.0,
    "WEB005": 40.0,
    "WEB006": 45.0,
    "WEB010": 15.0,
    "WEB011": 35.0,
    "WEB012": 30.0,
    "WEB013": 15.0,
    "WEB014": 10.0,
    "WEB015": 10.0,
    "WEB016": 15.0,
    "WEB017": 15.0,
    "WEB018": 10.0,
    "WEB020": 15.0,
    "WEB021": 15.0,
    "WEB022": 15.0,
    "WEB030": 25.0,
    "WEB031": 20.0,
    "WEB032": 20.0,
    # AI Web Dev Shield rules
    "AIDEV001": 25.0,
    "AIDEV002": 20.0,
    "AIDEV003": 15.0,
    "AIDEV010": 25.0,
    "AIDEV011": 15.0,
    "AIDEV012": 30.0,
    "AIDEV013": 15.0,
    "AIDEV014": 35.0,
    "AIDEV015": 35.0,
    "AIDEV020": 20.0,
    "AIDEV021": 25.0,
    "AIDEV022": 25.0,
    "AIDEV023": 20.0,
    "AIDEV030": 35.0,
    "AIDEV031": 20.0,
}


def get_risk_tier(score: int | float) -> str:
    """Classify a 0-100 risk score into a priority tier."""
    if not 0 <= score <= 100:
        raise ValueError("Risk score must be between 0 and 100")
    if score >= 80:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def get_readiness_band(readiness_score: float) -> str:
    """Classify a 0-100 Quantum Readiness Score per QS-PQC-ME-102."""
    if readiness_score >= 80:
        return "Excellent"
    if readiness_score >= 60:
        return "Good"
    if readiness_score >= 40:
        return "Moderate"
    if readiness_score >= 20:
        return "Poor"
    return "Critical"


def calculate_risk(severity: str) -> dict:
    """Calculate a finding-level risk priority score (backward-compatible helper)."""
    normalized = severity.strip().lower()
    if normalized not in SEVERITY_SCORES:
        raise ValueError(f"Unknown severity: {severity}")
    score = SEVERITY_SCORES[normalized]
    return {"risk_score": score, "risk_tier": get_risk_tier(score)}


@dataclass
class ProjectRiskAssessment:
    severity: float = 0.0
    exposure: float = 0.0
    quantum_impact: float = 0.0
    business_criticality: float = 0.0
    migration_cost: float = 0.0
    risk_score: float = 0.0
    readiness_score: float = 100.0
    risk_tier: str = "low"
    readiness_band: str = "Excellent"
    open_vulnerabilities: int = 0
    vulnerable_certificates: int = 0
    crypto_dependencies: int = 0
    critical_findings: list[str] = field(default_factory=list)
    file_heatmap: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def compute_project_risk(
    *,
    vulnerabilities: Iterable[Mapping[str, object]],
    certificates: Iterable[Mapping[str, object]] = (),
    dependencies: Iterable[Mapping[str, object]] = (),
    total_files: int = 1,
) -> ProjectRiskAssessment:
    """Compute the 5-factor QS-PQC-ME-102 risk score and per-file heatmap."""
    vulns = [v for v in vulnerabilities if str(v.get("status", "open")).lower() != "resolved"]
    certs = list(certificates)
    deps = list(dependencies)

    vuln_certs = [c for c in certs if c.get("quantum_vulnerable")]
    crypto_deps = [d for d in deps if d.get("is_crypto_library")]

    if not vulns and not vuln_certs and not crypto_deps:
        return ProjectRiskAssessment()

    # 1. Severity (0-100): weighted blend of peak finding & mean severity
    sev_values = [
        float(SEVERITY_SCORES.get(str(v.get("severity", "medium")).lower(), 50))
        for v in vulns
    ]
    for c in vuln_certs:
        notes = " ".join(c.get("notes") or []).lower()
        sev_values.append(100.0 if "private key" in notes else 80.0)
    if not sev_values and crypto_deps:
        sev_values.append(35.0)
    peak_sev = max(sev_values, default=0.0)
    avg_sev = sum(sev_values) / len(sev_values) if sev_values else 0.0
    severity_score = round(0.6 * peak_sev + 0.4 * avg_sev, 2)

    # 2. Exposure (0-100): fraction of files impacted + exposed private keys/certs
    affected_files = {str(v.get("file_path", "")) for v in vulns if v.get("file_path")}
    affected_files.update(str(c.get("file_path", "")) for c in vuln_certs if c.get("file_path"))
    file_ratio = len(affected_files) / max(total_files, 1)
    exposure_score = min(100.0, round(file_ratio * 80.0 + len(vuln_certs) * 15.0 + min(len(vulns), 10) * 2.5, 2))

    # 3. Quantum Impact (0-100): Shor-breakable asymmetric crypto vs Grover/hash
    qi_values = [
        _QUANTUM_IMPACT_BY_RULE.get(str(v.get("rule_id", "")), 60.0)
        for v in vulns
    ]
    qi_values.extend(100.0 for _ in vuln_certs)
    if not qi_values and crypto_deps:
        qi_values.append(50.0)
    quantum_impact_score = round(sum(qi_values) / len(qi_values), 2) if qi_values else 0.0

    # 4. Business Criticality (0-100): auth/TLS/cert/signing paths carry higher weight
    critical_keywords = ("auth", "login", "sign", "cert", "tls", "ssl", "key", "token", "payment")
    critical_hits = sum(
        1 for f in affected_files if any(kw in f.lower() for kw in critical_keywords)
    )
    business_criticality_score = min(
        100.0,
        round(30.0 + critical_hits * 20.0 + len(vuln_certs) * 15.0 + len(crypto_deps) * 5.0, 2),
    )

    # 5. Migration Cost (0-100): effort across algorithms + crypto dependency footprint
    cost_values = [
        _MIGRATION_COST_BY_RULE.get(str(v.get("rule_id", "")), 50.0)
        for v in vulns
    ]
    avg_cost = sum(cost_values) / len(cost_values) if cost_values else 25.0
    migration_cost_score = min(
        100.0,
        round(avg_cost + min(len(affected_files) * 4.0, 20.0) + min(len(crypto_deps) * 3.0, 15.0), 2),
    )

    risk_score = round(
        min(
            100.0,
            max(
                0.0,
                0.30 * severity_score
                + 0.20 * exposure_score
                + 0.20 * quantum_impact_score
                + 0.15 * business_criticality_score
                + 0.15 * migration_cost_score,
            ),
        ),
        2,
    )
    readiness_score = round(max(0.0, 100.0 - risk_score), 2)

    # Per-file heatmap
    by_file: dict[str, dict] = {}
    for v in vulns:
        fp = str(v.get("file_path", "unknown"))
        sev_num = SEVERITY_SCORES.get(str(v.get("severity", "medium")).lower(), 50)
        entry = by_file.setdefault(fp, {"file_path": fp, "findings": 0, "max_severity_score": 0, "algorithms": []})
        entry["findings"] += 1
        entry["max_severity_score"] = max(entry["max_severity_score"], sev_num)
        alg = str(v.get("algorithm", ""))
        if alg and alg not in entry["algorithms"]:
            entry["algorithms"].append(alg)

    heatmap = sorted(
        by_file.values(),
        key=lambda item: (-item["max_severity_score"], -item["findings"], item["file_path"]),
    )

    critical_findings = [
        f"{v.get('file_path')}:{v.get('line_number')} [{v.get('algorithm')}] {v.get('title')}"
        for v in vulns
        if str(v.get("severity", "")).lower() in ("critical", "high")
    ][:15]

    return ProjectRiskAssessment(
        severity=severity_score,
        exposure=exposure_score,
        quantum_impact=quantum_impact_score,
        business_criticality=business_criticality_score,
        migration_cost=migration_cost_score,
        risk_score=risk_score,
        readiness_score=readiness_score,
        risk_tier=get_risk_tier(risk_score),
        readiness_band=get_readiness_band(readiness_score),
        open_vulnerabilities=len(vulns),
        vulnerable_certificates=len(vuln_certs),
        crypto_dependencies=len(crypto_deps),
        critical_findings=critical_findings,
        file_heatmap=heatmap,
    )
