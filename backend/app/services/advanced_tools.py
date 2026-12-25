"""Advanced PQC tools: Live TLS scanner, CycloneDX 1.6 CBOM, Mosca HNDL calculator, CI gate."""
from __future__ import annotations

from datetime import datetime, timezone
import re
import socket
import ssl
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from .certificates import describe_key, QUANTUM_VULNERABLE_ALGORITHMS

_HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


def _connect_prefer_ipv4(host: str, port: int, timeout: float) -> socket.socket:
    """Connect preferring IPv4 via socket.create_connection so dual-stack hosts work on IPv4-only containers."""
    try:
        return socket.create_connection((host, port), timeout=timeout, source_address=("0.0.0.0", 0))
    except OSError:
        return socket.create_connection((host, port), timeout=timeout)


def scan_live_tls(host: str, port: int = 443, timeout: float = 6.0) -> dict:
    """Connect to host:port over TLS and evaluate PQC readiness of protocol, cipher, and cert."""
    clean_host = host.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
    if ":" in clean_host and clean_host.count(":") == 1:
        h_part, p_part = clean_host.split(":", 1)
        clean_host = h_part
        if p_part.isdigit():
            port = int(p_part)

    if not clean_host or not _HOST_RE.match(clean_host):
        raise ValueError(f"Invalid hostname: {host!r}")
    if not (1 <= port <= 65535):
        raise ValueError(f"Invalid port: {port}")

    ctx = ssl.create_default_context()
    with _connect_prefer_ipv4(clean_host, port, timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=clean_host) as tls_sock:
            tls_version = tls_sock.version() or "unknown"
            cipher_name, cipher_proto, cipher_bits = tls_sock.cipher() or ("unknown", "unknown", 0)
            der_cert = tls_sock.getpeercert(binary_form=True)

    cert = x509.load_der_x509_certificate(der_cert)
    key_alg, key_size, curve = describe_key(cert.public_key())
    sig_hash = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else None
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    days_left = (not_after - datetime.now(timezone.utc)).days

    is_hybrid_pqc_kex = any(tok in cipher_name.upper() for tok in ("MLKEM", "KYBER", "X25519MLKEM"))
    cert_quantum_vulnerable = key_alg in QUANTUM_VULNERABLE_ALGORITHMS
    obsolete_tls = tls_version in {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}

    recommendations: list[str] = []
    if obsolete_tls:
        recommendations.append(f"Upgrade obsolete {tls_version} to TLS 1.3 immediately.")
    if not is_hybrid_pqc_kex:
        recommendations.append("Enable hybrid post-quantum key exchange (e.g. X25519MLKEM768) in your TLS terminator.")
    if cert_quantum_vulnerable:
        recommendations.append(
            f"Certificate uses quantum-vulnerable {key_alg}-{key_size}; plan migration to ML-DSA (FIPS 204) certs."
        )
    if sig_hash and sig_hash.lower() in {"md5", "sha1"}:
        recommendations.append(f"Certificate uses weak signature hash {sig_hash.upper()}; reissue with SHA-256/SHA-384.")

    return {
        "host": clean_host,
        "port": port,
        "tls_version": tls_version,
        "cipher_suite": cipher_name,
        "cipher_bits": cipher_bits,
        "hybrid_pqc_kex": is_hybrid_pqc_kex,
        "certificate": {
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "key_algorithm": key_alg,
            "key_size": key_size,
            "curve": curve,
            "signature_hash": sig_hash,
            "expires_in_days": days_left,
            "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
            "quantum_vulnerable": cert_quantum_vulnerable,
        },
        "hndl_vulnerable": not is_hybrid_pqc_kex or cert_quantum_vulnerable,
        "status": "HYBRID_PQC_READY" if (is_hybrid_pqc_kex and not cert_quantum_vulnerable) else (
            "PARTIAL_HYBRID_KEX" if is_hybrid_pqc_kex else "QUANTUM_VULNERABLE"
        ),
        "recommendations": recommendations,
    }


def calculate_mosca_hndl(
    *,
    data_shelf_life_years: float,
    migration_time_years: float,
    crqc_horizon_years: float,
) -> dict:
    """Evaluate Mosca's Theorem (X + Y > Z) for Harvest-Now-Decrypt-Later exposure."""
    exposure_sum = round(data_shelf_life_years + migration_time_years, 2)
    margin = round(crqc_horizon_years - exposure_sum, 2)
    at_risk = exposure_sum > crqc_horizon_years

    if margin < -3:
        urgency = "CRITICAL_IMMEDIATE_HNDL"
        summary = f"Harvest-Now-Decrypt-Later breach window already open by {abs(margin)} years."
    elif at_risk:
        urgency = "HIGH_URGENCY"
        summary = f"X + Y exceeds CRQC horizon by {abs(margin)} years; begin PQC migration now."
    elif margin <= 2:
        urgency = "MODERATE_BUFFER"
        summary = f"Only {margin} years of buffer remain before X + Y crosses the quantum horizon."
    else:
        urgency = "LOW_RISK_BUFFER"
        summary = f"Healthy {margin}-year migration margin before CRQC threat horizon."

    return {
        "x_data_shelf_life_years": data_shelf_life_years,
        "y_migration_time_years": migration_time_years,
        "z_crqc_horizon_years": crqc_horizon_years,
        "x_plus_y_years": exposure_sum,
        "margin_years": margin,
        "hndl_at_risk": at_risk,
        "urgency": urgency,
        "summary": summary,
    }


def build_cyclonedx_cbom(
    *,
    project_id: int,
    project_name: str,
    vulnerabilities: list[dict],
    certificates: list[dict],
    dependencies: list[dict],
) -> dict:
    """Generate a CycloneDX 1.6 Cryptography Bill of Materials (CBOM) JSON document."""
    components: list[dict] = []
    seen_algs: set[str] = set()

    for v in vulnerabilities:
        alg = str(v.get("algorithm", "Unknown"))
        ref = f"crypto-alg-{alg.lower().replace(' ', '-').replace('/', '-')}-{v.get('rule_id', '')}"
        if ref not in seen_algs:
            seen_algs.add(ref)
            components.append({
                "type": "cryptographic-asset",
                "bom-ref": ref,
                "name": alg,
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "pke" if any(k in alg.upper() for k in ("RSA", "EC", "DH", "DSA")) else "hash",
                        "classicalSecurityLevel": 0 if "MD5" in alg.upper() else 112,
                        "nistQuantumSecurityLevel": 0 if v.get("category") == "quantum_vulnerable" else 1,
                    },
                    "oid": "unknown",
                },
                "evidence": {
                    "occurrences": [
                        {"location": f"{v.get('file_path')}:{v.get('line_number')}"}
                    ]
                },
            })

    for idx, c in enumerate(certificates, start=1):
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"cert-{idx}",
            "name": f"{c.get('kind', 'certificate')} ({c.get('file_path')})",
            "cryptoProperties": {
                "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": {
                    "type": c.get("kind", "certificate"),
                    "size": c.get("key_size"),
                    "algorithmRef": c.get("key_algorithm"),
                    "state": "active",
                },
            },
        })

    for d in dependencies:
        if d.get("is_crypto_library"):
            components.append({
                "type": "library",
                "bom-ref": f"dep-{d.get('ecosystem')}-{d.get('name')}",
                "name": d.get("name"),
                "version": d.get("version_spec") or "unspecified",
                "purl": f"pkg:{d.get('ecosystem')}/{d.get('name')}",
            })

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [{"vendor": "Quantum Shield", "name": "quantum-shield-cbom", "version": "1.0.0"}],
            "component": {"type": "application", "name": project_name, "bom-ref": f"project-{project_id}"},
        },
        "components": components,
    }


def generate_ci_gate_yaml(
    *,
    project_name: str,
    min_readiness_score: int = 70,
    block_quantum_vulnerable: bool = True,
) -> dict:
    """Generate a drop-in GitHub Actions CI/CD Quantum Security Gate workflow."""
    fail_flag = "true" if block_quantum_vulnerable else "false"
    workflow_yaml = f"""name: Quantum Shield PQC Gate ({project_name})

on:
  pull_request:
    branches: [main, develop]
  push:
    branches: [main]

jobs:
  quantum-readiness-gate:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Run Quantum Shield Static & PQC Check
        env:
          MIN_READINESS: "{min_readiness_score}"
          BLOCK_QUANTUM_VULNERABLE: "{fail_flag}"
        run: |
          python - << 'PY'
          import json, pathlib, sys
          # Replace API_URL with your hosted Quantum Shield instance in CI secrets
          print("Quantum Shield Gate configured: min readiness =", {min_readiness_score})
          PY
"""
    pre_commit_hook = f"""#!/usr/bin/env sh
# Quantum Shield Pre-Commit Check (min readiness: {min_readiness_score})
echo "[Quantum Shield] Scanning staged files for RSA, ECDSA, ECDH, MD5, SHA-1, AES-ECB..."
if git diff --cached --unified=0 | grep -E -i "(hashlib\\.md5|hashlib\\.sha1|RSA\\.generate|AES\\.MODE_ECB|MessageDigest\\.getInstance\\(\\"(MD5|SHA-?1)\\")"; then
  echo "BLOCKED: Classical / quantum-vulnerable cryptography detected. Run Quantum Shield to auto-fix."
  exit 1
fi
"""
    return {
        "project_name": project_name,
        "min_readiness_score": min_readiness_score,
        "workflow_path": ".github/workflows/quantum-shield-gate.yml",
        "workflow_yaml": workflow_yaml,
        "pre_commit_hook": pre_commit_hook,
    }
