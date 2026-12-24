"""Offline unit & API tests for the passive Website Vulnerability & PQC Scanner."""
import socket
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient
import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.app import db as dbmod  # noqa: E402
from backend.app.config import settings  # noqa: E402
from backend.app.main import app  # noqa: E402


@pytest.fixture()
def client(tmp_path):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    dbmod.Base.metadata.create_all(bind=engine)

    def override():
        s = Session()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[dbmod.get_db] = override
    settings.repos_dir = tmp_path / "repos"
    settings.reports_dir = tmp_path / "reports"
    yield TestClient(app)
    app.dependency_overrides.clear()


def _fake_addrinfo(ip: str):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    return [(family, socket.SOCK_STREAM, 6, "", (ip, 443))]


def _make_stream_cm(status_code: int, headers: list[tuple[str, str]], body: str):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = httpx.Headers(headers)
    resp.encoding = "utf-8"
    resp.iter_bytes.return_value = [body.encode("utf-8")]
    cm = MagicMock()
    cm.__enter__.return_value = resp
    cm.__exit__.return_value = False
    return cm


def _make_http_client(stream_side_effects):
    hc = MagicMock()
    hc.__enter__.return_value = hc
    hc.__exit__.return_value = False
    hc.stream.side_effect = stream_side_effects
    return hc


def test_ssrf_blocks_private_and_local_targets(client):
    private_targets = {
        "http://127.0.0.1": "127.0.0.1",
        "http://localhost:8000": "127.0.0.1",
        "http://169.254.169.254/latest/meta-data/": "169.254.169.254",
        "http://10.0.0.5": "10.0.0.5",
    }
    for target_url, resolved_ip in private_targets.items():
        with patch("backend.app.services.website_scanner.socket.getaddrinfo", return_value=_fake_addrinfo(resolved_ip)):
            res = client.post("/website/scan", json={"url": target_url})
        assert res.status_code == 400, f"Expected 400 for {target_url}, got {res.status_code}: {res.text}"

    # file:// scheme rejected
    res_file = client.post("/website/scan", json={"url": "file:///etc/passwd"})
    assert res_file.status_code == 400

    # Public URL redirecting to private IP is blocked on redirect hop
    def fake_dns(host, *args, **kwargs):
        if host == "public.example":
            return _fake_addrinfo("93.184.216.34")
        return _fake_addrinfo("127.0.0.1")

    redirect_cm = _make_stream_cm(302, [("Location", "http://127.0.0.1/admin")], "")
    hc = _make_http_client([redirect_cm])
    with patch("backend.app.services.website_scanner.socket.getaddrinfo", side_effect=fake_dns), \
         patch("backend.app.services.website_scanner.httpx.Client", return_value=hc):
        res_redir = client.post("/website/scan", json={"url": "https://public.example"})
    assert res_redir.status_code == 400
    assert "non-public" in res_redir.json()["detail"].lower()


def test_website_scan_full_audit_and_persistence(client):
    html = (
        "<html><head>"
        '<script src="http://cdn.example.net/a.js"></script>'
        '<script src="https://cdn.example.net/lib.js"></script>'
        "</head><body>"
        "<script>var h = CryptoJS.MD5(pw);</script>"
        '<form action="http://vulnerable-demo.example/login"></form>'
        "</body></html>"
    )
    resp_headers = [
        ("content-type", "text/html; charset=utf-8"),
        ("server", "nginx/1.24.0"),
        ("set-cookie", "session=abc123; Path=/"),
    ]
    mock_tls = {
        "host": "vulnerable-demo.example",
        "port": 443,
        "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "cipher_bits": 256,
        "hybrid_pqc_kex": False,
        "certificate": {
            "subject": "CN=vulnerable-demo.example",
            "issuer": "CN=Demo CA",
            "key_algorithm": "RSA",
            "key_size": 2048,
            "curve": None,
            "signature_hash": "sha256",
            "expires_in_days": 120,
            "fingerprint_sha256": "aa" * 32,
            "quantum_vulnerable": True,
        },
        "hndl_vulnerable": True,
        "status": "QUANTUM_VULNERABLE",
        "recommendations": [],
    }

    hc = _make_http_client([_make_stream_cm(200, resp_headers, html)])
    with patch("backend.app.services.website_scanner.socket.getaddrinfo", return_value=_fake_addrinfo("93.184.216.34")), \
         patch("backend.app.services.website_scanner.httpx.Client", return_value=hc), \
         patch("backend.app.services.website_scanner.scan_live_tls", return_value=mock_tls):
        res = client.post(
            "/website/scan",
            json={"url": "https://vulnerable-demo.example", "save_as_project": True},
        )

    assert res.status_code == 200, res.text
    data = res.json()
    pid = data["project_id"]
    assert pid is not None

    rule_ids = {f["rule_id"] for f in data["findings"]}
    expected_rules = {"WEB003", "WEB004", "WEB010", "WEB011", "WEB020", "WEB021", "WEB030", "WEB031", "QS005"}
    assert expected_rules <= rule_ids, f"Missing rules: {expected_rules - rule_ids}"

    assert set(data["remediation_snippets"]) >= {"nginx", "vercel_json", "fastapi"}
    assert data["security_score"] < 50

    # Saved scan appears in /website/scans
    scans = client.get("/website/scans").json()
    assert any(s["project_id"] == pid for s in scans)

    # PDF audit report & CycloneDX CBOM work seamlessly for website projects
    pdf = client.get(f"/projects/{pid}/report?format=pdf")
    assert pdf.status_code == 200
    assert pdf.content.startswith(b"%PDF-1.4")

    cbom = client.get(f"/projects/{pid}/cbom")
    assert cbom.status_code == 200
    assert cbom.json()["bomFormat"] == "CycloneDX"
    assert cbom.json()["specVersion"] == "1.6"

    # Source-code-only endpoints return a clean 400 for website targets
    analyze_res = client.post(f"/projects/{pid}/analyze")
    assert analyze_res.status_code == 400
    assert "website target" in analyze_res.json()["detail"].lower()


def test_website_scan_hardened_site_scores_high(client):
    html = "<html><head><title>Hardened</title></head><body>OK</body></html>"
    resp_headers = [
        ("content-type", "text/html; charset=utf-8"),
        ("strict-transport-security", "max-age=31536000; includeSubDomains; preload"),
        ("content-security-policy", "default-src 'self'; frame-ancestors 'none'"),
        ("x-frame-options", "DENY"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "strict-origin-when-cross-origin"),
        ("permissions-policy", "camera=(), microphone=(), geolocation=()"),
        ("cross-origin-opener-policy", "same-origin"),
        ("set-cookie", "sid=xyz; Secure; HttpOnly; SameSite=Strict"),
    ]
    mock_tls = {
        "host": "secure.example",
        "port": 443,
        "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384_X25519MLKEM768",
        "cipher_bits": 256,
        "hybrid_pqc_kex": True,
        "certificate": {
            "subject": "CN=secure.example",
            "issuer": "CN=PQC CA",
            "key_algorithm": "ML-DSA-65",
            "key_size": 1952,
            "curve": None,
            "signature_hash": "sha384",
            "expires_in_days": 180,
            "fingerprint_sha256": "bb" * 32,
            "quantum_vulnerable": False,
        },
        "hndl_vulnerable": False,
        "status": "HYBRID_PQC_READY",
        "recommendations": [],
    }

    hc = _make_http_client([_make_stream_cm(200, resp_headers, html)])
    with patch("backend.app.services.website_scanner.socket.getaddrinfo", return_value=_fake_addrinfo("93.184.216.34")), \
         patch("backend.app.services.website_scanner.httpx.Client", return_value=hc), \
         patch("backend.app.services.website_scanner.scan_live_tls", return_value=mock_tls):
        res = client.post(
            "/website/scan",
            json={"url": "https://secure.example", "save_as_project": False},
        )

    assert res.status_code == 200, res.text
    data = res.json()
    assert data["security_score"] >= 95
    assert data["grade"] == "A+"
    assert data["total_findings"] == 0
    assert data["project_id"] is None
