"""Tests for Advanced Security Tools: TLS scanner, CycloneDX CBOM, HNDL Mosca calculator, CI gate."""
import datetime as dt
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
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


def _der_cert() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "api.example.com")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=90))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def test_mosca_hndl_and_ci_gate(client):
    risky = client.post(
        "/tools/hndl-calculator",
        json={"data_shelf_life_years": 10, "migration_time_years": 3, "crqc_horizon_years": 8},
    )
    assert risky.status_code == 200
    assert risky.json()["hndl_at_risk"] is True
    assert risky.json()["margin_years"] == -5.0

    safe = client.post(
        "/tools/hndl-calculator",
        json={"data_shelf_life_years": 2, "migration_time_years": 1, "crqc_horizon_years": 10},
    )
    assert safe.status_code == 200
    assert safe.json()["hndl_at_risk"] is False

    gate = client.post(
        "/tools/ci-gate",
        json={"project_name": "CoreBank", "min_readiness_score": 80, "block_quantum_vulnerable": True},
    )
    assert gate.status_code == 200
    assert "Quantum Shield PQC Gate (CoreBank)" in gate.json()["workflow_yaml"]
    assert "git diff --cached" in gate.json()["pre_commit_hook"]


def test_cyclonedx_cbom_export(client, tmp_path):
    proj = tmp_path / "cbom_repo"
    proj.mkdir()
    (proj / "auth.py").write_text("import hashlib\ndef h(x): return hashlib.md5(x).hexdigest()\n")
    (proj / "requirements.txt").write_text("cryptography==42.0.0\n")

    ing = client.post("/local", json={"local_path": str(proj), "project_name": "CbomApp"})
    pid = ing.json()["project_id"]
    client.post(f"/projects/{pid}/analyze")

    cbom = client.get(f"/projects/{pid}/cbom?download=true")
    assert cbom.status_code == 200
    data = cbom.json()
    assert data["bomFormat"] == "CycloneDX"
    assert data["specVersion"] == "1.6"
    assert any(c["name"] == "cryptography" for c in data["components"])
    assert any(c["type"] == "cryptographic-asset" for c in data["components"])


def test_tls_scan_mocked_and_validation(client):
    bad = client.post("/tools/tls-scan", json={"host": "bad host name!!", "port": 443})
    assert bad.status_code == 400

    mock_tls = MagicMock()
    mock_tls.version.return_value = "TLSv1.3"
    mock_tls.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
    mock_tls.getpeercert.return_value = _der_cert()

    mock_ctx = MagicMock()
    mock_ctx.wrap_socket.return_value.__enter__.return_value = mock_tls

    with patch("backend.app.services.advanced_tools.socket.create_connection") as mock_conn, \
         patch("backend.app.services.advanced_tools.ssl.create_default_context", return_value=mock_ctx):
        mock_conn.return_value.__enter__.return_value = MagicMock()
        res = client.post("/tools/tls-scan", json={"host": "https://api.example.com", "port": 443})

    assert res.status_code == 200, res.text
    body = res.json()
    assert body["host"] == "api.example.com"
    assert body["tls_version"] == "TLSv1.3"
    assert body["certificate"]["key_algorithm"] == "RSA"
    assert body["hndl_vulnerable"] is True
