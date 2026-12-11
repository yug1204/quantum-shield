"""End-to-end tests for Phases 1-6: certs/deps, graph DB, 5-factor risk, PQC migrate, validate, PDF report."""
import io
import sys
import zipfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import datetime as dt
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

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


def _make_self_signed_cert_pem() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test.quantumshield.local")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def _sample_zip_with_certs_and_deps() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "app/auth.py",
            (
                "import hashlib\n"
                "import random\n"
                "from Crypto.PublicKey import RSA\n\n"
                "def gen():\n"
                "    return RSA.generate(2048)\n\n"
                "def digest(pw):\n"
                "    return hashlib.md5(pw.encode()).hexdigest()\n\n"
                "def gen_token():\n"
                "    token = random.randint(1, 1000)\n"
                "    return token\n"
            ),
        )
        zf.writestr(
            "app/test_auth.py",
            "def test_smoke():\n    assert 1 + 1 == 2\n",
        )
        zf.writestr("requirements.txt", "cryptography==42.0.0\nfastapi>=0.115\n")
        zf.writestr("certs/server.pem", _make_self_signed_cert_pem())
    return buf.getvalue()


def test_full_end_to_end_pipeline(client):
    # 1. Ingest ZIP with source, tests, requirements.txt, and PEM cert
    up = client.post(
        "/upload",
        files={"file": ("demo.zip", _sample_zip_with_certs_and_deps(), "application/zip")},
    )
    assert up.status_code == 201, up.text
    pid = up.json()["project_id"]

    certs = client.get(f"/projects/{pid}/certificates").json()
    assert len(certs) == 1
    assert certs[0]["key_algorithm"] == "RSA"
    assert certs[0]["quantum_vulnerable"] is True

    deps = client.get(f"/projects/{pid}/dependencies?crypto_only=true").json()
    assert [d["name"] for d in deps] == ["cryptography"]

    # 2. Parse + Graph DB + Cypher export
    parsed = client.post(f"/projects/{pid}/parse")
    assert parsed.status_code == 200
    graph_json = client.get(f"/projects/{pid}/graph").json()
    assert graph_json["node_count"] >= 3
    cypher = client.get(f"/projects/{pid}/graph?format=cypher")
    assert cypher.status_code == 200
    assert "MERGE (:CodeNode" in cypher.text

    # 3. Analyze (AST + Rules + 5-Factor Risk)
    analyzed = client.post(f"/projects/{pid}/analyze")
    assert analyzed.status_code == 200, analyzed.text
    adata = analyzed.json()
    assert adata["total_findings"] >= 3
    assert adata["quantum_risk"]["risk_score"] > 0
    assert 0 <= adata["quantum_risk"]["readiness_score"] <= 100

    # 4. Risk & History endpoints
    risk = client.get(f"/projects/{pid}/risk").json()
    assert len(risk["file_heatmap"]) >= 1
    hist = client.get(f"/history?project_id={pid}").json()
    assert len(hist["risk_history"]) >= 1

    # 5. Automated PQC Migration (dry-run then apply)
    dry = client.post(f"/projects/{pid}/migrate", json={"apply": False})
    assert dry.status_code == 200
    assert dry.json()["applied"] is False
    assert len(dry.json()["migrations"]) >= 3
    assert any("sha3_256" in m["patch_diff"] for m in dry.json()["migrations"])

    applied = client.post(f"/projects/{pid}/migrate", json={"apply": True, "create_pr": True})
    assert applied.status_code == 200
    assert applied.json()["applied"] is True
    assert applied.json()["files_modified"] >= 1
    assert any("pqc_shield_wrappers.py" in w for w in applied.json()["wrapper_files_created"])

    # 6. Validation Engine (syntax check + pytest + static re-scan + benchmark)
    val = client.post(f"/projects/{pid}/validate", json={"run_tests": True})
    assert val.status_code == 200, val.text
    vdata = val.json()
    assert vdata["syntax_ok"] is True
    assert vdata["tests_passed"] == 1
    assert vdata["tests_failed"] == 0
    assert vdata["findings_after"] < vdata["findings_before"]
    assert vdata["benchmark_ms"] >= 0

    # 7. PDF & JSON Reports, Dashboard, and Users
    pdf = client.get(f"/projects/{pid}/report?format=pdf")
    assert pdf.status_code == 200
    assert pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF-1.4")

    rep_json = client.get(f"/report?project_id={pid}&format=json")
    assert rep_json.status_code == 200
    assert rep_json.json()["latest_validation"]["syntax_ok"] is True

    dash = client.get("/dashboard").json()
    assert dash["total_projects"] == 1
    assert dash["total_migrations"] >= 3

    u = client.post("/users", json={"name": "Yug", "email": "yug@quantumshield.local", "role": "lead"})
    assert u.status_code == 201
    assert len(client.get("/users").json()) == 1
